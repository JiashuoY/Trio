//! The identity API under `/api/v1/trio/identity`: who is acting, the people who signed
//! in and their sessions, and service accounts.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use trio_audit::Change;
use trio_core::{Actor, ActorKind, ApiError, ClientAddress, Payload, Role};

use crate::{
    Identity,
    oidc::{MAX_NAME_CHARS, plain_text, valid_client_id},
    sessions::{Session, revoke_sessions, service_actor_id, utc},
};

fn stored(error: sqlx::Error) -> ApiError {
    ApiError::storage(&error)
}

/// Who the request acts as.
#[derive(Serialize)]
pub(crate) struct Me {
    id: String,
    kind: ActorKind,
    name: String,
    role: Role,
    groups: Vec<String>,
    /// `null` for a service account.
    email: Option<String>,
    /// When the session ends at the latest; `null` for a service account.
    session_expires_at: Option<String>,
}

pub(crate) async fn me(actor: Actor, session: Option<Extension<Session>>) -> Json<Me> {
    let session = session.map(|Extension(session)| session);
    Json(Me {
        id: actor.id,
        kind: actor.kind,
        name: actor.name,
        role: actor.role,
        groups: actor.groups,
        email: session.as_ref().and_then(|session| session.email.clone()),
        session_expires_at: session.map(|session| session.expires_at),
    })
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct Person {
    person_id: String,
    name: String,
    email: Option<String>,
    first_signed_in_at: String,
    last_signed_in_at: String,
    /// Sessions that have neither expired nor gone idle.
    open_sessions: i64,
}

/// Everyone who has signed in, for administrators.
pub(crate) async fn people(
    actor: Actor,
    State(identity): State<Identity>,
) -> Result<Json<Vec<Person>>, ApiError> {
    actor.require_administrator()?;
    let people: Vec<Person> = sqlx::query_as(concat!(
        "SELECT p.person_id, p.name, p.email, ",
        utc!("p.first_signed_in_at"),
        " AS first_signed_in_at, ",
        utc!("p.last_signed_in_at"),
        " AS last_signed_in_at,
             (SELECT count(*) FROM trio_identity.sessions s
              WHERE s.person_id = p.person_id AND s.expires_at > now()
                AND s.last_seen_at > now() - make_interval(secs => $1)) AS open_sessions
         FROM trio_identity.people p ORDER BY p.person_id"
    ))
    .bind(identity.policy().idle_seconds() as f64)
    .fetch_all(identity.pool())
    .await
    .map_err(stored)?;
    Ok(Json(people))
}

/// Ends every session of a person at once, for administrators.
pub(crate) async fn revoke(
    actor: Actor,
    ClientAddress(client_address): ClientAddress,
    State(identity): State<Identity>,
    Path(person_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    actor.require_administrator()?;
    let mut transaction = identity.pool().begin().await.map_err(stored)?;
    let Some(revoked) = revoke_sessions(
        identity.audit(),
        &mut transaction,
        &actor,
        client_address,
        &person_id,
    )
    .await
    .map_err(stored)?
    else {
        return Err(ApiError::not_found(
            "person_not_found",
            "Nobody with this person ID has signed in.",
        )
        .with_detail("person_id", &person_id));
    };
    transaction.commit().await.map_err(stored)?;
    tracing::info!(%person_id, revoked, by = %actor.id, "revoked sessions");
    Ok(Json(
        json!({"person_id": person_id, "revoked_sessions": revoked}),
    ))
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct ServiceAccount {
    client_id: String,
    /// How the audit trail names the account: `service:<client_id>`.
    #[sqlx(skip)]
    actor_id: String,
    name: String,
    created_by: String,
    created_at: String,
    changed_by: String,
    changed_at: String,
    last_used_at: Option<String>,
}

const SERVICE_ACCOUNT_COLUMNS: &str = concat!(
    "client_id, name, created_by, ",
    utc!("created_at"),
    " AS created_at, changed_by, ",
    utc!("changed_at"),
    " AS changed_at, ",
    utc!("last_used_at"),
    " AS last_used_at"
);

fn with_actor_id(mut account: ServiceAccount) -> ServiceAccount {
    account.actor_id = service_actor_id(&account.client_id);
    account
}

/// Every registered service account, for administrators.
pub(crate) async fn service_accounts(
    actor: Actor,
    State(identity): State<Identity>,
) -> Result<Json<Vec<ServiceAccount>>, ApiError> {
    actor.require_administrator()?;
    let accounts: Vec<ServiceAccount> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SERVICE_ACCOUNT_COLUMNS} FROM trio_identity.service_accounts ORDER BY client_id"
    )))
    .fetch_all(identity.pool())
    .await
    .map_err(stored)?;
    Ok(Json(accounts.into_iter().map(with_actor_id).collect()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceAccountInput {
    name: String,
}

fn check_client_id(identity: &Identity, client_id: &str) -> Result<(), ApiError> {
    if !valid_client_id(client_id) {
        return Err(ApiError::bad_request(
            "client_id_invalid",
            "A client ID is 1 to 255 printable ASCII characters.",
        ));
    }
    if client_id == identity.config().client_id {
        return Err(ApiError::bad_request(
            "client_id_reserved",
            "Trio's own client cannot be a service account.",
        ));
    }
    Ok(())
}

/// Registers a client as a service account, or renames one, for administrators.
pub(crate) async fn put_service_account(
    actor: Actor,
    ClientAddress(client_address): ClientAddress,
    State(identity): State<Identity>,
    Path(client_id): Path<String>,
    Payload(input): Payload<ServiceAccountInput>,
) -> Result<Json<ServiceAccount>, ApiError> {
    actor.require_administrator()?;
    check_client_id(&identity, &client_id)?;
    let name = input.name.trim();
    if !plain_text(name, MAX_NAME_CHARS) {
        return Err(ApiError::bad_request(
            "service_account_name_invalid",
            "A service account's name is 1 to 200 characters without control characters.",
        ));
    }
    let mut transaction = identity.pool().begin().await.map_err(stored)?;
    let account: ServiceAccount = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO trio_identity.service_accounts AS a
             (client_id, name, created_by, changed_by)
         VALUES ($1, $2, $3, $3)
         ON CONFLICT (client_id) DO UPDATE
             SET name = excluded.name, changed_by = excluded.changed_by, changed_at = now()
         RETURNING {SERVICE_ACCOUNT_COLUMNS}"
    )))
    .bind(&client_id)
    .bind(name)
    .bind(&actor.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(stored)?;
    identity
        .audit()
        .record(
            &mut transaction,
            &actor,
            client_address,
            Change {
                action: "identity.put_service_account",
                target: Some(&client_id),
                detail: json!({"name": name}),
            },
        )
        .await
        .map_err(stored)?;
    transaction.commit().await.map_err(stored)?;
    tracing::info!(%client_id, by = %actor.id, "registered a service account");
    Ok(Json(with_actor_id(account)))
}

/// Removes a service account, for administrators. The program's next request is
/// refused.
pub(crate) async fn delete_service_account(
    actor: Actor,
    ClientAddress(client_address): ClientAddress,
    State(identity): State<Identity>,
    Path(client_id): Path<String>,
) -> Result<Response, ApiError> {
    actor.require_administrator()?;
    let mut transaction = identity.pool().begin().await.map_err(stored)?;
    let removed: Option<String> = sqlx::query_scalar(
        "DELETE FROM trio_identity.service_accounts WHERE client_id = $1 RETURNING name",
    )
    .bind(&client_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(stored)?;
    let Some(name) = removed else {
        return Err(ApiError::not_found(
            "service_account_not_found",
            "No service account has this client ID.",
        )
        .with_detail("client_id", &client_id));
    };
    identity
        .audit()
        .record(
            &mut transaction,
            &actor,
            client_address,
            Change {
                action: "identity.delete_service_account",
                target: Some(&client_id),
                detail: json!({"name": name}),
            },
        )
        .await
        .map_err(stored)?;
    transaction.commit().await.map_err(stored)?;
    tracing::info!(%client_id, by = %actor.id, "removed a service account");
    Ok(StatusCode::NO_CONTENT.into_response())
}
