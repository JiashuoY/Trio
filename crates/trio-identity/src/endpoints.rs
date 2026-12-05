//! The identity API under `/api/v1/trio/identity`: who is acting, the people who signed
//! in and their sessions, and service accounts. The local accounts' endpoints are in the
//! `local` module.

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
    sessions::{Session, revoke_sessions, service_actor_id},
    store::{self, PersonSummary},
};

fn stored(error: trio_core::StorageError) -> ApiError {
    ApiError::storage(error)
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

/// Everyone who has signed in, for administrators.
pub(crate) async fn people(
    actor: Actor,
    State(identity): State<Identity>,
) -> Result<Json<Vec<PersonSummary>>, ApiError> {
    actor.require_administrator()?;
    let people = identity
        .records()
        .people(identity.policy().idle_timeout)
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
    let mut transaction = identity.store().begin().await.map_err(stored)?;
    let Some(revoked) = revoke_sessions(
        &identity,
        &mut *transaction,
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

/// A service account, and how the audit trail names it.
#[derive(Serialize)]
pub(crate) struct ServiceAccount {
    client_id: String,
    /// How the audit trail names the account: `service:<client_id>`.
    actor_id: String,
    name: String,
    created_by: String,
    created_at: String,
    changed_by: String,
    changed_at: String,
    last_used_at: Option<String>,
}

fn with_actor_id(account: store::ServiceAccount) -> ServiceAccount {
    ServiceAccount {
        actor_id: service_actor_id(&account.client_id),
        client_id: account.client_id,
        name: account.name,
        created_by: account.created_by,
        created_at: account.created_at,
        changed_by: account.changed_by,
        changed_at: account.changed_at,
        last_used_at: account.last_used_at,
    }
}

/// Every registered service account, for administrators.
pub(crate) async fn service_accounts(
    actor: Actor,
    State(identity): State<Identity>,
) -> Result<Json<Vec<ServiceAccount>>, ApiError> {
    actor.require_administrator()?;
    let accounts = identity
        .records()
        .service_accounts()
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
    let own = identity
        .oidc()
        .is_some_and(|oidc| oidc.provider.config.client_id == client_id);
    if own {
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
    let mut transaction = identity.store().begin().await.map_err(stored)?;
    let account = identity
        .records()
        .put_service_account(&mut *transaction, &client_id, name, &actor.id)
        .await
        .map_err(stored)?;
    identity
        .audit()
        .record(
            &mut *transaction,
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
    let mut transaction = identity.store().begin().await.map_err(stored)?;
    let removed = identity
        .records()
        .delete_service_account(&mut *transaction, &client_id)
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
            &mut *transaction,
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
