//! Sign-in, sessions, sign-out, and the authentication layer.
//!
//! `GET /auth/sign-in` starts an attempt and sends the browser to the provider;
//! `GET /auth/callback` finishes it, records the person, and opens a server-side
//! session held by an `HttpOnly` cookie; `POST /auth/sign-out` ends it here and at the
//! provider. The authentication layer turns the session cookie, or a service account's
//! bearer token, into the request's [`Actor`].

use std::net::IpAddr;

use axum::{
    Json,
    extract::{Query, Request, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use trio_audit::Change;
use trio_core::{
    Actor, ActorKind, ApiError, ClientAddress, LIVENESS_PATH, Role, SESSION_COOKIE, cookie,
    is_public,
};

use crate::{
    Identity, OidcConfig,
    oidc::{Attempt, Claims, OidcError, digest, random_token},
};

/// The cookie tying a sign-in attempt to the browser that started it.
pub(crate) const ATTEMPT_COOKIE: &str = "trio_sign_in";
/// Where sign-in returns when the caller names no page.
pub(crate) const DEFAULT_RETURN_TO: &str = "/api/v1/trio/identity/me";
/// The longest person ID, as the `person_id` column allows.
pub(crate) const MAX_PERSON_ID_CHARS: usize = 128;

/// A timestamp column as UTC text with milliseconds, such as
/// `2026-12-05T10:00:00.000Z`.
macro_rules! utc {
    ($column:literal) => {
        concat!(
            "to_char(",
            $column,
            " AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')"
        )
    };
}
pub(crate) use utc;

/// The session a request was authenticated by.
#[derive(Clone, Debug)]
pub(crate) struct Session {
    pub(crate) email: Option<String>,
    pub(crate) expires_at: String,
}

/// The role a person in these groups has.
pub(crate) fn role(config: &OidcConfig, groups: &[String]) -> Role {
    if groups.contains(&config.admin_group) {
        Role::Administrator
    } else {
        Role::Member
    }
}

/// A person as an actor.
pub(crate) fn person(config: &OidcConfig, id: String, name: String, groups: Vec<String>) -> Actor {
    Actor {
        role: role(config, &groups),
        id,
        kind: ActorKind::Person,
        name,
        groups,
    }
}

/// Whether `id` can be a person ID: `^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`.
pub(crate) fn valid_person_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && id.len() <= MAX_PERSON_ID_CHARS
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._@-".contains(&byte))
}

/// Whether sign-in may send the browser to `path` afterwards: a page of this
/// application, outside `/auth/`, of at most `max_chars` characters.
pub(crate) fn valid_return_to(path: &str, max_chars: usize) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.starts_with("/auth/")
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path.chars().count() <= max_chars
}

fn set_cookie(config: &OidcConfig, name: &str, value: &str, path: &str, seconds: i64) -> String {
    let secure = if config.secure() { "; Secure" } else { "" };
    format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax{secure}; Max-Age={seconds}")
}

fn with_cookies(response: impl IntoResponse, cookies: &[String]) -> Response {
    let mut response = response.into_response();
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "sign_in_unavailable",
        "Sign-in is unavailable right now; try again shortly.",
    )
}

fn sign_in_failed() -> ApiError {
    ApiError::bad_request("sign_in_failed", "Sign-in did not finish; start again.")
}

fn sign_in_expired() -> ApiError {
    ApiError::bad_request(
        "sign_in_expired",
        "The sign-in attempt has expired or belongs to another browser; start again.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignInQuery {
    return_to: Option<String>,
}

/// Starts signing in: remembers the attempt and sends the browser to the provider.
pub(crate) async fn sign_in(
    State(identity): State<Identity>,
    query: Result<Query<SignInQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(query) = query.map_err(|rejection| {
        ApiError::bad_request(
            "invalid_query",
            format!("The query string is not valid: {}.", rejection.body_text()),
        )
    })?;
    let return_to = query
        .return_to
        .unwrap_or_else(|| DEFAULT_RETURN_TO.to_owned());
    let max_chars = identity.policy().max_return_to_chars;
    if !valid_return_to(&return_to, max_chars) {
        return Err(ApiError::bad_request(
            "invalid_return_to",
            format!(
                "return_to must be a path of this application outside /auth/, of at most \
                 {max_chars} characters."
            ),
        )
        .with_detail("max", max_chars));
    }
    let provider = identity.provider();
    let started = async {
        let attempt = Attempt::new()?;
        let metadata = provider.metadata().await?;
        let url = provider.authorization_url(&metadata, &attempt)?;
        let storage = |error: sqlx::Error| OidcError::Unavailable(error.to_string());
        let mut transaction = identity.pool().begin().await.map_err(storage)?;
        sqlx::query(
            "DELETE FROM trio_identity.pending_sign_ins
             WHERE started_at < now() - make_interval(secs => $1)",
        )
        .bind(identity.policy().attempt_seconds() as f64)
        .execute(&mut *transaction)
        .await
        .map_err(storage)?;
        sqlx::query(
            "INSERT INTO trio_identity.pending_sign_ins
                 (state_digest, code_verifier, nonce, return_to)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(digest(&attempt.state))
        .bind(&attempt.verifier)
        .bind(&attempt.nonce)
        .bind(&return_to)
        .execute(&mut *transaction)
        .await
        .map_err(storage)?;
        transaction.commit().await.map_err(storage)?;
        Ok::<_, OidcError>((url, attempt.state))
    };
    match started.await {
        Ok((url, state)) => Ok(with_cookies(
            Redirect::to(&url),
            &[set_cookie(
                identity.config(),
                ATTEMPT_COOKIE,
                &state,
                "/auth",
                identity.policy().attempt_seconds(),
            )],
        )),
        Err(failure) => {
            tracing::error!(error = failure.detail(), "could not start signing in");
            Err(unavailable())
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// Finishes signing in and opens a session. Every outcome clears the attempt cookie.
pub(crate) async fn callback(
    State(identity): State<Identity>,
    ClientAddress(client_address): ClientAddress,
    headers: HeaderMap,
    answer: Result<Query<Callback>, QueryRejection>,
) -> Response {
    let clear_attempt = set_cookie(identity.config(), ATTEMPT_COOKIE, "", "/auth", 0);
    match finish(&identity, client_address, &headers, answer).await {
        Ok((token, return_to)) => with_cookies(
            Redirect::to(&return_to),
            &[
                clear_attempt,
                set_cookie(
                    identity.config(),
                    SESSION_COOKIE,
                    &token,
                    "/",
                    identity.policy().session_seconds(),
                ),
            ],
        ),
        Err(refusal) => with_cookies(refusal, &[clear_attempt]),
    }
}

async fn finish(
    identity: &Identity,
    client_address: Option<IpAddr>,
    headers: &HeaderMap,
    answer: Result<Query<Callback>, QueryRejection>,
) -> Result<(String, String), ApiError> {
    // An address the provider would never send, such as one with a parameter twice,
    // ends the attempt like any other failure.
    let Ok(Query(answer)) = answer else {
        tracing::warn!("a sign-in answer arrived with a malformed query");
        return Err(sign_in_failed());
    };
    if let Some(error) = answer.error {
        tracing::info!(%error, "the provider ended the sign-in");
        return Err(if error == "access_denied" {
            ApiError::forbidden("sign_in_cancelled", "Sign-in was cancelled.")
        } else {
            sign_in_failed()
        });
    }
    let (Some(code), Some(state)) = (answer.code, answer.state) else {
        return Err(sign_in_failed());
    };
    // The answer must come back to the browser that started the attempt.
    if cookie(headers, ATTEMPT_COOKIE).as_deref() != Some(state.as_str()) {
        tracing::warn!("a sign-in answer arrived without its attempt cookie");
        return Err(sign_in_expired());
    }
    // The attempt is deleted as it is used, so a code cannot be replayed.
    let pending: Option<(String, String, String)> = sqlx::query_as(
        "DELETE FROM trio_identity.pending_sign_ins
         WHERE state_digest = $1 AND started_at >= now() - make_interval(secs => $2)
         RETURNING code_verifier, nonce, return_to",
    )
    .bind(digest(&state))
    .bind(identity.policy().attempt_seconds() as f64)
    .fetch_optional(identity.pool())
    .await
    .map_err(|error| {
        tracing::error!(%error, "could not read a sign-in attempt");
        unavailable()
    })?;
    let Some((verifier, nonce, return_to)) = pending else {
        return Err(sign_in_expired());
    };
    let (claims, id_token) = identity
        .provider()
        .redeem(&code, &verifier, &nonce)
        .await
        .map_err(|failure| match failure {
            OidcError::Refused(detail) => {
                tracing::warn!(%detail, "sign-in was refused");
                sign_in_failed()
            }
            OidcError::Unavailable(detail) => {
                tracing::error!(%detail, "the provider is unavailable");
                unavailable()
            }
        })?;
    let token = open_session(identity, client_address, &claims, &id_token)
        .await
        .map_err(|error| {
            tracing::error!(%error, "could not open a session");
            unavailable()
        })??;
    Ok((token, return_to))
}

/// Records the person and opens their session, or refuses an account whose person ID
/// another account already has.
async fn open_session(
    identity: &Identity,
    client_address: Option<IpAddr>,
    claims: &Claims,
    id_token: &str,
) -> Result<Result<String, ApiError>, sqlx::Error> {
    let config = identity.config();
    let username = claims.preferred_username.clone().unwrap_or_default();
    let person_id = if valid_person_id(&username) {
        username
    } else {
        format!("person-{}", &digest(&claims.sub)[..12])
    };
    let name = claims.display_name().unwrap_or_else(|| person_id.clone());
    let email = claims.email_address();
    let groups = claims.groups();

    let mut transaction = identity.pool().begin().await?;
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO trio_identity.people (person_id, subject, name, email)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING
         RETURNING person_id",
    )
    .bind(&person_id)
    .bind(&claims.sub)
    .bind(&name)
    .bind(&email)
    .fetch_optional(&mut *transaction)
    .await?;
    let person_id = match inserted {
        Some(person_id) => person_id,
        None => {
            // The subject signed in before, perhaps a moment ago in another browser, or
            // another account already has this person ID.
            let known: Option<String> = sqlx::query_scalar(
                "UPDATE trio_identity.people
                 SET name = $2, email = $3, last_signed_in_at = now()
                 WHERE subject = $1
                 RETURNING person_id",
            )
            .bind(&claims.sub)
            .bind(&name)
            .bind(&email)
            .fetch_optional(&mut *transaction)
            .await?;
            let Some(person_id) = known else {
                tracing::warn!(%person_id, "another account already uses this person ID");
                return Ok(Err(ApiError::conflict(
                    "account_conflict",
                    "Another account already signs in with this person ID; ask an \
                     administrator.",
                )));
            };
            person_id
        }
    };
    // Ended sessions are of no further use.
    sqlx::query(
        "DELETE FROM trio_identity.sessions
         WHERE expires_at <= now() OR last_seen_at <= now() - make_interval(secs => $1)",
    )
    .bind(identity.policy().idle_seconds() as f64)
    .execute(&mut *transaction)
    .await?;
    let token = random_token().map_err(|failure| sqlx::Error::Protocol(failure.detail().into()))?;
    sqlx::query(
        "INSERT INTO trio_identity.sessions
             (token_digest, person_id, groups, id_token, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))",
    )
    .bind(digest(&token))
    .bind(&person_id)
    .bind(&groups)
    .bind(id_token)
    .bind(identity.policy().session_seconds() as f64)
    .execute(&mut *transaction)
    .await?;
    let actor = person(config, person_id.clone(), name, groups);
    identity
        .audit()
        .record(
            &mut transaction,
            &actor,
            client_address,
            Change {
                action: "identity.sign_in",
                target: Some(&person_id),
                detail: json!({}),
            },
        )
        .await?;
    transaction.commit().await?;
    tracing::info!(%person_id, role = ?actor.role, "signed in");
    Ok(Ok(token))
}

/// Ends the session here and sends the browser to end the provider's session too.
pub(crate) async fn sign_out(
    State(identity): State<Identity>,
    ClientAddress(client_address): ClientAddress,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let clear = set_cookie(identity.config(), SESSION_COOKIE, "", "/", 0);
    let mut target = "/auth/signed-out".to_owned();
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        let mut transaction = identity
            .pool()
            .begin()
            .await
            .map_err(|error| ApiError::storage(&error))?;
        let ended: Option<(String, String, Vec<String>, String)> = sqlx::query_as(
            "WITH ended AS (
                 DELETE FROM trio_identity.sessions WHERE token_digest = $1
                 RETURNING person_id, groups, id_token)
             SELECT e.person_id, p.name, e.groups, e.id_token
             FROM ended e JOIN trio_identity.people p USING (person_id)",
        )
        .bind(digest(&token))
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|error| ApiError::storage(&error))?;
        if let Some((person_id, name, groups, id_token)) = ended {
            let actor = person(identity.config(), person_id.clone(), name, groups);
            identity
                .audit()
                .record(
                    &mut transaction,
                    &actor,
                    client_address,
                    Change {
                        action: "identity.sign_out",
                        target: Some(&person_id),
                        detail: json!({}),
                    },
                )
                .await
                .map_err(|error| ApiError::storage(&error))?;
            transaction
                .commit()
                .await
                .map_err(|error| ApiError::storage(&error))?;
            tracing::info!(%person_id, "signed out");
            if let Some(url) = identity.provider().end_session_url(&id_token).await {
                target = url;
            }
        }
    }
    Ok(with_cookies(Redirect::to(&target), &[clear]))
}

/// Where the provider sends the browser after signing out.
pub(crate) async fn signed_out() -> Json<Value> {
    Json(json!({"status": "signed_out"}))
}

/// The authentication layer: makes the request act as a service account or a person,
/// and refuses anyone else outside the public paths.
pub(crate) async fn authenticate(
    State(identity): State<Identity>,
    mut request: Request,
    next: Next,
) -> Response {
    // The liveness check answers anyone and is never limited, so it must not read a
    // credential either: a forged cookie would cost a database round trip each time.
    if request.uri().path() == LIVENESS_PATH {
        return next.run(request).await;
    }
    let config = identity.config();
    let changes = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if changes
        && let Some(origin) = request.headers().get(header::ORIGIN)
        && origin.to_str().ok() != Some(config.origin().as_str())
    {
        return ApiError::forbidden(
            "cross_origin_request",
            "Requests that change data must come from this application's own origin.",
        )
        .into_response();
    }
    if let Some(authorization) = request.headers().get(header::AUTHORIZATION) {
        // A program acting as a service account; a bearer token takes precedence over
        // the cookie.
        let token = authorization
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|token| !token.is_empty());
        let Some(token) = token else {
            return access_token_invalid().into_response();
        };
        match service_actor(&identity, token).await {
            Ok(actor) => {
                request.extensions_mut().insert(actor);
            }
            Err(refusal) => return refusal.into_response(),
        }
    } else if let Some(token) = cookie(request.headers(), SESSION_COOKIE) {
        match session_actor(&identity, &token).await {
            Ok(Some((actor, session))) => {
                request.extensions_mut().insert(actor);
                request.extensions_mut().insert(session);
            }
            Ok(None) => {}
            Err(error) => return ApiError::storage(&error).into_response(),
        }
    }
    if request.extensions().get::<Actor>().is_none() && !is_public(request.uri().path()) {
        return ApiError::unauthenticated().into_response();
    }
    next.run(request).await
}

fn access_token_invalid() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "access_token_invalid",
        "The access token is not valid.",
    )
}

/// How the audit trail and records name a service account.
pub(crate) fn service_actor_id(client_id: &str) -> String {
    format!("service:{client_id}")
}

/// The service account an access token names. An invalid token answers 401; a valid
/// one for a client no administrator registered answers 403.
async fn service_actor(identity: &Identity, token: &str) -> Result<Actor, ApiError> {
    let client_id = identity
        .provider()
        .verify_access_token(token)
        .await
        .map_err(|failure| {
            tracing::warn!(error = failure.detail(), "refused an access token");
            access_token_invalid()
        })?;
    // The time of last use is kept to the policy's precision, so a busy account does not
    // write at every request.
    let name: Option<String> = sqlx::query_scalar(
        "WITH used AS (
             UPDATE trio_identity.service_accounts SET last_used_at = now()
             WHERE client_id = $1
               AND (last_used_at IS NULL
                    OR last_used_at <= now() - make_interval(secs => $2)))
         SELECT name FROM trio_identity.service_accounts WHERE client_id = $1",
    )
    .bind(&client_id)
    .bind(
        identity
            .policy()
            .service_account_use_precision
            .as_secs_f64(),
    )
    .fetch_optional(identity.pool())
    .await
    .map_err(|error| ApiError::storage(&error))?;
    let Some(name) = name else {
        tracing::warn!(%client_id, "refused an unregistered client");
        return Err(ApiError::forbidden(
            "service_account_unknown",
            "This client is not registered as a service account.",
        ));
    };
    Ok(Actor {
        id: service_actor_id(&client_id),
        kind: ActorKind::Service,
        name,
        role: Role::Member,
        groups: Vec::new(),
    })
}

/// The person a live session belongs to. Its last use is written again once half the
/// idle timeout has passed, so a session in use never goes idle and a busy session is
/// not written at every request.
async fn session_actor(
    identity: &Identity,
    token: &str,
) -> Result<Option<(Actor, Session)>, sqlx::Error> {
    let row: Option<SessionRow> = sqlx::query_as(concat!(
        "WITH seen AS (
                 UPDATE trio_identity.sessions SET last_seen_at = now()
                 WHERE token_digest = $1 AND expires_at > now()
                   AND last_seen_at > now() - make_interval(secs => $2)
                   AND last_seen_at < now() - make_interval(secs => $2 / 2))
             SELECT s.person_id, s.groups, p.name, p.email, ",
        utc!("s.expires_at"),
        " AS expires_at
             FROM trio_identity.sessions s JOIN trio_identity.people p USING (person_id)
             WHERE s.token_digest = $1 AND s.expires_at > now()
               AND s.last_seen_at > now() - make_interval(secs => $2)"
    ))
    .bind(digest(token))
    .bind(identity.policy().idle_seconds() as f64)
    .fetch_optional(identity.pool())
    .await?;
    Ok(row.map(|row| {
        (
            person(identity.config(), row.person_id, row.name, row.groups),
            Session {
                email: row.email,
                expires_at: row.expires_at,
            },
        )
    }))
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    person_id: String,
    groups: Vec<String>,
    name: String,
    email: Option<String>,
    expires_at: String,
}

/// Deletes every session of a person and records it, in one transaction. Returns how
/// many sessions ended, or `None` for an unknown person.
pub(crate) async fn revoke_sessions(
    audit: &trio_audit::Audit,
    connection: &mut PgConnection,
    actor: &Actor,
    client_address: Option<IpAddr>,
    person_id: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM trio_identity.people WHERE person_id = $1)",
    )
    .bind(person_id)
    .fetch_one(&mut *connection)
    .await?;
    if !known {
        return Ok(None);
    }
    let revoked = sqlx::query("DELETE FROM trio_identity.sessions WHERE person_id = $1")
        .bind(person_id)
        .execute(&mut *connection)
        .await?
        .rows_affected() as i64;
    audit
        .record(
            connection,
            actor,
            client_address,
            Change {
                action: "identity.revoke_sessions",
                target: Some(person_id),
                detail: json!({"revoked_sessions": revoked}),
            },
        )
        .await?;
    Ok(Some(revoked))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn person_ids_follow_the_pattern() {
        for good in [
            "ada",
            "Ada.Lovelace",
            "a@example.com",
            "7",
            &"a".repeat(128),
        ] {
            assert!(valid_person_id(good), "{good}");
        }
        for bad in ["", ".ada", "ada lovelace", "ada/x", &"a".repeat(129), "ädä"] {
            assert!(!valid_person_id(bad), "{bad}");
        }
    }

    #[test]
    fn return_to_stays_in_this_application() {
        let max = crate::SessionPolicy::for_tests().max_return_to_chars;
        let valid_return_to = |path: &str| super::valid_return_to(path, max);
        for good in [
            "/",
            "/api/v1/sales?x=1",
            "/auth",
            &format!("/{}", "a".repeat(max - 1)),
        ] {
            assert!(valid_return_to(good), "{good}");
        }
        for bad in [
            "",
            "https://evil.test/",
            "//evil.test/",
            "/\\evil.test",
            "/auth/sign-in",
            "/a\nb",
            &format!("/{}", "a".repeat(max)),
        ] {
            assert!(!valid_return_to(bad), "{bad}");
        }
    }
}
