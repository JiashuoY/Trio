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
use trio_audit::Change;
use trio_core::{
    Actor, ActorKind, ApiError, ClientAddress, LIVENESS_PATH, Role, SESSION_COOKIE, StorageError,
    Transaction, cookie, is_public,
};

use crate::{
    Identity, OidcConfig,
    oidc::{Attempt, Claims, OidcError, digest, random_token},
    store::{self, NewSession},
};

/// The cookie tying a sign-in attempt to the browser that started it.
pub(crate) const ATTEMPT_COOKIE: &str = "trio_sign_in";
/// Where sign-in returns when the caller names no page.
pub(crate) const DEFAULT_RETURN_TO: &str = "/api/v1/trio/identity/me";
/// The longest person ID, as the `person_id` column allows.
pub(crate) const MAX_PERSON_ID_CHARS: usize = 128;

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
        identity
            .records()
            .start_attempt(
                &store::Attempt {
                    state_digest: digest(&attempt.state),
                    code_verifier: attempt.verifier.clone(),
                    nonce: attempt.nonce.clone(),
                    return_to: return_to.clone(),
                },
                identity.policy().sign_in_attempt_lifetime,
            )
            .await
            .map_err(|error| OidcError::Unavailable(error.to_string()))?;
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
    let pending = identity
        .records()
        .take_attempt(&digest(&state), identity.policy().sign_in_attempt_lifetime)
        .await
        .map_err(|error| {
            tracing::error!(%error, "could not read a sign-in attempt");
            unavailable()
        })?;
    let Some(store::Attempt {
        code_verifier: verifier,
        nonce,
        return_to,
        ..
    }) = pending
    else {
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
) -> Result<Result<String, ApiError>, StorageError> {
    let config = identity.config();
    let username = claims.preferred_username.clone().unwrap_or_default();
    let person_id = if valid_person_id(&username) {
        username
    } else {
        format!("person-{}", &digest(&claims.sub)[..12])
    };
    let name = claims.display_name().unwrap_or_else(|| person_id.clone());
    let groups = claims.groups();

    let mut transaction = identity.store().begin().await?;
    let recorded = identity
        .records()
        .record_sign_in(
            &mut *transaction,
            &store::Person {
                person_id: person_id.clone(),
                subject: claims.sub.clone(),
                name: name.clone(),
                email: claims.email_address(),
            },
        )
        .await?;
    // The subject signed in before, perhaps a moment ago in another browser, or another
    // account already has this person ID.
    let Some(person_id) = recorded else {
        tracing::warn!(%person_id, "another account already uses this person ID");
        return Ok(Err(ApiError::conflict(
            "account_conflict",
            "Another account already signs in with this person ID; ask an administrator.",
        )));
    };
    let token = random_token().map_err(|failure| StorageError::failed(failure.detail()))?;
    identity
        .records()
        .open_session(
            &mut *transaction,
            &NewSession {
                token_digest: digest(&token),
                person_id: person_id.clone(),
                groups: groups.clone(),
                id_token: id_token.to_owned(),
            },
            identity.policy().session_lifetime,
            identity.policy().idle_timeout,
        )
        .await?;
    let actor = person(config, person_id.clone(), name, groups);
    identity
        .audit()
        .record(
            &mut *transaction,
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
        let mut transaction = identity.store().begin().await.map_err(ApiError::storage)?;
        let ended = identity
            .records()
            .end_session(&mut *transaction, &digest(&token))
            .await
            .map_err(ApiError::storage)?;
        if let Some(store::EndedSession {
            person_id,
            name,
            groups,
            id_token,
        }) = ended
        {
            let actor = person(identity.config(), person_id.clone(), name, groups);
            identity
                .audit()
                .record(
                    &mut *transaction,
                    &actor,
                    client_address,
                    Change {
                        action: "identity.sign_out",
                        target: Some(&person_id),
                        detail: json!({}),
                    },
                )
                .await
                .map_err(ApiError::storage)?;
            transaction.commit().await.map_err(ApiError::storage)?;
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
            Err(error) => return ApiError::storage(error).into_response(),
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
    let name = identity
        .records()
        .use_service_account(&client_id, identity.policy().service_account_use_precision)
        .await
        .map_err(ApiError::storage)?;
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
) -> Result<Option<(Actor, Session)>, StorageError> {
    let session = identity
        .records()
        .live_session(&digest(token), identity.policy().idle_timeout)
        .await?;
    Ok(session.map(|session| {
        (
            person(
                identity.config(),
                session.person_id,
                session.name,
                session.groups,
            ),
            Session {
                email: session.email,
                expires_at: session.expires_at,
            },
        )
    }))
}

/// Deletes every session of a person and records it, in one transaction. Returns how
/// many sessions ended, or `None` for an unknown person.
pub(crate) async fn revoke_sessions(
    identity: &Identity,
    transaction: &mut dyn Transaction,
    actor: &Actor,
    client_address: Option<IpAddr>,
    person_id: &str,
) -> Result<Option<u64>, StorageError> {
    let Some(revoked) = identity
        .records()
        .revoke_sessions(transaction, person_id)
        .await?
    else {
        return Ok(None);
    };
    identity
        .audit()
        .record(
            transaction,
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
