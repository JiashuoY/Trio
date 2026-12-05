//! Local accounts: people sign in with a person ID and a password the application keeps
//! itself, hashed with Argon2id.
//!
//! `GET /auth/sign-in` serves a plain sign-in form, and `POST /auth/sign-in` checks the
//! password and opens a session with the same machinery as OpenID Connect. A refused
//! password answers 401, so the guard's limits, when they are on, throttle the client
//! address that sends it. Administrators create accounts, change their passwords, and
//! disable or enable them through the identity API; changing a password or disabling an
//! account ends the account's sessions.

use std::{net::IpAddr, sync::Arc};

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::{
    Form, Json,
    extract::{Path, Query, State, rejection::FormRejection, rejection::QueryRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;
use trio_audit::Change;
use trio_core::{Actor, ApiError, ClientAddress, Payload, SESSION_COOKIE};

use crate::{
    Identity, LocalAccountPolicy,
    oidc::{MAX_EMAIL_CHARS, MAX_NAME_CHARS, plain_text, random_token},
    sessions::{
        DEFAULT_RETURN_TO, Vouched, open_session, return_to_refused, set_cookie, valid_person_id,
        valid_return_to, with_cookies,
    },
    store::{Account, NewAccount, Person},
};

/// Hashes and checks passwords with the policy's Argon2id costs, at most the policy's
/// number at once.
pub(crate) struct Passwords {
    params: Params,
    /// The hash of a random password, checked when a person ID has no account, so a
    /// refusal takes as long either way.
    unknown: String,
    /// A permit for each hash that may run at once.
    turns: Arc<Semaphore>,
}

fn hash_with(params: &Params, password: &str) -> Result<String, String> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone())
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|error| format!("could not hash a password: {error}"))
}

impl Passwords {
    pub(crate) fn new(policy: &LocalAccountPolicy) -> Result<Passwords, String> {
        let params = policy
            .hash_params()
            .map_err(|error| format!("the password hashing costs are not usable: {error}"))?;
        let random = random_token().map_err(|failure| failure.detail().to_owned())?;
        let unknown = hash_with(&params, &random)?;
        Ok(Passwords {
            params,
            unknown,
            turns: Arc::new(Semaphore::new(policy.max_concurrent_hashes)),
        })
    }

    /// The hash of `password`, worked out away from the request threads once its turn
    /// comes.
    pub(crate) async fn hash(&self, password: String) -> Result<String, String> {
        let params = self.params.clone();
        let turn = Arc::clone(&self.turns)
            .acquire_owned()
            .await
            .map_err(|error| format!("could not hash a password: {error}"))?;
        tokio::task::spawn_blocking(move || {
            let hashed = hash_with(&params, &password);
            drop(turn);
            hashed
        })
        .await
        .map_err(|error| format!("could not hash a password: {error}"))?
    }

    /// Whether `password` matches `hash`; with no hash, a random one is checked, so the
    /// answer, always no, takes as long.
    pub(crate) async fn verify(&self, password: String, hash: Option<String>) -> bool {
        let known = hash.is_some();
        let hash = hash.unwrap_or_else(|| self.unknown.clone());
        let Ok(turn) = Arc::clone(&self.turns).acquire_owned().await else {
            return false;
        };
        // The permit is held until the check ends, even when the request that asked
        // for it is dropped, so the bound holds for the threads too.
        let matches = tokio::task::spawn_blocking(move || {
            let matches = PasswordHash::new(&hash).is_ok_and(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            });
            drop(turn);
            matches
        })
        .await
        .unwrap_or(false);
        known && matches
    }
}

/// Refuses a password outside the policy's lengths.
fn check_password(policy: &LocalAccountPolicy, password: &str) -> Result<(), ApiError> {
    let count = password.chars().count();
    let (min, max) = (policy.min_password_chars, policy.max_password_chars);
    if (min..=max).contains(&count) {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "password_length",
            format!("A password is {min} to {max} characters."),
        )
        .with_detail("min", min)
        .with_detail("max", max))
    }
}

/// What an administrator sends to create a local account.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountInput {
    /// The person ID they sign in with: a letter or digit, then letters, digits, and
    /// `.`, `_`, `@`, or `-`, at most 128 characters.
    pub person_id: String,
    /// The name to show, 1 to 200 characters without control characters.
    pub name: String,
    /// Their email address, if known.
    #[serde(default)]
    pub email: Option<String>,
    /// Their first password, within the policy's lengths.
    pub password: String,
    /// Whether they are an administrator.
    pub administrator: bool,
}

/// What an administrator sends to change a password.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasswordInput {
    password: String,
}

/// What an administrator sends to disable or enable an account.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnabledInput {
    enabled: bool,
}

fn not_local() -> ApiError {
    tracing::error!("a local account was asked for, but people sign in another way");
    ApiError::internal()
}

fn account_not_found(person_id: &str) -> ApiError {
    ApiError::not_found("account_not_found", "No local account has this person ID.")
        .with_detail("person_id", person_id)
}

impl Identity {
    /// Creates a local account as `actor`, recorded in the audit trail. Refuses a field
    /// that is not valid with 400, and a person ID that has an account already with 409.
    /// Only for local accounts; the caller checks that `actor` may.
    pub async fn create_account(
        &self,
        actor: &Actor,
        client_address: Option<IpAddr>,
        input: AccountInput,
    ) -> Result<Account, ApiError> {
        let (policy, passwords) = self.local().ok_or_else(not_local)?;
        if !valid_person_id(&input.person_id) {
            return Err(ApiError::bad_request(
                "person_id_invalid",
                "A person ID is a letter or digit, then letters, digits, and . _ @ -, at \
                 most 128 characters.",
            ));
        }
        let name = input.name.trim();
        if !plain_text(name, MAX_NAME_CHARS) {
            return Err(ApiError::bad_request(
                "account_name_invalid",
                "A name is 1 to 200 characters without control characters.",
            ));
        }
        let email = input.email.as_deref().map(str::trim);
        if email.is_some_and(|email| !(plain_text(email, MAX_EMAIL_CHARS) && email.contains('@'))) {
            return Err(ApiError::bad_request(
                "email_invalid",
                "An email address is at most 254 characters and holds an @.",
            ));
        }
        check_password(policy, &input.password)?;
        let password_hash = passwords.hash(input.password).await.map_err(|error| {
            tracing::error!(error, "could not hash a password");
            ApiError::internal()
        })?;
        let mut transaction = self.store().begin().await.map_err(ApiError::storage)?;
        let created = self
            .records()
            .create_account(
                &mut *transaction,
                &NewAccount {
                    person_id: input.person_id.clone(),
                    name: name.to_owned(),
                    email: email.map(str::to_owned),
                    password_hash,
                    administrator: input.administrator,
                },
                &actor.id,
            )
            .await
            .map_err(ApiError::storage)?;
        let Some(account) = created else {
            return Err(ApiError::conflict(
                "account_exists",
                "A local account with this person ID exists already.",
            )
            .with_detail("person_id", &input.person_id));
        };
        self.audit()
            .record(
                &mut *transaction,
                actor,
                client_address,
                Change {
                    action: "identity.create_account",
                    target: Some(&account.person_id),
                    detail: json!({
                        "name": account.name,
                        "email": account.email,
                        "administrator": account.administrator,
                    }),
                },
            )
            .await
            .map_err(ApiError::storage)?;
        transaction.commit().await.map_err(ApiError::storage)?;
        tracing::info!(person_id = %account.person_id, by = %actor.id, "created a local account");
        Ok(account)
    }
}

/// Every local account, for administrators.
pub(crate) async fn accounts(
    actor: Actor,
    State(identity): State<Identity>,
) -> Result<Json<Vec<Account>>, ApiError> {
    actor.require_administrator()?;
    let accounts = identity
        .records()
        .accounts()
        .await
        .map_err(ApiError::storage)?;
    Ok(Json(accounts))
}

/// Creates a local account, for administrators.
pub(crate) async fn create_account(
    actor: Actor,
    ClientAddress(client_address): ClientAddress,
    State(identity): State<Identity>,
    Payload(input): Payload<AccountInput>,
) -> Result<Response, ApiError> {
    actor.require_administrator()?;
    let account = identity
        .create_account(&actor, client_address, input)
        .await?;
    Ok((StatusCode::CREATED, Json(account)).into_response())
}

/// Changes a local account's password, for administrators, and ends its sessions.
pub(crate) async fn change_password(
    actor: Actor,
    ClientAddress(client_address): ClientAddress,
    State(identity): State<Identity>,
    Path(person_id): Path<String>,
    Payload(input): Payload<PasswordInput>,
) -> Result<Json<Account>, ApiError> {
    actor.require_administrator()?;
    let (policy, passwords) = identity.local().ok_or_else(not_local)?;
    check_password(policy, &input.password)?;
    let password_hash = passwords.hash(input.password).await.map_err(|error| {
        tracing::error!(error, "could not hash a password");
        ApiError::internal()
    })?;
    let mut transaction = identity.store().begin().await.map_err(ApiError::storage)?;
    let changed = identity
        .records()
        .change_password(&mut *transaction, &person_id, &password_hash, &actor.id)
        .await
        .map_err(ApiError::storage)?;
    let Some(account) = changed else {
        return Err(account_not_found(&person_id));
    };
    let revoked = identity
        .records()
        .revoke_sessions(&mut *transaction, &person_id)
        .await
        .map_err(ApiError::storage)?
        .unwrap_or(0);
    identity
        .audit()
        .record(
            &mut *transaction,
            &actor,
            client_address,
            Change {
                action: "identity.change_password",
                target: Some(&person_id),
                detail: json!({"revoked_sessions": revoked}),
            },
        )
        .await
        .map_err(ApiError::storage)?;
    transaction.commit().await.map_err(ApiError::storage)?;
    tracing::info!(%person_id, by = %actor.id, revoked, "changed a password");
    Ok(Json(account))
}

/// Disables or enables a local account, for administrators. Disabling ends its
/// sessions.
pub(crate) async fn enable_account(
    actor: Actor,
    ClientAddress(client_address): ClientAddress,
    State(identity): State<Identity>,
    Path(person_id): Path<String>,
    Payload(input): Payload<EnabledInput>,
) -> Result<Json<Account>, ApiError> {
    actor.require_administrator()?;
    identity.local().ok_or_else(not_local)?;
    let mut transaction = identity.store().begin().await.map_err(ApiError::storage)?;
    let changed = identity
        .records()
        .enable_account(&mut *transaction, &person_id, input.enabled, &actor.id)
        .await
        .map_err(ApiError::storage)?;
    let Some(account) = changed else {
        return Err(account_not_found(&person_id));
    };
    let revoked = if input.enabled {
        0
    } else {
        identity
            .records()
            .revoke_sessions(&mut *transaction, &person_id)
            .await
            .map_err(ApiError::storage)?
            .unwrap_or(0)
    };
    identity
        .audit()
        .record(
            &mut *transaction,
            &actor,
            client_address,
            Change {
                action: "identity.enable_account",
                target: Some(&person_id),
                detail: json!({"enabled": input.enabled, "revoked_sessions": revoked}),
            },
        )
        .await
        .map_err(ApiError::storage)?;
    transaction.commit().await.map_err(ApiError::storage)?;
    tracing::info!(%person_id, by = %actor.id, enabled = input.enabled, revoked, "changed whether an account may sign in");
    Ok(Json(account))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FormQuery {
    return_to: Option<String>,
}

/// `text` with the characters HTML gives meaning to escaped.
fn escaped(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            other => other.to_string(),
        })
        .collect()
}

/// The page that returns to `return_to` after signing in, checked like any return page.
fn checked_return_to(identity: &Identity, return_to: Option<String>) -> Result<String, ApiError> {
    let return_to = return_to.unwrap_or_else(|| DEFAULT_RETURN_TO.to_owned());
    let max_chars = identity.policy().max_return_to_chars;
    if valid_return_to(&return_to, max_chars) {
        Ok(return_to)
    } else {
        Err(return_to_refused(max_chars))
    }
}

/// Serves the sign-in form.
pub(crate) async fn sign_in_form(
    State(identity): State<Identity>,
    query: Result<Query<FormQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(query) = query.map_err(|rejection| {
        ApiError::bad_request(
            "invalid_query",
            format!("The query string is not valid: {}.", rejection.body_text()),
        )
    })?;
    let return_to = checked_return_to(&identity, query.return_to)?;
    let page = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width\"><title>Sign in</title></head>\n\
         <body>\n<form method=\"post\" action=\"/auth/sign-in\">\n\
         <input type=\"hidden\" name=\"return_to\" value=\"{}\">\n\
         <p><label>Person ID <input name=\"person_id\" autocomplete=\"username\" required></label></p>\n\
         <p><label>Password <input type=\"password\" name=\"password\" \
         autocomplete=\"current-password\" required></label></p>\n\
         <p><button type=\"submit\">Sign in</button></p>\n</form>\n</body>\n</html>\n",
        escaped(&return_to)
    );
    let mut response = ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], page).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; form-action 'self'; frame-ancestors 'none'"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    Ok(response)
}

/// What the sign-in form sends.
#[derive(Deserialize)]
pub(crate) struct PasswordSignIn {
    person_id: String,
    password: String,
    return_to: Option<String>,
}

pub(crate) fn sign_in_refused() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "sign_in_refused",
        "The person ID or the password is not right.",
    )
}

/// Checks the password and opens a session. A refusal answers 401 and says nothing of
/// whether the account exists or is disabled.
pub(crate) async fn sign_in_with_password(
    State(identity): State<Identity>,
    ClientAddress(client_address): ClientAddress,
    form: Result<Form<PasswordSignIn>, FormRejection>,
) -> Result<Response, ApiError> {
    let Form(form) = form.map_err(|rejection| {
        ApiError::bad_request(
            "invalid_form",
            format!("The form is not valid: {}.", rejection.body_text()),
        )
    })?;
    let return_to = checked_return_to(&identity, form.return_to)?;
    let (policy, passwords) = identity.local().ok_or_else(not_local)?;
    let person_id = form.person_id.trim().to_owned();
    // A password longer than any account may have is refused without hashing it.
    if form.password.chars().count() > policy.max_password_chars {
        return Err(sign_in_refused());
    }
    let credentials = if valid_person_id(&person_id) {
        identity
            .records()
            .account_credentials(&person_id)
            .await
            .map_err(ApiError::storage)?
    } else {
        None
    };
    let hash = credentials
        .as_ref()
        .map(|credentials| credentials.password_hash.clone());
    let matches = passwords.verify(form.password, hash).await;
    let Some(account) = credentials.filter(|account| matches && account.enabled) else {
        tracing::info!(%person_id, "refused a password sign-in");
        return Err(sign_in_refused());
    };
    let person = Person {
        person_id: person_id.clone(),
        subject: person_id,
        name: account.name,
        email: account.email,
    };
    let token = open_session(
        &identity,
        client_address,
        person,
        Vec::new(),
        account.administrator,
        String::new(),
        Vouched::Password {
            hash: &account.password_hash,
        },
    )
    .await
    .map_err(ApiError::storage)??;
    Ok(with_cookies(
        Redirect::to(&return_to),
        &[set_cookie(
            &identity,
            SESSION_COOKIE,
            &token,
            "/",
            identity.policy().session_seconds(),
        )],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_form_escapes_what_it_shows() {
        assert_eq!(
            escaped("/a?b=\"1\"&c=<x>'"),
            "/a?b=&quot;1&quot;&amp;c=&lt;x&gt;&#39;"
        );
    }

    #[tokio::test]
    async fn hashes_wait_their_turn() {
        let policy = LocalAccountPolicy {
            max_concurrent_hashes: 1,
            ..LocalAccountPolicy::for_tests()
        };
        let passwords = Arc::new(Passwords::new(&policy).unwrap());
        // Another hash holds the only turn.
        let held = Arc::clone(&passwords.turns).acquire_owned().await.unwrap();
        let checking = tokio::spawn({
            let passwords = Arc::clone(&passwords);
            async move { passwords.verify("anything".to_owned(), None).await }
        });
        let hashing = tokio::spawn({
            let passwords = Arc::clone(&passwords);
            async move { passwords.hash("a long password".to_owned()).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!checking.is_finished());
        assert!(!hashing.is_finished());
        drop(held);
        assert!(!checking.await.unwrap());
        assert!(hashing.await.unwrap().unwrap().starts_with("$argon2id$"));
        assert_eq!(passwords.turns.available_permits(), 1);
    }

    #[tokio::test]
    async fn passwords_are_hashed_and_checked() {
        let passwords = Passwords::new(&LocalAccountPolicy::for_tests()).unwrap();
        let hash = passwords.hash("correct horse".to_owned()).await.unwrap();
        assert!(hash.starts_with("$argon2id$"), "{hash}");
        assert!(!hash.contains("correct horse"));
        assert!(
            passwords
                .verify("correct horse".to_owned(), Some(hash.clone()))
                .await
        );
        assert!(
            !passwords
                .verify("correct mule".to_owned(), Some(hash))
                .await
        );
        assert!(!passwords.verify("anything".to_owned(), None).await);
        assert!(
            !passwords
                .verify("anything".to_owned(), Some("not a hash".to_owned()))
                .await
        );
    }
}
