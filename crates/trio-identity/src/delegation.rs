//! Delegated sessions: the [`SessionDelegation`] of Trio's identity.
//!
//! The authentication layer inserts a [`Delegator`](trio_core::Delegator) holding a
//! [`Delegation`] into each request it authenticated by a person's session cookie. A
//! delegated session belongs to the same person, with the groups and administrator flag
//! of the session it came from, and is kept like any other session: it ends after the
//! session policy's lifetime, when it goes idle, when it is ended, or when an
//! administrator revokes the person's sessions.

use axum::http::{header, request::Parts};
use serde_json::json;
use trio_audit::Change;
use trio_core::{
    ApiError, DelegationFuture, SESSION_COOKIE, SessionDelegation, StorageError, client_address,
    cookie,
};

use crate::{
    Identity,
    oidc::{digest, random_token},
    sessions::person,
    store::NewSession,
};

/// Opens and ends delegated sessions with Trio's identity.
pub(crate) struct Delegation(pub(crate) Identity);

impl Delegation {
    async fn open_delegated(&self, request: &Parts) -> Result<Option<String>, StorageError> {
        let identity = &self.0;
        // A bearer token takes precedence over the cookie, as in the authentication
        // layer, so such a request was not signed in by a person's session.
        if request.headers.contains_key(header::AUTHORIZATION) {
            return Ok(None);
        }
        let Some(token) = cookie(&request.headers, SESSION_COOKIE) else {
            return Ok(None);
        };
        let policy = identity.policy();
        let Some(session) = identity
            .records()
            .live_session(&digest(&token), policy.idle_timeout)
            .await?
        else {
            return Ok(None);
        };
        let delegated = random_token().map_err(|failure| StorageError::failed(failure.detail()))?;
        let mut transaction = identity.store().begin().await?;
        identity
            .records()
            .open_session(
                &mut *transaction,
                &NewSession {
                    token_digest: digest(&delegated),
                    person_id: session.person_id.clone(),
                    groups: session.groups.clone(),
                    administrator: session.administrator,
                    id_token: String::new(),
                },
                policy.session_lifetime,
                policy.idle_timeout,
            )
            .await?;
        let person_id = session.person_id.clone();
        let actor = person(
            session.person_id,
            session.name,
            session.groups,
            session.administrator,
        );
        identity
            .audit()
            .record(
                &mut *transaction,
                &actor,
                client_address(&request.extensions),
                Change {
                    action: "identity.session_delegated",
                    target: Some(&person_id),
                    detail: json!({}),
                },
            )
            .await?;
        transaction.commit().await?;
        tracing::info!(%person_id, "delegated a session");
        Ok(Some(delegated))
    }

    async fn end_delegated(&self, token: &str) -> Result<(), StorageError> {
        let identity = &self.0;
        let mut transaction = identity.store().begin().await?;
        let ended = identity
            .records()
            .end_session(&mut *transaction, &digest(token))
            .await?;
        transaction.commit().await?;
        if let Some(ended) = ended {
            tracing::info!(person_id = %ended.person_id, "ended a delegated session");
        }
        Ok(())
    }
}

impl SessionDelegation for Delegation {
    fn open<'a>(
        &'a self,
        request: &'a Parts,
    ) -> DelegationFuture<'a, Result<Option<String>, ApiError>> {
        Box::pin(async move {
            self.open_delegated(request)
                .await
                .map_err(ApiError::storage)
        })
    }

    fn end<'a>(&'a self, token: &'a str) -> DelegationFuture<'a, ()> {
        Box::pin(async move {
            if let Err(error) = self.end_delegated(token).await {
                tracing::error!(%error, "could not end a delegated session");
            }
        })
    }
}
