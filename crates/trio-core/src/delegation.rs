//! Delegated sessions: a second session of a signed-in person, for a program that
//! person starts, such as a development tool run on their behalf.
//!
//! The component that authenticates requests knows the person's session, while the code
//! that starts the program does not. So, when the authentication stage authenticates a
//! request by a person's session, it inserts a [`Delegator`] into the request's
//! extensions; a handler or engine that starts a program on that person's behalf reads
//! it and calls [`SessionDelegation::open`]. Trio's identity component does this; an
//! application with its own sign-in provides its own [`SessionDelegation`] and inserts
//! the [`Delegator`] the same way.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use axum::http::request::Parts;

use crate::error::ApiError;

/// What a [`SessionDelegation`] method gives.
pub type DelegationFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Opens and ends delegated sessions.
pub trait SessionDelegation: Send + Sync + 'static {
    /// Opens a second session for the person whose session signed `request` in, for a
    /// program they start, and returns its token. `Ok(None)` when the request carries no
    /// live session of a person. The token goes only to that program, never back to the
    /// browser.
    fn open<'a>(
        &'a self,
        request: &'a Parts,
    ) -> DelegationFuture<'a, Result<Option<String>, ApiError>>;

    /// Ends the session `token` opened, if it is still open. Failures are logged here,
    /// since the caller has no one to tell.
    fn end<'a>(&'a self, token: &'a str) -> DelegationFuture<'a, ()>;
}

/// The delegation of the session a request was authenticated by. The authentication
/// stage inserts it into a request it authenticated by a person's session, and only
/// then.
#[derive(Clone)]
pub struct Delegator(pub Arc<dyn SessionDelegation>);

impl fmt::Debug for Delegator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Delegator")
    }
}
