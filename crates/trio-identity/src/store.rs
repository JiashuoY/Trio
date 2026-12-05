//! Where sign-in keeps its records: the people who signed in, their sign-in attempts
//! and sessions, and the service accounts. Each storage adapter implements
//! [`IdentityStore`]; sign-in itself holds no storage language.
//!
//! Times are kept by the storage's own clock. Lengths of time are given in whole
//! seconds, as the [`SessionPolicy`](crate::SessionPolicy) makes them.

use std::time::Duration;

use serde::Serialize;
use trio_core::{Schema, StorageFuture, Transaction};

/// A sign-in that went to the provider and has not come back yet. The browser holds
/// the state; only its digest is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// The SHA-256 digest of the state the browser holds.
    pub state_digest: String,
    /// The PKCE code verifier.
    pub code_verifier: String,
    /// The nonce the ID token must carry.
    pub nonce: String,
    /// Where sign-in returns afterwards.
    pub return_to: String,
}

/// A person as the provider describes them at sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// The person ID Trio would give them.
    pub person_id: String,
    /// The provider's subject, which names them for good.
    pub subject: String,
    /// The name to show.
    pub name: String,
    /// Their email address, if the provider gives one.
    pub email: Option<String>,
}

/// A session to open. The browser holds the token; only its digest is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSession {
    /// The SHA-256 digest of the session token.
    pub token_digest: String,
    /// Whose session it is.
    pub person_id: String,
    /// The provider groups the person was in when they signed in, sorted.
    pub groups: Vec<String>,
    /// The provider's ID token, to end the provider's session at sign-out.
    pub id_token: String,
}

/// A session that was just ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndedSession {
    /// Whose session it was.
    pub person_id: String,
    /// Their name.
    pub name: String,
    /// Their groups at sign-in.
    pub groups: Vec<String>,
    /// The provider's ID token.
    pub id_token: String,
}

/// A live session, and who it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveSession {
    /// Whose session it is.
    pub person_id: String,
    /// Their name.
    pub name: String,
    /// Their email address, if known.
    pub email: Option<String>,
    /// Their groups at sign-in.
    pub groups: Vec<String>,
    /// When the session ends at the latest, in UTC with milliseconds.
    pub expires_at: String,
}

/// A person who signed in, for administrators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PersonSummary {
    /// Their person ID.
    pub person_id: String,
    /// Their name.
    pub name: String,
    /// Their email address, if known.
    pub email: Option<String>,
    /// When they first signed in, in UTC with milliseconds.
    pub first_signed_in_at: String,
    /// When they last signed in, in UTC with milliseconds.
    pub last_signed_in_at: String,
    /// Sessions that have neither expired nor gone idle.
    pub open_sessions: i64,
}

/// A service account as kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceAccount {
    /// The client ID at the provider.
    pub client_id: String,
    /// The name to show.
    pub name: String,
    /// Who registered it.
    pub created_by: String,
    /// When it was registered, in UTC with milliseconds.
    pub created_at: String,
    /// Who last changed it.
    pub changed_by: String,
    /// When it was last changed, in UTC with milliseconds.
    pub changed_at: String,
    /// When it was last used, to the policy's precision, in UTC with milliseconds.
    pub last_used_at: Option<String>,
}

/// Where sign-in keeps its records. Methods that take a transaction change records in
/// it, with the audit record of the change.
pub trait IdentityStore: Send + Sync + 'static {
    /// The schema the adapter keeps these records in, prepared at start with the
    /// others, if the adapter keeps schemas.
    fn schema(&self) -> Option<Schema>;

    /// Forgets the attempts started longer than `lifetime` ago and keeps `attempt`.
    fn start_attempt<'a>(
        &'a self,
        attempt: &'a Attempt,
        lifetime: Duration,
    ) -> StorageFuture<'a, ()>;

    /// Removes and returns the attempt with this state digest, if it started within
    /// `lifetime`; an attempt is used once.
    fn take_attempt<'a>(
        &'a self,
        state_digest: &'a str,
        lifetime: Duration,
    ) -> StorageFuture<'a, Option<Attempt>>;

    /// Records a person signing in: a new person with their person ID, or a known
    /// subject with their name and email brought up to date. Returns the person ID the
    /// subject has, or `None` when another subject already has `person.person_id`.
    fn record_sign_in<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person: &'a Person,
    ) -> StorageFuture<'a, Option<String>>;

    /// Forgets every session that has expired or gone idle for `idle_timeout`, then
    /// opens `session`, ending after `lifetime`.
    fn open_session<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        session: &'a NewSession,
        lifetime: Duration,
        idle_timeout: Duration,
    ) -> StorageFuture<'a, ()>;

    /// Ends the session with this token digest, if there is one.
    fn end_session<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        token_digest: &'a str,
    ) -> StorageFuture<'a, Option<EndedSession>>;

    /// The session with this token digest, if it has neither expired nor gone idle for
    /// `idle_timeout`. Its last use is written again once half the idle timeout has
    /// passed since the last write.
    fn live_session<'a>(
        &'a self,
        token_digest: &'a str,
        idle_timeout: Duration,
    ) -> StorageFuture<'a, Option<LiveSession>>;

    /// Ends every session of a person. Returns how many ended, or `None` for a person
    /// who never signed in.
    fn revoke_sessions<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person_id: &'a str,
    ) -> StorageFuture<'a, Option<u64>>;

    /// Everyone who signed in, by person ID, with their sessions that have neither
    /// expired nor gone idle for `idle_timeout`.
    fn people(&self, idle_timeout: Duration) -> StorageFuture<'_, Vec<PersonSummary>>;

    /// Every service account, by client ID.
    fn service_accounts(&self) -> StorageFuture<'_, Vec<ServiceAccount>>;

    /// Registers a service account, or renames it, as changed by `by`.
    fn put_service_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        client_id: &'a str,
        name: &'a str,
        by: &'a str,
    ) -> StorageFuture<'a, ServiceAccount>;

    /// Removes a service account. Returns its name, or `None` when there is none.
    fn delete_service_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        client_id: &'a str,
    ) -> StorageFuture<'a, Option<String>>;

    /// The name of the service account with this client ID, if it is registered. Its
    /// last use is written again once `precision` has passed since the last write.
    fn use_service_account<'a>(
        &'a self,
        client_id: &'a str,
        precision: Duration,
    ) -> StorageFuture<'a, Option<String>>;
}
