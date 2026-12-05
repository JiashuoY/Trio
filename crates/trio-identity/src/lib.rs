//! Sign-in for Trio's hardened core.
//!
//! Nobody is served without signing in, in development too. People sign in through an
//! OpenID Connect provider with the authorization code flow and PKCE; Trio keeps a
//! server-side session for them and gives the browser an `HttpOnly` cookie whose digest
//! is all it stores. Programs act as registered service accounts with client-credentials
//! bearer tokens, verified against the provider's keys. A person is an
//! [administrator](trio_core::Role::Administrator) when the provider puts them in the
//! configured administrators group, and a member otherwise; service accounts are always
//! members.
//!
//! [`Identity`] is a [`Component`]: it keeps its records through the [`IdentityStore`]
//! of the application's storage adapter, serves `/auth/*` and
//! `/api/v1/trio/identity/*`, and authenticates every request at
//! [`Stage::Authentication`], inserting the [`Actor`](trio_core::Actor) handlers read.

use std::sync::Arc;

use axum::{
    Router, middleware,
    routing::{delete, get, post, put},
};
use trio_audit::Audit;
use trio_core::{Catalog, Component, Schema, Stage, Store};

mod endpoints;
mod oidc;
mod policy;
mod sessions;
pub mod store;
#[cfg(feature = "testing")]
pub mod testing;

pub use oidc::{
    ADMIN_GROUP_VARIABLE, CLIENT_ID_VARIABLE, CLIENT_SECRET_VARIABLE, ISSUER_VARIABLE, OidcConfig,
    PUBLIC_URL_VARIABLE, variable_name,
};
pub use policy::SessionPolicy;
pub use store::IdentityStore;

/// The longest person ID, in characters: a letter or digit, then letters, digits, and
/// `.`, `_`, `@`, or `-`.
pub const MAX_PERSON_ID_CHARS: usize = sessions::MAX_PERSON_ID_CHARS;

/// The identity component: sign-in, sessions, service accounts, and the layer that
/// authenticates every request.
#[derive(Clone)]
pub struct Identity(Arc<Inner>);

struct Inner {
    store: Store,
    records: Arc<dyn IdentityStore>,
    audit: Audit,
    policy: SessionPolicy,
    provider: oidc::Provider,
}

impl Identity {
    /// Identity signing people in through the provider `config` names, keeping its
    /// records in `records`, in the storage `store` opens transactions on, keeping
    /// sessions as `policy` says, and recording sign-ins and changes in `audit`. There
    /// is no identity without a provider; a policy that does not hold together, or that
    /// the audit trail's caps leave no room for, is refused.
    pub fn new(
        store: Store,
        records: Arc<dyn IdentityStore>,
        config: OidcConfig,
        audit: Audit,
        policy: SessionPolicy,
    ) -> Result<Identity, String> {
        policy.validate()?;
        SessionPolicy::audit_room(audit.policy())?;
        let provider = oidc::Provider::new(config, &policy)?;
        Ok(Self(Arc::new(Inner {
            store,
            records,
            audit,
            policy,
            provider,
        })))
    }

    /// The policy sessions are kept by.
    pub fn policy(&self) -> &SessionPolicy {
        &self.0.policy
    }

    pub(crate) fn audit(&self) -> &Audit {
        &self.0.audit
    }

    /// How Trio reaches the provider.
    pub fn config(&self) -> &OidcConfig {
        &self.0.provider.config
    }

    pub(crate) fn provider(&self) -> &oidc::Provider {
        &self.0.provider
    }

    pub(crate) fn store(&self) -> &Store {
        &self.0.store
    }

    pub(crate) fn records(&self) -> &dyn IdentityStore {
        &*self.0.records
    }
}

impl Component for Identity {
    fn name(&self) -> &'static str {
        "identity"
    }

    fn schema(&self) -> Option<Schema> {
        self.0.records.schema()
    }

    fn paths(&self) -> &'static [&'static str] {
        &["/auth", "/api/v1/trio/identity"]
    }

    fn stages(&self) -> &'static [Stage] {
        &[Stage::Authentication]
    }

    fn routes(&self, _catalog: Catalog) -> Router {
        const API: &str = "/api/v1/trio/identity";
        Router::new()
            .route("/auth/sign-in", get(sessions::sign_in))
            .route("/auth/callback", get(sessions::callback))
            .route("/auth/sign-out", post(sessions::sign_out))
            .route("/auth/signed-out", get(sessions::signed_out))
            .route(&format!("{API}/me"), get(endpoints::me))
            .route(&format!("{API}/people"), get(endpoints::people))
            .route(
                &format!("{API}/people/{{person_id}}/sessions"),
                delete(endpoints::revoke),
            )
            .route(
                &format!("{API}/service-accounts"),
                get(endpoints::service_accounts),
            )
            .route(
                &format!("{API}/service-accounts/{{client_id}}"),
                put(endpoints::put_service_account).delete(endpoints::delete_service_account),
            )
            .with_state(self.clone())
    }

    fn wrap(&self, stage: Stage, router: Router, _catalog: Catalog) -> Router {
        match stage {
            Stage::Authentication => router.layer(middleware::from_fn_with_state(
                self.clone(),
                sessions::authenticate,
            )),
            _ => router,
        }
    }
}
