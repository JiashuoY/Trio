//! Trio's sign-in.
//!
//! Nobody is served without signing in, in development too, and the application chooses
//! how people sign in with [`SignIn`]; Trio does not choose for it.
//!
//! With [`SignIn::OpenIdConnect`], people sign in through an OpenID Connect provider
//! with the authorization code flow and PKCE, and programs act as registered service
//! accounts with client-credentials bearer tokens, verified against the provider's keys.
//! A person is an [administrator](trio_core::Role::Administrator) when the provider puts
//! them in the configured administrators group, and a member otherwise; service accounts
//! are always members.
//!
//! With [`SignIn::LocalAccounts`], people sign in with a person ID and a password, kept
//! hashed with Argon2id in accounts that administrators create, disable, and give new
//! passwords through the identity API. An account is an administrator or a member as it
//! was created. There are no service accounts.
//!
//! Either way, Trio keeps a server-side session and gives the browser an `HttpOnly`
//! cookie whose digest is all it stores.
//!
//! [`Identity`] is a [`Component`]: it keeps its records through the [`IdentityStore`]
//! of the application's storage adapter, serves `/auth/*` and
//! `/api/v1/trio/identity/*`, and authenticates every request at
//! [`Stage::Authentication`], inserting the [`Actor`](trio_core::Actor) handlers read.
//! For a request signed in by a person's session it also inserts a
//! [`Delegator`](trio_core::Delegator), through which a program the person starts gets a
//! second session of theirs.

use std::sync::Arc;

use axum::{
    Router, middleware,
    routing::{delete, get, post, put},
};
use trio_audit::Audit;
use trio_core::{Catalog, Component, Schema, Stage, Store};

mod config;
mod delegation;
mod endpoints;
mod local;
mod oidc;
mod policy;
mod sessions;
pub mod store;
#[cfg(feature = "testing")]
pub mod testing;

pub use config::{LocalAccountConfig, SignInConfig};
pub use local::AccountInput;
pub use oidc::{
    ADMIN_GROUP_VARIABLE, CLIENT_ID_VARIABLE, CLIENT_SECRET_VARIABLE, ISSUER_VARIABLE, OidcConfig,
    PUBLIC_URL_VARIABLE, variable_name,
};
pub use policy::{LocalAccountPolicy, OidcPolicy, SessionPolicy, SignIn, SignInKind};
pub use sessions::valid_person_id;
pub use store::IdentityStore;

/// The longest person ID, in characters: a letter or digit, then letters, digits, and
/// `.`, `_`, `@`, or `-`.
pub const MAX_PERSON_ID_CHARS: usize = sessions::MAX_PERSON_ID_CHARS;

/// The identity component: sign-in, sessions, service accounts or local accounts, and
/// the layer that authenticates every request.
#[derive(Clone)]
pub struct Identity(Arc<Inner>);

struct Inner {
    store: Store,
    records: Arc<dyn IdentityStore>,
    audit: Audit,
    policy: SessionPolicy,
    config: SignInConfig,
    way: Way,
}

/// How people sign in, ready to use.
enum Way {
    OpenIdConnect(Box<Oidc>),
    LocalAccounts(LocalAccountPolicy, local::Passwords),
}

/// Signing in through an OpenID Connect provider.
pub(crate) struct Oidc {
    pub(crate) policy: OidcPolicy,
    pub(crate) provider: oidc::Provider,
}

impl Identity {
    /// Identity signing people in the way `sign_in` chose, configured by `config`,
    /// keeping its records in `records`, in the storage `store` opens transactions on,
    /// keeping sessions as `policy` says, and recording sign-ins and changes in
    /// `audit`. A configuration of another way, a policy that does not hold together,
    /// or one the audit trail's caps leave no room for, is refused.
    pub fn new(
        store: Store,
        records: Arc<dyn IdentityStore>,
        audit: Audit,
        policy: SessionPolicy,
        sign_in: SignIn,
        config: SignInConfig,
    ) -> Result<Identity, String> {
        policy.validate()?;
        sign_in.validate()?;
        if let Some(caps) = audit.policy() {
            sign_in.audit_room(caps)?;
        }
        let way = match (sign_in, &config) {
            (SignIn::OpenIdConnect(policy), SignInConfig::OpenIdConnect(oidc)) => {
                let provider = oidc::Provider::new(oidc.clone(), &policy)?;
                Way::OpenIdConnect(Box::new(Oidc { policy, provider }))
            }
            (SignIn::LocalAccounts(policy), SignInConfig::LocalAccounts(_)) => {
                let passwords = local::Passwords::new(&policy)?;
                Way::LocalAccounts(policy, passwords)
            }
            _ => {
                return Err(
                    "the sign-in configuration is not for the way the profile chose".to_owned(),
                );
            }
        };
        Ok(Self(Arc::new(Inner {
            store,
            records,
            audit,
            policy,
            config,
            way,
        })))
    }

    /// The policy sessions are kept by.
    pub fn policy(&self) -> &SessionPolicy {
        &self.0.policy
    }

    pub(crate) fn audit(&self) -> &Audit {
        &self.0.audit
    }

    /// How sign-in is configured.
    pub fn config(&self) -> &SignInConfig {
        &self.0.config
    }

    /// Signing in through the provider; `None` with local accounts.
    pub(crate) fn oidc(&self) -> Option<&Oidc> {
        match &self.0.way {
            Way::OpenIdConnect(oidc) => Some(oidc),
            Way::LocalAccounts(..) => None,
        }
    }

    /// The local accounts' policy and passwords; `None` with OpenID Connect.
    pub(crate) fn local(&self) -> Option<(&LocalAccountPolicy, &local::Passwords)> {
        match &self.0.way {
            Way::OpenIdConnect(_) => None,
            Way::LocalAccounts(policy, passwords) => Some((policy, passwords)),
        }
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
        let router = Router::new()
            .route("/auth/sign-out", post(sessions::sign_out))
            .route("/auth/signed-out", get(sessions::signed_out))
            .route(&format!("{API}/me"), get(endpoints::me))
            .route(&format!("{API}/people"), get(endpoints::people))
            .route(
                &format!("{API}/people/{{person_id}}/sessions"),
                delete(endpoints::revoke),
            );
        let router = match &self.0.way {
            Way::OpenIdConnect(_) => router
                .route("/auth/sign-in", get(sessions::sign_in))
                .route("/auth/callback", get(sessions::callback))
                .route(
                    &format!("{API}/service-accounts"),
                    get(endpoints::service_accounts),
                )
                .route(
                    &format!("{API}/service-accounts/{{client_id}}"),
                    put(endpoints::put_service_account).delete(endpoints::delete_service_account),
                ),
            Way::LocalAccounts(..) => router
                .route(
                    "/auth/sign-in",
                    get(local::sign_in_form).post(local::sign_in_with_password),
                )
                .route(
                    &format!("{API}/accounts"),
                    get(local::accounts).post(local::create_account),
                )
                .route(
                    &format!("{API}/accounts/{{person_id}}/password"),
                    put(local::change_password),
                )
                .route(
                    &format!("{API}/accounts/{{person_id}}/enabled"),
                    put(local::enable_account),
                ),
        };
        router.with_state(self.clone())
    }

    fn wrap(&self, stage: Stage, router: Router, _catalog: Catalog) -> Router {
        match stage {
            Stage::Authentication => router.layer(middleware::from_fn_with_state(
                sessions::Authentication::new(self.clone()),
                sessions::authenticate,
            )),
            _ => router,
        }
    }
}
