//! The core of Trio, the open-source business collaboration tool written in Rust.
//!
//! A business writes its own rules, for accounting, finance, and anything else, as
//! modules. This crate runs them together in one service.
//!
//! It also holds the parts Trio's core and hardening options are built from: the acting
//! identity, the error envelope, storage, and the components that wrap every request.
//!
//! An application built on Trio is a set of [modules](module::Module). Each module
//! describes its boundary and brings the HTTP routes of its features. [`App`] checks
//! that the modules fit together, mounts each one under its own API prefix, and
//! serves the module catalog and a liveness check beside them, and readiness when the
//! application chooses it.
//!
//! [Components](Component) wrap the modules: sign-in, the core every application has,
//! and the hardening options an application turns on, such as the audit trail, request
//! limits, switches, and lockdown. [`App::start`] prepares the storage of every component
//! and module through a [`Store`], the storage adapter the application chose, and wraps
//! the application in the components' layers. Handlers learn who is acting through the
//! [`Actor`] extractor and answer errors with [`ApiError`]. The adapters Trio offers also
//! keep, through [`OwnerStore`], which profile their storage belongs to and the policy
//! digest of each start.

pub mod actor;
pub mod app;
pub mod component;
pub mod error;
pub mod localize;
pub mod module;
pub mod owner;
pub mod readiness;
pub mod reason;
pub mod storage;
#[cfg(feature = "testing")]
pub mod testing;

pub use actor::{
    Actor, ActorKind, ClientAddress, Role, SESSION_COOKIE, SIGN_IN_PATH, TrustedProxies,
    TrustedProxy, X_FORWARDED_FOR, carries_credential, client_address, cookie, tries_password,
};
pub use app::{
    AUTH_PREFIX, App, AppError, CATALOG_PATH, Catalog, LIVENESS_PATH, READINESS_PATH,
    RESERVED_PREFIXES, StartError, TRIO_API_PREFIX, is_public,
};
pub use component::{Component, Stage, StartFuture};
pub use error::{ApiError, KeyReference, Payload};
pub use localize::Localizer;
pub use module::{MAX_MODULE_ID_CHARS, Module, Status};
pub use owner::{OwnerStore, Ownership, claim_problem, owner_refusal};
pub use readiness::{ReadinessPolicy, ReadyCheck, ReadyFuture};
pub use reason::Reason;
pub use storage::{
    Adapter, Schema, StorageError, StorageFuture, Store, Transaction, downcast, utc_text,
    valid_schema_name, valid_table_name,
};
