//! Components: the parts around the modules, such as identity, the audit trail, and the
//! guard.
//!
//! A component may bring a schema for its records, with SQL for PostgreSQL or tables for
//! the embedded adapter, serve routes under `/auth` or `/api/v1/trio`, and wrap the
//! whole application in layers at fixed stages. Trio applies the stages in one order
//! whatever order the components are added in, so every request meets the layers the
//! same way.

use std::{future::Future, pin::Pin};

use axum::Router;

use crate::{app::Catalog, storage::Schema, storage::Store};

/// Where a component's layer sits around the application. The variants are listed from
/// the outermost layer inward.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// The request timeout and limits by client address, before anything else runs.
    Limits,
    /// Who the request acts as.
    Authentication,
    /// Limits for the actor just identified.
    Admission,
    /// Module switches and lockdown.
    Switches,
    /// Recording refused changes, closest to the handlers.
    Refusals,
}

impl Stage {
    /// Every stage, from the outermost inward.
    pub const ALL: [Stage; 5] = [
        Stage::Limits,
        Stage::Authentication,
        Stage::Admission,
        Stage::Switches,
        Stage::Refusals,
    ];
}

/// A future a component returns from [`Component::start`].
pub type StartFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// A part around the modules, such as sign-in or a hardening option.
pub trait Component: Send + Sync + 'static {
    /// The component's name, such as `identity`; unique in an application.
    fn name(&self) -> &'static str;

    /// The schema the component keeps its records in, if any, with SQL for PostgreSQL or
    /// tables for the embedded adapter. [`App::start`](crate::App::start) prepares it
    /// before the modules' schemas, and [`Store::reset`] never resets it.
    fn schema(&self) -> Option<Schema> {
        None
    }

    /// The path prefixes the component serves. Each equals or lies under `/auth` or
    /// `/api/v1/trio`.
    fn paths(&self) -> &'static [&'static str] {
        &[]
    }

    /// The stages at which [`Component::wrap`] adds a layer.
    fn stages(&self) -> &'static [Stage] {
        &[]
    }

    /// Loads state and spawns background tasks, after every schema has been applied.
    fn start<'a>(&'a self, store: &'a Store) -> StartFuture<'a> {
        let _ = store;
        Box::pin(async { Ok(()) })
    }

    /// The component's routes, at absolute paths.
    fn routes(&self, catalog: Catalog) -> Router {
        let _ = catalog;
        Router::new()
    }

    /// The router with this component's layer for `stage` around it.
    fn wrap(&self, stage: Stage, router: Router, catalog: Catalog) -> Router {
        let _ = (stage, catalog);
        router
    }
}
