//! The application: modules plugged into one HTTP service, with components, sign-in and
//! the hardening options, around them.

use std::{convert::Infallible, fmt, net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use tower::{Service, ServiceExt};
use trio_i18n::{Owner, PackSet, PackSource};

use crate::{
    actor::{ClientAddress, TrustedProxies},
    component::{Component, Stage},
    error::ApiError,
    module::{Module, Status, check_modules, dependency_order, nested},
    readiness::{
        Readiness, ReadinessPolicy, ReadyCheck, ReadyFuture, STORAGE_CHECK, valid_check_name,
    },
    reason::Reason,
    storage::{Schema, StorageError, Store, valid_table_name},
};

/// The path of the liveness check.
pub const LIVENESS_PATH: &str = "/health/live";
/// The path of the readiness check, served when the application chooses it with
/// [`App::serve_readiness`].
pub const READINESS_PATH: &str = "/health/ready";
/// The path of the module catalog.
pub const CATALOG_PATH: &str = "/api/v1/modules";
/// The prefix of the API of Trio's own components.
pub const TRIO_API_PREFIX: &str = "/api/v1/trio";
/// The prefix of sign-in and sign-out.
pub const AUTH_PREFIX: &str = "/auth";
/// The prefixes Trio serves itself. A module prefix may not equal, lie under, or
/// contain any of them.
pub const RESERVED_PREFIXES: &[&str] = &["/health", CATALOG_PATH, TRIO_API_PREFIX, AUTH_PREFIX];

/// Whether a path is served to anybody, signed in or not: exactly the liveness and
/// readiness checks, and everything under `/auth/`. Every other path needs an actor.
pub fn is_public(path: &str) -> bool {
    path == LIVENESS_PATH || path == READINESS_PATH || path.starts_with("/auth/")
}

/// Whether a path equals or lies under one of the [`RESERVED_PREFIXES`] Trio serves
/// itself. An application's fallback never answers such a path.
fn is_reserved(path: &str) -> bool {
    RESERVED_PREFIXES
        .iter()
        .any(|reserved| nested(path, reserved))
}

/// The modules of an application, as the catalog lists them.
#[derive(Clone, Copy, Debug)]
pub struct Catalog(&'static [Module]);

impl Catalog {
    /// A catalog of these modules.
    pub fn new(modules: &'static [Module]) -> Self {
        Self(modules)
    }

    /// Every module, active and planned, in order.
    pub fn modules(self) -> &'static [Module] {
        self.0
    }

    /// The module with this ID.
    pub fn get(self, id: &str) -> Option<&'static Module> {
        self.0.iter().find(|module| module.id == id)
    }

    /// The active module whose API prefix `path` equals or lies under.
    pub fn module_for_path(self, path: &str) -> Option<&'static Module> {
        self.0.iter().find(|module| {
            module.status == Status::Active
                && module.api_prefix.is_some_and(|prefix| nested(path, prefix))
        })
    }
}

/// Modules being assembled into one application.
///
/// ```
/// use axum::{Router, routing::get};
/// use trio_core::{App, Module, Status};
///
/// const GREETINGS: Module = Module {
///     id: "greetings",
///     name: "Greetings",
///     summary: "Says hello.",
///     status: Status::Active,
///     requirements: &[],
///     requires: &[],
///     api_prefix: Some("/api/v1/greetings"),
/// };
///
/// let router = App::new()
///     .module(GREETINGS, Router::new().route("/", get(|| async { "hello" })))
///     .build()
///     .expect("the modules fit together");
/// # let _ = router;
/// ```
#[derive(Default)]
pub struct App {
    modules: Vec<(Module, Option<Router>)>,
    postgres_sql: Vec<(&'static str, &'static str)>,
    embedded_tables: Vec<(&'static str, &'static [&'static str])>,
    messages: Vec<PackSet>,
    components: Vec<Box<dyn Component>>,
    trusted_proxies: TrustedProxies,
    fallback: Option<Router>,
    readiness_checks: Vec<(&'static str, ReadyCheck)>,
    readiness: Option<ReadinessPolicy>,
}

impl App {
    /// An application with no modules yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Plugs in an active module with the routes of its features, relative to its API
    /// prefix: a route `/orders` of a module with prefix `/api/v1/sales` is served at
    /// `/api/v1/sales/orders`, and `/` at the prefix itself.
    pub fn module(mut self, module: Module, routes: Router) -> Self {
        self.modules.push((module, Some(routes)));
        self
    }

    /// Lists a planned module in the catalog. It reserves its ID and prefix and
    /// serves nothing.
    pub fn planned(mut self, module: Module) -> Self {
        self.modules.push((module, None));
        self
    }

    /// Gives an active module its SQL, for the PostgreSQL adapter, run at start in the
    /// schema [`Module::schema`] names, after the schemas of the modules it requires. The
    /// SQL must not create the schema itself. A module that supports both adapters gives
    /// both its SQL and its [tables](App::embedded_tables).
    pub fn postgres_sql(mut self, module_id: &'static str, sql: &'static str) -> Self {
        self.postgres_sql.push((module_id, sql));
        self
    }

    /// Declares an active module's tables, for the embedded adapter, named
    /// `<Module::schema>.<table>`, such as `greetings.messages` for the table
    /// `messages`: each name passes [`valid_table_name`]. A module reaches no table it
    /// did not declare. A module that supports both adapters gives both its tables and
    /// its [SQL](App::postgres_sql).
    pub fn embedded_tables(
        mut self,
        module_id: &'static str,
        tables: &'static [&'static str],
    ) -> Self {
        self.embedded_tables.push((module_id, tables));
        self
    }

    /// Declares an active module's message packs, one per language, as
    /// [`trio_i18n`] reads them. Its keys start with its
    /// [namespace](trio_i18n::namespace) and a `.`, such as `weather_notes.` for the
    /// module `weather-notes`. A service built from a profile merges them with the
    /// profile's core packs and the packs of the other modules present, and refuses a
    /// key outside the module's namespace, a key two owners ship, and a module without
    /// a language the others ship. [`App::build`], which serves no texts, leaves them
    /// unused.
    pub fn messages(mut self, module_id: &'static str, packs: &'static [PackSource]) -> Self {
        self.messages.push(PackSet {
            owner: Owner::Module(module_id),
            packs,
        });
        self
    }

    /// The message packs the modules declared with [`App::messages`], in order.
    pub fn message_sets(&self) -> Vec<PackSet> {
        self.messages.clone()
    }

    /// Names the reverse proxies whose `X-Forwarded-For` header [`App::start`] believes
    /// when it resolves each request's [`ClientAddress`]. Without them the client
    /// address is the TCP peer.
    pub fn trusted_proxies(mut self, proxies: TrustedProxies) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Adds a component, such as sign-in or a hardening option.
    pub fn component(mut self, component: impl Component) -> Self {
        self.components.push(Box::new(component));
        self
    }

    /// Answers every request no route claims with `service`, such as a server of
    /// static files, except paths under the prefixes Trio serves itself
    /// ([`RESERVED_PREFIXES`]), which keep Trio's JSON 404. The fallback sits inside the
    /// components' layers like every route, so it is served only to whom they let
    /// through. Without one, every unclaimed path answers Trio's JSON 404.
    pub fn fallback_service<S>(mut self, service: S) -> Self
    where
        S: Service<Request, Error = Infallible> + Clone + Send + Sync + 'static,
        S::Response: IntoResponse,
        S::Future: Send + 'static,
    {
        self.fallback = Some(Router::new().fallback_service(service));
        self
    }

    /// Adds a check readiness runs, named `name` in a not-ready answer: lowercase
    /// letters, digits and '-', unique, and not `storage`, Trio's own storage check.
    /// Each readiness request calls `check` once, beside every other check, and counts it
    /// failed when it errs or runs past the policy's timeout. Its message is logged and
    /// never shown.
    pub fn readiness_check(
        mut self,
        name: &'static str,
        check: impl Fn() -> ReadyFuture + Send + Sync + 'static,
    ) -> Self {
        self.readiness_checks.push((name, Arc::new(check)));
        self
    }

    /// Serves readiness at [`READINESS_PATH`] to anybody, signed in or not, keeping to
    /// `policy`: Trio's storage check and every [check](App::readiness_check) the
    /// application added run at once; all passing answers 200 `{"status": "ready"}`, any
    /// failing 503 `{"status": "not_ready"}`, with `"failed"` naming the failed checks,
    /// storage first and the rest in the order they were added, when the policy shows
    /// them. Each failure is logged at warn with its message. Without it nothing is
    /// served there. Only [`App::start`], which has a store, serves it.
    pub fn serve_readiness(mut self, policy: ReadinessPolicy) -> Self {
        self.readiness = Some(policy);
        self
    }

    /// The modules plugged in so far, in order.
    pub fn modules(&self) -> impl Iterator<Item = &Module> {
        self.modules.iter().map(|(module, _)| module)
    }

    /// Whether any component has been added.
    pub fn has_components(&self) -> bool {
        !self.components.is_empty()
    }

    /// Checks that the modules fit together and builds the HTTP service: every
    /// module's routes under its prefix, the module catalog, and the liveness check.
    /// This serves the modules alone; an application with storage or components starts
    /// with [`App::start`].
    pub fn build(self) -> Result<Router, AppError> {
        let mut problems = self.problems();
        if !self.postgres_sql.is_empty()
            || !self.embedded_tables.is_empty()
            || !self.components.is_empty()
        {
            problems
                .push("the application has storage or components; start it with App::start".into());
        }
        if self.readiness.is_some() {
            problems
                .push("readiness reads the storage; start the application with App::start".into());
        }
        if !problems.is_empty() {
            return Err(AppError { problems });
        }
        let (router, _, _) = self.assemble(None);
        Ok(router)
    }

    /// Checks what [`App::start`] can check on `store` without reading or writing it:
    /// that the modules, their storage, and the components fit together, a missing or
    /// cyclic requirement among the modules included, that a component authenticates
    /// requests, and, with [`Adapter::check`](crate::Adapter::check), that `store`'s
    /// adapter can keep every schema, such as a module that brings no SQL on PostgreSQL
    /// or no tables on the embedded adapter. A caller can refuse an application this way
    /// before it writes anything of its own. What only the storage can tell, a schema
    /// whose declaration changed since the storage recorded it, and whether a component
    /// starts, `App::start` finds later.
    pub fn check(&self, store: &Store) -> Result<(), StartError> {
        let mut problems = self.problems();
        if !self
            .components
            .iter()
            .any(|component| component.stages().contains(&Stage::Authentication))
        {
            problems.push(
                "the application needs a component that authenticates requests; Trio serves \
                 nobody who has not signed in"
                    .into(),
            );
        }
        if !problems.is_empty() {
            return Err(StartError::App(AppError { problems }));
        }
        let (mut schemas, modules) = self.declared();
        schemas.extend(modules);
        store.check(&schemas).map_err(StartError::Storage)
    }

    /// Checks the application, prepares every schema in `store`, starts the components,
    /// and builds the HTTP service with each component's layers around it.
    ///
    /// It checks everything first, with [`App::check`], and prepares nothing while any
    /// problem is left. The schemas [`App::schemas`] lists are then prepared in one call
    /// of the adapter, and the store remembers the modules' for [`Store::reset`]. The components start once
    /// every schema is prepared, so a module that reads its records before the first
    /// request does so in a component's [`Component::start`]. An application without
    /// modules starts too, with an empty catalog. Layers sit, from the outermost inward,
    /// at [`Stage::Limits`], [`Stage::Authentication`], [`Stage::Admission`],
    /// [`Stage::Switches`], and [`Stage::Refusals`].
    pub async fn start(self, store: &Store) -> Result<Router, StartError> {
        self.check(store)?;
        let (components, modules) = self.declared();
        store
            .prepare(&components, &modules)
            .await
            .map_err(StartError::Storage)?;
        for component in &self.components {
            component
                .start(store)
                .await
                .map_err(|message| StartError::Component {
                    component: component.name(),
                    message,
                })?;
        }

        let proxies = self.trusted_proxies.clone();
        let (mut router, catalog, components) = self.assemble(Some(store));
        for stage in [
            Stage::Refusals,
            Stage::Switches,
            Stage::Admission,
            Stage::Authentication,
            Stage::Limits,
        ] {
            for component in &components {
                router = component.wrap(stage, router, catalog);
            }
        }
        // Every request carries the store, so modules reach their schemas through the
        // `Store` extractor, and its client address, resolved once before any layer
        // reads it.
        Ok(router
            .layer(axum::Extension(store.clone()))
            .layer(axum::middleware::from_fn(
                move |mut request: Request, next: Next| {
                    if let Some(ConnectInfo(peer)) = request
                        .extensions()
                        .get::<ConnectInfo<SocketAddr>>()
                        .copied()
                    {
                        let client = proxies.resolve(peer.ip(), request.headers());
                        request.extensions_mut().insert(ClientAddress(Some(client)));
                    }
                    next.run(request)
                },
            )))
    }

    /// The schemas [`App::start`] prepares, in order: the components' in the order they
    /// were added, then one for each module with SQL or tables, named
    /// [`Module::schema`], in dependency order, each after the schemas of the modules it
    /// requires and otherwise in catalog order. Unlike start, it does not require a
    /// component that authenticates requests; any other problem is an error.
    pub fn schemas(&self) -> Result<Vec<Schema>, AppError> {
        let problems = self.problems();
        if !problems.is_empty() {
            return Err(AppError { problems });
        }
        let (mut schemas, modules) = self.declared();
        schemas.extend(modules);
        Ok(schemas)
    }

    /// The components' schemas, and the modules', as [`App::schemas`] lists them.
    fn declared(&self) -> (Vec<Schema>, Vec<Schema>) {
        let components = self
            .components
            .iter()
            .filter_map(|component| component.schema())
            .collect();
        let descriptors: Vec<Module> = self.modules().copied().collect();
        let mut modules = Vec::new();
        for index in dependency_order(&descriptors) {
            let module = &descriptors[index];
            let sql = self.sql_of(module.id);
            let tables = self.tables_of(module.id);
            if sql.is_some() || tables.is_some() {
                modules.push(Schema {
                    name: module.schema(),
                    sql,
                    tables: tables.unwrap_or_default(),
                });
            }
        }
        (components, modules)
    }

    /// The SQL given for the module with this ID, if any.
    fn sql_of(&self, module_id: &str) -> Option<&'static str> {
        self.postgres_sql
            .iter()
            .find(|(id, _)| *id == module_id)
            .map(|(_, sql)| *sql)
    }

    /// The tables given for the module with this ID, if any.
    fn tables_of(&self, module_id: &str) -> Option<&'static [&'static str]> {
        self.embedded_tables
            .iter()
            .find(|(id, _)| *id == module_id)
            .map(|(_, tables)| *tables)
    }

    /// Every reason the modules, their storage, and the components do not fit together.
    fn problems(&self) -> Vec<String> {
        let descriptors: Vec<Module> = self.modules().copied().collect();
        let mut problems = check_modules(&descriptors);
        for (module, routes) in &self.modules {
            let reserved = module.api_prefix.is_some_and(|prefix| {
                RESERVED_PREFIXES
                    .iter()
                    .any(|reserved| nested(prefix, reserved) || nested(reserved, prefix))
            });
            if reserved {
                problems.push(format!("module {} claims a path Trio serves", module.id));
            }
            match (module.status, routes.is_some()) {
                (Status::Planned, true) => {
                    problems.push(format!("planned module {} brings routes", module.id))
                }
                (Status::Active, false) => {
                    problems.push(format!("active module {} brings no routes", module.id))
                }
                _ => {}
            }
            if let Some(prefix) = module.api_prefix
                && (!prefix.starts_with('/') || prefix.ends_with('/'))
            {
                problems.push(format!(
                    "module {} has API prefix {prefix:?}; it must start with / and not end with one",
                    module.id
                ));
            }
        }
        problems.extend(self.storage_problems(&descriptors));
        problems.extend(self.message_problems(&descriptors));
        problems.extend(self.readiness_problems());
        let mut paths: Vec<(&'static str, &'static str)> = Vec::new();
        for (index, component) in self.components.iter().enumerate() {
            let name = component.name();
            if self.components[..index]
                .iter()
                .any(|other| other.name() == name)
            {
                problems.push(format!("component name {name} is used twice"));
            }
            for path in component.paths() {
                if !nested(path, AUTH_PREFIX) && !nested(path, TRIO_API_PREFIX) {
                    problems.push(format!(
                        "component {name} serves {path}, outside {AUTH_PREFIX} and {TRIO_API_PREFIX}"
                    ));
                }
                for (other, theirs) in &paths {
                    if nested(path, theirs) || nested(theirs, path) {
                        problems.push(format!(
                            "components {other} and {name} serve overlapping paths {theirs} and {path}"
                        ));
                    }
                }
                paths.push((name, path));
            }
        }
        problems
    }

    /// Every reason the modules' storage declarations, and the components' schemas, do
    /// not fit together.
    fn storage_problems(&self, descriptors: &[Module]) -> Vec<String> {
        let mut problems = Vec::new();
        let sql_ids: Vec<&str> = self.postgres_sql.iter().map(|(id, _)| *id).collect();
        let table_ids: Vec<&str> = self.embedded_tables.iter().map(|(id, _)| *id).collect();
        for (given, ids) in [("SQL is", &sql_ids), ("tables are", &table_ids)] {
            for (index, module_id) in ids.iter().enumerate() {
                match descriptors.iter().find(|module| module.id == *module_id) {
                    None => problems.push(format!("{given} given for unknown module {module_id}")),
                    Some(module) if module.status == Status::Planned => problems.push(format!(
                        "{given} given for planned module {module_id}, which serves nothing"
                    )),
                    Some(_) => {}
                }
                if ids[..index].contains(module_id) {
                    problems.push(format!("{given} given twice for module {module_id}"));
                }
            }
        }
        for (module_id, tables) in &self.embedded_tables {
            if tables.is_empty() {
                problems.push(format!("module {module_id} declares no tables"));
            }
            for (index, table) in tables.iter().enumerate() {
                let earlier = tables[..index]
                    .iter()
                    .filter(|other| *other == table)
                    .count();
                if earlier == 1 {
                    problems.push(format!("module {module_id} declares table {table} twice"));
                }
                if earlier == 0 && !valid_table_name(table) {
                    problems.push(format!(
                        "module {module_id} declares table name {table:?}, which is not a \
                         lowercase letter followed by up to 62 lowercase letters, digits, or \
                         underscores"
                    ));
                }
            }
        }
        // A schema name belongs to one component or module.
        let module_schemas: Vec<(&str, String)> = descriptors
            .iter()
            .filter(|module| sql_ids.contains(&module.id) || table_ids.contains(&module.id))
            .map(|module| (module.id, module.schema()))
            .collect();
        let mut component_schemas: Vec<(&str, String)> = Vec::new();
        for component in &self.components {
            let Some(schema) = component.schema() else {
                continue;
            };
            let name = component.name();
            for (other, theirs) in &component_schemas {
                if *theirs == schema.name {
                    problems.push(format!(
                        "schema {theirs} is given by components {other} and {name}"
                    ));
                }
            }
            for (module_id, theirs) in &module_schemas {
                if *theirs == schema.name {
                    problems.push(format!(
                        "schema {theirs} is given by component {name} and module {module_id}"
                    ));
                }
            }
            component_schemas.push((name, schema.name));
        }
        problems
    }

    /// Every reason the modules' message packs are declared for no active module, or
    /// twice.
    fn message_problems(&self, descriptors: &[Module]) -> Vec<String> {
        let mut problems = Vec::new();
        let mut declared = Vec::new();
        for set in &self.messages {
            let Owner::Module(module_id) = set.owner else {
                continue;
            };
            match descriptors.iter().find(|module| module.id == module_id) {
                None => problems.push(format!("messages for unknown module {module_id}")),
                Some(module) if module.status == Status::Planned => {
                    problems.push(format!("messages for planned module {module_id}"))
                }
                Some(_) => {}
            }
            if declared.contains(&module_id) {
                problems.push(format!("messages declared twice for module {module_id}"));
            }
            declared.push(module_id);
        }
        problems
    }

    /// Every reason the readiness checks and policy do not hold together.
    fn readiness_problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (index, (name, _)) in self.readiness_checks.iter().enumerate() {
            if *name == STORAGE_CHECK {
                problems
                    .push("readiness check storage is Trio's own; choose another name".to_owned());
            } else if !valid_check_name(name) {
                problems.push(format!(
                    "readiness check {name:?} must be lowercase letters, digits, and '-'"
                ));
            }
            if self.readiness_checks[..index]
                .iter()
                .any(|(other, _)| other == name)
            {
                problems.push(format!("readiness check {name} is added twice"));
            }
        }
        match &self.readiness {
            None if !self.readiness_checks.is_empty() => {
                problems.push("readiness checks are added but readiness is not served".to_owned())
            }
            Some(policy) => problems.extend(policy.validate().err()),
            None => {}
        }
        problems
    }

    /// The routes of Trio, the components, and the modules, without any layers; with
    /// readiness when the application serves it and `store` is given.
    fn assemble(self, store: Option<&Store>) -> (Router, Catalog, Vec<Box<dyn Component>>) {
        let descriptors: Vec<Module> = self.modules().copied().collect();
        let catalog = Catalog(Box::leak(descriptors.into_boxed_slice()));
        let mut router = Router::new()
            .route(
                LIVENESS_PATH,
                get(|| async { Json(json!({"status": "live"})) }),
            )
            .route(CATALOG_PATH, get(list_modules))
            .route(&format!("{CATALOG_PATH}/{{id}}"), get(get_module))
            .with_state(catalog);
        if let (Some(policy), Some(store)) = (self.readiness, store) {
            let readiness = Readiness {
                store: store.clone(),
                checks: self.readiness_checks.into(),
                policy,
            };
            router = router.route(READINESS_PATH, get(move || readiness.clone().answer()));
        }
        for component in &self.components {
            router = router.merge(component.routes(catalog));
        }
        for (module, routes) in self.modules {
            if let (Some(prefix), Some(routes)) = (module.api_prefix, routes) {
                router = router.nest(prefix, routes);
            }
        }
        let fallback = self.fallback;
        let router = router.fallback(move |request: Request| {
            let fallback = fallback.clone();
            async move {
                match fallback {
                    Some(fallback) if !is_reserved(request.uri().path()) => {
                        match fallback.oneshot(request).await {
                            Ok(response) => response,
                            Err(never) => match never {},
                        }
                    }
                    _ => ApiError::refused(Reason::NothingServed).into_response(),
                }
            }
        });
        (router, catalog, self.components)
    }
}

/// Why a set of modules does not fit together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppError {
    /// Every problem found, one sentence each.
    pub problems: Vec<String>,
}

impl fmt::Display for AppError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the modules do not fit together: {}",
            self.problems.join("; ")
        )
    }
}

impl std::error::Error for AppError {}

/// Why an application could not start.
#[derive(Debug)]
pub enum StartError {
    /// The modules, their storage, or the components do not fit together.
    App(AppError),
    /// A schema could not be applied.
    Storage(StorageError),
    /// A component could not start.
    Component {
        /// The component's name.
        component: &'static str,
        /// What went wrong.
        message: String,
    },
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::App(error) => error.fmt(formatter),
            Self::Storage(error) => error.fmt(formatter),
            Self::Component { component, message } => {
                write!(
                    formatter,
                    "component {component} could not start: {message}"
                )
            }
        }
    }
}

impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::App(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::Component { .. } => None,
        }
    }
}

async fn list_modules(State(catalog): State<Catalog>) -> Json<&'static [Module]> {
    Json(catalog.modules())
}

async fn get_module(State(catalog): State<Catalog>, Path(id): Path<String>) -> Response {
    match catalog.get(&id) {
        Some(module) => Json(module).into_response(),
        None => ApiError::refused(Reason::ModuleNotFound)
            .with("module_id", id)
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    const SALES: Module = Module {
        id: "sales",
        name: "Sales",
        summary: "Takes orders.",
        status: Status::Active,
        requirements: &["ORDERS-1"],
        requires: &[],
        api_prefix: Some("/api/v1/sales"),
    };
    const BILLING: Module = Module {
        id: "billing",
        name: "Billing",
        summary: "Bills customers.",
        status: Status::Planned,
        requirements: &[],
        requires: &[],
        api_prefix: Some("/api/v1/billing"),
    };
    // Made-up modules that require one another: notes require owners, and things
    // require notes and owners.
    const OWNERS: Module = Module {
        id: "owners",
        name: "Owners",
        summary: "Keeps owners.",
        status: Status::Active,
        requirements: &[],
        requires: &[],
        api_prefix: Some("/api/v1/owners"),
    };
    const NOTES: Module = Module {
        id: "notes",
        name: "Notes",
        summary: "Keeps notes on owners.",
        requires: &["owners"],
        api_prefix: Some("/api/v1/notes"),
        ..OWNERS
    };
    const THINGS: Module = Module {
        id: "things",
        name: "Things",
        summary: "Keeps owners' things.",
        requires: &["notes", "owners"],
        api_prefix: Some("/api/v1/things"),
        ..OWNERS
    };

    /// Routes that answer at a module's prefix.
    fn hello_routes() -> Router {
        Router::new().route("/", get(|| async { "hello" }))
    }

    fn sales_routes() -> Router {
        Router::new()
            .route("/", get(|| async { "sales" }))
            .route("/orders", get(|| async { Json(json!(["first"])) }))
    }

    async fn get_path(router: &Router, path: &str) -> (StatusCode, Value) {
        let response = router
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }

    #[tokio::test]
    async fn mounts_modules_and_serves_the_catalog_and_liveness() {
        let router = App::new()
            .module(SALES, sales_routes())
            .planned(BILLING)
            .build()
            .unwrap();

        assert_eq!(
            get_path(&router, "/api/v1/sales/orders").await.1,
            json!(["first"])
        );
        assert_eq!(get_path(&router, "/api/v1/sales").await.1, json!("sales"));
        assert_eq!(
            get_path(&router, "/api/v1/billing").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get_path(&router, LIVENESS_PATH).await.1,
            json!({"status": "live"})
        );

        let (status, catalog) = get_path(&router, CATALOG_PATH).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(catalog[0]["id"], "sales");
        assert_eq!(catalog[0]["status"], "active");
        assert_eq!(catalog[1]["status"], "planned");

        assert_eq!(
            get_path(&router, "/api/v1/modules/billing").await.1["name"],
            "Billing"
        );
        assert_eq!(
            get_path(&router, "/api/v1/modules/nothing").await.0,
            StatusCode::NOT_FOUND
        );
        // The reference's envelope example, byte for byte.
        let response = router
            .clone()
            .oneshot(
                Request::get("/api/v1/modules/x")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            r#"{"error":{"code":"module_not_found","key":"trio.module_not_found","message":"No module has the ID x.","parameters":{"module_id":"x"}}}"#
        );
    }

    #[test]
    fn refuses_modules_that_do_not_fit() {
        let clash = Module {
            id: "sales-reports",
            api_prefix: Some("/api/v1/sales/reports"),
            ..SALES
        };
        let catalog_thief = Module {
            id: "thief",
            api_prefix: Some("/api/v1/modules"),
            ..SALES
        };
        let sloppy = Module {
            id: "sloppy",
            api_prefix: Some("api/v1/sloppy/"),
            ..SALES
        };
        let error = App::new()
            .module(SALES, sales_routes())
            .module(clash, Router::new())
            .module(catalog_thief, Router::new())
            .module(sloppy, Router::new())
            .module(BILLING, Router::new())
            .planned(Module {
                id: "idle",
                api_prefix: Some("/api/v1/idle"),
                ..SALES
            })
            .build()
            .unwrap_err();
        let text = error.to_string();
        for expected in [
            "overlapping API prefixes",
            "thief claims a path Trio serves",
            "must start with /",
            "planned module billing brings routes",
            "active module idle brings no routes",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in {text}");
        }
    }

    #[test]
    fn modules_may_not_claim_or_contain_trio_paths() {
        for (id, prefix) in [
            ("auth-thief", "/auth"),
            ("auth-child", "/auth/extra"),
            ("api-thief", "/api/v1/trio/things"),
            ("wide", "/api/v1"),
            ("health-child", "/health/deep"),
        ] {
            let module = Module {
                id,
                api_prefix: Some(prefix),
                ..SALES
            };
            let error = App::new()
                .module(module, Router::new())
                .build()
                .unwrap_err();
            assert!(
                error
                    .problems
                    .iter()
                    .any(|p| *p == format!("module {id} claims a path Trio serves")),
                "{prefix}: {error}"
            );
        }
        let fine = Module {
            id: "healthcare",
            api_prefix: Some("/api/v1/healthcare"),
            ..SALES
        };
        let _ = App::new().module(fine, sales_routes()).build().unwrap();
    }

    #[test]
    fn storage_and_components_need_start_and_must_fit() {
        for app in [
            App::new()
                .module(SALES, sales_routes())
                .postgres_sql("sales", "SELECT 1;"),
            App::new()
                .module(SALES, sales_routes())
                .embedded_tables("sales", &["things"]),
            App::new()
                .module(SALES, sales_routes())
                .component(Probe::new("one", &[], &[])),
        ] {
            let error = app.build().unwrap_err();
            assert_eq!(
                error.problems,
                ["the application has storage or components; start it with App::start"]
            );
        }

        let error = App::new()
            .module(SALES, sales_routes())
            .planned(BILLING)
            .component(Probe::new("one", &["/api/v1/trio/one"], &[]))
            .component(Probe::new("one", &["/api/v1/trio/one/deeper"], &[]))
            .component(Probe::new("stray", &["/api/v1/stray"], &[]))
            .build()
            .unwrap_err();
        for expected in [
            "component name one is used twice",
            "serve overlapping paths /api/v1/trio/one and /api/v1/trio/one/deeper",
            "component stray serves /api/v1/stray, outside /auth and /api/v1/trio",
        ] {
            assert!(
                error.problems.iter().any(|p| p.contains(expected)),
                "missing {expected:?} in {error}"
            );
        }
    }

    /// A component that keeps its records in the schema of this name.
    struct Holder {
        name: &'static str,
        schema: &'static str,
    }

    impl Component for Holder {
        fn name(&self) -> &'static str {
            self.name
        }
        fn schema(&self) -> Option<Schema> {
            Some(Schema {
                name: self.schema.to_owned(),
                sql: Some("SELECT 1;"),
                tables: &[],
            })
        }
    }

    #[test]
    fn storage_declarations_must_fit() {
        let error = App::new()
            .module(SALES, sales_routes())
            .planned(BILLING)
            .module(OWNERS, hello_routes())
            .module(NOTES, hello_routes())
            .postgres_sql("sales", "SELECT 1;")
            .postgres_sql("sales", "SELECT 2;")
            .postgres_sql("billing", "SELECT 1;")
            .postgres_sql("nobody", "SELECT 1;")
            .embedded_tables("sales", &["things"])
            .embedded_tables("sales", &["things"])
            .embedded_tables("billing", &["a"])
            .embedded_tables("nobody", &["things"])
            .embedded_tables("owners", &[])
            .embedded_tables("notes", &["notes", "a", "notes", "notes", "Notes", "a-b"])
            .component(Holder {
                name: "keeper-one",
                schema: "kept",
            })
            .component(Holder {
                name: "keeper-two",
                schema: "kept",
            })
            .component(Holder {
                name: "thief",
                schema: "owners",
            })
            .build()
            .unwrap_err();
        let not_a_name = "which is not a lowercase letter followed by up to 62 lowercase \
                          letters, digits, or underscores";
        assert_eq!(
            error.problems,
            [
                "SQL is given twice for module sales".to_owned(),
                "SQL is given for planned module billing, which serves nothing".to_owned(),
                "SQL is given for unknown module nobody".to_owned(),
                "tables are given twice for module sales".to_owned(),
                "tables are given for planned module billing, which serves nothing".to_owned(),
                "tables are given for unknown module nobody".to_owned(),
                "module owners declares no tables".to_owned(),
                "module notes declares table notes twice".to_owned(),
                format!("module notes declares table name \"Notes\", {not_a_name}"),
                format!("module notes declares table name \"a-b\", {not_a_name}"),
                "schema kept is given by components keeper-one and keeper-two".to_owned(),
                "schema owners is given by component thief and module owners".to_owned(),
                "the application has storage or components; start it with App::start".to_owned(),
            ]
        );

        // A module may give both, and a component's schema may share no module's name.
        assert!(
            App::new()
                .module(SALES, sales_routes())
                .postgres_sql("sales", "SELECT 1;")
                .embedded_tables("sales", &["a", "b"])
                .component(Holder {
                    name: "keeper",
                    schema: "kept",
                })
                .schemas()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn the_fallback_answers_unclaimed_paths_outside_trios_prefixes() {
        let fallback = || async { "application" };
        let router = App::new()
            .module(SALES, sales_routes())
            .fallback_service(get(fallback).post(fallback))
            .build()
            .unwrap();
        for path in [
            "/",
            "/index.html",
            "/orders/42",
            "/healthy",
            "/api/v1/sales/nothing",
        ] {
            let (status, body) = get_path(&router, path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(body, json!("application"), "{path}");
        }
        // Routes keep their own answers.
        assert_eq!(get_path(&router, "/api/v1/sales").await.1, json!("sales"));
        assert_eq!(
            get_path(&router, LIVENESS_PATH).await.1,
            json!({"status": "live"})
        );
        // Paths under Trio's own prefixes keep Trio's JSON 404.
        for path in [
            "/health",
            "/health/x",
            "/auth",
            "/auth/x",
            "/api/v1/trio",
            "/api/v1/trio/x",
            "/api/v1/modules/sales/x",
        ] {
            let (status, body) = get_path(&router, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(body["error"]["code"], "not_found", "{path}");
        }

        // Without a fallback, every unclaimed path answers the JSON 404.
        let router = App::new().module(SALES, sales_routes()).build().unwrap();
        let (status, body) = get_path(&router, "/index.html").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "not_found");
    }

    #[test]
    fn build_refuses_missing_and_cyclic_requirements() {
        let error = App::new()
            .module(NOTES, hello_routes())
            .build()
            .unwrap_err();
        assert_eq!(
            error.problems,
            ["module notes requires module owners, which the application does not have"]
        );
        let error = App::new()
            .module(NOTES, hello_routes())
            .module(
                Module {
                    requires: &["notes"],
                    ..OWNERS
                },
                hello_routes(),
            )
            .build()
            .unwrap_err();
        assert_eq!(
            error.problems,
            ["modules require each other in a cycle: notes -> owners -> notes"]
        );
        assert!(
            App::new()
                .module(NOTES, hello_routes())
                .module(OWNERS, hello_routes())
                .build()
                .is_ok()
        );
    }

    #[test]
    fn build_refuses_messages_for_modules_that_are_not_active_or_declared_twice() {
        // Made-up packs; the checks here look only at the owner.
        static PACKS: &[PackSource] = &[];
        let error = App::new()
            .module(SALES, sales_routes())
            .planned(BILLING)
            .messages("sales", PACKS)
            .messages("billing", PACKS)
            .messages("nobody", PACKS)
            .messages("sales", PACKS)
            .build()
            .unwrap_err();
        assert_eq!(
            error.problems,
            [
                "messages for planned module billing",
                "messages for unknown module nobody",
                "messages declared twice for module sales",
            ]
        );
        let app = App::new()
            .module(SALES, sales_routes())
            .messages("sales", PACKS);
        assert_eq!(app.message_sets().len(), 1);
        assert_eq!(app.message_sets()[0].owner, Owner::Module("sales"));
        assert!(app.build().is_ok());
    }

    #[test]
    fn an_app_tells_whether_it_has_components() {
        assert!(!App::new().module(SALES, sales_routes()).has_components());
        assert!(
            App::new()
                .component(Probe::new("one", &[], &[]))
                .has_components()
        );
    }

    #[test]
    fn the_catalog_finds_modules_by_id_and_path() {
        static MODULES: [Module; 2] = [SALES, BILLING];
        let catalog = Catalog::new(&MODULES);
        assert_eq!(catalog.get("billing").unwrap().name, "Billing");
        assert!(catalog.get("nobody").is_none());
        assert_eq!(
            catalog.module_for_path("/api/v1/sales").unwrap().id,
            "sales"
        );
        assert_eq!(
            catalog
                .module_for_path("/api/v1/sales/orders/7")
                .unwrap()
                .id,
            "sales"
        );
        assert!(catalog.module_for_path("/api/v1/salesman").is_none());
        // Planned modules serve nothing, so no path belongs to them.
        assert!(catalog.module_for_path("/api/v1/billing").is_none());
        assert!(is_public(LIVENESS_PATH));
        assert!(is_public("/auth/sign-in"));
        assert!(!is_public("/auth"));
        assert!(!is_public("/health"));
        assert!(!is_public("/api/v1/modules"));
    }

    /// A component that adds its name to the `x-stages` response header at each of its
    /// stages, and serves its paths with a plain answer.
    struct Probe {
        name: &'static str,
        paths: &'static [&'static str],
        stages: &'static [Stage],
    }

    impl Probe {
        fn new(
            name: &'static str,
            paths: &'static [&'static str],
            stages: &'static [Stage],
        ) -> Self {
            Self {
                name,
                paths,
                stages,
            }
        }
    }

    impl Component for Probe {
        fn name(&self) -> &'static str {
            self.name
        }
        fn paths(&self) -> &'static [&'static str] {
            self.paths
        }
        fn stages(&self) -> &'static [Stage] {
            self.stages
        }
        fn routes(&self, _catalog: Catalog) -> Router {
            let mut router = Router::new();
            for path in self.paths {
                router = router.route(path, get(|| async { "probe" }));
            }
            router
        }
        fn wrap(&self, stage: Stage, router: Router, catalog: Catalog) -> Router {
            if !self.stages.contains(&stage) {
                return router;
            }
            let label = format!("{}:{stage:?}", self.name);
            router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let label = label.clone();
                    async move {
                        // Every layer sees the full path, and the catalog.
                        let path = request.uri().path().to_owned();
                        let module = catalog.module_for_path(&path).map_or("-", |m| m.id);
                        let mut response = next.run(request).await;
                        let below = response
                            .headers()
                            .get("x-stages")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned);
                        let value = match below {
                            Some(below) => format!("{label}@{module}>{below}"),
                            None => format!("{label}@{module}"),
                        };
                        response
                            .headers_mut()
                            .insert("x-stages", value.parse().unwrap());
                        response
                    }
                },
            ))
        }
    }

    #[cfg(feature = "testing")]
    mod started {
        use super::*;
        use crate::testing::{Call, TestAdapter, TestAuthentication};

        /// A component that brings a schema of its own.
        struct Keeper;

        impl Component for Keeper {
            fn name(&self) -> &'static str {
                "keeper"
            }
            fn schema(&self) -> Option<crate::Schema> {
                Some(crate::Schema {
                    name: "trio_keeper".into(),
                    sql: Some("SELECT 1;"),
                    tables: &[],
                })
            }
        }

        #[tokio::test]
        async fn start_needs_an_authenticating_component() {
            let (store, adapter) = TestAdapter::store();
            let app = App::new()
                .module(SALES, sales_routes())
                .postgres_sql("sales", "SELECT 1;");
            // The check refuses it without touching the storage, as start does.
            let checked = app.check(&store).unwrap_err();
            let error = app.start(&store).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("needs a component that authenticates"),
                "{error}"
            );
            assert_eq!(checked.to_string(), error.to_string());
            assert!(adapter.applied().is_empty(), "{:?}", adapter.applied());
            // With one, the check passes.
            App::new()
                .module(SALES, sales_routes())
                .component(TestAuthentication)
                .check(&store)
                .unwrap();
        }

        #[tokio::test]
        async fn the_check_asks_the_adapter_about_every_schema() {
            struct Misnamed;
            impl Component for Misnamed {
                fn name(&self) -> &'static str {
                    "misnamed"
                }
                fn schema(&self) -> Option<crate::Schema> {
                    Some(crate::Schema {
                        name: "Not A Schema".into(),
                        sql: Some("SELECT 1;"),
                        tables: &[],
                    })
                }
            }
            let (store, adapter) = TestAdapter::store();
            let app = || {
                App::new()
                    .module(SALES, sales_routes())
                    .postgres_sql("sales", "SELECT 1;")
                    .component(TestAuthentication)
                    .component(Misnamed)
            };
            // The modules fit together, but the adapter refuses a schema's name, so the
            // check fails before start writes anything.
            match app().check(&store) {
                Err(StartError::Storage(StorageError::InvalidName(name))) => {
                    assert_eq!(name, "Not A Schema");
                }
                other => panic!("expected the adapter to refuse the name, got {other:?}"),
            }
            assert!(matches!(
                app().start(&store).await,
                Err(StartError::Storage(StorageError::InvalidName(_)))
            ));
            assert!(adapter.applied().is_empty(), "{:?}", adapter.applied());
        }

        #[tokio::test]
        async fn layers_follow_the_stage_order_whatever_the_component_order() {
            let (store, _) = TestAdapter::store();
            let router = App::new()
                .module(SALES, sales_routes())
                .component(Probe::new(
                    "inner",
                    &[],
                    &[Stage::Refusals, Stage::Admission],
                ))
                .component(TestAuthentication)
                .component(Probe::new(
                    "outer",
                    &["/api/v1/trio/outer"],
                    &[Stage::Limits, Stage::Switches],
                ))
                .start(&store)
                .await
                .unwrap();
            let reply = Call::get("/api/v1/sales/orders")
                .header("authorization", "Test member:ben")
                .send(&router)
                .await;
            assert_eq!(reply.status, StatusCode::OK);
            assert_eq!(
                reply.headers["x-stages"],
                "outer:Limits@sales>inner:Admission@sales>outer:Switches@sales>inner:Refusals@sales"
            );
            let reply = Call::get("/api/v1/trio/outer")
                .header("authorization", "Test member:ben")
                .send(&router)
                .await;
            assert_eq!(reply.body, serde_json::json!("probe"));
        }

        #[tokio::test]
        async fn the_fallback_is_behind_authentication() {
            let (store, adapter) = TestAdapter::store();
            let router = App::new()
                .module(SALES, sales_routes())
                .postgres_sql("sales", "CREATE TABLE orders (id integer);")
                .component(TestAuthentication)
                .start(&store)
                .await
                .unwrap();
            let anonymous = Call::get("/nothing/here").send(&router).await;
            assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
            assert_eq!(anonymous.code(), "unauthenticated");
            assert_eq!(anonymous.body["error"]["message"], "Sign in first.");
            let signed_in = Call::get("/nothing/here")
                .header("authorization", "Test member:ben")
                .send(&router)
                .await;
            assert_eq!(signed_in.status, StatusCode::NOT_FOUND);
            assert_eq!(signed_in.code(), "not_found");
            assert_eq!(
                Call::get(LIVENESS_PATH).send(&router).await.status,
                StatusCode::OK
            );
            assert_eq!(
                Call::get(CATALOG_PATH).send(&router).await.status,
                StatusCode::UNAUTHORIZED
            );
            let forged = Call::get(CATALOG_PATH)
                .header("authorization", "Bearer forged")
                .send(&router)
                .await;
            assert_eq!(forged.code(), "access_token_invalid");
            // The module's schema was prepared.
            assert_eq!(adapter.applied(), ["sales"]);
        }

        #[tokio::test]
        async fn schemas_are_prepared_components_first_then_modules_in_dependency_order() {
            let (store, adapter) = TestAdapter::store();
            // The catalog lists them as they were added, each before what it requires.
            let router = App::new()
                .module(THINGS, hello_routes())
                .module(NOTES, hello_routes())
                .module(OWNERS, hello_routes())
                .postgres_sql("things", "SELECT 1;")
                .postgres_sql("notes", "SELECT 1;")
                .postgres_sql("owners", "SELECT 1;")
                .component(TestAuthentication)
                .component(Keeper)
                .start(&store)
                .await
                .unwrap();
            assert_eq!(
                adapter.applied(),
                ["trio_keeper", "owners", "notes", "things"]
            );
            let catalog = Call::get(CATALOG_PATH)
                .header("authorization", "Test member:ben")
                .send(&router)
                .await;
            let ids: Vec<&str> = catalog
                .body
                .as_array()
                .unwrap()
                .iter()
                .map(|module| module["id"].as_str().unwrap())
                .collect();
            assert_eq!(ids, ["things", "notes", "owners"]);
            assert_eq!(catalog.body[0]["requires"], json!(["notes", "owners"]));
        }

        #[tokio::test]
        async fn schemas_lists_what_start_applies() {
            let app = || {
                App::new()
                    .module(THINGS, hello_routes())
                    .module(NOTES, hello_routes())
                    .module(OWNERS, hello_routes())
                    .postgres_sql("things", "SELECT 1;")
                    .embedded_tables("notes", &["notes"])
                    .postgres_sql("owners", "SELECT 2;")
                    .embedded_tables("owners", &["owners", "names"])
                    .component(TestAuthentication)
                    .component(Keeper)
            };
            let schemas = app().schemas().unwrap();
            assert_eq!(
                schemas,
                [
                    Keeper.schema().unwrap(),
                    Schema {
                        name: "owners".into(),
                        sql: Some("SELECT 2;"),
                        tables: &["owners", "names"],
                    },
                    Schema {
                        name: "notes".into(),
                        sql: None,
                        tables: &["notes"],
                    },
                    Schema {
                        name: "things".into(),
                        sql: Some("SELECT 1;"),
                        tables: &[],
                    },
                ]
            );
            let (store, adapter) = TestAdapter::store();
            let _ = app().start(&store).await.unwrap();
            let names: Vec<String> = schemas.into_iter().map(|schema| schema.name).collect();
            assert_eq!(adapter.applied(), names);
            // The store remembers the modules' schemas alone.
            assert_eq!(store.resettable(), ["owners", "notes", "things"]);

            // Unlike start, it needs no authenticating component, but refuses what does not
            // fit.
            let schemas = App::new()
                .module(OWNERS, hello_routes())
                .postgres_sql("owners", "SELECT 1;")
                .schemas()
                .unwrap();
            assert_eq!(schemas.len(), 1);
            let error = App::new()
                .module(NOTES, hello_routes())
                .postgres_sql("notes", "SELECT 1;")
                .schemas()
                .unwrap_err();
            assert_eq!(
                error.problems,
                ["module notes requires module owners, which the application does not have"]
            );
        }

        #[tokio::test]
        async fn a_missing_required_module_stops_the_start_before_anything_is_applied() {
            let (store, adapter) = TestAdapter::store();
            let error = App::new()
                .module(NOTES, hello_routes())
                .postgres_sql("notes", "SELECT 1;")
                .component(TestAuthentication)
                .component(Keeper)
                .start(&store)
                .await
                .unwrap_err();
            match error {
                StartError::App(error) => assert_eq!(
                    error.problems,
                    ["module notes requires module owners, which the application does not have"]
                ),
                other => panic!("expected the modules to be refused, got {other}"),
            }
            assert!(adapter.applied().is_empty(), "{:?}", adapter.applied());
        }

        #[tokio::test]
        async fn a_cycle_of_requirements_stops_the_start_before_anything_is_applied() {
            let (store, adapter) = TestAdapter::store();
            let error = App::new()
                .module(NOTES, hello_routes())
                .module(
                    Module {
                        requires: &["notes"],
                        ..OWNERS
                    },
                    hello_routes(),
                )
                .postgres_sql("notes", "SELECT 1;")
                .postgres_sql("owners", "SELECT 1;")
                .component(TestAuthentication)
                .component(Keeper)
                .start(&store)
                .await
                .unwrap_err();
            match error {
                StartError::App(error) => assert_eq!(
                    error.problems,
                    ["modules require each other in a cycle: notes -> owners -> notes"]
                ),
                other => panic!("expected the modules to be refused, got {other}"),
            }
            assert!(adapter.applied().is_empty(), "{:?}", adapter.applied());
        }

        #[tokio::test]
        async fn an_application_without_modules_starts() {
            let (store, adapter) = TestAdapter::store();
            let router = App::new()
                .component(TestAuthentication)
                .start(&store)
                .await
                .unwrap();
            assert!(adapter.applied().is_empty(), "{:?}", adapter.applied());
            let live = Call::get(LIVENESS_PATH).send(&router).await;
            assert_eq!(live.status, StatusCode::OK);
            assert_eq!(live.body, json!({"status": "live"}));
            let catalog = Call::get(CATALOG_PATH)
                .header("authorization", "Test member:ben")
                .send(&router)
                .await;
            assert_eq!(catalog.status, StatusCode::OK);
            assert_eq!(catalog.body, json!([]));
        }

        #[tokio::test]
        async fn a_component_that_cannot_start_stops_the_application() {
            struct Broken;
            impl Component for Broken {
                fn name(&self) -> &'static str {
                    "broken"
                }
                fn start<'a>(&'a self, _store: &'a Store) -> crate::component::StartFuture<'a> {
                    Box::pin(async { Err("no luck".to_owned()) })
                }
            }
            let (store, _) = TestAdapter::store();
            let error = App::new()
                .component(TestAuthentication)
                .component(Broken)
                .start(&store)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "component broken could not start: no luck"
            );
        }

        /// The made-up readiness policy of these tests.
        fn readiness(show_failed_checks: bool) -> ReadinessPolicy {
            ReadinessPolicy {
                check_timeout: std::time::Duration::from_millis(750),
                show_failed_checks,
            }
        }

        /// A check that passes.
        fn passes() -> ReadyFuture {
            Box::pin(async { Ok(()) })
        }

        /// A check that fails with a message no answer may show.
        fn fails() -> ReadyFuture {
            Box::pin(async { Err("the queue is gone".to_owned()) })
        }

        /// A check that panics before it makes its future.
        fn panics() -> ReadyFuture {
            panic!("the cache client is not set up")
        }

        /// A check that never ends.
        fn hangs() -> ReadyFuture {
            Box::pin(std::future::pending())
        }

        async fn started(app: App) -> (Router, TestAdapter) {
            let (store, adapter) = TestAdapter::store();
            let router = app
                .component(TestAuthentication)
                .start(&store)
                .await
                .expect("the application starts");
            (router, adapter)
        }

        #[tokio::test]
        async fn readiness_answers_anybody_ready_when_every_check_passes() {
            let (router, _) = started(
                App::new()
                    .readiness_check("queue", passes)
                    .readiness_check("mail-relay", passes)
                    .serve_readiness(readiness(true)),
            )
            .await;
            assert!(is_public(READINESS_PATH));
            let reply = Call::get(READINESS_PATH).send(&router).await;
            assert_eq!(reply.status, StatusCode::OK);
            assert_eq!(reply.body, json!({"status": "ready"}));
        }

        #[tokio::test]
        async fn readiness_names_the_checks_that_fail_or_run_past_the_timeout() {
            tokio::time::pause();
            let (router, _) = started(
                App::new()
                    .readiness_check("queue", fails)
                    .readiness_check("cache", passes)
                    .readiness_check("mail-relay", hangs)
                    .serve_readiness(readiness(true)),
            )
            .await;
            let reply = Call::get(READINESS_PATH).send(&router).await;
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                reply.body,
                json!({"status": "not_ready", "failed": ["queue", "mail-relay"]})
            );
        }

        #[tokio::test]
        async fn a_check_that_panics_has_failed() {
            let (router, _) = started(
                App::new()
                    .readiness_check("cache", panics)
                    .readiness_check("queue", passes)
                    .serve_readiness(readiness(true)),
            )
            .await;
            let reply = Call::get(READINESS_PATH).send(&router).await;
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                reply.body,
                json!({"status": "not_ready", "failed": ["cache"]})
            );
        }

        #[tokio::test]
        async fn readiness_checks_the_storage_first() {
            let (router, adapter) = started(
                App::new()
                    .readiness_check("queue", fails)
                    .serve_readiness(readiness(true)),
            )
            .await;
            adapter.set_unavailable(true);
            let reply = Call::get(READINESS_PATH).send(&router).await;
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                reply.body,
                json!({"status": "not_ready", "failed": ["storage", "queue"]})
            );
            adapter.set_unavailable(false);
            let reply = Call::get(READINESS_PATH).send(&router).await;
            assert_eq!(
                reply.body,
                json!({"status": "not_ready", "failed": ["queue"]})
            );
        }

        #[tokio::test]
        async fn readiness_may_keep_the_failed_checks_to_the_log() {
            let (router, adapter) = started(App::new().serve_readiness(readiness(false))).await;
            assert_eq!(
                Call::get(READINESS_PATH).send(&router).await.status,
                StatusCode::OK
            );
            adapter.set_unavailable(true);
            let reply = Call::get(READINESS_PATH).send(&router).await;
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(reply.body, json!({"status": "not_ready"}));
        }

        #[tokio::test]
        async fn without_readiness_nothing_answers_there() {
            let (router, _) = started(App::new()).await;
            let reply = Call::get(READINESS_PATH).send(&router).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND);
            assert_eq!(reply.body["error"]["key"], json!("trio.nothing_served"));
        }

        #[test]
        fn readiness_checks_must_be_named_well_and_served() {
            let (store, _) = TestAdapter::store();
            let error = App::new()
                .component(TestAuthentication)
                .readiness_check("Queue", passes)
                .readiness_check("queue", passes)
                .readiness_check("queue", passes)
                .readiness_check("storage", passes)
                .check(&store)
                .unwrap_err();
            let text = error.to_string();
            for expected in [
                "readiness check \"Queue\" must be lowercase letters, digits, and '-'",
                "readiness check queue is added twice",
                "readiness check storage is Trio's own; choose another name",
                "readiness checks are added but readiness is not served",
            ] {
                assert!(text.contains(expected), "missing {expected:?} in {text}");
            }
            let error = App::new()
                .component(TestAuthentication)
                .serve_readiness(ReadinessPolicy {
                    check_timeout: std::time::Duration::ZERO,
                    show_failed_checks: true,
                })
                .check(&store)
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("readiness check_timeout must be above zero"),
                "{error}"
            );
        }

        #[test]
        fn build_refuses_readiness() {
            let error = App::new()
                .serve_readiness(readiness(true))
                .build()
                .unwrap_err();
            assert_eq!(
                error.problems,
                ["readiness reads the storage; start the application with App::start"]
            );
        }
    }
}
