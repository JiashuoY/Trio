//! The application: modules plugged into one HTTP service, with components, sign-in and
//! the hardening options, around them.

use std::{convert::Infallible, fmt, net::SocketAddr};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use tower::{Service, ServiceExt};

use crate::{
    actor::{ClientAddress, TrustedProxies},
    component::{Component, Stage},
    error::ApiError,
    module::{Module, Status, check_modules, dependency_order, nested},
    storage::{Schema, StorageError, Store},
};

/// The path of the liveness check.
pub const LIVENESS_PATH: &str = "/health/live";
/// The path of the module catalog.
pub const CATALOG_PATH: &str = "/api/v1/modules";
/// The prefix of the API of Trio's own components.
pub const TRIO_API_PREFIX: &str = "/api/v1/trio";
/// The prefix of sign-in and sign-out.
pub const AUTH_PREFIX: &str = "/auth";
/// The prefixes Trio serves itself. A module prefix may not equal, lie under, or
/// contain any of them.
pub const RESERVED_PREFIXES: &[&str] = &["/health", CATALOG_PATH, TRIO_API_PREFIX, AUTH_PREFIX];

/// Whether a path is served to anybody, signed in or not: exactly the liveness check,
/// and everything under `/auth/`. Every other path needs an actor.
pub fn is_public(path: &str) -> bool {
    path == LIVENESS_PATH || path.starts_with("/auth/")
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
    storage: Vec<(&'static str, &'static str)>,
    components: Vec<Box<dyn Component>>,
    trusted_proxies: TrustedProxies,
    fallback: Option<Router>,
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

    /// Gives an active module its SQL schema, created from `sql` at start in a schema
    /// named [`Module::schema`], for a storage adapter that keeps SQL schemas. The SQL
    /// must not create the schema itself. An adapter without SQL refuses to start with
    /// one.
    pub fn storage(mut self, module_id: &'static str, sql: &'static str) -> Self {
        self.storage.push((module_id, sql));
        self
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
        if !self.storage.is_empty() || !self.components.is_empty() {
            problems
                .push("the application has storage or components; start it with App::start".into());
        }
        if !problems.is_empty() {
            return Err(AppError { problems });
        }
        let (router, _, _) = self.assemble();
        Ok(router)
    }

    /// Checks the application, prepares every schema in `store`, starts the components,
    /// and builds the HTTP service with each component's layers around it.
    ///
    /// It checks everything first, a missing or cyclic requirement among the modules
    /// included, and prepares nothing while any problem is left. Schemas are then
    /// prepared in order: the components' in the order they were added, then the
    /// modules' in dependency order, each after the schemas of the modules it requires
    /// and otherwise in catalog order. An application without modules starts too, with
    /// an empty catalog. Layers sit, from the outermost inward, at [`Stage::Limits`],
    /// [`Stage::Authentication`], [`Stage::Admission`], [`Stage::Switches`], and
    /// [`Stage::Refusals`].
    pub async fn start(self, store: &Store) -> Result<Router, StartError> {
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

        let mut schemas: Vec<Schema> = self
            .components
            .iter()
            .filter_map(|component| component.schema())
            .collect();
        let descriptors: Vec<Module> = self.modules().copied().collect();
        for index in dependency_order(&descriptors) {
            let module = &descriptors[index];
            if let Some((_, sql)) = self.storage.iter().find(|(id, _)| *id == module.id) {
                schemas.push(Schema {
                    name: module.schema(),
                    sql,
                });
            }
        }
        store.apply(&schemas).await.map_err(StartError::Storage)?;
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
        let (mut router, catalog, components) = self.assemble();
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
        for (index, (module_id, _)) in self.storage.iter().enumerate() {
            match descriptors.iter().find(|module| module.id == *module_id) {
                None => problems.push(format!("storage is given for unknown module {module_id}")),
                Some(module) if module.status == Status::Planned => problems.push(format!(
                    "storage is given for planned module {module_id}, which serves nothing"
                )),
                Some(_) => {}
            }
            if self.storage[..index]
                .iter()
                .any(|(other, _)| other == module_id)
            {
                problems.push(format!("storage is given twice for module {module_id}"));
            }
        }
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

    /// The routes of Trio, the components, and the modules, without any layers.
    fn assemble(self) -> (Router, Catalog, Vec<Box<dyn Component>>) {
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
                    _ => ApiError::not_found("not_found", "Nothing is served at this path.")
                        .into_response(),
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
        None => ApiError::not_found("not_found", "Module not found.").into_response(),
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
        let error = App::new()
            .module(SALES, sales_routes())
            .storage("sales", "SELECT 1;")
            .build()
            .unwrap_err();
        assert!(
            error.to_string().contains("start it with App::start"),
            "{error}"
        );

        let error = App::new()
            .module(SALES, sales_routes())
            .planned(BILLING)
            .storage("sales", "SELECT 1;")
            .storage("sales", "SELECT 2;")
            .storage("billing", "SELECT 1;")
            .storage("nobody", "SELECT 1;")
            .component(Probe::new("one", &["/api/v1/trio/one"], &[]))
            .component(Probe::new("one", &["/api/v1/trio/one/deeper"], &[]))
            .component(Probe::new("stray", &["/api/v1/stray"], &[]))
            .build()
            .unwrap_err();
        for expected in [
            "storage is given twice for module sales",
            "storage is given for planned module billing",
            "storage is given for unknown module nobody",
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
                    sql: "SELECT 1;",
                })
            }
        }

        #[tokio::test]
        async fn start_needs_an_authenticating_component() {
            let (store, _) = TestAdapter::store();
            let error = App::new()
                .module(SALES, sales_routes())
                .start(&store)
                .await
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("needs a component that authenticates"),
                "{error}"
            );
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
                .storage("sales", "CREATE TABLE orders (id integer);")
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
                .storage("things", "SELECT 1;")
                .storage("notes", "SELECT 1;")
                .storage("owners", "SELECT 1;")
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
        async fn a_missing_required_module_stops_the_start_before_anything_is_applied() {
            let (store, adapter) = TestAdapter::store();
            let error = App::new()
                .module(NOTES, hello_routes())
                .storage("notes", "SELECT 1;")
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
                .storage("notes", "SELECT 1;")
                .storage("owners", "SELECT 1;")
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
    }
}
