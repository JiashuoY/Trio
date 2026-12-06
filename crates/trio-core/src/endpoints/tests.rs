//! Tests of the endpoint registry, on a made-up list of greetings.

use schemars::JsonSchema;
use serde_json::{Map, Value, json};
use trio_i18n::{Catalog, Owner, PackPolicy, PackSet, PackSource};

use super::{
    Body, Endpoint, Method, lookup,
    openapi::{OpenApi, SecurityScheme, document, schema_label},
    problems, resolve, shape,
};

/// Who may call a made-up endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Callers {
    Anyone,
    Greeters,
}

#[allow(dead_code)]
#[derive(JsonSchema)]
struct NewGreeting {
    name: String,
}

#[allow(dead_code)]
#[derive(JsonSchema)]
struct Greeting {
    id: String,
    name: String,
    flag: Option<Flag>,
}

#[allow(dead_code)]
#[derive(JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Flag {
    Waved,
    Bowed,
}

#[allow(dead_code)]
#[derive(JsonSchema)]
struct FlagChange {
    flag: Flag,
}

static GREETINGS: &[Endpoint<Callers>] = &[
    Endpoint::new(
        Method::Get,
        "/api/v1/greetings",
        &["list"],
        "greetings.list",
        Callers::Anyone,
        Body::None,
    )
    .response(shape::<Vec<Greeting>>()),
    Endpoint::new(
        Method::Post,
        "/api/v1/greetings",
        &["change"],
        "greetings.add",
        Callers::Greeters,
        Body::Json,
    )
    .request(shape::<NewGreeting>())
    .response(shape::<Greeting>()),
    Endpoint::new(
        Method::Get,
        "/api/v1/greetings/{id}",
        &["read"],
        "greetings.read",
        Callers::Greeters,
        Body::None,
    )
    .response(shape::<Greeting>()),
    Endpoint::new(
        Method::Get,
        "/api/v1/greetings/latest",
        &["read"],
        "greetings.latest",
        Callers::Anyone,
        Body::None,
    )
    .response(shape::<Greeting>()),
    Endpoint::new(
        Method::Put,
        "/api/v1/greetings/{id}/flag",
        &["change"],
        "greetings.flag",
        Callers::Greeters,
        Body::Json,
    )
    .request(shape::<FlagChange>())
    .response(shape::<Greeting>()),
];

#[test]
fn methods_read_and_print() {
    assert_eq!(Method::of(&axum::http::Method::HEAD), Some(Method::Get));
    assert_eq!(Method::of(&axum::http::Method::PATCH), Some(Method::Patch));
    assert_eq!(Method::of(&axum::http::Method::OPTIONS), None);
    for method in Method::ALL {
        assert_eq!(Method::of(&method.http()), Some(method));
        assert_eq!(method.http().as_str(), method.as_str());
    }
}

#[test]
fn parameters_come_in_order() {
    let endpoint = Endpoint::new(
        Method::Get,
        "/a/{first}/b/{second}",
        &[],
        "a.b",
        Callers::Anyone,
        Body::None,
    );
    assert_eq!(
        endpoint.parameters().collect::<Vec<_>>(),
        ["first", "second"]
    );
}

#[test]
fn a_filled_path_replaces_every_parameter() {
    let endpoint = Endpoint::new(
        Method::Get,
        "/a/{first}/b/{second}",
        &[],
        "a.b",
        Callers::Anyone,
        Body::None,
    );
    assert_eq!(endpoint.path_filled_with("x"), "/a/x/b/x");
}

#[test]
fn lookup_takes_the_exact_template() {
    let one = lookup(GREETINGS, Method::Get, "/api/v1/greetings/{id}").unwrap();
    assert_eq!(one.summary, "greetings.read");
    assert!(lookup(GREETINGS, Method::Get, "/api/v1/greetings/7").is_none());
    assert!(lookup(GREETINGS, Method::Delete, "/api/v1/greetings/{id}").is_none());
}

#[test]
fn resolve_prefers_literal_segments() {
    let latest = resolve(GREETINGS, Method::Get, "/api/v1/greetings/latest").unwrap();
    assert_eq!(latest.summary, "greetings.latest");
    let one = resolve(GREETINGS, Method::Get, "/api/v1/greetings/7").unwrap();
    assert_eq!(one.summary, "greetings.read");
    let flag = resolve(GREETINGS, Method::Put, "/api/v1/greetings/7/flag").unwrap();
    assert_eq!(flag.summary, "greetings.flag");
}

#[test]
fn resolve_refuses_an_empty_segment_a_wrong_method_and_other_lengths() {
    assert!(resolve(GREETINGS, Method::Get, "/api/v1/greetings/").is_none());
    assert!(resolve(GREETINGS, Method::Put, "/api/v1/greetings//flag").is_none());
    assert!(resolve(GREETINGS, Method::Delete, "/api/v1/greetings/7").is_none());
    assert!(resolve(GREETINGS, Method::Get, "/api/v1/greetings/7/flag").is_none());
    assert!(resolve(GREETINGS, Method::Get, "/api/v1").is_none());
}

#[test]
fn among_equal_literal_matches_the_later_wins() {
    static TIED: &[Endpoint<Callers>] = &[
        Endpoint::new(
            Method::Get,
            "/w/{a}/x",
            &[],
            "first",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/w/y/{b}",
            &[],
            "second",
            Callers::Anyone,
            Body::None,
        ),
    ];
    assert_eq!(
        resolve(TIED, Method::Get, "/w/y/x").unwrap().summary,
        "second"
    );
    static REVERSED: &[Endpoint<Callers>] = &[
        Endpoint::new(
            Method::Get,
            "/w/y/{b}",
            &[],
            "second",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/w/{a}/x",
            &[],
            "first",
            Callers::Anyone,
            Body::None,
        ),
    ];
    assert_eq!(
        resolve(REVERSED, Method::Get, "/w/y/x").unwrap().summary,
        "first"
    );
}

#[test]
fn the_made_up_list_has_no_problems() {
    assert_eq!(problems(GREETINGS), Vec::<String>::new());
}

#[test]
fn problems_name_each_fault() {
    let endpoints = [
        Endpoint::new(
            Method::Get,
            "/p/{id}",
            &[],
            "p.read",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/p/{id}",
            &[],
            "p.again",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "p/bare",
            &[],
            "p.bare",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/p/{id/x",
            &[],
            "p.open",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/p/{}/y",
            &[],
            "p.empty",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/p/{a}/{a}",
            &[],
            "p.twice",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/p/json",
            &[],
            "p.json",
            Callers::Anyone,
            Body::Json,
        ),
        Endpoint::new(
            Method::Post,
            "/p/none",
            &[],
            "",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Post,
            "/p/bytes",
            &[],
            "p.bytes",
            Callers::Anyone,
            Body::Bytes,
        )
        .request(shape::<NewGreeting>()),
    ];
    assert_eq!(
        problems(&endpoints),
        [
            "GET /p/{id}: listed twice",
            "GET p/bare: the path does not start with '/'",
            "GET /p/{id/x: malformed parameter \"{id\"",
            "GET /p/{}/y: malformed parameter \"{}\"",
            "GET /p/{a}/{a}: parameter \"a\" appears twice",
            "GET /p/json: a JSON body on GET",
            "POST /p/none: empty summary",
            "POST /p/bytes: a request shape without a JSON body",
        ]
    );
}

#[test]
fn shapes_name_their_types() {
    let endpoint = &GREETINGS[1];
    assert!(
        endpoint
            .request
            .unwrap()
            .type_name()
            .ends_with("NewGreeting")
    );
    assert!(format!("{:?}", endpoint.response.unwrap()).contains("Greeting"));
}

#[test]
fn schema_labels() {
    let cases = [
        (json!({"$ref": "#/components/schemas/Greeting"}), "Greeting"),
        (json!({"enum": ["waved", "bowed"]}), r#""waved" | "bowed""#),
        (json!({"const": "waved"}), r#""waved""#),
        (
            json!({"anyOf": [{"$ref": "#/components/schemas/Flag"}, {"type": "null"}]}),
            "Flag | null",
        ),
        (
            json!({"oneOf": [{"type": "string"}, {"type": "integer"}]}),
            "string | integer",
        ),
        (
            json!({"type": "array", "items": {"$ref": "#/x/Greeting"}}),
            "Greeting[]",
        ),
        (json!({"type": "array"}), "any[]"),
        (json!({"type": ["string", "null"]}), "string | null"),
        (json!({"type": "boolean"}), "boolean"),
        (json!({}), "any"),
        (json!(true), "any"),
    ];
    for (schema, label) in cases {
        assert_eq!(schema_label(&schema), label, "{schema}");
    }
}

fn catalog() -> Catalog {
    static PACKS: &[PackSet] = &[PackSet {
        owner: Owner::Core,
        packs: &[PackSource {
            language: "en",
            json: r#"{"language": "en", "name": "English", "direction": "ltr",
                     "strings": {"greetings.list": "Made-up: list greetings",
                                 "greetings.read": "Made-up: read a greeting"}}"#,
        }],
    }];
    let policy = PackPolicy {
        max_pack_bytes: 4096,
        max_text_chars: 120,
        max_name_chars: 30,
        max_language_chars: 20,
        refuse_bidi_controls: true,
    };
    Catalog::merge("en", PACKS, &policy).unwrap()
}

fn operation_id(endpoint: &Endpoint<Callers>) -> &'static str {
    match (endpoint.method, endpoint.summary) {
        (_, "greetings.list") => "listGreetings",
        (_, "greetings.add") => "addGreeting",
        (_, "greetings.read") => "readGreeting",
        (_, "greetings.latest") => "latestGreeting",
        _ => "flagGreeting",
    }
}

fn options() -> OpenApi<Callers> {
    OpenApi {
        info: json!({"title": "Made-up greetings", "version": "0.0.1"}),
        operation_id,
        group: |endpoint| endpoint.tags[0],
        extensions: |endpoint| {
            let mut fields = Map::new();
            fields.insert(
                "x-callers".into(),
                json!(format!("{:?}", endpoint.access).to_lowercase()),
            );
            fields
        },
        public: |endpoint| endpoint.access == Callers::Anyone,
        success_description: "Made-up: done",
        refused_description: "Made-up: refused",
        session: Some(SecurityScheme {
            name: "madeUpSession",
            scheme: json!({"type": "apiKey", "in": "cookie", "name": "made_up_session"}),
        }),
    }
}

/// Every `$ref` under `value`.
fn references(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match value {
                    Value::String(reference) if key == "$ref" => found.push(reference.clone()),
                    _ => references(value, found),
                }
            }
        }
        Value::Array(values) => values.iter().for_each(|value| references(value, found)),
        _ => {}
    }
}

#[test]
fn the_document_describes_every_endpoint() {
    let document = document(GREETINGS, &catalog(), &options()).unwrap();
    assert_eq!(document["openapi"], "3.1.0");
    assert_eq!(document["info"]["title"], "Made-up greetings");
    let list = &document["paths"]["/api/v1/greetings"]["get"];
    assert_eq!(list["operationId"], "listGreetings");
    assert_eq!(list["summary"], "Made-up: list greetings");
    assert_eq!(list["tags"], json!(["list"]));
    assert_eq!(list["x-callers"], "anyone");
    assert_eq!(list["security"], json!([]));
    assert_eq!(list["responses"]["2XX"]["description"], "Made-up: done");
    assert_eq!(
        schema_label(&list["responses"]["2XX"]["content"]["application/json"]["schema"]),
        "Greeting[]"
    );
    assert_eq!(
        list["responses"]["4XX"]["$ref"],
        "#/components/responses/Refused"
    );
    assert!(list.get("requestBody").is_none());

    let add = &document["paths"]["/api/v1/greetings"]["post"];
    assert_eq!(
        add["summary"], "greetings.add",
        "the key when the catalog lacks it"
    );
    assert_eq!(add["x-callers"], "greeters");
    assert!(add.get("security").is_none());
    assert_eq!(
        add["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/NewGreeting"
    );

    let flag = &document["paths"]["/api/v1/greetings/{id}/flag"]["put"];
    assert_eq!(flag["operationId"], "flagGreeting");
    assert_eq!(
        flag["parameters"],
        json!([{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}])
    );
    assert_eq!(document["security"], json!([{"madeUpSession": []}]));
    assert_eq!(
        document["components"]["securitySchemes"]["madeUpSession"]["in"],
        "cookie"
    );
    assert_eq!(
        document["components"]["responses"]["Refused"]["description"],
        "Made-up: refused"
    );

    let mut found = Vec::new();
    references(&document, &mut found);
    assert!(found.len() > 5);
    for reference in found {
        let pointer = reference.strip_prefix('#').unwrap();
        assert!(document.pointer(pointer).is_some(), "{reference} resolves");
    }
}

#[test]
fn the_document_describes_trios_error_envelope() {
    let document = document(GREETINGS, &catalog(), &options()).unwrap();
    let error = &document["components"]["schemas"]["Error"];
    assert_eq!(error["required"], json!(["error"]));
    assert_eq!(
        error["properties"]["error"]["required"],
        json!(["code", "key", "message"])
    );
    assert_eq!(
        error["properties"]["error"]["properties"]["parameters"]["type"],
        "object"
    );
    assert_eq!(error["examples"][0]["error"]["key"], "greetings.taken");
    for name in ["Greeting", "NewGreeting", "FlagChange", "Flag"] {
        assert!(
            document["components"]["schemas"].get(name).is_some(),
            "{name}"
        );
    }
}

#[test]
fn the_document_orders_parameters_and_takes_bytes() {
    static FILES: &[Endpoint<Callers>] = &[
        Endpoint::new(
            Method::Put,
            "/api/v1/shelves/{shelf}/files/{file}",
            &["files"],
            "files.put",
            Callers::Greeters,
            Body::Bytes,
        ),
        Endpoint::new(
            Method::Post,
            "/api/v1/shelves",
            &["files"],
            "files.shelf",
            Callers::Greeters,
            Body::Json,
        ),
    ];
    let mut options = options();
    options.operation_id = |endpoint| endpoint.summary;
    options.session = None;
    let document = document(FILES, &catalog(), &options).unwrap();
    let put = &document["paths"]["/api/v1/shelves/{shelf}/files/{file}"]["put"];
    let names: Vec<&Value> = put["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| &parameter["name"])
        .collect();
    assert_eq!(names, [&json!("shelf"), &json!("file")]);
    assert_eq!(
        put["requestBody"]["content"],
        json!({"*/*": {"schema": {"type": "string", "format": "binary"}}})
    );
    assert!(put["responses"]["2XX"].get("content").is_none());
    assert_eq!(
        document["paths"]["/api/v1/shelves"]["post"]["requestBody"]["content"]["application/json"]
            ["schema"],
        json!({"type": "object"})
    );
    assert!(document.get("security").is_none());
    assert!(document["components"].get("securitySchemes").is_none());
}

#[test]
fn the_document_refuses_duplicate_or_empty_operation_ids_and_problems() {
    let mut duplicate = options();
    duplicate.operation_id = |_| "sameName";
    let refused = document(GREETINGS, &catalog(), &duplicate).unwrap_err();
    assert!(
        refused.contains(r#"operation ID "sameName" given twice"#),
        "{refused}"
    );

    let mut empty = options();
    empty.operation_id = |_| "";
    let refused = document(GREETINGS, &catalog(), &empty).unwrap_err();
    assert!(refused.contains("empty operation ID"), "{refused}");

    let mut unnamed = options();
    unnamed.extensions = |_| {
        let mut fields = Map::new();
        fields.insert("callers".into(), json!("anyone"));
        fields
    };
    let refused = document(GREETINGS, &catalog(), &unnamed).unwrap_err();
    assert!(refused.contains("is not named x-"), "{refused}");

    static BROKEN: &[Endpoint<Callers>] = &[Endpoint::new(
        Method::Get,
        "/b",
        &["b"],
        "b.json",
        Callers::Anyone,
        Body::Json,
    )];
    let mut single = options();
    single.operation_id = |_| "only";
    let refused = document(BROKEN, &catalog(), &single).unwrap_err();
    assert!(refused.contains("a JSON body on GET"), "{refused}");
}

#[test]
fn the_document_refuses_a_shape_named_error() {
    #[allow(dead_code)]
    #[derive(JsonSchema)]
    struct Error {
        reason: String,
    }
    static CLASHING: &[Endpoint<Callers>] = &[Endpoint::new(
        Method::Get,
        "/c",
        &["c"],
        "c.read",
        Callers::Anyone,
        Body::None,
    )
    .response(shape::<Error>())];
    let mut options = options();
    options.operation_id = |_| "readC";
    let refused = document(CLASHING, &catalog(), &options).unwrap_err();
    assert!(refused.contains("Trio's error envelope"), "{refused}");
}

#[test]
fn component_schemas_hold_every_shape() {
    let schemas = super::openapi::component_schemas(GREETINGS);
    let names: Vec<&str> = schemas.keys().map(String::as_str).collect();
    for name in ["Flag", "FlagChange", "Greeting", "NewGreeting"] {
        assert!(names.contains(&name), "{names:?}");
    }
}

#[cfg(feature = "testing")]
mod drift {
    use std::{collections::BTreeSet, fs, path::PathBuf};

    use axum::{
        Router,
        routing::{get, put},
    };

    use super::{Callers, GREETINGS};
    use crate::endpoints::{
        Body, Endpoint, Method,
        testing::{assert_routes_match, assert_routes_served, routes_in_source},
    };

    /// A new, empty directory for one test.
    fn fixture(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("trio-endpoints-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn served(routes: &[(Method, &str)]) -> BTreeSet<(Method, String)> {
        routes
            .iter()
            .map(|(method, path)| (*method, (*path).to_owned()))
            .collect()
    }

    #[test]
    fn routes_are_read_from_the_source() {
        let root = fixture("source");
        fs::create_dir_all(root.join("greetings/tests")).unwrap();
        fs::write(
            root.join("greetings/mod.rs"),
            r#"pub fn routes() -> Router {
                Router::new()
                    .route("/", get(list).post(add))
                    .route(
                        "/{id}",
                        routing::get(read), // a call across lines
                    )
                    .route("/{id}/flag", put(flag))
                    .route_layer(layer)
            }"#,
        )
        .unwrap();
        fs::write(
            root.join("greetings/latest.rs"),
            r#"fn more() -> Router { Router::new().route("/latest", get(|| async { "(" })) }"#,
        )
        .unwrap();
        fs::write(
            root.join("health.rs"),
            r#"fn routes() -> Router { Router::new().route("/ping", get(ping)) }"#,
        )
        .unwrap();
        fs::write(
            root.join("greetings/tests.rs"),
            r#"fn t() { Router::new().route("/ignored", get(x)); }"#,
        )
        .unwrap();
        fs::write(
            root.join("greetings/tests/routes.rs"),
            r#"fn t() { Router::new().route("/ignored-too", delete(x)); }"#,
        )
        .unwrap();
        fs::write(root.join("notes.txt"), r#".route("/not-rust", get(x))"#).unwrap();
        fs::write(
            root.join("greetings/closures.rs"),
            r##"fn more() -> Router {
                // .route("/commented-out", get(gone))
                /* .route("/blocked-out", get(gone)) */
                Router::new()
                    .route(
                        "/{id}/note",
                        post(|state: State<S>| async move {
                            let _ = ')';
                            let _ = r#")"#;
                            state.map.get(&key);
                            store.delete(id)
                        }),
                    )
                    .route("/{id}/seen", put(mark)) // after a ')' in a closure
            }"##,
        )
        .unwrap();

        let routes = routes_in_source(&root, |file| {
            if file.starts_with("greetings/") {
                "/api/v1/greetings"
            } else {
                ""
            }
        });
        assert_eq!(
            routes,
            served(&[
                (Method::Get, "/api/v1/greetings"),
                (Method::Post, "/api/v1/greetings"),
                (Method::Get, "/api/v1/greetings/{id}"),
                (Method::Get, "/api/v1/greetings/latest"),
                (Method::Put, "/api/v1/greetings/{id}/flag"),
                (Method::Post, "/api/v1/greetings/{id}/note"),
                (Method::Put, "/api/v1/greetings/{id}/seen"),
                (Method::Get, "/ping"),
            ])
        );
        fs::remove_dir_all(root).unwrap();
    }

    fn greetings_served() -> BTreeSet<(Method, String)> {
        served(&[
            (Method::Get, "/api/v1/greetings"),
            (Method::Post, "/api/v1/greetings"),
            (Method::Get, "/api/v1/greetings/{id}"),
            (Method::Get, "/api/v1/greetings/latest"),
            (Method::Put, "/api/v1/greetings/{id}/flag"),
        ])
    }

    #[test]
    fn equal_sets_match() {
        assert_routes_match(GREETINGS, &greetings_served());
    }

    #[test]
    #[should_panic(
        expected = "routes missing from the endpoint registry: [\"DELETE /api/v1/greetings/{id}\"]"
    )]
    fn a_route_the_registry_lacks_panics() {
        let mut routes = greetings_served();
        routes.insert((Method::Delete, "/api/v1/greetings/{id}".to_owned()));
        assert_routes_match(GREETINGS, &routes);
    }

    #[test]
    #[should_panic(
        expected = "registry entries no route serves: [\"GET /api/v1/greetings/latest\"]"
    )]
    fn an_entry_no_route_serves_panics() {
        let mut routes = greetings_served();
        routes.remove(&(Method::Get, "/api/v1/greetings/latest".to_owned()));
        assert_routes_match(GREETINGS, &routes);
    }

    #[test]
    #[should_panic(expected = "an endpoint is listed twice")]
    fn an_endpoint_listed_twice_panics() {
        let twice = [GREETINGS[0], GREETINGS[0]];
        assert_routes_match(&twice, &greetings_served());
    }

    async fn unreachable_handler() -> &'static str {
        unreachable!("the check answers before any handler")
    }

    fn greetings_router() -> Router {
        let greetings = Router::new()
            .route("/", get(unreachable_handler).post(unreachable_handler))
            .route("/latest", get(unreachable_handler))
            .route("/{id}", get(unreachable_handler))
            .route("/{id}/flag", put(unreachable_handler));
        Router::new().nest("/api/v1/greetings", greetings)
    }

    #[tokio::test]
    async fn a_nested_router_serves_every_endpoint() {
        assert_routes_served(greetings_router(), GREETINGS, "7").await;
    }

    #[tokio::test]
    #[should_panic(
        expected = "DELETE /api/v1/greetings/{id}: no route answers /api/v1/greetings/7"
    )]
    async fn an_unserved_entry_panics() {
        static MORE: &[Endpoint<Callers>] = &[Endpoint::new(
            Method::Delete,
            "/api/v1/greetings/{id}",
            &[],
            "greetings.remove",
            Callers::Greeters,
            Body::None,
        )];
        assert_routes_served(greetings_router(), MORE, "7").await;
    }

    #[tokio::test]
    #[should_panic(expected = "POST /ping: no route answers /ping")]
    async fn a_method_a_top_level_route_lacks_panics() {
        static PING: &[Endpoint<Callers>] = &[
            Endpoint::new(
                Method::Get,
                "/ping",
                &[],
                "ping.read",
                Callers::Anyone,
                Body::None,
            ),
            Endpoint::new(
                Method::Post,
                "/ping",
                &[],
                "ping.send",
                Callers::Anyone,
                Body::None,
            ),
        ];
        let router = Router::new().route("/ping", get(unreachable_handler));
        assert_routes_served(router, PING, "7").await;
    }

    static SLASHES: &[Endpoint<Callers>] = &[
        Endpoint::new(
            Method::Get,
            "/",
            &[],
            "root.read",
            Callers::Anyone,
            Body::None,
        ),
        Endpoint::new(
            Method::Get,
            "/shelf/",
            &[],
            "shelf.read",
            Callers::Anyone,
            Body::None,
        ),
    ];

    #[tokio::test]
    async fn a_trailing_slash_and_a_bare_slash_match_as_written() {
        let router = Router::new()
            .route("/", get(unreachable_handler))
            .route("/shelf/", get(unreachable_handler));
        assert_routes_served(router, SLASHES, "7").await;
    }

    #[tokio::test]
    #[should_panic(expected = "GET /shelf: no route answers /shelf")]
    async fn a_route_with_a_trailing_slash_does_not_serve_the_path_without() {
        static SHELF: &[Endpoint<Callers>] = &[Endpoint::new(
            Method::Get,
            "/shelf",
            &[],
            "shelf.read",
            Callers::Anyone,
            Body::None,
        )];
        let router = Router::new().route("/shelf/", get(unreachable_handler));
        assert_routes_served(router, SHELF, "7").await;
    }

    #[tokio::test]
    #[should_panic(
        expected = "GET /api/v1/greetings/{name}: /api/v1/greetings/7 matched /api/v1/greetings/{id}"
    )]
    async fn another_template_panics() {
        static OTHER: &[Endpoint<Callers>] = &[Endpoint::new(
            Method::Get,
            "/api/v1/greetings/{name}",
            &[],
            "greetings.by_name",
            Callers::Anyone,
            Body::None,
        )];
        assert_routes_served(greetings_router(), OTHER, "7").await;
    }
}
