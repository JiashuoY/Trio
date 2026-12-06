//! Modules' own message packs: each module declares its packs with `App::messages`, and
//! `trio::build` merges them with the profile's core packs, for the modules present,
//! refusing keys outside a module's namespace, keys shipped twice, and modules without
//! the core's languages. Every value here is made up for these tests.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    http::{Method, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use trio::{
    AssembleFuture, Assembly, BuildReportAccess, BuildStamp, Components, Configuration,
    DevToolsPolicy, ForwardedFor, Listen, Localizer, Messages, Profile, ReadinessPolicy,
    ServicePolicy, SignIn, SignInConfig, Storage, TrioComponents,
    trio_i18n::{Owner, PackPolicy, PackSet, PackSource, parse_upload},
};
use trio_audit::AuditPolicy;
use trio_core::{ApiError, App, Module, Reason, Status, testing::Call};
use trio_embedded::{Embedded, EmbeddedPolicy};
use trio_guard::GuardPolicy;
use trio_identity::SessionPolicy;
use trio_identity::testing::{FakeProvider, PUBLIC_URL, account};

static CONFIGURATION: Configuration = Configuration {
    env_prefix: "TRIO_TEST",
    settings: &[],
    unknown_variables: None,
    sealing: None,
};

/// Made-up pack limits for these tests alone; not a recommendation.
const POLICY: PackPolicy = PackPolicy {
    max_pack_bytes: 4096,
    max_text_chars: 120,
    max_name_chars: 30,
    max_language_chars: 20,
    refuse_bidi_controls: true,
};

/// The core packs of the other tests: made-up texts under `test.*`, in English and
/// French.
static CORE: &[PackSet] = &[PackSet {
    owner: Owner::Core,
    packs: &[
        PackSource {
            language: "en",
            json: include_str!("packs/en.json"),
        },
        PackSource {
            language: "fr",
            json: include_str!("packs/fr.json"),
        },
    ],
}];

/// One key for every reason: a text may leave a reason's parameters out.
fn one_key(_: Reason) -> &'static str {
    "test.internal"
}

/// Signed-out requests are shown a key of the greetings module.
fn greetings_key(reason: Reason) -> &'static str {
    match reason {
        Reason::Unauthenticated => "greetings.signed_out",
        _ => "test.internal",
    }
}

fn messages() -> Messages {
    Messages {
        base_language: "en",
        packs: CORE,
        policy: POLICY,
        refusal_key: one_key,
    }
}

/// A profile with Trio's components, every hardening option on, and the made-up values
/// of each component's test policy, with these messages.
struct Packs {
    messages: Messages,
}

impl Profile for Packs {
    fn name(&self) -> &str {
        "Module packs test"
    }

    fn configuration(&self) -> &Configuration {
        &CONFIGURATION
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        None
    }

    fn assemble<'a>(&'a self, _assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async { Ok(App::new()) })
    }

    fn storage(&self) -> Storage {
        Storage::Embedded(EmbeddedPolicy::for_tests())
    }

    fn components(&self) -> Components {
        let guard = GuardPolicy::for_tests();
        Components::Trio(TrioComponents {
            sign_in: SignIn::oidc_for_tests(),
            sessions: SessionPolicy::for_tests(),
            audit: Some(AuditPolicy::for_tests()),
            limits: guard.limits,
            switches: guard.switches,
            lockdown: guard.lockdown,
        })
    }

    fn service_policy(&self) -> ServicePolicy {
        ServicePolicy {
            max_request_body_bytes: 3_210,
            listen: Listen::AnyAddress,
            forwarded_for: ForwardedFor::TrustedProxies,
        }
    }

    fn readiness(&self) -> Option<ReadinessPolicy> {
        None
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        None
    }

    fn build_report(&self) -> BuildReportAccess {
        BuildReportAccess::Off
    }

    fn own_policy(&self) -> String {
        String::new()
    }

    fn messages(&self) -> Messages {
        self.messages
    }
}

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/greetings"),
};

const WEATHER_NOTES: Module = Module {
    id: "weather-notes",
    name: "Weather notes",
    summary: "Keeps notes on the weather.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/weather-notes"),
};

const LATER: Module = Module {
    id: "later",
    name: "Later",
    summary: "Not built yet.",
    status: Status::Planned,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/later"),
};

/// A pack source of `language` holding `strings`, living as long as the test program.
fn pack(language: &'static str, strings: Value) -> PackSource {
    let name = if language == "en" {
        "English"
    } else {
        "Français"
    };
    let json = json!({"language": language, "name": name, "direction": "ltr", "strings": strings});
    PackSource {
        language,
        json: Box::leak(json.to_string().into_boxed_str()),
    }
}

/// Packs of each language with its strings, living as long as the test program.
fn packs(packs: Vec<PackSource>) -> &'static [PackSource] {
    Box::leak(packs.into_boxed_slice())
}

fn greetings_packs() -> &'static [PackSource] {
    packs(vec![
        pack(
            "en",
            json!({
                "greetings.hello": "Hello, {name}.",
                "greetings.signed_out": "Made-up: sign in to be greeted.",
                "greetings.kept": "Made-up: {name} is kept by {kept_by}.",
                "greetings.kind.rain": "rainy days",
                "greetings.kind.snow": "snowy days",
                "greetings.and": " and ",
            }),
        ),
        pack(
            "fr",
            json!({
                "greetings.hello": "Bonjour, {name}.",
                "greetings.signed_out": "Inventé : connectez-vous.",
                "greetings.kept": "Inventé : {name} est retenu par {kept_by}.",
                "greetings.kind.rain": "les jours de pluie",
                "greetings.kind.snow": "les jours de neige",
                "greetings.and": " et ",
            }),
        ),
    ])
}

fn weather_notes_packs() -> &'static [PackSource] {
    packs(vec![
        pack(
            "en",
            json!({"weather_notes.note": "Made-up: a note on {day}."}),
        ),
        pack(
            "fr",
            json!({"weather_notes.note": "Inventé : une note du {day}."}),
        ),
    ])
}

/// The core packs with `strings` added to each language.
fn core_with(strings: Value) -> &'static [PackSet] {
    let with = |language: &'static str, json: &str| {
        let mut pack: Value = serde_json::from_str(json).unwrap();
        for (key, text) in strings.as_object().unwrap() {
            pack["strings"][key] = text.clone();
        }
        PackSource {
            language,
            json: Box::leak(pack.to_string().into_boxed_str()),
        }
    };
    let packs = packs(vec![
        with("en", include_str!("packs/en.json")),
        with("fr", include_str!("packs/fr.json")),
    ]);
    Box::leak(Box::new([PackSet {
        owner: Owner::Core,
        packs,
    }]))
}

/// The renders a handler makes with the catalog every request carries.
async fn rendered(Extension(localizer): Extension<Arc<Localizer>>) -> Json<Value> {
    let catalog = localizer.catalog();
    let name = json!({"name": "Ada", "day": "Monday"});
    let name = name.as_object().unwrap();
    let mut uploaded = catalog.clone();
    let upload = parse_upload(
        r#"{"language": "fr", "name": "Français", "direction": "ltr",
            "strings": {"greetings.hello": "Salut, {name}."}}"#,
        &POLICY,
        catalog,
    )
    .unwrap();
    uploaded.with_upload(upload).unwrap();
    Json(json!({
        "hello_fr": catalog.render("fr", "greetings.hello", name),
        "note_fr": catalog.render("fr", "weather_notes.note", name),
        "core_fr": catalog.render("fr", "test.internal", name),
        "uploaded_hello": uploaded.render("fr", "greetings.hello", name),
        "uploaded_note": uploaded.render("fr", "weather_notes.note", name),
    }))
}

/// A module error under a key of the greetings packs, naming kinds of days by key.
fn kept() -> ApiError {
    ApiError::keyed(StatusCode::FORBIDDEN, "greeting_kept", "greetings.kept")
        .with("name", "Ada")
        .with_key_references(
            "kept_by",
            "greetings.kind",
            ["rain", "snow"],
            "greetings.and",
        )
}

fn greetings_routes() -> Router {
    Router::new()
        .route("/rendered", get(rendered))
        .route("/kept", get(|| async { kept() }).post(|| async { kept() }))
        .route(
            "/kept-once",
            post(|| async {
                ApiError::keyed(StatusCode::FORBIDDEN, "greeting_kept", "greetings.kept")
                    .with("name", "Ben")
                    .with_key_reference("kept_by", "greetings.kind", "snow")
            }),
        )
}

fn notes_routes() -> Router {
    Router::new().route("/", get(|| async { "notes" }))
}

/// Both modules with their packs.
fn both() -> App {
    App::new()
        .module(GREETINGS, greetings_routes())
        .messages("greetings", greetings_packs())
        .module(WEATHER_NOTES, notes_routes())
        .messages("weather-notes", weather_notes_packs())
}

/// Builds `app` for a profile with `messages` on a fresh embedded store.
async fn start(messages: Messages, app: App) -> Result<(Router, Embedded, FakeProvider), String> {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let sign_in = Some(SignInConfig::OpenIdConnect(provider.config(PUBLIC_URL)));
    match trio::build(&Packs { messages }, app, store.store(), sign_in).await {
        Ok(router) => Ok((router, store, provider)),
        Err(error) => Err(error.to_string()),
    }
}

/// The start of `app` is refused, naming `expected` among its problems.
async fn refused(messages: Messages, app: App, expected: &str) {
    let error = start(messages, app)
        .await
        .err()
        .expect("the start is refused");
    assert!(error.contains(expected), "{expected}: {error}");
}

#[tokio::test]
async fn the_packs_of_the_modules_present_merge_with_the_core() {
    let (router, store, provider) = start(messages(), both()).await.unwrap();
    let ben = provider
        .sign_in(&router, &account("sub-ben", "ben", &["staff"]))
        .await
        .unwrap();
    let rendered = Call::get("/api/v1/greetings/rendered")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(rendered.status, StatusCode::OK, "{}", rendered.body);
    assert_eq!(
        rendered.body,
        json!({
            "hello_fr": "Bonjour, Ada.",
            "note_fr": "Inventé : une note du Monday.",
            "core_fr": "Essai : internal.",
            "uploaded_hello": "Salut, Ada.",
            // A key the French upload lacks falls back to English.
            "uploaded_note": "Made-up: a note on Monday.",
        })
    );

    // A module's error is shown with its key's text, each key reference as the text of
    // the key it names, joined by the packs' separator; the parameters keep the values.
    let shown = Call::get("/api/v1/greetings/kept")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(shown.status, StatusCode::FORBIDDEN);
    assert_eq!(
        shown.body,
        json!({"error": {
            "code": "greeting_kept",
            "key": "greetings.kept",
            "message": "Made-up: Ada is kept by rainy days and snowy days.",
            "parameters": {"kept_by": ["rain", "snow"], "name": "Ada"},
        }})
    );

    // The audit trail records refusals in the same words.
    for path in ["/api/v1/greetings/kept", "/api/v1/greetings/kept-once"] {
        let refused = Call::new(Method::POST, path)
            .header("cookie", &ben)
            .send(&router)
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
    }
    let refusals: Vec<Value> = store
        .events()
        .into_iter()
        .map(|(_, event)| event)
        .filter(|event| event["outcome"] == "refused")
        .map(|event| event["detail"].clone())
        .collect();
    assert_eq!(
        refusals,
        [
            json!({
                "code": "greeting_kept",
                "key": "greetings.kept",
                "message": "Made-up: Ada is kept by rainy days and snowy days.",
            }),
            json!({
                "code": "greeting_kept",
                "key": "greetings.kept",
                "message": "Made-up: Ben is kept by snowy days.",
            }),
        ]
    );
}

#[tokio::test]
async fn a_reason_may_map_to_the_key_of_a_module_present() {
    let mapped = Messages {
        refusal_key: greetings_key,
        ..messages()
    };
    // The profile alone cannot tell, so its checks leave the key to the start.
    assert_eq!(trio::validate(&Packs { messages: mapped }), Ok(()));
    let (router, _, _) = start(mapped, both()).await.unwrap();
    let signed_out = Call::get("/api/v1/weather-notes").send(&router).await;
    assert_eq!(signed_out.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        signed_out.body,
        json!({"error": {
            "code": "unauthenticated",
            "key": "greetings.signed_out",
            "message": "Made-up: sign in to be greeted.",
        }})
    );
    // Without the module, its packs are not merged, and the start is refused.
    let notes_only = App::new()
        .module(WEATHER_NOTES, notes_routes())
        .messages("weather-notes", weather_notes_packs());
    refused(
        mapped,
        notes_only,
        "messages: Unauthenticated maps to greetings.signed_out, which the en pack lacks",
    )
    .await;
    // A key in a namespace the core packs use is checked by the profile's checks alone.
    let missing = Messages {
        refusal_key: |reason| match reason {
            Reason::Unauthenticated => "test.nowhere",
            _ => "test.internal",
        },
        ..messages()
    };
    let error = trio::validate(&Packs { messages: missing }).unwrap_err();
    assert!(
        error.contains("messages: Unauthenticated maps to test.nowhere, which the en pack lacks"),
        "{error}"
    );
}

#[tokio::test]
async fn packs_that_do_not_fit_together_stop_the_start() {
    let greetings_and = |notes: &'static [PackSource]| {
        App::new()
            .module(GREETINGS, greetings_routes())
            .messages("greetings", greetings_packs())
            .module(WEATHER_NOTES, notes_routes())
            .messages("weather-notes", notes)
    };
    // A module ships a key in another module's namespace.
    let borrowed = packs(vec![
        pack("en", json!({"greetings.hello": "Hi, {name}."})),
        pack("fr", json!({"greetings.hello": "Salut, {name}."})),
    ]);
    refused(
        messages(),
        greetings_and(borrowed),
        "messages: The key greetings.hello of the module weather-notes is outside its namespace",
    )
    .await;
    // Two modules ship one key.
    let shared = packs(vec![
        pack(
            "en",
            json!({"weather_notes.note": "Note {day}.", "greetings.hello": "Hi, {name}."}),
        ),
        pack(
            "fr",
            json!({"weather_notes.note": "Note {day}.", "greetings.hello": "Salut, {name}."}),
        ),
    ]);
    refused(
        messages(),
        greetings_and(shared),
        "messages: The key greetings.hello appears more than once",
    )
    .await;
    // The core ships a key in the namespace of a module present.
    let core = Messages {
        packs: core_with(json!({"greetings.x": "Made-up."})),
        ..messages()
    };
    refused(
        core,
        both(),
        "messages: The key greetings.x of the core is outside its namespace",
    )
    .await;
    // A module lacks a language the core ships.
    let english_only = packs(vec![pack(
        "en",
        json!({"weather_notes.note": "Note {day}."}),
    )]);
    refused(
        messages(),
        greetings_and(english_only),
        "messages: The languages of the module weather-notes lack the base language or differ \
         from the other owners'",
    )
    .await;
    // Packs for a module that is not plugged, for a planned one, and twice for one.
    refused(
        messages(),
        both().messages("nobody", weather_notes_packs()),
        "messages for unknown module nobody",
    )
    .await;
    refused(
        messages(),
        both()
            .planned(LATER)
            .messages("later", weather_notes_packs()),
        "messages for planned module later",
    )
    .await;
    refused(
        messages(),
        both().messages("greetings", greetings_packs()),
        "messages declared twice for module greetings",
    )
    .await;
    // A module's set among the profile's packs is refused.
    let listed = Messages {
        packs: Box::leak(Box::new([
            CORE[0],
            PackSet {
                owner: Owner::Module("greetings"),
                packs: greetings_packs(),
            },
        ])),
        ..messages()
    };
    refused(
        listed,
        both(),
        "messages: module packs are declared with App::messages",
    )
    .await;
}

#[tokio::test]
async fn an_application_with_no_modules_has_the_core_packs_alone() {
    let (router, _, _) = start(messages(), App::new()).await.unwrap();
    let signed_out = Call::get("/api/v1/modules").send(&router).await;
    assert_eq!(signed_out.status, StatusCode::UNAUTHORIZED);
    assert_eq!(signed_out.body["error"]["message"], "Test: internal.");
}

#[tokio::test]
async fn the_core_may_use_the_namespace_of_a_module_that_is_absent() {
    let core = Messages {
        packs: core_with(json!({"greetings.x": "Made-up."})),
        ..messages()
    };
    let notes_only = App::new()
        .module(WEATHER_NOTES, notes_routes())
        .messages("weather-notes", weather_notes_packs());
    assert!(start(core, notes_only).await.is_ok());
}

#[tokio::test]
async fn module_packs_leave_the_policy_digest_unchanged() {
    let profile = Packs {
        messages: messages(),
    };
    let digest = trio::policy_digest(&profile);
    for app in [App::new(), both()] {
        let (_, store, _) = start(messages(), app).await.unwrap();
        let starts: Vec<Value> = store
            .starts()
            .into_iter()
            .map(|(_, start)| start["policy_digest"].clone())
            .collect();
        assert_eq!(starts, [json!(digest)]);
    }
}
