//! Merging the packs of the core and of modules into one catalog, with made-up values.

use serde_json::{Map, Value, json};
use trio_i18n::{
    Catalog, Direction, Owner, PackError, PackPolicy, PackSet, PackSource, parse_shipped,
    parse_upload,
};

fn policy() -> PackPolicy {
    PackPolicy {
        max_pack_bytes: 4096,
        max_text_chars: 120,
        max_name_chars: 30,
        max_language_chars: 20,
        refuse_bidi_controls: true,
    }
}

/// A pack source built at run time; tests leak it to get the `'static` the type needs.
fn source(language: &'static str, name: &str, direction: &str, strings: Value) -> PackSource {
    let json =
        json!({"language": language, "name": name, "direction": direction, "strings": strings});
    PackSource {
        language,
        json: Box::leak(json.to_string().into_boxed_str()),
    }
}

fn en(strings: Value) -> PackSource {
    source("en", "English", "ltr", strings)
}

fn fr(strings: Value) -> PackSource {
    source("fr", "Français", "ltr", strings)
}

fn set(owner: Owner, packs: Vec<PackSource>) -> PackSet {
    PackSet {
        owner,
        packs: Box::leak(packs.into_boxed_slice()),
    }
}

fn core() -> PackSet {
    set(
        Owner::Core,
        vec![
            en(json!({"core.welcome": "Welcome, {name}.", "core.bye": "Goodbye."})),
            fr(json!({"core.welcome": "Bienvenue, {name}.", "core.bye": "Au revoir."})),
        ],
    )
}

fn greetings() -> PackSet {
    set(
        Owner::Module("greetings"),
        vec![
            en(json!({"greetings.hello": "Hello, {name}."})),
            fr(json!({"greetings.hello": "Bonjour, {name}."})),
        ],
    )
}

fn weather_notes(strings_en: Value, strings_fr: Value) -> PackSet {
    set(
        Owner::Module("weather-notes"),
        vec![en(strings_en), fr(strings_fr)],
    )
}

fn merged() -> Catalog {
    let sets = [
        core(),
        greetings(),
        weather_notes(
            json!({"weather_notes.rain": "Rain in {city}."}),
            json!({"weather_notes.rain": "Pluie à {city}."}),
        ),
    ];
    Catalog::merge("en", &sets, &policy()).expect("the packs merge")
}

fn refused(sets: &[PackSet]) -> Vec<PackError> {
    Catalog::merge("en", sets, &policy()).expect_err("the merge is refused")
}

fn codes(errors: &[PackError]) -> Vec<&'static str> {
    errors.iter().map(PackError::code).collect()
}

fn parameters(value: Value) -> Map<String, Value> {
    value.as_object().expect("an object").clone()
}

#[test]
fn a_core_and_two_modules_merge() {
    let catalog = merged();
    assert_eq!(catalog.base_language(), "en");
    assert_eq!(
        catalog.keys().collect::<Vec<_>>(),
        [
            "core.bye",
            "core.welcome",
            "greetings.hello",
            "weather_notes.rain"
        ]
    );
    assert!(catalog.knows("weather_notes.rain"));
    assert!(!catalog.knows("greetings.rain"));
    assert_eq!(
        catalog.languages(),
        [
            ("en", "English", Direction::Ltr),
            ("fr", "Français", Direction::Ltr)
        ]
    );
    let city = parameters(json!({"city": "Lyon"}));
    assert_eq!(
        catalog.render("fr", "weather_notes.rain", &city),
        "Pluie à Lyon."
    );
    assert_eq!(
        catalog.render("en", "weather_notes.rain", &city),
        "Rain in Lyon."
    );
    assert_eq!(
        catalog.render_with("fr", "greetings.hello", &|name| {
            (name == "name").then(|| "Ada".to_owned())
        }),
        "Bonjour, Ada."
    );
}

#[test]
fn a_module_key_outside_its_namespace_is_refused() {
    let errors = refused(&[
        core(),
        greetings(),
        weather_notes(
            json!({"weather_notes.rain": "Rain.", "greetings.rain": "Rain."}),
            json!({"weather_notes.rain": "Pluie.", "greetings.rain": "Pluie."}),
        ),
    ]);
    assert_eq!(
        errors,
        [PackError::OutsideNamespace {
            owner: Owner::Module("weather-notes"),
            key: "greetings.rain".into()
        }]
    );
    assert_eq!(codes(&errors), ["outside_namespace"]);
}

#[test]
fn the_core_keeps_out_of_module_and_reserved_namespaces() {
    let errors = refused(&[
        set(
            Owner::Core,
            vec![
                en(json!({"greetings.extra": "Extra.", "trio.own": "Own."})),
                fr(json!({"greetings.extra": "En plus.", "trio.own": "Propre."})),
            ],
        ),
        greetings(),
    ]);
    assert_eq!(codes(&errors), ["outside_namespace", "outside_namespace"]);
    assert!(errors.contains(&PackError::OutsideNamespace {
        owner: Owner::Core,
        key: "trio.own".into()
    }));
}

#[test]
fn every_problem_is_collected() {
    let errors = refused(&[
        set(
            Owner::Core,
            vec![
                en(json!({"core.welcome": "Welcome, {name}.", "core.bye": "Goodbye."})),
                fr(json!({"core.welcome": "Bienvenue.", "core.extra": "En plus."})),
            ],
        ),
        set(
            Owner::Module("greetings"),
            vec![
                en(json!({"greetings.hello": "Hello."})),
                source(
                    "fr",
                    "French",
                    "rtl",
                    json!({"greetings.hello": "Bonjour."}),
                ),
            ],
        ),
    ]);
    assert_eq!(
        codes(&errors),
        ["pack_identity_differs", "incomplete", "placeholders_differ"]
    );
    assert_eq!(
        errors[1],
        PackError::Incomplete {
            owner: Owner::Core,
            language: "fr".into(),
            missing: vec!["core.bye".into()],
            extra: vec!["core.extra".into()],
        }
    );
    assert_eq!(
        errors[2],
        PackError::PlaceholdersDiffer {
            language: "fr".into(),
            key: "core.welcome".into()
        }
    );
}

#[test]
fn a_bad_pack_and_a_mismatched_language_are_refused() {
    let errors = refused(&[set(
        Owner::Core,
        vec![
            en(json!({"core.welcome": "Welcome."})),
            PackSource {
                language: "fr",
                json: "{not json",
            },
        ],
    )]);
    assert_eq!(codes(&errors), ["not_json"]);

    let errors = refused(&[set(
        Owner::Core,
        vec![
            en(json!({"core.welcome": "Welcome."})),
            PackSource {
                language: "fr",
                json: Box::leak(
                    json!({"language": "en", "name": "English", "direction": "ltr",
                        "strings": {"core.welcome": "Welcome."}})
                    .to_string()
                    .into_boxed_str(),
                ),
            },
        ],
    )]);
    assert_eq!(
        errors,
        [PackError::LanguageMismatch {
            owner: Owner::Core,
            expected: "fr".into(),
            found: "en".into()
        }]
    );
}

#[test]
fn namespaces_are_taken_once() {
    let errors = refused(&[
        greetings(),
        greetings(),
        set(
            Owner::Module("trio"),
            vec![
                en(json!({"trio.own": "Own."})),
                fr(json!({"trio.own": "Propre."})),
            ],
        ),
    ]);
    assert_eq!(
        codes(&errors),
        ["namespace_taken", "namespace_taken", "duplicate_key"]
    );
    assert!(errors.contains(&PackError::NamespaceTaken {
        namespace: "greetings".into()
    }));
    assert!(errors.contains(&PackError::NamespaceTaken {
        namespace: "trio".into()
    }));
    assert!(errors.contains(&PackError::DuplicateKey {
        key: "greetings.hello".into()
    }));
}

#[test]
fn two_sets_shipping_one_key_are_refused() {
    let errors = refused(&[core(), core()]);
    assert_eq!(codes(&errors), ["duplicate_key", "duplicate_key"]);
}

#[test]
fn every_set_ships_the_same_languages_with_the_base() {
    let errors = refused(&[
        core(),
        set(
            Owner::Module("greetings"),
            vec![en(json!({"greetings.hello": "Hello, {name}."}))],
        ),
    ]);
    assert_eq!(
        errors,
        [PackError::LanguagesDiffer {
            owner: Owner::Module("greetings")
        }]
    );

    let errors = refused(&[set(
        Owner::Core,
        vec![fr(json!({"core.welcome": "Bienvenue."}))],
    )]);
    assert_eq!(codes(&errors), ["languages_differ"]);

    let errors = refused(&[set(
        Owner::Core,
        vec![
            en(json!({"core.welcome": "Welcome."})),
            en(json!({"core.welcome": "Welcome."})),
        ],
    )]);
    assert_eq!(codes(&errors), ["languages_differ"]);

    // Tags that differ only in letter case are one language shipped twice.
    let errors = refused(&[set(
        Owner::Core,
        vec![
            en(json!({"core.welcome": "Welcome."})),
            fr(json!({"core.welcome": "Bienvenue."})),
            source(
                "FR",
                "Français",
                "ltr",
                json!({"core.welcome": "Bienvenue."}),
            ),
        ],
    )]);
    assert_eq!(errors, [PackError::LanguagesDiffer { owner: Owner::Core }]);
}

#[test]
fn a_policy_with_a_zero_limit_refuses_the_merge() {
    let policy = PackPolicy {
        max_text_chars: 0,
        ..policy()
    };
    let errors = Catalog::merge("en", &[core()], &policy).expect_err("refused");
    assert_eq!(
        errors,
        [PackError::LimitZero {
            field: "max_text_chars"
        }]
    );
}

#[test]
fn zero_sets_make_an_empty_catalog() {
    let catalog = Catalog::merge("en", &[], &policy()).expect("nothing to merge");
    assert_eq!(catalog.base_language(), "en");
    assert_eq!(catalog.keys().count(), 0);
    assert!(catalog.languages().is_empty());
    assert_eq!(catalog.template(), None);
    assert_eq!(
        catalog.render("fr", "core.welcome", &Map::new()),
        "core.welcome"
    );
}

#[test]
fn texts_fall_back_to_the_base_language() {
    let catalog = merged();
    assert_eq!(catalog.text("de", "core.bye"), Some("Goodbye."));
    assert_eq!(catalog.text("FR", "core.bye"), Some("Au revoir."));
    assert_eq!(catalog.text("fr", "core.unknown"), None);
    assert_eq!(
        catalog.render("fr", "core.unknown", &Map::new()),
        "core.unknown"
    );
    assert_eq!(
        catalog.render("fr", "core.welcome", &parameters(json!({"name": 7}))),
        "Bienvenue, 7."
    );
    assert_eq!(
        catalog.render("fr", "core.welcome", &Map::new()),
        "Bienvenue, {name}."
    );
}

#[test]
fn the_template_round_trips() {
    let catalog = merged();
    let template = catalog.template().expect("a base pack");
    let pack = parse_shipped(&template, &policy()).expect("the template is a pack");
    assert_eq!(pack.language, "en");
    assert_eq!(pack.name, "English");
    assert_eq!(pack.direction, Direction::Ltr);
    assert_eq!(
        pack.strings.keys().map(String::as_str).collect::<Vec<_>>(),
        catalog.keys().collect::<Vec<_>>()
    );
    assert_eq!(pack.strings["greetings.hello"], "Hello, {name}.");
}

#[test]
fn an_uploaded_language_is_added_and_falls_back() {
    let mut catalog = merged();
    let json = json!({"language": "pt-BR", "name": "Português", "direction": "ltr",
        "strings": {"core.bye": "Tchau.", "core.welcome": "Oi, {nome}."}});
    let upload = parse_upload(&json.to_string(), &policy(), &catalog).expect("the upload is read");
    assert_eq!(upload.summary.translated, 1);
    assert_eq!(upload.summary.ignored, 1);
    assert_eq!(upload.summary.total, 4);
    catalog.with_upload(upload).expect("the upload is added");
    assert_eq!(
        catalog.languages(),
        [
            ("en", "English", Direction::Ltr),
            ("fr", "Français", Direction::Ltr),
            ("pt-BR", "Português", Direction::Ltr)
        ]
    );
    assert_eq!(catalog.text("pt-BR", "core.bye"), Some("Tchau."));
    assert_eq!(
        catalog.text("pt-BR", "core.welcome"),
        Some("Welcome, {name}.")
    );

    // An upload replaces a language of the same tag, shipped or uploaded.
    let json = json!({"language": "FR", "name": "Français (édité)", "direction": "ltr",
        "strings": {"core.bye": "Salut."}});
    let upload = parse_upload(&json.to_string(), &policy(), &catalog).expect("read");
    catalog.with_upload(upload).expect("the upload replaces fr");
    assert_eq!(catalog.languages().len(), 3);
    assert_eq!(catalog.text("fr", "core.bye"), Some("Salut."));
    assert_eq!(
        catalog.text("fr", "greetings.hello"),
        Some("Hello, {name}.")
    );
}
