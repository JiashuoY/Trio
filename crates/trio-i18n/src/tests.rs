//! Reading packs, checking keys and placeholders, and rendering, with made-up values.

use serde_json::{Map, Value, json};

use crate::{
    Catalog, Direction, Owner, Pack, PackError, PackPolicy, PackSet, PackSource, Upload,
    checks::{checked_name, valid_language, valid_text},
    namespace, parse_shipped, parse_trusted, parse_upload, placeholders, render, render_map,
    valid_key,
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

fn lenient_policy() -> PackPolicy {
    PackPolicy {
        refuse_bidi_controls: false,
        ..policy()
    }
}

fn pack_json(language: &str, strings: &Value) -> String {
    json!({"language": language, "name": "Test", "direction": "ltr", "strings": strings})
        .to_string()
}

fn shipped(json: &str) -> Result<Pack, PackError> {
    parse_shipped(json, &policy())
}

fn code(result: Result<Pack, PackError>) -> &'static str {
    result.expect_err("the pack is refused").code()
}

static BASE: &[PackSource] = &[PackSource {
    language: "en",
    json: r#"{"language": "en", "name": "English", "direction": "ltr", "strings": {
        "greetings.hello": "Hello, {name}.",
        "greetings.bye": "Goodbye.",
        "core.welcome": "Welcome, {name}, to {place}."
    }}"#,
}];

fn catalog() -> Catalog {
    let sets = [PackSet {
        owner: Owner::Core,
        packs: BASE,
    }];
    Catalog::merge("en", &sets, &policy()).expect("the base pack merges")
}

fn upload(json: &Value, policy: &PackPolicy) -> Result<Upload, PackError> {
    parse_upload(&json.to_string(), policy, &catalog())
}

fn upload_code(json: &Value) -> &'static str {
    upload(json, &policy())
        .expect_err("the upload is refused")
        .code()
}

#[test]
fn a_shipped_pack_is_read() {
    let pack = shipped(
        r#"{"language": "fr", "name": "  Français ", "direction": "rtl",
            "strings": {"greetings.hello": "Bonjour, {name}.", "greetings.bye": "Au revoir‏."}}"#,
    )
    .expect("the pack is read");
    assert_eq!(pack.language, "fr");
    assert_eq!(pack.name, "Français");
    assert_eq!(pack.direction, Direction::Rtl);
    assert_eq!(pack.direction.attribute(), "rtl");
    assert_eq!(Direction::Ltr.attribute(), "ltr");
    assert_eq!(pack.strings["greetings.hello"], "Bonjour, {name}.");
    assert_eq!(pack.strings.len(), 2);
}

#[test]
fn the_size_cap_allows_exactly_the_maximum() {
    let small = PackPolicy {
        max_pack_bytes: 120,
        ..policy()
    };
    let base = pack_json("en", &json!({"core.welcome": "W"}));
    let room = small.max_pack_bytes - base.len();
    let at_max = pack_json("en", &json!({"core.welcome": "W".repeat(1 + room)}));
    assert_eq!(at_max.len(), small.max_pack_bytes);
    parse_shipped(&at_max, &small).expect("a pack of exactly the maximum is read");

    let over = pack_json("en", &json!({"core.welcome": "W".repeat(2 + room)}));
    assert_eq!(
        parse_shipped(&over, &small),
        Err(PackError::TooLarge {
            bytes: small.max_pack_bytes + 1,
            max: small.max_pack_bytes
        })
    );
    assert_eq!(code(parse_shipped(&over, &small)), "too_large");
}

#[test]
fn a_shipped_pack_is_refused_in_order() {
    assert_eq!(code(shipped("{not json")), "not_json");
    assert_eq!(code(shipped("[]")), "shape");
    assert_eq!(
        code(shipped(
            r#"{"language": "en", "name": "E", "direction": "ltr", "strings": {}, "extra": 1}"#
        )),
        "shape"
    );
    // The direction is required.
    assert_eq!(
        code(shipped(r#"{"language": "en", "name": "E", "strings": {}}"#)),
        "shape"
    );
    assert_eq!(
        code(shipped(
            r#"{"language": "en", "name": "E", "direction": "up", "strings": {}}"#
        )),
        "shape"
    );
    assert_eq!(
        code(shipped(
            r#"{"language": "en", "name": "E", "direction": "ltr", "strings": {"core.welcome": 1}}"#
        )),
        "shape"
    );
    // A shape problem comes before a repeated key.
    assert_eq!(
        code(shipped(
            r#"{"language": "en", "name": "E", "direction": "ltr", "x": 1,
                "strings": {"core.welcome": "A", "core.welcome": "B"}}"#
        )),
        "shape"
    );
    assert_eq!(
        shipped(
            r#"{"language": "en", "name": "E", "direction": "ltr",
                "strings": {"core.welcome": "A", "core.welcome": "B"}}"#
        ),
        Err(PackError::DuplicateKey {
            key: "core.welcome".into()
        })
    );
    assert_eq!(
        shipped(
            r#"{"language": "en", "language": "fr", "name": "E", "direction": "ltr", "strings": {}}"#
        ),
        Err(PackError::DuplicateKey {
            key: "language".into()
        })
    );
    // A repeated key comes before a bad language.
    assert_eq!(
        code(shipped(
            r#"{"language": "1en", "name": "E", "direction": "ltr",
                "strings": {"core.welcome": "A", "core.welcome": "B"}}"#
        )),
        "duplicate_key"
    );
    assert_eq!(
        shipped(&pack_json("1en", &json!({}))),
        Err(PackError::InvalidLanguage {
            language: "1en".into()
        })
    );
    // A bad name comes before a bad key.
    assert_eq!(
        code(shipped(
            r#"{"language": "en", "name": "  ", "direction": "ltr", "strings": {"Bad": ""}}"#
        )),
        "invalid_name"
    );
    // A bad key comes before a bad text.
    assert_eq!(
        shipped(&pack_json(
            "en",
            &json!({"Core.welcome": "", "core.welcome": ""})
        )),
        Err(PackError::InvalidKey {
            key: "Core.welcome".into()
        })
    );
    assert_eq!(
        shipped(&pack_json("en", &json!({"core.welcome": " \t"}))),
        Err(PackError::InvalidText {
            key: "core.welcome".into()
        })
    );
    assert_eq!(
        code(shipped(&pack_json(
            "en",
            &json!({"core.welcome": "\u{2066}W"})
        ))),
        "invalid_text"
    );
    parse_shipped(
        &pack_json("en", &json!({"core.welcome": "\u{2066}W"})),
        &lenient_policy(),
    )
    .expect("a bidi control is allowed when the policy allows it");
}

#[test]
fn names_are_checked() {
    let policy = policy();
    assert_eq!(
        checked_name("  Français  ", Some(&policy)).as_deref(),
        Some("Français")
    );
    assert_eq!(checked_name("", Some(&policy)), None);
    assert_eq!(checked_name("Fr\nançais", Some(&policy)), None);
    assert_eq!(checked_name("\u{202E}Français", Some(&policy)), None);
    assert!(checked_name("\u{202E}Français", Some(&lenient_policy())).is_some());
    let longest = "n".repeat(policy.max_name_chars);
    assert!(checked_name(&longest, Some(&policy)).is_some());
    assert_eq!(checked_name(&format!("{longest}n"), Some(&policy)), None);
}

#[test]
fn texts_are_checked() {
    let policy = policy();
    assert!(valid_text("Hello.", Some(&policy)));
    assert!(valid_text("\u{200E}Hello\u{200F}", Some(&policy)));
    assert!(!valid_text("", Some(&policy)));
    assert!(!valid_text("   ", Some(&policy)));
    assert!(!valid_text("Two\nlines", Some(&policy)));
    for control in ['\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}'] {
        let text = format!("Hello{control}.");
        assert!(!valid_text(&text, Some(&policy)), "{control:?}");
        assert!(valid_text(&text, Some(&lenient_policy())), "{control:?}");
        assert!(valid_text(&text, None), "{control:?}");
    }
    let longest = "t".repeat(policy.max_text_chars);
    assert!(valid_text(&longest, Some(&policy)));
    assert!(!valid_text(&format!("{longest}t"), Some(&policy)));
    assert!(valid_text(&format!("{longest}t"), None));
}

#[test]
fn language_tags_are_checked() {
    let policy = policy();
    for tag in ["fr", "pt-BR", "en"] {
        assert!(valid_language(tag, Some(&policy)), "{tag}");
    }
    let longest = "a".repeat(policy.max_language_chars);
    assert!(valid_language(&longest, Some(&policy)));
    for tag in ["", "1fr", "fr-", "fr--x", "-fr", "fr_FR", "fr x"] {
        assert!(!valid_language(tag, Some(&policy)), "{tag}");
    }
    let too_long = "a".repeat(policy.max_language_chars + 1);
    assert_eq!(too_long.len(), 21);
    assert!(!valid_language(&too_long, Some(&policy)));
    assert!(valid_language(&too_long, None));
}

#[test]
fn keys_follow_the_grammar() {
    for key in [
        "greetings.hello",
        "core.welcome",
        "weather_notes.rain",
        "a.b.c",
        "a1.2",
    ] {
        assert!(valid_key(key), "{key}");
    }
    for key in [
        "",
        "greetings",
        "Greetings.hello",
        "1a.b",
        "_a.b",
        "a..b",
        "a.",
        ".a",
        "a.B",
        "a-b.c",
        "a.b c",
    ] {
        assert!(!valid_key(key), "{key}");
    }
    assert_eq!(namespace("weather-notes"), "weather_notes");
    assert_eq!(namespace("greetings"), "greetings");
}

#[test]
fn placeholders_are_found_and_rendered() {
    let found: Vec<_> = placeholders("Hello, {name}, {name} and {Other} {x1} {} {a b} {")
        .into_iter()
        .collect();
    assert_eq!(found, ["name", "x1"]);
    assert_eq!(
        placeholders("{{name}}").into_iter().collect::<Vec<_>>(),
        ["name"]
    );

    let mut parameters = Map::new();
    parameters.insert("name".into(), json!("Ada"));
    parameters.insert("count".into(), json!(3));
    parameters.insert("ratio".into(), json!(1.5));
    parameters.insert("flag".into(), json!(true));
    assert_eq!(
        render_map("Hello, {name}: {count} at {ratio}, {flag}.", &parameters),
        "Hello, Ada: 3 at 1.5, true."
    );
    assert_eq!(
        render_map("{unknown} {name} {Name} {a b} {name", &parameters),
        "{unknown} Ada {Name} {a b} {name"
    );
    assert_eq!(render_map("{{name}} } {", &parameters), "{Ada} } {");
    assert_eq!(
        render("{name}, {name}!", &|name| (name == "name")
            .then(|| "Ada".into())),
        "Ada, Ada!"
    );
}

#[test]
fn a_trusted_pack_has_no_caps_but_keeps_its_checks() {
    let long = "t".repeat(policy().max_text_chars * 100);
    let json = pack_json("en", &json!({"core.welcome": format!("{long}\u{202E}")}));
    assert!(json.len() > policy().max_pack_bytes);
    parse_trusted(&json).expect("a trusted pack is read without caps");
    assert_eq!(code(shipped(&json)), "too_large");
    assert_eq!(
        parse_trusted(
            r#"{"language": "en", "name": "E", "direction": "ltr",
                "strings": {"core.welcome": "A", "core.welcome": "B"}}"#
        ),
        Err(PackError::DuplicateKey {
            key: "core.welcome".into()
        })
    );
    assert_eq!(
        code(parse_trusted(&pack_json(
            "en",
            &json!({"core.welcome": "a\nb"})
        ))),
        "invalid_text"
    );
}

#[test]
fn a_policy_with_a_zero_limit_is_refused() {
    policy().check().expect("the test policy is valid");
    let zero = [
        (
            "max_pack_bytes",
            PackPolicy {
                max_pack_bytes: 0,
                ..policy()
            },
        ),
        (
            "max_text_chars",
            PackPolicy {
                max_text_chars: 0,
                ..policy()
            },
        ),
        (
            "max_name_chars",
            PackPolicy {
                max_name_chars: 0,
                ..policy()
            },
        ),
        (
            "max_language_chars",
            PackPolicy {
                max_language_chars: 0,
                ..policy()
            },
        ),
    ];
    for (field, policy) in zero {
        let error = policy.check().expect_err("a zero limit is refused");
        assert_eq!(error, PackError::LimitZero { field });
        assert_eq!(error.code(), "limit_zero");
    }
}

#[test]
fn an_upload_keeps_what_it_can() {
    let uploaded = upload(
        &json!({
            "language": "fr",
            "name": "  Français  ",
            "direction": "ltr",
            "comment": "an unknown field is ignored",
            "strings": {
                "greetings.hello": "Bonjour, {name}.",
                "greetings.unknown": "Inconnu.",
                "greetings.bye": "   ",
                "core.welcome": "Bienvenue, {name}.",
            }
        }),
        &policy(),
    )
    .expect("the upload is read");
    assert_eq!(uploaded.pack.language, "fr");
    assert_eq!(uploaded.pack.name, "Français");
    assert_eq!(uploaded.pack.direction, Direction::Ltr);
    assert_eq!(
        uploaded.pack.strings.keys().collect::<Vec<_>>(),
        ["greetings.hello"]
    );
    assert_eq!(uploaded.summary.translated, 1);
    assert_eq!(uploaded.summary.total, 3);
    assert_eq!(uploaded.summary.ignored, 3);
}

#[test]
fn an_upload_ignores_a_repeated_key_and_non_strings() {
    let json = r#"{"language": "fr", "name": "Français", "direction": "ltr", "strings": {
        "greetings.hello": "Bonjour, {name}.",
        "greetings.hello": "Salut, {name}.",
        "greetings.bye": 7,
        "core.welcome": "Bienvenue, {name}, à {place}."
    }}"#;
    let uploaded = parse_upload(json, &policy(), &catalog()).expect("the upload is read");
    assert_eq!(
        uploaded.pack.strings.keys().collect::<Vec<_>>(),
        ["core.welcome"]
    );
    assert_eq!(uploaded.summary.translated, 1);
    assert_eq!(uploaded.summary.ignored, 3);
}

#[test]
fn an_upload_ignores_bidi_controls_only_when_the_policy_refuses_them() {
    let json = json!({"language": "fr", "name": "Français", "direction": "rtl",
        "strings": {"greetings.bye": "\u{2067}Au revoir\u{2069}"}});
    let refused = upload(&json, &policy()).expect("the upload is read");
    assert_eq!(refused.summary.translated, 0);
    assert_eq!(refused.summary.ignored, 1);
    let kept = upload(&json, &lenient_policy()).expect("the upload is read");
    assert_eq!(kept.summary.translated, 1);
    assert_eq!(kept.summary.ignored, 0);
    assert_eq!(kept.pack.direction, Direction::Rtl);
}

#[test]
fn an_upload_is_refused_only_on_its_identity() {
    let small = PackPolicy {
        max_pack_bytes: 10,
        ..policy()
    };
    assert_eq!(
        upload(&json!({"language": "fr", "name": "Français"}), &small)
            .expect_err("too large")
            .code(),
        "too_large"
    );
    assert_eq!(
        parse_upload("{oops", &policy(), &catalog())
            .expect_err("not JSON")
            .code(),
        "not_json"
    );
    assert_eq!(upload_code(&json!([])), "invalid_language");
    assert_eq!(upload_code(&json!({"name": "F"})), "invalid_language");
    assert_eq!(upload_code(&json!({"language": 7})), "invalid_language");
    assert_eq!(
        upload_code(&json!({"language": "fr--x"})),
        "invalid_language"
    );
    assert_eq!(
        upload(&json!({"language": "EN"}), &policy()),
        Err(PackError::ReplacesBase {
            language: "EN".into()
        })
    );
    assert_eq!(upload_code(&json!({"language": "fr"})), "invalid_name");
    assert_eq!(
        upload_code(&json!({"language": "fr", "name": "\u{202E}F"})),
        "invalid_name"
    );
    assert_eq!(
        upload(
            &json!({"language": "fr", "name": "Français", "strings": {}}),
            &policy()
        ),
        Err(PackError::InvalidDirection {
            language: "fr".into()
        })
    );
    assert_eq!(
        upload_code(&json!({"language": "fr", "name": "F", "direction": "up", "strings": {}})),
        "invalid_direction"
    );
    assert_eq!(
        upload_code(&json!({"language": "fr", "name": "F", "direction": "ltr"})),
        "no_strings"
    );
    assert_eq!(
        upload_code(&json!({"language": "fr", "name": "F", "direction": "ltr", "strings": []})),
        "no_strings"
    );
    let repeated =
        r#"{"language": "fr", "language": "fr", "name": "F", "direction": "ltr", "strings": {}}"#;
    assert_eq!(
        parse_upload(repeated, &policy(), &catalog())
            .expect_err("a repeated language")
            .code(),
        "invalid_language"
    );

    let empty = upload(
        &json!({"language": "fr", "name": "F", "direction": "ltr", "strings": {}}),
        &policy(),
    )
    .expect("an empty strings object is accepted");
    assert_eq!(empty.summary.translated, 0);
    assert_eq!(empty.summary.ignored, 0);
    assert_eq!(empty.summary.total, 3);
}

#[test]
fn errors_name_what_they_are_about() {
    let incomplete = PackError::Incomplete {
        owner: Owner::Module("greetings"),
        language: "fr".into(),
        missing: (0..25).map(|n| format!("greetings.k{n:02}")).collect(),
        extra: vec!["greetings.extra".into()],
    };
    let text = incomplete.to_string();
    assert!(text.contains("the module greetings"), "{text}");
    assert!(text.contains("greetings.k19"), "{text}");
    assert!(!text.contains("greetings.k20"), "{text}");
    assert!(text.contains("and 5 more"), "{text}");
    assert!(text.contains("extra: greetings.extra"), "{text}");
    assert_eq!(
        PackError::OutsideNamespace {
            owner: Owner::Core,
            key: "trio.x".into()
        }
        .to_string(),
        "The key trio.x of the core is outside its namespace"
    );
}
