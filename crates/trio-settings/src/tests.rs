//! Tests of the declarations, seals, variable checks, and resolution, with made-up
//! configurations only.

use super::*;

/// The release check of the made-up configuration: a release greets with `Welcome`.
fn greets_with_welcome(seal: &Seal) -> Result<(), String> {
    if seal.value("ACME_GREETING") == Some("Welcome") {
        Ok(())
    } else {
        Err("a made-up release greets with Welcome".to_owned())
    }
}

const GREETING: Setting = Setting {
    name: "GREETING",
    description: "Greeting shown on the first page",
    kind: Kind::Text,
    presence: Presence::Optional,
    sealing: Sealing::Release,
};

const MADE_UP_TOKEN: Setting = Setting {
    name: "MADE_UP_TOKEN",
    description: "Token made up for the tests",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Secret,
};

const COLOUR: Setting = Setting {
    name: "COLOUR",
    description: "Colour made up for the tests",
    kind: Kind::OneOf(&["red", "green"]),
    presence: Presence::Optional,
    sealing: Sealing::Allowed,
};

const SHADES: Setting = Setting {
    name: "SHADES",
    description: "Shades made up for the tests",
    kind: Kind::WholeNumber { min: 3, max: 8 },
    presence: Presence::Optional,
    sealing: Sealing::Allowed,
};

const ECHO: Setting = Setting {
    name: "ECHO",
    description: "Echo address made up for the tests",
    kind: Kind::SocketAddress,
    presence: Presence::Optional,
    sealing: Sealing::Allowed,
};

/// A made-up configuration with every kind, both options on, and one ignored prefix.
fn configuration() -> Configuration {
    Configuration {
        env_prefix: "ACME",
        settings: &[GREETING, MADE_UP_TOKEN, COLOUR, SHADES, ECHO],
        unknown_variables: Some(UnknownVariablePolicy {
            ignored_prefixes: &["SCRATCH_"],
        }),
        sealing: Some(SealPolicy {
            release_check: greets_with_welcome,
        }),
    }
}

/// The made-up configuration with these settings instead.
fn with_settings(settings: Vec<Setting>) -> Configuration {
    Configuration {
        settings: settings.leak(),
        ..configuration()
    }
}

/// `text` for the rest of the test run.
fn leak(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}

/// A seal with this mode and these values, its digest computed.
fn seal(mode: SealMode, settings: &[(&str, &str)]) -> Seal {
    let mut settings: Vec<(&'static str, &'static str)> = settings
        .iter()
        .map(|(name, value)| (leak(name), leak(value)))
        .collect();
    settings.sort_unstable();
    Seal {
        mode,
        digest: leak(&Seal::digest_of(mode, &settings)),
        settings: settings.leak(),
    }
}

/// Reads variables from `variables` alone.
fn reading(
    variables: &[(&'static str, &'static str)],
) -> impl Fn(&str) -> Result<Option<String>, String> + use<> {
    let variables = variables.to_vec();
    move |name| {
        Ok(variables
            .iter()
            .find(|(variable, _)| *variable == name)
            .map(|(_, value)| (*value).to_owned()))
    }
}

#[test]
fn a_configuration_that_holds_together_has_no_problems() {
    assert_eq!(configuration().problems(), Vec::<String>::new());
    let off = Configuration {
        env_prefix: "ACME",
        settings: &[],
        unknown_variables: None,
        sealing: None,
    };
    assert_eq!(off.problems(), Vec::<String>::new());
}

#[test]
fn every_declaration_problem_is_named() {
    let setting = |name: &'static str, kind: Kind| Setting {
        name,
        kind,
        ..COLOUR
    };
    let cases: Vec<(Configuration, &str)> = vec![
        (
            Configuration {
                env_prefix: "acme",
                ..configuration()
            },
            "the profile's environment prefix \"acme\" must be an uppercase ASCII letter, then \
             uppercase ASCII letters, digits, and underscores",
        ),
        (
            with_settings(vec![setting("greeting", Kind::Text)]),
            "the setting name \"greeting\" must be an uppercase ASCII letter, then uppercase \
             ASCII letters, digits, and underscores",
        ),
        (
            with_settings(vec![GREETING, COLOUR, GREETING]),
            "the configuration declares GREETING twice",
        ),
        (
            with_settings(vec![setting("BIND_ADDR", Kind::Text)]),
            "the setting BIND_ADDR is one of Trio's own variables, which Trio declares itself",
        ),
        (
            with_settings(vec![setting("SEAL_FILE", Kind::Text)]),
            "the setting SEAL_FILE would hide the variable that names the build's seal file",
        ),
        (
            with_settings(vec![setting("SCRATCH_GREETING", Kind::Text)]),
            "the setting SCRATCH_GREETING starts with the ignored prefix SCRATCH_",
        ),
        (
            with_settings(vec![Setting {
                description: " ",
                ..COLOUR
            }]),
            "the setting COLOUR has no description",
        ),
        (
            with_settings(vec![setting("COLOUR", Kind::OneOf(&[]))]),
            "the setting COLOUR allows no value",
        ),
        (
            with_settings(vec![setting("COLOUR", Kind::OneOf(&["red", "red"]))]),
            "the setting COLOUR lists \"red\" twice",
        ),
        (
            with_settings(vec![setting("COLOUR", Kind::OneOf(&["dark red"]))]),
            "the setting COLOUR lists \"dark red\", which is empty or holds a space, a comma, \
             or a control character",
        ),
        (
            with_settings(vec![setting("COLOUR", Kind::OneOf(&["red,green"]))]),
            "the setting COLOUR lists \"red,green\", which is empty or holds a space, a comma, \
             or a control character",
        ),
        (
            with_settings(vec![setting("COLOUR", Kind::OneOf(&[""]))]),
            "the setting COLOUR lists \"\", which is empty or holds a space, a comma, or a \
             control character",
        ),
        (
            with_settings(vec![setting(
                "SHADES",
                Kind::WholeNumber { min: 8, max: 3 },
            )]),
            "the setting SHADES allows no whole number: 8 is above 3",
        ),
        (
            Configuration {
                sealing: None,
                ..configuration()
            },
            "the setting GREETING must be sealed in a release, but the profile does not seal \
             its configuration",
        ),
        (
            Configuration {
                unknown_variables: Some(UnknownVariablePolicy {
                    ignored_prefixes: &["SCRATCH"],
                }),
                ..configuration()
            },
            "the ignored prefix \"SCRATCH\" must be an uppercase ASCII letter, then uppercase \
             ASCII letters, digits, and underscores, ending with an underscore",
        ),
        (
            Configuration {
                unknown_variables: Some(UnknownVariablePolicy {
                    ignored_prefixes: &["scratch_"],
                }),
                ..configuration()
            },
            "the ignored prefix \"scratch_\" must be an uppercase ASCII letter, then uppercase \
             ASCII letters, digits, and underscores, ending with an underscore",
        ),
        (
            Configuration {
                unknown_variables: Some(UnknownVariablePolicy {
                    ignored_prefixes: &["SCRATCH_", "SPARE_", "SCRATCH_"],
                }),
                ..configuration()
            },
            "the ignored prefix SCRATCH_ is listed twice",
        ),
    ];
    for (configuration, expected) in cases {
        assert_eq!(configuration.problems(), vec![expected.to_owned()]);
    }
    // Without the refusal no prefix is ignored, so a setting may start with any.
    let unrefused = Configuration {
        unknown_variables: None,
        ..with_settings(vec![Setting {
            name: "SCRATCH_GREETING",
            ..COLOUR
        }])
    };
    assert_eq!(unrefused.problems(), Vec::<String>::new());
}

#[test]
fn the_canonical_texts_and_digests_are_pinned() {
    assert_eq!(
        configuration().canonical_text(),
        "trio declarations 1\n\
         prefix ACME\n\
         setting GREETING text optional release\n\
         setting MADE_UP_TOKEN text required secret\n\
         setting COLOUR one-of:red,green optional allowed\n\
         setting SHADES whole-number:3..8 optional allowed\n\
         setting ECHO socket-address optional allowed\n\
         unknown-variables refused SCRATCH_\n\
         sealing on\n"
    );
    let off = Configuration {
        env_prefix: "ACME",
        settings: &[],
        unknown_variables: None,
        sealing: None,
    };
    assert_eq!(
        off.canonical_text(),
        "trio declarations 1\nprefix ACME\nunknown-variables off\nsealing off\n"
    );
    let values = [("ACME_SHADES", "4"), ("ACME_GREETING", "Welcome")];
    assert_eq!(
        seal_text(SealMode::Release, &values),
        "trio seal 1\nmode release\nACME_GREETING=Welcome\nACME_SHADES=4\n"
    );
    assert_eq!(
        seal_text(SealMode::Development, &[]),
        "trio seal 1\nmode development\n"
    );
    assert_eq!(
        configuration().digest(),
        "sha256:965329f20b66ba03d555bf2182b746d0082bc07bbc90dff02bc5a2d2d0f5faeb"
    );
    assert_eq!(
        Seal::digest_of(SealMode::Release, &values),
        "sha256:0d39049c33ad1494fd2706ffb60f978f047ebfcd363ee55e7070d2b3efa5bed7"
    );
    // The hex encoding agrees with a published SHA-256 test vector.
    assert_eq!(
        sha256_text("abc"),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn the_seal_digest_does_not_depend_on_the_order_of_its_values() {
    let one = Seal::digest_of(
        SealMode::Release,
        &[("ACME_GREETING", "Welcome"), ("ACME_SHADES", "4")],
    );
    let other = Seal::digest_of(
        SealMode::Release,
        &[("ACME_SHADES", "4"), ("ACME_GREETING", "Welcome")],
    );
    assert_eq!(one, other);
    assert_ne!(
        one,
        Seal::digest_of(
            SealMode::Development,
            &[("ACME_GREETING", "Welcome"), ("ACME_SHADES", "4")],
        )
    );
    assert_ne!(
        one,
        Seal::digest_of(
            SealMode::Release,
            &[("ACME_GREETING", "Welcome!"), ("ACME_SHADES", "4")],
        )
    );
}

#[test]
fn the_declarations_digest_follows_what_is_read_but_not_the_descriptions() {
    let digest = configuration().digest();
    let changed = [
        Setting {
            kind: Kind::OneOf(&["red", "blue"]),
            ..COLOUR
        },
        Setting {
            presence: Presence::Required,
            ..COLOUR
        },
        Setting {
            sealing: Sealing::Secret,
            ..COLOUR
        },
    ];
    for colour in changed {
        let other = with_settings(vec![GREETING, MADE_UP_TOKEN, colour, SHADES, ECHO]);
        assert_ne!(other.digest(), digest, "{colour:?}");
    }
    let described = with_settings(vec![
        GREETING,
        MADE_UP_TOKEN,
        Setting {
            description: "Colour described otherwise",
            ..COLOUR
        },
        SHADES,
        ECHO,
    ]);
    assert_eq!(described.digest(), digest);
    let unrefused = Configuration {
        unknown_variables: None,
        ..configuration()
    };
    assert_ne!(unrefused.digest(), digest);
}

#[test]
fn the_environment_cannot_change_a_sealed_variable_and_unknown_ones_are_refused() {
    let configuration = configuration();
    let sealed = seal(SealMode::Development, &[("ACME_GREETING", "Welcome")]);
    let check = |seal: Option<&Seal>, names: &[&str]| {
        check_variables(
            &configuration,
            seal,
            &["BIND_ADDR", "LOG"],
            &mut names.iter().copied(),
        )
    };
    assert_eq!(
        check(Some(&sealed), &["ACME_GREETING"]),
        Err("ACME_GREETING is set, but this build seals it; unset it".to_owned())
    );
    assert_eq!(
        check(None, &["ACME_SURPRISE"]),
        Err(
            "ACME_SURPRISE is set, but the application reads no such variable; unset it".to_owned()
        )
    );
    // What the application reads, the seal file variable, names under the ignored
    // prefix, the trusted proxies, and names outside the prefix are let through.
    let read = [
        "ACME_GREETING",
        "ACME_MADE_UP_TOKEN",
        "ACME_BIND_ADDR",
        "ACME_LOG",
        "ACME_SEAL_FILE",
        "ACME_SCRATCH_ANYTHING",
        "ACME_TRUSTED_PROXIES",
        "ACMEX_SURPRISE",
        "OTHER_SURPRISE",
        "PATH",
    ];
    assert_eq!(check(None, &read), Ok(()));
    // A Trio variable the profile does not read is unknown.
    assert_eq!(
        check(None, &["ACME_DATABASE_FILE"]),
        Err(
            "ACME_DATABASE_FILE is set, but the application reads no such variable; unset it"
                .to_owned()
        )
    );
    // The first name in sorted order wins, and a sealed name is refused as sealed.
    assert_eq!(
        check(
            Some(&sealed),
            &["ACME_SURPRISE", "ACME_GREETING", "ACME_OTHER"]
        ),
        Err("ACME_GREETING is set, but this build seals it; unset it".to_owned())
    );
    assert_eq!(
        check(None, &["ACME_SURPRISE", "ACME_OTHER"]),
        Err("ACME_OTHER is set, but the application reads no such variable; unset it".to_owned())
    );
    // Without the refusal, unknown names pass, but sealed ones are still refused.
    let unrefused = Configuration {
        unknown_variables: None,
        ..configuration
    };
    let check = |seal: Option<&Seal>, names: &[&str]| {
        check_variables(&unrefused, seal, &[], &mut names.iter().copied())
    };
    assert_eq!(
        check(None, &["ACME_SURPRISE", "ACME_SCRATCH_ANYTHING"]),
        Ok(())
    );
    assert_eq!(
        check(Some(&sealed), &["ACME_SURPRISE", "ACME_GREETING"]),
        Err("ACME_GREETING is set, but this build seals it; unset it".to_owned())
    );
}

#[test]
fn sealed_values_come_first_then_the_environment_then_nothing() {
    let configuration = configuration();
    let sealed = seal(
        SealMode::Development,
        &[("ACME_GREETING", "Sealed welcome")],
    );
    let values = SettingValues::resolve(
        &configuration,
        Some(&sealed),
        &reading(&[
            ("ACME_GREETING", "From the environment"),
            ("ACME_MADE_UP_TOKEN", "  made-up-token  "),
            ("ACME_COLOUR", " green"),
        ]),
    )
    .unwrap();
    assert_eq!(values.value(&GREETING), Some("Sealed welcome"));
    // Environment values are trimmed.
    assert_eq!(values.value(&MADE_UP_TOKEN), Some("made-up-token"));
    assert_eq!(values.value(&COLOUR), Some("green"));
    // An optional setting without a value has none.
    assert_eq!(values.value(&SHADES), None);
    assert_eq!(values.value(&ECHO), None);
    // A setting the configuration does not declare has none either.
    let undeclared = Setting {
        name: "UNDECLARED",
        ..COLOUR
    };
    assert_eq!(values.value(&undeclared), None);
    // Without the seal, the environment's value.
    let values = SettingValues::resolve(
        &configuration,
        None,
        &reading(&[
            ("ACME_GREETING", "From the environment"),
            ("ACME_MADE_UP_TOKEN", "made-up-token"),
            ("ACME_SHADES", "8"),
            ("ACME_ECHO", "127.0.0.1:1"),
        ]),
    )
    .unwrap();
    assert_eq!(values.value(&GREETING), Some("From the environment"));
    assert_eq!(values.value(&SHADES), Some("8"));
    assert_eq!(values.value(&ECHO), Some("127.0.0.1:1"));
    // A required setting without a value stops the start.
    let error = SettingValues::resolve(&configuration, None, &reading(&[])).unwrap_err();
    assert_eq!(
        error,
        "set ACME_MADE_UP_TOKEN (Token made up for the tests)"
    );
    // So does an error reading the environment.
    let error = SettingValues::resolve(&configuration, None, &|name| {
        Err(format!("{name} is not valid Unicode"))
    })
    .unwrap_err();
    assert_eq!(error, "ACME_GREETING is not valid Unicode");
}

#[test]
fn a_value_must_fit_its_kind() {
    let configuration = configuration();
    let token = ("ACME_MADE_UP_TOKEN", "made-up-token");
    for (variable, expected) in [
        (("ACME_GREETING", "   "), "ACME_GREETING cannot be empty"),
        (
            ("ACME_COLOUR", "blue"),
            "ACME_COLOUR must be one of: red, green",
        ),
        (
            ("ACME_COLOUR", "Red"),
            "ACME_COLOUR must be one of: red, green",
        ),
        (
            ("ACME_SHADES", "9"),
            "ACME_SHADES must be a whole number from 3 to 8",
        ),
        (
            ("ACME_SHADES", "2"),
            "ACME_SHADES must be a whole number from 3 to 8",
        ),
        (
            ("ACME_SHADES", "+4"),
            "ACME_SHADES must be a whole number from 3 to 8",
        ),
        (
            ("ACME_SHADES", "four"),
            "ACME_SHADES must be a whole number from 3 to 8",
        ),
        (
            ("ACME_ECHO", "localhost"),
            "ACME_ECHO must be a socket address such as 127.0.0.1:8000",
        ),
        (
            ("ACME_GREETING", "Wel\u{7}come"),
            "ACME_GREETING holds a control character",
        ),
    ] {
        let error =
            SettingValues::resolve(&configuration, None, &reading(&[token, variable])).unwrap_err();
        assert_eq!(error, expected, "{variable:?}");
    }
    // The bounds themselves fit.
    for shades in ["3", "8"] {
        let values = SettingValues::resolve(
            &configuration,
            None,
            &reading(&[token, ("ACME_SHADES", shades)]),
        )
        .unwrap();
        assert_eq!(values.value(&SHADES), Some(shades));
    }
}

#[test]
fn debug_output_hides_secret_values() {
    let values = SettingValues::resolve(
        &configuration(),
        None,
        &reading(&[
            ("ACME_GREETING", "Welcome"),
            ("ACME_MADE_UP_TOKEN", "made-up-token-value"),
        ]),
    )
    .unwrap();
    let printed = format!("{values:?}");
    assert!(!printed.contains("made-up-token-value"), "{printed}");
    assert!(printed.contains("MADE_UP_TOKEN: <secret>"), "{printed}");
    assert!(printed.contains("GREETING: \"Welcome\""), "{printed}");
}

#[test]
fn a_seal_holds_only_what_the_application_reads_and_no_secret() {
    let configuration = configuration();
    let problems = |settings: &[(&str, &str)], read: Option<&[&str]>| {
        seal_problems(&configuration, &seal(SealMode::Development, settings), read)
    };
    let none = Vec::<String>::new();
    assert_eq!(
        problems(&[("ACME_SURPRISE", "1")], None),
        vec!["ACME_SURPRISE is not a variable this application reads".to_owned()]
    );
    assert_eq!(
        problems(&[("ACME_SEAL_FILE", "/seals/development.toml")], None),
        vec!["ACME_SEAL_FILE is not a variable this application reads".to_owned()]
    );
    // At build time any of Trio's own variables is accepted; at start, only those the
    // profile reads.
    let trios: &[&str] = &["BIND_ADDR", "LOG"];
    assert_eq!(
        problems(&[("ACME_DATABASE_FILE", "records.redb")], None),
        none
    );
    assert_eq!(
        problems(&[("ACME_DATABASE_FILE", "records.redb")], Some(trios)),
        vec!["ACME_DATABASE_FILE is not a variable this application reads".to_owned()]
    );
    assert_eq!(problems(&[("ACME_LOG", "warn")], Some(trios)), none);
    // A secret is refused without its value, the application's and Trio's alike.
    for name in [
        "ACME_MADE_UP_TOKEN",
        "ACME_DATABASE_URL",
        "ACME_OIDC_CLIENT_SECRET",
    ] {
        let found = problems(&[(name, "made-up-sealed-secret")], None);
        assert_eq!(
            found,
            vec![format!(
                "{name} is a secret, which a seal may not hold, since anyone with the program \
                 could read it; set it in the environment"
            )]
        );
        assert!(!found[0].contains("made-up-sealed-secret"));
    }
    assert_eq!(
        problems(&[("OTHER_GREETING", "Welcome")], None),
        vec!["OTHER_GREETING does not start with ACME_".to_owned()]
    );
    // Values are checked exactly as written.
    let spaces = "ACME_GREETING has spaces around its value; a seal holds each value exactly \
                  as the program uses it";
    for (value, expected) in [
        (" Welcome", spaces),
        ("Welcome ", spaces),
        ("", "ACME_GREETING cannot be empty"),
        ("Wel\ncome", "ACME_GREETING holds a control character"),
    ] {
        assert_eq!(
            problems(&[("ACME_GREETING", value)], None),
            vec![expected.to_owned()],
            "{value:?}"
        );
    }
    assert_eq!(
        problems(
            &[
                ("ACME_COLOUR", "blue"),
                ("ACME_SHADES", "12"),
                ("ACME_ECHO", "nowhere")
            ],
            None
        ),
        vec![
            "ACME_COLOUR must be one of: red, green".to_owned(),
            "ACME_ECHO must be a socket address such as 127.0.0.1:8000".to_owned(),
            "ACME_SHADES must be a whole number from 3 to 8".to_owned(),
        ]
    );
    assert_eq!(
        problems(&[("ACME_BIND_ADDR", "everywhere")], None),
        vec!["ACME_BIND_ADDR must be a socket address such as 127.0.0.1:8000".to_owned()]
    );
}

#[test]
fn a_release_seal_holds_its_release_settings_and_passes_the_profiles_check() {
    let configuration = configuration();
    let problems = |mode: SealMode, settings: &[(&str, &str)]| {
        seal_problems(&configuration, &seal(mode, settings), None)
    };
    let none = Vec::<String>::new();
    assert_eq!(
        problems(SealMode::Release, &[]),
        vec!["a release seal must hold ACME_GREETING".to_owned()]
    );
    // The profile's check, verbatim, once everything else passes.
    assert_eq!(
        problems(SealMode::Release, &[("ACME_GREETING", "Hello")]),
        vec!["a made-up release greets with Welcome".to_owned()]
    );
    assert_eq!(
        problems(SealMode::Release, &[("ACME_GREETING", "Welcome")]),
        none
    );
    // The check does not run while anything else is wrong.
    assert_eq!(
        problems(
            SealMode::Release,
            &[("ACME_GREETING", "Hello"), ("ACME_SURPRISE", "1")]
        ),
        vec!["ACME_SURPRISE is not a variable this application reads".to_owned()]
    );
    // A development seal need hold nothing, and the profile does not check it.
    assert_eq!(problems(SealMode::Development, &[]), none);
    assert_eq!(
        problems(SealMode::Development, &[("ACME_GREETING", "Hello")]),
        none
    );
}

#[test]
fn a_secret_is_never_taken_from_a_seal() {
    let sealed = seal(
        SealMode::Development,
        &[("ACME_MADE_UP_TOKEN", "made-up-sealed-secret")],
    );
    let error = SettingValues::resolve(&configuration(), Some(&sealed), &reading(&[])).unwrap_err();
    assert!(
        error.starts_with("ACME_MADE_UP_TOKEN is a secret"),
        "{error}"
    );
    assert!(!error.contains("made-up-sealed-secret"), "{error}");
}

#[test]
fn the_kinds_and_choices_display_as_the_canonical_text_writes_them() {
    assert_eq!(Kind::Text.to_string(), "text");
    assert_eq!(
        Kind::OneOf(&["red", "green"]).to_string(),
        "one-of:red,green"
    );
    assert_eq!(
        Kind::WholeNumber { min: 3, max: 8 }.to_string(),
        "whole-number:3..8"
    );
    assert_eq!(Kind::SocketAddress.to_string(), "socket-address");
    assert_eq!(Presence::Required.to_string(), "required");
    assert_eq!(Presence::Optional.to_string(), "optional");
    assert_eq!(Sealing::Secret.to_string(), "secret");
    assert_eq!(Sealing::Allowed.to_string(), "allowed");
    assert_eq!(Sealing::Release.to_string(), "release");
    assert_eq!(SealMode::Development.to_string(), "development");
    assert_eq!(SealMode::Release.to_string(), "release");
}

#[test]
fn trios_own_variables_are_never_release_settings() {
    for setting in variables::ALL {
        assert_ne!(setting.sealing, Sealing::Release, "{setting:?}");
        assert!(!setting.description.is_empty(), "{setting:?}");
    }
    assert_eq!(variables::DATABASE_URL.sealing, Sealing::Secret);
    assert_eq!(variables::OIDC_CLIENT_SECRET.sealing, Sealing::Secret);
}

#[cfg(feature = "testing")]
#[test]
fn a_test_stamp_computes_both_digests_and_sorts() {
    let configuration = configuration();
    let stamp = testing::stamp(
        &configuration,
        Some("0123456789abcdef0123456789abcdef01234567"),
        &["postgres", "embedded"],
        Some((
            SealMode::Release,
            &[("ACME_SHADES", "4"), ("ACME_GREETING", "Welcome")],
        )),
    );
    assert_eq!(stamp.features, &["embedded", "postgres"]);
    assert_eq!(stamp.declarations_digest, configuration.digest());
    let seal = stamp.seal.unwrap();
    assert_eq!(
        seal.settings,
        &[("ACME_GREETING", "Welcome"), ("ACME_SHADES", "4")]
    );
    assert_eq!(seal.digest, Seal::digest_of(seal.mode, seal.settings));
}

#[cfg(feature = "build")]
mod build {
    use super::*;
    use crate::build::{parse_seal, revision_from_lockfile, stamp_source};

    const PATH: &str = "/seals/made-up.toml";

    fn parsed(text: &str) -> Result<Seal, Vec<String>> {
        parse_seal(&configuration(), PATH, text)
    }

    fn refused(text: &str) -> Vec<String> {
        parsed(text).unwrap_err()
    }

    #[test]
    fn a_seal_file_parses_into_a_sorted_seal_with_its_digest() {
        let seal = parsed(
            "[seal]\nmode = \"release\"\n\n[settings]\nACME_SHADES = \"4\"\n\
             ACME_GREETING = \"Welcome\"\n",
        )
        .unwrap();
        assert_eq!(seal.mode, SealMode::Release);
        assert_eq!(
            seal.settings,
            &[("ACME_GREETING", "Welcome"), ("ACME_SHADES", "4")]
        );
        assert_eq!(seal.digest, Seal::digest_of(seal.mode, seal.settings));
        // [settings] may be left out.
        let seal = parsed("[seal]\nmode = \"development\"\n").unwrap();
        assert_eq!(seal.mode, SealMode::Development);
        assert!(seal.settings.is_empty());
    }

    #[test]
    fn a_seal_file_in_another_format_is_refused_without_repeating_it() {
        let broken = refused(
            "[seal]\nmode = \"release\"\n[settings]\n\
             ACME_GREETING = \"made-up-secret-on-a-broken-line\n",
        );
        assert_eq!(
            broken,
            vec![format!("{PATH} is not valid TOML: the error is on line 4")]
        );
        assert!(!broken[0].contains("made-up-secret"), "{broken:?}");
        let no_seal = format!("{PATH} must hold a [seal] table with the mode");
        let mode = format!("{PATH}: the mode must be \"development\" or \"release\"");
        let belongs = |key: &str| {
            format!(
                "{PATH}: {key} does not belong in a seal file, which holds [seal] with the mode \
                 and [settings] only"
            )
        };
        for (text, expected) in [
            ("[settings]\nACME_GREETING = \"Welcome\"\n", no_seal.clone()),
            ("seal = \"release\"\n", no_seal.clone()),
            ("[seal]\n", no_seal),
            ("[seal]\nmode = \"production\"\n", mode.clone()),
            ("[seal]\nmode = 1\n", mode),
            (
                "comment = \"made up\"\n[seal]\nmode = \"release\"\n",
                belongs("comment"),
            ),
            (
                "[seal]\nmode = \"development\"\nlabel = \"made up\"\n",
                belongs("seal.label"),
            ),
            (
                "[seal]\nmode = \"development\"\n[settings]\nACME_SHADES = 4\n",
                format!("{PATH}: the value of ACME_SHADES must be a string"),
            ),
            (
                "settings = \"none\"\n[seal]\nmode = \"development\"\n",
                format!("{PATH}: [settings] must be a table"),
            ),
        ] {
            assert_eq!(refused(text), vec![expected], "{text}");
        }
    }

    #[test]
    fn a_seal_file_is_checked_against_the_declarations() {
        let problems = refused(
            "[seal]\nmode = \"release\"\n[settings]\nACME_GREETING = \"Welcome\"\n\
             ACME_MADE_UP_TOKEN = \"made-up-sealed-secret\"\nACME_SURPRISE = \"1\"\n\
             OTHER_GREETING = \"Welcome\"\nACME_SHADES = \" 4\"\n",
        );
        assert_eq!(
            problems,
            vec![
                format!(
                    "{PATH}: ACME_MADE_UP_TOKEN is a secret, which a seal may not hold, since \
                     anyone with the program could read it; set it in the environment"
                ),
                format!(
                    "{PATH}: ACME_SHADES has spaces around its value; a seal holds each value \
                     exactly as the program uses it"
                ),
                format!("{PATH}: ACME_SURPRISE is not a variable this application reads"),
                format!("{PATH}: OTHER_GREETING does not start with ACME_"),
            ]
        );
        assert!(
            problems
                .iter()
                .all(|problem| !problem.contains("made-up-sealed-secret")),
            "{problems:?}"
        );
        assert_eq!(
            refused("[seal]\nmode = \"release\"\n"),
            vec![format!("{PATH}: a release seal must hold ACME_GREETING")]
        );
        assert_eq!(
            refused("[seal]\nmode = \"release\"\n[settings]\nACME_GREETING = \"Hello\"\n"),
            vec![format!("{PATH}: a made-up release greets with Welcome")]
        );
        // Any of Trio's own variables may be sealed at build time.
        let seal = parsed(
            "[seal]\nmode = \"development\"\n[settings]\n\
             ACME_DATABASE_FILE = \"records.redb\"\n",
        )
        .unwrap();
        assert_eq!(seal.value("ACME_DATABASE_FILE"), Some("records.redb"));
    }

    const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER_REVISION: &str = "89abcdef0123456789abcdef0123456789abcdef";

    /// A made-up `Cargo.lock` with these packages and their sources.
    fn lockfile(packages: &[(&str, Option<&str>)]) -> String {
        let mut text = "version = 4\n".to_owned();
        for (name, source) in packages {
            text.push_str(&format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
            ));
            if let Some(source) = source {
                text.push_str(&format!("source = \"{source}\"\n"));
            }
        }
        text
    }

    #[test]
    fn the_revision_comes_from_the_lockfile() {
        let git = format!("git+https://git.example.com/made-up/trio?rev={REVISION}#{REVISION}");
        let other = format!("git+https://git.example.com/made-up/trio#{OTHER_REVISION}");
        let registry = "registry+https://github.com/rust-lang/crates.io-index";
        assert_eq!(
            revision_from_lockfile(&lockfile(&[("trio-settings", Some(&git))])),
            Ok(Some(REVISION.to_owned()))
        );
        // Every crate from the repository at the one revision.
        assert_eq!(
            revision_from_lockfile(&lockfile(&[
                ("trio", Some(&git)),
                ("sha2", Some(registry)),
                ("trio-settings", Some(&git)),
            ])),
            Ok(Some(REVISION.to_owned()))
        );
        assert_eq!(
            revision_from_lockfile(&lockfile(&[
                ("trio-settings", Some(&git)),
                ("trio-core", Some(&other)),
            ])),
            Err(
                "Cargo.lock pins Trio's crates at more than one revision (trio-settings at \
                 0123456789ab, trio-core at 89abcdef0123); pin every crate from \
                 git+https://git.example.com/made-up/trio at one revision"
                    .to_owned()
            )
        );
        // A path or registry source, a missing package, or a value that is no revision.
        for packages in [
            vec![("trio-settings", None)],
            vec![("trio-settings", Some(registry))],
            vec![("trio", Some(git.as_str()))],
            vec![(
                "trio-settings",
                Some("git+https://git.example.com/made-up/trio#main"),
            )],
        ] {
            assert_eq!(
                revision_from_lockfile(&lockfile(&packages)),
                Ok(None),
                "{packages:?}"
            );
        }
    }

    #[test]
    fn the_stamp_source_escapes_its_strings_and_lists_the_features() {
        let configuration = configuration();
        let seal = seal(
            SealMode::Release,
            &[("ACME_GREETING", "Say \"hi\" \\ wave")],
        );
        let source = stamp_source(
            &configuration,
            &["embedded", "made-up"],
            Some(&seal),
            Some(REVISION),
        );
        assert_eq!(
            source,
            format!(
                "::trio_settings::BuildStamp {{ trio_revision: \
                 ::core::option::Option::Some(\"{REVISION}\"), features: &[\"embedded\", \
                 \"made-up\"], declarations_digest: \"{}\", seal: \
                 ::core::option::Option::Some(::trio_settings::Seal {{ mode: \
                 ::trio_settings::SealMode::Release, settings: &[(\"ACME_GREETING\", \"Say \
                 \\\"hi\\\" \\\\ wave\")], digest: \"{}\" }}) }}\n",
                configuration.digest(),
                seal.digest
            )
        );
        let bare = stamp_source(&configuration, &[], None, None);
        assert_eq!(
            bare,
            format!(
                "::trio_settings::BuildStamp {{ trio_revision: ::core::option::Option::None, \
                 features: &[], declarations_digest: \"{}\", seal: \
                 ::core::option::Option::None }}\n",
                configuration.digest()
            )
        );
    }
}
