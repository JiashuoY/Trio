//! Declared settings and sealed configuration for applications built on Trio.
//!
//! A profile declares, in one [`Configuration`], the variables its application reads
//! beside Trio's own, which Trio declares itself in [`variables`]; the prefix every
//! variable starts with; and two options, each off unless the profile turns it on:
//!
//! - [`UnknownVariablePolicy`]: a variable under the prefix that nobody reads is
//!   refused, so a misspelt name cannot silently leave a setting unset, except under
//!   the prefixes the profile names.
//! - [`SealPolicy`]: the profile's build script reads a seal file, checks it against the
//!   declarations, and embeds it in the program with its digest. The environment cannot
//!   change a sealed variable, and a release seal must pass the profile's own check.
//!
//! The program and its build script compile the same declarations file: the build
//! script calls `build::stamp` (feature `build`), which checks the declarations and the
//! seal file and writes a [`BuildStamp`] that the program includes with
//! [`build_stamp!`]. The stamp also carries Trio's revision and the profile crate's
//! Cargo features.
//!
//! A setting resolves as sealed, then from the environment, then absent: Trio adds no
//! default. A secret is never sealed, since anyone with the program could read it.
//! Values from the environment are trimmed; seal values are taken exactly as written,
//! so the seal's digest covers exactly what runs.
//!
//! The crate holds no values. The kind, presence, and secrecy of Trio's own variables
//! are facts of how Trio reads them, not policy.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write as _},
    net::SocketAddr,
    str::FromStr,
};

use sha2::{Digest, Sha256};

#[cfg(feature = "build")]
pub mod build;
#[cfg(feature = "testing")]
pub mod testing;
pub mod variables;

#[cfg(test)]
mod tests;

/// The variable naming the absolute path of the seal file a build embeds, after the
/// profile's prefix and `_`. It is read at build time only: `cargo run` and `cargo test`
/// also hand it to the program, which ignores it.
pub const SEAL_FILE_VARIABLE: &str = "SEAL_FILE";

/// A variable the application reads, after the prefix and `_`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setting {
    /// The name after the prefix and `_`, such as `GREETING`: an uppercase ASCII letter,
    /// then uppercase ASCII letters, digits, and underscores.
    pub name: &'static str,
    /// A phrase for the help, such as `Greeting shown on the first page`.
    pub description: &'static str,
    /// The values it takes.
    pub kind: Kind,
    /// Whether the application starts without it.
    pub presence: Presence,
    /// Whether a seal may, or must, hold it.
    pub sealing: Sealing,
}

/// The values a setting takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Any value that is not empty and holds no control character.
    Text,
    /// One of these values, exactly.
    OneOf(&'static [&'static str]),
    /// A whole number, written in decimal digits, from `min` to `max`.
    WholeNumber {
        /// The smallest allowed.
        min: u64,
        /// The largest allowed.
        max: u64,
    },
    /// A socket address, such as `127.0.0.1:8000`.
    SocketAddress,
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Kind::Text => formatter.write_str("text"),
            Kind::OneOf(values) => write!(formatter, "one-of:{}", values.join(",")),
            Kind::WholeNumber { min, max } => write!(formatter, "whole-number:{min}..{max}"),
            Kind::SocketAddress => formatter.write_str("socket-address"),
        }
    }
}

/// Whether the application starts without a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// It refuses to start without it.
    Required,
    /// It starts without it, and the setting has no value.
    Optional,
}

impl fmt::Display for Presence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Presence::Required => "required",
            Presence::Optional => "optional",
        })
    }
}

/// Whether a seal may, or must, hold a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealing {
    /// A seal may not hold it: anyone with the program could read it. The environment
    /// sets it.
    Secret,
    /// A seal may hold it; otherwise the environment sets it.
    Allowed,
    /// A release seal must hold it; a development seal may.
    Release,
}

impl fmt::Display for Sealing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Sealing::Secret => "secret",
            Sealing::Allowed => "allowed",
            Sealing::Release => "release",
        })
    }
}

/// What a profile declares about its configuration: the prefix of its variables, the
/// settings it reads beside Trio's own, and the two options, each off when `None`.
/// The program and its build script compile the same value.
#[derive(Clone, Copy, Debug)]
pub struct Configuration {
    /// The prefix of every variable, such as `ACME` for `ACME_BIND_ADDR`: an uppercase
    /// ASCII letter, then uppercase ASCII letters, digits, and underscores.
    pub env_prefix: &'static str,
    /// The application's own settings, in the order the help lists them. Trio declares
    /// its own variables itself; a setting may not repeat one.
    pub settings: &'static [Setting],
    /// Refusing a variable under the prefix that nobody reads; off when `None`.
    pub unknown_variables: Option<UnknownVariablePolicy>,
    /// Sealing configuration into the program at build time; off when `None`.
    pub sealing: Option<SealPolicy>,
}

/// How unknown variables are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownVariablePolicy {
    /// The prefixes, after the profile's prefix and `_`, of the variables the refusal
    /// ignores, each ending with `_` and listed once, such as `SCRATCH_` for
    /// `ACME_SCRATCH_ANYTHING`.
    pub ignored_prefixes: &'static [&'static str],
}

/// How configuration is sealed.
#[derive(Clone, Copy, Debug)]
pub struct SealPolicy {
    /// The profile's own check of a release seal, run at build time and at start once
    /// every other check of the seal passed: `Err` with a message refuses the seal.
    pub release_check: fn(&Seal) -> Result<(), String>,
}

/// Whether a seal is for development or for a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealMode {
    /// A development seal: it may leave out the settings a release must seal.
    Development,
    /// A release seal: it holds every setting declared [`Sealing::Release`] and passes
    /// the profile's release check.
    Release,
}

impl fmt::Display for SealMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            SealMode::Development => "development",
            SealMode::Release => "release",
        })
    }
}

/// Configuration sealed into the program at build time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seal {
    /// Whether it is for development or a release.
    pub mode: SealMode,
    /// The sealed values by full variable name, sorted by name in byte order.
    pub settings: &'static [(&'static str, &'static str)],
    /// `sha256:` and the lowercase hex SHA-256 of the seal's canonical text.
    pub digest: &'static str,
}

impl Seal {
    /// The sealed value of the variable `full_name`, prefix included, if the seal holds
    /// it.
    pub fn value(&self, full_name: &str) -> Option<&'static str> {
        self.settings
            .iter()
            .find(|(name, _)| *name == full_name)
            .map(|(_, value)| *value)
    }

    /// The digest of a seal with this mode and these values, in any order: `sha256:` and
    /// the lowercase hex SHA-256 of `trio seal 1`, the mode, and one `NAME=value` line
    /// per value, sorted by name.
    pub fn digest_of(mode: SealMode, settings: &[(&str, &str)]) -> String {
        sha256_text(&seal_text(mode, settings))
    }
}

/// The canonical text of a seal, which its digest is taken of.
fn seal_text(mode: SealMode, settings: &[(&str, &str)]) -> String {
    let mut sorted = settings.to_vec();
    sorted.sort_unstable();
    let mut text = format!("trio seal 1\nmode {mode}\n");
    for (name, value) in sorted {
        let _ = writeln!(text, "{name}={value}");
    }
    text
}

/// What the build step stamped into the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildStamp {
    /// The full commit of Trio's git source in `Cargo.lock`; `None` for a path or
    /// registry source.
    pub trio_revision: Option<&'static str>,
    /// The profile crate's Cargo features, sorted; empty when none.
    pub features: &'static [&'static str],
    /// The digest of the declarations the build script compiled, which must be the
    /// program's.
    pub declarations_digest: &'static str,
    /// The seal, when the profile seals its configuration.
    pub seal: Option<Seal>,
}

/// Whether `text` is an uppercase ASCII letter, then uppercase ASCII letters, digits,
/// and underscores.
fn is_name(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_uppercase())
        && characters.all(|character| {
            character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
        })
}

impl Configuration {
    /// The canonical text of the declarations, which their digest is taken of:
    /// descriptions are left out.
    pub fn canonical_text(&self) -> String {
        let mut text = format!("trio declarations 1\nprefix {}\n", self.env_prefix);
        for setting in self.settings {
            let _ = writeln!(
                text,
                "setting {} {} {} {}",
                setting.name, setting.kind, setting.presence, setting.sealing
            );
        }
        match self.unknown_variables {
            None => text.push_str("unknown-variables off\n"),
            Some(policy) => {
                text.push_str("unknown-variables refused");
                for prefix in policy.ignored_prefixes {
                    let _ = write!(text, " {prefix}");
                }
                text.push('\n');
            }
        }
        text.push_str(match self.sealing {
            None => "sealing off\n",
            Some(_) => "sealing on\n",
        });
        text
    }

    /// `sha256:` and the lowercase hex SHA-256 of [`Configuration::canonical_text`].
    pub fn digest(&self) -> String {
        sha256_text(&self.canonical_text())
    }

    /// What does not hold together in the declarations; empty when they do.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let prefix = self.env_prefix;
        if !is_name(prefix) {
            problems.push(format!(
                "the profile's environment prefix {prefix:?} must be an uppercase ASCII letter, \
                 then uppercase ASCII letters, digits, and underscores"
            ));
        }
        let ignored = self
            .unknown_variables
            .map_or(&[][..], |policy| policy.ignored_prefixes);
        let mut listed = BTreeSet::new();
        for prefix in ignored {
            if !is_name(prefix) || !prefix.ends_with('_') {
                problems.push(format!(
                    "the ignored prefix {prefix:?} must be an uppercase ASCII letter, then \
                     uppercase ASCII letters, digits, and underscores, ending with an underscore"
                ));
            }
            if !listed.insert(*prefix) {
                problems.push(format!("the ignored prefix {prefix} is listed twice"));
            }
        }
        let mut declared = BTreeSet::new();
        for setting in self.settings {
            let name = setting.name;
            if !is_name(name) {
                problems.push(format!(
                    "the setting name {name:?} must be an uppercase ASCII letter, then \
                     uppercase ASCII letters, digits, and underscores"
                ));
            }
            if !declared.insert(name) {
                problems.push(format!("the configuration declares {name} twice"));
            }
            if variables::find(name).is_some() {
                problems.push(format!(
                    "the setting {name} is one of Trio's own variables, which Trio declares \
                     itself"
                ));
            }
            if name == SEAL_FILE_VARIABLE {
                problems.push(
                    "the setting SEAL_FILE would hide the variable that names the build's seal \
                     file"
                        .to_owned(),
                );
            }
            for prefix in ignored {
                if name.starts_with(prefix) {
                    problems.push(format!(
                        "the setting {name} starts with the ignored prefix {prefix}"
                    ));
                }
            }
            if setting.description.trim().is_empty() {
                problems.push(format!("the setting {name} has no description"));
            }
            match setting.kind {
                Kind::OneOf(values) => {
                    if values.is_empty() {
                        problems.push(format!("the setting {name} allows no value"));
                    }
                    let mut listed = BTreeSet::new();
                    for value in values {
                        if !listed.insert(value) {
                            problems.push(format!("the setting {name} lists {value:?} twice"));
                        }
                        let unusable = value.is_empty()
                            || value.chars().any(|character| {
                                character.is_whitespace()
                                    || character == ','
                                    || character.is_control()
                            });
                        if unusable {
                            problems.push(format!(
                                "the setting {name} lists {value:?}, which is empty or holds a \
                                 space, a comma, or a control character"
                            ));
                        }
                    }
                }
                Kind::WholeNumber { min, max } if min > max => {
                    problems.push(format!(
                        "the setting {name} allows no whole number: {min} is above {max}"
                    ));
                }
                Kind::Text | Kind::WholeNumber { .. } | Kind::SocketAddress => {}
            }
            if setting.sealing == Sealing::Release && self.sealing.is_none() {
                problems.push(format!(
                    "the setting {name} must be sealed in a release, but the profile does not \
                     seal its configuration"
                ));
            }
        }
        problems
    }

    /// The application's own setting named `name`, after the prefix and `_`.
    fn setting(&self, name: &str) -> Option<&'static Setting> {
        self.settings.iter().find(|setting| setting.name == name)
    }

    /// The full name of the variable `name`: the prefix, `_`, and `name`.
    fn full_name(&self, name: &str) -> String {
        format!("{}_{name}", self.env_prefix)
    }
}

/// Why `value` of the variable `name` does not fit `kind`, after any trimming.
fn kind_problem(name: &str, kind: Kind, value: &str) -> Option<String> {
    if value.is_empty() {
        return Some(format!("{name} cannot be empty"));
    }
    if value.chars().any(char::is_control) {
        return Some(format!("{name} holds a control character"));
    }
    match kind {
        Kind::Text => None,
        Kind::OneOf(values) => (!values.contains(&value))
            .then(|| format!("{name} must be one of: {}", values.join(", "))),
        Kind::WholeNumber { min, max } => {
            let fits = value.bytes().all(|byte| byte.is_ascii_digit())
                && value
                    .parse::<u64>()
                    .is_ok_and(|number| (min..=max).contains(&number));
            (!fits).then(|| format!("{name} must be a whole number from {min} to {max}"))
        }
        Kind::SocketAddress => SocketAddr::from_str(value)
            .is_err()
            .then(|| format!("{name} must be a socket address such as 127.0.0.1:8000")),
    }
}

/// Why the sealed `value` of the variable `name` is refused: a seal holds each value
/// exactly as the program uses it, so it is not trimmed.
fn seal_value_problem(name: &str, kind: Kind, value: &str) -> Option<String> {
    if !value.is_empty() && value.trim() != value {
        return Some(format!(
            "{name} has spaces around its value; a seal holds each value exactly as the \
             program uses it"
        ));
    }
    kind_problem(name, kind, value)
}

/// The refusal of a secret in a seal, which never names its value.
fn secret_problem(name: &str) -> String {
    format!(
        "{name} is a secret, which a seal may not hold, since anyone with the program could \
         read it; set it in the environment"
    )
}

/// What is wrong with `seal` for `configuration`; empty when nothing is.
///
/// Every name must start with the prefix and `_` and name a variable the application
/// reads: one of its settings, or one of Trio's own variables, which `read_by_trio`
/// lists by their names after the prefix. `None`, at build time, when the profile's
/// choices are not known, accepts any of Trio's own variables. No secret may be sealed,
/// and every value must fit its kind, exactly as written. A release seal must also hold
/// every setting declared [`Sealing::Release`], and then pass the profile's release
/// check, whose message is passed on as it is.
pub fn seal_problems(
    configuration: &Configuration,
    seal: &Seal,
    read_by_trio: Option<&[&str]>,
) -> Vec<String> {
    let prefix = format!("{}_", configuration.env_prefix);
    let mut problems = Vec::new();
    for &(name, value) in seal.settings {
        let Some(short) = name.strip_prefix(&prefix) else {
            problems.push(format!("{name} does not start with {prefix}"));
            continue;
        };
        let (setting, trios) = match configuration.setting(short) {
            Some(setting) => (setting, false),
            None => match variables::find(short) {
                Some(setting) => (setting, true),
                None => {
                    problems.push(format!("{name} is not a variable this application reads"));
                    continue;
                }
            },
        };
        if setting.sealing == Sealing::Secret {
            problems.push(secret_problem(name));
            continue;
        }
        if trios && read_by_trio.is_some_and(|read| !read.contains(&short)) {
            problems.push(format!("{name} is not a variable this application reads"));
            continue;
        }
        if let Some(problem) = seal_value_problem(name, setting.kind, value) {
            problems.push(problem);
        }
    }
    if seal.mode == SealMode::Release {
        for setting in configuration.settings {
            let name = configuration.full_name(setting.name);
            if setting.sealing == Sealing::Release && seal.value(&name).is_none() {
                problems.push(format!("a release seal must hold {name}"));
            }
        }
        if problems.is_empty()
            && let Some(policy) = configuration.sealing
            && let Err(refused) = (policy.release_check)(seal)
        {
            problems.push(refused);
        }
    }
    problems
}

/// Checks the names of the variables set, `names`, in sorted order, and returns the
/// first problem.
///
/// A variable the seal holds may not be set: the environment cannot change it. With
/// unknown variables refused, every name under the prefix must be one the application
/// reads: `<prefix>_SEAL_FILE`, which is read at build time only, one of `known` (the
/// names, after the prefix, of Trio's variables the profile reads), Trio's trusted
/// proxies variable, whose own refusal says more, or one of the application's settings;
/// names under an ignored prefix are left alone. Names outside the prefix are never
/// looked at.
pub fn check_variables(
    configuration: &Configuration,
    seal: Option<&Seal>,
    known: &[&str],
    names: &mut dyn Iterator<Item = &str>,
) -> Result<(), String> {
    let prefix = format!("{}_", configuration.env_prefix);
    let mut names: Vec<&str> = names.collect();
    names.sort_unstable();
    for name in names {
        let Some(short) = name.strip_prefix(&prefix) else {
            continue;
        };
        if short == SEAL_FILE_VARIABLE {
            continue;
        }
        if seal.is_some_and(|seal| seal.value(name).is_some()) {
            return Err(format!("{name} is set, but this build seals it; unset it"));
        }
        let Some(policy) = configuration.unknown_variables else {
            continue;
        };
        let ignored = policy
            .ignored_prefixes
            .iter()
            .any(|ignored| short.starts_with(ignored));
        let read = known.contains(&short)
            || short == variables::TRUSTED_PROXIES.name
            || configuration.setting(short).is_some();
        if !ignored && !read {
            return Err(format!(
                "{name} is set, but the application reads no such variable; unset it"
            ));
        }
    }
    Ok(())
}

/// The values of the application's own settings, by name after the prefix. Its `Debug`
/// output hides the value of every setting declared [`Sealing::Secret`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SettingValues {
    /// Each value, and whether its setting is a secret.
    values: BTreeMap<&'static str, (String, bool)>,
}

impl SettingValues {
    /// Resolves each of the application's settings: the seal's value when the seal holds
    /// it, else the environment's through `read`, which takes the full name and returns
    /// `None` when the variable is not set, else nothing. Environment values are
    /// trimmed. A value that does not fit its kind, or a required setting without one,
    /// is refused, naming the variable.
    pub fn resolve(
        configuration: &Configuration,
        seal: Option<&Seal>,
        read: &dyn Fn(&str) -> Result<Option<String>, String>,
    ) -> Result<SettingValues, String> {
        let mut values = BTreeMap::new();
        for setting in configuration.settings {
            let name = configuration.full_name(setting.name);
            let secret = setting.sealing == Sealing::Secret;
            let value = match seal.and_then(|seal| seal.value(&name)) {
                Some(_) if secret => return Err(secret_problem(&name)),
                Some(sealed) => {
                    if let Some(problem) = seal_value_problem(&name, setting.kind, sealed) {
                        return Err(problem);
                    }
                    Some(sealed.to_owned())
                }
                None => match read(&name)? {
                    Some(value) => {
                        let value = value.trim();
                        if let Some(problem) = kind_problem(&name, setting.kind, value) {
                            return Err(problem);
                        }
                        Some(value.to_owned())
                    }
                    None => None,
                },
            };
            match value {
                Some(value) => {
                    values.insert(setting.name, (value, secret));
                }
                None if setting.presence == Presence::Required => {
                    return Err(format!("set {name} ({})", setting.description));
                }
                None => {}
            }
        }
        Ok(SettingValues { values })
    }

    /// The value of `setting`; `None` when it has none, or when the configuration the
    /// values were resolved from does not declare it.
    pub fn value(&self, setting: &Setting) -> Option<&str> {
        self.values
            .get(setting.name)
            .map(|(value, _)| value.as_str())
    }
}

impl fmt::Debug for SettingValues {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Hidden;
        impl fmt::Debug for Hidden {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("<secret>")
            }
        }
        let mut output = formatter.debug_struct("SettingValues");
        for (name, (value, secret)) in &self.values {
            if *secret {
                output.field(name, &Hidden);
            } else {
                output.field(name, value);
            }
        }
        output.finish()
    }
}

/// `sha256:` and the lowercase hex SHA-256 of `text`.
pub fn sha256_text(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(7 + 2 * digest.len());
    hex.push_str("sha256:");
    for byte in digest.iter() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// The [`BuildStamp`] the build step wrote for the crate this is used in, as a constant
/// expression: `static STAMP: trio_settings::BuildStamp = trio_settings::build_stamp!();`.
/// The crate's build script must call `trio_settings::build::stamp`.
#[macro_export]
macro_rules! build_stamp {
    () => {
        include!(concat!(env!("OUT_DIR"), "/trio_build_stamp.rs"))
    };
}
