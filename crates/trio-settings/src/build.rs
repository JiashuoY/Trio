//! The build step a profile's build script calls, with the declarations it shares with
//! the program:
//!
//! ```ignore
//! #[path = "src/configuration.rs"]
//! mod configuration;
//!
//! fn main() {
//!     trio_settings::build::stamp(&configuration::CONFIGURATION, "src/configuration.rs");
//! }
//! ```
//!
//! [`stamp`] checks the declarations, finds Trio's revision in `Cargo.lock`, takes the
//! profile crate's Cargo features, and, when the profile seals its configuration, reads
//! and checks the seal file named by `<prefix>_SEAL_FILE`, then writes the build stamp
//! the program includes with [`build_stamp!`](crate::build_stamp). Every problem is
//! reported as its own `cargo::error=` line, which fails the build; a file's content is
//! never repeated, so a seal file's values stay out of the build log.
//!
//! Cargo reruns the build step when the declarations file, `Cargo.lock`, the seal file,
//! `<prefix>_SEAL_FILE`, or the features change. A changed file is noticed by its
//! modification time: a seal file restored with an older time, as `cp -p`,
//! `rsync -t`, or a cache restore do, does not rerun the build step, and the program
//! keeps the seal it was built with. Build a release in a fresh target directory, or
//! after `cargo clean -p <profile package>`.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use crate::{Configuration, SEAL_FILE_VARIABLE, Seal, SealMode, seal_problems};

/// Checks the declarations and the seal file, and stamps the program with them, Trio's
/// revision, and the Cargo features. `declared_in` is the declarations file, relative to
/// the profile crate's root, such as `src/configuration.rs`. A profile's build script
/// calls it; every problem fails the build with a `cargo::error=` line.
pub fn stamp(configuration: &Configuration, declared_in: &str) {
    let seal_variable = format!("{}_{SEAL_FILE_VARIABLE}", configuration.env_prefix);
    println!("cargo::rerun-if-changed={declared_in}");
    println!("cargo::rerun-if-env-changed={seal_variable}");
    let problems = configuration.problems();
    if !problems.is_empty() {
        report(&problems);
        return;
    }
    let mut problems = Vec::new();
    let mut revision = None;
    if let Some(lockfile) = lockfile() {
        println!("cargo::rerun-if-changed={}", lockfile.display());
        match fs::read_to_string(&lockfile) {
            Ok(text) => match revision_from_lockfile(&text) {
                Ok(found) => revision = found,
                Err(problem) => problems.push(problem),
            },
            Err(error) => problems.push(format!("cannot read {}: {error}", lockfile.display())),
        }
    }
    let features = env::var("CARGO_CFG_FEATURE").unwrap_or_default();
    let mut features: Vec<&str> = features
        .split(',')
        .filter(|feature| !feature.is_empty())
        .collect();
    features.sort_unstable();
    let seal = match (configuration.sealing, env::var_os(&seal_variable)) {
        (None, None) => None,
        (None, Some(_)) => {
            problems.push(format!(
                "{seal_variable} is set, but the profile does not seal its configuration; unset \
                 it"
            ));
            None
        }
        (Some(_), None) => {
            problems.push(format!(
                "set {seal_variable} to the absolute path of the seal file this build embeds"
            ));
            None
        }
        (Some(_), Some(value)) => {
            let path = PathBuf::from(&value);
            if path.is_absolute() {
                read_seal(configuration, &path, &mut problems)
            } else {
                problems.push(format!(
                    "{seal_variable} must be an absolute path, not {}",
                    value.to_string_lossy()
                ));
                None
            }
        }
    };
    if !problems.is_empty() {
        report(&problems);
        return;
    }
    let Some(out_dir) = env::var_os("OUT_DIR") else {
        report(&[
            "OUT_DIR is not set; call trio_settings::build::stamp from a build script".to_owned(),
        ]);
        return;
    };
    let stamp = Path::new(&out_dir).join("trio_build_stamp.rs");
    let source = stamp_source(configuration, &features, seal.as_ref(), revision.as_deref());
    if let Err(error) = fs::write(&stamp, source) {
        report(&[format!("cannot write {}: {error}", stamp.display())]);
    }
}

/// Reads and checks the seal file at `path`, adding its problems to `problems`.
fn read_seal(
    configuration: &Configuration,
    path: &Path,
    problems: &mut Vec<String>,
) -> Option<Seal> {
    let shown = path.display().to_string();
    println!("cargo::rerun-if-changed={shown}");
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            problems.push(format!("cannot read the seal file {shown}: {error}"));
            return None;
        }
    };
    match parse_seal(configuration, &shown, &text) {
        Ok(seal) => Some(seal),
        Err(found) => {
            problems.extend(found);
            None
        }
    }
}

/// Prints each problem as a `cargo::error=` line, which fails the build. A line holds
/// one problem, so control characters become spaces.
fn report(problems: &[String]) {
    for problem in problems {
        println!(
            "cargo::error={}",
            problem.replace(|character: char| character.is_control(), " ")
        );
    }
}

/// The `Cargo.lock` of the build: in the first directory, from the profile crate's own
/// up, that holds one.
fn lockfile() -> Option<PathBuf> {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR")?);
    manifest_dir
        .ancestors()
        .map(|directory| directory.join("Cargo.lock"))
        .find(|lockfile| lockfile.is_file())
}

/// Parses the seal file `text`, read from `path`, and checks it against
/// `configuration` as far as the build can: Trio's own variables are accepted whichever
/// the profile's choices read, which the program checks again when it starts. Every
/// problem names `path`; none repeats the file's content.
///
/// The file holds a `[seal]` table with the `mode`, `"development"` or `"release"`, and
/// a `[settings]` table, which may be left out, with a string per variable by its full
/// name:
///
/// ```toml
/// [seal]
/// mode = "release"
///
/// [settings]
/// ACME_GREETING = "Welcome"
/// ```
pub fn parse_seal(
    configuration: &Configuration,
    path: &str,
    text: &str,
) -> Result<Seal, Vec<String>> {
    let table: toml::Table = match text.parse() {
        Ok(table) => table,
        // The parser's message can quote the file, so only the line is named.
        Err(error) => {
            return Err(vec![match error.span() {
                Some(span) => format!(
                    "{path} is not valid TOML: the error is on line {}",
                    line_of(text, span.start)
                ),
                None => format!("{path} is not valid TOML"),
            }]);
        }
    };
    let mut problems = Vec::new();
    let unexpected = |key: &str| {
        format!(
            "{path}: {key} does not belong in a seal file, which holds [seal] with the mode and \
             [settings] only"
        )
    };
    for key in table.keys() {
        if key != "seal" && key != "settings" {
            problems.push(unexpected(key));
        }
    }
    let mut mode = None;
    match table.get("seal") {
        Some(toml::Value::Table(seal)) => {
            for key in seal.keys() {
                if key != "mode" {
                    problems.push(unexpected(&format!("seal.{key}")));
                }
            }
            match seal.get("mode").map(toml::Value::as_str) {
                None => problems.push(format!("{path} must hold a [seal] table with the mode")),
                Some(Some("development")) => mode = Some(SealMode::Development),
                Some(Some("release")) => mode = Some(SealMode::Release),
                Some(_) => problems.push(format!(
                    "{path}: the mode must be \"development\" or \"release\""
                )),
            }
        }
        _ => problems.push(format!("{path} must hold a [seal] table with the mode")),
    }
    let mut settings = Vec::new();
    match table.get("settings") {
        None => {}
        Some(toml::Value::Table(values)) => {
            for (name, value) in values {
                match value {
                    toml::Value::String(value) => settings.push((leak(name), leak(value))),
                    _ => problems.push(format!("{path}: the value of {name} must be a string")),
                }
            }
        }
        Some(_) => problems.push(format!("{path}: [settings] must be a table")),
    }
    let Some(mode) = mode.filter(|_| problems.is_empty()) else {
        return Err(problems);
    };
    settings.sort_unstable();
    let digest = leak(&Seal::digest_of(mode, &settings));
    let seal = Seal {
        mode,
        settings: settings.leak(),
        digest,
    };
    let problems: Vec<String> = seal_problems(configuration, &seal, None)
        .into_iter()
        .map(|problem| format!("{path}: {problem}"))
        .collect();
    if problems.is_empty() {
        Ok(seal)
    } else {
        Err(problems)
    }
}

/// The line, counted from one, of the byte at `offset` in `text`.
fn line_of(text: &str, offset: usize) -> usize {
    let before = &text.as_bytes()[..offset.min(text.len())];
    before.iter().filter(|byte| **byte == b'\n').count() + 1
}

/// `text` for the rest of the build script's run, as a seal's values are.
fn leak(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}

/// The full commit Trio's crates are pinned at in `lockfile`, the text of a
/// `Cargo.lock`: the revision of the first `trio-settings` package when its source is
/// git. `None` for a path or registry source, a missing package, or a revision that is
/// not 40 hex digits. Every other package from the same repository must be pinned at
/// the same revision.
pub fn revision_from_lockfile(lockfile: &str) -> Result<Option<String>, String> {
    let table: toml::Table = lockfile
        .parse()
        .map_err(|_| "Cargo.lock is not valid TOML".to_owned())?;
    let Some(toml::Value::Array(packages)) = table.get("package") else {
        return Ok(None);
    };
    let field = |package: &'_ toml::Value, key: &str| -> Option<String> {
        package.get(key)?.as_str().map(str::to_owned)
    };
    let Some(settings) = packages
        .iter()
        .find(|package| field(package, "name").as_deref() == Some("trio-settings"))
    else {
        return Ok(None);
    };
    let Some(source) = field(settings, "source") else {
        return Ok(None);
    };
    let Some((repository, revision)) = git_source(&source) else {
        return Ok(None);
    };
    if revision.len() != 40 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(None);
    }
    for package in packages {
        let Some(other) = field(package, "source") else {
            continue;
        };
        let Some((other_repository, other_revision)) = git_source(&other) else {
            continue;
        };
        if other_repository == repository && other_revision != revision {
            let name = field(package, "name").unwrap_or_default();
            return Err(format!(
                "Cargo.lock pins Trio's crates at more than one revision (trio-settings at {}, \
                 {name} at {}); pin every crate from {repository} at one revision",
                short(revision),
                short(other_revision),
            ));
        }
    }
    Ok(Some(revision.to_owned()))
}

/// The repository and the revision of a git source in `Cargo.lock`: the source without
/// its query and fragment, and the fragment.
fn git_source(source: &str) -> Option<(&str, &str)> {
    if !source.starts_with("git+") {
        return None;
    }
    let (location, revision) = source.split_once('#')?;
    let repository = location.split_once('?').map_or(location, |(base, _)| base);
    Some((repository, revision))
}

/// The first twelve characters of a revision.
fn short(revision: &str) -> &str {
    revision.get(..12).unwrap_or(revision)
}

/// The build stamp as one Rust expression of type `::trio_settings::BuildStamp`, for
/// `build_stamp!` to include. Every string is written escaped.
pub fn stamp_source(
    configuration: &Configuration,
    features: &[&str],
    seal: Option<&Seal>,
    revision: Option<&str>,
) -> String {
    const NONE: &str = "::core::option::Option::None";
    let revision = revision.map_or_else(
        || NONE.to_owned(),
        |revision| format!("::core::option::Option::Some({revision:?})"),
    );
    let features: Vec<String> = features
        .iter()
        .map(|feature| format!("{feature:?}"))
        .collect();
    let seal = seal.map_or_else(
        || NONE.to_owned(),
        |seal| {
            let mode = match seal.mode {
                SealMode::Development => "Development",
                SealMode::Release => "Release",
            };
            let settings: Vec<String> = seal
                .settings
                .iter()
                .map(|(name, value)| format!("({name:?}, {value:?})"))
                .collect();
            format!(
                "::core::option::Option::Some(::trio_settings::Seal {{ mode: \
                 ::trio_settings::SealMode::{mode}, settings: &[{}], digest: {:?} }})",
                settings.join(", "),
                seal.digest
            )
        },
    );
    format!(
        "::trio_settings::BuildStamp {{ trio_revision: {revision}, features: &[{}], \
         declarations_digest: {:?}, seal: {seal} }}\n",
        features.join(", "),
        configuration.digest()
    )
}
