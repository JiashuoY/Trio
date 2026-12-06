//! The template profile's configuration: the prefix of the application's environment
//! variables, the settings it reads beside Trio's own, and whether unknown variables
//! are refused and the configuration sealed into the program at build time.
//!
//! Both the program and `build.rs` compile this file, so it names only `trio_settings`
//! and `std`. The build script checks these declarations, and the seal file when the
//! configuration is sealed, and stamps the program with them; the program refuses to
//! start with a stamp made from other declarations. Replace every `compile_error!` with
//! your own value, as in `src/main.rs`.
//!
//! A setting resolves as sealed, then from the environment, then absent: Trio adds no
//! default. Values from the environment are trimmed; sealed values are taken exactly as
//! the seal file writes them. `assemble` in `src/main.rs` reads the values with
//! `Assembly::settings`, and the help lists each setting after Trio's own variables.

use trio_settings::{Configuration, SealPolicy, UnknownVariablePolicy};

/// The prefix of the application's environment variables: an uppercase ASCII letter,
/// then uppercase ASCII letters, digits, and underscores. With the prefix `ACME`, the
/// address to listen on is read from `ACME_BIND_ADDR`.
const ENV_PREFIX: &str = compile_error!("choose the prefix of the environment variables");

// The application's own settings, beside Trio's own variables, which Trio declares
// itself. Each is a `trio_settings::Setting { .. }` with these fields:
//
// - `name`: the variable's name after the prefix and `_`, such as `GREETING` for
//   `ACME_GREETING`: an uppercase ASCII letter, then uppercase ASCII letters, digits,
//   and underscores. Neither one of Trio's own variables nor `SEAL_FILE`.
// - `description`: a phrase for the help, such as "Greeting shown on the first page".
// - `kind`: the values it takes: `trio_settings::Kind::Text`, any value that is not
//   empty and holds no control character; `trio_settings::Kind::OneOf(&["first",
//   "second"])`, one of these exactly; `trio_settings::Kind::WholeNumber { min, max }`,
//   decimal digits from `min` to `max`; or `trio_settings::Kind::SocketAddress`, such as
//   `127.0.0.1:8000`.
// - `presence`: `trio_settings::Presence::Required` refuses to start without a value;
//   `trio_settings::Presence::Optional` leaves the setting without one.
// - `sealing`: `trio_settings::Sealing::Secret` is never sealed, since anyone with the
//   program could read it, and comes from the environment; with
//   `trio_settings::Sealing::Allowed` a seal may hold it; with
//   `trio_settings::Sealing::Release` a release seal must hold it, which needs sealing
//   on below.
//
// Declare none with `&[]`.

const SETTINGS: &[trio_settings::Setting] = compile_error!("declare the application's own settings, or none with &[]");

// Unknown variables. Off unless turned on: replace `Some(UnknownVariablePolicy { .. })`
// with `None` to leave them off, so a variable under the prefix that nothing reads, a
// misspelt one included, is ignored. On, the program refuses to start while one is set,
// naming it.

const UNKNOWN_VARIABLES: Option<UnknownVariablePolicy> = Some(UnknownVariablePolicy {
    // The prefixes, after the prefix and `_`, of the variables the refusal ignores, each
    // an uppercase ASCII letter, then uppercase ASCII letters, digits, and underscores,
    // ending with `_`, each listed once: with `SCRATCH_`, `ACME_SCRATCH_ANYTHING` is
    // ignored. A setting may not start with one. None with `&[]`.
    ignored_prefixes: compile_error!("choose the variable prefixes the refusal ignores, or none with &[]"),
});

// Sealed configuration. Off unless turned on: replace `Some(SealPolicy { .. })` with
// `None` to leave it off, so every value comes from the environment, and a build with
// `<prefix>_SEAL_FILE` set is refused.
//
// On, every build embeds the seal file whose absolute path `<prefix>_SEAL_FILE` names
// at build time, and refuses to build without it. Set it in `.cargo/config.toml` of
// the profile's repository, where `relative = true` makes the path absolute:
//
//     [env]
//     ACME_SEAL_FILE = { value = "seals/development.toml", relative = true }
//
// The program ignores the variable at run time. A seal file holds its mode,
// "development" or "release", and the sealed values as strings, by full variable name,
// Trio's own included:
//
//     [seal]
//     mode = "release"
//
//     [settings]
//     ACME_GREETING = "Welcome"
//     ACME_LOG = "warn"
//
// The build refuses a seal file with a variable the application does not read, a
// secret, a value that does not fit its kind or has spaces around it, or, for a
// release, a missing `Sealing::Release` setting or a refusal of the check below; it
// never repeats the file's content. The environment cannot change a sealed variable:
// the program refuses to start while one is set. `--version` and the help show the
// seal's mode and digest. Whether a build is a release is the seal's mode, not
// `cargo build --release`.
//
// Cargo reruns the build script when this file, `Cargo.lock`, the seal file,
// `<prefix>_SEAL_FILE`, or the features change, and notices a changed file by its
// modification time: a seal file restored with an older time, as `cp -p`, `rsync -t`,
// or a cache restore do, is not noticed. Build a release in a fresh target directory,
// or after `cargo clean -p <profile package>`.

const SEALING: Option<SealPolicy> = Some(SealPolicy {
    // The check a release seal must pass once it holds every `Sealing::Release` setting:
    // a function of the `trio_settings::Seal`, which reads a value with
    // `seal.value("<prefix>_<NAME>")` and returns `Ok(())` to accept the seal or
    // `Err(message)` to refuse it, such as `|_| Ok(())` to accept every release seal.
    release_check: compile_error!("choose the check a release seal must pass"),
});

/// The configuration the program and the build script share.
pub static CONFIGURATION: Configuration = Configuration {
    env_prefix: ENV_PREFIX,
    settings: SETTINGS,
    unknown_variables: UNKNOWN_VARIABLES,
    sealing: SEALING,
};
