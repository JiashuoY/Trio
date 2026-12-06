//! Message packs for applications built on Trio.
//!
//! A pack holds one language's texts by message key, as a JSON file:
//!
//! ```json
//! {"language": "en", "name": "English", "direction": "ltr",
//!  "strings": {"greetings.hello": "Hello, {name}."}}
//! ```
//!
//! The application's core and each of its modules ship their own packs, the same
//! languages each, as [`PackSet`]s. [`Catalog::merge`] reads every pack strictly against
//! the profile's [`PackPolicy`], checks that each owner keeps to its namespace and ships
//! complete packs, and merges them into one [`Catalog`]. [`parse_upload`] reads a pack a
//! person uploads leniently, keeping only the texts it can use, and
//! [`Catalog::with_upload`] adds it. Texts render `{name}` placeholders.
//!
//! The crate has no async runtime and no storage, so a server and a browser build
//! (`wasm32-unknown-unknown`) can both use it. It holds no language, limit, or text of
//! an application: the profile chooses the policy, and the application ships the packs.
//!
//! ```
//! use serde_json::json;
//! use trio_i18n::{Catalog, Owner, PackPolicy, PackSet, PackSource};
//!
//! static CORE: &[PackSource] = &[
//!     PackSource {
//!         language: "en",
//!         json: r#"{"language": "en", "name": "English", "direction": "ltr",
//!                  "strings": {"core.welcome": "Welcome."}}"#,
//!     },
//!     PackSource {
//!         language: "fr",
//!         json: r#"{"language": "fr", "name": "Français", "direction": "ltr",
//!                  "strings": {"core.welcome": "Bienvenue."}}"#,
//!     },
//! ];
//! static GREETINGS: &[PackSource] = &[
//!     PackSource {
//!         language: "en",
//!         json: r#"{"language": "en", "name": "English", "direction": "ltr",
//!                  "strings": {"greetings.hello": "Hello, {name}."}}"#,
//!     },
//!     PackSource {
//!         language: "fr",
//!         json: r#"{"language": "fr", "name": "Français", "direction": "ltr",
//!                  "strings": {"greetings.hello": "Bonjour, {name}."}}"#,
//!     },
//! ];
//!
//! // Made-up limits for the example; the profile chooses its own.
//! let policy = PackPolicy {
//!     max_pack_bytes: 4096,
//!     max_text_chars: 120,
//!     max_name_chars: 30,
//!     max_language_chars: 20,
//!     refuse_bidi_controls: true,
//! };
//! let sets = [
//!     PackSet { owner: Owner::Core, packs: CORE },
//!     PackSet { owner: Owner::Module("greetings"), packs: GREETINGS },
//! ];
//! let catalog = Catalog::merge("en", &sets, &policy).expect("the packs merge");
//!
//! let parameters = json!({"name": "Ada"});
//! let parameters = parameters.as_object().expect("an object");
//! assert_eq!(catalog.render("fr", "greetings.hello", parameters), "Bonjour, Ada.");
//! assert_eq!(catalog.render("en", "core.welcome", parameters), "Welcome.");
//! ```

mod catalog;
mod checks;
mod error;
mod keys;
mod pack;
mod parse;
mod policy;

pub use catalog::{Catalog, Owner, PackSet};
pub use error::PackError;
pub use keys::{RESERVED_NAMESPACE, namespace, placeholders, render, render_map, valid_key};
pub use pack::{Direction, Pack, PackSource};
pub use parse::{PackSummary, Upload, parse_shipped, parse_trusted, parse_upload};
pub use policy::PackPolicy;

#[cfg(test)]
mod tests;
