//! Modules: the boundaries an application is built from.
//!
//! A module owns its records and its storage, serves HTTP only under its own API
//! prefix, and is reached by other modules only through its interfaces. A planned
//! module reserves its name and prefix before it serves anything.

use serde::Serialize;

/// The public description of one module boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Module {
    /// Stable kebab-case identifier, also the name of the module's notes page.
    pub id: &'static str,
    /// Human-readable name.
    pub name: &'static str,
    /// One sentence on what the module is responsible for.
    pub summary: &'static str,
    /// Whether the module serves features yet.
    pub status: Status,
    /// IDs of the requirements the module answers to.
    pub requirements: &'static [&'static str],
    /// The HTTP prefix the module owns or has reserved, if it exposes one.
    pub api_prefix: Option<&'static str>,
}

/// Whether a module serves features.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The module serves features.
    Active,
    /// The boundary is reserved; nothing is built yet.
    Planned,
}

/// The longest module ID, in characters: a module's storage schema is its ID with
/// underscores, and PostgreSQL names are at most 63 bytes.
pub const MAX_MODULE_ID_CHARS: usize = 63;

impl Module {
    /// The storage schema reserved for the module: its ID with underscores.
    pub fn schema(&self) -> String {
        self.id.replace('-', "_")
    }
}

/// Problems with a set of modules: duplicate, malformed, too long, or reserved IDs, an
/// active module without an API prefix, or two modules reserving overlapping prefixes.
pub fn check_modules(modules: &[Module]) -> Vec<String> {
    let mut problems = Vec::new();
    for (index, module) in modules.iter().enumerate() {
        let kebab = !module.id.is_empty()
            && !module.id.starts_with('-')
            && !module.id.ends_with('-')
            && module
                .id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !kebab {
            problems.push(format!("module ID {:?} is not kebab-case", module.id));
        }
        if module.id.len() > MAX_MODULE_ID_CHARS {
            problems.push(format!(
                "module ID {} is longer than {MAX_MODULE_ID_CHARS} characters, the longest \
                 PostgreSQL schema name",
                module.id
            ));
        }
        // Trio's own PostgreSQL schemas are named trio_*.
        if module.id == "trio" || module.id.starts_with("trio-") {
            problems.push(format!("module ID {} is reserved for Trio", module.id));
        }
        if module.status == Status::Active && module.api_prefix.is_none() {
            problems.push(format!(
                "active module {} reserves no API prefix",
                module.id
            ));
        }
        for other in &modules[..index] {
            if other.id == module.id {
                problems.push(format!("module ID {} is used twice", module.id));
            }
            if let (Some(mine), Some(theirs)) = (module.api_prefix, other.api_prefix)
                && (nested(mine, theirs) || nested(theirs, mine))
            {
                problems.push(format!(
                    "modules {} and {} reserve overlapping API prefixes {mine} and {theirs}",
                    other.id, module.id
                ));
            }
        }
    }
    problems
}

/// Whether `path` is `prefix` or lies under it.
pub(crate) fn nested(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn module(id: &'static str, prefix: Option<&'static str>) -> Module {
        Module {
            id,
            name: "Test",
            summary: "A test module.",
            status: Status::Active,
            requirements: &[],
            api_prefix: prefix,
        }
    }

    #[test]
    fn distinct_modules_pass() {
        let modules = [
            module("identity", Some("/api/v1/identity")),
            module("task-queue", Some("/api/v1/task-queue")),
        ];
        assert!(check_modules(&modules).is_empty());
        assert_eq!(modules[1].schema(), "task_queue");
    }

    #[test]
    fn duplicates_bad_ids_and_overlapping_prefixes_are_reported() {
        let modules = [
            module("identity", Some("/api/v1/identity")),
            module("identity", Some("/api/v1/identity/people")),
            module("Bad_ID", None),
        ];
        let problems = check_modules(&modules);
        assert!(problems.iter().any(|p| p.contains("used twice")));
        assert!(problems.iter().any(|p| p.contains("overlapping")));
        assert!(problems.iter().any(|p| p.contains("not kebab-case")));
        let reserved = check_modules(&[
            module("trio", None),
            module("trio-audit", None),
            module("trios", Some("/api/v1/trios")),
        ]);
        assert_eq!(
            reserved
                .iter()
                .filter(|p| p.contains("reserved for Trio"))
                .count(),
            2,
            "{reserved:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("reserves no API prefix"))
        );
    }

    #[test]
    fn a_module_id_fits_a_schema_name() {
        let longest = "a".repeat(MAX_MODULE_ID_CHARS);
        let longest: &'static str = Box::leak(longest.into_boxed_str());
        assert!(check_modules(&[module(longest, Some("/api/v1/a"))]).is_empty());
        assert!(crate::storage::valid_schema_name(
            &module(longest, None).schema()
        ));
        let longer: &'static str = Box::leak(format!("{longest}a").into_boxed_str());
        let problems = check_modules(&[module(longer, Some("/api/v1/a"))]);
        assert!(
            problems.iter().any(|p| p.contains("longer than")),
            "{problems:?}"
        );
    }

    #[test]
    fn a_prefix_that_only_shares_letters_does_not_overlap() {
        let modules = [
            module("notes", Some("/api/v1/notes")),
            module("notes-archive", Some("/api/v1/notes-archive")),
        ];
        assert!(check_modules(&modules).is_empty());
    }

    #[cfg(feature = "schemars")]
    #[test]
    fn the_json_schema_lists_every_field() {
        let schema = serde_json::to_value(schemars::schema_for!(Module)).unwrap();
        let mut properties: Vec<&str> = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        properties.sort_unstable();
        assert_eq!(
            properties,
            [
                "api_prefix",
                "id",
                "name",
                "requirements",
                "status",
                "summary"
            ]
        );
        let status = serde_json::to_string(&schemars::schema_for!(Status)).unwrap();
        for value in ["\"active\"", "\"planned\""] {
            assert!(status.contains(value), "{value}: {status}");
        }
    }
}
