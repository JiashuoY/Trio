//! Modules: the boundaries an application is built from.
//!
//! A module owns its records and its storage, serves HTTP only under its own API
//! prefix, and is reached by other modules only through its interfaces. A planned
//! module reserves its name and prefix before it serves anything. A module names the
//! modules it requires, and an application without one of them does not start.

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
    /// IDs of the modules this module requires. Trio refuses to start without each one,
    /// refuses requirements that form a cycle, and prepares a module's storage after
    /// that of the modules it requires.
    pub requires: &'static [&'static str],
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
/// active module without an API prefix, two modules reserving overlapping prefixes, a
/// module required twice by the same module, a required module the set lacks, an
/// active module that requires a planned one, and modules that require each other in a
/// cycle.
///
/// Modules are checked in order, and the modules each one requires in the order it
/// names them.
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
        for (position, required) in module.requires.iter().enumerate() {
            let earlier = module.requires[..position]
                .iter()
                .filter(|earlier| *earlier == required)
                .count();
            if earlier > 0 {
                // Each repeat is reported once, at its second mention.
                if earlier == 1 {
                    problems.push(format!(
                        "module {} requires module {required} twice",
                        module.id
                    ));
                }
                continue;
            }
            match position_of(modules, required) {
                None => problems.push(format!(
                    "module {} requires module {required}, which the application does not have",
                    module.id
                )),
                Some(found)
                    if module.status == Status::Active
                        && modules[found].status == Status::Planned =>
                {
                    problems.push(format!(
                        "active module {} requires module {required}, which is planned and \
                         serves nothing",
                        module.id
                    ));
                }
                Some(_) => {}
            }
        }
    }
    problems.extend(cycles(modules));
    problems
}

/// The order in which the modules' storage is prepared, as positions in `modules`:
/// each module after the modules it requires, and otherwise in the given order.
///
/// Modules are placed in order; before a module is placed, each module it requires that
/// is not placed yet is, recursively and in the order the module names them. Call it
/// only for modules [`check_modules`] finds no problem with.
pub(crate) fn dependency_order(modules: &[Module]) -> Vec<usize> {
    fn place(modules: &[Module], index: usize, placed: &mut [bool], order: &mut Vec<usize>) {
        if placed[index] {
            return;
        }
        // Marked before the modules it requires are placed, so even a cycle ends.
        placed[index] = true;
        for required in required_positions(modules, index) {
            place(modules, required, placed, order);
        }
        order.push(index);
    }

    let mut placed = vec![false; modules.len()];
    let mut order = Vec::with_capacity(modules.len());
    for index in 0..modules.len() {
        place(modules, index, &mut placed, &mut order);
    }
    order
}

/// The position of the first module with this ID.
fn position_of(modules: &[Module], id: &str) -> Option<usize> {
    modules.iter().position(|module| module.id == id)
}

/// The positions of the modules the module at `index` requires, in the order it names
/// them, without the missing ones and the repeats.
fn required_positions(modules: &[Module], index: usize) -> impl Iterator<Item = usize> + '_ {
    let requires = modules[index].requires;
    requires
        .iter()
        .enumerate()
        .filter(move |(position, required)| !requires[..*position].contains(required))
        .filter_map(move |(_, required)| position_of(modules, required))
}

/// Where a depth-first walk over what the modules require stands with a module.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Visit {
    /// Not reached yet.
    Unvisited,
    /// Reached, and the modules it requires are being walked.
    Open,
    /// Reached, and the modules it requires walked.
    Done,
}

/// One problem for each cycle a depth-first walk over what the modules require finds:
/// the modules are walked in order, and the modules each one requires in the order it
/// names them. Requiring a module still open closes a cycle, named from that module
/// round to itself, such as `a -> b -> a`.
fn cycles(modules: &[Module]) -> Vec<String> {
    fn walk(
        modules: &[Module],
        index: usize,
        visits: &mut [Visit],
        path: &mut Vec<usize>,
        problems: &mut Vec<String>,
    ) {
        visits[index] = Visit::Open;
        path.push(index);
        for required in required_positions(modules, index) {
            match visits[required] {
                Visit::Unvisited => walk(modules, required, visits, path, problems),
                Visit::Open => {
                    let start = path
                        .iter()
                        .position(|&open| open == required)
                        .unwrap_or_default();
                    let mut ids: Vec<&str> =
                        path[start..].iter().map(|&open| modules[open].id).collect();
                    ids.push(modules[required].id);
                    problems.push(format!(
                        "modules require each other in a cycle: {}",
                        ids.join(" -> ")
                    ));
                }
                Visit::Done => {}
            }
        }
        path.pop();
        visits[index] = Visit::Done;
    }

    let mut visits = vec![Visit::Unvisited; modules.len()];
    let mut path = Vec::new();
    let mut problems = Vec::new();
    for index in 0..modules.len() {
        if visits[index] == Visit::Unvisited {
            walk(modules, index, &mut visits, &mut path, &mut problems);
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
            requires: &[],
            api_prefix: prefix,
        }
    }

    /// An active module with this ID, the API prefix `/api/v1/{id}`, and these required
    /// modules.
    fn requiring(id: &'static str, requires: &'static [&'static str]) -> Module {
        let prefix: &'static str = Box::leak(format!("/api/v1/{id}").into_boxed_str());
        Module {
            requires,
            ..module(id, Some(prefix))
        }
    }

    /// A planned module with this ID, the API prefix `/api/v1/{id}`, and these required
    /// modules.
    fn planned(id: &'static str, requires: &'static [&'static str]) -> Module {
        Module {
            status: Status::Planned,
            ..requiring(id, requires)
        }
    }

    #[test]
    fn distinct_modules_pass() {
        let modules = [
            module("identity", Some("/api/v1/identity")),
            module("note-board", Some("/api/v1/note-board")),
        ];
        assert!(check_modules(&modules).is_empty());
        assert_eq!(modules[1].schema(), "note_board");
    }

    #[test]
    fn duplicates_bad_ids_and_overlapping_prefixes_are_reported() {
        let modules = [
            module("identity", Some("/api/v1/identity")),
            module("identity", Some("/api/v1/identity/badges")),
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

    #[test]
    fn required_modules_must_be_present_and_active_ones_need_active_ones() {
        let modules = [
            requiring(
                "notes",
                &["owners", "greetings", "owners", "owners", "things"],
            ),
            requiring("owners", &[]),
            planned("things", &["a"]),
            planned("a", &[]),
            planned("b", &["notes", "a", "c"]),
        ];
        assert_eq!(
            check_modules(&modules),
            [
                "module notes requires module greetings, which the application does not have",
                "module notes requires module owners twice",
                "active module notes requires module things, which is planned and serves nothing",
                "module b requires module c, which the application does not have",
            ]
        );

        // A planned module may require a planned or an active module.
        let modules = [
            requiring("notes", &["owners"]),
            requiring("owners", &[]),
            planned("things", &["a", "notes"]),
            planned("a", &[]),
        ];
        assert_eq!(check_modules(&modules), Vec::<String>::new());
    }

    #[test]
    fn modules_may_not_require_each_other_in_a_cycle() {
        assert_eq!(
            check_modules(&[requiring("a", &["b"]), requiring("b", &["a"])]),
            ["modules require each other in a cycle: a -> b -> a"]
        );
        assert_eq!(
            check_modules(&[requiring("a", &["a"])]),
            ["modules require each other in a cycle: a -> a"]
        );
        assert_eq!(
            check_modules(&[
                requiring("c", &["a"]),
                requiring("a", &["b"]),
                requiring("b", &["c"]),
            ]),
            ["modules require each other in a cycle: c -> a -> b -> c"]
        );
        assert_eq!(
            check_modules(&[
                requiring("a", &["b"]),
                requiring("b", &["c"]),
                requiring("c", &["a"]),
            ]),
            ["modules require each other in a cycle: a -> b -> c -> a"]
        );
    }

    #[test]
    fn dependency_order_puts_each_module_after_what_it_requires() {
        let modules = [
            requiring("b", &["c", "a"]),
            requiring("a", &[]),
            requiring("c", &[]),
        ];
        assert_eq!(check_modules(&modules), Vec::<String>::new());
        assert_eq!(dependency_order(&modules), [2, 1, 0]);
        let modules = [requiring("x", &[]), requiring("y", &[])];
        assert_eq!(dependency_order(&modules), [0, 1]);
        // Shared requirements are placed once, before the first module needing them.
        let modules = [
            requiring("notes", &["owners", "things"]),
            requiring("things", &["owners"]),
            requiring("owners", &[]),
        ];
        assert_eq!(dependency_order(&modules), [2, 1, 0]);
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
                "requires",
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
