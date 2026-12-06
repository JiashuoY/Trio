//! What a profile chooses for the development tools: the programs, and every gate.

use std::{fmt, time::Duration};

use axum::http::request::Parts;

/// The development tools a profile offers, and their gates. Every value is required:
/// Trio offers no tool and no gate of its own.
#[derive(Clone, Debug)]
pub struct DevToolsPolicy {
    /// The programs a developer may run, in the order they are listed. At least one;
    /// IDs are unique.
    pub tools: &'static [DevTool],
    /// Who may use the tools.
    pub access: DevToolsAccess,
    /// Which client addresses may use the tools.
    pub callers: Callers,
    /// Whether a release build refuses the tools.
    pub in_release: InRelease,
    /// Whether the tools may reset the modules' storage.
    pub reset: DevReset,
    /// Which environment variables a run gets.
    pub environment: ToolEnvironment,
    /// How many of a run's latest output lines are kept; older ones are dropped. At
    /// least one.
    pub max_output_lines: usize,
    /// How long a run that ended waits for the rest of its output before the output
    /// is closed. Above zero.
    pub output_drain: Duration,
}

/// One program a developer may run against the running service.
///
/// It runs in the service's working directory as `command`, the program and then its
/// arguments; with `address_argument`, that argument and then `http://` and the address
/// the service listens on follow. With `session_variable`, the variable holds the token
/// of a session delegated from the person who started the run, ended once the run
/// ends. Its standard input is empty, its standard output and error are its output, and
/// it is killed when the service drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevTool {
    /// The tool's ID: 1 to 40 lowercase ASCII letters, digits, or hyphens, starting with
    /// a letter.
    pub id: &'static str,
    /// The program and its arguments. Not empty, and no argument is empty.
    pub command: &'static [&'static str],
    /// The argument the service's address follows, such as `--target`; `None` passes
    /// no address. Not empty.
    pub address_argument: Option<&'static str>,
    /// The environment variable the delegated session's token is passed in, such as
    /// `TOOL_SESSION`; `None` passes none, and the run needs no session. Uppercase ASCII
    /// letters, digits, and underscores, not starting with a digit.
    pub session_variable: Option<&'static str>,
}

/// Who may use the development tools.
#[derive(Clone, Copy)]
pub enum DevToolsAccess {
    /// A request whose [`trio_core::Actor`] is an administrator. Only with Trio's own
    /// components, which put the actor on every request.
    Administrators,
    /// A request the function accepts, for an application with its own sign-in.
    Check(fn(&Parts) -> bool),
}

impl fmt::Debug for DevToolsAccess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            DevToolsAccess::Administrators => "Administrators",
            DevToolsAccess::Check(_) => "Check",
        })
    }
}

/// Which client addresses may use the development tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Callers {
    /// Only requests whose client address, as Trio resolves it, is a loopback address;
    /// a request without one is refused. Behind a reverse proxy on the same host every
    /// request comes from a loopback address, so this protects only a service reached
    /// without such a proxy.
    Loopback,
    /// Requests from any address.
    Anywhere,
}

/// Whether a release build refuses the development tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InRelease {
    /// A release build does not build them: [`DevTools::new`](crate::DevTools::new)
    /// refuses.
    Refused,
    /// A release build serves them like any other.
    Allowed,
}

/// Whether the development tools may reset the modules' storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevReset {
    /// Nothing is served at `/reset`.
    Off,
    /// `POST /reset` drops the modules' schemas with every record and prepares them
    /// again, then runs the application's after-reset hook.
    Schemas,
}

/// Which environment variables a run gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolEnvironment {
    /// The service's whole environment, its secrets included.
    Inherit,
    /// Only these variables of the service's environment, those it has, and the
    /// tool's session variable.
    Only(&'static [&'static str]),
}

/// Whether `name` is an environment variable name a policy may give: an uppercase ASCII
/// letter or an underscore, then uppercase ASCII letters, digits, or underscores.
fn variable_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_uppercase() || first == '_')
        && characters.all(|character| {
            character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
        })
}

/// The longest tool ID, in characters.
const MAX_TOOL_ID_CHARS: usize = 40;

/// Whether `id` is a tool ID: 1 to 40 lowercase ASCII letters, digits, or hyphens,
/// starting with a letter.
fn tool_id(id: &str) -> bool {
    id.len() <= MAX_TOOL_ID_CHARS
        && id
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && id.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
}

impl DevToolsPolicy {
    /// Checks that the values hold together: at least one tool, unique valid IDs, a
    /// program for each with no empty argument, a non-empty address argument, valid
    /// variable names, at least one output line kept, and an output drain above zero.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if self.tools.is_empty() {
            problems.push("tools must list at least one program".to_owned());
        }
        for (index, tool) in self.tools.iter().enumerate() {
            if !tool_id(tool.id) {
                problems.push(format!(
                    "tool ID {:?} must be 1 to {MAX_TOOL_ID_CHARS} lowercase letters, digits, or \
                     hyphens, starting with a letter",
                    tool.id
                ));
            }
            if self.tools[..index]
                .iter()
                .any(|before| before.id == tool.id)
            {
                problems.push(format!("tool ID {:?} is listed twice", tool.id));
            }
            if tool.command.is_empty() {
                problems.push(format!("tool {:?} names no program", tool.id));
            }
            if tool.command.iter().any(|argument| argument.is_empty()) {
                problems.push(format!("tool {:?} has an empty argument", tool.id));
            }
            if tool.address_argument.is_some_and(str::is_empty) {
                problems.push(format!("tool {:?} has an empty address argument", tool.id));
            }
            if let Some(variable) = tool.session_variable
                && !variable_name(variable)
            {
                problems.push(format!(
                    "tool {:?}'s session variable {variable:?} must be uppercase letters, \
                     digits, or underscores, not starting with a digit",
                    tool.id
                ));
            }
        }
        if let ToolEnvironment::Only(names) = self.environment {
            for name in names.iter().filter(|name| !variable_name(name)) {
                problems.push(format!(
                    "environment variable {name:?} must be uppercase letters, digits, or \
                     underscores, not starting with a digit"
                ));
            }
        }
        if self.max_output_lines == 0 {
            problems.push("max_output_lines must be at least 1".to_owned());
        }
        if self.output_drain.is_zero() {
            problems.push("output_drain must be above zero".to_owned());
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the development tools policy does not hold together: {}",
                problems.join("; ")
            ))
        }
    }

    /// Made-up values for Trio's own tests, never a recommendation: three tools run by
    /// `sh`, `count` printing five numbers, `echo` printing its arguments, and `wait`
    /// sleeping until it is stopped; administrators from anywhere, in a release too,
    /// with reset, only `PATH`, five output lines, and a 300 ms drain.
    #[cfg(any(test, feature = "testing"))]
    pub fn for_tests() -> DevToolsPolicy {
        DevToolsPolicy {
            tools: &[
                DevTool {
                    id: "count",
                    command: &["sh", "-c", "for n in 1 2 3 4 5; do echo $n; done"],
                    address_argument: None,
                    session_variable: None,
                },
                DevTool {
                    id: "echo",
                    command: &["sh", "-c", "echo \"$@\"", "echo"],
                    address_argument: Some("--target"),
                    session_variable: None,
                },
                DevTool {
                    id: "wait",
                    command: &["sh", "-c", "echo waiting; exec sleep 60"],
                    address_argument: None,
                    session_variable: None,
                },
            ],
            access: DevToolsAccess::Administrators,
            callers: Callers::Anywhere,
            in_release: InRelease::Allowed,
            reset: DevReset::Schemas,
            environment: ToolEnvironment::Only(&["PATH"]),
            max_output_lines: 5,
            output_drain: Duration::from_millis(300),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_policy_holds_together() {
        assert_eq!(DevToolsPolicy::for_tests().validate(), Ok(()));
    }

    #[test]
    fn names_and_ids_are_checked() {
        for good in ["PATH", "_X", "TOOL_SESSION", "A1"] {
            assert!(variable_name(good), "{good}");
        }
        for bad in ["", "1A", "path", "A-B", "A B"] {
            assert!(!variable_name(bad), "{bad}");
        }
        for good in ["count", "a", "x-1", &"a".repeat(40)] {
            assert!(tool_id(good), "{good}");
        }
        for bad in ["", "1a", "-a", "Count", "a_b", &"a".repeat(41)] {
            assert!(!tool_id(bad), "{bad}");
        }
    }

    #[test]
    fn access_debug_shows_no_pointer() {
        assert_eq!(format!("{:?}", DevToolsAccess::Check(|_| true)), "Check");
        assert_eq!(
            format!("{:?}", DevToolsAccess::Administrators),
            "Administrators"
        );
    }
}
