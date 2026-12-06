//! The variables a command is configured through.

use std::{collections::BTreeMap, ffi::OsString, fmt, io};

/// The variables a command reads its configuration from, by full name. [`main`](crate::main)
/// takes them from the process environment, the one place Trio reads it; tests and
/// embedding applications build them with [`FromIterator`]. Its `Debug` output names the
/// variables and never shows a value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Variables(BTreeMap<String, Option<String>>);

impl Variables {
    /// The variables of the process environment. A name that is not Unicode is
    /// converted lossily; a value that is not Unicode is refused when it is read.
    pub fn from_environment() -> Variables {
        Variables::from_os(std::env::vars_os())
    }

    /// The variables `variables`, as the operating system gives them: a name that is not
    /// Unicode is converted lossily, and a value that is not Unicode is kept as one.
    fn from_os(variables: impl IntoIterator<Item = (OsString, OsString)>) -> Variables {
        Variables(
            variables
                .into_iter()
                .map(|(name, value)| {
                    (
                        name.to_string_lossy().into_owned(),
                        value.into_string().ok(),
                    )
                })
                .collect(),
        )
    }

    /// The value of the variable `name`: `None` when it is not set, and an error when it
    /// is not Unicode.
    pub fn get(&self, name: &str) -> io::Result<Option<String>> {
        match self.0.get(name) {
            None => Ok(None),
            Some(Some(value)) => Ok(Some(value.clone())),
            Some(None) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name} is not valid Unicode"),
            )),
        }
    }

    /// The names of the variables set, in byte order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

impl<N: Into<String>, V: Into<String>> FromIterator<(N, V)> for Variables {
    fn from_iter<I: IntoIterator<Item = (N, V)>>(variables: I) -> Variables {
        Variables(
            variables
                .into_iter()
                .map(|(name, value)| (name.into(), Some(value.into())))
                .collect(),
        )
    }
}

impl fmt::Debug for Variables {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Variables")
            .field(&self.0.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::Variables;

    /// `bytes` as the operating system would give them, which need not be Unicode.
    #[cfg(unix)]
    fn os(bytes: &[u8]) -> OsString {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(bytes.to_vec())
    }

    #[test]
    #[cfg(unix)]
    fn a_value_that_is_not_unicode_is_refused_when_read_without_repeating_it() {
        let variables = Variables::from_os([
            (os(b"ACME_GREETING"), os(b"made up \xff")),
            (os(b"ACME_LOG"), os(b"warn")),
            (os(b"ACME_\xffODD"), os(b"made up")),
        ]);
        let error = variables.get("ACME_GREETING").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "ACME_GREETING is not valid Unicode");
        assert_eq!(variables.get("ACME_LOG").unwrap().as_deref(), Some("warn"));
        assert_eq!(variables.get("ACME_SURPRISE").unwrap(), None);
        // A name that is not Unicode is converted lossily, so the unknown-variable
        // refusal can still name it.
        assert_eq!(
            variables.names().collect::<Vec<_>>(),
            ["ACME_GREETING", "ACME_LOG", "ACME_\u{fffd}ODD"]
        );
        // Debug output names the variables and never shows a value.
        let debug = format!("{variables:?}");
        assert!(
            debug.contains("ACME_LOG") && !debug.contains("warn"),
            "{debug}"
        );
    }

    #[test]
    fn variables_built_in_code_are_all_unicode() {
        let variables: Variables = [("ACME_GREETING", "made up")].into_iter().collect();
        assert_eq!(
            variables.get("ACME_GREETING").unwrap().as_deref(),
            Some("made up")
        );
        assert_eq!(
            variables,
            Variables::from_os([(OsString::from("ACME_GREETING"), OsString::from("made up"))])
        );
    }
}
