//! Where sign-in reads its configuration: the variables of the way the profile chose.

use std::io;

use reqwest::Url;

use crate::{OidcConfig, PUBLIC_URL_VARIABLE, SignInKind, variable_name};

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// How sign-in is configured, for the way the profile's [`SignIn`](crate::SignIn)
/// chose.
#[derive(Clone, Debug)]
pub enum SignInConfig {
    /// The OpenID Connect provider people sign in through.
    OpenIdConnect(OidcConfig),
    /// Local accounts.
    LocalAccounts(LocalAccountConfig),
}

/// How local accounts are reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAccountConfig {
    /// The address people open the application at, without a trailing slash.
    pub public_url: String,
}

impl LocalAccountConfig {
    /// Reads the configuration through `read`, which returns a variable's value, by its
    /// full name, or `None` when it is not set.
    pub fn from_variables(
        prefix: &str,
        read: impl Fn(&str) -> io::Result<Option<String>>,
    ) -> io::Result<LocalAccountConfig> {
        let name = variable_name(prefix, PUBLIC_URL_VARIABLE);
        let public_url = match read(&name)? {
            Some(value) if !value.trim().is_empty() => value,
            Some(_) => return Err(invalid(format!("{name} cannot be empty"))),
            None => {
                return Err(invalid(format!(
                    "set {name} to the address people open the application at, such as \
                     https://app.example.com"
                )));
            }
        };
        let public_url = public_url.trim().trim_end_matches('/').to_owned();
        let parsed = Url::parse(&public_url)
            .map_err(|error| invalid(format!("{name} is not a URL: {error}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(invalid(format!("{name} must be an http or https URL")));
        }
        Ok(LocalAccountConfig { public_url })
    }
}

impl SignInConfig {
    /// Reads the configuration of the way `kind` names through `read`, which returns a
    /// variable's value, by its full name, or `None` when it is not set.
    pub fn from_variables(
        prefix: &str,
        kind: SignInKind,
        read: impl Fn(&str) -> io::Result<Option<String>>,
    ) -> io::Result<SignInConfig> {
        match kind {
            SignInKind::OpenIdConnect => {
                OidcConfig::from_variables(prefix, read).map(SignInConfig::OpenIdConnect)
            }
            SignInKind::LocalAccounts => {
                LocalAccountConfig::from_variables(prefix, read).map(SignInConfig::LocalAccounts)
            }
        }
    }

    /// The address people open the application at, without a trailing slash.
    pub fn public_url(&self) -> &str {
        match self {
            SignInConfig::OpenIdConnect(config) => &config.public_url,
            SignInConfig::LocalAccounts(config) => &config.public_url,
        }
    }

    /// Whether people reach the application over HTTPS, so cookies are marked `Secure`.
    pub fn secure(&self) -> bool {
        self.public_url().starts_with("https://")
    }

    /// The origin browsers send with requests from the application's own pages.
    pub fn origin(&self) -> String {
        let public_url = self.public_url();
        Url::parse(public_url).map_or_else(
            |_| public_url.to_owned(),
            |url| url.origin().ascii_serialization(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_accounts_need_only_the_public_url() {
        let read = |url: Option<&'static str>| {
            move |name: &str| {
                Ok(match name {
                    "ACME_PUBLIC_URL" => url.map(str::to_owned),
                    _ => None,
                })
            }
        };
        let config = SignInConfig::from_variables(
            "ACME",
            SignInKind::LocalAccounts,
            read(Some("https://acme.test/")),
        )
        .unwrap();
        assert_eq!(config.public_url(), "https://acme.test");
        assert!(config.secure());
        assert_eq!(config.origin(), "https://acme.test");
        let missing = SignInConfig::from_variables("ACME", SignInKind::LocalAccounts, read(None))
            .unwrap_err();
        assert!(missing.to_string().contains("ACME_PUBLIC_URL"), "{missing}");
        let ftp = SignInConfig::from_variables(
            "ACME",
            SignInKind::LocalAccounts,
            read(Some("ftp://acme.test")),
        )
        .unwrap_err();
        assert!(ftp.to_string().contains("http or https"), "{ftp}");
        // OpenID Connect needs its issuer, which local accounts never read.
        let oidc = SignInConfig::from_variables(
            "ACME",
            SignInKind::OpenIdConnect,
            read(Some("https://acme.test")),
        )
        .unwrap_err();
        assert!(oidc.to_string().contains("ACME_OIDC_ISSUER"), "{oidc}");
    }
}
