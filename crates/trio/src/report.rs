//! What a program was built with, and the digest of its profile's policy.
//!
//! The build report names the profile, Trio's version and revision, the profile crate's
//! Cargo features, the components and storage adapter, how people sign in, which
//! hardening options are on, the seal, the modules, and two digests: the declarations'
//! and the policy's. Who reads it is the profile's choice, [`BuildReportAccess`].
//!
//! The policy digest is one SHA-256 over [`policy_text`]: the values the profile
//! chooses, the application's own policy included, and nothing else. The profile's
//! release check is a function and is not covered. The digest depends on the profile
//! alone, so every command of the same program computes the same digest.

use std::sync::Arc;

use axum::{Json, Router, extract::State, routing::get};
use serde::Serialize;
use trio_core::{Actor, ApiError, App, Catalog, Component, Status};
use trio_settings::{SealMode, sha256_text};

use crate::{Components, Profile, SignInKind, Storage, seal_of};

/// The path Trio serves the build report at, to administrators, when the profile
/// chooses [`BuildReportAccess::Administrators`].
pub const BUILD_REPORT_PATH: &str = "/api/v1/trio/build";

/// Who reads the build report. Trio has no default: the profile chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildReportAccess {
    /// Nobody reads it.
    Off,
    /// Trio serves it at [`BUILD_REPORT_PATH`] to administrators, and answers members
    /// 403. Only with [`Components::Trio`]: an application that brings its own
    /// components serves it itself, with [`BuildReportAccess::Application`].
    Administrators,
    /// Every request carries it as an `axum::Extension<Arc<BuildReport>>`, for the
    /// application's own endpoint to serve to whom it chooses. With either kind of
    /// components.
    Application,
}

/// What a program was built with, as the build report shows it. A seal never holds a
/// secret, so the report never shows one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BuildReport {
    /// The profile's name.
    pub profile: String,
    /// The version of Trio, and the revision it was built from.
    pub trio: ReportedTrio,
    /// The profile crate's Cargo features, sorted; empty for a program built without the
    /// build step.
    pub features: Vec<&'static str>,
    /// Where the components around the modules come from: `trio` or `application`.
    pub components: &'static str,
    /// The storage adapter: `embedded` or `postgres`.
    pub storage: &'static str,
    /// How people sign in, as far as Trio reads it: `openid_connect` or
    /// `local_accounts`; `None` when the application's own components read their own.
    pub sign_in: Option<&'static str>,
    /// Whether each option is on: with Trio's components, `audit`, `limits`,
    /// `switches`, and `lockdown`; always, `unknown_variables` and
    /// `sealed_configuration`; in that order.
    pub options: Vec<ReportedOption>,
    /// The digest of the profile's declarations.
    pub declarations_digest: String,
    /// The digest of the profile's policy, [`policy_digest`].
    pub policy_digest: String,
    /// The seal, when the profile seals its configuration.
    pub seal: Option<ReportedSeal>,
    /// The application's modules, active and planned, in catalog order.
    pub modules: Vec<ReportedModule>,
}

/// Trio, as the build report names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportedTrio {
    /// Trio's version.
    pub version: &'static str,
    /// The full commit of Trio's git source the program was built from; `None` for a
    /// path or registry source, or a program built without the build step.
    pub revision: Option<&'static str>,
}

/// One option, as the build report names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportedOption {
    /// The option's name, such as `audit`.
    pub name: &'static str,
    /// Whether the profile turned it on.
    pub on: bool,
}

/// The seal, as the build report shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportedSeal {
    /// `development` or `release`.
    pub mode: &'static str,
    /// The seal's digest.
    pub digest: &'static str,
    /// The sealed values, sorted by name.
    pub settings: Vec<ReportedSetting>,
}

/// One sealed value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportedSetting {
    /// The variable's full name, prefix included.
    pub name: &'static str,
    /// Its sealed value.
    pub value: &'static str,
}

/// One module, as the build report lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportedModule {
    /// The module's ID.
    pub id: &'static str,
    /// Its name.
    pub name: &'static str,
    /// Whether it serves features yet.
    pub status: Status,
}

/// The name of the storage adapter `storage` chooses.
fn adapter_name(storage: &Storage) -> &'static str {
    match *storage {
        #[cfg(feature = "embedded")]
        Storage::Embedded(_) => "embedded",
        #[cfg(feature = "postgres")]
        Storage::Postgres(_) => "postgres",
    }
}

impl BuildReport {
    /// The report of a program built with `profile`, serving `app`.
    pub fn of<P: Profile + ?Sized>(profile: &P, app: &App) -> BuildReport {
        let configuration = profile.configuration();
        let stamp = profile.build_stamp();
        let components = profile.components();
        let mut options = Vec::new();
        if let Components::Trio(trio) = &components {
            options.extend([
                ("audit", trio.audit.is_some()),
                ("limits", trio.limits.is_some()),
                ("switches", trio.switches.is_some()),
                ("lockdown", trio.lockdown.is_some()),
            ]);
        }
        options.extend([
            (
                "unknown_variables",
                configuration.unknown_variables.is_some(),
            ),
            ("sealed_configuration", configuration.sealing.is_some()),
        ]);
        BuildReport {
            profile: profile.name().to_owned(),
            trio: ReportedTrio {
                version: env!("CARGO_PKG_VERSION"),
                revision: stamp.and_then(|stamp| stamp.trio_revision),
            },
            features: stamp.map_or_else(Vec::new, |stamp| stamp.features.to_vec()),
            components: match components {
                Components::Trio(_) => "trio",
                Components::Application { .. } => "application",
            },
            storage: adapter_name(&profile.storage()),
            sign_in: components.sign_in_kind().map(|kind| match kind {
                SignInKind::OpenIdConnect => "openid_connect",
                SignInKind::LocalAccounts => "local_accounts",
            }),
            options: options
                .into_iter()
                .map(|(name, on)| ReportedOption { name, on })
                .collect(),
            declarations_digest: configuration.digest(),
            policy_digest: policy_digest(profile),
            seal: seal_of(profile).map(|seal| ReportedSeal {
                mode: match seal.mode {
                    SealMode::Development => "development",
                    SealMode::Release => "release",
                },
                digest: seal.digest,
                settings: seal
                    .settings
                    .iter()
                    .map(|&(name, value)| ReportedSetting { name, value })
                    .collect(),
            }),
            modules: app
                .modules()
                .map(|module| ReportedModule {
                    id: module.id,
                    name: module.name,
                    status: module.status,
                })
                .collect(),
        }
    }
}

/// The canonical text of the profile's policy, which [`policy_digest`] is taken of:
///
/// ```text
/// trio policy 1
/// profile <name>
/// declarations <the declarations' digest>
/// features <the Cargo features, comma-separated; none; or unstamped without a build stamp>
/// seal <the seal's digest, or none>
/// storage <Profile::storage, as Debug writes it>
/// components <Profile::components, as Debug writes it>
/// service <Profile::service_policy, as Debug writes it>
/// readiness <Profile::readiness, as Debug writes it>
/// development-tools <Profile::development_tools, as Debug writes it>
/// build-report <Profile::build_report, as Debug writes it>
/// messages <Profile::messages without its texts, as Debug writes it>
/// own <the digest of Profile::own_policy>
/// ```
///
/// Every line ends with a newline. The policies hold no function or hash map, so their
/// `Debug` text is the same at every start; the development tools' access check, a
/// function, is written as `Check` alone. The messages line names the base language,
/// the languages of the core packs, sorted, the pack policy, and each reason's key with
/// the profile's key it maps to, sorted by the reason's key: the map is a function, so it
/// enters as the keys it gives, and the packs' texts are left out, so no catalog is
/// merged for the digest. The declarations enter through their digest,
/// which says whether sealing is on but not what the profile's release check, a function,
/// accepts: two profiles that differ only in their release check have the same digest, and
/// an application that wants its release rule in the digest writes it into
/// [`Profile::own_policy`]. Trio's revision is code, not policy, and is left out. So are
/// the modules: the text depends on the profile alone, so every command,
/// `add-administrator` too, which assembles no application, computes the same digest as
/// `serve`, while the Cargo features, which choose the code built in, are in it.
pub fn policy_text<P: Profile + ?Sized>(profile: &P) -> String {
    let features = match profile.build_stamp() {
        None => "unstamped".to_owned(),
        Some(stamp) if stamp.features.is_empty() => "none".to_owned(),
        Some(stamp) => stamp.features.join(","),
    };
    let seal = seal_of(profile).map_or("none", |seal| seal.digest);
    format!(
        "trio policy 1\nprofile {}\ndeclarations {}\nfeatures {features}\nseal {seal}\n\
         storage {:?}\ncomponents {:?}\nservice {:?}\nreadiness {:?}\ndevelopment-tools {:?}\n\
         build-report {:?}\n\
         messages {:?}\nown {}\n",
        profile.name(),
        profile.configuration().digest(),
        profile.storage(),
        profile.components(),
        profile.service_policy(),
        profile.readiness(),
        profile.development_tools(),
        profile.build_report(),
        profile.messages().digest_policy(),
        sha256_text(&profile.own_policy()),
    )
}

/// `sha256:` and the lowercase hex SHA-256 of [`policy_text`]: one digest of everything
/// the profile decides, its own policy included.
pub fn policy_digest<P: Profile + ?Sized>(profile: &P) -> String {
    sha256_text(&policy_text(profile))
}

/// The component that serves the build report to administrators.
pub(crate) struct BuildReportComponent(pub(crate) Arc<BuildReport>);

impl Component for BuildReportComponent {
    fn name(&self) -> &'static str {
        "build-report"
    }

    fn paths(&self) -> &'static [&'static str] {
        &[BUILD_REPORT_PATH]
    }

    fn routes(&self, _catalog: Catalog) -> Router {
        Router::new()
            .route(BUILD_REPORT_PATH, get(read_build_report))
            .with_state(Arc::clone(&self.0))
    }
}

/// The build report, for administrators.
async fn read_build_report(
    State(report): State<Arc<BuildReport>>,
    actor: Actor,
) -> Result<Json<BuildReport>, ApiError> {
    actor.require_administrator()?;
    Ok(Json(BuildReport::clone(&report)))
}
