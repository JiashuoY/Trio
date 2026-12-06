//! Build stamps for tests, made without the build step.

use crate::{BuildStamp, Configuration, Seal, SealMode};

/// `text` for the rest of the test run.
fn leak(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}

/// A build stamp as the build step would make it for `configuration`, with this
/// revision, these features, and, when given, a seal with this mode and these values:
/// both digests are computed and the features and values sorted. Nothing is checked, so
/// a test can make a seal the build step would refuse; a test that needs a mismatched
/// digest writes a [`BuildStamp`] itself.
pub fn stamp(
    configuration: &Configuration,
    trio_revision: Option<&str>,
    features: &[&str],
    seal: Option<(SealMode, &[(&str, &str)])>,
) -> &'static BuildStamp {
    let mut features: Vec<&'static str> = features.iter().map(|feature| leak(feature)).collect();
    features.sort_unstable();
    let seal = seal.map(|(mode, settings)| {
        let mut settings: Vec<(&'static str, &'static str)> = settings
            .iter()
            .map(|(name, value)| (leak(name), leak(value)))
            .collect();
        settings.sort_unstable();
        Seal {
            mode,
            digest: leak(&Seal::digest_of(mode, &settings)),
            settings: settings.leak(),
        }
    });
    Box::leak(Box::new(BuildStamp {
        trio_revision: trio_revision.map(leak),
        features: features.leak(),
        declarations_digest: leak(&configuration.digest()),
        seal,
    }))
}
