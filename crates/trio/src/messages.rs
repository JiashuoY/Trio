//! The profile's messages: its base language, its core packs, the limits they keep to,
//! and the key of its own that each of Trio's refusal reasons is shown under.

use std::collections::BTreeSet;

use trio_core::{Localizer, Reason};
use trio_i18n::{Catalog, Owner, PackPolicy, PackSet, RESERVED_NAMESPACE, placeholders};

/// The messages a profile chooses. Trio has no default for any of them.
///
/// The packs are merged into one catalog with
/// [`Catalog::merge`](trio_i18n::Catalog::merge) when the service is built. Errors are
/// then shown in the base language: each of Trio's refusals under the key
/// `refusal_key` maps its reason to, and each application error built with
/// [`ApiError::keyed`](trio_core::ApiError::keyed) under its own key when the catalog
/// knows it.
#[derive(Clone, Copy, Debug)]
pub struct Messages {
    /// The language every key has a text in, which errors are shown in.
    pub base_language: &'static str,
    /// The application's core packs, each set owned by [`Owner::Core`]. Modules declare
    /// their own packs with [`App::messages`](trio_core::App::messages); a module's set
    /// here is refused.
    pub packs: &'static [PackSet],
    /// The limits the packs are checked against.
    pub policy: PackPolicy,
    /// The key in the profile's packs each refusal reason is shown under. Its text may
    /// show any of the reason's [parameters](Reason::parameters), and no other. A
    /// `match` naming every reason makes a reason Trio adds later stop the profile's
    /// build until it is mapped.
    pub refusal_key: fn(Reason) -> &'static str,
}

/// The messages as the policy digest covers them: everything [`Messages`] chooses but
/// the pack texts and the function, which are written out instead as the languages of
/// the packs and the key each reason maps to.
#[derive(Debug)]
#[expect(dead_code, reason = "read through Debug, for the policy text")]
pub(crate) struct MessagesPolicy {
    base_language: &'static str,
    languages: Vec<&'static str>,
    policy: PackPolicy,
    refusals: Vec<(&'static str, &'static str)>,
}

impl Messages {
    /// The catalog the packs merge into, and a localizer of it; or every problem found,
    /// each starting `messages: `.
    ///
    /// With `modules`, the packs the application's modules declared with
    /// [`App::messages`](trio_core::App::messages), the core packs are merged with them,
    /// and every reason must map to a key of the merged catalog. Without them, for the
    /// profile alone, the core packs are merged by themselves, and a reason may map to a
    /// key the core packs lack only when no core key shares its namespace, so that it
    /// can name a module's key; the start checks it against the merged catalog.
    pub(crate) fn localizer(&self, modules: Option<&[PackSet]>) -> Result<Localizer, Vec<String>> {
        let mut problems = Vec::new();
        if self
            .packs
            .iter()
            .any(|set| matches!(set.owner, Owner::Module(_)))
        {
            problems.push("messages: module packs are declared with App::messages".to_owned());
        }
        for reason in Reason::ALL {
            let key = (self.refusal_key)(*reason);
            if namespace_of(key) == RESERVED_NAMESPACE {
                problems.push(format!(
                    "messages: {reason:?} maps to {key}, in the {RESERVED_NAMESPACE} \
                     namespace Trio keeps for itself"
                ));
            }
        }
        let sets: Vec<PackSet> = self
            .packs
            .iter()
            .chain(modules.unwrap_or_default())
            .copied()
            .collect();
        let catalog = match Catalog::merge(self.base_language, &sets, &self.policy) {
            Ok(catalog) => catalog,
            Err(errors) => {
                problems.extend(errors.iter().map(|error| format!("messages: {error}")));
                return Err(problems);
            }
        };
        let base = self.base_language;
        if !catalog.languages().iter().any(|(tag, _, _)| *tag == base) {
            problems.push(format!("messages: the base language {base} has no pack"));
            return Err(problems);
        }
        // Without the modules, the catalog holds the core keys alone.
        let core_namespaces: BTreeSet<&str> = catalog.keys().map(namespace_of).collect();
        for reason in Reason::ALL {
            let key = (self.refusal_key)(*reason);
            if namespace_of(key) == RESERVED_NAMESPACE {
                continue;
            }
            let Some(text) = catalog.text(base, key) else {
                if modules.is_some() || core_namespaces.contains(namespace_of(key)) {
                    problems.push(format!(
                        "messages: {reason:?} maps to {key}, which the {base} pack lacks"
                    ));
                }
                continue;
            };
            for name in placeholders(text) {
                if !reason.parameters().contains(&name) {
                    problems.push(format!(
                        "messages: {key} uses {{{name}}}, which {reason:?} does not give"
                    ));
                }
            }
        }
        if problems.is_empty() {
            Ok(Localizer::new(catalog, self.refusal_key))
        } else {
            Err(problems)
        }
    }

    /// What the policy digest covers of the messages, from the profile's choice alone:
    /// no catalog is merged.
    pub(crate) fn digest_policy(&self) -> MessagesPolicy {
        let mut languages: Vec<&'static str> = self
            .packs
            .iter()
            .flat_map(|set| set.packs.iter().map(|source| source.language))
            .collect();
        languages.sort_unstable();
        languages.dedup();
        let mut refusals: Vec<(&'static str, &'static str)> = Reason::ALL
            .iter()
            .map(|reason| (reason.key(), (self.refusal_key)(*reason)))
            .collect();
        refusals.sort_unstable();
        MessagesPolicy {
            base_language: self.base_language,
            languages,
            policy: self.policy,
            refusals,
        }
    }
}

/// The first segment of a key.
fn namespace_of(key: &str) -> &str {
    key.split('.').next().unwrap_or_default()
}
