//! The record of which profile the storage belongs to, and of each start.
//!
//! Storage belongs to the application whose profile first started on it, known by the
//! profile's name. The adapters Trio offers, the embedded one and PostgreSQL, keep the
//! owner, claimed once, and a start history they only ever append to: the digest of the
//! profile's policy at every start that reaches the claim. A later start by another
//! profile, or by the same application under a new name, is refused before anything is
//! applied, so one application never prepares its schemas in, or reads the records of,
//! another's storage. This is part of the core, not an option: storage that belongs to
//! another application is a fact about the data, not a choice. Trio refuses to start on
//! an adapter that does not implement [`OwnerStore`].

use crate::StorageFuture;

/// The record of which profile the storage belongs to, and of each start, which the
/// adapters Trio offers keep.
pub trait OwnerStore: Send + Sync {
    /// Claims the storage for `profile`, the profile's name, at its first start, or
    /// checks that it belongs to `profile` at a later one, and appends `policy_digest` to
    /// the start history, in one transaction under the adapter's lock, so concurrent
    /// first starts claim once. A start that fails after its claim, such as on a schema
    /// whose declaration changed, keeps its entry.
    /// Storage another profile claimed is refused with
    /// [`StorageError::Refused`](crate::StorageError::Refused) and
    /// [`owner_refusal`]'s text, with nothing written. An empty profile name or digest
    /// is refused with [`StorageError::Invalid`](crate::StorageError::Invalid).
    fn claim<'a>(
        &'a self,
        profile: &'a str,
        policy_digest: &'a str,
    ) -> StorageFuture<'a, Ownership>;
}

/// What a claim found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ownership {
    /// When the storage was first claimed, in UTC with milliseconds, such as
    /// `2026-12-05T10:00:00.000Z`.
    pub claimed_at: String,
    /// The policy digest of the start before this one; `None` at the first claim.
    pub previous_policy_digest: Option<String>,
}

/// Why `profile` may not start on storage that belongs to `owner`.
pub fn owner_refusal(owner: &str, profile: &str) -> String {
    format!(
        "the storage belongs to {owner}, so {profile} will not start on it; give {profile} \
         storage of its own"
    )
}

/// Why a claim is refused before the storage is touched, if it is: the profile's name
/// and the policy digest must not be empty.
pub fn claim_problem(profile: &str, policy_digest: &str) -> Option<String> {
    if profile.is_empty() {
        Some("the storage cannot be claimed for a profile without a name".to_owned())
    } else if policy_digest.is_empty() {
        Some("the storage cannot be claimed without the policy digest".to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_names_both_profiles() {
        assert_eq!(
            owner_refusal("First made-up application", "Second"),
            "the storage belongs to First made-up application, so Second will not start on \
             it; give Second storage of its own"
        );
    }

    #[test]
    fn a_claim_needs_a_name_and_a_digest() {
        assert_eq!(claim_problem("Made-up", "sha256:00"), None);
        assert!(
            claim_problem("", "sha256:00")
                .unwrap()
                .contains("without a name")
        );
        assert!(
            claim_problem("Made-up", "")
                .unwrap()
                .contains("policy digest")
        );
    }
}
