//! Which profile the file belongs to, in table `trio_core.owner`, written once, and the
//! policy digest of every start, in table `trio_core.starts`, keyed by position, which
//! the adapter only ever appends to.

use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use trio_core::{
    OwnerStore, Ownership, StorageError, StorageFuture, claim_problem, owner_refusal, utc_text,
};

use crate::{Embedded, JsonTable, decode, encode, failed, now};

pub(crate) const OWNER: JsonTable = JsonTable::new("trio_core.owner");

/// The one key of [`OWNER`].
const OWNER_KEY: &str = "owner";

pub(crate) const STARTS: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("trio_core.starts");

/// The owner as kept.
#[derive(Serialize, Deserialize)]
struct OwnerRecord {
    profile: String,
    claimed_at: i64,
}

/// A start as kept.
#[derive(Serialize, Deserialize)]
struct StartRecord {
    started_at: i64,
    policy_digest: String,
}

impl OwnerStore for Embedded {
    /// Claims the file, or checks its owner, and appends the start, in one write that
    /// waits for the write before it at most the policy's `write_wait_timeout`.
    fn claim<'a>(
        &'a self,
        profile: &'a str,
        policy_digest: &'a str,
    ) -> StorageFuture<'a, Ownership> {
        Box::pin(async move {
            if let Some(problem) = claim_problem(profile, policy_digest) {
                return Err(StorageError::Invalid(problem));
            }
            let mut write = self.write().await?;
            let claimed_at = match write.get_from::<OwnerRecord>(OWNER, OWNER_KEY)? {
                Some(owner) if owner.profile == profile => owner.claimed_at,
                // The write is dropped, so nothing is kept.
                Some(owner) => {
                    return Err(StorageError::Refused(owner_refusal(
                        &owner.profile,
                        profile,
                    )));
                }
                None => {
                    let owner = OwnerRecord {
                        profile: profile.to_owned(),
                        claimed_at: now(),
                    };
                    write.put_into(OWNER, OWNER_KEY, &owner)?;
                    owner.claimed_at
                }
            };
            let start = encode(&StartRecord {
                started_at: now(),
                policy_digest: policy_digest.to_owned(),
            })?;
            let previous_policy_digest = {
                let mut starts = write.inner.open_table(STARTS).map_err(failed)?;
                let (position, previous) = match starts.last().map_err(failed)? {
                    Some((last, bytes)) => {
                        let position = last.value();
                        let record: StartRecord =
                            decode("trio_core.starts", &position.to_string(), bytes.value())?;
                        (position + 1, Some(record.policy_digest))
                    }
                    None => (1, None),
                };
                starts.insert(position, start.as_slice()).map_err(failed)?;
                previous
            };
            write.commit().await?;
            Ok(Ownership {
                claimed_at: utc_text(claimed_at),
                previous_policy_digest,
            })
        })
    }
}
