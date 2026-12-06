//! Which profile the database belongs to, and the policy digest of every start, in
//! schema `trio_core`. Triggers keep both tables append-only.

use trio_core::{
    OwnerStore, Ownership, Schema, StorageError, StorageFuture, claim_problem, owner_refusal,
};

use crate::{CORE_SCHEMA, Postgres, apply_in, failed, utc};

/// The schema the core keeps the owner and the start history in.
fn core_schema() -> Schema {
    Schema {
        name: CORE_SCHEMA.to_owned(),
        sql: Some(include_str!("../sql/core.sql")),
        tables: &[],
    }
}

impl OwnerStore for Postgres {
    /// Prepares schema `trio_core`, marked with the digest of its SQL like every
    /// schema, then claims the database, or checks its owner, and appends the start, in
    /// one transaction under the advisory lock applies and resets take, so concurrent
    /// first starts claim once.
    fn claim<'a>(
        &'a self,
        profile: &'a str,
        policy_digest: &'a str,
    ) -> StorageFuture<'a, Ownership> {
        Box::pin(async move {
            if let Some(problem) = claim_problem(profile, policy_digest) {
                return Err(StorageError::Invalid(problem));
            }
            let mut transaction = self.begin_locked().await?;
            apply_in(&mut transaction, &[core_schema()]).await?;
            let owner: Option<(String, String)> = sqlx::query_as(concat!(
                "SELECT profile, ",
                utc!("claimed_at"),
                " FROM trio_core.owner FOR UPDATE"
            ))
            .fetch_optional(&mut *transaction)
            .await
            .map_err(failed)?;
            let previous_policy_digest: Option<String> = sqlx::query_scalar(
                "SELECT policy_digest FROM trio_core.starts ORDER BY position DESC LIMIT 1",
            )
            .fetch_optional(&mut *transaction)
            .await
            .map_err(failed)?;
            let claimed_at = match owner {
                Some((owner, claimed_at)) if owner == profile => claimed_at,
                // The transaction is dropped, so nothing is kept.
                Some((owner, _)) => {
                    return Err(StorageError::Refused(owner_refusal(&owner, profile)));
                }
                None => sqlx::query_scalar(concat!(
                    "INSERT INTO trio_core.owner (profile) VALUES ($1) RETURNING ",
                    utc!("claimed_at")
                ))
                .bind(profile)
                .fetch_one(&mut *transaction)
                .await
                .map_err(failed)?,
            };
            sqlx::query("INSERT INTO trio_core.starts (policy_digest) VALUES ($1)")
                .bind(policy_digest)
                .execute(&mut *transaction)
                .await
                .map_err(failed)?;
            transaction.commit().await.map_err(failed)?;
            Ok(Ownership {
                claimed_at,
                previous_policy_digest,
            })
        })
    }
}
