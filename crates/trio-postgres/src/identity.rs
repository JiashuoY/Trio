//! Sign-in's records in PostgreSQL, in schema `trio_identity`.

use std::time::Duration;

use sqlx::AssertSqlSafe;
use trio_core::{Schema, StorageFuture, Transaction};
use trio_identity::{
    IdentityStore,
    store::{
        Account, AccountCredentials, Attempt, EndedSession, LiveSession, NewAccount, NewSession,
        Person, PersonSummary, ServiceAccount,
    },
};

use crate::{IDENTITY_SCHEMA, Postgres, connection, failed, utc};

const SERVICE_ACCOUNT_COLUMNS: &str = concat!(
    "client_id, name, created_by, ",
    utc!("created_at"),
    " AS created_at, changed_by, ",
    utc!("changed_at"),
    " AS changed_at, ",
    utc!("last_used_at"),
    " AS last_used_at"
);

#[derive(sqlx::FromRow)]
struct ServiceAccountRow {
    client_id: String,
    name: String,
    created_by: String,
    created_at: String,
    changed_by: String,
    changed_at: String,
    last_used_at: Option<String>,
}

impl From<ServiceAccountRow> for ServiceAccount {
    fn from(row: ServiceAccountRow) -> ServiceAccount {
        ServiceAccount {
            client_id: row.client_id,
            name: row.name,
            created_by: row.created_by,
            created_at: row.created_at,
            changed_by: row.changed_by,
            changed_at: row.changed_at,
            last_used_at: row.last_used_at,
        }
    }
}

const ACCOUNT_COLUMNS: &str = concat!(
    "person_id, name, email, administrator, enabled, created_by, ",
    utc!("created_at"),
    " AS created_at, changed_by, ",
    utc!("changed_at"),
    " AS changed_at"
);

#[derive(sqlx::FromRow)]
struct AccountRow {
    person_id: String,
    name: String,
    email: Option<String>,
    administrator: bool,
    enabled: bool,
    created_by: String,
    created_at: String,
    changed_by: String,
    changed_at: String,
}

impl From<AccountRow> for Account {
    fn from(row: AccountRow) -> Account {
        Account {
            person_id: row.person_id,
            name: row.name,
            email: row.email,
            administrator: row.administrator,
            enabled: row.enabled,
            created_by: row.created_by,
            created_at: row.created_at,
            changed_by: row.changed_by,
            changed_at: row.changed_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct CredentialsRow {
    name: String,
    email: Option<String>,
    administrator: bool,
    enabled: bool,
    password_hash: String,
}

#[derive(sqlx::FromRow)]
struct PersonRow {
    person_id: String,
    name: String,
    email: Option<String>,
    first_signed_in_at: String,
    last_signed_in_at: String,
    open_sessions: i64,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    person_id: String,
    groups: Vec<String>,
    administrator: bool,
    name: String,
    email: Option<String>,
    expires_at: String,
}

fn seconds(duration: Duration) -> f64 {
    duration.as_secs_f64()
}

impl IdentityStore for Postgres {
    fn schema(&self) -> Option<Schema> {
        Some(Schema {
            name: IDENTITY_SCHEMA.to_owned(),
            sql: Some(include_str!("../sql/identity.sql")),
            tables: &[],
        })
    }

    fn start_attempt<'a>(
        &'a self,
        attempt: &'a Attempt,
        lifetime: Duration,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let mut transaction = self.pool.begin().await.map_err(failed)?;
            sqlx::query(
                "DELETE FROM trio_identity.pending_sign_ins
                 WHERE started_at < now() - make_interval(secs => $1)",
            )
            .bind(seconds(lifetime))
            .execute(&mut *transaction)
            .await
            .map_err(failed)?;
            sqlx::query(
                "INSERT INTO trio_identity.pending_sign_ins
                     (state_digest, code_verifier, nonce, return_to)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(&attempt.state_digest)
            .bind(&attempt.code_verifier)
            .bind(&attempt.nonce)
            .bind(&attempt.return_to)
            .execute(&mut *transaction)
            .await
            .map_err(failed)?;
            transaction.commit().await.map_err(failed)
        })
    }

    fn take_attempt<'a>(
        &'a self,
        state_digest: &'a str,
        lifetime: Duration,
    ) -> StorageFuture<'a, Option<Attempt>> {
        Box::pin(async move {
            let taken: Option<(String, String, String)> = sqlx::query_as(
                "DELETE FROM trio_identity.pending_sign_ins
                 WHERE state_digest = $1 AND started_at >= now() - make_interval(secs => $2)
                 RETURNING code_verifier, nonce, return_to",
            )
            .bind(state_digest)
            .bind(seconds(lifetime))
            .fetch_optional(&self.pool)
            .await
            .map_err(failed)?;
            Ok(taken.map(|(code_verifier, nonce, return_to)| Attempt {
                state_digest: state_digest.to_owned(),
                code_verifier,
                nonce,
                return_to,
            }))
        })
    }

    fn record_sign_in<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person: &'a Person,
    ) -> StorageFuture<'a, Option<String>> {
        Box::pin(async move {
            let connection = connection(transaction)?;
            let inserted: Option<String> = sqlx::query_scalar(
                "INSERT INTO trio_identity.people (person_id, subject, name, email)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT DO NOTHING
                 RETURNING person_id",
            )
            .bind(&person.person_id)
            .bind(&person.subject)
            .bind(&person.name)
            .bind(&person.email)
            .fetch_optional(&mut *connection)
            .await
            .map_err(failed)?;
            if inserted.is_some() {
                return Ok(inserted);
            }
            // The subject signed in before, perhaps a moment ago in another browser, or
            // another subject already has this person ID.
            sqlx::query_scalar(
                "UPDATE trio_identity.people
                 SET name = $2, email = $3, last_signed_in_at = now()
                 WHERE subject = $1
                 RETURNING person_id",
            )
            .bind(&person.subject)
            .bind(&person.name)
            .bind(&person.email)
            .fetch_optional(&mut *connection)
            .await
            .map_err(failed)
        })
    }

    fn open_session<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        session: &'a NewSession,
        lifetime: Duration,
        idle_timeout: Duration,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let connection = connection(transaction)?;
            // Ended sessions are of no further use.
            sqlx::query(
                "DELETE FROM trio_identity.sessions
                 WHERE expires_at <= now()
                    OR last_seen_at <= now() - make_interval(secs => $1)",
            )
            .bind(seconds(idle_timeout))
            .execute(&mut *connection)
            .await
            .map_err(failed)?;
            sqlx::query(
                "INSERT INTO trio_identity.sessions
                     (token_digest, person_id, groups, administrator, id_token, expires_at)
                 VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
            )
            .bind(&session.token_digest)
            .bind(&session.person_id)
            .bind(&session.groups)
            .bind(session.administrator)
            .bind(&session.id_token)
            .bind(seconds(lifetime))
            .execute(&mut *connection)
            .await
            .map_err(failed)?;
            Ok(())
        })
    }

    fn delegate_session<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        from: &'a str,
        token_digest: &'a str,
        idle_timeout: Duration,
    ) -> StorageFuture<'a, Option<LiveSession>> {
        Box::pin(async move {
            let row: Option<SessionRow> = sqlx::query_as(concat!(
                "WITH opened AS (
                     INSERT INTO trio_identity.sessions
                         (token_digest, person_id, groups, administrator, id_token, expires_at)
                     SELECT $2, person_id, groups, administrator, '', expires_at
                     FROM trio_identity.sessions
                     WHERE token_digest = $1 AND expires_at > now()
                       AND last_seen_at > now() - make_interval(secs => $3)
                     RETURNING person_id, groups, administrator, expires_at)
                 SELECT o.person_id, o.groups, o.administrator, p.name, p.email, ",
                utc!("o.expires_at"),
                " AS expires_at
                 FROM opened o JOIN trio_identity.people p USING (person_id)"
            ))
            .bind(from)
            .bind(token_digest)
            .bind(seconds(idle_timeout))
            .fetch_optional(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(row.map(|row| LiveSession {
                person_id: row.person_id,
                name: row.name,
                email: row.email,
                groups: row.groups,
                administrator: row.administrator,
                expires_at: row.expires_at,
            }))
        })
    }

    fn end_session<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        token_digest: &'a str,
    ) -> StorageFuture<'a, Option<EndedSession>> {
        Box::pin(async move {
            let ended: Option<(String, String, Vec<String>, bool, String)> = sqlx::query_as(
                "WITH ended AS (
                     DELETE FROM trio_identity.sessions WHERE token_digest = $1
                     RETURNING person_id, groups, administrator, id_token)
                 SELECT e.person_id, p.name, e.groups, e.administrator, e.id_token
                 FROM ended e JOIN trio_identity.people p USING (person_id)",
            )
            .bind(token_digest)
            .fetch_optional(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(ended.map(
                |(person_id, name, groups, administrator, id_token)| EndedSession {
                    person_id,
                    name,
                    groups,
                    administrator,
                    id_token,
                },
            ))
        })
    }

    fn live_session<'a>(
        &'a self,
        token_digest: &'a str,
        idle_timeout: Duration,
    ) -> StorageFuture<'a, Option<LiveSession>> {
        Box::pin(async move {
            let row: Option<SessionRow> = sqlx::query_as(concat!(
                "WITH seen AS (
                     UPDATE trio_identity.sessions SET last_seen_at = now()
                     WHERE token_digest = $1 AND expires_at > now()
                       AND last_seen_at > now() - make_interval(secs => $2)
                       AND last_seen_at < now() - make_interval(secs => $2 / 2))
                 SELECT s.person_id, s.groups, s.administrator, p.name, p.email, ",
                utc!("s.expires_at"),
                " AS expires_at
                 FROM trio_identity.sessions s JOIN trio_identity.people p USING (person_id)
                 WHERE s.token_digest = $1 AND s.expires_at > now()
                   AND s.last_seen_at > now() - make_interval(secs => $2)"
            ))
            .bind(token_digest)
            .bind(seconds(idle_timeout))
            .fetch_optional(&self.pool)
            .await
            .map_err(failed)?;
            Ok(row.map(|row| LiveSession {
                person_id: row.person_id,
                name: row.name,
                email: row.email,
                groups: row.groups,
                administrator: row.administrator,
                expires_at: row.expires_at,
            }))
        })
    }

    fn revoke_sessions<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person_id: &'a str,
    ) -> StorageFuture<'a, Option<u64>> {
        Box::pin(async move {
            let connection = connection(transaction)?;
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM trio_identity.people WHERE person_id = $1)",
            )
            .bind(person_id)
            .fetch_one(&mut *connection)
            .await
            .map_err(failed)?;
            if !known {
                return Ok(None);
            }
            let revoked = sqlx::query("DELETE FROM trio_identity.sessions WHERE person_id = $1")
                .bind(person_id)
                .execute(&mut *connection)
                .await
                .map_err(failed)?
                .rows_affected();
            Ok(Some(revoked))
        })
    }

    fn people(&self, idle_timeout: Duration) -> StorageFuture<'_, Vec<PersonSummary>> {
        Box::pin(async move {
            let rows: Vec<PersonRow> = sqlx::query_as(concat!(
                "SELECT p.person_id, p.name, p.email, ",
                utc!("p.first_signed_in_at"),
                " AS first_signed_in_at, ",
                utc!("p.last_signed_in_at"),
                " AS last_signed_in_at,
                     (SELECT count(*) FROM trio_identity.sessions s
                      WHERE s.person_id = p.person_id AND s.expires_at > now()
                        AND s.last_seen_at > now() - make_interval(secs => $1))
                         AS open_sessions
                 FROM trio_identity.people p ORDER BY p.person_id"
            ))
            .bind(seconds(idle_timeout))
            .fetch_all(&self.pool)
            .await
            .map_err(failed)?;
            Ok(rows
                .into_iter()
                .map(|row| PersonSummary {
                    person_id: row.person_id,
                    name: row.name,
                    email: row.email,
                    first_signed_in_at: row.first_signed_in_at,
                    last_signed_in_at: row.last_signed_in_at,
                    open_sessions: row.open_sessions,
                })
                .collect())
        })
    }

    fn service_accounts(&self) -> StorageFuture<'_, Vec<ServiceAccount>> {
        Box::pin(async move {
            let rows: Vec<ServiceAccountRow> = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT {SERVICE_ACCOUNT_COLUMNS}
                 FROM trio_identity.service_accounts ORDER BY client_id"
            )))
            .fetch_all(&self.pool)
            .await
            .map_err(failed)?;
            Ok(rows.into_iter().map(ServiceAccount::from).collect())
        })
    }

    fn put_service_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        client_id: &'a str,
        name: &'a str,
        by: &'a str,
    ) -> StorageFuture<'a, ServiceAccount> {
        Box::pin(async move {
            let row: ServiceAccountRow = sqlx::query_as(AssertSqlSafe(format!(
                "INSERT INTO trio_identity.service_accounts AS a
                     (client_id, name, created_by, changed_by)
                 VALUES ($1, $2, $3, $3)
                 ON CONFLICT (client_id) DO UPDATE
                     SET name = excluded.name, changed_by = excluded.changed_by,
                         changed_at = now()
                 RETURNING {SERVICE_ACCOUNT_COLUMNS}"
            )))
            .bind(client_id)
            .bind(name)
            .bind(by)
            .fetch_one(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(row.into())
        })
    }

    fn delete_service_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        client_id: &'a str,
    ) -> StorageFuture<'a, Option<String>> {
        Box::pin(async move {
            sqlx::query_scalar(
                "DELETE FROM trio_identity.service_accounts WHERE client_id = $1 RETURNING name",
            )
            .bind(client_id)
            .fetch_optional(connection(transaction)?)
            .await
            .map_err(failed)
        })
    }

    fn use_service_account<'a>(
        &'a self,
        client_id: &'a str,
        precision: Duration,
    ) -> StorageFuture<'a, Option<String>> {
        Box::pin(async move {
            sqlx::query_scalar(
                "WITH used AS (
                     UPDATE trio_identity.service_accounts SET last_used_at = now()
                     WHERE client_id = $1
                       AND (last_used_at IS NULL
                            OR last_used_at <= now() - make_interval(secs => $2)))
                 SELECT name FROM trio_identity.service_accounts WHERE client_id = $1",
            )
            .bind(client_id)
            .bind(seconds(precision))
            .fetch_optional(&self.pool)
            .await
            .map_err(failed)
        })
    }

    fn accounts(&self) -> StorageFuture<'_, Vec<Account>> {
        Box::pin(async move {
            let rows: Vec<AccountRow> = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT {ACCOUNT_COLUMNS} FROM trio_identity.accounts ORDER BY person_id"
            )))
            .fetch_all(&self.pool)
            .await
            .map_err(failed)?;
            Ok(rows.into_iter().map(Account::from).collect())
        })
    }

    fn account_credentials<'a>(
        &'a self,
        person_id: &'a str,
    ) -> StorageFuture<'a, Option<AccountCredentials>> {
        Box::pin(async move {
            let row: Option<CredentialsRow> = sqlx::query_as(
                "SELECT name, email, administrator, enabled, password_hash
                 FROM trio_identity.accounts WHERE person_id = $1",
            )
            .bind(person_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(failed)?;
            Ok(row.map(|row| AccountCredentials {
                name: row.name,
                email: row.email,
                administrator: row.administrator,
                enabled: row.enabled,
                password_hash: row.password_hash,
            }))
        })
    }

    fn hold_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person_id: &'a str,
    ) -> StorageFuture<'a, Option<AccountCredentials>> {
        // FOR SHARE makes a change to the account wait for this transaction, and makes
        // this read wait for a change in progress and see it once it commits.
        Box::pin(async move {
            let row: Option<CredentialsRow> = sqlx::query_as(
                "SELECT name, email, administrator, enabled, password_hash
                 FROM trio_identity.accounts WHERE person_id = $1 FOR SHARE",
            )
            .bind(person_id)
            .fetch_optional(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(row.map(|row| AccountCredentials {
                name: row.name,
                email: row.email,
                administrator: row.administrator,
                enabled: row.enabled,
                password_hash: row.password_hash,
            }))
        })
    }

    fn create_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        account: &'a NewAccount,
        by: &'a str,
    ) -> StorageFuture<'a, Option<Account>> {
        Box::pin(async move {
            let row: Option<AccountRow> = sqlx::query_as(AssertSqlSafe(format!(
                "INSERT INTO trio_identity.accounts
                     (person_id, name, email, password_hash, administrator, enabled,
                      created_by, changed_by)
                 VALUES ($1, $2, $3, $4, $5, true, $6, $6)
                 ON CONFLICT (person_id) DO NOTHING
                 RETURNING {ACCOUNT_COLUMNS}"
            )))
            .bind(&account.person_id)
            .bind(&account.name)
            .bind(&account.email)
            .bind(&account.password_hash)
            .bind(account.administrator)
            .bind(by)
            .fetch_optional(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(row.map(Account::from))
        })
    }

    fn change_password<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person_id: &'a str,
        password_hash: &'a str,
        by: &'a str,
    ) -> StorageFuture<'a, Option<Account>> {
        Box::pin(async move {
            let row: Option<AccountRow> = sqlx::query_as(AssertSqlSafe(format!(
                "UPDATE trio_identity.accounts
                 SET password_hash = $2, changed_by = $3, changed_at = now()
                 WHERE person_id = $1
                 RETURNING {ACCOUNT_COLUMNS}"
            )))
            .bind(person_id)
            .bind(password_hash)
            .bind(by)
            .fetch_optional(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(row.map(Account::from))
        })
    }

    fn enable_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person_id: &'a str,
        enabled: bool,
        by: &'a str,
    ) -> StorageFuture<'a, Option<Account>> {
        Box::pin(async move {
            let row: Option<AccountRow> = sqlx::query_as(AssertSqlSafe(format!(
                "UPDATE trio_identity.accounts
                 SET enabled = $2, changed_by = $3, changed_at = now()
                 WHERE person_id = $1
                 RETURNING {ACCOUNT_COLUMNS}"
            )))
            .bind(person_id)
            .bind(enabled)
            .bind(by)
            .fetch_optional(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(row.map(Account::from))
        })
    }
}
