//! Sign-in's records, in tables whose names start with `trio_identity.`. Times are kept
//! as milliseconds since 1970.

use std::{collections::HashMap, time::Duration};

use serde::{Deserialize, Serialize};
use trio_core::{Schema, StorageFuture, Transaction, utc_text};
use trio_identity::{
    IdentityStore,
    store::{
        Account, AccountCredentials, Attempt, EndedSession, LiveSession, NewAccount, NewSession,
        Person, PersonSummary, ServiceAccount,
    },
};

use crate::{Embedded, JsonTable, millis, now, writing};

pub(crate) const PEOPLE: JsonTable = JsonTable::new("trio_identity.people");
/// Each provider subject, with the person ID it signs in as.
pub(crate) const SUBJECTS: JsonTable = JsonTable::new("trio_identity.subjects");
pub(crate) const ATTEMPTS: JsonTable = JsonTable::new("trio_identity.pending_sign_ins");
pub(crate) const SESSIONS: JsonTable = JsonTable::new("trio_identity.sessions");
pub(crate) const SERVICE_ACCOUNTS: JsonTable = JsonTable::new("trio_identity.service_accounts");
pub(crate) const LOCAL_ACCOUNTS: JsonTable = JsonTable::new("trio_identity.accounts");

#[derive(Serialize, Deserialize)]
struct PersonRecord {
    subject: String,
    name: String,
    email: Option<String>,
    first_signed_in_at: i64,
    last_signed_in_at: i64,
}

#[derive(Serialize, Deserialize)]
struct AttemptRecord {
    code_verifier: String,
    nonce: String,
    return_to: String,
    started_at: i64,
}

#[derive(Serialize, Deserialize)]
struct SessionRecord {
    person_id: String,
    groups: Vec<String>,
    administrator: bool,
    id_token: String,
    created_at: i64,
    last_seen_at: i64,
    expires_at: i64,
}

impl SessionRecord {
    fn live(&self, now: i64, idle_timeout: i64) -> bool {
        self.expires_at > now && self.last_seen_at > now.saturating_sub(idle_timeout)
    }
}

#[derive(Serialize, Deserialize)]
struct AccountRecord {
    name: String,
    created_by: String,
    created_at: i64,
    changed_by: String,
    changed_at: i64,
    last_used_at: Option<i64>,
}

impl AccountRecord {
    fn view(self, client_id: String) -> ServiceAccount {
        ServiceAccount {
            client_id,
            name: self.name,
            created_by: self.created_by,
            created_at: utc_text(self.created_at),
            changed_by: self.changed_by,
            changed_at: utc_text(self.changed_at),
            last_used_at: self.last_used_at.map(utc_text),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LocalAccountRecord {
    name: String,
    email: Option<String>,
    password_hash: String,
    administrator: bool,
    enabled: bool,
    created_by: String,
    created_at: i64,
    changed_by: String,
    changed_at: i64,
}

impl LocalAccountRecord {
    fn view(&self, person_id: &str) -> Account {
        Account {
            person_id: person_id.to_owned(),
            name: self.name.clone(),
            email: self.email.clone(),
            administrator: self.administrator,
            enabled: self.enabled,
            created_by: self.created_by.clone(),
            created_at: utc_text(self.created_at),
            changed_by: self.changed_by.clone(),
            changed_at: utc_text(self.changed_at),
        }
    }
}

/// Changes the local account with this person ID, if there is one, and returns it.
fn change_account(
    transaction: &mut dyn Transaction,
    person_id: &str,
    by: &str,
    change: impl FnOnce(&mut LocalAccountRecord),
) -> Result<Option<Account>, trio_core::StorageError> {
    let write = writing(transaction)?;
    let Some(mut account) = write.get_from::<LocalAccountRecord>(LOCAL_ACCOUNTS, person_id)? else {
        return Ok(None);
    };
    change(&mut account);
    account.changed_by = by.to_owned();
    account.changed_at = now();
    write.put_into(LOCAL_ACCOUNTS, person_id, &account)?;
    Ok(Some(account.view(person_id)))
}

impl IdentityStore for Embedded {
    fn schema(&self) -> Option<Schema> {
        None
    }

    fn start_attempt<'a>(
        &'a self,
        attempt: &'a Attempt,
        lifetime: Duration,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let mut write = self.write().await?;
            let now = now();
            let oldest = now.saturating_sub(millis(lifetime));
            for (state_digest, stale) in write.entries_from::<AttemptRecord>(ATTEMPTS, "")? {
                if stale.started_at < oldest {
                    write.remove_from(ATTEMPTS, &state_digest)?;
                }
            }
            write.put_into(
                ATTEMPTS,
                &attempt.state_digest,
                &AttemptRecord {
                    code_verifier: attempt.code_verifier.clone(),
                    nonce: attempt.nonce.clone(),
                    return_to: attempt.return_to.clone(),
                    started_at: now,
                },
            )?;
            write.commit().await
        })
    }

    fn take_attempt<'a>(
        &'a self,
        state_digest: &'a str,
        lifetime: Duration,
    ) -> StorageFuture<'a, Option<Attempt>> {
        Box::pin(async move {
            let mut write = self.write().await?;
            let Some(attempt) = write.get_from::<AttemptRecord>(ATTEMPTS, state_digest)? else {
                return Ok(None);
            };
            // An attempt is used once, in time or not.
            write.remove_from(ATTEMPTS, state_digest)?;
            write.commit().await?;
            if attempt.started_at < now().saturating_sub(millis(lifetime)) {
                return Ok(None);
            }
            Ok(Some(Attempt {
                state_digest: state_digest.to_owned(),
                code_verifier: attempt.code_verifier,
                nonce: attempt.nonce,
                return_to: attempt.return_to,
            }))
        })
    }

    fn record_sign_in<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person: &'a Person,
    ) -> StorageFuture<'a, Option<String>> {
        Box::pin(async move {
            let write = writing(transaction)?;
            let now = now();
            if let Some(person_id) = write.get_from::<String>(SUBJECTS, &person.subject)? {
                // The subject signed in before.
                let Some(mut known) = write.get_from::<PersonRecord>(PEOPLE, &person_id)? else {
                    return Err(trio_core::StorageError::Invalid(format!(
                        "subject {:?} signs in as {person_id:?}, who is not kept",
                        person.subject
                    )));
                };
                known.name.clone_from(&person.name);
                known.email.clone_from(&person.email);
                known.last_signed_in_at = now;
                write.put_into(PEOPLE, &person_id, &known)?;
                return Ok(Some(person_id));
            }
            if write
                .get_from::<PersonRecord>(PEOPLE, &person.person_id)?
                .is_some()
            {
                // Another subject already has this person ID.
                return Ok(None);
            }
            write.put_into(
                PEOPLE,
                &person.person_id,
                &PersonRecord {
                    subject: person.subject.clone(),
                    name: person.name.clone(),
                    email: person.email.clone(),
                    first_signed_in_at: now,
                    last_signed_in_at: now,
                },
            )?;
            write.put_into(SUBJECTS, &person.subject, &person.person_id)?;
            Ok(Some(person.person_id.clone()))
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
            let write = writing(transaction)?;
            let now = now();
            // Ended sessions are of no further use.
            for (token_digest, kept) in write.entries_from::<SessionRecord>(SESSIONS, "")? {
                if !kept.live(now, millis(idle_timeout)) {
                    write.remove_from(SESSIONS, &token_digest)?;
                }
            }
            write.put_into(
                SESSIONS,
                &session.token_digest,
                &SessionRecord {
                    person_id: session.person_id.clone(),
                    groups: session.groups.clone(),
                    administrator: session.administrator,
                    id_token: session.id_token.clone(),
                    created_at: now,
                    last_seen_at: now,
                    expires_at: now.saturating_add(millis(lifetime)),
                },
            )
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
            let write = writing(transaction)?;
            let now = now();
            let Some(session) = write.get_from::<SessionRecord>(SESSIONS, from)? else {
                return Ok(None);
            };
            if !session.live(now, millis(idle_timeout)) {
                return Ok(None);
            }
            let Some(person) = write.get_from::<PersonRecord>(PEOPLE, &session.person_id)? else {
                return Ok(None);
            };
            write.put_into(
                SESSIONS,
                token_digest,
                &SessionRecord {
                    person_id: session.person_id.clone(),
                    groups: session.groups.clone(),
                    administrator: session.administrator,
                    id_token: String::new(),
                    created_at: now,
                    last_seen_at: now,
                    expires_at: session.expires_at,
                },
            )?;
            Ok(Some(LiveSession {
                person_id: session.person_id,
                name: person.name,
                email: person.email,
                groups: session.groups,
                administrator: session.administrator,
                expires_at: utc_text(session.expires_at),
            }))
        })
    }

    fn end_session<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        token_digest: &'a str,
    ) -> StorageFuture<'a, Option<EndedSession>> {
        Box::pin(async move {
            let write = writing(transaction)?;
            let Some(session) = write.get_from::<SessionRecord>(SESSIONS, token_digest)? else {
                return Ok(None);
            };
            write.remove_from(SESSIONS, token_digest)?;
            let name = write
                .get_from::<PersonRecord>(PEOPLE, &session.person_id)?
                .map_or_else(|| session.person_id.clone(), |person| person.name);
            Ok(Some(EndedSession {
                person_id: session.person_id,
                name,
                groups: session.groups,
                administrator: session.administrator,
                id_token: session.id_token,
            }))
        })
    }

    fn live_session<'a>(
        &'a self,
        token_digest: &'a str,
        idle_timeout: Duration,
    ) -> StorageFuture<'a, Option<LiveSession>> {
        Box::pin(async move {
            let idle = millis(idle_timeout);
            let now = now();
            let read = self.read()?;
            let Some(session) = read.get_from::<SessionRecord>(SESSIONS, token_digest)? else {
                return Ok(None);
            };
            if !session.live(now, idle) {
                return Ok(None);
            }
            let Some(person) = read.get_from::<PersonRecord>(PEOPLE, &session.person_id)? else {
                return Ok(None);
            };
            drop(read);
            if session.last_seen_at < now.saturating_sub(idle / 2) {
                // Written again once half the idle timeout has passed, so a session in
                // use never goes idle and is not written at every request.
                let mut write = self.write().await?;
                if let Some(mut seen) = write.get_from::<SessionRecord>(SESSIONS, token_digest)? {
                    seen.last_seen_at = seen.last_seen_at.max(now);
                    write.put_into(SESSIONS, token_digest, &seen)?;
                    write.commit().await?;
                }
            }
            Ok(Some(LiveSession {
                person_id: session.person_id,
                name: person.name,
                email: person.email,
                groups: session.groups,
                administrator: session.administrator,
                expires_at: utc_text(session.expires_at),
            }))
        })
    }

    fn revoke_sessions<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person_id: &'a str,
    ) -> StorageFuture<'a, Option<u64>> {
        Box::pin(async move {
            let write = writing(transaction)?;
            if write.get_from::<PersonRecord>(PEOPLE, person_id)?.is_none() {
                return Ok(None);
            }
            let mut revoked = 0;
            for (token_digest, session) in write.entries_from::<SessionRecord>(SESSIONS, "")? {
                if session.person_id == person_id {
                    write.remove_from(SESSIONS, &token_digest)?;
                    revoked += 1;
                }
            }
            Ok(Some(revoked))
        })
    }

    fn people(&self, idle_timeout: Duration) -> StorageFuture<'_, Vec<PersonSummary>> {
        Box::pin(async move {
            let now = now();
            let read = self.read()?;
            let mut open: HashMap<String, i64> = HashMap::new();
            for (_, session) in read.entries_from::<SessionRecord>(SESSIONS, "")? {
                if session.live(now, millis(idle_timeout)) {
                    *open.entry(session.person_id).or_default() += 1;
                }
            }
            Ok(read
                .entries_from::<PersonRecord>(PEOPLE, "")?
                .into_iter()
                .map(|(person_id, person)| PersonSummary {
                    open_sessions: open.get(&person_id).copied().unwrap_or(0),
                    person_id,
                    name: person.name,
                    email: person.email,
                    first_signed_in_at: utc_text(person.first_signed_in_at),
                    last_signed_in_at: utc_text(person.last_signed_in_at),
                })
                .collect())
        })
    }

    fn service_accounts(&self) -> StorageFuture<'_, Vec<ServiceAccount>> {
        Box::pin(async move {
            Ok(self
                .read()?
                .entries_from::<AccountRecord>(SERVICE_ACCOUNTS, "")?
                .into_iter()
                .map(|(client_id, account)| account.view(client_id))
                .collect())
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
            let write = writing(transaction)?;
            let now = now();
            let account = match write.get_from::<AccountRecord>(SERVICE_ACCOUNTS, client_id)? {
                Some(kept) => AccountRecord {
                    name: name.to_owned(),
                    changed_by: by.to_owned(),
                    changed_at: now,
                    ..kept
                },
                None => AccountRecord {
                    name: name.to_owned(),
                    created_by: by.to_owned(),
                    created_at: now,
                    changed_by: by.to_owned(),
                    changed_at: now,
                    last_used_at: None,
                },
            };
            write.put_into(SERVICE_ACCOUNTS, client_id, &account)?;
            Ok(account.view(client_id.to_owned()))
        })
    }

    fn delete_service_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        client_id: &'a str,
    ) -> StorageFuture<'a, Option<String>> {
        Box::pin(async move {
            let write = writing(transaction)?;
            let Some(account) = write.get_from::<AccountRecord>(SERVICE_ACCOUNTS, client_id)?
            else {
                return Ok(None);
            };
            write.remove_from(SERVICE_ACCOUNTS, client_id)?;
            Ok(Some(account.name))
        })
    }

    fn use_service_account<'a>(
        &'a self,
        client_id: &'a str,
        precision: Duration,
    ) -> StorageFuture<'a, Option<String>> {
        Box::pin(async move {
            let now = now();
            let Some(account) = self
                .read()?
                .get_from::<AccountRecord>(SERVICE_ACCOUNTS, client_id)?
            else {
                return Ok(None);
            };
            let due = now.saturating_sub(millis(precision));
            if account.last_used_at.is_none_or(|used| used <= due) {
                // The time of last use is kept to the precision, so a busy account does
                // not write at every request.
                let mut write = self.write().await?;
                if let Some(mut used) =
                    write.get_from::<AccountRecord>(SERVICE_ACCOUNTS, client_id)?
                {
                    used.last_used_at = Some(now);
                    write.put_into(SERVICE_ACCOUNTS, client_id, &used)?;
                    write.commit().await?;
                }
            }
            Ok(Some(account.name))
        })
    }

    fn accounts(&self) -> StorageFuture<'_, Vec<Account>> {
        Box::pin(async move {
            Ok(self
                .read()?
                .entries_from::<LocalAccountRecord>(LOCAL_ACCOUNTS, "")?
                .iter()
                .map(|(person_id, account)| account.view(person_id))
                .collect())
        })
    }

    fn account_credentials<'a>(
        &'a self,
        person_id: &'a str,
    ) -> StorageFuture<'a, Option<AccountCredentials>> {
        Box::pin(async move {
            Ok(self
                .read()?
                .get_from::<LocalAccountRecord>(LOCAL_ACCOUNTS, person_id)?
                .map(|account| AccountCredentials {
                    name: account.name,
                    email: account.email,
                    administrator: account.administrator,
                    enabled: account.enabled,
                    password_hash: account.password_hash,
                }))
        })
    }

    fn hold_account<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        person_id: &'a str,
    ) -> StorageFuture<'a, Option<AccountCredentials>> {
        // One write runs at a time, so a change to the account waits for this one.
        Box::pin(async move {
            Ok(writing(transaction)?
                .get_from::<LocalAccountRecord>(LOCAL_ACCOUNTS, person_id)?
                .map(|account| AccountCredentials {
                    name: account.name,
                    email: account.email,
                    administrator: account.administrator,
                    enabled: account.enabled,
                    password_hash: account.password_hash,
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
            let write = writing(transaction)?;
            if write
                .get_from::<LocalAccountRecord>(LOCAL_ACCOUNTS, &account.person_id)?
                .is_some()
            {
                return Ok(None);
            }
            let now = now();
            let record = LocalAccountRecord {
                name: account.name.clone(),
                email: account.email.clone(),
                password_hash: account.password_hash.clone(),
                administrator: account.administrator,
                enabled: true,
                created_by: by.to_owned(),
                created_at: now,
                changed_by: by.to_owned(),
                changed_at: now,
            };
            write.put_into(LOCAL_ACCOUNTS, &account.person_id, &record)?;
            Ok(Some(record.view(&account.person_id)))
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
            change_account(transaction, person_id, by, |account| {
                account.password_hash = password_hash.to_owned();
            })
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
            change_account(transaction, person_id, by, |account| {
                account.enabled = enabled;
            })
        })
    }
}
