# Decisions

The rules Trio is built by. Change this page in the same pull request that changes a rule.

## Scope

- **What Trio is.** An open-source business collaboration tool written in Rust: a business downloads it, writes its own rules for accounting, finance, and the rest, and gets its business together with one overview of it.
- **Rules are modules.** Trio itself holds what every business needs to run its modules: the module boundary, running modules together in one service, the module catalog, and the checks that modules fit. A business's own rules, their data, and how it tracks them are written as modules on top of Trio.
- **The hardened core.** Trio also holds the generic hardened core every deployment runs behind: sign-in, roles, storage, the audit trail, request limits, and module switches. It holds no business functions. Application-specific identifiers, per-application authorization, and anything else specific to one application stay with that application.
- **Trio names no application.** Nothing in Trio names, describes, or carries the rules of any one application built on it.
- **Pre-alpha.** No backward compatibility before 1.0: interfaces may change in any commit.

## Profiles and policy

- **No policy values in Trio.** Trio holds mechanism only. Its engines hold no limits, bounds, lifetimes, intervals, size caps, or windows, and no defaults for them: each engine takes its policy (`SessionPolicy`, `AuditPolicy`, `GuardPolicy`, and the profile's `ServicePolicy` with its `PoolPolicy`) when it is built, checks it with `validate`, and refuses to start when the values do not hold together. Format bounds that mirror a protocol, a column, or PostgreSQL itself, such as the length of an email address, a person ID, an audit action, a module ID (a PostgreSQL schema name), or the range of PostgreSQL's timestamps, are mechanism and stay in Trio.
- **No library defaults by inheritance.** Where a library Trio uses has its own value for a limit the profile should choose, Trio sets it from the profile: the largest request body every extractor reads, and how long a request waits for a database connection and how long connections live. Internal buffers and caches of the libraries, such as the HTTP parser's and the database driver's, keep the libraries' own sizes; they are not protections a profile chooses.
- **Room for Trio's own events.** The audit caps are checked against the events Trio records itself, when the profile is checked and when identity and the guard are built: a person ID, a service account's client ID and name, a module ID and the longest switch reason with switches on, the widest limits with limits on, and an empty refusal. Caps too small for them stop the start instead of failing a sign-in or a change later.
- **Profiles at compile time.** An application is Trio plus a profile linked at compile time: a crate implementing `trio::Profile`, which names the application, chooses its environment prefix, lists its modules, and gives every policy value. None of the trait's methods has a default body, and a policy struct has no `Default`, so a missing value is a compile error, never a silent default. Trio has no binary of its own; a profile's `main` calls `trio::main`.
- **Off unless turned on, or always on and required.** A protection that can safely be off is off unless the profile turns it on with its values: request limits (with the request timeout and the refusal wait) and module switches (with lockdown) are each an `Option` in `GuardPolicy`, and `None` adds no layer, no route, and no stored settings. A protection that cannot be off is always on and its values are required: mandatory sign-in, the session lifetime and idle timeout, and the size caps on audit targets, audit details, the refusal bodies the audit trail reads, and the events one read returns. Mandatory sign-in and the audit trail have no setting at all.
- **Configuration is required too.** The variables that say where the application runs (the provider, the client ID and secret, the administrators group, the public URL, the database, its pool size, the address to listen on, and the log filter) have no defaults. The trusted proxies are off unless listed: without them no `X-Forwarded-For` header is believed.
- **A template profile.** `profiles/template` is a profile with every value blank: each blank is a `compile_error!` that says what to choose, with comments on what the value means, its unit, and what off means where off is allowed. It is excluded from the workspace and is its own workspace, with a lockfile that pins the workspace's dependency versions. There is no ready-to-run profile with values. `tools/check_template.sh` checks in CI that the template's lockfile matches the workspace's, that the template stops the build at every blank, and that filled copies build and hold together with the protections that can be off both on and off.
- **Tests use made-up values.** Trio's own tests use values defined only in test code: each engine's `for_tests()`, hidden from the documentation, behind `cfg(test)` or the engine's `testing` feature, and a test profile defined in the end-to-end tests themselves. The `trio` crate has no `testing` feature and ships no profile. The values are chosen to look arbitrary and are never documented as recommendations.
- **Tampered rows are ignored on reread.** A new database's limit settings are inserted from the profile's initial values; the SQL holds only structural checks. Every reread checks the stored row against the profile's bounds: a row outside them, or otherwise unusable, is ignored with a warning, and the last valid settings stay in force. A stored switch reason longer than the profile's cap stays in force, cut to the cap.

## License and reuse

- **AGPL-3.0-only.** Trio is copyleft. Whoever distributes software built on Trio, or lets people use it over a network, must offer its complete source, modules and profiles included, under the same license.
- **Other terms from the project owner.** The project owner may also license Trio under other terms, such as a commercial license for closed-source software built on it. The two rules below keep that possible.
- **A contributor license agreement.** Every commit author accepts [CLA.md](../CLA.md), which grants the project owner the right to license their contributions under any terms, by adding a line to `CLA-SIGNATURES`. `tools/cla_check.py` refuses pull requests with commits from other authors. Contributors keep their copyright.
- **Permissive inputs only.** Code may be reused only from projects under a permissive license that allows closed-source use, such as MIT, BSD, ISC, Zlib, or Apache-2.0, keeping their notices. Copyleft code (GPL, LGPL, AGPL, MPL, and the like), code with no license, and code with an unclear license are never read, copied, translated, or adapted, because the project owner could not license it under other terms. Dependencies are checked by `tools/license_check.py` in CI.

## Modules

- **Boundaries.** A module has a stable kebab-case ID, a status (active or planned), the requirement IDs it answers to, and the API prefix it reserves. It owns its records and the storage schema named after its ID with underscores; other modules reach it only through its interfaces.
- **IDs fit a schema name.** A module ID is at most 63 characters, the longest PostgreSQL schema name, since its schema is the ID with underscores.
- **One prefix each.** An active module serves its routes only under its prefix; prefixes may not overlap, equal, contain, or lie under `/health`, `/api/v1/modules`, `/api/v1/trio`, or `/auth`, which Trio serves. A planned module reserves its ID and prefix and serves nothing.
- **Reserved IDs.** The module IDs `trio` and `trio-*` are reserved, because Trio's own schemas are named `trio_*`.

## Hardened core

- **Sign-in is mandatory, in development too.** Nobody is served without signing in through an OpenID Connect provider (authorization code with PKCE, as a confidential client). Only `/health/live` and `/auth/*` answer anonymous requests. There is no developer bypass and no setting: `serve` refuses to start without the issuer variable, before it listens or touches the database.
- **Two roles.** A person is an administrator when the provider puts them in the configured administrators group; everyone else is a member. Groups are fixed at sign-in, so revoking sessions is how access is cut off at once. Applications build their own authorization on top of the acting `Actor`.
- **Server-side sessions.** The session cookie is `HttpOnly`; the database stores only the SHA-256 digest of its token. Sessions last at most the profile's session lifetime and end after its idle timeout without a request; a session's last use is written again once half the idle timeout has passed. A request that changes data from another origin is refused.
- **Service accounts.** A program is a registered client calling with client-credentials bearer tokens, verified against the provider's keys for issuer, audience, and expiry. Service accounts are never administrators. A bearer token takes precedence over a cookie.
- **Fixed layer order.** From the outside in, for the layers the profile turns on: request limits by client address and the timeout (so floods are refused before authentication touches the database); authentication; limits for the identified actor; switches and lockdown (which need the actor's role); and the audit refusal layer (closest to the handlers, so it sees their 403s and nothing else). The order does not depend on the order components are added in.
- **Switches are keyed by module ID.** Switching a module off refuses its API prefix to non-administrators with 403 and the reason; lockdown does the same for every module. Trio's own routes (sign-in, session, health, the catalog, the switches, and the caller's view of what is off) are never switched off, since modules may not claim them. Administrators always pass.
- **Live settings.** Limits, switches, and lockdown are stored in `trio_guard` and reread at the refresh interval the profile gives each protection it turns on, so a change made through one process reaches every other.
- **The client address is the TCP peer, unless it is a trusted proxy.** `X-Forwarded-For` is believed only from the proxies listed in the trusted proxies variable (`App::trusted_proxies`); the client is then the rightmost entry that is no trusted proxy, since entries further left may be written by the client. The address is resolved once per request, so the limits and the audit trail agree.
- **Limits cannot lock out a shared address.** Forged credentials are throttled per client address before authentication touches the database, but a credential that authenticated within the profile's recent-authentication window passes that throttle. An IPv6 client counts as its network of the profile's prefix length. Idle buckets are looked for above the profile's threshold, at most once per the profile's idle time unless the number of clients doubled, and the clients remembered and the refused clients reported are capped by the profile, so memory stays bounded.
- **The liveness check reads nothing.** `/health/live` is never limited and never reads a cookie or token, so it costs no database round trip.
- **Append-only audit trail.** Events can only be inserted; triggers refuse updates, deletes, and truncation. A change is recorded in the caller's transaction, so a rollback discards the event with the change. Refused changes are recorded outside any transaction, and a failure to record them, or to read the refusal's body, never changes the response. A refusal's message is cut to the longest that fits the profile's largest detail.

## Storage

- **PostgreSQL, one schema per module.** A module's SQL (`App::storage`) runs in a PostgreSQL schema named after its ID with underscores. `App::start` attaches the `Store` to every request, so handlers take it as an extractor; modules never open a pool of their own. Schemas are applied at start, components' first and then modules' in catalog order, in one transaction under an advisory lock so concurrent starts wait for each other.
- **Trio's own schemas** are `trio_identity`, `trio_audit`, and `trio_guard`.
- **No migrations before 1.0.** Schema SQL is edited in place. Trio marks each schema with the digest of its SQL and refuses to start when the SQL has changed; drop the schema or the database and start again.

## Errors

- **One envelope.** Every error answers `{"error": {"code", "message", "details"?}}`, with a stable snake_case machine code and an English message.

## Testing

- **Real PostgreSQL.** Tests that need storage create a fresh, uniquely named database from `TRIO_TEST_DATABASE_URL`, drop it afterwards, and fail rather than skip without the variable.
- **Made-up policy values.** Tests take their policies from `for_tests()` and the end-to-end tests' own profile; boundary tests read the limits from the policy rather than repeating numbers.
- **No real provider in tests.** Tests sign people in against an in-process fake OpenID Connect provider with a generated RSA key.

## Workspace

One Cargo workspace with a committed lockfile, the toolchain pinned in `rust-toolchain.toml`, shared dependency versions in the root manifest, and `unsafe` code forbidden.

- **Crates.** `trio-core` (running modules together, and the parts the hardened core is built from), `trio-audit`, `trio-identity`, `trio-guard`, and `trio` (the library that composes the hardened core in `trio::hardened` and defines `trio::Profile`). Profiles live under `profiles/`, outside the workspace.
- **Dependency rule.** `trio-audit` depends only on `trio-core`. `trio-identity` and `trio-guard` may depend on `trio-audit`, to record events in their own transactions, and never on each other; the guard learns who is acting only through `trio_core::Actor`. Only `trio` depends on all of them.
