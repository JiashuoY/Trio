# Reference

The profile, the configuration, the endpoints, the refusal reasons, and the endpoint registry. [The README](../README.md) covers usage and the build.

## Modules

```rust
use axum::{Router, routing::get};
use trio_core::{App, Module, Status};

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/greetings"),
};

let app = App::new().module(GREETINGS, Router::new().route("/", get(|| async { "hello" })));
```

A profile returns its modules from `Profile::assemble`, which runs once the service listens and has opened the storage, before any storage is prepared; an error stops the start with its message. A module that reads its records before the first request does so in a component's `Component::start`, which runs once every schema is prepared. `App::fallback_service` answers the paths no module claims, such as with a server of static files, except under `/health`, `/api/v1/modules`, `/api/v1/trio`, and `/auth`, which keep Trio's JSON 404; the fallback is behind sign-in like everything else.

A module declares its storage for each adapter it supports, and gives both to support both: its SQL with `App::postgres_sql`, run in the PostgreSQL schema `Module::schema` names, its ID with underscores; and its tables with `App::embedded_tables`, named `<schema>.<table>` such as `greetings.messages`. Its handlers take the adapter the profile chose as an extractor: `trio_embedded::Embedded`, whose tables map text keys to JSON values, or `trio_postgres::Postgres`, with the connection pool. They take the `trio_core::Actor` to know who is acting, and the `trio_audit::Audit` to record what they change, in the same transaction as the change: a `trio_embedded::WriteTransaction` or a `trio_postgres::Transaction`. For development and tests, `Store::reset` on the store handed to `App::start`, or on a clone, empties the modules' storage and prepares it again in one transaction, while Trio's records and the components' stay. The [`trio` crate documentation](../crates/trio/src/lib.rs) has a complete module.

A module names the modules it requires in `Module::requires`, and the catalog lists them. The application does not start without each required module, and storage is prepared in dependency order: each module's schema after those of the modules it requires. Trio runs with no modules at all: it serves liveness, sign-in, and the endpoints of the hardening options turned on, and the catalog is empty.

Trio refuses modules that do not fit together: duplicate or malformed IDs, IDs longer than 63 characters (the longest PostgreSQL schema name), overlapping prefixes, a prefix Trio serves itself, an active module without routes, a planned one with routes, a module that names the same required module twice, a required module the application lacks, an active module that requires a planned one, modules that require each other in a cycle, or storage declarations that do not fit: SQL or tables given for an unknown or planned module or twice for one, a module that declares no tables, the same table twice, or a table name that is not a lowercase letter followed by up to 62 lowercase letters, digits, or underscores, and a schema name a component shares with another component or a module.

`cargo run --example minimal` serves a module alone, without sign-in, for experiments: `App::build` skips Trio's components. Anything you deploy runs behind them.

## Message packs

The `trio-i18n` crate reads the texts an application shows, in each language it ships. It has no async runtime and no storage, so a server and a browser build (`wasm32-unknown-unknown`) can both use it.

A pack is one language's texts, as a JSON file:

```json
{"language": "fr", "name": "Français", "direction": "ltr",
 "strings": {"greetings.hello": "Bonjour, {name}."}}
```

- `language` is a tag of ASCII letters, digits, and `-`, starting with a letter, not ending with `-`, and holding no `--`, such as `fr` or `pt-BR`.
- `name` is the language's name in that language; it is trimmed.
- `direction` is `ltr` or `rtl`, and is required.
- Each key is dot-separated segments of lowercase ASCII letters, digits, and `_`, at least two of them, the first starting with a letter: `^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`. Its first segment is its namespace.
- Each text is not empty or whitespace only and holds no control character, a newline included. `{name}`, where the name is a lowercase letter followed by lowercase letters, digits, and `_`, is a placeholder; other text in braces is plain text, and a placeholder without a value renders as written.

The core of the application and each module ship their own packs, the same languages each, as a `PackSet` of `PackSource`s filled with `include_str!`. The profile lists only the core packs, in `Messages::packs`; each module declares its own with `App::messages`, and the build merges the core packs with the packs of the modules present, each pack complete against the base language. A module's keys start with its namespace, its ID with each `-` replaced by `_`, so the module `weather-notes` ships `weather_notes.rain`. The core's keys may use any other namespace except `trio`, which is Trio's own.

```rust
use axum::{Router, routing::get};
use trio_core::{App, Module, Status};
use trio_i18n::PackSource;

const WEATHER_NOTES: Module = Module {
    id: "weather-notes",
    name: "Weather notes",
    summary: "Keeps notes on the weather.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/weather-notes"),
};

static WEATHER_NOTES_PACKS: &[PackSource] = &[
    PackSource { language: "en", json: r#"{"language": "en", "name": "English", "direction": "ltr",
                                         "strings": {"weather_notes.rain": "Rain"}}"# },
    PackSource { language: "fr", json: r#"{"language": "fr", "name": "Français", "direction": "ltr",
                                         "strings": {"weather_notes.rain": "Pluie"}}"# },
];

let app = App::new()
    .module(WEATHER_NOTES, Router::new().route("/", get(|| async { "notes" })))
    .messages("weather-notes", WEATHER_NOTES_PACKS);
```

`App::check`, which every start runs, refuses packs declared for a module that is not plugged in, for a planned module, or twice for one module. Packs are merged only for the modules present, so the core may use the namespace of a module the application leaves out, and a module the application leaves out takes its texts with it.

`PackPolicy`, which the profile gives, bounds the packs; it has no default:

| Field | Meaning |
|---|---|
| `max_pack_bytes` | The largest pack file, in bytes |
| `max_text_chars` | The longest text, in characters |
| `max_name_chars` | The longest language name, in characters, after trimming |
| `max_language_chars` | The longest language tag, in characters |
| `refuse_bidi_controls` | Whether names and texts may not hold bidirectional embedding, override, or isolate controls (U+202A to U+202E, U+2066 to U+2069); the marks U+200E and U+200F are always allowed |

`Catalog::merge` reads every shipped pack strictly, refusing a pack over the size cap, text that is not JSON, an unknown or missing field, a key written twice, and a bad language tag, name, key, or text. It collects every problem before refusing the merge: a zero limit in the policy; a pack whose language differs from its source's; two modules sharing a namespace, or a module named `trio`; a key outside its owner's namespace; a key two owners ship; an owner that does not ship the base language, ships a language twice (tags that differ only in letter case count as the same language), or ships other languages than the others; a language whose name or direction differs between owners; a pack that lacks keys its owner's base pack has, or has keys it lacks; and a text whose placeholders differ from the base text's. Each refusal has a stable code, such as `incomplete`, that the application maps to its own messages. A text falls back to the base language, and an unknown key renders as itself. `Catalog::template` gives the base pack for translators to start from.

`parse_upload` reads a pack a person uploads leniently. It refuses only a pack whose identity is wrong: too large, not JSON, a missing or bad language, the base language in any letter case, a missing or bad name, a missing or bad direction, or no `strings` object. It ignores unknown fields, but refuses a top-level field written twice as that field's error, such as `invalid_language` for a second `language` or `no_strings` for a second `strings`. It keeps an entry only when its value is a string, the catalog knows its key, its text passes the checks, and its placeholders are the base text's; it counts the others, a key written twice included, as ignored. `Catalog::with_upload` adds the language, or replaces the one of the same tag ignoring letter case, and refuses the base language again; its missing texts fall back to the base language. Lookups match the language tag exactly, then ignoring ASCII letter case, so `FR` finds `fr`. `parse_trusted` reads a pack compiled into the program without the caps; it is never for input.

## The core and the hardening options

### The core: always on

- **Nobody is served without signing in**, in development too. Every path except `/health/live`, `/health/ready`, and `/auth/*` answers 401 to an anonymous request, unknown paths included; `/health/ready` is always public, and answers the JSON 404 when the profile does not serve readiness. The application refuses to start without its sign-in configuration. No setting turns sign-in off.
- **Sign-in, chosen explicitly.** The profile chooses one way, and Trio does not choose for it. With **OpenID Connect**, people sign in through the provider with the authorization code flow and PKCE. With **local accounts**, people sign in with a person ID and a password at a plain form, and the application keeps the accounts itself: only an Argon2id hash of each password, with the profile's costs. Administrators create accounts, give them new passwords, and disable or enable them through the identity API; a new password or a disabled account ends the account's sessions. A refused password answers 401 and says nothing of whether the account exists. `add-administrator` creates the first administrator from the command line.
- **Two roles.** With OpenID Connect, a person is an administrator when the provider puts them in the administrators group; with local accounts, when the account was created as one. Everyone else is a member. Applications add their own authorization on top: handlers take the acting [`Actor`](../crates/trio-core/src/actor.rs) as an extractor.
- **Server-side sessions that end.** The session cookie is `HttpOnly` and `SameSite=Lax` (and `Secure` over HTTPS); the storage keeps only its SHA-256 digest. A session ends at the profile's session lifetime, after the profile's idle timeout without a request, or at once when an administrator revokes it. A request that changes data from another origin is refused, a sign-in form included.
- **Service accounts**, with OpenID Connect. Programs call the application with client-credentials bearer tokens, checked against the provider's keys for issuer, audience, and expiry. An administrator registers each client first; service accounts are always members. With local accounts there are none, and every bearer token is refused.
- **Storage.** An adapter the profile chooses at compile time. Trio's engines keep their records through small storage traits each adapter implements, never in an adapter's own language. The embedded adapter, on [redb](https://docs.rs/redb), keeps every record in one file the application opens itself, one process at a time, with Trio's tables named `trio_core.*`, `trio_identity.*`, `trio_audit.*`, `trio_guard.*`, and `trio_storage.*`; one write runs at a time, and the next waits at most the profile's `write_wait_timeout`. It keeps each module's declared tables, named `<schema>.<table>`, refuses a table no module declared, and refuses a declaration that changed since the file recorded it. Modules change records only through the adapter's table API, which refuses Trio's table names, so only Trio changes Trio's records and the audit trail is only ever appended to; the raw redb handle is offered for reads alone. A module is code linked into the application, not a sandbox, so this keeps mistakes out, not a hostile module. Some reads, such as a filtered read of the audit trail, scan every record, which suits trying an application out more than a large installation. The PostgreSQL adapter keeps Trio's tables in the schemas `trio_core`, `trio_identity`, `trio_audit`, and `trio_guard`, where triggers keep the owner, the start history, and the audit trail append-only, and one schema per module named after its ID with underscores, applied at start, each after the modules it requires; a schema whose SQL changed is refused. As the profile's `refused_roles` say, it refuses to connect as a superuser or as a role with BYPASSRLS; row-level security holds for neither. `Store::reset` empties the modules' tables or drops and recreates their schemas, in one transaction, and never touches Trio's. Pre-alpha, there are no migrations: a changed declaration is refused, so start again with new storage, and a record Trio cannot read is reported, never converted.
- **The storage belongs to one application.** Once every check has passed, and before anything else is written, a start claims the storage for the profile, by the profile's name. The first start records the name, in the table `owner` of the schema `trio_core` with PostgreSQL and in `trio_core.owner` with the embedded adapter, and every start appends its policy digest to the start history, `trio_core.starts`, which is only ever added to, and logs it, warning when the policy changed since the last start. A later start under another name, a renamed application included, is refused before anything is applied: `the storage belongs to <owner>, so <profile> will not start on it; give <profile> storage of its own`. So the name may not be empty or hold control characters. A start refused for a profile that does not hold together, a missing or cyclic requirement, an application without sign-in, or a module whose storage the adapter cannot keep, such as one without SQL on PostgreSQL or without tables on the embedded adapter, claims nothing; a start that fails after the claim, on a schema whose declaration changed or a component that cannot start, keeps its entry in the start history. `add-administrator` claims the same way, and so does an application that brings its own components, on the embedded adapter or PostgreSQL: Trio refuses an adapter that keeps no owner record. `Store::reset` never drops the owner or the start history.
- **Bounded requests and connections.** A handler reads at most the profile's largest request body; a larger one answers 413. With PostgreSQL, a request waits for a database connection at most the profile's acquire timeout.
- **Readiness, a choice.** `Profile::readiness` has no default: `None` serves nothing at `/health/ready`, and a [`ReadinessPolicy`](#readinesspolicy-with-readiness-served-every-value-required) serves it to anyone, signed in or not, without reading a credential. It runs Trio's storage check, named `storage`, which opens a storage transaction and drops it unused (with the embedded adapter that is a write transaction, so each probe waits for and briefly holds the one writer; with PostgreSQL it takes a pool connection), and every check the application adds with `App::readiness_check`, all at once, each bounded by the profile's timeout. All passing answers 200 `{"status": "ready"}`; any failing or running past the timeout answers 503 `{"status": "not_ready"}`, with `"failed"` naming the failed checks, storage first and the rest in the order they were added, when the profile chooses. Each failure is logged at warn with its message, which the answer never shows. Whether request limits leave it alone is a choice of the limits, `LimitPolicy::readiness_exempt`.

### The hardening options: each off unless the profile turns it on

- **Audit trail.** Append-only events: who, when, from which client address, the action, the target, the outcome (`changed` or `refused`), and a JSON detail. Changes are recorded in the same transaction as the change itself; refused changes are recorded by a layer, which never changes the response. Every start of the service is recorded too, as `trio.start` by `trio:service`, with the profile's name as the target and the policy digest and the previous start's as the detail; `add-administrator` records none. Administrators read it through the API. Off, handlers record their changes the same way and nothing is kept, refused requests are not recorded, and there is no audit endpoint.
- **Request limits.** A token bucket per client: the signed-in person, or the client address for anonymous requests (an IPv6 address counts as its network of the profile's prefix length). Forged credentials, and passwords refused at sign-in, are throttled per client address before they reach the storage, while credentials that authenticated recently still pass; a password is throttled whoever sends it. Floods get 429 with `Retry-After`; requests past the timeout get 408. Administrators change the limits live, within the profile's bounds. `/health/live` is never limited and never reads a credential; `/health/ready` never reads one either, and is left alone when the profile's `readiness_exempt` says so. Off, there are no rate limits, no request timeout, no refusal wait, and no limit endpoints.
- **Module switches.** An administrator switches a module off by its ID, with a reason: its API answers members 403 with that reason. Administrators always pass, and Trio's own routes (sign-in, session, health, catalog, switches) are never switched off. Off, no module can be switched off and there are no switch endpoints.
- **Lockdown.** An administrator switches every module off at once, with a reason, as a switch would. Off, there is no lockdown and no lockdown endpoint.
- **Unknown-variable refusal.** The program refuses to start while a variable under the profile's prefix is set that nothing reads, naming it, so a misspelt name cannot leave a setting unset without notice; variables under the ignored prefixes the profile names are left alone. Off, such a variable is ignored.
- **Sealed configuration.** Every build embeds a seal file, checked against the profile's declarations, with its digest, which `--version` shows. The environment cannot change a sealed variable, no secret is ever sealed, and a release seal must hold every setting a release must seal and pass the profile's own release check. Off, every value comes from the environment. [Sealed configuration](#sealed-configuration) describes the file.

Limits, switches, and lockdown are stored in Trio's guard tables and reread by every process at each one's refresh interval; with all three off, Trio adds no guard at all. A stored row that falls outside the profile's bounds, or is otherwise unusable, is ignored with a warning, and the last valid settings stay in force. A stored switch or lockdown reason longer than the profile allows stays in force, cut to the longest allowed.

Each request meets the layers of the options turned on in a fixed order: request limits, authentication, limits for the signed-in actor, switches and lockdown, then the audit layer next to the handlers.

An application may also bring its own components instead of Trio's, with `Components::Application`; one of them must authenticate requests, or the application refuses to start. It may still have Trio read and check a way's sign-in configuration for its own components.

### Delegated sessions

A program a signed-in person starts, such as a tool an application runs on their behalf, can act as that person with a second session of theirs. The component that authenticates requests offers it per request: when it authenticates a request by a person's session, it inserts a `trio_core::Delegator` into the request's extensions beside the `Actor`. A `Delegator` holds a `trio_core::SessionDelegation`, whose `open` takes the request's parts and returns the new session's token, or `None` when the request carries no live session of a person, and whose `end` ends that session and logs any failure itself. The token goes only to the program, never back to the browser; the program sends it as the session cookie.

Trio's identity inserts a `Delegator` for every request signed in by a session cookie, never for a bearer token. Its delegated session belongs to the same person, with the groups and the role of the session it came from, and is kept like any other session, except that it never outlives the session it came from: it ends when that session would have expired (a session delegated from a delegated session keeps the same end), after its idle timeout without a request, when `end` ends it, or when an administrator revokes the person's sessions. It holds no ID token, so signing out with it ends only that session, not the person's own session or their session at the provider. With the audit trail on, opening one records `identity.session_delegated` and `end` ending one records `identity.delegated_session_ended`, each with the person as actor and target; the end has no client address. An application with its own sign-in (`Components::Application`) implements `SessionDelegation` for its own sessions and inserts the `Delegator` in its own authentication the same way.

## Profile

A profile implements [`trio::Profile`](../crates/trio/src/lib.rs). Every method is required; none has a default body.

| Method | Gives |
|---|---|
| `name` | The application's name, shown in the banner, the help, and the log |
| `configuration` | Its declarations, a `trio::Configuration`: the prefix of its environment variables, the settings it reads beside Trio's own, and the two configuration options. The program and the build script compile the same value from `src/configuration.rs` |
| `build_stamp` | What the build script stamped the program with: `Some(&STAMP)`, with `static STAMP: trio_settings::BuildStamp = trio_settings::build_stamp!();`, once `build.rs` calls `trio_settings::build::stamp`; or `None` without a stamp, which leaves `--version` without Trio's revision and cannot seal the configuration |
| `assemble` | Its application: modules and their storage, and a fallback or its own components if it brings any. Runs on the started service, with the store, the sign-in configuration, the bound address, and the application's own settings in a `trio::Assembly`, before any storage is prepared |
| `storage` | Where the records are kept: `Storage::Embedded` with an `EmbeddedPolicy`, with the `embedded` feature, or `Storage::Postgres` with a `PoolPolicy`, with the `postgres` feature |
| `components` | Where the components around the modules come from: `Components::Trio` with `TrioComponents`, or `Components::Application { sign_in }` |
| `service_policy` | A `ServicePolicy` |
| `readiness` | Whether the service answers readiness at `/health/ready`, and how: `Some(ReadinessPolicy)`, or `None` to serve nothing there |
| `development_tools` | The [development tools](#development-tools) a developer may run against the service, and their gates: `Some(DevToolsPolicy)`, or `None` to offer none. The application mounts them itself with `trio::development_tools` |
| `build_report` | Who reads the [build report](#build-report-and-policy-digest): `BuildReportAccess::Off`, `Administrators`, or `Application` |
| `messages` | Its [messages](#messages-always-required-every-value-required): the base language, the core packs, the pack policy, and the refusal map, a `trio::Messages` |
| `own_policy` | The application's own policy values as text, for the [policy digest](#build-report-and-policy-digest): whatever its own components and modules keep to beyond the policies it hands Trio, and the rule of its release check if it wants that in the digest, which leaves the check itself out. Trio hashes it and never shows it; `String::new()` for none |

Its `main` is one line: `fn main() -> ExitCode { trio::main(MyProfile) }`.

With `Components::Trio`, Trio builds sign-in and each hardening option turned on from the policies below, and refuses an application that adds components of its own. With `Components::Application`, the application adds its own components with `App::component`, and Trio adds none of its engines and creates none of their schemas, only the owner record and the start history; it adds only the build report extension, when the profile chooses `BuildReportAccess::Application`. Its `sign_in` names a way, `SignInKind::OpenIdConnect` or `SignInKind::LocalAccounts`, whose variables Trio reads and checks before it listens, lists in the help, and hands to `assemble` in `Assembly::sign_in`, for the application's own components; `None` reads no sign-in variable. Either way one component must authenticate requests, or the application refuses to start: nobody is served without signing in.

### `Messages`: always required, every value required

| Field | Meaning |
|---|---|
| `base_language` | The base language: every key has a text in it, and errors are shown in it, such as `"en"`. One of the packs must be in it |
| `packs` | The application's core packs, `&'static [trio_i18n::PackSet]`, each set owned by `Owner::Core`, with a `PackSource` per language filled with `include_str!`. Modules declare their own packs with `App::messages`; a module's set here is refused |
| `policy` | The `PackPolicy` every pack is checked against when the service starts, as [message packs](#message-packs) describe |
| `refusal_key` | `fn(trio_core::Reason) -> &'static str`: the key in the packs each of Trio's refusal reasons is shown under, outside the `trio` namespace; it may be a module's key. Its base text may show the reason's parameters and no other, and may leave any out; two reasons may share a key. A `match` naming every reason, with no wildcard arm, makes a reason a later Trio adds stop the build until it is mapped. `trio::validate`, which sees the profile alone, checks a key the core packs lack only when a core key shares its namespace; the start checks every key against the merged catalog, so a key of a module the application leaves out stops it |

`trio` re-exports `trio_i18n`, so a profile names the pack types as `trio::trio_i18n::PackSet` without a dependency of its own. The template ships `locales/en.json`, a pack with one `template.*` key per reason; `tools/check_template.sh` fills the base language with `"en"`, the pack policy with 54321 bytes, 400 and 60 characters, a tag of 20, and bidirectional controls allowed, and maps each reason to that pack's key. Those values are the check's own, not a recommendation.

### `TrioComponents`

| Field | Meaning |
|---|---|
| `sign_in` | How people sign in, required: `SignIn::OpenIdConnect(OidcPolicy)` or `SignIn::LocalAccounts(LocalAccountPolicy)` |
| `sessions` | A `SessionPolicy`, required |
| `audit` | `Some(AuditPolicy)` turns the audit trail on; `None` leaves it off |
| `limits` | `Some(LimitPolicy)` turns request limits on; `None` leaves them off |
| `switches` | `Some(SwitchPolicy)` turns module switches on; `None` leaves them off |
| `lockdown` | `Some(LockdownPolicy)` turns lockdown on; `None` leaves it off |

### `SessionPolicy`: always on, every value required

| Field | Meaning |
|---|---|
| `session_lifetime` | The longest a session lasts, however it is used. Whole seconds, at least one |
| `idle_timeout` | How long a session lasts without a request. Whole seconds, at least one, and no longer than the session lifetime |
| `max_return_to_chars` | The longest page, in characters, sign-in may be asked to return to afterwards. At least one |

### `OidcPolicy`: with OpenID Connect, every value required

| Field | Meaning |
|---|---|
| `sign_in_attempt_lifetime` | How long a person may take to sign in at the provider. Whole seconds, at least one |
| `provider_key_lifetime` | How long the provider's signing keys are trusted before they are read again. Above zero |
| `provider_key_min_refresh` | The shortest wait between two reads of the provider's keys, so tokens naming unknown keys cannot flood the provider. Above zero and shorter than the key lifetime |
| `provider_request_timeout` | How long a request to the provider may take. Above zero |
| `token_clock_leeway` | How far the clocks of the application and the provider may disagree when a token's times are checked. May be zero |
| `service_account_use_precision` | How precisely a service account's last use is kept: a request writes it again only once this has passed. Zero writes it at every request |

The lengths in whole seconds, and the precision of a service account's last use, are at most 210,866,803,200 seconds, the time between the earliest time PostgreSQL holds and 1970, so every storage adapter can compare times with them.

### `LocalAccountPolicy`: with local accounts, every value required

| Field | Meaning |
|---|---|
| `min_password_chars` | The shortest password, in characters. At least one |
| `max_password_chars` | The longest password, in characters, so a sign-in cannot ask for an unbounded hash. At least `min_password_chars` |
| `hash_memory_kib` | The memory each Argon2id hash uses, in KiB. At least 8 for each lane |
| `hash_iterations` | How many passes each hash makes over its memory. At least one |
| `hash_parallelism` | How many lanes each hash uses. At least one |
| `max_concurrent_hashes` | The most passwords hashed or checked at once, across sign-ins and account changes; more wait their turn. Each takes a thread and the hash's memory while it runs, so this bounds what a flood of sign-ins costs. At least one |

### `AuditPolicy`: with the audit trail on, every value required

| Field | Meaning |
|---|---|
| `events_per_read` | The most events one read of the audit trail returns, and what a read that asks for no number returns at most. At least one |
| `max_target_chars` | The longest target an event keeps, in characters. A change with a longer target is refused; a refusal's target is cut to fit. Long enough for Trio's own targets: a person ID, with OpenID Connect a service account's client ID (255 characters), the profile's name, which each start's event names, and, with switches on, a module ID |
| `max_detail_bytes` | The largest detail an event keeps, in bytes of JSON. A change with a larger detail is refused; a refusal's message is cut to the longest that fits, then its key, then its code. Large enough for Trio's own details: a refusal's code, key and message even when empty, a service account's name or a local account's name and email address, each start's two policy digests (`trio::START_DETAIL_BYTES`, 193 bytes), and, with switches or lockdown on, the longest reason |
| `max_refusal_body_bytes` | The largest body of a 403 answer the audit trail reads for a refusal's code, key and message, in bytes, when the answer does not carry its `ApiError`, as a 403 an application writes by hand. A larger body passes through unread. An answer carrying its `ApiError` is recorded from it, in the profile's words. At least one |

### `LimitPolicy`: with request limits on, every value required

 The initial values are what new storage starts with; administrators change them live within the bounds.

| Field | Meaning |
|---|---|
| `initial_requests_per_minute` | Requests each client may send a minute. 1 to `max_requests_per_minute` |
| `initial_request_timeout_seconds` | How long a request may run, in seconds. 1 to `max_request_timeout_seconds` |
| `initial_refusal_wait_seconds` | How long a refused client stays refused, in seconds; 0 for no wait. 0 to `max_refusal_wait_seconds` |
| `max_requests_per_minute` | The most requests a minute an administrator may allow. At least one |
| `max_request_timeout_seconds` | The longest request timeout an administrator may set, in seconds. At least one |
| `max_refusal_wait_seconds` | The longest refusal wait an administrator may set, in seconds. May be zero |
| `burst_seconds` | How many seconds of a client's allowance its bucket holds, so a burst passes. At least one |
| `bucket_idle` | How long a client must have been idle, and out of any refusal wait, before its bucket may be forgotten; idle clients are also looked for at most this often, unless the number of clients has doubled. Above zero |
| `bucket_prune_above` | How many client buckets are remembered before idle ones are looked for. At least one |
| `max_clients` | The most client buckets remembered, so a flood from many addresses costs bounded memory. Above `bucket_prune_above` |
| `recent_authentication` | How long a credential counts as recently authenticated, so it passes the throttle on failed credentials from its client address. Above zero |
| `max_recent_credentials` | The most recently authenticated credentials remembered. At least one |
| `ipv6_client_prefix_bits` | How many leading bits of an IPv6 client address name one client. 1 to 128 |
| `max_refused_reported` | The most refused clients the report of refusals keeps. At least one |
| `refresh_interval` | How often every process rereads the stored limits. Above zero |
| `readiness_exempt` | Whether the limits leave `/health/ready` alone, as they leave liveness: a deployment probing often from one address is then never refused, but anyone may probe without limit, and each probe opens a storage transaction: with the embedded adapter it holds the one writer, so a flood of probes can make signed-in people's writes wait past `write_wait_timeout`, and with PostgreSQL it takes a pool connection |

### `SwitchPolicy` and `LockdownPolicy`: with switches or lockdown on, every value required

| Field | Meaning |
|---|---|
| `max_reason_chars` | The longest reason a module switch, or lockdown, keeps, in characters. At least one |
| `refresh_interval` | How often every process rereads the stored switches, or lockdown. Above zero |

### `ServicePolicy`: always on, every value required

| Field | Meaning |
|---|---|
| `max_request_body_bytes` | The largest request body a handler reads, in bytes; a larger one answers 413. At least one |
| `listen` | Which addresses the service may listen on: `Listen::Loopback` refuses a `PREFIX_BIND_ADDR` that is not a loopback address before listening or opening the storage; `Listen::AnyAddress` listens wherever it says |
| `forwarded_for` | Whether reverse proxies may say where a request came from: `ForwardedFor::TrustedProxies` believes those `PREFIX_TRUSTED_PROXIES` names; `ForwardedFor::Refused` believes none, leaves the variable out of the help, and refuses to start while it is set |

### `ReadinessPolicy`: with readiness served, every value required

| Field | Meaning |
|---|---|
| `check_timeout` | How long one readiness check may take before it counts as failed. Above zero |
| `show_failed_checks` | Whether a not-ready answer names the failed checks, as `"failed": [..]`; the log names them either way |

### `DevToolsPolicy`: with development tools on, every value required

| Field | Meaning |
|---|---|
| `tools` | The programs, `&'static [DevTool]`, in the order they are listed. At least one; IDs are unique |
| `access` | Who may use them: `DevToolsAccess::Administrators`, a request whose `Actor` is an administrator, only with `Components::Trio`; or `DevToolsAccess::Check(fn(&Parts) -> bool)`, a function of the request's parts |
| `callers` | Which client addresses may use them: `Callers::Loopback`, only a loopback client address as Trio resolves it, a request without one refused; or `Callers::Anywhere` |
| `in_release` | Whether a release build refuses them: `InRelease::Refused` makes `trio::development_tools` fail when the program carries a release seal; `InRelease::Allowed` |
| `reset` | Whether they may reset the modules' storage: `DevReset::Schemas` serves `POST /reset`; `DevReset::Off` serves nothing there |
| `environment` | Which environment variables a run gets: `ToolEnvironment::Inherit`, the service's whole environment, its secrets included; or `ToolEnvironment::Only(&[..])`, only the variables named that the service has, plus the tool's session variable |
| `max_output_lines` | How many of a run's latest output lines are kept; older ones are dropped. At least one |
| `output_drain` | How long a run that ended waits for the rest of its output before it is recorded as ended. Above zero |

Each `DevTool`:

| Field | Meaning |
|---|---|
| `id` | 1 to 40 lowercase ASCII letters, digits, or hyphens, starting with a letter |
| `command` | The program and its arguments, run in the service's working directory. Not empty; no argument is empty |
| `address_argument` | The argument followed by `http://` and the address the service listens on, such as `--target`; `None` passes no address. Not empty |
| `session_variable` | The variable that holds the token of a session delegated from the person who started the run, such as `TOOL_SESSION`; `None` passes none. Uppercase ASCII letters, digits, and underscores, not starting with a digit |

### `EmbeddedPolicy`: with `Storage::Embedded`, every value required

| Field | Meaning |
|---|---|
| `write_wait_timeout` | How long a write may wait for the write before it to end before it fails, so one slow write cannot hold up every request that writes. Above zero |

### `PoolPolicy`: with `Storage::Postgres`, every value required

| Field | Meaning |
|---|---|
| `acquire_timeout` | How long a request may wait for a database connection, opening one included. Above zero |
| `connection_idle_timeout` | How long an unused connection stays open: `Some` above zero, or `None` to keep it open |
| `connection_max_lifetime` | How long a connection is used before it is replaced: `Some` above zero, or `None` to keep it while it works |
| `refused_roles` | `RefusedRoles { superuser, bypass_row_level_security }`: whether the pool refuses to connect as a superuser, and as a role with BYPASSRLS, checked when the pool is connected. Row-level security, if the modules' SQL uses it, holds for neither, and a superuser can switch triggers off. `true` refuses; `false` leaves that protection off |

### `Configuration`: always required, every value required

The template keeps it in `src/configuration.rs`, which names only `trio_settings` and `std`, so the program and `build.rs` compile the same value. The program refuses to start with a build stamp made from other declarations.

| Field | Meaning |
|---|---|
| `env_prefix` | The prefix of the environment variables: an uppercase ASCII letter, then uppercase ASCII letters, digits, and underscores |
| `settings` | The application's own settings, each a `Setting`, in the order the help lists them; `&[]` for none. Trio declares its own variables itself: a setting may not repeat one, be named `SEAL_FILE`, or start with an ignored prefix |
| `unknown_variables` | `Some(UnknownVariablePolicy)` refuses to start while a variable under the prefix is set that nothing reads; `None` leaves the refusal off, and such a variable is ignored |
| `sealing` | `Some(SealPolicy)` seals configuration into the program at build time; `None` leaves sealing off, every value comes from the environment, and a build with `PREFIX_SEAL_FILE` set is refused |

### `Setting`: each of the application's own settings, every value required

| Field | Meaning |
|---|---|
| `name` | The variable's name after the prefix and `_`, such as `GREETING` for `ACME_GREETING`: an uppercase ASCII letter, then uppercase ASCII letters, digits, and underscores |
| `description` | A phrase for the help, such as `Greeting shown on the first page`. Not empty |
| `kind` | The values it takes: `Kind::Text`, any value that is not empty and holds no control character; `Kind::OneOf(&[…])`, one of the listed values exactly, each without spaces, commas, or control characters; `Kind::WholeNumber { min, max }`, decimal digits from `min` to `max`; or `Kind::SocketAddress`, such as `127.0.0.1:8000` |
| `presence` | `Presence::Required` refuses to start without a value; `Presence::Optional` leaves the setting without one |
| `sealing` | `Sealing::Secret` is never sealed, since anyone with the program could read it, and comes from the environment; with `Sealing::Allowed` a seal may hold it; with `Sealing::Release` a release seal must hold it, which needs sealing on |

`Assembly::settings` hands the resolved values to `assemble`: `settings.value(&GREETING)` is the value of the setting `GREETING` declares, or `None` when it has none. The `Debug` output of `SettingValues` hides every secret's value.

### `UnknownVariablePolicy`: with unknown-variable refusal on, every value required

| Field | Meaning |
|---|---|
| `ignored_prefixes` | The prefixes, after the prefix and `_`, of the variables the refusal leaves alone, each an uppercase ASCII letter, then uppercase ASCII letters, digits, and underscores, ending with `_`, each listed once: with `SCRATCH_`, `ACME_SCRATCH_ANYTHING` is ignored. `&[]` for none |

### `SealPolicy`: with sealed configuration on, every value required

| Field | Meaning |
|---|---|
| `release_check` | The profile's own check of a release seal, a `fn(&Seal) -> Result<(), String>`, run at build time and at start once the seal holds every `Sealing::Release` setting and every other check passed. It reads a value with `seal.value("ACME_GREETING")`; `Err` with a message refuses the seal, naming the message. `\|_\| Ok(())` accepts every release seal |

## Configuration

Where and how the application runs is read from environment variables named after the profile's prefix: with the prefix `ACME`, `PREFIX_BIND_ADDR` below is `ACME_BIND_ADDR`. Trio declares its own variables below; the profile's `Configuration` declares only the application's own settings. The help lists only the variables the profile's choices read, then the application's settings, and marks each variable the seal holds as sealed into the build.

| Variable | Meaning | Without it |
|---|---|---|
| `PREFIX_OIDC_ISSUER` | With OpenID Connect: the issuer people sign in through | refuses to start |
| `PREFIX_OIDC_CLIENT_ID` | With OpenID Connect: the application's client ID at the provider | refuses to start |
| `PREFIX_OIDC_CLIENT_SECRET` | With OpenID Connect: the application's client secret at the provider | refuses to start |
| `PREFIX_ADMIN_GROUP` | With OpenID Connect: the provider group whose members are administrators, as the provider writes it in the `groups` claim | refuses to start |
| `PREFIX_PUBLIC_URL` | The address people open the application at; sign-in returns there | refuses to start |
| `PREFIX_DATABASE_FILE` | With `Storage::Embedded`: the file the records are kept in, created when it does not exist | refuses to start |
| `PREFIX_DATABASE_URL` | With `Storage::Postgres`: the PostgreSQL database | refuses to start |
| `PREFIX_DATABASE_MAX_CONNECTIONS` | With `Storage::Postgres`: the most database connections the application opens, at least 1 | refuses to start |
| `PREFIX_BIND_ADDR` | The socket address to listen on; a loopback one with `Listen::Loopback` | refuses to start |
| `PREFIX_TRUSTED_PROXIES` | With `ForwardedFor::TrustedProxies`: reverse proxies whose `X-Forwarded-For` header is believed, comma-separated addresses or CIDR networks. With `ForwardedFor::Refused`, setting it stops the start | no proxy is believed |
| `PREFIX_LOG` | A tracing filter for the log on stderr, such as `info`. Colours are written only to a terminal | refuses to start |
| `PREFIX_SEAL_FILE` | Build time only: absolute path of the seal file the build embeds; required when the profile seals its configuration, refused otherwise; ignored at run time | |

Each variable, Trio's and the application's alike, resolves as sealed, then from the environment, then nothing: Trio adds no default, so a required variable with no value refuses the start, naming it. Values from the environment are trimmed; sealed values are taken exactly as the seal file writes them. Before reading any value, the program refuses to start, naming the variable, while one is set that:

- the seal holds, since the environment cannot change a sealed variable; or
- nothing reads, with unknown-variable refusal on: a variable under the prefix that is neither a Trio variable the profile's choices read, `PREFIX_TRUSTED_PROXIES`, `PREFIX_SEAL_FILE`, nor one of the application's settings, unless it starts with an ignored prefix. Variables outside the prefix are never looked at.

The client address used for limits and the audit trail is the TCP peer. Behind a reverse proxy, list the proxy in `PREFIX_TRUSTED_PROXIES`: for a request from a trusted proxy, the client address is the rightmost `X-Forwarded-For` entry that is not a trusted proxy. Without it every client shares the proxy's address.

### Provider setup

Any OpenID Connect provider works. Register the application as a confidential client that:

- uses the authorization code flow with PKCE `S256` and `client_secret_basic`;
- redirects to `{PREFIX_PUBLIC_URL}/auth/callback` after sign-in, and to `{PREFIX_PUBLIC_URL}/auth/signed-out` after sign-out;
- puts a `groups` claim with the person's groups in the ID token.

For each program that calls the application, register a client with client credentials whose access tokens name the application's client ID in their audience, then register its client ID through `PUT /api/v1/trio/identity/service-accounts/{client_id}`.

### Sealed configuration

With `sealing` on, every build embeds a seal file: values the program takes as they are written, which the environment cannot change. `build.rs` reads the file `PREFIX_SEAL_FILE` names, checks it against the declarations, and stamps the program with it and its digest. The file holds its mode in a `[seal]` table and the sealed values as strings in a `[settings]` table, by full variable name, Trio's own included. A development seal, with a made-up application whose release check requires `ACME_GREETING` to be `Welcome`:

```toml
[seal]
mode = "development"

[settings]
ACME_LOG = "debug"
```

and its release seal, which must hold every setting declared `Sealing::Release`, here `ACME_GREETING`:

```toml
[seal]
mode = "release"

[settings]
ACME_GREETING = "Welcome"
ACME_LOG = "warn"
```

The digest is `sha256:` and the lowercase hex SHA-256 of the seal's canonical text: `trio seal 1`, `mode release` or `mode development`, then one `NAME=value` line for each value, sorted by name, each line ending with a newline. `--version` prints it, as `Acme on Trio 0.1.0 at 0123456789ab, sealed for release as sha256:…`, with Trio's revision when `Cargo.lock` pins Trio from git.

The build refuses, without repeating the file's content, a seal file that is not this format, a variable the application does not read, a secret, a value that does not fit its kind or has spaces around it, and, for a release, a missing `Sealing::Release` setting or a refusal of the profile's release check. A secret is never sealed, since anyone with the program could read it: `PREFIX_DATABASE_URL`, `PREFIX_OIDC_CLIENT_SECRET`, and every setting declared `Sealing::Secret` come from the environment. Whether a build is a release is the seal's mode, not `cargo build --release`. The build cannot know which of Trio's variables the profile's choices read, so the program checks the seal again when it starts; an application's tests check their release seal file the same way with `trio::check_seal`, on the `Seal` that `trio_settings::build::parse_seal` (feature `build`) reads.

Cargo reruns the build step when the seal file, `PREFIX_SEAL_FILE`, `src/configuration.rs`, `Cargo.lock`, or the profile crate's features change. It notices a changed file by its modification time: a seal file restored with an older time, as `cp -p`, `rsync -t`, or a cache restore do, does not rerun it, and the program keeps the seal it was built with. Build a release in a fresh target directory, or after `cargo clean -p <profile package>`. For development, `.cargo/config.toml` in the profile's repository can set the variable for every build, where `relative = true` makes the path absolute:

```toml
[env]
ACME_SEAL_FILE = { value = "seals/development.toml", relative = true }
```

## Build report and policy digest

The build report says what a program was built with. Who reads it is the profile's choice, `Profile::build_report`, with no default:

| `BuildReportAccess` | Who reads it |
|---|---|
| `Off` | Nobody |
| `Administrators` | Administrators, at `GET /api/v1/trio/build`; members get 403. Only with `Components::Trio`: an application with its own components that chooses it is refused at start |
| `Application` | The application's own endpoint: every request carries the report as `axum::Extension<Arc<trio::BuildReport>>`, and the application serves it to whom it chooses. With either kind of components |

A report, as JSON:

| Field | Meaning |
|---|---|
| `profile` | The profile's name |
| `trio` | `version`, Trio's version, and `revision`, the commit of Trio's git source the build step found in `Cargo.lock`, or `null` |
| `features` | The profile crate's Cargo features, sorted; empty without a build stamp |
| `components` | `trio` or `application` |
| `storage` | The storage adapter: `embedded` or `postgres` |
| `sign_in` | How people sign in, as far as Trio reads it: `openid_connect`, `local_accounts`, or `null` when the application's own components read their own |
| `options` | Each option, `{"name", "on"}`: with Trio's components `audit`, `limits`, `switches`, and `lockdown`; always `unknown_variables` and `sealed_configuration` |
| `declarations_digest` | The digest of the profile's declarations |
| `policy_digest` | The policy digest, below |
| `seal` | With sealing on, the seal's `mode`, `digest`, and `settings`, each `{"name", "value"}`; a seal never holds a secret, so neither does the report. `null` otherwise |
| `modules` | The application's modules, active and planned, each `{"id", "name", "status"}` |

The policy digest, `trio::policy_digest`, is `sha256:` and the lowercase hex SHA-256 of one canonical text, `trio::policy_text`, that covers the values the profile chooses and nothing else:

```text
trio policy 1
profile <name>
declarations <the declarations' digest>
features <the Cargo features, comma-separated; none; or unstamped without a build stamp>
seal <the seal's digest, or none>
storage <Profile::storage>
components <Profile::components>
service <Profile::service_policy>
readiness <Profile::readiness>
development-tools <Profile::development_tools>
build-report <Profile::build_report>
messages <Profile::messages without its texts>
own <the digest of Profile::own_policy>
```

Every start appends the policy digest to the storage's start history and logs it, and, with the audit trail on, records it in the `trio.start` event beside the previous start's, so a changed policy shows from one start to the next. Each policy is written as its `Debug` text, the development tools' `DevToolsAccess::Check` as `Check` alone, every line ends with a newline, and the application's own policy enters through its digest, so it is never shown. The profile's release check is a function, not a value, and is not covered: the declarations' digest says only whether sealing is on, so two profiles that differ only in their release check have the same policy digest. An application that wants its release rule in the digest writes it into `own_policy`. The messages enter as the base language, the languages of the core packs, sorted, the pack policy, and each reason's key beside the profile's key it maps to, sorted by the reason's key; the packs' texts stay out, so no catalog is merged to compute the digest. Trio's revision is code, not policy, and stays out. So do the modules: the text depends on the profile alone, so every command of a program, `add-administrator` too, computes the same digest, and the Cargo features, which choose the code built in, are in it.

## Endpoints

| Path | Who | Serves |
|---|---|---|
| `GET /health/live` | anyone | Liveness check, never limited |
| `GET /health/ready` | anyone | Readiness: the storage and the application's checks; 200 ready or 503 not ready; served when `Profile::readiness` chooses it |
| `GET /api/v1/modules`, `/api/v1/modules/{id}` | signed in | The module catalog |
| `GET /auth/sign-in?return_to=` | anyone | Starts signing in at the provider; with local accounts, the sign-in form |
| `POST /auth/sign-in` | anyone | With local accounts: checks `person_id` and `password` from the form, then returns to `return_to` |
| `GET /auth/callback` | anyone | With OpenID Connect: the provider's redirect back |
| `POST /auth/sign-out`, `GET /auth/signed-out` | anyone | Signing out |
| `GET /api/v1/trio/identity/me` | signed in | Who you are, your role and session |
| `GET /api/v1/trio/identity/people` | administrators | People and their open sessions |
| `DELETE /api/v1/trio/identity/people/{id}/sessions` | administrators | Revokes a person's sessions |
| `GET, PUT, DELETE /api/v1/trio/identity/service-accounts[/{client_id}]` | administrators | Service accounts; with OpenID Connect |
| `GET, POST /api/v1/trio/identity/accounts` | administrators | Local accounts, and creating one; with local accounts |
| `PUT /api/v1/trio/identity/accounts/{id}/password`, `.../enabled` | administrators | A new password, or disabling or enabling an account; either a new password or disabling ends its sessions; with local accounts |
| `GET /api/v1/trio/audit/events` | administrators | The audit trail, filtered by `actor_id`, `target`, `action`, `outcome`, paged by `before` and `limit`; with the audit trail on |
| `GET, PUT /api/v1/trio/guard/limits` | administrators | Request limits and their bounds; with limits on |
| `GET /api/v1/trio/guard/refusals` | administrators | Clients the limits refused; with limits on |
| `GET /api/v1/trio/guard/switches`, `PUT .../switches/{module_id}` | administrators | Module switches; with switches on |
| `GET, PUT /api/v1/trio/guard/lockdown` | administrators | Lockdown; with lockdown on |
| `GET /api/v1/trio/guard/switched-off` | signed in | What is switched off, and whether it applies to you; with switches or lockdown on |
| `GET /api/v1/trio/build` | administrators | The [build report](#build-report-and-policy-digest); served when the profile chooses `BuildReportAccess::Administrators` |
| each module's prefix | signed in | That module's routes |
| each module's prefix | as the profile's `DevToolsPolicy` says | Where the application mounts the [development tools](#development-tools), if it offers them |

Errors share one JSON envelope with a stable machine code, a message key, a message, and the parameters the message was rendered with; `parameters` is left out when empty:

```json
{"error":{"code":"module_not_found","key":"trio.module_not_found","message":"No module has the ID x.","parameters":{"module_id":"x"}}}
```

A switched-off module answers:

```json
{"error": {"code": "module_switched_off", "key": "trio.module_switched_off", "message": "The Greetings module is switched off: Counting stock", "parameters": {"module_id": "greetings", "module_name": "Greetings", "reason": "Counting stock"}}}
```

Trio's own refusals are typed reasons, `trio_core::Reason`, with `trio.*` keys and English texts in Trio's own pack, `crates/trio-core/packs/en.json`. Codes may repeat; keys never do. An application's own errors use `ApiError::keyed` with a key in the application's packs:

```rust
use axum::http::StatusCode;
use trio_core::ApiError;

let refused = ApiError::keyed(StatusCode::CONFLICT, "greeting_taken", "greetings.taken")
    .with("name", "Ada");
```

### Localized errors

A service built from a profile answers in the profile's words. Its core packs and the packs of the modules present are merged into one catalog at build, once the application is checked, the service keeps that catalog for its life, and an outermost layer, outside every component's and inside only the body limit, does two things. Every request carries the profile's `trio::Localizer` as `axum::Extension<Arc<trio::Localizer>>`, so a handler can render the profile's texts. Every answer that carries its `ApiError` in its extensions, as `ApiError`'s `IntoResponse` leaves it, is written again: a refusal with a reason under the key the profile's `refusal_key` maps it to, and an error built with `ApiError::keyed` under its own key when the packs hold it, each rendered in the base language with the error's parameters. The status, the code, the parameters, and every header, `Retry-After` included, are kept; `Content-Length` is dropped for the new body. An error whose key the packs do not hold, such as one whose message the application set with `ApiError::with_message`, passes unchanged, and so does every answer without an `ApiError`: axum's own rejections, such as a 405, and JSON an application writes by hand. With the audit trail on, a refused change is recorded with the key and the text the caller was shown. The new body is plain JSON and the layer keeps every other header, so an application layer that encodes the bodies of errors, such as compression, must sit outside the built router.

A parameter may name message keys instead of holding words, such as the kind of record that keeps another from being deleted. `ApiError::with_key_reference(name, prefix, value)` marks it: `parameters` keeps `value`, and the message shows the text of the key `<prefix>.<value>` in the same language as the rest of the message. `ApiError::with_key_references(name, prefix, values, separator)` does the same for a list: `parameters` keeps the list, and the message shows each value's text joined by the text of the `separator` key, so each language's packs choose how a list reads; Trio has no separator of its own. A value whose key the catalog lacks is shown as it is, and an empty list, or a list whose separator key the catalog lacks, is shown as `parameters` holds it. A list has one separator, so a pack cannot join its last two texts with other words than the rest, such as "a, b and c". The marks are not part of the body: an `ApiError` keeps them in its `key_references` field, and `ApiError::with` on the same name drops the mark.

```rust
use axum::http::StatusCode;
use trio_core::ApiError;

// With "weather_notes.kind.rain": "rainy days", "weather_notes.kind.snow": "snowy days",
// and "weather_notes.and": " and " in the packs, {kept_by} reads "rainy days and snowy days".
let refused = ApiError::keyed(StatusCode::CONFLICT, "note_kept", "weather_notes.kept")
    .with_key_references("kept_by", "weather_notes.kind", ["rain", "snow"], "weather_notes.and");
```

### Refusal reasons

| Code | Status | Key | Parameters |
|---|---|---|---|
| `unauthenticated` | 401 | `trio.unauthenticated` | - |
| `administrators_only` | 403 | `trio.administrators_only` | - |
| `not_found` | 404 | `trio.nothing_served` | - |
| `module_not_found` | 404 | `trio.module_not_found` | `module_id` |
| `internal_error` | 500 | `trio.internal` | - |
| `storage_error` | 500 | `trio.storage_unavailable` | - |
| `unsupported_media_type` | 415 | `trio.unsupported_media_type` | - |
| `body_too_large` | 413 | `trio.body_too_large` | - |
| `invalid_body` | 400 | `trio.invalid_body` | `detail` |
| `invalid_query` | 400 | `trio.invalid_query` | `detail` |
| `invalid_form` | 400 | `trio.invalid_form` | `detail` |
| `too_many_requests` | 429 | `trio.too_many_requests` | `retry_after_seconds` |
| `request_timed_out` | 408 | `trio.request_timed_out` | `timeout_seconds` |
| `lockdown` | 403 | `trio.lockdown` | `reason` |
| `module_switched_off` | 403 | `trio.module_switched_off` | `module_id`, `module_name`, `reason` |
| `module_planned` | 409 | `trio.module_planned` | `module_id`, `module_name` |
| `reason_required` | 400 | `trio.reason_required` | - |
| `reason_too_long` | 400 | `trio.reason_too_long` | `max` |
| `requests_per_minute_out_of_range` | 400 | `trio.requests_per_minute_out_of_range` | `max` |
| `request_timeout_out_of_range` | 400 | `trio.request_timeout_out_of_range` | `max` |
| `refusal_wait_out_of_range` | 400 | `trio.refusal_wait_out_of_range` | `max` |
| `invalid_query` | 400 | `trio.query_before_too_small` | - |
| `invalid_query` | 400 | `trio.query_limit_out_of_range` | `max` |
| `invalid_return_to` | 400 | `trio.invalid_return_to` | `max` |
| `sign_in_unavailable` | 503 | `trio.sign_in_unavailable` | - |
| `sign_in_failed` | 400 | `trio.sign_in_failed` | - |
| `sign_in_expired` | 400 | `trio.sign_in_expired` | - |
| `sign_in_cancelled` | 403 | `trio.sign_in_cancelled` | - |
| `account_conflict` | 409 | `trio.account_conflict` | - |
| `cross_origin_request` | 403 | `trio.cross_origin_request` | - |
| `access_token_invalid` | 401 | `trio.access_token_invalid` | - |
| `service_account_unknown` | 403 | `trio.service_account_unknown` | - |
| `password_length` | 400 | `trio.password_length` | `min`, `max` |
| `account_not_found` | 404 | `trio.account_not_found` | `person_id` |
| `person_id_invalid` | 400 | `trio.person_id_invalid` | - |
| `account_name_invalid` | 400 | `trio.account_name_invalid` | - |
| `email_invalid` | 400 | `trio.email_invalid` | - |
| `account_exists` | 409 | `trio.account_exists` | `person_id` |
| `sign_in_refused` | 401 | `trio.sign_in_refused` | - |
| `person_not_found` | 404 | `trio.person_not_found` | `person_id` |
| `client_id_invalid` | 400 | `trio.client_id_invalid` | - |
| `client_id_reserved` | 400 | `trio.client_id_reserved` | - |
| `service_account_name_invalid` | 400 | `trio.service_account_name_invalid` | - |
| `service_account_not_found` | 404 | `trio.service_account_not_found` | `client_id` |
| `forbidden` | 403 | `trio.dev_tools_refused` | - |
| `forbidden` | 403 | `trio.dev_tools_loopback_only` | - |
| `forbidden` | 403 | `trio.dev_tools_need_session` | - |
| `invalid_body` | 400 | `trio.dev_tool_unknown` | `tool` |
| `conflict` | 409 | `trio.dev_tool_running` | - |
| `conflict` | 409 | `trio.dev_tool_not_running` | - |
| `conflict` | 409 | `trio.dev_tool_not_started` | - |

## Development tools

A profile may offer programs its developers run against the running service, such as a check that calls its API, with `Profile::development_tools`; `None` offers none. Trio reserves no path for them: the application makes them with `trio::development_tools(profile, assembly, after_reset)` in `Profile::assemble`, which gives `None` when the profile offers none, and mounts `DevTools::routes` under one of its modules' prefixes. `trio::development_tools_with` takes a policy in place of the profile's, for tests that swap the tools. `DevTools::guard` puts another router of the application's, such as a page that shows the tools, behind the same gates.

Every request first passes the gates the policy chooses: the client address (`Callers::Loopback` answers any other `403 trio.dev_tools_loopback_only`), then who sends it (`403 trio.dev_tools_refused`). Behind a reverse proxy on the same host every request comes from a loopback address, so `Callers::Loopback` protects only a service reached without such a proxy. The tools are routes like any other, behind sign-in, so they are never a way around it.

| Route | Answers |
|---|---|
| `GET /?from=<position>` | The tools' IDs in the policy's order, and the current or last run, `{"tools", "run"}`, with `run` left out before the first run and after a reset |
| `POST /runs` with `{"tool": "<id>"}` | Starts the tool: `202` and the run. `400 trio.dev_tool_unknown` for a tool the policy does not list, with the parameter `tool`; `409 trio.dev_tool_running` while another runs, including the later of two starts at once, whose program never starts; `409 trio.dev_tool_not_started` when the program cannot start, which is logged; `403 trio.dev_tools_need_session` when the tool needs a person's session and the request carries none |
| `POST /runs/stop` | Kills the running program: `202` and the run, or `409 trio.dev_tool_not_running` |
| `POST /reset` | With `DevReset::Schemas` only: `Store::reset`, then the application's after-reset hook, then the last run is forgotten, and `204`. `409 trio.dev_tool_running` while a tool runs; `500 trio.storage_unavailable` when the reset fails and `500 trio.internal` when the hook fails, each logged. Each reset is logged at warn with the acting person's ID |

A run is `{"tool", "status", "exit_code", "output", "output_from", "output_next"}`. `status` is `running`, `passed` (exit code 0), `failed`, or `stopped`; `exit_code` is left out while it runs and when a signal ended it. One tool runs at a time. Its standard output and standard error are read line by line into one list in memory, of which the latest `max_output_lines` are kept. Each line has a position, counted from 0: `output_from` is the position of the first line in `output`, and `output_next` the position the next line will have. A read asks for the lines from `from` on, or every kept line without it; when older lines were dropped, `output_from` is the first kept. A client reads the output a page at a time by asking from the last `output_next`, so no connection stays open and no request timeout or proxy cuts a long run short. When the program ends, or is stopped, the run waits at most `output_drain` for its last output, ends its delegated session, and only then records how it ended.

A tool runs in the service's working directory as its `command`, then, with `address_argument`, that argument and `http://` with the address the service listens on. Its standard input is empty, and the service kills it when the service drops it. With `ToolEnvironment::Only`, it gets only the variables named, of those the service has; with `ToolEnvironment::Inherit`, every variable of the service, its secrets included. With `session_variable`, Trio opens a session delegated from the person who started the run through the request's [`Delegator`](#delegated-sessions) and passes its token in the variable; a request without a `Delegator`, or whose `Delegator` finds no person's session, is refused with `403 trio.dev_tools_need_session`, and a delegation error passes through. The session ends when the run ends, and at once when the program cannot start.

A release build refuses the tools when the profile chooses `InRelease::Refused`: whether the build is a release comes from the program's seal, never from the caller, and `trio::development_tools` then fails, stopping the start with its message. `DevTools::new` also refuses a policy that does not hold together and an after-reset hook while reset is off, and `trio::validate` refuses `DevToolsAccess::Administrators` with `Components::Application`, whose requests carry no Trio actor.

With the `schemars` feature of `trio-devtools`, the answers and inputs (`Overview`, `RunView`, `RunStatus`, `RunInput`, `OutputQuery`) derive `schemars::JsonSchema`, for an application's API description; `trio_devtools::ROUTES` lists the routes.

## Endpoint registry

With the `endpoints` feature of `trio-core` (or of `trio`), an application lists every endpoint it serves once, in `trio_core::endpoints`:

```rust
use trio_core::endpoints::{Body, Endpoint, Method, shape};

#[derive(Clone, Copy, Debug)]
enum Callers {
    Anyone,
    Members,
}

#[derive(schemars::JsonSchema)]
struct Note {
    text: String,
}

static ENDPOINTS: &[Endpoint<Callers>] = &[
    Endpoint::new(Method::Get, "/notes/{id}", &["notes"], "notes.read", Callers::Members, Body::None)
        .response(shape::<Note>()),
    Endpoint::new(Method::Post, "/notes", &["notes"], "notes.add", Callers::Members, Body::Json)
        .request(shape::<Note>())
        .response(shape::<Note>()),
];
```

| Field | Meaning |
|---|---|
| `method` | `Get`, `Post`, `Put`, `Patch`, or `Delete`; `Method::of` reads `HEAD` as `Get` |
| `path` | The full path, each parameter in braces |
| `tags` | Labels the application chooses; Trio does not read them |
| `summary` | The message key of what the endpoint does |
| `access` | Who may call it, as the application's own `Copy` type; Trio does not read it |
| `body` | `Body::None`, `Body::Json`, or `Body::Bytes`, a file's bytes typed by `Content-Type` |
| `request`, `response` | The `Shape` of the JSON request and of a successful answer, from `shape::<T>()` for a `schemars::JsonSchema` type |

`lookup(endpoints, method, template)` finds the endpoint with exactly that template, such as axum's `MatchedPath` holds. `resolve(endpoints, method, path)` finds the endpoint a raw path reaches: each `{parameter}` matches one segment that is not empty, the endpoint with the most literal segments wins, so `/notes/today` is preferred to `/notes/{id}`, and among endpoints with as many the one later in the list wins. `problems(endpoints)` lists a path that does not start with `/`, a malformed parameter or one named twice in a path, a method and path listed twice, an empty summary, a JSON body on `GET`, and a request shape without a JSON body. `endpoint.path_filled_with(filler)` is the path with every parameter replaced by `filler`.

`openapi::document(endpoints, catalog, options)` renders an OpenAPI 3.1 document. Each summary is the base-language text of its key in the catalog, or the key when the catalog lacks it. Each operation answers `2XX` with its response shape and `4XX` with the `Refused` response, whose body is Trio's error envelope, the `Error` schema; path parameters are required strings in the order of the path; a JSON request carries its shape, or any object without one, and a request of bytes any media type. It refuses the list when `problems` finds anything, when an operation ID is empty or given twice, when an extension field is not named `x-...`, and when a shape is named `Error`. Every option of `openapi::OpenApi` is required:

| Option | Meaning |
|---|---|
| `info` | The document's `info` object |
| `operation_id` | Each endpoint's `operationId`, unique and not empty |
| `group` | The one tag that groups each endpoint |
| `extensions` | Fields each operation carries beside the standard ones, each named `x-...` |
| `public` | Whether anyone may call an endpoint: it then carries `"security": []` |
| `success_description` | The description of every successful answer |
| `refused_description` | The description of the `Refused` response |
| `session` | `Some(SecurityScheme { name, scheme })` adds the scheme under `components.securitySchemes` and requires it for the whole document; `None` adds no security |

`openapi::generator()` is the schema generator the document uses (JSON Schema draft 2020-12, definitions under `/components/schemas`), `openapi::component_schemas(endpoints)` the schemas of every shape by name, and `openapi::schema_label(schema)` a short label for a schema, such as `Note`, `Note[]`, `"a" | "b"`, or `string | null`.

With the `testing` feature too, two checks in `endpoints::testing` compare the list with the routes an application serves, one each way:

- `routes_in_source(root, prefix)` reads every `.route("path", ...)` call, with its `get`, `post`, `put`, `patch`, and `delete` method routers, in the `.rs` files under `root`, skipping `tests` directories and files ending in `tests.rs`. It reads the text, not the syntax tree: comments, character literals, and the contents of raw strings are skipped, and a method router counts only at the top level of the call's arguments, so `get(a).post(b)` and `routing::get(a)` count and a `.get(` call inside a handler closure does not. The path must be a plain string literal; a raw string or a constant panics, and a route built in a macro or written inside a string literal is read as written. `prefix` answers, for each file's path relative to `root`, the prefix its routes are nested under, or `""` for full paths; a route `/` under a prefix is the prefix itself. `assert_routes_match(endpoints, &routes)` then panics with the routes the list lacks, the entries no route serves, or an endpoint listed twice.
- `assert_routes_served(router, endpoints, filler)` sends a request for every endpoint to the router, with each parameter replaced by `filler`, through a layer on every route that records the template the request matched and answers before any handler runs. It panics listing each endpoint whose request matched no route, or a method its route does not serve, and each that another template caught. A matched template matches an endpoint's path as written or, when longer than `/`, without one trailing `/`.

## Tests

Most tests keep their records in an in-memory database of the embedded adapter. The PostgreSQL adapter's own tests, and the one end-to-end test on it, read `TRIO_TEST_DATABASE_URL`, such as `postgres://trio:trio@127.0.0.1:5432/postgres`, and fail without it; each creates a fresh database and drops it afterwards. Tests sign people in against an in-process OpenID Connect provider, so no Keycloak is needed. The `testing` feature of `trio-postgres` also offers schema checks an application's tests can run on any pool: the schemas and tables a database holds, the tables a scope column does not keep apart under row-level security, the tables a trigger is missing from, and the schemas a schema refers to. The tests use made-up policy values, defined only in test code, behind `cfg(test)` or the engines' `testing` feature; they are not a recommendation, and no profile assembled from them ships.

`tools/check_template.sh` checks that the template profile's lockfile matches the workspace's, that the template stops the build at every blank, first in `src/configuration.rs`, which `build.rs` compiles before the program, then in `src/main.rs`, and that two copies with every blank filled build and hold together: one on PostgreSQL with OpenID Connect and every hardening option on, its configuration sealed for a release, the build report served to administrators, and a policy of its own, and one on the embedded adapter with local accounts and every hardening option off, which refuses a seal file, with the build report off and no policy of its own. Both take their messages from the template's pack, with every refusal reason mapped. On the sealed copy it checks that the build refuses to go without a seal file, with a relative path to one, or with one it cannot read, and refuses a sealed secret without repeating its value, a release seal without a setting a release must seal, and a release seal the profile's check refuses; that `--version` and the help show the seal; that the program refuses to start while a sealed variable or an unknown one is set; and that rebuilding notices a rewritten seal file and another seal file. After changing `Cargo.lock`, refresh the template's with `tools/check_template.sh --update-lock`.

Tests never configure the application through the process environment: they build a `trio::Variables` with `Variables::from_iter`. Only `trio::main` reads the process environment, and a test checks that no other source does, beside the build step, the PostgreSQL tests' `TRIO_TEST_DATABASE_URL`, and the variable an application names to rewrite its golden files.

### Golden tests

With the `testing` feature of `trio`, `trio::testing::golden` runs an application's whole service as several test actors and compares what it answers with text files the application commits. The application keeps its actors, its scripts, and its files.

- `TestActor::new(name)` is an anonymous actor; `with(value)` inserts a value into the extensions of each of its requests, for the application's own layers and handlers to read, and `from_address(address)` gives its requests that client address, as their `ConnectInfo`. An actor without one sends requests with no client address. `acting(&app, &actor)` is the router with the actor's values inserted by a layer around each route and the fallback, outside the layers already added to `app`.
- `send(&app, &actor, method, path, headers, body)` sends a request as it is and `send_json(&app, &actor, method, path, body)` one with an optional JSON body, with `Content-Type: application/json` only when there is a body. Both read the whole reply as a `trio_core::testing::Reply`, whose body is JSON or else a JSON string of its text, so an empty body reads as `""`. `outcome(&reply)` is the status code, followed by the error key when the body is Trio's error envelope, such as `403 trio.administrators_only`.
- `Script` records a text: `heading(text)` adds `## text`, after a blank line unless it is the first line; `line(value)` adds a line; `step(&app, &actor, method, path, body)` sends a request as `send_json` does and adds `{METHOD} {path} as {actor} -> {outcome}`; `text()` is the record.
- `probe(&endpoint, filler)` builds a request for an endpoint of the registry that its handler is not meant to accept: each parameter replaced by `filler`; for `Body::Json`, `Content-Type: application/json` and the body `{not json`; for `Body::Bytes`, `Content-Type: text/plain` and an empty body; for `Body::None`, no header and an empty body.
- `matrix(&app, &Matrix { endpoints, actors, preamble, run_last, filler, name_width })` sends a probe of every endpoint as every actor, those whose path is in `run_last` after all the others, and renders the preamble, then for each endpoint in registry order a blank line, `{METHOD} {path}`, and one line `  {actor}{outcome}` per actor, the name padded to `name_width`:

```text
GET /api/v1/greetings
  anonymous  403 trio.administrators_only
  visitor    200
```

- `Normaliser::new()` with `times(placeholder)`, `today(date, placeholder)`, and `key(name, placeholder)` replaces the values that change between runs; `normalise(&value)` applies them. Inside an object, a value under a named key is replaced whole first. A string that starts with a date and a time to the minute, `YYYY-MM-DDTHH:MM` or `YYYY-MM-DD HH:MM` (`is_time`), is a time; otherwise a string equal to the date given to `today` is today. Arrays and objects are otherwise descended into.
- `Goldens::new(directory, variable)` holds the committed files in `directory`. `check(name, text)` rewrites the file while the process environment holds `variable`, with any value, and otherwise compares the text with it, panicking at the first line that differs with the committed and rendered lines around it, from three lines before, a last line without a line break followed by `\ no line break at the end`, and a reminder to run the test with `variable=1` and review the diff when the change is intended. `updating(bool)` sets the choice without the environment.
