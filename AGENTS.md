# Trio development instructions

- Read [the decisions](docs/decisions.md) first. Trio is a business collaboration tool on which each business writes its own rules as modules; keep any one business's rules and feature tracking out of Trio itself.
- Write code, comments, documentation, and commits in English.
- Trio is licensed MIT OR Apache-2.0. Reuse only permissively licensed code, keep its notices, and never read or adapt copyleft code. `python3 tools/license_check.py` must pass.
- Sign off every commit with the [Developer Certificate of Origin](DCO) (`git commit -s`), with a `Signed-off-by:` line matching the commit author; `python3 tools/dco_check.py origin/main HEAD` must pass.
- Run the checks in [the README](README.md#develop) before reporting a change complete. Most tests run on the embedded adapter; the PostgreSQL adapter's tests read `TRIO_TEST_DATABASE_URL` (such as `postgres://trio:trio@127.0.0.1:5432/postgres`) and fail without it.
- Keep the core and its hardening options generic: nothing in them names or is specific to one application.
- Keep policy out of Trio: no limits, bounds, lifetimes, intervals, size caps, windows, or defaults in the engines. Every such value comes from the profile, as [the decisions](docs/decisions.md#profiles-and-policy) describe. A protection that can be off stays off unless the profile turns it on; one that cannot be off requires its values.
- A new policy value is a field in the engine's policy, a blank in `profiles/template` with a `compile_error!` that says what to choose, a row in the README, and a made-up value in the engine's `for_tests()`. A value inside a choice between adapters or ways, such as `Storage::Postgres(PoolPolicy { .. })` or `SignIn::LocalAccounts(LocalAccountPolicy { .. })`, is listed in the comment of that choice's one blank instead, since the template cannot choose for the builder. `tools/check_template.sh` must pass.
- A new error site in Trio's library code adds a `Reason` in `crates/trio-core/src/reason.rs`, its English text in `crates/trio-core/packs/en.json`, and a row in the README's refusal reasons, and answers with `ApiError::refused(Reason::..).with(..)`. Library code never uses `ApiError::keyed`, which is for an application's own errors.
- Tests use made-up values from test code only; never present a value as a recommendation.
