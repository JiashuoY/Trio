# Trio

Trio is a business management software written in Rust.

## Usage

An application is Trio plus a profile. A profile is three files: `src/main.rs` with its policies and modules, `src/configuration.rs` with the prefix of its environment variables and the settings it reads, and `build.rs`, which compiles `src/configuration.rs` too and stamps the program with it. Start from the template profile in [`profiles/template`](profiles/template), where every value is blank:

```sh
cp -R profiles/template profiles/acme
```

1. In `profiles/acme/Cargo.toml`, rename the package, such as `name = "acme"`, and turn on the storage adapter the profile chooses as its default feature, such as `default = ["embedded"]`: `embedded` keeps every record in one file, with no database server; `postgres` keeps them in PostgreSQL.
2. In `profiles/acme/src/configuration.rs` and `profiles/acme/src/main.rs`, replace every `compile_error!(…)` with your own value: in `src/configuration.rs` the prefix of the environment variables, the application's own settings, and whether unknown variables are refused and the configuration sealed; in `src/main.rs` `STORAGE` with the adapter you turned on and `SIGN_IN` with how people sign in. Each one says what to choose, and the comments above it say what the value means, its unit, and, for a hardening option, what leaving it off means.
3. Add your modules in `assemble()`, which reads the application's own settings from `Assembly::settings`.
4. Build. Until every value is chosen, the build fails and lists each blank left, such as `error: choose how long a session lasts`.

```sh
cargo build --locked --manifest-path profiles/acme/Cargo.toml
```

With sealed configuration on, every build embeds a seal file and needs `ACME_SEAL_FILE`, the absolute path of that file, such as `ACME_SEAL_FILE="$PWD/profiles/acme/seals/development.toml"`; [Sealed configuration](docs/reference.md#sealed-configuration) describes the file.

A profile is its own Cargo workspace, so a copy builds wherever it sits in the checkout. The template's `Cargo.lock` pins the dependency versions Trio is tested with. When the application starts, Trio checks that the values hold together, such as an idle timeout no longer than the session lifetime, or audit caps with room for the events Trio records itself, and refuses to start with a message naming the value when they do not.

To try it with OpenID Connect, run a development Keycloak with the realm in [`tools/keycloak/trio-realm.json`](tools/keycloak/trio-realm.json), and PostgreSQL if the profile chose it. The realm is for development only: its passwords and secrets are public.

```sh
docker run -d --name trio-postgres -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=trio -e POSTGRES_PASSWORD=trio postgres:16
docker run -d --name trio-keycloak -p 127.0.0.1:8180:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -v "$PWD/tools/keycloak:/opt/keycloak/data/import:ro" \
  quay.io/keycloak/keycloak:26.0 start-dev --import-realm
```

Then serve your application, with the environment prefix your profile chose (`ACME` here), and leave out any variable the seal holds:

```sh
export ACME_OIDC_ISSUER=http://127.0.0.1:8180/realms/trio
export ACME_OIDC_CLIENT_ID=trio
export ACME_OIDC_CLIENT_SECRET=test-only-trio-client-secret
export ACME_ADMIN_GROUP=/trio-administrators
# With the embedded adapter:
export ACME_DATABASE_FILE=acme.redb
# Or with PostgreSQL:
export ACME_DATABASE_URL=postgres://trio:trio@127.0.0.1:5432/postgres
export ACME_DATABASE_MAX_CONNECTIONS=<your pool size>
export ACME_BIND_ADDR=127.0.0.1:8000
export ACME_PUBLIC_URL=http://127.0.0.1:8000
export ACME_LOG=<your log filter, such as info>
cargo run --locked --manifest-path profiles/acme/Cargo.toml -- serve
```

Open <http://127.0.0.1:8000/auth/sign-in> and sign in as `ada` (password `test-only-ada-password`, an administrator) or `ben` (`test-only-ben-password`, a member). The realm also has the client `trio-test-service` (secret `test-only-service-secret`) for trying a service account.

With local accounts, no provider is needed: set `ACME_PUBLIC_URL` and the storage, create the first administrator, then set `ACME_BIND_ADDR` and `ACME_LOG`, serve, and sign in at <http://127.0.0.1:8000/auth/sign-in>. `add-administrator` reads only the sign-in and storage variables, and checks the profile and them before it asks for the password. With the embedded adapter only one process may have the file open, so run it while the service is stopped:

```sh
read -rs PASSWORD && printf '%s\n' "$PASSWORD" | \
  cargo run --locked --manifest-path profiles/acme/Cargo.toml -- add-administrator ada "Ada Lovelace"
```

The program a profile builds understands `serve`, `help`, and `--version`, and, with local accounts, `add-administrator <person-id> <name>`, which reads the password from stdin. The audit trail names the command line `trio:command-line`, and the service recording its own starts `trio:service`, which no person ID can be.

[The reference](docs/reference.md) describes the profile, the configuration, the endpoints, and the refusal reasons.

## Build

The toolchain is pinned in `rust-toolchain.toml`.

```sh
cargo build --locked --workspace
```

Checks:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets --all-features
cargo test --locked --workspace --doc --all-features
rustup target add wasm32-unknown-unknown
cargo check --locked -p trio-i18n --target wasm32-unknown-unknown
cargo clippy --locked -p trio-i18n --target wasm32-unknown-unknown -- -D warnings
python3 tools/license_check.py
python3 tools/dco_check.py origin/main HEAD
tools/check_template.sh
```

The PostgreSQL adapter's tests read `TRIO_TEST_DATABASE_URL`, such as `postgres://trio:trio@127.0.0.1:5432/postgres`, and fail without it.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
