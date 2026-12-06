#!/usr/bin/env bash
# Checks the template profile in profiles/template:
#
# 1. Its lockfile pins the same dependency versions as the workspace's.
# 2. As shipped, it does not build, and the build names every blank still to choose: the
#    build script compiles src/configuration.rs first, so the build first names every
#    blank there, and, with the configuration filled, every blank of src/main.rs.
# 3. A copy with every blank filled, OpenID Connect sign-in, every hardening option
#    turned on, readiness served, development tools offered, PostgreSQL storage, one
#    setting of its own, unknown variables refused, its configuration sealed, the build
#    report served to administrators, a policy of its own, and its messages: English,
#    the pack it ships, and each refusal reason mapped to that pack's key for it. The
#    build refuses no seal file, a relative path to one, a missing one, a sealed secret
#    without printing it, a release seal without the setting a release must seal, and
#    one the profile's release check refuses. With a release seal that passes, it
#    builds, its profile holds together, the environment cannot change the sealed
#    setting, an unknown variable is refused while one under the ignored prefix is not,
#    and the help marks the sealed setting. Rebuilding without cleaning keeps the seal,
#    and notices a rewritten seal file and another seal file.
# 4. A copy with local accounts, every hardening option off, both configuration options
#    off, readiness not served, and no development tools, as the template says to leave
#    them off, the embedded storage, no settings of its own, nobody reading the build
#    report, and no policy of its own. The build refuses a seal file; without one it
#    builds, its profile holds together, and unknown variables are ignored.
#
# The values filled in below are made up for this check only. They are not a
# recommendation: an application chooses its own.
#
# Usage: tools/check_template.sh   (CARGO_TARGET_DIR is honored when set)
#        tools/check_template.sh --update-lock   (rewrites profiles/template/Cargo.lock)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
template="$root/profiles/template"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Build with the checkout's pinned toolchain, wherever the copies sit.
cd "$root"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$work/target}"
binary="$CARGO_TARGET_DIR/debug/trio-profile-template"
# The seal file variable of every copy's prefix: only a step that seals sets it.
seal_variable=TEMPLATE_CHECK_SEAL_FILE
unset "$seal_variable"

# Copies the template to $1, pointing its path dependencies at this checkout.
copy_template() {
    mkdir -p "$1"
    cp -R "$template/." "$1"
    sed -i.orig "s|path = \"\.\./\.\./crates/|path = \"$root/crates/|" "$1/Cargo.toml"
    rm -f "$1/Cargo.toml.orig"
}

# 1. The template's lockfile is the workspace's, trimmed to what the template uses, so
#    a copy built as the README's usage says gets the versions Trio is tested with.
pinned="$work/pinned"
copy_template "$pinned"
cp "$root/Cargo.lock" "$pinned/Cargo.lock"
cargo metadata --quiet --offline --format-version 1 --manifest-path "$pinned/Cargo.toml" >/dev/null
if [ "${1:-}" = "--update-lock" ]; then
    cp "$pinned/Cargo.lock" "$template/Cargo.lock"
    echo "check_template: wrote profiles/template/Cargo.lock"
    exit 0
fi
if ! cmp -s "$pinned/Cargo.lock" "$template/Cargo.lock"; then
    echo "check_template: profiles/template/Cargo.lock differs from the workspace's" >&2
    echo "check_template: refresh it with tools/check_template.sh --update-lock" >&2
    diff -u "$template/Cargo.lock" "$pinned/Cargo.lock" >&2 || true
    exit 1
fi
echo "check_template: the template's lockfile matches the workspace's"

# Builds the copy at $1, with $seal_variable set to $2 when it is given, and writes the
# log to $work/build.log.
build_copy() {
    local manifest="$1/Cargo.toml"
    if [ -n "${2:-}" ]; then
        env "$seal_variable=$2" cargo build --quiet --locked --manifest-path "$manifest" \
            >"$work/build.log" 2>&1
    else
        cargo build --quiet --locked --manifest-path "$manifest" >"$work/build.log" 2>&1
    fi
}

# Builds the copy at $1, with the seal file $2 when it is given, and stops the check
# when the build fails.
must_build() {
    if ! build_copy "$1" "${2:-}"; then
        cat "$work/build.log" >&2
        exit 1
    fi
}

# Checks that the copy at $1, built with the seal file $2 (none when empty), does not
# build, and that the log says $3.
refused_build() {
    if build_copy "$1" "$2"; then
        echo "check_template: the build succeeded, but should have said: $3" >&2
        exit 1
    fi
    if ! grep -qF -- "$3" "$work/build.log"; then
        echo "check_template: the build did not say: $3" >&2
        cat "$work/build.log" >&2
        exit 1
    fi
}

# Checks that the log of a build that failed names every blank of the file $1 of the
# template.
names_every_blank() {
    local file="$template/$1" missing=0 count=0
    while IFS= read -r message; do
        count=$((count + 1))
        if ! grep -qF "error: $message" "$work/build.log"; then
            echo "check_template: the build did not say: $message" >&2
            missing=1
        fi
    done < <(grep -o 'compile_error!("[^"]*")' "$file" | sed 's/^compile_error!("//; s/")$//')
    if [ "$missing" -ne 0 ]; then
        cat "$work/build.log" >&2
        exit 1
    fi
    echo "check_template: the build stops at all $count blanks of $1"
}

# Fills the first blank left for $3 in the file $2 of the copy at $1 with $4. A key
# several policies share, such as refresh_interval, is filled in the order the template
# lists it.
fill() {
    local file="$1/$2" key="$3" value="$4"
    if ! awk -v key="$key" -v value="$value" '
        !done && match($0, "^[[:space:]]*(const )?" key "(: [^=]*=|:) compile_error!\\(\"[^\"]*\"\\)") {
            head = substr($0, RSTART, RLENGTH)
            sub(/ compile_error!\(.*$/, "", head)
            $0 = head " " value substr($0, RSTART + RLENGTH)
            done = 1
        }
        { print }
        END { exit done ? 0 : 1 }
    ' "$file" >"$file.new"; then
        echo "check_template: no blank left for $key in $2" >&2
        exit 1
    fi
    mv "$file.new" "$file"
}

# Turns on the storage adapter feature $2 in the copy at $1.
use_adapter() {
    local manifest="$1/Cargo.toml" feature="$2"
    if ! grep -q '^default = \[\]$' "$manifest"; then
        echo "check_template: no blank default feature list in $manifest" >&2
        exit 1
    fi
    sed -i.orig "s|^default = \[\]\$|default = [\"$feature\"]|" "$manifest"
    rm -f "$manifest.orig"
}

# Replaces an option in the file $2 of the copy at $1, from its constant $3 to the
# closing `});`, with `None` of type $4, as the template says to leave it off.
turn_off() {
    local file="$1/$2" constant="$3" type="$4"
    if ! awk -v constant="$constant" -v type="$type" '
        index($0, "const " constant ": ") == 1 {
            print "const " constant ": Option<" type "> = None;"
            skipping = 1
            found = 1
            next
        }
        skipping { if ($0 ~ /^}\);/) skipping = 0; next }
        { print }
        END { exit found ? 0 : 1 }
    ' "$file" >"$file.new"; then
        echo "check_template: no option $constant to turn off in $2" >&2
        exit 1
    fi
    mv "$file.new" "$file"
}

# The configuration of the copy at $1: no settings of its own, and both options off.
fill_configuration_off() {
    fill "$1" src/configuration.rs ENV_PREFIX '"TEMPLATE_CHECK"'
    fill "$1" src/configuration.rs SETTINGS '&[]'
    turn_off "$1" src/configuration.rs UNKNOWN_VARIABLES UnknownVariablePolicy
    turn_off "$1" src/configuration.rs SEALING SealPolicy
}

# Fills the refusal map of the copy at $1 with a `match` that shows each reason under
# the key the template's pack holds for it, `template.` and the reason in snake case,
# naming every reason Trio's own source declares.
fill_refusal_key() {
    local file="$1/src/main.rs" arms
    arms="$(sed -n 's/^    \([A-Z][A-Za-z]*\) => ([A-Z_]*, "[a-z_]*", "trio\.\([a-z_]*\)".*$/        Reason::\1 => "template.\2",/p' \
        "$root/crates/trio-core/src/reason.rs")"
    if [ -z "$arms" ]; then
        echo "check_template: no refusal reasons found in crates/trio-core/src/reason.rs" >&2
        exit 1
    fi
    if ! ARMS="$arms" awk '
        index($0, "fn refusal_key(reason: Reason) -> &'"'"'static str {") == 1 {
            print
            print "    match reason {"
            print ENVIRON["ARMS"]
            print "    }"
            skipping = 1
            found = 1
            next
        }
        skipping { if ($0 ~ /^}/) { skipping = 0; print } ; next }
        { print }
        END { exit found ? 0 : 1 }
    ' "$file" >"$file.new"; then
        echo "check_template: no refusal map to fill in src/main.rs" >&2
        exit 1
    fi
    mv "$file.new" "$file"
}

# The blanks of src/main.rs every profile fills, with made-up values for this check
# only.
fill_always_on() {
    fill "$1" src/main.rs NAME '"Template check"'
    fill "$1" src/main.rs session_lifetime 'Duration::from_secs(6_543)'
    fill "$1" src/main.rs idle_timeout 'Duration::from_secs(321)'
    fill "$1" src/main.rs max_return_to_chars '1_111'
    fill "$1" src/main.rs max_request_body_bytes '65_432'
    fill "$1" src/main.rs listen 'Listen::Loopback'
    fill "$1" src/main.rs BASE_LANGUAGE '"en"'
    fill "$1" src/main.rs PACK_POLICY 'PackPolicy { max_pack_bytes: 54_321, max_text_chars: 400, max_name_chars: 60, max_language_chars: 20, refuse_bidi_controls: false }'
    fill_refusal_key "$1"
}

# Checks that no blank is left in the copy at $1.
no_blanks_left() {
    if grep -n 'compile_error!(' "$1/src/main.rs" "$1/src/configuration.rs" >&2; then
        echo "check_template: blanks left after filling" >&2
        exit 1
    fi
}

# Runs `serve` of the last copy built with only the variables $2... (each NAME=value)
# set, and checks that it refuses to start, saying $1. `serve` checks the profile
# first, so a filled profile that holds together gets as far as its configuration.
serve_says() {
    local expected="$1"
    shift
    if env -i "$@" "$binary" serve >"$work/serve.log" 2>&1; then
        echo "check_template: serve started with the environment $*" >&2
        exit 1
    fi
    if ! grep -qF -- "$expected" "$work/serve.log"; then
        echo "check_template: with the environment $*, serve did not say: $expected" >&2
        cat "$work/serve.log" >&2
        exit 1
    fi
}

# The seal digest the last copy built shows in --version, checking that it shows a
# seal for $1.
sealed_digest() {
    local version
    version="$("$binary" --version)"
    if [[ "$version" != *", sealed for $1 as sha256:"* ]]; then
        echo "check_template: --version does not show a $1 seal: $version" >&2
        exit 1
    fi
    printf '%s\n' "${version##* as }"
}

# 2. The template as shipped stops the build at every blank: first those of the
#    configuration, which the build script compiles, then, with the configuration
#    filled, those of the program.
blank="$work/blank"
copy_template "$blank"
if build_copy "$blank"; then
    echo "check_template: the template built, but every value must be left blank" >&2
    exit 1
fi
names_every_blank src/configuration.rs
fill_configuration_off "$blank"
if build_copy "$blank"; then
    echo "check_template: the template built with src/main.rs blank" >&2
    exit 1
fi
names_every_blank src/main.rs

# 3. Every blank filled, with OpenID Connect and every hardening option on, on
#    PostgreSQL, with a setting of its own, unknown variables refused, and sealed.
filled="$work/filled"
copy_template "$filled"
use_adapter "$filled" postgres
fill "$filled" src/configuration.rs ENV_PREFIX '"TEMPLATE_CHECK"'
fill "$filled" src/configuration.rs SETTINGS '&[trio_settings::Setting { name: "GREETING", description: "Greeting the check makes up", kind: trio_settings::Kind::Text, presence: trio_settings::Presence::Optional, sealing: trio_settings::Sealing::Release }]'
fill "$filled" src/configuration.rs ignored_prefixes '&["SCRATCH_"]'
fill "$filled" src/configuration.rs release_check '|seal| if seal.value("TEMPLATE_CHECK_GREETING") == Some("made up for the check") { Ok(()) } else { Err("the release seal greets otherwise than the check makes up".to_owned()) }'
fill_always_on "$filled"
fill "$filled" src/main.rs STORAGE 'Storage::Postgres(trio::PoolPolicy { acquire_timeout: Duration::from_secs(17), connection_idle_timeout: Some(Duration::from_secs(444)), connection_max_lifetime: None, refused_roles: trio::RefusedRoles { superuser: true, bypass_row_level_security: false } })'
fill "$filled" src/main.rs SIGN_IN 'SignIn::OpenIdConnect(trio::OidcPolicy { sign_in_attempt_lifetime: Duration::from_secs(99), provider_key_lifetime: Duration::from_secs(876), provider_key_min_refresh: Duration::from_secs(13), provider_request_timeout: Duration::from_secs(9), token_clock_leeway: Duration::from_secs(3), service_account_use_precision: Duration::from_secs(37) })'
fill "$filled" src/main.rs forwarded_for 'ForwardedFor::TrustedProxies'
fill "$filled" src/main.rs BUILD_REPORT 'BuildReportAccess::Administrators'
fill "$filled" src/main.rs OWN_POLICY '"made-up policy for the check"'
fill "$filled" src/main.rs events_per_read '41'
fill "$filled" src/main.rs max_target_chars '333'
fill "$filled" src/main.rs max_detail_bytes '3_333'
fill "$filled" src/main.rs max_refusal_body_bytes '2_222'

fill "$filled" src/main.rs initial_requests_per_minute '432'
fill "$filled" src/main.rs initial_request_timeout_seconds '19'
fill "$filled" src/main.rs initial_refusal_wait_seconds '0'
fill "$filled" src/main.rs max_requests_per_minute '5_432'
fill "$filled" src/main.rs max_request_timeout_seconds '654'
fill "$filled" src/main.rs max_refusal_wait_seconds '765'
fill "$filled" src/main.rs burst_seconds '11'
fill "$filled" src/main.rs bucket_idle 'Duration::from_secs(222)'
fill "$filled" src/main.rs bucket_prune_above '1_234'
fill "$filled" src/main.rs max_clients '23_456'
fill "$filled" src/main.rs recent_authentication 'Duration::from_secs(345)'
fill "$filled" src/main.rs max_recent_credentials '678'
fill "$filled" src/main.rs ipv6_client_prefix_bits '57'
fill "$filled" src/main.rs max_refused_reported '31'
fill "$filled" src/main.rs refresh_interval 'Duration::from_secs(14)'
fill "$filled" src/main.rs readiness_exempt 'true'
fill "$filled" src/main.rs max_reason_chars '88'
# The switches' refresh interval, after the limits' above.
fill "$filled" src/main.rs refresh_interval 'Duration::from_secs(16)'
# Lockdown's, after the switches'.
fill "$filled" src/main.rs max_reason_chars '77'
fill "$filled" src/main.rs refresh_interval 'Duration::from_secs(18)'
fill "$filled" src/main.rs check_timeout 'Duration::from_millis(750)'
fill "$filled" src/main.rs show_failed_checks 'true'
fill "$filled" src/main.rs tools '&[trio::DevTool { id: "count", command: &["true"], address_argument: None, session_variable: None }]'
fill "$filled" src/main.rs access 'trio::DevToolsAccess::Administrators'
fill "$filled" src/main.rs callers 'trio::Callers::Loopback'
fill "$filled" src/main.rs in_release 'trio::InRelease::Refused'
fill "$filled" src/main.rs reset 'trio::DevReset::Schemas'
fill "$filled" src/main.rs environment 'trio::ToolEnvironment::Only(&["PATH"])'
fill "$filled" src/main.rs max_output_lines '5'
fill "$filled" src/main.rs output_drain 'Duration::from_millis(300)'
no_blanks_left "$filled"

# The seal files, made up for this check: none mirrors any application's own rules.
secret="made-up-secret-for-the-check"
with_secret="$work/with-secret.toml"
printf '[seal]\nmode = "release"\n\n[settings]\nTEMPLATE_CHECK_GREETING = "made up for the check"\nTEMPLATE_CHECK_OIDC_CLIENT_SECRET = "%s"\n' "$secret" >"$with_secret"
without_greeting="$work/without-greeting.toml"
printf '[seal]\nmode = "release"\n' >"$without_greeting"
greeting_otherwise="$work/greeting-otherwise.toml"
printf '[seal]\nmode = "release"\n\n[settings]\nTEMPLATE_CHECK_GREETING = "made up otherwise"\n' >"$greeting_otherwise"
release="$work/release.toml"
printf '[seal]\nmode = "release"\n\n[settings]\nTEMPLATE_CHECK_GREETING = "made up for the check"\n' >"$release"
development="$work/development.toml"
printf '[seal]\nmode = "development"\n' >"$development"

refused_build "$filled" "" "set $seal_variable to the absolute path of the seal file this build embeds"
refused_build "$filled" "relative/release.toml" \
    "$seal_variable must be an absolute path, not relative/release.toml"
refused_build "$filled" "$work/missing.toml" "cannot read the seal file $work/missing.toml"
refused_build "$filled" "$with_secret" \
    "TEMPLATE_CHECK_OIDC_CLIENT_SECRET is a secret, which a seal may not hold"
if grep -qF "$secret" "$work/build.log"; then
    echo "check_template: the build log shows the sealed secret" >&2
    exit 1
fi
refused_build "$filled" "$without_greeting" "a release seal must hold TEMPLATE_CHECK_GREETING"
refused_build "$filled" "$greeting_otherwise" \
    "the release seal greets otherwise than the check makes up"
must_build "$filled" "$release"
"$binary" --version
first="$(sealed_digest release)"
serve_says TEMPLATE_CHECK_OIDC_ISSUER
serve_says "TEMPLATE_CHECK_GREETING is set, but this build seals it; unset it" \
    TEMPLATE_CHECK_GREETING=other
serve_says "TEMPLATE_CHECK_SURPRISE is set, but the application reads no such variable; unset it" \
    TEMPLATE_CHECK_SURPRISE=1
serve_says TEMPLATE_CHECK_OIDC_ISSUER TEMPLATE_CHECK_SCRATCH_ANYTHING=1
if ! "$binary" help | grep -F TEMPLATE_CHECK_GREETING | grep -qF "Sealed into this build"; then
    echo "check_template: the help does not mark TEMPLATE_CHECK_GREETING as sealed:" >&2
    "$binary" help >&2
    exit 1
fi
echo "check_template: a sealed copy on PostgreSQL with OpenID Connect and every option on builds, holds together, and refuses what it should"

# Rebuilding without cleaning: with nothing changed the seal stays; a rewritten seal
# file, or another one, is noticed.
must_build "$filled" "$release"
if [ "$(sealed_digest release)" != "$first" ]; then
    echo "check_template: rebuilding with nothing changed changed the seal" >&2
    exit 1
fi
printf 'TEMPLATE_CHECK_LOG = "warn"\n' >>"$release"
must_build "$filled" "$release"
second="$(sealed_digest release)"
if [ "$second" = "$first" ]; then
    echo "check_template: rebuilding after the seal file changed kept the old seal" >&2
    exit 1
fi
must_build "$filled" "$development"
third="$(sealed_digest development)"
if [ "$third" = "$first" ] || [ "$third" = "$second" ]; then
    echo "check_template: rebuilding with another seal file kept the old seal" >&2
    exit 1
fi
echo "check_template: rebuilding notices a rewritten seal file and another seal file"

# 4. Local accounts, with every hardening option and both configuration options left
#    off, as the template says: `None`, on the embedded adapter, with no settings.
off="$work/off"
copy_template "$off"
use_adapter "$off" embedded
fill_configuration_off "$off"
fill_always_on "$off"
fill "$off" src/main.rs STORAGE 'Storage::Embedded(trio::EmbeddedPolicy { write_wait_timeout: Duration::from_secs(7) })'
fill "$off" src/main.rs SIGN_IN 'SignIn::LocalAccounts(trio::LocalAccountPolicy { min_password_chars: 11, max_password_chars: 222, hash_memory_kib: 4_321, hash_iterations: 2, hash_parallelism: 1, max_concurrent_hashes: 5 })'
fill "$off" src/main.rs forwarded_for 'ForwardedFor::Refused'
fill "$off" src/main.rs BUILD_REPORT 'BuildReportAccess::Off'
fill "$off" src/main.rs OWN_POLICY '""'

turn_off "$off" src/main.rs AUDIT AuditPolicy
turn_off "$off" src/main.rs REQUEST_LIMITS LimitPolicy
turn_off "$off" src/main.rs SWITCHES SwitchPolicy
turn_off "$off" src/main.rs LOCKDOWN LockdownPolicy
turn_off "$off" src/main.rs READINESS ReadinessPolicy
turn_off "$off" src/main.rs DEVELOPMENT_TOOLS DevToolsPolicy
no_blanks_left "$off"
refused_build "$off" "$development" \
    "$seal_variable is set, but the profile does not seal its configuration; unset it"
must_build "$off"
version="$("$binary" --version)"
echo "$version"
if [[ "$version" == *sealed* ]]; then
    echo "check_template: a build without a seal says it is sealed: $version" >&2
    exit 1
fi
serve_says TEMPLATE_CHECK_PUBLIC_URL
serve_says TEMPLATE_CHECK_PUBLIC_URL TEMPLATE_CHECK_SURPRISE=1
echo "check_template: an embedded copy with local accounts and every option off builds and its profile holds together"
