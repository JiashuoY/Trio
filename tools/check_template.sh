#!/usr/bin/env bash
# Checks the template profile in profiles/template:
#
# 1. Its lockfile pins the same dependency versions as the workspace's.
# 2. As shipped, it does not build, and the build names every blank still to choose.
# 3. A copy with every blank filled, OpenID Connect sign-in, every hardening option
#    turned on, and PostgreSQL storage, builds and its profile holds together.
# 4. A copy with local accounts, every hardening option off, as the template says to
#    leave them off, and the embedded storage, builds and its profile holds together
#    too.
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

# Copies the template to $1, pointing its path dependencies at this checkout.
copy_template() {
    mkdir -p "$1"
    cp -R "$template/." "$1"
    sed -i.orig "s|path = \"\.\./\.\./crates/|path = \"$root/crates/|" "$1/Cargo.toml"
    rm -f "$1/Cargo.toml.orig"
}

# 1. The template's lockfile is the workspace's, trimmed to what the template uses, so
#    a copy built as the README says gets the versions Trio is tested with.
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

# 2. The template as shipped stops the build at every blank.
blank="$work/blank"
copy_template "$blank"
expected="$(grep -o 'compile_error!("[^"]*")' "$template/src/main.rs" | sed 's/^compile_error!("//; s/")$//')"
count="$(printf '%s\n' "$expected" | wc -l | tr -d ' ')"
if cargo build --quiet --locked --manifest-path "$blank/Cargo.toml" >"$work/blank.log" 2>&1; then
    echo "check_template: the template built, but every value must be left blank" >&2
    exit 1
fi
missing=0
while IFS= read -r message; do
    if ! grep -qF "error: $message" "$work/blank.log"; then
        echo "check_template: the build did not say: $message" >&2
        missing=1
    fi
done <<<"$expected"
if [ "$missing" -ne 0 ]; then
    cat "$work/blank.log" >&2
    exit 1
fi
echo "check_template: the template stops the build at all $count blanks"

# Fills the first blank left for $2 in the copy at $1 with $3. A key several policies share,
# such as refresh_interval, is filled in the order the template lists it.
fill() {
    local file="$1/src/main.rs" key="$2" value="$3"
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
        echo "check_template: no blank left for $key" >&2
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

# Replaces a hardening option, from its constant to the closing `});`, with `None` of
# type $3, as the template says to leave it off.
turn_off() {
    local file="$1/src/main.rs" constant="$2" type="$3"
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
        echo "check_template: no option $constant to turn off" >&2
        exit 1
    fi
    mv "$file.new" "$file"
}

# The blanks every profile fills, with made-up values for this check only.
fill_always_on() {
    fill "$1" NAME '"Template check"'
    fill "$1" ENV_PREFIX '"TEMPLATE_CHECK"'
    fill "$1" session_lifetime 'Duration::from_secs(6_543)'
    fill "$1" idle_timeout 'Duration::from_secs(321)'
    fill "$1" max_return_to_chars '1_111'
    fill "$1" max_request_body_bytes '65_432'
    fill "$1" listen 'Listen::Loopback'
}

# Builds the copy at $1 and checks that its profile holds together: `serve` checks the
# profile first, so with an empty environment it gets as far as asking for the first
# sign-in variable, $2.
build_and_start() {
    if grep -q 'compile_error!(' "$1/src/main.rs"; then
        echo "check_template: blanks left after filling:" >&2
        grep -n 'compile_error!(' "$1/src/main.rs" >&2
        exit 1
    fi
    cargo build --quiet --locked --manifest-path "$1/Cargo.toml"
    local binary="$CARGO_TARGET_DIR/debug/trio-profile-template"
    "$binary" --version
    if env -i "$binary" serve >"$work/serve.log" 2>&1; then
        echo "check_template: serve started with an empty environment" >&2
        exit 1
    fi
    if ! grep -qF "$2" "$work/serve.log"; then
        echo "check_template: the filled profile was refused:" >&2
        cat "$work/serve.log" >&2
        exit 1
    fi
}

# 3. Every blank filled, with OpenID Connect and every hardening option on, on
#    PostgreSQL.
filled="$work/filled"
copy_template "$filled"
use_adapter "$filled" postgres
fill_always_on "$filled"
fill "$filled" STORAGE 'Storage::Postgres(trio::PoolPolicy { acquire_timeout: Duration::from_secs(17), connection_idle_timeout: Some(Duration::from_secs(444)), connection_max_lifetime: None, refused_roles: trio::RefusedRoles { superuser: true, bypass_row_level_security: false } })'
fill "$filled" SIGN_IN 'SignIn::OpenIdConnect(trio::OidcPolicy { sign_in_attempt_lifetime: Duration::from_secs(99), provider_key_lifetime: Duration::from_secs(876), provider_key_min_refresh: Duration::from_secs(13), provider_request_timeout: Duration::from_secs(9), token_clock_leeway: Duration::from_secs(3), service_account_use_precision: Duration::from_secs(37) })'
fill "$filled" forwarded_for 'ForwardedFor::TrustedProxies'
fill "$filled" events_per_read '41'
fill "$filled" max_target_chars '333'
fill "$filled" max_detail_bytes '3_333'
fill "$filled" max_refusal_body_bytes '2_222'

fill "$filled" initial_requests_per_minute '432'
fill "$filled" initial_request_timeout_seconds '19'
fill "$filled" initial_refusal_wait_seconds '0'
fill "$filled" max_requests_per_minute '5_432'
fill "$filled" max_request_timeout_seconds '654'
fill "$filled" max_refusal_wait_seconds '765'
fill "$filled" burst_seconds '11'
fill "$filled" bucket_idle 'Duration::from_secs(222)'
fill "$filled" bucket_prune_above '1_234'
fill "$filled" max_clients '23_456'
fill "$filled" recent_authentication 'Duration::from_secs(345)'
fill "$filled" max_recent_credentials '678'
fill "$filled" ipv6_client_prefix_bits '57'
fill "$filled" max_refused_reported '31'
fill "$filled" refresh_interval 'Duration::from_secs(14)'
fill "$filled" max_reason_chars '88'
# The switches' refresh interval, after the limits' above.
fill "$filled" refresh_interval 'Duration::from_secs(16)'
# Lockdown's, after the switches'.
fill "$filled" max_reason_chars '77'
fill "$filled" refresh_interval 'Duration::from_secs(18)'
build_and_start "$filled" TEMPLATE_CHECK_OIDC_ISSUER
echo "check_template: a copy on PostgreSQL with OpenID Connect and every hardening option on builds and its profile holds together"

# 4. Local accounts, with every hardening option left off, as the template says:
#    `None`, on the embedded adapter.
off="$work/off"
copy_template "$off"
use_adapter "$off" embedded
fill_always_on "$off"
fill "$off" STORAGE 'Storage::Embedded(trio::EmbeddedPolicy { write_wait_timeout: Duration::from_secs(7) })'
fill "$off" SIGN_IN 'SignIn::LocalAccounts(trio::LocalAccountPolicy { min_password_chars: 11, max_password_chars: 222, hash_memory_kib: 4_321, hash_iterations: 2, hash_parallelism: 1, max_concurrent_hashes: 5 })'
fill "$off" forwarded_for 'ForwardedFor::Refused'

turn_off "$off" AUDIT AuditPolicy
turn_off "$off" REQUEST_LIMITS LimitPolicy
turn_off "$off" SWITCHES SwitchPolicy
turn_off "$off" LOCKDOWN LockdownPolicy
build_and_start "$off" TEMPLATE_CHECK_PUBLIC_URL
echo "check_template: an embedded copy with local accounts and every hardening option off builds and its profile holds together"
