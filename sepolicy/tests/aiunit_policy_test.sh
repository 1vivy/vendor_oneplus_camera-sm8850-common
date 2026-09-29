#!/usr/bin/env bash

set -euo pipefail

ROOT=${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
MODE=${1:---validate}

public_policy="$ROOT/public/aiunit_app.te"
private_policy="$ROOT/private/aiunit_app.te"
vendor_policy="$ROOT/vendor/aiunit_app.te"
seapp_contexts="$ROOT/private/seapp_contexts"
platform_policy="$ROOT/vendor/platform_app.te"
cryptoeng_policy="$ROOT/vendor/hal_cryptoeng_oplus.te"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

require_literal() {
    local needle=$1 file=$2
    grep -Fqx -- "$needle" "$file" || fail "missing exact policy line in ${file#$ROOT/}: $needle"
}

reject_regex() {
    local expression=$1 file=$2 message=$3
    if grep -Eq -- "$expression" "$file"; then
        fail "$message"
    fi
}

reject_files_regex() {
    local expression=$1 message=$2
    shift 2
    if grep -Eq -- "$expression" "$@"; then
        fail "$message"
    fi
}

characterize() {
    test ! -e "$public_policy" || fail "dedicated public AIUnit policy already exists"
    test ! -e "$private_policy" || fail "dedicated private AIUnit policy already exists"
    test ! -e "$vendor_policy" || fail "dedicated vendor AIUnit policy already exists"
    reject_regex '(^|[[:space:]])name=com\.oplus\.aiunit([[:space:]]|$)' "$seapp_contexts" \
        'dedicated AIUnit seapp mapping already exists'

    require_literal 'allow platform_app adsprpcd_file:file { getattr open read map };' "$platform_policy"
    require_literal 'allow platform_app vendor_qdsp_device:chr_file { ioctl read };' "$platform_policy"
    require_literal 'allow platform_app vendor_file:dir watch;' "$platform_policy"
    require_literal 'allow platform_app same_process_hal_file:file { execute read open getattr map };' "$platform_policy"
    require_literal 'allow platform_app app_data_file:file execute;' "$platform_policy"
    require_literal 'allow platform_app vendor_hal_unsignedhexlp_service:service_manager find;' "$platform_policy"
    require_literal 'allow platform_app vendor_hal_cryptoeng_oplus_service:service_manager find;' "$platform_policy"
    require_literal 'allow platform_app vendor_hal_cryptoeng_oplus:binder { call transfer };' "$platform_policy"
    require_literal 'allow vendor_hal_cryptoeng_oplus platform_app:dir search;' "$cryptoeng_policy"
    require_literal 'allow vendor_hal_cryptoeng_oplus platform_app:file { getattr open read };' "$cryptoeng_policy"

    printf 'PASS: current broad AIUnit behavior and shared Gallery/FastRPC rules characterized\n'
}

validate_compat() {
    local compat_file
    for compat_file in "$ROOT"/private/compat/*/*.ignore.cil; do
        grep -Eq '^[[:space:]]+aiunit_app$' "$compat_file" || \
            fail "missing aiunit_app compatibility entry in ${compat_file#$ROOT/}"
        grep -Eq '^[[:space:]]+aiunit_app_data_file(\)\))?$' "$compat_file" || \
            fail "missing aiunit_app_data_file compatibility entry in ${compat_file#$ROOT/}"
    done
}

validate() {
    test -f "$public_policy" || fail 'missing public AIUnit policy'
    test -f "$private_policy" || fail 'missing private AIUnit policy'
    test -f "$vendor_policy" || fail 'missing vendor AIUnit policy'

    local mapping='user=_app seinfo=platform name=com.oplus.aiunit domain=aiunit_app type=aiunit_app_data_file levelFrom=all'
    test "$(grep -Fxc -- "$mapping" "$seapp_contexts")" -eq 1 || \
        fail 'AIUnit requires exactly one package-specific platform-seinfo mapping with levelFrom=all'
    test "$(grep -Ec 'domain=aiunit_app|type=aiunit_app_data_file' "$seapp_contexts")" -eq 1 || \
        fail 'AIUnit domain/data type must not map any unrelated package'

    require_literal 'type aiunit_app, domain;' "$public_policy"
    require_literal 'typeattribute aiunit_app appdomain;' "$public_policy"
    require_literal 'type aiunit_app_data_file, file_type, data_file_type, app_data_file_type;' "$public_policy"
    reject_regex 'mlstrustedsubject|mlstrustedobject|unconfined' "$public_policy" \
        'AIUnit public types must not receive blanket trust attributes'

    require_literal 'allow aiunit_app aiunit_app_data_file:dir create_dir_perms;' "$private_policy"
    require_literal 'allow aiunit_app aiunit_app_data_file:file create_file_perms;' "$private_policy"
    require_literal 'allow aiunit_app aiunit_app_data_file:{ lnk_file sock_file fifo_file } create_file_perms;' "$private_policy"
    require_literal 'binder_use(aiunit_app)' "$private_policy"

    require_literal 'app_domain(aiunit_app)' "$vendor_policy"
    require_literal 'net_domain(aiunit_app)' "$vendor_policy"
    require_literal 'allow aiunit_app aiunit_app_data_file:file { execute execmod };' "$vendor_policy"
    require_literal 'allow aiunit_app self:process execmem;' "$vendor_policy"
    require_literal 'allow aiunit_app adsprpcd_file:file { getattr open read map };' "$vendor_policy"
    require_literal 'allow aiunit_app vendor_qdsp_device:chr_file { ioctl read };' "$vendor_policy"
    require_literal 'allow aiunit_app vendor_hal_unsignedhexlp_service:service_manager find;' "$vendor_policy"
    require_literal 'allow aiunit_app vendor_hal_cryptoeng_oplus_service:service_manager find;' "$vendor_policy"
    require_literal 'allow aiunit_app vendor_hal_cryptoeng_oplus:binder { call transfer };' "$vendor_policy"
    require_literal 'allow aiunit_app default_android_service:service_manager find;' "$vendor_policy"
    require_literal 'allow aiunit_app cgroup_v2:dir search;' "$vendor_policy"
    require_literal 'allow aiunit_app selinuxfs:file { open read };' "$vendor_policy"
    require_literal 'allow aiunit_app same_process_hal_file:file { execute read open getattr map };' "$vendor_policy"
    require_literal 'get_prop(aiunit_app, aac_drc_prop)' "$vendor_policy"
    require_literal 'get_prop(aiunit_app, ab_update_gki_prop)' "$vendor_policy"
    require_literal 'get_prop(aiunit_app, adaptive_haptics_prop)' "$vendor_policy"
    require_literal 'dontaudit aiunit_app vendor_default_prop:file { getattr map open read };' "$vendor_policy"

    reject_regex 'allow[[:space:]]+platform_app[[:space:]]+(app_data_file|aiunit_app_data_file):file.*(execute|execmod)' \
        "$platform_policy" 'platform_app must not execute AIUnit or generic app-data files'
    reject_regex 'allow[[:space:]]+platform_app[[:space:]]+(self:process[[:space:]]+execmem|.*vendor_hal_unsignedhexlp_service|.*vendor_hal_cryptoeng_oplus)' \
        "$platform_policy" 'AIUnit-only W^X/HAL grants must not remain on platform_app'
    reject_files_regex 'allow[[:space:]]+[^[:space:]]+[[:space:]]+app_data_file:file.*(execute|execmod)' \
        'generic app_data_file must not become executable' "$ROOT"/vendor/*.te

    require_literal 'allow platform_app adsprpcd_file:file { getattr open read map };' "$platform_policy"
    require_literal 'allow platform_app vendor_qdsp_device:chr_file { ioctl read };' "$platform_policy"
    require_literal 'dontaudit platform_app vendor_qdsp_device:chr_file open;' "$platform_policy"
    require_literal 'allow platform_app vendor_file:dir watch;' "$platform_policy"
    require_literal 'allow platform_app same_process_hal_file:file { execute read open getattr map };' "$platform_policy"
    reject_files_regex 'opluscamera_app_data_file.*(platform_app|aiunit_app)|allow[[:space:]]+(platform_app|aiunit_app)[[:space:]]+opluscamera_app_data_file' \
        'AIUnit isolation must not turn the camera-provider F6(c) AVC into a Gallery/platform grant' "$ROOT"/vendor/*.te

    require_literal 'allow vendor_hal_cryptoeng_oplus aiunit_app:dir search;' "$cryptoeng_policy"
    require_literal 'allow vendor_hal_cryptoeng_oplus aiunit_app:file { getattr open read };' "$cryptoeng_policy"
    reject_regex 'allow[[:space:]]+vendor_hal_cryptoeng_oplus[[:space:]]+platform_app:' "$cryptoeng_policy" \
        'cryptoeng caller-proc access must be scoped to AIUnit rather than every platform app'
    require_literal 'allow priv_app vendor_hal_cryptoeng_oplus_service:service_manager find;' "$cryptoeng_policy"
    validate_compat

    printf 'PASS: AIUnit policy is package-specific, executable only in its own data type, and preserves shared Gallery/cryptoeng requirements\n'
}

negative_fixtures() {
    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT

    run_negative() {
        local name=$1 mutation=$2
        rm -rf "$tmp/policy"
        cp -R "$ROOT" "$tmp/policy"
        bash -c "$mutation" _ "$tmp/policy"
        if ROOT="$tmp/policy" "$tmp/policy/tests/aiunit_policy_test.sh" --validate >/dev/null 2>&1; then
            fail "negative fixture unexpectedly passed: $name"
        fi
        printf 'PASS negative: %s\n' "$name"
    }

    run_negative unrelated-package \
        'sed -i.bak "s/name=com.oplus.aiunit/name=com.example.unrelated/" "$1/private/seapp_contexts"; rm -f "$1/private/seapp_contexts.bak"'
    run_negative broad-platform-execmem \
        'printf "\\nallow platform_app self:process execmem;\\n" >> "$1/vendor/platform_app.te"'
    run_negative missing-cryptoeng-caller \
        'sed -i.bak "/vendor_hal_cryptoeng_oplus aiunit_app:file/d" "$1/vendor/hal_cryptoeng_oplus.te"; rm -f "$1/vendor/hal_cryptoeng_oplus.te.bak"'
    run_negative missing-compatibility \
        'sed -i.bak "/^[[:space:]]*aiunit_app$/d" "$1/private/compat/35.0/35.0.ignore.cil"; rm -f "$1/private/compat/35.0/35.0.ignore.cil.bak"'
    run_negative provider-avc-misattribution \
        'printf "\\nallow platform_app opluscamera_app_data_file:file read;\\n" >> "$1/vendor/platform_app.te"'

    rm -rf "$tmp"
    trap - EXIT
}

case "$MODE" in
    --characterize) characterize ;;
    --validate) validate ;;
    --negative-fixtures) negative_fixtures ;;
    *) fail "unknown mode: $MODE" ;;
esac
