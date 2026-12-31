#!/bin/bash
# MISRA checks for the wolfTPM client library. See docs/misra-compliance.md.
#   run.sh 2012 [PROFILE]   cppcheck and CodeQL. With no profile it checks them
#                           all and judges the reports against deviations.json
#   run.sh 2023             strict GCC warnings and clang-tidy, none allowed
# WOLFSSL_PREFIX is the wolfSSL install prefix. CODEQL_DIR holds codeql/ (the
# CLI bundle) and misra/ (the coding-standards pack). Reports go to misra-out/.
set -eo pipefail

cd "$(dirname "$0")/../.."
SELF=scripts/misra/run.sh
OUT=misra-out
WOLFSSL_PREFIX=${WOLFSSL_PREFIX:-/usr/local}
PROFILES=${2:-full options st33i2c minimal nocrypt devtpm swtpm pikeos optee
    winapi}
# Keeps the heap out of the claimed build. With NO_WOLFSSL_MEMORY the tools see
# each XMALLOC as a call to malloc.
NO_HEAP="-DWOLFTPM2_NO_HEAP -DNO_WOLFSSL_MEMORY"
COMMON="src/tpm2.c src/tpm2_util.c src/tpm2_packet.c src/tpm2_tis.c
    src/tpm2_wrap.c src/tpm2_asn.c src/tpm2_crypto.c src/tpm2_param_enc.c
    src/tpm12.c src/tpm2_cryptocb.c src/tpm2_linux.c src/tpm2_pikeos.c
    hal/tpm_io.c"

STD="-std=c99 -D_DEFAULT_SOURCE"
# Left out, as deviations.json covers them: -Wcast-qual (11.8) and -Wpedantic
# (1.2)
GCC_WARN="-Os -Wall -Wextra -Wconversion -Wsign-conversion -Wshadow
    -Wstrict-prototypes -Wmissing-prototypes -Wold-style-definition
    -Wdeclaration-after-statement -Wundef -Wfloat-equal
    -Wpointer-arith -Wredundant-decls -Wnested-externs -Wformat=2
    -Wformat-security -Wlogical-op -Wjump-misses-init -Wdouble-promotion
    -Wnull-dereference"
# misc-redundant-expression is left out as deviations.json covers rule 14.3.
# hal/tpm_io.c includes its port by design. The rest are style.
TIDY_CHECKS="-*,bugprone-*,cert-*,clang-analyzer-*,misc-*,\
-misc-include-cleaner,-bugprone-branch-clone,\
-bugprone-easily-swappable-parameters,\
-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling,\
-clang-analyzer-optin.performance.Padding,\
-misc-redundant-expression,-bugprone-suspicious-include"

# Sets CONF (configure flags), DEFS (extra CFLAGS) and SRC for a profile
profile() {
    CRYPT="--with-wolfcrypt=$WOLFSSL_PREFIX"
    DEFS=$NO_HEAP
    SRC=$COMMON
    SDK=
    case $1 in
        full)    CONF="$CRYPT --disable-swtpm --enable-autodetect --enable-pqc
                     --enable-spdm --enable-tcg --enable-psk --enable-nuvoton
                     --enable-nations --enable-infineon"
                 SRC="$COMMON src/tpm2_spdm.c" ;;
        options) CONF="$CRYPT --disable-swtpm --enable-v185 --enable-spdm
                     --enable-psk --enable-infineon=slb9678 --enable-tislock"
                 DEFS="$NO_HEAP -DWOLFTPM_IFX_FW_UPGRADE_TPM12 \
                     -DWOLFTPM_MFG_IDENTITY -DWOLFTPM_TIS_RESET_STALE_LOCALITY \
                     -DWOLFSSL_CERT_SIGN_CB"
                 SRC="$COMMON src/tpm2_spdm.c" ;;
        st33i2c) CONF="$CRYPT --disable-swtpm --enable-st33 --enable-i2c
                     --enable-advio"
                 DEFS="$NO_HEAP -DWOLFTPM_MFG_IDENTITY" ;;
        minimal) CONF="--disable-wolfcrypt --disable-wrapper
                     --enable-usertransport" ;;
        nocrypt) CONF="--disable-swtpm --disable-wolfcrypt --disable-firmware" ;;
        devtpm)  CONF="$CRYPT --disable-swtpm --enable-devtpm" ;;
        swtpm)   CONF="$CRYPT --enable-swtpm --enable-spdm --enable-tcg"
                 SRC="$COMMON src/tpm2_swtpm.c src/tpm2_spdm.c" ;;
        pikeos)  CONF="--enable-pikeos --disable-wolfcrypt --disable-firmware"
                 DEFS="$NO_HEAP -I$PWD/tests/pikeos_stub" ;;
        # Defined here, as configure would look for the SDK's own library. The
        # stubs have no code to link, so these two build a static library.
        optee)   CONF="$CRYPT --disable-swtpm --disable-shared"
                 DEFS="$NO_HEAP -DWOLFTPM_OPTEE -I$PWD/tests/optee_stub"
                 SDK=src/tpm2_optee ;;
        winapi)  CONF="$CRYPT --disable-swtpm --disable-shared"
                 DEFS="$NO_HEAP -DWOLFTPM_WINAPI -I$PWD/tests/winapi_stub"
                 SDK=src/tpm2_winapi ;;
        *)       echo "unknown profile $1" >&2; exit 2 ;;
    esac
    [ -z "$SDK" ] || SRC="$COMMON $SDK.c"
    CONF="$CONF --disable-fwtpm --disable-examples"
    B=$OUT/build-$1
    INC="-DHAVE_CONFIG_H -DBUILDING_WOLFTPM $DEFS -I$B -I$B/src -I.
        -Ilib/wolfSPDM -Ilib/wolfSPDM/src"
}

each_profile() {
    # shellcheck disable=SC2086
    printf '%s\n' $PROFILES | xargs -P "$(nproc)" -I{} "$SELF" "$1" {}
}

prepare() {
    if [ -f src/config.h ]; then
        echo "run 'make distclean' first: the profiles build out of tree" >&2
        exit 2
    fi
    rm -rf "$OUT"
    mkdir -p "$OUT"
    [ -x configure ] || ./autogen.sh > "$OUT/autogen.log" 2>&1
    each_profile _configure
}

# shellcheck disable=SC2086
case ${1:-} in
2012)
    prepare
    each_profile _cppcheck
    # One database per profile: a merged one distorts the cross-file rules
    for p in $PROFILES; do
        "$SELF" _codeql "$p"
    done
    if [ -z "${2:-}" ]; then
        python3 scripts/misra/classify.py "$OUT"/*.txt "$OUT"/*.sarif
    fi
    ;;
2023)
    prepare
    each_profile _gcc
    each_profile _tidy
    if grep -a -h -E '(warning|error):' "$OUT"/gcc-*.txt "$OUT"/tidy-*.txt |
            sort -u | grep .; then
        exit 1
    fi
    echo "no warnings"
    ;;
_configure)
    profile "$2"
    mkdir -p "$B"
    cd "$B"
    ../../configure -q $CONF CFLAGS="$DEFS" > configure.log 2>&1 || {
        tail -5 configure.log; exit 1; }
    ;;
_codeql)
    profile "$2"
    CQ=$CODEQL_DIR/codeql/codeql
    # CodeQL only sees files that the build compiles
    make -s -C "$B" clean > /dev/null 2>&1
    "$CQ" database create -q --language=cpp --source-root=. \
        --command="make -s -j$(nproc) -C $B src/libwolftpm.la ${SDK:+$SDK.lo}" \
        "$B/db" > "$B/codeql.log"
    "$CQ" database analyze -q --threads=0 --format=sarifv2.1.0 \
        --output="$OUT/codeql-$2.sarif" "$B/db" \
        "$CODEQL_DIR/misra/codeql-suites/misra-c-2012-third-edition-with-amendment-2.qls"
    rm -rf "$B/db"
    ;;
_cppcheck)
    profile "$2"
    # cppcheck drops a finding whose text matches another on the same line. With
    # a rule text file each text holds its rule number, so none is dropped.
    printf 'Appendix A Summary of guidelines\nRule 1.1 Required\nSee ID\n' \
        > "$OUT/rules-$2.cfg"
    # No -j here: it drops the whole-program rules (2.x, 5.x and 8.x)
    cppcheck --library=posix \
        --addon="{\"script\":\"misra.py\",\"args\":[\"--rule-texts=$OUT/rules-$2.cfg\"]}" \
        --enable=style --std=c99 --platform=unix64 --quiet \
        --suppress=missingIncludeSystem \
        --suppress="*:$WOLFSSL_PREFIX/include/*" --suppress="*:lib/*" \
        --suppress="*:tests/*" --suppress="*:$OUT/*" \
        --template='{file}:{line}:{column}: {severity}: {message} [{id}]' \
        -D__linux__ $INC -I"$WOLFSSL_PREFIX/include" $SRC \
        > "$OUT/cppcheck-$2.txt" 2>&1
    ;;
_gcc)
    profile "$2"
    for f in $SRC; do
        gcc $STD $GCC_WARN $INC -isystem "$WOLFSSL_PREFIX/include" \
            -c -o /dev/null "$f" || echo "error: $f does not compile"
    done > "$OUT/gcc-$2.txt" 2>&1
    ;;
_tidy)
    profile "$2"
    clang-tidy --quiet -checks="$TIDY_CHECKS" $SRC -- $STD $INC \
        -isystem "$WOLFSSL_PREFIX/include" > "$OUT/tidy-$2.txt" 2>&1 ||
        echo "error: clang-tidy failed" >> "$OUT/tidy-$2.txt"
    ;;
*)
    sed -n '2,7s/^# \{0,1\}//p' "$0"
    exit 2
    ;;
esac
