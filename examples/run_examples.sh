#!/bin/bash

RESULT=0
ENABLE_DESTRUCTIVE_TESTS=0
TPMPWD=$(pwd)

if [ -z "$WOLFSSL_PATH" ]; then
    WOLFSSL_PATH=../wolfssl
fi
if [ -z "$WOLFCRYPT_ENABLE" ]; then
    WOLFCRYPT_ENABLE=1
fi
if [ -z "$NO_FILESYSTEM" ]; then
    NO_FILESYSTEM=0
fi

run_keyload() {
    if [ $NO_FILESYSTEM -eq 0 ]; then
        ./examples/keygen/keyload "$@"
    fi
}

if [ -z "$NO_PUBASPRIV" ]; then
    NO_PUBASPRIV=0
fi
if [ -z "$WOLFCRYPT_DEFAULT" ]; then
    WOLFCRYPT_DEFAULT=0
fi
if [ -z "$WOLFCRYPT_ECC" ]; then
    WOLFCRYPT_ECC=1
fi
if [ -z "$WOLFCRYPT_RSA" ]; then
    WOLFCRYPT_RSA=1
fi
# FIPS wolfCrypt ignores the devId of a key, so the examples that sign through
# the wolfTPM crypto callback cannot run against it.
if [ -z "$WOLFCRYPT_FIPS" ]; then
    WOLFCRYPT_FIPS=0
    for bin in ./examples/wrap/.libs/wrap_test ./examples/wrap/wrap_test; do
        if nm "$bin" 2>/dev/null | grep -q ' [A-Za-z] [A-Za-z0-9_]*_fips$'; then
            WOLFCRYPT_FIPS=1
        fi
    done
fi
# Detect WOLFTPM_V185/WOLFTPM_PQC (post-quantum keys). Probe several known generated /
# installed header locations: autoconf may write src/config.h or config.h
# depending on AC_CONFIG_HEADERS, and tracked headers under wolftpm/ may
# also gate the macro. ENABLE_V185 may be set by the caller to override.
if [ -z "$ENABLE_V185" ]; then
    ENABLE_V185=0
    for cfg in src/config.h config.h ../src/config.h ../config.h \
               wolftpm/options.h wolftpm/version.h; do
        if [ -f "$cfg" ] && grep -qE \
                '^[[:space:]]*#[[:space:]]*define[[:space:]]+WOLFTPM_(V185|PQC)([[:space:]]|$)' \
                "$cfg"; then
            ENABLE_V185=1
            break
        fi
    done
    # Last-resort fallback: if any built example links a v1.85-only symbol
    # we can ask `nm` directly. nm's quiet on missing files; safe to try.
    if [ "$ENABLE_V185" = "0" ] && [ -x ./examples/keygen/keygen ]; then
        if nm ./examples/keygen/keygen 2>/dev/null | \
                grep -q "FwGenerateMlkemKey\|wolfTPM2_GetKeyTemplate_MLKEM"; then
            ENABLE_V185=1
        fi
    fi
fi
# An ML-KEM salted session needs the client to encapsulate, which a build
# with WOLFTPM_NO_MLKEM_ENCAP (--enable-mlkem=dec) leaves out.
# ENABLE_MLKEM_ENCAP may be set by the caller to override.
if [ -z "$ENABLE_MLKEM_ENCAP" ]; then
    ENABLE_MLKEM_ENCAP=$ENABLE_V185
    for cfg in src/config.h config.h ../src/config.h ../config.h \
               wolftpm/options.h wolftpm/version.h; do
        if [ -f "$cfg" ] && grep -qE \
                '^[[:space:]]*#[[:space:]]*define[[:space:]]+WOLFTPM_NO_MLKEM_ENCAP([[:space:]]|$)' \
                "$cfg"; then
            ENABLE_MLKEM_ENCAP=0
            break
        fi
    done
fi
rm -f run.out
touch run.out

# Wait for a ready file to appear (created by wolfSSL server -R flag)
wait_for_ready() {
    local file="$1" timeout="${2:-500}" elapsed=0
    while [ ! -f "$file" ] && [ $elapsed -lt $timeout ]; do
        sleep 0.01
        elapsed=$((elapsed + 1))
    done
    [ -f "$file" ]
}

# Wait for a TCP port to be listening (for servers without ready-file support)
# Uses ss to check without connecting (nc -z would consume the accept slot)
wait_for_port() {
    local port="$1" timeout="${2:-500}" elapsed=0
    while [ $elapsed -lt $timeout ]; do
        if command -v ss >/dev/null 2>&1; then
            ss -tln 2>/dev/null | grep -q ":${port} " && return 0
        elif command -v netstat >/dev/null 2>&1; then
            netstat -tln 2>/dev/null | grep -q ":${port} " && return 0
        fi
        sleep 0.01
        elapsed=$((elapsed + 1))
    done
    return 1
}

# Clean stale key blobs and certs from prior runs.
# These depend on TPM NV state (SRK seed), so they're invalid after NV wipe.
rm -f keyblob.bin rsa_test_blob.raw ecc_test_blob.raw
rm -f eccblob.bin ecckeyblob.bin ecckeyblobeh.bin
rm -f rsakeyblob.bin rsakeyblobeh.bin
rm -f ./certs/tpm-rsa-cert.pem ./certs/tpm-ecc-cert.pem
rm -f ./certs/tpm-rsa-cert.csr ./certs/tpm-ecc-cert.csr
rm -f ./certs/server-rsa-cert.pem ./certs/server-ecc-cert.pem
rm -f ./certs/client-rsa-cert.pem ./certs/client-ecc-cert.pem

# Create Primary Tests
echo -e "Create Primary Tests"
./examples/keygen/create_primary -rsa -oh >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary owner rsa key failed! $RESULT" && exit 1
./examples/keygen/create_primary -ecc -oh >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary owner ecc key failed! $RESULT" && exit 1

./examples/keygen/create_primary -rsa -eh >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary endorsement rsa key failed! $RESULT" && exit 1
./examples/keygen/create_primary -ecc -eh >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary endorsement ecc key failed! $RESULT" && exit 1

./examples/keygen/create_primary -rsa -ph >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary platform rsa key failed! $RESULT" && exit 1
./examples/keygen/create_primary -ecc -ph >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary platform ecc key failed! $RESULT" && exit 1

./examples/keygen/create_primary -rsa -oh -auth=ThisIsMyStorageKeyAuth -store=0x81000200 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary owner rsa key stored failed! $RESULT" && exit 1
./examples/keygen/create_primary -rsa -eh -store=0x81000203 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "create primary endorsement rsa key stored failed! $RESULT" && exit 1

# Dictionary Attack (DA / noDA) check. Signs with a DA-protected key (rides
# through any TPM_RC_RETRY) and shows a noDA key never trips lockout. The
# destructive lockout path is opt-in via -lockout and not run here. Requires the
# wrapper and ECC (its body is compiled out otherwise).
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_ECC -eq 1 ] && \
        [ -x ./examples/management/da_check ]; then
    echo -e "Dictionary Attack (DA / noDA) check"
    ./examples/management/da_check >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "da_check failed! $RESULT" && exit 1
fi

if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    # Provisioning examples (required --enable-provisioning)
    ./examples/keygen/create_primary -rsa -eh -iak -keep >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary endorsement rsa IAK key failed! $RESULT" && exit 1
    ./examples/keygen/create_primary -rsa -eh -idevid -keep >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary endorsement rsa IDevID key failed! $RESULT" && exit 1

    ./examples/attestation/certify -rsa -certify=0x80000001 -signer=0x80000000 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "certify RSA IDevID with IAK failed! $RESULT" && exit 1

    # Help and a bad handle must not flush the keys loaded above
    ./examples/management/flush -h >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "flush help failed! $RESULT" && exit 1
    # A bad handle is rejected before the tool contacts the TPM. The last value
    # overflows unsigned long on 32 and 64 bit targets.
    for BADHANDLE in notahandle -2147483648 0x180000000 0x10000000000000000; do
        FLUSH_OUT=$(./examples/management/flush $BADHANDLE 2>&1)
        RESULT=$?
        echo "$FLUSH_OUT" >> $TPMPWD/run.out
        [ $RESULT -eq 0 ] && echo -e "flush accepted handle $BADHANDLE!" && exit 1
        case "$FLUSH_OUT" in
            *"Preparing to free"*)
                echo -e "flush contacted the TPM for handle $BADHANDLE!" && exit 1 ;;
            *"Invalid handle"*) ;;
            *) echo -e "flush did not reject handle $BADHANDLE!" && exit 1 ;;
        esac
    done
    ./examples/management/flush 0x80000000 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "flush 0x80000000 failed! $RESULT" && exit 1
    ./examples/management/flush 0x80000001 >> $TPMPWD/run.out 2>&1

    ./examples/keygen/create_primary -ecc -eh -iak -keep >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary endorsement ecc IAK key failed! $RESULT" && exit 1
    ./examples/keygen/create_primary -ecc -eh -idevid -keep >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary endorsement ecc IDevID key failed! $RESULT" && exit 1

    ./examples/attestation/certify -ecc -certify=0x80000001 -signer=0x80000000 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "certify ECC IDevID with IAK failed! $RESULT" && exit 1

    ./examples/management/flush 0x80000000 >> $TPMPWD/run.out 2>&1
    ./examples/management/flush 0x80000001 >> $TPMPWD/run.out 2>&1
fi

if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/keygen/create_primary -rsa -oh -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary owner rsa key param enc failed! $RESULT" && exit 1
    ./examples/keygen/create_primary -ecc -oh -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary owner ecc key param enc failed! $RESULT" && exit 1

    ./examples/keygen/create_primary -rsa -eh -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary endorsement rsa key param enc failed! $RESULT" && exit 1
    ./examples/keygen/create_primary -ecc -eh -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary endorsement ecc key param enc failed! $RESULT" && exit 1

    ./examples/keygen/create_primary -rsa -ph -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary platform rsa key param enc failed! $RESULT" && exit 1
    ./examples/keygen/create_primary -ecc -ph -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create primary platform ecc key param enc failed! $RESULT" && exit 1
fi



# Native API test TPM2_x
echo -e "Native tests for TPM2_x API's"
./examples/native/native_test >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "native_test failed! $RESULT$RESULT" && exit 1


# Wrapper tests
echo -e "Wrapper tests"
./examples/wrap/wrap_test >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "wrap_test failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/wrap/wrap_test -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "wrap_test (XOR param enc) failed! $RESULT" && exit 1
fi
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/wrap/wrap_test -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "wrap_test (AES param enc) failed! $RESULT" && exit 1
fi

# Crypto primitive tests
echo -e "Crypto primitive tests"
./examples/wrap/getrandom >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "getrandom failed! $RESULT" && exit 1
./examples/wrap/getrandom 16 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "getrandom (16) failed! $RESULT" && exit 1
./examples/wrap/hash >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "hash failed! $RESULT" && exit 1
./examples/wrap/hash -sha384 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "hash (SHA-384) failed! $RESULT" && exit 1
./examples/wrap/hash -sha512 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "hash (SHA-512) failed! $RESULT" && exit 1
./examples/wrap/encrypt_decrypt >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "encrypt_decrypt (AES-CFB) failed! $RESULT" && exit 1
./examples/wrap/encrypt_decrypt -aesctr >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "encrypt_decrypt (AES-CTR) not supported, skipping ($RESULT)"
./examples/wrap/encrypt_decrypt -aescbc >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "encrypt_decrypt (AES-CBC) not supported, skipping ($RESULT)"
if [ $WOLFCRYPT_ECC -eq 1 ]; then
    ./examples/keygen/ecdh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "ecdh failed! $RESULT" && exit 1
fi

# HMAC tests
echo -e "HMAC tests"
./examples/wrap/hmac >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "hmac test failed! $RESULT" && exit 1
./examples/wrap/hmac -ecc >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "hmac test (ECC SRK) failed! $RESULT" && exit 1
./examples/wrap/hmac -rsa >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "hmac test (RSA SRK) failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/wrap/hmac -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "hmac test (AES param enc) failed! $RESULT" && exit 1
fi
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/wrap/hmac -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "hmac test (XOR param enc) failed! $RESULT" && exit 1
fi
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/wrap/hmac -rsa -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "hmac test (RSA SRK + AES param enc) failed! $RESULT" && exit 1
fi
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/wrap/hmac -ecc -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "hmac test (ECC SRK + XOR param enc) failed! $RESULT" && exit 1
fi


# Key Generation Tests
echo -e "Key Generation Tests"
./examples/keygen/keygen keyblob.bin -rsa >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "keygen rsa failed! $RESULT" && exit 1
run_keyload keyblob.bin >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "keyload rsa failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/keygen/keygen keyblob.bin -rsa -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keygen rsa param enc xor failed! $RESULT" && exit 1
    run_keyload keyblob.bin -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keyload rsa param enc xor failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
        ./examples/keygen/keygen keyblob.bin -rsa -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keygen rsa param enc aes failed! $RESULT" && exit 1
        run_keyload keyblob.bin -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?

        if [ $WOLFCRYPT_RSA -eq 1 ]; then
            [ $RESULT -ne 0 ] && echo -e "keyload rsa param enc aes failed! $RESULT" && exit 1
            ./examples/keygen/keyimport rsakeyblob.bin -rsa >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "keyload rsa import load failed! $RESULT" && exit 1
            run_keyload rsakeyblob.bin >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "keyload rsa load failed! $RESULT" && exit 1
            rm -f rsakeyblob.bin
        fi
    fi
fi
# keeping keyblob.bin for later tests

./examples/keygen/keygen eccblob.bin -ecc >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "keygen ecc failed! $RESULT" && exit 1
run_keyload eccblob.bin >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "keyload ecc failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
        ./examples/keygen/keygen eccblob.bin -ecc -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keygen ecc param enc failed! $RESULT" && exit 1
        run_keyload eccblob.bin -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keyload ecc param enc failed! $RESULT" && exit 1

        if [ $WOLFCRYPT_ECC -eq 1 ]; then
            ./examples/keygen/keyimport ecckeyblob.bin -ecc >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "keyload ecc import failed! $RESULT" && exit 1

            run_keyload ecckeyblob.bin >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "keyload ecc load failed! $RESULT" && exit 1
            rm -f ecckeyblob.bin
        fi
    fi
fi
rm -f eccblob.bin

if [ $ENABLE_V185 -eq 1 ]; then
    echo -e "PQC Key Generation Tests (v1.85)"
    for PS in 44 65 87; do
        ./examples/keygen/keygen pqcblob.bin -mldsa=$PS >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keygen mldsa=$PS failed! $RESULT" && exit 1
        run_keyload pqcblob.bin >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keyload mldsa=$PS failed! $RESULT" && exit 1

        ./examples/keygen/keygen pqcblob.bin -hash_mldsa=$PS >> $TPMPWD/run.out 2>&1
        RESULT=$?
        # 77: the TPM lacks the pre-hash this parameter set needs
        [ $RESULT -eq 77 ] && echo -e "keygen hash_mldsa=$PS skipped" && continue
        [ $RESULT -ne 0 ] && echo -e "keygen hash_mldsa=$PS failed! $RESULT" && exit 1
        run_keyload pqcblob.bin >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keyload hash_mldsa=$PS failed! $RESULT" && exit 1
    done
    for PS in 512 768 1024; do
        ./examples/keygen/keygen pqcblob.bin -mlkem=$PS >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keygen mlkem=$PS failed! $RESULT" && exit 1
        run_keyload pqcblob.bin >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keyload mlkem=$PS failed! $RESULT" && exit 1
    done
    rm -f pqcblob.bin

    echo -e "PQC standalone examples (mldsa_sign, mlkem_encap)"
    for PS in 44 65 87; do
        ./examples/pqc/mldsa_sign -mldsa=$PS >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "mldsa_sign mldsa=$PS failed! $RESULT" && exit 1
    done
    for PS in 512 768 1024; do
        ./examples/pqc/mlkem_encap -mlkem=$PS >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "mlkem_encap mlkem=$PS failed! $RESULT" && exit 1
    done

    echo -e "PQC control tool (pqc_ctrl board commands)"
    # Board-control commands only; the ML-DSA/ML-KEM matrix is already covered
    # by the standalone example loops above, so do not re-run it here.
    ./examples/pqc/pqc_ctrl --caps --algs --selftest --getrandom=16 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pqc_ctrl board commands failed! $RESULT" && exit 1

    echo -e "PQC primary key (create_primary -mldsa)"
    for PS in 44 65 87; do
        ./examples/keygen/create_primary -mldsa=$PS -oh >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "create_primary mldsa=$PS failed! $RESULT" && exit 1
    done

    echo -e "PQC usage-error checks (invalid parameter sets must be rejected)"
    # These return before touching the TPM; a zero exit means an invalid
    # parameter set was silently accepted as the default.
    ./examples/keygen/create_primary -mldsa=0 -oh >> $TPMPWD/run.out 2>&1
    [ $? -eq 0 ] && echo -e "create_primary -mldsa=0 should fail!" && exit 1
    ./examples/keygen/create_primary -mldsa=abc -oh >> $TPMPWD/run.out 2>&1
    [ $? -eq 0 ] && echo -e "create_primary -mldsa=abc should fail!" && exit 1
    # An invalid PQC option must stay fatal even after a valid one (argv is
    # parsed right-to-left), in either argument order.
    ./examples/wrap/wrap_test -aes -mldsa=999 -mlkem=768 >> $TPMPWD/run.out 2>&1
    [ $? -eq 0 ] && echo -e "wrap_test -mldsa=999 -mlkem=768 should fail!" && exit 1
    ./examples/wrap/wrap_test -aes -mlkem=768 -mldsa=999 >> $TPMPWD/run.out 2>&1
    [ $? -eq 0 ] && echo -e "wrap_test -mlkem=768 -mldsa=999 should fail!" && exit 1

    echo -e "PQC parameter encryption (ML-KEM salt / ML-DSA bind)"
    # ML-KEM as the param-enc session salt, ML-DSA as the param-enc session
    # bind; exercise AES-CFB and XOR across child-create, attestation and NV.
    # The ML-DSA primary used as the bind entity has an EmptyAuth, so the
    # -mldsa cases below are the regression for the bound/EmptyAuth sessionKey
    # derivation: pre-fix these failed with a param-enc HMAC mismatch.
    if [ $ENABLE_MLKEM_ENCAP -eq 1 ]; then
        ./examples/wrap/wrap_test -aes -mlkem=768 >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "wrap_test -aes -mlkem failed! $RESULT" && exit 1
    fi
    ./examples/wrap/wrap_test -xor -mldsa=65 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "wrap_test -xor -mldsa failed! $RESULT" && exit 1
    if [ $ENABLE_MLKEM_ENCAP -eq 1 ]; then
        ./examples/pcr/quote 16 quote.blob -ecc -aes -mlkem=768 >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "quote -aes -mlkem failed! $RESULT" && exit 1
    fi
    ./examples/pcr/quote 16 quote.blob -ecc -xor -mldsa=65 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "quote -xor -mldsa failed! $RESULT" && exit 1
    if [ $ENABLE_MLKEM_ENCAP -eq 1 ]; then
        ./examples/nvram/counter -aes -mlkem=768 >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "counter -aes -mlkem failed! $RESULT" && exit 1
    fi
    ./examples/nvram/counter -xor -mldsa=65 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "counter -xor -mldsa failed! $RESULT" && exit 1
    # store/read round-trip (uses the keyblob.bin kept from earlier), both the
    # ML-DSA bind and ML-KEM salt param-enc paths; read destroys the NV index.
    ./examples/nvram/store -aes -mldsa=65 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "store -aes -mldsa failed! $RESULT" && exit 1
    ./examples/nvram/read -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "read -aes (after store -mldsa) failed! $RESULT" && exit 1
    if [ $ENABLE_MLKEM_ENCAP -eq 1 ]; then
        ./examples/nvram/store -xor -mlkem=768 >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "store -xor -mlkem failed! $RESULT" && exit 1
        ./examples/nvram/read -xor >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "read -xor (after store -mlkem) failed! $RESULT" && exit 1
        ./examples/keygen/keygen pqcpe.bin -ecc -aes -paramkey=mlkem=768 >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "keygen -paramkey=mlkem failed! $RESULT" && exit 1
    fi
    ./examples/keygen/keygen pqcpe.bin -ecc -xor -paramkey=mldsa=65 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keygen -paramkey=mldsa failed! $RESULT" && exit 1
    rm -f pqcpe.bin quote.blob

    echo -e "PQC negative verify (mldsa_verify_neg)"
    for PS in 44 65 87; do
        ./examples/pqc/mldsa_verify_neg -mldsa=$PS >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "mldsa_verify_neg mldsa=$PS failed! $RESULT" && exit 1
    done

    echo -e "PQC negative decap (mlkem_decap_neg)"
    for PS in 512 768 1024; do
        ./examples/pqc/mlkem_decap_neg -mlkem=$PS >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "mlkem_decap_neg mlkem=$PS failed! $RESULT" && exit 1
    done
fi


# KeyGen AES Tests
run_keygen_aes_test() { # Usage: run_keygen_aes_test [aescfb128]
    echo -e "KeyGen test: $1"
    ./examples/keygen/keygen symkeyblob.bin -sym=$1 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keygen sym $1 failed! $RESULT" && exit 1
    run_keyload symkeyblob.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    rm -f symkeyblob.bin
    [ $RESULT -ne 0 ] && echo -e "keygen sym $1 load failed! $RESULT" && exit 1
}

run_keygen_aes_test "aescfb128"
run_keygen_aes_test "aescfb256"
run_keygen_aes_test "aesctr128"
run_keygen_aes_test "aesctr256"
run_keygen_aes_test "aescbc128"
run_keygen_aes_test "aescbc256"

# AES 192-bit not supported with SWTPM
#run_keygen_aes_test "aescfb192"
#run_keygen_aes_test "aesctr192"
#run_keygen_aes_test "aescbc192"

./examples/keygen/keygen keyedhashblob.bin -keyedhash >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "keygen keyed hash failed! $RESULT" && exit 1
run_keyload keyedhashblob.bin >> $TPMPWD/run.out 2>&1
RESULT=$?
rm -f keyedhashblob.bin
[ $RESULT -ne 0 ] && echo -e "keygen keyed hash load failed! $RESULT" && exit 1

if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    # KeyGen under Endorsement
    ./examples/keygen/keygen rsakeyblobeh.bin -rsa -eh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keygen endorsement rsa failed! $RESULT" && exit 1
    run_keyload rsakeyblobeh.bin -eh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keyload endorsement rsa failed! $RESULT" && exit 1

    ./examples/keygen/keygen ecckeyblobeh.bin -ecc -eh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keygen endorsement ecc failed! $RESULT" && exit 1
    run_keyload ecckeyblobeh.bin -eh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keyload endorsement ecc failed! $RESULT" && exit 1

    # TODO: Add tests for -auth= keygen when used in example
fi


# NV Tests
echo -e "NV Tests"
if [ $NO_FILESYSTEM -eq 0 ]; then
    if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
        ./examples/nvram/store -xor >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "nv store param enc xor failed! $RESULT" && exit 1
        ./examples/nvram/read -xor -delete >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "nv read param enc xor failed! $RESULT" && exit 1

        if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
            ./examples/nvram/store -aes >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "nv store param enc aes failed! $RESULT" && exit 1
            ./examples/nvram/read -aes -delete >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "nv read param enc aes failed! $RESULT" && exit 1
        fi
    fi
    ./examples/nvram/store -priv >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv store priv only failed! $RESULT" && exit 1
    ./examples/nvram/read -priv -delete >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv read priv only failed! $RESULT" && exit 1
    if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
        ./examples/nvram/store -priv -xor >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "nv store priv only param enc xor failed! $RESULT" && exit 1
        ./examples/nvram/read -priv -xor -delete >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "nv read priv only param enc xor failed! $RESULT" && exit 1

        if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
            ./examples/nvram/store -priv -aes >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "nv store priv only param enc aes failed! $RESULT" && exit 1
            ./examples/nvram/read -priv -aes -delete >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "nv read priv only param enc aes failed! $RESULT" && exit 1
        fi
    fi
    ./examples/nvram/store -pub >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv store pub only failed! $RESULT" && exit 1
    ./examples/nvram/read -pub -delete >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv read pub only failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
        # extend test
        ./examples/nvram/extend -aes
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "nv extend aes failed! $RESULT" && exit 1

        ./examples/nvram/extend -xor
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "nv extend xor failed! $RESULT" && exit 1
    fi
fi

./examples/nvram/policy_nv >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "nv policy nv failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/nvram/policy_nv -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv policy nv aes failed! $RESULT" && exit 1
fi
# First index of the owner and platform ranges
./examples/nvram/policy_nv -nvindex=0x1800000 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "nv policy nv owner index failed! $RESULT" && exit 1
./examples/nvram/policy_nv -nvindex=0x1400000 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "nv policy nv platform index failed! $RESULT" && exit 1

# NV read without auth, write/delete with owner auth
./examples/nvram/nvauth >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "nv auth failed! $RESULT" && exit 1
./examples/nvram/nvauth -rotate=ownerpw >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "nv auth rotate failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/nvram/nvauth -aes -rotate=ownerpw >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv auth aes failed! $RESULT" && exit 1
    ./examples/nvram/nvauth -policy >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv auth policy failed! $RESULT" && exit 1
    ./examples/nvram/nvauth -policy -xor -rotate=ownerpw >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv auth policy xor failed! $RESULT" && exit 1
fi


# CSR Tests
./examples/keygen/keygen rsa_test_blob.raw -rsa -t >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "keygen rsa test for csr failed! $RESULT" && exit 1
./examples/keygen/keygen ecc_test_blob.raw -ecc -t >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "keygen ecc test for csr failed! $RESULT" && exit 1

if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_DEFAULT -eq 0 ] && [ $NO_FILESYSTEM -eq 0 ] && [ $WOLFCRYPT_FIPS -eq 0 ]; then
    ./examples/csr/csr -cert >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "cert self-signed failed! $RESULT" && exit 1

    cp ./certs/tpm-rsa-cert.pem $WOLFSSL_PATH/certs/tpm-rsa-cert.pem >> $TPMPWD/run.out 2>&1
    cp ./certs/tpm-ecc-cert.pem $WOLFSSL_PATH/certs/tpm-ecc-cert.pem >> $TPMPWD/run.out 2>&1

    ./examples/csr/csr >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "csr gen failed! $RESULT" && exit 1

    ./certs/certreq.sh 2>&1 >> $TPMPWD/run.out 2>&1
    cp ./certs/ca-ecc-cert.pem $WOLFSSL_PATH/certs/tpm-ca-ecc-cert.pem >> $TPMPWD/run.out 2>&1
    cp ./certs/ca-rsa-cert.pem $WOLFSSL_PATH/certs/tpm-ca-rsa-cert.pem >> $TPMPWD/run.out 2>&1

    # Copy CRL files for wolfSSL CRL verification support (HAVE_CRL)
    mkdir -p $WOLFSSL_PATH/certs/crl 2>/dev/null
    cp ./certs/ca-rsa.crl $WOLFSSL_PATH/certs/crl/tpm-ca-rsa-crl.pem 2>/dev/null
    cp ./certs/ca-ecc.crl $WOLFSSL_PATH/certs/crl/tpm-ca-ecc-crl.pem 2>/dev/null
fi

# PKCS7 Tests
echo -e "PKCS7 tests"
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_DEFAULT -eq 0 ] && [ $NO_FILESYSTEM -eq 0 ] && [ $NO_PUBASPRIV -eq 0 ] && [ $WOLFCRYPT_FIPS -eq 0 ]; then
    ./examples/pkcs7/pkcs7 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pkcs7 failed! $RESULT" && exit 1

    ./examples/pkcs7/pkcs7 -ecc >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pkcs7 ecc failed! $RESULT" && exit 1
fi

# TLS Tests
echo -e "TLS tests"
generate_port() {
    # for now it is okay to use the same port
    # Note: The SW TPM uses many local ports, which can cause bind() issue
    port=11111
    echo -e "Using port $port"
    echo -e "Using port $port" >> $TPMPWD/run.out 2>&1
}

run_tpm_tls_client() { # Usage: run_tpm_tls_client [ecc/rsa] [tpmargs] [tlsversion]
    echo -e "TLS test (TPM as client) $1 $2 $3"
    generate_port
    READY_FILE="/tmp/wolftpm_tls_ready_$$"
    rm -f "$READY_FILE"
    # The TPM client verifies the peer, so the wolfSSL server presents a cert
    # for this key type and the client trusts the CA that issued it
    if [ "$1" = "ecc" ]; then
        PEER_CERT_ARGS="-c ./certs/server-ecc.pem -k ./certs/ecc-key.pem"
        PEER_CA_FILE="$WOLFSSL_PATH/certs/ca-ecc-cert.pem"
    else
        PEER_CERT_ARGS="-c ./certs/server-cert.pem -k ./certs/server-key.pem"
        PEER_CA_FILE="$WOLFSSL_PATH/certs/ca-cert.pem"
    fi
    pushd $WOLFSSL_PATH >> $TPMPWD/run.out 2>&1
    echo -e "./examples/server/server -v $3 -p $port -w -g -A ./certs/tpm-ca-$1-cert.pem $PEER_CERT_ARGS -R $READY_FILE"
    ./examples/server/server -v $3 -p $port -w -g -A ./certs/tpm-ca-$1-cert.pem $PEER_CERT_ARGS -R "$READY_FILE" >> $TPMPWD/run.out 2>&1 &
    SERVER_PID=$!
    popd >> $TPMPWD/run.out 2>&1
    if ! wait_for_ready "$READY_FILE" 500; then
        echo -e "wolfSSL server failed to start for $1 $2"
        kill $SERVER_PID 2>/dev/null
        rm -f "$READY_FILE"
        exit 1
    fi
    rm -f "$READY_FILE"

    echo -e "./examples/tls/tls_client -p=$port -A=$PEER_CA_FILE -$1 $2"
    ./examples/tls/tls_client -p=$port "-A=$PEER_CA_FILE" -$1 $2 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    if [ $RESULT -ne 0 ]; then
        kill $SERVER_PID 2>/dev/null
        wait $SERVER_PID 2>/dev/null
        echo -e "tpm tls client $1 $2 failed! $RESULT"
        exit 1
    fi

    wait $SERVER_PID
    RESULT=$?
    [ $RESULT -ne 0 ] && \
        echo -e "wolfSSL server $1 $2 failed! $RESULT" && exit 1
}

run_tpm_tls_server() { # Usage: run_tpm_tls_server [ecc/rsa] [tpmargs] [tlsversion] [extraargs]
    echo -e "TLS test (TPM as server) $1 $2 $3"
    generate_port
    # The TPM server verifies the peer, so the wolfSSL client presents a
    # client-auth cert for this key type and the server trusts its issuer
    if [ "$1" = "ecc" ]; then
        PEER_CERT_ARGS="-c ./certs/client-ecc-ca-cert.pem -k ./certs/ecc-client-key.pem"
        PEER_CA_FILE="$WOLFSSL_PATH/certs/ca-ecc-cert.pem"
    else
        PEER_CERT_ARGS="-c ./certs/client-ca-cert.pem -k ./certs/client-key.pem"
        PEER_CA_FILE="$WOLFSSL_PATH/certs/ca-cert.pem"
    fi

    echo -e "./examples/tls/tls_server -p=$port -A=$PEER_CA_FILE -$1 $2"
    ./examples/tls/tls_server -p=$port "-A=$PEER_CA_FILE" -$1 $2 >> $TPMPWD/run.out 2>&1 &
    SERVER_PID=$!
    if ! wait_for_port "$port" 500; then
        echo -e "TPM TLS server failed to start on port $port for $1 $2"
        kill $SERVER_PID 2>/dev/null
        exit 1
    fi
    pushd $WOLFSSL_PATH >> $TPMPWD/run.out 2>&1

    echo -e "./examples/client/client -v $3 -p $port -w -g -A ./certs/tpm-ca-$1-cert.pem $PEER_CERT_ARGS $4"
    ./examples/client/client -v $3 -p $port -w -g -A ./certs/tpm-ca-$1-cert.pem $PEER_CERT_ARGS $4 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "tls client $1 $2 failed! $RESULT" && exit 1
    popd >> $TPMPWD/run.out 2>&1
}


run_tpm_tls_pq() { # Usage: run_tpm_tls_pq [ML-KEM group] [ML-DSA set]
    echo -e "TLS test (TPM PQC) group $1 ML-DSA-$2"
    generate_port

    # the TPM ML-DSA identity and its CA are regenerated per parameter set
    echo -e "./examples/pqc/gen_pqc_certs -mldsa=$2"
    ./examples/pqc/gen_pqc_certs -mldsa=$2 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "gen_pqc_certs mldsa=$2 failed! $RESULT" && exit 1

    echo -e "./examples/tls/tls_server -p=$port -mldsa=$2"
    ./examples/tls/tls_server -p=$port -mldsa=$2 > $TPMPWD/pqtls.out 2>&1 &
    SERVER_PID=$!
    if ! wait_for_port "$port" 500; then
        echo -e "TPM PQC TLS server failed to start on port $port"
        kill $SERVER_PID 2>/dev/null
        exit 1
    fi

    echo -e "./examples/tls/tls_client -p=$port -mldsa -group=$1"
    ./examples/tls/tls_client -p=$port -mldsa -group=$1 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    if [ $RESULT -ne 0 ]; then
        kill $SERVER_PID 2>/dev/null
        wait $SERVER_PID 2>/dev/null
        cat $TPMPWD/pqtls.out >> $TPMPWD/run.out
        rm -f $TPMPWD/pqtls.out
        echo -e "tpm pqc tls $1 mldsa=$2 failed! $RESULT" && exit 1
    fi
    wait $SERVER_PID 2>/dev/null
    SRV_RESULT=$?
    cat $TPMPWD/pqtls.out >> $TPMPWD/run.out
    [ $SRV_RESULT -ne 0 ] && rm -f $TPMPWD/pqtls.out && \
        echo -e "tpm pqc tls server $1 mldsa=$2 failed! $SRV_RESULT" && exit 1

    # this run's server must have signed on the TPM, not in software
    grep -q "signed on TPM" $TPMPWD/pqtls.out
    RESULT=$?
    rm -f $TPMPWD/pqtls.out
    [ $RESULT -ne 0 ] && echo -e "tpm pqc tls $1 mldsa=$2 did not sign on TPM!" && exit 1
}

# Both TPM TLS examples load the TPM public key as the private key
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_DEFAULT -eq 0 ] && [ $NO_FILESYSTEM -eq 0 ] && [ $NO_PUBASPRIV -eq 0 ] && [ $WOLFCRYPT_FIPS -eq 0 ]; then
    if [ $WOLFCRYPT_RSA -eq 1 ]; then
        # TLS client/server RSA TLS v1.2 and v1.3 Crypto callbacks
        run_tpm_tls_client "rsa" "" "3"
        run_tpm_tls_client "rsa" "-aes" "3"
        run_tpm_tls_client "rsa" "" "4"
        run_tpm_tls_client "rsa" "-aes" "4"

        run_tpm_tls_server "rsa" "" "3"
        run_tpm_tls_server "rsa" "-aes" "3"
        run_tpm_tls_server "rsa" "" "4"
        run_tpm_tls_server "rsa" "-aes" "4"

        # TLS client/server ECC TLS v1.2 and v1.3 PK callbacks
        run_tpm_tls_client "rsa" "-pk" "3"
        run_tpm_tls_client "rsa" "-pk -aes" "3"
        run_tpm_tls_client "rsa" "-pk" "4"
        run_tpm_tls_client "rsa" "-pk -aes" "4"

        run_tpm_tls_server "rsa" "-pk " "3"
        run_tpm_tls_server "rsa" "-pk -aes" "3"
        run_tpm_tls_server "rsa" "-pk " "4"
        run_tpm_tls_server "rsa" "-pk -aes" "4"
    fi
    if [ $WOLFCRYPT_ECC -eq 1 ]; then
        # TLS client/server ECC TLS v1.2 and v1.3 Crypto callbacks
        run_tpm_tls_client "ecc" "" "3"
        run_tpm_tls_client "ecc" "-aes" "3"
        run_tpm_tls_client "ecc" "" "4"
        run_tpm_tls_client "ecc" "-aes" "4"

        run_tpm_tls_server "ecc" "" "3"
        run_tpm_tls_server "ecc" "-aes" "3"
        run_tpm_tls_server "ecc" "" "4"
        run_tpm_tls_server "ecc" "-aes" "4"
        run_tpm_tls_server "ecc" "" "4" "./certs/client-ecc384-key.pem -c ./certs/client-ecc384-cert.pem"
        run_tpm_tls_server "ecc" "-aes" "4" "./certs/client-ecc384-key.pem -c ./certs/client-ecc384-cert.pem"

        # TLS client/server ECC TLS v1.2 and v1.3 PK callbacks
        run_tpm_tls_client "ecc" "-pk" "3"
        run_tpm_tls_client "ecc" "-pk -aes" "3"
        run_tpm_tls_client "ecc" "-pk" "4"
        run_tpm_tls_client "ecc" "-pk -aes" "4"

        run_tpm_tls_server "ecc" "-pk" "3"
        run_tpm_tls_server "ecc" "-pk -aes" "3"
        run_tpm_tls_server "ecc" "-pk" "4"
        run_tpm_tls_server "ecc" "-pk -aes" "4"
        run_tpm_tls_server "ecc" "-pk" "4" "./certs/client-ecc384-key.pem -c ./certs/client-ecc384-cert.pem"
        run_tpm_tls_server "ecc" "-pk -aes" "4" "./certs/client-ecc384-key.pem -c ./certs/client-ecc384-cert.pem"
    fi
fi

# TLS 1.3 with ML-KEM key exchange and a TPM held ML-DSA identity. Both ends
# are wolfTPM examples, so no wolfSSL example pairing is needed here.
# Requires a wolfSSL that routes wc_MlDsaKey_SignCtx to the crypto callback for
# device keys; set ENABLE_PQC_TLS=1 once linked against one.
if [ -z "$ENABLE_PQC_TLS" ]; then
    ENABLE_PQC_TLS=0
fi
if [ $ENABLE_V185 -eq 1 ] && [ $NO_FILESYSTEM -eq 0 ] && \
   [ $ENABLE_PQC_TLS -eq 1 ]; then
    run_tpm_tls_pq "ML_KEM_768" "65"
    run_tpm_tls_pq "ML_KEM_512" "44"
    run_tpm_tls_pq "ML_KEM_1024" "87"
    # hybrid groups need the classical curve half
    if [ $WOLFCRYPT_ECC -eq 1 ]; then
        run_tpm_tls_pq "SECP256R1MLKEM768" "65"
    fi
fi


# Clock Tests
echo -e "Clock tests"
./examples/timestamp/clock_set >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "clock set failed! $RESULT" && exit 1


# Attestation tests
echo -e "Attestation tests"
./examples/timestamp/signed_timestamp >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "signed_timestamp failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/timestamp/signed_timestamp -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "signed_timestamp param enc failed! $RESULT" && exit 1
fi
./examples/timestamp/signed_timestamp -ecc >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "signed_timestamp ecc failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/timestamp/signed_timestamp -ecc -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "signed_timestamp ecc param enc failed! $RESULT" && exit 1
fi

if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $NO_FILESYSTEM -eq 0 ]; then
    rm -f keyblob.bin

    # Endorsement hierarchy (assumes keyblob.bin for key)
    ./examples/keygen/keygen keyblob.bin -rsa -eh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keygen rsa endorsement failed! $RESULT" && exit 1
    ./examples/attestation/make_credential -eh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "make_credential endorsement failed! $RESULT" && exit 1
    ./examples/attestation/activate_credential -eh >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "activate_credential endorsement failed! $RESULT" && exit 1

    ./examples/keygen/keygen keyblob.bin -rsa >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "keygen rsa failed! $RESULT" && exit 1
    ./examples/attestation/make_credential >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "make_credential failed! $RESULT" && exit 1
    ./examples/attestation/activate_credential >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "activate_credential failed! $RESULT" && exit 1

    rm -f cred.blob
    rm -f ek.pub
    rm -f srk.pub
    rm -f ak.name
    # Keeping keyblob.bin for tests later
fi

# PCR bank allocation. Only the query-only form runs by default: changing the
# allocation is persistent platform configuration that invalidates PCR policies
# and sealed objects, and the two commands are not transactional - an interrupt
# between them leaves a new allocation staged. Strict assertions live in
# tests/fwtpm_check.sh where the NV image is disposable.
echo -e "PCR bank allocation"
./examples/pcr/allocate >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "pcr allocate query failed! $RESULT" && exit 1
if test $ENABLE_DESTRUCTIVE_TESTS -eq 1
then
    ALLOC_OUT=$(./examples/pcr/allocate -sha256 -restore 2>&1)
    echo "$ALLOC_OUT" >> $TPMPWD/run.out
    if echo "$ALLOC_OUT" | grep -q "Original allocation staged"; then
        : # platform auth available and the round trip worked
    elif echo "$ALLOC_OUT" | grep -qiE "hierarchy|BAD_AUTH|auth"; then
        echo -e "  PCR allocate needs platform auth, skipping"
    else
        echo -e "pcr allocate failed!" && echo "$ALLOC_OUT" && exit 1
    fi
fi

# PCR Quote Tests
echo -e "PCR Quote tests"
./examples/pcr/reset 16 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "pcr reset failed! $RESULT" && exit 1
PCR_EXTEND_FILE=/usr/bin/zip
if [ $WOLFCRYPT_ENABLE -eq 0 ]; then
    # Without wolfCrypt, extend expects a raw, precomputed SHA-256 digest.
    PCR_EXTEND_FILE="$TPMPWD/pcr-extend.digest"
    printf '%s' '0123456789abcdef0123456789abcdef' > "$PCR_EXTEND_FILE"
fi
./examples/pcr/extend 16 "$PCR_EXTEND_FILE" >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $WOLFCRYPT_ENABLE -eq 0 ] && rm -f "$PCR_EXTEND_FILE"
[ $RESULT -ne 0 ] && echo -e "pcr extend file failed! $RESULT" && exit 1
./examples/pcr/quote 16 zip.quote >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "pcr quote failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/pcr/quote 16 zip.quote -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr quote param enc xor failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
        ./examples/pcr/quote 16 zip.quote -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "pcr quote param enc aes failed! $RESULT" && exit 1
    fi
fi
./examples/pcr/quote 16 zip.quote -ecc >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "pcr quote ecc failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/pcr/quote 16 zip.quote -ecc -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr quote ecc param enc xor failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
        ./examples/pcr/quote 16 zip.quote -ecc -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "pcr quote ecc param enc aes failed! $RESULT" && exit 1
    fi
fi
rm -f zip.quote

# PCR Policy tests
echo -e "PCR Policy tests"
./examples/pcr/policy 16 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "pcr policy failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/pcr/policy 16 -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr policy param enc xor failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
        ./examples/pcr/policy 16 -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "pcr policy param enc aes failed! $RESULT" && exit 1
    fi
fi


# Benchmark tests
echo -e "Benchmark tests"
./examples/bench/bench -maxdur=25 >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "bench failed! $RESULT" && exit 1
if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
    ./examples/bench/bench -maxdur=25 -xor >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "bench (XOR param enc) failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
        ./examples/bench/bench -maxdur=25 -aes >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "bench (AES param enc) failed! $RESULT" && exit 1
    fi
fi

# Secure Boot ROT
echo -e "Secure Boot ROT (Root of Trust) test"
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_DEFAULT -eq 0 ] && [ $NO_FILESYSTEM -eq 0 ]; then
    ./examples/boot/secure_rot -nvindex=0x1400200 -authstr=test -write=./certs/example-ecc256-key-pub.der >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secure rot write ecc256! $RESULT" && exit 1
    ./examples/boot/secure_rot -nvindex=0x1400201 -authstr=test -write=./certs/example-ecc384-key-pub.der -sha384 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secure rot write ecc384! $RESULT" && exit 1
    ./examples/boot/secure_rot -nvindex=0x1400202 -authstr=test -write=./certs/example-rsa2048-key-pub.der >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secure rot write rsa2048! $RESULT" && exit 1
    ./examples/boot/secure_rot -nvindex=0x1400201 -authstr=test -sha384 -hash=e77dd3112a27948a3f2d87f32dc69ebeed0b3344c5d7726f5742f4f0c0f451aabe4213f8b3b986639e69ed0ea8b49d94 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secure rot write ecc384 again! $RESULT" && exit 1

    if test $ENABLE_DESTRUCTIVE_TESTS -eq 1
    then
        ./examples/boot/secure_rot -nvindex=0x1400201 -authstr=test -lock >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "secure rot write ecc384 lock! $RESULT" && exit 1
        # Test expected failure case
        ./examples/boot/secure_rot -nvindex=0x1400201 -write=./certs/example-ecc384-key-pub.der -sha384 >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -eq 0 ] && echo -e "secure rot write ecc384 should be locked! $RESULT" && exit 1
    fi

    ./examples/boot/secure_rot -nvindex=0x1400201 -authstr=test >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secure rot write ecc384 read! $RESULT" && exit 1

    # Test expected failure case - read without auth should fail
    ./examples/boot/secure_rot -nvindex=0x1400201 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -eq 0 ] && echo -e "secure rot write ecc384 read no auth! $RESULT" && exit 1

    # A pre-existing index that differs is rejected and left unchanged. The hash
    # is shorter than the index, so without the check the write would succeed.
    ./examples/boot/secure_rot -nvindex=0x1400203 -authstr=test -hash=e77dd3112a27948a3f2d87f32dc69ebeed0b3344c5d7726f5742f4f0c0f451aa >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secure rot create 0x1400203 failed! $RESULT" && exit 1
    ROT_OUT=$(./examples/boot/secure_rot -nvindex=0x1400203 -authstr=test -hash=be4213f8b3b986639e69ed0ea8b49d94aabbccdd 2>&1)
    RESULT=$?
    echo "$ROT_OUT" >> $TPMPWD/run.out
    [ $RESULT -eq 0 ] && echo -e "secure rot accepted an index of another size!" && exit 1
    case "$ROT_OUT" in
        *"do not match"*) ;;
        *) echo -e "secure rot did not report the index mismatch!" && exit 1 ;;
    esac
    ROT_OUT=$(./examples/boot/secure_rot -nvindex=0x1400203 -authstr=test 2>&1)
    echo "$ROT_OUT" >> $TPMPWD/run.out
    case "$ROT_OUT" in
        *e77dd3112a27948a3f2d87f32dc69ebeed0b3344c5d7726f5742f4f0c0f451aa*) ;;
        *) echo -e "secure rot changed a rejected index!" && exit 1 ;;
    esac

    # Same size, but other attributes and a policy
    ./examples/nvram/extend -nvindex=0x1400204 -aes >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "nv extend create 0x1400204 failed! $RESULT" && exit 1
    ROT_OUT=$(./examples/boot/secure_rot -nvindex=0x1400204 -authstr=test -hash=e77dd3112a27948a3f2d87f32dc69ebeed0b3344c5d7726f5742f4f0c0f451aa 2>&1)
    RESULT=$?
    echo "$ROT_OUT" >> $TPMPWD/run.out
    [ $RESULT -eq 0 ] && echo -e "secure rot accepted an index with other attributes!" && exit 1
    case "$ROT_OUT" in
        *"do not match"*) ;;
        *) echo -e "secure rot did not report the attribute mismatch!" && exit 1 ;;
    esac
fi

# Seal/Unseal (PCR Policy)
if [ $NO_FILESYSTEM -eq 0 ]; then
    echo -e "Seal/Unseal (PCR policy)"
    ./examples/seal/seal sealedkeyblob.bin mySecretMessage >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "seal failed! $RESULT" && exit 1
    rm -f message.raw
    for FILE_STATE in new existing; do
        if [ "$FILE_STATE" = "existing" ]; then
            chmod 666 message.raw
            RESULT=$?
            [ $RESULT -ne 0 ] && \
                echo -e "chmod unseal output failed! $RESULT" && exit 1
        fi
        # Unsealed data must stay owner-only even under a permissive umask.
        (umask 000 && ./examples/seal/unseal message.raw sealedkeyblob.bin) \
            >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && \
            echo -e "unseal to $FILE_STATE file failed! $RESULT" && exit 1
        grep -qx "mySecretMessage" message.raw
        RESULT=$?
        [ $RESULT -ne 0 ] && \
            echo -e "unsealed data did not match! $RESULT" && exit 1
        FILE_MODE=$(stat -c %a message.raw 2>/dev/null)
        if [ -z "$FILE_MODE" ]; then
            FILE_MODE=$(stat -f %Lp message.raw 2>/dev/null)
        fi
        [ "$FILE_MODE" != "600" ] && \
            echo -e "$FILE_STATE unseal output permissions were $FILE_MODE," \
                "expected 600" && exit 1
    done

    rm -f unseal-target.raw unseal-symlink.raw unseal-hardlink.raw
    printf '%s\n' "doNotOverwrite" > unseal-target.raw
    ln -s unseal-target.raw unseal-symlink.raw
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create unseal symlink failed! $RESULT" && \
        exit 1
    ./examples/seal/unseal unseal-symlink.raw sealedkeyblob.bin \
        >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -eq 0 ] && echo -e "unseal to symlink should fail!" && exit 1
    grep -qx "doNotOverwrite" unseal-target.raw
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "unseal followed symlink! $RESULT" && exit 1
    rm -f unseal-symlink.raw

    ln unseal-target.raw unseal-hardlink.raw
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "create unseal hardlink failed! $RESULT" && \
        exit 1
    ./examples/seal/unseal unseal-hardlink.raw sealedkeyblob.bin \
        >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -eq 0 ] && echo -e "unseal to hardlink should fail!" && exit 1
    grep -qx "doNotOverwrite" unseal-target.raw
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "unseal followed hardlink! $RESULT" && exit 1
    rm -f unseal-target.raw unseal-hardlink.raw

    ./examples/seal/unseal . sealedkeyblob.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -eq 0 ] && echo -e "unseal to directory should fail!" && exit 1
    rm -f sealedkeyblob.bin

    if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_RSA -eq 1 ]; then
        ./examples/seal/seal sealedkeyblob.bin mySecretMessage -xor >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "seal xor failed! $RESULT" && exit 1
        ./examples/seal/unseal message.raw sealedkeyblob.bin -xor >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "unseal xor failed! $RESULT" && exit 1

        if [ $WOLFCRYPT_DEFAULT -eq 0 ]; then
            ./examples/seal/seal sealedkeyblob.bin mySecretMessage -aes >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "seal aes failed! $RESULT" && exit 1
            ./examples/seal/unseal message.raw sealedkeyblob.bin -aes >> $TPMPWD/run.out 2>&1
            RESULT=$?
            [ $RESULT -ne 0 ] && echo -e "unseal aes failed! $RESULT" && exit 1
        fi
        rm -f sealedkeyblob.bin
    fi
fi

# Seal/Unseal (PCR-only Policy)
echo -e "Seal/Unseal (PCR-only policy)"
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $NO_FILESYSTEM -eq 0 ]; then
    # Reset PCR 16 and extend with known value
    ./examples/pcr/reset 16 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 reset failed! $RESULT" && exit 1
    echo aaa > aaa_pcr.bin
    ./examples/pcr/extend 16 aaa_pcr.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 extend failed! $RESULT" && exit 1

    # Seal and unseal with PCR-only policy (should succeed)
    TMPFILE=$(mktemp)
    SECRET_STRING="SealPCRTestSecret"
    ./examples/seal/seal_pcr -both -pcr=16 -secretstr=$SECRET_STRING &> $TMPFILE
    RESULT=$?
    cat $TMPFILE >> $TPMPWD/run.out
    [ $RESULT -ne 0 ] && echo -e "seal_pcr both failed! $RESULT" && exit 1
    grep "$SECRET_STRING" $TMPFILE >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "seal_pcr secret match failed! $RESULT" && exit 1

    # Extend PCR 16 again so it changes, then try unseal (should fail)
    echo bbb > bbb_pcr.bin
    ./examples/pcr/extend 16 bbb_pcr.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 extend (2nd) failed! $RESULT" && exit 1
    ./examples/seal/seal_pcr -unseal -pcr=16 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -eq 0 ] && echo -e "seal_pcr unseal should have failed after PCR change! $RESULT" && exit 1

    rm -f $TMPFILE sealblob.bin aaa_pcr.bin bbb_pcr.bin
fi

# Seal/Unseal (PolicyAuthorize - self-contained)
echo -e "Seal/Unseal (PolicyAuthorize)"
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_DEFAULT -eq 0 ] && [ $NO_FILESYSTEM -eq 0 ]; then
    # Reset PCR 16 and extend with known value
    ./examples/pcr/reset 16 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 reset failed! $RESULT" && exit 1
    echo aaa > aaa_pa.bin
    ./examples/pcr/extend 16 aaa_pa.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 extend failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_ECC -eq 1 ]; then
        TMPFILE=$(mktemp)
        SECRET_STRING="PolicyAuthECCSecret"
        ./examples/seal/seal_policy_auth -both -ecc -pcr=16 -secretstr=$SECRET_STRING &> $TMPFILE
        RESULT=$?
        cat $TMPFILE >> $TPMPWD/run.out
        [ $RESULT -ne 0 ] && echo -e "seal_policy_auth ecc failed! $RESULT" && exit 1
        grep "$SECRET_STRING" $TMPFILE >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "seal_policy_auth ecc match failed! $RESULT" && exit 1
        rm -f $TMPFILE sealblob.bin authkey.bin
    fi

    if [ $WOLFCRYPT_RSA -eq 1 ]; then
        TMPFILE=$(mktemp)
        SECRET_STRING="PolicyAuthRSASecret"
        ./examples/seal/seal_policy_auth -both -rsa -pcr=16 -secretstr=$SECRET_STRING &> $TMPFILE
        RESULT=$?
        cat $TMPFILE >> $TPMPWD/run.out
        [ $RESULT -ne 0 ] && echo -e "seal_policy_auth rsa failed! $RESULT" && exit 1
        grep "$SECRET_STRING" $TMPFILE >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "seal_policy_auth rsa match failed! $RESULT" && exit 1
        rm -f $TMPFILE sealblob.bin authkey.bin
    fi

    rm -f aaa_pa.bin
fi

# NV Seal (PCR Policy)
echo -e "NV Seal (PCR policy)"
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $NO_FILESYSTEM -eq 0 ]; then
    # Reset PCR 16 and extend with known value
    ./examples/pcr/reset 16 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 reset failed! $RESULT" && exit 1
    echo aaa > aaa_nv.bin
    ./examples/pcr/extend 16 aaa_nv.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 extend failed! $RESULT" && exit 1

    # Store secret to NV with PCR policy
    SECRET_STRING="NVSealTestSecret"
    ./examples/nvram/seal_nv -store -pcr=16 -secretstr=$SECRET_STRING >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "seal_nv store failed! $RESULT" && exit 1

    # Read back and verify
    TMPFILE=$(mktemp)
    ./examples/nvram/seal_nv -read -pcr=16 &> $TMPFILE
    RESULT=$?
    cat $TMPFILE >> $TPMPWD/run.out
    [ $RESULT -ne 0 ] && echo -e "seal_nv read failed! $RESULT" && exit 1
    grep "$SECRET_STRING" $TMPFILE >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "seal_nv read match failed! $RESULT" && exit 1

    # Delete NV index (cleanup)
    ./examples/nvram/seal_nv -delete >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "seal_nv delete failed! $RESULT" && exit 1

    rm -f $TMPFILE aaa_nv.bin

    # seal_nv with XOR parameter encryption
    if [ $WOLFCRYPT_ENABLE -eq 1 ]; then
        echo aaa > aaa_nv.bin
        ./examples/pcr/reset 16 >> $TPMPWD/run.out 2>&1
        ./examples/pcr/extend 16 aaa_nv.bin >> $TPMPWD/run.out 2>&1

        SECRET_STRING="NVSealXorTest"
        ./examples/nvram/seal_nv -store -pcr=16 -xor -secretstr=$SECRET_STRING >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "seal_nv store -xor failed! $RESULT" && exit 1

        TMPFILE=$(mktemp)
        ./examples/nvram/seal_nv -read -pcr=16 -xor &> $TMPFILE
        RESULT=$?
        cat $TMPFILE >> $TPMPWD/run.out
        [ $RESULT -ne 0 ] && echo -e "seal_nv read -xor failed! $RESULT" && exit 1
        grep "$SECRET_STRING" $TMPFILE >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "seal_nv read -xor match failed! $RESULT" && exit 1

        ./examples/nvram/seal_nv -delete >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "seal_nv delete (xor) failed! $RESULT" && exit 1

        rm -f $TMPFILE aaa_nv.bin
    fi
fi

run_tpm_policy() { # Usage: run_tpm_policy [ecc/rsa] [key] [pcrs]
    echo -e "TPM Seal/Unseal (Policy Auth) test $1 $2 $3"

    # Test Seal/Unseal (Policy auth)
    ./examples/pcr/policy_sign $3 -$1 -key=$2.der -out=pcrsig.bin -outpolicy=policyauth.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "policy sign $1 der failed! $RESULT" && exit 1
    ./examples/pcr/policy_sign $3 -$1 -key=$2.pem -out=pcrsig.bin -outpolicy=policyauth.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "policy sign $1 pem failed! $RESULT" && exit 1

    TMPFILE=$(mktemp)
    SECRET_STRING=`head -c 32 /dev/random | base64`
    ./examples/boot/secret_seal -$1 -policy=policyauth.bin -out=sealblob.bin -secretstr=$SECRET_STRING >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secret seal $1 failed! $RESULT" && exit 1
    ./examples/boot/secret_unseal $3 -pcrsig=pcrsig.bin -$1 -publickey=$2-pub.der -seal=sealblob.bin &> $TMPFILE
    RESULT=$?
    cat $TMPFILE >> $TPMPWD/run.out
    [ $RESULT -ne 0 ] && echo -e "secret unseal $1 failed! $RESULT" && exit 1
    grep "$SECRET_STRING" $TMPFILE >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secret unseal $1 match failed! $RESULT" && exit 1

    # Recreate policy auth using public key instead of using policyauth.bin
    TMPFILE=$(mktemp)
    SECRET_STRING=`head -c 32 /dev/random | base64`
    ./examples/boot/secret_seal -$1 -publickey=$2-pub.der -out=sealblob.bin -secretstr=$SECRET_STRING >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "secret seal $1 alt failed! $RESULT" && exit 1
    ./examples/boot/secret_unseal $3 -pcrsig=pcrsig.bin -$1 -publickey=$2-pub.der -seal=sealblob.bin &> $TMPFILE
    RESULT=$?
    cat $TMPFILE >> $TPMPWD/run.out
    [ $RESULT -ne 0 ] && echo -e "secret unseal $1 alt failed! $RESULT" && exit 1
    grep "$SECRET_STRING" $TMPFILE >> $TPMPWD/run.out 2>&1
    RESULT=$?
    rm -f $TMPFILE
    [ $RESULT -ne 0 ] && echo -e "secret unseal $1 alt match failed! $RESULT" && exit 1
}

# Seal/Unseal (Policy auth)
echo -e "Seal/Unseal (Policy auth)"
if [ $WOLFCRYPT_ENABLE -eq 1 ] && [ $WOLFCRYPT_DEFAULT -eq 0 ] && [ $NO_FILESYSTEM -eq 0 ]; then
    # Extend "aaa" to test PCR 16
    echo aaa > aaa.bin
    echo bbb > bbb.bin
    ./examples/pcr/reset 16 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 reset failed! $RESULT" && exit 1
    ./examples/pcr/extend 16 aaa.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 16 extend failed! $RESULT" && exit 1

    ./examples/pcr/reset 23 >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 23 reset failed! $RESULT" && exit 1
    ./examples/pcr/extend 23 bbb.bin >> $TPMPWD/run.out 2>&1
    RESULT=$?
    [ $RESULT -ne 0 ] && echo -e "pcr 23 extend failed! $RESULT" && exit 1

    if [ $WOLFCRYPT_RSA -eq 1 ]; then
        # RSA
        run_tpm_policy "rsa" "./certs/example-rsa2048-key" "-pcr=16"
        run_tpm_policy "rsa" "./certs/example-rsa2048-key" "-pcr=23 -pcr=16"

        # Test RSA Unseal Expected Failure Case
        # Create different ECC policy key to test failure case
        openssl genrsa -out tmp-rsa2048-key.pem 2048 >> $TPMPWD/run.out 2>&1
        openssl rsa -in tmp-rsa2048-key.pem -outform der -out tmp-rsa2048-key-pub.der -pubout >> $TPMPWD/run.out 2>&1

        # Sign policy using different private key
        ./examples/pcr/policy_sign -pcr=16 -rsa -key=tmp-rsa2048-key.pem -out=pcrsig_fail.bin -outpolicy=policyauth.bin >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "policy sign (expected failure case) rsa pem failed! $RESULT" && exit 1

        # This RSA unseal should fail!
        ./examples/boot/secret_unseal -pcr=16 -pcrsig=pcrsig_fail.bin -rsa -publickey=tmp-rsa2048-key-pub.der -seal=sealblob.bin >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -eq 0 ] && echo -e "secret unseal rsa should have failed! $RESULT" && exit 1


        rm -f tmp-rsa2048-key.pem
        rm -f tmp-rsa2048-key-pub.der
        rm -f pcrsig_fail.bin
    fi

    if [ $WOLFCRYPT_ECC -eq 1 ]; then
        # ECC
        run_tpm_policy "ecc" "./certs/example-ecc256-key" "-pcr=16"
        run_tpm_policy "ecc" "./certs/example-ecc256-key" "-pcr=23 -pcr=16"

        # Test ECC Unseal Expected Failure Case
        # Create different ECC policy key to test failure case
        openssl ecparam -name prime256v1 -genkey -noout -out tmp-ecc256-key.pem >> $TPMPWD/run.out 2>&1
        openssl ec -in tmp-ecc256-key.pem -outform der -out tmp-ecc256-key-pub.der -pubout >> $TPMPWD/run.out 2>&1

        # Sign policy using different private key
        ./examples/pcr/policy_sign -pcr=16 -ecc -key=tmp-ecc256-key.pem -out=pcrsig_fail.bin -outpolicy=policyauth.bin >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -ne 0 ] && echo -e "policy sign (expected failure case) ecc pem failed! $RESULT" && exit 1

        # This ECC unseal should fail!
        ./examples/boot/secret_unseal -pcr=16 -pcrsig=pcrsig_fail.bin -ecc -publickey=tmp-ecc256-key-pub.der -seal=sealblob.bin >> $TPMPWD/run.out 2>&1
        RESULT=$?
        [ $RESULT -eq 0 ] && echo -e "secret unseal ecc should have failed! $RESULT" && exit 1

        rm -f tmp-ecc256-key.pem
        rm -f tmp-ecc256-key-pub.der
        rm -f pcrsig_fail.bin
    fi

    rm -f pcrsig.bin
    rm -f policyauth.bin
    rm -f sealblob.bin
    rm -f aaa.bin
    rm -f bbb.bin
fi

# Endorsement key and certificate
echo -e "Endorsement Key (EK) and Certificate"
./examples/endorsement/get_ek_certs >> $TPMPWD/run.out 2>&1
RESULT=$?
[ $RESULT -ne 0 ] && echo -e "get_ek_certs failed! $RESULT" && exit 1

# PCR reset locality (-loc): smoke-exercise wolfTPM2_SetLocality. Reset PCR 16
# at locality 0 (universally resettable, a no-op switch). This runs against
# whichever backend is present (ibmswtpm2, fwTPM, ...) so it does not assert the
# backend-specific per-PCR map - that rigor lives in tests/fwtpm_check.sh.
echo -e "PCR reset locality (-loc)"
LOC_OUT=$(./examples/pcr/reset 16 -loc=0 2>&1)
echo "$LOC_OUT" >> $TPMPWD/run.out
if echo "$LOC_OUT" | grep -q "TPM2_PCR_Reset success"; then
    : # -loc supported and works
elif echo "$LOC_OUT" | grep -qiE "not compiled in|NOT_COMPILED_IN"; then
    # kernel (/dev/tpm0) and Windows TBS own the locality; TPM2_GetRCString
    # renders NOT_COMPILED_IN as "Feature not compiled in" under wolfCrypt.
    echo -e "  -loc not supported by this backend, skipping"
else
    echo -e "pcr reset -loc failed!" && exit 1
fi

rm -f keyblob.bin

echo -e "Success!"
exit 0
