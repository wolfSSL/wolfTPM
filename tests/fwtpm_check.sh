#!/bin/bash
#
# fwtpm_check.sh - TPM make check entry point
#
# Handles three modes:
#   1. --enable-fwtpm --enable-swtpm: starts fwtpm_server on random port
#   2. --enable-fwtpm (TIS/SHM):      starts fwtpm_server with shared memory
#   3. --enable-swtpm (no fwtpm):     uses existing external TPM server
#
# Runs unit.test and run_examples.sh against the TPM.
# Exit: 0 = pass, 77 = skip, non-zero = fail
#

BUILD_DIR="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

FWTPM_SERVER="$BUILD_DIR/src/fwtpm/fwtpm_server"
UNIT_TEST="$BUILD_DIR/tests/unit.test"
RUN_EXAMPLES="$SRC_DIR/examples/run_examples.sh"
PID_FILE="/tmp/fwtpm_check_$$.pid"

PASS=0
FAIL=0
SKIP=0
STARTED_SERVER=0

# A server that exits partway through the suite makes every later example fail
# at wolfTPM2_Init with TPM_RC_FAILURE, which reads as a failure of whichever
# example happened to be running. The server log is only shown when startup
# fails, so call this on a mid-suite failure to say what actually happened.
report_server_death() {
    if [ "${STARTED_SERVER:-0}" -ne 1 ]; then
        return 0
    fi
    if [ -f "$PID_FILE" ] && ! kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "fwtpm_server (pid $(cat "$PID_FILE")) is no longer running;" \
            "it exited during the suite rather than at the end."
        echo "A machine-wide 'killall fwtpm_server' from another session will" \
            "do this even when this run has its own port."
    fi
    if [ -f "/tmp/fwtpm_check_$$.log" ]; then
        echo "--- fwtpm_server log ---"
        cat "/tmp/fwtpm_check_$$.log"
        echo "--- end fwtpm_server log ---"
    fi
}
SKIP_EXAMPLES=0
SKIP_EXAMPLES_REASON=""

# --- Helpers ---

# Check if a port is in use.
# Returns: 0 = in use, 1 = free, 2 = unknown (no probe tool available)
check_port_in_use() {
    local port="$1"
    if command -v nc >/dev/null 2>&1; then
        nc -z localhost "$port" 2>/dev/null
        return $?
    elif command -v ss >/dev/null 2>&1; then
        ss -tln 2>/dev/null | grep -qE "[:.]${port} "
        return $?
    elif command -v netstat >/dev/null 2>&1; then
        netstat -an 2>/dev/null | grep -qE "[:.]${port} .*LISTEN"
        return $?
    fi
    return 2  # no probe tool — cannot determine
}

# Pick an available random port (returns port on stdout)
pick_available_port() {
    local port attempts=0 rv
    while [ $attempts -lt 20 ]; do
        if command -v shuf > /dev/null 2>&1; then
            port=$(shuf -i 10000-65000 -n 1)
        else
            port=$(( (RANDOM % 55000) + 10000 ))
        fi
        check_port_in_use "$port"; rv=$?
        if [ $rv -eq 1 ]; then
            echo "$port"
            return 0
        fi
        if [ $rv -eq 2 ]; then
            # No probe tool: accept the port, start_fwtpm_server retries when
            # it is taken
            echo "$port"
            return 0
        fi
        attempts=$((attempts + 1))
    done
    return 1
}

# Start fwtpm_server on the socket transport and wait until it reports both
# listeners. A picked port can be taken before the server binds it, so with
# FWTPM_PICK_PORT=1 a bind failure picks another port and tries again.
start_fwtpm_server() {
    local log="/tmp/fwtpm_check_$$.log" attempts=0 elapsed started failed pid
    while [ $attempts -lt 10 ]; do
        if [ "$FWTPM_PICK_PORT" = "1" ]; then
            FWTPM_PORT=$(pick_available_port)
            if [ -z "$FWTPM_PORT" ]; then
                echo "FAIL: Could not find available port"
                return 1
            fi
            FWTPM_PLAT_PORT=$((FWTPM_PORT + 1))
            export TPM2_SWTPM_PORT="$FWTPM_PORT"
        fi
        started=$(grep -c "Listening on command port" "$log")
        failed=$(grep -c "Failed to listen on" "$log")
        "$FWTPM_SERVER" --port "$FWTPM_PORT" \
            --platform-port "$FWTPM_PLAT_PORT" >> "$log" 2>&1 &
        pid=$!
        echo $pid > "$PID_FILE"
        elapsed=0
        while [ $elapsed -lt 500 ]; do
            if [ "$(grep -c "Listening on command port" "$log")" \
                    -gt "$started" ]; then
                return 0
            fi
            kill -0 $pid 2>/dev/null || break
            sleep 0.01
            elapsed=$((elapsed + 1))
        done
        if [ "$FWTPM_PICK_PORT" != "1" ] || \
                [ "$(grep -c "Failed to listen on" "$log")" -eq "$failed" ]; then
            return 1
        fi
        wait $pid 2>/dev/null
        attempts=$((attempts + 1))
    done
    return 1
}

# Scripted TPM using the simulator socket framing. The mode picks which command
# gets a crafted response; every other command succeeds with an empty body.
# This drives real wrapper paths with responses a hardware TPM would not give.
#   init-upgrade    Startup returns TPM_RC_UPGRADE
#   session-handle  StartAuthSession returns TPM_RS_PW as the session handle
#   cap-selector    GetCapability returns a selector that was not requested
#   nonce-fail      GetRandom fails, StartAuthSession returns an HMAC session
#   open-existing-fail  Startup returns TPM_RC_FAILURE
#   sig-cap-full    GetCapability returns every property asked for, and the
#                   server fails unless each size check made one query
#   sig-cap-short   GetCapability returns one property a query, and the server
#                   fails unless each size check made two
#   sig-cap-mldsa       An input buffer smaller than an ML-DSA signature, on
#                       a TPM that lists only ML-DSA
#   sig-cap-hash-mldsa  The same limits, and the TPM lists only Hash-ML-DSA
#   sig-cap-no-mldsa    The same limits, and the TPM lists neither
#   sig-cap-alg-fail    The same limits, and the algorithm query fails
run_mock_tpm_test() {
    local mode="$1"
    local port="" server_pid rc elapsed=0
    local port_file="/tmp/fwtpm_check_mock_$$.port"

    command -v python3 >/dev/null 2>&1 || return 77

    # The mock binds port 0 and reports the port the kernel gave it
    : > "$port_file"
    python3 - "$mode" > "$port_file" <<'PY' &
import socket
import struct
import sys

mode = sys.argv[1]

# TPM_PT_INPUT_BUFFER, TPM_PT_HR_TRANSIENT_MIN, TPM_PT_MAX_COMMAND_SIZE
SIG_PROPS = [(0x10D, 2048), (0x10E, 3), (0x11E, 1500)]
SIG_QUERIES = {"sig-cap-full": 2, "sig-cap-short": 4, "sig-cap-mldsa": 8,
    "sig-cap-hash-mldsa": 8, "sig-cap-no-mldsa": 8, "sig-cap-alg-fail": 8}
# TPM_ALG_MLDSA, TPM_ALG_HASH_MLDSA
SIG_ALGS = {"sig-cap-mldsa": [0xA1], "sig-cap-hash-mldsa": [0xA2],
    "sig-cap-no-mldsa": [], "sig-cap-alg-fail": []}
if mode in SIG_ALGS:
    SIG_PROPS = [(0x10D, 1024), (0x10E, 3), (0x11E, 6144)]
sig_queries = 0

def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise RuntimeError("unexpected EOF")
        data += chunk
    return data

def recv_command(conn):
    command = struct.unpack(">I", recv_exact(conn, 4))[0]
    if command == 20:  # TPM_SESSION_END
        return None
    if command != 8:  # TPM_SEND_COMMAND
        raise RuntimeError("unexpected simulator command")
    recv_exact(conn, 1)  # locality
    command_size = struct.unpack(">I", recv_exact(conn, 4))[0]
    return recv_exact(conn, command_size)

def send_response(conn, response_code, body=b""):
    response = struct.pack(">HII", 0x8001, 10 + len(body), response_code)
    response += body
    conn.sendall(struct.pack(">I", len(response)) + response + b"\0" * 4)

def respond(command):
    global sig_queries
    cc = struct.unpack(">I", command[6:10])[0]
    if mode in SIG_QUERIES and cc == 0x17A:  # GetCapability
        cap, prop, count = struct.unpack(">III", command[10:22])
        if cap == 6 and prop in (0x10D, 0x11E):  # TPM_CAP_TPM_PROPERTIES
            sig_queries += 1
            if mode == "sig-cap-short":
                count = 1
            props = [p for p in SIG_PROPS if p[0] >= prop][:count]
            body = struct.pack(">BII", 0, cap, len(props))
            for p in props:
                body += struct.pack(">II", *p)
            return 0, body
        if cap == 0 and prop >= 0xA1 and mode in SIG_ALGS:  # TPM_CAP_ALGS
            if mode == "sig-cap-alg-fail":
                return 0x101, b""  # TPM_RC_FAILURE
            algs = [a for a in SIG_ALGS[mode] if a >= prop][:count]
            body = struct.pack(">BII", 0, cap, len(algs))
            for a in algs:
                body += struct.pack(">HI", a, 0)
            return 0, body
    if mode == "nonce-fail" and cc == 0x17B:  # GetRandom
        return 0x101, b""  # TPM_RC_FAILURE
    if mode == "nonce-fail" and cc == 0x176:  # StartAuthSession
        return 0, struct.pack(">IH", 0x02000000, 32) + b"\x5a" * 32
    if cc == 0x17B:  # GetRandom
        size = struct.unpack(">H", command[10:12])[0]
        return 0, struct.pack(">H", size) + b"\x5a" * size
    if mode == "init-upgrade" and cc == 0x144:  # Startup
        return 0x12D, b""  # TPM_RC_UPGRADE
    if mode == "open-existing-fail" and cc == 0x144:  # Startup
        return 0x101, b""  # TPM_RC_FAILURE
    if mode == "session-handle" and cc == 0x176:  # StartAuthSession
        return 0, struct.pack(">IH", 0x40000009, 32) + b"\x5a" * 32
    if mode == "cap-selector" and cc == 0x17A:  # GetCapability
        return 0, struct.pack(">BI", 0, 0x7FFFFFFF)
    return 0, b""

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    print(listener.getsockname()[1], flush=True)
    conn, _ = listener.accept()
    with conn:
        while True:
            command = recv_command(conn)
            if command is None:
                break
            send_response(conn, *respond(command))
if mode in SIG_QUERIES and sig_queries != SIG_QUERIES[mode]:
    sys.exit("GetCapability queries: %d, expected %d" %
        (sig_queries, SIG_QUERIES[mode]))
PY
    server_pid=$!

    while ! read -r port < "$port_file" && [ $elapsed -lt 500 ] && \
            kill -0 "$server_pid" 2>/dev/null; do
        sleep 0.01
        elapsed=$((elapsed + 1))
    done
    rm -f "$port_file"
    if [ -z "$port" ]; then
        kill "$server_pid" 2>/dev/null
        wait "$server_pid" 2>/dev/null
        return 1
    fi

    TPM2_SWTPM_HOST=127.0.0.1 TPM2_SWTPM_PORT="$port" \
        "$UNIT_TEST" "--$mode"
    rc=$?
    if [ $rc -ne 0 ]; then
        kill "$server_pid" 2>/dev/null
    fi
    if ! wait "$server_pid"; then
        rc=1
    fi
    return $rc
}

# --- wolfSSL dependency resolution ---

# Send one command split by a pause longer than the server's 1 s Clock poll
# interval. The server must keep the connection and answer the command.
run_socket_pause_test() {
    command -v python3 >/dev/null 2>&1 || return 77
    python3 - "$1" <<'PY'
import socket
import struct
import sys
import time

def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise RuntimeError("unexpected EOF")
        data += chunk
    return data

get_random = struct.pack(">HIIH", 0x8001, 12, 0x17B, 8)
frame = struct.pack(">IBI", 8, 0, len(get_random)) + get_random
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), 10) as conn:
    conn.sendall(frame[:6])
    time.sleep(1.5)
    conn.sendall(frame[6:])
    size = struct.unpack(">I", recv_exact(conn, 4))[0]
    response = recv_exact(conn, size)
    recv_exact(conn, 4)
    if struct.unpack(">HI", response[:6])[1] != size:
        raise RuntimeError("malformed response")
    conn.sendall(struct.pack(">I", 20))  # TPM_SESSION_END
PY
}

find_wolfssl_options() {
    local base="$1"
    # Check both installed prefix (include/wolfssl/) and source tree (wolfssl/)
    if [ -f "$base/include/wolfssl/options.h" ]; then
        echo "$base/include/wolfssl/options.h"
    elif [ -f "$base/wolfssl/options.h" ]; then
        echo "$base/wolfssl/options.h"
    fi
}

check_wolfssl_options() {
    local base="$1"
    local opts_file
    opts_file=$(find_wolfssl_options "$base")
    [ -n "$opts_file" ] || return 1
    grep -q "^#define HAVE_PK_CALLBACKS" "$opts_file" && \
    grep -q "^#define WOLFSSL_KEY_GEN" "$opts_file" && \
    grep -q "^#define WOLFSSL_PUBLIC_MP" "$opts_file" && \
    grep -q "^#define WC_RSA_NO_PADDING" "$opts_file"
}

ensure_wolfssl() {
    local src

    # 1. Explicit WOLFSSL_PATH from environment
    if [ -n "$WOLFSSL_PATH" ] && check_wolfssl_options "$WOLFSSL_PATH"; then
        echo "  wolfSSL: using $WOLFSSL_PATH"
        return 0
    fi

    # 2. Reuse prior /tmp build
    src="/tmp/wolfssl-fwtpm"
    if [ -d "$src" ] && check_wolfssl_options "$src"; then
        WOLFSSL_PATH="$src"
        echo "  wolfSSL: using $WOLFSSL_PATH"
        return 0
    fi

    # 3. Check system install paths
    for src in /usr/local /usr /opt/homebrew /opt/local; do
        if check_wolfssl_options "$src"; then
            WOLFSSL_PATH="$src"
            echo "  wolfSSL: using system install at $WOLFSSL_PATH"
            return 0
        fi
    done

    echo "  wolfSSL not available with required options."
    echo "  Set WOLFSSL_PATH or install wolfSSL system-wide."
    echo "  Skipping TLS-dependent tests."
    return 1
}

# --- Cleanup ---

# Returns once the server has exited, so that it no longer writes its NV file
stop_fwtpm_server() {
    local spid i=0
    [ -f "$PID_FILE" ] || return 0
    spid="$(cat "$PID_FILE")"
    kill "$spid" 2>/dev/null
    # SHM-mode server may block on sem_wait, so force kill after 2s
    while kill -0 "$spid" 2>/dev/null && [ $i -lt 20 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    kill -9 "$spid" 2>/dev/null
    wait "$spid" 2>/dev/null
    rm -f "$PID_FILE"
}

cleanup() {
    if [ "$STARTED_SERVER" = "1" ] && [ -f "$PID_FILE" ]; then
        stop_fwtpm_server
        rm -f /tmp/fwtpm.shm
    fi
    rm -f /tmp/wolftpm_tls_ready_$$
}
trap cleanup EXIT

# --- Pre-flight checks ---

# Detect build options from wolftpm/options.h
IS_SWTPM_MODE=0
IS_FWTPM_MODE=0
HAS_GETENV=1
WOLFTPM_OPTIONS="$BUILD_DIR/wolftpm/options.h"
if [ -f "$WOLFTPM_OPTIONS" ]; then
    if grep -q "^#define WOLFTPM_SWTPM" "$WOLFTPM_OPTIONS"; then
        IS_SWTPM_MODE=1
    fi
    if grep -q "^#define WOLFTPM_FWTPM_BUILD" "$WOLFTPM_OPTIONS"; then
        IS_FWTPM_MODE=1
    fi
    if grep -q "^#define NO_GETENV" "$WOLFTPM_OPTIONS"; then
        HAS_GETENV=0
    fi
    IMPL_PCR=$(sed -n 's/^#define IMPLEMENTATION_PCR *\([0-9xXa-fA-F]*\).*/\1/p' \
        "$WOLFTPM_OPTIONS")
fi
IMPL_PCR=$((${IMPL_PCR:-24}))

# Determine mode
if [ $IS_FWTPM_MODE -eq 1 ]; then
    if [ ! -x "$FWTPM_SERVER" ]; then
        echo "fwtpm_server not built, skipping"
        exit 77
    fi
    if [ $IS_SWTPM_MODE -eq 1 ]; then
        echo "Mode: fwTPM + socket transport"
    else
        echo "Mode: fwTPM + TIS/SHM transport"
    fi
elif [ $IS_SWTPM_MODE -eq 1 ]; then
    echo "Mode: external TPM server (swtpm)"
else
    echo "No swtpm or fwtpm transport configured, skipping"
    exit 77
fi

# --- Resolve wolfSSL ---

echo "=== Resolving wolfSSL dependency ==="
if ! ensure_wolfssl; then
    echo "WARN: wolfSSL not available, TLS tests will be skipped"
    WOLFSSL_PATH=""
fi

# Check if the linked wolfSSL (system or WOLFSSL_PATH) has WC_RSA_NO_PADDING
# This is required for fwTPM RSA raw encrypt/decrypt operations
HAS_RSA_NO_PAD=0
for chk_path in "$WOLFSSL_PATH" "/usr/local"; do
    opts=$(find_wolfssl_options "$chk_path" 2>/dev/null)
    if [ -n "$opts" ] && grep -q "^#define WC_RSA_NO_PADDING" "$opts" 2>/dev/null; then
        HAS_RSA_NO_PAD=1
        break
    fi
done
if [ $HAS_RSA_NO_PAD -eq 0 ]; then
    echo "WARN: wolfSSL missing WC_RSA_NO_PADDING — skipping example tests"
    echo "      Rebuild wolfSSL with: CFLAGS=\"-DWC_RSA_NO_PADDING\""
    echo "      fwTPM requires WC_RSA_NO_PADDING for RSA encrypt/decrypt"
    SKIP_EXAMPLES=1
    SKIP_EXAMPLES_REASON="missing WC_RSA_NO_PADDING"
fi

# The examples and tpm2-tools tests use the resettable PCRs 16 to 23
if [ $IS_FWTPM_MODE -eq 1 ] && [ "$IMPL_PCR" -lt 24 ]; then
    SKIP_EXAMPLES=1
    SKIP_EXAMPLES_REASON="needs 24 PCRs, build has $IMPL_PCR"
fi

# --- Auto-detect feature flags for run_examples.sh ---

# Defaults (match run_examples.sh defaults)
WOLFCRYPT_ENABLE=${WOLFCRYPT_ENABLE:-1}
WOLFCRYPT_RSA=${WOLFCRYPT_RSA:-1}
WOLFCRYPT_ECC=${WOLFCRYPT_ECC:-1}
NO_FILESYSTEM=${NO_FILESYSTEM:-0}
NO_PUBASPRIV=${NO_PUBASPRIV:-0}
WOLFCRYPT_DEFAULT=${WOLFCRYPT_DEFAULT:-0}

# Detect from wolftpm/options.h
if [ -f "$WOLFTPM_OPTIONS" ] && grep -q "^#define WOLFTPM2_NO_WOLFCRYPT" "$WOLFTPM_OPTIONS"; then
    WOLFCRYPT_ENABLE=0
fi

# Detect from wolfSSL options.h (system-installed or WOLFSSL_PATH)
WOLFSSL_OPTS=""
for chk in /usr/local "$WOLFSSL_PATH"; do
    [ -z "$chk" ] && continue
    found=$(find_wolfssl_options "$chk" 2>/dev/null)
    if [ -n "$found" ]; then WOLFSSL_OPTS="$found"; break; fi
done

if [ -n "$WOLFSSL_OPTS" ]; then
    grep -q "^#define NO_RSA" "$WOLFSSL_OPTS" && WOLFCRYPT_RSA=0
    grep -q "^#define HAVE_ECC" "$WOLFSSL_OPTS" || WOLFCRYPT_ECC=0
    grep -q "^#define NO_FILESYSTEM" "$WOLFSSL_OPTS" && NO_FILESYSTEM=1
    grep -q "^#define WOLFSSL_PUBLIC_ASN_PRIV_KEY" "$WOLFSSL_OPTS" || NO_PUBASPRIV=1
    grep -q "^#define WOLFSSL_AES_CFB" "$WOLFSSL_OPTS" || WOLFCRYPT_DEFAULT=1
fi

# --- Determine port and start/detect server ---

# Default port (honor env var override)
FWTPM_PORT="${TPM2_SWTPM_PORT:-2321}"
FWTPM_PLAT_PORT=$((FWTPM_PORT + 1))

if [ $IS_FWTPM_MODE -eq 1 ]; then
    # --- fwTPM mode: we manage the server lifecycle ---

    # Check if a server is already running (e.g. started by CI)
    if [ $IS_SWTPM_MODE -eq 1 ] && check_port_in_use "$FWTPM_PORT"; then
        echo "Server already running on port $FWTPM_PORT"
        if [ $HAS_GETENV -eq 1 ]; then
            export TPM2_SWTPM_PORT="$FWTPM_PORT"
        fi
    else
        # Clean stale artifacts and start our own server
        rm -f "$BUILD_DIR/fwtpm_nv.bin" /tmp/fwtpm.shm
        rm -f "$BUILD_DIR/rsa_test_blob.raw" "$BUILD_DIR/ecc_test_blob.raw" \
              "$BUILD_DIR/keyblob.bin"
        rm -f "$BUILD_DIR"/certs/tpm-*-cert.pem "$BUILD_DIR"/certs/tpm-*-cert.csr
        rm -f "$BUILD_DIR"/certs/server-*-cert.pem "$BUILD_DIR"/certs/client-*-cert.pem

        # Clean up any stale PID files from prior crashed runs.
        # Validate the process is actually fwtpm_server before killing —
        # PIDs can be reused, and signalling an unrelated process would
        # cause collateral damage.
        for stale_pid_file in /tmp/fwtpm_check_*.pid; do
            [ -f "$stale_pid_file" ] || continue
            stale_pid="$(cat "$stale_pid_file" 2>/dev/null)"
            if [ -n "$stale_pid" ] && kill -0 "$stale_pid" 2>/dev/null; then
                stale_comm="$(ps -p "$stale_pid" -o comm= 2>/dev/null)"
                case "$stale_comm" in
                    fwtpm_server|*fwtpm_server*)
                        kill "$stale_pid" 2>/dev/null
                        sleep 0.3
                        ;;
                esac
            fi
            rm -f "$stale_pid_file"
        done

        FWTPM_PICK_PORT=0
        if [ $HAS_GETENV -eq 1 ] && [ $IS_SWTPM_MODE -eq 1 ]; then
            if [ "${FWTPM_USE_FIXED_PORT:-0}" != "1" ]; then
                FWTPM_PICK_PORT=1
            else
                echo "Using fixed port $FWTPM_PORT (namespace isolation)"
                export TPM2_SWTPM_PORT="$FWTPM_PORT"
            fi
        fi

        STARTED_SERVER=1
        : > /tmp/fwtpm_check_$$.log
        if [ $IS_SWTPM_MODE -eq 1 ]; then
            if ! start_fwtpm_server; then
                echo "FAIL: fwtpm_server failed to start on port $FWTPM_PORT"
                cat /tmp/fwtpm_check_$$.log
                exit 1
            fi
            echo "fwTPM server started (pid=$(cat "$PID_FILE"), port=$FWTPM_PORT)"
        else
            "$FWTPM_SERVER" > /tmp/fwtpm_check_$$.log 2>&1 &
            echo $! > "$PID_FILE"
            # TIS/SHM mode: wait for shared memory file
            elapsed=0
            while [ ! -f /tmp/fwtpm.shm ] && [ $elapsed -lt 500 ]; do
                sleep 0.01
                elapsed=$((elapsed + 1))
            done
            if ! kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
                echo "FAIL: fwtpm_server failed to start"
                cat /tmp/fwtpm_check_$$.log
                exit 1
            fi
            echo "fwTPM server started (pid=$(cat "$PID_FILE"), transport=SHM)"
        fi
    fi
else
    # --- swtpm-only mode: detect existing external TPM server ---

    if [ $HAS_GETENV -eq 1 ]; then
        export TPM2_SWTPM_PORT="$FWTPM_PORT"
    fi

    if ! check_port_in_use "$FWTPM_PORT"; then
        echo "No TPM server on port $FWTPM_PORT, skipping (start one with: tpm_server &)"
        exit 77
    fi
    echo "Using external TPM server on port $FWTPM_PORT"

    # Clean stale artifacts (NV state belongs to external server, don't touch it)
    rm -f "$BUILD_DIR/rsa_test_blob.raw" "$BUILD_DIR/ecc_test_blob.raw" \
          "$BUILD_DIR/keyblob.bin"
    rm -f "$BUILD_DIR"/certs/tpm-*-cert.pem "$BUILD_DIR"/certs/tpm-*-cert.csr
    rm -f "$BUILD_DIR"/certs/server-*-cert.pem "$BUILD_DIR"/certs/client-*-cert.pem
fi

# --- Run unit tests ---

if [ $IS_SWTPM_MODE -eq 1 ] && [ $HAS_GETENV -eq 1 ] && \
        [ -x "$UNIT_TEST" ]; then
    echo ""
    echo "=== Running mock TPM regressions ==="
    for mode in init-upgrade session-handle cap-selector nonce-fail \
            open-existing-fail sig-cap-full sig-cap-short sig-cap-mldsa \
            sig-cap-hash-mldsa sig-cap-no-mldsa sig-cap-alg-fail; do
        run_mock_tpm_test "$mode"
        rc=$?
        if [ $rc -eq 0 ]; then
            PASS=$((PASS + 1))
            echo "PASS: mock TPM $mode"
        elif [ $rc -eq 77 ]; then
            SKIP=$((SKIP + 1))
            echo "SKIP: mock TPM $mode (python3 unavailable)"
        else
            FAIL=$((FAIL + 1))
            echo "FAIL: mock TPM $mode"
        fi
    done
fi

if [ -x "$UNIT_TEST" ]; then
    echo ""
    echo "=== Running unit.test ==="
    cd "$BUILD_DIR"
    if TPM2_SWTPM_PORT="$FWTPM_PORT" "$UNIT_TEST"; then
        PASS=$((PASS + 1))
        echo "PASS: unit.test"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: unit.test"
    fi
else
    echo "SKIP: unit.test not found"
    SKIP=$((SKIP + 1))
fi

# --- fwTPM PCR reset locality (end-to-end) ---
# Both transports carry the command locality: the mssim/socket transport in its
# SEND_COMMAND framing, and the TIS/SHM transport via the ACCESS-register
# handshake driven by wolfTPM2_SetLocality. So this exercises the fwTPM's
# per-PCR locality enforcement end-to-end in either mode.
# Only run when we started our own fwtpm_server: these asserts encode the fwTPM
# per-PCR map, which differs from an external server (e.g. ibmswtpm2) that CI may
# have left listening on the port (which fwtpm_check.sh reuses).
FWTPM_RESET="$BUILD_DIR/examples/pcr/reset"
if [ "${STARTED_SERVER:-0}" -eq 1 ] && [ "$IMPL_PCR" -ge 24 ] && \
        [ -x "$FWTPM_RESET" ]; then
    echo ""
    echo "=== fwTPM PCR reset locality ==="
    cd "$BUILD_DIR"
    LOC_OK=1
    # PCR 20 resets at locality 2, PCR 17 at locality 4; both rejected at 0.
    TPM2_SWTPM_PORT="$FWTPM_PORT" "$FWTPM_RESET" 20 -loc=2 2>&1 \
        | grep -q "TPM2_PCR_Reset success" || LOC_OK=0
    TPM2_SWTPM_PORT="$FWTPM_PORT" "$FWTPM_RESET" 17 -loc=4 2>&1 \
        | grep -q "TPM2_PCR_Reset success" || LOC_OK=0
    TPM2_SWTPM_PORT="$FWTPM_PORT" "$FWTPM_RESET" 17 -loc=0 2>&1 \
        | grep -q "TPM2_PCR_Reset failed 0x907" || LOC_OK=0
    if [ $LOC_OK -eq 1 ]; then
        PASS=$((PASS + 1))
        echo "PASS: fwTPM PCR reset locality"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: fwTPM PCR reset locality"
    fi
fi

# --- Socket client pausing mid-command ---
if [ "${STARTED_SERVER:-0}" -eq 1 ] && [ $IS_SWTPM_MODE -eq 1 ]; then
    echo ""
    echo "=== fwTPM socket client pause ==="
    run_socket_pause_test "$FWTPM_PORT"
    rc=$?
    if [ $rc -eq 0 ]; then
        PASS=$((PASS + 1))
        echo "PASS: fwTPM socket client pause"
    elif [ $rc -eq 77 ]; then
        SKIP=$((SKIP + 1))
        echo "SKIP: fwTPM socket client pause (python3 unavailable)"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: fwTPM socket client pause"
    fi
fi

# --- Run examples ---

if [ $SKIP_EXAMPLES -eq 1 ]; then
    echo "SKIP: run_examples.sh ($SKIP_EXAMPLES_REASON)"
    SKIP=$((SKIP + 1))
elif [ -x "$RUN_EXAMPLES" ]; then
    echo ""
    echo "=== Running run_examples.sh ==="
    cd "$BUILD_DIR"
    if WOLFSSL_PATH="$WOLFSSL_PATH" TPM2_SWTPM_PORT="$FWTPM_PORT" \
        WOLFCRYPT_ENABLE="$WOLFCRYPT_ENABLE" \
        WOLFCRYPT_RSA="$WOLFCRYPT_RSA" \
        WOLFCRYPT_ECC="$WOLFCRYPT_ECC" \
        NO_FILESYSTEM="$NO_FILESYSTEM" \
        NO_PUBASPRIV="$NO_PUBASPRIV" \
        WOLFCRYPT_DEFAULT="$WOLFCRYPT_DEFAULT" \
        "$RUN_EXAMPLES"; then
        PASS=$((PASS + 1))
        echo "PASS: run_examples.sh"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: run_examples.sh"
        report_server_death
    fi
else
    echo "SKIP: run_examples.sh not found"
    SKIP=$((SKIP + 1))
fi

# --- Run tpm2-tools tests if available ---

# tpm2-tools speaks TCP TCTI (mssim/swtpm) only — TIS/SHM-only builds have no
# socket and must skip. Otherwise reuse our fwtpm_server on $FWTPM_PORT and
# call the script with --no-start. The script honors TPM2_SWTPM_PORT.
TPM2_TOOLS_SCRIPT="$SRC_DIR/scripts/tpm2_tools_test.sh"
if [ $IS_SWTPM_MODE -ne 1 ]; then
    echo "SKIP: tpm2-tools (requires --enable-swtpm for TCP socket transport)"
    SKIP=$((SKIP + 1))
elif [ $IS_FWTPM_MODE -eq 1 ] && [ "$IMPL_PCR" -lt 24 ]; then
    echo "SKIP: tpm2-tools (needs 24 PCRs, build has $IMPL_PCR)"
    SKIP=$((SKIP + 1))
elif [ -x "$TPM2_TOOLS_SCRIPT" ]; then
    echo ""
    echo "=== Running tpm2_tools_test.sh ==="
    cd "$BUILD_DIR"

    # Restart fwtpm_server with a clean NV file so the tpm2-tools tests get
    # isolated state. tpm2_clear is not enough — example NV indices created
    # in run_examples.sh (e.g. 0x1500001) are not always cleared by it.
    # Only restart if we actually started the server ourselves.
    if [ $STARTED_SERVER -eq 1 ]; then
        stop_fwtpm_server
        rm -f "$BUILD_DIR/fwtpm_nv.bin"
        echo "--- fwtpm_server restart for tpm2-tools ---" \
            >> /tmp/fwtpm_check_$$.log
        if ! start_fwtpm_server; then
            echo "FAIL: fwtpm_server restart failed before tpm2-tools tests"
            cat /tmp/fwtpm_check_$$.log
            FAIL=$((FAIL + 1))
            echo ""
            echo "=== fwTPM Integration Results: $PASS passed, $FAIL failed, $SKIP skipped ==="
            exit 1
        fi
    fi

    TPM2_SWTPM_PORT="$FWTPM_PORT" "$TPM2_TOOLS_SCRIPT" --no-start
    rc=$?
    if [ $rc -eq 0 ]; then
        PASS=$((PASS + 1))
        echo "PASS: tpm2_tools_test.sh"
    elif [ $rc -eq 77 ]; then
        SKIP=$((SKIP + 1))
        echo "SKIP: tpm2_tools_test.sh (tpm2-tools not installed)"
    else
        FAIL=$((FAIL + 1))
        echo "FAIL: tpm2_tools_test.sh (exit $rc)"
        report_server_death
    fi
else
    echo "SKIP: tpm2_tools_test.sh not found"
    SKIP=$((SKIP + 1))
fi

echo ""
echo "=== fwTPM Integration Results: $PASS passed, $FAIL failed, $SKIP skipped ==="

if [ $FAIL -gt 0 ]; then
    exit 1
fi
exit 0
