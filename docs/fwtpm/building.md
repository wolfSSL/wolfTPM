# Building the fwTPM

This page covers how to build the fwTPM server, the configure options and compile defines that control it, and the compile-time macros that tune size and features. For what the fwTPM is, see the [Overview](overview.md).

## Prerequisites

wolfSSL must be built with TPM support, keygen, and `WC_RSA_NO_PADDING`:

```sh
cd wolfssl
./configure --enable-wolftpm --enable-pkcallbacks --enable-keygen CFLAGS="-DWC_RSA_NO_PADDING"
make
sudo make install
```

## Build the fwTPM Server

**Socket transport (SWTPM protocol, default for development):**

```sh
cd wolftpm
./configure --enable-fwtpm --enable-swtpm
make
```

This produces `src/fwtpm/fwtpm_server` and builds the wolfTPM client library with `WOLFTPM_SWTPM` for socket-based communication.

**TIS and shared-memory transport (for fwTPM HAL integration):**

```sh
./configure --enable-fwtpm --disable-swtpm
make
```

When `--enable-swtpm` is omitted, the build uses TIS shared-memory transport (`WOLFTPM_FWTPM_HAL`, `WOLFTPM_ADV_IO`) and compiles `fwtpm_tis.c` into the server.

**fwTPM server only (no client library or examples):**

```sh
./configure --enable-fwtpm-only --enable-swtpm
make
```

This builds only the `fwtpm_server` binary and skips `libwolftpm`, examples, and tests. It is useful for embedded targets that only need the TPM server.

**Debug build:**

```sh
./configure --enable-fwtpm --enable-swtpm --enable-debug
make
```

## Build Output

| Artifact | Description |
|----------|-------------|
| `src/fwtpm/fwtpm_server` | Standalone fwTPM server binary |
| `src/.libs/libwolftpm.*` | wolfTPM client library |

## Key Build Flags

| Configure Option | Effect |
|-----------------|--------|
| `--enable-fwtpm` | Build `fwtpm_server` binary (alongside client library) |
| `--enable-fwtpm-only` | Build only `fwtpm_server` (no client library, examples, or tests) |
| `--enable-swtpm` | Use SWTPM TCP socket transport (ports 2321 and 2322) |
| `--enable-fwtpm-nv-appendonly` | Append-only NV journal for write-once flash ports (off by default) |
| `--with-fwtpm-nv-key-file=PATH` | NV journal integrity key file of `fwtpm_server`, `FWTPM_NV_KEY_FILE` (default `fwtpm_nv.bin.key`, beside the journal; CMake `WOLFTPM_FWTPM_NV_KEY_FILE`). Move an existing key file to the new path before the first start (see [HAL and Porting](hal-and-porting.md#power-loss)) |
| `--enable-pqc` (the fwTPM build promotes it to `--enable-v185`) | TPM 2.0 v1.85 post-quantum support (see [Post-Quantum Support](post-quantum.md)) |
| `--enable-spdm` | SPDM responder (with `--enable-tcg` or `--enable-psk`; see [SPDM Responder](spdm.md)) |
| `--enable-fuzz` | Fuzzing build |
| `--enable-debug` | Enable debug logging |

| Compile Define | Set By |
|---------------|--------|
| `WOLFTPM_FWTPM` | Automatically set for the `fwtpm_server` target only |
| `WOLFTPM_SWTPM` | `--enable-swtpm` |
| `WOLFTPM_FWTPM_HAL` | `--enable-fwtpm --disable-swtpm` |
| `WOLFTPM_FWTPM_TIS` | `--enable-fwtpm --disable-swtpm` |
| `WOLFTPM_ADV_IO` | Set with `WOLFTPM_FWTPM_HAL` |
| `WOLFTPM_FWTPM_NV_APPEND_ONLY` | `--enable-fwtpm-nv-appendonly` (CMake `WOLFTPM_FWTPM_NV_APPEND_ONLY=yes`) |
| `WOLFTPM_FWTPM_TCG_TEST` | Manually (`CFLAGS=-DWOLFTPM_FWTPM_TCG_TEST`); off by default |
| `FWTPM_NV_FORMAT4` | Manually (`CFLAGS=-DFWTPM_NV_FORMAT4`); off by default. Keeps the NV journal of a custom NV HAL in format 4 and leaves the format 5 code out (see [HAL and Porting](hal-and-porting.md#journal-format-5)) |
| `FWTPM_NV_COMPAT_4_2` | `--enable-compat42` (CMake `WOLFTPM_COMPAT_4_2=yes`), or manually; off by default. NV state and private blobs that wolfTPM 4.2.0 reads, see [below](#compatibility-with-wolftpm-420) |
| `FWTPM_NV_FILE_NO_ATOMIC` | Manually (`CFLAGS=-DFWTPM_NV_FILE_NO_ATOMIC`); off by default. Writes the NV journal file in place instead of replacing it atomically (see [HAL and Porting](hal-and-porting.md#power-loss)) |
| `FWTPM_NO_PLATFORM_PORT` | Manually (`CFLAGS=-DFWTPM_NO_PLATFORM_PORT`); off by default. Socket transport without the platform port listener (see [Usage](usage.md#socket-transport-swtpm-default)) |
| `FWTPM_NV_PATH_MAX` | Manually (`CFLAGS=-DFWTPM_NV_PATH_MAX=n`); default 256. Longest path of the NV journal file with its terminator, when the file is replaced atomically (see [HAL and Porting](hal-and-porting.md#power-loss)) |
| `FWTPM_STATE_RESUME_REQUIRES_COUNTER` | Manually (`CFLAGS=-DFWTPM_STATE_RESUME_REQUIRES_COUNTER`); off by default. Refuses `TPM2_Startup(TPM_SU_STATE)` unless the NV HAL has a rollback counter and an integrity key (see [HAL and Porting](hal-and-porting.md#rollback-counter)) |

No vendor commands are registered by default. Define `WOLFTPM_FWTPM_TCG_TEST` to compile in the optional `TPM2_Vendor_TCG_Test` (`0x20000000`) echo command.

### Compatibility with wolfTPM 4.2.0

wolfTPM 4.2.0 does not read the state a default build writes: it drops RSA keys that are stored as one prime, and starts with fresh seeds over a format 5 journal. A build with `FWTPM_NV_COMPAT_4_2` writes what 4.2.0 reads, so a device can go back to it:

- It sets `FWTPM_NV_FORMAT4`, so a custom NV HAL has none of the power-loss safety, the commit seal and the rollback counter of format 5.
- It sets `FWTPM_FULL_POOLS` and keeps RSA private keys whole, in NV and in private blobs. Keys that are stored as primes are stored whole at the next save.
- It does not pad the authValue in a private blob, so the size of the blob tells its length, as in 4.2.0.
- It keeps ECC private keys whole in private blobs, and gives the initialization vector of a blob no size field.

A whole RSA key does not fit the 1350 byte responses of `--enable-smallstack`, so a fwTPM with both options keeps the full packet sizes. A client that is built on its own with `--enable-smallstack` needs `-DMAX_RESPONSE_SIZE=4096` in `CFLAGS` to create RSA child keys on it.

Choose it before the upgrade from 4.2.0. A custom HAL that a default build has already converted to format 5 is not converted back: the start fails and the journal is kept. NV state in a file can still be taken back: start a compat build on it, and let it save. Private blobs a default build has created do not load in 4.2.0.

## Command-Code Enforcement

A valid command code carries only the 16-bit index plus, for vendor commands, the V bit (`CC_VEND`, bit 29). Codes with any other reserved bit set, or codes not in the dispatch table, are rejected with `TPM_RC_COMMAND_CODE`. `TPM2_GetCapability(TPM_CAP_COMMANDS)` returns proper `TPMA_CC` values (index, handle attributes, and V bit, ordered by command code).

## Configuration Macros

All macros are compile-time overridable (for example `-DFWTPM_MAX_OBJECTS=8`).

| Macro | Default | Description |
|-------|---------|-------------|
| `FWTPM_MAX_COMMAND_SIZE` | 4096 | Maximum command and response buffer size (bytes) |
| `FWTPM_MAX_RANDOM_BYTES` | 48 | Maximum bytes per `GetRandom` call |
| `FWTPM_MAX_OBJECTS` | 3 (autoconf `fwtpm_server`: 7) | Maximum concurrently loaded transient objects |
| `FWTPM_MAX_PERSISTENT` | 8 | Maximum persistent objects (via `EvictControl`) |
| `FWTPM_MAX_PRIVKEY_DER` | 1280 (256 with `NO_RSA`) | Maximum DER-encoded private key size (bytes) |
| `FWTPM_MAX_ECC_PRIVKEY_DER` | 256 | Maximum DER-encoded ECC private key size (bytes); sizes the `EC_Ephemeral` key |
| `FWTPM_PRIVKEY_POOL_SIZE` | `(FWTPM_MAX_PERSISTENT + FWTPM_MAX_PRIMARY_CACHE) * 256 + 3 * FWTPM_MAX_PRIVKEY_DER` (`FWTPM_PRIVKEY_POOL_MAX` with `NO_RSA`) | Bytes shared by the private keys of the persistent objects and the primary cache, see [Static RAM](#static-ram) |
| `FWTPM_PRIVKEY_POOL_MAX` | `(FWTPM_MAX_PERSISTENT + FWTPM_MAX_PRIMARY_CACHE) * FWTPM_MAX_PRIVKEY_DER` | Value for `FWTPM_PRIVKEY_POOL_SIZE` that holds a key of the largest size for every persistent object and cache entry |
| `FWTPM_MAX_HASH_SEQ` | 4 | Maximum concurrent hash and HMAC sequences |
| `FWTPM_MAX_PRIMARY_CACHE` | 4 | Cached primary keys per hierarchy and template |
| `FWTPM_MAX_SESSIONS` | 4 | Maximum concurrent auth sessions |
| `FWTPM_MAX_COMMAND_CLIENTS` | 8 | Maximum concurrent command connections to the socket server; keep it well below `FD_SETSIZE`, which also covers the other descriptors the process has open |
| `FWTPM_MAX_NV_INDICES` | 16 | Maximum NV RAM index slots; omitted from `FWTPM_CTX` with `FWTPM_NO_NV` |
| `FWTPM_MAX_NV_DATA` | 2048 | Maximum data per NV index (bytes) |
| `FWTPM_NV_DATA_POOL_SIZE` | `4 * FWTPM_MAX_NV_DATA` | Bytes shared by the data of all NV indices, see [Static RAM](#static-ram) |
| `FWTPM_NV_DATA_POOL_MAX` | `FWTPM_MAX_NV_INDICES * FWTPM_MAX_NV_DATA` | Value for `FWTPM_NV_DATA_POOL_SIZE` that holds the largest data size for every NV index |
| `FWTPM_FULL_POOLS` | not defined | Size both pools at their `_MAX` value, see [Static RAM](#static-ram) |
| `FWTPM_RSA_KEYGEN_TRIES` | 4 | Attempts at an RSA key in `TPM2_Create` and `TPM2_CreateLoaded` when wolfCrypt finds no prime, which FIPS builds limit |
| `FWTPM_DA_DEFAULT_MAX_TRIES` | 32 | DA failed-auth count before lockout |
| `FWTPM_DA_DEFAULT_RECOVERY` | 600 | DA self-heal interval (seconds per try) |
| `FWTPM_DA_DEFAULT_LOCKOUT_RECOVERY` | 86400 | lockoutAuth recovery time (seconds) |
| `FWTPM_DA_MAX_TRIES_LIMIT` | 0xFFFFFFFF | Largest `maxTries` accepted from a command or the journal |
| `FWTPM_MAX_DATA_BUF` | 1024 | Internal buffer for general data |
| `FWTPM_MAX_INPUT_BUFFER` | `FWTPM_MAX_COMMAND_SIZE` - 1024 | Largest data buffer the hash, HMAC and sequence commands accept, reported as `TPM_PT_INPUT_BUFFER` |
| `FWTPM_MAX_PUB_BUF` | 512 | Internal buffer for public area, signatures |
| `FWTPM_MAX_DER_SIG_BUF` | 256 | Internal buffer for DER signatures, ECC points |
| `FWTPM_MAX_ATTEST_BUF` | 1024 | Internal buffer for attestation marshaling |
| `FWTPM_MAX_CMD_AUTHS` | 3 | Maximum authorization sessions per command (TPM spec hard cap) |
| `FWTPM_MAX_SENSITIVE_SIZE` | `FWTPM_MAX_PRIVKEY_DER + 128` | Maximum marshaled sensitive area (private key, auth, and nonce headroom) |
| `FWTPM_MAX_SIGN_SEQ` | 4 | Maximum concurrent v1.85 PQC sign and verify sequences |
| `FWTPM_MAX_SYM_KEY_SIZE` | 32 | Symmetric key buffer (sized for AES-256) |
| `FWTPM_MAX_HMAC_KEY_SIZE` | 64 | HMAC key buffer (sized for SHA-512 block) |
| `FWTPM_MAX_HMAC_DIGEST_SIZE` | 64 | HMAC output buffer (sized for SHA-512) |
| `FWTPM_CMD_PORT` | 2321 | Default TCP command port |
| `FWTPM_PLAT_PORT` | 2322 | Default TCP platform port |
| `FWTPM_SOCKET_MAX_LOCALITY` | 255 | Highest locality the socket transport accepts in `SEND_COMMAND`; 255 accepts all |
| `FWTPM_NV_FILE` | `"fwtpm_nv.bin"` | Default NV storage file path |
| `FWTPM_NV_KEY_FILE` | `FWTPM_NV_FILE ".key"` | Integrity key file of the `FWTPM_NV_FILE` journal (`--with-fwtpm-nv-key-file`) |
| `FWTPM_NV_MAX_WRITE_ALIGN` | 64 | Max append-only program granule in bytes (upper bound on a HAL's `writeAlign`); sizes the pending-granule buffer when `WOLFTPM_FWTPM_NV_APPEND_ONLY` is set |
| `FWTPM_PCR_BANKS` | 2 | Number of PCR banks (SHA-256 and SHA-384) |
| `FWTPM_PCR_SIZE` | 100 | Bytes of one PCR over all banks, each bank at its digest size (not overridable) |
| `FWTPM_TIS_BURST_COUNT` | 64 | TIS FIFO burst count (bytes per transfer) |
| `FWTPM_TIS_FIFO_SIZE` | 4096 | TIS command and response FIFO size |

### Stack and Heap Control

| Macro | Effect |
|-------|--------|
| `WOLFTPM_SMALL_STACK` | Use heap allocation for large stack objects |
| `WOLFTPM2_NO_HEAP` | Forbid heap allocation (all stack) |

!!! note
    `WOLFTPM_SMALL_STACK` and `WOLFTPM2_NO_HEAP` are mutually exclusive. Defining both is a compile error.

### Static RAM

All TPM state is in `FWTPM_CTX`, of which the integrator has one instance. Its size is fixed at compile time by the macros above. Most of it is storage for objects and NV indices:

| `FWTPM_CTX` member | Sized by | Holds |
|--------------------|----------|-------|
| Transient object slots | `FWTPM_MAX_OBJECTS` | Public area, names and auth of each loaded object, and a private key of `FWTPM_MAX_PRIVKEY_DER` bytes for each |
| Persistent object slots | `FWTPM_MAX_PERSISTENT` | Public area, names and auth of each persistent object |
| Primary cache | `FWTPM_MAX_PRIMARY_CACHE` | Public area of each cached primary key |
| Private key pool | `FWTPM_PRIVKEY_POOL_SIZE` | Private keys of the persistent objects and of the primary cache |
| NV index slots | `FWTPM_MAX_NV_INDICES` | Public area and auth of each NV index |
| NV data pool | `FWTPM_NV_DATA_POOL_SIZE` | Data of all NV indices |
| Command and response buffers | `FWTPM_MAX_COMMAND_SIZE` | One of each |
| PCR | `IMPLEMENTATION_PCR`, the hash algorithms built | Each bank at its own digest size |

**Pools.** A persistent object or a primary cache entry takes as many bytes of the private key pool as what is kept of its private key: one prime for an RSA key (128 bytes for RSA 2048, 256 for RSA 4096, see [Persistent RSA keys](#persistent-rsa-keys)), 120 to 170 for ECC P-256 and P-384, and the key or seed size for a symmetric, keyed-hash, ML-DSA or ML-KEM object. An NV index takes its `dataSize` from the NV data pool. Bytes of a deleted object or index are used again, and neither pool fragments.

When a pool has no room:

- `TPM2_EvictControl` returns `TPM_RC_NV_SPACE` and nothing is made persistent.
- `TPM2_NV_DefineSpace` and `TPM2_NV_DefineSpace2` return `TPM_RC_NV_SPACE` and no index is defined.
- `TPM2_CreatePrimary` succeeds and returns the key, but the key is not cached, so the next `TPM2_CreatePrimary` with that template derives it again from the seed.
- A journal that holds more keys or NV data than the pools of the running build is not loaded in part: `FWTPM_Init` fails and the journal is left as it is. A build with `DEBUG_WOLFTPM` prints a message that names `FWTPM_FULL_POOLS`. Build with that option, or with pool sizes that cover what the journal holds.

`TPM2_GetCapability` reports the limits of the build: `TPM_PT_HR_PERSISTENT_MIN` is the number of keys of `FWTPM_MAX_PRIVKEY_DER` bytes that fit the private key pool (at most `FWTPM_MAX_PERSISTENT`), `TPM_PT_HR_PERSISTENT_AVAIL` the number of such keys that still fit, and `TPM_PT_NV_COUNTERS_AVAIL` the number of counters that still fit. `TPM_PT_NV_INDEX_MAX` stays `FWTPM_MAX_NV_DATA`, which `FWTPM_NV_DATA_POOL_SIZE` may not be smaller than.

`FWTPM_FULL_POOLS` sizes both pools at `FWTPM_PRIVKEY_POOL_MAX` and `FWTPM_NV_DATA_POOL_MAX`, which is a key of `FWTPM_MAX_PRIVKEY_DER` bytes for every persistent object and cache entry and `FWTPM_MAX_NV_DATA` bytes for every NV index. Any journal the build can read then fits. A `FWTPM_PRIVKEY_POOL_SIZE` or `FWTPM_NV_DATA_POOL_SIZE` given explicitly takes precedence over it. A device whose journal may hold more than the default pools do needs this option, or pool sizes that cover what it holds. NV data are the usual reason: more than four NV indices of 2,048 bytes do not fit the default NV data pool.

#### Persistent RSA keys

The pool and the NV journal keep the prime p of a persistent or cached RSA key in place of the whole private key. A command that names a persistent RSA object by handle gets the whole key: it is derived from p and the public area before the handler runs, with `FwRsaComputeCRT`, and zeroized when the command ends. The keys are in `FWTPM_CTX`, which has `FWTPM_MAX_KEY_EXPAND` buffers of `FWTPM_MAX_PRIVKEY_DER` bytes for them. With `WOLFTPM_SMALL_STACK` they are on the heap instead, one buffer of `FWTPM_MAX_PRIVKEY_DER` bytes for each such object of the command, and the command returns `TPM_RC_MEMORY` with nothing changed when one cannot be allocated. No other build uses the heap for this. `TPM2_ReadPublic` does not use the key and skips this. A command has at most three object handles, which is what `FWTPM_MAX_KEY_EXPAND` is (not overridable). `TPM2_CreatePrimary` derives the key of a cached RSA primary the same way.

The one-prime form is used for a key only when deriving it from p gives the same private key byte for byte. Any other key is kept whole, as before, and takes its full size from the pool. Keys that the fwTPM generated or imported qualify, except those generated with a wolfCrypt built without `WC_RSA_BLINDING`.

A journal with whole RSA keys loads: `FWTPM_Init` converts each key that qualifies while it reads the journal, so eight persistent RSA 2048 keys take 1,024 bytes of the pool instead of about 9,500. The journal is not written by this. The next save of the object, or the next full save, writes the one-prime record. See [NV journal](hal-and-porting.md#nv-storage-hal-for-embedded-ports) for the record.

Cost, measured on an x86-64 host (wolfCrypt 5.9.1 with `sp_int`, `-O2`, average of 300 commands and of 100 starts, three runs each within 1%):

| Operation | Whole key | One prime |
|-----------|----------:|----------:|
| A command that names one persistent RSA 2048 object (`TPM2_Load` of a child under it, with the flush) | 0.49 ms | 0.97 ms |
| `FWTPM_Init` on a journal with eight persistent RSA 2048 keys | 3.9 ms while it converts them | 0.07 ms |

The difference per key is one run of `FwRsaComputeCRT`, 0.48 ms on that host, about half of one RSA 2048 private key operation there (1.01 ms).

**Measured `FWTPM_CTX` size.** `sizeof(FWTPM_CTX)` for Cortex-M33 with `arm-none-eabi-gcc` 13.2.1 `-Os` and the wolfCrypt settings of the STM32H5 example in wolftpm-examples (RSA up to 4096 bits, ECC P-256 and P-384, SHA-1, SHA-256, SHA-384 and SHA-512, no v1.85). Each row changes only what it names.

| Build | `FWTPM_CTX` (bytes) |
|-------|--------------------:|
| Default | 72,064 |
| `MAX_RSA_KEY_BITS=2048` | 60,544 |
| `NO_RSA` | 50,560 |
| `FWTPM_MAX_NV_DATA=512` | 65,920 |
| `FWTPM_MAX_NV_INDICES=8` | 70,784 |
| `FWTPM_MAX_PERSISTENT=4` | 67,344 |
| `FWTPM_MAX_PRIMARY_CACHE=2` | 70,224 |
| `FWTPM_NO_NV` | 61,296 |
| `MAX_RSA_KEY_BITS=2048`, `FWTPM_MAX_NV_INDICES=8`, `FWTPM_MAX_NV_DATA=1024`, `FWTPM_MAX_PERSISTENT=4`, `FWTPM_MAX_PRIMARY_CACHE=2` | 48,608 |
| The row above with `FWTPM_NV_DATA_POOL_SIZE=2048` | 46,560 |
| `FWTPM_PRIVKEY_POOL_SIZE=4096`, `FWTPM_NV_DATA_POOL_SIZE=2048` | 59,264 |
| `FWTPM_FULL_POOLS` | 116,608 |
| `WOLFTPM_SMALL_STACK` | 64,384 |
| v1.85 with ML-DSA-87 and ML-KEM-1024 | 127,936 |

`NO_RSA` leaves `MAX_RSA_KEY_BITS` at 4096 in this configuration, so the public areas keep their RSA-sized buffer; it removes the RSA private key storage only.

### Stack

`WOLFTPM_SMALL_STACK` moves the large locals of the command handlers and of the NV journal loader to the heap (`XMALLOC`, freed before the function returns). An allocation that fails is reported as `TPM_RC_MEMORY`, and while a journal is read it fails `FWTPM_Init` with the journal left as it is.

Measured for Cortex-M33 with `arm-none-eabi-gcc` 13.2.1 `-Os` from `-fstack-usage` and `-fcallgraph-info`, in the configuration of the table above. The figures are the frames of the wolfTPM functions only; the frames of the wolfCrypt functions they call come on top and depend on the wolfCrypt build.

| Build | Largest frame | Deepest chain of a command handler | Command dispatcher |
|-------|--------------:|-----------------------------------:|-------------------:|
| Default | 13,720 (`TPM2_Import`) | 28,104 (`TPM2_Import`) | 1,080 |
| `WOLFTPM_SMALL_STACK` | 912 (`TPM2_ContextSave`) | 1,992 (`TPM2_PolicySigned`) | 896 |

The dispatcher frame is in use while a handler runs, so the stack a command needs is the sum of the last two columns.

### v1.85 Embedded RAM Impact

Enabling `--enable-pqc` (or `--enable-v185`) lifts several internal buffers to accommodate PQC key and signature sizes. The defaults shrink automatically at compile time based on which ML-DSA and ML-KEM parameter sets wolfCrypt was built with (`WOLFSSL_NO_ML_DSA_44/65/87`; `WOLFSSL_NO_ML_KEM` and `WOLFSSL_NO_ML_KEM_512/768/1024`; and, when `WOLFSSL_MLKEM_KYBER` is enabled, `WOLFSSL_NO_KYBER512/768/1024`). Boards that only enable the smaller parameter sets get smaller buffers with no per-board override.

**Buffer sizes by enabled parameter set:**

| Macro | Classical | MLDSA-44 + MLKEM-512 | MLDSA-65 + MLKEM-768 | MLDSA-87 + MLKEM-1024 |
|----------------------------|------------|--------------------|--------------------|--------------------|
| `FWTPM_TIS_FIFO_SIZE`     | 4096 | 4096 | 8192 | 8192 |
| `FWTPM_MAX_COMMAND_SIZE`  | 4096 | 4096 | 8192 | 8192 |
| `FWTPM_MAX_PUB_BUF`       | 512  | 1440 | 2080 | 2720 |
| `FWTPM_MAX_DER_SIG_BUF`   | 256  | 2548 | 3437 | 4755 |
| `FWTPM_MAX_KEM_CT_BUF`    | n/a  | 832  | 1152 | 1632 |

Sizing logic lives in `wolftpm/fwtpm/fwtpm.h` (constants `FWTPM_MAX_MLDSA_SIG_SIZE`, `FWTPM_MAX_MLDSA_PUB_SIZE`, `FWTPM_MAX_MLKEM_CT_SIZE`, `FWTPM_MAX_MLKEM_PUB_SIZE`) and `wolftpm/fwtpm/fwtpm_tis.h` (FIFO size). The ML-DSA constants come from wolfCrypt's `WC_MLDSA_{44,65,87}_*_SIZE` macros. The ML-KEM constants are FIPS 203 spec values, because wolfCrypt's `WC_ML_KEM_*_SIZE` macros cannot be evaluated by the preprocessor.

The 8192 lifts on the FIFO and command buffers only apply when MLDSA-65 or MLDSA-87 is enabled, because their signatures do not fit a 4096-byte response with TPM headers. MLDSA-44-only and MLKEM-only v1.85 builds stay at 4096.

**Per-deployment override:** every macro above is still `#ifndef`-guarded, so a board can override individually on the compile line if the automatic default is wrong for its workload (for example `-DFWTPM_TIS_FIFO_SIZE=2048`).

**Heap versus stack:** building with `WOLFTPM_SMALL_STACK` moves the large per-call buffers off the stack into `XMALLOC` and `XFREE` regions. The PQC paths already use `FWTPM_DECLARE_BUF` and `FWTPM_ALLOC_BUF`, which respect this flag, so no source changes are required. `WOLFTPM2_NO_HEAP` is supported but pays the full stack cost, so pair it with the smallest PQC parameter set you can.

### Algorithm Feature Macros

These macros use wolfCrypt's existing compile-time options to control which cryptographic algorithms are available in `fwtpm_server`. If an algorithm is disabled, the corresponding TPM commands are excluded from the build.

| Macro | Default | Effect |
|-------|---------|--------|
| `NO_RSA` | not defined | Excludes RSA keygen, sign, verify, `RSA_Encrypt`, `RSA_Decrypt` |
| `HAVE_ECC` | defined | Enables ECC keygen, sign, verify, `ECDH_KeyGen`, `ECDH_ZGen`, `ECC_Parameters` |
| `HAVE_ECC384` | defined | Enables P-384 curve support |
| `HAVE_ECC521` or `HAVE_ALL_CURVES` | build-dependent | Enables P-521 when `MAX_ECC_KEY_BITS >= 521` provides 66-byte TPM ECC fields |
| `ECC_MIN_KEY_SZ` | wolfCrypt-defined | Excludes smaller curves from `ECC_Parameters` and `TPM_CAP_ECC_CURVES` |
| `NO_AES` | not defined | Excludes `EncryptDecrypt`, `EncryptDecrypt2`, AES parameter encryption |
| `WOLFSSL_SHA384` | defined | Enables SHA-384 PCR bank |

When an algorithm is disabled, commands that exclusively use that algorithm are removed from the dispatch table at compile time. Commands that support multiple algorithms (for example `CreatePrimary` and `Sign`) remain available but return `TPM_RC_ASYMMETRIC` for the disabled algorithm type.

### TPM Feature Group Macros

These fwTPM-specific macros disable entire groups of TPM 2.0 functionality to reduce code size on constrained targets.

| Macro | Default | Commands Excluded |
|-------|---------|-------------------|
| `FWTPM_NO_ATTESTATION` | not defined | `Quote`, `Certify`, `CertifyCreation`, `GetTime`, `NV_Certify`; also sets `FWTPM_NO_AUDIT` |
| `FWTPM_NO_AUDIT` | not defined | `SetCommandCodeAuditStatus`, `GetCommandAuditDigest`, `GetSessionAuditDigest`, and command and session audit tracking, with its `FWTPM_AUDIT_CMD_BYTES` bitmap of audited commands |
| `FWTPM_NO_NV` | not defined | `NV_DefineSpace`, `NV_UndefineSpace`, `NV_ReadPublic`, `NV_Write`, `NV_Read`, `NV_Extend`, `NV_Increment`, `NV_WriteLock`, `NV_ReadLock`, `NV_Certify`; also removes the in-memory NV index slots from `FWTPM_CTX` |
| `FWTPM_NO_POLICY` | not defined | `PolicyGetDigest`, `PolicyRestart`, `PolicyPCR`, `PolicyPassword`, `PolicyAuthValue`, `PolicyCommandCode`, `PolicyOR`, `PolicySecret`, `PolicyAuthorize`, `PolicyNV` |
| `FWTPM_NO_CREDENTIAL` | not defined | `MakeCredential`, `ActivateCredential` |
| `FWTPM_NO_DA` | not defined | `DictionaryAttackParameters`, `DictionaryAttackLockReset`, and all lockout accounting |
| `FWTPM_NO_PARAM_ENC` | not defined | Command and response parameter (XOR and AES-CFB) encryption support in sessions |
| `FWTPM_NO_KEY_MIGRATION` | not defined | `Import`, `Duplicate`, `Rewrap` |
| `FWTPM_NO_ECDH` | not defined | `ECDH_KeyGen`, `ECDH_ZGen`, `EC_Ephemeral`, `ZGen_2Phase`, `ECC_Parameters` (ECDSA sign and verify retained), plus the `ecEphemeral*` commit state in `FWTPM_CTX` |
| `FWTPM_NO_HASH_CMDS` | not defined | `Hash`, `HMAC`, `HMAC_Start`, `HashSequenceStart`, `SequenceUpdate`, `SequenceComplete`, `EventSequenceComplete`, and the `FWTPM_CTX` hash-sequence slots |
| `FWTPM_NO_CONTEXT` | not defined | `ContextSave`, `ContextLoad` (`FlushContext` retained), plus the per-boot context protection key and saved-context replay list in `FWTPM_CTX` |
| `FWTPM_NO_SYM_ENCRYPT` | not defined | `EncryptDecrypt`, `EncryptDecrypt2` |
| `FWTPM_NO_CLOCK` | not defined | `ReadClock`, `ClockSet`, `ClockRateAdjust` |
| `FWTPM_NO_ECC_ENCRYPT` | set automatically unless wolfSSL defines both `WOLFSSL_PUBLIC_ECC_ADD_DBL` and `HAVE_X963_KDF` | `ECC_Encrypt`, `ECC_Decrypt`. Both need the full ECDH shared point, so they use the same RNG-blinded multiplication as `ZGen_2Phase` and are disabled on the same terms rather than falling back to an unblinded multiply |
| `FWTPM_NO_ECSCHNORR` | set automatically unless wolfSSL defines `WOLFSSL_PUBLIC_ECC_ADD_DBL`, `WOLFSSL_PUBLIC_MP` and `ECC_SHAMIR`, or with `WOLFSSL_SP_MATH` | No command. EC Schnorr signing and verification return `TPM_RC_SCHEME` |
| `FWTPM_NO_ECDAA` | set automatically unless wolfSSL defines `WOLFSSL_PUBLIC_ECC_ADD_DBL` and `WOLFSSL_PUBLIC_MP` | `TPM2_Commit`, with its window of `FWTPM_SPLIT_MAX` (64) commits. ECDAA signing returns `TPM_RC_SCHEME` |
| `FWTPM_NO_READONLY` | not defined | `ReadOnlyControl`, the Version 184 Read-Only Mode enforcement in the dispatcher, the conditional NV checks, the `readOnly` bit of `TPMA_STARTUP_CLEAR`, and the `readOnly` field in `FWTPM_CTX`. The NV orderly-shutdown marker reverts to its shorter legacy form, though a marker written by a build that has Read-Only Mode is still accepted and its bit ignored |

Removing a command group also removes it from the `TPM2_GetCapability(TPM_CAP_COMMANDS)` advertisement and the `TPM_PT_TOTAL_COMMANDS` count, since both are derived from the dispatch table. When `WOLFTPM_MLDSA` is built, `SequenceUpdate` alone is retained under `FWTPM_NO_HASH_CMDS`, because ML-DSA verify sequences stream their message through it. `SequenceComplete` is not shared (ML-DSA sequences finalize through `TPM2_SignSequenceComplete` and `TPM2_VerifySequenceComplete`), so it is gated out with the rest of the hash commands rather than advertised as a command that can never succeed.

The `FWTPM_DA_USED_RETRY` macro (off by default) does not remove commands. It makes the server return `TPM_RC_RETRY` on the first DA-protected auth use after startup, emulating a real TPM persisting `daUsed`. See Dictionary Attack Protection in the [Overview](overview.md).

**Minimal build example.** There is no umbrella macro. Select the command groups to drop explicitly, so each is a deliberate choice. For example, to build a small ECC-only signing and NV fTPM (this set drops attestation and keeps `Sign`, `VerifySignature`, PCR, and NV):

```sh
./configure --enable-fwtpm --enable-swtpm \
    CFLAGS="-DNO_RSA \
        -DFWTPM_NO_POLICY -DFWTPM_NO_ATTESTATION -DFWTPM_NO_CREDENTIAL \
        -DFWTPM_NO_DA -DFWTPM_NO_PARAM_ENC -DFWTPM_NO_KEY_MIGRATION \
        -DFWTPM_NO_ECDH -DFWTPM_NO_HASH_CMDS -DFWTPM_NO_CONTEXT \
        -DFWTPM_NO_SYM_ENCRYPT -DFWTPM_NO_CLOCK -DFWTPM_NO_READONLY"
```

That set retains a core fTPM: `Startup`, `Shutdown`, `SelfTest`, `GetRandom`, `GetCapability`, the `PCR_*` commands, `Create`, `CreatePrimary`, `Load`, `ReadPublic`, `FlushContext`, `Sign`, `VerifySignature`, the `NV_*` commands, and session support (`StartAuthSession` and `Unseal`). Add `-DFWTPM_NO_NV` to also drop NV, or drop any `-DFWTPM_NO_*` above to keep that group. This ECC-only build is small enough to run as a soft-core fTPM on a constrained FPGA (see the MicroBlaze V example in the `wolftpm-examples` repository, which fits an ECC-only fTPM into about 192 KB of on-chip memory).

**Dependencies:**

- `FWTPM_NO_NV` also removes `NV_Certify`, even if `FWTPM_NO_ATTESTATION` is not set.
- `NO_RSA` implies no RSA attestation signatures. ECC-only attestation still works with `HAVE_ECC`.

## See Also

- [Overview](overview.md)
- [Usage](usage.md)
- [HAL and Porting](hal-and-porting.md)
- [Security](security.md)
- [Post-Quantum Support](post-quantum.md)
- [SPDM Responder](spdm.md)
