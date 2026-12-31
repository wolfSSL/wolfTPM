# Release Notes

This page tracks recent wolfTPM releases. It reproduces the two most recent releases from the repository ChangeLog. The complete history, back to the first release, is in [ChangeLog.md](https://github.com/wolfSSL/wolfTPM/blob/master/ChangeLog.md) at the top of the repository.

## wolfTPM Release 5.0.0 (Dec 31, 2026)

**Summary**

Major release with support for more TPMs and platforms, new TPM 2.0 commands,
lower memory use and many fixes. Most applications need no source changes.

New in this release:

* Client library: Infineon SLB9678 support, firmware update for the SLB9670
  family, PikeOS and application-supplied transports, TPM 2.0 v1.83 and v1.84
  commands, a Rust crate, and fixes for sessions and parameter encryption.
* Firmware TPM (fwTPM): behavior much closer to the TPM 2.0 reference, file
  storage that survives a power loss, and new ports for OP-TEE and an Arm EL2
  monitor.
* SPDM: the code now comes from the wolfSPDM library.
* FIPS: support for FIPS 140-3 wolfCrypt.
* Memory, measured on Cortex-M33 with `-Os`:
  - fwTPM context: 64,480 bytes, was 97,208 (34% less). With ML-DSA and ML-KEM:
    120,352 bytes, was 144,024 (16% less).
  - Largest client stack frame with small stack: 4,192 bytes, was 10,552.
  - New commands and checks add code: about 5% in the client library and 19% in
    the STM32H5 fwTPM example.

Upgrading the client library from 4.2.0:

* If you build wolfTPM from source together with your application, a normal
  build is all you need.
* An installed shared library has a new version and installs next to 4.2.0.
  Existing applications keep using the installed 4.2.0 until you rebuild them. A
  CMake library has no version in its name, so rebuild your applications with
  it.
* The version is new because some structures changed size:
  - RSA structures are smaller in builds for RSA keys above 2048 bits, to save
    memory. `WOLFTPM2_KEY` for the SLB9672 and SLB9673 is 764 bytes, was 1,276.
    `--enable-compat42` restores only these RSA sizes, so applications built
    with 4.2.0 still need a rebuild to use 5.0.0.
  - `DecodedX509`, and in some builds saved contexts and command lists, are
    larger, for new features.
* ECDH shared secrets are now padded to the curve size.

Upgrading the firmware TPM (fwTPM) from 4.2.0, if you run `fwtpm_server` or
build the fwTPM into a product:

* 5.0.0 loads the keys and data that 4.2.0 saved, and saves them in a new,
  smaller format. 4.2.0 cannot read all of it, so going back can lose keys.
* If you may want to go back, build the fwTPM with `--enable-compat42` before
  you upgrade (`-DWOLFTPM_COMPAT_4_2=yes` with CMake):
  - It keeps the 4.2.0 format, but uses more memory, and custom NV storage has
    no power-loss protection.
  - External NV indexes and Read-Only mode are lost in 4.2.0 even so.
* A damaged state file or a missing key file now stops the start, instead of
  creating a new TPM identity.

**Detail: client library and fwTPM**

* SPDM from wolfSPDM. For `--enable-spdm` in a git checkout, run
  `git submodule update --init` (PRs #617, #670, #708)
* FIPS 140-3: use salted sessions or auth values of at least 112 bits (PRs #700,
  #712, #721)
* Smaller stack use and optional name tables, `WOLFTPM_NO_STRINGS` (PR #610)
* Examples: `-aes` and `-xor` now encrypt, and `seal_nv` enforces its PCR policy
  for the owner too (PRs #607, #614, #633, #662, #665, #679, #707)
* Manual in `docs/`, CMake options for v1.85 and PQC, SBOM targets, Coverity and
  MISRA C fixes, and CI (PRs #612, #615, #616, #626, #635, #636, #637, #639,
  #645, #658, #681, #683, #701, #705, #711, #719, #720, #726, #727, #730)
* Not tested on hardware for this release: SLB9672, SLB9673 and TPMs over I2C

**Detail: client library**

* TPMs, platforms and commands (PRs #442, #594, #602, #607, #611, #623, #628,
  #638, #657, #680, #684, #690, #694, #719)
* Structure sizes, and `wolfTPM2_CheckAbi()` to compare them (PRs #646, #656,
  #693, #726)
* Changed behavior
  - `wolfTPM2_PCRGetDigest` hashes each PCR once in ascending order, and
    `wolfTPM2_StartSession` keeps a session set in slot 0 (PR #678)
  - Direct `TPM2_` calls that use a key without authorization, such as
    `TPM2_RSA_Encrypt`, need the key Name in slot 0 when a session encrypts
    (PR #678)
  - `wolfTPM2_ChangeAuthKey` refuses a persistent key, and more invalid
    arguments return `BAD_FUNC_ARG` (PRs #666, #672, #682, #725)
  - `wolfTPM2_Cleanup` sends no `TPM2_Shutdown` through the Linux kernel driver
    (PR #698), and the wolfHAL header is now `wolfHAL_board.h` (PR #587)
* Fixes
  - Some secrets were sent or returned in the clear although an encrypting
    session was set (PRs #642, #678)
  - Password and authValue policies had no effect on a session already set
    (PR #725)
  - `wolfTPM2_SignHash` signed only 32 bytes of the digest with an imported
    P-384 or P-521 key without a scheme (PR #731)
  - `TPM2_GetNonce` could deadlock with the crypto callback. Builds with threads
    but without thread-local storage still can (PR #731)
  - Other fixes (PRs #607, #618, #619, #620, #621, #630, #631, #634, #644, #660,
    #689, #704, #707, #718, #722)

**Detail: firmware TPM (fwTPM)**

* Ports, commands and storage (PRs #594, #623, #659, #669, #674, #682, #687,
  #692, #693, #696, #697, #698, #703, #706)
* Changed behavior
  - The server needs permission to create files next to the state file
    (PRs #685, #687)
  - Custom integrations: `get_integrity_key` gets the buffer size in `keySz` and
    its errors stop the start. Call `FWTPM_Clock_Update` every second if you do
    not use the server loop. More than four NV indexes of 2048 bytes need
    `FWTPM_FULL_POOLS` (PRs #656, #677, #691, #693)
  - Malformed commands, unsuitable key templates and weak Hash-ML-DSA pre-hashes
    are refused, and `TPM2_PCR_Allocate` takes effect at the next reset
    (PRs #607, #627, #677, #699, #717)
  - Error codes can carry a handle, parameter or session number, and the
    simulator cancel signals changed (PRs #677, #685, #686, #688, #696)
* Fixes that affect the fwTPM in 4.0.0 to 4.2.0
  - RSASSA with SHA-512 had a stack buffer overrun of 10 bytes (PR #655)
  - Policy sessions with an empty HMAC were accepted without the authValue, or
    when bound or salted (PRs #641, #724)
  - `TPM2_LoadExternal` accepted private keys marked `fixedTPM`, `fixedParent`
    or `restricted` (PR #723)
* Other fixes and alignment with the TPM 2.0 reference (PRs #613, #622, #629,
  #632, #640, #643, #661, #664, #665, #668, #676, #715, #725, #729)

## wolfTPM Release 4.2.0 (Sep 14, 2026)

**Summary**

Feature and maintenance release centered on TCG TPM 2.0 v1.85 specification
compliance in the firmware TPM (fwTPM), expanded post-quantum support, and new
platform backends. Highlights: a broad set of fwTPM v1.85 compliance fixes
(command attributes, PolicyAuthorize, context-blob authentication, NV
authorization, ticket HMAC ordering), plus SPDM responder corrections;
ML-DSA authentication for post-quantum TLS 1.3 and SealSQ QVault post-quantum
TPM support; wolfHAL I2C/SPI backends and NVIDIA Jetson Orin OP-TEE fwTPM
support; ST33 firmware-update corrections; transport and NV/hash performance
improvements; and extensive security hardening (Coverity, static analysis, and
negative tests).

**Detail**

* Firmware TPM (fwTPM) TCG v1.85 specification compliance
  - Command-code masking and vendor-bit return-code fix (PR #556)
  - Corrected auth-entry handling (PR #566)
  - PolicyAuthorize compliance fixes and corrected response codes for the
    keySign name ticket and approvedPolicy (PRs #567, #572)
  - Authenticate object context blobs on ContextSave/ContextLoad (PR #568)
  - Reject unsupported LoadExternal private types, fix creation-ticket HMAC
    ordering, and validate ML-DSA / ML-KEM templates in LoadExternal and
    CreateLoaded (PRs #573, #578)
  - Validate NV space authorization and report the v1.85 revision (PR #575)
  - Fix hierarchy and policy-authorization gaps and SPDM responder version
    negotiation (PR #577)
  - Correct command-attribute reporting and the verified-ticket HMAC algorithm
    (PR #579)
  - Additional TCG v1.85 fwTPM and SPDM compliance fixes (PR #584)
* Post-quantum and TLS
  - TPM-backed ML-DSA authentication for post-quantum TLS 1.3, with an example
    and tests (PR #559)
  - SealSQ QVault post-quantum TPM support (PR #570)
  - ML-KEM credential activation and ML-DSA quotes in the fwTPM (PR #592)
* New platform and HAL support
  - wolfHAL I2C and SPI backends, enabled with `--enable-wolfhal` and an
    application-supplied `board.h` (PR #562)
  - NVIDIA Jetson Orin (Tegra234) OP-TEE firmware TPM, reached through the
    Linux TPM kernel driver as `/dev/tpmrm0` (PR #576)
  - Finer per-command-group gating macros in the fwTPM (PR #574)
  - Caller-supplied policy authorization for firmware upgrade (PR #560)
* ST33 firmware update
  - Fix Generation 1 manifest size and refuse oversized commands (PR #583)
  - Select ST33 field-upgrade commands from the TPM command set (PR #586)
* Performance
  - Reuse transport connections and reduce NV-write and hash-cache overhead
    (PR #563)
* Security hardening (Coverity, static analysis, input validation)
  - Harden the crypto callback, ASN.1 parsing, parameter encryption, and
    marshalling, with negative tests (PR #551)
  - Bound the TPM2 response decrypt-parameter size, zeroize primary-key auth,
    and expand marshalling/import test coverage (PR #555)
  - Guard a tainted PCR-select copy in the fwTPM properties path (PR #558)
  - Fix a fwTPM response buffer overflow and an SPDM clear-frame command bypass
    (PR #561)
  - Harden wolfTPM2 PCR/hash wrapper validation (PR #554)
  - Strengthen TPM input validation and memory handling (PR #565)
  - Fix a wolfCrypt refcount race in P521 primary derivation and a policy-session
    authorization bypass (PR #571)
  - Harden PCR policy bounds checks (PR #581)
  - Harden wolfTPM validation and data handling (PR #582)
  - Harden fwTPM protocol handling and SPDM authentication (PR #588)
  - Make fwTPM state changes transactional and harden PolicyPCR and
    private-blob wrapping (PR #593)
  - Additional Coverity fixes across the TPM bounds and configuration paths,
    including bounded fwTPM child-blob copies, a guarded public-name buffer
    allocation, and restricted unsealed-output file permissions
    (PRs #591, #595, #603, #605)
  - Harden fwTPM key derivation and command validation (PR #596)
  - Fix TPM2 core key-import parsing and response handling and improve core
    zeroization and robustness (PRs #597, #600)
  - Harden error handling and secret zeroization in the examples, SPI transfer,
    and SPDM version parsing (PRs #598, #599, #604)
  - Reject truncated fwTPM Rewrap input, require bound authorization for policy
    sessions over empty-policy objects, bind the full keyed-hash secret into the
    public name, fail public-area parsing on overflow, normalize the TIS
    locality return, and clear residual request bytes from the shared command
    buffer (PR #608)
* Build fixes
  - Fix AES_BLOCK_SIZE undeclared under OPENSSL_COEXIST wolfSSL (PR #552)
  - Fix an edge-case build with TIS lock and no wolfCrypt (PR #564)
  - Fix the --enable-pqc build with --disable-wolfcrypt (PR #606)
  - Refresh the expired wolfSSL example CA certificates and add a refresh
    script (PR #601)
* Documentation and licensing
  - Add contribution guidance (CONTRIBUTING.md) (PR #569)
  - GPLv2 exception to the base GPLv3 license: wolfTPM combined with U-Boot
    from Cisco Systems, Inc. may be licensed under GPLv2 (PR #557)

## Full History

Older releases are not repeated here. See `ChangeLog.md` in the repository root for every release.

## See Also

- [Testing and CI](testing.md)
- [SBOM and Compliance](sbom-and-compliance.md)
- [API Reference](api-reference.md)
