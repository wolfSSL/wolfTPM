# fwTPM Post-Quantum Support (TPM 2.0 v1.85)

The fwTPM implements the post-quantum additions from TCG TPM 2.0 Library Specification v1.85, using wolfCrypt's FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) modules. This brings post-quantum keys, signing, and key encapsulation to platforms that have no TPM silicon. The v1.85 support adds eight commands (see [Command Coverage](overview.md#command-coverage)). For the library-wide post-quantum view, see [Post-Quantum](../post-quantum.md).

Enable it with `--enable-pqc`, which the fwTPM build promotes to the full `--enable-v185`, at configure time. It is also auto-detected when `--enable-fwtpm` is built against a wolfCrypt that has both ML-DSA and ML-KEM available. Both flags set the internal `WOLFTPM_V185` macro that gates the implementation. Pass `--disable-pqc` to opt out when auto-detect would otherwise enable it.

## Algorithms

| Alg | Parameter Sets | Use |
|---|---|---|
| `TPM_ALG_MLKEM` (0x00A0) | ML-KEM-512 / 768 / 1024 | Key encapsulation (decrypt-only keys) |
| `TPM_ALG_MLDSA` (0x00A1) | ML-DSA-44 / 65 / 87 | Pure ML-DSA message signing |
| `TPM_ALG_HASH_MLDSA` (0x00A2) | HashML-DSA-44 / 65 / 87 | Pre-hashed ML-DSA signing |

## Commands

The eight v1.85 PQC commands live in `src/fwtpm/fwtpm_command.c`:

| Command | CC | Purpose |
|---|---|---|
| `TPM2_Encapsulate` | `0x000001A7` | ML-KEM encapsulation, returns sharedSecret and ciphertext |
| `TPM2_Decapsulate` | `0x000001A8` | ML-KEM decapsulation from ciphertext (requires USER auth) |
| `TPM2_SignSequenceStart` | `0x000001AA` | Begin a sign sequence |
| `TPM2_SignSequenceComplete` | `0x000001A4` | Finalize sign sequence with message buffer |
| `TPM2_VerifySequenceStart` | `0x000001A9` | Begin a verify sequence |
| `TPM2_VerifySequenceComplete` | `0x000001A3` | Finalize verify sequence, returns TPMT_TK_VERIFIED |
| `TPM2_SignDigest` | `0x000001A6` | One-shot digest sign (HashML-DSA, RSA or ECC) |
| `TPM2_VerifyDigestSignature` | `0x000001A5` | Verify digest signature |

## Primary Key Derivation

PQC primary keys follow the same deterministic derivation model as RSA and ECC: hierarchy seed and template, then a KDFa-derived seed, then FIPS 203 or FIPS 204 key expansion.

- **ML-DSA:** `KDFa(nameAlg, seed, "MLDSA", hashUnique)` gives a 32-byte Xi. `wc_MlDsaKey_MakeKeyFromSeed` turns that into the public key and the expanded private key. The wire format stores only the 32-byte Xi per TCG Part 2 Table 210.
- **HashML-DSA:** the label is `"HASH_MLDSA"`, with the same seed size and expansion.
- **ML-KEM:** `KDFa(nameAlg, seed, "MLKEM", hashUnique)` gives a 64-byte value (d followed by z). `wc_MlKemKey_MakeKeyWithRandom` turns that into the encapsulation and decapsulation keys. The wire format stores only the 64-byte seed per TCG Part 2 Table 206.

!!! note
    These label strings are an interpretation. TCG Part 4 v185, which would specify them normatively, is unpublished. They are subject to change if a later release candidate or Part 4 v185 prescribes different labels.

## Sign and Verify Sequences

Pure ML-DSA sequences are streamable on both sign and verify, so `TPM2_SequenceUpdate` is accepted. `TPM_RC_ONE_SHOT_SIGNATURE` applies to multi-pass schemes such as EdDSA, not to pure ML-DSA. A caller can also pass the whole message through the `buffer` parameter of `TPM2_SignSequenceComplete`. Verify sequences accumulate the message through `TPM2_SequenceUpdate`, because `TPM2_VerifySequenceComplete` has no buffer parameter.

HashML-DSA sequences (both sign and verify) use wolfCrypt's `wc_HashAlg` context to stream the message into the key's hash algorithm. `TPM2_SignSequenceComplete` finalizes the hash and calls `wc_MlDsaKey_SignCtxHash`.

Signature wire formats differ per spec Part 2 Table 217:

- **Pure ML-DSA:** `TPM2B_SIGNATURE_MLDSA`, laid out as `sigAlg + size + bytes`
- **HashML-DSA:** `TPMS_SIGNATURE_HASH_MLDSA`, laid out as `sigAlg + hashAlg + size + bytes`

## Buffer Constants

Under `WOLFTPM_V185`, buffers are lifted to fit ML-DSA-87 signatures (4627 bytes) and public keys (2592 bytes):

| Symbol | v1.38 | v1.85 |
|---|---|---|
| `FWTPM_MAX_COMMAND_SIZE` | 4096 | 8192 |
| `FWTPM_MAX_PUB_BUF` | 512 | 2720 |
| `FWTPM_MAX_DER_SIG_BUF` | 256 | 4736 |
| `FWTPM_MAX_KEM_CT_BUF` | n/a | 1600 |
| `FWTPM_TIS_FIFO_SIZE` | 4096 | 8192 |
| `FWTPM_NV_PUBAREA_EST` | 600 | 2720 |

These are the worst-case values. The defaults shrink at compile time to match the parameter sets wolfCrypt was built with. See "v1.85 Embedded RAM Impact" in [Building](building.md) for the per-parameter-set table.

## Classical Keys in the v1.85 Commands

The v1.85 commands also take classical keys. The sign commands take the scheme from the key and return `TPM_RC_SCHEME` when it is NULL.

| Command | Classical keys |
|---|---|
| `TPM2_SignSequenceStart`, `TPM2_SignSequenceComplete`, `TPM2_VerifySequenceStart`, `TPM2_VerifySequenceComplete` | RSA and ECC signing keys, and HMAC keys |
| `TPM2_SignDigest`, `TPM2_VerifyDigestSignature` | RSA and ECC signing keys. The digest has the size of the hash of the scheme. |
| `TPM2_Encapsulate`, `TPM2_Decapsulate` | ECC keys with an HKDF `kdf` (DHKEM, RFC 9180), when wolfCrypt is built with `HAVE_HKDF` |

## ML-KEM Salted Sessions

`TPM2_StartAuthSession` takes an ML-KEM `tpmKey`. The caller encapsulates to the key and sends the ciphertext as `encryptedSalt`, and both sides derive the salt from the shared secret with the label `SECRET`. ML-KEM parents protect the seed of `TPM2_Duplicate`, `TPM2_Import`, `TPM2_Rewrap` and `TPM2_MakeCredential` in the same way.

The key has to be a restricted decryption key, as for RSA and ECC. See [Restrictions](overview.md#restrictions).

## Limitations and Scope

- **External mu for ML-DSA.** wolfCrypt has no API to sign or verify a mu computed by the caller, so creating or loading an ML-DSA key with `allowExternalMu` set returns `TPM_RC_EXT_MU`. `TPM2_SignDigest` with a pure ML-DSA key returns `TPM_RC_ATTRIBUTES`; use the sign sequence, or a HashML-DSA key.
- **Private keys in `TPM2_LoadExternal`.** The private part of an ML-DSA, HashML-DSA or ML-KEM key is its seed. The fwTPM generates the key from the seed and returns `TPM_RC_BINDING` when the result is not the public key in `inPublic`.

## Test Coverage

`tests/fwtpm_unit_tests.c` includes ten PQC tests that exercise the full path:

- CreatePrimary for ML-KEM-768 and ML-DSA-65
- Full Encapsulate and Decapsulate round-trip (shared secret byte match)
- HashML-DSA SignDigest and VerifyDigestSignature round-trip
- Pure ML-DSA sign sequence and verify sequence round-trip
- Dual-source known-answer tests (NIST ACVP and wolfSSL internal vectors) for ML-DSA-44 verify, ML-DSA-44 keygen determinism, ML-KEM-512 encapsulation with pinned randomness, and ML-KEM-512 keygen determinism
- LoadExternal of a NIST ACVP ML-DSA-44 public key through the fwTPM handler

## See Also

- [Overview](overview.md)
- [Building](building.md)
- [Usage](usage.md)
- [SPDM Responder](spdm.md)
- [Post-Quantum (library-wide)](../post-quantum.md)
