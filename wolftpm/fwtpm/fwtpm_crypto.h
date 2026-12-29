/* fwtpm_crypto.h
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfTPM.
 *
 * wolfTPM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfTPM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

#ifndef _FWTPM_CRYPTO_H_
#define _FWTPM_CRYPTO_H_

#ifdef WOLFTPM_FWTPM

#include <wolftpm/fwtpm/fwtpm.h>
#include <wolftpm/tpm2_crypto.h>

#ifndef WOLFTPM2_NO_WOLFCRYPT
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/hmac.h>
#ifndef NO_RSA
#include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef HAVE_ECC
#include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifdef FWTPM_HAVE_X25519
#include <wolfssl/wolfcrypt/curve25519.h>
#endif
#ifndef NO_AES
#include <wolfssl/wolfcrypt/aes.h>
#endif
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

#ifdef __cplusplus
    extern "C" {
#endif

/* --- Small utility helpers --- */

enum wc_HashType FwGetWcHashType(UINT16 hashAlg);
#ifndef NO_RSA
int FwGetMgfType(UINT16 hashAlg);
#endif

/* hashUnique = H(sensitiveCreate.data || unique_bytes) for primary derivation.
 * Returns the digest size, TPM_RC_MEMORY on allocation failure, or 0 for any
 * other error. */
int FwComputeHashUnique(TPMI_ALG_HASH nameAlg,
    const byte* sensData, int sensDataSz,
    const byte* uniqueData, int uniqueDataSz,
    byte* hashOut);

/* unique of a KEYEDHASH or SYMCIPHER object from its sensitive area. Returns
 * as FwComputeHashUnique does. */
int FwComputeSymUnique(const TPMT_PUBLIC* pub,
    const byte* seed, int seedSz, const byte* key, int keySz,
    byte* uniqueOut);

/* Derive symmetric primary key via KDFa (KEYEDHASH / SYMCIPHER) */
TPM_RC FwDeriveSymmetricPrimaryKey(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    const char* label, byte* keyOut, int keySz);

/* --- Object/NV name computation --- */

int FwComputeObjectName(FWTPM_Object* obj);

byte* FwGetHierarchySeed(FWTPM_CTX* ctx, UINT32 hierarchy);

int FwComputeProofValue(FWTPM_CTX* ctx, UINT32 hierarchy,
    TPMI_ALG_HASH hashAlg, byte* proofOut, int proofSize);

/* Compute ticket HMAC per Part 2 Sec.10.6.5 Eq (5):
 *   hmac = HMAC(proof(hierarchy), ticketTag || data || metadata)
 * Pass metadata=NULL/0 for tags whose TPMU_TK_VERIFIED_META is empty. */
int FwComputeTicketHmac(FWTPM_CTX* ctx, UINT32 hierarchy,
    TPMI_ALG_HASH hashAlg, UINT16 ticketTag,
    const byte* data, int dataSz,
    const byte* metadata, int metadataSz,
    byte* hmacOut, int* hmacOutSz);

int FwAppendTicket(FWTPM_CTX* ctx, TPM2_Packet* rsp,
    UINT16 ticketTag, UINT32 hierarchy, TPMI_ALG_HASH hashAlg,
    const byte* data, int dataSz,
    const byte* metadata, int metadataSz);

int FwAppendCreationHashAndTicket(FWTPM_CTX* ctx, TPM2_Packet* rsp,
    UINT32 hierarchy, TPMI_ALG_HASH nameAlg,
    int cdStart, int cdSize,
    const byte* objName, int objNameSz);

/* --- ECC curve helpers --- */

#ifdef HAVE_ECC
int FwGetWcCurveId(UINT16 tpmCurve);
#endif

int FwGetEccKeySize(UINT16 tpmCurve);

/* --- X25519 --- */

#ifdef FWTPM_HAVE_X25519
/* The private key of an X25519 object is its scalar, in the little-endian
 * order of RFC 7748, and not DER as for the other curves. */
#define FwIsX25519(pub) ((pub)->type == TPM_ALG_ECC && \
    (pub)->parameters.eccDetail.curveID == TPM_ECC_CURVE_25519)

/* 0 for an X25519 key whose private key is not a 32-byte scalar. For objects
 * read back from NV or a saved context. */
#define FwX25519StoredOk(pub, privKeySize) (!FwIsX25519(pub) || \
    (privKeySize) == 0 || (privKeySize) == CURVE25519_KEYSIZE)

TPM_RC FwX25519CheckPoint(const TPMS_ECC_POINT* point);
TPM_RC FwX25519GenerateKey(WC_RNG* rng, TPMS_ECC_POINT* pubOut,
    byte* priv, int privBufSz, int* privSz);
TPM_RC FwX25519DerivePrimaryKey(TPMT_PUBLIC* tmpl, const byte* seed,
    const byte* sensData, UINT16 sensDataSz, WC_RNG* rng,
    TPMS_ECC_POINT* pubOut, byte* priv, int privBufSz, int* privSz);
TPM_RC FwX25519KeyFromScalar(const TPMT_PUBLIC* pub, const byte* scalar,
    word32 scalarSz, WC_RNG* rng, byte* priv, int privBufSz, int* privSz);
TPM_RC FwX25519SharedSecret(WC_RNG* rng, const byte* priv, int privSz,
    const TPMS_ECC_POINT* peer, byte* z, word32* zSz);
#endif /* FWTPM_HAVE_X25519 */

/* --- Key generation --- */

#ifndef NO_RSA
#ifdef WOLFSSL_KEY_GEN
TPM_RC FwGenerateRsaKey(WC_RNG* rng,
    int keyBits, UINT32 exponent,
    TPM2B_PUBLIC_KEY_RSA* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz);
#endif /* WOLFSSL_KEY_GEN */
#endif /* !NO_RSA */

#ifdef HAVE_ECC
TPM_RC FwGenerateEccKey(WC_RNG* rng,
    UINT16 curveId,
    TPMS_ECC_POINT* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz);
#endif /* HAVE_ECC */

/* --- Seed-based primary key derivation (TPM 2.0 Part 1 Section 26) --- */

#ifdef HAVE_ECC
TPM_RC FwDeriveEccPrimaryKey(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    UINT16 curveId, WC_RNG* rng, TPMS_ECC_POINT* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz);
#endif

#ifndef NO_RSA
#ifdef WOLFSSL_KEY_GEN
TPM_RC FwDeriveRsaPrimaryKey(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    int keyBits, UINT32 exponent, WC_RNG* rng,
    TPM2B_PUBLIC_KEY_RSA* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz);
#endif /* WOLFSSL_KEY_GEN */
#endif /* !NO_RSA */

#ifdef WOLFTPM_V185
/* v1.85 PQC primary-key derivation.
 * KDFa labels used here (interpretation — Part 4 v185 is unpublished
 * so these may change if the final normative text differs):
 *   "MLDSA"       for TPM_ALG_MLDSA (Pure ML-DSA)
 *   "HASH_MLDSA"  for TPM_ALG_HASH_MLDSA (pre-hash variant)
 *   "MLKEM"       for TPM_ALG_MLKEM
 * The derived seed is fed into FIPS 203/204 deterministic keygen.
 * Private key on the wire is the seed itself (32 B Xi / 64 B d||z)
 * per TCG v1.85 Part 2 Tables 206 and 210. */
TPM_RC FwDeriveMldsaPrimaryKeySeed(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    const char* label, byte* seedXiOut);

TPM_RC FwDeriveMlkemPrimaryKeySeed(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    byte* seedDZOut);

TPM_RC FwGenerateMldsaKey(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi,
    TPM2B_PUBLIC_KEY_MLDSA* pubOut);

TPM_RC FwGenerateMlkemKey(TPMI_MLKEM_PARAMETER_SET parameterSet,
    const byte* seedDZ,
    TPM2B_PUBLIC_KEY_MLKEM* pubOut);

/* v1.85 ML-KEM Encapsulate / Decapsulate (Part 3 Sec.14.10, Sec.14.11).
 * Decapsulate regenerates the keypair from the 64-byte stored seed; no
 * expanded private key is persisted. */
TPM_RC FwEncapsulateMlkem(WC_RNG* rng,
    TPMI_MLKEM_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLKEM* pubIn,
    TPM2B_SHARED_SECRET* sharedSecretOut,
    TPM2B_KEM_CIPHERTEXT* ciphertextOut);

TPM_RC FwDecapsulateMlkem(TPMI_MLKEM_PARAMETER_SET parameterSet,
    const byte* seedDZ,
    const byte* ctBuf, UINT16 ctSize,
    TPM2B_SHARED_SECRET* sharedSecretOut);

/* v1.85 ECC DHKEM Encapsulate/Decapsulate per Part 2 Sec.12.2.3.5 +
 * RFC 9180 Sec.4.1. Curve must be paired with HKDF hash:
 * P-256/SHA256 (kem_id 0x0010), P-384/SHA384 (0x0011), P-521/SHA512 (0x0012).
 * Mismatched pairings return TPM_RC_KDF. */
TPM_RC FwEncapsulateEcdhDhkem(WC_RNG* rng,
    const TPMT_PUBLIC* recipPub, TPMI_ALG_HASH kdfHash,
    TPM2B_SHARED_SECRET* sharedSecretOut,
    TPM2B_KEM_CIPHERTEXT* ciphertextOut);

TPM_RC FwDecapsulateEcdhDhkem(WC_RNG* rng, const FWTPM_Object* recipObj,
    TPMI_ALG_HASH kdfHash,
    const byte* ctBuf, UINT16 ctSize,
    TPM2B_SHARED_SECRET* sharedSecretOut);

/* v1.85 ML-DSA sign/verify helpers. Sign helpers rebuild the keypair
 * deterministically from the stored 32-byte xi seed (no expanded private
 * key persisted). Verify helpers import the public-key bytes. */
TPM_RC FwSignMldsaMessage(WC_RNG* rng,
    TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi,
    const byte* context, int contextSz,
    const byte* msg, int msgSz,
    TPM2B_MLDSA_SIGNATURE* sigOut);

TPM_RC FwVerifyMldsaMessage(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLDSA* pubIn,
    const byte* context, int contextSz,
    const byte* msg, int msgSz,
    const byte* sig, int sigSz);

TPM_RC FwSignMldsaMu(WC_RNG* rng,
    TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi, const byte* mu, int muSz,
    TPM2B_MLDSA_SIGNATURE* sigOut);

TPM_RC FwVerifyMldsaMu(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLDSA* pubIn,
    const byte* mu, int muSz, const byte* sig, int sigSz);

int FwMldsaPreHashStrong(TPMI_MLDSA_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH hashAlg);

TPM_RC FwSignMldsaHash(WC_RNG* rng,
    TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi,
    const byte* context, int contextSz,
    TPMI_ALG_HASH hashAlg,
    const byte* digest, int digestSz,
    TPM2B_MLDSA_SIGNATURE* sigOut);

TPM_RC FwVerifyMldsaHash(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLDSA* pubIn,
    const byte* context, int contextSz,
    TPMI_ALG_HASH hashAlg,
    const byte* digest, int digestSz,
    const byte* sig, int sigSz);
#endif /* WOLFTPM_V185 */

/* --- Key wrapping --- */

int FwComputePublicName(TPMT_PUBLIC* pub, TPM2B_NAME* name);

int FwDeriveWrapKey(FWTPM_CTX* ctx, const FWTPM_Object* parent,
    const TPM2B_NAME* name,
    byte* aesKey, byte* macKey);

int FwMarshalSensitive(byte* buf, int bufSz,
    UINT16 sensitiveType, const TPM2B_AUTH* auth, int authPadSz,
    const byte* privKeyDer, int privKeyDerSz,
    const TPM2B_DIGEST* seedValue);

int FwMarshalSensitiveStd(byte* buf, int bufSz,
    UINT16 sensitiveType, const TPM2B_AUTH* auth,
    const TPM2B_DIGEST* seedValue,
    const byte* sensData, int sensDataSz);

int FwUnmarshalSensitive(const byte* buf, int bufSz,
    UINT16* sensitiveType, TPM2B_AUTH* auth,
    byte* privKeyDer, int* privKeyDerSz,
    TPM2B_DIGEST* seedValue);

int FwWrapPrivate(FWTPM_CTX* ctx, FWTPM_Object* parent, WC_RNG* rng,
    const TPM2B_NAME* name,
    UINT16 sensitiveType, const TPM2B_AUTH* auth,
    const byte* privKeyDer, int privKeyDerSz,
    const TPM2B_DIGEST* seedValue,
    TPM2B_PRIVATE* outPriv);
int FwWrapPrivateStored(FWTPM_CTX* ctx, FWTPM_Object* parent, WC_RNG* rng,
    const TPM2B_NAME* name,
    UINT16 sensitiveType, const TPM2B_AUTH* auth,
    const byte* privKeyDer, int privKeyDerSz,
    const TPM2B_DIGEST* seedValue,
    TPM2B_PRIVATE* outPriv);

int FwUnwrapPrivate(FWTPM_CTX* ctx, FWTPM_Object* parent,
    const TPM2B_NAME* name,
    const TPM2B_PRIVATE* inPriv,
    UINT16* sensitiveType, TPM2B_AUTH* auth,
    byte* privKeyDer, int* privKeyDerSz,
    TPM2B_DIGEST* seedValue);

/* --- Context blob wrap/unwrap (ContextSave/Load) --- */

#ifndef FWTPM_NO_CONTEXT
/* Domain-separation tag bound into the blob MAC so an object blob cannot be
 * verified through the session path or vice versa. */
#define FWTPM_CTX_TYPE_SESSION 0x01
#define FWTPM_CTX_TYPE_OBJECT  0x02
#define FWTPM_CTX_TYPE_SEQUENCE 0x03

int FwWrapContextBlob(FWTPM_CTX* ctx, UINT64 seq, byte ctxType,
    const byte* plain, int plainSz,
    byte* out, int outBufSz, int* outSz);
int FwUnwrapContextBlob(FWTPM_CTX* ctx, UINT64 seq, byte ctxType,
    const byte* in, int inSz,
    byte* out, int outBufSz, int* outSz);
#endif /* !FWTPM_NO_CONTEXT */

/* --- Seed encrypt/decrypt --- */

TPM_RC FwDecryptSeed(FWTPM_CTX* ctx,
    const FWTPM_Object* keyObj,
    const byte* encSeedBuf, UINT16 encSeedSz,
    const byte* oaepLabel, int oaepLabelSz,
    const char* kdfLabel,
    byte* seedBuf, int seedBufSz, int* seedSzOut);

TPM_RC FwEncryptSeed(FWTPM_CTX* ctx,
    const FWTPM_Object* keyObj,
    const byte* oaepLabel, int oaepLabelSz,
    const char* kdfLabel,
    byte* seedBuf, int seedBufSz, int* seedSzOut,
    byte* encSeedBuf, int encSeedBufSz, int* encSeedSzOut);

/* --- Import helpers --- */

TPM_RC FwImportVerifyAndDecrypt(
    TPMI_ALG_HASH parentNameAlg,
    const byte* hmacKeyBuf, int digestSz,
    const byte* aesKey, int symKeySz,
    const byte* nameBuf, int nameSz,
    const byte* dupBuf, UINT16 dupSz,
    byte* plainSens, int plainSensBufSz, int* plainSensSzOut);

TPM_RC FwImportParseSensitive(
    const byte* plainSens, int plainSensSz,
    UINT16* sensType, TPM2B_AUTH* importedAuth,
    const byte** seedOut, UINT16* seedSzOut,
    UINT16* primeSzOut, byte* primeBuf, int primeBufSz);

TPM_RC FwImportReconstructKey(
    const TPM2B_PUBLIC* objectPublic, UINT16 sensType,
    const byte* primeBuf, UINT16 primeSz,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSzOut,
    WC_RNG* rng);

/* --- Key import from DER/Public --- */

#ifndef NO_RSA
int FwImportRsaKeyFromDer(const FWTPM_Object* obj, RsaKey* key);
int FwImportRsaPubFromPublic(const TPMT_PUBLIC* pub, RsaKey* key);
int FwImportRsaKey(const FWTPM_Object* obj, RsaKey* key);
int FwRsaComputeCRT(RsaKey* rsaKey, WC_RNG* rng);
int FwRsaPrimeFromModulus(RsaKey* rsaKey);
TPM_RC FwRsaKeyFromPrime(const TPMT_PUBLIC* pub,
    const byte* prime, word32 primeSz, int primeIsP,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSzOut,
    WC_RNG* rng);
int FwRsaDerToPrime(const byte* der, int derSz, WC_RNG* rng,
    byte* prime, int* primeSz);
int FwGetRsaPadding(UINT16 scheme);
int FwGetRsaHashOid(UINT16 hashAlg);
#endif /* !NO_RSA */

#ifdef HAVE_ECC
int FwImportEccKeyFromDer(const FWTPM_Object* obj, ecc_key* key);
TPM_RC FwEccKeyFromScalar(const TPMT_PUBLIC* pub,
    const byte* scalar, word32 scalarSz,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSzOut,
    WC_RNG* rng);
int FwEccDerToScalar(const byte* der, int derSz, byte* scalar, int* scalarSz);
TPM_RC FwEccImportUnsigned(ecc_key* key, const byte* x, word32 xSz,
    const byte* y, word32 ySz, const byte* d, word32 dSz, int wcCurve);
TPM_RC FwEccCheckBinding(ecc_key* key, WC_RNG* rng);
int FwImportEccPubFromPublic(const TPMT_PUBLIC* pub, ecc_key* key);
int FwImportEccKey(const FWTPM_Object* obj, ecc_key* key);
#if !defined(FWTPM_NO_ZGEN_2PHASE) || !defined(FWTPM_NO_ECC_ENCRYPT)
int FwEccSharedPoint(ecc_key* priv, ecc_key* peer, WC_RNG* rng,
    byte* xBuf, word32* xSz, byte* yBuf, word32* ySz);
#endif
#endif /* HAVE_ECC */

#ifndef FWTPM_NO_ECDAA
/* TPM2_Commit points: the command P1, the response K, L and E */
typedef struct FwCommitPoints {
    TPM2B_ECC_POINT P1;
    TPM2B_ECC_POINT K;
    TPM2B_ECC_POINT L;
    TPM2B_ECC_POINT E;
} FwCommitPoints;

TPM_RC FwEccCommit(FWTPM_CTX* ctx, FWTPM_Object* obj, FwCommitPoints* pts,
    const byte* s2, UINT16 s2Sz, const byte* y2, UINT16 y2Sz,
    UINT16* counter);
#endif

/* --- Sign/Verify --- */

TPM_RC FwSignDigestAndAppend(FWTPM_CTX* ctx, FWTPM_Object* obj,
    UINT16 sigScheme, UINT16 sigHashAlg, UINT16 count,
    const byte* digest, int digestSz, TPM2_Packet* rsp);

TPM_RC FwVerifySignatureCore(FWTPM_Object* obj,
    const byte* digest, int digestSz, const TPMT_SIGNATURE* sig);

/* --- NV name computation --- */

#ifndef FWTPM_NO_NV
int FwComputeNvName(FWTPM_NvIndex* nv, byte* buf, UINT16* sz);
#endif /* !FWTPM_NO_NV */

/* --- Attestation helpers --- */

void FwResolveSignScheme(FWTPM_Object* obj, UINT16* sigScheme,
    UINT16* sigHashAlg);

TPM_RC FwCheckSignScheme(const FWTPM_Object* obj, UINT16 sigScheme,
    UINT16 sigHashAlg);

#ifndef FWTPM_NO_ATTESTATION
TPM_RC FwBuildAttestResponse(FWTPM_CTX* ctx, TPM2_Packet* rsp,
    UINT16 cmdTag, FWTPM_Object* sigObj, UINT16 sigScheme, UINT16 sigHashAlg,
    UINT16 count, const TPM2B_DATA* qualifyingData,
    byte* attestBuf, int attestSize);

TPM_RC FwSignAttest(FWTPM_CTX* ctx, FWTPM_Object* obj,
    UINT16 sigScheme, UINT16 sigHashAlg,
    UINT16 count, const TPM2B_DATA* qualifyingData,
    const byte* attestBuf, int attestSz,
    TPM2_Packet* rsp);
#endif /* !FWTPM_NO_ATTESTATION */

/* --- Credential helpers --- */

#ifndef FWTPM_NO_CREDENTIAL
TPM_RC FwCredentialDeriveKeys(
    TPMI_ALG_HASH nameAlg,
    const byte* seed, int seedSz,
    const byte* name, int nameSz,
    byte* symKey, int symKeySz,
    byte* hmacKey, int hmacKeySz);

TPM_RC FwCredentialWrap(
    const byte* symKey, int symKeySz,
    const byte* hmacKey, int hmacKeySz,
    TPMI_ALG_HASH nameAlg,
    const byte* credential, UINT16 credSz,
    const byte* name, int nameSz,
    byte* encCred, int encCredBufSz, word32* encCredSz,
    byte* outerHmac);

TPM_RC FwCredentialUnwrap(
    const byte* symKey, int symKeySz,
    const byte* hmacKey, int hmacKeySz,
    TPMI_ALG_HASH nameAlg,
    const byte* blobBuf, UINT16 blobSz,
    const byte* name, int nameSz,
    byte* credOut, int credBufSz, UINT16* credSzOut);
#endif /* !FWTPM_NO_CREDENTIAL */

/* --- Response helpers (defined in fwtpm_command.c, used by attestation) --- */

int FwRspParamsBegin(TPM2_Packet* rsp, UINT16 cmdTag);
void FwRspParamsEnd(TPM2_Packet* rsp, int paramSzPos);

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFTPM_FWTPM */

#endif /* _FWTPM_CRYPTO_H_ */
