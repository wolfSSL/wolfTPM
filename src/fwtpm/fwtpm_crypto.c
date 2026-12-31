/* fwtpm_crypto.c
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

/* fwTPM Cryptographic Helpers
 * Shared cryptographic operations extracted from fwtpm_command.c:
 * hashing, key generation, key wrapping, signing/verification,
 * import/export, attestation, and credential helpers.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_types.h>

#ifdef WOLFTPM_FWTPM

#include <wolftpm/tpm2_packet.h>
#include <wolftpm/tpm2_param_enc.h>
#include <wolftpm/fwtpm/fwtpm.h>
#include <wolftpm/fwtpm/fwtpm_nv.h>
#include <wolftpm/fwtpm/fwtpm_crypto.h>

#include <stdio.h>
#include <string.h>

/* fwTPM requires wolfCrypt for all cryptographic operations */
#ifdef WOLFTPM2_NO_WOLFCRYPT
    #error "fwTPM requires wolfCrypt. Do not use --disable-wolfcrypt with --enable-fwtpm."
#endif

#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/random.h>
#ifndef NO_RSA
#include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef HAVE_ECC
#include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifndef NO_AES
#include <wolfssl/wolfcrypt/aes.h>
#endif
#include <wolfssl/wolfcrypt/hmac.h>
#ifdef WOLFTPM_PQC
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

/* ================================================================== */
/* Small utility helpers                                               */
/* ================================================================== */

/* Wrapper to avoid -Werror=bad-function-cast with TPM2_GetHashType */
enum wc_HashType FwGetWcHashType(UINT16 hashAlg)
{
    int ret;

    ret = TPM2_GetHashType(hashAlg);
    return (enum wc_HashType)ret;
}

#ifndef NO_RSA
int FwGetMgfType(UINT16 hashAlg)
{
    switch (hashAlg) {
    #ifndef NO_SHA
        case TPM_ALG_SHA1:   return WC_MGF1SHA1;
    #endif
    #ifdef WOLFSSL_SHA512
        case TPM_ALG_SHA512: return WC_MGF1SHA512;
    #endif
    #ifdef WOLFSSL_SHA384
        case TPM_ALG_SHA384: return WC_MGF1SHA384;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256) && \
        defined(WC_MGF1SHA3_256)
        case TPM_ALG_SHA3_256: return WC_MGF1SHA3_256;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384) && \
        defined(WC_MGF1SHA3_384)
        case TPM_ALG_SHA3_384: return WC_MGF1SHA3_384;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512) && \
        defined(WC_MGF1SHA3_512)
        case TPM_ALG_SHA3_512: return WC_MGF1SHA3_512;
    #endif
        case TPM_ALG_SHA256: return WC_MGF1SHA256;
        default:             return WC_MGF1NONE;
    }
}
#endif /* !NO_RSA */

/* Compute hashUnique = H_nameAlg(sensitiveCreate.data || unique_bytes).
 * Per TPM 2.0 Part 1 Section 26.1: used as context for primary key derivation.
 * Returns digest size on success, 0 on error. */
int FwComputeHashUnique(TPMI_ALG_HASH nameAlg,
    const byte* sensData, int sensDataSz,
    const byte* uniqueData, int uniqueDataSz,
    byte* hashOut)
{
    int rc = 0;
    enum wc_HashType wcHash = FwGetWcHashType(nameAlg);
    int hSz = TPM2_GetHashDigestSize(nameAlg);

    if (hSz > 0) {
        FWTPM_DECLARE_VAR(hCtx, wc_HashAlg);
        FWTPM_ALLOC_VAR(hCtx, wc_HashAlg);
        if (rc == 0) {
            rc = wc_HashInit(hCtx, wcHash);
        }
        if (rc == 0 && sensData != NULL && sensDataSz > 0) {
            rc = wc_HashUpdate(hCtx, wcHash, sensData, (word32)sensDataSz);
        }
        if (rc == 0 && uniqueData != NULL && uniqueDataSz > 0) {
            rc = wc_HashUpdate(hCtx, wcHash, uniqueData, (word32)uniqueDataSz);
        }
        if (rc == 0) {
            rc = wc_HashFinal(hCtx, wcHash, hashOut);
        }
        if (rc != TPM_RC_MEMORY) {
            wc_HashFree(hCtx, wcHash);
        }
        FWTPM_FREE_VAR(hCtx);
        if (rc == 0) {
            return hSz;
        }
        if (rc == TPM_RC_MEMORY) {
            return rc;
        }
    }
    return 0;
}

/* Compute unique of a KEYEDHASH or SYMCIPHER object as the reference
 * implementation does: HMAC_nameAlg(seedValue, key) for a restricted
 * decryption key, H_nameAlg(seedValue || key) otherwise. An object that has
 * no seedValue keeps the plain digest of its key.
 * Returns digest size on success, TPM_RC_MEMORY or 0 on error. */
int FwComputeSymUnique(const TPMT_PUBLIC* pub,
    const byte* seed, int seedSz, const byte* key, int keySz,
    byte* uniqueOut)
{
    int hSz = TPM2_GetHashDigestSize(pub->nameAlg);
    int rc;

    if (seedSz > 0 &&
            (pub->objectAttributes & TPMA_OBJECT_restricted) != 0 &&
            (pub->objectAttributes & TPMA_OBJECT_decrypt) != 0) {
        if (hSz <= 0) {
            return 0;
        }
        rc = TPM2_HmacCompute(pub->nameAlg, seed, (word32)seedSz,
            key, (word32)keySz, NULL, 0, uniqueOut, NULL);
        if (rc == MEMORY_E) {
            return (int)TPM_RC_MEMORY;
        }
        return (rc == 0) ? hSz : 0;
    }
    return FwComputeHashUnique(pub->nameAlg, seed, seedSz, key, keySz,
        uniqueOut);
}

/* Derive a symmetric primary key from hierarchy seed via KDFa.
 * Per TPM 2.0 Part 1 Section 26.1:
 *   key = KDFa(nameAlg, seed, label, hashUnique, NULL, keySz*8)
 * label is "KEYEDHASH" or "SYMCIPHER" depending on type.
 * Returns TPM_RC_SUCCESS or error. */
TPM_RC FwDeriveSymmetricPrimaryKey(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    const char* label, byte* keyOut, int keySz)
{
    int kdfRet;

    kdfRet = TPM2_KDFa_ex(nameAlg, seed, FWTPM_SEED_SIZE,
        label, hashUnique, (UINT32)hashUniqueSz,
        NULL, 0, keyOut, (UINT32)keySz);
    if (kdfRet != keySz) {
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

/* ================================================================== */
/* Object/NV name computation                                          */
/* ================================================================== */

/** \brief Compute TPM object name: nameAlg(2) || Hash(marshaledPublicArea).
 *  Stores result in obj->name. */
int FwComputePublicName(TPMT_PUBLIC* pub, TPM2B_NAME* name)
{
    int rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_BUF(pubBuf, FWTPM_MAX_PUB_BUF);
    TPM2_Packet tmpPkt;
    int pubSz;
    enum wc_HashType wcHash;
    int digestSz;

    FWTPM_ALLOC_BUF(pubBuf, FWTPM_MAX_PUB_BUF);

    if (rc == 0) {
        /* Marshal public area into temp buffer */
        XMEMSET(&tmpPkt, 0, sizeof(tmpPkt));
        tmpPkt.buf = pubBuf;
        tmpPkt.pos = 0;
        tmpPkt.size = (int)FWTPM_MAX_PUB_BUF;
        TPM2_Packet_AppendPublicArea(&tmpPkt, pub);
        pubSz = tmpPkt.pos;

        wcHash = FwGetWcHashType(pub->nameAlg);
        digestSz = TPM2_GetHashDigestSize(pub->nameAlg);
        if (tmpPkt.overflow) {
            /* An append that does not fit is skipped, so a short buffer
             * names a partial area: two keys could share one Name. */
            rc = TPM_RC_FAILURE;
        }
        else if (wcHash == WC_HASH_TYPE_NONE || digestSz == 0) {
            rc = TPM_RC_HASH;
        }
    }

    if (rc == 0) {
        /* name = nameAlg(2 bytes big-endian) || Hash(publicArea) */
        name->size = 2 + digestSz;
        FwStoreU16BE(name->name, pub->nameAlg);
        rc = wc_Hash(wcHash, pubBuf, pubSz, name->name + 2, digestSz);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    FWTPM_FREE_BUF(pubBuf);
    return rc;
}

int FwComputeObjectName(FWTPM_Object* obj)
{
    return FwComputePublicName(&obj->pub, &obj->name);
}

/** \brief Get hierarchy seed pointer for a given hierarchy handle.
 *  \return Pointer to seed bytes, or NULL for unknown hierarchy. */
byte* FwGetHierarchySeed(FWTPM_CTX* ctx, UINT32 hierarchy)
{
    switch (hierarchy) {
        case TPM_RH_OWNER:
            return ctx->ownerSeed;
        case TPM_RH_ENDORSEMENT:
            return ctx->endorsementSeed;
        case TPM_RH_PLATFORM:
            return ctx->platformSeed;
        case TPM_RH_NULL:
            return ctx->nullSeed;
        default:
            return NULL;
    }
}

/** \brief Derive proof value from hierarchy seeds via KDFa.
 *  New endorsement state uses both SPS and EPS so Clear changes the proof
 *  without changing endorsement primary keys. Legacy state keeps the
 *  original EPS-only derivation until Clear or ChangeEPS.
 *  Used for HMAC-based ticket verification (Hash, Sign, VerifySignature). */
int FwComputeProofValue(FWTPM_CTX* ctx, UINT32 hierarchy,
    TPMI_ALG_HASH hashAlg, byte* proofOut, int proofSize)
{
    byte* seed = FwGetHierarchySeed(ctx, hierarchy);
    int rc;
    if (seed == NULL) {
        return TPM_RC_FAILURE;
    }
    if (hierarchy == TPM_RH_ENDORSEMENT &&
            ctx->endorsementProofVersion != 0) {
        rc = TPM2_KDFa_ex(hashAlg, ctx->ownerSeed, FWTPM_SEED_SIZE,
            "PROOF", ctx->endorsementSeed, FWTPM_SEED_SIZE,
            NULL, 0, proofOut, proofSize);
    }
    else {
        rc = TPM2_KDFa_ex(hashAlg, seed, FWTPM_SEED_SIZE,
            "PROOF", NULL, 0, NULL, 0, proofOut, proofSize);
    }
    if (rc != proofSize) {
        return TPM_RC_FAILURE;
    }
    return 0;
}

/** \brief Compute ticket HMAC per Part 2 Sec.10.6.5 Eq (5):
 *    hmac = HMAC(proof(hierarchy), ticketTag || data || metadata)
 * Pass metadata=NULL and metadataSz=0 for ticket types whose
 * TPMU_TK_VERIFIED_META is empty (HASHCHECK, VERIFIED, CREATION,
 * MESSAGE_VERIFIED, AUTH_*). */
int FwComputeTicketHmac(FWTPM_CTX* ctx, UINT32 hierarchy,
    TPMI_ALG_HASH hashAlg, UINT16 ticketTag,
    const byte* data, int dataSz,
    const byte* metadata, int metadataSz,
    byte* hmacOut, int* hmacOutSz)
{
    byte proof[TPM_MAX_DIGEST_SIZE];
    byte tagBytes[2];
    int proofSz = TPM2_GetHashDigestSize(hashAlg);
    FWTPM_DECLARE_VAR(hmacCtx, Hmac);
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int rc = 0;
    int hmacInit = 0;

    FWTPM_ALLOC_VAR(hmacCtx, Hmac);

    if (proofSz <= 0) {
        FWTPM_FREE_VAR(hmacCtx);
        return TPM_RC_HASH;
    }

    tagBytes[0] = (byte)(ticketTag >> 8);
    tagBytes[1] = (byte)(ticketTag);

    if (rc == 0) {
        rc = FwComputeProofValue(ctx, hierarchy, hashAlg, proof, proofSz);
    }
    if (rc == 0) {
        rc = wc_HmacInit(hmacCtx, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
        }
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(hmacCtx, (int)wcHash, proof, (word32)proofSz);
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmacCtx, tagBytes, 2);
    }
    if (rc == 0 && dataSz > 0) {
        rc = wc_HmacUpdate(hmacCtx, data, (word32)dataSz);
    }
    if (rc == 0 && metadataSz > 0) {
        rc = wc_HmacUpdate(hmacCtx, metadata, (word32)metadataSz);
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmacCtx, hmacOut);
    }
    if (hmacInit) {
        wc_HmacFree(hmacCtx);
    }

    if (rc == 0) {
        *hmacOutSz = proofSz;
    }
    else if (rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }

    TPM2_ForceZero(proof, sizeof(proof));
    FWTPM_FREE_VAR(hmacCtx);
    return rc;
}

/** \brief Compute and append a ticket (TPMT_TK_*) to a response packet.
 *  Per Part 2 Sec.10.6.5 Eq (5):
 *    hmac = HMAC(proofValue, ticketTag || data || metadata)
 *  ticketTag is bound into the HMAC so two different ticket types over the
 *  same data can't be substituted. metadata (selected on tag per
 *  TPMU_TK_VERIFIED_META) is also bound when non-empty — for
 *  TPM_ST_DIGEST_VERIFIED that is the 2-byte sigHashAlg.
 *  Wire format: ticketTag || hierarchy || metadata || hmacSize || hmac.
 *  For NULL hierarchy, appends a NULL ticket (digest size = 0). */
int FwAppendTicket(FWTPM_CTX* ctx, TPM2_Packet* rsp,
    UINT16 ticketTag, UINT32 hierarchy, TPMI_ALG_HASH hashAlg,
    const byte* data, int dataSz,
    const byte* metadata, int metadataSz)
{
    byte ticketHmac[TPM_MAX_DIGEST_SIZE];
    int ticketHmacSz = 0;
    int rc;

    if (hierarchy == TPM_RH_NULL) {
        /* Part 2 Sec.10.6.5: every NULL Verified/Hashcheck Ticket is the
         * 3-tuple <tag, TPM_RH_NULL, 0x0000>. TPMU_*_META bytes (e.g.
         * the metaAlg field on TPM_ST_DIGEST_VERIFIED) are omitted when
         * hierarchy == TPM_RH_NULL — the ticket carries no semantic
         * binding to discriminate. */
        TPM2_Packet_AppendU16(rsp, ticketTag);
        TPM2_Packet_AppendU32(rsp, TPM_RH_NULL);
        TPM2_Packet_AppendU16(rsp, 0);
        (void)metadata;
        (void)metadataSz;
        return TPM_RC_SUCCESS;
    }

    rc = FwComputeTicketHmac(ctx, hierarchy, hashAlg, ticketTag,
        data, dataSz, metadata, metadataSz,
        ticketHmac, &ticketHmacSz);
    if (rc == 0) {
        TPM2_Packet_AppendU16(rsp, ticketTag);
        TPM2_Packet_AppendU32(rsp, hierarchy);
        if (metadataSz > 0) {
            TPM2_Packet_AppendBytes(rsp, (byte*)metadata, metadataSz);
        }
        TPM2_Packet_AppendU16(rsp, (UINT16)ticketHmacSz);
        TPM2_Packet_AppendBytes(rsp, ticketHmac, ticketHmacSz);
    }
    TPM2_ForceZero(ticketHmac, sizeof(ticketHmac));
    return rc;
}

/** \brief Compute creationHash from serialized creationData in response buffer,
 *  append creationHash(TPM2B) + creationTicket(TPMT_TK_CREATION) to response. */
int FwAppendCreationHashAndTicket(FWTPM_CTX* ctx, TPM2_Packet* rsp,
    UINT32 hierarchy, TPMI_ALG_HASH nameAlg,
    int cdStart, int cdSize,
    const byte* objName, int objNameSz)
{
    byte creationHash[TPM_MAX_DIGEST_SIZE];
    byte ticketData[TPM_MAX_DIGEST_SIZE + sizeof(TPM2B_NAME)];
    int chSz = TPM2_GetHashDigestSize(nameAlg);
    int ticketDataSz = 0;
    int hashRc = 0;

    if (chSz > 0) {
        hashRc = wc_Hash(FwGetWcHashType(nameAlg),
            rsp->buf + cdStart, cdSize, creationHash, chSz);
        if (hashRc != 0) {
            return TPM_RC_FAILURE;
        }
    }
    TPM2_Packet_AppendU16(rsp, (UINT16)chSz);
    if (chSz > 0) {
        TPM2_Packet_AppendBytes(rsp, creationHash, chSz);
    }
    /* ticketData = objectName || creationHash per TPM 2.0 Part 2 Sec.10.6.3 */
    if (objNameSz > 0) {
        if (objNameSz > (int)sizeof(ticketData)) {
            return TPM_RC_SIZE;
        }
        XMEMCPY(ticketData, objName, objNameSz);
        ticketDataSz = objNameSz;
    }
    if (chSz > 0) {
        if (ticketDataSz + chSz > (int)sizeof(ticketData)) {
            return TPM_RC_SIZE;
        }
        XMEMCPY(ticketData + ticketDataSz, creationHash, chSz);
        ticketDataSz += chSz;
    }
    return FwAppendTicket(ctx, rsp, TPM_ST_CREATION, hierarchy,
        nameAlg, ticketData, ticketDataSz, NULL, 0);
}

/* ================================================================== */
/* ECC curve helpers                                                   */
/* ================================================================== */

#ifdef HAVE_ECC
/* Map TPM ECC curve to wolfCrypt curve ID */
int FwGetWcCurveId(UINT16 tpmCurve)
{
    int curveIdx;
    int wcCurve;

    switch (tpmCurve) {
        case TPM_ECC_NIST_P256:
        #if ECC_MIN_KEY_SZ > 256
            return -1;
        #else
            wcCurve = ECC_SECP256R1;
            break;
        #endif
        case TPM_ECC_NIST_P384:
        #if ECC_MIN_KEY_SZ > 384
            return -1;
        #else
            wcCurve = ECC_SECP384R1;
            break;
        #endif
    #ifdef FWTPM_HAVE_ECC521
        case TPM_ECC_NIST_P521:
        #if ECC_MIN_KEY_SZ > 521
            return -1;
        #else
            wcCurve = ECC_SECP521R1;
            break;
        #endif
    #endif
        default:
            return -1;
    }

    curveIdx = wc_ecc_get_curve_idx(wcCurve);
    if (curveIdx < 0 || wc_ecc_get_curve_params(curveIdx) == NULL) {
        return -1;
    }
    return wcCurve;
}
#endif /* HAVE_ECC */

/* Get ECC key size in bytes from TPM curve */
int FwGetEccKeySize(UINT16 tpmCurve)
{
#ifdef HAVE_ECC
    if (FwGetWcCurveId(tpmCurve) < 0) {
        return 0;
    }
    switch (tpmCurve) {
        case TPM_ECC_NIST_P256:
            return 32;
        case TPM_ECC_NIST_P384:
            return 48;
    #ifdef FWTPM_HAVE_ECC521
        case TPM_ECC_NIST_P521:
            return 66;
    #endif
        default:
            return 0;
    }
#else
    (void)tpmCurve;
    return 0;
#endif
}

/* ================================================================== */
/* X25519 (TPM 2.0 Part 1 Section 44.5, RFC 7748)                      */
/* ================================================================== */

#ifdef FWTPM_HAVE_X25519
/* x is the 32-byte little-endian u-coordinate and y is empty. u gets x as
 * RFC 7748 Sec.5 decodes it: without its top bit and reduced modulo
 * p = 2^255 - 19. wolfCrypt does not clear the bit, and releases before 5.9.6
 * refuse a value of p or more. */
static TPM_RC FwX25519DecodePoint(const TPMS_ECC_POINT* point,
    byte u[CURVE25519_KEYSIZE])
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int i;

    if (point->x.size != CURVE25519_KEYSIZE || point->y.size != 0) {
        rc = TPM_RC_ECC_POINT;
    }
    if (rc == 0) {
        XMEMCPY(u, point->x.buffer, CURVE25519_KEYSIZE);
        u[CURVE25519_KEYSIZE - 1] &= 0x7F;
        if (u[CURVE25519_KEYSIZE - 1] == 0x7F && u[0] >= 0xED) {
            for (i = CURVE25519_KEYSIZE - 2; i > 0 && u[i] == 0xFF; i--) {
            }
            if (i == 0) {
                u[0] = (byte)(u[0] - 0xED);
                XMEMSET(u + 1, 0, CURVE25519_KEYSIZE - 1);
            }
        }
        if (wc_curve25519_check_public(u, CURVE25519_KEYSIZE,
                EC25519_LITTLE_ENDIAN) != 0) {
            rc = TPM_RC_ECC_POINT;
        }
    }
    return rc;
}

TPM_RC FwX25519CheckPoint(const TPMS_ECC_POINT* point)
{
    byte u[CURVE25519_KEYSIZE];

    return FwX25519DecodePoint(point, u);
}

static int FwX25519InitKey(curve25519_key* key, WC_RNG* rng)
{
    int rc = wc_curve25519_init_ex(key, NULL, INVALID_DEVID);
#ifdef WOLFSSL_CURVE25519_BLINDING
    if (rc == 0) {
        rc = wc_curve25519_set_rng(key, rng);
        if (rc != 0) {
            wc_curve25519_free(key);
        }
    }
#else
    (void)rng;
#endif
    return rc;
}

/* The public point of a scalar */
static TPM_RC FwX25519MakePub(const byte* scalar, WC_RNG* rng,
    TPMS_ECC_POINT* pubOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcRc;
    int keyInit = 0;
    word32 xSz = (word32)sizeof(pubOut->x.buffer);
    FWTPM_DECLARE_VAR(key, curve25519_key);

    FWTPM_ALLOC_VAR(key, curve25519_key);

    if (rc == 0) {
        wcRc = FwX25519InitKey(key, rng);
        if (wcRc == 0) {
            keyInit = 1;
            wcRc = wc_curve25519_import_private_ex(scalar, CURVE25519_KEYSIZE,
                key, EC25519_LITTLE_ENDIAN);
        }
        if (wcRc == 0) {
            wcRc = wc_curve25519_export_public_ex(key, pubOut->x.buffer, &xSz,
                EC25519_LITTLE_ENDIAN);
        }
        if (wcRc == 0) {
            pubOut->x.size = (UINT16)xSz;
            pubOut->y.size = 0;
        }
        else {
            rc = TPM_RC_FAILURE;
        }
    }

    if (keyInit) {
        wc_curve25519_free(key);
    }
    FWTPM_FREE_VAR(key);
    return rc;
}

TPM_RC FwX25519GenerateKey(WC_RNG* rng, TPMS_ECC_POINT* pubOut,
    byte* priv, int privBufSz, int* privSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcRc;
    int keyInit = 0;
    word32 xSz = (word32)sizeof(pubOut->x.buffer);
    word32 dSz = CURVE25519_KEYSIZE;
    FWTPM_DECLARE_VAR(key, curve25519_key);

    if (privBufSz < CURVE25519_KEYSIZE) {
        return TPM_RC_FAILURE;
    }

    FWTPM_ALLOC_VAR(key, curve25519_key);

    if (rc == 0) {
        wcRc = FwX25519InitKey(key, rng);
        if (wcRc == 0) {
            keyInit = 1;
            wcRc = wc_curve25519_make_key(rng, CURVE25519_KEYSIZE, key);
        }
        if (wcRc == 0) {
            wcRc = wc_curve25519_export_public_ex(key, pubOut->x.buffer, &xSz,
                EC25519_LITTLE_ENDIAN);
        }
        if (wcRc == 0) {
            wcRc = wc_curve25519_export_private_raw_ex(key, priv, &dSz,
                EC25519_LITTLE_ENDIAN);
        }
        if (wcRc == 0) {
            pubOut->x.size = (UINT16)xSz;
            pubOut->y.size = 0;
            *privSz = (int)dSz;
        }
        else {
            rc = TPM_RC_FAILURE;
        }
    }

    if (keyInit) {
        wc_curve25519_free(key);
    }
    FWTPM_FREE_VAR(key);
    return rc;
}

/* Part 1 Sec.24.6.3 leaves the entropy of a primary key to the vendor. The
 * scalar is KDFa(nameAlg, seed, "X25519", H(Name(template) ||
 * TPM2B(sensData))), so every bit of the template takes part. A change to it
 * changes the primary keys of every user. */
TPM_RC FwX25519DerivePrimaryKey(TPMT_PUBLIC* tmpl, const byte* seed,
    const byte* sensData, UINT16 sensDataSz, WC_RNG* rng,
    TPMS_ECC_POINT* pubOut, byte* priv, int privBufSz, int* privSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcRc;
    int hashInit = 0;
    int digestSz = TPM2_GetHashDigestSize(tmpl->nameAlg);
    enum wc_HashType wcHash = FwGetWcHashType(tmpl->nameAlg);
    TPM2B_NAME name;
    byte szBuf[2];
    byte digest[TPM_MAX_DIGEST_SIZE];
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);

    if (privBufSz < CURVE25519_KEYSIZE || digestSz <= 0 ||
            digestSz > (int)sizeof(digest)) {
        return TPM_RC_FAILURE;
    }

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0) {
        rc = (TPM_RC)FwComputePublicName(tmpl, &name);
    }
    if (rc == 0) {
        FwStoreU16BE(szBuf, sensDataSz);
        wcRc = wc_HashInit(hashCtx, wcHash);
        if (wcRc == 0) {
            hashInit = 1;
            wcRc = wc_HashUpdate(hashCtx, wcHash, name.name, name.size);
        }
        if (wcRc == 0) {
            wcRc = wc_HashUpdate(hashCtx, wcHash, szBuf, sizeof(szBuf));
        }
        if (wcRc == 0 && sensDataSz > 0) {
            wcRc = wc_HashUpdate(hashCtx, wcHash, sensData, sensDataSz);
        }
        if (wcRc == 0) {
            wcRc = wc_HashFinal(hashCtx, wcHash, digest);
        }
        if (hashInit) {
            wc_HashFree(hashCtx, wcHash);
        }
        if (wcRc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0 && TPM2_KDFa_ex(tmpl->nameAlg, seed, FWTPM_SEED_SIZE,
            "X25519", digest, (UINT32)digestSz, NULL, 0, priv,
            CURVE25519_KEYSIZE) != CURVE25519_KEYSIZE) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        rc = FwX25519MakePub(priv, rng, pubOut);
    }
    if (rc == 0) {
        *privSz = CURVE25519_KEYSIZE;
    }

    TPM2_ForceZero(digest, sizeof(digest));
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* The private key of a public area and a scalar, which have to belong
 * together. scalar and priv may be the same buffer. */
TPM_RC FwX25519KeyFromScalar(const TPMT_PUBLIC* pub, const byte* scalar,
    word32 scalarSz, WC_RNG* rng, byte* priv, int privBufSz, int* privSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMS_ECC_POINT point;
    byte u[CURVE25519_KEYSIZE];

    if (scalarSz != CURVE25519_KEYSIZE) {
        rc = TPM_RC_KEY_SIZE;
    }
    if (rc == 0 && privBufSz < CURVE25519_KEYSIZE) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        rc = FwX25519DecodePoint(&pub->unique.ecc, u);
    }
    if (rc == 0) {
        rc = FwX25519MakePub(scalar, rng, &point);
    }
    if (rc == 0 && XMEMCMP(point.x.buffer, u, sizeof(u)) != 0) {
        rc = TPM_RC_BINDING;
    }
    if (rc == 0) {
        XMEMMOVE(priv, scalar, CURVE25519_KEYSIZE);
        *privSz = CURVE25519_KEYSIZE;
    }
    return rc;
}

/* An all-zero secret comes from a peer point of low order. It is refused here
 * too because wolfCrypt can be built without that check. */
TPM_RC FwX25519SharedSecret(WC_RNG* rng, const byte* priv, int privSz,
    const TPMS_ECC_POINT* peer, byte* z, word32* zSz)
{
    TPM_RC rc;
    int wcRc;
    int privInit = 0, peerInit = 0;
    int i;
    byte u[CURVE25519_KEYSIZE];
    byte nonZero = 0;
    FWTPM_DECLARE_VAR(privKey, curve25519_key);
    FWTPM_DECLARE_VAR(peerKey, curve25519_key);

    rc = FwX25519DecodePoint(peer, u);
    if (rc == 0 && (privSz != CURVE25519_KEYSIZE ||
            *zSz < CURVE25519_KEYSIZE)) {
        rc = TPM_RC_FAILURE;
    }

    if (rc == 0) {
        FWTPM_ALLOC_VAR(privKey, curve25519_key);
        FWTPM_ALLOC_VAR(peerKey, curve25519_key);
    }

    if (rc == 0) {
        wcRc = FwX25519InitKey(privKey, rng);
        if (wcRc == 0) {
            privInit = 1;
            wcRc = wc_curve25519_import_private_ex(priv, (word32)privSz,
                privKey, EC25519_LITTLE_ENDIAN);
        }
        if (wcRc == 0) {
            wcRc = FwX25519InitKey(peerKey, rng);
        }
        if (wcRc == 0) {
            peerInit = 1;
            wcRc = wc_curve25519_import_public_ex(u, (word32)sizeof(u),
                peerKey, EC25519_LITTLE_ENDIAN);
        }
        if (wcRc == 0) {
            *zSz = CURVE25519_KEYSIZE;
            wcRc = wc_curve25519_shared_secret_ex(privKey, peerKey, z, zSz,
                EC25519_LITTLE_ENDIAN);
        }
        if (wcRc == 0) {
            for (i = 0; i < CURVE25519_KEYSIZE; i++) {
                nonZero |= z[i];
            }
            if (nonZero == 0) {
                rc = TPM_RC_ECC_POINT;
            }
        }
        else if (wcRc == ECC_OUT_OF_RANGE_E) {
            rc = TPM_RC_ECC_POINT;
        }
        else {
            rc = TPM_RC_FAILURE;
        }
    }

    if (peerInit) {
        wc_curve25519_free(peerKey);
    }
    if (privInit) {
        wc_curve25519_free(privKey);
    }
    FWTPM_FREE_VAR(privKey);
    FWTPM_FREE_VAR(peerKey);
    return rc;
}
#endif /* FWTPM_HAVE_X25519 */

/* ================================================================== */
/* Key generation                                                      */
/* ================================================================== */

/* --- Shared helper: generate RSA keypair, export public modulus + private DER --- */
#ifndef NO_RSA
#ifdef WOLFSSL_KEY_GEN
TPM_RC FwGenerateRsaKey(WC_RNG* rng,
    int keyBits, UINT32 exponent,
    TPM2B_PUBLIC_KEY_RSA* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(rsaKey, RsaKey);
    int rsaInit = 0;
    int tries = 0;
    word32 modSz, eSz;
    byte eBuf[8];

    FWTPM_ALLOC_VAR(rsaKey, RsaKey);

    if (keyBits == 0) {
        keyBits = 2048;
    }
    if (exponent == 0) {
        exponent = WC_RSA_EXPONENT;
    }

    /* FIPS wolfCrypt limits the candidates it tries for a prime, and can run
     * out of them. */
    if (rc == 0) {
        do {
            if (rsaInit) {
                wc_FreeRsaKey(rsaKey);
                rsaInit = 0;
            }
            rc = wc_InitRsaKey(rsaKey, NULL);
            if (rc == 0) {
                rsaInit = 1;
                rc = FWTPM_MAKE_RSA_KEY(rsaKey, keyBits, (long)exponent, rng);
            }
            tries++;
        } while (rc == PRIME_GEN_E && tries < FWTPM_RSA_KEYGEN_TRIES);
    }
    /* d as it is derived again from the one prime a private blob keeps */
    if (rc == 0) {
        rc = FwRsaComputeCRT(rsaKey, rng);
    }

    /* Extract public modulus */
    if (rc == 0) {
        modSz = keyBits / 8;
        if (modSz > sizeof(pubOut->buffer)) {
            modSz = sizeof(pubOut->buffer);
        }
        eSz = (word32)sizeof(eBuf);
        rc = wc_RsaFlattenPublicKey(rsaKey, eBuf, &eSz,
            pubOut->buffer, &modSz);
    }
    if (rc == 0) {
        pubOut->size = (UINT16)modSz;
    }

    /* Export private key to DER */
    if (rc == 0) {
        *privKeyDerSz = wc_RsaKeyToDer(rsaKey, privKeyDer, privKeyDerBufSz);
        if (*privKeyDerSz < 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rsaInit) {
        wc_FreeRsaKey(rsaKey);
    }
    FWTPM_FREE_VAR(rsaKey);
    if (rc != 0 && rc != TPM_RC_COMMAND_CODE && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}
#endif /* WOLFSSL_KEY_GEN */
#endif /* !NO_RSA */

/* --- Shared helper: generate ECC keypair, export public point + private DER --- */
#ifdef HAVE_ECC
TPM_RC FwGenerateEccKey(WC_RNG* rng,
    UINT16 curveId,
    TPMS_ECC_POINT* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(eccKey, ecc_key);
    int eccInit = 0;
    int wcCurve = FwGetWcCurveId(curveId);
    int keySz = FwGetEccKeySize(curveId);
    word32 xSz, ySz;

    if (wcCurve < 0 || keySz == 0 || keySz > MAX_ECC_KEY_BYTES) {
        return TPM_RC_CURVE;
    }

    FWTPM_ALLOC_VAR(eccKey, ecc_key);

    if (rc == 0) {
        rc = wc_ecc_init(eccKey);
    }
    if (rc == 0) {
        eccInit = 1;
        rc = wc_ecc_make_key_ex(rng, keySz, eccKey, wcCurve);
    }

    /* Extract public point x, y */
    if (rc == 0) {
        xSz = (word32)keySz;
        ySz = (word32)keySz;
        rc = wc_ecc_export_public_raw(eccKey,
            pubOut->x.buffer, &xSz,
            pubOut->y.buffer, &ySz);
    }
    if (rc == 0) {
        pubOut->x.size = (UINT16)xSz;
        pubOut->y.size = (UINT16)ySz;
    }

    /* Export private key to DER */
    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        *privKeyDerSz = wc_EccKeyToDer(eccKey, privKeyDer, privKeyDerBufSz);
        PRIVATE_KEY_LOCK();
        if (*privKeyDerSz < 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (eccInit) {
        wc_ecc_free(eccKey);
    }
    FWTPM_FREE_VAR(eccKey);
    if (rc != 0 && rc != TPM_RC_CURVE && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}
#endif /* HAVE_ECC */

/* ================================================================== */
/* Seed-based primary key derivation (TPM 2.0 Part 1 Section 26)       */
/* ================================================================== */

#ifdef HAVE_ECC
/* Constant-time compare of two big-endian byte arrays of equal length.
 * Returns 1 when a < b, otherwise 0. */
static int FwCtLessBE(const byte* a, const byte* b, int len)
{
    int i;
    unsigned int borrow = 0;
    for (i = len - 1; i >= 0; i--) {
        unsigned int diff = (unsigned int)a[i] - (unsigned int)b[i] - borrow;
        borrow = (diff >> 8) & 1u;
    }
    return (int)borrow;
}

/* Load the curve order into a big-endian, keySz-padded buffer and report its
 * bit length, used to bound and mask the derived scalar. */
static TPM_RC FwEccGetCurveOrder(int wcCurve, byte* orderBuf, int keySz,
    int* orderBits)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int idx;
    const ecc_set_type* dp;
    mp_int order;

    idx = wc_ecc_get_curve_idx(wcCurve);
    if (idx < 0) {
        return TPM_RC_CURVE;
    }
    dp = wc_ecc_get_curve_params(idx);
    if (dp == NULL) {
        return TPM_RC_CURVE;
    }
    if (mp_init(&order) != MP_OKAY) {
        return TPM_RC_FAILURE;
    }
    if (mp_read_radix(&order, dp->order, MP_RADIX_HEX) != MP_OKAY) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        *orderBits = mp_count_bits(&order);
        if (mp_to_unsigned_bin_len(&order, orderBuf, keySz) != MP_OKAY) {
            rc = TPM_RC_FAILURE;
        }
    }
    mp_clear(&order);
    return rc;
}

/* Derive ECC primary key from hierarchy seed per TPM 2.0 Part 1 Section 26.3.
 *   d = KDFa(nameAlg, seed, "ECC", hashUnique, counter, keySz*8)
 *   Q = d * G
 * The counter in contextV is incremented if d >= order or d == 0. */
TPM_RC FwDeriveEccPrimaryKey(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    UINT16 curveId, WC_RNG* rng,
    TPMS_ECC_POINT* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(eccKey, ecc_key);
    int eccInit = 0;
    int wcCurve = FwGetWcCurveId(curveId);
    int keySz = FwGetEccKeySize(curveId);
    word32 xSz, ySz;
    byte dBuf[MAX_ECC_BYTES];
    byte counterBuf[4];
    UINT32 counter = 1;
    int kdfRet;
    int valid = 0;
    int i;
    int allZero;
    volatile byte orAccum;
    byte orderBuf[MAX_ECC_BYTES];
    int orderBits = 0;

    FWTPM_ALLOC_VAR(eccKey, ecc_key);

    if (wcCurve < 0 || keySz == 0 || keySz > (int)sizeof(dBuf)) {
        FWTPM_FREE_VAR(eccKey);
        return TPM_RC_CURVE;
    }

    rc = FwEccGetCurveOrder(wcCurve, orderBuf, keySz, &orderBits);
    if (rc != 0) {
        FWTPM_FREE_VAR(eccKey);
        return rc;
    }

    /* Derive private scalar d via KDFa, retry if out of range */
    while (!valid && counter < 100) {
        FwStoreU32BE(counterBuf, counter);
        kdfRet = TPM2_KDFa_ex(nameAlg, seed, FWTPM_SEED_SIZE,
            "ECC", hashUnique, (UINT32)hashUniqueSz,
            counterBuf, sizeof(counterBuf),
            dBuf, (UINT32)keySz);
        if (kdfRet != keySz) {
            rc = TPM_RC_FAILURE;
            break;
        }
        /* Mask unused high bits so the candidate matches the order bit length */
        if ((orderBits & 7) != 0) {
            dBuf[0] &= (byte)((1u << (orderBits & 7)) - 1u);
        }
        /* Constant-time check 0 < d < order */
        orAccum = 0;
        for (i = 0; i < keySz; i++) {
            orAccum |= dBuf[i];
        }
        allZero = (orAccum == 0);
        if (!allZero && FwCtLessBE(dBuf, orderBuf, keySz)) {
            valid = 1;
        }
        counter++;
    }
    if (rc == 0 && !valid) {
        rc = TPM_RC_NO_RESULT;
    }

    /* Import private scalar and compute public point Q = d*G */
    if (rc == 0) {
        rc = wc_ecc_init(eccKey);
    }
    if (rc == 0) {
        eccInit = 1;
        rc = wc_ecc_import_private_key_ex(dBuf, (word32)keySz,
            NULL, 0, eccKey, wcCurve);
    }
    if (rc == 0) {
    #ifdef ECC_TIMING_RESISTANT
        if (rng != NULL) {
            rc = wc_ecc_make_pub_ex(eccKey, NULL, rng);
        }
        else {
            rc = wc_ecc_make_pub(eccKey, NULL);
        }
    #else
        (void)rng;
        rc = wc_ecc_make_pub(eccKey, NULL);
    #endif
    }

    /* Export public point (x, y) */
    if (rc == 0) {
        xSz = (word32)keySz;
        ySz = (word32)keySz;
        rc = wc_ecc_export_public_raw(eccKey,
            pubOut->x.buffer, &xSz,
            pubOut->y.buffer, &ySz);
    }
    if (rc == 0) {
        pubOut->x.size = (UINT16)xSz;
        pubOut->y.size = (UINT16)ySz;
    }

    /* Export private key to DER */
    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        *privKeyDerSz = wc_EccKeyToDer(eccKey, privKeyDer, privKeyDerBufSz);
        PRIVATE_KEY_LOCK();
        if (*privKeyDerSz < 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    TPM2_ForceZero(dBuf, sizeof(dBuf));
    if (eccInit) {
        wc_ecc_free(eccKey);
    }
    FWTPM_FREE_VAR(eccKey);
    if (rc != 0 && rc != TPM_RC_CURVE && rc != TPM_RC_NO_RESULT) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}
#endif /* HAVE_ECC */

#ifdef WOLFTPM_MLDSA
/* ================================================================== */
/* v1.85 PQC primary-key derivation (ML-DSA / ML-KEM)                  */
/* ================================================================== */

/* TCG Part 4 v1.85 (which would normatively pin the KDFa labels for
 * primary-key derivation) is unpublished as of the v1.85 rc4 release.
 * The "MLDSA" / "HASH_MLDSA" / "MLKEM" labels below are wolfTPM's
 * interpretation; if the final spec prescribes different labels every
 * primary key derived against this build will require migration.
 * See docs/FWTPM.md and FwDeriveMldsaPrimaryKeySeed for details. */

/* Map TPM v1.85 ML-DSA parameter set to wolfCrypt ML-DSA level. */
static int FwGetWcMldsaLevel(TPMI_MLDSA_PARAMETER_SET ps)
{
    switch (ps) {
        case TPM_MLDSA_44: return WC_ML_DSA_44;
        case TPM_MLDSA_65: return WC_ML_DSA_65;
        case TPM_MLDSA_87: return WC_ML_DSA_87;
        default:           return -1;
    }
}

#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
/* Map TPM v1.85 ML-KEM parameter set to wolfCrypt ML-KEM type. */
static int FwGetWcMlkemType(TPMI_MLKEM_PARAMETER_SET ps)
{
    switch (ps) {
        case TPM_MLKEM_512:  return WC_ML_KEM_512;
        case TPM_MLKEM_768:  return WC_ML_KEM_768;
        case TPM_MLKEM_1024: return WC_ML_KEM_1024;
        default:             return -1;
    }
}

#endif /* WOLFTPM_MLKEM */

#ifdef WOLFTPM_MLDSA
/** \brief Derive 32-byte ML-DSA seed xi from hierarchy primary seed via KDFa.
 *  Caller selects label: "MLDSA" for TPM_ALG_MLDSA or "HASH_MLDSA" for
 *  TPM_ALG_HASH_MLDSA (interpretation, pending Part 4 v185 publication).
 *  The derived seed is fed into FIPS 204 deterministic keygen. */
TPM_RC FwDeriveMldsaPrimaryKeySeed(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    const char* label, byte* seedXiOut)
{
    int kdfRet;

    kdfRet = TPM2_KDFa_ex(nameAlg, seed, FWTPM_SEED_SIZE,
        label, hashUnique, (UINT32)hashUniqueSz,
        NULL, 0, seedXiOut, MAX_MLDSA_PRIV_SEED_SIZE);
    if (kdfRet != MAX_MLDSA_PRIV_SEED_SIZE) {
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
/** \brief Derive 64-byte ML-KEM seed (d || z) from hierarchy primary seed
 *  via KDFa using the label "MLKEM" (interpretation, pending Part 4 v185
 *  publication). The derived seed is fed into FIPS 203 deterministic
 *  keygen (ML-KEM.KeyGen_internal). */
TPM_RC FwDeriveMlkemPrimaryKeySeed(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    byte* seedDZOut)
{
    int kdfRet;

    kdfRet = TPM2_KDFa_ex(nameAlg, seed, FWTPM_SEED_SIZE,
        "MLKEM", hashUnique, (UINT32)hashUniqueSz,
        NULL, 0, seedDZOut, MAX_MLKEM_PRIV_SEED_SIZE);
    if (kdfRet != MAX_MLKEM_PRIV_SEED_SIZE) {
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

#endif /* WOLFTPM_MLKEM */

#ifdef WOLFTPM_MLDSA
/** \brief Generate ML-DSA keypair deterministically from a 32-byte seed xi
 *  (FIPS 204 Algorithm 1 ML-DSA.KeyGen). Exports public key to pubOut.
 *  The expanded private key is not returned — callers hold the 32-byte seed
 *  in TPM2B_PRIVATE_KEY_MLDSA and re-expand on every use per TCG Table 210. */
TPM_RC FwGenerateMldsaKey(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi,
    TPM2B_PUBLIC_KEY_MLDSA* pubOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(keyVar, wc_MlDsaKey);
    int level;
    word32 outSz;
    int wcRet;
    int keyInit = 0;

    FWTPM_ALLOC_VAR(keyVar, wc_MlDsaKey);

    level = FwGetWcMldsaLevel(parameterSet);
    if (level < 0) {
        rc = TPM_RC_PARMS;
    }

    if (rc == 0) {
        wcRet = wc_MlDsaKey_Init(keyVar, NULL, INVALID_DEVID);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        keyInit = 1;
        wcRet = wc_MlDsaKey_SetParams(keyVar, level);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_MakeKeyFromSeed(keyVar, seedXi);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        outSz = (word32)sizeof(pubOut->buffer);
        wcRet = wc_MlDsaKey_ExportPubRaw(keyVar, pubOut->buffer, &outSz);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            pubOut->size = (UINT16)outSz;
        }
    }

    if (keyInit) {
        wc_MlDsaKey_Free(keyVar);
    }
    FWTPM_FREE_VAR(keyVar);
    return rc;
}

#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
/** \brief Generate ML-KEM keypair deterministically from a 64-byte seed (d||z)
 *  (FIPS 203 Algorithm 16 ML-KEM.KeyGen_internal). Exports public key to
 *  pubOut. Private key on the wire is the 64-byte seed per TCG Table 206. */
TPM_RC FwGenerateMlkemKey(TPMI_MLKEM_PARAMETER_SET parameterSet,
    const byte* seedDZ,
    TPM2B_PUBLIC_KEY_MLKEM* pubOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(mlkemKey, MlKemKey);
    int type;
    word32 outSz = 0;
    int wcRet;
    int keyInit = 0;

    FWTPM_ALLOC_VAR(mlkemKey, MlKemKey);

    type = FwGetWcMlkemType(parameterSet);
    if (type < 0) {
        rc = TPM_RC_PARMS;
    }

    if (rc == 0) {
        wcRet = wc_MlKemKey_Init(mlkemKey, type, NULL, INVALID_DEVID);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        keyInit = 1;
        wcRet = wc_MlKemKey_MakeKeyWithRandom(mlkemKey, seedDZ,
            MAX_MLKEM_PRIV_SEED_SIZE);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlKemKey_PublicKeySize(mlkemKey, &outSz);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        if (outSz > sizeof(pubOut->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else {
            wcRet = wc_MlKemKey_EncodePublicKey(mlkemKey, pubOut->buffer, outSz);
            if (wcRet != 0) {
                rc = TPM_RC_FAILURE;
            }
            else {
                pubOut->size = (UINT16)outSz;
            }
        }
    }

    if (keyInit) {
        wc_MlKemKey_Free(mlkemKey);
    }
    FWTPM_FREE_VAR(mlkemKey);
    return rc;
}

/** \brief Perform ML-KEM encapsulation with a loaded public key.
 *  Decodes the TPM's public-key bytes into an MlKemKey, runs FIPS 203
 *  Encapsulate using the context RNG, and returns the 32-byte shared secret
 *  plus the variable-length ciphertext. */
TPM_RC FwEncapsulateMlkem(WC_RNG* rng,
    TPMI_MLKEM_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLKEM* pubIn,
    TPM2B_SHARED_SECRET* sharedSecretOut,
    TPM2B_KEM_CIPHERTEXT* ciphertextOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(mlkemKey, MlKemKey);
    int type;
    word32 ctSz = 0, ssSz = 0;
    int wcRet;
    int keyInit = 0;

    FWTPM_ALLOC_VAR(mlkemKey, MlKemKey);

    type = FwGetWcMlkemType(parameterSet);
    if (type < 0) {
        rc = TPM_RC_PARMS;
    }

    if (rc == 0) {
        wcRet = wc_MlKemKey_Init(mlkemKey, type, NULL, INVALID_DEVID);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        keyInit = 1;
        wcRet = wc_MlKemKey_DecodePublicKey(mlkemKey,
            pubIn->buffer, pubIn->size);
        if (wcRet != 0) {
            rc = TPM_RC_KEY;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlKemKey_CipherTextSize(mlkemKey, &ctSz);
        if (wcRet == 0) {
            wcRet = wc_MlKemKey_SharedSecretSize(mlkemKey, &ssSz);
        }
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        if (ctSz > sizeof(ciphertextOut->buffer) ||
                ssSz > sizeof(sharedSecretOut->buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlKemKey_Encapsulate(mlkemKey,
            ciphertextOut->buffer, sharedSecretOut->buffer, rng);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            ciphertextOut->size = (UINT16)ctSz;
            sharedSecretOut->size = (UINT16)ssSz;
        }
    }

    if (rc != 0) {
        TPM2_ForceZero(sharedSecretOut->buffer,
            sizeof(sharedSecretOut->buffer));
        sharedSecretOut->size = 0;
    }
    if (keyInit) {
        wc_MlKemKey_Free(mlkemKey);
    }
    FWTPM_FREE_VAR(mlkemKey);
    return rc;
}

/** \brief Perform ML-KEM decapsulation given the stored 64-byte seed and
 *  an incoming ciphertext. Regenerates the keypair from the seed (no
 *  expanded private key is persisted), then runs FIPS 203 Decapsulate.
 *  Returns the 32-byte shared secret. */
TPM_RC FwDecapsulateMlkem(TPMI_MLKEM_PARAMETER_SET parameterSet,
    const byte* seedDZ,
    const byte* ctBuf, UINT16 ctSize,
    TPM2B_SHARED_SECRET* sharedSecretOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(mlkemKey, MlKemKey);
    int type;
    word32 expectedCtSz = 0, ssSz = 0;
    int wcRet;
    int keyInit = 0;

    FWTPM_ALLOC_VAR(mlkemKey, MlKemKey);

    type = FwGetWcMlkemType(parameterSet);
    if (type < 0) {
        rc = TPM_RC_PARMS;
    }

    if (rc == 0) {
        wcRet = wc_MlKemKey_Init(mlkemKey, type, NULL, INVALID_DEVID);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        keyInit = 1;
        /* Regenerate full keypair deterministically from stored seed. */
        wcRet = wc_MlKemKey_MakeKeyWithRandom(mlkemKey, seedDZ,
            MAX_MLKEM_PRIV_SEED_SIZE);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlKemKey_CipherTextSize(mlkemKey, &expectedCtSz);
        if (wcRet == 0) {
            wcRet = wc_MlKemKey_SharedSecretSize(mlkemKey, &ssSz);
        }
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0 && ctSize != (UINT16)expectedCtSz) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0 && ssSz > sizeof(sharedSecretOut->buffer)) {
        rc = TPM_RC_SIZE;
    }
#if LIBWOLFSSL_VERSION_HEX < 0x05009000
    /* Workaround: wolfSSL < v5.9.0 Decapsulate does not compute H (hash of
     * public key) when the key was generated from a seed via MakeKey. Encode
     * the public key once to trigger H caching before Decapsulate. */
    if (rc == 0) {
        word32 pubLen = 0;
        wcRet = wc_MlKemKey_PublicKeySize(mlkemKey, &pubLen);
        if (wcRet == 0 && pubLen > 0) {
            byte tmpPub[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE];
            if (pubLen <= sizeof(tmpPub)) {
                wcRet = wc_MlKemKey_EncodePublicKey(mlkemKey, tmpPub, pubLen);
            }
            else {
                wcRet = BUFFER_E;
            }
        }
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
#endif
    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        wcRet = wc_MlKemKey_Decapsulate(mlkemKey,
            sharedSecretOut->buffer, ctBuf, ctSize);
        PRIVATE_KEY_LOCK();
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            sharedSecretOut->size = (UINT16)ssSz;
        }
    }

    if (rc != 0) {
        TPM2_ForceZero(sharedSecretOut->buffer,
            sizeof(sharedSecretOut->buffer));
        sharedSecretOut->size = 0;
    }
    if (keyInit) {
        wc_MlKemKey_Free(mlkemKey);
    }
    FWTPM_FREE_VAR(mlkemKey);
    return rc;
}

#ifdef FWTPM_HAVE_DHKEM
/* RFC 9180 Sec.7 kem_id mapping for the curve+hash pairings the TPM accepts.
 * Returns 0 on a supported pairing; -1 otherwise (caller maps to TPM_RC_KDF). */
static int FwDhkemParamsLookup(int wcCurve, TPMI_ALG_HASH kdfHash,
    UINT16* kemIdOut, int* nSecretOut, int* nPkOut,
    enum wc_HashType* hkdfHashOut)
{
    if (wcCurve == ECC_SECP256R1 && kdfHash == TPM_ALG_SHA256) {
        *kemIdOut = 0x0010; *nSecretOut = 32; *nPkOut = 65;
        *hkdfHashOut = WC_HASH_TYPE_SHA256;
        return 0;
    }
    if (wcCurve == ECC_SECP384R1 && kdfHash == TPM_ALG_SHA384) {
        *kemIdOut = 0x0011; *nSecretOut = 48; *nPkOut = 97;
        *hkdfHashOut = WC_HASH_TYPE_SHA384;
        return 0;
    }
#ifdef FWTPM_HAVE_ECC521
    if (wcCurve == ECC_SECP521R1 && kdfHash == TPM_ALG_SHA512) {
        *kemIdOut = 0x0012; *nSecretOut = 64; *nPkOut = 133;
        *hkdfHashOut = WC_HASH_TYPE_SHA512;
        return 0;
    }
#endif
    return -1;
}

/* RFC 9180 Sec.4 LabeledExtract: prk = HKDF-Extract(salt,
 *     "HPKE-v1" || "KEM" || I2OSP(kem_id,2) || label || ikm).
 * Caller-supplied scratch buffer keeps stack usage bounded. */
static TPM_RC FwDhkemLabeledExtract(enum wc_HashType hashType, UINT16 kemId,
    const byte* salt, word32 saltSz,
    const char* label, const byte* ikm, word32 ikmSz,
    byte* scratch, word32 scratchSz, byte* prkOut)
{
    int ret;
    word32 pos = 0;
    word32 labelLen = (word32)XSTRLEN(label);

    if (7 + 3 + 2 + labelLen + ikmSz > scratchSz)
        return TPM_RC_FAILURE;
    XMEMCPY(scratch + pos, "HPKE-v1", 7); pos += 7;
    XMEMCPY(scratch + pos, "KEM", 3); pos += 3;
    scratch[pos++] = (byte)((kemId >> 8) & 0xFF);
    scratch[pos++] = (byte)(kemId & 0xFF);
    if (labelLen > 0) {
        XMEMCPY(scratch + pos, label, labelLen); pos += labelLen;
    }
    if (ikmSz > 0) {
        XMEMCPY(scratch + pos, ikm, ikmSz); pos += ikmSz;
    }
    PRIVATE_KEY_UNLOCK();
    ret = wc_HKDF_Extract((int)hashType, salt, saltSz, scratch, pos, prkOut);
    PRIVATE_KEY_LOCK();
    return (ret == 0) ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
}

/* RFC 9180 Sec.4 LabeledExpand: out = HKDF-Expand(prk,
 *     I2OSP(L,2) || "HPKE-v1" || "KEM" || I2OSP(kem_id,2) || label || info, L). */
static TPM_RC FwDhkemLabeledExpand(enum wc_HashType hashType, UINT16 kemId,
    const byte* prk, word32 prkSz,
    const char* label, const byte* info, word32 infoSz,
    byte* scratch, word32 scratchSz, byte* out, word32 L)
{
    int ret;
    word32 pos = 0;
    word32 labelLen = (word32)XSTRLEN(label);

    if (2 + 7 + 3 + 2 + labelLen + infoSz > scratchSz)
        return TPM_RC_FAILURE;
    scratch[pos++] = (byte)((L >> 8) & 0xFF);
    scratch[pos++] = (byte)(L & 0xFF);
    XMEMCPY(scratch + pos, "HPKE-v1", 7); pos += 7;
    XMEMCPY(scratch + pos, "KEM", 3); pos += 3;
    scratch[pos++] = (byte)((kemId >> 8) & 0xFF);
    scratch[pos++] = (byte)(kemId & 0xFF);
    if (labelLen > 0) {
        XMEMCPY(scratch + pos, label, labelLen); pos += labelLen;
    }
    if (infoSz > 0) {
        XMEMCPY(scratch + pos, info, infoSz); pos += infoSz;
    }
    PRIVATE_KEY_UNLOCK();
    ret = wc_HKDF_Expand((int)hashType, prk, prkSz, scratch, pos, out, L);
    PRIVATE_KEY_LOCK();
    return (ret == 0) ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
}

/* RFC 9180 Sec.4.1.4 ExtractAndExpand. Output: shared_secret of Nsecret bytes. */
static TPM_RC FwDhkemExtractAndExpand(enum wc_HashType hashType, UINT16 kemId,
    const byte* dh, word32 dhSz,
    const byte* kemContext, word32 kemContextSz,
    byte* sharedSecret, word32 nSecret)
{
    TPM_RC rc;
    byte prk[WC_MAX_DIGEST_SIZE];
    byte scratch[512]; /* max labeled blob: I2OSP(2)+HPKE-v1(7)+KEM(3)+id(2)
                        * +label(13)+info(2*Npk=266) ~= 293 */
    int prkSz = wc_HashGetDigestSize(hashType);

    if (prkSz <= 0 || prkSz > (int)sizeof(prk))
        return TPM_RC_FAILURE;
    rc = FwDhkemLabeledExtract(hashType, kemId, NULL, 0,
        "eae_prk", dh, dhSz, scratch, sizeof(scratch), prk);
    if (rc == 0) {
        rc = FwDhkemLabeledExpand(hashType, kemId, prk, (word32)prkSz,
            "shared_secret", kemContext, kemContextSz,
            scratch, sizeof(scratch), sharedSecret, nSecret);
    }
    TPM2_ForceZero(prk, sizeof(prk));
    TPM2_ForceZero(scratch, sizeof(scratch));
    return rc;
}

TPM_RC FwEncapsulateEcdhDhkem(WC_RNG* rng,
    const TPMT_PUBLIC* recipPub, TPMI_ALG_HASH kdfHash,
    TPM2B_SHARED_SECRET* sharedSecretOut,
    TPM2B_KEM_CIPHERTEXT* ciphertextOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcCurve;
    UINT16 kemId = 0;
    int nSecret = 0, nPk = 0;
    enum wc_HashType hashType = WC_HASH_TYPE_NONE;
    int recipInit = 0, ephInit = 0;
    byte enc[133]; /* RFC 9180 Sec.7: Npk_max = 133 (P-521 uncompressed) */
    byte pkRm[133];
    byte dh[66];
    byte kemContext[266];
    word32 encSz = sizeof(enc), pkRmSz = sizeof(pkRm), dhSz = sizeof(dh);
    FWTPM_DECLARE_VAR(recipKey, ecc_key);
    FWTPM_DECLARE_VAR(ephKey, ecc_key);

    FWTPM_CALLOC_VAR(recipKey, ecc_key);
    FWTPM_CALLOC_VAR(ephKey, ecc_key);

    wcCurve = FwGetWcCurveId(recipPub->parameters.eccDetail.curveID);
    if (wcCurve < 0) {
        rc = TPM_RC_CURVE;
    }
    if (rc == 0 && FwDhkemParamsLookup(wcCurve, kdfHash,
            &kemId, &nSecret, &nPk, &hashType) != 0) {
        rc = TPM_RC_KDF;
    }

    if (rc == 0) {
        rc = FwImportEccPubFromPublic(recipPub, recipKey);
        if (rc == 0) recipInit = 1;
        else rc = TPM_RC_KEY;
    }
    if (rc == 0) {
        if (wc_ecc_init(ephKey) != 0) rc = TPM_RC_FAILURE;
        else {
            ephInit = 1;
            wc_ecc_set_rng(ephKey, rng);
            if (wc_ecc_make_key_ex(rng,
                    wc_ecc_get_curve_size_from_id(wcCurve),
                    ephKey, wcCurve) != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
    }
    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        if (wc_ecc_shared_secret(ephKey, recipKey, dh, &dhSz) != 0)
            rc = TPM_RC_FAILURE;
        PRIVATE_KEY_LOCK();
    }
    /* RFC 9180 Sec.7: left-pad X to Nsk for HPKE peer interop. The
     * dhSz <= nSk guard prevents a defensive truncation if
     * wc_ecc_shared_secret ever returned more bytes than the curve size. */
    if (rc == 0) {
        int nSk = wc_ecc_get_curve_size_from_id(wcCurve);
        if (nSk > 0 && (word32)nSk <= sizeof(dh) && dhSz <= (word32)nSk) {
            word32 padLen = (word32)nSk - dhSz;
            XMEMMOVE(dh + padLen, dh, dhSz);
            XMEMSET(dh, 0, padLen);
            dhSz = (word32)nSk;
        }
    }
    if (rc == 0) {
        if (wc_ecc_export_x963(ephKey, enc, &encSz) != 0) rc = TPM_RC_FAILURE;
        else if ((int)encSz != nPk) rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        if (wc_ecc_export_x963(recipKey, pkRm, &pkRmSz) != 0) rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && encSz + pkRmSz > sizeof(kemContext)) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        XMEMCPY(kemContext, enc, encSz);
        XMEMCPY(kemContext + encSz, pkRm, pkRmSz);
    }
    if (rc == 0 && ((word32)nSecret > sizeof(sharedSecretOut->buffer) ||
                    encSz > sizeof(ciphertextOut->buffer))) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        rc = FwDhkemExtractAndExpand(hashType, kemId, dh, dhSz,
            kemContext, encSz + pkRmSz,
            sharedSecretOut->buffer, (word32)nSecret);
    }
    if (rc == 0) {
        sharedSecretOut->size = (UINT16)nSecret;
        XMEMCPY(ciphertextOut->buffer, enc, encSz);
        ciphertextOut->size = (UINT16)encSz;
    }

    if (recipInit) wc_ecc_free(recipKey);
    if (ephInit) wc_ecc_free(ephKey);
    if (rc != 0) {
        TPM2_ForceZero(sharedSecretOut->buffer,
            sizeof(sharedSecretOut->buffer));
        sharedSecretOut->size = 0;
    }
    TPM2_ForceZero(dh, sizeof(dh));
    FWTPM_FREE_VAR(recipKey);
    FWTPM_FREE_VAR(ephKey);
    return rc;
}

TPM_RC FwDecapsulateEcdhDhkem(WC_RNG* rng, const FWTPM_Object* recipObj,
    TPMI_ALG_HASH kdfHash,
    const byte* ctBuf, UINT16 ctSize,
    TPM2B_SHARED_SECRET* sharedSecretOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcCurve;
    UINT16 kemId = 0;
    int nSecret = 0, nPk = 0;
    enum wc_HashType hashType = WC_HASH_TYPE_NONE;
    int recipInit = 0, ephInit = 0;
    byte pkRm[133];
    byte dh[66];
    byte kemContext[266];
    word32 pkRmSz = sizeof(pkRm), dhSz = sizeof(dh);
    FWTPM_DECLARE_VAR(recipKey, ecc_key);
    FWTPM_DECLARE_VAR(ephKey, ecc_key);

    FWTPM_CALLOC_VAR(recipKey, ecc_key);
    FWTPM_CALLOC_VAR(ephKey, ecc_key);

    wcCurve = FwGetWcCurveId(recipObj->pub.parameters.eccDetail.curveID);
    if (wcCurve < 0) {
        rc = TPM_RC_CURVE;
    }
    if (rc == 0 && FwDhkemParamsLookup(wcCurve, kdfHash,
            &kemId, &nSecret, &nPk, &hashType) != 0) {
        rc = TPM_RC_KDF;
    }

    if (rc == 0) {
        rc = FwImportEccKey(recipObj, recipKey);
        if (rc == 0) {
            recipInit = 1;
            wc_ecc_set_rng(recipKey, rng);
        }
        else rc = TPM_RC_KEY;
    }
    if (rc == 0) {
        if (wc_ecc_init(ephKey) != 0) rc = TPM_RC_FAILURE;
        else ephInit = 1;
    }
    if (rc == 0) {
        /* Wire ciphertext = SerializePublicKey(pkE) per RFC 9180 Sec.4.1.4
         * (uncompressed SEC1: 0x04 || x || y, length Npk). */
        if (ctSize != (UINT16)nPk || ctBuf[0] != 0x04) {
            rc = TPM_RC_VALUE;
        }
        else if (wc_ecc_import_x963_ex(ctBuf, ctSize, ephKey, wcCurve) != 0) {
            rc = TPM_RC_VALUE;
        }
        else if (wc_ecc_check_key(ephKey) != 0) {
            rc = TPM_RC_VALUE;
        }
    }
    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        if (wc_ecc_shared_secret(recipKey, ephKey, dh, &dhSz) != 0)
            rc = TPM_RC_FAILURE;
        PRIVATE_KEY_LOCK();
    }
    /* Left-pad X to Nsk per RFC 9180 Sec.7 (mirrors Encap). The
     * dhSz <= nSk guard prevents a defensive truncation if
     * wc_ecc_shared_secret ever returned more bytes than the curve size. */
    if (rc == 0) {
        int nSk = wc_ecc_get_curve_size_from_id(wcCurve);
        if (nSk > 0 && (word32)nSk <= sizeof(dh) && dhSz <= (word32)nSk) {
            word32 padLen = (word32)nSk - dhSz;
            XMEMMOVE(dh + padLen, dh, dhSz);
            XMEMSET(dh, 0, padLen);
            dhSz = (word32)nSk;
        }
    }
    if (rc == 0) {
        if (wc_ecc_export_x963(recipKey, pkRm, &pkRmSz) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && (word32)ctSize + pkRmSz > sizeof(kemContext)) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        XMEMCPY(kemContext, ctBuf, ctSize);
        XMEMCPY(kemContext + ctSize, pkRm, pkRmSz);
    }
    if (rc == 0 && (word32)nSecret > sizeof(sharedSecretOut->buffer)) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        rc = FwDhkemExtractAndExpand(hashType, kemId, dh, dhSz,
            kemContext, (word32)ctSize + pkRmSz,
            sharedSecretOut->buffer, (word32)nSecret);
    }
    if (rc == 0) {
        sharedSecretOut->size = (UINT16)nSecret;
    }

    if (recipInit) wc_ecc_free(recipKey);
    if (ephInit) wc_ecc_free(ephKey);
    if (rc != 0) {
        TPM2_ForceZero(sharedSecretOut->buffer,
            sizeof(sharedSecretOut->buffer));
        sharedSecretOut->size = 0;
    }
    TPM2_ForceZero(dh, sizeof(dh));
    FWTPM_FREE_VAR(recipKey);
    FWTPM_FREE_VAR(ephKey);
    return rc;
}
#endif /* FWTPM_HAVE_DHKEM */

#endif /* WOLFTPM_MLKEM */

#ifdef WOLFTPM_MLDSA
/* Internal helper: rebuild a deterministic ML-DSA keypair from its stored
 * 32-byte xi seed and return a ready-to-use wc_MlDsaKey plus wcLevel. */
static TPM_RC FwLoadMldsaFromSeed(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi, wc_MlDsaKey* keyOut, int* keyInitOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int level;
    int wcRet;

    *keyInitOut = 0;

    level = FwGetWcMldsaLevel(parameterSet);
    if (level < 0) {
        return TPM_RC_PARMS;
    }

    wcRet = wc_MlDsaKey_Init(keyOut, NULL, INVALID_DEVID);
    if (wcRet != 0) {
        return TPM_RC_FAILURE;
    }
    *keyInitOut = 1;

    wcRet = wc_MlDsaKey_SetParams(keyOut, (byte)level);
    if (wcRet != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_MakeKeyFromSeed(keyOut, seedXi);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    return rc;
}

/** \brief Pure ML-DSA sign: full-message signing per FIPS 204 ML-DSA.Sign.
 *  Takes the stored 32-byte xi seed and the raw message. The TPM computes
 *  mu internally. */
TPM_RC FwSignMldsaMessage(WC_RNG* rng,
    TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi,
    const byte* context, int contextSz,
    const byte* msg, int msgSz,
    TPM2B_MLDSA_SIGNATURE* sigOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(keyVar, wc_MlDsaKey);
    int keyInit = 0;
    word32 sigSz;
    int wcRet;

    /* wc_MlDsaKey_SignCtx / _SignCtxHash take ctxLen as a byte; guard the cast. */
    if (contextSz < 0 || contextSz > 255) {
        return TPM_RC_VALUE;
    }

    FWTPM_ALLOC_VAR(keyVar, wc_MlDsaKey);

    if (rc == 0) {
        rc = FwLoadMldsaFromSeed(parameterSet, seedXi, keyVar, &keyInit);
    }

    if (rc == 0) {
        sigSz = (word32)sizeof(sigOut->buffer);
        /* FIPS 204 Algorithm 2 hedged sign: wolfCrypt requires a non-NULL
         * RNG to source the 32-byte `rnd` value. Passing the TPM's internal
         * RNG matches normal TPM signing practice (side-channel hedging). */
        wcRet = wc_MlDsaKey_SignCtx(
            keyVar,
            context, (byte)contextSz,
            sigOut->buffer, &sigSz,
            msg, (word32)msgSz,
            rng);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            sigOut->size = (UINT16)sigSz;
        }
    }

    if (keyInit) {
        wc_MlDsaKey_Free(keyVar);
    }
    FWTPM_FREE_VAR(keyVar);
    return rc;
}

/** \brief Pure ML-DSA verify: checks a signature over the raw message. */
TPM_RC FwVerifyMldsaMessage(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLDSA* pubIn,
    const byte* context, int contextSz,
    const byte* msg, int msgSz,
    const byte* sig, int sigSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(keyVar, wc_MlDsaKey);
    int level;
    int keyInit = 0;
    int verifyRes = 0;
    int wcRet;

    if (contextSz < 0 || contextSz > 255) {
        return TPM_RC_VALUE;
    }

    FWTPM_ALLOC_VAR(keyVar, wc_MlDsaKey);

    level = FwGetWcMldsaLevel(parameterSet);
    if (level < 0) {
        rc = TPM_RC_PARMS;
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_Init(keyVar, NULL, INVALID_DEVID);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        keyInit = 1;
        wcRet = wc_MlDsaKey_SetParams(keyVar, (byte)level);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_ImportPubRaw(keyVar, pubIn->buffer, pubIn->size);
        if (wcRet != 0) {
            rc = TPM_RC_KEY;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_VerifyCtx(
            keyVar,
            sig, (word32)sigSz,
            context, (byte)contextSz,
            msg, (word32)msgSz,
            &verifyRes);
        if (wcRet != 0 || verifyRes != 1) {
            rc = TPM_RC_SIGNATURE;
        }
    }

    if (keyInit) {
        wc_MlDsaKey_Free(keyVar);
    }
    FWTPM_FREE_VAR(keyVar);
    return rc;
}

/** \brief Sign a pre-computed Pure ML-DSA mu value. */
TPM_RC FwSignMldsaMu(WC_RNG* rng,
    TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi, const byte* mu, int muSz,
    TPM2B_MLDSA_SIGNATURE* sigOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(keyVar, wc_MlDsaKey);
    byte rnd[MLDSA_RND_SZ];
    int keyInit = 0;
    word32 sigSz;
    int wcRet;

    if (rng == NULL || seedXi == NULL || mu == NULL ||
            muSz != MLDSA_MU_SZ || sigOut == NULL) {
        return TPM_RC_VALUE;
    }

    FWTPM_ALLOC_VAR(keyVar, wc_MlDsaKey);
    XMEMSET(rnd, 0, sizeof(rnd));

    if (rc == 0) {
        rc = FwLoadMldsaFromSeed(parameterSet, seedXi, keyVar, &keyInit);
    }
    if (rc == 0 && wc_RNG_GenerateBlock(rng, rnd, sizeof(rnd)) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        sigSz = (word32)sizeof(sigOut->buffer);
        wcRet = wc_MlDsaKey_SignMuWithSeed(keyVar, sigOut->buffer,
            &sigSz, mu, (word32)muSz, rnd);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            sigOut->size = (UINT16)sigSz;
        }
    }

    if (keyInit) {
        wc_MlDsaKey_Free(keyVar);
    }
    TPM2_ForceZero(rnd, sizeof(rnd));
    FWTPM_FREE_VAR(keyVar);
    return rc;
}

/** \brief Verify a signature against a pre-computed Pure ML-DSA mu value. */
TPM_RC FwVerifyMldsaMu(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLDSA* pubIn,
    const byte* mu, int muSz, const byte* sig, int sigSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(keyVar, wc_MlDsaKey);
    int level;
    int keyInit = 0;
    int verifyRes = 0;
    int wcRet;

    if (pubIn == NULL || mu == NULL || muSz != MLDSA_MU_SZ ||
            sig == NULL || sigSz < 0) {
        return TPM_RC_VALUE;
    }

    FWTPM_ALLOC_VAR(keyVar, wc_MlDsaKey);

    level = FwGetWcMldsaLevel(parameterSet);
    if (level < 0) {
        rc = TPM_RC_PARMS;
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_Init(keyVar, NULL, INVALID_DEVID);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        keyInit = 1;
        wcRet = wc_MlDsaKey_SetParams(keyVar, (byte)level);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_ImportPubRaw(keyVar,
            pubIn->buffer, pubIn->size);
        if (wcRet != 0) {
            rc = TPM_RC_KEY;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_VerifyMu(keyVar, sig, (word32)sigSz,
            mu, (word32)muSz, &verifyRes);
        if (wcRet != 0 || verifyRes != 1) {
            rc = TPM_RC_SIGNATURE;
        }
    }

    if (keyInit) {
        wc_MlDsaKey_Free(keyVar);
    }
    FWTPM_FREE_VAR(keyVar);
    return rc;
}

/* FIPS 204 Sec.5.4 requires an approved pre-hash with lambda bits of collision
 * strength. The compatibility macro relaxes only the strength floor. */
int FwMldsaPreHashStrong(TPMI_MLDSA_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH hashAlg)
{
    int lambda;
    int strength;

    switch (parameterSet) {
        case TPM_MLDSA_44: lambda = 128; break;
        case TPM_MLDSA_65: lambda = 192; break;
        case TPM_MLDSA_87: lambda = 256; break;
        default: return 0;
    }
    switch (hashAlg) {
        case TPM_ALG_SHA256:
        case TPM_ALG_SHA3_256: strength = 128; break;
        case TPM_ALG_SHA384:
        case TPM_ALG_SHA3_384: strength = 192; break;
        case TPM_ALG_SHA512:
        case TPM_ALG_SHA3_512: strength = 256; break;
        default: return 0;
    }
#ifdef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
    (void)lambda;
    return (strength >= 128 &&
        wc_HashGetDigestSize(FwGetWcHashType(hashAlg)) > 0);
#else
    return (strength >= lambda &&
        wc_HashGetDigestSize(FwGetWcHashType(hashAlg)) > 0);
#endif
}

/** \brief Hash-ML-DSA sign: pre-hashed variant per FIPS 204 Algorithm 4. */
TPM_RC FwSignMldsaHash(WC_RNG* rng,
    TPMI_MLDSA_PARAMETER_SET parameterSet,
    const byte* seedXi,
    const byte* context, int contextSz,
    TPMI_ALG_HASH hashAlg,
    const byte* digest, int digestSz,
    TPM2B_MLDSA_SIGNATURE* sigOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(keyVar, wc_MlDsaKey);
    int keyInit = 0;
    word32 sigSz;
    int wcHash;
    int wcRet;

    if (contextSz < 0 || contextSz > 255) {
        return TPM_RC_VALUE;
    }

    FWTPM_ALLOC_VAR(keyVar, wc_MlDsaKey);

    wcHash = FwGetWcHashType(hashAlg);
    if (rc == 0 && FwGetWcMldsaLevel(parameterSet) < 0) {
        rc = TPM_RC_PARMS;
    }
    else if (rc == 0 && (wcHash == WC_HASH_TYPE_NONE ||
            !FwMldsaPreHashStrong(parameterSet, hashAlg))) {
        rc = TPM_RC_HASH;
    }
    else if (rc == 0) {
        rc = FwLoadMldsaFromSeed(parameterSet, seedXi, keyVar, &keyInit);
    }

    if (rc == 0) {
        sigSz = (word32)sizeof(sigOut->buffer);
        /* Hedged sign (FIPS 204 Alg 2 step 7) — wolfCrypt requires RNG. */
        wcRet = wc_MlDsaKey_SignCtxHash(
            keyVar,
            context, (byte)contextSz,
            sigOut->buffer, &sigSz,
            digest, (word32)digestSz,
            wcHash, rng);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            sigOut->size = (UINT16)sigSz;
        }
    }

    if (keyInit) {
        wc_MlDsaKey_Free(keyVar);
    }
    FWTPM_FREE_VAR(keyVar);
    return rc;
}

/** \brief Hash-ML-DSA verify: verifies a signature over a pre-hashed digest. */
TPM_RC FwVerifyMldsaHash(TPMI_MLDSA_PARAMETER_SET parameterSet,
    const TPM2B_PUBLIC_KEY_MLDSA* pubIn,
    const byte* context, int contextSz,
    TPMI_ALG_HASH hashAlg,
    const byte* digest, int digestSz,
    const byte* sig, int sigSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(keyVar, wc_MlDsaKey);
    int level;
    int keyInit = 0;
    int verifyRes = 0;
    int wcHash;
    int wcRet;

    if (contextSz < 0 || contextSz > 255) {
        return TPM_RC_VALUE;
    }

    FWTPM_ALLOC_VAR(keyVar, wc_MlDsaKey);

    wcHash = FwGetWcHashType(hashAlg);
    level = FwGetWcMldsaLevel(parameterSet);
    if (level < 0) {
        rc = TPM_RC_PARMS;
    }
    else if (wcHash == WC_HASH_TYPE_NONE ||
            !FwMldsaPreHashStrong(parameterSet, hashAlg)) {
        rc = TPM_RC_HASH;
    }

    if (rc == 0) {
        wcRet = wc_MlDsaKey_Init(keyVar, NULL, INVALID_DEVID);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        keyInit = 1;
        wcRet = wc_MlDsaKey_SetParams(keyVar, (byte)level);
        if (wcRet != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_ImportPubRaw(keyVar, pubIn->buffer, pubIn->size);
        if (wcRet != 0) {
            rc = TPM_RC_KEY;
        }
    }
    if (rc == 0) {
        wcRet = wc_MlDsaKey_VerifyCtxHash(
            keyVar,
            sig, (word32)sigSz,
            context, (byte)contextSz,
            digest, (word32)digestSz,
            wcHash, &verifyRes);
        if (wcRet != 0 || verifyRes != 1) {
            rc = TPM_RC_SIGNATURE;
        }
    }

    if (keyInit) {
        wc_MlDsaKey_Free(keyVar);
    }
    FWTPM_FREE_VAR(keyVar);
    return rc;
}
#endif /* WOLFTPM_MLDSA */

#ifndef NO_RSA
#ifdef WOLFSSL_KEY_GEN
/* Helper: 1 when gcd(p - 1, e) is 1 for the big-endian p, so that e has an
 * inverse modulo p - 1. */
static int FwRsaPrimeFitsExponent(const byte* p, int pSz, UINT32 e)
{
    word64 r = 0;
    word32 a = e, b, t;
    int i;

    for (i = 0; i < pSz; i++) {
        r = ((r << 8) | p[i]) % e;
    }
    b = (word32)((r + e - 1) % e);
    while (b != 0) {
        t = a % b;
        a = b;
        b = t;
    }
    TPM2_ForceZero(&r, sizeof(r));
    return (a == 1);
}

/* Derive a single RSA prime from hierarchy seed via iterative KDFa.
 * Per TPM 2.0 Part 1 Section 26.2:
 *   candidate = KDFa(nameAlg, seed, label, hashUnique, counter, fieldBits)
 *   Set top 2 bits and bottom bit, test for primality and against the
 *   public exponent.
 * Returns 0 on success, stores prime in outPrime. */
static TPM_RC FwDerivePrime(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    const char* label, WC_RNG* rng, UINT32 exponent,
    mp_int* outPrime, int fieldBytes)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte primeBuf[256]; /* max RSA-4096 half = 256 bytes */
    byte counterBuf[4];
    UINT32 counter = 1;
    int isPrime = 0;
    int kdfRet;

    if (fieldBytes <= 0 || fieldBytes > (int)sizeof(primeBuf)) {
        return TPM_RC_KEY_SIZE;
    }

    while (!isPrime && counter < 10000) {
        FwStoreU32BE(counterBuf, counter);
        kdfRet = TPM2_KDFa_ex(nameAlg, seed, FWTPM_SEED_SIZE,
            label, hashUnique, (UINT32)hashUniqueSz,
            counterBuf, sizeof(counterBuf),
            primeBuf, (UINT32)fieldBytes);
        if (kdfRet != fieldBytes) {
            rc = TPM_RC_FAILURE;
            break;
        }

        /* Set top 2 bits (ensure correct bit length) and bottom bit (odd) */
        primeBuf[0] |= 0xC0;
        primeBuf[fieldBytes - 1] |= 0x01;

        rc = mp_read_unsigned_bin(outPrime, primeBuf, (word32)fieldBytes);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
            break;
        }

        /* FIPS 186-4 Table C.3: 28 rounds for RSA-2048 */
        rc = mp_prime_is_prime_ex(outPrime, 28, &isPrime, rng);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
            break;
        }
        if (isPrime && !FwRsaPrimeFitsExponent(primeBuf, fieldBytes,
                exponent)) {
            isPrime = 0;
        }
        counter++;
    }

    TPM2_ForceZero(primeBuf, sizeof(primeBuf));

    if (rc == 0 && !isPrime) {
        rc = TPM_RC_NO_RESULT;
    }
    return rc;
}

/* Derive RSA primary key from hierarchy seed per TPM 2.0 Part 1 Section 26.2.
 * Uses KDFa to derive prime candidates p, q, then constructs the RSA key. */
TPM_RC FwDeriveRsaPrimaryKey(TPMI_ALG_HASH nameAlg,
    const byte* seed, const byte* hashUnique, int hashUniqueSz,
    int keyBits, UINT32 exponent, WC_RNG* rng,
    TPM2B_PUBLIC_KEY_RSA* pubOut,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(rsaKey, RsaKey);
    int rsaInit = 0;
    int fieldBytes;
    word32 modSz, eSz;
    byte eBuf[8];

    FWTPM_ALLOC_VAR(rsaKey, RsaKey);

    if (keyBits == 0) {
        keyBits = 2048;
    }
    if (exponent == 0) {
        exponent = WC_RSA_EXPONENT;
    }
    fieldBytes = keyBits / 16; /* half key in bytes */

    /* No prime p has an even exponent coprime to p - 1, and exponent 1 makes
     * the private key operation the identity. */
    if (rc == 0 && (exponent < 3 || (exponent & 1) == 0)) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        rc = wc_InitRsaKey(rsaKey, NULL);
    }
    if (rc == 0) {
        rsaInit = 1;
    }

    /* Set public exponent */
    if (rc == 0) {
        rc = mp_set_int(&rsaKey->e, (unsigned long)exponent);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Derive p */
    if (rc == 0) {
        rc = FwDerivePrime(nameAlg, seed, hashUnique, hashUniqueSz,
            "RSA p", rng, exponent, &rsaKey->p, fieldBytes);
    }

    /* Derive q */
    if (rc == 0) {
        rc = FwDerivePrime(nameAlg, seed, hashUnique, hashUniqueSz,
            "RSA q", rng, exponent, &rsaKey->q, fieldBytes);
    }

    /* Verify p != q */
    if (rc == 0) {
        if (mp_cmp(&rsaKey->p, &rsaKey->q) == MP_EQ) {
            rc = TPM_RC_NO_RESULT;
        }
    }

    /* Compute n = p * q */
    if (rc == 0) {
        rc = mp_mul(&rsaKey->p, &rsaKey->q, &rsaKey->n);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Compute CRT values: d, dP, dQ, u */
    if (rc == 0) {
        rc = FwRsaComputeCRT(rsaKey, rng);
    }

    /* Mark as private key */
    if (rc == 0) {
        rsaKey->type = RSA_PRIVATE;
    }

    /* Export public modulus */
    if (rc == 0) {
        modSz = (word32)(keyBits / 8);
        if (modSz > sizeof(pubOut->buffer)) {
            modSz = sizeof(pubOut->buffer);
        }
        eSz = (word32)sizeof(eBuf);
        rc = wc_RsaFlattenPublicKey(rsaKey, eBuf, &eSz,
            pubOut->buffer, &modSz);
    }
    if (rc == 0) {
        pubOut->size = (UINT16)modSz;
    }

    /* Export private key to DER */
    if (rc == 0) {
        *privKeyDerSz = wc_RsaKeyToDer(rsaKey, privKeyDer, privKeyDerBufSz);
        if (*privKeyDerSz < 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rsaInit) {
        wc_FreeRsaKey(rsaKey);
    }
    FWTPM_FREE_VAR(rsaKey);
    if (rc != 0 && rc != TPM_RC_KEY_SIZE && rc != TPM_RC_NO_RESULT &&
            rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}
#endif /* WOLFSSL_KEY_GEN */
#endif /* !NO_RSA */

/* ================================================================== */
/* Private key wrapping/unwrapping for Create/Load                     */
/* ================================================================== */

/* Derive child private-blob keys from the parent key and child Name.
 * New endorsement descendants also use ehProof so Clear invalidates old
 * blobs while the EPS-derived primary key remains unchanged. */
int FwDeriveWrapKey(FWTPM_CTX* ctx, const FWTPM_Object* parent,
    const TPM2B_NAME* name,
    byte* aesKey, byte* macKey)
{
    int rc = TPM_RC_SUCCESS;
    byte proof[WC_SHA256_DIGEST_SIZE];
    int useProof;
    int hmacInit = 0;
    FWTPM_DECLARE_VAR(hmac, Hmac);

    if (ctx == NULL || parent == NULL || name == NULL || name->size == 0 ||
            name->size > sizeof(name->name)) {
        return TPM_RC_FAILURE;
    }

    FWTPM_ALLOC_VAR(hmac, Hmac);

    useProof = (parent->hierarchy == TPM_RH_ENDORSEMENT &&
        ctx->endorsementProofVersion != 0);
    if (rc == 0 && useProof) {
        rc = FwComputeProofValue(ctx, TPM_RH_ENDORSEMENT,
            TPM_ALG_SHA256, proof, sizeof(proof));
    }
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
        }
    }

    /* AES key = HMAC-SHA256(parentPriv, label || [ehProof] || name).
     * Use full parent private key as HMAC key — HMAC handles arbitrary-length
     * keys via internal hashing. The previous 32-byte truncation used
     * predictable ASN.1 DER header bytes for RSA keys. */
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256, parent->privKey,
            parent->privKeySize);
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, (const byte*)"fwTPM-wrap-key", 14);
    }
    if (rc == 0 && useProof)
        rc = wc_HmacUpdate(hmac, proof, sizeof(proof));
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, name->name, name->size);
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmac, aesKey);
    }

    /* Use a separate label for the MAC key. */
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256, parent->privKey,
            parent->privKeySize);
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, (const byte*)"fwTPM-wrap-mac", 14);
    }
    if (rc == 0 && useProof)
        rc = wc_HmacUpdate(hmac, proof, sizeof(proof));
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, name->name, name->size);
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmac, macKey);
    }

    if (rc != 0 && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }

    TPM2_ForceZero(proof, sizeof(proof));
    if (hmacInit)
        wc_HmacFree(hmac);
    FWTPM_FREE_VAR(hmac);
    return rc;
}

/* Marshal inner sensitive: type(2) + auth(2+N) + der(2+N) + seedValue(2+N).
 * The seedValue trails the historic layout so a blob written without it
 * still unmarshals. The auth is zero padded to authPadSz, so the size of the
 * blob does not tell its length. */
int FwMarshalSensitive(byte* buf, int bufSz,
    UINT16 sensitiveType, const TPM2B_AUTH* auth, int authPadSz,
    const byte* privKeyDer, int privKeyDerSz,
    const TPM2B_DIGEST* seedValue)
{
    int pos = 0;
    int authSz = (int)auth->size;

    if (pos + 2 > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, sensitiveType);
    pos += 2;

    if (authPadSz < authSz)
        authPadSz = authSz;
    if (pos + 2 + authPadSz > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, (UINT16)authPadSz);
    pos += 2;
    XMEMCPY(buf + pos, auth->buffer, authSz);
    XMEMSET(buf + pos + authSz, 0, authPadSz - authSz);
    pos += authPadSz;

    if (pos + 2 + privKeyDerSz > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, (UINT16)privKeyDerSz);
    pos += 2;
    XMEMCPY(buf + pos, privKeyDer, privKeyDerSz);
    pos += privKeyDerSz;

    if (seedValue->size > sizeof(seedValue->buffer) ||
            pos + 2 + seedValue->size > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, seedValue->size);
    pos += 2;
    if (seedValue->size > 0) {
        XMEMCPY(buf + pos, seedValue->buffer, seedValue->size);
        pos += seedValue->size;
    }

    return pos;
}

/* Marshal sensitive in standard TPM 2.0 format (for Duplicate outer wrapping).
 * Format: totalSize(2) + type(2) + auth(TPM2B) + seedValue(TPM2B) + sensitive(TPM2B)
 * sensData is the raw sensitive component (RSA prime p or ECC scalar d),
 * NOT the DER-encoded private key.
 * This format matches what FwImportParseSensitive and other TPMs expect. */
int FwMarshalSensitiveStd(byte* buf, int bufSz,
    UINT16 sensitiveType, const TPM2B_AUTH* auth,
    const TPM2B_DIGEST* seedValue,
    const byte* sensData, int sensDataSz)
{
    int pos = 0;
    int innerStart;
    UINT16 innerSize;

    /* Leave space for totalSize(2), fill in later */
    if (pos + 2 > bufSz)
        return -1;
    pos += 2;
    innerStart = pos;

    /* sensitiveType */
    if (pos + 2 > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, sensitiveType);
    pos += 2;

    /* authValue (TPM2B) */
    if (pos + 2 + auth->size > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, auth->size);
    pos += 2;
    if (auth->size > 0) {
        XMEMCPY(buf + pos, auth->buffer, auth->size);
        pos += auth->size;
    }

    /* seedValue (TPM2B) */
    if (seedValue->size > sizeof(seedValue->buffer) ||
            pos + 2 + seedValue->size > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, seedValue->size);
    pos += 2;
    if (seedValue->size > 0) {
        XMEMCPY(buf + pos, seedValue->buffer, seedValue->size);
        pos += seedValue->size;
    }

    /* sensitive data (TPM2B) - raw sensitive component */
    if (pos + 2 + sensDataSz > bufSz)
        return -1;
    FwStoreU16BE(buf + pos, (UINT16)sensDataSz);
    pos += 2;
    XMEMCPY(buf + pos, sensData, sensDataSz);
    pos += sensDataSz;

    /* Fill in totalSize */
    innerSize = (UINT16)(pos - innerStart);
    FwStoreU16BE(buf, innerSize);

    return pos;
}

/* Unmarshal inner sensitive */
int FwUnmarshalSensitive(const byte* buf, int bufSz,
    UINT16* sensitiveType, TPM2B_AUTH* auth,
    byte* privKeyDer, int* privKeyDerSz,
    TPM2B_DIGEST* seedValue)
{
    int pos = 0;
    UINT16 sz;

    auth->size = 0;
    if (pos + 2 > bufSz)
        return -1;
    *sensitiveType = FwLoadU16BE(buf + pos);
    pos += 2;

    if (pos + 2 > bufSz)
        return -1;
    sz = FwLoadU16BE(buf + pos);
    pos += 2;
    if (sz > sizeof(auth->buffer))
        return -1;
    if (pos + sz > bufSz)
        return -1;
    if (sz > 0) {
        XMEMCPY(auth->buffer, buf + pos, sz);
        pos += sz;
    }
    /* drop the padding */
    while (sz > 0 && auth->buffer[sz - 1] == 0) {
        sz--;
    }
    auth->size = sz;

    if (pos + 2 > bufSz)
        return -1;
    sz = FwLoadU16BE(buf + pos);
    pos += 2;
    if (pos + sz > bufSz)
        return -1;
    if (sz > FWTPM_MAX_PRIVKEY_DER)
        return -1;
    XMEMCPY(privKeyDer, buf + pos, sz);
    *privKeyDerSz = (int)sz;
    pos += sz;

    /* Optional trailing seedValue */
    seedValue->size = 0;
    if (pos + 2 <= bufSz) {
        sz = FwLoadU16BE(buf + pos);
        pos += 2;
        if (sz > sizeof(seedValue->buffer) || pos + sz > bufSz)
            return -1;
        seedValue->size = sz;
        XMEMCPY(seedValue->buffer, buf + pos, sz);
        pos += sz;
    }

    return pos;
}

#ifndef NO_RSA
/* Complete an RSA key that has n, e and one prime in q, and encode it. The
 * prime becomes p of the key if primeIsP is set and stays q otherwise. */
static int FwRsaDerFromPrime(RsaKey* key, int primeIsP, WC_RNG* rng,
    byte* der, int derBufSz, int* derSz)
{
    int rc = FwRsaPrimeFromModulus(key);

    if (rc == 0 && primeIsP) {
        /* dP is free until FwRsaComputeCRT sets it */
        rc = mp_copy(&key->p, &key->dP);
        if (rc == 0) {
            rc = mp_copy(&key->q, &key->p);
        }
        if (rc == 0) {
            rc = mp_copy(&key->dP, &key->q);
        }
    }
    if (rc == 0) {
        rc = FwRsaComputeCRT(key, rng);
    }
    if (rc == 0) {
        key->type = RSA_PRIVATE;
        *derSz = wc_RsaKeyToDer(key, der, (word32)derBufSz);
        if (*derSz < 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    return rc;
}

/* The prime p of an RSA private key, when the key is exactly the one
 * FwRsaKeyFromPrime makes of that prime and the public key. primeSz is 0 for
 * any other key, which a private blob then keeps whole. */
int FwRsaDerToPrime(const byte* der, int derSz, WC_RNG* rng,
    byte* prime, int* primeSz)
{
    int rc = TPM_RC_SUCCESS;
    int wcRc;
    int keyInit = 0;
    int sz = 0;
    int chkSz = 0;
    word32 idx = 0;
    FWTPM_DECLARE_VAR(key, RsaKey);
    FWTPM_DECLARE_BUF(chk, FWTPM_MAX_PRIVKEY_DER);

    *primeSz = 0;
    FWTPM_ALLOC_VAR(key, RsaKey);
    FWTPM_ALLOC_BUF(chk, FWTPM_MAX_PRIVKEY_DER);

    if (rc == 0) {
        wcRc = wc_InitRsaKey(key, NULL);
        if (wcRc == 0) {
            keyInit = 1;
            wcRc = wc_RsaPrivateKeyDecode(der, &idx, key, (word32)derSz);
        }
        if (wcRc == 0) {
            sz = mp_unsigned_bin_size(&key->p);
            if (sz <= 0 || sz > (int)(MAX_RSA_KEY_BYTES / 2)) {
                wcRc = BUFFER_E;
            }
        }
        if (wcRc == 0) {
            wcRc = mp_to_unsigned_bin(&key->p, prime);
        }
        if (wcRc == 0) {
            wcRc = mp_copy(&key->p, &key->q);
        }
        if (wcRc == 0) {
            wcRc = FwRsaDerFromPrime(key, 1, rng, chk,
                (int)FWTPM_MAX_PRIVKEY_DER, &chkSz);
        }
        if (wcRc == (int)TPM_RC_MEMORY || wcRc == MEMORY_E) {
            rc = TPM_RC_MEMORY;
        }
        else if (wcRc == 0 && chkSz == derSz &&
                XMEMCMP(chk, der, (size_t)derSz) == 0) {
            *primeSz = sz;
        }
    }

    if (keyInit) {
        wc_FreeRsaKey(key);
    }
    if (*primeSz == 0) {
        TPM2_ForceZero(prime, MAX_RSA_KEY_BYTES / 2);
    }
    FWTPM_FREE_VAR(key);
    TPM2_ForceZero(chk, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_FREE_BUF(chk);
    return rc;
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
/* The scalar of an ECC private key, when the key is exactly the one
 * FwEccKeyFromScalar makes of it. scalarSz is 0 for any other key, which a
 * private blob then keeps whole. */
int FwEccDerToScalar(const byte* der, int derSz, byte* scalar, int* scalarSz)
{
    int rc = TPM_RC_SUCCESS;
    int wcRc;
    int keyInit = 0;
    int chkSz;
    word32 idx = 0;
    word32 sz = MAX_ECC_BYTES;
    FWTPM_DECLARE_VAR(key, ecc_key);
    FWTPM_DECLARE_BUF(chk, FWTPM_MAX_PRIVKEY_DER);

    *scalarSz = 0;
    FWTPM_ALLOC_VAR(key, ecc_key);
    FWTPM_ALLOC_BUF(chk, FWTPM_MAX_PRIVKEY_DER);

    if (rc == 0) {
        wcRc = wc_ecc_init(key);
        if (wcRc == 0) {
            keyInit = 1;
            wcRc = wc_EccPrivateKeyDecode(der, &idx, key, (word32)derSz);
        }
        if (wcRc == 0) {
            PRIVATE_KEY_UNLOCK();
            chkSz = wc_EccKeyToDer(key, chk, (word32)FWTPM_MAX_PRIVKEY_DER);
            if (chkSz == derSz && XMEMCMP(chk, der, (size_t)derSz) == 0) {
                wcRc = wc_ecc_export_private_only(key, scalar, &sz);
                if (wcRc == 0) {
                    *scalarSz = (int)sz;
                }
            }
            PRIVATE_KEY_LOCK();
        }
        if (wcRc == MEMORY_E) {
            rc = TPM_RC_MEMORY;
        }
    }

    if (keyInit) {
        wc_ecc_free(key);
    }
    FWTPM_FREE_VAR(key);
    TPM2_ForceZero(chk, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_FREE_BUF(chk);
    return rc;
}
#endif /* HAVE_ECC */

#ifdef FWTPM_NV_COMPAT_4_2
#define FW_PRIV_IV_SIZE_SZ 0
#else
#define FW_PRIV_IV_SIZE_SZ 2
#endif

/* Wrap sensitive into TPM2B_PRIVATE using parent's key, with the key in the
 * form the blob keeps. A fresh random IV per blob keeps every child on its
 * own AES-CFB keystream.
 * Format: integritySize(2) + integrity(32) + ivSize(2) + iv(16) +
 *         encSensSize(2) + encSens(N)
 * The ivSize is absent in blobs of older releases and with
 * FWTPM_NV_COMPAT_4_2.
 */
int FwWrapPrivateStored(FWTPM_CTX* ctx, FWTPM_Object* parent, WC_RNG* rng,
    const TPM2B_NAME* name,
    UINT16 sensitiveType, const TPM2B_AUTH* auth,
    const byte* privKeyDer, int privKeyDerSz,
    const TPM2B_DIGEST* seedValue,
    TPM2B_PRIVATE* outPriv)
{
    int rc = TPM_RC_SUCCESS;
    byte aesKey[FWTPM_MAX_SYM_KEY_SIZE], aesIV[AES_BLOCK_SIZE];
    byte macKey[WC_SHA256_DIGEST_SIZE];
    FWTPM_DECLARE_BUF(sensBuf, FWTPM_MAX_SENSITIVE_SIZE);
    byte hmacDigest[WC_SHA256_DIGEST_SIZE];
    FWTPM_DECLARE_VAR(aes, Aes);
    FWTPM_DECLARE_VAR(hmac, Hmac);
    int sensSz = 0;
    int authPadSz = 0;
    int aesInit = 0;
    int hmacInit = 0;
    int pos = 0;

    FWTPM_ALLOC_BUF(sensBuf, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_ALLOC_VAR(aes, Aes);
    FWTPM_ALLOC_VAR(hmac, Hmac);

#ifndef FWTPM_NV_COMPAT_4_2
    /* The auth takes the digest size of the nameAlg, which starts the Name.
     * wolfTPM 4.2.0 would keep the padding as part of the auth. */
    if (rc == 0 && name->size > sizeof(UINT16)) {
        authPadSz = TPM2_GetHashDigestSize(
            (TPMI_ALG_HASH)FwLoadU16BE(name->name));
    }
#endif

    /* Marshal inner sensitive */
    if (rc == 0) {
        sensSz = FwMarshalSensitive(sensBuf,
            (int)FWTPM_MAX_SENSITIVE_SIZE,
            sensitiveType, auth, authPadSz, privKeyDer, privKeyDerSz,
            seedValue);
        if (sensSz < 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Derive wrapping keys from parent and child Name, fresh IV per blob */
    if (rc == 0) {
        rc = FwDeriveWrapKey(ctx, parent, name, aesKey, macKey);
    }
    if (rc == 0) {
        if (rng == NULL ||
                wc_RNG_GenerateBlock(rng, aesIV, AES_BLOCK_SIZE) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* AES-CFB encrypt in place */
    if (rc == 0) {
        rc = wc_AesInit(aes, NULL, INVALID_DEVID);
        if (rc == 0) {
            aesInit = 1;
            rc = wc_AesSetKey(aes, aesKey, 32, aesIV, AES_ENCRYPTION);
        }
        if (rc == 0) {
            rc = wc_AesCfbEncrypt(aes, sensBuf, sensBuf, sensSz);
        }
        if (aesInit) {
            wc_AesFree(aes);
        }
    }

    /* HMAC integrity over IV and encrypted data */
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
        }
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256, macKey, sizeof(macKey));
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, aesIV, AES_BLOCK_SIZE);
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, sensBuf, sensSz);
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmac, hmacDigest);
    }
    if (hmacInit) {
        wc_HmacFree(hmac);
    }

    /* Pack into TPM2B_PRIVATE */
    if (rc == 0) {
        int totalSz = 2 + WC_SHA256_DIGEST_SIZE + FW_PRIV_IV_SIZE_SZ +
            AES_BLOCK_SIZE + 2 + sensSz;
        if (totalSz > (int)sizeof(outPriv->buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        outPriv->buffer[pos++] = 0;
        outPriv->buffer[pos++] = WC_SHA256_DIGEST_SIZE;
        XMEMCPY(outPriv->buffer + pos, hmacDigest, WC_SHA256_DIGEST_SIZE);
        pos += WC_SHA256_DIGEST_SIZE;
    #if FW_PRIV_IV_SIZE_SZ > 0
        FwStoreU16BE(outPriv->buffer + pos, AES_BLOCK_SIZE);
        pos += 2;
    #endif
        XMEMCPY(outPriv->buffer + pos, aesIV, AES_BLOCK_SIZE);
        pos += AES_BLOCK_SIZE;
        FwStoreU16BE(outPriv->buffer + pos, (UINT16)sensSz);
        pos += 2;
        XMEMCPY(outPriv->buffer + pos, sensBuf, sensSz);
        pos += sensSz;
        outPriv->size = (UINT16)pos;
    }

    if (rc != 0 && rc != TPM_RC_FAILURE && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }

    TPM2_ForceZero(aesKey, sizeof(aesKey));
    TPM2_ForceZero(macKey, sizeof(macKey));
    TPM2_ForceZero(aesIV, sizeof(aesIV));
    TPM2_ForceZero(hmacDigest, sizeof(hmacDigest));
    TPM2_ForceZero(sensBuf, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_FREE_BUF(sensBuf);
    FWTPM_FREE_VAR(aes);
    FWTPM_FREE_VAR(hmac);
    return rc;
}

/* Wrap a private key, keeping one prime of an RSA key or the scalar of an ECC
 * key when FwRsaKeyFromPrime or FwEccKeyFromScalar makes exactly the key of
 * it, and any other key whole. With FWTPM_NV_COMPAT_4_2 every key is whole. */
int FwWrapPrivate(FWTPM_CTX* ctx, FWTPM_Object* parent, WC_RNG* rng,
    const TPM2B_NAME* name,
    UINT16 sensitiveType, const TPM2B_AUTH* auth,
    const byte* privKeyDer, int privKeyDerSz,
    const TPM2B_DIGEST* seedValue,
    TPM2B_PRIVATE* outPriv)
{
    int rc = TPM_RC_SUCCESS;
#if !defined(NO_RSA) && !defined(FWTPM_NV_COMPAT_4_2)
    int primeSz = 0;
    FWTPM_DECLARE_BUF(prime, MAX_RSA_KEY_BYTES / 2);
#endif
#if defined(HAVE_ECC) && !defined(FWTPM_NV_COMPAT_4_2)
    int scalarSz = 0;
    byte scalar[MAX_ECC_BYTES];
#endif

#if !defined(NO_RSA) && !defined(FWTPM_NV_COMPAT_4_2)
    FWTPM_ALLOC_BUF(prime, MAX_RSA_KEY_BYTES / 2);
    if (rc == 0 && sensitiveType == TPM_ALG_RSA) {
        rc = FwRsaDerToPrime(privKeyDer, privKeyDerSz, rng, prime, &primeSz);
        if (rc == 0 && primeSz > 0) {
            privKeyDer = prime;
            privKeyDerSz = primeSz;
        }
    }
#endif
#if defined(HAVE_ECC) && !defined(FWTPM_NV_COMPAT_4_2)
    /* An X25519 key is the 32-byte scalar already, and any DER key is longer */
    if (rc == 0 && sensitiveType == TPM_ALG_ECC && privKeyDerSz != 32) {
        rc = FwEccDerToScalar(privKeyDer, privKeyDerSz, scalar, &scalarSz);
        if (rc == 0 && scalarSz > 0) {
            privKeyDer = scalar;
            privKeyDerSz = scalarSz;
        }
    }
#endif
    if (rc == 0) {
        rc = FwWrapPrivateStored(ctx, parent, rng, name, sensitiveType, auth,
            privKeyDer, privKeyDerSz, seedValue, outPriv);
    }
#if defined(HAVE_ECC) && !defined(FWTPM_NV_COMPAT_4_2)
    TPM2_ForceZero(scalar, sizeof(scalar));
#endif
#if !defined(NO_RSA) && !defined(FWTPM_NV_COMPAT_4_2)
    TPM2_ForceZero(prime, MAX_RSA_KEY_BYTES / 2);
    FWTPM_FREE_BUF(prime);
#endif
    return rc;
}

/* Check the integrity of a TPM2B_PRIVATE whose IV is at ivPos, and find its
 * encrypted sensitive area. */
static int FwCheckPrivate(Hmac* hmac, const byte* macKey,
    const TPM2B_PRIVATE* inPriv, int ivPos, int* encSensPos,
    UINT16* encSensSize)
{
    int rc = TPM_RC_SUCCESS;
    int pos = ivPos + AES_BLOCK_SIZE;
    byte hmacCheck[WC_SHA256_DIGEST_SIZE];

    if (pos + 2 > inPriv->size) {
        return TPM_RC_FAILURE;
    }
    *encSensSize = FwLoadU16BE(inPriv->buffer + pos);
    pos += 2;
    if (pos + *encSensSize > inPriv->size ||
            *encSensSize > (int)FWTPM_MAX_SENSITIVE_SIZE) {
        return TPM_RC_FAILURE;
    }
    *encSensPos = pos;

    rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256, macKey, WC_SHA256_DIGEST_SIZE);
        if (rc == 0) {
            rc = wc_HmacUpdate(hmac, inPriv->buffer + ivPos, AES_BLOCK_SIZE);
        }
        if (rc == 0) {
            rc = wc_HmacUpdate(hmac, inPriv->buffer + pos, *encSensSize);
        }
        if (rc == 0) {
            rc = wc_HmacFinal(hmac, hmacCheck);
        }
        wc_HmacFree(hmac);
    }
    if (rc == 0 && TPM2_ConstantCompare(inPriv->buffer + 2, hmacCheck,
            WC_SHA256_DIGEST_SIZE) != 0) {
        rc = TPM_RC_INTEGRITY;
    }
    TPM2_ForceZero(hmacCheck, sizeof(hmacCheck));
    return rc;
}

/* Unwrap TPM2B_PRIVATE using parent's key */
int FwUnwrapPrivate(FWTPM_CTX* ctx, FWTPM_Object* parent,
    const TPM2B_NAME* name,
    const TPM2B_PRIVATE* inPriv,
    UINT16* sensitiveType, TPM2B_AUTH* auth,
    byte* privKeyDer, int* privKeyDerSz,
    TPM2B_DIGEST* seedValue)
{
    int rc = TPM_RC_SUCCESS;
    byte aesKey[FWTPM_MAX_SYM_KEY_SIZE], aesIV[AES_BLOCK_SIZE];
    byte macKey[WC_SHA256_DIGEST_SIZE];
    FWTPM_DECLARE_BUF(decBuf, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_DECLARE_VAR(aes, Aes);
    FWTPM_DECLARE_VAR(hmac, Hmac);
    int aesInit = 0;
    int ivPos = 0;
    int pos = 0;
    UINT16 integritySize = 0, encSensSize = 0;

    FWTPM_ALLOC_BUF(decBuf, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_ALLOC_VAR(aes, Aes);
    FWTPM_ALLOC_VAR(hmac, Hmac);

    if (inPriv->size < 2 + WC_SHA256_DIGEST_SIZE + AES_BLOCK_SIZE + 2) {
        rc = TPM_RC_FAILURE;
    }

    if (rc == 0) {
        integritySize = FwLoadU16BE(inPriv->buffer);
        if (integritySize != WC_SHA256_DIGEST_SIZE) {
            rc = TPM_RC_INTEGRITY;
        }
    }

    /* Derive wrapping keys from parent and the presented public area's Name */
    if (rc == 0) {
        rc = FwDeriveWrapKey(ctx, parent, name, aesKey, macKey);
    }

    /* The IV has a size, except in a blob of an older release. The IV of such
     * a blob can start like that size, so the integrity decides. */
    if (rc == 0) {
        ivPos = 2 + WC_SHA256_DIGEST_SIZE;
        if (FwLoadU16BE(inPriv->buffer + ivPos) == AES_BLOCK_SIZE) {
            rc = FwCheckPrivate(hmac, macKey, inPriv, ivPos + 2, &pos,
                &encSensSize);
            if (rc == 0) {
                ivPos += 2;
            }
            else if (FwCheckPrivate(hmac, macKey, inPriv, ivPos, &pos,
                    &encSensSize) == 0) {
                rc = 0;
            }
        }
        else {
            rc = FwCheckPrivate(hmac, macKey, inPriv, ivPos, &pos,
                &encSensSize);
        }
    }
    if (rc == 0) {
        XMEMCPY(aesIV, inPriv->buffer + ivPos, AES_BLOCK_SIZE);
    }
    /* FwCheckPrivate enforces this too; repeated where decBuf is filled */
    if (rc == 0 && encSensSize > FWTPM_MAX_SENSITIVE_SIZE) {
        rc = TPM_RC_FAILURE;
    }

    /* AES-CFB decrypt (CFB mode uses encryption direction for both) */
    if (rc == 0) {
        XMEMCPY(decBuf, inPriv->buffer + pos, encSensSize);
        rc = wc_AesInit(aes, NULL, INVALID_DEVID);
        if (rc == 0) {
            aesInit = 1;
            rc = wc_AesSetKey(aes, aesKey, 32, aesIV, AES_ENCRYPTION);
        }
        if (rc == 0) {
            rc = wc_AesCfbDecrypt(aes, decBuf, decBuf, encSensSize);
        }
        if (aesInit) {
            wc_AesFree(aes);
        }
    }

    /* Unmarshal sensitive */
    if (rc == 0) {
        if (FwUnmarshalSensitive(decBuf, encSensSize,
                sensitiveType, auth, privKeyDer, privKeyDerSz,
                seedValue) < 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc != 0 && rc != TPM_RC_INTEGRITY && rc != TPM_RC_FAILURE &&
            rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }

    TPM2_ForceZero(aesKey, sizeof(aesKey));
    TPM2_ForceZero(macKey, sizeof(macKey));
    TPM2_ForceZero(aesIV, sizeof(aesIV));
    TPM2_ForceZero(decBuf, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_FREE_BUF(decBuf);
    FWTPM_FREE_VAR(aes);
    FWTPM_FREE_VAR(hmac);
    return rc;
}

/* ================================================================== */
/* Context blob wrap/unwrap (ContextSave/ContextLoad)                  */
/* ================================================================== */

#ifndef FWTPM_NO_CONTEXT
/* Fold a 64-bit value into an HMAC as big-endian, used to bind the context
 * sequence counter into the blob MAC for replay protection. */
static int FwHmacUpdateU64(Hmac* hmac, UINT64 v)
{
    byte b[8];
    int i;
    for (i = 0; i < 8; i++) {
        b[i] = (byte)(v >> (56 - 8 * i));
    }
    return wc_HmacUpdate(hmac, b, (word32)sizeof(b));
}

/* Encrypt-then-MAC context blob protection using the per-boot key.
 * Layout: iv(16) | ciphertext(plainSz) | hmac(32)
 * Returns 0 on success, sets *outSz. */
int FwWrapContextBlob(FWTPM_CTX* ctx, UINT64 seq, byte ctxType,
    const byte* plain, int plainSz,
    byte* out, int outBufSz, int* outSz)
{
    int rc = TPM_RC_SUCCESS;
    byte iv[AES_BLOCK_SIZE];
    FWTPM_DECLARE_VAR(aes, Aes);
    FWTPM_DECLARE_VAR(hmac, Hmac);
    int aesInit = 0;
    int hmacInit = 0;
    int totalSz = AES_BLOCK_SIZE + plainSz + WC_SHA256_DIGEST_SIZE;

    *outSz = 0;
    if (!ctx->ctxProtectKeyValid || totalSz > outBufSz) {
        return TPM_RC_FAILURE;
    }

    FWTPM_ALLOC_VAR(aes, Aes);
    FWTPM_ALLOC_VAR(hmac, Hmac);

    /* Generate random IV */
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&ctx->rng, iv, AES_BLOCK_SIZE);
    }

    /* AES-CFB encrypt */
    if (rc == 0) {
        rc = wc_AesInit(aes, NULL, INVALID_DEVID);
        if (rc == 0) {
            aesInit = 1;
            rc = wc_AesSetKey(aes, ctx->ctxProtectKey, AES_256_KEY_SIZE, iv, AES_ENCRYPTION);
        }
    }
    if (rc == 0) {
        XMEMCPY(out, iv, AES_BLOCK_SIZE);
        rc = wc_AesCfbEncrypt(aes, out + AES_BLOCK_SIZE, plain, plainSz);
    }
    if (aesInit) {
        wc_AesFree(aes);
    }

    /* HMAC-SHA256 over iv || ciphertext */
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
        }
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256,
            ctx->ctxProtectKey, sizeof(ctx->ctxProtectKey));
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, out, AES_BLOCK_SIZE + plainSz);
    }
    if (rc == 0) {
        rc = FwHmacUpdateU64(hmac, seq);
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, &ctxType, 1);
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmac, out + AES_BLOCK_SIZE + plainSz);
    }
    if (hmacInit) {
        wc_HmacFree(hmac);
    }

    if (rc == 0) {
        *outSz = totalSz;
    }
    else {
        TPM2_ForceZero(out, totalSz);
        rc = TPM_RC_FAILURE;
    }

    TPM2_ForceZero(iv, sizeof(iv));
    FWTPM_FREE_VAR(aes);
    FWTPM_FREE_VAR(hmac);
    return rc;
}

/* Verify-then-decrypt context blob. Returns 0 on success, sets *outSz. */
int FwUnwrapContextBlob(FWTPM_CTX* ctx, UINT64 seq, byte ctxType,
    const byte* in, int inSz,
    byte* out, int outBufSz, int* outSz)
{
    int rc = TPM_RC_SUCCESS;
    byte computedHmac[WC_SHA256_DIGEST_SIZE];
    FWTPM_DECLARE_VAR(aes, Aes);
    FWTPM_DECLARE_VAR(hmac, Hmac);
    int aesInit = 0;
    int hmacInit = 0;
    int cipherSz;

    *outSz = 0;
    /* Minimum: iv(16) + at least 1 byte ciphertext + hmac(32) */
    if (!ctx->ctxProtectKeyValid ||
        inSz < AES_BLOCK_SIZE + 1 + WC_SHA256_DIGEST_SIZE) {
        return TPM_RC_FAILURE;
    }

    cipherSz = inSz - AES_BLOCK_SIZE - WC_SHA256_DIGEST_SIZE;
    if (cipherSz > outBufSz) {
        return TPM_RC_SIZE;
    }

    FWTPM_ALLOC_VAR(aes, Aes);
    FWTPM_ALLOC_VAR(hmac, Hmac);

    /* Verify HMAC over iv || ciphertext */
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
        }
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256,
            ctx->ctxProtectKey, sizeof(ctx->ctxProtectKey));
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, in, AES_BLOCK_SIZE + cipherSz);
    }
    if (rc == 0) {
        rc = FwHmacUpdateU64(hmac, seq);
    }
    if (rc == 0) {
        rc = wc_HmacUpdate(hmac, &ctxType, 1);
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmac, computedHmac);
    }
    if (hmacInit) {
        wc_HmacFree(hmac);
    }

    if (rc == 0) {
        if (TPM2_ConstantCompare(computedHmac,
                in + AES_BLOCK_SIZE + cipherSz,
                WC_SHA256_DIGEST_SIZE) != 0) {
            rc = TPM_RC_INTEGRITY;
        }
    }

    /* AES-CFB decrypt using IV from blob.
     * CFB mode uses the encrypt direction internally for both
     * encryption and decryption (encrypts IV, XORs with data). */
    if (rc == 0) {
        rc = wc_AesInit(aes, NULL, INVALID_DEVID);
        if (rc == 0) {
            aesInit = 1;
            rc = wc_AesSetKey(aes, ctx->ctxProtectKey, AES_256_KEY_SIZE, in, AES_ENCRYPTION);
        }
    }
    if (rc == 0) {
        rc = wc_AesCfbDecrypt(aes, out, in + AES_BLOCK_SIZE, cipherSz);
    }
    if (aesInit) {
        wc_AesFree(aes);
    }

    if (rc == 0) {
        *outSz = cipherSz;
    }
    else if (rc != TPM_RC_INTEGRITY) {
        TPM2_ForceZero(out, cipherSz);
        rc = TPM_RC_FAILURE;
    }

    TPM2_ForceZero(computedHmac, sizeof(computedHmac));
    FWTPM_FREE_VAR(aes);
    FWTPM_FREE_VAR(hmac);
    return rc;
}
#endif /* !FWTPM_NO_CONTEXT */

/* ================================================================== */
/* Seed encrypt/decrypt                                                */
/* ================================================================== */

/* --- Shared helper: decrypt encrypted seed with RSA OAEP or ECC ECDH+KDFe ---
 * Used by Import ("DUPLICATE"), StartAuthSession ("SECRET"),
 * and ActivateCredential ("IDENTITY"). */
TPM_RC FwDecryptSeed(FWTPM_CTX* ctx,
    const FWTPM_Object* keyObj,
    const byte* encSeedBuf, UINT16 encSeedSz,
    const byte* oaepLabel, int oaepLabelSz,
    const char* kdfLabel,
    byte* seedBuf, int seedBufSz, int* seedSzOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMI_ALG_HASH nameAlg = keyObj->pub.nameAlg;
    int digestSz = TPM2_GetHashDigestSize(nameAlg);

#ifndef NO_RSA
    if (keyObj->pub.type == TPM_ALG_RSA) {
        FWTPM_DECLARE_VAR(rsaKey, RsaKey);
        int rsaKeyInit = 0;
        enum wc_HashType wcHash = FwGetWcHashType(nameAlg);

        FWTPM_ALLOC_VAR(rsaKey, RsaKey);

        rc = FwImportRsaKeyFromDer(keyObj, rsaKey);
        if (rc == 0) {
            rsaKeyInit = 1;
            wc_RsaSetRNG(rsaKey, &ctx->rng);
            rc = wc_RsaPrivateDecrypt_ex(encSeedBuf, (word32)encSeedSz,
                seedBuf, (word32)seedBufSz, rsaKey,
                WC_RSA_OAEP_PAD, wcHash,
                FwGetMgfType(nameAlg), (byte*)(uintptr_t)oaepLabel,
                oaepLabelSz);
            if (rc <= 0 || rc > seedBufSz) {
                /* Bound output to caller buffer */
                TPM2_ForceZero(seedBuf, seedBufSz);
                rc = TPM_RC_FAILURE;
            }
            else {
                *seedSzOut = rc;
                rc = 0;
            }
        }
        else {
            rc = TPM_RC_FAILURE;
        }
        if (rsaKeyInit) {
            wc_FreeRsaKey(rsaKey);
        }
        FWTPM_FREE_VAR(rsaKey);
    }
    else
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    if (keyObj->pub.type == TPM_ALG_ECC) {
        FWTPM_DECLARE_VAR(privKey, ecc_key);
        FWTPM_DECLARE_VAR(ephemPub, ecc_key);
        int privKeyInit = 0;
        int ephemPubInit = 0;
        byte sharedZ[MAX_ECC_BYTES];
        word32 sharedZSz = sizeof(sharedZ);
        UINT16 xSz = 0, ySz = 0;
        byte xBuf[MAX_ECC_BYTES], yBuf[MAX_ECC_BYTES];
        int wcCurve;
        int p;

        FWTPM_ALLOC_VAR(privKey, ecc_key);
        FWTPM_ALLOC_VAR(ephemPub, ecc_key);

        if (encSeedSz < 4) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            p = 0;
            xSz = FwLoadU16BE(encSeedBuf + p);
            p += 2;
            if (xSz > MAX_ECC_BYTES || p + xSz > encSeedSz) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0) {
            XMEMCPY(xBuf, encSeedBuf + p, xSz);
            p += xSz;
            if (p + 2 > encSeedSz) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0) {
            ySz = FwLoadU16BE(encSeedBuf + p);
            p += 2;
            if (ySz > MAX_ECC_BYTES || p + ySz > encSeedSz) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0) {
            XMEMCPY(yBuf, encSeedBuf + p, ySz);
            wcCurve = FwGetWcCurveId(
                keyObj->pub.parameters.eccDetail.curveID);
            if (wcCurve < 0) {
                rc = TPM_RC_CURVE;
            }
        }

        if (rc == 0) {
            rc = FwImportEccKeyFromDer(keyObj, privKey);
            if (rc == 0) {
                privKeyInit = 1;
                wc_ecc_set_rng(privKey, &ctx->rng);
            }
            else {
                rc = TPM_RC_FAILURE;
            }
        }
        if (rc == 0) {
            rc = wc_ecc_init(ephemPub);
            if (rc == 0) {
                ephemPubInit = 1;
                rc = (int)FwEccImportUnsigned(ephemPub, xBuf, xSz, yBuf, ySz,
                    NULL, 0, wcCurve);
            }
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        /* Validate ephemeral point is on the expected curve to
         * prevent invalid curve attacks */
        if (rc == 0) {
            rc = wc_ecc_check_key(ephemPub);
            if (rc != 0) {
                rc = TPM_RC_ECC_POINT;
            }
        }
        if (rc == 0) {
            PRIVATE_KEY_UNLOCK();
            rc = wc_ecc_shared_secret(privKey, ephemPub,
                sharedZ, &sharedZSz);
            PRIVATE_KEY_LOCK();
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }

        if (ephemPubInit) {
            wc_ecc_free(ephemPub);
        }
        if (privKeyInit) {
            wc_ecc_free(privKey);
        }

        if (rc == 0) {
            *seedSzOut = TPM2_KDFe_ex(nameAlg,
                sharedZ, (int)sharedZSz, kdfLabel,
                xBuf, (int)xSz,
                keyObj->pub.unique.ecc.x.buffer,
                    (int)keyObj->pub.unique.ecc.x.size,
                seedBuf, digestSz);
            if (*seedSzOut != digestSz) {
                TPM2_ForceZero(seedBuf, seedBufSz);
                rc = TPM_RC_FAILURE;
            }
        }
        TPM2_ForceZero(sharedZ, sizeof(sharedZ));
        FWTPM_FREE_VAR(privKey);
        FWTPM_FREE_VAR(ephemPub);
    }
    else
#endif /* HAVE_ECC */
#ifdef WOLFTPM_MLKEM
    if (keyObj->pub.type == TPM_ALG_MLKEM) {
        /* ML-KEM Labeled KEM per Part 1 Sec.47.4 Eq.66:
         *   K = ML-KEM.Decap(privateKey, ciphertext)
         *   seed = KDFa(nameAlg, K, label, ciphertext, publicKey, bits) */
        TPM2B_SHARED_SECRET sharedK;
        XMEMSET(&sharedK, 0, sizeof(sharedK));
        if (keyObj->privKeySize != MAX_MLKEM_PRIV_SEED_SIZE) {
            rc = TPM_RC_KEY;
        }
        if (rc == 0) {
            rc = FwDecapsulateMlkem(
                keyObj->pub.parameters.mlkemDetail.parameterSet,
                keyObj->privKey,
                encSeedBuf, encSeedSz, &sharedK);
        }
        if (rc == 0) {
            /* K is 32-byte ML-KEM secret per FIPS 203 (Part 1 47.4 errata) */
            int kdfRc = TPM2_KDFa_ex(nameAlg,
                sharedK.buffer, sharedK.size, kdfLabel,
                encSeedBuf, (UINT32)encSeedSz,
                keyObj->pub.unique.mlkem.buffer,
                    (UINT32)keyObj->pub.unique.mlkem.size,
                seedBuf, (UINT32)digestSz);
            if (kdfRc != digestSz) {
                rc = TPM_RC_FAILURE;
            }
            else {
                *seedSzOut = digestSz;
            }
        }
        if (rc != 0) {
            TPM2_ForceZero(seedBuf, seedBufSz);
        }
        TPM2_ForceZero(&sharedK, sizeof(sharedK));
        (void)oaepLabel; (void)oaepLabelSz;
    }
    else
#endif /* WOLFTPM_MLKEM */
    {
        (void)ctx; (void)encSeedBuf; (void)encSeedSz;
        (void)oaepLabel; (void)oaepLabelSz; (void)kdfLabel;
        (void)seedBuf; (void)seedBufSz; (void)seedSzOut;
        (void)nameAlg; (void)digestSz;
        rc = TPM_RC_KEY;
    }
    return rc;
}

/* Encrypt a seed to a public key (inverse of FwDecryptSeed).
 * RSA: generates random seed, RSA OAEP encrypts to keyObj's public key.
 * ECC: generates ephemeral ECDH key, derives seed via KDFe.
 * Returns seed in seedBuf, encrypted seed (for outSymSeed) in encSeedBuf. */
TPM_RC FwEncryptSeed(FWTPM_CTX* ctx,
    const FWTPM_Object* keyObj,
    const byte* oaepLabel, int oaepLabelSz,
    const char* kdfLabel,
    byte* seedBuf, int seedBufSz, int* seedSzOut,
    byte* encSeedBuf, int encSeedBufSz, int* encSeedSzOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMI_ALG_HASH nameAlg = keyObj->pub.nameAlg;
    int digestSz = TPM2_GetHashDigestSize(nameAlg);

    *seedSzOut = 0;
    *encSeedSzOut = 0;

#ifndef NO_RSA
    if (keyObj->pub.type == TPM_ALG_RSA) {
        FWTPM_DECLARE_VAR(rsaKey, RsaKey);
        int rsaKeyInit = 0;
        enum wc_HashType wcHash = FwGetWcHashType(nameAlg);
        int encSz;

        FWTPM_ALLOC_VAR(rsaKey, RsaKey);

        /* Generate random seed */
        if (digestSz <= 0 || digestSz > seedBufSz) {
            rc = TPM_RC_SIZE;
        }
        if (rc == 0) {
            rc = wc_RNG_GenerateBlock(&ctx->rng, seedBuf, (word32)digestSz);
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }

        /* Load newParent's public key */
        if (rc == 0) {
            rc = FwImportRsaPubFromPublic(&keyObj->pub, rsaKey);
            if (rc == 0) {
                rsaKeyInit = 1;
                wc_RsaSetRNG(rsaKey, &ctx->rng);
            }
            else {
                rc = TPM_RC_KEY;
            }
        }

        /* RSA OAEP encrypt seed */
        if (rc == 0) {
            encSz = wc_RsaPublicEncrypt_ex(seedBuf, (word32)digestSz,
                encSeedBuf, (word32)encSeedBufSz, rsaKey, &ctx->rng,
                WC_RSA_OAEP_PAD, wcHash,
                FwGetMgfType(nameAlg), (byte*)(uintptr_t)oaepLabel,
                oaepLabelSz);
            if (encSz <= 0) {
                rc = TPM_RC_FAILURE;
            }
            else {
                *seedSzOut = digestSz;
                *encSeedSzOut = encSz;
            }
        }

        if (rsaKeyInit) {
            wc_FreeRsaKey(rsaKey);
        }
        FWTPM_FREE_VAR(rsaKey);
        if (rc != 0) {
            TPM2_ForceZero(seedBuf, seedBufSz);
        }
    }
    else
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    if (keyObj->pub.type == TPM_ALG_ECC) {
        FWTPM_DECLARE_VAR(parentPub, ecc_key);
        FWTPM_DECLARE_VAR(ephemKey, ecc_key);
        int parentPubInit = 0;
        int ephemKeyInit = 0;
        byte sharedZ[MAX_ECC_BYTES];
        word32 sharedZSz = sizeof(sharedZ);
        byte ephemX[MAX_ECC_BYTES], ephemY[MAX_ECC_BYTES];
        word32 ephemXSz = sizeof(ephemX);
        word32 ephemYSz = sizeof(ephemY);
        int wcCurve;
        int p;

        FWTPM_ALLOC_VAR(parentPub, ecc_key);
        FWTPM_ALLOC_VAR(ephemKey, ecc_key);

        wcCurve = FwGetWcCurveId(
            keyObj->pub.parameters.eccDetail.curveID);
        if (wcCurve < 0) {
            rc = TPM_RC_CURVE;
        }

        /* Import parent's public key */
        if (rc == 0) {
            rc = FwImportEccPubFromPublic(&keyObj->pub, parentPub);
            if (rc == 0) {
                parentPubInit = 1;
            }
            else {
                rc = TPM_RC_KEY;
            }
        }

        /* Generate ephemeral key pair on same curve */
        if (rc == 0) {
            rc = wc_ecc_init(ephemKey);
            if (rc == 0) {
                ephemKeyInit = 1;
                wc_ecc_set_rng(ephemKey, &ctx->rng);
                rc = wc_ecc_make_key(&ctx->rng,
                    wc_ecc_get_curve_size_from_id(wcCurve), ephemKey);
            }
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }

        /* ECDH shared secret */
        if (rc == 0) {
            PRIVATE_KEY_UNLOCK();
            rc = wc_ecc_shared_secret(ephemKey, parentPub,
                sharedZ, &sharedZSz);
            PRIVATE_KEY_LOCK();
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }

        /* Export ephemeral public key */
        if (rc == 0) {
            rc = wc_ecc_export_public_raw(ephemKey,
                ephemX, &ephemXSz, ephemY, &ephemYSz);
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }

        /* Derive seed via KDFe(nameAlg, Z, label, ephemX, parentX) */
        if (rc == 0) {
            if (digestSz <= 0 || digestSz > seedBufSz) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0) {
            int kdfRc = TPM2_KDFe_ex(nameAlg,
                sharedZ, (int)sharedZSz, kdfLabel,
                ephemX, (int)ephemXSz,
                keyObj->pub.unique.ecc.x.buffer,
                    (int)keyObj->pub.unique.ecc.x.size,
                seedBuf, digestSz);
            if (kdfRc != digestSz) {
                rc = TPM_RC_FAILURE;
            }
            else {
                *seedSzOut = digestSz;
            }
        }

        /* Pack encSeed: xSz(2) + x(N) + ySz(2) + y(N) */
        if (rc == 0) {
            p = 0;
            if ((int)(4 + ephemXSz + ephemYSz) > encSeedBufSz) {
                rc = TPM_RC_SIZE;
            }
            else {
                FwStoreU16BE(encSeedBuf + p, ephemXSz);
                p += 2;
                XMEMCPY(encSeedBuf + p, ephemX, ephemXSz);
                p += (int)ephemXSz;
                FwStoreU16BE(encSeedBuf + p, ephemYSz);
                p += 2;
                XMEMCPY(encSeedBuf + p, ephemY, ephemYSz);
                p += (int)ephemYSz;
                *encSeedSzOut = p;
            }
        }

        if (ephemKeyInit) {
            wc_ecc_free(ephemKey);
        }
        if (parentPubInit) {
            wc_ecc_free(parentPub);
        }
        TPM2_ForceZero(sharedZ, sizeof(sharedZ));
        FWTPM_FREE_VAR(parentPub);
        FWTPM_FREE_VAR(ephemKey);
        if (rc != 0) {
            TPM2_ForceZero(seedBuf, seedBufSz);
        }
    }
    else
#endif /* HAVE_ECC */
#ifdef WOLFTPM_MLKEM
    if (keyObj->pub.type == TPM_ALG_MLKEM) {
        /* ML-KEM Labeled KEM per Part 1 Sec.47.4 Eq.66:
         *   (K, ciphertext) = ML-KEM.Encap(publicKey)
         *   seed = KDFa(nameAlg, K, label, ciphertext, publicKey, bits)
         *   encSeed = ciphertext (TPM2B_KEM_CIPHERTEXT contents). */
        TPM2B_SHARED_SECRET sharedK;
        FWTPM_DECLARE_VAR(ciphertext, TPM2B_KEM_CIPHERTEXT);

        FWTPM_CALLOC_VAR(ciphertext, TPM2B_KEM_CIPHERTEXT);
        XMEMSET(&sharedK, 0, sizeof(sharedK));

        if (digestSz <= 0 || digestSz > seedBufSz) {
            rc = TPM_RC_SIZE;
        }
        if (rc == 0) {
            rc = FwEncapsulateMlkem(&ctx->rng,
                keyObj->pub.parameters.mlkemDetail.parameterSet,
                &keyObj->pub.unique.mlkem,
                &sharedK, ciphertext);
        }
        if (rc == 0 && ciphertext->size > encSeedBufSz) {
            rc = TPM_RC_SIZE;
        }
        if (rc == 0) {
            /* K is 32-byte ML-KEM secret per FIPS 203 (Part 1 47.4 errata) */
            int kdfRc = TPM2_KDFa_ex(nameAlg,
                sharedK.buffer, sharedK.size, kdfLabel,
                ciphertext->buffer, (UINT32)ciphertext->size,
                keyObj->pub.unique.mlkem.buffer,
                    (UINT32)keyObj->pub.unique.mlkem.size,
                seedBuf, (UINT32)digestSz);
            if (kdfRc != digestSz) {
                rc = TPM_RC_FAILURE;
            }
            else {
                *seedSzOut = digestSz;
                XMEMCPY(encSeedBuf, ciphertext->buffer, ciphertext->size);
                *encSeedSzOut = ciphertext->size;
            }
        }
        if (rc != 0) {
            TPM2_ForceZero(seedBuf, seedBufSz);
        }
        TPM2_ForceZero(&sharedK, sizeof(sharedK));
        FWTPM_FREE_VAR(ciphertext);
        (void)oaepLabel; (void)oaepLabelSz;
    }
    else
#endif /* WOLFTPM_MLKEM */
    {
        (void)ctx; (void)oaepLabel; (void)oaepLabelSz; (void)kdfLabel;
        (void)seedBuf; (void)seedBufSz; (void)seedSzOut;
        (void)encSeedBuf; (void)encSeedBufSz; (void)encSeedSzOut;
        (void)nameAlg; (void)digestSz;
        rc = TPM_RC_KEY;
    }
    return rc;
}

/* ================================================================== */
/* Import helpers                                                      */
/* ================================================================== */

/* --- Import helper: verify HMAC integrity and AES-CFB decrypt duplicate --- */
TPM_RC FwImportVerifyAndDecrypt(
    TPMI_ALG_HASH parentNameAlg,
    const byte* hmacKeyBuf, int digestSz,
    const byte* aesKey, int symKeySz,
    const byte* nameBuf, int nameSz,
    const byte* dupBuf, UINT16 dupSz,
    byte* plainSens, int plainSensBufSz, int* plainSensSzOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int dupPos;
    UINT16 integritySize;
    const byte* integrity;
    const byte* encSens;
    int encSensSz;
    byte hmacCalc[64];
    FWTPM_DECLARE_VAR(aesObj, Aes);
    int aesInit = 0;
    FWTPM_DECLARE_VAR(hmacObj, Hmac);
    byte zeroIV[AES_BLOCK_SIZE];
    enum wc_HashType wcHmacType;
    int sizeMismatch;
    int hmacDiff;

    FWTPM_ALLOC_VAR(aesObj, Aes);
    FWTPM_ALLOC_VAR(hmacObj, Hmac);

    /* Parse duplicate structure */
    if (dupSz < 4) {
        rc = TPM_RC_INSUFFICIENT;
    }
    if (rc == 0) {
        integritySize = FwLoadU16BE(dupBuf);
        dupPos = 2;
        if (integritySize > (UINT16)sizeof(hmacCalc)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && dupPos + integritySize > (int)dupSz) {
        rc = TPM_RC_INSUFFICIENT;
    }
    if (rc == 0) {
        integrity = dupBuf + dupPos;
        dupPos += integritySize;
        encSens = dupBuf + dupPos;
        encSensSz = (int)dupSz - dupPos;
        if (encSensSz <= 0) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }

    /* Verify HMAC integrity:
     * HMAC-nameAlg(hmacKeyBuf, encSens || name.name) */
    if (rc == 0) {
        wcHmacType = FwGetWcHashType(parentNameAlg);
        rc = wc_HmacInit(hmacObj, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(hmacObj, (int)wcHmacType,
            hmacKeyBuf, (word32)digestSz);
        if (rc == 0) {
            rc = wc_HmacUpdate(hmacObj, encSens, (word32)encSensSz);
        }
        if (rc == 0) {
            rc = wc_HmacUpdate(hmacObj, nameBuf, (word32)nameSz);
        }
        if (rc == 0) {
            rc = wc_HmacFinal(hmacObj, hmacCalc);
        }
        wc_HmacFree(hmacObj);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        /* Always run TPM2_ConstantCompare over min(sizes) so timing doesn't
         * leak size match and we don't read past integrity[integritySize] */
        word32 cmpSz = (integritySize < (UINT16)digestSz) ?
            (word32)integritySize : (word32)digestSz;
        sizeMismatch = (integritySize != (UINT16)digestSz);
        hmacDiff = TPM2_ConstantCompare(integrity, hmacCalc, cmpSz);
        if (sizeMismatch | hmacDiff) {
            rc = TPM_RC_INTEGRITY;
        }
    }

    /* AES-CFB decrypt encSens -> plainSens, IV = 0 */
    if (rc == 0) {
        if (encSensSz > plainSensBufSz) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        XMEMCPY(plainSens, encSens, (size_t)encSensSz);
        XMEMSET(zeroIV, 0, sizeof(zeroIV));
        rc = wc_AesInit(aesObj, NULL, INVALID_DEVID);
        if (rc == 0) {
            aesInit = 1;
            rc = wc_AesSetKey(aesObj, aesKey, (word32)symKeySz,
                zeroIV, AES_ENCRYPTION);
        }
        if (rc == 0) {
            rc = wc_AesCfbDecrypt(aesObj, plainSens, plainSens,
                (word32)encSensSz);
        }
        if (aesInit) {
            wc_AesFree(aesObj);
        }
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc == 0) {
        *plainSensSzOut = encSensSz;
    }
    else {
        /* Zero caller's output buffer on any failure — it may contain
         * partially decrypted sensitive data. */
        TPM2_ForceZero(plainSens, plainSensBufSz);
    }

    TPM2_ForceZero(hmacCalc, sizeof(hmacCalc));
    FWTPM_FREE_VAR(aesObj);
    FWTPM_FREE_VAR(hmacObj);
    return rc;
}

/* --- Import helper: parse decrypted TPM2B_SENSITIVE --- */
TPM_RC FwImportParseSensitive(
    const byte* plainSens, int plainSensSz,
    UINT16* sensType, TPM2B_AUTH* importedAuth,
    const byte** seedOut, UINT16* seedSzOut,
    UINT16* primeSzOut, byte* primeBuf, int primeBufSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int sp = 0;
    UINT16 totalSensSize, avSz, svSz, primeSz;

    if (sp + 2 > plainSensSz) {
        rc = TPM_RC_INSUFFICIENT;
    }
    if (rc == 0) {
        totalSensSize = FwLoadU16BE(plainSens + sp);
        sp += 2;
        if ((int)totalSensSize + 2 != plainSensSz) {
            return TPM_RC_SIZE;
        }
        if (sp + 2 > plainSensSz) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }
    if (rc == 0) {
        *sensType = FwLoadU16BE(plainSens + sp);
        sp += 2;
        if (sp + 2 > plainSensSz) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }

    /* authValue */
    if (rc == 0) {
        avSz = FwLoadU16BE(plainSens + sp);
        sp += 2;
        XMEMSET(importedAuth, 0, sizeof(*importedAuth));
        if (avSz > sizeof(importedAuth->buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        importedAuth->size = avSz;
        if (avSz > 0) {
            if (sp + avSz > plainSensSz) {
                rc = TPM_RC_INSUFFICIENT;
            }
            if (rc == 0) {
                XMEMCPY(importedAuth->buffer, plainSens + sp, avSz);
                sp += avSz;
            }
        }
    }

    /* seedValue */
    if (rc == 0) {
        if (sp + 2 > plainSensSz) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }
    if (rc == 0) {
        svSz = FwLoadU16BE(plainSens + sp);
        sp += 2;
        if (sp + svSz > plainSensSz) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }
    if (rc == 0) {
        *seedOut = plainSens + sp;
        *seedSzOut = svSz;
        sp += svSz;
        if (sp + 2 > plainSensSz) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }

    /* sensitive (a prime for RSA, private scalar d for ECC, the key for
     * KEYEDHASH and SYMCIPHER) */
    if (rc == 0) {
        primeSz = FwLoadU16BE(plainSens + sp);
        sp += 2;
        if (primeSz > (UINT16)primeBufSz) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && sp + primeSz > plainSensSz) {
        rc = TPM_RC_INSUFFICIENT;
    }
    if (rc == 0 && sp + primeSz != plainSensSz) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        XMEMCPY(primeBuf, plainSens + sp, primeSz);
        *primeSzOut = primeSz;
    }

    return rc;
}

#ifndef NO_RSA
/* The RSA private key of a public area and one prime. The prime becomes p of
 * the key if primeIsP is set and q otherwise. */
TPM_RC FwRsaKeyFromPrime(const TPMT_PUBLIC* pub,
    const byte* prime, word32 primeSz, int primeIsP,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSzOut,
    WC_RNG* rng)
{
    int rc = 0;
    int rsaKeyInit = 0;
    UINT32 exponent = pub->parameters.rsaDetail.exponent;
    FWTPM_DECLARE_VAR(rsaKey, RsaKey);

    FWTPM_ALLOC_VAR(rsaKey, RsaKey);

    if (exponent == 0) {
        exponent = WC_RSA_EXPONENT;
    }
    if (rc == 0) {
        rc = wc_InitRsaKey(rsaKey, NULL);
    }
    if (rc == 0) {
        rsaKeyInit = 1;
        rc = mp_read_unsigned_bin(&rsaKey->n, pub->unique.rsa.buffer,
            (word32)pub->unique.rsa.size);
    }
    if (rc == 0) {
        rc = mp_set_int(&rsaKey->e, (unsigned long)exponent);
    }
    if (rc == 0) {
        rc = mp_read_unsigned_bin(&rsaKey->q, prime, primeSz);
    }
    if (rc == 0) {
        rc = FwRsaDerFromPrime(rsaKey, primeIsP, rng, privKeyDer,
            privKeyDerBufSz, privKeyDerSzOut);
    }
    if (rsaKeyInit) {
        wc_FreeRsaKey(rsaKey);
    }
    FWTPM_FREE_VAR(rsaKey);
    if (rc == MEMORY_E) {
        rc = TPM_RC_MEMORY;
    }
    else if (rc != 0 && rc != TPM_RC_MEMORY && rc != TPM_RC_BINDING) {
        rc = TPM_RC_FAILURE;
    }
    return (TPM_RC)rc;
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
/* The ECC private key of a public area and a scalar. rng is for the check
 * that they belong together, and NULL leaves the check out. */
TPM_RC FwEccKeyFromScalar(const TPMT_PUBLIC* pub,
    const byte* scalar, word32 scalarSz,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSzOut,
    WC_RNG* rng)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(eccKey, ecc_key);
    int eccKeyInit = 0;
    int wcCurve;

    FWTPM_ALLOC_VAR(eccKey, ecc_key);

    wcCurve = FwGetWcCurveId(pub->parameters.eccDetail.curveID);
    if (wcCurve < 0) {
        rc = TPM_RC_CURVE;
    }
    if (rc == 0) {
        rc = wc_ecc_init(eccKey);
        if (rc == 0) {
            eccKeyInit = 1;
            rc = FwEccImportUnsigned(eccKey,
                pub->unique.ecc.x.buffer, pub->unique.ecc.x.size,
                pub->unique.ecc.y.buffer, pub->unique.ecc.y.size,
                scalar, scalarSz, wcCurve);
        }
        if (rc == 0 && rng != NULL) {
            rc = FwEccCheckBinding(eccKey, rng);
        }
        if (rc == 0) {
            PRIVATE_KEY_UNLOCK();
            *privKeyDerSzOut = wc_EccKeyToDer(eccKey, privKeyDer,
                privKeyDerBufSz);
            PRIVATE_KEY_LOCK();
            if (*privKeyDerSzOut <= 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        if (eccKeyInit) {
            wc_ecc_free(eccKey);
        }
        if (rc != 0 && rc != TPM_RC_BINDING && rc != TPM_RC_KEY_SIZE &&
                rc != TPM_RC_ECC_POINT && rc != TPM_RC_MEMORY) {
            rc = TPM_RC_FAILURE;
        }
    }
    FWTPM_FREE_VAR(eccKey);
    return rc;
}
#endif /* HAVE_ECC */

/* --- Import helper: reconstruct ECC/RSA private key from sensitive data --- */
TPM_RC FwImportReconstructKey(
    const TPM2B_PUBLIC* objectPublic, UINT16 sensType,
    const byte* primeBuf, UINT16 primeSz,
    byte* privKeyDer, int privKeyDerBufSz, int* privKeyDerSzOut,
    WC_RNG* rng)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    /* Validate that sensitive type matches the public area type to prevent
     * type confusion (e.g., ECC scalar used with RSA public params) */
    if (sensType != objectPublic->publicArea.type) {
        return TPM_RC_TYPE;
    }

#ifdef FWTPM_HAVE_X25519
    if (FwIsX25519(&objectPublic->publicArea)) {
        rc = FwX25519KeyFromScalar(&objectPublic->publicArea, primeBuf,
            primeSz, rng, privKeyDer, privKeyDerBufSz, privKeyDerSzOut);
    }
    else
#endif
#ifdef HAVE_ECC
    if (sensType == TPM_ALG_ECC && primeSz > 0) {
        rc = FwEccKeyFromScalar(&objectPublic->publicArea, primeBuf, primeSz,
            privKeyDer, privKeyDerBufSz, privKeyDerSzOut, rng);
    }
    else
#endif /* HAVE_ECC */
#ifndef NO_RSA
    if (sensType == TPM_ALG_RSA && primeSz > 0) {
        rc = FwRsaKeyFromPrime(&objectPublic->publicArea, primeBuf, primeSz,
            0, privKeyDer, privKeyDerBufSz, privKeyDerSzOut, rng);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    else
#endif /* !NO_RSA */
    {
        (void)objectPublic; (void)primeBuf; (void)primeSz;
        (void)privKeyDer; (void)privKeyDerBufSz; (void)privKeyDerSzOut;
        (void)rng;
        rc = TPM_RC_TYPE;
    }
    return rc;
}

/* ================================================================== */
/* Key import from DER/Public                                          */
/* ================================================================== */

/* --- Helper: import key from DER for crypto operations --- */
#ifndef NO_RSA
int FwImportRsaKeyFromDer(const FWTPM_Object* obj, RsaKey* key)
{
    word32 idx = 0;
    int rc;
    rc = wc_InitRsaKey(key, NULL);
    if (rc != 0)
        return rc;
    rc = wc_RsaPrivateKeyDecode(obj->privKey, &idx, key, obj->privKeySize);
    if (rc != 0) { wc_FreeRsaKey(key); return rc; }
    return 0;
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
int FwImportEccKeyFromDer(const FWTPM_Object* obj, ecc_key* key)
{
    word32 idx = 0;
    int rc;
    if (FwGetWcCurveId(obj->pub.parameters.eccDetail.curveID) < 0)
        return TPM_RC_CURVE;
    rc = wc_ecc_init(key);
    if (rc != 0)
        return rc;
    rc = wc_EccPrivateKeyDecode(obj->privKey, &idx, key, obj->privKeySize);
    if (rc != 0) { wc_ecc_free(key); return rc; }
    return 0;
}
#endif /* HAVE_ECC */

#ifdef HAVE_ECC
/* Import TPM2B coordinates and an optional private scalar into an
 * initialized key. wc_ecc_import_unsigned reads curve-width values and takes
 * no lengths, so each value is right-aligned into the full width. */
TPM_RC FwEccImportUnsigned(ecc_key* key, const byte* x, word32 xSz,
    const byte* y, word32 ySz, const byte* d, word32 dSz, int wcCurve)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte xBuf[MAX_ECC_BYTES];
    byte yBuf[MAX_ECC_BYTES];
    byte dBuf[MAX_ECC_BYTES];
    byte order[MAX_ECC_BYTES];
    byte nonZero = 0;
    int orderBits = 0;
    int i;
    int wcRc;
    int keySz = wc_ecc_get_curve_size_from_id(wcCurve);

    if (keySz <= 0 || keySz > MAX_ECC_BYTES) {
        return TPM_RC_CURVE;
    }
    while (xSz > (word32)keySz && *x == 0) {
        x++;
        xSz--;
    }
    while (ySz > (word32)keySz && *y == 0) {
        y++;
        ySz--;
    }
    while (d != NULL && dSz > (word32)keySz && *d == 0) {
        d++;
        dSz--;
    }
    if (xSz > (word32)keySz || ySz > (word32)keySz) {
        rc = TPM_RC_ECC_POINT;
    }
    else if (d != NULL && dSz > (word32)keySz) {
        rc = TPM_RC_KEY_SIZE;
    }
    if (rc == 0) {
        XMEMSET(xBuf, 0, sizeof(xBuf));
        XMEMSET(yBuf, 0, sizeof(yBuf));
        XMEMSET(dBuf, 0, sizeof(dBuf));
        XMEMCPY(xBuf + keySz - xSz, x, xSz);
        XMEMCPY(yBuf + keySz - ySz, y, ySz);
        if (d != NULL) {
            XMEMCPY(dBuf + keySz - dSz, d, dSz);
            rc = FwEccGetCurveOrder(wcCurve, order, keySz, &orderBits);
        }
    }
    /* A private scalar is in [1, n-1] */
    if (rc == 0 && d != NULL) {
        for (i = 0; i < keySz; i++) {
            nonZero |= dBuf[i];
        }
        if (nonZero == 0 || !FwCtLessBE(dBuf, order, keySz)) {
            rc = TPM_RC_KEY_SIZE;
        }
    }
    if (rc == 0) {
        wcRc = wc_ecc_import_unsigned(key, xBuf, yBuf,
            (d != NULL) ? dBuf : NULL, wcCurve);
        /* wolfCrypt checks the scalar against the point itself when built
         * with WOLFSSL_VALIDATE_ECC_IMPORT */
        if (wcRc == ECC_PRIV_KEY_E) {
            rc = TPM_RC_BINDING;
        }
        else if (wcRc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    TPM2_ForceZero(dBuf, sizeof(dBuf));
    return rc;
}
#endif /* HAVE_ECC */

#ifdef HAVE_ECC
/* The private scalar of a loaded key has to generate its public point, else
 * the Name would describe a key the TPM does not hold (Part 3 Sec.12.3.1). */
TPM_RC FwEccCheckBinding(ecc_key* key, WC_RNG* rng)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcRc;
    ecc_point* pub = wc_ecc_new_point();

    if (pub == NULL) {
        return TPM_RC_MEMORY;
    }
#ifdef ECC_TIMING_RESISTANT
    wcRc = wc_ecc_make_pub_ex(key, pub, rng);
#else
    (void)rng;
    wcRc = wc_ecc_make_pub(key, pub);
#endif
    if (wcRc != 0 || wc_ecc_cmp_point(pub, &key->pubkey) != MP_EQ) {
        rc = TPM_RC_BINDING;
    }
    wc_ecc_del_point(pub);
    return rc;
}
#endif /* HAVE_ECC */

#ifndef NO_RSA
/* Import public-only RSA key from TPMT_PUBLIC */
int FwImportRsaPubFromPublic(const TPMT_PUBLIC* pub, RsaKey* key)
{
    int rc;
    UINT32 exponent = pub->parameters.rsaDetail.exponent;
    byte expBuf[4]; /* big-endian exponent for wc_RsaPublicKeyDecodeRaw */
    int expSz;

    if (exponent == 0) {
        exponent = WC_RSA_EXPONENT;
    }

    /* Store exponent as big-endian, trimming leading zeros */
    FwStoreU32BE(expBuf, exponent);
    expSz = 4;
    while (expSz > 1 && expBuf[4 - expSz] == 0) {
        expSz--;
    }

    rc = wc_InitRsaKey(key, NULL);
    if (rc != 0)
        return rc;
    rc = wc_RsaPublicKeyDecodeRaw(
        pub->unique.rsa.buffer, pub->unique.rsa.size,
        expBuf + (4 - expSz), expSz, key);
    if (rc != 0) { wc_FreeRsaKey(key); return rc; }
    return 0;
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
/* Import public-only ECC key from TPMT_PUBLIC */
int FwImportEccPubFromPublic(const TPMT_PUBLIC* pub, ecc_key* key)
{
    int rc;
    int wcCurve = FwGetWcCurveId(pub->parameters.eccDetail.curveID);
    if (wcCurve < 0)
        return TPM_RC_CURVE;

    rc = wc_ecc_init(key);
    if (rc != 0)
        return rc;
    rc = (int)FwEccImportUnsigned(key,
        pub->unique.ecc.x.buffer, pub->unique.ecc.x.size,
        pub->unique.ecc.y.buffer, pub->unique.ecc.y.size,
        NULL, 0, wcCurve);
    if (rc != 0) { wc_ecc_free(key); return rc; }
    return 0;
}
#endif /* HAVE_ECC */

#ifndef NO_RSA
/* Import RSA key: use private DER if available, else public from TPMT_PUBLIC */
int FwImportRsaKey(const FWTPM_Object* obj, RsaKey* key)
{
    if (obj->privKeySize > 0) {
        return FwImportRsaKeyFromDer(obj, key);
    }
    return FwImportRsaPubFromPublic(&obj->pub, key);
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
/* Import ECC key: use private DER if available, else public from TPMT_PUBLIC */
int FwImportEccKey(const FWTPM_Object* obj, ecc_key* key)
{
    if (obj->privKeySize > 0) {
        return FwImportEccKeyFromDer(obj, key);
    }
    return FwImportEccPubFromPublic(&obj->pub, key);
}

#if !defined(FWTPM_NO_ZGEN_2PHASE) || !defined(FWTPM_NO_ECC_ENCRYPT) || \
    !defined(FWTPM_NO_ECDAA)
/* R = k * P on the curve of key, with k secret, returning both coordinates.
 * xBuf/yBuf must each hold at least curve byte length. ECC_INF_E if R is the
 * point at infinity. */
static int FwEccMulPoint(const ecc_key* key, mp_int* k, ecc_point* P,
    WC_RNG* rng, byte* xBuf, word32* xSz, byte* yBuf, word32* ySz)
{
    int rc;
    int curveIdx;
    ecc_point* R = NULL;
    mp_int prime, a, order;
    const ecc_set_type* dp;
    int primeInit = 0, aInit = 0, orderInit = 0;

    curveIdx = wc_ecc_get_curve_idx(key->dp->id);
    if (curveIdx < 0)
        return ECC_BAD_ARG_E;
    dp = wc_ecc_get_curve_params(curveIdx);
    if (dp == NULL)
        return ECC_BAD_ARG_E;

    R = wc_ecc_new_point();
    if (R == NULL)
        return MEMORY_E;

    rc = mp_init(&prime);
    if (rc == 0) {
        primeInit = 1;
        rc = mp_init(&a);
    }
    if (rc == 0) {
        aInit = 1;
        rc = mp_init(&order);
    }
    if (rc == 0) {
        orderInit = 1;
        rc = mp_read_radix(&prime, dp->prime, MP_RADIX_HEX);
    }
    if (rc == 0)
        rc = mp_read_radix(&a, dp->Af, MP_RADIX_HEX);
    if (rc == 0)
        rc = mp_read_radix(&order, dp->order, MP_RADIX_HEX);
    if (rc == 0) {
        rc = wc_ecc_mulmod_ex2(k, P, R, &a, &prime, &order, rng, 1, NULL);
    }
    if (rc == 0 && mp_iszero(R->x) && mp_iszero(R->y)) {
        rc = ECC_INF_E;
    }

    /* Export x and y with fixed-size left-zero padding to the curve byte
     * length. Using mp_unsigned_bin_size/mp_to_unsigned_bin here would drop
     * leading zero bytes (~1/256 per coordinate for a random point), which
     * both breaks ZGen_2Phase callers that expect curve-length outputs and
     * leaks the leading-zero count of the shared point. */
    if (rc == 0) {
        *xSz = (word32)dp->size;
        rc = mp_to_unsigned_bin_len(R->x, xBuf, dp->size);
    }
    if (rc == 0) {
        *ySz = (word32)dp->size;
        rc = mp_to_unsigned_bin_len(R->y, yBuf, dp->size);
    }

    if (orderInit)
        mp_clear(&order);
    if (aInit)
        mp_clear(&a);
    if (primeInit)
        mp_clear(&prime);
    wc_ecc_del_point(R);
    return rc;
}
#endif /* !FWTPM_NO_ZGEN_2PHASE || !FWTPM_NO_ECC_ENCRYPT || !FWTPM_NO_ECDAA */

#if !defined(FWTPM_NO_ZGEN_2PHASE) || !defined(FWTPM_NO_ECC_ENCRYPT)
/* Compute ECDH shared point R = priv.k * peer.pub, returning both x and y
 * coordinates. wc_ecc_shared_secret only returns x; ZGen_2Phase marshals a
 * full TPM2B_ECC_POINT, TPM_ALG_ECMQV requires y as well, and the Part 1
 * Annex C encryption used by TPM2_ECC_Encrypt hashes x2 || M || y2.
 * xBuf/yBuf must each hold at least curve byte length. */
int FwEccSharedPoint(ecc_key* priv, ecc_key* peer, WC_RNG* rng,
    byte* xBuf, word32* xSz, byte* yBuf, word32* ySz)
{
    if (priv == NULL || peer == NULL || rng == NULL || xBuf == NULL ||
        xSz == NULL || yBuf == NULL || ySz == NULL) {
        return BAD_FUNC_ARG;
    }
    return FwEccMulPoint(priv, ecc_get_k(priv), &peer->pubkey, rng,
        xBuf, xSz, yBuf, ySz);
}
#endif /* !FWTPM_NO_ZGEN_2PHASE || !FWTPM_NO_ECC_ENCRYPT */

#if !defined(FWTPM_NO_ECSCHNORR) || !defined(FWTPM_NO_ECDAA)
typedef struct FwEccNums {
    mp_int order;
    mp_int a;
    mp_int b;
} FwEccNums;

/* Init nums, with the order of the curve of key */
static TPM_RC FwEccNumsInit(FwEccNums* nums, const ecc_key* key)
{
    if (mp_init_multi(&nums->order, &nums->a, &nums->b, NULL, NULL,
            NULL) != 0) {
        return TPM_RC_FAILURE;
    }
    if (mp_read_radix(&nums->order, key->dp->order, MP_RADIX_HEX) != 0) {
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

/* out = H(a || b) */
static TPM_RC FwHashPair(UINT16 hashAlg, const byte* a, int aSz,
    const byte* b, int bSz, byte* out)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(hash, wc_HashAlg);
    enum wc_HashType hashType = FwGetWcHashType(hashAlg);
    int hashInit = 0;

    FWTPM_ALLOC_VAR(hash, wc_HashAlg);

    if (rc == 0 && hashType == WC_HASH_TYPE_NONE) {
        rc = TPM_RC_SCHEME;
    }
    if (rc == 0) {
        if (wc_HashInit(hash, hashType) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }
    if (rc == 0 && (wc_HashUpdate(hash, hashType, a, (word32)aSz) != 0 ||
            wc_HashUpdate(hash, hashType, b, (word32)bSz) != 0 ||
            wc_HashFinal(hash, hashType, out) != 0)) {
        rc = TPM_RC_FAILURE;
    }
    if (hashInit) {
        wc_HashFree(hash, hashType);
    }
    FWTPM_FREE_VAR(hash);
    return rc;
}

/* s = k + e*d mod n, with k and the private scalar d of key secret. The
 * arithmetic is not constant time, so it runs on values masked with a random
 * b: s = (b*k + e*(b*d)) * b^-1 mod n. s can be k. */
static TPM_RC FwEccSchnorrS(ecc_key* key, mp_int* k, mp_int* e, WC_RNG* rng,
    mp_int* s)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcRc;
    FWTPM_DECLARE_VAR(nums, FwEccNums);

    FWTPM_CALLOC_VAR(nums, FwEccNums);

    if (rc == 0) {
        rc = FwEccNumsInit(nums, key);
        if (rc == 0) {
            wcRc = wc_ecc_gen_k(rng, key->dp->size, &nums->b, &nums->order);
            if (wcRc == 0)
                wcRc = mp_mulmod(&nums->b, ecc_get_k(key), &nums->order,
                    &nums->a);
            if (wcRc == 0)
                wcRc = mp_mulmod(&nums->a, e, &nums->order, &nums->a);
            if (wcRc == 0)
                wcRc = mp_mulmod(&nums->b, k, &nums->order, s);
            if (wcRc == 0)
                wcRc = mp_add(s, &nums->a, s);
            if (wcRc == 0)
                wcRc = mp_mod(s, &nums->order, s);
            if (wcRc == 0)
                wcRc = mp_invmod(&nums->b, &nums->order, &nums->b);
            if (wcRc == 0)
                wcRc = mp_mulmod(s, &nums->b, &nums->order, s);
            if (wcRc != 0)
                rc = TPM_RC_FAILURE;
        }
        mp_forcezero(&nums->a);
        mp_forcezero(&nums->b);
        mp_clear(&nums->order);
    }
    FWTPM_FREE_VAR(nums);
    return rc;
}

/* P = the generator of the curve dp */
static int FwEccLoadGenerator(ecc_point* P, const ecc_set_type* dp)
{
    int rc = mp_read_radix(P->x, dp->Gx, MP_RADIX_HEX);

    if (rc == 0)
        rc = mp_read_radix(P->y, dp->Gy, MP_RADIX_HEX);
    if (rc == 0)
        rc = mp_set(P->z, 1);
    return rc;
}
#endif /* !FWTPM_NO_ECSCHNORR || !FWTPM_NO_ECDAA */

#ifndef FWTPM_NO_ECDAA
/* P = the point (x, y), which has to be on the curve. With hashAlg, x is
 * H(x) mod p. */
static TPM_RC FwEccLoadPoint(ecc_point* P, const ecc_set_type* dp,
    UINT16 hashAlg, const byte* x, UINT16 xSz, const byte* y, UINT16 ySz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte hash[TPM_MAX_DIGEST_SIZE];
    int hashSz = TPM2_GetHashDigestSize(hashAlg);

    if (hashAlg != TPM_ALG_NULL) {
        if (hashSz <= 0) {
            return TPM_RC_HASH;
        }
        /* z holds p until it is set */
        if (wc_Hash(FwGetWcHashType(hashAlg), x, xSz, hash,
                (word32)hashSz) != 0 ||
                mp_read_unsigned_bin(P->x, hash, (word32)hashSz) != 0 ||
                mp_read_radix(P->z, dp->prime, MP_RADIX_HEX) != 0 ||
                mp_mod(P->x, P->z, P->x) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    else if (mp_read_unsigned_bin(P->x, x, xSz) != 0) {
        rc = TPM_RC_ECC_POINT;
    }
    if (rc == 0 && (mp_read_unsigned_bin(P->y, y, ySz) != 0 ||
            mp_set(P->z, 1) != 0 ||
            wc_ecc_point_is_on_curve(P,
                wc_ecc_get_curve_idx(dp->id)) != 0)) {
        rc = TPM_RC_ECC_POINT;
    }
    return rc;
}

/* The commit value r of commit count for key obj (Part 1 Sec.44.2.4) */
static TPM_RC FwEccCommitR(const FWTPM_CTX* ctx, const FWTPM_Object* obj,
    const ecc_key* key, UINT64 count, mp_int* r)
{
    TPM_RC rc;
    byte buf[MAX_ECC_BYTES];
    byte order[MAX_ECC_BYTES];
    byte context[sizeof(UINT64) + 1];
    int keySz = key->dp->size;
    int orderBits = 0;
    int tries;

    rc = FwEccGetCurveOrder(key->dp->id, order, keySz, &orderBits);
    FwStoreU64BE(context, count);
    /* A value that is not below the order is drawn again, under a context
     * with the number of the try added */
    for (tries = 0; rc == 0; tries++) {
        context[sizeof(UINT64)] = (byte)tries;
        if (tries > 0xFF || TPM2_KDFa_ex(CONTEXT_INTEGRITY_HASH_ALG,
                ctx->commitNonce, (UINT32)sizeof(ctx->commitNonce),
                "ECDAA Commit", obj->name.name, obj->name.size, context,
                (UINT32)(sizeof(UINT64) + (tries > 0)), buf,
                (UINT32)keySz) != keySz) {
            rc = TPM_RC_FAILURE;
        }
        else {
            if ((orderBits & 7) != 0) {
                buf[0] &= (byte)((1 << (orderBits & 7)) - 1);
            }
            if (FwCtLessBE(buf, order, keySz)) {
                break;
            }
        }
    }
    if (rc == 0 && (mp_read_unsigned_bin(r, buf, (word32)keySz) != 0 ||
            mp_iszero(r))) {
        rc = TPM_RC_FAILURE;
    }
    TPM2_ForceZero(buf, sizeof(buf));
    return rc;
}

/* The full commit count for the 16 bits of it in a signing scheme (Part 1
 * Sec.44.2.5) */
static TPM_RC FwEccCommitCount(const FWTPM_CTX* ctx, UINT16 counter,
    UINT64* count)
{
    UINT16 age = (UINT16)((UINT16)ctx->commitCount - counter);

    if (age == 0 || age > FWTPM_SPLIT_MAX) {
        return TPM_RC_RANGE;
    }
    if (((ctx->commitArray >> (counter % FWTPM_SPLIT_MAX)) & 1) == 0) {
        return TPM_RC_VALUE;
    }
    *count = ctx->commitCount - age;
    return TPM_RC_SUCCESS;
}

/* out = [k]P */
static TPM_RC FwEccCommitMul(const ecc_key* key, mp_int* k, ecc_point* P,
    WC_RNG* rng, TPMS_ECC_POINT* out)
{
    word32 xSz = 0, ySz = 0;
    int rc = FwEccMulPoint(key, k, P, rng, out->x.buffer, &xSz,
        out->y.buffer, &ySz);

    if (rc != 0) {
        return (rc == ECC_INF_E) ? TPM_RC_NO_RESULT : TPM_RC_FAILURE;
    }
    out->x.size = (UINT16)xSz;
    out->y.size = (UINT16)ySz;
    return TPM_RC_SUCCESS;
}

/* TPM2_Commit (Part 1 Sec.44.2.3): K = [d]P2, L = [r]P2 and E = [r]P1, with
 * P2 = (H(s2), y2). pts->K, L and E are Empty Points on entry. The commit
 * counts only on success. */
TPM_RC FwEccCommit(FWTPM_CTX* ctx, FWTPM_Object* obj, FwCommitPoints* pts,
    const byte* s2, UINT16 s2Sz, const byte* y2, UINT16 y2Sz,
    UINT16* counter)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    const TPMS_ECC_POINT* p1 = &pts->P1.point;
    int hasP1 = (p1->x.size != 0 || p1->y.size != 0);
    ecc_point* P1 = wc_ecc_new_point();
    ecc_point* P2 = wc_ecc_new_point();
    int keyInit = 0;
    FWTPM_DECLARE_VAR(key, ecc_key);
    FWTPM_DECLARE_VAR(nums, FwEccNums);

    FWTPM_ALLOC_VAR(key, ecc_key);
    FWTPM_CALLOC_VAR(nums, FwEccNums);

    if (P1 == NULL || P2 == NULL) {
        rc = TPM_RC_MEMORY;
    }
    if (rc == 0) {
        if (FwImportEccKeyFromDer(obj, key) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            keyInit = 1;
            rc = FwEccNumsInit(nums, key);
        }
    }
    if (rc == 0 && s2Sz > 0) {
        rc = FwEccLoadPoint(P2, key->dp, obj->pub.nameAlg, s2, s2Sz, y2,
            y2Sz);
        if (rc == TPM_RC_ECC_POINT) {
            rc |= TPM_RC_P | TPM_RC_2;
        }
    }
    if (rc == 0 && hasP1) {
        rc = FwEccLoadPoint(P1, key->dp, TPM_ALG_NULL, p1->x.buffer,
            p1->x.size, p1->y.buffer, p1->y.size);
        if (rc == TPM_RC_ECC_POINT) {
            rc |= TPM_RC_P | TPM_RC_1;
        }
    }
    else if (rc == 0 && FwEccLoadGenerator(P1, key->dp) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        rc = FwEccCommitR(ctx, obj, key, ctx->commitCount, &nums->a);
    }
    if (rc == 0 && s2Sz > 0) {
        rc = FwEccCommitMul(key, ecc_get_k(key), P2, &ctx->rng,
            &pts->K.point);
        if (rc == 0) {
            rc = FwEccCommitMul(key, &nums->a, P2, &ctx->rng,
                &pts->L.point);
        }
    }
    if (rc == 0 && (hasP1 || s2Sz == 0)) {
        rc = FwEccCommitMul(key, &nums->a, P1, &ctx->rng, &pts->E.point);
    }
    if (rc == 0) {
        *counter = (UINT16)ctx->commitCount;
        ctx->commitArray |= (UINT64)1 << (*counter % FWTPM_SPLIT_MAX);
        ctx->commitCount++;
    }
    if (keyInit) {
        mp_forcezero(&nums->a);
        mp_clear(&nums->b);
        mp_clear(&nums->order);
        wc_ecc_free(key);
    }
    wc_ecc_del_point(P1);
    wc_ecc_del_point(P2);
    FWTPM_FREE_VAR(nums);
    FWTPM_FREE_VAR(key);
    return rc;
}

/* ECDAA sign (Part 1 Sec.44.3.3.3). k and s are the size of the curve order.
 * The commit can be used again only if this fails. */
static TPM_RC FwEcdaaSign(FWTPM_CTX* ctx, const FWTPM_Object* obj,
    ecc_key* key, UINT16 hashAlg, UINT16 counter, const byte* digest,
    int digestSz, byte* k, byte* s)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte hash[TPM_MAX_DIGEST_SIZE];
    int keySz = key->dp->size;
    UINT64 count = 0;
    FWTPM_DECLARE_VAR(nums, FwEccNums);

    FWTPM_CALLOC_VAR(nums, FwEccNums);

    if (rc == 0) {
        rc = FwEccNumsInit(nums, key);
        if (rc == 0) {
            rc = FwEccCommitCount(ctx, counter, &count);
        }
        if (rc == 0) {
            rc = FwEccCommitR(ctx, obj, key, count, &nums->b);
        }
        if (rc == 0 && (wc_ecc_gen_k(&ctx->rng, keySz, &nums->a,
                &nums->order) != 0 ||
                mp_to_unsigned_bin_len(&nums->a, k, keySz) != 0)) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = FwHashPair(hashAlg, k, keySz, digest, digestSz, hash);
        }
        if (rc == 0 && (mp_read_unsigned_bin(&nums->a, hash,
                (word32)TPM2_GetHashDigestSize(hashAlg)) != 0 ||
                mp_mod(&nums->a, &nums->order, &nums->a) != 0)) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = FwEccSchnorrS(key, &nums->b, &nums->a, &ctx->rng,
                &nums->b);
        }
        if (rc == 0 && mp_iszero(&nums->b)) {
            rc = TPM_RC_NO_RESULT;
        }
        if (rc == 0 && mp_to_unsigned_bin_len(&nums->b, s, keySz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            ctx->commitArray &= ~((UINT64)1 << (counter % FWTPM_SPLIT_MAX));
        }
        mp_clear(&nums->a);
        mp_forcezero(&nums->b);
        mp_clear(&nums->order);
    }
    FWTPM_FREE_VAR(nums);
    return rc;
}
#endif /* !FWTPM_NO_ECDAA */

#ifndef FWTPM_NO_ECSCHNORR
/* The EC Schnorr challenge H(x || digest), cut to the size of the curve order
 * and left-padded to it. x and r are both keySz octets and may overlap. */
static TPM_RC FwEcSchnorrHash(UINT16 hashAlg, const byte* x, int keySz,
    const byte* digest, int digestSz, byte* r)
{
    TPM_RC rc;
    byte hash[TPM_MAX_DIGEST_SIZE];
    int hashSz = TPM2_GetHashDigestSize(hashAlg);

    rc = FwHashPair(hashAlg, x, keySz, digest, digestSz, hash);
    if (rc == 0) {
        if (hashSz > keySz) {
            hashSz = keySz;
        }
        XMEMSET(r, 0, (size_t)keySz - (size_t)hashSz);
        XMEMCPY(r + keySz - hashSz, hash, (size_t)hashSz);
    }
    return rc;
}

/* EC Schnorr sign (Part 1 Sec.44.3.4.2). r and s are the size of the curve
 * order. */
static TPM_RC FwEcSchnorrSign(ecc_key* key, UINT16 hashAlg,
    const byte* digest, int digestSz, WC_RNG* rng, byte* r, byte* s)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(ephKey, ecc_key);
    FWTPM_DECLARE_VAR(nums, FwEccNums);
    int keySz = key->dp->size;
    word32 xSz, ySz;
    int retry = 1;

    FWTPM_ALLOC_VAR(ephKey, ecc_key);
    FWTPM_CALLOC_VAR(nums, FwEccNums);

    if (rc == 0) {
        rc = FwEccNumsInit(nums, key);
        while (rc == 0 && retry) {
            if (wc_ecc_init(ephKey) != 0) {
                rc = TPM_RC_FAILURE;
                break;
            }
            xSz = ySz = (word32)keySz;
            if (wc_ecc_make_key_ex(rng, keySz, ephKey, key->dp->id) != 0 ||
                    wc_ecc_export_public_raw(ephKey, r, &xSz, s, &ySz) != 0) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == 0) {
                rc = FwEcSchnorrHash(hashAlg, r, keySz, digest, digestSz, r);
            }
            if (rc == 0 && (mp_read_unsigned_bin(&nums->a, r,
                    (word32)keySz) != 0 ||
                    mp_mod(&nums->a, &nums->order, &nums->a) != 0)) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == 0) {
                rc = FwEccSchnorrS(key, ecc_get_k(ephKey), &nums->a, rng,
                    &nums->b);
            }
            wc_ecc_free(ephKey);
            if (rc == 0) {
                retry = mp_iszero(&nums->a) || mp_iszero(&nums->b);
            }
        }
        if (rc == 0 && mp_to_unsigned_bin_len(&nums->b, s, keySz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        mp_clear(&nums->a);
        mp_clear(&nums->b);
        mp_clear(&nums->order);
    }
    FWTPM_FREE_VAR(nums);
    FWTPM_FREE_VAR(ephKey);
    return rc;
}

/* EC Schnorr verify (Part 1 Sec.44.3.4.3) */
static TPM_RC FwEcSchnorrVerify(ecc_key* key, const byte* digest,
    int digestSz, const TPMS_SIGNATURE_ECC* sig)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int wcRc;
    int keySz = key->dp->size;
    ecc_point* E = NULL;
    ecc_point* G = NULL;
    byte x[MAX_ECC_BYTES];
    FWTPM_DECLARE_VAR(nums, FwEccNums);
    FWTPM_DECLARE_VAR(curve, FwEccNums);

    FWTPM_CALLOC_VAR(nums, FwEccNums);
    FWTPM_CALLOC_VAR(curve, FwEccNums);

    if (rc == 0) {
        rc = FwEccNumsInit(nums, key);
        if (rc == 0)
            rc = FwEccNumsInit(curve, key);
        if (rc == 0 && (
                mp_read_radix(&curve->a, key->dp->Af, MP_RADIX_HEX) != 0 ||
                mp_read_radix(&curve->b, key->dp->prime, MP_RADIX_HEX) != 0 ||
                mp_read_unsigned_bin(&nums->a, sig->signatureR.buffer,
                    sig->signatureR.size) != 0 ||
                mp_read_unsigned_bin(&nums->b, sig->signatureS.buffer,
                    sig->signatureS.size) != 0)) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0 && (mp_iszero(&nums->b) ||
                mp_cmp(&nums->b, &nums->order) != MP_LT)) {
            rc = TPM_RC_SIGNATURE;
        }
        /* E = [s]G + [n - r]Q */
        if (rc == 0 && mp_mod(&nums->a, &nums->order, &nums->a) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0 && mp_iszero(&nums->a)) {
            rc = TPM_RC_SIGNATURE;
        }
        if (rc == 0) {
            E = wc_ecc_new_point();
            G = wc_ecc_new_point();
            if (E == NULL || G == NULL) {
                rc = TPM_RC_MEMORY;
            }
        }
        if (rc == 0) {
            wcRc = mp_sub(&nums->order, &nums->a, &nums->a);
            if (wcRc == 0)
                wcRc = FwEccLoadGenerator(G, key->dp);
            if (wcRc == 0)
                wcRc = ecc_mul2add(G, &nums->b, &key->pubkey, &nums->a, E,
                    &curve->a, &curve->b, NULL);
            if (wcRc != 0 || wc_ecc_point_is_at_infinity(E))
                rc = TPM_RC_SIGNATURE;
        }
        if (rc == 0 && mp_to_unsigned_bin_len(E->x, x, keySz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = FwEcSchnorrHash(sig->hash, x, keySz, digest, digestSz, x);
        }
        if (rc == 0 && (mp_read_unsigned_bin(&nums->a, x,
                    (word32)keySz) != 0 ||
                mp_read_unsigned_bin(&nums->b, sig->signatureR.buffer,
                    sig->signatureR.size) != 0)) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0 && mp_cmp(&nums->a, &nums->b) != MP_EQ) {
            rc = TPM_RC_SIGNATURE;
        }
        wc_ecc_del_point(E);
        wc_ecc_del_point(G);
        mp_clear(&nums->a);
        mp_clear(&nums->b);
        mp_clear(&nums->order);
        mp_clear(&curve->a);
        mp_clear(&curve->b);
        mp_clear(&curve->order);
    }
    FWTPM_FREE_VAR(nums);
    FWTPM_FREE_VAR(curve);
    return rc;
}
#endif /* !FWTPM_NO_ECSCHNORR */
#endif /* HAVE_ECC */

#ifndef NO_RSA
/* Map TPM sig scheme to wolfCrypt for RSA */
int FwGetRsaPadding(UINT16 scheme)
{
    switch (scheme) {
        case TPM_ALG_RSASSA: return WC_RSA_PKCSV15_PAD;
    #ifdef WC_RSA_PSS
        case TPM_ALG_RSAPSS: return WC_RSA_PSS_PAD;
    #endif
        default:             return -1;
    }
}

/* Number of random blinding factors to try before giving up on a value with
 * no inverse modulo e. */
#define FW_RSA_INV_BLIND_TRIES  64

/* Helper: a^-1 mod m for word sized values. Returns 0 when there is none. */
static word32 FwInvModWord(word32 a, word32 m)
{
    word64 r0 = m, r1 = a % m, t0 = 0, t1 = 1, q = 0, tmp = 0;
    word32 inv;

    while (r1 != 0) {
        q = r0 / r1;
        tmp = r0 - q * r1;
        r0 = r1;
        r1 = tmp;
        tmp = (t0 + m - ((q * t1) % m)) % m;
        t0 = t1;
        t1 = tmp;
    }
    inv = (r0 == 1) ? (word32)t0 : 0;
    TPM2_ForceZero(&r0, sizeof(r0));
    TPM2_ForceZero(&r1, sizeof(r1));
    TPM2_ForceZero(&t0, sizeof(t0));
    TPM2_ForceZero(&t1, sizeof(t1));
    TPM2_ForceZero(&q, sizeof(q));
    TPM2_ForceZero(&tmp, sizeof(tmp));
    return inv;
}

/* Helper: x = (-a)^-1 mod e for a < e, with a blinded by a fresh random
 * factor. */
static int FwRsaInvNegModE(word32 a, word32 e, WC_RNG* rng, word32* x)
{
    int rc = 0;
    int i;
    word32 r = 0, t = 0;

    if (e == 1) {
        *x = 0;
        return 0;
    }
    /* a < e. When a is 0 so is every a*r, and there is no inverse. */
    if (a == 0) {
        return MP_VAL;
    }
    a = e - a;
    for (i = 0; rc == 0 && i < FW_RSA_INV_BLIND_TRIES; i++) {
        rc = wc_RNG_GenerateBlock(rng, (byte*)&r, (word32)sizeof(r));
        if (rc == 0) {
            r = (r % (e - 1)) + 1;
            t = FwInvModWord((word32)(((word64)a * r) % e), e);
            if (t != 0) {
                *x = (word32)(((word64)t * r) % e);
                break;
            }
        }
    }
    if (rc == 0 && i == FW_RSA_INV_BLIND_TRIES) {
        rc = MP_VAL;
    }
    TPM2_ForceZero(&r, sizeof(r));
    TPM2_ForceZero(&t, sizeof(t));
    TPM2_ForceZero(&a, sizeof(a));
    return rc;
}

/* Helper: *w = a for 0 <= a < 2^32. */
static int FwMpToWord32(mp_int* a, word32* w)
{
    int rc;
    byte buf[4];

    rc = mp_to_unsigned_bin_len(a, buf, (int)sizeof(buf));
    if (rc == 0) {
        *w = ((word32)buf[0] << 24) | ((word32)buf[1] << 16) |
             ((word32)buf[2] << 8) | (word32)buf[3];
    }
    TPM2_ForceZero(buf, sizeof(buf));
    return rc;
}

/* Helper: *res = m mod e for a secret m. m + s*e is reduced instead, for a
 * random s as wide as m, so that the division by e sees only random digits.
 * t is a temporary. */
static int FwRsaModE(mp_int* m, mp_int* e, WC_RNG* rng, mp_int* t,
    word32* res)
{
    int rc;

    mp_zero(t);
    rc = mp_rand(t, mp_get_digit_count(m), rng);
    if (rc == 0) {
        rc = mp_mul(t, e, t);
    }
    if (rc == 0) {
        rc = mp_add(t, m, t);
    }
    if (rc == 0) {
        rc = mp_mod(t, e, t);
    }
    if (rc == 0) {
        rc = FwMpToWord32(t, res);
    }
    return rc;
}

/* Helper: r = a^-1 mod 2^k for odd a, by Newton's iteration, which doubles
 * the number of correct low bits each step. a*a = 1 mod 8 for odd a. t and c
 * are temporaries. */
static int FwInvMod2k(mp_int* a, int k, mp_int* r, mp_int* t, mp_int* c)
{
    int rc;
    int bits;

    rc = mp_mod_2d(a, k, r);
    for (bits = 3; rc == 0 && bits < k; bits *= 2) {
        rc = mp_mul(a, r, t);
        if (rc == 0) {
            rc = mp_mod_2d(t, k, t);
        }
        if (rc == 0) {
            rc = mp_2expt(c, k);
        }
        if (rc == 0) {
            rc = mp_add_d(c, 2, c);
        }
        if (rc == 0) {
            rc = mp_sub(c, t, t);
        }
        if (rc == 0) {
            rc = mp_mod_2d(t, k, t);
        }
        if (rc == 0) {
            rc = mp_mul(r, t, r);
        }
        if (rc == 0) {
            rc = mp_mod_2d(r, k, r);
        }
    }
    return rc;
}

/* Helper: r = m' with m'*e = 1 mod m, by Arazi's identity
 * m' = (1 + m * ((-m)^-1 mod e)) / e. The division is exact, so it is a
 * multiplication by eInv = e^-1 mod 2^k, where m < 2^k. n and c are
 * temporaries. */
static int FwRsaArazi(mp_int* m, word32 x, mp_int* eMp, mp_int* eInv, int k,
    mp_int* r, mp_int* n, mp_int* c)
{
    int rc;

    rc = mp_set_int(r, (unsigned long)x);
    if (rc == 0) {
        rc = mp_mul(m, r, n);
    }
    if (rc == 0) {
        rc = mp_add_d(n, 1, n);
    }
    if (rc == 0) {
        rc = mp_mod_2d(n, k, r);
    }
    if (rc == 0) {
        rc = mp_mul(r, eInv, r);
    }
    if (rc == 0) {
        rc = mp_mod_2d(r, k, r);
    }
    /* Check r*e = 1 + m*x, which only holds when m*x = -1 mod e. */
    if (rc == 0) {
        rc = mp_mul(r, eMp, c);
    }
    if (rc == 0 && mp_cmp(c, n) != MP_EQ) {
        rc = MP_VAL;
    }
    TPM2_ForceZero(&x, sizeof(x));
    return rc;
}

typedef struct FW_RSA_CRT_TMP {
    mp_int pm1, qm1, phi, t, eInv, c;
} FW_RSA_CRT_TMP;

/* Helper: compute RSA CRT parameters (d, dP, dQ, u) from p, q, e.
 * p and q are secret, so nothing here inverts or divides modulo them in
 * variable time: d, dP and dQ use Arazi's identity, which inverts only
 * modulo the public e, and u = q^(p-2) mod p is computed from q in
 * Montgomery form so q is not reduced modulo p first.
 * Needs an RNG, an odd e of at most 32 bits and a p of at least two digits.
 * Returns 0 on success, TPM_RC_MEMORY when an allocation fails and
 * TPM_RC_FAILURE otherwise. */
int FwRsaComputeCRT(RsaKey* rsaKey, WC_RNG* rng)
{
    int rc = 0;
    int k = 0;
    int pm1Init = 0, qm1Init = 0, phiInit = 0, tInit = 0, eInvInit = 0;
    int cInit = 0;
    word32 e = 0, pModE = 0, qModE = 0, phiModE = 0, x = 0;
    mp_digit mp = 0;
    mp_int *pm1 = NULL, *qm1 = NULL, *phi = NULL, *t = NULL, *eInv = NULL;
    mp_int *c = NULL;
    FWTPM_DECLARE_VAR(tmp, FW_RSA_CRT_TMP);

    if (rng == NULL) {
        return TPM_RC_FAILURE;
    }
    if (mp_get_digit_count(&rsaKey->p) < 2 ||
            mp_iszero(&rsaKey->e) || !mp_isodd(&rsaKey->e) ||
            FwMpToWord32(&rsaKey->e, &e) != 0) {
        return TPM_RC_FAILURE;
    }

    if (rc == 0) {
        FWTPM_ALLOC_VAR(tmp, FW_RSA_CRT_TMP);
    }
    if (rc == 0) {
        pm1 = &tmp->pm1;
        qm1 = &tmp->qm1;
        phi = &tmp->phi;
        t = &tmp->t;
        eInv = &tmp->eInv;
        c = &tmp->c;
        rc = mp_init(pm1);
    }
    if (rc == 0) {
        pm1Init = 1;
        rc = mp_init(qm1);
    }
    if (rc == 0) {
        qm1Init = 1;
        rc = mp_init(phi);
    }
    if (rc == 0) {
        phiInit = 1;
        rc = mp_init(t);
    }
    if (rc == 0) {
        tInit = 1;
        rc = mp_init(eInv);
    }
    if (rc == 0) {
        eInvInit = 1;
        rc = mp_init(c);
    }
    if (rc == 0) {
        cInit = 1;
    }

    /* phi = (p-1)(q-1) */
    if (rc == 0) {
        rc = mp_sub_d(&rsaKey->p, 1, pm1);
    }
    if (rc == 0) {
        rc = mp_sub_d(&rsaKey->q, 1, qm1);
    }
    if (rc == 0) {
        rc = mp_mul(pm1, qm1, phi);
    }

    /* Residues of phi, p-1 and q-1 modulo the public e. */
    if (rc == 0) {
        rc = FwRsaModE(phi, &rsaKey->e, rng, t, &phiModE);
    }
    if (rc == 0) {
        rc = FwRsaModE(pm1, &rsaKey->e, rng, t, &pModE);
    }
    if (rc == 0) {
        rc = FwRsaModE(qm1, &rsaKey->e, rng, t, &qModE);
    }

    /* eInv = e^-1 mod 2^k */
    if (rc == 0) {
        k = mp_count_bits(phi);
        rc = FwInvMod2k(&rsaKey->e, k, eInv, t, c);
    }

    /* d = e^-1 mod phi, dP = e^-1 mod (p-1), dQ = e^-1 mod (q-1) */
    if (rc == 0) {
        rc = FwRsaInvNegModE(phiModE, e, rng, &x);
    }
    if (rc == 0) {
        rc = FwRsaArazi(phi, x, &rsaKey->e, eInv, k,
            &rsaKey->d, t, c);
    }
    if (rc == 0) {
        rc = FwRsaInvNegModE(pModE, e, rng, &x);
    }
    if (rc == 0) {
        rc = FwRsaArazi(pm1, x, &rsaKey->e, eInv, k,
            &rsaKey->dP, t, c);
    }
    if (rc == 0) {
        rc = FwRsaInvNegModE(qModE, e, rng, &x);
    }
    if (rc == 0) {
        rc = FwRsaArazi(qm1, x, &rsaKey->e, eInv, k,
            &rsaKey->dQ, t, c);
    }

    /* u = q^(p-2) mod p, with the base blinded by a random s < p so that the
     * exponentiation does not work on a value fixed by the key.
     * With t = q*R^-1 mod p, b = t*s*R^-1 = q*s*R^-2 mod p and
     * b^(p-2) = (q*s)^-1 * R^2 mod p. Multiplying by s and two Montgomery
     * reductions give u. The first reduction needs q < p*R; for an unusually
     * unbalanced key reduce q modulo p first. */
    if (rc == 0) {
        rc = mp_montgomery_setup(&rsaKey->p, &mp);
    }
    if (rc == 0) {
        if (mp_count_bits(&rsaKey->q) >= 2 * mp_count_bits(&rsaKey->p) - 1) {
            rc = mp_mod(&rsaKey->q, &rsaKey->p, t);
        }
        else {
            rc = mp_copy(&rsaKey->q, t);
        }
    }
    if (rc == 0) {
        rc = mp_montgomery_reduce_ct(t, &rsaKey->p, mp);
    }
    /* s has one digit fewer than p, so s < p, and a non-zero top digit.
     * mp_rand() does not shrink a wider value on every math library. */
    if (rc == 0) {
        mp_zero(eInv);
        rc = mp_rand(eInv, mp_get_digit_count(&rsaKey->p) - 1, rng);
    }
    if (rc == 0) {
        rc = mp_mul(t, eInv, phi);
    }
    if (rc == 0) {
        rc = mp_montgomery_reduce_ct(phi, &rsaKey->p, mp);
    }
    if (rc == 0) {
        rc = mp_sub_d(&rsaKey->p, 2, qm1);
    }
    if (rc == 0) {
        rc = mp_exptmod(phi, qm1, &rsaKey->p, &rsaKey->u);
    }
    if (rc == 0) {
        rc = mp_mul(&rsaKey->u, eInv, &rsaKey->u);
    }
    if (rc == 0) {
        rc = mp_montgomery_reduce_ct(&rsaKey->u, &rsaKey->p, mp);
    }
    if (rc == 0) {
        rc = mp_montgomery_reduce_ct(&rsaKey->u, &rsaKey->p, mp);
    }
    /* That is only an inverse when p is prime, and p may come from the caller
     * so check it: u*t*R^-1 = R^-2 mod p exactly when u*q = 1 mod p. */
    if (rc == 0) {
        rc = mp_mul(&rsaKey->u, t, t);
    }
    if (rc == 0) {
        rc = mp_montgomery_reduce_ct(t, &rsaKey->p, mp);
    }
    if (rc == 0) {
        rc = mp_set(qm1, 1);
    }
    if (rc == 0) {
        rc = mp_montgomery_reduce_ct(qm1, &rsaKey->p, mp);
    }
    if (rc == 0) {
        rc = mp_montgomery_reduce_ct(qm1, &rsaKey->p, mp);
    }
    if (rc == 0 && mp_cmp(t, qm1) != MP_EQ) {
        rc = MP_VAL;
    }

    TPM2_ForceZero(&pModE, sizeof(pModE));
    TPM2_ForceZero(&qModE, sizeof(qModE));
    TPM2_ForceZero(&phiModE, sizeof(phiModE));
    TPM2_ForceZero(&mp, sizeof(mp));
    TPM2_ForceZero(&x, sizeof(x));
    if (pm1Init) {
        mp_forcezero(pm1);
        mp_clear(pm1);
    }
    if (qm1Init) {
        mp_forcezero(qm1);
        mp_clear(qm1);
    }
    if (phiInit) {
        mp_forcezero(phi);
        mp_clear(phi);
    }
    if (tInit) {
        mp_forcezero(t);
        mp_clear(t);
    }
    if (eInvInit) {
        mp_forcezero(eInv);
        mp_clear(eInv);
    }
    if (cInit) {
        mp_forcezero(c);
        mp_clear(c);
    }
    FWTPM_FREE_VAR(tmp);

    if (rc != 0 && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}

typedef struct FW_RSA_P_TMP {
    mp_int qInv, t, c;
} FW_RSA_P_TMP;

/* Helper: p = n / q for a key given by its modulus n and one prime q, without
 * dividing by the secret q. q is odd, so p = n * q^-1 mod 2^k where n < 2^k,
 * and p*q == n checks that q divides n.
 * Returns 0 on success, TPM_RC_BINDING when q does not divide n, and
 * TPM_RC_MEMORY or TPM_RC_FAILURE otherwise. */
int FwRsaPrimeFromModulus(RsaKey* rsaKey)
{
    int rc = 0;
    int k = 0;
    int qInvInit = 0, tInit = 0, cInit = 0;
    FWTPM_DECLARE_VAR(tmp, FW_RSA_P_TMP);

    if (mp_iszero(&rsaKey->n) || !mp_isodd(&rsaKey->q) ||
            mp_cmp_d(&rsaKey->q, 1) != MP_GT) {
        return TPM_RC_BINDING;
    }
    FWTPM_ALLOC_VAR(tmp, FW_RSA_P_TMP);
    if (rc == 0) {
        rc = mp_init(&tmp->qInv);
    }
    if (rc == 0) {
        qInvInit = 1;
        rc = mp_init(&tmp->t);
    }
    if (rc == 0) {
        tInit = 1;
        rc = mp_init(&tmp->c);
    }
    if (rc == 0) {
        cInit = 1;
        k = mp_count_bits(&rsaKey->n);
        rc = FwInvMod2k(&rsaKey->q, k, &tmp->qInv, &tmp->t, &tmp->c);
    }
    if (rc == 0) {
        rc = mp_mul(&rsaKey->n, &tmp->qInv, &tmp->t);
    }
    if (rc == 0) {
        rc = mp_mod_2d(&tmp->t, k, &rsaKey->p);
    }
    if (rc == 0) {
        rc = mp_mul(&rsaKey->p, &rsaKey->q, &tmp->t);
    }
    if (rc == 0 && mp_cmp(&tmp->t, &rsaKey->n) != MP_EQ) {
        rc = TPM_RC_BINDING;
    }

    if (qInvInit) {
        mp_forcezero(&tmp->qInv);
        mp_clear(&tmp->qInv);
    }
    if (tInit) {
        mp_forcezero(&tmp->t);
        mp_clear(&tmp->t);
    }
    if (cInit) {
        mp_forcezero(&tmp->c);
        mp_clear(&tmp->c);
    }
    FWTPM_FREE_VAR(tmp);
    if (rc != 0 && rc != TPM_RC_BINDING && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}

/* Map TPM hash alg to wolfCrypt hash type for RSA signing */
int FwGetRsaHashOid(UINT16 hashAlg)
{
    switch (hashAlg) {
        case TPM_ALG_SHA256: return WC_HASH_TYPE_SHA256;
    #ifdef WOLFSSL_SHA384
        case TPM_ALG_SHA384: return WC_HASH_TYPE_SHA384;
    #endif
    #ifdef WOLFSSL_SHA512
        case TPM_ALG_SHA512: return WC_HASH_TYPE_SHA512;
    #endif
    #ifndef NO_SHA
        case TPM_ALG_SHA1:   return WC_HASH_TYPE_SHA;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
        case TPM_ALG_SHA3_256: return WC_HASH_TYPE_SHA3_256;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
        case TPM_ALG_SHA3_384: return WC_HASH_TYPE_SHA3_384;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
        case TPM_ALG_SHA3_512: return WC_HASH_TYPE_SHA3_512;
    #endif
        default:             return WC_HASH_TYPE_NONE;
    }
}
#endif /* !NO_RSA */

/* ================================================================== */
/* Sign/Verify                                                         */
/* ================================================================== */

/** \brief Sign a digest and append TPMT_SIGNATURE to a response packet.
 *  Supports RSA (PSS/PKCS#1 v1.5) and ECC (ECDSA). */
/* HMAC signature of a digest with a keyed-hash key: HMAC(bits, digest) */
static TPM_RC FwHmacSignDigest(FWTPM_Object* obj, UINT16 hashAlg,
    const byte* digest, int digestSz, byte* mac)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(hmac, Hmac);
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int hmacInit = 0;

    FWTPM_ALLOC_VAR(hmac, Hmac);
    if (rc == 0) {
        if (wc_HmacInit(hmac, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hmacInit = 1;
        }
    }
    if (rc == 0 && WOLFTPM_HMAC_SETKEY(hmac, (int)wcHash, obj->privKey,
            (word32)obj->privKeySize) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && WOLFTPM_HMAC_UPDATE(hmac, digest, (word32)digestSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && WOLFTPM_HMAC_FINAL(hmac, mac) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (hmacInit) {
        wc_HmacFree(hmac);
    }
    FWTPM_FREE_VAR(hmac);
    return rc;
}

TPM_RC FwSignDigestAndAppend(FWTPM_CTX* ctx, FWTPM_Object* obj,
    UINT16 sigScheme, UINT16 sigHashAlg, UINT16 count,
    const byte* digest, int digestSz, TPM2_Packet* rsp)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    (void)count;

    switch (obj->pub.type) {
#ifndef NO_RSA
        case TPM_ALG_RSA: {
            FWTPM_DECLARE_VAR(rsaKey, RsaKey);
            FWTPM_DECLARE_BUF(sigBuf, FWTPM_MAX_PUB_BUF);
            word32 sigSz = (word32)FWTPM_MAX_PUB_BUF;
            int pad = FwGetRsaPadding(sigScheme);
            int wcHashType = FwGetRsaHashOid(sigHashAlg);
            int wcRc;
            int rsaInit = 0;

            FWTPM_ALLOC_VAR(rsaKey, RsaKey);
            FWTPM_ALLOC_BUF(sigBuf, FWTPM_MAX_PUB_BUF);

            if (pad < 0 || (pad == WC_RSA_PSS_PAD &&
                    FwGetMgfType(sigHashAlg) == WC_MGF1NONE))
                rc = TPM_RC_SCHEME;

            if (rc == 0) {
                wcRc = FwImportRsaKeyFromDer(obj, rsaKey);
                if (wcRc != 0)
                    rc = TPM_RC_FAILURE;
                else
                    rsaInit = 1;
            }

            if (rc == 0) {
            #ifdef WC_RSA_PSS
                if (pad == WC_RSA_PSS_PAD) {
                    int mgf = FwGetMgfType(sigHashAlg);
                    wcRc = wc_RsaPSS_Sign_ex(digest, digestSz,
                        sigBuf, sigSz, (enum wc_HashType)wcHashType, mgf,
                        RSA_PSS_SALT_LEN_DEFAULT, rsaKey, &ctx->rng);
                }
                else
            #endif
                {
                    /* RSASSA PKCS#1 v1.5: wrap in ASN.1 DigestInfo */
                    byte encHash[WOLFTPM_MAX_DER_DIGEST_SZ];
                    int encSz;
                    int oid = wc_HashGetOID(
                        (enum wc_HashType)wcHashType);
                    encSz = wc_EncodeSignature(encHash,
                        digest, digestSz, oid);
                    if (encSz > 0) {
                        wcRc = wc_RsaSSL_Sign(encHash, (word32)encSz,
                            sigBuf, sigSz, rsaKey, &ctx->rng);
                    }
                    else {
                        wcRc = encSz;
                    }
                }
                if (wcRc < 0)
                    rc = TPM_RC_FAILURE;
                else
                    sigSz = (word32)wcRc;
            }

            if (rsaInit)
                wc_FreeRsaKey(rsaKey);

            if (rc == 0) {
                TPM2_Packet_AppendU16(rsp, sigScheme);
                TPM2_Packet_AppendU16(rsp, sigHashAlg);
                TPM2_Packet_AppendU16(rsp, (UINT16)sigSz);
                TPM2_Packet_AppendBytes(rsp, sigBuf, (int)sigSz);
            }
            FWTPM_FREE_VAR(rsaKey);
            FWTPM_FREE_BUF(sigBuf);
            break;
        }
#endif /* !NO_RSA */
#ifdef HAVE_ECC
        case TPM_ALG_ECC: {
            FWTPM_DECLARE_VAR(eccKey, ecc_key);
            FWTPM_DECLARE_BUF(derSig, FWTPM_MAX_DER_SIG_BUF);
            word32 derSigSz = (word32)FWTPM_MAX_DER_SIG_BUF;
            byte rBuf[66], sBuf[66];
            word32 rSz = (word32)sizeof(rBuf);
            word32 sSz = (word32)sizeof(sBuf);
            int wcRc;
            int eccInit = 0;
            int i = 0;

            FWTPM_ALLOC_VAR(eccKey, ecc_key);
            FWTPM_ALLOC_BUF(derSig, FWTPM_MAX_DER_SIG_BUF);

            if (rc == 0 && sigScheme != TPM_ALG_ECDSA
            #ifndef FWTPM_NO_ECSCHNORR
                    && sigScheme != TPM_ALG_ECSCHNORR
            #endif
            #ifndef FWTPM_NO_ECDAA
                    && sigScheme != TPM_ALG_ECDAA
            #endif
                    ) {
                rc = TPM_RC_SCHEME;
            }

            if (rc == 0) {
                wcRc = FwImportEccKeyFromDer(obj, eccKey);
                if (wcRc != 0)
                    rc = TPM_RC_FAILURE;
                else
                    eccInit = 1;
            }

        #ifndef FWTPM_NO_ECSCHNORR
            if (rc == 0 && sigScheme == TPM_ALG_ECSCHNORR) {
                rSz = sSz = (word32)eccKey->dp->size;
                rc = FwEcSchnorrSign(eccKey, sigHashAlg, digest, digestSz,
                    &ctx->rng, rBuf, sBuf);
            }
            else
        #endif
        #ifndef FWTPM_NO_ECDAA
            if (rc == 0 && sigScheme == TPM_ALG_ECDAA) {
                rSz = sSz = (word32)eccKey->dp->size;
                rc = FwEcdaaSign(ctx, obj, eccKey, sigHashAlg, count, digest,
                    digestSz, rBuf, sBuf);
            }
            else
        #endif
            if (rc == 0) {
                wcRc = wc_ecc_sign_hash(digest, digestSz,
                    derSig, &derSigSz, &ctx->rng, eccKey);
                if (wcRc != 0) {
                    /* wolfCrypt refuses an all-zero digest with
                     * ECC_BAD_ARG_E unless WC_ALLOW_ECC_ZERO_HASH */
                    while (wcRc == ECC_BAD_ARG_E && i < digestSz &&
                            digest[i] == 0)
                        i++;
                    rc = (i > 0 && i == digestSz) ? TPM_RC_VALUE :
                        TPM_RC_FAILURE;
                }
            }

            if (eccInit)
                wc_ecc_free(eccKey);

            if (rc == 0 && sigScheme == TPM_ALG_ECDSA) {
                wcRc = wc_ecc_sig_to_rs(derSig, derSigSz,
                    rBuf, &rSz, sBuf, &sSz);
                if (wcRc != 0)
                    rc = TPM_RC_FAILURE;
            }

            /* Match the reference TPM's fixed-width ECDSA scalar encoding. */
            if (rc == 0) {
                int keySz = FwGetEccKeySize(
                    obj->pub.parameters.eccDetail.curveID);
                if (keySz <= 0 || keySz > (int)sizeof(rBuf) ||
                        keySz > (int)sizeof(sBuf) ||
                        rSz > (word32)keySz || sSz > (word32)keySz) {
                    rc = TPM_RC_FAILURE;
                }
                else {
                    XMEMMOVE(rBuf + keySz - rSz, rBuf, rSz);
                    XMEMSET(rBuf, 0, keySz - rSz);
                    rSz = (word32)keySz;
                    XMEMMOVE(sBuf + keySz - sSz, sBuf, sSz);
                    XMEMSET(sBuf, 0, keySz - sSz);
                    sSz = (word32)keySz;
                }
            }

            if (rc == 0) {
                TPM2_Packet_AppendU16(rsp, sigScheme);
                TPM2_Packet_AppendU16(rsp, sigHashAlg);
                TPM2_Packet_AppendU16(rsp, (UINT16)rSz);
                TPM2_Packet_AppendBytes(rsp, rBuf, (int)rSz);
                TPM2_Packet_AppendU16(rsp, (UINT16)sSz);
                TPM2_Packet_AppendBytes(rsp, sBuf, (int)sSz);
            }
            FWTPM_FREE_VAR(eccKey);
            FWTPM_FREE_BUF(derSig);
            break;
        }
#endif /* HAVE_ECC */
        case TPM_ALG_KEYEDHASH: {
            byte mac[TPM_MAX_DIGEST_SIZE];
            int macSz = TPM2_GetHashDigestSize(sigHashAlg);

            if (obj->publicOnly) {
                rc = TPM_RC_KEY;
            }
            else if (sigScheme != TPM_ALG_HMAC || macSz <= 0) {
                rc = TPM_RC_SCHEME;
            }
            if (rc == 0) {
                rc = FwHmacSignDigest(obj, sigHashAlg, digest, digestSz, mac);
            }
            if (rc == 0) {
                TPM2_Packet_AppendU16(rsp, sigScheme);
                TPM2_Packet_AppendU16(rsp, sigHashAlg);
                TPM2_Packet_AppendBytes(rsp, mac, macSz);
            }
            TPM2_ForceZero(mac, sizeof(mac));
            break;
        }
        default:
            rc = TPM_RC_KEY;
            break;
    }
    return rc;
}

TPM_RC FwVerifySignatureCore(FWTPM_Object* obj,
    const byte* digest, int digestSz, const TPMT_SIGNATURE* sig)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    switch (obj->pub.type) {
#ifndef NO_RSA
        case TPM_ALG_RSA: {
            FWTPM_DECLARE_VAR(rsaKey, RsaKey);
            int wcRc;
            int pad = FwGetRsaPadding(sig->sigAlg);
            int rsaInit = 0;

            FWTPM_ALLOC_VAR(rsaKey, RsaKey);

            if (pad < 0 || (pad == WC_RSA_PSS_PAD &&
                    FwGetMgfType(sig->signature.rsapss.hash) == WC_MGF1NONE))
                rc = TPM_RC_SCHEME;

            if (rc == 0) {
                wcRc = FwImportRsaKey(obj, rsaKey);
                if (wcRc != 0)
                    rc = TPM_RC_FAILURE;
                else
                    rsaInit = 1;
            }

            /* A key with a fixed scheme must not verify a signature made
             * under a different scheme (e.g. RSASSA vs RSAPSS) or a different
             * (e.g. downgraded) hash (Part 3 Sec.20.2). */
            if (rc == 0 &&
                obj->pub.parameters.rsaDetail.scheme.scheme != TPM_ALG_NULL) {
                if (sig->sigAlg !=
                        obj->pub.parameters.rsaDetail.scheme.scheme) {
                    rc = TPM_RC_SCHEME;
                }
                else if (sig->signature.rsassa.hash !=
                        obj->pub.parameters.rsaDetail.scheme.details
                            .anySig.hashAlg) {
                    rc = TPM_RC_SCHEME;
                }
            }
            if (rc == 0 && digestSz !=
                    TPM2_GetHashDigestSize(sig->signature.rsassa.hash)) {
                rc = TPM_RC_SIZE;
            }

            if (rc == 0) {
            #ifdef WC_RSA_PSS
                if (pad == WC_RSA_PSS_PAD) {
                    FWTPM_DECLARE_BUF(decSig, FWTPM_MAX_PUB_BUF);
                    int wcHashType = FwGetRsaHashOid(
                        sig->signature.rsassa.hash);
                    int mgf = FwGetMgfType(sig->signature.rsassa.hash);
                    FWTPM_ALLOC_BUF(decSig, FWTPM_MAX_PUB_BUF);
                    /* Cast: wc_RsaPSS_VerifyCheck took byte* (non-const) in
                     * wolfSSL <= v5.8.0; the input buffer is const here.
                     * v5.8.4+ accepts const byte* and the cast is a no-op. */
                    wcRc = wc_RsaPSS_VerifyCheck(
                        (byte*)(uintptr_t)sig->signature.rsapss.sig.buffer,
                        sig->signature.rsapss.sig.size,
                        decSig, (word32)FWTPM_MAX_PUB_BUF,
                        digest, digestSz,
                        (enum wc_HashType)wcHashType, mgf,
                        rsaKey);
                    FWTPM_FREE_BUF(decSig);
                }
                else
            #endif
                {
                    FWTPM_DECLARE_BUF(decSig, FWTPM_MAX_PUB_BUF);
                    byte expDI[WOLFTPM_MAX_DER_DIGEST_SZ];
                    int wcHash = FwGetRsaHashOid(
                        sig->signature.rsassa.hash);
                    int oid = wc_HashGetOID(
                        (enum wc_HashType)wcHash);
                    int expSz = wc_EncodeSignature(expDI,
                        digest, digestSz, oid);
                    int sizeMismatch;
                    int sigDiff;
                    word32 cmpSz;

                    FWTPM_ALLOC_BUF(decSig, FWTPM_MAX_PUB_BUF);
                    wcRc = wc_RsaSSL_Verify(
                        sig->signature.rsassa.sig.buffer,
                        sig->signature.rsassa.sig.size,
                        decSig, (word32)FWTPM_MAX_PUB_BUF, rsaKey);
                    if (wcRc >= 0 && expSz > 0) {
                        /* Always run TPM2_ConstantCompare so timing doesn't
                         * leak decoded-length vs expected-length match */
                        sizeMismatch = (wcRc != expSz);
                        cmpSz = (wcRc < expSz) ? (word32)wcRc :
                            (word32)expSz;
                        sigDiff = TPM2_ConstantCompare(decSig, expDI, cmpSz);
                        if (sizeMismatch | sigDiff) {
                            wcRc = -1;
                        }
                    }
                    else if (wcRc >= 0) {
                        wcRc = -1;
                    }
                    FWTPM_FREE_BUF(decSig);
                }
                if (wcRc < 0)
                    rc = TPM_RC_SIGNATURE;
            }

            if (rsaInit)
                wc_FreeRsaKey(rsaKey);
            FWTPM_FREE_VAR(rsaKey);
            break;
        }
#endif /* !NO_RSA */
#ifdef HAVE_ECC
        case TPM_ALG_ECC: {
            FWTPM_DECLARE_VAR(eccKey, ecc_key);
            FWTPM_DECLARE_BUF(derSig, FWTPM_MAX_DER_SIG_BUF);
            word32 derSigSz = (word32)FWTPM_MAX_DER_SIG_BUF;
            int wcRc;
            int verified = 0;
            int eccInit = 0;

            FWTPM_ALLOC_VAR(eccKey, ecc_key);
            FWTPM_ALLOC_BUF(derSig, FWTPM_MAX_DER_SIG_BUF);

            /* The unimplemented schemes share the ECDSA R/S encoding */
            if (rc == 0 && sig->sigAlg != TPM_ALG_ECDSA
            #ifndef FWTPM_NO_ECSCHNORR
                    && sig->sigAlg != TPM_ALG_ECSCHNORR
            #endif
                    ) {
                rc = TPM_RC_SCHEME;
            }

            if (rc == 0) {
                wcRc = FwImportEccKey(obj, eccKey);
                if (wcRc == TPM_RC_CURVE)
                    rc = TPM_RC_CURVE;
                else if (wcRc != 0)
                    rc = TPM_RC_FAILURE;
                else
                    eccInit = 1;
            }

        #ifndef FWTPM_NO_ECSCHNORR
            if (rc == 0 && sig->sigAlg == TPM_ALG_ECSCHNORR) {
                rc = FwEcSchnorrVerify(eccKey, digest, digestSz,
                    &sig->signature.ecdsa);
            }
        #endif
            if (rc == 0 && sig->sigAlg == TPM_ALG_ECDSA) {
                wcRc = wc_ecc_rs_raw_to_sig(
                    sig->signature.ecdsa.signatureR.buffer,
                    sig->signature.ecdsa.signatureR.size,
                    sig->signature.ecdsa.signatureS.buffer,
                    sig->signature.ecdsa.signatureS.size,
                    derSig, &derSigSz);
                if (wcRc != 0)
                    rc = TPM_RC_FAILURE;
            }

            if (rc == 0 && sig->sigAlg == TPM_ALG_ECDSA) {
                wcRc = wc_ecc_verify_hash(derSig, derSigSz,
                    digest, digestSz, &verified, eccKey);
                if (wcRc != 0 || !verified)
                    rc = TPM_RC_SIGNATURE;
            }

            if (eccInit)
                wc_ecc_free(eccKey);
            FWTPM_FREE_VAR(eccKey);
            FWTPM_FREE_BUF(derSig);
            break;
        }
#endif /* HAVE_ECC */
        case TPM_ALG_KEYEDHASH: {
            const TPMT_KEYEDHASH_SCHEME* keyScheme =
                &obj->pub.parameters.keyedHashDetail.scheme;
            byte mac[TPM_MAX_DIGEST_SIZE];
            int macSz = TPM2_GetHashDigestSize(sig->signature.hmac.hashAlg);

            /* Without the sensitive area there is no HMAC key; the key is
             * handle 1 of both VerifySignature and PolicySigned */
            if (obj->publicOnly) {
                rc = TPM_RC_HANDLE | TPM_RC_H | TPM_RC_1;
            }
            else if (sig->sigAlg != TPM_ALG_HMAC || macSz <= 0) {
                rc = TPM_RC_SCHEME;
            }
            /* A key with a scheme only verifies signatures made with it, so
             * a weaker hash cannot be substituted */
            else if (keyScheme->scheme != TPM_ALG_NULL &&
                    (keyScheme->scheme != sig->sigAlg ||
                     keyScheme->details.hmac.hashAlg !=
                        sig->signature.hmac.hashAlg)) {
                rc = TPM_RC_SIGNATURE;
            }
            if (rc == 0) {
                rc = FwHmacSignDigest(obj, sig->signature.hmac.hashAlg,
                    digest, digestSz, mac);
            }
            if (rc == 0 && TPM2_ConstantCompare(mac,
                    sig->signature.hmac.digest.H, (word32)macSz) != 0) {
                rc = TPM_RC_SIGNATURE;
            }
            TPM2_ForceZero(mac, sizeof(mac));
            break;
        }
        default:
            rc = TPM_RC_KEY;
            break;
    }
    return rc;
}

/* ================================================================== */
/* NV name computation                                                 */
/* ================================================================== */

#ifndef FWTPM_NO_NV
/* Compute NV name = nameAlg(BE) || Hash(marshaledNvPublic). An external
 * index hashes its TPMS_NV_PUBLIC_EXP_ATTR, with 64-bit attributes.
 * buf must hold at least 2 + TPM_MAX_DIGEST_SIZE bytes */
int FwComputeNvName(FWTPM_NvIndex* nv, byte* buf, UINT16* sz)
{
    byte marshaled[sizeof(TPMS_NV_PUBLIC) + sizeof(UINT32)];
    TPM2_Packet pkt;
    FWTPM_DECLARE_VAR(hash, wc_HashAlg);
    enum wc_HashType hashType = FwGetWcHashType(nv->nvPublic.nameAlg);
    int hSz = TPM2_GetHashDigestSize(nv->nvPublic.nameAlg);
    int rc = 0;

    FWTPM_ALLOC_VAR(hash, wc_HashAlg);
#ifdef WOLFTPM_SMALL_STACK
    if (hash == NULL) {
        return TPM_RC_MEMORY;
    }
#endif

    if (hSz <= 0) {
        FWTPM_FREE_VAR(hash);
        return BAD_FUNC_ARG;
    }

    /* Marshal TPMS_NV_PUBLIC */
    pkt.buf = marshaled;
    pkt.pos = 0;
    pkt.size = sizeof(marshaled);
    TPM2_Packet_AppendU32(&pkt, nv->nvPublic.nvIndex);
    TPM2_Packet_AppendU16(&pkt, nv->nvPublic.nameAlg);
    if ((nv->nvPublic.nvIndex & HR_RANGE_MASK) == HR_EXTERNAL_NV) {
        TPM2_Packet_AppendU32(&pkt, 0);
    }
    TPM2_Packet_AppendU32(&pkt, nv->nvPublic.attributes);
    TPM2_Packet_AppendU16(&pkt, nv->nvPublic.authPolicy.size);
    TPM2_Packet_AppendBytes(&pkt, nv->nvPublic.authPolicy.buffer,
        nv->nvPublic.authPolicy.size);
    TPM2_Packet_AppendU16(&pkt, nv->nvPublic.dataSize);

    /* nameAlg big-endian at front */
    FwStoreU16BE(buf, nv->nvPublic.nameAlg);

    /* Hash the marshaled public area */
    rc = wc_HashInit(hash, hashType);
    if (rc == 0) {
        rc = wc_HashUpdate(hash, hashType, marshaled, pkt.pos);
    }
    if (rc == 0) {
        rc = wc_HashFinal(hash, hashType, buf + 2);
    }
    wc_HashFree(hash, hashType);
    if (rc == 0) {
        *sz = (UINT16)(2 + hSz);
    }
    FWTPM_FREE_VAR(hash);
    return rc;
}
#endif /* !FWTPM_NO_NV */

/* ================================================================== */
/* Attestation helpers                                                 */
/* ================================================================== */

/* Helper: resolve the signing scheme and hash to use with a key.
 * A key that has a scheme always signs with that scheme and hash, whatever
 * the caller passed in. A key with a NULL scheme keeps the caller's pair,
 * and a NULL scheme or hash there defaults to RSASSA/ECDSA/HMAC and SHA-256. */
void FwResolveSignScheme(FWTPM_Object* obj, UINT16* sigScheme,
    UINT16* sigHashAlg)
{
    UINT16 keyScheme = TPM_ALG_NULL;
    UINT16 keyHashAlg = TPM_ALG_NULL;

    if (obj->pub.type == TPM_ALG_RSA) {
        keyScheme = obj->pub.parameters.rsaDetail.scheme.scheme;
        keyHashAlg = obj->pub.parameters.rsaDetail.scheme.details
            .anySig.hashAlg;
    }
    else if (obj->pub.type == TPM_ALG_ECC) {
        keyScheme = obj->pub.parameters.eccDetail.scheme.scheme;
        keyHashAlg = obj->pub.parameters.eccDetail.scheme.details
            .any.hashAlg;
    }
    else if (obj->pub.type == TPM_ALG_KEYEDHASH) {
        keyScheme = obj->pub.parameters.keyedHashDetail.scheme.scheme;
        keyHashAlg = obj->pub.parameters.keyedHashDetail.scheme.details
            .hmac.hashAlg;
    }

    /* A key that mandates a scheme overrides any wire-supplied scheme and
     * hash. Honoring a differing wire pair would let an attacker downgrade
     * a restricted SHA-256 attestation key to e.g. SHA-1. */
    if (keyScheme != TPM_ALG_NULL) {
        *sigScheme = keyScheme;
        *sigHashAlg = keyHashAlg;
    }
    else if (*sigScheme == TPM_ALG_NULL) {
        *sigScheme = (obj->pub.type == TPM_ALG_RSA) ? TPM_ALG_RSASSA :
            (obj->pub.type == TPM_ALG_KEYEDHASH) ? TPM_ALG_HMAC :
            TPM_ALG_ECDSA;
    }
    if (*sigHashAlg == TPM_ALG_NULL) {
        *sigHashAlg = TPM_ALG_SHA256;
    }
}

/* Helper: check a command inScheme against an RSA, ECC or keyed-hash key
 * (Part 3 Sec.18 and Sec.20.2). An inScheme has to agree with the scheme
 * and hash of a key that has them, and a key that has none needs one from
 * inScheme. Returns TPM_RC_SCHEME for the caller to decorate. */
TPM_RC FwCheckSignScheme(const FWTPM_Object* obj, UINT16 sigScheme,
    UINT16 sigHashAlg)
{
    UINT16 keyScheme = TPM_ALG_NULL;
    UINT16 keyHashAlg = TPM_ALG_NULL;

    if (obj->pub.type == TPM_ALG_RSA) {
        keyScheme = obj->pub.parameters.rsaDetail.scheme.scheme;
        keyHashAlg = obj->pub.parameters.rsaDetail.scheme.details
            .anySig.hashAlg;
    }
    else if (obj->pub.type == TPM_ALG_ECC) {
        keyScheme = obj->pub.parameters.eccDetail.scheme.scheme;
        keyHashAlg = obj->pub.parameters.eccDetail.scheme.details
            .any.hashAlg;
    }
    else if (obj->pub.type == TPM_ALG_KEYEDHASH) {
        keyScheme = obj->pub.parameters.keyedHashDetail.scheme.scheme;
        keyHashAlg = obj->pub.parameters.keyedHashDetail.scheme.details
            .hmac.hashAlg;
    }
    else {
        return TPM_RC_SUCCESS;
    }

    if (obj->pub.type == TPM_ALG_KEYEDHASH && sigScheme != TPM_ALG_NULL &&
            sigScheme != TPM_ALG_HMAC) {
        return TPM_RC_SCHEME;
    }
    if (keyScheme == TPM_ALG_NULL) {
        if (sigScheme == TPM_ALG_NULL) {
            return TPM_RC_SCHEME;
        }
    }
#ifndef FWTPM_NO_ECDAA
    /* ECDAA needs the count of an inScheme */
    else if (keyScheme == TPM_ALG_ECDAA && sigScheme == TPM_ALG_NULL) {
        return TPM_RC_SCHEME;
    }
#endif
    else if (sigScheme != TPM_ALG_NULL &&
            (sigScheme != keyScheme || sigHashAlg != keyHashAlg)) {
        return TPM_RC_SCHEME;
    }
    return TPM_RC_SUCCESS;
}

#ifndef FWTPM_NO_ATTESTATION
/* Helper: build attestation response -- append TPM2B_ATTEST, sign, finalize.
 * Caller has already built attestBuf via attestPkt. */
TPM_RC FwBuildAttestResponse(FWTPM_CTX* ctx, TPM2_Packet* rsp,
    UINT16 cmdTag, FWTPM_Object* sigObj, UINT16 sigScheme, UINT16 sigHashAlg,
    UINT16 count, const TPM2B_DATA* qualifyingData,
    byte* attestBuf, int attestSize)
{
    TPM_RC rc;
    int paramSzPos;

    paramSzPos = FwRspParamsBegin(rsp, cmdTag);
    TPM2_Packet_AppendU16(rsp, (UINT16)attestSize);
    TPM2_Packet_AppendBytes(rsp, attestBuf, attestSize);

    rc = FwSignAttest(ctx, sigObj, sigScheme, sigHashAlg, count,
        qualifyingData, attestBuf, attestSize, rsp);
    if (rc == 0) {
        FwRspParamsEnd(rsp, paramSzPos);
    }
    return rc;
}

#ifdef WOLFTPM_MLDSA_SIGN
/* Sign serialized TPMS_ATTEST bytes with an ML-DSA (or Hash-ML-DSA) key and
 * append the TPMT_SIGNATURE. Split out of FwSignAttest so the large ML-DSA
 * signature buffer only occupies the stack when an ML-DSA key is in use. */
static TPM_RC FwSignAttestMldsa(FWTPM_CTX* ctx, FWTPM_Object* obj,
    const byte* attestBuf, int attestSz, TPM2_Packet* rsp)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(sigOut, TPM2B_MLDSA_SIGNATURE);
    byte digest[TPM_MAX_DIGEST_SIZE];

    /* Reject a public-only object (privKeySize 0): its all-zero seed derives a
     * universally reproducible key that would forge attestations. Mirrors the
     * ML-KEM seed guard in FwDecryptSeed. */
    if (obj->privKeySize != MAX_MLDSA_PRIV_SEED_SIZE) {
        return TPM_RC_KEY;
    }

    FWTPM_CALLOC_VAR(sigOut, TPM2B_MLDSA_SIGNATURE);

    if (rc == 0 && obj->pub.type == TPM_ALG_MLDSA) {
        /* Pure ML-DSA: sign the message with an empty context. */
        rc = FwSignMldsaMessage(&ctx->rng,
            obj->pub.parameters.mldsaDetail.parameterSet,
            obj->privKey, NULL, 0,
            attestBuf, attestSz, sigOut);
        if (rc == 0) {
            TPM2_Packet_AppendU16(rsp, TPM_ALG_MLDSA);
            TPM2_Packet_AppendU16(rsp, sigOut->size);
            TPM2_Packet_AppendBytes(rsp, sigOut->buffer, sigOut->size);
        }
    }
    else if (rc == 0) {
        /* Hash-ML-DSA: pre-hash the message under the key's hashAlg, then
         * sign the digest (FIPS 204 Algorithm 4). */
        TPMI_ALG_HASH phAlg = obj->pub.parameters.hash_mldsaDetail.hashAlg;
        enum wc_HashType phWc = FwGetWcHashType(phAlg);
        int phSz = TPM2_GetHashDigestSize(phAlg);

        if (phWc == WC_HASH_TYPE_NONE || phSz == 0) {
            rc = TPM_RC_HASH;
        }
        if (rc == 0 &&
                wc_Hash(phWc, attestBuf, attestSz, digest, phSz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = FwSignMldsaHash(&ctx->rng,
                obj->pub.parameters.hash_mldsaDetail.parameterSet,
                obj->privKey, NULL, 0, phAlg,
                digest, phSz, sigOut);
        }
        if (rc == 0) {
            TPM2_Packet_AppendU16(rsp, TPM_ALG_HASH_MLDSA);
            TPM2_Packet_AppendU16(rsp, phAlg);
            TPM2_Packet_AppendU16(rsp, sigOut->size);
            TPM2_Packet_AppendBytes(rsp, sigOut->buffer, sigOut->size);
        }
        TPM2_ForceZero(digest, sizeof(digest));
    }

    FWTPM_FREE_VAR(sigOut);
    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

/* Helper: sign attestation buffer with signing key.
 * attestBuf/attestSz: serialized TPMS_ATTEST bytes
 * obj: signing key object
 * sigScheme/sigHashAlg: from command inScheme; a scheme the key has takes
 *   their place, see FwResolveSignScheme
 * count/qualifyingData: for ECDAA, which signs qualifyingData apart from the
 *   attestation
 * rsp: where to write TPMT_SIGNATURE */
TPM_RC FwSignAttest(FWTPM_CTX* ctx, FWTPM_Object* obj,
    UINT16 sigScheme, UINT16 sigHashAlg,
    UINT16 count, const TPM2B_DATA* qualifyingData,
    const byte* attestBuf, int attestSz,
    TPM2_Packet* rsp)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte digest[TPM_MAX_DIGEST_SIZE];
    int digestSz;
    enum wc_HashType wcHash;

    /* signHandle TPM_RH_NULL: the attestation is returned unsigned, with
     * the NULL Signature */
    if (obj == NULL) {
        TPM2_Packet_AppendU16(rsp, TPM_ALG_NULL);
        return TPM_RC_SUCCESS;
    }

    /* Attestation must be signed by a signing key (Part 3 Sec.18). Reject
     * decrypt-only keys so a forged attestation cannot be produced. */
    if (!(obj->pub.objectAttributes & TPMA_OBJECT_sign)) {
        return TPM_RC_KEY;
    }

#ifdef WOLFTPM_PQC
    /* An ML-DSA selector on a classical key is invalid (Part 3 Sec.18.1):
     * reject so an ECDSA/RSA signature is not emitted under an ML-DSA tag. */
    if ((sigScheme == TPM_ALG_MLDSA || sigScheme == TPM_ALG_HASH_MLDSA) &&
            sigScheme != obj->pub.type) {
        return TPM_RC_SCHEME;
    }
#endif

#ifdef WOLFTPM_MLDSA_SIGN
    /* ML-DSA keys sign TPMS_ATTEST bytes directly (FIPS 204); the key type
     * fixes the scheme, so a non-null requested scheme must match it (Part 3
     * Sec.18.1) or the sign is rejected with TPM_RC_SCHEME. */
    if (obj->pub.type == TPM_ALG_MLDSA ||
            obj->pub.type == TPM_ALG_HASH_MLDSA) {
        if (sigScheme != TPM_ALG_NULL && sigScheme != obj->pub.type) {
            return TPM_RC_SCHEME;
        }
        return FwSignAttestMldsa(ctx, obj, attestBuf, attestSz, rsp);
    }
#endif /* WOLFTPM_MLDSA_SIGN */

    /* Resolve scheme/hash from key if NULL */
    FwResolveSignScheme(obj, &sigScheme, &sigHashAlg);

    wcHash = FwGetWcHashType(sigHashAlg);
    digestSz = TPM2_GetHashDigestSize(sigHashAlg);
    if (wcHash == WC_HASH_TYPE_NONE || digestSz == 0) {
        rc = TPM_RC_HASH;
    }

    /* Hash the attest buffer */
    if (rc == 0) {
        if (wc_Hash(wcHash, attestBuf, attestSz, digest, digestSz) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

#ifndef FWTPM_NO_ECDAA
    if (rc == 0 && sigScheme == TPM_ALG_ECDAA && qualifyingData->size > 0) {
        rc = FwHashPair(sigHashAlg, qualifyingData->buffer,
            qualifyingData->size, digest, digestSz, digest);
    }
#else
    (void)qualifyingData;
#endif

    if (rc == 0) {
        rc = FwSignDigestAndAppend(ctx, obj, sigScheme, sigHashAlg, count,
            digest, digestSz, rsp);
    }

    TPM2_ForceZero(digest, sizeof(digest));
    return rc;
}
#endif /* !FWTPM_NO_ATTESTATION */

/* ================================================================== */
/* Credential helpers                                                  */
/* ================================================================== */

#ifndef FWTPM_NO_CREDENTIAL

/* Derive AES symmetric key ("STORAGE") and HMAC key ("INTEGRITY") from seed.
 * Per TPM 2.0 Part 1 Section 24. */
TPM_RC FwCredentialDeriveKeys(
    TPMI_ALG_HASH nameAlg,
    const byte* seed, int seedSz,
    const byte* name, int nameSz,
    byte* symKey, int symKeySz,
    byte* hmacKey, int hmacKeySz)
{
    int kdfRc;

    /* Derive under the credentialed key's nameAlg, not a hardcoded SHA-256,
     * so a SHA-384 EK is not silently downgraded. */
    kdfRc = TPM2_KDFa_ex(nameAlg, seed, seedSz,
        "STORAGE", name, nameSz, NULL, 0, symKey, symKeySz);
    if (kdfRc != symKeySz) {
        return TPM_RC_FAILURE;
    }
    kdfRc = TPM2_KDFa_ex(nameAlg, seed, seedSz,
        "INTEGRITY", NULL, 0, NULL, 0, hmacKey, hmacKeySz);
    if (kdfRc != hmacKeySz) {
        TPM2_ForceZero(symKey, symKeySz);
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

/* Encrypt credential and compute outer HMAC (MakeCredential direction).
 * encCred = AES-CFB(symKey, 0-IV, size(2) || credential)
 * outerHmac = HMAC(hmacKey, encCred || name) */
TPM_RC FwCredentialWrap(
    const byte* symKey, int symKeySz,
    const byte* hmacKey, int hmacKeySz,
    TPMI_ALG_HASH nameAlg,
    const byte* credential, UINT16 credSz,
    const byte* name, int nameSz,
    byte* encCred, int encCredBufSz, word32* encCredSz,
    byte* outerHmac)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte iv[AES_BLOCK_SIZE];
    FWTPM_DECLARE_VAR(aes, Aes);
    FWTPM_DECLARE_VAR(hmac, Hmac);
    int aesInit = 0;
    int hmacInit = 0;

    if (encCredBufSz < 2 + (int)credSz) {
        return TPM_RC_SIZE;
    }

    FWTPM_ALLOC_VAR(aes, Aes);
    FWTPM_ALLOC_VAR(hmac, Hmac);
#ifdef WOLFTPM_SMALL_STACK
    if (aes == NULL || hmac == NULL) {
        FWTPM_FREE_VAR(aes);
        FWTPM_FREE_VAR(hmac);
        return TPM_RC_MEMORY;
    }
#endif

    /* Prepend size(2) to credential, then AES-CFB encrypt */
    FwStoreU16BE(encCred, credSz);
    XMEMCPY(encCred + 2, credential, credSz);
    *encCredSz = 2 + credSz;

    XMEMSET(iv, 0, sizeof(iv));
    rc = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (rc == 0) {
        aesInit = 1;
        rc = wc_AesSetKey(aes, symKey, (word32)symKeySz, iv, AES_ENCRYPTION);
    }
    if (rc == 0)
        rc = wc_AesCfbEncrypt(aes, encCred, encCred, *encCredSz);
    if (aesInit) {
        wc_AesFree(aes);
    }
    if (rc != 0) {
        rc = TPM_RC_FAILURE;
    }

    /* HMAC(hmacKey, encCred || name) */
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
            rc = wc_HmacSetKey(hmac, FwGetWcHashType(nameAlg),
                hmacKey, (word32)hmacKeySz);
        }
        if (rc == 0)
            rc = wc_HmacUpdate(hmac, encCred, *encCredSz);
        if (rc == 0)
            rc = wc_HmacUpdate(hmac, name, nameSz);
        if (rc == 0)
            rc = wc_HmacFinal(hmac, outerHmac);
        if (hmacInit) {
            wc_HmacFree(hmac);
        }
        if (rc != 0)
            rc = TPM_RC_FAILURE;
    }

    FWTPM_FREE_VAR(aes);
    FWTPM_FREE_VAR(hmac);
    return rc;
}

/* Verify outer HMAC and decrypt credential (ActivateCredential direction).
 * blobBuf layout: integrityHmac(TPM2B) || encIdentity(raw bytes)
 * Verifies HMAC(hmacKey, encIdentity || name) then AES-CFB decrypts. */
TPM_RC FwCredentialUnwrap(
    const byte* symKey, int symKeySz,
    const byte* hmacKey, int hmacKeySz,
    TPMI_ALG_HASH nameAlg,
    const byte* blobBuf, UINT16 blobSz,
    const byte* name, int nameSz,
    byte* credOut, int credBufSz, UINT16* credSzOut)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM2_Packet blobPkt;
    UINT16 integrityHmacSz = 0;
    int hmacDigestSz = TPM2_GetHashDigestSize(nameAlg);
    byte integrityHmac[TPM_MAX_DIGEST_SIZE];
    byte computedHmac[TPM_MAX_DIGEST_SIZE];
    const byte* encIdentity;
    int encIdentitySz;
    byte iv[AES_BLOCK_SIZE];
    int sizeMismatch;
    int hmacDiff;
    int aesInit = 0;
    int hmacInit = 0;
    FWTPM_DECLARE_VAR(aes, Aes);
    FWTPM_DECLARE_VAR(hmac, Hmac);
    FWTPM_DECLARE_BUF(decBuf, FWTPM_MAX_NV_DATA + 2);

    /* Zero-init so tail bytes are deterministic when integrityHmacSz < 32 */
    TPM2_ForceZero(integrityHmac, sizeof(integrityHmac));

    FWTPM_ALLOC_VAR(aes, Aes);
    FWTPM_ALLOC_VAR(hmac, Hmac);
    FWTPM_ALLOC_BUF(decBuf, FWTPM_MAX_NV_DATA + 2);

    /* Parse blob: integrity(TPM2B) | encIdentity(raw) */
    if (rc == 0) {
        blobPkt.buf = (byte*)(uintptr_t)blobBuf;
        blobPkt.pos = 0;
        blobPkt.size = blobSz;
        TPM2_Packet_ParseU16(&blobPkt, &integrityHmacSz);
        if (hmacDigestSz <= 0 || hmacDigestSz > TPM_MAX_DIGEST_SIZE) {
            rc = TPM_RC_HASH;
        }
        else if (integrityHmacSz > (UINT16)hmacDigestSz) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(&blobPkt, integrityHmac, integrityHmacSz);
        encIdentity = blobBuf + blobPkt.pos;
        encIdentitySz = blobSz - blobPkt.pos;
        if (encIdentitySz <= 0) {
            rc = TPM_RC_SIZE;
        }
    }

    /* Verify HMAC(hmacKey, encIdentity || name) */
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
            rc = wc_HmacSetKey(hmac, FwGetWcHashType(nameAlg),
                hmacKey, (word32)hmacKeySz);
        }
        if (rc == 0)
            rc = wc_HmacUpdate(hmac, encIdentity, encIdentitySz);
        if (rc == 0)
            rc = wc_HmacUpdate(hmac, name, nameSz);
        if (rc == 0)
            rc = wc_HmacFinal(hmac, computedHmac);
        if (hmacInit) {
            wc_HmacFree(hmac);
        }
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        /* Always run TPM2_ConstantCompare so timing doesn't leak size match */
        sizeMismatch = (integrityHmacSz != (UINT16)hmacDigestSz);
        hmacDiff = TPM2_ConstantCompare(computedHmac, integrityHmac,
            (word32)hmacDigestSz);
        if (sizeMismatch | hmacDiff) {
            rc = TPM_RC_INTEGRITY;
        }
    }

    /* AES-CFB decrypt encIdentity */
    if (rc == 0) {
        if (encIdentitySz > (int)(FWTPM_MAX_NV_DATA + 2)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        XMEMSET(iv, 0, sizeof(iv));
        XMEMCPY(decBuf, encIdentity, encIdentitySz);
        rc = wc_AesInit(aes, NULL, INVALID_DEVID);
        if (rc == 0) {
            aesInit = 1;
            rc = wc_AesSetKey(aes, symKey, (word32)symKeySz, iv,
                AES_ENCRYPTION);
        }
        if (rc == 0)
            rc = wc_AesCfbDecrypt(aes, decBuf, decBuf, encIdentitySz);
        if (aesInit) {
            wc_AesFree(aes);
        }
        if (rc != 0)
            rc = TPM_RC_FAILURE;
    }

    /* Extract credential: first 2 bytes = size */
    if (rc == 0) {
        if (encIdentitySz < 2) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        *credSzOut = FwLoadU16BE(decBuf);
        if (*credSzOut > encIdentitySz - 2 || *credSzOut > credBufSz) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        XMEMCPY(credOut, decBuf + 2, *credSzOut);
    }

    TPM2_ForceZero(decBuf, FWTPM_MAX_NV_DATA + 2);
    TPM2_ForceZero(computedHmac, sizeof(computedHmac));
    TPM2_ForceZero(integrityHmac, sizeof(integrityHmac));
    FWTPM_FREE_BUF(decBuf);
    FWTPM_FREE_VAR(aes);
    FWTPM_FREE_VAR(hmac);
    return rc;
}

#endif /* !FWTPM_NO_CREDENTIAL */

#endif /* WOLFTPM_FWTPM */
