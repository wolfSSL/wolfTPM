/* tpm2_cryptocb.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfTPM.
 *
 * wolfTPM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_wrap.h>
#include <wolftpm/tpm2_packet.h>
#include <wolftpm/tpm2_asn.h>

#if !defined(WOLFTPM2_NO_WRAPPER)

#ifdef WOLFTPM_CRYPTOCB

/* Internal structure for tracking hash state */
typedef struct WOLFTPM2_HASHCTX {
    TPM_HANDLE handle;
#ifdef WOLFTPM_USE_SYMMETRIC
    int    refCount;   /* hash objects sharing this context */
    byte*  cacheBuf;   /* buffer */
    word32 cacheBufSz; /* buffer size */
    word32 cacheSz;    /* filled size */
#endif
} WOLFTPM2_HASHCTX;

#ifdef WOLFTPM_USE_SYMMETRIC
#ifndef WOLFTPM2_HASH_BLOCK_SZ
#define WOLFTPM2_HASH_BLOCK_SZ 256
#endif

/* Forward declaration */
static int wolfTPM2_HashUpdateCache(WOLFTPM2_HASHCTX* hashCtx,
    const byte* in, word32 inSz);

#ifndef NO_HMAC
typedef struct WOLFTPM2_HMACCTX {
    WOLFTPM2_HMAC hmac; /* must be first */
    int refCount;       /* Hmac objects sharing this context */
} WOLFTPM2_HMACCTX;
#endif

/* A TPM sequence cannot be duplicated, so a wc_*Copy shares the context of its
 * source. Counting the objects needs wolfCrypt to report each copy and each
 * free; without both the context is released at Final only. */
#if defined(WOLF_CRYPTO_CB_COPY) && defined(WOLF_CRYPTO_CB_FREE)
#define WOLFTPM_CRYPTOCB_REFCOUNT

#if !defined(NO_SHA) || !defined(NO_SHA256)
/* Drops one reference and releases the context with the last one */
static void wolfTPM2_HashCtxRelease(WOLFTPM2_DEV* dev,
    WOLFTPM2_HASHCTX* hashCtx)
{
    WOLFTPM2_HANDLE handle;

    if (--hashCtx->refCount > 0) {
        return;
    }
    (void)XMEMSET(&handle, 0, sizeof(handle));
    handle.hndl = hashCtx->handle;
    wolfTPM2_UnloadHandle(dev, &handle);
    if (hashCtx->cacheBuf != NULL) {
        TPM2_ForceZero(hashCtx->cacheBuf, hashCtx->cacheBufSz);
        XFREE(hashCtx->cacheBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    XFREE(hashCtx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

/* Gives the caller a context of its own holding a copy of the cached data, so
 * that an Update does not reach the objects sharing *hashCtx */
static int wolfTPM2_HashCtxUnshare(WOLFTPM2_HASHCTX** hashCtx)
{
    WOLFTPM2_HASHCTX* src = *hashCtx;
    WOLFTPM2_HASHCTX* dst;

    dst = (WOLFTPM2_HASHCTX*)XMALLOC(sizeof(*dst), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (dst == NULL) {
        return MEMORY_E;
    }
    (void)XMEMSET(dst, 0, sizeof(*dst));
    dst->refCount = 1;
    if (src->cacheBuf != NULL) {
        dst->cacheBuf = (byte*)XMALLOC(src->cacheBufSz, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (dst->cacheBuf == NULL) {
            XFREE(dst, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return MEMORY_E;
        }
        (void)XMEMCPY(dst->cacheBuf, src->cacheBuf, src->cacheSz);
        dst->cacheBufSz = src->cacheBufSz;
        dst->cacheSz = src->cacheSz;
    }
    src->refCount--;
    *hashCtx = dst;
    return 0;
}
#endif /* !NO_SHA || !NO_SHA256 */
#endif /* WOLF_CRYPTO_CB_COPY && WOLF_CRYPTO_CB_FREE */
#endif /* WOLFTPM_USE_SYMMETRIC */

#if defined(WOLF_PRIVATE_KEY_ID) && (!defined(NO_RSA) || defined(HAVE_ECC) || \
    defined(WOLFTPM_MLDSA_SIGN))
/* Persistent or transient handle a 4-byte big-endian key id names, or 0 */
static TPM_HANDLE wolfTPM2_KeyIdHandle(const byte* id, int idLen)
{
    TPM_HANDLE handle;

    if (id == NULL || idLen != (int)sizeof(TPM_HANDLE)) {
        return 0;
    }
    handle = TPM2_Packet_ByteArrayToU32(id);
    if ((handle >> HR_SHIFT) != TPM_HT_PERSISTENT &&
            (handle >> HR_SHIFT) != TPM_HT_TRANSIENT) {
        return 0;
    }
    return handle;
}

/* A handle written in host byte order on a little-endian machine */
static int wolfTPM2_KeyIdSwapped(const byte* id, int idLen)
{
    return (id != NULL && idLen == (int)sizeof(TPM_HANDLE) &&
        wolfTPM2_KeyIdHandle(id, idLen) == 0U &&
        (id[3] == TPM_HT_PERSISTENT || id[3] == TPM_HT_TRANSIENT)) ? 1 : 0;
}

/* Points *key at idKey when the key id names a TPM key of type */
static int wolfTPM2_KeyIdRead(WOLFTPM2_DEV* dev, const byte* id, int idLen,
    TPMI_ALG_PUBLIC type, WOLFTPM2_KEY* idKey, WOLFTPM2_KEY** key)
{
    int rc = 0;
    TPM_HANDLE handle = wolfTPM2_KeyIdHandle(id, idLen);

    if (wolfTPM2_KeyIdSwapped(id, idLen) != 0) {
        return BAD_FUNC_ARG;
    }
    if (handle != 0U) {
        (void)XMEMSET(idKey, 0, sizeof(*idKey));
        rc = wolfTPM2_ReadPublicKey(dev, idKey, handle);
        if (rc == 0 && idKey->pub.publicArea.type != type) {
            rc = TPM_RC_TYPE;
        }
        if (rc == 0 && (idKey->pub.publicArea.objectAttributes &
                TPMA_OBJECT_restricted) != 0U) {
            rc = TPM_RC_ATTRIBUTES;
        }
        /* The callback runs raw RSA and plain ECDSA with the key */
        if (rc == 0 && type == TPM_ALG_RSA &&
                (idKey->pub.publicArea.parameters.rsaDetail.scheme.scheme !=
                    TPM_ALG_NULL ||
                 (idKey->pub.publicArea.objectAttributes &
                    TPMA_OBJECT_decrypt) == 0U)) {
            rc = TPM_RC_SCHEME;
        }
        if (rc == 0 && type == TPM_ALG_ECC &&
                idKey->pub.publicArea.parameters.eccDetail.scheme.scheme !=
                    TPM_ALG_NULL &&
                idKey->pub.publicArea.parameters.eccDetail.scheme.scheme !=
                    TPM_ALG_ECDSA) {
            rc = TPM_RC_SCHEME;
        }
        if (rc == 0) {
            *key = idKey;
        }
    }
    return rc;
}

#if !defined(NO_RSA) || (defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT))
/* Whether two big-endian integers are equal, ignoring leading zeros */
static int wolfTPM2_KeyIdIntEq(const byte* a, word32 aSz, const byte* b,
    word32 bSz)
{
    while (aSz > 0U && *a == 0U) {
        a++;
        aSz--;
    }
    while (bSz > 0U && *b == 0U) {
        b++;
        bSz--;
    }
    return (aSz == bSz && XMEMCMP(a, b, aSz) == 0) ? 1 : 0;
}
#endif

#ifdef HAVE_ECC
/* Refuses a wolfCrypt key whose public point is not the TPM key's */
static int wolfTPM2_KeyIdEccMatch(ecc_key* wcKey, const WOLFTPM2_KEY* idKey)
{
#ifdef HAVE_ECC_KEY_EXPORT
    byte x[MAX_ECC_BYTES];
    byte y[MAX_ECC_BYTES];
    word32 xSz = (word32)sizeof(x);
    word32 ySz = (word32)sizeof(y);
    const TPMS_ECC_POINT* p = &idKey->pub.publicArea.unique.ecc;
#endif

    if (wcKey->type == ECC_PRIVATEKEY_ONLY) {
        return TPM_RC_KEY;
    }
    if (wcKey->type != ECC_PUBLICKEY && wcKey->type != ECC_PRIVATEKEY) {
        return 0;
    }
#ifdef HAVE_ECC_KEY_EXPORT
    if (wc_ecc_export_public_raw(wcKey, x, &xSz, y, &ySz) != 0) {
        return TPM_RC_KEY;
    }
    if (wolfTPM2_KeyIdIntEq(x, xSz, p->x.buffer, p->x.size) == 0) {
        return TPM_RC_KEY;
    }
    if (wolfTPM2_KeyIdIntEq(y, ySz, p->y.buffer, p->y.size) == 0) {
        return TPM_RC_KEY;
    }
    return 0;
#else
    (void)idKey;
    return TPM_RC_KEY;
#endif
}
#endif

#ifndef NO_RSA
/* Refuses a wolfCrypt key whose public key is not the TPM key's */
static int wolfTPM2_KeyIdRsaMatch(RsaKey* wcKey, const WOLFTPM2_KEY* idKey)
{
    byte n[WOLFTPM2_WRAP_RSA_KEY_BITS / 8];
    byte e[sizeof(word32) * 2U];
    byte tpmE[sizeof(word32)];
    word32 nSz = (word32)sizeof(n);
    word32 eSz = (word32)sizeof(e);
    word32 exponent = idKey->pub.publicArea.parameters.rsaDetail.exponent;

    if ((mp_iszero(&wcKey->n)) != 0) {
        return 0;
    }
    if (exponent == 0U) {
        exponent = RSA_DEFAULT_PUBLIC_EXPONENT;
    }
    TPM2_Packet_U32ToByteArray(exponent, tpmE);
    if (wc_RsaFlattenPublicKey(wcKey, e, &eSz, n, &nSz) != 0) {
        return TPM_RC_KEY;
    }
    if (wolfTPM2_KeyIdIntEq(n, nSz,
            idKey->pub.publicArea.unique.rsa.buffer,
            idKey->pub.publicArea.unique.rsa.size) == 0) {
        return TPM_RC_KEY;
    }
    if (wolfTPM2_KeyIdIntEq(e, eSz, tpmE, (word32)sizeof(tpmE)) == 0) {
        return TPM_RC_KEY;
    }
    return 0;
}
#endif

#ifdef WOLFTPM_MLDSA_SIGN
static TPMI_MLDSA_PARAMETER_SET wolfTPM2_MlDsaParamSet(int level)
{
    TPMI_MLDSA_PARAMETER_SET ps = TPM_MLDSA_NONE;

    switch (level) {
        case WC_ML_DSA_44:
            ps = TPM_MLDSA_44;
            break;
        case WC_ML_DSA_65:
            ps = TPM_MLDSA_65;
            break;
        case WC_ML_DSA_87:
            ps = TPM_MLDSA_87;
            break;
        default:
            /* no other value is handled */
            break;
    }
    return ps;
}

/* Refuses a wolfCrypt key whose public key is not the TPM key's */
static int wolfTPM2_KeyIdMlDsaMatch(wc_MlDsaKey* wcKey,
    const WOLFTPM2_KEY* idKey)
{
#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
    int rc = 0;
#ifdef WOLFTPM2_NO_HEAP
    byte pub[MAX_MLDSA_PUB_SIZE];
#else
    byte* pub;
#endif
    word32 pubSz = idKey->pub.publicArea.unique.mldsa.size;
#endif

    if (wcKey->prvKeySet != 0U && wcKey->pubKeySet == 0U) {
        return TPM_RC_KEY;
    }
    if (wcKey->pubKeySet == 0U) {
        return 0;
    }
#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
#ifdef WOLFTPM2_NO_HEAP
    if (pubSz > (word32)sizeof(pub)) {
        return TPM_RC_KEY;
    }
#else
    pub = (byte*)XMALLOC(pubSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (pub == NULL) {
        return MEMORY_E;
    }
#endif
    if (wc_MlDsaKey_ExportPubRaw(wcKey, pub, &pubSz) != 0 ||
            pubSz != idKey->pub.publicArea.unique.mldsa.size ||
            XMEMCMP(pub, idKey->pub.publicArea.unique.mldsa.buffer,
                pubSz) != 0) {
        rc = TPM_RC_KEY;
    }
#ifndef WOLFTPM2_NO_HEAP
    XFREE(pub, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return rc;
#else
    (void)idKey;
    return TPM_RC_KEY;
#endif
}
#endif

#if defined(HAVE_ECC) || (!defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)) || \
    (defined(WOLFTPM_MLDSA_SIGN) && !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_DILITHIUM_NO_MAKE_KEY))
/* Creates a key under the storage key, persisted at a persistent handle */
static int wolfTPM2_KeyIdCreate(TpmCryptoDevCtx* tlsCtx,
    TPMT_PUBLIC* publicTemplate, TPM_HANDLE handle, int hasKey,
    WOLFTPM2_KEY* key)
{
    int rc;
    int persist = 0;

    if ((handle >> HR_SHIFT) == TPM_HT_PERSISTENT) {
        persist = 1;
    }
    /* generating into a key that holds one would orphan its TPM key */
    if (tlsCtx->storageKey == NULL || hasKey != 0 ||
            (persist == 0 && handle != WOLFTPM2_KEYID_TRANSIENT)) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(key, 0, sizeof(*key));
    if (persist != 0) {
        if (wolfTPM2_ReadPublicKey(tlsCtx->dev, key, handle) == 0) {
            return TPM_RC_NV_DEFINED;
        }
    }

    (void)XMEMSET(key, 0, sizeof(*key));
    rc = wolfTPM2_CreateAndLoadKey(tlsCtx->dev, key,
        &tlsCtx->storageKey->handle, publicTemplate, NULL, 0);
    if (rc == 0 && persist != 0) {
        rc = wolfTPM2_NVStoreKey(tlsCtx->dev, TPM_RH_OWNER, key, handle);
        if (rc != 0) {
            (void)wolfTPM2_UnloadHandle(tlsCtx->dev, &key->handle);
        }
    }
    return rc;
}

/* Undoes wolfTPM2_KeyIdCreate */
static void wolfTPM2_KeyIdDiscard(TpmCryptoDevCtx* tlsCtx, WOLFTPM2_KEY* key)
{
    if ((key->handle.hndl >> HR_SHIFT) == TPM_HT_PERSISTENT) {
        (void)wolfTPM2_NVDeleteKey(tlsCtx->dev, TPM_RH_OWNER, key);
    }
    else {
        (void)wolfTPM2_UnloadHandle(tlsCtx->dev, &key->handle);
    }
}
#endif

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
static int wolfTPM2_KeyIdRsaKeyGen(TpmCryptoDevCtx* tlsCtx,
    wc_CryptoInfo* info)
{
    int rc;
    TPM_HANDLE handle = wolfTPM2_KeyIdHandle(info->pk.rsakg.key->id,
        info->pk.rsakg.key->idLen);
    TPMT_PUBLIC publicTemplate;
    WOLFTPM2_KEY key;

    if (info->pk.rsakg.size > WOLFTPM2_WRAP_RSA_KEY_BITS) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));
    rc = GetKeyTemplateRSA(&publicTemplate, WOLFTPM2_WRAP_DIGEST,
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA,
        info->pk.rsakg.size, info->pk.rsakg.e, TPM_ALG_NULL,
        WOLFTPM2_WRAP_DIGEST);
    if (rc == 0) {
        rc = wolfTPM2_KeyIdCreate(tlsCtx, &publicTemplate, handle,
            (mp_iszero(&info->pk.rsakg.key->n) != 0) ? 0 : 1, &key);
    }
    if (rc == 0) {
        rc = wolfTPM2_RsaKey_TpmToWolf(tlsCtx->dev, &key,
            info->pk.rsakg.key);
        if (rc == 0) {
            TPM2_Packet_U32ToByteArray(key.handle.hndl, info->pk.rsakg.key->id);
        }
        else {
            wolfTPM2_KeyIdDiscard(tlsCtx, &key);
        }
    }
    return rc;
}
#endif

#ifdef HAVE_ECC
static int wolfTPM2_KeyIdEccKeyGen(TpmCryptoDevCtx* tlsCtx,
    wc_CryptoInfo* info)
{
    int rc;
    TPM_HANDLE handle = wolfTPM2_KeyIdHandle(info->pk.eckg.key->id,
        info->pk.eckg.key->idLen);
    int curveId;
    TPMI_ALG_HASH hashAlg;
    TPMT_PUBLIC publicTemplate;
    WOLFTPM2_KEY key;

    curveId = info->pk.eckg.curveId;
    if (curveId == 0 && info->pk.eckg.key->dp != NULL) {
        curveId = info->pk.eckg.key->dp->id;
    }
    rc = TPM2_GetTpmCurve(curveId);
    if (rc < 0) {
        return rc;
    }
    curveId = rc;
    hashAlg = TPM2_GetCurveHashAlg((TPM_ECC_CURVE)curveId);
    /* the signing path refuses a hash longer than the curve */
    if (TPM2_GetHashDigestSize(hashAlg) >
            TPM2_GetCurveSize((TPM_ECC_CURVE)curveId)) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));
    rc = wolfTPM2_GetKeyTemplate_ECC_ex(&publicTemplate, hashAlg,
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
        (TPM_ECC_CURVE)curveId, TPM_ALG_ECDSA, hashAlg);
    if (rc == 0) {
        rc = wolfTPM2_KeyIdCreate(tlsCtx, &publicTemplate, handle,
            (info->pk.eckg.key->type != 0) ? 1 : 0, &key);
    }
    if (rc == 0) {
        rc = wolfTPM2_EccKey_TpmToWolf(tlsCtx->dev, &key, info->pk.eckg.key);
        if (rc == 0) {
            TPM2_Packet_U32ToByteArray(key.handle.hndl,
                info->pk.eckg.key->id);
        }
        else {
            wolfTPM2_KeyIdDiscard(tlsCtx, &key);
        }
    }
    return rc;
}
#endif
#if defined(WOLFTPM_MLDSA_SIGN) && !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
    !defined(WOLFSSL_DILITHIUM_NO_MAKE_KEY)
static int wolfTPM2_KeyIdMlDsaKeyGen(TpmCryptoDevCtx* tlsCtx,
    wc_CryptoInfo* info)
{
    int rc;
    TPMI_MLDSA_PARAMETER_SET paramSet;
    TPMT_PUBLIC publicTemplate;
    WOLFTPM2_KEY key;
    wc_MlDsaKey* wcKey = (wc_MlDsaKey*)info->pk.pqc_sig_kg.key;
    TPM_HANDLE handle = wolfTPM2_KeyIdHandle(wcKey->id, wcKey->idLen);

    paramSet = wolfTPM2_MlDsaParamSet(info->pk.pqc_sig_kg.size);
    if (paramSet == (TPMI_MLDSA_PARAMETER_SET)TPM_MLDSA_NONE) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));
    rc = wolfTPM2_GetKeyTemplate_MLDSA(&publicTemplate,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA, paramSet, 0);
    if (rc == 0) {
        rc = wolfTPM2_KeyIdCreate(tlsCtx, &publicTemplate, handle,
            (wcKey->pubKeySet != 0U || wcKey->prvKeySet != 0U) ? 1 : 0, &key);
    }
    if (rc == 0) {
        rc = wc_MlDsaKey_ImportPubRaw(wcKey,
            key.pub.publicArea.unique.mldsa.buffer,
            key.pub.publicArea.unique.mldsa.size);
        if (rc == 0) {
            TPM2_Packet_U32ToByteArray(key.handle.hndl, wcKey->id);
        }
        else {
            wolfTPM2_KeyIdDiscard(tlsCtx, &key);
        }
    }
    return rc;
}
#endif
#endif /* WOLF_PRIVATE_KEY_ID && (!NO_RSA || HAVE_ECC || WOLFTPM_MLDSA_SIGN) */

#ifdef HAVE_ECC
/* The TPM never holds a key that software generates, so take the key off the
 * callback or its later use reaches whichever TPM key the context then has */
static int wolfTPM2_EccKeyGenFallback(wc_CryptoInfo* info, int exit_rc)
{
#ifndef WOLF_CRYPTO_CB_ONLY_ECC
    if (exit_rc == CRYPTOCB_UNAVAILABLE) {
    #ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
        if (WC_CRYPTOCB_HAS_ID(info->pk.eckg.key)) {
            /* wolfCrypt refuses to make this key in software */
            return exit_rc;
        }
    #endif
        info->pk.eckg.key->devId = INVALID_DEVID;
    }
#endif
    (void)info;
    return exit_rc;
}
#endif

int wolfTPM2_CryptoDevCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    int rc = CRYPTOCB_UNAVAILABLE;
    int exit_rc;
    TpmCryptoDevCtx* tlsCtx = (TpmCryptoDevCtx*)ctx;

    if (info == NULL || ctx == NULL || tlsCtx->dev == NULL) {
        return BAD_FUNC_ARG;
    }

    /* for FIPS mode default error is not allowed, otherwise try and fallback
        to software crypto */
    exit_rc =
        tlsCtx->useFIPSMode != 0U ? FIPS_NOT_ALLOWED_E : CRYPTOCB_UNAVAILABLE;

    (void)devId;

#if defined(DEBUG_CRYPTOCB) && defined(DEBUG_WOLFTPM)
    wc_CryptoCb_InfoString(info);
#endif

#ifdef WOLFTPM_NONCE_LOCK_CHECK
    /* The nonce RNG runs with the TPM lock held, and a command would wait for
     * that lock forever. Let wolfCrypt do the work. */
    if (TPM2_IsNonceLocked() != 0 && (info->algo_type == WC_ALGO_TYPE_SEED ||
                                 info->algo_type == WC_ALGO_TYPE_HASH)) {
        return exit_rc;
    }
#endif

    if (info->algo_type == WC_ALGO_TYPE_RNG) {
        /* For WOLFTPM2_USE_WOLF_RNG we want to fallback to the wolfCrypt DRBG,
           so return CRYPTOCB_UNAVAILABLE here */
    #if !defined(WC_NO_RNG) && !defined(WOLFTPM2_USE_WOLF_RNG)
        rc = wolfTPM2_GetRandom(tlsCtx->dev, info->rng.out, info->rng.sz);
    #endif /* !WC_NO_RNG && !WOLFTPM2_USE_WOLF_RNG */
    }
    else if (info->algo_type == WC_ALGO_TYPE_SEED) {
    #ifndef WC_NO_RNG
        rc = wolfTPM2_GetRandom(tlsCtx->dev, info->seed.seed, info->seed.sz);
    #endif /* !WC_NO_RNG */
    }
#if !defined(NO_RSA) || defined(HAVE_ECC) || defined(WOLFTPM_MLDSA_SIGN)
    else if (info->algo_type == WC_ALGO_TYPE_PK) {
    #ifndef NO_RSA
        /* RSA */
    #if defined(WOLFSSL_KEY_GEN) && defined(WOLF_PRIVATE_KEY_ID)
        if (info->pk.type == WC_PK_TYPE_RSA_KEYGEN &&
                info->pk.rsakg.key->idLen > 0) {
            rc = wolfTPM2_KeyIdRsaKeyGen(tlsCtx, info);
        }
        else
    #endif
        if (info->pk.type == WC_PK_TYPE_RSA_KEYGEN) {
        #ifdef WOLFSSL_KEY_GEN
            if (tlsCtx->rsaKeyGen != NULL && tlsCtx->storageKey != NULL) {
                /* create a new RSA key */
                TPMT_PUBLIC publicTemplate;
                (void)XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));
                rc = GetKeyTemplateRSA(&publicTemplate,
                    WOLFTPM2_WRAP_DIGEST,   /* name algorithm */
                    (                       /* objectAttributes */
                        TPMA_OBJECT_sensitiveDataOrigin |
                        TPMA_OBJECT_userWithAuth |
                        TPMA_OBJECT_decrypt |
                        TPMA_OBJECT_noDA
                    ),
                    info->pk.rsakg.size,    /* keyBits */
                    info->pk.rsakg.e,       /* exponent */
                    TPM_ALG_NULL,           /* sigScheme */
                    WOLFTPM2_WRAP_DIGEST    /* sigHash */
                );
                if (rc == 0) {
                    rc = wolfTPM2_CreateKey(tlsCtx->dev, tlsCtx->rsaKeyGen,
                        &tlsCtx->storageKey->handle, &publicTemplate, NULL, 0);
                }
                if (rc == 0) {
                    rc = wolfTPM2_LoadKey(tlsCtx->dev, tlsCtx->rsaKeyGen,
                        &tlsCtx->storageKey->handle);
                }
                if (rc == 0) {
                    /* export public portion of new key to wolf RsaKey struct */
                    rc = wolfTPM2_RsaKey_TpmToWolf(tlsCtx->dev,
                        (WOLFTPM2_KEY*)tlsCtx->rsaKeyGen, info->pk.rsakg.key);
                }
            }
            else {
                rc = exit_rc;
            }
        #else
            rc = exit_rc;
        #endif
        }
    #if defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX > 0x05006000
        else if (info->pk.type == WC_PK_TYPE_RSA_GET_SIZE) {
            WOLFTPM2_KEY* key = tlsCtx->rsaKey;
        #ifdef WOLF_PRIVATE_KEY_ID
            WOLFTPM2_KEY idKey;

            if (wolfTPM2_KeyIdRead(tlsCtx->dev, info->pk.rsa_get_size.key->id,
                    info->pk.rsa_get_size.key->idLen, TPM_ALG_RSA, &idKey,
                    &key) != 0) {
                return WC_HW_E;
            }
        #endif
            if (key != NULL) {
                *info->pk.rsa_get_size.keySize =
                    (int)key->pub.publicArea.parameters.rsaDetail.keyBits / 8;
                rc = 0;
            }
        }
    #endif
        else if (info->pk.type == WC_PK_TYPE_RSA) {
            int outSz;

            switch (info->pk.rsa.type) {
                case RSA_PUBLIC_ENCRYPT:
                case RSA_PUBLIC_DECRYPT:
                {
                    /* public operations */
                    WOLFTPM2_KEY rsaPub;
                #ifdef WOLF_PRIVATE_KEY_ID
                    WOLFTPM2_KEY* idKey = NULL;

                    /* an RsaKey named by key id carries no modulus */
                    if ((mp_iszero(&info->pk.rsa.key->n)) != 0) {
                        rc = wolfTPM2_KeyIdRead(tlsCtx->dev,
                            info->pk.rsa.key->id, info->pk.rsa.key->idLen,
                            TPM_ALG_RSA, &rsaPub, &idKey);
                        if (rc == 0 && idKey != NULL) {
                            outSz = (int)*info->pk.rsa.outLen;
                            rc = wolfTPM2_RsaEncrypt(tlsCtx->dev, idKey,
                                TPM_ALG_NULL, info->pk.rsa.in,
                                (int)info->pk.rsa.inLen, info->pk.rsa.out,
                                &outSz);
                            *info->pk.rsa.outLen = (word32)outSz;
                        }
                        if (rc != 0 || idKey != NULL) {
                            break;
                        }
                    }
                #endif

                    /* load public key into TPM */
                    (void)XMEMSET(&rsaPub, 0, sizeof(rsaPub));
                    rc = wolfTPM2_RsaKey_WolfToTpm(tlsCtx->dev,
                        info->pk.rsa.key, &rsaPub);
                    if (rc != 0) {
                        /* A failure of TPM_RC_KEY can happen due to unsupported
                         * RSA exponent. For those cases fallback to using
                         * software (or fail if FIPS mode) */
                        rc = exit_rc;
                        break;
                    }

                    /* public operations */
                    outSz = (int)*info->pk.rsa.outLen;
                    rc = wolfTPM2_RsaEncrypt(tlsCtx->dev, &rsaPub,
                        TPM_ALG_NULL, /* no padding */
                        info->pk.rsa.in, (int)info->pk.rsa.inLen,
                        info->pk.rsa.out, &outSz);
                    *info->pk.rsa.outLen = (word32)outSz;

                    (void)wolfTPM2_UnloadHandle(tlsCtx->dev, &rsaPub.handle);
                    break;
                }
                case RSA_PRIVATE_ENCRYPT:
                case RSA_PRIVATE_DECRYPT:
                {
                    /* private operations */
                    WOLFTPM2_KEY* key = tlsCtx->rsaKey;
                #ifdef WOLF_PRIVATE_KEY_ID
                    WOLFTPM2_KEY idKey;

                    rc = wolfTPM2_KeyIdRead(tlsCtx->dev, info->pk.rsa.key->id,
                        info->pk.rsa.key->idLen, TPM_ALG_RSA, &idKey, &key);
                    if (rc == 0 && key == &idKey) {
                        rc = wolfTPM2_KeyIdRsaMatch(info->pk.rsa.key, &idKey);
                    }
                    if (rc != 0) {
                        break;
                    }
                #endif
                    if (key == NULL) {
                        /* TPM key not setup, fallback to software */
                        rc = exit_rc;
                        break;
                    }
                    outSz = (int)*info->pk.rsa.outLen;
                    rc = wolfTPM2_RsaDecrypt(tlsCtx->dev, key,
                        TPM_ALG_NULL, /* no padding */
                        info->pk.rsa.in, (int)info->pk.rsa.inLen,
                        info->pk.rsa.out, &outSz);
                    *info->pk.rsa.outLen = (word32)outSz;
                    break;
                }
                default:
                    /* no other value is handled */
                    break;
            }
        }
        else {
            /* nothing to do */
        }
    #endif /* !NO_RSA */
    #ifdef HAVE_ECC
    #ifdef WOLF_PRIVATE_KEY_ID
        if (info->pk.type == WC_PK_TYPE_EC_KEYGEN &&
                info->pk.eckg.key->idLen > 0) {
            rc = wolfTPM2_KeyIdEccKeyGen(tlsCtx, info);
        }
        else
    #endif
        if (info->pk.type == WC_PK_TYPE_EC_KEYGEN) {
            int curve_id;
            WOLFTPM2_KEY* key;

        #ifdef WOLFTPM2_USE_SW_ECDHE
            if (tlsCtx->ecdhKey == NULL) {
                return wolfTPM2_EccKeyGenFallback(info, exit_rc);
            }
        #endif

            if (   tlsCtx->eccKey   == NULL
                && tlsCtx->ecdsaKey == NULL
                && tlsCtx->ecdhKey  == NULL
            ) {
            #ifdef DEBUG_WOLFTPM
                printf("No crypto callback TPM key set, "
                       "fallback to software crypto\n");
            #endif
                return wolfTPM2_EccKeyGenFallback(info, exit_rc);
            }

            /* Make sure an ECDH key has been set and curve is supported */
            curve_id = info->pk.eckg.curveId;
            if (curve_id == 0 && info->pk.eckg.key->dp != NULL) {
                curve_id = info->pk.eckg.key->dp->id; /* use dp */
            }
            rc = TPM2_GetTpmCurve(curve_id);
            if (rc < 0) {
                /* curve not available, so fallback to sw crypto */
                return wolfTPM2_EccKeyGenFallback(info, exit_rc);
            }
            curve_id = rc;
            rc = 0;

            /* If ecdhKey is NULL then it is a signing key */
        #ifndef WOLFTPM2_USE_SW_ECDHE
            if (tlsCtx->ecdhKey == NULL)
        #endif
            {
                key = (tlsCtx->ecdsaKey != NULL) ?
                    (WOLFTPM2_KEY*)tlsCtx->ecdsaKey : tlsCtx->eccKey;
                if (key == NULL) {
                    /* fallback to software crypto */
                    return wolfTPM2_EccKeyGenFallback(info, exit_rc);
                }

                /* Create an ECC key for ECDSA - if one isn't already created */
                if (key->handle.hndl == 0U ||
                    key->handle.hndl == TPM_RH_NULL
                ) {
                    TPMT_PUBLIC publicTemplate;
                    TPM2B_AUTH keyAuth;
                    TPMI_ALG_HASH hashAlg;

                    if (tlsCtx->storageKey == NULL) {
                        /* no parent, fallback to software crypto */
                        return wolfTPM2_EccKeyGenFallback(info, exit_rc);
                    }

                    hashAlg = TPM2_GetCurveHashAlg((TPM_ECC_CURVE)curve_id);

                    (void)XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));
                    /* Explicit curve negotiated by wolfCrypt; honored exactly. */
                    rc = wolfTPM2_GetKeyTemplate_ECC_ex(&publicTemplate, hashAlg,
                        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
                        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
                        (TPM_ECC_CURVE)curve_id, TPM_ALG_ECDSA, hashAlg);
                    if (rc == 0) {
                        (void)XMEMCPY(&keyAuth, &key->handle.auth,
                            sizeof(keyAuth));
                        if (tlsCtx->ecdsaKey != NULL) {
                            /* Use create key and load key directly instead to make
                             * sure the private portion is populated */
                            rc = wolfTPM2_CreateKey(tlsCtx->dev, tlsCtx->ecdsaKey,
                                &tlsCtx->storageKey->handle, &publicTemplate,
                                keyAuth.buffer, (int)keyAuth.size);
                            if (rc == TPM_RC_SUCCESS) {
                                rc = wolfTPM2_LoadKey(tlsCtx->dev, tlsCtx->ecdsaKey,
                                    &tlsCtx->storageKey->handle);
                            }
                        }
                        else {
                            /* Create and load key - encrypted private is not exported */
                            rc = wolfTPM2_CreateAndLoadKey(tlsCtx->dev, tlsCtx->eccKey,
                                &tlsCtx->storageKey->handle, &publicTemplate,
                                keyAuth.buffer, (int)keyAuth.size);
                        }
                        TPM2_ForceZero(&keyAuth, sizeof(keyAuth));
                    }
                }
            }
        #ifndef WOLFTPM2_USE_SW_ECDHE
            else {
                /* Generate ephemeral key - if one isn't already created
                 * or if the curve has changed (e.g. TLS 1.3 key share
                 * negotiation may generate a key for one curve, then
                 * fall back to a different curve) */
                key = tlsCtx->ecdhKey;
                if (key->handle.hndl != 0U &&
                    key->handle.hndl != TPM_RH_NULL &&
                    (int)key->pub.publicArea.parameters.eccDetail.curveID
                        != curve_id) {
                    /* curve changed, release old key */
                    rc = wolfTPM2_UnloadHandle(tlsCtx->dev,
                        &key->handle);
                    if (rc != 0) {
                        return rc;
                    }
                }
                if (key->handle.hndl == 0U ||
                    key->handle.hndl == TPM_RH_NULL) {
                    rc = wolfTPM2_ECDHGenKey(tlsCtx->dev, tlsCtx->ecdhKey,
                        curve_id, NULL, 0 /* no auth for ephemeral key */
                    );
                }
            }
        #endif

            if (rc == 0) {
                /* Export public key info to wolf ecc_key */
                rc = wolfTPM2_EccKey_TpmToWolf(tlsCtx->dev, key,
                    info->pk.eckg.key);
                if (rc != 0) {
                    /* if failure, release key */
                    (void)wolfTPM2_UnloadHandle(tlsCtx->dev, &key->handle);
                }
            }
            else if (((word32)rc & RC_MAX_FMT1) == TPM_RC_CURVE) {
                /* if the curve is not supported on TPM, then fall-back to software */
                rc = wolfTPM2_EccKeyGenFallback(info, exit_rc);
                /* Make sure key indicates nothing loaded */
                key->handle.hndl = TPM_RH_NULL;
            }
            else {
                /* nothing to do */
            }
        }
        else if (info->pk.type == WC_PK_TYPE_ECDSA_SIGN) {
            byte sigRS[MAX_ECC_BYTES*2];
            int rsLen = (int)sizeof(sigRS);
            word32 keySz;
            word32 inlen = info->pk.eccsign.inlen;
            WOLFTPM2_KEY* key = (tlsCtx->ecdsaKey != NULL) ?
                    (WOLFTPM2_KEY*)tlsCtx->ecdsaKey : tlsCtx->eccKey;
        #ifdef WOLF_PRIVATE_KEY_ID
            WOLFTPM2_KEY idKey;
            TPMT_ECC_SCHEME* scheme;
            word32 hashSz;

            if (wolfTPM2_KeyIdRead(tlsCtx->dev, info->pk.eccsign.key->id,
                    info->pk.eccsign.key->idLen, TPM_ALG_ECC, &idKey,
                    &key) != 0) {
                return WC_HW_E;
            }
            if (key == &idKey && info->pk.eccsign.key->dp != NULL &&
                    TPM2_GetTpmCurve(info->pk.eccsign.key->dp->id) !=
                    (int)idKey.pub.publicArea.parameters.eccDetail.curveID) {
                return WC_HW_E;
            }
            if (key == &idKey) {
                if (wolfTPM2_KeyIdEccMatch(info->pk.eccsign.key, &idKey) != 0) {
                    return WC_HW_E;
                }
            }
        #endif

            if (key == NULL || key->handle.hndl == 0U ||
                    key->handle.hndl == TPM_RH_NULL) {
                /* TPM key not setup, fallback to software */
                return exit_rc;
            }

            /* get key size from wolf signing key */
            keySz = (word32)wc_ecc_size(info->pk.eccsign.key);
            if (keySz == 0U) {
                /* if not populated fallback to key size for TPM key */
                keySz = (word32)TPM2_GetCurveSize(
                    key->pub.publicArea.parameters.eccDetail.curveID);
            }
            /* truncate input to match key size */
            if (inlen > keySz) {
                inlen = keySz;
            }
        #ifdef WOLF_PRIVATE_KEY_ID
            /* a NULL scheme signs with the curve hash; the input is fitted
             * to the hash, then cut to the key */
            scheme =&idKey.pub.publicArea.parameters.eccDetail.scheme;
            if (key == &idKey) {
                if (scheme->scheme != TPM_ALG_ECDSA) {
                    scheme->scheme = TPM_ALG_ECDSA;
                    scheme->details.any.hashAlg = TPM2_GetCurveHashAlg(
                        idKey.pub.publicArea.parameters.eccDetail.curveID);
                }
                hashSz = (word32)TPM2_GetHashDigestSize(
                    scheme->details.any.hashAlg);
                if (inlen > hashSz || hashSz > keySz) {
                    return WC_HW_E;
                }
            }
        #endif

            rc = wolfTPM2_SignHash(tlsCtx->dev, key,
                info->pk.eccsign.in, (int)inlen, sigRS, &rsLen);
            if (rc == 0) {
                byte *r, *s;
                word32 rLen, sLen;

                /* Make sure leading zero's not required are trimmed */
                rLen = (word32)rsLen / 2U;
                sLen = rLen;
                r = &sigRS[0];
                s = &sigRS[rLen];

                /* Encode ECDSA Header */
                rc = wc_ecc_rs_raw_to_sig(r, rLen, s, sLen,
                    info->pk.eccsign.out, info->pk.eccsign.outlen);
            }
        }
        else if (info->pk.type == WC_PK_TYPE_ECDSA_VERIFY) {
            WOLFTPM2_KEY eccPub;
            byte sigRS[MAX_ECC_BYTES*2];
            byte *r = sigRS, *s = &sigRS[MAX_ECC_BYTES];
            word32 rLen = MAX_ECC_BYTES, sLen = MAX_ECC_BYTES;
            word32 keySz = 0;

            (void)XMEMSET(&eccPub, 0, sizeof(eccPub));
            (void)XMEMSET(sigRS, 0, sizeof(sigRS));

            /* Decode ECDSA Header */
            rc = wc_ecc_sig_to_rs(info->pk.eccverify.sig,
                info->pk.eccverify.siglen, r, &rLen, s, &sLen);
            if (rc == 0) {
                /* R/S larger than key size underflows the pad offset */
                keySz = (word32)wc_ecc_size(info->pk.eccverify.key);
                if (keySz == 0U || keySz > sizeof(sigRS) / 2U ||
                        rLen > keySz || sLen > keySz) {
                    rc = exit_rc;
                }
            }
            if (rc == 0) {
                /* load public key into TPM */
                rc = wolfTPM2_EccKey_WolfToTpm(tlsCtx->dev,
                    info->pk.eccverify.key, &eccPub);
                if (rc == 0) {
                    /* combine R and S at key size (zero pad leading) */
                    (void)XMEMMOVE(&sigRS[keySz-rLen], r, rLen);
                    (void)XMEMSET(&sigRS[0], 0, (size_t)keySz - rLen);
                    (void)XMEMMOVE(&sigRS[keySz + (keySz-sLen)], s, sLen);
                    (void)XMEMSET(&sigRS[keySz], 0, (size_t)keySz - sLen);
                    rc = wolfTPM2_VerifyHash(tlsCtx->dev, &eccPub,
                        sigRS, (int)keySz * 2,
                        info->pk.eccverify.hash,
                        (int)info->pk.eccverify.hashlen);
                    if (info->pk.eccverify.res != NULL) {
                        if (((word32)rc & RC_MAX_FMT1) == TPM_RC_SIGNATURE) {
                            /* mark invalid signature */
                            *info->pk.eccverify.res = 0;
                            rc = 0;
                        }
                        else if (rc == 0) {
                            *info->pk.eccverify.res = 1;
                        }
                        else {
                            /* nothing to do */
                        }
                    }
                    (void)wolfTPM2_UnloadHandle(tlsCtx->dev, &eccPub.handle);
                }
                else if (((word32)rc & RC_MAX_FMT1) == TPM_RC_CURVE) {
                    /* if the curve is not supported on TPM, then fall-back to software */
                    rc = exit_rc;
                }
                else {
                    /* nothing to do */
                }
            }
        }
        else if (info->pk.type == WC_PK_TYPE_ECDH) {
        #ifdef WOLFTPM2_USE_SW_ECDHE
            rc = exit_rc;
        #else
            TPM2B_ECC_POINT pubPoint;

            /* Make sure an ECDH key has been set */
            if (tlsCtx->ecdhKey == NULL ||
                tlsCtx->ecdhKey->handle.hndl == TPM_RH_NULL ||
                tlsCtx->ecdhKey->handle.hndl == 0U) {
                return exit_rc;
            }

            rc = wolfTPM2_EccKey_WolfToPubPoint(tlsCtx->dev,
                info->pk.ecdh.public_key, &pubPoint);
            if (rc == 0) {
                /* Compute shared secret and compare results */
                int outSz = (int)*info->pk.ecdh.outlen;
                rc = wolfTPM2_ECDHGenZ(tlsCtx->dev, tlsCtx->ecdhKey,
                    &pubPoint, info->pk.ecdh.out, &outSz);
                *info->pk.ecdh.outlen = (word32)outSz;
            }

            /* done with ephemeral key */
            (void)wolfTPM2_UnloadHandle(tlsCtx->dev, &tlsCtx->ecdhKey->handle);
        #endif /* !WOLFTPM2_USE_SW_ECDHE */
        }
        else {
            /* nothing to do */
        }
    #endif /* HAVE_ECC */
    #ifdef WOLFTPM_MLDSA_SIGN
        if (info->pk.type == WC_PK_TYPE_PQC_SIG_SIGN) {
            TPM_HANDLE seqHandle = 0;
            WOLFTPM2_HANDLE seqHandleObj;
            int sigSz;
            WOLFTPM2_KEY* key = tlsCtx->mldsaKey;
            const byte* msg = info->pk.pqc_sign.in;
            word32 msgSz = info->pk.pqc_sign.inlen;
        #ifdef WOLF_PRIVATE_KEY_ID
            WOLFTPM2_KEY idKey;
            wc_MlDsaKey* wcKey = (wc_MlDsaKey*)info->pk.pqc_sign.key;
        #endif

            /* Not an ML-DSA request: software can legitimately take it. */
            if (info->pk.pqc_sign.type != WC_PQC_SIG_TYPE_MLDSA) {
                return exit_rc;
            }
        #ifdef WOLF_PRIVATE_KEY_ID
            if (wcKey != NULL) {
                if (wolfTPM2_KeyIdRead(tlsCtx->dev, wcKey->id, wcKey->idLen,
                        TPM_ALG_MLDSA, &idKey, &key) != 0) {
                    return WC_HW_E;
                }
            }
            if (key == &idKey &&
                    idKey.pub.publicArea.parameters.mldsaDetail.parameterSet !=
                    wolfTPM2_MlDsaParamSet((int)wcKey->level)) {
                return WC_HW_E;
            }
            if (key == &idKey && wolfTPM2_KeyIdMlDsaMatch(wcKey, &idKey) != 0) {
                return WC_HW_E;
            }
        #endif
            if (key == NULL) {
                return exit_rc;
            }
            /* The key lives in the TPM, so a software fallback would sign with
             * absent private material. Fail instead of yielding. */
            if (info->pk.pqc_sign.preHashType != WC_HASH_TYPE_NONE ||
                    info->pk.pqc_sign.out == NULL ||
                    info->pk.pqc_sign.outlen == NULL ||
                    (msg == NULL && msgSz > 0U)) {
                return BAD_FUNC_ARG;
            }
            sigSz = (int)*info->pk.pqc_sign.outlen;

            rc = wolfTPM2_SignSequenceStart(tlsCtx->dev, key,
                info->pk.pqc_sign.context, (int)info->pk.pqc_sign.contextLen,
                &seqHandle);
            /* Complete carries one TPM2B_MAX_BUFFER; stream the rest first */
            while (rc == 0 && msgSz > (word32)MAX_DIGEST_BUFFER) {
                rc = wolfTPM2_SignSequenceUpdate(tlsCtx->dev, seqHandle, msg,
                    MAX_DIGEST_BUFFER);
                msg = &msg[MAX_DIGEST_BUFFER];
                msgSz -= (word32)MAX_DIGEST_BUFFER;
            }
            if (rc == 0) {
                rc = wolfTPM2_SignSequenceComplete(tlsCtx->dev, seqHandle,
                    key, msg, (int)msgSz, info->pk.pqc_sign.out, &sigSz);
                if (rc == 0) {
                    *info->pk.pqc_sign.outlen = (word32)sigSz;
                }
            }
            if (rc != 0 && seqHandle != 0U) {
                /* free seq on failure */
                (void)XMEMSET(&seqHandleObj, 0, sizeof(seqHandleObj));
                seqHandleObj.hndl = seqHandle;
                (void)wolfTPM2_UnloadHandle(tlsCtx->dev, &seqHandleObj);
            }
            if (rc == BUFFER_E) {
                /* preserve caller size-error; don't mask it as WC_HW_E */
                return BUFFER_E;
            }
        }
    #if defined(WOLF_PRIVATE_KEY_ID) && !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
        !defined(WOLFSSL_DILITHIUM_NO_MAKE_KEY)
        else if (info->pk.type == WC_PK_TYPE_PQC_SIG_KEYGEN &&
                info->pk.pqc_sig_kg.type == WC_PQC_SIG_TYPE_MLDSA &&
                ((wc_MlDsaKey*)info->pk.pqc_sig_kg.key)->idLen > 0) {
            rc = wolfTPM2_KeyIdMlDsaKeyGen(tlsCtx, info);
        }
    #endif
        else {
            /* nothing to do */
        }
    #endif /* WOLFTPM_MLDSA_SIGN */
    }
#endif /* !NO_RSA || HAVE_ECC || WOLFTPM_MLDSA_SIGN */
#ifndef NO_AES
    else if (info->algo_type == WC_ALGO_TYPE_CIPHER) {
        if (info->cipher.type != WC_CIPHER_AES_CBC) {
            return exit_rc;
        }

    #ifdef WOLFTPM_USE_SYMMETRIC
        if (info->cipher.aescbc.aes != NULL) {
            WOLFTPM2_KEY symKey;
            Aes* aes = info->cipher.aescbc.aes;

            if (aes == NULL) {
                return BAD_FUNC_ARG;
            }

            if (!tlsCtx->useSymmetricOnTPM) {
                return exit_rc;
            }

            /* load key */
            (void)XMEMSET(&symKey, 0, sizeof(symKey));
            rc = wolfTPM2_LoadSymmetricKey(tlsCtx->dev, &symKey,
                TPM_ALG_CBC, (byte*)aes->devKey, aes->keylen);
            if (rc == 0) {
                /* perform symmetric encrypt/decrypt */
                rc = wolfTPM2_EncryptDecrypt(tlsCtx->dev, &symKey,
                    info->cipher.aescbc.in,
                    info->cipher.aescbc.out,
                    info->cipher.aescbc.sz,
                    (byte*)aes->reg, MAX_AES_BLOCK_SIZE_BYTES,
                    info->cipher.enc ? WOLFTPM2_ENCRYPT : WOLFTPM2_DECRYPT);

                /* done with handle */
                wolfTPM2_UnloadHandle(tlsCtx->dev, &symKey.handle);
            }
        }
    #endif /* WOLFTPM_USE_SYMMETRIC */
    }
#endif /* !NO_AES */
#if !defined(NO_SHA) || !defined(NO_SHA256)
    else if (info->algo_type == WC_ALGO_TYPE_HASH) {
    #ifdef WOLFTPM_USE_SYMMETRIC
        WOLFTPM2_HASH hash;
        WOLFTPM2_HASHCTX* hashCtx = NULL;
        TPM_ALG_ID hashAlg = TPM_ALG_ERROR;
        word32 hashFlags = 0;
    #endif

        if (info->hash.type != WC_HASH_TYPE_SHA &&
            info->hash.type != WC_HASH_TYPE_SHA256) {
            return exit_rc;
        }

    #ifdef WOLFTPM_USE_SYMMETRIC
        if (!tlsCtx->useSymmetricOnTPM) {
            return exit_rc;
        }

    #ifndef NO_SHA
        if (info->hash.type == WC_HASH_TYPE_SHA) {
            hashAlg = TPM_ALG_SHA1;
            if (info->hash.sha1 != NULL) {
                hashCtx = (WOLFTPM2_HASHCTX*)info->hash.sha1->devCtx;
                hashFlags = info->hash.sha1->flags;
            }
        }
    #endif
    #ifndef NO_SHA256
        if (info->hash.type == WC_HASH_TYPE_SHA256) {
            hashAlg = TPM_ALG_SHA256;
            if (info->hash.sha256 != NULL) {
                hashCtx = (WOLFTPM2_HASHCTX*)info->hash.sha256->devCtx;
                hashFlags = info->hash.sha256->flags;
            }
        }
    #endif
        if (hashAlg == TPM_ALG_ERROR) {
            return exit_rc;
        }

        (void)XMEMSET(&hash, 0, sizeof(hash));
        if (hashCtx != NULL) {
            hash.handle.hndl = hashCtx->handle;
        }

        rc = 0; /* initialize return code */
    #ifdef WOLFTPM_CRYPTOCB_REFCOUNT
        /* an object sharing this context has completed the TPM sequence */
        if (hashCtx != NULL && hashCtx->handle == 0 &&
                (hashFlags & WC_HASH_FLAG_WILLCOPY) == 0) {
            rc = BAD_STATE_E;
        }
    #endif
        if (rc == 0 && info->hash.in != NULL) { /* Update */
            /* If not single shot (update and final) then allocate context */
            if (hashCtx == NULL && info->hash.digest == NULL) {
                hashCtx = (WOLFTPM2_HASHCTX*)XMALLOC(sizeof(*hashCtx), NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
                if (hashCtx == NULL) {
                    return MEMORY_E;
                }
                (void)XMEMSET(hashCtx, 0, sizeof(*hashCtx));
                hashCtx->refCount = 1;
            }
        #ifdef WOLFTPM_CRYPTOCB_REFCOUNT
            else if (hashCtx != NULL && hashCtx->refCount > 1 &&
                    (hashFlags & WC_HASH_FLAG_WILLCOPY)) {
                rc = wolfTPM2_HashCtxUnshare(&hashCtx);
            }
        #endif
            else {
                /* nothing to do */
            }
            if (rc == 0) {
                if (hashCtx && (hashFlags & WC_HASH_FLAG_WILLCOPY)) {
                    rc = wolfTPM2_HashUpdateCache(hashCtx,
                        info->hash.in, info->hash.inSz);
                }
                else {
                    if (hash.handle.hndl == 0) {
                        rc = wolfTPM2_HashStart(tlsCtx->dev, &hash, hashAlg,
                            NULL, 0);
                        if (rc == 0) {
                            /* save new handle to hash context */
                            if (hashCtx != NULL) {
                                hashCtx->handle = hash.handle.hndl;
                            }
                        }
                    }
                    if (rc == 0) {
                        rc = wolfTPM2_HashUpdate(tlsCtx->dev, &hash,
                            info->hash.in, info->hash.inSz);
                    }
                }
            }
        }
        if (info->hash.digest != NULL) { /* Final */
            word32 digestSz = TPM2_GetHashDigestSize(hashAlg);
            const byte* last = NULL;
            word32 lastSz = 0;
            if (rc == 0 && hash.handle.hndl == 0) {
                rc = wolfTPM2_HashStart(tlsCtx->dev, &hash, hashAlg,
                    NULL, 0);
                if (rc == 0 && hashCtx) {
                    hashCtx->handle = hash.handle.hndl;
                }
            }
            if (rc == 0 && hashCtx &&
                    (hashFlags & WC_HASH_FLAG_WILLCOPY)) {
                /* the last chunk is sent with the sequence complete */
                lastSz = hashCtx->cacheSz % MAX_DIGEST_BUFFER;
                if (lastSz == 0 && hashCtx->cacheSz > 0) {
                    lastSz = MAX_DIGEST_BUFFER;
                }
                rc = wolfTPM2_HashUpdate(tlsCtx->dev, &hash,
                        hashCtx->cacheBuf, hashCtx->cacheSz - lastSz);
                if (lastSz > 0) {
                    last = &hashCtx->cacheBuf[hashCtx->cacheSz - lastSz];
                }
            }
            if (rc == 0) {
                rc = wolfTPM2_HashFinishData(tlsCtx->dev, &hash, last, lastSz,
                    info->hash.digest, &digestSz);
            }
        }
        /* if final or failure cleanup */
        if (info->hash.digest != NULL || rc != 0) {
            if (hashCtx != NULL) {
                hashCtx->handle = 0; /* clear hash handle */
            #ifdef WOLFTPM_CRYPTOCB_REFCOUNT
                wolfTPM2_HashCtxRelease(tlsCtx->dev, hashCtx);
            #else
                if ((hashFlags & WC_HASH_FLAG_ISCOPY) == 0) {
                    if (hashCtx->cacheBuf != NULL) {
                        TPM2_ForceZero(hashCtx->cacheBuf,
                            hashCtx->cacheBufSz);
                        XFREE(hashCtx->cacheBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                        hashCtx->cacheBuf = NULL;
                    }
                    XFREE(hashCtx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                }
            #endif
                hashCtx = NULL;
            }
            /* Make sure hash if free'd in case of failure */
            wolfTPM2_UnloadHandle(tlsCtx->dev, &hash.handle);
        }

        /* save hashCtx to hash structure */
    #ifndef NO_SHA
        if (info->hash.type == WC_HASH_TYPE_SHA && info->hash.sha1) {
            info->hash.sha1->devCtx = hashCtx;
        }
    #endif
    #ifndef NO_SHA256
        if (info->hash.type == WC_HASH_TYPE_SHA256 && info->hash.sha256) {
            info->hash.sha256->devCtx = hashCtx;
        }
    #endif
    #endif /* WOLFTPM_USE_SYMMETRIC */
    }
#endif /* !NO_SHA || !NO_SHA256 */
#ifndef NO_HMAC
    else if (info->algo_type == WC_ALGO_TYPE_HMAC) {
    #ifdef WOLFTPM_USE_SYMMETRIC
        WOLFTPM2_HMAC* hmacCtx;
        TPM_ALG_ID hashAlg = TPM_ALG_ERROR;
    #endif

        if (info->hmac.macType != WC_HASH_TYPE_SHA &&
            info->hmac.macType != WC_HASH_TYPE_SHA256) {
            return exit_rc;
        }
        if (info->hmac.hmac == NULL) {
            /* make sure HMAC context exists */
            return exit_rc;
        }

    #ifdef WOLFTPM_USE_SYMMETRIC
        if (!tlsCtx->useSymmetricOnTPM) {
            return exit_rc;
        }

    #ifndef NO_SHA
        if (info->hmac.macType == WC_HASH_TYPE_SHA) {
            hashAlg = TPM_ALG_SHA1;
        }
    #endif
    #ifndef NO_SHA256
        if (info->hmac.macType == WC_HASH_TYPE_SHA256) {
            hashAlg = TPM_ALG_SHA256;
        }
    #endif
        if (hashAlg == TPM_ALG_ERROR) {
            return exit_rc;
        }

        hmacCtx = (WOLFTPM2_HMAC*)info->hmac.hmac->devCtx;
        if (hmacCtx && hmacCtx->hash.handle.hndl == 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Error: HMAC context invalid!\n");
        #endif
        #ifdef WOLFTPM_CRYPTOCB_REFCOUNT
            /* an object sharing this context has completed the sequence */
            if (--((WOLFTPM2_HMACCTX*)hmacCtx)->refCount == 0) {
                XFREE(hmacCtx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            }
            info->hmac.hmac->devCtx = NULL;
        #endif
            return BAD_FUNC_ARG;
        }

        if (info->hmac.in != NULL || info->hmac.digest != NULL) {
            rc = 0;
            if (hmacCtx == NULL) {
                const byte* keyBuf = info->hmac.hmac->keyRaw;
                word32 keySz = info->hmac.hmac->keyLen;

                hmacCtx = (WOLFTPM2_HMAC*)XMALLOC(sizeof(WOLFTPM2_HMACCTX),
                    NULL, DYNAMIC_TYPE_TMP_BUFFER);
                if (hmacCtx == NULL) {
                    return MEMORY_E;
                }
                (void)XMEMSET(hmacCtx, 0, sizeof(WOLFTPM2_HMACCTX));
                ((WOLFTPM2_HMACCTX*)hmacCtx)->refCount = 1;

                rc = wolfTPM2_HmacStart(tlsCtx->dev, hmacCtx,
                    tlsCtx->storageKey ? &tlsCtx->storageKey->handle : NULL,
                    hashAlg, keyBuf, keySz, NULL, 0);
            }
        }
        if (rc == 0 && info->hmac.in != NULL) { /* Update */
            rc = wolfTPM2_HmacUpdate(tlsCtx->dev, hmacCtx,
                info->hmac.in, info->hmac.inSz);
        }
        if (info->hmac.digest != NULL) { /* Final */
            word32 digestSz = TPM2_GetHashDigestSize(hashAlg);
            if (rc == 0) {
                rc = wolfTPM2_HmacFinish(tlsCtx->dev, hmacCtx,
                    info->hmac.digest, &digestSz);
            }
        }

        /* clean hmac context */
        if (rc != 0 || info->hmac.digest != NULL) {
            if (hmacCtx != NULL) {
                wolfTPM2_UnloadHandle(tlsCtx->dev, &hmacCtx->hash.handle);
                wolfTPM2_UnloadHandle(tlsCtx->dev, &hmacCtx->key.handle);
                hmacCtx->hash.handle.hndl = 0;
                if (--((WOLFTPM2_HMACCTX*)hmacCtx)->refCount == 0) {
                    XFREE(hmacCtx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                }
                hmacCtx = NULL;
            }
        }
        info->hmac.hmac->devCtx = hmacCtx;
    #endif /* WOLFTPM_USE_SYMMETRIC */
    }
#endif /* !NO_HMAC */
#if defined(WOLFTPM_USE_SYMMETRIC) && defined(WOLFTPM_CRYPTOCB_REFCOUNT)
    else if (info->algo_type == WC_ALGO_TYPE_COPY) {
        /* wolfCrypt copies devCtx with the object when this is not handled */
        if (info->copy.src == NULL || info->copy.dst == NULL) {
            return CRYPTOCB_UNAVAILABLE;
        }
        if (info->copy.src == info->copy.dst) {
            return 0;
        }

    #if !defined(NO_SHA) || !defined(NO_SHA256)
        /* wolfCrypt can fail its copy after asking here, which would leave a
         * reference nobody drops. Copy with the context detached, which the
         * nested call leaves to wolfCrypt, and count the copy that worked. */
        if (info->copy.algo == WC_ALGO_TYPE_HASH) {
            WOLFTPM2_HASHCTX* hashCtx;
        #ifndef NO_SHA
            if (info->copy.type == WC_HASH_TYPE_SHA) {
                wc_Sha* src = (wc_Sha*)info->copy.src;
                wc_Sha* dst = (wc_Sha*)info->copy.dst;
                hashCtx = (WOLFTPM2_HASHCTX*)src->devCtx;
                if (hashCtx != NULL) {
                    src->devCtx = NULL;
                    rc = wc_ShaCopy(src, dst);
                    src->devCtx = hashCtx;
                    if (rc == 0) {
                        dst->devCtx = hashCtx;
                        hashCtx->refCount++;
                    }
                    return rc;
                }
            }
        #endif
        #ifndef NO_SHA256
            if (info->copy.type == WC_HASH_TYPE_SHA256) {
                wc_Sha256* src = (wc_Sha256*)info->copy.src;
                wc_Sha256* dst = (wc_Sha256*)info->copy.dst;
                hashCtx = (WOLFTPM2_HASHCTX*)src->devCtx;
                if (hashCtx != NULL) {
                    src->devCtx = NULL;
                    rc = wc_Sha256Copy(src, dst);
                    src->devCtx = hashCtx;
                    if (rc == 0) {
                        dst->devCtx = hashCtx;
                        hashCtx->refCount++;
                    }
                    return rc;
                }
            }
        #endif
        }
    #endif
    #ifndef NO_HMAC
        if (info->copy.algo == WC_ALGO_TYPE_HMAC) {
            WOLFTPM2_HMACCTX* hmacCtx =
                (WOLFTPM2_HMACCTX*)((Hmac*)info->copy.src)->devCtx;
            if (hmacCtx != NULL) {
                hmacCtx->refCount++;
            }
        }
    #endif
        return CRYPTOCB_UNAVAILABLE;
    }
    else if (info->algo_type == WC_ALGO_TYPE_FREE) {
    #if !defined(NO_SHA) || !defined(NO_SHA256)
        WOLFTPM2_HASHCTX* hashCtx = NULL;
    #endif
    #ifndef NO_HMAC
        WOLFTPM2_HMAC* hmacCtx;
    #endif

        /* wolfCrypt finishes its own free when this is not handled */
        if (info->free.obj == NULL) {
            return CRYPTOCB_UNAVAILABLE;
        }

    #ifndef NO_SHA
        if (info->free.algo == WC_ALGO_TYPE_HASH &&
                info->free.type == WC_HASH_TYPE_SHA) {
            wc_Sha* sha1 = (wc_Sha*)info->free.obj;
            hashCtx = (WOLFTPM2_HASHCTX*)sha1->devCtx;
            sha1->devCtx = NULL;
        }
    #endif
    #ifndef NO_SHA256
        if (info->free.algo == WC_ALGO_TYPE_HASH &&
                info->free.type == WC_HASH_TYPE_SHA256) {
            wc_Sha256* sha256 = (wc_Sha256*)info->free.obj;
            hashCtx = (WOLFTPM2_HASHCTX*)sha256->devCtx;
            sha256->devCtx = NULL;
        }
    #endif
    #if !defined(NO_SHA) || !defined(NO_SHA256)
        if (hashCtx != NULL) {
            wolfTPM2_HashCtxRelease(tlsCtx->dev, hashCtx);
        }
    #endif
    #ifndef NO_HMAC
        if (info->free.algo == WC_ALGO_TYPE_HMAC) {
            Hmac* hmac = (Hmac*)info->free.obj;
            hmacCtx = (WOLFTPM2_HMAC*)hmac->devCtx;
            hmac->devCtx = NULL;
            if (hmacCtx != NULL &&
                    --((WOLFTPM2_HMACCTX*)hmacCtx)->refCount == 0) {
                wolfTPM2_UnloadHandle(tlsCtx->dev, &hmacCtx->hash.handle);
                wolfTPM2_UnloadHandle(tlsCtx->dev, &hmacCtx->key.handle);
                XFREE(hmacCtx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            }
        }
    #endif
        return CRYPTOCB_UNAVAILABLE;
    }
#endif /* WOLFTPM_USE_SYMMETRIC && WOLFTPM_CRYPTOCB_REFCOUNT */
    else {
        /* nothing to do */
    }

    /* need to return negative here for error */
    if (rc != TPM_RC_SUCCESS && rc != exit_rc) {
    #ifdef DEBUG_WOLFTPM
        printf("wolfTPM2_CryptoDevCb failed rc = %d\n", rc);
    #endif
        rc = WC_HW_E;
    }

    return rc;
}

int wolfTPM2_SetCryptoDevCb(WOLFTPM2_DEV* dev, CryptoDevCallbackFunc cb,
    TpmCryptoDevCtx* tpmCtx, int* pDevId)
{
    int rc;
    int devId = INVALID_DEVID;

    if (dev == NULL || cb == NULL || tpmCtx == NULL) {
        return BAD_FUNC_ARG;
    }

    /* register a crypto device callback for TPM private key */
    rc = wolfTPM2_GetTpmDevId(dev);
    if (rc >= 0) {
        devId = rc;
        tpmCtx->dev = dev;

        rc = wc_CryptoCb_RegisterDevice(devId, cb, tpmCtx);
    }

    if (pDevId != NULL) {
        *pDevId = devId;
    }

    return rc;
}

int wolfTPM2_ClearCryptoDevCb(WOLFTPM2_DEV* dev, int devId)
{
    int rc = 0;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    /* get device Id */
    if (devId == INVALID_DEVID) {
        rc = wolfTPM2_GetTpmDevId(dev);
        if (rc >= 0) {
            devId = rc;
            rc = 0;
        }
    }
    if (devId != INVALID_DEVID) {
        wc_CryptoCb_UnRegisterDevice(devId);
    }

    return rc;
}

#ifdef WOLFTPM_USE_SYMMETRIC
static int wolfTPM2_HashUpdateCache(WOLFTPM2_HASHCTX* hashCtx,
    const byte* in, word32 inSz)
{
    int ret = 0;

    /* allocate new cache buffer */
    if (hashCtx->cacheBuf == NULL) {
        hashCtx->cacheSz = 0;
        /* the block round-up below must not wrap to zero */
        if (inSz > 0xFFFFFFFFU - (WOLFTPM2_HASH_BLOCK_SZ - 1)) {
            return BUFFER_E;
        }
        hashCtx->cacheBufSz = (inSz + WOLFTPM2_HASH_BLOCK_SZ - 1)
            & ~(WOLFTPM2_HASH_BLOCK_SZ - 1);
        if (hashCtx->cacheBufSz == 0) {
            hashCtx->cacheBufSz = WOLFTPM2_HASH_BLOCK_SZ;
        }
        hashCtx->cacheBuf = (byte*)XMALLOC(hashCtx->cacheBufSz,
            NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (hashCtx->cacheBuf == NULL) {
            return MEMORY_E;
        }
    }
    /* determine if we need to grow buffer */
    else if (inSz > hashCtx->cacheBufSz - hashCtx->cacheSz) {
        byte* oldIn = hashCtx->cacheBuf;
        word32 oldBufSz = hashCtx->cacheBufSz;
        word32 newSz;
        /* check for overflow, including the block round-up below */
        if (hashCtx->cacheSz + inSz < hashCtx->cacheSz ||
            hashCtx->cacheSz + inSz >
                0xFFFFFFFFU - (WOLFTPM2_HASH_BLOCK_SZ - 1)) {
            return BUFFER_E;
        }
        newSz = hashCtx->cacheSz + inSz;
        /* Block alignment keeps the round-up safe after doubling. */
        if (oldBufSz <= 0xFFFFFFFFU / 2 && (oldBufSz * 2) > newSz) {
            newSz = oldBufSz * 2;
        }
        hashCtx->cacheBufSz = (newSz +
            WOLFTPM2_HASH_BLOCK_SZ - 1) & ~(WOLFTPM2_HASH_BLOCK_SZ - 1);
        hashCtx->cacheBuf = (byte*)XMALLOC(hashCtx->cacheBufSz,
            NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (hashCtx->cacheBuf == NULL) {
            /* restore old buffer on allocation failure */
            hashCtx->cacheBuf = oldIn;
            hashCtx->cacheBufSz = oldBufSz;
            return MEMORY_E;
        }
        (void)XMEMCPY(hashCtx->cacheBuf, oldIn, hashCtx->cacheSz);
        TPM2_ForceZero(oldIn, oldBufSz);
        XFREE(oldIn, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    else {
        /* nothing to do */
    }

    /* copy input to new buffer */
    (void)XMEMCPY(&hashCtx->cacheBuf[hashCtx->cacheSz], in, inSz);
    hashCtx->cacheSz += inSz;

    return ret;
}
#endif /* WOLFTPM_USE_SYMMETRIC */
#endif /* WOLFTPM_CRYPTOCB */


#if defined(HAVE_PK_CALLBACKS) && !defined(WOLFCRYPT_ONLY)

#ifndef NO_RSA

#ifndef RSA_MAX_SIZE
#define RSA_MAX_SIZE 4096
#endif

/* Padding Function, PKCSv15 (not exposed in wolfCrypt FIPS 3389) */
static int RsaPadPkcsv15Type1(const byte* input, word32 inputLen,
    byte* pkcsBlock, word32 pkcsBlockLen)
{
    const word32 maxLen = RSA_MAX_SIZE / 8;

    if (input == NULL || inputLen == 0U || pkcsBlock == NULL ||
         pkcsBlockLen == 0U) {
        return BAD_FUNC_ARG;
    }
    if (pkcsBlockLen > maxLen) {
        return RSA_BUFFER_E;
    }
    if (pkcsBlockLen < (word32)RSA_MIN_PAD_SZ ||
            pkcsBlockLen - (word32)RSA_MIN_PAD_SZ < inputLen) {
    #ifdef DEBUG_WOLFTPM
        printf("RsaPad error, invalid length\n");
    #endif
        return RSA_PAD_E;
    }

    pkcsBlock[0] = 0x0; /* set first byte to zero and advance */
    pkcsBlock++; pkcsBlockLen--;
    pkcsBlock[0] = RSA_BLOCK_TYPE_1; /* insert padValue */

    /* pad with 0xff bytes */
    (void)XMEMSET(&pkcsBlock[1], 0xFF, (size_t)pkcsBlockLen - inputLen - 2U);

    pkcsBlock[pkcsBlockLen-inputLen-1U] = 0; /* separator */
    (void)XMEMCPY(pkcsBlock+pkcsBlockLen-inputLen, input, inputLen);

    return 0;
}

int wolfTPM2_PK_RsaSign(WOLFSSL* ssl,
    const unsigned char* in, unsigned int inSz,
    unsigned char* out, word32* outSz,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx)
{
    int ret;
    RsaKey rsapub;
    TpmCryptoDevCtx* tlsCtx = (TpmCryptoDevCtx*)ctx;

    (void)ssl;

#ifdef DEBUG_WOLFTPM
    printf("PK RSA Sign: inSz %u, keySz %u\n", inSz, keySz);
#endif

    /* load RSA public key */
    ret = wc_InitRsaKey(&rsapub, NULL);
    if (ret == 0) {
        word32 keyIdx = 0;
        ret = wc_RsaPublicKeyDecode(keyDer, &keyIdx, &rsapub, (word32)keySz);
        if (ret == 0) {
            byte   inPad[RSA_MAX_SIZE/8];
            word32 inPadSz = (word32)wc_RsaEncryptSize(&rsapub);
            /* Pad with PKCSv1.5 type 1 */
            ret = RsaPadPkcsv15Type1(in, inSz, inPad, inPadSz);
            if (ret == 0) {
                /* private operations */
                int decSz = (int)*outSz;
                ret = wolfTPM2_RsaDecrypt(tlsCtx->dev, tlsCtx->rsaKey,
                    TPM_ALG_NULL, /* no padding */
                    inPad, (int)inPadSz,
                    out, &decSz);
                *outSz = (word32)decSz;
            }
            TPM2_ForceZero(inPad, sizeof(inPad));
        }
        (void)wc_FreeRsaKey(&rsapub);
    }

    if (ret > 0) {
        ret = WC_HW_E;
    }

#ifdef DEBUG_WOLFTPM
    printf("PK RSA Sign: ret %d, outSz %u\n", ret, *outSz);
#endif
    return ret;
}

int wolfTPM2_PK_RsaSignCheck(WOLFSSL* ssl,
    unsigned char* sig, unsigned int sigSz,
    unsigned char** out,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx)
{
    TpmCryptoDevCtx* tlsCtx = (TpmCryptoDevCtx*)ctx;

    (void)ssl;
    (void)sig;
    (void)sigSz;
    (void)out;
    (void)keyDer;
    (void)keySz;
    (void)tlsCtx;
    /* Accepted risk: TPM hardware performed the signing operation.
     * Signature verification is not repeated here because the TPM is a
     * trusted component. A faulty TPM or bus error would be detected by
     * the TLS peer during handshake verification. */
    return 0;
}

#ifdef WC_RSA_PSS

/* Uses MGF1 standard as a mask generation function
   hType: hash type used
   seed:  seed to use for generating mask
   seedSz: size of seed buffer
   out:   mask output after generation
   outSz: size of output buffer
 */
static int RsaMGF1(wc_HashAlg* hash, enum wc_HashType hType,
    byte* seed, word32 seedSz, byte* out, word32 outSz)
{
    int ret;
    /* needs to be large enough for seed size plus counter(4) */
    byte tmp[WC_MAX_DIGEST_SIZE + 4];
    word32 tmpSz = 0, counter = 0, idx = 0, copySz;
    int hLen;

    hLen = wc_HashGetDigestSize(hType);
    if (hLen < 0) {
        return hLen;
    }

    /* find largest amount of memory needed, which will be the max of
     * hLen and (seedSz + 4) */
    tmpSz = ((seedSz + 4U) > (word32)hLen) ? seedSz + 4U: (word32)hLen;
    if (tmpSz > sizeof(tmp)) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(tmp, 0, sizeof(tmp));

    do {
        (void)XMEMCPY(tmp, seed, seedSz);

        /* counter to byte array appended to tmp */
        TPM2_Packet_U32ToByteArray(counter, tmp + seedSz);

        /* hash and append to existing output */
        ret = wc_HashUpdate(hash, hType, tmp, (seedSz + 4U));
        if (ret == 0) {
            ret = wc_HashFinal(hash, hType, tmp);
        }
        if (ret == 0) {
            copySz = outSz - idx;
            if (copySz > (word32)hLen) {
                copySz = (word32)hLen;
            }
            (void)XMEMCPY(&out[idx], tmp, copySz);
            idx += copySz;
        }
        counter++;
    } while (ret == 0 && idx < outSz);

    TPM2_ForceZero(tmp, sizeof(tmp));
    return ret;
}

/* This routine performs a bitwise XOR operation of <*buf> and <*mask> of n
 * counts, placing the result in <*buf>. */
static void xorbuf(void* buf, const void* mask, word32 count)
{
    word32      i;
    byte*       b = (byte*)buf;
    const byte* m = (const byte*)mask;
    for (i = 0; i < count; i++) {
        b[i] ^= m[i];
    }
}

/* 0x00 .. 0x00 0x01 | Salt | Gen Hash | 0xbc
 * XOR MGF over all bytes down to end of Salt
 * Gen Hash = HASH(8 * 0x00 | Message Hash | Salt)
 *
 * input         Digest of the message.
 * inputLen      Length of digest.
 * pkcsBlock     Buffer to write to.
 * pkcsBlockLen  Length of buffer to write to.
 * rng           Random number generator (for salt).
 * htype         Hash function to use.
 * mgf           Mask generation function.
 * saltLen       Length of salt to put in padding.
 * bits          Length of key in bits.
 * returns 0 on success, PSS_SALTLEN_E when the salt length is invalid
 * and other negative values on error.
 */
static int RsaPadPss(const byte* input, word32 inputLen, byte* pkcsBlock,
    word32 pkcsBlockLen, WC_RNG* rng, int hash, int mgf,
    int saltLen, int bits)
{
    int ret = 0, hLen, o, maskLen;
    byte *m;
    word32 mLen, hiBits;
    const word32 maxLen = RSA_MAX_SIZE / 8;
    byte salt[WC_MAX_DIGEST_SIZE];
    enum wc_HashType hType;
    wc_HashAlg hashCtx; /* big stack consumer */

    if (pkcsBlockLen > maxLen) {
        return RSA_BUFFER_E;
    }

    switch (hash) {
    #ifndef NO_SHA256
        case SHA256h:
            hType = WC_HASH_TYPE_SHA256;
            break;
    #endif
    #ifdef WOLFSSL_SHA384
        case SHA384h:
            hType = WC_HASH_TYPE_SHA384;
            break;
    #endif
    #ifdef WOLFSSL_SHA512
        case SHA512h:
            hType = WC_HASH_TYPE_SHA512;
            break;
    #endif
        default:
            hType = WC_HASH_TYPE_NONE;
            break;
    }
    if (hType == WC_HASH_TYPE_NONE) {
        return NOT_COMPILED_IN;
    }

    ret = wc_HashGetDigestSize(hType);
    if (ret < 0) {
        return ret;
    }
    hLen = ret;

    if ((int)inputLen != hLen) {
        return BAD_FUNC_ARG;
    }

    hiBits = ((word32)bits - 1U) & 0x7U;
    if (hiBits == 0U) {
        /* Per RFC8017, set the leftmost 8emLen - emBits bits of the
         * leftmost octet in DB to zero. */
        *pkcsBlock = 0;
        pkcsBlock++;
        pkcsBlockLen--;
    }

    if (saltLen == RSA_PSS_SALT_LEN_DEFAULT) {
        saltLen = hLen;
    #ifdef WOLFSSL_SHA512
        /* See FIPS 186-4 section 5.5 item (e). */
        if (bits == 1024 && hLen == WC_SHA512_DIGEST_SIZE) {
            saltLen = RSA_PSS_SALT_MAX_SZ;
        }
    #endif
    }
    if ((int)pkcsBlockLen - hLen < saltLen + 2) {
        return PSS_SALTLEN_E;
    }
    /* Ensure M' (padding || hLen || saltLen) fits the scratch buffer */
    if ((int)pkcsBlockLen < RSA_PSS_PAD_SZ + hLen + saltLen) {
        return PSS_SALTLEN_E;
    }

    ret = wc_HashInit_ex(&hashCtx, hType, NULL, INVALID_DEVID);
    if (ret != 0) {
        return ret;
    }

    maskLen = (int)pkcsBlockLen - 1 - hLen;

    m = pkcsBlock;
    (void)XMEMSET(m, 0, RSA_PSS_PAD_SZ);
    m += RSA_PSS_PAD_SZ;
    (void)XMEMCPY(m, input, inputLen);
    m = &m[inputLen];
    mLen = (word32)RSA_PSS_PAD_SZ + inputLen;
    o = 0;
    if (saltLen > 0) {
        ret = wc_RNG_GenerateBlock(rng, salt, (word32)saltLen);
        if (ret == 0) {
            (void)XMEMCPY(m, salt, (size_t)saltLen);
            mLen += (word32)saltLen;
        }
    }
    if (ret == 0) {
        /* Put Hash at end of pkcsBlock - 1 */
        ret = wc_HashUpdate(&hashCtx, hType, pkcsBlock, mLen);
        if (ret == 0) {
            ret = wc_HashFinal(&hashCtx, hType, pkcsBlock + maskLen);
        }
    }
    if (ret == 0) {
        /* Set the last eight bits or trailer field to the octet 0xbc */
        pkcsBlock[pkcsBlockLen - 1U] = RSA_PSS_PAD_TERM;

        ret = RsaMGF1(&hashCtx, hType, pkcsBlock + maskLen, (word32)hLen,
            pkcsBlock, (word32)maskLen);
        (void)mgf; /* not needed, using hType */
    }
    if (ret == 0) {
        /* Clear the first high bit when "8emLen - emBits" is non-zero,
         * where emBits = n modBits - 1 */
        if (hiBits != 0U) {
            word32 hiMask = ((word32)1 << (hiBits & 0x7U)) - 1U;
            pkcsBlock[0] &= (byte)hiMask;
        }
        m = pkcsBlock + maskLen - saltLen - 1;
        *(m++) ^= 0x01U;
        xorbuf(m, salt + o, (word32)saltLen);
    }
    (void)wc_HashFree(&hashCtx, hType);
    TPM2_ForceZero(&hashCtx, sizeof(hashCtx));
    TPM2_ForceZero(salt, sizeof(salt));
    return ret;
}

int wolfTPM2_PK_RsaPssSign(WOLFSSL* ssl,
    const unsigned char* in, unsigned int inSz,
    unsigned char* out, unsigned int* outSz,
    int hash, int mgf,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx)
{
    int ret;
    TpmCryptoDevCtx* tlsCtx = (TpmCryptoDevCtx*)ctx;
    RsaKey rsapub;

    (void)ssl;

#ifdef DEBUG_WOLFTPM
    printf("PK RSA PSS Sign: inSz %u, keySz %u, hash %d\n", inSz, keySz, hash);
#endif

    /* load RSA public key */
    ret = wc_InitRsaKey(&rsapub, NULL);
    if (ret == 0) {
        word32 keyIdx = 0;
        ret = wc_RsaPublicKeyDecode(keyDer, &keyIdx, &rsapub, (word32)keySz);
        if (ret == 0) {
            byte   inPad[RSA_MAX_SIZE/8];
            word32 inPadSz = (word32)wc_RsaEncryptSize(&rsapub);
            (void)XMEMSET(inPad, 0, sizeof(inPad));
        #if 1
            /* Use local PSS padding function */
            ret = RsaPadPss(
                in, inSz,
                inPad, inPadSz,
                wolfTPM2_GetRng(tlsCtx->dev), hash, mgf,
                RSA_PSS_SALT_LEN_DEFAULT, (int)inPadSz * 8);
        #else
            /* Pad with PSS using internal wolfSSL API, if available */
            ret = wc_RsaPad_ex(in, inSz, inPad, inPadSz, RSA_BLOCK_TYPE_1,
                wolfTPM2_GetRng(tlsCtx->dev), WC_RSA_PSS_PAD, hash, mgf,
                NULL, 0, RSA_PSS_SALT_LEN_DEFAULT, inPadSz*8, NULL);
        #endif
            if (ret == 0) {
                /* private operations */
                int decSz = (int)*outSz;
                ret = wolfTPM2_RsaDecrypt(tlsCtx->dev, tlsCtx->rsaKey,
                    TPM_ALG_NULL, /* no padding */
                    inPad, (int)inPadSz,
                    out, &decSz);
                *outSz = (word32)decSz;
            }
            TPM2_ForceZero(inPad, sizeof(inPad));
        }
        (void)wc_FreeRsaKey(&rsapub);
    }

    if (ret > 0) {
    #ifdef DEBUG_WOLFTPM
        printf("PK RSA PSS Sign Hash Failure 0x%x: %s\n",
            ret, wolfTPM2_GetRCString(ret));
    #endif
        ret = WC_HW_E;
    }

#ifdef DEBUG_WOLFTPM
    printf("PK RSA PSS Sign: ret %d, outSz %u\n", ret, *outSz);
#endif
    return ret;
}

int wolfTPM2_PK_RsaPssSignCheck(WOLFSSL* ssl,
    unsigned char* sig, unsigned int sigSz, unsigned char** out,
    int hash, int mgf,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx)
{
    TpmCryptoDevCtx* tlsCtx = (TpmCryptoDevCtx*)ctx;

    (void)ssl;
    (void)sig;
    (void)sigSz;
    (void)out;
    (void)hash;
    (void)mgf;
    (void)keyDer;
    (void)keySz;
    (void)tlsCtx;
    /* Accepted risk: TPM hardware performed the PSS signing operation.
     * Signature verification is not repeated here because the TPM is a
     * trusted component. A faulty TPM or bus error would be detected by
     * the TLS peer during handshake verification. */
    return 0;
}

#endif /* WC_RSA_PSS */
#endif /* !NO_RSA */

#ifdef HAVE_ECC
int wolfTPM2_PK_EccSign(WOLFSSL* ssl,
    const unsigned char* in, unsigned int inSz,
    unsigned char* out, word32* outSz,
    const unsigned char* keyDer, unsigned int keyDerSz,
    void* ctx)
{
    int ret;
    TpmCryptoDevCtx* tlsCtx = (TpmCryptoDevCtx*)ctx;
    ecc_key eccpub;

    (void)ssl;

#ifdef DEBUG_WOLFTPM
    printf("PK ECC Sign: inSz %u, keyDerSz %u\n", inSz, keyDerSz);
#endif

    /* load ECC public key */
    ret = wc_ecc_init_ex(&eccpub, NULL, INVALID_DEVID);
    if (ret == 0) {
        word32 keyIdx = 0;
        ret = wc_EccPublicKeyDecode(keyDer, &keyIdx, &eccpub, (word32)keyDerSz);
        if (ret == 0) {
            byte sigRS[MAX_ECC_BYTES*2];
            int rsLen = (int)sizeof(sigRS);
            word32 keySz;

            /* truncate input to match key size */
            keySz = (word32)wc_ecc_size(&eccpub);
            if (inSz > keySz) {
                inSz = keySz;
            }

            ret = wolfTPM2_SignHash(tlsCtx->dev, tlsCtx->eccKey,
                in, (int)inSz, sigRS, &rsLen);
            if (ret == 0) {
                byte *r, *s;
                word32 rLen, sLen;

                /* Make sure leading zero's not required are trimmed */
                rLen = (word32)rsLen / 2U;
                sLen = rLen;
                r = &sigRS[0];
                s = &sigRS[rLen];
                r = TPM2_ASN_TrimZeros(r, &rLen);
                s = TPM2_ASN_TrimZeros(s, &sLen);

                /* Encode ECDSA Header */
                ret = wc_ecc_rs_raw_to_sig(r, rLen, s, sLen, out, outSz);
            }
        }
        (void)wc_ecc_free(&eccpub);
    }

    if (ret > 0) {
    #ifdef DEBUG_WOLFTPM
        printf("PK ECC Sign Hash Failure 0x%x: %s\n",
            ret, wolfTPM2_GetRCString(ret));
    #endif
        ret = WC_HW_E;
    }

#ifdef DEBUG_WOLFTPM
    printf("PK ECC Sign: ret %d, outSz %u\n", ret, *outSz);
#endif
    return ret;
}
#endif

/* Setup PK callbacks */
int wolfTPM_PK_SetCb(WOLFSSL_CTX* ctx)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

#ifndef NO_RSA
    wolfSSL_CTX_SetRsaSignCb(ctx, wolfTPM2_PK_RsaSign);
    wolfSSL_CTX_SetRsaSignCheckCb(ctx, wolfTPM2_PK_RsaSignCheck);
    #ifdef WC_RSA_PSS
    wolfSSL_CTX_SetRsaPssSignCb(ctx, wolfTPM2_PK_RsaPssSign);
    wolfSSL_CTX_SetRsaPssSignCheckCb(ctx, wolfTPM2_PK_RsaPssSignCheck);
    #endif
#endif
#ifdef HAVE_ECC
    wolfSSL_CTX_SetEccSignCb(ctx, wolfTPM2_PK_EccSign);
#endif
    return 0;
}

/* Setup PK Callback context */
int wolfTPM_PK_SetCbCtx(WOLFSSL* ssl, void* userCtx)
{
    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

#ifndef NO_RSA
    wolfSSL_SetRsaSignCtx(ssl, userCtx);
    #ifdef WC_RSA_PSS
    wolfSSL_SetRsaPssSignCtx(ssl, userCtx);
    #endif
#endif
#ifdef HAVE_ECC
    wolfSSL_SetEccSignCtx(ssl, userCtx);
#endif
    return 0;
}

#endif /* HAVE_PK_CALLBACKS && !WOLFCRYPT_ONLY */

#endif /* !WOLFTPM2_NO_WRAPPER */
