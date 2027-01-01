/* fwtpm.c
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_types.h>

#ifdef WOLFTPM_FWTPM

#ifdef WOLFTPM2_NO_WOLFCRYPT
    #error "fwTPM requires wolfCrypt. Do not use --disable-wolfcrypt with --enable-fwtpm."
#endif

#include <wolftpm/fwtpm/fwtpm.h>
#include <wolftpm/fwtpm/fwtpm_command.h>
#include <wolftpm/fwtpm/fwtpm_nv.h>
#include <wolftpm/fwtpm/fwtpm_crypto.h>
#include <string.h>

/* Clock resumes from its NV checkpoint and becomes safe one checkpoint
 * interval later, unless the NV state kept it safe. */
static void FwClockRestoreSafe(FWTPM_CTX* ctx)
{
    ctx->clockUnsafeUntil = ctx->clockNvValue >
        ~(UINT64)0 - FWTPM_CLOCK_UPDATE_MS ? ~(UINT64)0 :
        ctx->clockNvValue + FWTPM_CLOCK_UPDATE_MS;
}

#ifdef WOLFTPM_SMALL_STACK
void* FwTmpAlloc(word32 sz, int zero)
{
    void* p = NULL;

    if (!FWTPM_TEST_ALLOC_FAIL()) {
        p = XMALLOC(sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (p != NULL && zero) {
        XMEMSET(p, 0, sz);
    }
    return p;
}
#endif

typedef byte** (*FwPoolRefCb)(FWTPM_CTX* ctx, int idx, word32* sz);

/* The slot that owns block idx of the private key pool, NULL past the last */
static byte** FwPrivKeyPoolRef(FWTPM_CTX* ctx, int idx, word32* sz)
{
    byte** ref = NULL;
    int keySz = 0;

    if (idx < FWTPM_MAX_PERSISTENT) {
        int i;

        ref = &ctx->persistent[idx].privKey;
        keySz = ctx->persistent[idx].privKeySize;
        for (i = 0; i < FWTPM_MAX_KEY_EXPAND; i++) {
            if (ctx->keyExpand[i].obj == &ctx->persistent[idx] &&
                    ctx->keyExpand[i].der == *ref) {
                ref = &ctx->keyExpand[i].prime;
                keySz = ctx->keyExpand[i].primeSz;
            }
        }
    }
    else if (idx < FWTPM_MAX_PERSISTENT + FWTPM_MAX_PRIMARY_CACHE) {
        idx -= FWTPM_MAX_PERSISTENT;
        ref = &ctx->primaryCache[idx].privKey;
        keySz = ctx->primaryCache[idx].privKeySize;
    }
    *sz = (keySz > 0) ? (word32)keySz : 0;
    return ref;
}

/* Offset of a block in a pool, or poolSz when the slot has none */
static word32 FwPoolOffset(const byte* pool, word32 poolSz, const byte* blk,
    word32 sz)
{
    uintptr_t off;

    if (blk == NULL || sz == 0) {
        return poolSz;
    }
    off = (uintptr_t)blk - (uintptr_t)pool;
    if (off >= poolSz) {
        return poolSz;
    }
    return (word32)off;
}

/* Move the blocks of a pool together at its start, in the order they are in,
 * and zeroize what is behind them. Returns the bytes in use. */
static word32 FwPoolPack(FWTPM_CTX* ctx, byte* pool, word32 poolSz,
    FwPoolRefCb getRef)
{
    word32 used = 0;
    word32 sz;
    word32 off;
    word32 low;
    word32 lowSz;
    byte** ref;
    byte** lowRef;
    int i;

    do {
        lowRef = NULL;
        low = poolSz;
        lowSz = 0;
        for (i = 0; (ref = getRef(ctx, i, &sz)) != NULL; i++) {
            off = FwPoolOffset(pool, poolSz, *ref, sz);
            if (off >= used && off < low) {
                low = off;
                lowSz = sz;
                lowRef = ref;
            }
        }
        if (lowRef != NULL) {
            if (low != used) {
                XMEMMOVE(pool + used, pool + low, lowSz);
                *lowRef = pool + used;
            }
            used += lowSz;
        }
    } while (lowRef != NULL);
    TPM2_ForceZero(pool + used, poolSz - used);
    return used;
}

/* Bytes of a pool that no block has */
static word32 FwPoolAvail(FWTPM_CTX* ctx, const byte* pool, word32 poolSz,
    FwPoolRefCb getRef)
{
    word32 used = 0;
    word32 sz;
    int i;
    byte** ref;

    for (i = 0; (ref = getRef(ctx, i, &sz)) != NULL; i++) {
        if (FwPoolOffset(pool, poolSz, *ref, sz) < poolSz) {
            used += sz;
        }
    }
    return poolSz - used;
}

word32 FwPrivKeyPoolAvail(FWTPM_CTX* ctx)
{
    return FwPoolAvail(ctx, ctx->privKeyPool, sizeof(ctx->privKeyPool),
        FwPrivKeyPoolRef);
}

int FwPrivKeyStore(FWTPM_CTX* ctx, byte** privKey, int* privKeySize,
    const byte* src, int sz)
{
    word32 used;

    *privKey = NULL;
    *privKeySize = 0;
    if (sz <= 0) {
        return TPM_RC_SUCCESS;
    }
    if (FwPoolOffset(ctx->privKeyPool, sizeof(ctx->privKeyPool), src, 1) <
            sizeof(ctx->privKeyPool)) {
        return BAD_FUNC_ARG;
    }
    used = FwPoolPack(ctx, ctx->privKeyPool, sizeof(ctx->privKeyPool),
        FwPrivKeyPoolRef);
    if ((word32)sz > (word32)sizeof(ctx->privKeyPool) - used) {
        return TPM_RC_OBJECT_MEMORY;
    }
    XMEMCPY(ctx->privKeyPool + used, src, (size_t)sz);
    *privKey = ctx->privKeyPool + used;
    *privKeySize = sz;
    return TPM_RC_SUCCESS;
}

void FwPrivKeyFree(byte** privKey, int* privKeySize)
{
    if (*privKey != NULL && *privKeySize > 0) {
        TPM2_ForceZero(*privKey, (word32)*privKeySize);
    }
    *privKey = NULL;
    *privKeySize = 0;
}

int FwKeyStore(FWTPM_CTX* ctx, byte** privKey, int* privKeySize,
    int* isPrime, const TPMT_PUBLIC* pub, const byte* src, int sz,
    int srcIsPrime)
{
    int rc = TPM_RC_SUCCESS;
#if !defined(NO_RSA) && defined(FWTPM_NV_COMPAT_4_2)
    FWTPM_DECLARE_BUF(der, FWTPM_MAX_PRIVKEY_DER);
    int derSz = 0;

    if (srcIsPrime) {
        FWTPM_ALLOC_BUF(der, FWTPM_MAX_PRIVKEY_DER);
        if (rc == TPM_RC_SUCCESS) {
            rc = FwKeyStoredToDer(ctx, pub, src, sz, srcIsPrime, der,
                FWTPM_MAX_PRIVKEY_DER, &derSz);
        }
        src = der;
        sz = derSz;
        srcIsPrime = 0;
    }
#elif !defined(NO_RSA)
    FWTPM_DECLARE_BUF(prime, MAX_RSA_KEY_BYTES / 2);
    int primeSz = 0;

    if (!srcIsPrime && pub->type == TPM_ALG_RSA && sz > 0) {
        FWTPM_ALLOC_BUF(prime, MAX_RSA_KEY_BYTES / 2);
        if (rc == TPM_RC_SUCCESS) {
            rc = FwRsaDerToPrime(src, sz, &ctx->rng, prime, &primeSz);
        }
        if (rc == TPM_RC_SUCCESS && primeSz > 0) {
            src = prime;
            sz = primeSz;
            srcIsPrime = 1;
        }
    }
#else
    (void)pub;
#endif
    *isPrime = 0;
    if (rc == TPM_RC_SUCCESS) {
        rc = FwPrivKeyStore(ctx, privKey, privKeySize, src, sz);
    }
    if (rc == TPM_RC_SUCCESS) {
        *isPrime = (srcIsPrime != 0);
    }
#if !defined(NO_RSA) && defined(FWTPM_NV_COMPAT_4_2)
    TPM2_ForceZero(der, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_FREE_BUF(der);
#elif !defined(NO_RSA)
    TPM2_ForceZero(prime, MAX_RSA_KEY_BYTES / 2);
    FWTPM_FREE_BUF(prime);
#endif
    return rc;
}

int FwKeyStoredToDer(FWTPM_CTX* ctx, const TPMT_PUBLIC* pub,
    const byte* key, int keySz, int isPrime, byte* der, int derBufSz,
    int* derSz)
{
    int rc = TPM_RC_SUCCESS;

#ifndef NO_RSA
    if (isPrime) {
        return (int)FwRsaKeyFromPrime(pub, key, (word32)keySz, 1, der,
            derBufSz, derSz, &ctx->rng);
    }
#else
    (void)ctx;
    (void)pub;
    (void)isPrime;
#endif
    if (keySz < 0 || keySz > derBufSz) {
        rc = TPM_RC_FAILURE;
    }
    else {
        XMEMCPY(der, key, (size_t)keySz);
        *derSz = keySz;
    }
    return rc;
}

void FwPersistentStoredKey(FWTPM_CTX* ctx, const FWTPM_Object* obj,
    const byte** key, int* keySz, int* isPrime)
{
    int i;

    *key = obj->privKey;
    *keySz = obj->privKeySize;
    *isPrime = obj->privKeyPrime;
    for (i = 0; i < FWTPM_MAX_KEY_EXPAND; i++) {
        if (ctx->keyExpand[i].obj == obj &&
                ctx->keyExpand[i].der == obj->privKey) {
            *key = ctx->keyExpand[i].prime;
            *keySz = ctx->keyExpand[i].primeSz;
            *isPrime = 1;
        }
    }
}

TPM_RC FwPersistentExpand(FWTPM_CTX* ctx, FWTPM_Object* obj)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_KeyExpand* slot = NULL;
    byte* der = NULL;
    int derSz = 0;
    int i;

    if (!obj->privKeyPrime) {
        return TPM_RC_SUCCESS;
    }
    for (i = 0; i < FWTPM_MAX_KEY_EXPAND && slot == NULL; i++) {
        if (ctx->keyExpand[i].obj == NULL) {
            slot = &ctx->keyExpand[i];
        }
    }
    if (slot == NULL) {
        rc = TPM_RC_FAILURE;
    }
#ifdef WOLFTPM_SMALL_STACK
    if (rc == TPM_RC_SUCCESS) {
        der = (byte*)FwTmpAlloc(FWTPM_MAX_PRIVKEY_DER, 0);
        if (der == NULL) {
            rc = TPM_RC_MEMORY;
        }
    }
#else
    if (rc == TPM_RC_SUCCESS) {
        der = ctx->keyExpandBuf[slot - ctx->keyExpand];
    }
#endif
    if (rc == TPM_RC_SUCCESS) {
        rc = (TPM_RC)FwKeyStoredToDer(ctx, &obj->pub, obj->privKey,
            obj->privKeySize, 1, der, FWTPM_MAX_PRIVKEY_DER, &derSz);
    }
    if (rc == TPM_RC_SUCCESS) {
        slot->obj = obj;
        slot->prime = obj->privKey;
        slot->primeSz = obj->privKeySize;
        slot->der = der;
        obj->privKey = der;
        obj->privKeySize = derSz;
        obj->privKeyPrime = 0;
    }
    else if (der != NULL) {
        TPM2_ForceZero(der, FWTPM_MAX_PRIVKEY_DER);
    #ifdef WOLFTPM_SMALL_STACK
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
    }
    return rc;
}

void FwPersistentCollapse(FWTPM_CTX* ctx)
{
    FWTPM_KeyExpand* slot;
    int orphan = 0;
    int i;

    for (i = 0; i < FWTPM_MAX_KEY_EXPAND; i++) {
        slot = &ctx->keyExpand[i];
        if (slot->obj == NULL) {
            continue;
        }
        if (slot->obj->used && slot->obj->privKey == slot->der) {
            slot->obj->privKey = slot->prime;
            slot->obj->privKeySize = slot->primeSz;
            slot->obj->privKeyPrime = 1;
        }
        else {
            /* The command freed the object: its prime is still in the pool */
            orphan = 1;
        }
        TPM2_ForceZero(slot->der, FWTPM_MAX_PRIVKEY_DER);
    #ifdef WOLFTPM_SMALL_STACK
        XFREE(slot->der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
        XMEMSET(slot, 0, sizeof(*slot));
    }
    if (orphan) {
        (void)FwPoolPack(ctx, ctx->privKeyPool, sizeof(ctx->privKeyPool),
            FwPrivKeyPoolRef);
    }
}

void FwPersistentFree(FWTPM_Object* obj)
{
    FwPrivKeyFree(&obj->privKey, &obj->privKeySize);
    TPM2_ForceZero(obj, sizeof(FWTPM_Object));
}

void FwPrimaryCacheFree(FWTPM_PrimaryCache* cache)
{
    FwPrivKeyFree(&cache->privKey, &cache->privKeySize);
    TPM2_ForceZero(cache, sizeof(FWTPM_PrimaryCache));
}

#ifndef FWTPM_NO_NV
/* Bytes an index needs: its dataSize, and never less than what the commands
 * of its type write */
static word32 FwNvDataSize(const FWTPM_NvIndex* nv)
{
    word32 sz = nv->nvPublic.dataSize;
    UINT32 nt = (nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4;
    int hSz;

    if ((nt == TPM_NT_COUNTER || nt == TPM_NT_BITS) && sz < 8) {
        sz = 8;
    }
    else if (nt == TPM_NT_EXTEND) {
        hSz = TPM2_GetHashDigestSize(nv->nvPublic.nameAlg);
        if (hSz > 0 && sz < (word32)hSz) {
            sz = (word32)hSz;
        }
    }
    return sz;
}

static byte** FwNvDataPoolRef(FWTPM_CTX* ctx, int idx, word32* sz)
{
    if (idx >= FWTPM_MAX_NV_INDICES) {
        return NULL;
    }
    *sz = FwNvDataSize(&ctx->nvIndices[idx]);
    return &ctx->nvIndices[idx].data;
}

word32 FwNvDataPoolAvail(FWTPM_CTX* ctx)
{
    return FwPoolAvail(ctx, ctx->nvDataPool, sizeof(ctx->nvDataPool),
        FwNvDataPoolRef);
}

int FwNvDataAlloc(FWTPM_CTX* ctx, FWTPM_NvIndex* nv)
{
    word32 sz = FwNvDataSize(nv);
    word32 used;

    nv->data = NULL;
    used = FwPoolPack(ctx, ctx->nvDataPool, sizeof(ctx->nvDataPool),
        FwNvDataPoolRef);
    if (sz > (word32)sizeof(ctx->nvDataPool) - used) {
        return TPM_RC_NV_SPACE;
    }
    /* An index with no data still gets an address */
    nv->data = ctx->nvDataPool + used;
    return TPM_RC_SUCCESS;
}

void FwNvIndexFree(FWTPM_NvIndex* nv)
{
    if (nv->data != NULL) {
        TPM2_ForceZero(nv->data, FwNvDataSize(nv));
    }
    TPM2_ForceZero(nv, sizeof(FWTPM_NvIndex));
}
#endif /* !FWTPM_NO_NV */

/* HALs the caller registered before FWTPM_Init */
typedef struct FwInitHals {
    FWTPM_NV_HAL nv;
    struct FWTPM_CLOCK_HAL_S clock;
#ifndef FWTPM_NO_PP
    struct FWTPM_PP_HAL_S pp;
#endif
#ifdef WOLFTPM_FWTPM_TIS
    FWTPM_TIS_HAL tis;
#else
    FWTPM_IO_HAL io;
#endif
} FwInitHals;

static void FwInitRestoreHals(FWTPM_CTX* ctx, const FwInitHals* saved)
{
    if (saved->nv.read != NULL) {
        XMEMCPY(&ctx->nvHal, &saved->nv, sizeof(saved->nv));
    }
    if (saved->clock.get_ms != NULL) {
        XMEMCPY(&ctx->clockHal, &saved->clock, sizeof(saved->clock));
    }
#ifndef FWTPM_NO_PP
    if (saved->pp.get_pp != NULL) {
        XMEMCPY(&ctx->ppHal, &saved->pp, sizeof(saved->pp));
    }
#endif
#ifdef WOLFTPM_FWTPM_TIS
    if (saved->tis.init != NULL) {
        XMEMCPY(&ctx->tisHal, &saved->tis, sizeof(saved->tis));
    }
#else
    if (saved->io.wait != NULL) {
        XMEMCPY(&ctx->ioHal, &saved->io, sizeof(saved->io));
    }
#endif
}

int FWTPM_Init(FWTPM_CTX* ctx)
{
    int rc;
    int rngInit = 0;
    int wcInit = 0;
    FwInitHals savedHals;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Save any pre-configured HALs before zeroing context */
    XMEMCPY(&savedHals.nv, &ctx->nvHal, sizeof(savedHals.nv));
    XMEMCPY(&savedHals.clock, &ctx->clockHal, sizeof(savedHals.clock));
#ifndef FWTPM_NO_PP
    XMEMCPY(&savedHals.pp, &ctx->ppHal, sizeof(savedHals.pp));
#endif
#ifdef WOLFTPM_FWTPM_TIS
    XMEMCPY(&savedHals.tis, &ctx->tisHal, sizeof(savedHals.tis));
#else
    XMEMCPY(&savedHals.io, &ctx->ioHal, sizeof(savedHals.io));
#endif

    XMEMSET(ctx, 0, sizeof(FWTPM_CTX));

    /* Restore HALs if they were set before init */
    FwInitRestoreHals(ctx, &savedHals);

#ifndef WOLFTPM_FWTPM_TIS
    /* Set default ports (socket transport only) */
    ctx->cmdPort = FWTPM_CMD_PORT;
    ctx->platPort = FWTPM_PLAT_PORT;
#endif

    /* Default to powered on - the server process being running means
     * the TPM is powered. Platform port can still toggle this. */
    ctx->powerOn = 1;

    /* Initialize wolfCrypt RNG */
    rc = wolfCrypt_Init();
    if (rc == 0) {
        wcInit = 1;
    #ifdef WC_RNG_SEED_CB
        rc = wc_SetSeed_Cb(wc_GenerateSeed);
    }
    if (rc == 0) {
    #endif
        rc = wc_InitRng(&ctx->rng);
        if (rc == 0) {
            rngInit = 1;
        }
    }

    /* timeEpoch is an opaque random nonce, not a wall-clock value. It is
     * authenticated into authorization tickets and regenerated by Clear. */
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->timeEpoch,
            sizeof(ctx->timeEpoch));
    }

#ifndef FWTPM_NO_CONTEXT
    /* Generate per-boot context protection key (volatile only) for
     * ContextSave/ContextLoad HMAC + AES-CFB session blob protection. */
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->ctxProtectKey,
            sizeof(ctx->ctxProtectKey));
        if (rc == 0) {
            ctx->ctxProtectKeyValid = 1;
        }
    }
#endif

#ifndef FWTPM_NO_ECDAA
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->commitNonce,
            sizeof(ctx->commitNonce));
    }
#endif

#ifndef FWTPM_NO_AUDIT
    if (rc == 0) {
        FwAuditDefaults(ctx);
    }
#endif

    /* Initialize NV storage - loads existing state or creates fresh seeds */
#ifndef FWTPM_NO_NV
    if (rc == 0) {
        /* A compaction during the load cannot establish Clock safety. */
        ctx->clockUnsafeUntil = ~(UINT64)0;
        rc = FWTPM_NV_Init(ctx);
    }
#else
    /* No NV: generate ephemeral seeds (lost on reset) */
    if (rc == 0)
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->ownerSeed, FWTPM_SEED_SIZE);
    if (rc == 0)
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->endorsementSeed,
            FWTPM_SEED_SIZE);
    if (rc == 0)
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->platformSeed,
            FWTPM_SEED_SIZE);
    if (rc == 0)
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->nullSeed,
            FWTPM_SEED_SIZE);
    if (rc == 0) {
        ctx->pcrAllocatedBanks = FWTPM_PCR_ALLOC_DEFAULT;
        ctx->endorsementProofVersion = 1;
        ctx->clockSafe = 1;
    }
#ifndef FWTPM_NO_DA
    if (rc == 0) {
        ctx->daMaxTries = FWTPM_DA_DEFAULT_MAX_TRIES;
        ctx->daRecoveryTime = FWTPM_DA_DEFAULT_RECOVERY;
        ctx->daLockoutRecovery = FWTPM_DA_DEFAULT_LOCKOUT_RECOVERY;
        ctx->orderly = 1;
    }
#endif
#endif

    /* The NV load keeps clockSafe only from a committed orderly marker.
     * Fresh state has reported no Clock yet, so it is safe. */
    if (rc == TPM_RC_SUCCESS) {
        FwClockRestoreSafe(ctx);
    }

    if (rc != 0) {
        if (rngInit) {
            wc_FreeRng(&ctx->rng);
        }
        if (wcInit) {
            wolfCrypt_Cleanup();
        }
        /* The load may have filled in seeds, auth values and private keys.
         * Keep only the HALs, so that the caller can try again. */
        TPM2_ForceZero(ctx, sizeof(FWTPM_CTX));
        FwInitRestoreHals(ctx, &savedHals);
    }
    else {
        ctx->initDone = 1;
    }

    return rc;
}

int FWTPM_Cleanup(FWTPM_CTX* ctx)
{
    int rc = TPM_RC_SUCCESS;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    /* A failed FWTPM_Init has released its resources, and saving its empty
     * state would replace the journal it could not load. */
    if (ctx->initDone) {
        /* Save NV state before cleanup */
    #ifndef FWTPM_NO_NV
        rc = FWTPM_NV_Save(ctx);
    #endif

        /* Release transient objects, sessions, and hash/sign sequence slots
         * first. ForceZero alone would drop the live wc_HashAlg / Hmac
         * contexts they own, leaking their heap allocations under
         * WOLFTPM_SMALL_STACK. */
        FWTPM_ResetCommandClient(ctx);

        wc_FreeRng(&ctx->rng);
        wolfCrypt_Cleanup();
    }

    TPM2_ForceZero(ctx, sizeof(FWTPM_CTX));

    return rc;
}

const char* FWTPM_GetVersionString(void)
{
    return FWTPM_VERSION_STRING;
}

int FWTPM_Clock_SetHAL(FWTPM_CTX* ctx,
    UINT64 (*get_ms)(void* halCtx), void* halCtx)
{
    if (ctx == NULL || get_ms == NULL) {
        return BAD_FUNC_ARG;
    }
    ctx->clockHal.get_ms = get_ms;
    ctx->clockHal.ctx = halCtx;
    return 0;
}

UINT64 FWTPM_Clock_GetMs(FWTPM_CTX* ctx)
{
    UINT64 now = 0;
    if (ctx == NULL) {
        return 0;
    }
    /* If a clock HAL is registered, use it as the time base */
    if (ctx->clockHal.get_ms != NULL) {
        now = ctx->clockHal.get_ms(ctx->clockHal.ctx);
    }
    return now + ctx->clockOffset;
}

int FWTPM_Clock_PowerOn(FWTPM_CTX* ctx)
{
    UINT64 halNow = 0;
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    if (ctx->clockHal.get_ms != NULL) {
        halNow = ctx->clockHal.get_ms(ctx->clockHal.ctx);
    }
    /* Powered-off time is not counted, whatever the HAL epoch. Unsigned
     * wrap is intended, as in ClockSet. */
    ctx->clockOffset = ctx->clockNvValue - halNow;
    ctx->timeBaseMs = halNow;
    ctx->restartPending = 0;
    ctx->timeEpochCount++;
#ifndef FWTPM_NO_NV
    ctx->clockSafe = ctx->nvOrderly && ctx->clockSafe;
#else
    /* Without NV, Clock restarts from its boot value and can roll back. */
    ctx->clockSafe = 0;
#endif
    FwClockRestoreSafe(ctx);
    return TPM_RC_SUCCESS;
}

int FWTPM_Clock_Update(FWTPM_CTX* ctx)
{
    if (ctx == NULL) return BAD_FUNC_ARG;
#if !defined(FWTPM_NO_CLOCK) && !defined(FWTPM_NO_NV)
    if (ctx->wasStarted && ctx->powerOn) {
        UINT64 now = FWTPM_Clock_GetMs(ctx);
        if (now >= ctx->clockNvValue &&
                (now - ctx->clockNvValue >=
                    FWTPM_CLOCK_UPDATE_MS - FWTPM_CLOCK_POLL_MS ||
                 (!ctx->clockSafe && now >= ctx->clockUnsafeUntil))) {
            return FWTPM_NV_SaveClock(ctx);
        }
    }
#endif
    return TPM_RC_SUCCESS;
}

#ifndef FWTPM_NO_PP
int FWTPM_PP_SetHAL(FWTPM_CTX* ctx,
    int (*get_pp)(void* halCtx), void* halCtx)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    ctx->ppHal.get_pp = get_pp;
    ctx->ppHal.ctx = halCtx;
    return 0;
}
#endif /* !FWTPM_NO_PP */

#endif /* WOLFTPM_FWTPM */
