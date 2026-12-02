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
        ref = &ctx->persistent[idx].privKey;
        keySz = ctx->persistent[idx].privKeySize;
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

int FWTPM_Init(FWTPM_CTX* ctx)
{
    int rc;
    int rngInit = 0;
    int wcInit = 0;
    FWTPM_NV_HAL savedNvHal;
    struct FWTPM_CLOCK_HAL_S savedClockHal;
#ifndef FWTPM_NO_PP
    struct FWTPM_PP_HAL_S savedPpHal;
#endif
#ifdef WOLFTPM_FWTPM_TIS
    FWTPM_TIS_HAL savedTisHal;
#else
    FWTPM_IO_HAL savedIoHal;
#endif

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Save any pre-configured HALs before zeroing context */
    XMEMCPY(&savedNvHal, &ctx->nvHal, sizeof(savedNvHal));
    XMEMCPY(&savedClockHal, &ctx->clockHal, sizeof(savedClockHal));
#ifndef FWTPM_NO_PP
    XMEMCPY(&savedPpHal, &ctx->ppHal, sizeof(savedPpHal));
#endif
#ifdef WOLFTPM_FWTPM_TIS
    XMEMCPY(&savedTisHal, &ctx->tisHal, sizeof(savedTisHal));
#else
    XMEMCPY(&savedIoHal, &ctx->ioHal, sizeof(savedIoHal));
#endif

    XMEMSET(ctx, 0, sizeof(FWTPM_CTX));

    /* Restore HALs if they were set before init */
    if (savedNvHal.read != NULL) {
        XMEMCPY(&ctx->nvHal, &savedNvHal, sizeof(savedNvHal));
    }
    if (savedClockHal.get_ms != NULL) {
        XMEMCPY(&ctx->clockHal, &savedClockHal, sizeof(savedClockHal));
    }
#ifndef FWTPM_NO_PP
    if (savedPpHal.get_pp != NULL) {
        XMEMCPY(&ctx->ppHal, &savedPpHal, sizeof(savedPpHal));
    }
#endif
#ifdef WOLFTPM_FWTPM_TIS
    if (savedTisHal.init != NULL) {
        XMEMCPY(&ctx->tisHal, &savedTisHal, sizeof(savedTisHal));
    }
#else
    if (savedIoHal.wait != NULL) {
        XMEMCPY(&ctx->ioHal, &savedIoHal, sizeof(savedIoHal));
    }
#endif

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
    }

    return rc;
}

int FWTPM_Cleanup(FWTPM_CTX* ctx)
{
    int rc;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Save NV state before cleanup */
#ifndef FWTPM_NO_NV
    rc = FWTPM_NV_Save(ctx);
#else
    rc = TPM_RC_SUCCESS;
#endif

    /* Release transient objects, sessions, and hash/sign sequence slots first.
     * ForceZero alone would drop the live wc_HashAlg / Hmac contexts they own,
     * leaking their heap allocations under WOLFTPM_SMALL_STACK. */
    FWTPM_ResetCommandClient(ctx);

    wc_FreeRng(&ctx->rng);
    wolfCrypt_Cleanup();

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
