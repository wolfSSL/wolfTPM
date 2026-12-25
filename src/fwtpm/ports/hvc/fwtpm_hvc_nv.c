/* fwtpm_hvc_nv.c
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

/* fwTPM NV journal in monitor RAM, sealed into an image the untrusted
 * operating system stores and hands back at the next boot. The image layout
 * is in wolftpm/fwtpm/fwtpm_hvc.h. The port supplies the root secret and
 * finds the image; this file keeps the journal and seals and unseals it. */

#include <wolftpm/tpm2_types.h>

/* AES-GCM and HKDF are needed; without them a port fails to link. */
#if defined(WOLFTPM_FWTPM) && defined(WOLFTPM_FWTPM_HVC) && \
    defined(HAVE_AESGCM) && defined(HAVE_HKDF)

#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolftpm/fwtpm/fwtpm_hvc.h>

#include <string.h>

#define NV_VERSION      3
#define NV_KEY_SIZE     FWTPM_HVC_NV_ROOT_SIZE
#define NV_REGION_SIZE  FWTPM_NV_MAX_SIZE
#define NV_INFO_MAX     64

/* The journal is written by the TPM command and read by the hypervisor call
 * path, which may run on another core. */
#if defined(NV_GEN_INC) && defined(NV_GEN_GET)
    /* supplied by the port */
#elif defined(__GNUC__) || defined(__clang__)
    #define NV_GEN_INC(g)   (void)__atomic_fetch_add(&(g), 1, __ATOMIC_RELAXED)
    #define NV_GEN_GET(g)   __atomic_load_n(&(g), __ATOMIC_RELAXED)
#else
    #error "define NV_GEN_INC and NV_GEN_GET as atomic 64-bit operations"
#endif

static const byte nvMagic[8] = { 'F','W','T','P','M','N','V','1' };
static const byte nvTailMagic[8] = { 'F','W','N','V','T','A','I','L' };

static word64 nvGeneration;
static byte nvRam[NV_REGION_SIZE];
static ALIGN16 byte nvSeal[FWTPM_HVC_NV_EXPORT_MAX];
static byte nvSealKey[NV_KEY_SIZE];
static byte nvJournalKey[NV_KEY_SIZE];
static word32 nvKeySource;
static byte nvLineage[FWTPM_HVC_NV_LINEAGE_SIZE];
static byte nvSeedCheck[FWTPM_HVC_NV_SEEDCHK_SIZE];
/* the TPM whose seeds each export is checked against (seeds change with
 * TPM2_Clear, ChangeEPS and ChangePPS) */
static const FWTPM_CTX* nvCtx;
static WC_RNG nvRng;
static Aes nvAes;

static void put_le32(byte* p, word32 v)
{
    p[0] = (byte)v;
    p[1] = (byte)(v >> 8);
    p[2] = (byte)(v >> 16);
    p[3] = (byte)(v >> 24);
}

static word32 get_le32(const byte* p)
{
    return (word32)p[0] | ((word32)p[1] << 8) | ((word32)p[2] << 16) |
           ((word32)p[3] << 24);
}

static int nv_hal_read(void* ctx, word32 off, byte* buf, word32 size)
{
    (void)ctx;
    if (off >= NV_REGION_SIZE || size > NV_REGION_SIZE - off)
        return -1;
    XMEMCPY(buf, nvRam + off, size);
    return 0;
}

static int nv_hal_write(void* ctx, word32 off, const byte* buf, word32 size)
{
    (void)ctx;
    if (off >= NV_REGION_SIZE || size > NV_REGION_SIZE - off)
        return -1;
    XMEMCPY(nvRam + off, buf, size);
    NV_GEN_INC(nvGeneration);
    return 0;
}

static int nv_hal_erase(void* ctx, word32 off, word32 size)
{
    (void)ctx;
    if (off >= NV_REGION_SIZE || size > NV_REGION_SIZE - off)
        return -1;
    XMEMSET(nvRam + off, 0xFF, size);
    NV_GEN_INC(nvGeneration);
    return 0;
}

static int nv_hal_integrity_key(void* ctx, byte* key, word32* keySz)
{
    (void)ctx;
    if (key == NULL || keySz == NULL || *keySz < NV_KEY_SIZE)
        return BAD_FUNC_ARG;
    XMEMCPY(key, nvJournalKey, NV_KEY_SIZE);
    *keySz = NV_KEY_SIZE;
    return 0;
}

static int nv_kdf(const byte* root, const char* domain, const char* use,
    byte* out)
{
    char info[NV_INFO_MAX];
    size_t dLen = XSTRLEN(domain), uLen = XSTRLEN(use);
    int rc;

    if (dLen + 1 + uLen > sizeof(info))
        return BAD_FUNC_ARG;
    XMEMCPY(info, domain, dLen);
    info[dLen] = ' ';
    XMEMCPY(info + dLen + 1, use, uLen);
    PRIVATE_KEY_UNLOCK();
    rc = wc_HKDF(WC_SHA256, root, NV_KEY_SIZE, NULL, 0, (const byte*)info,
        (word32)(dLen + 1 + uLen), out, NV_KEY_SIZE);
    PRIVATE_KEY_LOCK();
    return rc;
}

int FWTPM_HVC_NvSetRoot(const byte* root, word32 source, const char* domain)
{
    int rc, rngInit = 0, aesInit = 0;

    if (root == NULL || domain == NULL || source == 0)
        return BAD_FUNC_ARG;
    if (nvKeySource != 0) {
        wc_FreeRng(&nvRng);
        wc_AesFree(&nvAes);
        nvKeySource = 0;
    }
    rc = nv_kdf(root, domain, "seal v1", nvSealKey);
    if (rc == 0)
        rc = nv_kdf(root, domain, "journal v1", nvJournalKey);
#ifdef WC_RNG_SEED_CB
    /* may run before FWTPM_Init() */
    if (rc == 0)
        rc = wc_SetSeed_Cb(wc_GenerateSeed);
#endif
    if (rc == 0) {
        rc = wc_InitRng(&nvRng);
        rngInit = (rc == 0);
    }
    if (rc == 0) {
        rc = wc_AesInit(&nvAes, NULL, INVALID_DEVID);
        aesInit = (rc == 0);
    }
    if (rc == 0)
        rc = wc_AesGcmSetKey(&nvAes, nvSealKey, NV_KEY_SIZE);
    /* the AES context holds the key schedule from here on */
    wc_ForceZero(nvSealKey, sizeof(nvSealKey));
    if (rc != 0) {
        if (aesInit)
            wc_AesFree(&nvAes);
        if (rngInit)
            wc_FreeRng(&nvRng);
        wc_ForceZero(nvJournalKey, sizeof(nvJournalKey));
        return rc;
    }
    nvKeySource = source;
    return 0;
}

void FWTPM_HVC_NvGetHAL(FWTPM_NV_HAL* hal)
{
    if (hal == NULL)
        return;
    XMEMSET(hal, 0, sizeof(*hal));
    hal->read = nv_hal_read;
    hal->write = nv_hal_write;
    hal->erase = nv_hal_erase;
    hal->get_integrity_key = nv_hal_integrity_key;
    hal->maxSize = NV_REGION_SIZE;
}

word64 FWTPM_HVC_NvGeneration(void)
{
    return NV_GEN_GET(nvGeneration);
}

int FWTPM_HVC_NvLocate(const byte* buf, word32 bufLen, word32* imgLen)
{
    const byte* tail;
    word32 len;

    if (imgLen == NULL)
        return BAD_FUNC_ARG;
    *imgLen = 0;
    if (buf == NULL ||
            bufLen < FWTPM_HVC_NV_HDR_SIZE + FWTPM_HVC_NV_TAIL_SIZE)
        return FWTPM_HVC_NV_FRESH;
    tail = buf + bufLen - FWTPM_HVC_NV_TAIL_SIZE;
    if (XMEMCMP(tail + 8, nvTailMagic, sizeof(nvTailMagic)) != 0)
        return FWTPM_HVC_NV_FRESH;
    len = get_le32(tail);
    if (len < FWTPM_HVC_NV_HDR_SIZE + FWTPM_HVC_NV_TAIL_SIZE || len > bufLen)
        return FWTPM_HVC_NV_E_FORMAT;
    *imgLen = len;
    return 0;
}

static int nv_unseal(const byte* img, word32 imgLen)
{
    word32 plainLen;
    int rc;

    if (XMEMCMP(img, nvMagic, sizeof(nvMagic)) != 0 ||
            get_le32(img + 8) != NV_VERSION ||
            get_le32(img + 20) != NV_REGION_SIZE)
        return FWTPM_HVC_NV_E_FORMAT;
    if (nvKeySource == 0 || get_le32(img + 12) != nvKeySource)
        return FWTPM_HVC_NV_E_KEY_SOURCE;
    plainLen = get_le32(img + 16);
    if (plainLen > NV_REGION_SIZE || imgLen !=
            FWTPM_HVC_NV_HDR_SIZE + plainLen + FWTPM_HVC_NV_TAIL_SIZE)
        return FWTPM_HVC_NV_E_FORMAT;
    rc = wc_AesGcmDecrypt(&nvAes, nvRam, img + FWTPM_HVC_NV_HDR_SIZE, plainLen,
        img + FWTPM_HVC_NV_NONCE, FWTPM_HVC_NV_NONCE_SIZE,
        img + FWTPM_HVC_NV_TAG, FWTPM_HVC_NV_TAG_SIZE, img,
        FWTPM_HVC_NV_AAD_SIZE);
    if (rc != 0) {
        XMEMSET(nvRam, 0xFF, sizeof(nvRam));
        return FWTPM_HVC_NV_E_AUTH;
    }
    XMEMCPY(nvLineage, img + FWTPM_HVC_NV_LINEAGE, FWTPM_HVC_NV_LINEAGE_SIZE);
    XMEMCPY(nvSeedCheck, img + FWTPM_HVC_NV_SEEDCHK,
        FWTPM_HVC_NV_SEEDCHK_SIZE);
    return 0;
}

int FWTPM_HVC_NvLoad(const byte* img, word32 imgLen)
{
    int rc = FWTPM_HVC_NV_FRESH;

    XMEMSET(nvRam, 0xFF, sizeof(nvRam));
    XMEMSET(nvSeedCheck, 0, sizeof(nvSeedCheck));
    if (img != NULL) {
        rc = FWTPM_HVC_NV_E_FORMAT;
        if (imgLen >= FWTPM_HVC_NV_HDR_SIZE + FWTPM_HVC_NV_TAIL_SIZE)
            rc = nv_unseal(img, imgLen);
        if (rc == 0)
            return 0;
    }
    /* new seeds, also after a refused image: a new lineage */
    if (nvKeySource != 0 && wc_RNG_GenerateBlock(&nvRng, nvLineage,
            FWTPM_HVC_NV_LINEAGE_SIZE) != 0)
        return FWTPM_HVC_NV_E_RNG;
    return rc;
}

static int nv_seed_mac(const FWTPM_CTX* ctx, byte* mac)
{
    byte full[WC_SHA256_DIGEST_SIZE];
    Hmac hmac;
    int rc;

    rc = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
    if (rc == 0)
        rc = wc_HmacSetKey(&hmac, WC_SHA256, nvJournalKey, NV_KEY_SIZE);
    if (rc == 0)
        rc = wc_HmacUpdate(&hmac, ctx->endorsementSeed,
            sizeof(ctx->endorsementSeed));
    if (rc == 0)
        rc = wc_HmacUpdate(&hmac, ctx->ownerSeed, sizeof(ctx->ownerSeed));
    if (rc == 0)
        rc = wc_HmacUpdate(&hmac, ctx->platformSeed, sizeof(ctx->platformSeed));
    if (rc == 0)
        rc = wc_HmacFinal(&hmac, full);
    wc_HmacFree(&hmac);
    if (rc == 0)
        XMEMCPY(mac, full, FWTPM_HVC_NV_SEEDCHK_SIZE);
    wc_ForceZero(full, sizeof(full));
    return rc;
}

int FWTPM_HVC_NvBindSeeds(const FWTPM_CTX* ctx)
{
    byte mac[FWTPM_HVC_NV_SEEDCHK_SIZE];
    byte zero[FWTPM_HVC_NV_SEEDCHK_SIZE];
    int rc, changed = 0;

    if (ctx == NULL)
        return BAD_FUNC_ARG;
    nvCtx = ctx;
    rc = nv_seed_mac(ctx, mac);
    XMEMSET(zero, 0, sizeof(zero));
    /* A fresh TPM has a new lineage already; an image whose seeds the TPM
     * did not take was not used, so the state is a new TPM as well. */
    if (rc == 0 && XMEMCMP(mac, nvSeedCheck, sizeof(mac)) != 0 &&
            XMEMCMP(nvSeedCheck, zero, sizeof(zero)) != 0) {
        rc = wc_RNG_GenerateBlock(&nvRng, nvLineage,
            FWTPM_HVC_NV_LINEAGE_SIZE);
        changed = 1;
    }
    if (rc != 0)
        return rc;
    return changed;
}

int FWTPM_HVC_NvExport(byte* out, word32 outMax, word32* outSz, word64* gen)
{
    word64 g = NV_GEN_GET(nvGeneration);
    word32 used = NV_REGION_SIZE;
    word32 total;
    byte* tail;
    int rc;

    if (out == NULL || outSz == NULL || gen == NULL)
        return BAD_FUNC_ARG;
    while (used > 0 && nvRam[used - 1] == 0xFF)
        used--;
    total = FWTPM_HVC_NV_HDR_SIZE + used + FWTPM_HVC_NV_TAIL_SIZE;
    *outSz = total;
    if (outMax < total)
        return FWTPM_HVC_NV_E_SIZE;

    XMEMSET(nvSeal, 0, FWTPM_HVC_NV_HDR_SIZE);
    XMEMCPY(nvSeal, nvMagic, sizeof(nvMagic));
    put_le32(nvSeal + 8, NV_VERSION);
    put_le32(nvSeal + 12, nvKeySource);
    put_le32(nvSeal + 16, used);
    put_le32(nvSeal + 20, NV_REGION_SIZE);
    put_le32(nvSeal + 24, (word32)g);
    put_le32(nvSeal + 28, (word32)(g >> 32));
    XMEMCPY(nvSeal + FWTPM_HVC_NV_LINEAGE, nvLineage,
        FWTPM_HVC_NV_LINEAGE_SIZE);
    rc = 0;
    if (nvCtx != NULL)
        rc = nv_seed_mac(nvCtx, nvSeal + FWTPM_HVC_NV_SEEDCHK);
    if (rc == 0)
        rc = wc_RNG_GenerateBlock(&nvRng, nvSeal + FWTPM_HVC_NV_NONCE,
            FWTPM_HVC_NV_NONCE_SIZE);
    /* Sealed in monitor memory: GCM reads back the ciphertext for the tag,
     * which the operating system could otherwise change in between. */
    if (rc == 0)
        rc = wc_AesGcmEncrypt(&nvAes, nvSeal + FWTPM_HVC_NV_HDR_SIZE, nvRam,
            used, nvSeal + FWTPM_HVC_NV_NONCE, FWTPM_HVC_NV_NONCE_SIZE,
            nvSeal + FWTPM_HVC_NV_TAG, FWTPM_HVC_NV_TAG_SIZE, nvSeal,
            FWTPM_HVC_NV_AAD_SIZE);
    if (rc != 0)
        return rc;
    tail = nvSeal + FWTPM_HVC_NV_HDR_SIZE + used;
    put_le32(tail, total);
    put_le32(tail + 4, 0);
    XMEMCPY(tail + 8, nvTailMagic, sizeof(nvTailMagic));
    XMEMCPY(out, nvSeal, total);
    *gen = g;
    return 0;
}

#endif /* WOLFTPM_FWTPM && WOLFTPM_FWTPM_HVC && HAVE_AESGCM && HAVE_HKDF */
