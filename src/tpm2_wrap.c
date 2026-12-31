/* tpm2_wrap.c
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

#include <wolftpm/tpm2_wrap.h>
#include <wolftpm/tpm2_tis.h>
#include <wolftpm/tpm2_param_enc.h>
#ifdef WOLFTPM_SPDM
#include <wolftpm/tpm2_spdm.h>
#endif
#ifdef WOLFTPM_SWTPM
#include <wolftpm/tpm2_swtpm.h>
#endif

/* Convert big-endian byte array to native word32 */
word32 wolfTPM2_RsaKey_Exponent(const byte* e, word32 eSz)
{
    word32 exponent = 0, i;
    for (i = 0; i < eSz && i < sizeof(word32); i++) {
        exponent = (exponent << 8) | e[i];
    }
    return exponent;
}

#ifndef WOLFTPM2_NO_WRAPPER

/* For some struct to buffer conversions */
#include <wolftpm/tpm2_packet.h>
#include <hal/tpm_io.h> /* for default IO callback */
#ifdef WOLFTPM_LINUX_DEV_AUTODETECT
    #include <wolftpm/tpm2_linux.h>
#endif

/* Large locals are heap allocated with WOLFTPM_SMALL_STACK and are on the
 * stack otherwise. Both forms are used as a pointer. The ALLOC macros set
 * rc = MEMORY_E on failure and the FREE macros accept NULL. */
#if defined(WOLFTPM_SMALL_STACK) && !defined(WOLFTPM2_NO_HEAP)
    #define WOLFTPM2_DECLARE_VAR(name, type) \
        type* name = NULL
    #define WOLFTPM2_ALLOC_VAR(name, type) \
        do { \
            (name) = (type*)XMALLOC(sizeof(type), NULL, \
                DYNAMIC_TYPE_TMP_BUFFER); \
            if ((name) == NULL) { rc = MEMORY_E; } \
        } while (0)
    #define WOLFTPM2_FREE_VAR(name) \
        XFREE(name, NULL, DYNAMIC_TYPE_TMP_BUFFER)
    #define WOLFTPM2_DECLARE_BUF(name, sz) \
        byte* name = NULL
    #define WOLFTPM2_ALLOC_BUF(name, sz) \
        do { \
            (name) = (byte*)XMALLOC((sz), NULL, DYNAMIC_TYPE_TMP_BUFFER); \
            if ((name) == NULL) { rc = MEMORY_E; } \
        } while (0)
    #define WOLFTPM2_FREE_BUF(name) \
        XFREE(name, NULL, DYNAMIC_TYPE_TMP_BUFFER)
#else
    #define WOLFTPM2_DECLARE_VAR(name, type) \
        type name[1]
    #define WOLFTPM2_ALLOC_VAR(name, type) ((void)0)
    #define WOLFTPM2_FREE_VAR(name) ((void)0)
    #define WOLFTPM2_DECLARE_BUF(name, sz) \
        byte name[(sz)]
    #define WOLFTPM2_ALLOC_BUF(name, sz) ((void)0)
    #define WOLFTPM2_FREE_BUF(name) ((void)0)
#endif

/* Local Functions */
static int wolfTPM2_GetCapabilities_NoDev(WOLFTPM2_CAPS* cap);
static void wolfTPM2_CopySymmetric(TPMT_SYM_DEF* out, const TPMT_SYM_DEF* in);
static void wolfTPM2_CopyName(TPM2B_NAME* out, const TPM2B_NAME* in);
static void wolfTPM2_CopyAuth(TPM2B_AUTH* out, const TPM2B_AUTH* in);
static void wolfTPM2_CopyPubT(TPMT_PUBLIC* out, const TPMT_PUBLIC* in);
static void wolfTPM2_CopyPub(TPM2B_PUBLIC* out, const TPM2B_PUBLIC* in);
static void wolfTPM2_CopyPriv(TPM2B_PRIVATE* out, const TPM2B_PRIVATE* in);
static void wolfTPM2_CopyEccParam(TPM2B_ECC_PARAMETER* out, const TPM2B_ECC_PARAMETER* in);
static void wolfTPM2_CopyKeyFromBlob(WOLFTPM2_KEY* key, const WOLFTPM2_KEYBLOB* keyBlob);
static void wolfTPM2_CopyNvPublic(TPMS_NV_PUBLIC* out, const TPMS_NV_PUBLIC* in);

/******************************************************************************/
/* --- BEGIN Wrapper Device Functions -- */
/******************************************************************************/

#if defined(WOLFTPM_FIRMWARE_UPGRADE) && defined(WOLFTPM_IFX_FW_UPGRADE_TPM12)
/* The SLB9670 boot loader rejects TPM 2.0 framing, so ask it directly. The
 * vendor id comes from the TIS registers; a transport that does not supply
 * one reads as zero, which does not rule the part out. */
static int tpm2_ifx12_in_bootloader(void)
{
    int rc;
    int inBootloader = 0;
    TPM2_IFX_FU_INFO info;
    UINT16 vid = TPM2_GetVendorID();

    if (vid == TPM_VENDOR_INFINEON || vid == 0U) {
        rc = TPM2_IFX_FieldUpgradeInfo12(&info);
        if (rc == TPM_RC_SUCCESS &&
                info.status == TPM_IFX_FU_STATUS_BOOTLOADER) {
            inBootloader = 1;
        }
    }
    return inBootloader;
}
#endif

static int wolfTPM2_Init_ex(TPM2_CTX* ctx, TPM2HalIoCb ioCb, void* userCtx,
    int timeoutTries)
{
    int rc;

#if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_WINAPI)
    Startup_In startupIn;
#if defined(WOLFTPM_MICROCHIP) || defined(WOLFTPM_PERFORM_SELFTEST)
    SelfTest_In selfTest;
#endif
#endif /* ! WOLFTPM_LINUX_DEV */

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFTPM_LINUX_DEV_AUTODETECT)
    /* Phase 1: Minimal init (sets up IO callback, no TIS chip startup) */
    rc = TPM2_Init_ex(ctx, ioCb, userCtx, 0);
    if (rc != TPM_RC_SUCCESS) {
        (void)printf("TPM2_Init failed 0x%x: %s\n", rc,
            wolfTPM2_GetRCString(rc));
        return rc;
    }

    /* Phase 2: TPM2_Init_ex already probed /dev/tpmrm0 then /dev/tpm0, so read
     * what it found rather than opening the nodes a second time. It cannot
     * reject the no-transport case for us - phase 1 passes timeoutTries 0 -
     * so phase 3 below still has to. */
    if (ctx->fd >= 0) {
        /* Using kernel driver - startup/locality handled by kernel */
    #ifdef DEBUG_WOLFTPM
        printf("TPM2: Using Linux kernel driver\n");
    #endif
        return TPM_RC_SUCCESS;
    }

    /* Phase 3: no kernel device, fall back to SPI - which needs the callback.
     * Phase 1 passes timeoutTries 0, so TPM2_Init_ex deliberately does not
     * reject this case there; it has to be caught here before TIS is used. */
    if (ioCb == NULL) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2: Kernel driver not available and no IO callback for SPI\n");
    #endif
        return TPM_RC_FAILURE;
    }
#ifdef DEBUG_WOLFTPM
    printf("TPM2: Kernel driver not available, trying SPI\n");
#endif
    if (timeoutTries > 0) {
        rc = TPM2_ChipStartup(ctx, timeoutTries);
        if (rc != TPM_RC_SUCCESS) {
            (void)printf("TPM2_Init failed 0x%x: %s\n", rc,
                wolfTPM2_GetRCString(rc));
            return rc;
        }
    }
    else {
        rc = TPM_RC_SUCCESS; /* clear TryOpen sentinel */
    }
    /* Fall through to Startup/SelfTest below */

#elif defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_SWTPM) || \
    defined(WOLFTPM_OPTEE) || defined(WOLFTPM_WINAPI) || \
    defined(WOLFTPM_PIKEOS)
    rc = TPM2_Init_minimal(ctx);
    /* The OS TPM driver does the I/O, so no TIS callback */
    (void)ioCb;
    (void)userCtx;
    (void)timeoutTries;
#elif defined(WOLFTPM_USER_TRANSPORT)
    /* The transport owns chip startup, so skip the TIS wait */
    rc = TPM2_Init_ex(ctx, ioCb, userCtx, 0);
    (void)timeoutTries;
#else
    rc = TPM2_Init_ex(ctx, ioCb, userCtx, timeoutTries);
#endif
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_Init failed 0x%x: %s\n", rc, wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }
#ifdef DEBUG_WOLFTPM
    printf("TPM2: Caps 0x%08x, Did 0x%04x, Vid 0x%04x, Rid 0x%2x \n",
        ctx->caps,
        ctx->did_vid >> 16,
        ctx->did_vid & 0xFFFF,
        ctx->rid);
#endif

#if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_WINAPI)
    /* startup */
    (void)XMEMSET(&startupIn, 0, sizeof(Startup_In));
    startupIn.startupType = TPM_SU_CLEAR;
    rc = TPM2_Startup(&startupIn);
#if defined(WOLFTPM_FIRMWARE_UPGRADE) && defined(WOLFTPM_IFX_FW_UPGRADE_TPM12)
    if (rc != TPM_RC_SUCCESS && rc != TPM_RC_INITIALIZE &&
            rc != TPM_RC_REBOOT) {
        if (tpm2_ifx12_in_bootloader() != 0) {
            rc = TPM_RC_UPGRADE;
        }
    }
#endif
    if (rc != TPM_RC_SUCCESS &&
        rc != TPM_RC_INITIALIZE /* TPM_RC_INITIALIZE = Already started */ &&
        rc != TPM_RC_UPGRADE /* TPM_RC_UPGRADE = In firmware upgrade mode */ ) {
    #ifdef WOLFTPM_SPDM
        if (rc == (int)TPM_RC_DISABLED) {
            /* When SPDM-only mode is active on the TPM, TPM2_Startup returns
             * TPM_RC_DISABLED. This is expected - SPDM commands bypass the
             * normal TPM command path and work over raw SPI. */
            ctx->spdmOnlyDetected = 1;
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_Startup: TPM_RC_DISABLED (SPDM-only mode active, "
                   "this is expected)\n");
        #endif
        }
        else
    #endif /* WOLFTPM_SPDM */
        {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_Startup failed %d: %s\n", rc,
                   wolfTPM2_GetRCString(rc));
        #endif
        #ifdef WOLFTPM_SWTPM
            TPM2_SwtpmClose(ctx);
        #endif
            return rc;
        }
    }
    /* Return upgrade status so caller can handle appropriately */
    if (rc == TPM_RC_UPGRADE) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_Startup: TPM is in firmware upgrade mode\n");
    #endif
        return rc;
    }
#ifdef DEBUG_WOLFTPM
    if (rc == TPM_RC_SUCCESS || rc == TPM_RC_INITIALIZE) {
        printf("TPM2_Startup pass\n");
    }
#endif

#if defined(WOLFTPM_MICROCHIP) || defined(WOLFTPM_PERFORM_SELFTEST)
    /* Do full self-test (Chips such as ATTPM20 require this before some operations) */
    (void)XMEMSET(&selfTest, 0, sizeof(selfTest));
    selfTest.fullTest = YES;
    rc = TPM2_SelfTest(&selfTest);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef WOLFTPM_SPDM
        if (rc == (int)TPM_RC_DISABLED) {
            /* SPDM-only mode active - SelfTest not needed */
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_SelfTest: TPM_RC_DISABLED (SPDM-only mode, "
                   "expected)\n");
        #endif
            rc = TPM_RC_SUCCESS;
        }
        else
    #endif /* WOLFTPM_SPDM */
        {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_SelfTest failed 0x%x: %s\n", rc,
                   TPM2_GetRCString(rc));
        #endif
        #ifdef WOLFTPM_SWTPM
            TPM2_SwtpmClose(ctx);
        #endif
            return rc;
        }
    }
#ifdef DEBUG_WOLFTPM
    if (rc == TPM_RC_SUCCESS) {
        printf("TPM2_SelfTest pass\n");
    }
#endif
#else
    rc = TPM_RC_SUCCESS;
#endif /* WOLFTPM_MICROCHIP || WOLFTPM_PERFORM_SELFTEST */
#endif /* !WOLFTPM_LINUX_DEV && !WOLFTPM_WINAPI */

    return rc;
}

/* Single-shot API for testing access to hardware and optionally return capabilities */
int wolfTPM2_Test(TPM2HalIoCb ioCb, void* userCtx, WOLFTPM2_CAPS* caps)
{
    int rc;
    TPM2_CTX* current_ctx;
    TPM2_CTX ctx;

    /* Backup active TPM context */
    current_ctx = TPM2_GetActiveCtx();

    /* Perform startup and test device */
    rc = wolfTPM2_Init_ex(&ctx, ioCb, userCtx, TPM_STARTUP_TEST_TRIES);
    if (rc != TPM_RC_SUCCESS) {
        (void)TPM2_Cleanup(&ctx);
        /* Restore the active context before ctx leaves scope. */
        TPM2_SetActiveCtx(current_ctx);
        return rc;
    }

    /* Optionally get and return capabilities */
    if (caps != NULL) {
        rc = wolfTPM2_GetCapabilities_NoDev(caps);
    }

    /* Perform cleanup */
    (void)TPM2_Cleanup(&ctx);

    /* Restore original context */
    TPM2_SetActiveCtx(current_ctx);

    return rc;
}

/* Initialization has not exposed a device to the caller yet, so do not use
 * wolfTPM2_Cleanup_ex() here: it unregisters the did_vid crypto callback even
 * though this initialization path never registered one. */
static void wolfTPM2_InitFailureCleanup(WOLFTPM2_DEV* dev)
{
    if (dev == NULL) {
        return;
    }

#ifdef WOLFTPM_SPDM
    if (dev->spdmCtx != NULL && dev->spdmCtx->spdmCtx != NULL &&
        wolfSPDM_IsConnected(dev->spdmCtx->spdmCtx) != 0) {
        (void)wolfTPM2_SpdmDisconnect(dev);
    }
    (void)wolfTPM2_SpdmCleanup(dev);
#endif

    (void)TPM2_Cleanup(&dev->ctx);
    TPM2_ForceZero(dev->session, sizeof(dev->session));
    dev->ctx.session = NULL;
}

static int wolfTPM2_InitDevice(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb,
    void* userCtx)
{
    int rc;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(dev, 0, sizeof(WOLFTPM2_DEV));

    rc = wolfTPM2_Init_ex(&dev->ctx, ioCb, userCtx, TPM_TIMEOUT_TRIES);
    if (rc != TPM_RC_SUCCESS) {
        /* TPM_RC_UPGRADE leaves a usable active context so callers can
         * continue the vendor firmware-recovery flow. */
        if (rc != TPM_RC_UPGRADE) {
            wolfTPM2_InitFailureCleanup(dev);
        }
        return rc;
    }

    /* define the default session auth */
    (void)XMEMSET(dev->session, 0, sizeof(dev->session));
    (void)wolfTPM2_SetAuthPassword(dev, 0, NULL);

    return TPM_RC_SUCCESS;
}

#if defined(WOLFTPM_SPDM) && (defined(WOLFTPM_SPDM_PSK) || \
    defined(WOLFTPM_SPDM_TCG))
static int wolfTPM2_RetryStartupOverSpdm(WOLFTPM2_DEV* dev)
{
    int rc;
    Startup_In startupIn;

    if (dev->ctx.spdmOnlyDetected == 0U) {
        return TPM_RC_SUCCESS;
    }

    /* Retry TPM2_Startup over the SPDM encrypted channel. */
    (void)XMEMSET(&startupIn, 0, sizeof(startupIn));
    startupIn.startupType = TPM_SU_CLEAR;
    rc = TPM2_Startup(&startupIn);
    if (rc == TPM_RC_INITIALIZE) {
        rc = TPM_RC_SUCCESS;
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("TPM2_Startup over SPDM failed: 0x%x\n", rc);
    }
#endif
    return rc;
}
#endif /* WOLFTPM_SPDM and a credentialed transport */

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
static int wolfTPM2_SpdmConnectIdentityMode(WOLFTPM2_DEV* dev,
    WOLFSPDM_MODE mode, const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz);

static int wolfTPM2_IdentityModeSupported(WOLFSPDM_MODE mode)
{
    if (mode == WOLFSPDM_MODE_AUTO || mode == WOLFSPDM_MODE_TCG) {
        return 1;
    }
#ifdef WOLFSPDM_NUVOTON
    if (mode == WOLFSPDM_MODE_NUVOTON) {
        return 1;
    }
#endif
#ifdef WOLFSPDM_NATIONS
    if (mode == WOLFSPDM_MODE_NATIONS) {
        return 1;
    }
#endif
    return 0;
}

WOLFTPM_TEST_API int wolfTPM2_SpdmModeFromDidVid(UINT32 didVid,
    WOLFSPDM_MODE* mode)
{
    UINT16 vendorId;

    if (mode == NULL) {
        return BAD_FUNC_ARG;
    }
    *mode = WOLFSPDM_MODE_AUTO;
    vendorId = (UINT16)(didVid & 0xFFFFU);
#ifdef WOLFSPDM_NUVOTON
    if (vendorId == TPM_VENDOR_NUVOTON) {
        *mode = WOLFSPDM_MODE_NUVOTON;
        return TPM_RC_SUCCESS;
    }
#endif
#ifdef WOLFSPDM_NATIONS
    if (vendorId == TPM_VENDOR_NATIONTECH) {
        *mode = WOLFSPDM_MODE_NATIONS;
        return TPM_RC_SUCCESS;
    }
#endif
#ifdef WOLFSPDM_INFINEON
    if (vendorId == TPM_VENDOR_INFINEON) {
        *mode = WOLFSPDM_MODE_TCG;
        return TPM_RC_SUCCESS;
    }
#endif
    (void)vendorId;
    return WOLFSPDM_E_BAD_STATE;
}

static int wolfTPM2_SpdmConnectIdentity(WOLFTPM2_DEV* dev,
    WOLFSPDM_MODE mode)
{
    int rc;

    if (mode == WOLFSPDM_MODE_AUTO) {
#if (defined(WOLFSPDM_NUVOTON) && defined(WOLFSPDM_NATIONS)) || \
    (defined(WOLFSPDM_INFINEON) && (defined(WOLFSPDM_NUVOTON) || \
        defined(WOLFSPDM_NATIONS)))
        /* Multiple adapters: direct TIS exposes DID/VID. Other transports
         * require an explicit mode rather than guessing a vendor. */
        rc = wolfTPM2_SpdmModeFromDidVid(dev->ctx.did_vid, &mode);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
#elif defined(WOLFSPDM_NUVOTON)
        mode = WOLFSPDM_MODE_NUVOTON;
#elif defined(WOLFSPDM_NATIONS)
        mode = WOLFSPDM_MODE_NATIONS;
#else
        mode = WOLFSPDM_MODE_TCG;
#endif
    }
    rc = wolfTPM2_SpdmConnectIdentityMode(dev, mode, NULL, 0, NULL, 0);
    return rc;
}

int wolfTPM2_InitWithSpdmKey_ex(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb,
    void* userCtx, const byte* rspPubKey, word32 rspPubKeySz,
    WOLFSPDM_MODE mode)
{
    int rc;

    if (dev == NULL || rspPubKey == NULL ||
        rspPubKeySz != (word32)WOLFSPDM_ECC_KEY_SIZE * 2U ||
        wolfTPM2_IdentityModeSupported(mode) == 0) {
        return BAD_FUNC_ARG;
    }

    rc = wolfTPM2_InitDevice(dev, ioCb, userCtx);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    /* A supplied key opts into authenticated transport regardless of the
     * cleartext startup result. */
    rc = wolfTPM2_SpdmInit(dev);
    if (rc == 0) {
        rc = wolfTPM2_SpdmSetResponderPubKey(dev, rspPubKey, rspPubKeySz);
    }
    if (rc == 0) {
        rc = wolfTPM2_SpdmConnectIdentity(dev, mode);
    }
    if (rc != 0) {
    #ifdef DEBUG_WOLFTPM
        printf("SPDM auto-connect failed: %d\n", rc);
    #endif
        wolfTPM2_InitFailureCleanup(dev);
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("SPDM session established (auto), SessionID=0x%08x\n",
        wolfTPM2_SpdmGetSessionId(dev));
#endif

    rc = wolfTPM2_RetryStartupOverSpdm(dev);
    if (rc != TPM_RC_SUCCESS) {
        wolfTPM2_InitFailureCleanup(dev);
    }
    return rc;
}
#endif /* WOLFTPM_SPDM && WOLFTPM_SPDM_TCG */

int wolfTPM2_CheckAbi_ex(word32 devSz, word32 keySz, word32 keyBlobSz,
    word32 sigSz, word32 bufferSz, word32 capsSz, word32 contextSz,
    word32 contextBufSz, word32 cmdListSz)
{
    if (devSz != (word32)sizeof(WOLFTPM2_DEV) ||
            keySz != (word32)sizeof(WOLFTPM2_KEY) ||
            keyBlobSz != (word32)sizeof(WOLFTPM2_KEYBLOB) ||
            sigSz != (word32)sizeof(TPMT_SIGNATURE) ||
            bufferSz != (word32)sizeof(WOLFTPM2_BUFFER) ||
            capsSz != (word32)sizeof(WOLFTPM2_CAPS) ||
            contextSz != (word32)sizeof(TPMS_CONTEXT) ||
            contextBufSz != (word32)(MAX_CONTEXT_SIZE) ||
            cmdListSz != (word32)sizeof(TPML_CCA)) {
        return BAD_FUNC_ARG;
    }
    return TPM_RC_SUCCESS;
}

int wolfTPM2_Init(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb, void* userCtx)
{
    int rc;

    rc = wolfTPM2_InitDevice(dev, ioCb, userCtx);
#ifdef WOLFTPM_SPDM
    if (rc == TPM_RC_SUCCESS && dev->ctx.spdmOnlyDetected != 0U) {
    #ifdef DEBUG_WOLFTPM
        printf("SPDM-only mode requires a trusted responder key or PSK\n");
    #endif
        wolfTPM2_InitFailureCleanup(dev);
        rc = WOLFSPDM_E_BAD_STATE;
    }
#endif
    return rc;
}

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
int wolfTPM2_InitWithSpdmKey(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb,
    void* userCtx, const byte* rspPubKey, word32 rspPubKeySz)
{
    if (rspPubKey == NULL ||
            rspPubKeySz != (word32)WOLFSPDM_ECC_KEY_SIZE * 2U) {
        return BAD_FUNC_ARG;
    }

    return wolfTPM2_InitWithSpdmKey_ex(dev, ioCb, userCtx, rspPubKey,
        rspPubKeySz, WOLFSPDM_MODE_AUTO);
}
#endif

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_PSK)
int wolfTPM2_InitWithSpdmPsk(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb,
    void* userCtx, const byte* psk, word32 pskSz, const byte* hint,
    word32 hintSz)
{
    int rc;

    if (dev == NULL || psk == NULL || pskSz == 0U ||
        (hint == NULL && hintSz != 0U)) {
        return BAD_FUNC_ARG;
    }

    rc = wolfTPM2_InitDevice(dev, ioCb, userCtx);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
    rc = wolfTPM2_SpdmInit(dev);
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_SpdmConnectPsk(dev, psk, pskSz, hint, hintSz);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_RetryStartupOverSpdm(dev);
    }
    if (rc != TPM_RC_SUCCESS) {
        wolfTPM2_InitFailureCleanup(dev);
    }
    return rc;
}
#endif /* WOLFTPM_SPDM && WOLFTPM_SPDM_PSK */

#ifndef WOLFTPM2_NO_HEAP
WOLFTPM2_DEV* wolfTPM2_New(void)
{
    WOLFTPM2_DEV *dev = (WOLFTPM2_DEV*)XMALLOC(
        sizeof(WOLFTPM2_DEV), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (dev != NULL) {
        if (wolfTPM2_Init(dev, TPM2_IoCb, NULL) != TPM_RC_SUCCESS) {
            TPM2_ForceZero(dev, sizeof(WOLFTPM2_DEV));
            XFREE(dev, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            dev = NULL;
        }
    }
    return dev;
}
int wolfTPM2_Free(WOLFTPM2_DEV *dev)
{
    if (dev != NULL) {
        wolfTPM2_Cleanup(dev);
        /* Holds session auth values and the command buffer */
        TPM2_ForceZero(dev, sizeof(WOLFTPM2_DEV));
        XFREE(dev, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return TPM_RC_SUCCESS;
}

WOLFTPM2_KEYBLOB* wolfTPM2_NewKeyBlob(void)
{
    WOLFTPM2_KEYBLOB* blob = (WOLFTPM2_KEYBLOB*)XMALLOC(
        sizeof(WOLFTPM2_KEYBLOB), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (blob != NULL) {
        (void)XMEMSET(blob, 0, sizeof(WOLFTPM2_KEYBLOB));
    }
    return blob;
}
int wolfTPM2_FreeKeyBlob(WOLFTPM2_KEYBLOB* blob)
{
    if (blob != NULL) {
        TPM2_ForceZero(blob, sizeof(WOLFTPM2_KEYBLOB));
        XFREE(blob, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return TPM_RC_SUCCESS;
}

TPMT_PUBLIC* wolfTPM2_NewPublicTemplate(void)
{
    TPMT_PUBLIC* PublicTemplate = (TPMT_PUBLIC*)XMALLOC(
        sizeof(TPMT_PUBLIC), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (PublicTemplate != NULL) {
        (void)XMEMSET(PublicTemplate, 0, sizeof(TPMT_PUBLIC));
    }
    return PublicTemplate;
}
int wolfTPM2_FreePublicTemplate(TPMT_PUBLIC* PublicTemplate)
{
    if (PublicTemplate != NULL) {
        TPM2_ForceZero(PublicTemplate, sizeof(TPMT_PUBLIC));
        XFREE(PublicTemplate, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return TPM_RC_SUCCESS;
}

WOLFTPM2_KEY* wolfTPM2_NewKey(void)
{
    WOLFTPM2_KEY* key = (WOLFTPM2_KEY*)XMALLOC(
        sizeof(WOLFTPM2_KEY), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (key != NULL) {
        (void)XMEMSET(key, 0, sizeof(WOLFTPM2_KEY));
    }
    return key;
}
int wolfTPM2_FreeKey(WOLFTPM2_KEY* key)
{
    if (key != NULL) {
        TPM2_ForceZero(key, sizeof(WOLFTPM2_KEY));
        XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return TPM_RC_SUCCESS;
}

WOLFTPM2_SESSION* wolfTPM2_NewSession(void)
{
    WOLFTPM2_SESSION* session = (WOLFTPM2_SESSION*)XMALLOC(
        sizeof(WOLFTPM2_SESSION), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (session != NULL) {
        (void)XMEMSET(session, 0, sizeof(WOLFTPM2_SESSION));
    }
    return session;
}
int wolfTPM2_FreeSession(WOLFTPM2_SESSION* session)
{
    if (session != NULL) {
        TPM2_ForceZero(session, sizeof(WOLFTPM2_SESSION));
        XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return TPM_RC_SUCCESS;
}

#ifdef WOLFTPM2_CERT_GEN
WOLFTPM2_CSR* wolfTPM2_NewCSR(void)
{
    WOLFTPM2_CSR* csr = (WOLFTPM2_CSR*)XMALLOC(
        sizeof(WOLFTPM2_CSR), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (csr != NULL) {
        (void)XMEMSET(csr, 0, sizeof(WOLFTPM2_CSR));
        if (wc_InitCert(&csr->req) != 0) {
            XFREE(csr, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            csr = NULL;
        }
        if (csr != NULL) {
            csr->req.version = 0; /* per RFC2986 : CSR version should be 0 */
        }
    }
    return csr;
}
int wolfTPM2_FreeCSR(WOLFTPM2_CSR* csr)
{
    if (csr != NULL) {
        TPM2_ForceZero(csr, sizeof(WOLFTPM2_CSR));
        XFREE(csr, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return TPM_RC_SUCCESS;
}
#endif /* WOLFTPM2_CERT_GEN */

#endif /* !WOLFTPM2_NO_HEAP */

WOLFTPM2_HANDLE* wolfTPM2_GetHandleRefFromKey(WOLFTPM2_KEY* key)
{
    return (key != NULL) ? &key->handle : NULL;
}
WOLFTPM2_HANDLE* wolfTPM2_GetHandleRefFromKeyBlob(WOLFTPM2_KEYBLOB* keyBlob)
{
    return (keyBlob != NULL) ? &keyBlob->handle : NULL;
}

WOLFTPM2_HANDLE* wolfTPM2_GetHandleRefFromSession(WOLFTPM2_SESSION* session)
{
    return (session != NULL) ? &session->handle : NULL;
}

TPM_HANDLE wolfTPM2_GetHandleValue(WOLFTPM2_HANDLE* handle)
{
    TPM_HANDLE hndl = 0;
    if (handle != NULL) {
        hndl = handle->hndl;
    }
    return hndl;
}

int wolfTPM2_GetKeyBlobAsBuffer(byte *buffer, word32 bufferSz,
    WOLFTPM2_KEYBLOB* key)
{
    int rc = 0;
    int sz = 0;
    byte pubAreaBuffer[sizeof(TPM2B_PUBLIC)];
    int pubAreaSize;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }

    /* publicArea is encoded format. Eliminates empty fields, saves space. */
    rc = TPM2_AppendPublic(pubAreaBuffer, (word32)sizeof(pubAreaBuffer),
        &pubAreaSize, &key->pub);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    if (pubAreaSize != ((int)key->pub.size + (int)sizeof(key->pub.size))) {
#ifdef DEBUG_WOLFTPM
        printf("Sanity check for publicArea size failed\n");
#endif
        return BUFFER_E;
    }
    if (key->priv.size > sizeof(key->priv.buffer)) {
        return BUFFER_E;
    }

    /* calculate actual size */
    sz = (int)sizeof(key->pub.size) + (int)sizeof(UINT16) +
        (int)key->pub.size + (int)sizeof(UINT16) + (int)key->priv.size;

    /* return size only */
    if (buffer == NULL) {
        return sz;

    }
    if ((int)bufferSz < sz) {
        return BUFFER_E;
    }

    /* Write size marker for the public part */
    (void)XMEMCPY(buffer, &key->pub.size, sizeof(key->pub.size));
    sz = (int)sizeof(key->pub.size);

    /* Write the public part with bytes aligned */
    (void)XMEMCPY(buffer + sz, pubAreaBuffer, sizeof(UINT16) + key->pub.size);
    sz += (int)sizeof(UINT16) + (int)key->pub.size;

    /* Write the private part, size marker is included */
    (void)XMEMCPY(buffer + sz, &key->priv, sizeof(UINT16) + key->priv.size);
    sz += (int)sizeof(UINT16) + (int)key->priv.size;

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Get KeyBlob: %d bytes\n", (int)sz);
    TPM2_PrintBin(buffer, sz);
#endif

    return sz;
}

int wolfTPM2_GetKeyBlobAsSeparateBuffers(byte* pubBuffer, word32* pubBufferSz,
    byte* privBuffer, word32* privBufferSz, WOLFTPM2_KEYBLOB* key)
{
    int rc = 0;
    byte pubAreaBuffer[sizeof(TPM2B_PUBLIC)];
    int pubAreaSize;
    word32 pubSz;

    if (key == NULL || pubBufferSz == NULL || privBufferSz == NULL) {
        return BAD_FUNC_ARG;
    }

    /* publicArea is encoded format. Eliminates empty fields, saves space. */
    rc = TPM2_AppendPublic(pubAreaBuffer, (word32)sizeof(pubAreaBuffer),
        &pubAreaSize, &key->pub);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    if (pubAreaSize != ((int)key->pub.size + (int)sizeof(key->pub.size))) {
#ifdef DEBUG_WOLFTPM
        printf("Sanity check for publicArea size failed\n");
#endif
        return BUFFER_E;
    }
    if (key->priv.size > sizeof(key->priv.buffer)) {
        return BUFFER_E;
    }

    pubSz = key->pub.size;
    pubSz += (word32)(sizeof(key->pub.size) + sizeof(UINT16));
    if (pubBuffer == NULL || privBuffer == NULL) {
        *privBufferSz = (word32)(sizeof(UINT16) + key->priv.size);
        *pubBufferSz = pubSz;
        return LENGTH_ONLY_E;
    }

    if (*pubBufferSz < pubSz ||
        *privBufferSz < sizeof(UINT16) + key->priv.size) {
        return BUFFER_E;
    }

    *pubBufferSz = 0;
    *privBufferSz = 0;

    /* Write size marker for the public part */
    (void)XMEMCPY(pubBuffer, &key->pub.size, sizeof(key->pub.size));
    *pubBufferSz += (word32)sizeof(key->pub.size);

    /* Write the public part with bytes aligned */
    (void)XMEMCPY(pubBuffer + *pubBufferSz, pubAreaBuffer, sizeof(UINT16) +
        key->pub.size);
    *pubBufferSz += (word32)(sizeof(UINT16) + key->pub.size);

    /* Write the private part, size marker is included */
    (void)XMEMCPY(privBuffer, &key->priv, sizeof(UINT16) + key->priv.size);
    *privBufferSz += (word32)(sizeof(UINT16) + key->priv.size);

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Get KeyBlob public: %d bytes\n", (int)*pubBufferSz);
    TPM2_PrintBin(pubBuffer, *pubBufferSz);

    printf("Get KeyBlob private: %d bytes\n", (int)*privBufferSz);
    TPM2_PrintBin(privBuffer, *privBufferSz);
#endif

    return TPM_RC_SUCCESS;
}

int wolfTPM2_SetKeyBlobFromBuffer(WOLFTPM2_KEYBLOB* key, byte *buffer,
                                  word32 bufferSz)
{
    int rc = 0;
    byte pubAreaBuffer[sizeof(TPM2B_PUBLIC)];
    int pubAreaSize;
    byte *runner = buffer;
    size_t done_reading = 0;

    if ((key == NULL) || (buffer == NULL) || (bufferSz <= 0U)) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(key, 0, sizeof(WOLFTPM2_KEYBLOB));

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Set KeyBlob: %d bytes\n", (int)bufferSz);
    TPM2_PrintBin(buffer, bufferSz);
#endif

    if (bufferSz < done_reading + sizeof(key->pub.size)) {
#ifdef DEBUG_WOLFTPM
        printf("Buffer size check failed (%d)\n", bufferSz);
#endif
        return BUFFER_E;
    }

    (void)XMEMCPY(&key->pub.size, runner, sizeof(key->pub.size));
    runner += sizeof(key->pub.size);
    done_reading += sizeof(key->pub.size);

    /* Validate pub.size fits in destination buffer */
    if (sizeof(UINT16) + key->pub.size > sizeof(pubAreaBuffer)) {
#ifdef DEBUG_WOLFTPM
        printf("Public area size too large (%u)\n", key->pub.size);
#endif
        TPM2_ForceZero(key, sizeof(*key));
        return BUFFER_E;
    }

    if (bufferSz < done_reading + sizeof(UINT16) + key->pub.size) {
#ifdef DEBUG_WOLFTPM
        printf("Buffer size check failed (%d)\n", bufferSz);
#endif
        TPM2_ForceZero(key, sizeof(*key));
        return BUFFER_E;
    }

    (void)XMEMCPY(pubAreaBuffer, runner, sizeof(UINT16) + key->pub.size);
    runner += sizeof(UINT16) + key->pub.size;
    done_reading += sizeof(UINT16) + key->pub.size;

    /* Decode the byte stream into a publicArea structure ready for use */
    rc = TPM2_ParsePublic(&key->pub, pubAreaBuffer,
        (word32)(sizeof(UINT16) + key->pub.size), &pubAreaSize);
    if (rc != TPM_RC_SUCCESS) {
        TPM2_ForceZero(key, sizeof(*key));
        return rc;
    }

    if (bufferSz < done_reading + sizeof(key->priv.size)) {
#ifdef DEBUG_WOLFTPM
        printf("Buffer size check failed (%d)\n", bufferSz);
#endif
        TPM2_ForceZero(key, sizeof(*key));
        return BUFFER_E;
    }

    (void)XMEMCPY(&key->priv.size, runner, sizeof(key->priv.size));
    runner += sizeof(key->priv.size);
    done_reading += sizeof(key->priv.size);

    /* Validate priv.size fits in destination buffer */
    if (key->priv.size > sizeof(key->priv.buffer)) {
#ifdef DEBUG_WOLFTPM
        printf("Private area size too large (%u)\n", key->priv.size);
#endif
        TPM2_ForceZero(key, sizeof(*key));
        return BUFFER_E;
    }

    if (bufferSz < done_reading + key->priv.size) {
#ifdef DEBUG_WOLFTPM
        printf("Buffer size check failed (%d)\n", bufferSz);
#endif
        TPM2_ForceZero(key, sizeof(*key));
        return BUFFER_E;
    }

    (void)XMEMCPY(key->priv.buffer, runner, key->priv.size);
    done_reading += key->priv.size;

    if (done_reading != bufferSz) {
#ifdef DEBUG_WOLFTPM
        printf("Extra data left in buffer (%d!=%d)\n",
            bufferSz, (word32)done_reading);
#endif
        TPM2_ForceZero(key, sizeof(*key));
        return BUFFER_E;
    }

    return TPM_RC_SUCCESS;
}

int wolfTPM2_SetKeyAuthPassword(WOLFTPM2_KEY *key, const byte* auth,
                               int authSz)
{
    if (key == NULL ||
        (auth == NULL && authSz > 0) ||
        (auth != NULL && authSz < 0)) {
        return BAD_FUNC_ARG;
    }

    /* Note: returns error instead of truncating for security (v3.11+) */
    if (authSz > (int)sizeof(key->handle.auth.buffer)) {
        return BUFFER_E;
    }
    if (auth != NULL) {
        (void)XMEMMOVE(key->handle.auth.buffer, auth, (size_t)authSz);
        if ((word32)authSz < sizeof(key->handle.auth.buffer)) {
            TPM2_ForceZero(&key->handle.auth.buffer[authSz],
                sizeof(key->handle.auth.buffer) - (size_t)authSz);
        }
    }
    else {
        TPM2_ForceZero(key->handle.auth.buffer,
            sizeof(key->handle.auth.buffer));
    }
    key->handle.auth.size = (UINT16)authSz;

    return TPM_RC_SUCCESS;
}

/* Access already started TPM module */
int wolfTPM2_OpenExisting(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb, void* userCtx)
{
    int rc;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(dev, 0, sizeof(WOLFTPM2_DEV));

    /* The 0 startup indicates use existing locality */
    rc = wolfTPM2_Init_ex(&dev->ctx, ioCb, userCtx, 0);
    if (rc != TPM_RC_SUCCESS) {
        /* TPM_RC_UPGRADE leaves a usable active context so callers can
         * continue the vendor firmware-recovery flow. */
        if (rc != TPM_RC_UPGRADE) {
            wolfTPM2_InitFailureCleanup(dev);
        }
        return rc;
    }

    /* define the default session auth */
    (void)XMEMSET(dev->session, 0, sizeof(dev->session));
    (void)wolfTPM2_SetAuthPassword(dev, 0, NULL);

    return rc;
}

int wolfTPM2_GetTpmDevId(WOLFTPM2_DEV* dev)
{
    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    return (int)dev->ctx.did_vid; /* return something besides INVALID_DEVID */
}

int wolfTPM2_SelfTest(WOLFTPM2_DEV* dev)
{
    int rc;
    SelfTest_In selfTest;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Full self test */
    (void)XMEMSET(&selfTest, 0, sizeof(selfTest));
    selfTest.fullTest = YES;
    rc = TPM2_SelfTest(&selfTest);
#ifdef WOLFTPM_WINAPI
    if (rc == (int)TPM_E_COMMAND_BLOCKED) { /* 0x80280400 */
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_SelfTest not allowed on Windows TBS (err 0x%x)\n", rc);
    #endif
        rc = TPM_RC_SUCCESS; /* report success */
    }
#endif
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_SelfTest failed 0x%x: %s\n", rc, TPM2_GetRCString(rc));
    #endif
        return rc;
    }
#ifdef DEBUG_WOLFTPM
    printf("TPM2_SelfTest pass\n");
#endif

    return rc;
}

/* Infineon SLB9670
 *  TPM_PT_MANUFACTURER     "IFX"
 *  TPM_PT_VENDOR_STRING_1  "SLB9"
 *  TPM_PT_VENDOR_STRING_2  "670 "
 *  TPM_PT_FIRMWARE_VERSION_1 0x00070055 = v7.85
 *  TPM_PT_FIRMWARE_VERSION_2 0x0011CB02
 *      Byte  1: reserved.
 *      Bytes 2-3: build num = 11CB,
 *      Byte  4: 0x00 (TPM CC), 0x02 (no CC)
 *  TPM_PT_MODES = Bit 0 = FIPS_140_2 (spec v1.38+)
 *                 Bit 1 = FIPS_140_3 (spec v1.83+)
 */

#ifdef WOLFTPM_IFX_FW_UPGRADE
    /* Infineon SLB9672 or SLB9673 Firmware Upgrade support */
    #define TPM_PT_VENDOR_FIX 0x80000000U
    #define TPM_PT_VENDOR_FIX_FU_COUNTER        (TPM_PT_VENDOR_FIX + 3U)
    #define TPM_PT_VENDOR_FIX_FU_COUNTER_SAME   (TPM_PT_VENDOR_FIX + 4U)
    #define TPM_PT_VENDOR_FIX_FU_OPERATION_MODE (TPM_PT_VENDOR_FIX + 7U)
    #define TPM_PT_VENDOR_FIX_FU_KEYGROUP_ID    (TPM_PT_VENDOR_FIX + 8U)
#endif

/* ST33TP
 *  TPM_PT_MANUFACTURER 0x53544D20: "STM"
 *  TPM_PT_FIRMWARE_VERSION_1 TPM FW version: 0x00006400
 *  TPM_PT_VENDOR_TPM_TYPE 1: TPM 2.0
 *  TPM_PT_MODES: BIT 0 SET (1): indicates that the TPM is designed to
 *      comply with all of the FIPS 140-2 requirements at Level 1 or higher.
 *   TPM_PT_FIRMWARE_VERSION_2: ST Internal Additional Version
 */
int wolfTPM2_ParseCapabilities(WOLFTPM2_CAPS* caps,
    TPML_TAGGED_TPM_PROPERTY* props)
{
    int rc = 0;
    word32 i, val, len;

    for (i=0; i<props->count && i<MAX_TPM_PROPERTIES; i++) {
        val = props->tpmProperty[i].value;
        switch (props->tpmProperty[i].property) {
            case TPM_PT_MANUFACTURER:
                if ((val >> 8) == 0x494658U) { /* "IFX" */
                    caps->mfg = TPM_MFG_INFINEON;
                }
                else if ((val >> 8) == 0x53544DU) { /* "STM" */
                    caps->mfg = TPM_MFG_STM;
                    caps->req_wait_state = 1;
                }
                else if (val == 0x4D434850U) { /* "MCHP" */
                    caps->mfg = TPM_MFG_MCHP;
                    caps->req_wait_state = 1;
                }
                else if (val == 0x4E544300U) { /* "NTC" */
                    caps->mfg = TPM_MFG_NUVOTON;
                    caps->req_wait_state = 1;
                }
                else if (val == 0x4E545A00U) { /* "NTZ" */
                    caps->mfg = TPM_MFG_NATIONTECH;
                    caps->req_wait_state = 1;
                }
                else if (val == 0x5345414CU) { /* "SEAL" */
                    caps->mfg = TPM_MFG_SEALSQ;
                    caps->req_wait_state = 1;
                }
                else if (val == 0x4D534654U) { /* "MSFT" */
                    /* Microsoft TPM 2.0 reference implementation, used by
                     * firmware TPMs rather than discrete parts (e.g. the
                     * OP-TEE fTPM on NVIDIA Jetson, vendor "SSE fTPM"). The
                     * vendor string, not this, identifies the platform.
                     * No wait state: kernel driver, not a TIS bus. */
                    caps->mfg = TPM_MFG_MSFT;
                }
                else {
                    /* nothing to do */
                }
                val = TPM2_Packet_SwapU32(val); /* swap for little endian */
                (void)XMEMCPY(&caps->mfgStr, &val, sizeof(UINT32));
                break;
            case TPM_PT_VENDOR_STRING_1:
            case TPM_PT_VENDOR_STRING_2:
            case TPM_PT_VENDOR_STRING_3:
            case TPM_PT_VENDOR_STRING_4:
                if (val == 0x46495053U) { /* "FIPS" */
                    caps->fips140_2 = 1;
                }
                val = TPM2_Packet_SwapU32(val); /* swap for little endian */
                /* Offset by property, not string length: a chunk starting
                 * with a zero byte would let the next one overwrite it */
                len = (word32)(props->tpmProperty[i].property -
                    TPM_PT_VENDOR_STRING_1) * (word32)sizeof(UINT32);
                if (len + sizeof(UINT32) < sizeof(caps->vendorStr)) {
                    (void)XMEMCPY(&caps->vendorStr[len], &val, sizeof(UINT32));
                }
                break;
            case TPM_PT_VENDOR_TPM_TYPE:
                caps->tpmType = val;
                break;
            case TPM_PT_FIRMWARE_VERSION_1:
                caps->fwVerMajor = (word16)(val >> 16);
                caps->fwVerMinor = (word16)(val & 0xFFFFU);
                break;
            case TPM_PT_FIRMWARE_VERSION_2:
                if (caps->mfg == TPM_MFG_INFINEON) {
                    caps->fwVerVendor = val >> 8;
                    caps->cc_eal4 = ((val & 0x00000002U) == 0U) ? 1U : 0U;
                }
                else {
                    caps->fwVerVendor = val;
                }
                break;
            case TPM_PT_MODES:
                /* Authoritative where reported (spec 1.38+): overrides a
                 * "FIPS" vendor string chunk, which only older parts need */
                caps->fips140_2 =
                    ((val & TPMA_MODES_FIPS_140_2) != 0U) ? 1U : 0U;
                caps->fips140_3 =
                    ((val & TPMA_MODES_FIPS_140_3) != 0U) ? 1U : 0U;
                break;
            default:
                /* no other value is handled */
                break;
        }
    }
    return rc;
}

#ifdef WOLFTPM_IFX_FW_UPGRADE
static int tpm2_ifx_cap_vendor_get(WOLFTPM2_CAPS* cap, uint32_t property,
    uint8_t* val, size_t valSz)
{
    int rc;
    GetCapability_In  in;
    GetCapability_Out out;

    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_VENDOR_PROPERTY;
    in.property = property;
    in.propertyCount = 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc == TPM_RC_SUCCESS) {
        TPM2B_MAX_BUFFER* buf = &out.capabilityData.data.vendor;
        uint16_t val16;
        uint32_t val32;
        /* 4 bytes=count + 2 bytes=len + vendor value */
        if ((size_t)buf->size >= 6U + valSz && buf->buffer[3] == 1U &&
                buf->buffer[5] == valSz) {
            (void)XMEMCPY(val, &buf->buffer[6], valSz);
            if (valSz == 2U) {
                (void)XMEMCPY(&val16, val, sizeof(val16));
                val16 = be16_to_cpu(val16);
                (void)XMEMCPY(val, &val16, sizeof(val16));
            }
            else if (valSz == 4U) {
                (void)XMEMCPY(&val32, val, sizeof(val32));
                val32 = be32_to_cpu(val32);
                (void)XMEMCPY(val, &val32, sizeof(val32));
            }
            else {
                /* nothing to do */
            }
        }
    }
    else {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_GetCapability vendor prop 0x%x failed 0x%x: %s\n",
            property, rc, TPM2_GetRCString(rc));
    #endif
    }
    (void)cap;
    return rc;
}
#endif

#if defined(WOLFTPM_FIRMWARE_UPGRADE) && defined(WOLFTPM_IFX_FW_UPGRADE_TPM12)
#define TPM_PT_VENDOR_FIX_SMLI2 0x80000001U

/* TPM 2.0 mode: vendor property holding the field upgrade information */
static int tpm2_ifx12_info_cap(TPM2_IFX_FU_INFO* info)
{
    int rc;
    GetCapability_In  in;
    GetCapability_Out out;
    TPM2B_MAX_BUFFER* buf;
    TPM2_Packet packet;
    UINT32 count = 0;
    UINT16 len = 0;

    (void)XMEMSET(info, 0, sizeof(*info));
    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_VENDOR_PROPERTY;
    in.property = TPM_PT_VENDOR_FIX_SMLI2;
    in.propertyCount = 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc == TPM_RC_SUCCESS) {
        buf = &out.capabilityData.data.vendor;
        TPM2_Packet_InitBuf(&packet, buf->buffer, (int)buf->size);
        packet.pos = 0; /* no command header */
        TPM2_Packet_ParseU32(&packet, &count);
        TPM2_Packet_ParseU16(&packet, &len);
        if (packet.overflow != 0U || count != 1U ||
                (int)len > packet.size - packet.pos) {
            rc = TPM_RC_SIZE;
        }
        else {
            rc = TPM2_IFX_ParseFieldUpgradeInfo(&buf->buffer[packet.pos],
                (int)len, info);
        }
    }
    return rc;
}
#endif

static int wolfTPM2_GetCapabilities_NoDev(WOLFTPM2_CAPS* cap)
{
    int rc;
    GetCapability_In  in;
    GetCapability_Out out;

    if (cap == NULL) {
        return BAD_FUNC_ARG;
    }

    /* clear caps */
    (void)XMEMSET(cap, 0, sizeof(WOLFTPM2_CAPS));

    /* Get Capabilities TPM_PT_MANUFACTURER thru TPM_PT_FIRMWARE_VERSION_2 */
    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_TPM_PROPERTIES;
    in.property = TPM_PT_MANUFACTURER;
    in.propertyCount = 8;
    rc = TPM2_GetCapability(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_GetCapability manufacture failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    #endif
        return rc;
    }
    rc = wolfTPM2_ParseCapabilities(cap, &out.capabilityData.data.tpmProperties);
    if (rc != 0) {
        return rc;
    }

    /* Get Capability TPM_PT_MODES */
    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_TPM_PROPERTIES;
    in.property = TPM_PT_MODES;
    in.propertyCount = 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_GetCapability modes failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    #endif
        return rc;
    }
    rc = wolfTPM2_ParseCapabilities(cap, &out.capabilityData.data.tpmProperties);

#ifdef WOLFTPM_IFX_FW_UPGRADE
    /* Get vendor specific information. These properties only exist on
     * Infineon parts - probing them on another manufacturer's TPM just
     * produces misleading TPM_RC_VALUE errors. */
    if (rc == 0 && cap->mfg == TPM_MFG_INFINEON) {
        int rc_ifx;
        rc_ifx = tpm2_ifx_cap_vendor_get(cap, TPM_PT_VENDOR_FIX_FU_OPERATION_MODE,
            &cap->opMode, sizeof(cap->opMode));
        if (rc_ifx == 0) {
            rc_ifx = tpm2_ifx_cap_vendor_get(cap, TPM_PT_VENDOR_FIX_FU_KEYGROUP_ID,
                (uint8_t*)&cap->keyGroupId, sizeof(cap->keyGroupId));
        }
        if (rc_ifx == 0) {
            rc_ifx = tpm2_ifx_cap_vendor_get(cap, TPM_PT_VENDOR_FIX_FU_COUNTER,
                (uint8_t*)&cap->fwCounter, sizeof(cap->fwCounter));
        }
        if (rc_ifx == 0) {
            rc_ifx = tpm2_ifx_cap_vendor_get(cap, TPM_PT_VENDOR_FIX_FU_COUNTER_SAME,
                (uint8_t*)&cap->fwCounterSame, sizeof(cap->fwCounterSame));
        }
        if (rc_ifx != 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Error getting Infineon vendor capabilities 0x%x: %s\n",
                rc_ifx, TPM2_GetRCString(rc_ifx));
        #endif
        }
    }
#endif
#if defined(WOLFTPM_FIRMWARE_UPGRADE) && defined(WOLFTPM_IFX_FW_UPGRADE_TPM12)
    if (rc == 0 && cap->mfg == TPM_MFG_INFINEON) {
        TPM2_IFX_FU_INFO ifxInfo;
        if (tpm2_ifx12_info_cap(&ifxInfo) == TPM_RC_SUCCESS) {
            cap->fwCounter = ifxInfo.fwCounter;
        }
    }
#endif

    return rc;
}

int wolfTPM2_GetCapabilities(WOLFTPM2_DEV* dev, WOLFTPM2_CAPS* caps)
{
    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    return wolfTPM2_GetCapabilities_NoDev(caps);
}

/* Report whether the TPM implements the given algorithm.
 * Returns TPM_RC_SUCCESS with *isSupported set to 1 (supported) or 0 (not
 * supported); on any failure a non-zero rc is returned and *isSupported is set
 * to 0 so a caller that ignores the rc fails closed.
 * Delegates to TPM2_IsAlgSupported(); dev is validated but unused. */
int wolfTPM2_IsAlgSupported(WOLFTPM2_DEV* dev, TPM_ALG_ID alg, int* isSupported)
{
    if (isSupported == NULL) {
        return BAD_FUNC_ARG;
    }
    /* fail closed: never leave the out-param indicating "supported" on error */
    *isSupported = 0;
    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }
    return TPM2_IsAlgSupported(alg, isSupported);
}

int wolfTPM2_GetHandles(TPM_HANDLE handle, TPML_HANDLE* handles)
{
    int rc;
    GetCapability_In  in;
    GetCapability_Out out;
#ifdef DEBUG_WOLFTPM
    UINT32 i;
#endif

    /* Get Capability TPM_CAP_HANDLES */
    (void)XMEMSET(&in, 0, sizeof(in));
    in.capability = TPM_CAP_HANDLES;
    in.property = handle;
    in.propertyCount = MAX_CAP_HANDLES;
    (void)XMEMSET(&out, 0, sizeof(out));
    if (handles != NULL) {
        (void)XMEMSET(handles, 0, sizeof(TPML_HANDLE));
    }
    rc = TPM2_GetCapability(&in, &out);
    /* The response selects which capability member was filled in. TPM_RC_SIZE
     * is also a valid handle count, so it cannot be returned. */
    if (rc == TPM_RC_SIZE || (rc == TPM_RC_SUCCESS &&
            out.capabilityData.capability != TPM_CAP_HANDLES)) {
        rc = BUFFER_E;
    }
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_GetCapability handles failed 0x%x: %s\n", rc,
            TPM2_GetRCString(rc));
    #endif
        return rc;
    }
    if (handles != NULL) {
        /* optionally return handles count/list */
        (void)XMEMCPY(handles, &out.capabilityData.data.handles,
            sizeof(TPML_HANDLE));
    }
#ifdef DEBUG_WOLFTPM
    printf("Handles Cap: Start 0x%x, Count %d\n", handle,
        out.capabilityData.data.handles.count);
    for (i=0; i<out.capabilityData.data.handles.count; i++) {
        printf("\tHandle 0x%x\n", out.capabilityData.data.handles.handle[i]);
    }
#endif
    return (int)out.capabilityData.data.handles.count;
}

#ifdef WOLFTPM_SPDM
/* --- SPDM Secure Session Wrapper API ---
 *
 * These functions provide a high-level interface to wolfSPDM.
 * All SPDM protocol logic is implemented in the wolfSPDM library.
 */

int wolfTPM2_SpdmInit(WOLFTPM2_DEV* dev)
{
    int rc;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Already initialized (e.g., by auto-SPDM in wolfTPM2_Init) */
    if (dev->spdmCtx != NULL) {
        return TPM_RC_SUCCESS;
    }

    /* Initialize inline SPDM context */
    rc = wolfTPM2_SPDM_InitCtx(&dev->spdmCtxData, NULL, NULL);
    if (rc != 0) {
        return rc;
    }

    rc = wolfTPM2_SPDM_SetTPMCtx(&dev->spdmCtxData, &dev->ctx);
    if (rc != 0) {
        wolfTPM2_SPDM_FreeCtx(&dev->spdmCtxData);
        return rc;
    }

    dev->spdmCtx = &dev->spdmCtxData;
    dev->ctx.spdmCtx = dev->spdmCtx;

    return TPM_RC_SUCCESS;
}

/* Validate SPDM context chain is fully initialized */
#define WOLFTPM2_SPDM_CHECK_CTX(dev) \
    if ((dev) == NULL || (dev)->spdmCtx == NULL || \
            (dev)->spdmCtx->spdmCtx == NULL) { \
        return BAD_FUNC_ARG; \
    }

int wolfTPM2_SpdmConnect(WOLFTPM2_DEV* dev)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Connect(dev->spdmCtx->spdmCtx);
}

int wolfTPM2_SpdmIsConnected(WOLFTPM2_DEV* dev)
{
    if (dev == NULL || dev->spdmCtx == NULL || dev->spdmCtx->spdmCtx == NULL) {
        return 0;
    }
    return wolfSPDM_IsConnected(dev->spdmCtx->spdmCtx);
}

word32 wolfTPM2_SpdmGetSessionId(WOLFTPM2_DEV* dev)
{
    if (dev == NULL || dev->spdmCtx == NULL || dev->spdmCtx->spdmCtx == NULL) {
        return 0;
    }
    return wolfSPDM_GetSessionId(dev->spdmCtx->spdmCtx);
}

int wolfTPM2_GetCapability_SPDMSessionInfo(WOLFTPM2_DEV* dev,
    TPML_SPDM_SESSION_INFO* spdmSessionInfo)
{
    int rc;
    GetCapability_In in;
    GetCapability_Out out;

    if (dev == NULL || spdmSessionInfo == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_SPDM_SESSION_INFO;
    in.property = 0; /* must be 0 per Part 3 */
    /* This capability describes the current SPDM session only. */
    in.propertyCount = 1;

    rc = TPM2_GetCapability(&in, &out);
    if (rc == TPM_RC_SUCCESS) {
        if (out.capabilityData.capability == TPM_CAP_SPDM_SESSION_INFO) {
            (void)XMEMCPY(spdmSessionInfo,
                &out.capabilityData.data.spdmSessionInfo,
                sizeof(*spdmSessionInfo));
        }
        else {
            rc = TPM_RC_VALUE;
        }
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("wolfTPM2_GetCapability_SPDMSessionInfo failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

int wolfTPM2_SpdmDisconnect(WOLFTPM2_DEV* dev)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Disconnect(dev->spdmCtx->spdmCtx);
}

int wolfTPM2_SpdmGetVersion(WOLFTPM2_DEV* dev)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_GetVersion(dev->spdmCtx->spdmCtx);
}

int wolfTPM2_SpdmCleanup(WOLFTPM2_DEV* dev)
{
    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }
    if (dev->spdmCtx != NULL) {
        wolfTPM2_SPDM_FreeCtx(dev->spdmCtx);
        dev->spdmCtx = NULL;
        dev->ctx.spdmCtx = NULL;
    }
    return TPM_RC_SUCCESS;
}

#ifdef WOLFTPM_SPDM_TCG
/* Shared TCG SPDM functions */

int wolfTPM2_SpdmSetResponderPubKey(WOLFTPM2_DEV* dev,
    const byte* pubKey, word32 pubKeySz)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_SetResponderPubKey(dev->spdmCtx->spdmCtx,
        pubKey, pubKeySz);
}

int wolfTPM2_SpdmGetPubKey(WOLFTPM2_DEV* dev, byte* pubKey, word32* pubKeySz)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_TCG_GetPubKey(dev->spdmCtx->spdmCtx, pubKey, pubKeySz);
}
#endif /* WOLFTPM_SPDM_TCG */

#ifdef WOLFTPM_SPDM_TCG
/* wolfSPDM does not sign with an identity key without timing resistance */
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    defined(ECC_TIMING_RESISTANT)
static int wolfTPM2_SpdmGenerateRequesterKey(WOLFTPM2_DEV* dev)
{
    ecc_key key;
    WC_RNG rng;
    TPMT_PUBLIC pub;
    TPM2_Packet packet;
    byte privKey[WOLFSPDM_ECC_KEY_SIZE];
    byte rawPubKey[WOLFSPDM_ECC_POINT_SIZE];
    byte tpmtPub[120];
    word32 privKeySz = (word32)sizeof(privKey);
    word32 xSz = WOLFSPDM_ECC_KEY_SIZE;
    word32 ySz = WOLFSPDM_ECC_KEY_SIZE;
    int keyInit = 0;
    int rngInit = 0;
    int rc;

    (void)XMEMSET(&key, 0, sizeof(key));
    (void)XMEMSET(&rng, 0, sizeof(rng));
    (void)XMEMSET(&pub, 0, sizeof(pub));
    (void)XMEMSET(&packet, 0, sizeof(packet));
    rc = wc_InitRng(&rng);
    if (rc == TPM_RC_SUCCESS) {
        rngInit = 1;
        rc = wc_ecc_init(&key);
    }
    if (rc == TPM_RC_SUCCESS) {
        keyInit = 1;
        rc = wc_ecc_make_key_ex(&rng, WOLFSPDM_ECC_KEY_SIZE, &key,
            ECC_SECP384R1);
    }
    if (rc == TPM_RC_SUCCESS) {
        PRIVATE_KEY_UNLOCK();
        rc = wc_ecc_export_private_only(&key, privKey, &privKeySz);
        PRIVATE_KEY_LOCK();
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wc_ecc_export_public_raw(&key, rawPubKey, &xSz,
            rawPubKey + WOLFSPDM_ECC_KEY_SIZE, &ySz);
    }
    if (rc == TPM_RC_SUCCESS) {
        pub.type = TPM_ALG_ECC;
        pub.nameAlg = TPM_ALG_SHA384;
        pub.objectAttributes = TPMA_OBJECT_sign;
        pub.parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
        pub.parameters.eccDetail.scheme.scheme = TPM_ALG_ECDSA;
        pub.parameters.eccDetail.scheme.details.ecdsa.hashAlg = TPM_ALG_SHA384;
        pub.parameters.eccDetail.curveID = TPM_ECC_NIST_P384;
        pub.parameters.eccDetail.kdf.scheme = TPM_ALG_NULL;
        pub.unique.ecc.x.size = (UINT16)xSz;
        pub.unique.ecc.y.size = (UINT16)ySz;
        (void)XMEMCPY(pub.unique.ecc.x.buffer, rawPubKey, xSz);
        (void)XMEMCPY(pub.unique.ecc.y.buffer,
            rawPubKey + WOLFSPDM_ECC_KEY_SIZE,
            ySz);
        packet.buf = tpmtPub;
        packet.size = (int)sizeof(tpmtPub);
        TPM2_Packet_AppendPublicArea(&packet, &pub);
        if (packet.overflow != 0U) {
            rc = BUFFER_E;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfSPDM_SetRequesterKeyPair(dev->spdmCtx->spdmCtx,
            privKey, privKeySz, rawPubKey, (word32)sizeof(rawPubKey));
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfSPDM_SetRequesterKeyTPMT(dev->spdmCtx->spdmCtx,
            tpmtPub, (word32)packet.pos);
    }

    if (keyInit != 0) {
        (void)wc_ecc_free(&key);
    }
    if (rngInit != 0) {
        (void)wc_FreeRng(&rng);
    }
    TPM2_ForceZero(privKey, sizeof(privKey));
    TPM2_ForceZero(&key, sizeof(key));
    TPM2_ForceZero(&rng, sizeof(rng));
    return rc;
}
#endif

static int wolfTPM2_SpdmConnectIdentityMode(WOLFTPM2_DEV* dev,
    WOLFSPDM_MODE mode,
    const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz)
{
    int rc;

    if (dev == NULL || dev->spdmCtx == NULL ||
        dev->spdmCtx->spdmCtx == NULL ||
        (reqPubKey == NULL) != (reqPubKeySz == 0U) ||
        (reqPrivKey == NULL) != (reqPrivKeySz == 0U) ||
        (reqPubKey == NULL) != (reqPrivKey == NULL)) {
        return BAD_FUNC_ARG;
    }

    /* Auto-set TIS I/O callback if not already configured by caller */
    rc = wolfTPM2_SPDM_SetTisIO(dev->spdmCtx);
    if (rc != 0 && rc != NOT_COMPILED_IN) {
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    wolfSPDM_SetDebug(dev->spdmCtx->spdmCtx, 1);
#endif

    /* Select protocol behavior before configuring requester credentials. */
    rc = wolfSPDM_SetMode(dev->spdmCtx->spdmCtx, mode);
    if (rc != 0) {
        return rc;
    }

    /* Set requester key pair if provided (for mutual authentication) */
    if (reqPrivKey != NULL && reqPrivKeySz > 0U &&
        reqPubKey != NULL && reqPubKeySz > 0U) {
        /* Parse TPMT_PUBLIC to extract raw X||Y ECC point */
        TPM2_Packet pktPub;
        TPMT_PUBLIC pub;
        byte rawPubKey[WOLFSPDM_ECC_POINT_SIZE];
        UINT16 wireSize;

        (void)XMEMSET(&pub, 0, sizeof(pub));
        pktPub.buf = (byte*)reqPubKey;
        pktPub.pos = 0;
        pktPub.size = (int)reqPubKeySz;
        pktPub.overflow = 0;

        TPM2_Packet_ParseU16(&pktPub, &pub.type);
        TPM2_Packet_ParseU16(&pktPub, &pub.nameAlg);
        TPM2_Packet_ParseU32(&pktPub, &pub.objectAttributes);
        wireSize = 0;
        TPM2_Packet_ParseU16(&pktPub, &wireSize);
        pub.authPolicy.size = wireSize;
        if (pub.authPolicy.size >
                (UINT16)sizeof(pub.authPolicy.buffer)) {
            pub.authPolicy.size =
                (UINT16)sizeof(pub.authPolicy.buffer);
        }
        TPM2_Packet_ParseBytes(&pktPub, pub.authPolicy.buffer,
            pub.authPolicy.size);
        if (wireSize > pub.authPolicy.size) {
            TPM2_Packet_ParseBytes(&pktPub, NULL,
                (UINT32)wireSize - pub.authPolicy.size);
        }
        TPM2_Packet_ParsePublicParms(&pktPub, pub.type, &pub.parameters);
        TPM2_Packet_ParseEccPoint(&pktPub, &pub.unique.ecc);

        if (pktPub.overflow != 0U || pktPub.pos != pktPub.size ||
            pub.type != TPM_ALG_ECC ||
            pub.parameters.eccDetail.curveID != TPM_ECC_NIST_P384 ||
            pub.unique.ecc.x.size != (UINT16)WOLFSPDM_ECC_KEY_SIZE ||
            pub.unique.ecc.y.size != (UINT16)WOLFSPDM_ECC_KEY_SIZE) {
            return BAD_FUNC_ARG;
        }

        (void)XMEMCPY(rawPubKey, pub.unique.ecc.x.buffer,
            WOLFSPDM_ECC_KEY_SIZE);
        (void)XMEMCPY(rawPubKey + WOLFSPDM_ECC_KEY_SIZE,
            pub.unique.ecc.y.buffer, WOLFSPDM_ECC_KEY_SIZE);
        rc = wolfSPDM_SetRequesterKeyPair(dev->spdmCtx->spdmCtx,
            reqPrivKey, reqPrivKeySz, rawPubKey, (word32)sizeof(rawPubKey));
        if (rc != 0) {
            return rc;
        }
        /* Also store the full TPMT_PUBLIC for GIVE_PUB step */
        rc = wolfSPDM_SetRequesterKeyTPMT(dev->spdmCtx->spdmCtx,
            reqPubKey, reqPubKeySz);
        if (rc != 0) {
            return rc;
        }
    }
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    defined(ECC_TIMING_RESISTANT)
    else {
        rc = wolfTPM2_SpdmGenerateRequesterKey(dev);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
    }
#endif /* !WOLFTPM2_NO_WOLFCRYPT && HAVE_ECC && ECC_TIMING_RESISTANT */

    /* Perform the selected TCG SPDM handshake. */
    return wolfSPDM_Connect(dev->spdmCtx->spdmCtx);
}
#endif /* WOLFTPM_SPDM_TCG */

#ifdef WOLFSPDM_NUVOTON
/* Nuvoton-specific SPDM functions */

int wolfTPM2_SpdmSetNuvotonMode(WOLFTPM2_DEV* dev)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_SetMode(dev->spdmCtx->spdmCtx, WOLFSPDM_MODE_NUVOTON);
}

int wolfTPM2_SpdmEnable(WOLFTPM2_DEV* dev)
{
    int rc;
    TPM2_AUTH_SESSION saveSess;
    if (dev == NULL || dev->spdmCtx == NULL) {
        return BAD_FUNC_ARG;
    }
    /* Save session[0] — NTC2_PreConfig requires platform auth which
     * overwrites any existing HMAC/parameter-encryption session. */
    (void)XMEMCPY(&saveSess, &dev->session[0], sizeof(saveSess));
    rc = wolfTPM2_SetAuthPassword(dev, 0, NULL);
    if (rc == 0) {
        rc = wolfTPM2_SPDM_Enable(dev->spdmCtx);
    }
    /* Restore previous session[0] state and clear the stack copy */
    (void)XMEMCPY(&dev->session[0], &saveSess, sizeof(dev->session[0]));
    TPM2_ForceZero(&saveSess, sizeof(saveSess));
    return rc;
}

int wolfTPM2_SpdmDisable(WOLFTPM2_DEV* dev)
{
    int rc;
    TPM2_AUTH_SESSION saveSess;
    if (dev == NULL || dev->spdmCtx == NULL) {
        return BAD_FUNC_ARG;
    }
    /* Save session[0] — NTC2_PreConfig requires platform auth which
     * overwrites any existing HMAC/parameter-encryption session. */
    (void)XMEMCPY(&saveSess, &dev->session[0], sizeof(saveSess));
    rc = wolfTPM2_SetAuthPassword(dev, 0, NULL);
    if (rc == 0) {
        rc = wolfTPM2_SPDM_Disable(dev->spdmCtx);
    }
    /* Restore previous session[0] state and clear the stack copy */
    (void)XMEMCPY(&dev->session[0], &saveSess, sizeof(dev->session[0]));
    TPM2_ForceZero(&saveSess, sizeof(saveSess));
    return rc;
}

int wolfTPM2_SpdmGetStatus(WOLFTPM2_DEV* dev, WOLFSPDM_NUVOTON_STATUS* status)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Nuvoton_GetStatus(dev->spdmCtx->spdmCtx, status);
}

int wolfTPM2_SpdmSetOnlyMode(WOLFTPM2_DEV* dev, int lock)
{
    int rc;
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    rc = wolfSPDM_Nuvoton_SetOnlyMode(dev->spdmCtx->spdmCtx, lock);
    if (rc == WOLFSPDM_SUCCESS) {
        dev->spdmCtx->spdmOnlyLocked = lock;
    }
    return rc;
}

int wolfTPM2_SpdmConnectNuvoton(WOLFTPM2_DEV* dev,
    const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz)
{
    return wolfTPM2_SpdmConnectIdentityMode(dev, WOLFSPDM_MODE_NUVOTON,
        reqPubKey, reqPubKeySz, reqPrivKey, reqPrivKeySz);
}

#endif /* WOLFSPDM_NUVOTON */

#ifdef WOLFSPDM_NATIONS
/* Nations Technology NS350 SPDM functions */

int wolfTPM2_SpdmSetNationsMode(WOLFTPM2_DEV* dev)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_SetMode(dev->spdmCtx->spdmCtx, WOLFSPDM_MODE_NATIONS);
}

int wolfTPM2_SpdmConnectNations(WOLFTPM2_DEV* dev,
    const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz)
{
    return wolfTPM2_SpdmConnectIdentityMode(dev, WOLFSPDM_MODE_NATIONS,
        reqPubKey, reqPubKeySz, reqPrivKey, reqPrivKeySz);
}

int wolfTPM2_SpdmNationsIdentityKeySet(WOLFTPM2_DEV* dev, int set)
{
    int rc;
    Nations_IdentityKeySet_In in;
    TPM2_AUTH_SESSION saveSess;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Mutual exclusion: TPM enforces this by returning TPM_RC_VALUE if PSK
     * is provisioned. The error message helps users understand the failure. */

    /* Save session[0] — platform auth setup overwrites any existing
     * HMAC/parameter-encryption session. */
    (void)XMEMCPY(&saveSess, &dev->session[0], sizeof(saveSess));

    /* Set platform auth (empty password) with no continueSession.
     * NS350 requires sessionAttributes=0x00, not 0x01 (continueSession). */
    rc = wolfTPM2_SetAuthPassword(dev, 0, NULL);
    if (rc == 0) {
        dev->session[0].sessionAttributes = 0;

        (void)XMEMSET(&in, 0, sizeof(in));
        in.authHandle = TPM_RH_PLATFORM;
        if (set != 0) {
            in.configuration = 1;
        }

        rc = TPM2_Nations_IdentityKeySet(&in);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("Nations IdentityKeySet(%d) failed: 0x%x: %s\n",
                set, rc, TPM2_GetRCString(rc));
        #endif
        }
    }

    /* Restore previous session[0] state and clear the stack copy */
    (void)XMEMCPY(&dev->session[0], &saveSess, sizeof(dev->session[0]));
    TPM2_ForceZero(&saveSess, sizeof(saveSess));

    return rc;
}

int wolfTPM2_SpdmNationsGetStatus(WOLFTPM2_DEV* dev,
    WOLFSPDM_NATIONS_STATUS* status)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Nations_GetStatus(dev->spdmCtx->spdmCtx, status);
}

int wolfTPM2_SpdmNationsSetOnlyMode(WOLFTPM2_DEV* dev, int lock)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Nations_SetOnlyMode(dev->spdmCtx->spdmCtx, lock);
}

int wolfTPM2_SpdmNationsPskSet(WOLFTPM2_DEV* dev,
    const byte* psk, word32 pskSz)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Nations_PskSet(dev->spdmCtx->spdmCtx, psk, pskSz);
}

int wolfTPM2_SpdmNationsPskClear(WOLFTPM2_DEV* dev,
    const byte* clearAuth, word32 clearAuthSz)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Nations_PskClear(dev->spdmCtx->spdmCtx,
        clearAuth, clearAuthSz);
}

#endif /* WOLFSPDM_NATIONS */

#ifdef WOLFSPDM_INFINEON
/* Infineon controls are a thin adapter over the shared TCG and PSK code. */

int wolfTPM2_SpdmConnectInfineonTcg(WOLFTPM2_DEV* dev,
    const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz)
{
    return wolfTPM2_SpdmConnectIdentityMode(dev, WOLFSPDM_MODE_TCG,
        reqPubKey, reqPubKeySz, reqPrivKey, reqPrivKeySz);
}

int wolfTPM2_SpdmSetInfineonMode(WOLFTPM2_DEV* dev)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
#ifdef WOLFTPM_SPDM_PSK
    /* Preserve the original PSK provisioning entry point. */
    return wolfSPDM_SetMode(dev->spdmCtx->spdmCtx, WOLFSPDM_MODE_PSK);
#else
    return WOLFSPDM_E_NOT_AVAILABLE;
#endif
}

int wolfTPM2_SpdmInfineonGetStatus(WOLFTPM2_DEV* dev,
    WOLFSPDM_INFINEON_STATUS* status)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Infineon_GetStatus(dev->spdmCtx->spdmCtx, status);
}

int wolfTPM2_SpdmInfineonSetOnlyMode(WOLFTPM2_DEV* dev, int lock)
{
    WOLFTPM2_SPDM_CHECK_CTX(dev);
    return wolfSPDM_Infineon_SetOnlyMode(dev->spdmCtx->spdmCtx, lock);
}

int wolfTPM2_SpdmInfineonEnable(WOLFTPM2_DEV* dev, int enable, int lock)
{
    int rc;
    int defaultAuth = 0;
    SetCapability_In in;
    TPM2_AUTH_SESSION saveSess;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }
    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&saveSess, 0, sizeof(saveSess));
    /* Honor the caller's platform password or authorization session. Only
     * an unused slot receives temporary empty-password authorization. */
    if (dev->session[0].sessionHandle == 0U) {
        defaultAuth = 1;
        (void)XMEMCPY(&saveSess, &dev->session[0], sizeof(saveSess));
        rc = wolfTPM2_SetAuthPassword(dev, 0, NULL);
    }
    else {
        rc = TPM2_SetSessionAuth(dev->session);
    }
    if (rc == 0) {
        in.authHandle = TPM_RH_PLATFORM;
        in.capability = TPM_CAP_CONFIGS;
        in.config.configuration = TPM_PT_CONFIG_SPDM_PSK;
        if (enable != 0) {
            in.config.enable = 1;
        }
        if (lock != 0) {
            in.config.lock = 1;
        }
        rc = TPM2_SetCapability(&in);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("Infineon SetCapability(SPDM_PSK en=%d lk=%d) failed: "
                "0x%x: %s\n", enable, lock, rc, TPM2_GetRCString(rc));
        #endif
        }
    }
    if (defaultAuth != 0) {
        (void)XMEMCPY(&dev->session[0], &saveSess, sizeof(saveSess));
    }
    TPM2_ForceZero(&saveSess, sizeof(saveSess));
    return rc;
}

#endif /* WOLFSPDM_INFINEON */

#ifdef WOLFTPM_SPDM_PSK
/* Spec-pure PSK handshake (DSP0274 PSK_EXCHANGE / PSK_FINISH). The
 * underlying state machine runs the standard messages - the mode enum
 * still uses the historical NATIONS_PSK name. */
int wolfTPM2_SpdmConnectPsk(WOLFTPM2_DEV* dev,
    const byte* psk, word32 pskSz,
    const byte* hint, word32 hintSz)
{
    int rc;

    if (dev == NULL || dev->spdmCtx == NULL || psk == NULL || pskSz == 0U) {
        return BAD_FUNC_ARG;
    }

    rc = wolfTPM2_SPDM_SetTisIO(dev->spdmCtx);
    if (rc != 0 && rc != NOT_COMPILED_IN) {
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    wolfSPDM_SetDebug(dev->spdmCtx->spdmCtx, 1);
#endif

    rc = wolfSPDM_SetMode(dev->spdmCtx->spdmCtx, WOLFSPDM_MODE_NATIONS_PSK);
    if (rc != 0) {
        return rc;
    }

    rc = wolfSPDM_SetPSK(dev->spdmCtx->spdmCtx, psk, pskSz, hint, hintSz);
    if (rc != 0) {
        return rc;
    }

    return wolfSPDM_Connect(dev->spdmCtx->spdmCtx);
}
#endif /* WOLFTPM_SPDM_PSK */

#endif /* WOLFTPM_SPDM */

int wolfTPM2_UnsetAuth(WOLFTPM2_DEV* dev, int index)
{
    TPM2_AUTH_SESSION* session;

    if (dev == NULL || index >= MAX_SESSION_NUM || index < 0) {
        return BAD_FUNC_ARG;
    }

    session = &dev->session[index];
    (void)XMEMSET(session, 0, sizeof(TPM2_AUTH_SESSION));

    return TPM2_SetSessionAuth(dev->session);
}

int wolfTPM2_UnsetAuthSession(WOLFTPM2_DEV* dev, int index,
    WOLFTPM2_SESSION* session)
{
    TPM2_AUTH_SESSION* devSession;

    if (dev == NULL || session == NULL ||
            index >= MAX_SESSION_NUM || index < 0) {
        return BAD_FUNC_ARG;
    }

    devSession = &dev->session[index];

    /* save off nonce from TPM to support continued use of session */
    (void)XMEMCPY(&session->nonceTPM, &devSession->nonceTPM,
        sizeof(TPM2B_NONCE));

    (void)XMEMSET(devSession, 0, sizeof(TPM2_AUTH_SESSION));

    return TPM2_SetSessionAuth(dev->session);
}

int wolfTPM2_SetAuth(WOLFTPM2_DEV* dev, int index,
    TPM_HANDLE sessionHandle, const TPM2B_AUTH* auth,
    TPMA_SESSION sessionAttributes, const TPM2B_NAME* name)
{
    TPM2_AUTH_SESSION* session;

    if (dev == NULL || index >= MAX_SESSION_NUM || index < 0) {
        return BAD_FUNC_ARG;
    }

    session = &dev->session[index];

  #ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Session %d: Edit\n", index);
    printf("\tHandle 0x%x -> 0x%x\n", session->sessionHandle, sessionHandle);
    printf("\tAttributes 0x%x -> 0x%x\n", session->sessionAttributes,
        sessionAttributes);
    if (auth != NULL) {
        printf("\tAuth Sz %d -> %d\n", session->auth.size, auth->size);
    #ifdef WOLFTPM_DEBUG_SECRETS
        TPM2_PrintBin(session->auth.buffer, session->auth.size);
        TPM2_PrintBin(auth->buffer, auth->size);
    #endif
    }
    if (name != NULL) {
        printf("\tName Sz %d -> %d\n", session->name.size, name->size);
        TPM2_PrintBin(session->name.name, session->name.size);
        TPM2_PrintBin(name->name, name->size);
    }
#endif

    /* Validate bounds before mutating session state so that an oversized
     * auth value doesn't leave the session with an invalid auth.size that
     * subsequent code paths could read past the buffer end. */
    if ((auth != NULL && auth->size > sizeof(session->auth.buffer)) ||
            (name != NULL && name->size > sizeof(session->name.name))) {
        return BUFFER_E;
    }
    (void)XMEMSET(session, 0, sizeof(TPM2_AUTH_SESSION));
    session->sessionHandle = sessionHandle;
    session->sessionAttributes = sessionAttributes;
    if (auth != NULL) {
        session->auth.size = auth->size;
        (void)XMEMCPY(session->auth.buffer, auth->buffer, session->auth.size);
    }
    if (name != NULL) {
        session->name.size = name->size;
        (void)XMEMCPY(session->name.name, name->name, session->name.size);
    }

    (void)TPM2_SetSessionAuth(dev->session);

    return TPM_RC_SUCCESS;
}

int wolfTPM2_SetAuthPassword(WOLFTPM2_DEV* dev, int index,
    const TPM2B_AUTH* auth)
{
    return wolfTPM2_SetAuth(dev, index, TPM_RS_PW, auth, 0, NULL);
}

int wolfTPM2_SetAuthHandle(WOLFTPM2_DEV* dev, int index,
    const WOLFTPM2_HANDLE* handle)
{
    const TPM2B_AUTH* auth = NULL;
    const TPM2B_NAME* name = NULL;
    if (dev == NULL || index < 0 || index >= MAX_SESSION_NUM) {
        return BAD_FUNC_ARG;
    }

    if (handle != NULL) {
        /* don't set auth for policy session, just name */
        if (handle->policyAuth != 0U) {
            TPM2_AUTH_SESSION* session = &dev->session[index];
            int authDigestSz = TPM2_GetHashDigestSize(session->authHash);
            word32 authSz;

            /* PolicyPassword sends the password the session already holds */
            if (session->policyPass != 0U &&
                    TPM2_IS_POLICY_SESSION(session->sessionHandle)) {
                if (handle->name.size > sizeof(session->name.name)) {
                    return BUFFER_E;
                }
                session->name.size = handle->name.size;
                (void)XMEMCPY(session->name.name, handle->name.name,
                    session->name.size);
                return TPM_RC_SUCCESS;
            }

            /* Validate bounds before reading caller data or mutating the
             * session so it isn't left inconsistent on BUFFER_E. */
            if (authDigestSz <= 0) {
                return BUFFER_E;
            }
            /* without a session key the authValue is the whole HMAC key */
            if (session->noSessionKey != 0U) {
                authDigestSz = 0;
            }
            if ((word32)authDigestSz >
                    (word32)sizeof(session->auth.buffer) ||
                handle->auth.size > (word32)sizeof(session->auth.buffer) -
                    (word32)authDigestSz ||
                handle->name.size > sizeof(session->name.name)) {
                return BUFFER_E;
            }
            authSz = (word32)authDigestSz + handle->auth.size;
        #ifdef WOLFTPM_DEBUG_VERBOSE
            printf("Session %d: Edit (PolicyAuth)\n", index);
            printf("\tHandle 0x%x (not touching)\n", session->sessionHandle);
            printf("\tPolicyAuth %d->%d\n",
                session->policyAuth, handle->policyAuth);
            printf("\tAuth Sz %d -> %u\n", session->auth.size,
                (unsigned int)authSz);
        #ifdef WOLFTPM_DEBUG_SECRETS
            TPM2_PrintBin(session->auth.buffer, session->auth.size);
            TPM2_PrintBin(handle->auth.buffer, handle->auth.size);
        #endif
            printf("\tName Sz %d -> %d\n", session->name.size, handle->name.size);
            TPM2_PrintBin(session->name.name, session->name.size);
            TPM2_PrintBin(handle->name.name, handle->name.size);
        #endif
            session->policyAuth = handle->policyAuth;
            session->auth.size = (word16)authSz;
            (void)XMEMMOVE(&session->auth.buffer[authDigestSz],
                handle->auth.buffer,
                handle->auth.size);
            if (authSz < sizeof(session->auth.buffer)) {
                TPM2_ForceZero(&session->auth.buffer[authSz],
                    sizeof(session->auth.buffer) - (size_t)authSz);
            }
            session->name.size = handle->name.size;
            (void)XMEMCPY(session->name.name, handle->name.name,
                session->name.size);
            return TPM_RC_SUCCESS;
        }
        auth = &handle->auth;
        name = &handle->name;
    }
    return wolfTPM2_SetAuth(dev, index, TPM_RS_PW, auth, 0, name);
}

/* A command that authorizes no handle needs only the Name of a policyAuth key,
 * which may have no policy session set. */
static int wolfTPM2_SetPubKeyHandle(WOLFTPM2_DEV* dev,
    const WOLFTPM2_HANDLE* handle)
{
    if (handle->policyAuth == 0U) {
        return wolfTPM2_SetAuthHandle(dev, 0, handle);
    }
    if (handle->name.size > sizeof(dev->session[0].name.name)) {
        return BUFFER_E;
    }
    wolfTPM2_CopyName(&dev->session[0].name, &handle->name);

    return TPM_RC_SUCCESS;
}

int wolfTPM2_SetAuthHandleName(WOLFTPM2_DEV* dev, int index,
    const WOLFTPM2_HANDLE* handle)
{
    const TPM2B_NAME* name = NULL;
    TPM2_AUTH_SESSION* session;

    if (dev == NULL || handle == NULL || index < 0 || index >= MAX_SESSION_NUM) {
        return BAD_FUNC_ARG;
    }

    name = &handle->name;
    session = &dev->session[index];

    /* Validate bounds before mutating persistent session state. */
    if (handle->auth.size > sizeof(session->auth.buffer) ||
            name->size > sizeof(session->name.name)) {
        return BUFFER_E;
    }
    if (handle->auth.size > 0U || session->sessionHandle == TPM_RS_PW ||
            (handle->policyPass != 0U && session->policyPass != 0U) ||
            (handle->policyAuth != 0U && session->policyAuth != 0U)) {
        if (session->sessionHandle != TPM_RS_PW &&
                (handle->policyAuth != 0U || handle->policyPass != 0U)) {
            int authDigestSz = TPM2_GetHashDigestSize(session->authHash);

            if (authDigestSz <= 0) {
                return BUFFER_E;
            }
            if (session->noSessionKey != 0U) {
                authDigestSz = 0;
            }
            if ((authDigestSz + (int)handle->auth.size) >
                    (int)sizeof(session->auth.buffer)) {
                return BUFFER_E;
            }
        }

        if (session->sessionHandle == TPM_RS_PW) {
            /* password based authentication */
            wolfTPM2_CopyAuth(&session->auth, &handle->auth);
        }
        else {
            if (handle->policyPass != 0U || handle->policyAuth != 0U) {
                /* HMAC key + policy password or policy auth value */
                int authDigestSz = TPM2_GetHashDigestSize(session->authHash);
                int totalSz;

                if (session->noSessionKey != 0U) {
                    authDigestSz = 0;
                }
                totalSz = authDigestSz + (int)handle->auth.size;
                session->auth.size = (UINT16)totalSz;
                (void)XMEMMOVE(&session->auth.buffer[authDigestSz],
                    handle->auth.buffer, handle->auth.size);
                if (session->auth.size < sizeof(session->auth.buffer)) {
                    TPM2_ForceZero(&session->auth.buffer[session->auth.size],
                        sizeof(session->auth.buffer) -
                            (size_t)session->auth.size);
                }
                if (handle->policyPass != 0U) {
                    session->policyPass = handle->policyPass;
                }
                else {
                    session->policyAuth = handle->policyAuth;
                }
            }
        }
    }
    session->name.size = name->size;
    (void)XMEMCPY(session->name.name, name->name, session->name.size);

    return TPM_RC_SUCCESS;
}

int wolfTPM2_SetAuthSession(WOLFTPM2_DEV* dev, int index,
    WOLFTPM2_SESSION* tpmSession, TPMA_SESSION sessionAttributes)
{
    int rc;

    if (dev == NULL || index < 0 || index >= MAX_SESSION_NUM) {
        return BAD_FUNC_ARG;
    }

    if (tpmSession == NULL) {
        /* clearing auth session */
        TPM2_ForceZero(&dev->session[index], sizeof(TPM2_AUTH_SESSION));
        return TPM_RC_SUCCESS;
    }

    if (!TPM2_IS_HMAC_SESSION(tpmSession->handle.hndl) &&
            !TPM2_IS_POLICY_SESSION(tpmSession->handle.hndl)) {
        return BAD_FUNC_ARG;
    }

    rc = wolfTPM2_SetAuth(dev, index, tpmSession->handle.hndl,
        &tpmSession->handle.auth, sessionAttributes, NULL);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_AUTH_SESSION* session = &dev->session[index];

        /* save off session attributes */
        tpmSession->sessionAttributes = sessionAttributes;

        /* Capture auth type */
        session->policyAuth = tpmSession->handle.policyAuth;
        session->policyPass = tpmSession->handle.policyPass;
        session->noSessionKey = tpmSession->handle.noSessionKey;

        /* Capture the bind auth pointer and the bind entity Name (set by
         * wolfTPM2_StartSession). Used by parameter encryption to tell whether
         * the session authorizes its own bind entity. */
        session->bind = tpmSession->bind;
        session->bindName.size = tpmSession->handle.name.size;
        if (session->bindName.size > (UINT16)sizeof(session->bindName.name)) {
            session->bindName.size = (UINT16)sizeof(session->bindName.name);
        }
        (void)XMEMCPY(session->bindName.name, tpmSession->handle.name.name,
            session->bindName.size);

        /* define the symmetric algorithm */
        session->authHash = tpmSession->authHash;
        (void)XMEMCPY(&session->symmetric, &tpmSession->handle.symmetric,
            sizeof(TPMT_SYM_DEF));

        /* Capture TPM provided nonce */
        session->nonceTPM.size = tpmSession->nonceTPM.size;
        if (session->nonceTPM.size > (UINT16)sizeof(session->nonceTPM.buffer)) {
            session->nonceTPM.size = (UINT16)sizeof(session->nonceTPM.buffer);
        }
        (void)XMEMCPY(session->nonceTPM.buffer, tpmSession->nonceTPM.buffer,
            session->nonceTPM.size);

    }
    return rc;
}

int wolfTPM2_SetSessionHandle(WOLFTPM2_DEV* dev, int index,
    WOLFTPM2_SESSION* tpmSession)
{
    TPM2_AUTH_SESSION* session;

    if (dev == NULL || index >= MAX_SESSION_NUM || index < 0) {
        return BAD_FUNC_ARG;
    }

    session = &dev->session[index];

    /* Set password handle unless TPM session is available */
    if (tpmSession == NULL) {
        TPM2_ForceZero(session, sizeof(TPM2_AUTH_SESSION));
        session->sessionHandle = TPM_RS_PW;
    }
    else {
        /* Validate bounds before mutating session state so the session
         * isn't left inconsistent on BUFFER_E. */
        if (tpmSession->handle.auth.size > sizeof(session->auth.buffer)) {
        #ifdef DEBUG_WOLFTPM
            printf("SetSessionHandle: auth size %d exceeds buffer %d\n",
                tpmSession->handle.auth.size,
                (int)sizeof(session->auth.buffer));
        #endif
            return BUFFER_E;
        }

        session->sessionHandle = tpmSession->handle.hndl;
        wolfTPM2_CopyAuth(&session->auth, &tpmSession->handle.auth);

        session->name.size = tpmSession->handle.name.size;
        if (session->name.size > sizeof(session->name.name)) {
            /* truncate */
            session->name.size = (UINT16)sizeof(session->name.name);
        }
        (void)XMEMCPY(session->name.name, tpmSession->handle.name.name,
            session->name.size);

        session->policyAuth = tpmSession->handle.policyAuth;
        session->policyPass = tpmSession->handle.policyPass;
        session->noSessionKey = tpmSession->handle.noSessionKey;
    }

    (void)TPM2_SetSessionAuth(dev->session);

    return TPM_RC_SUCCESS;
}


int wolfTPM2_CreateAuthSession_EkPolicy_ex(WOLFTPM2_DEV* dev,
                                        WOLFTPM2_SESSION* tpmSession,
                                        TPMI_ALG_HASH authHash)
{
    int rc = TPM_RC_FAILURE;
    PolicySecret_In policySecretIn;
    PolicySecret_Out policySecretOut;

    /* Endorsement Key requires authorization with Policy */
    rc = wolfTPM2_StartSession_ex(dev, tpmSession, NULL, NULL,
                               TPM_SE_POLICY, TPM_ALG_NULL, authHash);
    if (rc == TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
        printf("TPM2_StartAuthSession: sessionHandle 0x%x\n",
                (word32)tpmSession->handle.hndl);
        #endif
        /* Provide Endorsement Auth using PolicySecret */
        rc = wolfTPM2_SetAuthPassword(dev, 0, NULL);
        if (rc == TPM_RC_SUCCESS) {
            (void)XMEMSET(&policySecretIn, 0, sizeof(policySecretIn));
            policySecretIn.authHandle = TPM_RH_ENDORSEMENT;
            policySecretIn.policySession = tpmSession->handle.hndl;
            rc = TPM2_PolicySecret(&policySecretIn, &policySecretOut);
        }
        #ifdef DEBUG_WOLFTPM
        if (rc == TPM_RC_SUCCESS) {
            printf("policySecret applied on session\n");
        }
        #endif
        if (rc != TPM_RC_SUCCESS) {
            (void)wolfTPM2_UnloadHandle(dev, &tpmSession->handle);
        }
    }
    return rc;
}

int wolfTPM2_CreateAuthSession_EkPolicy(WOLFTPM2_DEV* dev,
                                        WOLFTPM2_SESSION* tpmSession)
{
    return wolfTPM2_CreateAuthSession_EkPolicy_ex(dev, tpmSession,
        WOLFTPM2_WRAP_DIGEST);
}

int wolfTPM2_Cleanup_ex(WOLFTPM2_DEV* dev, int doShutdown)
{
    int rc = 0;
    int cryptoCbRc = 0;
    int cleanupRc;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFTPM_CRYPTOCB
    /* make sure crypto dev callback is unregistered */
    cryptoCbRc = wolfTPM2_ClearCryptoDevCb(dev, INVALID_DEVID);
#endif

    if (doShutdown != 0 && TPM2_GetActiveCtx() != NULL)  {
        Shutdown_In shutdownIn;
        (void)XMEMSET(&shutdownIn, 0, sizeof(shutdownIn));
        shutdownIn.shutdownType = TPM_SU_CLEAR;
        rc = TPM2_Shutdown(&shutdownIn);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef WOLFTPM_SPDM
            if (rc == (int)TPM_RC_DISABLED) {
                /* SPDM-only mode active - shutdown not needed */
            #ifdef DEBUG_WOLFTPM
                printf("TPM2_Shutdown: TPM_RC_DISABLED (SPDM-only mode, "
                       "expected)\n");
            #endif
                rc = TPM_RC_SUCCESS; /* Not an error in SPDM mode */
            }
            else
        #endif /* WOLFTPM_SPDM */
            {
            #ifdef DEBUG_WOLFTPM
                printf("TPM2_Shutdown failed %d: %s\n",
                    rc, wolfTPM2_GetRCString(rc));
            #endif
            }
            /* finish cleanup and return error */
        }
    }

#ifdef WOLFTPM_SPDM
    /* Send END_SESSION to gracefully terminate SPDM session
     * (TCG spec 5.5.1.6, Table 2: mandatory) */
    if (dev->spdmCtx != NULL && dev->spdmCtx->spdmCtx != NULL &&
        wolfSPDM_IsConnected(dev->spdmCtx->spdmCtx) != 0) {
        (void)wolfTPM2_SpdmDisconnect(dev);
    }
    /* Clean up SPDM context */
    (void)wolfTPM2_SpdmCleanup(dev);
#endif

    cleanupRc = TPM2_Cleanup(&dev->ctx);
    TPM2_ForceZero(dev->session, sizeof(dev->session));
    dev->ctx.session = NULL;

    if (rc == TPM_RC_SUCCESS) {
        rc = cleanupRc;
    }
    return (cryptoCbRc != 0) ? cryptoCbRc : rc;
}

int wolfTPM2_Cleanup(WOLFTPM2_DEV* dev)
{
    int doShutdown = 1;

    /* An OS TPM driver owns Startup and Shutdown, as in wolfTPM2_Init_ex */
#if defined(WOLFTPM_WINAPI) || defined(WOLFTPM_LINUX_DEV)
    doShutdown = 0;
#elif defined(WOLFTPM_LINUX_DEV_AUTODETECT)
    if (dev != NULL && dev->ctx.fd >= 0) {
        doShutdown = 0;
    }
#endif
    return wolfTPM2_Cleanup_ex(dev, doShutdown);
}

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    !defined(WC_NO_RNG) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT)
/* TPM2_KDFe is now in tpm2_crypto.c (shared with fwTPM) */
/* returns both the plaintext and encrypted value */
/* ECC: data = derived symmetric key
 *      secret = exported public point */
static int wolfTPM2_EncryptSecret_ECC(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* tpmKey,
    TPM2B_DATA *data, TPM2B_ENCRYPTED_SECRET *secret,
    const char* label)
{
    int rc;
    WC_RNG rng;
    WOLFTPM2_DECLARE_VAR(eccKeyPriv, ecc_key);
    WOLFTPM2_DECLARE_VAR(eccKeyPub, ecc_key);
    const TPMT_PUBLIC *publicArea;
    TPM2B_ECC_POINT pubPoint, secretPoint;
    word32 keySz = 0;
    int keyInit = 0;
    word32 xSz = (word32)sizeof(secretPoint.point.x.buffer);

    publicArea = &tpmKey->pub.publicArea;

    rc = 0;
    WOLFTPM2_ALLOC_VAR(eccKeyPriv, ecc_key);
    WOLFTPM2_ALLOC_VAR(eccKeyPub, ecc_key);

    (void)XMEMSET(&rng, 0, sizeof(rng));
    (void)XMEMSET(&pubPoint, 0, sizeof(pubPoint));
    (void)XMEMSET(&secretPoint, 0, sizeof(secretPoint));

    if (rc == 0) {
        (void)XMEMSET(eccKeyPub, 0, sizeof(*eccKeyPub));
        (void)XMEMSET(eccKeyPriv, 0, sizeof(*eccKeyPriv));
        keyInit = 1;
        rc = wc_InitRng_ex(&rng, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        rc = wc_ecc_init_ex(eccKeyPub, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        rc = wc_ecc_init_ex(eccKeyPriv, NULL, INVALID_DEVID);
    }
#ifdef ECC_TIMING_RESISTANT
    if (rc == 0) {
        rc = wc_ecc_set_rng(eccKeyPriv, &rng);
    }
    if (rc == 0) {
        rc = wc_ecc_set_rng(eccKeyPub, &rng);
    }
#endif
    if (rc == 0) {
        /* import peer public key */
        rc = wolfTPM2_EccKey_TpmToWolf(dev, (WOLFTPM2_KEY*)tpmKey, eccKeyPub);
    }
    if (rc == 0) {
        /* create local private key */
        rc = wc_ecc_make_key_ex(&rng, 0, eccKeyPriv,
            TPM2_GetWolfCurve((int)publicArea->parameters.eccDetail.curveID));
    }
    if (rc == 0) {
        keySz = (word32)wc_ecc_size(eccKeyPriv);

        /* export private's public point as data */
        rc = wolfTPM2_EccKey_WolfToPubPoint(dev, eccKeyPriv, &pubPoint);
    }
    if (rc == 0) {
        /* Export public point x/y into secret buffer for peer */
        TPM2_Packet packet;
        (void)XMEMSET(&packet, 0, sizeof(packet));
        packet.buf = secret->secret;
        packet.size = (int)sizeof(secret->secret);
        TPM2_Packet_AppendEccPoint(&packet, &pubPoint.point);
        secret->size = (UINT16)packet.pos;
    }
    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        rc = wc_ecc_shared_secret(eccKeyPriv, eccKeyPub,
            secretPoint.point.x.buffer, &xSz);
        PRIVATE_KEY_LOCK();
    }
    if (rc == 0) {
        if (xSz == keySz) {
            secretPoint.point.x.size = (UINT16)xSz;
        }
        else {
            rc = BUFFER_E;
        }
    }
    if (rc == 0) {
        /* set size encryption key */
        int hashDigestSz = TPM2_GetHashDigestSize(publicArea->nameAlg);
        if (hashDigestSz > 0 && hashDigestSz <= (int)sizeof(data->buffer)) {
            data->size = (UINT16)hashDigestSz;
        }
        else {
            rc = BUFFER_E;
        }
    }
    if (rc == 0) {
        rc = TPM2_KDFe_ex(
            publicArea->nameAlg,
            secretPoint.point.x.buffer, secretPoint.point.x.size,
            label,
            pubPoint.point.x.buffer, pubPoint.point.x.size,
            publicArea->unique.ecc.x.buffer, publicArea->unique.ecc.x.size,
            data->buffer,
            data->size
        );
    }

    if (keyInit != 0) {
        (void)wc_ecc_free(eccKeyPub);
        (void)wc_ecc_free(eccKeyPriv);
        (void)wc_FreeRng(&rng);
    }
    TPM2_ForceZero(eccKeyPub, sizeof(*eccKeyPub));
    TPM2_ForceZero(eccKeyPriv, sizeof(*eccKeyPriv));
    TPM2_ForceZero(&rng, sizeof(rng));
    TPM2_ForceZero(&secretPoint, sizeof(secretPoint));
    WOLFTPM2_FREE_VAR(eccKeyPriv);
    WOLFTPM2_FREE_VAR(eccKeyPub);
    if (rc >= 0) {
        if (rc == (int)data->size) {
            rc = 0;
        }
        else {
            rc = BUFFER_E;
        }
    }
    if (rc != 0) {
        TPM2_ForceZero(data->buffer, sizeof(data->buffer));
        data->size = 0;
    }

    return rc;
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT && HAVE_ECC && !WC_NO_RNG */

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA) && !defined(WC_NO_RNG)
/* returns both the plaintext and encrypted value */
/* RSA: data = input to encrypt or generated random value
 *      secret = RSA encrypted random */
static int wolfTPM2_EncryptSecret_RSA(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* tpmKey,
    TPM2B_DATA *data, TPM2B_ENCRYPTED_SECRET *secret, const char* label)
{
    int rc, mgf;
    int keyInit = 0;
    enum wc_HashType hashType;
    WC_RNG rng;
    WOLFTPM2_DECLARE_VAR(rsaKey, RsaKey);
    const TPMT_PUBLIC *publicArea;

    publicArea = &tpmKey->pub.publicArea;
    if (publicArea->nameAlg == TPM_ALG_SHA1) {
        hashType = WC_HASH_TYPE_SHA;
        mgf = WC_MGF1SHA1;
    }
    else if (publicArea->nameAlg == TPM_ALG_SHA256) {
        hashType = WC_HASH_TYPE_SHA256;
        mgf = WC_MGF1SHA256;
    }
#ifdef WOLFSSL_SHA384
    else if (publicArea->nameAlg == TPM_ALG_SHA384) {
        hashType = WC_HASH_TYPE_SHA384;
        mgf = WC_MGF1SHA384;
    }
#endif
    else {
        return NOT_COMPILED_IN;
    }

    rc = 0;
    WOLFTPM2_ALLOC_VAR(rsaKey, RsaKey);

    (void)XMEMSET(&rng, 0, sizeof(rng));
    if (rc == 0) {
        (void)XMEMSET(rsaKey, 0, sizeof(*rsaKey));
        keyInit = 1;
        rc = wc_InitRng_ex(&rng, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        rc = wc_InitRsaKey_ex(rsaKey, NULL, INVALID_DEVID);
    }
#ifdef WC_RSA_BLINDING
    if (rc == 0) {
        rc = wc_RsaSetRNG(rsaKey, &rng);
    }
#endif
    if (rc == 0 && data->size == 0U) {
        /* Generate random value to exchange for encryption */
        int hashDigestSz = TPM2_GetHashDigestSize(publicArea->nameAlg);
        if (hashDigestSz > 0 && hashDigestSz <= (int)sizeof(data->buffer)) {
            data->size = (UINT16)hashDigestSz;
        }
        else {
            rc = BUFFER_E;
        }
    }
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&rng, data->buffer, data->size);
    }
    if (rc == 0) {
        rc = wolfTPM2_RsaKey_TpmToWolf(dev, (WOLFTPM2_KEY*)tpmKey, rsaKey);
    }
    if (rc == 0) {
        secret->size = publicArea->unique.rsa.size;
        rc = wc_RsaPublicEncrypt_ex(
            data->buffer,    /* in pointer to the buffer for encryption */
            data->size,      /* inLen length of in parameter */
            secret->secret,  /* out encrypted msg created */
            secret->size,    /* outLen length of buffer available to hold encrypted msg */
            rsaKey,         /* key initialized RSA key struct */
            &rng,            /* rng initialized WC_RNG struct */
            WC_RSA_OAEP_PAD, /* type type of padding to use (WC_RSA_OAEP_PAD or WC_RSA_PKCSV15_PAD) */
            hashType,        /* hash type of hash to use (choices can be found in hash.h) */
            mgf,             /* mgf type of mask generation function to use */
            (byte*)label,    /* label an optional label to associate with encrypted message */
            (word32)XSTRLEN(label)+1U /* size of the optional label used */
        );
    }

    if (keyInit != 0) {
        (void)wc_FreeRsaKey(rsaKey);
        (void)wc_FreeRng(&rng);
    }
    TPM2_ForceZero(rsaKey, sizeof(*rsaKey));
    TPM2_ForceZero(&rng, sizeof(rng));
    WOLFTPM2_FREE_VAR(rsaKey);
    if (rc > 0) {
        if (rc == (int)secret->size) {
            rc = 0;
        }
        else {
            rc = BUFFER_E;
        }
    }

    if (rc != 0) {
        /* Do not leave the plaintext salt or seed in the caller buffer */
        TPM2_ForceZero(data->buffer, sizeof(data->buffer));
        data->size = 0;
    }

    return rc;
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT && !NO_RSA && !WC_NO_RNG */

#if defined(WOLFTPM_MLKEM_ENCAP) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
     defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))
#if defined(HAVE_LIBOQS)
    #include <wolfssl/wolfcrypt/ext_mlkem.h>
#else
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

/* ML-KEM session-salt path per TCG TPM 2.0 Library v1.85 Part 1 Sec.24
 * (p.316) and Sec.47.4 Equation 66 (Labeled KEM): caller encapsulates under
 * the TPM's ML-KEM public key, then post-processes the raw ML-KEM shared
 * secret K via KDFa to bind the label and the (ciphertext, publicKey)
 * context into the returned salt:
 *
 *     seed = KDFa(nameAlg, K, label, ciphertext, publicKey, bits)
 *
 * The TPM decapsulates internally to recover K and runs the same KDFa so
 * both sides agree on `seed` (not the raw K). This matches the Labeled-KEM
 * derivation required for any session where ML-KEM is the key-exchange
 * primitive; emitting raw K would be wire-incompatible with any conformant
 * v1.85 TPM that implements ML-KEM salted sessions. */
static int wolfTPM2_EncryptSecret_MLKEM(const WOLFTPM2_KEY* tpmKey,
    TPM2B_DATA* data, TPM2B_ENCRYPTED_SECRET* secret, const char* label)
{
    int rc;
    int wcType;
    int digestSz;
    int rngInit = 0, keyInit = 0;
    WC_RNG rng;
    MlKemKey mlkemKey;
    const TPMS_MLKEM_PARMS* mlkemParams;
    const TPM2B_PUBLIC_KEY_MLKEM* pubIn;
    word32 ctSz = 0, ssSz = 0;
    byte tmpK[WC_ML_KEM_SS_SZ];

    if (label == NULL) {
        return BAD_FUNC_ARG;
    }

    mlkemParams = &tpmKey->pub.publicArea.parameters.mlkemDetail;
    pubIn = &tpmKey->pub.publicArea.unique.mlkem;

    switch (mlkemParams->parameterSet) {
        case TPM_MLKEM_512:  wcType = WC_ML_KEM_512;  break;
        case TPM_MLKEM_768:  wcType = WC_ML_KEM_768;  break;
        case TPM_MLKEM_1024: wcType = WC_ML_KEM_1024; break;
        default:             wcType = -1;             break;
    }
    if (wcType < 0) {
        return TPM_RC_VALUE;
    }

    digestSz = TPM2_GetHashDigestSize(tpmKey->pub.publicArea.nameAlg);
    if (digestSz <= 0 || digestSz > (int)sizeof(data->buffer)) {
        return TPM_RC_HASH;
    }

    (void)XMEMSET(&rng, 0, sizeof(rng));
    (void)XMEMSET(&mlkemKey, 0, sizeof(mlkemKey));
    (void)XMEMSET(tmpK, 0, sizeof(tmpK));

    rc = wc_InitRng_ex(&rng, NULL, INVALID_DEVID);
    if (rc == 0) {
        rngInit = 1;
        rc = wc_MlKemKey_Init(&mlkemKey, wcType, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        keyInit = 1;
    }
    if (rc == 0) {
        rc = wc_MlKemKey_DecodePublicKey(&mlkemKey, pubIn->buffer,
            pubIn->size);
    }
    if (rc == 0) {
        rc = wc_MlKemKey_CipherTextSize(&mlkemKey, &ctSz);
    }
    if (rc == 0) {
        rc = wc_MlKemKey_SharedSecretSize(&mlkemKey, &ssSz);
    }
    if (rc == 0 && (ctSz > sizeof(secret->secret) ||
                    ssSz > sizeof(tmpK))) {
        rc = BUFFER_E;
    }
    if (rc == 0) {
        /* K (raw shared secret) lands in tmpK, ciphertext in secret->secret */
        rc = wc_MlKemKey_Encapsulate(&mlkemKey, secret->secret,
            tmpK, &rng);
    }
    if (rc == 0) {
        secret->size = (UINT16)ctSz;

        /* Labeled KEM post-processing (Part 1 Sec.47.4 Eq 66):
         *     data = KDFa(nameAlg, K, label, ciphertext, pubKey, bits)
         * contextU is the ML-KEM ciphertext (already in secret->secret);
         * contextV is the ML-KEM public key; output is `digestSz` bytes. */
        rc = TPM2_KDFa_ex(tpmKey->pub.publicArea.nameAlg,
            tmpK, (UINT32)ssSz, label,
            secret->secret, secret->size,
            pubIn->buffer, pubIn->size,
            data->buffer, (UINT32)digestSz);
        if (rc == digestSz) {
            data->size = (UINT16)digestSz;
            rc = 0;
        }
        else if (rc >= 0) {
            rc = BUFFER_E;
        }
        else {
            /* nothing to do */
        }
    }

    TPM2_ForceZero(tmpK, sizeof(tmpK));
    if (keyInit != 0) {
        (void)wc_MlKemKey_Free(&mlkemKey);
    }
    TPM2_ForceZero(&mlkemKey, sizeof(mlkemKey));
    if (rngInit != 0) {
        (void)wc_FreeRng(&rng);
    }
    TPM2_ForceZero(&rng, sizeof(rng));

    /* On any failure scrub the caller's data buffer so partial KDFa
     * output (derived from the raw shared secret K) cannot leak via a
     * caller that ignores rc. TPM2_KDFa_ex writes per hash block and
     * scrubs its output on failure; the buffer is zeroed here as well
     * on the failure path. */
    if (rc != 0) {
        TPM2_ForceZero(data->buffer, sizeof(data->buffer));
        data->size = 0;
    }

    return rc;
}
#endif /* WOLFTPM_MLKEM_ENCAP && ML-KEM enabled */

int wolfTPM2_EncryptSecret(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* tpmKey,
    TPM2B_DATA *secret, TPM2B_ENCRYPTED_SECRET *encSecret,
    const char* label)
{
    int rc = NOT_COMPILED_IN;

    /* if a tpmKey is not present then we are using an unsalted session */
    if (tpmKey == NULL) {
        return TPM_RC_SUCCESS;
    }

    if (dev == NULL || secret == NULL || encSecret == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef DEBUG_WOLFTPM
    printf("Encrypt encSecret: Alg %s, Label %s\n",
        TPM2_GetAlgName(tpmKey->pub.publicArea.type), label);
#endif

#ifndef WOLFTPM2_NO_WOLFCRYPT
    switch (tpmKey->pub.publicArea.type) {
    #if defined(HAVE_ECC) && !defined(WC_NO_RNG) && \
        defined(HAVE_ECC_DHE) && defined(HAVE_ECC_KEY_IMPORT) && \
        defined(HAVE_ECC_KEY_EXPORT)
        case TPM_ALG_ECC:
            rc = wolfTPM2_EncryptSecret_ECC(dev, tpmKey, secret, encSecret, label);
            break;
    #endif
    #if !defined(NO_RSA) && !defined(WC_NO_RNG)
        case TPM_ALG_RSA:
            rc = wolfTPM2_EncryptSecret_RSA(dev, tpmKey, secret, encSecret, label);
            break;
    #endif
    #if defined(WOLFTPM_MLKEM_ENCAP) && \
        (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
         defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))
        case TPM_ALG_MLKEM:
            /* Part 1 Sec.47.4 Eq 66 Labeled KEM: label MUST be threaded into
             * the post-Encaps KDFa so client-derived `seed` matches what
             * a conformant TPM derives on Decaps. */
            rc = wolfTPM2_EncryptSecret_MLKEM(tpmKey, secret, encSecret, label);
            break;
    #endif
        default:
            rc = NOT_COMPILED_IN;
            break;
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Encrypt Secret %d: %d bytes\n", rc, secret->size);
#ifdef WOLFTPM_DEBUG_SECRETS
    TPM2_PrintBin(secret->buffer, secret->size);
#endif
#endif
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

    (void)label;

    return rc;
}

int wolfTPM2_StartSession_ex(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session,
    WOLFTPM2_KEY* tpmKey, WOLFTPM2_HANDLE* bind, TPM_SE sesType,
    int encDecAlg, TPMI_ALG_HASH authHash)
{
    int rc = TPM_RC_SUCCESS;
    StartAuthSession_In  authSesIn;
    StartAuthSession_Out authSesOut;
    WOLFTPM2_HANDLE sessionHandle;
    byte keyIn[TPM_MAX_DIGEST_SIZE * 2];
    UINT16 keyInSz = 0;
    UINT16 bindAuthSz;
    int hashDigestSz;
    TPMA_SESSION sessionAttributes = 0;
    TPM2B_DATA salt;

    if (dev == NULL || session == NULL) {
        return BAD_FUNC_ARG;
    }

    /* TPM_ALG_NULL selects the wrapper default hash */
    if (authHash == TPM_ALG_NULL) {
        authHash = WOLFTPM2_WRAP_DIGEST;
    }

    (void)XMEMSET(session, 0, sizeof(WOLFTPM2_SESSION));
    (void)XMEMSET(&authSesIn, 0, sizeof(authSesIn));
    (void)XMEMSET(&authSesOut, 0, sizeof(authSesOut));
    (void)XMEMSET(keyIn, 0, sizeof(keyIn));

    authSesIn.authHash = authHash;
    hashDigestSz = TPM2_GetHashDigestSize(authHash);
    if (hashDigestSz <= 0 ||
        hashDigestSz > (int)sizeof(authSesIn.nonceCaller.buffer)) {
        return BUFFER_E;
    }
    /* reject session hashes weaker than the wrapper default */
    if (hashDigestSz < TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        return BAD_FUNC_ARG;
    }

    /* StartAuthSession has no authorization area. Keep slot 0 clear instead
     * of copying the salt key authorization into persistent device state. */
    if (tpmKey != NULL && (encDecAlg == TPM_ALG_CFB ||
            encDecAlg == TPM_ALG_XOR)) {
        sessionAttributes = TPMA_SESSION_decrypt | TPMA_SESSION_encrypt;
    }
    /* a session the caller has set in slot 0 stays there */
    if (!TPM2_IS_HMAC_SESSION(dev->session[0].sessionHandle) &&
            !TPM2_IS_POLICY_SESSION(dev->session[0].sessionHandle)) {
        (void)wolfTPM2_SetAuth(dev, 0, TPM_RS_PW, NULL, sessionAttributes,
            NULL);
    }
    if (tpmKey != NULL) {
        authSesIn.tpmKey = tpmKey->handle.hndl;
    }
    else {
        authSesIn.tpmKey = (TPMI_DH_OBJECT)TPM_RH_NULL;
    }
    /* setup bind key */
    authSesIn.bind = (TPMI_DH_ENTITY)TPM_RH_NULL;
    if (bind != NULL) {
        authSesIn.bind = bind->hndl;
    }

    authSesIn.sessionType = sesType;
    if (encDecAlg == TPM_ALG_CFB) {
        authSesIn.symmetric.algorithm = TPM_ALG_AES;
        /* Scale AES key size to match session hash strength */
        authSesIn.symmetric.keyBits.aes = (hashDigestSz > 32) ? 256U : 128U;
        authSesIn.symmetric.mode.aes = TPM_ALG_CFB;
    }
    else if (encDecAlg == TPM_ALG_XOR) {
        authSesIn.symmetric.algorithm = TPM_ALG_XOR;
        authSesIn.symmetric.keyBits.xorr = authHash;
        authSesIn.symmetric.mode.sym = TPM_ALG_NULL;
    }
    else {
        authSesIn.symmetric.algorithm = TPM_ALG_NULL;
    }
    authSesIn.nonceCaller.size = (UINT16)hashDigestSz;
    rc = TPM2_GetNonceNoLock(authSesIn.nonceCaller.buffer,
                       (int)authSesIn.nonceCaller.size);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_GetNonce failed %d: %s\n", rc, wolfTPM2_GetRCString(rc));
    #endif
        TPM2_ForceZero(&authSesIn, sizeof(authSesIn));
        TPM2_ForceZero(&authSesOut, sizeof(authSesOut));
        return rc;
    }

    if (authSesIn.tpmKey != TPM_RH_NULL) {
        /* Generate random salt */
        session->salt.size = (UINT16)hashDigestSz;
        rc = TPM2_GetNonceNoLock(session->salt.buffer, (int)session->salt.size);
        if (rc != 0) {
            TPM2_ForceZero(&session->salt, sizeof(session->salt));
            TPM2_ForceZero(&authSesIn, sizeof(authSesIn));
            TPM2_ForceZero(&authSesOut, sizeof(authSesOut));
            return rc;
        }

        /* Encrypt salt using "SECRET". The salt member is a TPM2B_DIGEST,
         * which is smaller than the TPM2B_DATA the secret exchange works on. */
        (void)XMEMSET(&salt, 0, sizeof(salt));
        salt.size = session->salt.size;
        (void)XMEMCPY(salt.buffer, session->salt.buffer, salt.size);
        rc = wolfTPM2_EncryptSecret(dev, tpmKey, &salt,
            &authSesIn.encryptedSalt, "SECRET");
        if (rc == 0) {
            if (salt.size > (UINT16)sizeof(session->salt.buffer)) {
                rc = BUFFER_E;
            }
            else {
                session->salt.size = salt.size;
                (void)XMEMCPY(session->salt.buffer, salt.buffer, salt.size);
            }
        }
        TPM2_ForceZero(&salt, sizeof(salt));
        if (rc != 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Building encrypted salt failed %d: %s!\n", rc,
                wolfTPM2_GetRCString(rc));
        #endif
            TPM2_ForceZero(&session->salt, sizeof(session->salt));
            TPM2_ForceZero(&authSesIn, sizeof(authSesIn));
            TPM2_ForceZero(&authSesOut, sizeof(authSesOut));
            return rc;
        }
    }

    rc = TPM2_StartAuthSession(&authSesIn, &authSesOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_StartAuthSession failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        TPM2_ForceZero(&session->salt, sizeof(session->salt));
        TPM2_ForceZero(&authSesIn, sizeof(authSesIn));
        TPM2_ForceZero(&authSesOut, sizeof(authSesOut));
        return rc;
    }

    /* The StartAuthSession response is not authenticated, so the handle type
     * must match the requested session type before it selects how later
     * commands are authorized. */
    if ((sesType == TPM_SE_HMAC) ?
            !TPM2_IS_HMAC_SESSION(authSesOut.sessionHandle) :
            !TPM2_IS_POLICY_SESSION(authSesOut.sessionHandle)) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_StartAuthSession: unexpected handle 0x%x\n",
            (word32)authSesOut.sessionHandle);
    #endif
        TPM2_ForceZero(&session->salt, sizeof(session->salt));
        TPM2_ForceZero(&authSesIn, sizeof(authSesIn));
        TPM2_ForceZero(&authSesOut, sizeof(authSesOut));
        return TPM_RC_FAILURE;
    }

    /* Calculate "key" and store into auth */
    /* key is bindAuthValue || salt */
    if (bind != NULL && bind->auth.size > 0U) {
        if (bind->auth.size > (UINT16)sizeof(bind->auth.buffer)) {
            rc = BUFFER_E;
        }
        if (rc == TPM_RC_SUCCESS) {
            /* the TPM keeps an authValue without its trailing zeros */
            bindAuthSz = bind->auth.size;
            while (bindAuthSz > 0U &&
                    bind->auth.buffer[bindAuthSz - 1U] == 0U) {
                bindAuthSz--;
            }
            if ((keyInSz + bindAuthSz) > (UINT16)sizeof(keyIn)) {
                rc = BUFFER_E;
            }
            else {
                (void)XMEMCPY(&keyIn[keyInSz], bind->auth.buffer, bindAuthSz);
                keyInSz += bindAuthSz;
            }
        }
    }
    if (rc == TPM_RC_SUCCESS && session->salt.size > 0U) {
        if (session->salt.size > (UINT16)sizeof(session->salt.buffer)) {
            rc = BUFFER_E;
        }
        if (rc == TPM_RC_SUCCESS) {
            if ((keyInSz + session->salt.size) > (UINT16)sizeof(keyIn)) {
                rc = BUFFER_E;
            }
            else {
                (void)XMEMCPY(&keyIn[keyInSz], session->salt.buffer,
                    session->salt.size);
                keyInSz += session->salt.size;
            }
        }
    }

    /* Compute the sessionKey when salted or bound. A bound EmptyAuth session
     * still derives a key (KDFa over a zero-length input); only a fully
     * unbound, unsalted session keeps an empty sessionKey. Gate on the bind
     * handle value (not just the pointer) so a NULL-handle bind matches the
     * TPM's own bound-ness test. */
    if (rc == TPM_RC_SUCCESS &&
            (keyInSz > 0U || (bind != NULL && bind->hndl != TPM_RH_NULL))) {
        session->handle.auth.size = (UINT16)hashDigestSz;
        rc = TPM2_KDFa_ex(authSesIn.authHash,
            keyIn, keyInSz, "ATH",
            authSesOut.nonceTPM.buffer, authSesOut.nonceTPM.size,
            authSesIn.nonceCaller.buffer, authSesIn.nonceCaller.size,
            session->handle.auth.buffer, session->handle.auth.size);
        if (rc == hashDigestSz) {
            rc = TPM_RC_SUCCESS;
        }
        else {
        #ifdef DEBUG_WOLFTPM
            printf("KDFa ATH Gen Error %d\n", rc);
        #endif
            rc = TPM_RC_FAILURE;
        }
    }

    /* Erase salt after key generation */
    TPM2_ForceZero(&session->salt, sizeof(session->salt));

    if (rc == TPM_RC_SUCCESS) {
#ifdef WOLFTPM_DEBUG_VERBOSE
        printf("Session Key %d\n", session->handle.auth.size);
    #ifdef WOLFTPM_DEBUG_SECRETS
        TPM2_PrintBin(session->handle.auth.buffer, session->handle.auth.size);
    #endif
#endif

        /* return session */
        session->handle.noSessionKey =
            ((session->handle.auth.size == 0U) ? 1U : 0U);
        session->type = authSesIn.sessionType;
        session->authHash = authSesIn.authHash;
        session->handle.hndl = authSesOut.sessionHandle;
        wolfTPM2_CopySymmetric(&session->handle.symmetric, &authSesIn.symmetric);
        if (bind != NULL) {
            session->bind = &bind->auth; /* pointer to bind key auth */
            wolfTPM2_CopyName(&session->handle.name, &bind->name);
        }
        session->nonceCaller.size = authSesIn.nonceCaller.size;
        if (session->nonceCaller.size > (UINT16)sizeof(session->nonceCaller.buffer)) {
            session->nonceCaller.size = (UINT16)sizeof(session->nonceCaller.buffer);
        }
        (void)XMEMCPY(session->nonceCaller.buffer, authSesIn.nonceCaller.buffer,
            session->nonceCaller.size);
        session->nonceTPM.size = authSesOut.nonceTPM.size;
        if (session->nonceTPM.size > (UINT16)sizeof(session->nonceTPM.buffer)) {
            session->nonceTPM.size = (UINT16)sizeof(session->nonceTPM.buffer);
        }
        (void)XMEMCPY(session->nonceTPM.buffer, authSesOut.nonceTPM.buffer,
            session->nonceTPM.size);

#ifdef DEBUG_WOLFTPM
        printf("TPM2_StartAuthSession: handle 0x%x, algorithm %s\n",
            (word32)session->handle.hndl,
            TPM2_GetAlgName(authSesIn.symmetric.algorithm));
#endif
    }
    else {
        /* flush the started session so a post-start failure does not leak
         * a scarce TPM session slot */
        (void)XMEMSET(&sessionHandle, 0, sizeof(sessionHandle));
        sessionHandle.hndl = authSesOut.sessionHandle;
        (void)wolfTPM2_UnloadHandle(dev, &sessionHandle);
    }

    TPM2_ForceZero(keyIn, sizeof(keyIn));
    TPM2_ForceZero(&authSesIn, sizeof(authSesIn));
    TPM2_ForceZero(&authSesOut, sizeof(authSesOut));

    return rc;
}

int wolfTPM2_StartSession(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session,
    WOLFTPM2_KEY* tpmKey, WOLFTPM2_HANDLE* bind, TPM_SE sesType,
    int encDecAlg)
{
    return wolfTPM2_StartSession_ex(dev, session, tpmKey, bind, sesType,
        encDecAlg, WOLFTPM2_WRAP_DIGEST);
}


int wolfTPM2_CreatePrimaryKey_ex(WOLFTPM2_DEV* dev, WOLFTPM2_PKEY* pkey,
    TPM_HANDLE primaryHandle, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(createPriIn, CreatePrimary_In);
    WOLFTPM2_DECLARE_VAR(createPriOut, CreatePrimary_Out);
    TPMT_TK_CREATION* ticket;

    if (dev == NULL || pkey == NULL || publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(createPriIn, CreatePrimary_In);
    WOLFTPM2_ALLOC_VAR(createPriOut, CreatePrimary_Out);
    if (rc == TPM_RC_SUCCESS) {
        /* set session auth to blank */
        (void)wolfTPM2_SetAuthPassword(dev, 0, NULL);

        /* clear output key buffer */
        (void)XMEMSET(pkey, 0, sizeof(*pkey));

        /* setup create primary command */
        (void)XMEMSET(createPriIn, 0, sizeof(*createPriIn));
        (void)XMEMSET(createPriOut, 0, sizeof(*createPriOut));
        /* TPM_RH_OWNER, TPM_RH_ENDORSEMENT, TPM_RH_PLATFORM or TPM_RH_NULL */
        createPriIn->primaryHandle = primaryHandle;
    }
    if (rc == TPM_RC_SUCCESS && auth != NULL && authSz > 0) {
        TPM2B_AUTH* createPriAuth =
            &createPriIn->inSensitive.sensitive.userAuth;
        int nameAlgDigestSz = TPM2_GetHashDigestSize(publicTemplate->nameAlg);
        /* Ensure auth size matches the name algorithm digest size.
         * Note: Auth values shorter than the digest size are zero-padded
         * to the full digest length. This is a wolfTPM convention for
         * primary keys and may differ from other TPM stacks that accept
         * shorter auth values as-is. */
        if (nameAlgDigestSz > 0) {
            /* Reject oversized auth rather than silently truncating it,
             * consistent with wolfTPM2_CreateKey */
            if (authSz > nameAlgDigestSz) {
                rc = BUFFER_E;
            }
            else {
                (void)XMEMCPY(createPriAuth->buffer, auth, (size_t)authSz);
                if (authSz < nameAlgDigestSz) {
                    (void)XMEMSET(createPriAuth->buffer + authSz, 0,
                        (size_t)nameAlgDigestSz - (size_t)authSz);
                    authSz = nameAlgDigestSz;
                }
            }
        }
        else if (authSz > (int)sizeof(createPriAuth->buffer)) {
            rc = BUFFER_E;
        }
        else {
            (void)XMEMCPY(createPriAuth->buffer, auth, (size_t)authSz);
        }
        if (rc == TPM_RC_SUCCESS) {
            createPriAuth->size = (UINT16)authSz;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        (void)XMEMCPY(&createPriIn->inPublic.publicArea, publicTemplate,
            sizeof(TPMT_PUBLIC));
        rc = TPM2_CreatePrimary(createPriIn, createPriOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_CreatePrimary: failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        pkey->handle.hndl = createPriOut->objectHandle;
        wolfTPM2_CopyAuth(&pkey->handle.auth,
            &createPriIn->inSensitive.sensitive.userAuth);
        wolfTPM2_CopyName(&pkey->handle.name, &createPriOut->name);
        wolfTPM2_CopySymmetric(&pkey->handle.symmetric,
            &createPriOut->outPublic.publicArea.parameters.asymDetail.symmetric);
        wolfTPM2_CopyPub(&pkey->pub, &createPriOut->outPublic);

        pkey->creationHash.size = createPriOut->creationHash.size;
        if (pkey->creationHash.size > sizeof(pkey->creationHash.buffer)) {
            pkey->creationHash.size = (UINT16)sizeof(pkey->creationHash.buffer);
        }
        (void)XMEMCPY(pkey->creationHash.buffer,
            createPriOut->creationHash.buffer,
            pkey->creationHash.size);

        ticket = &pkey->creationTicket;
        ticket->tag = createPriOut->creationTicket.tag;
        ticket->hierarchy = createPriOut->creationTicket.hierarchy;
        ticket->digest.size = createPriOut->creationTicket.digest.size;
        if (ticket->digest.size > sizeof(ticket->digest.buffer)) {
            ticket->digest.size = (UINT16)sizeof(ticket->digest.buffer);
        }
        (void)XMEMCPY(ticket->digest.buffer,
            createPriOut->creationTicket.digest.buffer, ticket->digest.size);

    #ifdef DEBUG_WOLFTPM
        printf("TPM2_CreatePrimary: 0x%x (%d bytes)\n",
            (word32)pkey->handle.hndl, pkey->pub.size);
    #endif
    }

    TPM2_ForceZero(createPriIn, sizeof(*createPriIn));
    WOLFTPM2_FREE_VAR(createPriIn);
    WOLFTPM2_FREE_VAR(createPriOut);
    return rc;
}

int wolfTPM2_CreatePrimaryKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_HANDLE primaryHandle, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz)
{
    int rc;
    WOLFTPM2_PKEY pKey;
    if (dev == NULL || key == NULL || publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }
    rc = wolfTPM2_CreatePrimaryKey_ex(dev, &pKey, primaryHandle, publicTemplate,
        auth, authSz);
    if (rc == 0) {
        /* return only the handle and public information */
        (void)XMEMCPY(&key->handle, &pKey.handle, sizeof(WOLFTPM2_HANDLE));
        (void)XMEMCPY(&key->pub, &pKey.pub, sizeof(TPM2B_PUBLIC));
    }
    /* scrub the duplicated primary-key auth from the local copy */
    TPM2_ForceZero(&pKey, sizeof(pKey));
    return rc;
}

int wolfTPM2_ChangeAuthKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    WOLFTPM2_HANDLE* parent, const byte* auth, int authSz)
{
    int rc;
    ObjectChangeAuth_In changeIn;
    WOLFTPM2_DECLARE_VAR(changeOut, ObjectChangeAuth_Out);
    WOLFTPM2_DECLARE_VAR(loadIn, Load_In);
    Load_Out loadOut;

    if (dev == NULL || key == NULL || parent == NULL) {
        return BAD_FUNC_ARG;
    }
    /* the persistent copy would keep the old auth */
    if (key->handle.hndl >= PERSISTENT_FIRST &&
            key->handle.hndl <= PERSISTENT_LAST) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(changeOut, ObjectChangeAuth_Out);
    WOLFTPM2_ALLOC_VAR(loadIn, Load_In);
    (void)XMEMSET(&changeIn, 0, sizeof(changeIn));

    if (rc == TPM_RC_SUCCESS) {
        /* set session auth for key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, &key->handle);
    }
    if (rc == TPM_RC_SUCCESS) {
    #if MAX_SESSION_NUM > 1
        /* the parent is not authorized, but its Name is part of the cpHash */
        wolfTPM2_CopyName(&dev->session[1].name, &parent->name);
    #endif

        changeIn.objectHandle = key->handle.hndl;
        changeIn.parentHandle = parent->hndl;
        if (auth != NULL) {
            if (authSz < 0) {
                rc = BAD_FUNC_ARG;
            }
            /* Note: returns error instead of truncating for security (v3.11+) */
            else if (authSz > (int)sizeof(changeIn.newAuth.buffer)) {
                rc = BUFFER_E;
            }
            else {
                changeIn.newAuth.size = (UINT16)authSz;
                (void)XMEMCPY(changeIn.newAuth.buffer, auth, (size_t)authSz);
            }
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_ObjectChangeAuth(&changeIn, changeOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_ObjectChangeAuth failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        /* set session auth for parent key while the old key is still loaded */
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
    }
    if (rc == TPM_RC_SUCCESS) {
        /* unload old key */
        (void)wolfTPM2_UnloadHandle(dev, &key->handle);

        /* Load new key */
        (void)XMEMSET(loadIn, 0, sizeof(*loadIn));
        loadIn->parentHandle = parent->hndl;
        wolfTPM2_CopyPriv(&loadIn->inPrivate, &changeOut->outPrivate);
        wolfTPM2_CopyPub(&loadIn->inPublic, &key->pub);
        rc = TPM2_Load(loadIn, &loadOut);
        if (rc == TPM_RC_SUCCESS) {
            key->handle.hndl = loadOut.objectHandle;
            wolfTPM2_CopyAuth(&key->handle.auth, &changeIn.newAuth);
            wolfTPM2_CopyName(&key->handle.name, &loadOut.name);

        #ifdef DEBUG_WOLFTPM
            printf("wolfTPM2_ChangeAuthKey: Key Handle 0x%x\n",
                (word32)key->handle.hndl);
        #endif
        }
        else {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_Load key failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        #endif
            if (key->handle.hndl == 0U || key->handle.hndl == TPM_RH_NULL) {
                TPM2_ForceZero(&key->handle.auth, sizeof(key->handle.auth));
            }
        }
    }

    TPM2_ForceZero(&changeIn, sizeof(changeIn));
    TPM2_ForceZero(changeOut, sizeof(*changeOut));
    TPM2_ForceZero(loadIn, sizeof(*loadIn));
    WOLFTPM2_FREE_VAR(changeOut);
    WOLFTPM2_FREE_VAR(loadIn);
    return rc;
}

int wolfTPM2_CreateKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEYBLOB* keyBlob,
    WOLFTPM2_HANDLE* parent, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(createIn, Create_In);
    WOLFTPM2_DECLARE_VAR(createOut, Create_Out);

    if (dev == NULL || keyBlob == NULL || parent == NULL ||
            publicTemplate == NULL || authSz < 0) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(createIn, Create_In);
    WOLFTPM2_ALLOC_VAR(createOut, Create_Out);
    if (rc == TPM_RC_SUCCESS) {
        /* clear output key buffer */
        (void)XMEMSET(keyBlob, 0, sizeof(WOLFTPM2_KEYBLOB));
        (void)XMEMSET(createIn, 0, sizeof(*createIn));
        (void)XMEMSET(createOut, 0,
            sizeof(*createOut)); /* make sure pub struct is zero init */

        /* set session auth for parent key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
    }
    if (rc == TPM_RC_SUCCESS && auth != NULL) {
        TPM2B_AUTH* pAuth = &createIn->inSensitive.sensitive.userAuth;
        int nameAlgDigestSz = TPM2_GetHashDigestSize(publicTemplate->nameAlg);
        if (nameAlgDigestSz > 0) {
            /* Reject oversized auth rather than silently truncating it */
            if (authSz > nameAlgDigestSz) {
                rc = BUFFER_E;
            }
            else {
                (void)XMEMCPY(pAuth->buffer, auth, (size_t)authSz);
                if (authSz < nameAlgDigestSz) {
                    (void)XMEMSET(pAuth->buffer + authSz, 0,
                        (size_t)nameAlgDigestSz - (size_t)authSz);
                    authSz = nameAlgDigestSz;
                }
            }
        }
        else if (authSz > (int)sizeof(pAuth->buffer)) {
            rc = BUFFER_E;
        }
        else {
            (void)XMEMCPY(pAuth->buffer, auth, (size_t)authSz);
        }
        if (rc == TPM_RC_SUCCESS) {
            pAuth->size = (UINT16)authSz;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        createIn->parentHandle = parent->hndl;
        wolfTPM2_CopyPubT(&createIn->inPublic.publicArea, publicTemplate);

    #if 0
        /* Optional creation nonce */
        createIn->outsideInfo.size = createNoneSz;
        (void)XMEMCPY(createIn->outsideInfo.buffer, createNonce,
            createIn->outsideInfo.size);
    #endif

        rc = TPM2_Create(createIn, createOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_Create key failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_Create key: pub %d, priv %d\n",
            createOut->outPublic.size, createOut->outPrivate.size);
        TPM2_PrintPublicArea(&createOut->outPublic);
    #endif

        wolfTPM2_CopyAuth(&keyBlob->handle.auth,
            &createIn->inSensitive.sensitive.userAuth);
        wolfTPM2_CopySymmetric(&keyBlob->handle.symmetric,
            &createOut->outPublic.publicArea.parameters.asymDetail.symmetric);
        wolfTPM2_CopyPub(&keyBlob->pub, &createOut->outPublic);
        wolfTPM2_CopyPriv(&keyBlob->priv, &createOut->outPrivate);
    }

    TPM2_ForceZero(createIn, sizeof(*createIn));
    TPM2_ForceZero(createOut, sizeof(*createOut));
    WOLFTPM2_FREE_VAR(createIn);
    WOLFTPM2_FREE_VAR(createOut);
    return rc;
}

int wolfTPM2_LoadKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEYBLOB* keyBlob,
    WOLFTPM2_HANDLE* parent)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(loadIn, Load_In);
    Load_Out loadOut;

    if (dev == NULL || keyBlob == NULL || parent == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(loadIn, Load_In);
    if (rc == TPM_RC_SUCCESS) {
        /* set session auth for parent key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
    }
    if (rc == TPM_RC_SUCCESS) {
        /* Load new key */
        (void)XMEMSET(loadIn, 0, sizeof(*loadIn));
        loadIn->parentHandle = parent->hndl;
        wolfTPM2_CopyPriv(&loadIn->inPrivate, &keyBlob->priv);
        wolfTPM2_CopyPub(&loadIn->inPublic, &keyBlob->pub);
        rc = TPM2_Load(loadIn, &loadOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_Load key failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        keyBlob->handle.hndl = loadOut.objectHandle;
        wolfTPM2_CopyName(&keyBlob->handle.name, &loadOut.name);

    #ifdef DEBUG_WOLFTPM
        printf("TPM2_Load Key Handle 0x%x\n", (word32)keyBlob->handle.hndl);
    #endif
    }

    TPM2_ForceZero(loadIn, sizeof(*loadIn));
    WOLFTPM2_FREE_VAR(loadIn);
    return rc;
}

int wolfTPM2_CreateAndLoadKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    WOLFTPM2_HANDLE* parent, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(keyBlob, WOLFTPM2_KEYBLOB);

    if (dev == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(keyBlob, WOLFTPM2_KEYBLOB);
    if (rc == TPM_RC_SUCCESS) {
        (void)XMEMSET(key, 0, sizeof(WOLFTPM2_KEY));
        (void)XMEMSET(keyBlob, 0, sizeof(*keyBlob));

        rc = wolfTPM2_CreateKey(dev, keyBlob, parent, publicTemplate,
            auth, authSz);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_LoadKey(dev, keyBlob, parent);
    }

    if (rc == TPM_RC_SUCCESS) {
        /* return loaded key */
        (void)XMEMCPY(key, keyBlob, sizeof(WOLFTPM2_KEY));
    }

    TPM2_ForceZero(keyBlob, sizeof(*keyBlob));
    WOLFTPM2_FREE_VAR(keyBlob);
    return rc;
}

int wolfTPM2_CreateLoadedKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEYBLOB* keyBlob,
    WOLFTPM2_HANDLE* parent, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(createLoadedIn, CreateLoaded_In);
    WOLFTPM2_DECLARE_VAR(createLoadedOut, CreateLoaded_Out);

    if (dev == NULL || keyBlob == NULL || parent == NULL ||
            publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(createLoadedIn, CreateLoaded_In);
    WOLFTPM2_ALLOC_VAR(createLoadedOut, CreateLoaded_Out);
    if (rc == TPM_RC_SUCCESS) {
        /* clear output key buffer */
        (void)XMEMSET(keyBlob, 0, sizeof(WOLFTPM2_KEYBLOB));
        (void)XMEMSET(createLoadedIn, 0, sizeof(*createLoadedIn));
        /* make sure pub struct is zero init */
        (void)XMEMSET(createLoadedOut, 0, sizeof(*createLoadedOut));

        /* set session auth for parent key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
    }
    if (rc == TPM_RC_SUCCESS && auth != NULL) {
        TPM2B_AUTH* pAuth = &createLoadedIn->inSensitive.sensitive.userAuth;
        int nameAlgDigestSz = TPM2_GetHashDigestSize(publicTemplate->nameAlg);
        if (authSz < 0) {
            rc = BAD_FUNC_ARG;
        }
        else if (nameAlgDigestSz > 0) {
            /* Reject oversized auth rather than silently truncating it,
             * consistent with wolfTPM2_CreateKey */
            if (authSz > nameAlgDigestSz) {
                rc = BUFFER_E;
            }
            else {
                (void)XMEMCPY(pAuth->buffer, auth, (size_t)authSz);
                if (authSz < nameAlgDigestSz) {
                    (void)XMEMSET(pAuth->buffer + authSz, 0,
                        (size_t)nameAlgDigestSz - (size_t)authSz);
                    authSz = nameAlgDigestSz;
                }
            }
        }
        else if (authSz > (int)sizeof(pAuth->buffer)) {
            rc = BUFFER_E;
        }
        else {
            (void)XMEMCPY(pAuth->buffer, auth, (size_t)authSz);
        }
        if (rc == TPM_RC_SUCCESS) {
            pAuth->size = (UINT16)authSz;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        createLoadedIn->parentHandle = parent->hndl;
        (void)XMEMCPY(&createLoadedIn->inPublic.publicArea, publicTemplate,
            sizeof(TPMT_PUBLIC));

        rc = TPM2_CreateLoaded(createLoadedIn, createLoadedOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_CreateLoaded key failed %d: %s\n",
                rc, wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_CreateLoaded key: pub %d, priv %d\n",
            createLoadedOut->outPublic.size, createLoadedOut->outPrivate.size);
        TPM2_PrintPublicArea(&createLoadedOut->outPublic);
    #endif

        keyBlob->handle.hndl = createLoadedOut->objectHandle;

        wolfTPM2_CopyAuth(&keyBlob->handle.auth,
            &createLoadedIn->inSensitive.sensitive.userAuth);
        wolfTPM2_CopySymmetric(&keyBlob->handle.symmetric,
          &createLoadedOut->outPublic.publicArea.parameters.asymDetail.symmetric);

        wolfTPM2_CopyPub(&keyBlob->pub, &createLoadedOut->outPublic);
        wolfTPM2_CopyPriv(&keyBlob->priv, &createLoadedOut->outPrivate);
        wolfTPM2_CopyName(&keyBlob->handle.name, &createLoadedOut->name);
    }

    TPM2_ForceZero(createLoadedIn, sizeof(*createLoadedIn));
    TPM2_ForceZero(createLoadedOut, sizeof(*createLoadedOut));
    WOLFTPM2_FREE_VAR(createLoadedIn);
    WOLFTPM2_FREE_VAR(createLoadedOut);
    return rc;
}

int wolfTPM2_LoadPublicKey_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const TPM2B_PUBLIC* pub, TPM_HANDLE hierarchy)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(loadExtIn, LoadExternal_In);
    LoadExternal_Out loadExtOut;

    if (dev == NULL || key == NULL || pub == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(loadExtIn, LoadExternal_In);
    if (rc == TPM_RC_SUCCESS) {
        /* Loading public key */
        (void)XMEMSET(loadExtIn, 0, sizeof(*loadExtIn));
        wolfTPM2_CopyPub(&loadExtIn->inPublic, pub);
        loadExtIn->hierarchy = hierarchy;
        rc = TPM2_LoadExternal(loadExtIn, &loadExtOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_LoadExternal: failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        key->handle.hndl = loadExtOut.objectHandle;
        wolfTPM2_CopySymmetric(&key->handle.symmetric,
            &loadExtIn->inPublic.publicArea.parameters.asymDetail.symmetric);
        wolfTPM2_CopyName(&key->handle.name, &loadExtOut.name);
        wolfTPM2_CopyPub(&key->pub, &loadExtIn->inPublic);

    #ifdef DEBUG_WOLFTPM
        printf("TPM2_LoadExternal: 0x%x\n", (word32)loadExtOut.objectHandle);
    #endif
    }

    WOLFTPM2_FREE_VAR(loadExtIn);
    return rc;
}
int wolfTPM2_LoadPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const TPM2B_PUBLIC* pub)
{
    return wolfTPM2_LoadPublicKey_ex(dev, key, pub, TPM_RH_OWNER);
}

int wolfTPM2_ComputeName(const TPM2B_PUBLIC* pub, TPM2B_NAME* out)
{
    int rc;
    TPMI_ALG_HASH nameAlg;
#ifndef WOLFTPM2_NO_WOLFCRYPT
    TPM2_Packet packet;
    TPM2B_TEMPLATE data;
    int hashSz;
    word32 digestSz;
#endif

    if (pub == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(out, 0, sizeof(TPM2B_NAME));
    nameAlg = pub->publicArea.nameAlg;
    if (nameAlg == TPM_ALG_NULL) {
        return TPM_RC_SUCCESS;
    }

#ifndef WOLFTPM2_NO_WOLFCRYPT
    /* Encode public into buffer */
    (void)XMEMSET(&packet, 0, sizeof(packet));
    (void)XMEMSET(&data, 0, sizeof(data));
    packet.buf = data.buffer;
    packet.size = (int)sizeof(data.buffer);
    TPM2_Packet_AppendPublicArea(&packet, (TPMT_PUBLIC*)&pub->publicArea);
    if (packet.overflow != 0U) {
        /* A truncated public area would produce a wrong Name and corrupt
         * authorization binding, so reject rather than hash a partial area */
        return BUFFER_E;
    }
    data.size = (UINT16)packet.pos;

    hashSz = TPM2_GetHashDigestSize(nameAlg);
    if (hashSz <= 0) {
        return NOT_COMPILED_IN;
    }

    /* Encode hash algorithm in first 2 bytes */
    nameAlg = TPM2_Packet_SwapU16(nameAlg);
    (void)XMEMCPY(&out->name[0], &nameAlg, sizeof(UINT16));

    /* Hash of public area goes into remainder */
    digestSz = (word32)hashSz;
    rc = TPM2_HashCompute(pub->publicArea.nameAlg,
        data.buffer, data.size,
        &out->name[sizeof(UINT16)], &digestSz);

    /* compute final size */
    if (rc == 0) {
        out->size = (UINT16)((size_t)hashSz + sizeof(UINT16));
    }
#else
    (void)out;
    rc = NOT_COMPILED_IN;
#endif
    return rc;
}

/* Convert TPM2B_SENSITIVE to TPM2B_PRIVATE */
/* TPM2B_PRIVATE format:
 *   Integrity (UINT16) + Integrity (HMAC Digest) +
 *   IV (UINT16) + IV +
 *   Sensitive
 */
static int SensitiveToPrivate(TPM2B_SENSITIVE* sens, TPM2B_PRIVATE* priv,
    TPMI_ALG_HASH nameAlg, TPM2B_NAME* name, const WOLFTPM2_KEY* parentKey,
    TPMT_SYM_DEF_OBJECT* sym, TPM2B_DATA* symSeed, int useIv)
{
    int rc = 0;
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int outerWrap = 0, innerWrap = 0;
    int digestSz = 0;
    int integritySz = 0;
    int ivSz = 0;
    int sensSz = 0;
    TPM2B_IV ivField;
    TPM2_Packet packet;
#ifdef WOLFTPM2_PRIVATE_IMPORT
    BYTE* sensitiveData = NULL;
    TPM2B_SYM_KEY symKey;
    TPM2B_DIGEST hmacKey;
#endif

    if (sens == NULL || priv == NULL) {
        return BAD_FUNC_ARG;
    }

    /* if using a parent then use it's integrity algorithm */
    if (parentKey != NULL) {
        nameAlg = parentKey->pub.publicArea.nameAlg;
    }
    digestSz = TPM2_GetHashDigestSize(nameAlg);
    if (digestSz <= 0) {
    #ifdef DEBUG_WOLFTPM
        printf("SensitiveToPrivate: Invalid name algorithm %d\n", nameAlg);
    #endif
        return BAD_FUNC_ARG;
    }

    /* Use outer wrap (Encrypt then Integrity) */
    if (symSeed != NULL && symSeed->size > 0U) {
        outerWrap = 1;
        integritySz = (int)sizeof(word16) + digestSz;
    }

    /* Use inner wrap (Integrity then Encrypt) */
    if (sym != NULL && sym->algorithm != TPM_ALG_NULL) {
        innerWrap = 1;
    }

    /* IV: Generate or use 0 */
    (void)XMEMSET(&ivField, 0, sizeof(ivField));
    if (useIv != 0) {
        /* Encode IV into private buffer */
        (void)XMEMSET(&packet, 0, sizeof(packet));
        packet.buf = &priv->buffer[integritySz];
        packet.size = (int)sizeof(priv->buffer) - integritySz;
        TPM2_Packet_AppendU16(&packet, ivField.size);
        TPM2_Packet_AppendBytes(&packet, ivField.buffer, ivField.size);
        ivSz = packet.pos;
    }

    /* Encode sensitive into private buffer */
    (void)XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = &priv->buffer[integritySz + ivSz];
    packet.size = (int)sizeof(priv->buffer) - (integritySz + ivSz);
    TPM2_Packet_AppendSensitive(&packet, sens);
    sensSz = packet.pos;
    priv->size = (UINT16)((word32)integritySz + (word32)ivSz + (word32)sensSz);
    sensSz = ivSz + sensSz;

#ifdef WOLFTPM2_PRIVATE_IMPORT
    sensitiveData = &priv->buffer[integritySz];
    if (parentKey != NULL) {
        symKey.size = parentKey->handle.symmetric.keyBits.sym;
        if (symKey.size == 0U) {
            /* A parent given as a public area alone, as when a key is
             * wrapped offline for a remote TPM, has no handle symmetric
             * definition. The public area carries it, but only for the
             * types that can be a storage parent. Anything else leaves the
             * size at zero so the wrap is refused below rather than reading
             * an inactive member of the parameters union. */
            switch (parentKey->pub.publicArea.type) {
                case TPM_ALG_RSA:
                    symKey.size = parentKey->pub.publicArea.parameters
                        .rsaDetail.symmetric.keyBits.sym;
                    break;
                case TPM_ALG_ECC:
                    symKey.size = parentKey->pub.publicArea.parameters
                        .eccDetail.symmetric.keyBits.sym;
                    break;
                case TPM_ALG_SYMCIPHER:
                    symKey.size = parentKey->pub.publicArea.parameters
                        .symDetail.sym.keyBits.sym;
                    break;
                default:
                    /* no other value is handled */
                    break;
            }
        }
    }
    else if (sym != NULL) {
        symKey.size = sym->keyBits.sym;
    }
    else {
        rc = BAD_FUNC_ARG;
    }
    if (rc == 0) {
        /* convert from bit to byte and round up */
        symKey.size = (UINT16)((symKey.size + 7U) / 8U);
        /* check for invalid value */
        if (symKey.size > sizeof(symKey.buffer)) {
            rc = BUFFER_E;
        }
        else if (outerWrap != 0 && symKey.size == 0U) {
            /* Only the outer wrap encrypts with this key. KDFa returns
             * success for a zero length request, so without this the
             * sensitive would reach the cipher with no key. */
            rc = BAD_FUNC_ARG;
        }
        else {
            /* nothing to do */
        }
    }
#endif

    if (innerWrap != 0 && outerWrap == 0) {
        /* A symmetric definition without an outer wrap seed would emit the
         * sensitive unprotected (inner-wrap-only is not implemented); reject
         * rather than return success with plaintext. When an outer wrap is
         * present it applies this symmetric encryption. */
        rc = NOT_COMPILED_IN;
    }

    if (rc == 0 && outerWrap != 0) {
    #ifdef WOLFTPM2_PRIVATE_IMPORT
        /* Generate symmetric key for encryption of inner values */
        rc = TPM2_KDFa_ex(nameAlg, symSeed->buffer, symSeed->size, "STORAGE",
            name->name, name->size, NULL, 0,
            symKey.buffer, symKey.size);
        if (rc == (int)symKey.size) {
            rc = 0;
        }
        else {
        #ifdef DEBUG_WOLFTPM
            printf("KDFa STORAGE Gen Error %d\n", rc);
        #endif
            rc = TPM_RC_FAILURE;
        }

        /* Encrypt the Sensitive Area using the generated symmetric key */
        if (rc == 0) {
            rc = TPM2_AesCfbEncrypt(symKey.buffer, (int)symKey.size,
                ivField.buffer, sensitiveData, (word32)sensSz);
            if (rc != 0) {
            #ifdef DEBUG_WOLFTPM
                printf("SensitiveToPrivate AES error %d!\n", rc);
            #endif
            }
        }

        /* Generate HMAC key for generation of the integrity value */
        if (rc == 0) {
            hmacKey.size = (UINT16)digestSz;
            rc = TPM2_KDFa_ex(nameAlg, symSeed->buffer, symSeed->size,
                        "INTEGRITY", NULL, 0, NULL, 0,
                        hmacKey.buffer, hmacKey.size);
            if (rc == (int)hmacKey.size) {
                rc = 0;
            }
            else {
            #ifdef DEBUG_WOLFTPM
                printf("KDFa INTEGRITY Gen Error %d\n", rc);
            #endif
                rc = TPM_RC_FAILURE;
            }
        }

        /* Compute HMAC integrity over encrypted data and name */
        if (rc == 0) {
            rc = TPM2_HmacCompute(nameAlg,
                hmacKey.buffer, hmacKey.size,
                sensitiveData, (word32)sensSz,
                name->name, name->size,
                &priv->buffer[sizeof(word16)], NULL);
            if (rc != 0) {
            #ifdef DEBUG_WOLFTPM
                printf("SensitiveToPrivate HMAC error %d!\n", rc);
            #endif
            }
        }

        /* store the size of the integrity */
        if (rc == 0) {
            TPM2_Packet_U16ToByteArray((word16)digestSz, &priv->buffer[0]);
        }

        TPM2_ForceZero(&symKey, sizeof(symKey));
        TPM2_ForceZero(&hmacKey, sizeof(hmacKey));
    #else
        (void)name;
        (void)sensSz;
        rc = NOT_COMPILED_IN;
    #endif
    }

#else
    (void)sens;
    (void)priv;
    (void)nameAlg;
    (void)name;
    (void)parentKey;
    (void)sym;
    (void)symSeed;
    (void)useIv;
    rc = NOT_COMPILED_IN;
#endif
    /* a failed wrap leaves the marshalled sensitive area in the clear */
    if (rc != 0 && priv != NULL) {
        TPM2_ForceZero(priv, sizeof(*priv));
    }
    return rc;
}

int wolfTPM2_SensitiveToPrivate(TPM2B_SENSITIVE* sens, TPM2B_PRIVATE* priv,
    TPMI_ALG_HASH nameAlg, TPM2B_NAME* name, const WOLFTPM2_KEY* parentKey,
    TPMT_SYM_DEF_OBJECT* sym, TPM2B_DATA* symSeed)
{
    return SensitiveToPrivate(sens, priv, nameAlg, name, parentKey, sym,
        symSeed, 0);
}

/* Import external private key */
int wolfTPM2_ImportPrivateKey(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEYBLOB* keyBlob, const TPM2B_PUBLIC* pub, TPM2B_SENSITIVE* sens)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(importIn, Import_In);
    WOLFTPM2_DECLARE_VAR(importOut, Import_Out);
    TPM2B_NAME name;
    TPM2B_DATA symSeed;

    /* Without a storage parent there is no key to protect the import seed,
     * so the sensitive area would be marshalled unwrapped. */
    if (dev == NULL || parentKey == NULL || keyBlob == NULL || pub == NULL ||
            sens == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(importIn, Import_In);
    WOLFTPM2_ALLOC_VAR(importOut, Import_Out);
    (void)XMEMSET(&symSeed, 0, sizeof(symSeed));

    if (rc == TPM_RC_SUCCESS) {
        /* set session auth for parent key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, &parentKey->handle);
    }
    if (rc == TPM_RC_SUCCESS) {
        /* Import private key */
        (void)XMEMSET(importIn, 0, sizeof(*importIn));
        importIn->parentHandle = parentKey->handle.hndl;
        wolfTPM2_CopyPub(&importIn->objectPublic, pub);
        importIn->symmetricAlg.algorithm = TPM_ALG_NULL;
        rc = wolfTPM2_ComputeName(pub, &name);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("wolfTPM2_ComputeName: failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        /* Get symmetric seed for KDFa */
        rc = wolfTPM2_EncryptSecret(dev, parentKey, &symSeed,
            &importIn->inSymSeed, "DUPLICATE");
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("wolfTPM2_EncryptSecret: failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        /* Encrypt sensitive */
        rc = wolfTPM2_SensitiveToPrivate(sens, &importIn->duplicate,
            pub->publicArea.nameAlg, &name, parentKey, &importIn->symmetricAlg,
            &symSeed);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("wolfTPM2_SensitiveToPrivate: failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_Import(importIn, importOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_Import: failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        wolfTPM2_CopySymmetric(&keyBlob->handle.symmetric,
            &importIn->objectPublic.publicArea.parameters.asymDetail.symmetric);
        wolfTPM2_CopyPub(&keyBlob->pub, &importIn->objectPublic);
        wolfTPM2_CopyPriv(&keyBlob->priv, &importOut->outPrivate);
    }

    TPM2_ForceZero(&symSeed, sizeof(symSeed));
    TPM2_ForceZero(importIn, sizeof(*importIn));
    TPM2_ForceZero(importOut, sizeof(*importOut));
    WOLFTPM2_FREE_VAR(importIn);
    WOLFTPM2_FREE_VAR(importOut);
    return rc;
}

/* Import and Load external private key to TPM */
int wolfTPM2_LoadPrivateKey(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEY* key, const TPM2B_PUBLIC* pub, TPM2B_SENSITIVE* sens)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(keyBlob, WOLFTPM2_KEYBLOB);

    if (dev == NULL || key == NULL || pub == NULL || sens == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(keyBlob, WOLFTPM2_KEYBLOB);
    if (rc == TPM_RC_SUCCESS) {
        (void)XMEMCPY(keyBlob, key, sizeof(WOLFTPM2_KEY));
        rc = wolfTPM2_ImportPrivateKey(dev, parentKey, keyBlob, pub, sens);
        if (rc == 0) {
            rc = wolfTPM2_LoadKey(dev, keyBlob,
                (WOLFTPM2_HANDLE*)&parentKey->handle);
        }

        /* return loaded key */
        key->handle.hndl = keyBlob->handle.hndl;
        wolfTPM2_CopyName(&key->handle.name, &keyBlob->handle.name);
        wolfTPM2_CopySymmetric(&key->handle.symmetric, &keyBlob->handle.symmetric);
        wolfTPM2_CopyPub(&key->pub, &keyBlob->pub);
        wolfTPM2_CopyAuth(&key->handle.auth, &sens->sensitiveArea.authValue);

        TPM2_ForceZero(keyBlob, sizeof(*keyBlob));
    }

    WOLFTPM2_FREE_VAR(keyBlob);
    return rc;
}

int wolfTPM2_LoadRsaPublicKey_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg)
{
    TPM2B_PUBLIC pub;

    if (dev == NULL || key == NULL || rsaPub == NULL) {
        return BAD_FUNC_ARG;
    }
    if (rsaPubSz > sizeof(pub.publicArea.unique.rsa.buffer)) {
        return BUFFER_E;
    }

    /* To support TPM hardware and firmware versions that do not allow
        small exponents */
#ifndef WOLFTPM_NO_SOFTWARE_RSA
    /* The TPM reference implementation does not support an exponent size
       smaller than 7 nor does it allow keys to be created on the TPM with a
       public exponent less than 2^16 + 1. */
    if (exponent < 7U) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM based RSA with exponent %u not allowed! Using soft RSA\n",
            exponent);
    #endif
        return TPM_RC_KEY;
    }
#endif

    (void)XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_RSA;
    /* make sure nameAlg is set for ticket */
    pub.publicArea.nameAlg = WOLFTPM2_WRAP_DIGEST;
    pub.publicArea.objectAttributes = (TPMA_OBJECT_sign | TPMA_OBJECT_decrypt |
        TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA | TPMA_OBJECT_stClear);
    pub.publicArea.parameters.rsaDetail.symmetric.algorithm = TPM_ALG_NULL;
    pub.publicArea.parameters.rsaDetail.keyBits = (UINT16)(rsaPubSz * 8U);
    pub.publicArea.parameters.rsaDetail.exponent = exponent;
    pub.publicArea.parameters.rsaDetail.scheme.scheme = scheme;
    pub.publicArea.parameters.rsaDetail.scheme.details.anySig.hashAlg = hashAlg;
    pub.publicArea.unique.rsa.size = (UINT16)rsaPubSz;
    (void)XMEMCPY(pub.publicArea.unique.rsa.buffer, rsaPub, rsaPubSz);

    return wolfTPM2_LoadPublicKey(dev, key, &pub);
}

int wolfTPM2_LoadRsaPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent)
{
    return wolfTPM2_LoadRsaPublicKey_ex(dev, key, rsaPub, rsaPubSz, exponent,
        TPM_ALG_NULL, TPM_ALG_NULL);
}

int wolfTPM2_ImportRsaPrivateKeySeed(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob, const byte* rsaPub,
    word32 rsaPubSz, word32 exponent, const byte* rsaPriv, word32 rsaPrivSz,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg, TPMA_OBJECT attributes,
    byte* seed, word32 seedSz)
{
    int rc = TPM_RC_SUCCESS;
    WOLFTPM2_DECLARE_VAR(pub, TPM2B_PUBLIC);
    WOLFTPM2_DECLARE_VAR(sens, TPM2B_SENSITIVE);
    word32 digestSz = 0;

    if (dev == NULL || keyBlob == NULL || rsaPub == NULL || rsaPriv == NULL) {
        return BAD_FUNC_ARG;
    }
    if (rsaPubSz > sizeof(pub->publicArea.unique.rsa.buffer)) {
        return BUFFER_E;
    }
    if (rsaPrivSz > sizeof(sens->sensitiveArea.sensitive.rsa.buffer)) {
        return BUFFER_E;
    }

    WOLFTPM2_ALLOC_VAR(pub, TPM2B_PUBLIC);
    WOLFTPM2_ALLOC_VAR(sens, TPM2B_SENSITIVE);

    if (rc == TPM_RC_SUCCESS) {
        /* Set up public key */
        (void)XMEMSET(pub, 0, sizeof(*pub));
        pub->publicArea.type = TPM_ALG_RSA;
        pub->publicArea.nameAlg = WOLFTPM2_WRAP_DIGEST;
        pub->publicArea.objectAttributes = attributes;
        pub->publicArea.parameters.rsaDetail.keyBits = (UINT16)(rsaPubSz * 8U);
        pub->publicArea.parameters.rsaDetail.exponent = exponent;
        pub->publicArea.parameters.rsaDetail.scheme.scheme = scheme;
        pub->publicArea.parameters.rsaDetail.scheme.details.anySig.hashAlg =
            hashAlg;
        pub->publicArea.unique.rsa.size = (UINT16)rsaPubSz;
        (void)XMEMCPY(pub->publicArea.unique.rsa.buffer, rsaPub, rsaPubSz);

        /* For fixedParent or (decrypt and restricted) enable symmetric */
        if (((attributes & TPMA_OBJECT_fixedParent) != 0U) ||
               (((attributes & TPMA_OBJECT_decrypt) != 0U) &&
                ((attributes & TPMA_OBJECT_restricted) != 0U))) {
            pub->publicArea.parameters.rsaDetail.symmetric.algorithm = TPM_ALG_AES;
            /* Scale AES key size to match RSA key strength (matches
             * GetKeyTemplateRSA pattern) */
            pub->publicArea.parameters.rsaDetail.symmetric.keyBits.aes =
                (rsaPubSz * 8U > 2048U) ? 256U : 128U;
            pub->publicArea.parameters.rsaDetail.symmetric.mode.aes = TPM_ALG_CFB;
        }
        else {
            pub->publicArea.parameters.rsaDetail.symmetric.algorithm = TPM_ALG_NULL;
        }

        /* Set up private key */
        (void)XMEMSET(sens, 0, sizeof(*sens));
        sens->sensitiveArea.sensitiveType = TPM_ALG_RSA;
        if (keyBlob->handle.auth.size > 0U) {
            TPM2B_AUTH* auth = &sens->sensitiveArea.authValue;
            auth->size = keyBlob->handle.auth.size;
            if (auth->size > sizeof(auth->buffer)) {
                auth->size = (UINT16)sizeof(auth->buffer);
            }
            (void)XMEMCPY(auth->buffer, keyBlob->handle.auth.buffer,
                auth->size);
        }
        sens->sensitiveArea.sensitive.rsa.size = (UINT16)rsaPrivSz;
        (void)XMEMCPY(sens->sensitiveArea.sensitive.rsa.buffer, rsaPriv,
            rsaPrivSz);

        /* Use Seed */
        digestSz = (word32)TPM2_GetHashDigestSize(pub->publicArea.nameAlg);
        if (digestSz == 0U ||
            digestSz > sizeof(sens->sensitiveArea.seedValue.buffer)) {
        #ifdef DEBUG_WOLFTPM
            printf("Import RSA name alg size invalid! %d\n", digestSz);
        #endif
            rc = BUFFER_E;
        }
    }

    if (rc == TPM_RC_SUCCESS) {
        if (seed != NULL) {
            /* use custom seed */
            if (seedSz != digestSz) {
            #ifdef DEBUG_WOLFTPM
                printf("Import RSA seed size invalid! %d != %d\n",
                    seedSz, digestSz);
            #endif
                rc = BAD_FUNC_ARG;
            }
            else {
                sens->sensitiveArea.seedValue.size = (UINT16)seedSz;
                (void)XMEMCPY(sens->sensitiveArea.seedValue.buffer, seed,
                    seedSz);
            }
        }
        else {
            /* assign random seed */
            sens->sensitiveArea.seedValue.size = (UINT16)digestSz;
            rc = TPM2_GetNonceNoLock(sens->sensitiveArea.seedValue.buffer,
                (int)sens->sensitiveArea.seedValue.size);
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_ImportPrivateKey(dev, parentKey, keyBlob, pub, sens);
    }

    TPM2_ForceZero(sens, sizeof(*sens));
    WOLFTPM2_FREE_VAR(pub);
    WOLFTPM2_FREE_VAR(sens);
    return rc;
}
int wolfTPM2_ImportRsaPrivateKey(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob, const byte* rsaPub,
    word32 rsaPubSz, word32 exponent, const byte* rsaPriv, word32 rsaPrivSz,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg)
{
    TPMA_OBJECT attributes = (TPMA_OBJECT_sign | TPMA_OBJECT_decrypt |
        TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA);
    return wolfTPM2_ImportRsaPrivateKeySeed(dev, parentKey, keyBlob,
        rsaPub, rsaPubSz, exponent, rsaPriv, rsaPrivSz, scheme, hashAlg,
        attributes, NULL, 0);
}

int wolfTPM2_LoadRsaPrivateKey_ex(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEY* key, const byte* rsaPub,
    word32 rsaPubSz, word32 exponent, const byte* rsaPriv, word32 rsaPrivSz,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(keyBlob, WOLFTPM2_KEYBLOB);

    if (dev == NULL || key == NULL || rsaPub == NULL || rsaPriv == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(keyBlob, WOLFTPM2_KEYBLOB);
    if (rc == TPM_RC_SUCCESS) {
        (void)XMEMCPY(keyBlob, key, sizeof(WOLFTPM2_KEY));
        rc = wolfTPM2_ImportRsaPrivateKey(dev, parentKey, keyBlob, rsaPub, rsaPubSz,
            exponent, rsaPriv, rsaPrivSz, scheme, hashAlg);
        if (rc == 0) {
            rc = wolfTPM2_LoadKey(dev, keyBlob,
                (WOLFTPM2_HANDLE*)&parentKey->handle);
        }

        /* return loaded key */
        wolfTPM2_CopyKeyFromBlob(key, keyBlob);

        TPM2_ForceZero(keyBlob, sizeof(*keyBlob));
    }

    WOLFTPM2_FREE_VAR(keyBlob);
    return rc;
}

int wolfTPM2_LoadRsaPrivateKey(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEY* key, const byte* rsaPub, word32 rsaPubSz, word32 exponent,
    const byte* rsaPriv, word32 rsaPrivSz)
{
    return wolfTPM2_LoadRsaPrivateKey_ex(dev, parentKey, key, rsaPub, rsaPubSz,
        exponent, rsaPriv, rsaPrivSz, TPM_ALG_NULL, TPM_ALG_NULL);
}

int wolfTPM2_LoadEccPublicKey_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    int curveId, const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    TPMI_ALG_ECC_SCHEME scheme, TPMI_ALG_HASH hashAlg,
    TPMA_OBJECT objectAttributes)
{
    TPM2B_PUBLIC pub;

    if (dev == NULL || key == NULL || eccPubX == NULL || eccPubY == NULL) {
        return BAD_FUNC_ARG;
    }
    if (eccPubXSz > sizeof(pub.publicArea.unique.ecc.x.buffer)) {
        return BUFFER_E;
    }
    if (eccPubYSz > sizeof(pub.publicArea.unique.ecc.y.buffer)) {
        return BUFFER_E;
    }
    /* TPMS_SCHEME_ECDAA requires a 'count' field this helper cannot
     * supply. Callers needing ECDAA must build TPM2B_PUBLIC manually and
     * use wolfTPM2_LoadPublicKey directly. */
    if (scheme == TPM_ALG_ECDAA) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_ECC;
    /* make sure nameAlg is set for ticket */
    pub.publicArea.nameAlg = WOLFTPM2_WRAP_DIGEST;
    pub.publicArea.objectAttributes = objectAttributes;
    pub.publicArea.parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
    pub.publicArea.parameters.eccDetail.scheme.scheme = scheme;
    if (scheme != TPM_ALG_NULL) {
        pub.publicArea.parameters.eccDetail.scheme.details.any.hashAlg =
            hashAlg;
    }
    pub.publicArea.parameters.eccDetail.curveID = (TPM_ECC_CURVE)curveId;
    pub.publicArea.parameters.eccDetail.kdf.scheme = TPM_ALG_NULL;
    pub.publicArea.unique.ecc.x.size = (UINT16)eccPubXSz;
    (void)XMEMCPY(pub.publicArea.unique.ecc.x.buffer, eccPubX, eccPubXSz);
    pub.publicArea.unique.ecc.y.size = (UINT16)eccPubYSz;
    (void)XMEMCPY(pub.publicArea.unique.ecc.y.buffer, eccPubY, eccPubYSz);

    return wolfTPM2_LoadPublicKey(dev, key, &pub);
}

int wolfTPM2_LoadEccPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key, int curveId,
    const byte* eccPubX, word32 eccPubXSz, const byte* eccPubY, word32 eccPubYSz)
{
    return wolfTPM2_LoadEccPublicKey_ex(dev, key, curveId,
        eccPubX, eccPubXSz, eccPubY, eccPubYSz,
        TPM_ALG_ECDSA, WOLFTPM2_WRAP_DIGEST,
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA);
}

int wolfTPM2_ImportEccPrivateKeySeed(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEYBLOB* keyBlob, int curveId,
    const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    const byte* eccPriv, word32 eccPrivSz,
    TPMA_OBJECT attributes, byte* seed, word32 seedSz)
{
    int rc = 0;
    WOLFTPM2_DECLARE_VAR(pub, TPM2B_PUBLIC);
    WOLFTPM2_DECLARE_VAR(sens, TPM2B_SENSITIVE);
    word32 digestSz = 0;

    if (dev == NULL || keyBlob == NULL || eccPubX == NULL || eccPubY == NULL ||
        eccPriv == NULL) {
        return BAD_FUNC_ARG;
    }
    if (eccPubXSz > sizeof(pub->publicArea.unique.ecc.x.buffer)) {
        return BUFFER_E;
    }
    if (eccPubYSz > sizeof(pub->publicArea.unique.ecc.y.buffer)) {
        return BUFFER_E;
    }
    if (eccPrivSz > sizeof(sens->sensitiveArea.sensitive.ecc.buffer)) {
        return BUFFER_E;
    }

    WOLFTPM2_ALLOC_VAR(pub, TPM2B_PUBLIC);
    WOLFTPM2_ALLOC_VAR(sens, TPM2B_SENSITIVE);

    if (rc == 0) {
        /* Set up public key */
        (void)XMEMSET(pub, 0, sizeof(*pub));
        pub->publicArea.type = TPM_ALG_ECC;
        pub->publicArea.nameAlg = WOLFTPM2_WRAP_DIGEST;
        pub->publicArea.objectAttributes = attributes;
        pub->publicArea.parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
        /* if both sign and decrypt are set then must use NULL algorithm */
        pub->publicArea.parameters.eccDetail.scheme.scheme =
            (((attributes & TPMA_OBJECT_sign) != 0U) &&
             ((attributes & TPMA_OBJECT_decrypt) != 0U)) ?
                TPM_ALG_NULL : TPM_ALG_ECDSA;
        pub->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg =
            WOLFTPM2_WRAP_DIGEST;
        pub->publicArea.parameters.eccDetail.curveID = (TPM_ECC_CURVE)curveId;
        pub->publicArea.parameters.eccDetail.kdf.scheme = TPM_ALG_NULL;
        pub->publicArea.unique.ecc.x.size = (UINT16)eccPubXSz;
        (void)XMEMCPY(pub->publicArea.unique.ecc.x.buffer, eccPubX, eccPubXSz);
        pub->publicArea.unique.ecc.y.size = (UINT16)eccPubYSz;
        (void)XMEMCPY(pub->publicArea.unique.ecc.y.buffer, eccPubY, eccPubYSz);

        /* Set up private key */
        (void)XMEMSET(sens, 0, sizeof(*sens));
        sens->sensitiveArea.sensitiveType = TPM_ALG_ECC;
        if (keyBlob->handle.auth.size > 0U) {
            TPM2B_AUTH* auth = &sens->sensitiveArea.authValue;
            auth->size = keyBlob->handle.auth.size;
            if (auth->size > sizeof(auth->buffer)) {
                auth->size = (UINT16)sizeof(auth->buffer);
            }
            (void)XMEMCPY(auth->buffer, keyBlob->handle.auth.buffer,
                auth->size);
        }
        sens->sensitiveArea.sensitive.ecc.size = (UINT16)eccPrivSz;
        (void)XMEMCPY(sens->sensitiveArea.sensitive.ecc.buffer, eccPriv,
            eccPrivSz);

        /* Use Seed */
        digestSz = (word32)TPM2_GetHashDigestSize(pub->publicArea.nameAlg);
        if (digestSz == 0U ||
            digestSz > sizeof(sens->sensitiveArea.seedValue.buffer)) {
        #ifdef DEBUG_WOLFTPM
            printf("Import ECC name alg size invalid! %d\n", digestSz);
        #endif
            rc = BUFFER_E;
        }
    }

    if (rc == 0) {
        if (seed != NULL) {
            /* use custom seed */
            if (seedSz != digestSz) {
            #ifdef DEBUG_WOLFTPM
                printf("Import ECC seed size invalid! %d != %d\n",
                    seedSz, digestSz);
            #endif
                rc = BAD_FUNC_ARG;
            }
            else {
                sens->sensitiveArea.seedValue.size = (UINT16)seedSz;
                (void)XMEMCPY(sens->sensitiveArea.seedValue.buffer, seed,
                    seedSz);
            }
        }
        else {
            /* assign random seed */
            sens->sensitiveArea.seedValue.size = (UINT16)digestSz;
            rc = TPM2_GetNonceNoLock(sens->sensitiveArea.seedValue.buffer,
                (int)sens->sensitiveArea.seedValue.size);
        }
    }

    if (rc == 0) {
        rc = wolfTPM2_ImportPrivateKey(dev, parentKey, keyBlob, pub, sens);
    }
    TPM2_ForceZero(sens, sizeof(*sens));
    WOLFTPM2_FREE_VAR(pub);
    WOLFTPM2_FREE_VAR(sens);
    return rc;
}

int wolfTPM2_ImportEccPrivateKey(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEYBLOB* keyBlob, int curveId,
    const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    const byte* eccPriv, word32 eccPrivSz)
{
    TPMA_OBJECT attributes = (TPMA_OBJECT_sign | TPMA_OBJECT_decrypt |
        TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA);
    return wolfTPM2_ImportEccPrivateKeySeed(dev, parentKey, keyBlob, curveId,
        eccPubX, eccPubXSz, eccPubY, eccPubYSz, eccPriv, eccPrivSz, attributes,
        NULL, 0);
}

int wolfTPM2_LoadEccPrivateKey(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEY* key, int curveId,
    const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    const byte* eccPriv, word32 eccPrivSz)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(keyBlob, WOLFTPM2_KEYBLOB);

    if (dev == NULL || key == NULL || eccPubX == NULL || eccPubY == NULL ||
        eccPriv == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(keyBlob, WOLFTPM2_KEYBLOB);
    if (rc == TPM_RC_SUCCESS) {
        (void)XMEMCPY(keyBlob, key, sizeof(WOLFTPM2_KEY));
        rc = wolfTPM2_ImportEccPrivateKey(dev, parentKey, keyBlob, curveId,
            eccPubX, eccPubXSz, eccPubY, eccPubYSz, eccPriv, eccPrivSz);
        if (rc == 0) {
            rc = wolfTPM2_LoadKey(dev, keyBlob,
                (WOLFTPM2_HANDLE*)&parentKey->handle);
        }

        /* return loaded key */
        wolfTPM2_CopyKeyFromBlob(key, keyBlob);

        TPM2_ForceZero(keyBlob, sizeof(*keyBlob));
    }

    WOLFTPM2_FREE_VAR(keyBlob);
    return rc;
}

int wolfTPM2_ReadPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const TPM_HANDLE handle)
{
    int rc;
    ReadPublic_In  readPubIn;
    ReadPublic_Out readPubOut;

    if (dev == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Read public key */
    (void)XMEMSET(&readPubIn, 0, sizeof(readPubIn));
    (void)XMEMSET(&readPubOut, 0, sizeof(readPubOut));
    readPubIn.objectHandle = handle;
    rc = TPM2_ReadPublic(&readPubIn, &readPubOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_ReadPublic failed %d: %s\n", rc, wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    key->handle.hndl = readPubIn.objectHandle;
    wolfTPM2_CopySymmetric(&key->handle.symmetric,
            &readPubOut.outPublic.publicArea.parameters.asymDetail.symmetric);
    wolfTPM2_CopyName(&key->handle.name, &readPubOut.name);
    wolfTPM2_CopyPub(&key->pub, &readPubOut.outPublic);

#ifdef DEBUG_WOLFTPM
    printf("TPM2_ReadPublic Handle 0x%x: pub %d, name %d, qualifiedName %d\n",
        (word32)readPubIn.objectHandle,
        readPubOut.outPublic.size, readPubOut.name.size,
        readPubOut.qualifiedName.size);
#endif

    return rc;
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
#ifndef NO_ASN
#ifndef NO_RSA
int wolfTPM2_DecodeRsaDer(const byte* der, word32 derSz,
    TPM2B_PUBLIC* pub, TPM2B_SENSITIVE* sens, TPMA_OBJECT attributes)
{
    int rc = 0;
    WOLFTPM2_DECLARE_VAR(key, RsaKey);
    word32 idx = 0;
    byte e[sizeof(word32)];
    WOLFTPM2_DECLARE_BUF(n, RSA_MAX_SIZE / 8);
    WOLFTPM2_DECLARE_BUF(d, RSA_MAX_SIZE / 8);
    WOLFTPM2_DECLARE_BUF(p, RSA_MAX_SIZE / 8);
    WOLFTPM2_DECLARE_BUF(q, RSA_MAX_SIZE / 8);
    word32  eSz = (word32)sizeof(e);
    word32  nSz = RSA_MAX_SIZE / 8;
    word32  dSz = RSA_MAX_SIZE / 8;
    word32  pSz = RSA_MAX_SIZE / 8;
    word32  qSz = RSA_MAX_SIZE / 8;
    int isPrivateKey = 0;

    WOLFTPM2_ALLOC_VAR(key, RsaKey);
    WOLFTPM2_ALLOC_BUF(n, RSA_MAX_SIZE / 8);
    WOLFTPM2_ALLOC_BUF(d, RSA_MAX_SIZE / 8);
    WOLFTPM2_ALLOC_BUF(p, RSA_MAX_SIZE / 8);
    WOLFTPM2_ALLOC_BUF(q, RSA_MAX_SIZE / 8);

    if (attributes == 0U) {
        if (sens != NULL) {
            /* Imported private keys: restricted must not be set when both
             * sign and decrypt are set (TPM 2.0 Part 2 Table 31), and
             * sensitiveDataOrigin must not be set for imported keys */
            attributes = (TPMA_OBJECT_sign |
                          TPMA_OBJECT_decrypt |
                          TPMA_OBJECT_userWithAuth |
                          TPMA_OBJECT_noDA);
        }
        else {
            attributes = (TPMA_OBJECT_restricted |
                          TPMA_OBJECT_sensitiveDataOrigin |
                          TPMA_OBJECT_sign |
                          TPMA_OBJECT_userWithAuth |
                          TPMA_OBJECT_noDA);
        }
    }

    if (rc == 0) {
        (void)XMEMSET(n, 0, RSA_MAX_SIZE / 8);
        (void)XMEMSET(d, 0, RSA_MAX_SIZE / 8);
        (void)XMEMSET(p, 0, RSA_MAX_SIZE / 8);
        (void)XMEMSET(q, 0, RSA_MAX_SIZE / 8);
        rc = wc_InitRsaKey(key, NULL);
    }
    if (rc == 0) {
        idx = 0;
    #ifdef HAVE_PKCS8
        /* skip PKCS8 header */
        (void)wc_GetPkcs8TraditionalOffset((byte*)der, &idx, derSz);
    #endif
        rc = wc_RsaPrivateKeyDecode(der, &idx, key, derSz);
        if (rc == 0) {
            isPrivateKey = 1;
        }
        else {
            idx = 0;
            rc = wc_RsaPublicKeyDecode(der, &idx, key, derSz);
        }
        if (rc == 0) {
            if (isPrivateKey != 0) {
                PRIVATE_KEY_UNLOCK();
                rc = wc_RsaExportKey(key, e, &eSz, n, &nSz, d, &dSz,
                    p, &pSz, q, &qSz);
                PRIVATE_KEY_LOCK();
            }
            else {
                rc = wc_RsaFlattenPublicKey(key, e, &eSz, n, &nSz);
            }
        }
        if (rc == 0 && nSz > sizeof(pub->publicArea.unique.rsa.buffer)) {
            rc = BUFFER_E;
        }
        if (rc == 0 && sens != NULL && isPrivateKey != 0 &&
                qSz > sizeof(sens->sensitiveArea.sensitive.rsa.buffer)) {
            rc = BUFFER_E;
        }
        if (rc == 0) {
            TPMS_RSA_PARMS* rsa = &pub->publicArea.parameters.rsaDetail;
            /* Set up public key */
            pub->publicArea.type = TPM_ALG_RSA;
            pub->publicArea.nameAlg = WOLFTPM2_WRAP_DIGEST;
            pub->publicArea.objectAttributes = attributes;
            rsa->keyBits = (UINT16)(nSz * 8U);
            rsa->exponent = wolfTPM2_RsaKey_Exponent(e, eSz);
            /* if both sign and decrypt are set then must use NULL scheme */
            rsa->scheme.scheme =
                (((attributes & TPMA_OBJECT_sign) != 0U) &&
                 ((attributes & TPMA_OBJECT_decrypt) != 0U)) ?
                    TPM_ALG_NULL :
                (((attributes & TPMA_OBJECT_sign) != 0U) ? TPM_ALG_RSASSA :
                    TPM_ALG_NULL);
            rsa->scheme.details.anySig.hashAlg = WOLFTPM2_WRAP_DIGEST;
            pub->publicArea.unique.rsa.size = (UINT16)nSz;
            (void)XMEMCPY(pub->publicArea.unique.rsa.buffer, n, nSz);

            /* For fixedParent or (decrypt and restricted) enable symmetric.
             * Match the AES wrap strength to the asymmetric key strength
             * the same way GetKeyTemplateRSA / ImportRsaPrivateKeySeed do
             * so a 3072+ bit parent does not silently downgrade child key
             * protection to AES-128. */
            if (((attributes & TPMA_OBJECT_fixedParent) != 0U) ||
                (((attributes & TPMA_OBJECT_decrypt) != 0U) &&
                    ((attributes & TPMA_OBJECT_restricted) != 0U))) {
                rsa->symmetric.algorithm = TPM_ALG_AES;
                rsa->symmetric.keyBits.aes = (nSz * 8U > 2048U) ? 256U : 128U;
                rsa->symmetric.mode.aes = TPM_ALG_CFB;
            }
            else {
                rsa->symmetric.algorithm = TPM_ALG_NULL;
            }

            /* Set up private key */
            if (sens != NULL && isPrivateKey != 0) {
                sens->sensitiveArea.sensitiveType = TPM_ALG_RSA;
                sens->sensitiveArea.sensitive.rsa.size = (UINT16)qSz;
                (void)XMEMCPY(sens->sensitiveArea.sensitive.rsa.buffer, q, qSz);
            }
        }
        (void)wc_FreeRsaKey(key);
        TPM2_ForceZero(key, sizeof(RsaKey));
    }

    TPM2_ForceZero(d, RSA_MAX_SIZE / 8);
    TPM2_ForceZero(p, RSA_MAX_SIZE / 8);
    TPM2_ForceZero(q, RSA_MAX_SIZE / 8);
    WOLFTPM2_FREE_VAR(key);
    WOLFTPM2_FREE_BUF(n);
    WOLFTPM2_FREE_BUF(d);
    WOLFTPM2_FREE_BUF(p);
    WOLFTPM2_FREE_BUF(q);
    return rc;
}
#endif /* !NO_RSA */
#ifdef HAVE_ECC
int wolfTPM2_DecodeEccDer(const byte* der, word32 derSz, TPM2B_PUBLIC* pub,
    TPM2B_SENSITIVE* sens, TPMA_OBJECT attributes)
{
    int rc;
    int curveId = 0;
    word32 idx;
    WOLFTPM2_DECLARE_VAR(key, ecc_key);
    byte    d[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    byte    qx[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    byte    qy[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    word32  dSz = (word32)sizeof(d);
    word32  qxSz = (word32)sizeof(qx);
    word32  qySz = (word32)sizeof(qy);
    int isPrivateKey = 0;

    (void)XMEMSET(d, 0, sizeof(d));
    (void)XMEMSET(qx, 0, sizeof(qx));
    (void)XMEMSET(qy, 0, sizeof(qy));

    rc = 0;
    WOLFTPM2_ALLOC_VAR(key, ecc_key);

    if (attributes == 0U) {
        if (sens != NULL) {
            /* Imported private keys: restricted must not be set when both
             * sign and decrypt are set (TPM 2.0 Part 2 Table 31), and
             * sensitiveDataOrigin must not be set for imported keys */
            attributes = (TPMA_OBJECT_sign |
                          TPMA_OBJECT_decrypt |
                          TPMA_OBJECT_userWithAuth |
                          TPMA_OBJECT_noDA);
        }
        else {
            attributes = (TPMA_OBJECT_restricted |
                          TPMA_OBJECT_sensitiveDataOrigin |
                          TPMA_OBJECT_sign |
                          TPMA_OBJECT_userWithAuth |
                          TPMA_OBJECT_noDA);
        }
    }

    if (rc == 0) {
        rc = wc_ecc_init(key);
    }
    if (rc == 0) {
        idx = 0;
        rc = wc_EccPrivateKeyDecode(der, &idx, key, derSz);
        if (rc == 0) {
            isPrivateKey = 1;
        }
        else {
            idx = 0;
            rc = wc_EccPublicKeyDecode(der, &idx, key, derSz);
        }
        if (rc == 0) {
            curveId = TPM2_GetTpmCurve(key->dp->id);
            if (curveId < 0) {
                rc = curveId;
            }
            else if (isPrivateKey != 0) {
                PRIVATE_KEY_UNLOCK();
                rc = wc_ecc_export_private_raw(key, qx, &qxSz, qy, &qySz,
                    d, &dSz);
                PRIVATE_KEY_LOCK();
            }
            else {
                rc = wc_ecc_export_public_raw(key, qx, &qxSz, qy, &qySz);
            }
        }
        if (rc == 0 && qxSz > sizeof(pub->publicArea.unique.ecc.x.buffer)) {
            rc = BUFFER_E;
        }
        if (rc == 0 && qySz > sizeof(pub->publicArea.unique.ecc.y.buffer)) {
            rc = BUFFER_E;
        }
        if (rc == 0 && sens != NULL && isPrivateKey != 0 &&
                dSz > sizeof(sens->sensitiveArea.sensitive.ecc.buffer)) {
            rc = BUFFER_E;
        }
        if (rc == 0) {
            TPMS_ECC_PARMS* ecc = &pub->publicArea.parameters.eccDetail;
            /* Set up public key */
            pub->publicArea.type = TPM_ALG_ECC;
            pub->publicArea.nameAlg = WOLFTPM2_WRAP_DIGEST;
            pub->publicArea.objectAttributes = attributes;
            ecc->symmetric.algorithm = TPM_ALG_NULL;
            /* if both sign and decrypt are set then must use NULL scheme */
            ecc->scheme.scheme =
                (((attributes & TPMA_OBJECT_sign) != 0U) &&
                 ((attributes & TPMA_OBJECT_decrypt) != 0U)) ?
                    TPM_ALG_NULL :
                (((attributes & TPMA_OBJECT_sign) != 0U) ? TPM_ALG_ECDSA :
                    TPM_ALG_NULL);
            ecc->scheme.details.ecdsa.hashAlg = WOLFTPM2_WRAP_DIGEST;
            ecc->curveID = (TPM_ECC_CURVE)curveId;
            ecc->kdf.scheme = TPM_ALG_NULL;
            pub->publicArea.unique.ecc.x.size = (UINT16)qxSz;
            (void)XMEMCPY(pub->publicArea.unique.ecc.x.buffer, qx, qxSz);
            pub->publicArea.unique.ecc.y.size = (UINT16)qySz;
            (void)XMEMCPY(pub->publicArea.unique.ecc.y.buffer, qy, qySz);

            /* For fixedParent or (decrypt and restricted) enable symmetric.
             * Scale the AES wrap strength to the curve size, matching
             * GetKeyTemplateECC, so a P-384 / P-521 parent does not
             * silently downgrade child protection to AES-128. */
            if (((attributes & TPMA_OBJECT_fixedParent) != 0U) ||
                (((attributes & TPMA_OBJECT_decrypt) != 0U) &&
                    ((attributes & TPMA_OBJECT_restricted) != 0U))) {
                ecc->symmetric.algorithm = TPM_ALG_AES;
                ecc->symmetric.keyBits.aes = (qxSz >= 48U) ? 256U : 128U;
                ecc->symmetric.mode.aes = TPM_ALG_CFB;
            }
            else {
                ecc->symmetric.algorithm = TPM_ALG_NULL;
            }

            /* Set up private key */
            if (sens != NULL && isPrivateKey != 0) {
                sens->sensitiveArea.sensitiveType = TPM_ALG_ECC;
                sens->sensitiveArea.sensitive.ecc.size = (UINT16)dSz;
                (void)XMEMCPY(sens->sensitiveArea.sensitive.ecc.buffer, d, dSz);
            }
        }

        (void)wc_ecc_free(key);
        TPM2_ForceZero(key, sizeof(ecc_key));
    }

    TPM2_ForceZero(d, sizeof(d));
    WOLFTPM2_FREE_VAR(key);
    return rc;
}
#endif /* HAVE_ECC */

int wolfTPM2_ExportPublicKeyBuffer(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* tpmKey,
    int encodingType, byte* out, word32* outSz)
{
    int rc;
    word32 derSz = 0;
    union keyUnion {
    #ifndef NO_RSA
        RsaKey rsa;
    #endif
    #ifdef HAVE_ECC
        ecc_key ecc;
    #endif
    };
    WOLFTPM2_DECLARE_VAR(key, union keyUnion);
#ifdef WOLFSSL_DER_TO_PEM
    WOLFTPM2_DECLARE_BUF(tmp, MAX_CONTEXT_SIZE);
#endif

    if (dev == NULL || tpmKey == NULL || outSz == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = 0;
    WOLFTPM2_ALLOC_VAR(key, union keyUnion);
    if (rc == 0) {
        (void)XMEMSET(key, 0, sizeof(*key));
    }

    /* determine the type of key in WOLFTPM2_KEY */
    if (rc == 0 && tpmKey->pub.publicArea.type == TPM_ALG_ECC) {
    #if defined(HAVE_ECC) && \
        defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT)
        rc = wc_ecc_init(&key->ecc);
        if (rc == 0) {
            /* load public portion of key into wolf ECC Key */
            rc = wolfTPM2_EccKey_TpmToWolf(dev, tpmKey, &key->ecc);
            if (rc == 0) {
                rc = wc_EccPublicKeyToDer(&key->ecc, out, *outSz, 1);
                if (rc > 0) {
                    derSz = (word32)rc;
                    rc = 0;
                }
                else {
                    rc = BUFFER_E;
                }
            }
            (void)wc_ecc_free(&key->ecc);
        }
    #else
        (void)out;
        rc = NOT_COMPILED_IN;
    #endif
    }
    else if (rc == 0 && tpmKey->pub.publicArea.type == TPM_ALG_RSA) {
        /* RSA public key export only enabled with:
         * cert gen, key gen or openssl extra */
    #if !defined(NO_RSA) && \
        (defined(WOLFSSL_CERT_GEN) || defined(OPENSSL_EXTRA) || \
         defined(WOLFSSL_KEY_GEN))
        rc = wc_InitRsaKey(&key->rsa, NULL);
        if (rc == 0) {
            /* load public portion of key into wolf RSA Key */
            rc = wolfTPM2_RsaKey_TpmToWolf(dev, tpmKey, &key->rsa);
            if (rc == 0) {
                rc = wc_RsaKeyToPublicDer(&key->rsa, out, *outSz);
                if (rc > 0) {
                    derSz = (word32)rc;
                    rc = 0;
                }
                else {
                    rc = BUFFER_E;
                }
            }
            (void)wc_FreeRsaKey(&key->rsa);
        }
    #else
        (void)out;
        rc = NOT_COMPILED_IN;
    #endif
    }
    else if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("Invalid tpmKey type!\n");
    #endif
        rc = BAD_FUNC_ARG;
    }
    else {
        /* nothing to do */
    }

    /* Optionally convert to PEM */
    if (rc == 0 && encodingType == ENCODING_TYPE_PEM) {
    #ifdef WOLFSSL_DER_TO_PEM
        WOLFTPM2_ALLOC_BUF(tmp, MAX_CONTEXT_SIZE);
        if (rc == 0 && derSz > (word32)MAX_CONTEXT_SIZE) {
            rc = BUFFER_E;
        }
        if (rc == 0) {
            /* move DER to temp variable */
            (void)XMEMCPY(tmp, out, derSz);
            (void)XMEMSET(out, 0, *outSz);
            rc = wc_DerToPem(tmp, derSz, out, *outSz, PUBLICKEY_TYPE);
            if (rc > 0) {
                *outSz = (word32)rc;
                rc = 0;
            }
            else {
                rc = BUFFER_E;
            }
        }
        WOLFTPM2_FREE_BUF(tmp);
    #else
        (void)out;
        rc = NOT_COMPILED_IN;
    #endif
    }
    else if (rc == 0) {
        *outSz = derSz;
    }
    else {
        /* nothing to do */
    }
    WOLFTPM2_FREE_VAR(key);
    return rc;
}

int wolfTPM2_ImportPublicKeyBuffer(WOLFTPM2_DEV* dev, int keyType,
    WOLFTPM2_KEY* key, int encodingType, const char* input, word32 inSz,
    TPMA_OBJECT objectAttributes)
{
    int rc = 0;
    const byte* derBuf;
    word32 derSz;
#ifdef WOLFTPM2_PEM_DECODE
    byte* pemDer = NULL;
#endif

    if (dev == NULL || key == NULL || input == NULL || inSz == 0U) {
        return BAD_FUNC_ARG;
    }

    if (keyType != TPM_ALG_RSA && keyType != TPM_ALG_ECC) {
        return BAD_FUNC_ARG;
    }

    if (encodingType == ENCODING_TYPE_PEM) {
    #ifdef WOLFTPM2_PEM_DECODE
        /* der size is base 64 decode length */
        if (inSz > (0xFFFFFFFFU / 3)) {
            return BAD_FUNC_ARG;
        }
        derSz = inSz * 3 / 4 + 1;
        pemDer = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (pemDer == NULL) {
            return MEMORY_E;
        }
        derBuf = pemDer;
        rc = wc_PubKeyPemToDer((const byte*)input, inSz, pemDer, derSz);
        if (rc >= 0) {
            derSz = rc;
            rc = 0;
        }
    #else
        return NOT_COMPILED_IN;
    #endif
    }
    else { /* ASN.1 (DER) */
        derBuf = (const byte*)input;
        derSz = inSz;
    }

    /* Handle DER Import (skip if PEM-to-DER conversion above failed) */
    if (rc == 0 && keyType == TPM_ALG_RSA) {
    #ifndef NO_RSA
        rc = wolfTPM2_DecodeRsaDer(derBuf, derSz, &key->pub, NULL,
            objectAttributes);
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else if (rc == 0 && keyType == TPM_ALG_ECC) {
    #ifdef HAVE_ECC
        rc = wolfTPM2_DecodeEccDer(derBuf, derSz, &key->pub, NULL,
            objectAttributes);
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else {
        /* nothing to do */
    }

#ifdef WOLFTPM2_PEM_DECODE
    if (pemDer != NULL) {
        XFREE(pemDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

    return rc;
}

int wolfTPM2_ImportPrivateKeyBuffer(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, int keyType, WOLFTPM2_KEYBLOB* keyBlob,
    int encodingType, const char* input, word32 inSz, const char* pass,
    TPMA_OBJECT objectAttributes, byte* seed, word32 seedSz)
{
    int rc = 0;
    const byte* derBuf;
    word32 derSz;
#ifdef WOLFTPM2_PEM_DECODE
    byte* pemDer = NULL;
    word32 derBufSz = 0;
#endif
    TPM2B_PUBLIC* pub;
    WOLFTPM2_DECLARE_VAR(sens, TPM2B_SENSITIVE);
    word32 digestSz;

    if (dev == NULL || keyBlob == NULL || input == NULL || inSz == 0U) {
        return BAD_FUNC_ARG;
    }

    if (keyType != TPM_ALG_RSA && keyType != TPM_ALG_ECC) {
        return BAD_FUNC_ARG;
    }

    WOLFTPM2_ALLOC_VAR(sens, TPM2B_SENSITIVE);

    pub = &keyBlob->pub;
    /* ASN.1 (DER), unless PEM is decoded below */
    derBuf = (const byte*)input;
    derSz = inSz;

    if (rc == 0) {
        (void)XMEMSET(pub, 0, sizeof(*pub));
        (void)XMEMSET(sens, 0, sizeof(*sens));
    }

    if (rc == 0 && encodingType == ENCODING_TYPE_PEM) {
    #ifdef WOLFTPM2_PEM_DECODE
        /* der size is base 64 decode length */
        if (inSz > (0xFFFFFFFFU / 3)) {
            rc = BAD_FUNC_ARG;
        }
        else {
            derSz = inSz * 3 / 4 + 1;
            derBufSz = derSz;
            pemDer = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (pemDer == NULL) {
                rc = MEMORY_E;
            }
        }
        if (rc == 0) {
            derBuf = pemDer;
            rc = wc_KeyPemToDer((const byte*)input, inSz, pemDer, derSz, pass);
            if (rc >= 0) {
                derSz = rc;
                rc = 0;
            }
        }
    #else
        (void)pass;
        rc = NOT_COMPILED_IN;
    #endif
    }

    /* Handle DER Import (skip if PEM-to-DER conversion above failed) */
    if (rc == 0 && keyType == TPM_ALG_RSA) {
    #ifndef NO_RSA
        rc = wolfTPM2_DecodeRsaDer(derBuf, derSz, pub, sens, objectAttributes);
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else if (rc == 0 && keyType == TPM_ALG_ECC) {
    #ifdef HAVE_ECC
        rc = wolfTPM2_DecodeEccDer(derBuf, derSz, pub, sens, objectAttributes);
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else {
        /* nothing to do */
    }

    if (rc == 0 && parentKey != NULL) {
        /* Setup private key */
        if (keyBlob->handle.auth.size > 0U) {
            TPM2B_AUTH* auth = &sens->sensitiveArea.authValue;
            auth->size = keyBlob->handle.auth.size;
            if (auth->size > sizeof(auth->buffer)) {
                auth->size = (UINT16)sizeof(auth->buffer);
            }
            (void)XMEMCPY(auth->buffer, keyBlob->handle.auth.buffer,
                auth->size);
        }

        /* Use Seed */
        digestSz = (word32)TPM2_GetHashDigestSize(pub->publicArea.nameAlg);
        if (digestSz == 0U ||
            digestSz > sizeof(sens->sensitiveArea.seedValue.buffer)) {
        #ifdef DEBUG_WOLFTPM
            printf("Import %s name alg size invalid! %d\n",
                TPM2_GetAlgName((TPM_ALG_ID)keyType), digestSz);
        #endif
            rc = BUFFER_E;
        }
        if ((seed != NULL) && (rc == 0)) {
            /* use custom seed */
            if (seedSz != digestSz) {
            #ifdef DEBUG_WOLFTPM
                printf("Import %s seed size invalid! %d != %d\n",
                    TPM2_GetAlgName(keyType), seedSz, digestSz);
            #endif
                rc = BAD_FUNC_ARG;
            }
            if (rc == 0) {
                sens->sensitiveArea.seedValue.size = (UINT16)seedSz;
                (void)XMEMCPY(sens->sensitiveArea.seedValue.buffer, seed,
                    seedSz);
            }
        }
        else if (rc == 0) {
            /* assign random seed */
            sens->sensitiveArea.seedValue.size = (UINT16)digestSz;
            rc = TPM2_GetNonceNoLock(sens->sensitiveArea.seedValue.buffer,
                (int)sens->sensitiveArea.seedValue.size);
        }
        else {
            /* nothing to do */
        }

        if (rc == 0) {
            /* Import Private Key */
            rc = wolfTPM2_ImportPrivateKey(dev, parentKey, keyBlob, pub, sens);
        }
    }

#ifdef WOLFTPM2_PEM_DECODE
    if (pemDer != NULL) {
        TPM2_ForceZero(pemDer, derBufSz);
        XFREE(pemDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

    TPM2_ForceZero(sens, sizeof(*sens));
    WOLFTPM2_FREE_VAR(sens);
    return rc;
}

#ifndef NO_RSA
int wolfTPM2_RsaPrivateKeyImportDer(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob, const byte* input,
    word32 inSz, TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg)
{
    int rc = 0;
    int initRc = -1;
    WOLFTPM2_DECLARE_VAR(key, RsaKey);
    word32 idx = 0;
    byte e[sizeof(word32)];
    WOLFTPM2_DECLARE_BUF(n, RSA_MAX_SIZE / 8);
    WOLFTPM2_DECLARE_BUF(d, RSA_MAX_SIZE / 8);
    WOLFTPM2_DECLARE_BUF(p, RSA_MAX_SIZE / 8);
    WOLFTPM2_DECLARE_BUF(q, RSA_MAX_SIZE / 8);
    word32  eSz = (word32)sizeof(e);
    word32  nSz = RSA_MAX_SIZE / 8;
    word32  dSz = RSA_MAX_SIZE / 8;
    word32  pSz = RSA_MAX_SIZE / 8;
    word32  qSz = RSA_MAX_SIZE / 8;

    if (dev == NULL || parentKey == NULL || keyBlob == NULL || input == NULL ||
        inSz == 0U) {
        return BAD_FUNC_ARG;
    }

    WOLFTPM2_ALLOC_VAR(key, RsaKey);
    WOLFTPM2_ALLOC_BUF(n, RSA_MAX_SIZE / 8);
    WOLFTPM2_ALLOC_BUF(d, RSA_MAX_SIZE / 8);
    WOLFTPM2_ALLOC_BUF(p, RSA_MAX_SIZE / 8);
    WOLFTPM2_ALLOC_BUF(q, RSA_MAX_SIZE / 8);

    if (rc == 0) {
        initRc = wc_InitRsaKey(key, NULL);
        rc = initRc;
    }

    if (rc == 0) {
    #ifdef HAVE_PKCS8
        /* Skip a PKCS#8 wrapper if present (BEGIN PRIVATE KEY) */
        (void)wc_GetPkcs8TraditionalOffset((byte*)input, &idx, inSz);
    #endif
        rc = wc_RsaPrivateKeyDecode(input, &idx, key, inSz);
    }

    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        rc = wc_RsaExportKey(key, e, &eSz, n, &nSz, d, &dSz, p, &pSz, q,
            &qSz);
        PRIVATE_KEY_LOCK();
    }

    if (rc == 0) {
        rc = wolfTPM2_ImportRsaPrivateKey(dev, parentKey, keyBlob, n, nSz,
            wolfTPM2_RsaKey_Exponent(e, eSz), q, qSz, scheme, hashAlg);
    }

    if (initRc == 0) {
        (void)wc_FreeRsaKey(key);
        TPM2_ForceZero(key, sizeof(RsaKey));
    }

    TPM2_ForceZero(d, RSA_MAX_SIZE / 8);
    TPM2_ForceZero(p, RSA_MAX_SIZE / 8);
    TPM2_ForceZero(q, RSA_MAX_SIZE / 8);
    WOLFTPM2_FREE_VAR(key);
    WOLFTPM2_FREE_BUF(n);
    WOLFTPM2_FREE_BUF(d);
    WOLFTPM2_FREE_BUF(p);
    WOLFTPM2_FREE_BUF(q);
    return rc;
}

#ifdef WOLFTPM2_PEM_DECODE
int wolfTPM2_RsaPrivateKeyImportPem(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob,
    const char* input, word32 inSz, char* pass,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg)
{
    int rc;
    byte* derBuf;
    word32 derSz;
    word32 derBufSz;

    if (dev == NULL || parentKey == NULL || keyBlob == NULL ||
            input == NULL || inSz == 0) {
        return BAD_FUNC_ARG;
    }

    /* der size is base 64 decode length */
    if (inSz > (0xFFFFFFFFU / 3)) {
        return BAD_FUNC_ARG;
    }
    derSz = inSz * 3 / 4 + 1;
    derBufSz = derSz;
    derBuf = (byte*)XMALLOC(derBufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (derBuf == NULL) {
        return MEMORY_E;
    }

    /* Convert PEM to DER, then import through the DER path so the requested
     * RSA scheme and hash are applied. The DER importer skips any PKCS#8
     * wrapper wc_KeyPemToDer leaves in place. */
    rc = wc_KeyPemToDer((byte*)input, inSz, derBuf, derBufSz, pass);
    if (rc >= 0) {
        derSz = (word32)rc;
        rc = wolfTPM2_RsaPrivateKeyImportDer(dev, parentKey, keyBlob,
            derBuf, derSz, scheme, hashAlg);
    }

    TPM2_ForceZero(derBuf, derBufSz);
    XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
}
#endif /* WOLFTPM2_PEM_DECODE */

int wolfTPM2_RsaKey_TpmToPemPub(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* keyBlob,
    byte* pem, word32* pemSz)
{
    return wolfTPM2_ExportPublicKeyBuffer(dev, keyBlob,
        ENCODING_TYPE_PEM, pem, pemSz);
}
#endif /* !NO_RSA */
#endif /* !NO_ASN */

#ifndef NO_RSA
int wolfTPM2_RsaKey_TpmToWolf(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* tpmKey,
    RsaKey* wolfKey)
{
    int rc;
    word32  exponent;
    byte    e[sizeof(exponent)];
    byte    n[WOLFTPM2_WRAP_RSA_KEY_BITS / 8];
    word32  eSz;
    word32  nSz;

    if (dev == NULL || tpmKey == NULL || wolfKey == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(e, 0, sizeof(e));
    (void)XMEMSET(n, 0, sizeof(n));

    /* load exponent */
    exponent = tpmKey->pub.publicArea.parameters.rsaDetail.exponent;
    if (exponent == 0U) {
        exponent = RSA_DEFAULT_PUBLIC_EXPONENT;
    }
    /* big-endian, matching wc_RsaPublicKeyDecodeRaw and RsaKey_Exponent */
    e[0] = (byte)((exponent >> 24) & 0xFFU);
    e[1] = (byte)((exponent >> 16) & 0xFFU);
    e[2] = (byte)((exponent >> 8)  & 0xFFU);
    e[3] =  (byte)(exponent        & 0xFFU);
    /* significant bytes */
    if (e[0] != 0U) {
        eSz = 4;
    }
    else if (e[1] != 0U) {
        eSz = 3;
    }
    else if (e[2] != 0U) {
        eSz = 2;
    }
    else {
        eSz = 1;
    }

    /* load public key */
    nSz = tpmKey->pub.publicArea.unique.rsa.size;
    if (nSz > sizeof(n)) {
        return BUFFER_E;
    }
    (void)XMEMCPY(n, tpmKey->pub.publicArea.unique.rsa.buffer, nSz);

    /* load public key portion into wolf RsaKey (pass trailing significant e) */
    rc = wc_RsaPublicKeyDecodeRaw(n, nSz, e + (sizeof(e) - eSz), eSz, wolfKey);

    return rc;
}

int wolfTPM2_CreateRsaKeyBlob(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    RsaKey* wolfKey, WOLFTPM2_KEYBLOB* tpmKey)
{
    int rc;
    word32  exponent;
    byte    e[sizeof(exponent)];
    WOLFTPM2_DECLARE_BUF(n, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_DECLARE_BUF(d, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_DECLARE_BUF(p, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_DECLARE_BUF(q, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    word32  eSz = (word32)sizeof(e);
    word32  nSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;
    word32  dSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;
    word32  pSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;
    word32  qSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;

    if (dev == NULL || tpmKey == NULL || wolfKey == NULL || parentKey == NULL ||
        wolfKey->type != RSA_PRIVATE) {
        return BAD_FUNC_ARG;
    }

    rc = 0;
    WOLFTPM2_ALLOC_BUF(n, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_ALLOC_BUF(d, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_ALLOC_BUF(p, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_ALLOC_BUF(q, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);

    if (rc == 0) {
        (void)XMEMSET(e, 0, sizeof(e));
        (void)XMEMSET(n, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
        (void)XMEMSET(d, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
        (void)XMEMSET(p, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
        (void)XMEMSET(q, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);

        /* export the raw private and public RSA as unsigned binary */
        PRIVATE_KEY_UNLOCK();
        rc = wc_RsaExportKey(wolfKey, e, &eSz, n, &nSz,
            d, &dSz, p, &pSz, q, &qSz);
        PRIVATE_KEY_LOCK();
    }
    if (rc == 0) {
        exponent = wolfTPM2_RsaKey_Exponent(e, eSz);

        rc = wolfTPM2_ImportRsaPrivateKey(dev, parentKey, tpmKey, n, nSz,
            exponent, q, qSz, TPM_ALG_NULL, TPM_ALG_NULL);
    }

    /* not used */
    (void)p;

    TPM2_ForceZero(d, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    TPM2_ForceZero(p, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    TPM2_ForceZero(q, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_FREE_BUF(n);
    WOLFTPM2_FREE_BUF(d);
    WOLFTPM2_FREE_BUF(p);
    WOLFTPM2_FREE_BUF(q);
    return rc;
}

int wolfTPM2_RsaKey_WolfToTpm_ex(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    RsaKey* wolfKey, WOLFTPM2_KEY* tpmKey)
{
    int rc;
    word32  exponent;
    byte    e[sizeof(exponent)];
    WOLFTPM2_DECLARE_BUF(n, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_DECLARE_BUF(d, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_DECLARE_BUF(p, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_DECLARE_BUF(q, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    word32  eSz = (word32)sizeof(e);
    word32  nSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;
    word32  dSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;
    word32  pSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;
    word32  qSz = WOLFTPM2_WRAP_RSA_KEY_BITS / 8;

    if (dev == NULL || tpmKey == NULL || wolfKey == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = 0;
    WOLFTPM2_ALLOC_BUF(n, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_ALLOC_BUF(d, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_ALLOC_BUF(p, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    WOLFTPM2_ALLOC_BUF(q, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);

    if (rc == 0) {
        (void)XMEMSET(e, 0, sizeof(e));
        (void)XMEMSET(n, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    }

    if (rc == 0 && parentKey != NULL && wolfKey->type == RSA_PRIVATE) {
        (void)XMEMSET(d, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
        (void)XMEMSET(p, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
        (void)XMEMSET(q, 0, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);

        /* export the raw private and public RSA as unsigned binary */
        PRIVATE_KEY_UNLOCK();
        rc = wc_RsaExportKey(wolfKey, e, &eSz, n, &nSz,
            d, &dSz, p, &pSz, q, &qSz);
        PRIVATE_KEY_LOCK();
        if (rc == 0) {
            exponent = wolfTPM2_RsaKey_Exponent(e, eSz);
            rc = wolfTPM2_LoadRsaPrivateKey(dev, parentKey, tpmKey, n, nSz,
                exponent, q, qSz);
        }

        /* not used */
        (void)p;

        TPM2_ForceZero(d, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
        TPM2_ForceZero(p, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
        TPM2_ForceZero(q, WOLFTPM2_WRAP_RSA_KEY_BITS / 8);
    }
    else if (rc == 0) {
        /* export the raw public RSA portion */
        rc = wc_RsaFlattenPublicKey(wolfKey, e, &eSz, n, &nSz);
        if (rc == 0) {
            exponent = wolfTPM2_RsaKey_Exponent(e, eSz);
            rc = wolfTPM2_LoadRsaPublicKey(dev, tpmKey, n, nSz, exponent);
        }
    }
    else {
        /* nothing to do */
    }

    WOLFTPM2_FREE_BUF(n);
    WOLFTPM2_FREE_BUF(d);
    WOLFTPM2_FREE_BUF(p);
    WOLFTPM2_FREE_BUF(q);
    return rc;
}
int wolfTPM2_RsaKey_WolfToTpm(WOLFTPM2_DEV* dev, RsaKey* wolfKey,
    WOLFTPM2_KEY* tpmKey)
{
    return wolfTPM2_RsaKey_WolfToTpm_ex(dev, NULL, wolfKey, tpmKey);
}

#ifndef NO_ASN
int wolfTPM2_RsaKey_PubPemToTpm(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* tpmKey,
    const byte* pem, word32 pemSz)
{
    int rc = TPM_RC_FAILURE;
#ifdef WOLFTPM2_PEM_DECODE
    RsaKey rsaKey;
#endif

    if (dev == NULL || tpmKey == NULL || pem == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFTPM2_PEM_DECODE
    /* Prepare wolfCrypt key structure */
    rc = wc_InitRsaKey(&rsaKey, NULL);
    if (rc == 0) {
        /* allocate buffer for DER */
        word32 derSz = pemSz; /* DER is always smaller */
        byte* derBuf = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (derBuf == NULL) {
            rc = MEMORY_E;
        }
        if (rc == 0) {
            /* Convert PEM format key from file to DER - inline okay */
            rc = wc_PubKeyPemToDer(pem, pemSz, derBuf, derSz);
        }
        if (rc >= 0) {
            /* Convert DER to wolfCrypt file */
            word32 idx = 0;
            derSz = (word32)rc;
            rc = wc_RsaPublicKeyDecode(derBuf, &idx, &rsaKey, derSz);
        }
        if (rc == 0) {
            /* Load into the TPM */
            rc = wolfTPM2_RsaKey_WolfToTpm(dev, &rsaKey, tpmKey);
        }
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        (void)wc_FreeRsaKey(&rsaKey);
    }
#else
    (void)pemSz;
#endif

    return rc;
}
#endif /* !NO_ASN */
#endif /* !NO_RSA */

#ifdef HAVE_ECC
#ifdef HAVE_ECC_KEY_IMPORT
int wolfTPM2_EccKey_TpmToWolf(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* tpmKey,
    ecc_key* wolfKey)
{
    int rc, curve_id, keySz;
    byte    qx[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    byte    qy[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    word32  qxSz;
    word32  qySz;

    if (dev == NULL || tpmKey == NULL || wolfKey == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(qx, 0, sizeof(qx));
    (void)XMEMSET(qy, 0, sizeof(qy));

    /* load curve type */
    curve_id = (int)tpmKey->pub.publicArea.parameters.eccDetail.curveID;
    /* field size for right-align */
    keySz = wolfTPM2_GetCurveSize((TPM_ECC_CURVE)curve_id);
    rc = TPM2_GetWolfCurve(curve_id);
    if (rc < 0) {
        return rc;
    }
    curve_id = rc;
    if (keySz <= 0 || keySz > (int)sizeof(qx)) {
        return BUFFER_E;
    }

    /* load public key; right-align each coordinate into the field-size buffer
     * so wc_ecc_import_unsigned reads the correct big-endian value even when
     * the TPM stripped leading zero bytes */
    qxSz = tpmKey->pub.publicArea.unique.ecc.x.size;
    if (qxSz > (word32)keySz ||
        qxSz > sizeof(tpmKey->pub.publicArea.unique.ecc.x.buffer)) {
        return BUFFER_E;
    }
    (void)XMEMCPY(qx + (keySz - (int)qxSz),
        tpmKey->pub.publicArea.unique.ecc.x.buffer, qxSz);
    qySz = tpmKey->pub.publicArea.unique.ecc.y.size;
    if (qySz > (word32)keySz ||
        qySz > sizeof(tpmKey->pub.publicArea.unique.ecc.y.buffer)) {
        return BUFFER_E;
    }
    (void)XMEMCPY(qy + (keySz - (int)qySz),
        tpmKey->pub.publicArea.unique.ecc.y.buffer, qySz);

    /* load public key portion into wolf ecc_key */
    rc = wc_ecc_import_unsigned(wolfKey, qx, qy, NULL, curve_id);

    return rc;
}
#endif /* HAVE_ECC_KEY_IMPORT */
#ifdef HAVE_ECC_KEY_EXPORT
static int wolfTPM2_EccMakePubBlinded(ecc_key* key, ecc_point* point)
{
#if defined(ECC_TIMING_RESISTANT) && !defined(WC_NO_RNG)
    WC_RNG rng;
    int rc;

    (void)XMEMSET(&rng, 0, sizeof(rng));
    rc = wc_InitRng(&rng);
    if (rc == 0) {
        rc = wc_ecc_make_pub_ex(key, point, &rng);
        (void)wc_FreeRng(&rng);
    }

    TPM2_ForceZero(&rng, sizeof(rng));
    return rc;
#else
    /* blinding requires ECC_TIMING_RESISTANT in wolfCrypt */
    return wc_ecc_make_pub(key, point);
#endif
}

int wolfTPM2_CreateEccKeyBlob(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* parentKey,
    ecc_key* wolfKey, WOLFTPM2_KEYBLOB* tpmKey)
{
    int rc, curve_id = 0;
    byte    qx[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    byte    qy[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    byte    d[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    word32  qxSz = (word32)sizeof(qx);
    word32  qySz = (word32)sizeof(qy);
    word32  dSz = (word32)sizeof(d);

    if (dev == NULL || tpmKey == NULL || wolfKey == NULL || parentKey == NULL ||
        wolfKey->type == ECC_PUBLICKEY) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(tpmKey, 0, sizeof(*tpmKey));
    (void)XMEMSET(qx, 0, sizeof(qx));
    (void)XMEMSET(qy, 0, sizeof(qy));
    (void)XMEMSET(d, 0, sizeof(d));

    if (wolfKey->dp != NULL) {
        curve_id = wolfKey->dp->id;
    }

    rc = TPM2_GetTpmCurve(curve_id);
    if (rc < 0) {
        return rc;
    }
    curve_id = rc;
    rc = 0;

    if (wolfKey->type == ECC_PRIVATEKEY_ONLY) {
        /* compute public point without modifying incoming wolf key */
        int keySz = wc_ecc_size(wolfKey);
        ecc_point* point = wc_ecc_new_point();
        if (point == NULL) {
            rc = MEMORY_E;
        }
        if (rc == 0) {
            rc = wolfTPM2_EccMakePubBlinded(wolfKey, point);
            if (rc == 0) {
                rc = wc_export_int(point->x, qx, &qxSz, (word32)keySz,
                    WC_TYPE_UNSIGNED_BIN);
            }
            if (rc == 0) {
                rc = wc_export_int(point->y, qy, &qySz, (word32)keySz,
                    WC_TYPE_UNSIGNED_BIN);
            }
            if (rc == 0) {
                PRIVATE_KEY_UNLOCK();
                rc = wc_ecc_export_private_only(wolfKey, d, &dSz);
                PRIVATE_KEY_LOCK();
            }
            wc_ecc_del_point(point);
        }
    }
    else {
        /* export the raw private/public ECC portions */
        PRIVATE_KEY_UNLOCK();
        rc = wc_ecc_export_private_raw(wolfKey,
            qx, &qxSz,
            qy, &qySz,
            d, &dSz);
        PRIVATE_KEY_LOCK();
    }

    if (rc == 0) {
        rc = wolfTPM2_ImportEccPrivateKey(dev, parentKey, tpmKey, curve_id,
            qx, qxSz, qy, qySz, d, dSz);
    }

    TPM2_ForceZero(d, sizeof(d));
    return rc;
}

int wolfTPM2_EccKey_WolfToTpm_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* parentKey,
    ecc_key* wolfKey, WOLFTPM2_KEY* tpmKey)
{
    int rc, curve_id = 0;
    byte    qx[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    byte    qy[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
    word32  qxSz = (word32)sizeof(qx);
    word32  qySz = (word32)sizeof(qy);

    if (dev == NULL || tpmKey == NULL || wolfKey == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(tpmKey, 0, sizeof(*tpmKey));
    (void)XMEMSET(qx, 0, sizeof(qx));
    (void)XMEMSET(qy, 0, sizeof(qy));

    if (wolfKey->dp != NULL) {
        curve_id = wolfKey->dp->id;
    }

    rc = TPM2_GetTpmCurve(curve_id);
    if (rc < 0) {
        return rc;
    }
    curve_id = rc;
    rc = 0;

    if (parentKey != NULL && wolfKey->type != ECC_PUBLICKEY) {
        byte    d[WOLFTPM2_WRAP_ECC_KEY_BITS / 8];
        word32  dSz = (word32)sizeof(d);

        (void)XMEMSET(d, 0, sizeof(d));

        if (wolfKey->type == ECC_PRIVATEKEY_ONLY) {
            /* compute public point without modifying incoming wolf key */
            int keySz = wc_ecc_size(wolfKey);
            ecc_point* point = wc_ecc_new_point();
            if (point == NULL) {
                rc = MEMORY_E;
            }
            if (rc == 0) {
                rc = wolfTPM2_EccMakePubBlinded(wolfKey, point);
                if (rc == 0) {
                    rc = wc_export_int(point->x, qx, &qxSz, (word32)keySz,
                        WC_TYPE_UNSIGNED_BIN);
                }
                if (rc == 0) {
                    rc = wc_export_int(point->y, qy, &qySz, (word32)keySz,
                        WC_TYPE_UNSIGNED_BIN);
                }
                if (rc == 0) {
                    PRIVATE_KEY_UNLOCK();
                    rc = wc_ecc_export_private_only(wolfKey, d, &dSz);
                    PRIVATE_KEY_LOCK();
                }
                wc_ecc_del_point(point);
            }
        }
        else {
            /* export the raw private/public ECC portions */
            PRIVATE_KEY_UNLOCK();
            rc = wc_ecc_export_private_raw(wolfKey,
                qx, &qxSz,
                qy, &qySz,
                d, &dSz);
            PRIVATE_KEY_LOCK();
        }

        if (rc == 0) {
            rc = wolfTPM2_LoadEccPrivateKey(dev, parentKey, tpmKey, curve_id,
                qx, qxSz, qy, qySz, d, dSz);
        }
        TPM2_ForceZero(d, sizeof(d));
    }
    else {
        /* export the raw public ECC portion */
        rc = wc_ecc_export_public_raw(wolfKey, qx, &qxSz, qy, &qySz);
        if (rc == 0) {
            rc = wolfTPM2_LoadEccPublicKey(dev, tpmKey, curve_id, qx, qxSz,
                qy, qySz);
        }
    }

    return rc;
}
int wolfTPM2_EccKey_WolfToTpm(WOLFTPM2_DEV* dev, ecc_key* wolfKey,
    WOLFTPM2_KEY* tpmKey)
{
    return wolfTPM2_EccKey_WolfToTpm_ex(dev, NULL, wolfKey, tpmKey);
}

int wolfTPM2_EccKey_WolfToPubPoint(WOLFTPM2_DEV* dev, ecc_key* wolfKey,
    TPM2B_ECC_POINT* pubPoint)
{
    int rc;
    word32 xSz, ySz;

    if (dev == NULL || wolfKey == NULL || pubPoint == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(pubPoint, 0, sizeof(TPM2B_ECC_POINT));
    xSz = (word32)sizeof(pubPoint->point.x.buffer);;
    ySz = (word32)sizeof(pubPoint->point.y.buffer);;

    /* load wolf ECC public key into TPM2B_ECC_POINT */
    rc = wc_ecc_export_public_raw(wolfKey,
        pubPoint->point.x.buffer, &xSz,
        pubPoint->point.y.buffer, &ySz);
    if (rc == 0) {
        pubPoint->point.x.size = (UINT16)xSz;
        pubPoint->point.y.size = (UINT16)ySz;
    }

    return rc;
}
#endif /* HAVE_ECC_KEY_EXPORT */
#endif /* HAVE_ECC */
#endif /* !WOLFTPM2_NO_WOLFCRYPT */


/* primaryHandle must be owner or platform hierarchy */
/* Owner    Persistent Handle Range: 0x81000000 to 0x817FFFFF */
/* Platform Persistent Handle Range: 0x81800000 to 0x81FFFFFF */
int wolfTPM2_NVStoreKey(WOLFTPM2_DEV* dev, TPM_HANDLE primaryHandle,
    WOLFTPM2_KEY* key, TPM_HANDLE persistentHandle)
{
    int rc;
    EvictControl_In in;

    if (dev == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (primaryHandle == TPM_RH_OWNER &&
        (persistentHandle < PERSISTENT_FIRST ||
         persistentHandle > PERSISTENT_LAST)) {
        return BAD_FUNC_ARG;
    }
    if (primaryHandle == TPM_RH_PLATFORM &&
        (persistentHandle < PLATFORM_PERSISTENT ||
         persistentHandle > PERSISTENT_LAST)) {
        return BAD_FUNC_ARG;
    }

    /* if key is already persistent then just return success */
    if (key->handle.hndl == persistentHandle) {
        return TPM_RC_SUCCESS;
    }

    /* set session auth to blank */
    (void)wolfTPM2_SetAuthPassword(dev, 0, NULL);

    /* Move key into NV to persist */
    (void)XMEMSET(&in, 0, sizeof(in));
    in.auth = primaryHandle;
    in.objectHandle = key->handle.hndl;
    in.persistentHandle = persistentHandle;

    rc = TPM2_EvictControl(&in);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef WOLFTPM_WINAPI
        if (rc == (int)TPM_E_COMMAND_BLOCKED) { /* 0x80280400 */
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_EvictControl (storing key to NV) not allowed on "
                   "Windows TBS (err 0x%x)\n", rc);
        #endif
            rc = TPM_RC_COMMAND_CODE;
        }
    #endif

    #ifdef DEBUG_WOLFTPM
        printf("TPM2_EvictControl failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_EvictControl Auth 0x%x, Key 0x%x, Persistent 0x%x\n",
        (word32)in.auth, (word32)in.objectHandle, (word32)in.persistentHandle);
#endif

    /* unload transient handle */
    (void)wolfTPM2_UnloadHandle(dev, &key->handle);

    /* replace handle with persistent one */
    key->handle.hndl = persistentHandle;

    return rc;
}

int wolfTPM2_NVDeleteKey(WOLFTPM2_DEV* dev, TPM_HANDLE primaryHandle,
    WOLFTPM2_KEY* key)
{
    int rc;
    EvictControl_In in;

    if (dev == NULL || key == NULL || primaryHandle == 0U) {
        return BAD_FUNC_ARG;
    }

    /* if key is not persistent then just return success */
    if (key->handle.hndl < PERSISTENT_FIRST ||
            key->handle.hndl > PERSISTENT_LAST) {
        return TPM_RC_SUCCESS;
    }

    /* remove key from NV */
    (void)XMEMSET(&in, 0, sizeof(in));
    in.auth = primaryHandle;
    in.objectHandle = key->handle.hndl;
    in.persistentHandle = key->handle.hndl;

    rc = TPM2_EvictControl(&in);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_EvictControl failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_EvictControl Auth 0x%x, Key 0x%x, Persistent 0x%x\n",
        (word32)in.auth, (word32)in.objectHandle, (word32)in.persistentHandle);
#endif

    /* indicate no handle */
    key->handle.hndl = TPM_RH_NULL;

    return rc;
}

/* Wrapper signatures use fixed-width R || S even when the TPM encodes a
 * scalar without leading zero octets. Validate all lengths before writing. */
static int wolfTPM2_ExtractEccSignature(const WOLFTPM2_KEY* key,
    const TPMS_SIGNATURE_ECDSA* ecc, byte* sig, int* sigSz)
{
    int curveSize;

    if (key == NULL || ecc == NULL || sig == NULL || sigSz == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->pub.publicArea.type != TPM_ALG_ECC) {
        return BAD_FUNC_ARG;
    }
    curveSize = wolfTPM2_GetCurveSize(
        key->pub.publicArea.parameters.eccDetail.curveID);
    if (curveSize <= 0) {
        return BAD_FUNC_ARG;
    }
    if (2 * curveSize > *sigSz ||
            (int)ecc->signatureR.size > curveSize ||
            (int)ecc->signatureS.size > curveSize ||
            ecc->signatureR.size > sizeof(ecc->signatureR.buffer) ||
            ecc->signatureS.size > sizeof(ecc->signatureS.buffer)) {
        return BUFFER_E;
    }
    (void)XMEMSET(sig, 0, (size_t)curveSize * 2U);
    (void)XMEMCPY(&sig[(size_t)curveSize - ecc->signatureR.size],
        ecc->signatureR.buffer, ecc->signatureR.size);
    (void)XMEMCPY(&sig[((size_t)curveSize * 2U) - ecc->signatureS.size],
        ecc->signatureS.buffer, ecc->signatureS.size);
    *sigSz = 2 * curveSize;
    return TPM_RC_SUCCESS;
}

/* sigAlg: TPM_ALG_RSASSA, TPM_ALG_RSAPSS, TPM_ALG_ECDSA or TPM_ALG_ECDAA */
/* hashAlg: TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_ALG_SHA384 or TPM_ALG_SHA512 */
int wolfTPM2_SignHashScheme(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, byte* sig, int* sigSz,
    TPMI_ALG_SIG_SCHEME sigAlg, TPMI_ALG_HASH hashAlg)
{
    int rc;
    Sign_In  signIn;
    Sign_Out signOut;
    int curveSize = 0;
    int sigOutSz = 0;

    if (dev == NULL || key == NULL || digest == NULL || sig == NULL ||
                                                                sigSz == NULL) {
        return BAD_FUNC_ARG;
    }
    if (digestSz <= 0) {
        return BUFFER_E;
    }

    if (key->pub.publicArea.type != TPM_ALG_ECC &&
            key->pub.publicArea.type != TPM_ALG_RSA) {
        return BAD_FUNC_ARG;
    }

    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        /* get curve size */
        curveSize = wolfTPM2_GetCurveSize(
            key->pub.publicArea.parameters.eccDetail.curveID);
        if (curveSize <= 0) {
            return BAD_FUNC_ARG;
        }
    }

    /* set session auth for key */
    rc = wolfTPM2_SetAuthHandle(dev, 0, &key->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&signIn, 0, sizeof(signIn));
    signIn.keyHandle = key->handle.hndl;
    signIn.digest.size = (UINT16)TPM2_GetHashDigestSize(hashAlg);
    if (signIn.digest.size == 0U ||
        signIn.digest.size > sizeof(signIn.digest.buffer)) {
        return BUFFER_E;
    }
    /* Hard upper bound: digest must fit the message-buffer. */
    if (digestSz < 0 || digestSz > (int)sizeof(signIn.digest.buffer)) {
        return BUFFER_E;
    }
    if (key->pub.publicArea.type != TPM_ALG_ECC) {
        /* RSA: digest size must match the declared hash algorithm.
         * Silently zero-padding produces a signature over crafted
         * but incorrect content, so this is a caller error. */
        if (digestSz != (int)signIn.digest.size) {
            return BUFFER_E;
        }
        (void)XMEMCPY(signIn.digest.buffer, digest, (size_t)digestSz);
    }
    else {
        /* ECDSA: digests shorter than hashAlg's size are left-padded with
         * zeros; longer digests are silently truncated to hashAlg's size
         * (TCG Part 1 - ECDSA admits short or long inputs). */
        if (digestSz < (int)signIn.digest.size) {
            (void)XMEMCPY(&signIn.digest.buffer[
                    (int)signIn.digest.size - digestSz],
                digest, (size_t)digestSz);
        }
        else {
            (void)XMEMCPY(signIn.digest.buffer, digest, signIn.digest.size);
        }
    }
    signIn.inScheme.scheme = sigAlg;
    signIn.inScheme.details.any.hashAlg = hashAlg;
    signIn.validation.tag = TPM_ST_HASHCHECK;
    signIn.validation.hierarchy = TPM_RH_NULL;
    rc = TPM2_Sign(&signIn, &signOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_Sign failed %d: %s\n", rc, wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        rc = wolfTPM2_ExtractEccSignature(key,
            &signOut.signature.signature.ecdsa, sig, sigSz);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        sigOutSz = *sigSz;
    }
    else if (key->pub.publicArea.type == TPM_ALG_RSA) {
        /* RSA signature size and buffer (with padding depending on scheme) */
        sigOutSz = (int)signOut.signature.signature.rsassa.sig.size;
        if (sigOutSz > *sigSz) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_Sign: RSA result buffer too small %d -> %d\n",
                sigOutSz, *sigSz);
        #endif
            return BUFFER_E;
        }
        (void)XMEMCPY(sig, signOut.signature.signature.rsassa.sig.buffer,
            (size_t)sigOutSz);
    }
    else {
        /* nothing to do */
    }
    *sigSz = sigOutSz;

#ifdef DEBUG_WOLFTPM
    printf("TPM2_Sign: %s %d\n",
        TPM2_GetAlgName(signIn.inScheme.scheme), *sigSz);
#endif

    return rc;
}

int wolfTPM2_SignHash(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, byte* sig, int* sigSz)
{
    TPM_ALG_ID sigAlg = TPM_ALG_NULL;
    TPMI_ALG_HASH hashAlg = WOLFTPM2_WRAP_DIGEST;
    TPMT_PUBLIC* pub;

    if (dev == NULL || key == NULL || digest == NULL || sig == NULL) {
        return BAD_FUNC_ARG;
    }

    pub = &key->pub.publicArea;
    if (pub->type == TPM_ALG_ECC) {
        /* Keys that are created with sign and decrypt require scheme to
         * be NULL, but we must supply ECDSA and Hash Algorithm for signing */
        sigAlg = pub->parameters.eccDetail.scheme.scheme;
        hashAlg = pub->parameters.eccDetail.scheme.details.any.hashAlg;
        if (sigAlg == 0U || sigAlg == TPM_ALG_NULL) {
            sigAlg = TPM_ALG_ECDSA;
            /* hashAlg is not defined for a NULL scheme, and a stale one
             * shorter than the digest would cut it */
            if ((pub->parameters.eccDetail.curveID == TPM_ECC_NIST_P384 ||
                 pub->parameters.eccDetail.curveID == TPM_ECC_NIST_P521) &&
                    digestSz > TPM2_GetHashDigestSize(hashAlg)) {
                hashAlg = TPM_ALG_NULL;
            }
        }
        if (hashAlg == 0U || hashAlg == TPM_ALG_NULL) {
            /* determine hash type based on curve */
            int curve_id = (int)pub->parameters.eccDetail.curveID;
            if (curve_id == TPM_ECC_NIST_P521) {
                hashAlg = TPM_ALG_SHA512;
            }
            else if (curve_id == TPM_ECC_NIST_P384) {
                hashAlg = TPM_ALG_SHA384;
            }
            else {
                hashAlg = TPM_ALG_SHA256;
            }
        }
    }
    else if (pub->type == TPM_ALG_RSA) {
        sigAlg = pub->parameters.rsaDetail.scheme.scheme;
        hashAlg = pub->parameters.rsaDetail.scheme.details.anySig.hashAlg;
        if (sigAlg == 0U || sigAlg == TPM_ALG_NULL) {
            /* hashAlg is not defined for a NULL scheme and can be stale */
            sigAlg = TPM_ALG_RSASSA;
            hashAlg = TPM_ALG_SHA256;
        }
        else if (hashAlg == 0U || hashAlg == TPM_ALG_NULL) {
            hashAlg = TPM_ALG_SHA256;
        }
        else {
            /* nothing to do */
        }
    }
    else {
        /* nothing to do */
    }

    return wolfTPM2_SignHashScheme(dev, key, digest, digestSz, sig, sigSz,
        sigAlg, hashAlg);

}

/* Reject a signature the TPM cannot accept as a parameter. Some parts stop
 * responding until a hardware reset rather than erroring, so this must not be
 * left to the TPM. TPM_PT_MAX_COMMAND_SIZE bounds the whole command, and only
 * a signature by an ML-DSA key type that the TPM lists may exceed
 * TPM_PT_INPUT_BUFFER. The capability read is skipped only when the signature
 * plus overhead fits inside TPM_MIN_INPUT_BUFFER, the floor every conformant
 * TPM meets. That still covers every ECC signature and RSA up to 4096. Above it
 * the limit must be established, so this fails closed. Returns TPM_RC_SUCCESS
 * if it fits, BUFFER_E if it provably does not, and the query error otherwise
 * so callers can tell the two apart. */

/* Bytes that share the command with the signature: 10-byte header, up to two
 * 4-byte handles, a 4-byte auth-area size, a password session (~9) or an HMAC
 * session with a nonce and digest (~75), the digest TPM2B (up to 66), and the
 * TPMT_SIGNATURE tag/alg/size fields (~8). Rounded up with margin. Only used
 * to reserve room against TPM_PT_MAX_COMMAND_SIZE, so an over-estimate can
 * reject a signature that would just fit; override if that ever bites. */
#ifndef TPM_SIG_CMD_OVERHEAD
#define TPM_SIG_CMD_OVERHEAD 176
#endif

/* extraSz is the caller's other variable-length parameters (digest, context),
 * which the fixed overhead estimate does not cover. */
static int wolfTPM2_CheckSigInputBuffer(TPMI_ALG_PUBLIC keyType, int sigSz,
    int extraSz)
{
    int rc;
    GetCapability_In  in;
    GetCapability_Out out;
    TPML_TAGGED_TPM_PROPERTY* props;
    UINT32 inputBuffer;
    UINT32 cmdSz;
    UINT32 i;
    int isSupported = 0;

    if (sigSz < 0 || extraSz < 0) {
        return BUFFER_E;
    }
    cmdSz = (UINT32)sigSz + (UINT32)extraSz + (UINT32)TPM_SIG_CMD_OVERHEAD;
    /* Overhead is included: a signature that fits the parameter floor could
     * still overflow a TPM whose command limit equals that floor. */
    if (cmdSz <= (UINT32)TPM_MIN_INPUT_BUFFER) {
        return TPM_RC_SUCCESS;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_TPM_PROPERTIES;
    in.property = TPM_PT_INPUT_BUFFER;
    /* one read spans both limits */
    in.propertyCount = TPM_PT_MAX_COMMAND_SIZE - TPM_PT_INPUT_BUFFER + 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("Signature size check: cannot read TPM_PT_INPUT_BUFFER "
            "(0x%x), refusing a %d byte signature\n", rc, sigSz);
    #endif
        return rc; /* query failure, distinct from a genuine oversize */
    }
    /* union - confirm the capability and property asked for */
    props = &out.capabilityData.data.tpmProperties;
    if (out.capabilityData.capability != TPM_CAP_TPM_PROPERTIES ||
            props->count == 0U ||
            props->tpmProperty[0].property != TPM_PT_INPUT_BUFFER) {
    #ifdef DEBUG_WOLFTPM
        printf("Signature size check: unexpected capability response, "
            "refusing a %d byte signature\n", sigSz);
    #endif
        return TPM_RC_VALUE; /* not an oversize; the TPM answered wrongly */
    }

    inputBuffer = props->tpmProperty[0].value;
    if (inputBuffer == 0U) {
        return TPM_RC_VALUE; /* nonsensical limit, treat as unreadable */
    }
    /* A TPM that lists the ML-DSA key type takes its signatures above
     * TPM_PT_INPUT_BUFFER; one that does not may stop responding. */
    if ((UINT32)sigSz > inputBuffer) {
    #ifdef WOLFTPM_PQC
        if (keyType == TPM_ALG_MLDSA || keyType == TPM_ALG_HASH_MLDSA) {
            rc = TPM2_IsAlgSupported(keyType, &isSupported);
            if (rc != TPM_RC_SUCCESS) {
                return rc;
            }
        }
    #else
        (void)keyType;
    #endif
        if (isSupported == 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Signature size check: signature %d bytes exceeds the TPM's "
                "%u byte input buffer\n", sigSz, (unsigned int)inputBuffer);
        #endif
            return BUFFER_E;
        }
    }

    /* The whole command has to fit too, and that is the limit this guard
     * exists to respect, so an unreadable or malformed answer fails closed
     * rather than letting the oversized command through. */
    for (i = 1; i < props->count; i++) {
        if (props->tpmProperty[i].property == TPM_PT_MAX_COMMAND_SIZE) {
            break;
        }
    }
    if (i >= props->count) {
        /* the answer stopped short of it */
        i = 0;
        (void)XMEMSET(&in, 0, sizeof(in));
        (void)XMEMSET(&out, 0, sizeof(out));
        in.capability = TPM_CAP_TPM_PROPERTIES;
        in.property = TPM_PT_MAX_COMMAND_SIZE;
        in.propertyCount = 1;
        rc = TPM2_GetCapability(&in, &out);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("Signature size check: cannot read "
                "TPM_PT_MAX_COMMAND_SIZE (0x%x), refusing a %d byte "
                "signature\n", rc, sigSz);
        #endif
            return rc;
        }
    }
    if (out.capabilityData.capability != TPM_CAP_TPM_PROPERTIES ||
            props->count == 0U ||
            props->tpmProperty[i].property != TPM_PT_MAX_COMMAND_SIZE ||
            props->tpmProperty[i].value == 0U) {
    #ifdef DEBUG_WOLFTPM
        printf("Signature size check: unexpected command-size response, "
            "refusing a %d byte signature\n", sigSz);
    #endif
        return TPM_RC_VALUE;
    }
    if (cmdSz > props->tpmProperty[i].value) {
    #ifdef DEBUG_WOLFTPM
        printf("Signature size check: command %u bytes exceeds the TPM's "
            "%u byte command limit\n", (unsigned int)cmdSz,
            (unsigned int)props->tpmProperty[i].value);
    #endif
        return BUFFER_E;
    }

    return TPM_RC_SUCCESS;
}

/* sigAlg: TPM_ALG_RSASSA, TPM_ALG_RSAPSS, TPM_ALG_ECDSA or TPM_ALG_ECDAA */
/* hashAlg: TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_ALG_SHA384 or TPM_ALG_SHA512 */
int wolfTPM2_VerifyHashTicket(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* sig, int sigSz, const byte* digest, int digestSz,
    TPMI_ALG_SIG_SCHEME sigAlg, TPMI_ALG_HASH hashAlg,
    TPMT_TK_VERIFIED* checkTicket)
{
    int rc;
    VerifySignature_In  verifySigIn;
    TPMU_SIGNATURE* signature = &verifySigIn.signature.signature;
    VerifySignature_Out verifySigOut;
    int curveSize = 0;

    if (dev == NULL || key == NULL || digest == NULL || sig == NULL) {
        return BAD_FUNC_ARG;
    }
    if (digestSz <= 0) {
        return BUFFER_E;
    }

    rc = wolfTPM2_CheckSigInputBuffer(key->pub.publicArea.type, sigSz,
        digestSz);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        if (sigAlg == TPM_ALG_NULL) {
            sigAlg = key->pub.publicArea.parameters.eccDetail.scheme.scheme;
        }
        /* a key with sign and decrypt has no scheme of its own */
        if (sigAlg == 0U || sigAlg == TPM_ALG_NULL) {
            sigAlg = TPM_ALG_ECDSA;
        }

        /* get curve size */
        curveSize = wolfTPM2_GetCurveSize(
            key->pub.publicArea.parameters.eccDetail.curveID);
        if (curveSize <= 0 || sigSz < (curveSize * 2)) {
            return BAD_FUNC_ARG;
        }
        /* verify curve size cannot exceed buffer */
        if (curveSize > (int)sizeof(signature->ecdsa.signatureR.buffer)) {
            return BAD_FUNC_ARG;
        }
    }
    else if (key->pub.publicArea.type == TPM_ALG_RSA) {
        if (sigAlg == TPM_ALG_NULL) {
            sigAlg = key->pub.publicArea.parameters.rsaDetail.scheme.scheme;
        }
        if (sigAlg == 0U || sigAlg == TPM_ALG_NULL) {
            sigAlg = TPM_ALG_RSASSA;
        }
        if (sigSz > (int)sizeof(signature->rsassa.sig.buffer)){
            return BAD_FUNC_ARG;
        }
    }
    else {
        return BAD_FUNC_ARG;
    }

    /* set session name for key */
    rc = wolfTPM2_SetPubKeyHandle(dev, &key->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&verifySigIn, 0, sizeof(verifySigIn));
    verifySigIn.keyHandle = key->handle.hndl;
    verifySigIn.digest.size = (UINT16)TPM2_GetHashDigestSize(hashAlg);
    if (verifySigIn.digest.size == 0U ||
        verifySigIn.digest.size > sizeof(verifySigIn.digest.buffer)) {
        return BUFFER_E;
    }
    /* Hard upper bound: digest must fit the message-buffer. */
    if (digestSz < 0 || digestSz > (int)sizeof(verifySigIn.digest.buffer)) {
        return BUFFER_E;
    }
    if (key->pub.publicArea.type != TPM_ALG_ECC) {
        /* RSA: digest size must match the declared hash algorithm. */
        if (digestSz != (int)verifySigIn.digest.size) {
            return BUFFER_E;
        }
        (void)XMEMCPY(verifySigIn.digest.buffer, digest, (size_t)digestSz);
    }
    else {
        /* ECDSA: short digests are left-padded with zeros, longer digests
         * are silently truncated to hashAlg's size. */
        if (digestSz < (int)verifySigIn.digest.size) {
            (void)XMEMCPY(&verifySigIn.digest.buffer[
                    (int)verifySigIn.digest.size - digestSz],
                digest, (size_t)digestSz);
        }
        else {
            (void)XMEMCPY(verifySigIn.digest.buffer, digest,
                verifySigIn.digest.size);
        }
    }
    verifySigIn.signature.sigAlg = sigAlg;
    signature->any.hashAlg = hashAlg;
    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        /* Signature is R then S */
        signature->ecdsa.signatureR.size = (UINT16)curveSize;
        (void)XMEMCPY(signature->ecdsa.signatureR.buffer, sig,
            (size_t)curveSize);
        signature->ecdsa.signatureS.size = (UINT16)curveSize;
        (void)XMEMCPY(signature->ecdsa.signatureS.buffer, sig + curveSize,
            (size_t)curveSize);
    }
    else if (key->pub.publicArea.type == TPM_ALG_RSA) {
        signature->rsassa.sig.size = (UINT16)sigSz;
        (void)XMEMCPY(signature->rsassa.sig.buffer, sig, (size_t)sigSz);
    }
    else {
        /* nothing to do */
    }

    (void)XMEMSET(&verifySigOut, 0, sizeof(verifySigOut));
    rc = TPM2_VerifySignature(&verifySigIn, &verifySigOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_VerifySignature failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
    }
    else {
        /* optionally return ticket */
        if (checkTicket != NULL) {
            (void)XMEMCPY(checkTicket, &verifySigOut.validation,
                sizeof(TPMT_TK_VERIFIED));
        }
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_VerifySignature: Tag %d\n", verifySigOut.validation.tag);
    #endif
    }
    return rc;
}

int wolfTPM2_VerifyHashScheme(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* sig, int sigSz, const byte* digest, int digestSz,
    TPMI_ALG_SIG_SCHEME sigAlg, TPMI_ALG_HASH hashAlg)
{
    return wolfTPM2_VerifyHashTicket(dev, key, sig, sigSz, digest,
        digestSz, sigAlg, hashAlg, NULL);
}

int wolfTPM2_VerifyHash_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* sig, int sigSz, const byte* digest, int digestSz,
    int hashAlg)
{
    return wolfTPM2_VerifyHashTicket(dev, key, sig, sigSz, digest,
        digestSz, TPM_ALG_NULL, (TPMI_ALG_HASH)hashAlg, NULL);
}

int wolfTPM2_VerifyHash(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* sig, int sigSz, const byte* digest, int digestSz)
{
    int hashAlg = TPM_ALG_SHA256;

    /* detect hash algorithm based on key type and parameters */
    if (key != NULL) {
        TPMT_PUBLIC* pub = &key->pub.publicArea;
        if (pub->type == TPM_ALG_ECC) {
            int curve_id = (int)pub->parameters.eccDetail.curveID;
            if (curve_id == TPM_ECC_NIST_P521) {
                hashAlg = TPM_ALG_SHA512;
            }
            else if (curve_id == TPM_ECC_NIST_P384) {
                hashAlg = TPM_ALG_SHA384;
            }
            else {
                hashAlg = TPM_ALG_SHA256;
            }
        }
        else if (pub->type == TPM_ALG_RSA) {
            TPMI_ALG_RSA_SCHEME scheme =
                pub->parameters.rsaDetail.scheme.scheme;
            hashAlg =
                (int)pub->parameters.rsaDetail.scheme.details.anySig.hashAlg;
            if (scheme == 0U || scheme == TPM_ALG_NULL ||
                    hashAlg == TPM_ALG_NULL || hashAlg == TPM_ALG_ERROR) {
                hashAlg = TPM_ALG_SHA256;
            }
        }
        else {
            /* nothing to do */
        }
    }

    return wolfTPM2_VerifyHashTicket(dev, key, sig, sigSz, digest, digestSz,
        TPM_ALG_NULL, (TPMI_ALG_HASH)hashAlg, NULL);
}

/* Post-Quantum Cryptography (PQC) Wrapper Functions - TPM 2.0 v185 */

#ifdef WOLFTPM_MLDSA_SIGN
int wolfTPM2_SignSequenceStart(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* context, int contextSz, TPM_HANDLE* sequenceHandle)
{
    int rc;
    SignSequenceStart_In signSeqStartIn;
    SignSequenceStart_Out signSeqStartOut;

    if (dev == NULL || key == NULL || sequenceHandle == NULL) {
        return BAD_FUNC_ARG;
    }

    if (contextSz < 0 || contextSz > (int)sizeof(signSeqStartIn.context.buffer)) {
        return BUFFER_E;
    }
    if (contextSz > 0 && context == NULL) {
        return BAD_FUNC_ARG;
    }

    /* keyHandle has Auth Index None per Part 3 Sec.17.6.3, but a parameter
     * encryption session covers the key Name */
    if (key->handle.name.size > sizeof(dev->session[0].name.name)) {
        return BUFFER_E;
    }
    wolfTPM2_CopyName(&dev->session[0].name, &key->handle.name);

    (void)XMEMSET(&signSeqStartIn, 0, sizeof(signSeqStartIn));
    signSeqStartIn.keyHandle = key->handle.hndl;
    signSeqStartIn.context.size = (UINT16)contextSz;
    if (context != NULL && contextSz > 0) {
        (void)XMEMCPY(signSeqStartIn.context.buffer, context,
            (size_t)contextSz);
    }

    (void)XMEMSET(&signSeqStartOut, 0, sizeof(signSeqStartOut));
    rc = TPM2_SignSequenceStart(&signSeqStartIn, &signSeqStartOut);
    if (rc == TPM_RC_SUCCESS) {
        *sequenceHandle = signSeqStartOut.sequenceHandle;
    }

    TPM2_ForceZero(&signSeqStartIn, sizeof(signSeqStartIn));

    return rc;
}

int wolfTPM2_SignSequenceUpdate(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, const byte* data, int dataSz)
{
    int rc;
    SequenceUpdate_In seqUpdateIn;
    WOLFTPM2_HANDLE seqHandleObj;

    if (dev == NULL || data == NULL || dataSz <= 0) {
        return BAD_FUNC_ARG;
    }

    if (dataSz > (int)sizeof(seqUpdateIn.buffer.buffer)) {
        return BUFFER_E;
    }

    /* Bind session auth slot 0 to the sequence handle so SequenceUpdate
     * uses the per-sequence auth set at SignSequenceStart, not whatever
     * stale handle (e.g. the key handle) was last bound to slot 0. */
    (void)XMEMSET(&seqHandleObj, 0, sizeof(seqHandleObj));
    seqHandleObj.hndl = sequenceHandle;
    (void)wolfTPM2_SetAuthHandle(dev, 0, &seqHandleObj);

    (void)XMEMSET(&seqUpdateIn, 0, sizeof(seqUpdateIn));
    seqUpdateIn.sequenceHandle = sequenceHandle;
    seqUpdateIn.buffer.size = (UINT16)dataSz;
    (void)XMEMCPY(seqUpdateIn.buffer.buffer, data, (size_t)dataSz);

    rc = TPM2_SequenceUpdate(&seqUpdateIn);

    TPM2_ForceZero(&seqUpdateIn, sizeof(seqUpdateIn));

    return rc;
}

int wolfTPM2_SignSequenceComplete(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, WOLFTPM2_KEY* key, const byte* data, int dataSz,
    byte* sig, int* sigSz)
{
    int rc = TPM_RC_SUCCESS;
    SignSequenceComplete_In signSeqCompleteIn;
    SignSequenceComplete_Out signSeqCompleteOut;
    WOLFTPM2_HANDLE seqHandleObj;
#if MAX_SESSION_NUM > 1
    TPM2_AUTH_SESSION session1;
    int restore = 0;
#endif
#if MAX_SESSION_NUM > 2
    int moved = 0;
#endif

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }
    (void)XMEMSET(&seqHandleObj, 0, sizeof(seqHandleObj));
    seqHandleObj.hndl = sequenceHandle;

    if (key == NULL || sig == NULL || sigSz == NULL) {
        rc = BAD_FUNC_ARG;
    }
    else if (dataSz < 0 ||
            dataSz > (int)sizeof(signSeqCompleteIn.buffer.buffer)) {
        rc = BUFFER_E;
    }
    else if (dataSz > 0 && data == NULL) {
        rc = BAD_FUNC_ARG;
    }
    else {
        /* nothing to do */
    }
    if (rc != TPM_RC_SUCCESS) {
        /* the sequence is not left loaded on any failure */
        (void)wolfTPM2_UnloadHandle(dev, &seqHandleObj);
        return rc;
    }

    /* Part 3 Sec.20.6 Table 124: sequenceHandle is the 1st auth handle (slot 0),
     * keyHandle is the 2nd (slot 1). Both require USER auth. The current
     * TPM2_SignSequenceStart wrapper starts sequences with empty auth, so
     * slot 0 carries an empty auth value; slot 1 carries the signing key's
     * auth. Missing the slot-1 assignment silently signs with the wrong auth
     * area when the key has a non-empty auth value. */
    (void)wolfTPM2_SetAuthHandle(dev, 0, &seqHandleObj);
#if MAX_SESSION_NUM > 1
    /* SetAuthHandle resets slot 1 to password auth; restore the caller's
     * slot-1 session (e.g. parameter encryption) after the command. While
     * slot 2 is free, that session also protects this command from there.
     * A policy-auth key runs on the slot-1 session itself; keep it live. */
    if (key->handle.policyAuth == 0U) {
        (void)XMEMCPY(&session1, &dev->session[1], sizeof(session1));
        restore = 1;
    #if MAX_SESSION_NUM > 2
        if (TPM2_IS_HMAC_SESSION(session1.sessionHandle) &&
                dev->session[2].sessionHandle == 0U) {
            (void)XMEMCPY(&dev->session[2], &session1, sizeof(session1));
            /* slot 2 authorizes no handle; a bound Name would fold the bind
             * authValue into the param-enc key, which the TPM does not */
            dev->session[2].name.size = 0;
            moved = 1;
        }
    #endif
    }
#endif
    rc = wolfTPM2_SetAuthHandle(dev, 1, &key->handle);

    (void)XMEMSET(&signSeqCompleteIn, 0, sizeof(signSeqCompleteIn));
    signSeqCompleteIn.sequenceHandle = sequenceHandle;
    signSeqCompleteIn.keyHandle = key->handle.hndl;
    signSeqCompleteIn.buffer.size = (UINT16)dataSz;
    if (data != NULL && dataSz > 0) {
        (void)XMEMCPY(signSeqCompleteIn.buffer.buffer, data, (size_t)dataSz);
    }

    (void)XMEMSET(&signSeqCompleteOut, 0, sizeof(signSeqCompleteOut));
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_SignSequenceComplete(&signSeqCompleteIn,
            &signSeqCompleteOut);
    }
#if MAX_SESSION_NUM > 1
    if (restore != 0) {
    #if MAX_SESSION_NUM > 2
        if (moved != 0) {
            /* keep the nonces the command advanced; a retired session
             * stays cleared */
            if (dev->session[2].sessionHandle == session1.sessionHandle) {
                (void)XMEMCPY(&dev->session[2].name, &session1.name,
                    sizeof(session1.name));
            }
            (void)XMEMCPY(&session1, &dev->session[2], sizeof(session1));
            TPM2_ForceZero(&dev->session[2], sizeof(dev->session[2]));
        }
    #endif
        (void)XMEMCPY(&dev->session[1], &session1, sizeof(session1));
        TPM2_ForceZero(&session1, sizeof(session1));
    }
#endif
    if (rc == TPM_RC_SUCCESS) {
        /* Extract signature based on algorithm */
        if (signSeqCompleteOut.signature.sigAlg == TPM_ALG_ECDSA ||
            signSeqCompleteOut.signature.sigAlg == TPM_ALG_ECDAA) {
            rc = wolfTPM2_ExtractEccSignature(key,
                &signSeqCompleteOut.signature.signature.ecdsa, sig, sigSz);
        }
        else if (signSeqCompleteOut.signature.sigAlg == TPM_ALG_RSASSA ||
                 signSeqCompleteOut.signature.sigAlg == TPM_ALG_RSAPSS) {
            int sigOutSz =
                (int)signSeqCompleteOut.signature.signature.rsassa.sig.size;
            if (*sigSz >= sigOutSz) {
                (void)XMEMCPY(sig,
                    signSeqCompleteOut.signature.signature.rsassa.sig.buffer,
                    (size_t)sigOutSz);
                *sigSz = sigOutSz;
            }
            else {
                rc = BUFFER_E;
            }
        }
        else if (signSeqCompleteOut.signature.sigAlg == TPM_ALG_HMAC) {
            int sigOutSz = TPM2_GetHashDigestSize(
                signSeqCompleteOut.signature.signature.hmac.hashAlg);
            if (sigOutSz > 0 && *sigSz >= sigOutSz) {
                (void)XMEMCPY(sig,
                    signSeqCompleteOut.signature.signature.hmac.digest.H,
                    (size_t)sigOutSz);
                *sigSz = sigOutSz;
            }
            else {
                rc = BUFFER_E;
            }
        }
#ifdef WOLFTPM_MLDSA
        else if (signSeqCompleteOut.signature.sigAlg == TPM_ALG_MLDSA) {
            /* Pure ML-DSA: bare TPM2B, no hash field. */
            int sigOutSz =
                (int)signSeqCompleteOut.signature.signature.mldsa.size;
            if (*sigSz >= sigOutSz) {
                (void)XMEMCPY(sig,
                    signSeqCompleteOut.signature.signature.mldsa.buffer,
                    (size_t)sigOutSz);
                *sigSz = sigOutSz;
            }
            else {
                rc = BUFFER_E;
            }
        }
        else if (signSeqCompleteOut.signature.sigAlg == TPM_ALG_HASH_MLDSA) {
            /* HashML-DSA: hash + TPM2B signature. */
            int sigOutSz = (int)
                signSeqCompleteOut.signature.signature.hash_mldsa.signature.size;
            if (*sigSz >= sigOutSz) {
                (void)XMEMCPY(sig,
                    signSeqCompleteOut.signature.signature.hash_mldsa.signature.buffer,
                    (size_t)sigOutSz);
                *sigSz = sigOutSz;
            }
            else {
                rc = BUFFER_E;
            }
        }
#endif /* WOLFTPM_MLDSA */
        else {
            /* Unknown algorithm */
            rc = BUFFER_E;
        }
    }
    else {
        /* the TPM keeps the sequence object when the command fails */
        (void)wolfTPM2_UnloadHandle(dev, &seqHandleObj);
    }

    TPM2_ForceZero(&signSeqCompleteIn, sizeof(signSeqCompleteIn));

    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
int wolfTPM2_VerifySequenceStart(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* context, int contextSz, TPM_HANDLE* sequenceHandle)
{
    int rc;
    VerifySequenceStart_In verifySeqStartIn;
    VerifySequenceStart_Out verifySeqStartOut;

    if (dev == NULL || key == NULL || sequenceHandle == NULL) {
        return BAD_FUNC_ARG;
    }

    if (contextSz < 0 || contextSz > (int)sizeof(verifySeqStartIn.context.buffer)) {
        return BUFFER_E;
    }
    if (contextSz > 0 && context == NULL) {
        return BAD_FUNC_ARG;
    }

    /* a parameter encryption session covers the key Name */
    if (key->handle.name.size > sizeof(dev->session[0].name.name)) {
        return BUFFER_E;
    }
    wolfTPM2_CopyName(&dev->session[0].name, &key->handle.name);

    (void)XMEMSET(&verifySeqStartIn, 0, sizeof(verifySeqStartIn));
    verifySeqStartIn.keyHandle = key->handle.hndl;
    verifySeqStartIn.context.size = (UINT16)contextSz;
    if (context != NULL && contextSz > 0) {
        (void)XMEMCPY(verifySeqStartIn.context.buffer, context,
            (size_t)contextSz);
    }

    (void)XMEMSET(&verifySeqStartOut, 0, sizeof(verifySeqStartOut));
    rc = TPM2_VerifySequenceStart(&verifySeqStartIn, &verifySeqStartOut);
    if (rc == TPM_RC_SUCCESS) {
        *sequenceHandle = verifySeqStartOut.sequenceHandle;
    }

    TPM2_ForceZero(&verifySeqStartIn, sizeof(verifySeqStartIn));

    return rc;
}

int wolfTPM2_VerifySequenceUpdate(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, const byte* data, int dataSz)
{
    int rc;
    SequenceUpdate_In seqUpdateIn;
    WOLFTPM2_HANDLE seqHandleObj;

    if (dev == NULL || data == NULL || dataSz <= 0) {
        return BAD_FUNC_ARG;
    }

    if (dataSz > (int)sizeof(seqUpdateIn.buffer.buffer)) {
        return BUFFER_E;
    }

    /* Bind session auth slot 0 to the sequence handle so SequenceUpdate
     * uses the per-sequence auth, not whatever stale handle was last
     * bound to slot 0. */
    (void)XMEMSET(&seqHandleObj, 0, sizeof(seqHandleObj));
    seqHandleObj.hndl = sequenceHandle;
    (void)wolfTPM2_SetAuthHandle(dev, 0, &seqHandleObj);

    (void)XMEMSET(&seqUpdateIn, 0, sizeof(seqUpdateIn));
    seqUpdateIn.sequenceHandle = sequenceHandle;
    seqUpdateIn.buffer.size = (UINT16)dataSz;
    (void)XMEMCPY(seqUpdateIn.buffer.buffer, data, (size_t)dataSz);

    rc = TPM2_SequenceUpdate(&seqUpdateIn);

    TPM2_ForceZero(&seqUpdateIn, sizeof(seqUpdateIn));

    return rc;
}

static int wolfTPM2_VerifySequenceFinish(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, WOLFTPM2_KEY* key, const byte* data, int dataSz,
    const byte* sig, int sigSz, TPMT_TK_VERIFIED* validation)
{
    int rc;
    VerifySequenceComplete_In verifySeqCompleteIn;
    VerifySequenceComplete_Out verifySeqCompleteOut;
    TPMT_SIGNATURE signature;
    WOLFTPM2_HANDLE seqHandleObj;

    if (dev == NULL || key == NULL || sig == NULL || sigSz <= 0) {
        return BAD_FUNC_ARG;
    }

    if (dataSz < 0) {
        return BUFFER_E;
    }
    if (dataSz > 0 && data == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Before the sequence is advanced: bailing out after SequenceUpdate
     * would leave the sequence slot allocated. The data is hashed by the TPM
     * rather than carried in the verify command, so only the signature and
     * the fixed overhead count here. */
    rc = wolfTPM2_CheckSigInputBuffer(key->pub.publicArea.type, sigSz, 0);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    /* Validate per-key-type sigSz BEFORE the internal SequenceUpdate
     * call. Otherwise we advance the TPM-side sequence and then bail out
     * before Complete, leaving the slot allocated until the caller
     * manually flushes it (CWE-772 DoS). All key types covered here so
     * the cleanup invariant holds for every supported scheme. */
    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        int curveSize = wolfTPM2_GetCurveSize(
            key->pub.publicArea.parameters.eccDetail.curveID);
        if (curveSize <= 0 || sigSz != (curveSize * 2)) {
            return BAD_FUNC_ARG;
        }
    }
    else if (key->pub.publicArea.type == TPM_ALG_RSA) {
        if (sigSz > (int)sizeof(signature.signature.rsassa.sig.buffer)) {
            return BUFFER_E;
        }
    }
    else if (key->pub.publicArea.type == TPM_ALG_KEYEDHASH) {
        TPMT_KEYEDHASH_SCHEME* scheme =
            &key->pub.publicArea.parameters.keyedHashDetail.scheme;
        int hmacSz = TPM2_GetHashDigestSize(scheme->details.hmac.hashAlg);
        if (scheme->scheme != TPM_ALG_HMAC || hmacSz <= 0 ||
                sigSz != hmacSz) {
            return BAD_FUNC_ARG;
        }
    }
#ifdef WOLFTPM_MLDSA
    else if (key->pub.publicArea.type == TPM_ALG_MLDSA) {
        if (sigSz > (int)sizeof(signature.signature.mldsa.buffer)) {
            return BUFFER_E;
        }
    }
    else if (key->pub.publicArea.type == TPM_ALG_HASH_MLDSA) {
        if (sigSz >
                (int)sizeof(signature.signature.hash_mldsa.signature.buffer)) {
            return BUFFER_E;
        }
    }
#endif
    else {
        /* Unknown key type -- reject before SequenceUpdate runs. */
        return BAD_FUNC_ARG;
    }

    /* Part 3 Sec.20.3 Table 118: VerifySequenceComplete parameters are
     * {signature} only — no buffer field. The documented `data`/`dataSz`
     * "final chunk" arguments are folded into the sequence here via an
     * internal SequenceUpdate before completing, so callers can still pass
     * the last chunk in one call. */
    if (dataSz > 0) {
        rc = wolfTPM2_VerifySequenceUpdate(dev, sequenceHandle, data, dataSz);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
    }

    /* Part 3 Sec.20.3 Table 118: @sequenceHandle has Auth Role: USER. Install
     * the sequence-handle auth into session slot 0 so the marshaler computes
     * the HMAC against the auth value bound at VerifySequenceStart (rather
     * than whatever auth the slot inherited from a prior command). Mirrors
     * wolfTPM2_SignSequenceComplete (line 5415-5417). */
    (void)XMEMSET(&seqHandleObj, 0, sizeof(seqHandleObj));
    seqHandleObj.hndl = sequenceHandle;
    (void)wolfTPM2_SetAuthHandle(dev, 0, &seqHandleObj);

    (void)XMEMSET(&verifySeqCompleteIn, 0, sizeof(verifySeqCompleteIn));
    verifySeqCompleteIn.sequenceHandle = sequenceHandle;
    verifySeqCompleteIn.keyHandle = key->handle.hndl;

    /* Build signature structure from raw signature.
     * sigSz validated up-front (see early per-key-type check above). */
    (void)XMEMSET(&signature, 0, sizeof(signature));
    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        /* ECC signature: R then S */
        int curveSize = wolfTPM2_GetCurveSize(
            key->pub.publicArea.parameters.eccDetail.curveID);
        signature.sigAlg = key->pub.publicArea.parameters.eccDetail.scheme.scheme;
        if (signature.sigAlg == TPM_ALG_NULL) {
            signature.sigAlg = TPM_ALG_ECDSA;
        }
        signature.signature.ecdsa.hash = 
            key->pub.publicArea.parameters.eccDetail.scheme.details.any.hashAlg;
        signature.signature.ecdsa.signatureR.size = (UINT16)curveSize;
        (void)XMEMCPY(signature.signature.ecdsa.signatureR.buffer, sig,
            (size_t)curveSize);
        signature.signature.ecdsa.signatureS.size = (UINT16)curveSize;
        (void)XMEMCPY(signature.signature.ecdsa.signatureS.buffer,
            sig + curveSize, (size_t)curveSize);
    }
    else if (key->pub.publicArea.type == TPM_ALG_RSA) {
        /* RSA signature */
        signature.sigAlg = key->pub.publicArea.parameters.rsaDetail.scheme.scheme;
        if (signature.sigAlg == TPM_ALG_NULL) {
            signature.sigAlg = TPM_ALG_RSASSA;
        }
        signature.signature.rsassa.hash = 
            key->pub.publicArea.parameters.rsaDetail.scheme.details.anySig.hashAlg;
        if (sigSz > (int)sizeof(signature.signature.rsassa.sig.buffer)) {
            return BUFFER_E;
        }
        signature.signature.rsassa.sig.size = (UINT16)sigSz;
        (void)XMEMCPY(signature.signature.rsassa.sig.buffer, sig,
            (size_t)sigSz);
    }
    else if (key->pub.publicArea.type == TPM_ALG_KEYEDHASH) {
        signature.sigAlg = TPM_ALG_HMAC;
        signature.signature.hmac.hashAlg = key->pub.publicArea.parameters
            .keyedHashDetail.scheme.details.hmac.hashAlg;
        (void)XMEMCPY(signature.signature.hmac.digest.H, sig, (size_t)sigSz);
    }
#ifdef WOLFTPM_MLDSA
    else if (key->pub.publicArea.type == TPM_ALG_MLDSA) {
        /* Pure ML-DSA: bare TPM2B signature, no hash. */
        signature.sigAlg = TPM_ALG_MLDSA;
        if (sigSz > (int)sizeof(signature.signature.mldsa.buffer)) {
            return BUFFER_E;
        }
        signature.signature.mldsa.size = (UINT16)sigSz;
        (void)XMEMCPY(signature.signature.mldsa.buffer, sig, (size_t)sigSz);
    }
    else if (key->pub.publicArea.type == TPM_ALG_HASH_MLDSA) {
        /* HashML-DSA: hash alg (from key parameters) + TPM2B signature. */
        signature.sigAlg = TPM_ALG_HASH_MLDSA;
        signature.signature.hash_mldsa.hash =
            key->pub.publicArea.parameters.hash_mldsaDetail.hashAlg;
        if (sigSz >
                (int)sizeof(signature.signature.hash_mldsa.signature.buffer)) {
            return BUFFER_E;
        }
        signature.signature.hash_mldsa.signature.size = (UINT16)sigSz;
        (void)XMEMCPY(signature.signature.hash_mldsa.signature.buffer, sig,
            (size_t)sigSz);
    }
#endif /* WOLFTPM_MLDSA */
    else {
        /* Unknown key type */
        return BAD_FUNC_ARG;
    }
    verifySeqCompleteIn.signature = signature;

    (void)XMEMSET(&verifySeqCompleteOut, 0, sizeof(verifySeqCompleteOut));
    rc = TPM2_VerifySequenceComplete(&verifySeqCompleteIn, &verifySeqCompleteOut);
    if (rc == TPM_RC_SUCCESS) {
        if (validation != NULL) {
            (void)XMEMCPY(validation, &verifySeqCompleteOut.validation,
                sizeof(TPMT_TK_VERIFIED));
        }
    }

    return rc;
}

int wolfTPM2_VerifySequenceComplete(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, WOLFTPM2_KEY* key, const byte* data, int dataSz,
    const byte* sig, int sigSz, TPMT_TK_VERIFIED* validation)
{
    int rc;
    WOLFTPM2_HANDLE seqHandleObj;

    rc = wolfTPM2_VerifySequenceFinish(dev, sequenceHandle, key, data, dataSz,
        sig, sigSz, validation);
    if (rc != TPM_RC_SUCCESS && dev != NULL) {
        /* On an error return (e.g. TPM_RC_SIGNATURE) the TPM does not consume
         * the sequence object. Flush it so repeated failed verifies do not
         * exhaust transient memory (TPM_RC_OBJECT_MEMORY). */
        (void)XMEMSET(&seqHandleObj, 0, sizeof(seqHandleObj));
        seqHandleObj.hndl = sequenceHandle;
        (void)wolfTPM2_UnloadHandle(dev, &seqHandleObj);
    }

    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_MLDSA_SIGN
int wolfTPM2_SignDigest(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, const byte* context, int contextSz,
    byte* sig, int* sigSz)
{
    int rc;
    SignDigest_In signDigestIn;
    SignDigest_Out signDigestOut;

    if (dev == NULL || key == NULL || digest == NULL || sig == NULL || sigSz == NULL) {
        return BAD_FUNC_ARG;
    }

    if (digestSz <= 0 || digestSz > (int)sizeof(signDigestIn.digest.buffer)) {
        return BUFFER_E;
    }

    if (contextSz < 0 || contextSz > (int)sizeof(signDigestIn.context.buffer)) {
        return BUFFER_E;
    }
    if (contextSz > 0 && context == NULL) {
        return BAD_FUNC_ARG;
    }

    /* set session auth for key */
    rc = wolfTPM2_SetAuthHandle(dev, 0, &key->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&signDigestIn, 0, sizeof(signDigestIn));
    signDigestIn.keyHandle = key->handle.hndl;
    signDigestIn.digest.size = (UINT16)digestSz;
    (void)XMEMCPY(signDigestIn.digest.buffer, digest, (size_t)digestSz);
    signDigestIn.context.size = (UINT16)contextSz;
    if (context != NULL && contextSz > 0) {
        (void)XMEMCPY(signDigestIn.context.buffer, context, (size_t)contextSz);
    }
    /* Synthesize a NULL TPMT_TK_HASHCHECK per Part 2 Sec.10.6.4 — the wire
     * format MUST carry tag = TPM_ST_HASHCHECK and hierarchy = TPM_RH_NULL
     * even for unrestricted keys where the ticket is informational. */
    signDigestIn.validation.tag = TPM_ST_HASHCHECK;
    signDigestIn.validation.hierarchy = TPM_RH_NULL;
    /* signDigestIn.validation.digest.size already 0 from XMEMSET */

    (void)XMEMSET(&signDigestOut, 0, sizeof(signDigestOut));
    rc = TPM2_SignDigest(&signDigestIn, &signDigestOut);
    if (rc == TPM_RC_SUCCESS) {
        /* Extract signature based on algorithm */
        if (signDigestOut.signature.sigAlg == TPM_ALG_ECDSA ||
            signDigestOut.signature.sigAlg == TPM_ALG_ECDAA) {
            rc = wolfTPM2_ExtractEccSignature(key,
                &signDigestOut.signature.signature.ecdsa, sig, sigSz);
        }
        else if (signDigestOut.signature.sigAlg == TPM_ALG_RSASSA ||
                 signDigestOut.signature.sigAlg == TPM_ALG_RSAPSS) {
            int sigOutSz =
                (int)signDigestOut.signature.signature.rsassa.sig.size;
            if (*sigSz >= sigOutSz) {
                (void)XMEMCPY(sig,
                    signDigestOut.signature.signature.rsassa.sig.buffer,
                    (size_t)sigOutSz);
                *sigSz = sigOutSz;
            }
            else {
                rc = BUFFER_E;
            }
        }
#ifdef WOLFTPM_MLDSA
        else if (signDigestOut.signature.sigAlg == TPM_ALG_MLDSA) {
            /* Pure ML-DSA: bare TPM2B, no hash field. */
            int sigOutSz = (int)signDigestOut.signature.signature.mldsa.size;
            if (*sigSz >= sigOutSz) {
                (void)XMEMCPY(sig,
                    signDigestOut.signature.signature.mldsa.buffer,
                        (size_t)sigOutSz);
                *sigSz = sigOutSz;
            }
            else {
                rc = BUFFER_E;
            }
        }
        else if (signDigestOut.signature.sigAlg == TPM_ALG_HASH_MLDSA) {
            /* HashML-DSA: hash + TPM2B signature. */
            int sigOutSz = (int)
                signDigestOut.signature.signature.hash_mldsa.signature.size;
            if (*sigSz >= sigOutSz) {
                (void)XMEMCPY(sig,
                    signDigestOut.signature.signature.hash_mldsa.signature.buffer,
                    (size_t)sigOutSz);
                *sigSz = sigOutSz;
            }
            else {
                rc = BUFFER_E;
            }
        }
#endif /* WOLFTPM_MLDSA */
        else {
            /* Unknown algorithm */
            rc = BUFFER_E;
        }
    }

    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
int wolfTPM2_VerifyDigestSignature(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, const byte* sig, int sigSz,
    const byte* context, int contextSz, TPMT_TK_VERIFIED* validation)
{
    int rc;
    VerifyDigestSignature_In verifyDigestSigIn;
    VerifyDigestSignature_Out verifyDigestSigOut;
    TPMT_SIGNATURE signature;

    if (dev == NULL || key == NULL || digest == NULL || sig == NULL || sigSz <= 0) {
        return BAD_FUNC_ARG;
    }

    if (digestSz <= 0 || digestSz > (int)sizeof(verifyDigestSigIn.digest.buffer)) {
        return BUFFER_E;
    }

    if (contextSz < 0 || contextSz > (int)sizeof(verifyDigestSigIn.context.buffer)) {
        return BUFFER_E;
    }
    if (contextSz > 0 && context == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = wolfTPM2_CheckSigInputBuffer(key->pub.publicArea.type, sigSz,
        digestSz + contextSz);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&verifyDigestSigIn, 0, sizeof(verifyDigestSigIn));
    verifyDigestSigIn.keyHandle = key->handle.hndl;
    verifyDigestSigIn.digest.size = (UINT16)digestSz;
    (void)XMEMCPY(verifyDigestSigIn.digest.buffer, digest, (size_t)digestSz);

    /* Build signature structure from raw signature */
    /* For PQ algorithms, we need to determine the signature format from the key */
    (void)XMEMSET(&signature, 0, sizeof(signature));
    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        /* ECC signature: R then S */
        int curveSize = wolfTPM2_GetCurveSize(
            key->pub.publicArea.parameters.eccDetail.curveID);
        if (curveSize <= 0 || sigSz != (curveSize * 2)) {
            return BAD_FUNC_ARG;
        }
        signature.sigAlg = key->pub.publicArea.parameters.eccDetail.scheme.scheme;
        if (signature.sigAlg == TPM_ALG_NULL) {
            signature.sigAlg = TPM_ALG_ECDSA;
        }
        signature.signature.ecdsa.hash = 
            key->pub.publicArea.parameters.eccDetail.scheme.details.any.hashAlg;
        signature.signature.ecdsa.signatureR.size = (UINT16)curveSize;
        (void)XMEMCPY(signature.signature.ecdsa.signatureR.buffer, sig,
            (size_t)curveSize);
        signature.signature.ecdsa.signatureS.size = (UINT16)curveSize;
        (void)XMEMCPY(signature.signature.ecdsa.signatureS.buffer,
            sig + curveSize, (size_t)curveSize);
    }
    else if (key->pub.publicArea.type == TPM_ALG_RSA) {
        /* RSA signature */
        signature.sigAlg = key->pub.publicArea.parameters.rsaDetail.scheme.scheme;
        if (signature.sigAlg == TPM_ALG_NULL) {
            signature.sigAlg = TPM_ALG_RSASSA;
        }
        signature.signature.rsassa.hash = 
            key->pub.publicArea.parameters.rsaDetail.scheme.details.anySig.hashAlg;
        if (sigSz > (int)sizeof(signature.signature.rsassa.sig.buffer)) {
            return BUFFER_E;
        }
        signature.signature.rsassa.sig.size = (UINT16)sigSz;
        (void)XMEMCPY(signature.signature.rsassa.sig.buffer, sig,
            (size_t)sigSz);
    }
#ifdef WOLFTPM_MLDSA
    else if (key->pub.publicArea.type == TPM_ALG_MLDSA) {
        /* Pure ML-DSA: bare TPM2B signature, no hash. */
        signature.sigAlg = TPM_ALG_MLDSA;
        if (sigSz > (int)sizeof(signature.signature.mldsa.buffer)) {
            return BUFFER_E;
        }
        signature.signature.mldsa.size = (UINT16)sigSz;
        (void)XMEMCPY(signature.signature.mldsa.buffer, sig, (size_t)sigSz);
    }
    else if (key->pub.publicArea.type == TPM_ALG_HASH_MLDSA) {
        /* HashML-DSA: hash alg (from key parameters) + TPM2B signature. */
        signature.sigAlg = TPM_ALG_HASH_MLDSA;
        signature.signature.hash_mldsa.hash =
            key->pub.publicArea.parameters.hash_mldsaDetail.hashAlg;
        if (sigSz >
                (int)sizeof(signature.signature.hash_mldsa.signature.buffer)) {
            return BUFFER_E;
        }
        signature.signature.hash_mldsa.signature.size = (UINT16)sigSz;
        (void)XMEMCPY(signature.signature.hash_mldsa.signature.buffer, sig,
            (size_t)sigSz);
    }
#endif /* WOLFTPM_MLDSA */
    else {
        /* Unknown key type */
        return BAD_FUNC_ARG;
    }
    verifyDigestSigIn.signature = signature;

    verifyDigestSigIn.context.size = (UINT16)contextSz;
    if (context != NULL && contextSz > 0) {
        (void)XMEMCPY(verifyDigestSigIn.context.buffer, context,
            (size_t)contextSz);
    }

    (void)XMEMSET(&verifyDigestSigOut, 0, sizeof(verifyDigestSigOut));
    rc = TPM2_VerifyDigestSignature(&verifyDigestSigIn, &verifyDigestSigOut);
    if (rc == TPM_RC_SUCCESS && validation != NULL) {
        (void)XMEMCPY(validation, &verifyDigestSigOut.validation,
            sizeof(TPMT_TK_VERIFIED));
    }

    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#if defined(WOLFTPM_MLKEM_ENCAP) || defined(WOLFTPM_MLKEM_DECAP)
#define WOLFTPM2_MLKEM_SS_SZ 32U
#endif

#ifdef WOLFTPM_MLKEM_ENCAP
/* FIPS 203 ciphertext size for the parameter set, or 0 if unknown */
static int MlKemCiphertextSize(TPMI_MLKEM_PARAMETER_SET parameterSet)
{
    int sz = 0;

    switch (parameterSet) {
        case TPM_MLKEM_512:  sz = 768;  break;
        case TPM_MLKEM_768:  sz = 1088; break;
        case TPM_MLKEM_1024: sz = 1568; break;
        default:             break; /* unknown value */
    }
    return sz;
}
#endif /* WOLFTPM_MLKEM_ENCAP */

#ifdef WOLFTPM_MLKEM_ENCAP
int wolfTPM2_Encapsulate(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    byte* ciphertext, int* ciphertextSz, byte* sharedSecret, int* sharedSecretSz)
{
    int rc;
    Encapsulate_In encapsulateIn;
    Encapsulate_Out encapsulateOut;

    if (dev == NULL || key == NULL || ciphertext == NULL || ciphertextSz == NULL ||
        sharedSecret == NULL || sharedSecretSz == NULL) {
        return BAD_FUNC_ARG;
    }

    /* a parameter encryption session covers the key Name */
    if (key->handle.name.size > sizeof(dev->session[0].name.name)) {
        return BUFFER_E;
    }
    wolfTPM2_CopyName(&dev->session[0].name, &key->handle.name);

    (void)XMEMSET(&encapsulateIn, 0, sizeof(encapsulateIn));
    encapsulateIn.keyHandle = key->handle.hndl;

    (void)XMEMSET(&encapsulateOut, 0, sizeof(encapsulateOut));
    rc = TPM2_Encapsulate(&encapsulateIn, &encapsulateOut);
    if (rc == TPM_RC_SUCCESS && key->pub.publicArea.type == TPM_ALG_MLKEM &&
            ((int)encapsulateOut.ciphertext.size != MlKemCiphertextSize(
                key->pub.publicArea.parameters.mlkemDetail.parameterSet) ||
             encapsulateOut.sharedSecret.size != WOLFTPM2_MLKEM_SS_SZ)) {
        rc = TPM_RC_SIZE;
    }
    if (rc == TPM_RC_SUCCESS) {
        if (*ciphertextSz >= (int)encapsulateOut.ciphertext.size) {
            (void)XMEMCPY(ciphertext, encapsulateOut.ciphertext.buffer,
                encapsulateOut.ciphertext.size);
            *ciphertextSz = (int)encapsulateOut.ciphertext.size;
        }
        else {
            rc = BUFFER_E;
        }

        if (rc == TPM_RC_SUCCESS) {
            if (*sharedSecretSz >= (int)encapsulateOut.sharedSecret.size) {
                (void)XMEMCPY(sharedSecret, encapsulateOut.sharedSecret.buffer,
                    encapsulateOut.sharedSecret.size);
                *sharedSecretSz = (int)encapsulateOut.sharedSecret.size;
            }
            else {
                rc = BUFFER_E;
            }
        }
    }

    /* Clear sensitive shared secret from stack */
    TPM2_ForceZero(&encapsulateOut.sharedSecret, sizeof(encapsulateOut.sharedSecret));

    return rc;
}
#endif /* WOLFTPM_MLKEM_ENCAP */

#ifdef WOLFTPM_MLKEM_DECAP
int wolfTPM2_Decapsulate(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* ciphertext, int ciphertextSz, byte* sharedSecret, int* sharedSecretSz)
{
    int rc;
    Decapsulate_In decapsulateIn;
    Decapsulate_Out decapsulateOut;

    if (dev == NULL || key == NULL || ciphertext == NULL || ciphertextSz <= 0 ||
        sharedSecret == NULL || sharedSecretSz == NULL) {
        return BAD_FUNC_ARG;
    }

    if (ciphertextSz > (int)sizeof(decapsulateIn.ciphertext.buffer)) {
        return BUFFER_E;
    }

    /* set session auth for key */
    rc = wolfTPM2_SetAuthHandle(dev, 0, &key->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&decapsulateIn, 0, sizeof(decapsulateIn));
    decapsulateIn.keyHandle = key->handle.hndl;
    decapsulateIn.ciphertext.size = (UINT16)ciphertextSz;
    (void)XMEMCPY(decapsulateIn.ciphertext.buffer, ciphertext,
        (size_t)ciphertextSz);

    (void)XMEMSET(&decapsulateOut, 0, sizeof(decapsulateOut));
    rc = TPM2_Decapsulate(&decapsulateIn, &decapsulateOut);
    if (rc == TPM_RC_SUCCESS && key->pub.publicArea.type == TPM_ALG_MLKEM &&
            decapsulateOut.sharedSecret.size != WOLFTPM2_MLKEM_SS_SZ) {
        rc = TPM_RC_SIZE;
    }
    if (rc == TPM_RC_SUCCESS) {
        if (*sharedSecretSz >= (int)decapsulateOut.sharedSecret.size) {
            (void)XMEMCPY(sharedSecret, decapsulateOut.sharedSecret.buffer,
                decapsulateOut.sharedSecret.size);
            *sharedSecretSz = (int)decapsulateOut.sharedSecret.size;
        }
        else {
            rc = BUFFER_E;
        }
    }

    /* Clear sensitive shared secret from stack */
    TPM2_ForceZero(&decapsulateOut.sharedSecret, sizeof(decapsulateOut.sharedSecret));

    return rc;
}
#endif /* WOLFTPM_MLKEM_DECAP */

#ifdef WOLFTPM_MLDSA
/* GetKeyTemplate_MLDSA - Create a key template for ML-DSA signing keys */
int wolfTPM2_GetKeyTemplate_MLDSA_ex(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    int allowExternalMu, TPMI_ALG_HASH nameAlg)
{
    if (publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

    /* TPM_ALG_NULL selects the wrapper default name algorithm */
    if (nameAlg == TPM_ALG_NULL) {
        nameAlg = WOLFTPM2_WRAP_DIGEST;
    }
    /* reject object Name hashes weaker than the wrapper default */
    if (TPM2_GetHashDigestSize(nameAlg) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        return BAD_FUNC_ARG;
    }

    /* TCG v185: MLDSA is sign-only. Enforce correct attributes. */
    objectAttributes &= ~(TPMA_OBJECT)TPMA_OBJECT_decrypt;
    objectAttributes |= TPMA_OBJECT_sign;

    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_MLDSA;
    publicTemplate->nameAlg = nameAlg;
    publicTemplate->objectAttributes = objectAttributes;
    publicTemplate->parameters.mldsaDetail.parameterSet = parameterSet;
    publicTemplate->parameters.mldsaDetail.allowExternalMu =
        ((TPMI_YES_NO)((allowExternalMu != 0) ? YES : NO));
    return TPM_RC_SUCCESS;
}

int wolfTPM2_GetKeyTemplate_MLDSA(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    int allowExternalMu)
{
    return wolfTPM2_GetKeyTemplate_MLDSA_ex(publicTemplate, objectAttributes,
        parameterSet, allowExternalMu, WOLFTPM2_WRAP_DIGEST);
}
#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_HASH_MLDSA
/* GetKeyTemplate_HASH_MLDSA - Create a key template for Pre-Hash ML-DSA signing keys */
int wolfTPM2_GetKeyTemplate_HASH_MLDSA_ex(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH hashAlg, TPMI_ALG_HASH nameAlg)
{
    if (publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

    /* TPM_ALG_NULL selects the wrapper default name algorithm */
    if (nameAlg == TPM_ALG_NULL) {
        nameAlg = WOLFTPM2_WRAP_DIGEST;
    }
    /* reject object Name hashes weaker than the wrapper default */
    if (TPM2_GetHashDigestSize(nameAlg) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        return BAD_FUNC_ARG;
    }

    /* TCG v185: HASH_MLDSA is sign-only. Enforce correct attributes. */
    objectAttributes &= ~(TPMA_OBJECT)TPMA_OBJECT_decrypt;
    objectAttributes |= TPMA_OBJECT_sign;

    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_HASH_MLDSA;
    publicTemplate->nameAlg = nameAlg;
    publicTemplate->objectAttributes = objectAttributes;
    publicTemplate->parameters.hash_mldsaDetail.parameterSet = parameterSet;
    publicTemplate->parameters.hash_mldsaDetail.hashAlg = hashAlg;
    return TPM_RC_SUCCESS;
}

int wolfTPM2_GetKeyTemplate_HASH_MLDSA(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH hashAlg)
{
    return wolfTPM2_GetKeyTemplate_HASH_MLDSA_ex(publicTemplate,
        objectAttributes, parameterSet, hashAlg, WOLFTPM2_WRAP_DIGEST);
}
#endif /* WOLFTPM_HASH_MLDSA */

#ifdef WOLFTPM_MLKEM
/* GetKeyTemplate_MLKEM - Create a key template for ML-KEM decryption keys */
int wolfTPM2_GetKeyTemplate_MLKEM_ex(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLKEM_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH nameAlg)
{
    if (publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

    /* TPM_ALG_NULL selects the wrapper default name algorithm */
    if (nameAlg == TPM_ALG_NULL) {
        nameAlg = WOLFTPM2_WRAP_DIGEST;
    }
    /* reject object Name hashes weaker than the wrapper default */
    if (TPM2_GetHashDigestSize(nameAlg) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        return BAD_FUNC_ARG;
    }

    /* TCG v185: MLKEM is decrypt-only. Enforce correct attributes. */
    objectAttributes &= ~(TPMA_OBJECT)TPMA_OBJECT_sign;
    objectAttributes |= TPMA_OBJECT_decrypt;

    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_MLKEM;
    publicTemplate->nameAlg = nameAlg;
    publicTemplate->objectAttributes = objectAttributes;
    publicTemplate->parameters.mlkemDetail.parameterSet = parameterSet;
    if (((objectAttributes & TPMA_OBJECT_decrypt) != 0U) &&
            ((objectAttributes & TPMA_OBJECT_restricted) != 0U)) {
        publicTemplate->parameters.mlkemDetail.symmetric.algorithm =
            TPM_ALG_AES;
        publicTemplate->parameters.mlkemDetail.symmetric.keyBits.aes = 128;
        publicTemplate->parameters.mlkemDetail.symmetric.mode.aes = TPM_ALG_CFB;
    }
    else {
        publicTemplate->parameters.mlkemDetail.symmetric.algorithm =
            TPM_ALG_NULL;
    }
    return TPM_RC_SUCCESS;
}

int wolfTPM2_GetKeyTemplate_MLKEM(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLKEM_PARAMETER_SET parameterSet)
{
    return wolfTPM2_GetKeyTemplate_MLKEM_ex(publicTemplate, objectAttributes,
        parameterSet, WOLFTPM2_WRAP_DIGEST);
}
#endif /* WOLFTPM_MLKEM */

/* Generate ECC key-pair with NULL hierarchy and load (populates handle) */
int wolfTPM2_ECDHGenKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* ecdhKey, int curve_id,
    const byte* auth, int authSz)
{
    int rc;
    TPMT_PUBLIC publicTemplate;
    WOLFTPM2_HANDLE nullParent;

    if (dev == NULL || ecdhKey == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&nullParent, 0, sizeof(nullParent));
    nullParent.hndl = TPM_RH_NULL;

    /* Create and load ECC key for DH */
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA,
        (TPM_ECC_CURVE)curve_id, TPM_ALG_ECDH);
    if (rc == 0) {
        rc = wolfTPM2_CreatePrimaryKey(dev, ecdhKey, TPM_RH_NULL,
            &publicTemplate, auth, authSz);
    }

    return rc;
}

/* Copy the ECDH shared secret to the caller buffer, reject if larger */
int wolfTPM2_EccZToBuffer(byte* out, int* outSz, const TPM2B_ECC_PARAMETER* z)
{
    if (out == NULL || outSz == NULL || z == NULL) {
        return BAD_FUNC_ARG;
    }
    if (z->size > (UINT16)sizeof(z->buffer) || (int)z->size > *outSz) {
        return BUFFER_E;
    }
    *outSz = (int)z->size;
    (void)XMEMCPY(out, z->buffer, z->size);
    return TPM_RC_SUCCESS;
}

/* Copy Z at the fixed curve size, left padded with zeros, so the length of
 * the shared secret does not depend on its value */
int wolfTPM2_EccZToBuffer_ex(byte* out, int* outSz,
    const TPM2B_ECC_PARAMETER* z, int curveSize)
{
    if (out == NULL || outSz == NULL || z == NULL || curveSize <= 0) {
        return BAD_FUNC_ARG;
    }
    if (z->size > (UINT16)sizeof(z->buffer) || (int)z->size > curveSize ||
            curveSize > *outSz) {
        return BUFFER_E;
    }
    (void)XMEMSET(out, 0, (size_t)curveSize - (size_t)z->size);
    (void)XMEMCPY(&out[curveSize - (int)z->size], z->buffer, z->size);
    *outSz = curveSize;
    return TPM_RC_SUCCESS;
}

/* Generate ephemeral key and compute Z (shared secret) */
/* One shot API using private key handle to generate key-pair and return
    pub-point and shared secret */
int wolfTPM2_ECDHGen(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* privKey,
    TPM2B_ECC_POINT* pubPoint, byte* out, int* outSz)
{
    int rc;
    ECDH_KeyGen_In  ecdhIn;
    ECDH_KeyGen_Out ecdhOut;
    int curveSize;

    if (dev == NULL || privKey == NULL || pubPoint == NULL || out == NULL ||
                                                                outSz == NULL) {
        return BAD_FUNC_ARG;
    }

    /* get curve size to verify output is large enough */
    curveSize = wolfTPM2_GetCurveSize(
        privKey->pub.publicArea.parameters.eccDetail.curveID);
    if (curveSize <= 0 || *outSz < curveSize) {
        return BAD_FUNC_ARG;
    }

    /* set session name for key */
    rc = wolfTPM2_SetPubKeyHandle(dev, &privKey->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&ecdhIn, 0, sizeof(ecdhIn));
    ecdhIn.keyHandle = privKey->handle.hndl;
    rc = TPM2_ECDH_KeyGen(&ecdhIn, &ecdhOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_ECDH_KeyGen failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    pubPoint->size = ecdhOut.pubPoint.size;
    wolfTPM2_CopyEccParam(&pubPoint->point.x, &ecdhOut.pubPoint.point.x);
    wolfTPM2_CopyEccParam(&pubPoint->point.y, &ecdhOut.pubPoint.point.y);
    rc = wolfTPM2_EccZToBuffer_ex(out, outSz, &ecdhOut.zPoint.point.x,
        curveSize);

#ifdef DEBUG_WOLFTPM
    if (rc == TPM_RC_SUCCESS) {
        printf("TPM2_ECDH_KeyGen: zPt %d, pubPt %d\n",
            ecdhOut.zPoint.size,
            ecdhOut.pubPoint.size);
    }
#endif

    TPM2_ForceZero(&ecdhOut, sizeof(ecdhOut));
    return rc;
}

/* Compute Z (shared secret) using pubPoint and loaded private ECC key */
int wolfTPM2_ECDHGenZ(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* privKey,
    const TPM2B_ECC_POINT* pubPoint, byte* out, int* outSz)
{
    int rc;
    ECDH_ZGen_In  ecdhZIn;
    ECDH_ZGen_Out ecdhZOut;
    int curveSize;

    if (dev == NULL || privKey == NULL || pubPoint == NULL || out == NULL ||
                                                                outSz == NULL) {
        return BAD_FUNC_ARG;
    }

    /* get curve size to verify output is large enough */
    curveSize = wolfTPM2_GetCurveSize(
        privKey->pub.publicArea.parameters.eccDetail.curveID);
    if (curveSize <= 0 || *outSz < curveSize) {
        return BAD_FUNC_ARG;
    }

    /* set session auth for key */
    rc = wolfTPM2_SetAuthHandle(dev, 0, &privKey->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&ecdhZIn, 0, sizeof(ecdhZIn));
    ecdhZIn.keyHandle = privKey->handle.hndl;
    (void)XMEMCPY(&ecdhZIn.inPoint.point, &pubPoint->point,
        sizeof(TPMS_ECC_POINT));
    rc = TPM2_ECDH_ZGen(&ecdhZIn, &ecdhZOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_ECDH_ZGen failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    rc = wolfTPM2_EccZToBuffer_ex(out, outSz, &ecdhZOut.outPoint.point.x,
        curveSize);

#ifdef DEBUG_WOLFTPM
    if (rc == TPM_RC_SUCCESS) {
        printf("TPM2_ECDH_ZGen: zPt %d\n", ecdhZOut.outPoint.size);
    }
#endif

    TPM2_ForceZero(&ecdhZOut, sizeof(ecdhZOut));
    return rc;
}


/* Generate ephemeral ECC key and return array index (2 phase method) */
/* One time use key */
int wolfTPM2_ECDHEGenKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* ecdhKey, int curve_id)
{
    int rc;
    EC_Ephemeral_In in;
    EC_Ephemeral_Out out;

    if (dev == NULL || ecdhKey == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.curveID = (TPM_ECC_CURVE)curve_id;
    rc = TPM2_EC_Ephemeral(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_EC_Ephemeral failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    /* Save the point and counter (commit ID) into ecdhKey */
    wolfTPM2_CopyEccParam(&ecdhKey->pub.publicArea.unique.ecc.x,
        &out.Q.point.x);
    wolfTPM2_CopyEccParam(&ecdhKey->pub.publicArea.unique.ecc.y,
        &out.Q.point.y);
    ecdhKey->handle.hndl = (UINT32)out.counter;

    return rc;
}

/* Compute Z (shared secret) using pubPoint and counter (2 phase method) */
/* The counter / array ID can only be used one time */
int wolfTPM2_ECDHEGenZ(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEY* ecdhKey, const TPM2B_ECC_POINT* pubPoint,
    byte* out, int* outSz)
{
    int rc;
    ZGen_2Phase_In  inZGen2Ph;
    ZGen_2Phase_Out outZGen2Ph;
    int curveSize;

    if (dev == NULL || parentKey == NULL || ecdhKey == NULL ||
        pubPoint == NULL || out == NULL || outSz == NULL) {
        return BAD_FUNC_ARG;
    }

    /* get curve size to verify output is large enough */
    curveSize = wolfTPM2_GetCurveSize(
        parentKey->pub.publicArea.parameters.eccDetail.curveID);
    if (curveSize <= 0 || *outSz < curveSize) {
        return BAD_FUNC_ARG;
    }

    /* set session auth for key */
    rc = wolfTPM2_SetAuthHandle(dev, 0, &parentKey->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&inZGen2Ph, 0, sizeof(inZGen2Ph));
    inZGen2Ph.keyA = parentKey->handle.hndl;
    inZGen2Ph.counter = (UINT16)ecdhKey->handle.hndl;
    ecdhKey->handle.hndl = TPM_RH_NULL;
    (void)XMEMCPY(&inZGen2Ph.inQsB.point, &pubPoint->point,
        sizeof(TPMS_ECC_POINT));
    (void)XMEMCPY(&inZGen2Ph.inQeB.point, &pubPoint->point,
        sizeof(TPMS_ECC_POINT));
    inZGen2Ph.inScheme = TPM_ALG_ECDH;

    rc = TPM2_ZGen_2Phase(&inZGen2Ph, &outZGen2Ph);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_ZGen_2Phase failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        TPM2_ForceZero(&outZGen2Ph, sizeof(outZGen2Ph));
        return rc;
    }

    rc = wolfTPM2_EccZToBuffer_ex(out, outSz, &outZGen2Ph.outZ2.point.x,
        curveSize);

#ifdef DEBUG_WOLFTPM
    if (rc == TPM_RC_SUCCESS) {
        printf("TPM2_ZGen_2Phase: zPt %d\n", outZGen2Ph.outZ2.size);
    }
#endif

    TPM2_ForceZero(&outZGen2Ph, sizeof(outZGen2Ph));
    return rc;
}


int wolfTPM2_RsaEncrypt_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* msg, int msgSz, byte* out, int* outSz,
    TPMI_ALG_HASH hashAlg)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(rsaEncIn, RSA_Encrypt_In);
    WOLFTPM2_DECLARE_VAR(rsaEncOut, RSA_Encrypt_Out);

    if (dev == NULL || key == NULL || msg == NULL || out == NULL ||
                                                                outSz == NULL) {
        return BAD_FUNC_ARG;
    }

    /* TPM_ALG_NULL selects the wrapper default scheme hash */
    if (hashAlg == TPM_ALG_NULL) {
        hashAlg = WOLFTPM2_WRAP_DIGEST;
    }
    /* OAEP MGF uses the scheme hash; reject weaker than the default */
    if (padScheme == TPM_ALG_OAEP &&
            TPM2_GetHashDigestSize(hashAlg) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(rsaEncIn, RSA_Encrypt_In);
    WOLFTPM2_ALLOC_VAR(rsaEncOut, RSA_Encrypt_Out);
    if (rc == TPM_RC_SUCCESS) {
        /* set session name for key */
        rc = wolfTPM2_SetPubKeyHandle(dev, &key->handle);
    }
    if (rc == TPM_RC_SUCCESS &&
            (msgSz < 0 || (size_t)msgSz > sizeof(rsaEncIn->message.buffer))) {
        rc = BUFFER_E;
    }
    if (rc == TPM_RC_SUCCESS) {
        /* RSA Encrypt */
        (void)XMEMSET(rsaEncIn, 0, sizeof(*rsaEncIn));
        rsaEncIn->keyHandle = key->handle.hndl;
        rsaEncIn->message.size = (UINT16)msgSz;
        (void)XMEMCPY(rsaEncIn->message.buffer, msg, rsaEncIn->message.size);
        /* TPM_ALG_NULL, TPM_ALG_OAEP, TPM_ALG_RSASSA or TPM_ALG_RSAPSS */
        rsaEncIn->inScheme.scheme = padScheme;
        rsaEncIn->inScheme.details.anySig.hashAlg = hashAlg;

    #if 0
        /* Optional label */
        rsaEncIn->label.size = sizeof(label); /* Null term required */
        (void)XMEMCPY(rsaEncIn->label.buffer, label, rsaEncIn->label.size);
    #endif

        rc = TPM2_RSA_Encrypt(rsaEncIn, rsaEncOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_RSA_Encrypt failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        if (*outSz < (int)rsaEncOut->outData.size) {
            rc = BUFFER_E;
        }
        else {
            *outSz = (int)rsaEncOut->outData.size;
            (void)XMEMCPY(out, rsaEncOut->outData.buffer, (size_t)*outSz);
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_RSA_Encrypt: %d\n", rsaEncOut->outData.size);
        #endif
        }
    }

    /* holds a copy of the plaintext */
    TPM2_ForceZero(rsaEncIn, sizeof(*rsaEncIn));
    WOLFTPM2_FREE_VAR(rsaEncIn);
    WOLFTPM2_FREE_VAR(rsaEncOut);
    return rc;
}

int wolfTPM2_RsaEncrypt(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* msg, int msgSz, byte* out, int* outSz)
{
    return wolfTPM2_RsaEncrypt_ex(dev, key, padScheme, msg, msgSz, out, outSz,
        WOLFTPM2_WRAP_DIGEST);
}

int wolfTPM2_RsaDecrypt_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* in, int inSz, byte* msg, int* msgSz,
    TPMI_ALG_HASH hashAlg)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(rsaDecIn, RSA_Decrypt_In);
    WOLFTPM2_DECLARE_VAR(rsaDecOut, RSA_Decrypt_Out);

    if (dev == NULL || key == NULL || in == NULL || msg == NULL ||
                                                                msgSz == NULL) {
        return BAD_FUNC_ARG;
    }

    /* TPM_ALG_NULL selects the wrapper default scheme hash */
    if (hashAlg == TPM_ALG_NULL) {
        hashAlg = WOLFTPM2_WRAP_DIGEST;
    }
    /* OAEP MGF uses the scheme hash; reject weaker than the default */
    if (padScheme == TPM_ALG_OAEP &&
            TPM2_GetHashDigestSize(hashAlg) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(rsaDecIn, RSA_Decrypt_In);
    WOLFTPM2_ALLOC_VAR(rsaDecOut, RSA_Decrypt_Out);
    if (rc == TPM_RC_SUCCESS) {
        /* set session auth and name for key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, &key->handle);
    }
    if (rc == TPM_RC_SUCCESS &&
            (inSz < 0 || (size_t)inSz > sizeof(rsaDecIn->cipherText.buffer))) {
        rc = BUFFER_E;
    }
    if (rc == TPM_RC_SUCCESS) {
        /* RSA Decrypt */
        (void)XMEMSET(rsaDecIn, 0, sizeof(*rsaDecIn));
        rsaDecIn->keyHandle = key->handle.hndl;
        rsaDecIn->cipherText.size = (UINT16)inSz;
        (void)XMEMCPY(rsaDecIn->cipherText.buffer, in, (size_t)inSz);
        /* TPM_ALG_NULL, TPM_ALG_OAEP, TPM_ALG_RSASSA or TPM_ALG_RSAPSS */
        rsaDecIn->inScheme.scheme = padScheme;
        rsaDecIn->inScheme.details.anySig.hashAlg = hashAlg;

    #if 0
        /* Optional label */
        rsaDecIn->label.size = sizeof(label); /* Null term required */
        (void)XMEMCPY(rsaDecIn->label.buffer, label, rsaEncIn.label.size);
    #endif

        rc = TPM2_RSA_Decrypt(rsaDecIn, rsaDecOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_RSA_Decrypt failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        if (*msgSz < (int)rsaDecOut->message.size) {
            rc = BUFFER_E;
        }
        else {
            *msgSz = (int)rsaDecOut->message.size;
            (void)XMEMCPY(msg, rsaDecOut->message.buffer, (size_t)*msgSz);
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_RSA_Decrypt: %d\n", rsaDecOut->message.size);
        #endif
        }
    }

    /* holds a copy of the plaintext */
    TPM2_ForceZero(rsaDecOut, sizeof(*rsaDecOut));
    WOLFTPM2_FREE_VAR(rsaDecIn);
    WOLFTPM2_FREE_VAR(rsaDecOut);
    return rc;
}

int wolfTPM2_RsaDecrypt(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* in, int inSz, byte* msg, int* msgSz)
{
    return wolfTPM2_RsaDecrypt_ex(dev, key, padScheme, in, inSz, msg, msgSz,
        WOLFTPM2_WRAP_DIGEST);
}

int wolfTPM2_ResetPCR(WOLFTPM2_DEV* dev, int pcrIndex)
{
    int rc;
    PCR_Reset_In pcrReset;

    if (pcrIndex < 0 || (word32)pcrIndex > PCR_LAST) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&pcrReset, 0, sizeof(pcrReset));
    pcrReset.pcrHandle = (TPMI_DH_PCR)pcrIndex;
    rc = TPM2_PCR_Reset(&pcrReset);
    (void)dev;
    return rc;
}

int wolfTPM2_SetLocality(WOLFTPM2_DEV* dev, int locality)
{
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_WINAPI) || \
    defined(WOLFTPM_OPTEE) || defined(WOLFTPM_PIKEOS) || \
    defined(WOLFTPM_USER_TRANSPORT)
    /* The Linux kernel driver, Windows TBS, the PikeOS driver and a user
     * transport own the TPM locality, and the OP-TEE trusted application
     * fixes it at FWTPM_OPTEE_LOCALITY */
    (void)dev;
    (void)locality;
    return NOT_COMPILED_IN;
#elif defined(WOLFTPM_SWTPM)
    /* The swtpm/mssim transport carries the locality with each command
     * (see TPM2_SWTPM_SendCommand), so just record it for subsequent
     * commands - no TIS handshake is involved. */
    if (dev == NULL || locality < 0 || locality > 4) {
        return BAD_FUNC_ARG;
    }
    dev->ctx.locality = locality;
    return TPM_RC_SUCCESS;
#else
    /* Built-in TIS driver (SPI/memory-mapped). The fwtpm-tis CI config exercises
     * both the immediate-grant and the release-and-retry branches below: the
     * fwTPM SHM-TIS emulation does not preempt (like the ST33), so switching
     * locality there forces the release-then-retry path. Only the
     * restore-on-failure branch (target ungrantable) is not auto-triggered; it
     * was checked on the ST33 over SPI. */
    int rc;
    int oldLocality;

    if (dev == NULL || locality < 0 || locality > 4) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFTPM_I2C
    /* The I2C HAL transmits only the low 8 address bits, so the TIS locality
     * (address bits 12+) never reaches the TPM. A non-zero locality would read
     * back locality 0's ACCESS register and falsely appear granted, so reject
     * it until locality-aware I2C addressing is implemented. */
    if (locality != 0) {
        return NOT_COMPILED_IN;
    }
#endif

#ifdef WOLFTPM_LINUX_DEV_AUTODETECT
    /* When the Linux kernel driver is in use the kernel owns the locality */
    if (dev->ctx.fd >= 0) {
        return NOT_COMPILED_IN;
    }
#endif

    oldLocality = dev->ctx.locality;
    if (oldLocality == locality) {
        return TPM_RC_SUCCESS; /* already active */
    }

    /* TPM2_TIS_RequestLocalityEx returns the granted locality (0-4) on success,
     * or a TPM_RC_* code on failure (which may be positive), so success is
     * exactly rc == locality. Try to acquire the target while holding the
     * current locality (bounded timeout, so it fails fast when the TPM does not
     * preempt). */
    rc = TPM2_TIS_RequestLocalityEx(&dev->ctx, locality,
        WOLFTPM_LOCALITY_TIMEOUT_TRIES);
    if (rc != locality) {
        /* No preemption: relinquish the current locality and retry */
        (void)TPM2_TIS_ReleaseLocality(&dev->ctx, oldLocality);
        rc = TPM2_TIS_RequestLocalityEx(&dev->ctx, locality,
            WOLFTPM_LOCALITY_TIMEOUT_TRIES);
        if (rc != locality) {
            /* Not grantable - restore the old locality so the TPM stays usable.
             * If that restore also fails, rc still holds the failed (non-success)
             * target request, so the caller sees an error and can re-init.
             * This branch is reached only when the target locality is
             * ungrantable; the fwTPM SHM emulation and CI cannot force that, so
             * it is regression-verified only on ST33 hardware (over SPI). */
            (void)TPM2_TIS_RequestLocalityEx(&dev->ctx, oldLocality,
                WOLFTPM_LOCALITY_TIMEOUT_TRIES);
        }
    }
    else if (oldLocality < locality) {
        /* Preempted the lower locality; relinquish it now */
        (void)TPM2_TIS_ReleaseLocality(&dev->ctx, oldLocality);
    }
    else {
        /* nothing to do */
    }
    if (rc == locality) {
        rc = TPM_RC_SUCCESS; /* granted; ctx->locality now the target */
    }

    return rc;
#endif
}

/* TODO: Version that can read up to 8 PCR's at a time */
int wolfTPM2_ReadPCR(WOLFTPM2_DEV* dev, int pcrIndex, int hashAlg, byte* digest,
    int* pDigestLen)
{
    int rc;
    PCR_Read_In  pcrReadIn;
    PCR_Read_Out pcrReadOut;
    int digestLen = 0;

    if (dev == NULL || pcrIndex < 0 || (word32)pcrIndex > PCR_LAST) {
        return BAD_FUNC_ARG;
    }

    /* set session auth to blank */
    if (dev->ctx.session != NULL) {
        (void)wolfTPM2_SetAuthPassword(dev, 0, NULL);
    }

    (void)XMEMSET(&pcrReadIn, 0, sizeof(pcrReadIn));
    wolfTPM2_SetupPCRSel(&pcrReadIn.pcrSelectionIn, (TPM_ALG_ID)hashAlg,
        pcrIndex);
    rc = TPM2_PCR_Read(&pcrReadIn, &pcrReadOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_PCR_Read failed %d: %s\n", rc, wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    /* A successful read must return at least one digest; otherwise the
     * digests[0] access below reads uninitialized data. */
    if (pcrReadOut.pcrValues.count == 0U) {
        return TPM_RC_FAILURE;
    }

    digestLen = (int)pcrReadOut.pcrValues.digests[0].size;
    if (digest != NULL) {
        if (pDigestLen == NULL) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_PCR_Read: NULL pDigestLen with non-NULL digest\n");
        #endif
            return BAD_FUNC_ARG;
        }
        if (*pDigestLen < (int)pcrReadOut.pcrValues.digests[0].size) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_PCR_Read: Digest buffer too small %d -> %d\n",
                *pDigestLen, (int)pcrReadOut.pcrValues.digests[0].size);
        #endif
            return BUFFER_E;
        }
        (void)XMEMCPY(digest, pcrReadOut.pcrValues.digests[0].buffer,
            (size_t)digestLen);
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_PCR_Read: Index %d, Digest Sz %d, Update Counter %d\n",
        pcrIndex, digestLen, (int)pcrReadOut.pcrUpdateCounter);
    TPM2_PrintBin(digest, digestLen);
#endif

    if (pDigestLen != NULL) {
        *pDigestLen = digestLen;
    }

    return rc;
}

int wolfTPM2_ExtendPCR(WOLFTPM2_DEV* dev, int pcrIndex, int hashAlg,
    const byte* digest, int digestLen)
{
    int rc;
    int hashSz;
    PCR_Extend_In pcrExtend;

    if (dev == NULL || digestLen < 0 || digestLen > TPM_MAX_DIGEST_SIZE ||
            pcrIndex < 0 || (word32)pcrIndex > PCR_LAST) {
        return BAD_FUNC_ARG;
    }
    if (digest == NULL && digestLen > 0) {
        return BAD_FUNC_ARG;
    }
    /* a shorter value is zero padded to the bank size, a longer one would
     * be cut off */
    hashSz = TPM2_GetHashDigestSize((TPMI_ALG_HASH)hashAlg);
    if (hashSz > 0 && digestLen > hashSz) {
        return BUFFER_E;
    }

    /* set session auth to blank */
    if (dev->ctx.session != NULL) {
        (void)wolfTPM2_SetAuthPassword(dev, 0, NULL);
    }

    (void)XMEMSET(&pcrExtend, 0, sizeof(pcrExtend));
    pcrExtend.pcrHandle = (TPMI_DH_PCR)pcrIndex;
    pcrExtend.digests.count = 1;
    pcrExtend.digests.digests[0].hashAlg = (TPMI_ALG_HASH)hashAlg;
    if (digestLen > 0) {
        (void)XMEMCPY(pcrExtend.digests.digests[0].digest.H, digest,
            (size_t)digestLen);
    }
    rc = TPM2_PCR_Extend(&pcrExtend);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_PCR_Extend failed 0x%x: %s\n", rc, TPM2_GetRCString(rc));
    #endif
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_PCR_Extend: Index %d, Digest Sz %d\n", pcrIndex, digestLen);
#endif

    return rc;
}

int wolfTPM2_AllocatePCRBanks_ex(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session,
    const TPM_ALG_ID* hashAlgs, int hashAlgCount, PCR_Allocate_Out* allocOut)
{
    int rc;
    int i, wanted;
    word32 j, selIdx;
    const word32 maxCount = HASH_COUNT;
    byte pcrArray[PCR_LAST - PCR_FIRST + 1U];
    GetCapability_In capIn;
    GetCapability_Out capOut;
    TPML_PCR_SELECTION* banks;
    PCR_Allocate_In in;
    PCR_Allocate_Out out;
    TPM2_AUTH_SESSION saveSess;

    if (allocOut != NULL) {
        (void)XMEMSET(allocOut, 0, sizeof(*allocOut));
    }
    if (dev == NULL || hashAlgs == NULL) {
        return BAD_FUNC_ARG;
    }
    /* A zero-length selection is legal and leaves the TPM with no PCR banks */
    if (hashAlgCount <= 0 || hashAlgCount > HASH_COUNT) {
        return BAD_FUNC_ARG;
    }

    for (i = 0; i < hashAlgCount; i++) {
        if (hashAlgs[i] == TPM_ALG_NULL || hashAlgs[i] == TPM_ALG_ERROR) {
            return BAD_FUNC_ARG;
        }
        for (j = 0; j < (word32)i; j++) {
            if (hashAlgs[j] == hashAlgs[i]) {
                return BAD_FUNC_ARG;
            }
        }
    }

    /* The bank list is the authority on what can be allocated, not
     * TPM_CAP_ALGS - parts advertise hashes there that have no PCR bank */
    (void)XMEMSET(&capIn, 0, sizeof(capIn));
    (void)XMEMSET(&capOut, 0, sizeof(capOut));
    capIn.capability = TPM_CAP_PCRS;
    capIn.property = 0;
    capIn.propertyCount = HASH_COUNT;
    rc = TPM2_GetCapability(&capIn, &capOut);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
    if (capOut.capabilityData.capability != TPM_CAP_PCRS) {
        return TPM_RC_VALUE;
    }
    /* A truncated list would mean mirroring an incomplete selection, which
     * silently deallocates the banks that did not fit the page. */
    if (capOut.moreData == (TPMI_YES_NO)YES) {
        return TPM_RC_SIZE;
    }
    banks = &capOut.capabilityData.data.assignedPCR;

    /* An unimplemented bank is silently ignored (Part 3 22.5), which would
     * allocate nothing and still report success */
    for (i = 0; i < hashAlgCount; i++) {
        wanted = 0;
        for (j = 0; j < banks->count; j++) {
            if (banks->pcrSelections[j].hash == hashAlgs[i]) {
                wanted = 1;
                break;
            }
        }
        if (wanted == 0) {
            return TPM_RC_HASH;
        }
    }

    for (i = 0; i < (int)sizeof(pcrArray); i++) {
        pcrArray[i] = (byte)(PCR_FIRST + (UINT32)i);
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.authHandle = TPM_RH_PLATFORM;

    /* Mirror the bank list, giving dropped banks an all-zero bitmap. Part 3
     * 22.5 says an omitted bank is deallocated, but Infineon parts answer
     * TPM_RC_PCR unless each deallocation is spelled out. */
    for (j = 0; j < banks->count; j++) {
        wanted = 0;
        for (i = 0; i < hashAlgCount; i++) {
            if (hashAlgs[i] == banks->pcrSelections[j].hash) {
                wanted = 1;
                break;
            }
        }
        if (wanted != 0) {
            TPM2_SetupPCRSelArray(&in.pcrAllocation,
                banks->pcrSelections[j].hash, pcrArray,
                (word32)sizeof(pcrArray));
        }
        else {
            selIdx = in.pcrAllocation.count;
            if (selIdx >= maxCount) {
                return TPM_RC_VALUE; /* the TPM reported more banks than fit */
            }
            in.pcrAllocation.pcrSelections[selIdx].hash =
                banks->pcrSelections[j].hash;
            in.pcrAllocation.pcrSelections[selIdx].sizeofSelect =
                banks->pcrSelections[j].sizeofSelect;
            in.pcrAllocation.count++;
        }
    }

    /* Platform auth setup below overwrites session[0] */
    (void)XMEMCPY(&saveSess, &dev->session[0], sizeof(saveSess));

    if (session == NULL) {
        rc = wolfTPM2_SetAuthPassword(dev, 0, NULL);
        if (rc == TPM_RC_SUCCESS) {
            dev->session[0].sessionAttributes = 0;
        }
    }
    else {
        rc = wolfTPM2_SetAuthSession(dev, 0, session,
            (TPMA_SESSION_continueSession));
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_PCR_Allocate(&in, &out);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_PCR_Allocate failed 0x%x: %s\n", rc,
                TPM2_GetRCString(rc));
        #endif
        }
    }

    /* A continuing session gets a fresh nonceTPM from the response; hand it
     * back before slot 0 is overwritten or the caller's next use of the
     * session computes an invalid HMAC (see wolfTPM2_UnsetAuthSession). */
    if (session != NULL) {
        (void)XMEMCPY(&session->nonceTPM, &dev->session[0].nonceTPM,
            sizeof(TPM2B_NONCE));
    }

    /* Restore previous session[0] state and clear the stack copy */
    (void)XMEMCPY(&dev->session[0], &saveSess, sizeof(dev->session[0]));
    TPM2_ForceZero(&saveSess, sizeof(saveSess));

    if (allocOut != NULL) {
        (void)XMEMCPY(allocOut, &out, sizeof(*allocOut));
    }
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
    /* No room for the set - fail rather than make the caller check a field */
    if (out.allocationSuccess != (TPMI_YES_NO)YES) {
        return BUFFER_E;
    }
    /* Staged: applied at the next Startup(CLEAR), which needs a _TPM_Init
     * only a power cycle provides - no command does it */
    return TPM_RC_SUCCESS;
}

int wolfTPM2_AllocatePCRBanks(WOLFTPM2_DEV* dev, const TPM_ALG_ID* hashAlgs,
    int hashAlgCount, PCR_Allocate_Out* allocOut)
{
    return wolfTPM2_AllocatePCRBanks_ex(dev, NULL, hashAlgs, hashAlgCount,
        allocOut);
}

int wolfTPM2_UnloadHandle(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* handle)
{
    int rc, i;
    int isSession = 0;
    TPM_HANDLE flushHandle;
    FlushContext_In in;

    if (dev == NULL || handle == NULL) {
        return BAD_FUNC_ARG;
    }

    /* don't try and unload null or persistent handles */
    if (handle->hndl == 0U || handle->hndl == TPM_RH_NULL ||
        (handle->hndl >= PERSISTENT_FIRST && handle->hndl <= PERSISTENT_LAST)) {
        return TPM_RC_SUCCESS;
    }

    flushHandle = handle->hndl;
    if (TPM2_IS_HMAC_SESSION(flushHandle) ||
            TPM2_IS_POLICY_SESSION(flushHandle)) {
        isSession = 1;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.flushHandle = flushHandle;
    rc = TPM2_FlushContext(&in);

    /* The session key is wiped even when the flush fails, such as for a
     * session the TPM has already retired */
    if (isSession != 0) {
        TPM2_ForceZero(&handle->auth, sizeof(handle->auth));
        for (i = 0; i < MAX_SESSION_NUM; i++) {
            if (dev->session[i].sessionHandle == flushHandle) {
                TPM2_ForceZero(&dev->session[i], sizeof(dev->session[i]));
                dev->session[i].sessionHandle = TPM_RS_PW;
            }
        }
    }

    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_FlushContext failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_FlushContext: Closed handle 0x%x\n", (word32)handle->hndl);
#endif

    handle->hndl = TPM_RH_NULL;

    return TPM_RC_SUCCESS;
}

/* Read the NV Index public area and compute its Name */
static int wolfTPM2_NVComputeName(WOLFTPM2_DEV* dev, word32 nvIndex,
    TPM2B_NAME* name, TPMA_NV* attributes)
{
    int rc;
    TPMS_NV_PUBLIC nvPublic;
#ifdef WOLFTPM_NV_PUBLIC_2
    NV_ReadPublic2_In in2;
    NV_ReadPublic2_Out out2;

    /* Only an ordinary index has a TPMS_NV_PUBLIC (NV_ReadPublic) */
    if ((nvIndex & HR_RANGE_MASK) == HR_EXTERNAL_NV ||
            (nvIndex & HR_RANGE_MASK) == HR_PERMANENT_NV) {
        (void)XMEMSET(&in2, 0, sizeof(in2));
        in2.nvIndex = nvIndex;
        rc = TPM2_NV_ReadPublic2(&in2, &out2);
        if (rc == TPM_RC_SUCCESS) {
            if (attributes != NULL) {
                if (out2.nvPublic.nvPublic.handleType == TPM_HT_EXTERNAL_NV) {
                    *attributes = (TPMA_NV)(out2.nvPublic.nvPublic.publicArea.
                        externalNV.attributes & 0xFFFFFFFFUL);
                }
                else {
                    *attributes = out2.nvPublic.nvPublic.publicArea.nvIndex.
                        attributes;
                }
            }
        #ifndef WOLFTPM2_NO_WOLFCRYPT
            rc = TPM2_HashNvPublic2(&out2.nvPublic.nvPublic,
                (byte*)&name->name, &name->size);
        #else
            (void)name;
        #endif
        }
    }
    else
#endif
    {
        rc = wolfTPM2_NVReadPublic(dev, nvIndex, &nvPublic);
        if (rc == TPM_RC_SUCCESS) {
            if (attributes != NULL) {
                *attributes = nvPublic.attributes;
            }
        #ifndef WOLFTPM2_NO_WOLFCRYPT
            rc = TPM2_HashNvPublic(&nvPublic, (byte*)&name->name,
                &name->size);
        #else
            (void)name;
        #endif
        }
    }
    return rc;
}

/* The NV Index Name covers its attributes, so a command that sets one, such
 * as the first write setting TPMA_NV_WRITTEN, changes the Name. Read it again
 * so a later command under an HMAC session hashes the current Name. */
static void wolfTPM2_NVRefreshName(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex)
{
    if (wolfTPM2_NVComputeName(dev, nvIndex, &nv->handle.name,
            &nv->attributes) != TPM_RC_SUCCESS) {
        /* have the next NV call open the index again */
        nv->handle.nameLoaded = 0;
    }
}

/* NV read/write authHandle may be the owner or platform hierarchy instead of
 * the NV Index (TPMA_NV_OWNERWRITE/PPWRITE/OWNERREAD/PPREAD) */
static int wolfTPM2_NVIsHierarchyAuth(TPM_HANDLE authHandle)
{
    return (authHandle == TPM_RH_OWNER || authHandle == TPM_RH_PLATFORM) ?
        1 : 0;
}

/* nv is the populated handle and auth */
/* auth and authSz are optional NV authentication */
/* authPolicy and authPolicySz are optional policy digest */
/* nameAlg is the index name hash algorithm; must match the hash that
 *   produced authPolicy when one is supplied, otherwise the policy can
 *   never be satisfied. Pass TPM_ALG_NULL to use WOLFTPM2_WRAP_DIGEST
 *   (default) or auto-infer from authPolicySz for SHA-only policies. */
int wolfTPM2_NVCreateAuthPolicy_ex(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    WOLFTPM2_NV* nv, word32 nvIndex, word32 nvAttributes, word32 maxSize,
    const byte* auth, int authSz, const byte* authPolicy, int authPolicySz,
    TPMI_ALG_HASH nameAlg)
{
    int rc, rctmp;
    NV_DefineSpace_In in;

    if (dev == NULL || nv == NULL || parent == NULL) {
        return BAD_FUNC_ARG;
    }
    if (maxSize > 0xFFFFU) {
        return BUFFER_E;
    }
    if (auth != NULL && authSz > 0 &&
            authSz > (int)sizeof(in.auth.buffer)) {
        return BUFFER_E;
    }
    if (authPolicy != NULL && authPolicySz > 0 &&
            authPolicySz >
                (int)sizeof(in.publicInfo.nvPublic.authPolicy.buffer)) {
        return BUFFER_E;
    }

    /* set session auth for key */
    if (dev->ctx.session != NULL && parent->policyAuth == 0U) {
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
        if (rc != TPM_RC_SUCCESS) { return rc; }
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.authHandle = parent->hndl;
    if (auth != NULL && authSz > 0) {
        in.auth.size = (UINT16)authSz;
        (void)XMEMCPY(in.auth.buffer, auth, in.auth.size);
    }
    in.publicInfo.nvPublic.nvIndex = nvIndex;
    if (nameAlg != TPM_ALG_NULL) {
        /* Caller supplied an explicit nameAlg; use it as-is and only
         * sanity-check against the policy digest size. */
        if (authPolicy != NULL && authPolicySz > 0) {
            int expectSz = TPM2_GetHashDigestSize(nameAlg);
            if (expectSz <= 0 || expectSz != authPolicySz) {
                TPM2_ForceZero(&in.auth, sizeof(in.auth));
                return BAD_FUNC_ARG;
            }
        }
        in.publicInfo.nvPublic.nameAlg = nameAlg;
    }
    else if (authPolicy != NULL && authPolicySz > 0) {
        /* No explicit nameAlg supplied. Infer from policy digest size for
         * SHA-only policies. The TPM stores the policy digest verbatim,
         * so we don't need wolfCrypt to support the hash here - the
         * caller has already computed the digest. SM3-256 / SHA3-256
         * also produce 32 bytes; callers needing those must pass
         * nameAlg explicitly via the _ex API. */
        switch (authPolicySz) {
            case TPM_SHA_DIGEST_SIZE:
                in.publicInfo.nvPublic.nameAlg = TPM_ALG_SHA1;
                break;
            case TPM_SHA256_DIGEST_SIZE:
                in.publicInfo.nvPublic.nameAlg = TPM_ALG_SHA256;
                break;
            case TPM_SHA384_DIGEST_SIZE:
                in.publicInfo.nvPublic.nameAlg = TPM_ALG_SHA384;
                break;
            case TPM_SHA512_DIGEST_SIZE:
                in.publicInfo.nvPublic.nameAlg = TPM_ALG_SHA512;
                break;
            default:
                in.publicInfo.nvPublic.nameAlg = TPM_ALG_ERROR;
                break;
        }
        if (in.publicInfo.nvPublic.nameAlg == TPM_ALG_ERROR) {
            TPM2_ForceZero(&in.auth, sizeof(in.auth));
            return BAD_FUNC_ARG;
        }
    }
    else {
        in.publicInfo.nvPublic.nameAlg = WOLFTPM2_WRAP_DIGEST;
    }
    in.publicInfo.nvPublic.attributes = nvAttributes;
    in.publicInfo.nvPublic.dataSize = (UINT16)maxSize;
    if (authPolicy != NULL && authPolicySz > 0) {
        in.publicInfo.nvPublic.authPolicy.size = (UINT16)authPolicySz;
        (void)XMEMCPY(in.publicInfo.nvPublic.authPolicy.buffer, authPolicy,
            in.publicInfo.nvPublic.authPolicy.size);
    }

    rc = TPM2_NV_DefineSpace(&in);
    if (rc == TPM_RC_NV_DEFINED) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_NV_DefineSpace: handle already exists\n");
    #endif
    }
    else if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_NV_DefineSpace failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        TPM2_ForceZero(&in.auth, sizeof(in.auth));
        return rc;
    }
    else {
        /* nothing to do */
    }

    /* compute NV object with name */
    (void)XMEMSET(nv, 0, sizeof(*nv));
    rctmp = wolfTPM2_NVOpen(dev, nv, nvIndex, auth, (word32)authSz);
    if (rctmp != TPM_RC_SUCCESS) {
        rc = rctmp;
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_NV_DefineSpace: Auth 0x%x, Idx 0x%x, Attribs 0x%x, Size %d\n",
        (word32)in.authHandle,
        (word32)in.publicInfo.nvPublic.nvIndex,
        (word32)in.publicInfo.nvPublic.attributes,
        in.publicInfo.nvPublic.dataSize);
#endif

    TPM2_ForceZero(&in.auth, sizeof(in.auth));
    return rc;
}

int wolfTPM2_NVCreateAuthPolicy(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    WOLFTPM2_NV* nv, word32 nvIndex, word32 nvAttributes, word32 maxSize,
    const byte* auth, int authSz, const byte* authPolicy, int authPolicySz)
{
    return wolfTPM2_NVCreateAuthPolicy_ex(dev, parent, nv, nvIndex,
        nvAttributes, maxSize, auth, authSz, authPolicy, authPolicySz,
        TPM_ALG_NULL);
}

int wolfTPM2_NVCreateAuth(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    WOLFTPM2_NV* nv, word32 nvIndex, word32 nvAttributes, word32 maxSize,
    const byte* auth, int authSz)
{
    return wolfTPM2_NVCreateAuthPolicy(dev, parent, nv, nvIndex, nvAttributes,
        maxSize, auth, authSz, NULL, 0);
}

/* older API kept for compatibility, recommend using wolfTPM2_NVCreateAuth */
int wolfTPM2_NVCreate(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex, word32 nvAttributes, word32 maxSize,
    const byte* auth, int authSz)
{
    int rc;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;

    (void)XMEMSET(&nv, 0, sizeof(nv));
    (void)XMEMSET(&parent, 0, sizeof(parent));
    parent.hndl = authHandle;
    rc = wolfTPM2_NVCreateAuth(dev, &parent, &nv, nvIndex, nvAttributes,
        maxSize, auth, authSz);
    /* NVOpen copied the index password into the local copy */
    TPM2_ForceZero(&nv, sizeof(nv));
    return rc;
}

/* Prepares the name, policy and session for one NV read or write command */
static int wolfTPM2_NVPrepareChunk(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* tpmSession, TPM_ALG_ID pcrAlg, byte* pcrArray,
    word32 pcrArraySz, WOLFTPM2_NV* nv, word32 nvIndex, int hierAuth,
    int refresh)
{
    int rc = TPM_RC_SUCCESS;

    if (refresh != 0) {
        if (hierAuth != 0) {
            /* Keep the hierarchy authHandle, only refresh the NV Index Name */
            rc = wolfTPM2_NVComputeName(dev, nvIndex, &nv->handle.name,
                &nv->attributes);
        }
        else {
            rc = wolfTPM2_NVOpen(dev, nv, nvIndex, NULL, 0);
        }
    }
    /* For policy session recompute PCR for each iteration */
    if (tpmSession != NULL && TPM2_IS_POLICY_SESSION(tpmSession->handle.hndl)) {
        /* PCR resets after each call for TPMA_SESSION_continueSession */
        if (rc == TPM_RC_SUCCESS && pcrArray != NULL) {
            rc = wolfTPM2_PolicyPCR(dev, tpmSession->handle.hndl,
                pcrAlg, pcrArray, pcrArraySz);
        }
        /* Set policy session while saving nonceTPM */
        if (rc == TPM_RC_SUCCESS) {
            rc = wolfTPM2_SetSessionHandle(dev, 0, tpmSession);
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        /* The command has two handles and the second is the NV Index. With a
         * policy session the Name updates via nonceTPM each iteration. */
        rc = wolfTPM2_SetAuthHandleName(dev, 0, &nv->handle);
        if (rc == 0) {
            rc = wolfTPM2_SetAuthHandleName(dev, 1, &nv->handle);
        }
        if (rc != 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Setting NV index name failed\n");
        #endif
            rc = TPM_RC_FAILURE;
        }
    }
    return rc;
}

static int wolfTPM2_NVWriteData(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32 dataSz, word32 offset, int extend)
{
    int rc = TPM_RC_SUCCESS;
    word32 pos = 0, towrite;
    int hierAuth;
    int refresh;
    union {
        NV_Write_In write;
        NV_Extend_In extend;
    } in;

    if (dev == NULL || nv == NULL || dataBuf == NULL) {
        return BAD_FUNC_ARG;
    }
    if ((pcrArray == NULL) != (pcrArraySz == 0U)) {
        return BAD_FUNC_ARG;
    }
    /* A caller built policy (no PCR) is consumed by the first chunk */
    if (tpmSession != NULL && TPM2_IS_POLICY_SESSION(tpmSession->handle.hndl)
            && pcrArray == NULL && dataSz > (word32)MAX_NV_BUFFER_SIZE) {
        return BUFFER_E;
    }
    /* the NV offset is a UINT16 on the wire */
    if (extend == 0 && (offset > 0xFFFFU || dataSz > 0xFFFFU - offset)) {
        return BAD_FUNC_ARG;
    }
    hierAuth = wolfTPM2_NVIsHierarchyAuth(nv->handle.hndl);

    while (dataSz > 0U) {
        towrite = dataSz;
        if (towrite > (word32)MAX_NV_BUFFER_SIZE) {
            towrite = MAX_NV_BUFFER_SIZE;
        }

        /* Refresh the name for the first policy chunk and until NV_WRITTEN is
         * cached */
        refresh = 0;
        if ((nv->attributes & TPMA_NV_WRITTEN) == 0U) {
            refresh = 1;
        }
        else if (hierAuth != 0) {
            if (pos == 0U) {
                refresh = 1;
            }
        }
        else if (nv->handle.nameLoaded == 0U ||
                nv->handle.hndl != (TPM_HANDLE)nvIndex ||
                (pos == 0U && tpmSession != NULL &&
                    TPM2_IS_POLICY_SESSION(tpmSession->handle.hndl))) {
            refresh = 1;
        }
        else {
            /* nothing to do */
        }
        rc = wolfTPM2_NVPrepareChunk(dev, tpmSession, pcrAlg, pcrArray,
            pcrArraySz, nv, nvIndex, hierAuth, refresh);
        if (rc == TPM_RC_SUCCESS) {
            (void)XMEMSET(&in, 0, sizeof(in));
            in.write.authHandle = nv->handle.hndl;
            in.write.nvIndex = nvIndex;
            in.write.data.size = (UINT16)towrite;
            if (dataBuf != NULL) {
                (void)XMEMCPY(in.write.data.buffer, &dataBuf[pos], towrite);
            }
            if (extend == 0) {
                in.write.offset = (UINT16)(offset+pos);
            }

        #ifdef DEBUG_WOLFTPM
            printf("wolfTPM2_NVWriteData: Auth 0x%x, Idx 0x%x, Offset %d, Size %d, "
                "Extend %d\n",
                (word32)in.write.authHandle, (word32)in.write.nvIndex,
                in.write.offset, in.write.data.size, extend);
        #endif

            if (extend == 0) {
                rc = TPM2_NV_Write(&in.write);
            }
            else {
                rc = TPM2_NV_Extend(&in.extend);
            }
        }
        if (rc != TPM_RC_SUCCESS) {
            break;
        }

        pos += towrite;
        dataSz -= towrite;
    }

    if (rc == TPM_RC_SUCCESS && pos > 0U &&
            (nv->attributes & TPMA_NV_WRITTEN) == 0U) {
        wolfTPM2_NVRefreshName(dev, nv, nvIndex);
    }

#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("wolfTPM2_NVWriteData failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    }
#endif

    TPM2_ForceZero(&in, sizeof(in));
    return rc;
}

int wolfTPM2_NVExtend(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32 dataSz)
{
    /* one TPM2_NV_Extend hashes its whole input, so splitting the data
     * over several commands would give a different digest */
    if (dataSz > (word32)MAX_NV_BUFFER_SIZE) {
        return BUFFER_E;
    }
    return wolfTPM2_NVWriteData(dev, NULL, TPM_ALG_NULL, NULL, 0,
        nv, nvIndex, dataBuf, dataSz, 0, 1);
}

int wolfTPM2_NVWriteAuthPolicy(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32 dataSz, word32 offset)
{
    return wolfTPM2_NVWriteData(dev, tpmSession, pcrAlg, pcrArray, pcrArraySz,
        nv, nvIndex, dataBuf, dataSz, offset, 0);
}

int wolfTPM2_NVWriteAuth(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32 dataSz, word32 offset)
{
    return wolfTPM2_NVWriteData(dev, NULL, TPM_ALG_NULL, NULL, 0,
        nv, nvIndex, dataBuf, dataSz, offset, 0);
}

/* older API kept for compatibility, recommend using wolfTPM2_NVWriteAuth */
int wolfTPM2_NVWrite(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex, byte* dataBuf, word32 dataSz, word32 offset)
{
    WOLFTPM2_NV nv;
    (void)XMEMSET(&nv, 0, sizeof(nv));
    nv.handle.hndl = (TPM_HANDLE)nvIndex;
    (void)authHandle;
    return wolfTPM2_NVWriteAuth(dev, &nv, nvIndex, dataBuf, dataSz, offset);
}

int wolfTPM2_NVReadAuthPolicy(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32* pDataSz, word32 offset)
{
    int rc = TPM_RC_SUCCESS;
    word32 pos = 0, toread, dataSz;
    int hierAuth;
    int refresh;
    NV_Read_In in;
    NV_Read_Out out;

    if (dev == NULL || nv == NULL || pDataSz == NULL || dataBuf == NULL) {
        return BAD_FUNC_ARG;
    }

    dataSz = *pDataSz;
    if ((pcrArray == NULL) != (pcrArraySz == 0U)) {
        return BAD_FUNC_ARG;
    }
    /* A caller built policy (no PCR) is consumed by the first chunk */
    if (tpmSession != NULL && TPM2_IS_POLICY_SESSION(tpmSession->handle.hndl)
            && pcrArray == NULL && dataSz > (word32)MAX_NV_BUFFER_SIZE) {
        return BUFFER_E;
    }
    /* the NV offset is a UINT16 on the wire */
    if (offset > 0xFFFFU || dataSz > 0xFFFFU - offset) {
        return BAD_FUNC_ARG;
    }
    hierAuth = wolfTPM2_NVIsHierarchyAuth(nv->handle.hndl);

    while (dataSz > 0U) {
        toread = dataSz;
        if (toread > (word32)MAX_NV_BUFFER_SIZE) {
            toread = MAX_NV_BUFFER_SIZE;
        }

        /* Make sure the name is computed for the handle */
        refresh = 0;
        if (hierAuth != 0) {
            if (pos == 0U) {
                refresh = 1;
            }
        }
        else if (nv->handle.nameLoaded == 0U || (pos == 0U &&
                tpmSession != NULL &&
                TPM2_IS_POLICY_SESSION(tpmSession->handle.hndl))) {
            refresh = 1;
        }
        else {
            /* nothing to do */
        }
        rc = wolfTPM2_NVPrepareChunk(dev, tpmSession, pcrAlg, pcrArray,
            pcrArraySz, nv, nvIndex, hierAuth, refresh);
        if (rc == TPM_RC_SUCCESS) {
            (void)XMEMSET(&in, 0, sizeof(in));
            in.authHandle = nv->handle.hndl;
            in.nvIndex = nvIndex;
            in.offset = (UINT16)(offset+pos);
            in.size = (UINT16)toread;

            rc = TPM2_NV_Read(&in, &out);
        }
        if (rc == TPM_RC_SUCCESS) {
            toread = out.data.size;
            if (toread > dataSz) {
                rc = BAD_FUNC_ARG;
            }
        }
        /* an empty read means there is nothing more to get */
        if (rc != TPM_RC_SUCCESS || toread == 0U) {
            break;
        }
        (void)XMEMCPY(&dataBuf[pos], out.data.buffer, toread);

    #ifdef DEBUG_WOLFTPM
        printf("TPM2_NV_Read: Auth 0x%x, Idx 0x%x, Offset %d, Size %d\n",
            (word32)in.authHandle, (word32)in.nvIndex, in.offset,
            out.data.size);
    #endif

        pos += toread;
        dataSz -= toread;
    }
    if (rc != TPM_RC_SUCCESS && pos > 0U) {
        TPM2_ForceZero(dataBuf, pos);
        pos = 0;
    }
    *pDataSz = pos;

#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("TPM2_NV_Read failed %d: %s\n", rc, wolfTPM2_GetRCString(rc));
    }
#endif

    TPM2_ForceZero(&out, sizeof(out));
    return rc;
}

int wolfTPM2_NVReadAuth(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32* pDataSz, word32 offset)
{
    return wolfTPM2_NVReadAuthPolicy(dev, NULL, TPM_ALG_NULL, NULL, 0,
        nv, nvIndex, dataBuf, pDataSz, offset);
}

int wolfTPM2_NVReadCert(WOLFTPM2_DEV* dev, TPM_HANDLE handle,
    uint8_t* buffer, uint32_t* len)
{
    int rc;
    WOLFTPM2_NV nv;
    TPMS_NV_PUBLIC nvPublic;

    if (len == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&nvPublic, 0, sizeof(nvPublic));
    (void)XMEMSET(&nv, 0, sizeof(nv));

    /* Get or check size of NV */
    rc = wolfTPM2_NVReadPublic(dev, handle, &nvPublic);
    if (rc == 0) {
        if (buffer == NULL) {
            /* just set size and return success */
            *len = nvPublic.dataSize;
            return 0;
        }
        if (nvPublic.dataSize > *len) {
            return BUFFER_E;
        }
        *len = nvPublic.dataSize;
    }
    else {
    #ifdef DEBUG_WOLFTPM
        printf("NV public read of handle 0x%x failed %d: %s\n",
            handle, rc, wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    /* Perform read of NV without auth password */
    nv.handle.hndl = handle;
    rc = wolfTPM2_NVReadAuth(dev, &nv, handle, buffer, (word32*)len, 0);

#ifdef DEBUG_WOLFTPM
    printf("NV public read certificate 0x%x (%u bytes)\n",
        handle, *len);
    TPM2_PrintBin(buffer, *len);
#endif

    return rc;
}

/* older API kept for compatibility, recommend using wolfTPM2_NVReadAuth */
int wolfTPM2_NVRead(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex, byte* dataBuf, word32* dataSz, word32 offset)
{
    WOLFTPM2_NV nv;
    (void)XMEMSET(&nv, 0, sizeof(nv));
    nv.handle.hndl = (TPM_HANDLE)nvIndex;
    (void)authHandle;
    return wolfTPM2_NVReadAuth(dev, &nv, nvIndex, dataBuf, dataSz, offset);
}

int wolfTPM2_NVOpen(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv, word32 nvIndex,
    const byte* auth, word32 authSz)
{
    int rc = TPM_RC_SUCCESS;
    TPM2B_AUTH newAuth;

    if (dev == NULL || nv == NULL || authSz > sizeof(nv->handle.auth.buffer)) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&newAuth, 0, sizeof(newAuth));
    /* build the "handle" */
    nv->handle.hndl = nvIndex;
    /* auth can also be set already via nv->handle */
    if (auth != NULL && authSz > 0U) {
        newAuth.size = (UINT16)authSz;
        (void)XMEMCPY(newAuth.buffer, auth, authSz);
    }

    /* Read the NV Index publicArea to have up to date NV Index Name.
     * Name is needed in case of parameter encryption */
    rc = wolfTPM2_NVComputeName(dev, nvIndex, &nv->handle.name,
        &nv->attributes);
    if (rc == TPM_RC_SUCCESS) {
        if (auth != NULL && authSz > 0U) {
            wolfTPM2_CopyAuth(&nv->handle.auth, &newAuth);
        }
        /* flag that the NV was "opened" and name was loaded */
        nv->handle.nameLoaded = 1;
    }
#ifdef DEBUG_WOLFTPM
    else {
        printf("Failed to open (read) NV\n");
    }
#endif

    TPM2_ForceZero(&newAuth, sizeof(newAuth));
    return rc;
}

int wolfTPM2_NVReadPublic(WOLFTPM2_DEV* dev, word32 nvIndex,
    TPMS_NV_PUBLIC* nvPublic)
{
    int rc;
    NV_ReadPublic_In  in;
    NV_ReadPublic_Out out;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.nvIndex = nvIndex;
    rc = TPM2_NV_ReadPublic(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_NV_ReadPublic failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_NV_ReadPublic: Sz %d, Idx 0x%x, nameAlg %d, Attr 0x%x, "
            "authPol %d, dataSz %d, name %d\n",
        out.nvPublic.size,
        (word32)out.nvPublic.nvPublic.nvIndex,
        out.nvPublic.nvPublic.nameAlg,
        (word32)out.nvPublic.nvPublic.attributes,
        out.nvPublic.nvPublic.authPolicy.size,
        out.nvPublic.nvPublic.dataSize,
        out.nvName.size);
#endif

    if (nvPublic != NULL) {
        wolfTPM2_CopyNvPublic(nvPublic, &out.nvPublic.nvPublic);
    }

    return rc;
}

int wolfTPM2_NVIncrement(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv)
{
    int rc = TPM_RC_SUCCESS;
    NV_Increment_In in;

    if (dev == NULL || nv == NULL) {
        return BAD_FUNC_ARG;
    }

    /* make sure the name is computed for the handle */
    if (nv->handle.nameLoaded == 0U) {
        rc = wolfTPM2_NVOpen(dev, nv, nv->handle.hndl, NULL, 0);
        if (rc != TPM_RC_SUCCESS) { return rc; }
    }

    /* Necessary, because NVRead has two handles, second is NV Index */
    rc = wolfTPM2_SetAuthHandleName(dev, 0, &nv->handle);
    if (rc == 0) {
        rc = wolfTPM2_SetAuthHandleName(dev, 1, &nv->handle);
    }
    if (rc != 0) {
    #ifdef DEBUG_WOLFTPM
        printf("Setting NV index name failed\n");
    #endif
        return TPM_RC_FAILURE;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.authHandle = nv->handle.hndl;
    in.nvIndex = nv->handle.hndl;

#ifdef DEBUG_WOLFTPM
    printf("TPM2_NV_Increment: Auth 0x%x, Idx 0x%x\n",
        (word32)in.authHandle, (word32)in.nvIndex);
#endif

    rc = TPM2_NV_Increment(&in);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_NV_Increment failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

    if ((nv->attributes & TPMA_NV_WRITTEN) == 0U) {
        wolfTPM2_NVRefreshName(dev, nv, nv->handle.hndl);
    }

    return rc;
}

int wolfTPM2_NVWriteLock(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv)
{
    int rc;
    NV_WriteLock_In in;

    if (dev == NULL || nv == NULL) {
        return BAD_FUNC_ARG;
    }

    /* make sure the name is computed for the handle */
    if (nv->handle.nameLoaded == 0U) {
        rc = wolfTPM2_NVOpen(dev, nv, nv->handle.hndl, NULL, 0);
        if (rc != 0) {
            return rc;
        }
    }

    /* Necessary, because NVRead has two handles, second is NV Index */
    rc = wolfTPM2_SetAuthHandleName(dev, 0, &nv->handle);
    if (rc == 0) {
        rc = wolfTPM2_SetAuthHandleName(dev, 1, &nv->handle);
    }
    if (rc != 0) {
    #ifdef DEBUG_WOLFTPM
        printf("Setting NV index name failed\n");
    #endif
        return TPM_RC_FAILURE;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.authHandle = nv->handle.hndl;
    in.nvIndex = nv->handle.hndl;
    rc = TPM2_NV_WriteLock(&in);
    if (rc == TPM_RC_SUCCESS && (nv->attributes & TPMA_NV_WRITELOCKED) == 0U) {
        wolfTPM2_NVRefreshName(dev, nv, nv->handle.hndl);
    }
    return rc;
}

int wolfTPM2_NVDeleteAuth(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    word32 nvIndex)
{
    int rc;
    NV_UndefineSpace_In in;

    if (dev == NULL || parent == NULL) {
        return BAD_FUNC_ARG;
    }

    /* set session auth for key */
    if (dev->ctx.session != NULL) {
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
        if (rc != TPM_RC_SUCCESS) { return rc; }
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.authHandle = parent->hndl;
    in.nvIndex = nvIndex;

    rc = TPM2_NV_UndefineSpace(&in);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_NV_UndefineSpace failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_NV_UndefineSpace: Auth 0x%x, Idx 0x%x\n",
        (word32)in.authHandle, (word32)in.nvIndex);
#endif

    return rc;
}

/* older API kept for compatibility, recommend using wolfTPM2_NVDeleteAuth */
int wolfTPM2_NVDelete(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex)
{
    WOLFTPM2_HANDLE parent;
    (void)XMEMSET(&parent, 0, sizeof(parent));
    parent.hndl = authHandle;
    return wolfTPM2_NVDeleteAuth(dev, &parent, nvIndex);
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
struct WC_RNG* wolfTPM2_GetRng(WOLFTPM2_DEV* dev)
{
    WC_RNG* rng = NULL;
    if (dev != NULL) {
    #ifdef WOLFTPM2_USE_WOLF_RNG
        (void)TPM2_GetWolfRng(&rng);
    #endif
    }
    return rng;
}
#endif

int wolfTPM2_GetRandom(WOLFTPM2_DEV* dev, byte* buf, word32 len)
{
    int rc = TPM_RC_SUCCESS;
    GetRandom_In in;
    GetRandom_Out out;
    word32 sz, pos = 0;

    if (dev == NULL || buf == NULL) {
        return BAD_FUNC_ARG;
    }

    while (pos < len) {
        /* calculate size to get */
        sz = len - pos;
        if (sz > (word32)MAX_RNG_REQ_SIZE) {
            sz = MAX_RNG_REQ_SIZE;
        }

        (void)XMEMSET(&in, 0, sizeof(in));
        in.bytesRequested = (UINT16)sz;
        rc = TPM2_GetRandom(&in, &out);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_GetRandom failed 0x%x: %s\n", rc,
                TPM2_GetRCString(rc));
        #endif
        }
        else {
            sz = out.randomBytes.size; /* use actual returned size */
            if (sz == 0U || sz > (word32)MAX_RNG_REQ_SIZE || sz > (len - pos)) {
            #ifdef DEBUG_WOLFTPM
                printf("wolfTPM2_GetRandom out size error\n");
            #endif
                rc = BAD_FUNC_ARG;
            }
        }
        if (rc != TPM_RC_SUCCESS) {
            break;
        }

        (void)XMEMCPY(&buf[pos], out.randomBytes.buffer, sz);
        pos += sz;
        /* Scrub each iteration so earlier random material does not
         * linger across multi-chunk requests. */
        TPM2_ForceZero(&out, sizeof(out));
    }
    TPM2_ForceZero(&out, sizeof(out));
    if (rc != TPM_RC_SUCCESS) {
        /* Scrub any partial random material already written to the caller */
        TPM2_ForceZero(buf, len);
    }
    return rc;
}

int wolfTPM2_Clear(WOLFTPM2_DEV* dev)
{
    int rc;
    Clear_In in;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.authHandle = TPM_RH_LOCKOUT;

    rc = TPM2_Clear(&in);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_Clear failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("TPM2_Clear Auth 0x%x\n", (word32)in.authHandle);
#endif

    return rc;
}

int wolfTPM2_DictionaryAttackLockReset(WOLFTPM2_DEV* dev)
{
    int rc;
    DictionaryAttackLockReset_In in;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.lockHandle = TPM_RH_LOCKOUT;

    rc = TPM2_DictionaryAttackLockReset(&in);
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("TPM2_DictionaryAttackLockReset failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    }
#endif
    return rc;
}

int wolfTPM2_DictionaryAttackParameters(WOLFTPM2_DEV* dev,
    word32 newMaxTries, word32 newRecoveryTime, word32 lockoutRecovery)
{
    int rc;
    DictionaryAttackParameters_In in;

    /* newMaxTries of 0 puts the TPM in lockout: no DA protected entity can
     * be used. Refused here; TPM2_DictionaryAttackParameters allows it. */
    if (dev == NULL || newMaxTries == 0U) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.lockHandle = TPM_RH_LOCKOUT;
    in.newMaxTries = newMaxTries;
    in.newRecoveryTime = newRecoveryTime;
    in.lockoutRecovery = lockoutRecovery;

    rc = TPM2_DictionaryAttackParameters(&in);
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("TPM2_DictionaryAttackParameters failed %d: %s\n", rc,
            wolfTPM2_GetRCString(rc));
    }
#endif
    return rc;
}

/* Hashing */
/* usageAuth: Optional auth for handle */
int wolfTPM2_HashStart(WOLFTPM2_DEV* dev, WOLFTPM2_HASH* hash,
    TPMI_ALG_HASH hashAlg, const byte* usageAuth, word32 usageAuthSz)
{
    int rc;
    HashSequenceStart_In in;
    HashSequenceStart_Out out;

    /* TPM2_GetHashDigestSize() is 0 for any algorithm that is not a hash,
     * so this rejects them locally instead of relying on TPM_RC_HASH. */
    if (dev == NULL || hash == NULL || TPM2_GetHashDigestSize(hashAlg) == 0 ||
        (usageAuthSz > 0U && usageAuth == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (usageAuthSz > sizeof(hash->handle.auth.buffer)) {
        return BUFFER_E;
    }

    /* Capture usage auth */
    (void)XMEMSET(hash, 0, sizeof(WOLFTPM2_HASH));
    hash->handle.auth.size = (UINT16)usageAuthSz;
    if (usageAuth != NULL) {
        (void)XMEMCPY(hash->handle.auth.buffer, usageAuth, usageAuthSz);
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    wolfTPM2_CopyAuth(&in.auth, &hash->handle.auth);
    in.hashAlg = hashAlg;
    rc = TPM2_HashSequenceStart(&in, &out);
    /* Clear auth copy on stack regardless of outcome */
    TPM2_ForceZero(&in.auth, sizeof(in.auth));
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_HashSequenceStart failed 0x%x: %s\n", rc,
            TPM2_GetRCString(rc));
    #endif
        TPM2_ForceZero(&hash->handle.auth, sizeof(hash->handle.auth));
        return rc;
    }

    /* Capture hash sequence handle */
    hash->handle.hndl = out.sequenceHandle;

#ifdef DEBUG_WOLFTPM
    printf("wolfTPM2_HashStart: Handle 0x%x\n",
        (word32)out.sequenceHandle);
#endif

    return rc;
}

int wolfTPM2_HashUpdate(WOLFTPM2_DEV* dev, WOLFTPM2_HASH* hash,
    const byte* data, word32 dataSz)
{
    int rc = TPM_RC_SUCCESS;
    SequenceUpdate_In in;
    word32 pos = 0, hashSz;

    if (dev == NULL || hash == NULL || (data == NULL && dataSz > 0U) ||
            hash->handle.hndl == 0U) {
        return BAD_FUNC_ARG;
    }

    /* set session auth for hash handle */
    rc = wolfTPM2_SetAuthHandle(dev, 0, &hash->handle);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.sequenceHandle = hash->handle.hndl;

    while (pos < dataSz) {
        hashSz = dataSz - pos;
        if (hashSz > sizeof(in.buffer.buffer)) {
            hashSz = (word32)sizeof(in.buffer.buffer);
        }

        in.buffer.size = (UINT16)hashSz;
        (void)XMEMCPY(in.buffer.buffer, &data[pos], hashSz);
        rc = TPM2_SequenceUpdate(&in);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_SequenceUpdate failed 0x%x: %s\n", rc,
                TPM2_GetRCString(rc));
        #endif
            break;
        }
        pos += hashSz;
    }

#ifdef DEBUG_WOLFTPM
    printf("wolfTPM2_HashUpdate: Handle 0x%x, DataSz %d\n",
        (word32)in.sequenceHandle, dataSz);
#endif

    /* holds a copy of the hashed input */
    TPM2_ForceZero(&in, sizeof(in));

    return rc;
}

int wolfTPM2_HashFinishData(WOLFTPM2_DEV* dev, WOLFTPM2_HASH* hash,
    const byte* data, word32 dataSz, byte* digest, word32* digestSz)
{
    int rc;
    SequenceComplete_In in;
    SequenceComplete_Out out;

    if (dev == NULL || hash == NULL || digest == NULL || digestSz == NULL ||
            hash->handle.hndl == 0U || (data == NULL && dataSz > 0U)) {
        return BAD_FUNC_ARG;
    }
    if (dataSz > sizeof(in.buffer.buffer)) {
        return BUFFER_E;
    }

    /* set session auth for hash handle */
    rc = wolfTPM2_SetAuthHandle(dev, 0, &hash->handle);

    (void)XMEMSET(&in, 0, sizeof(in));
    in.sequenceHandle = hash->handle.hndl;
    in.buffer.size = (UINT16)dataSz;
    if (dataSz > 0U) {
        (void)XMEMCPY(in.buffer.buffer, data, dataSz);
    }
    in.hierarchy = TPM_RH_NULL;
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_SequenceComplete(&in, &out);
    }

    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_SequenceComplete failed 0x%x: %s: Handle 0x%x\n", rc,
            TPM2_GetRCString(rc), (word32)in.sequenceHandle);
    #endif
        /* handle is only consumed by the TPM on success */
        (void)wolfTPM2_UnloadHandle(dev, &hash->handle);
        if (hash->handle.hndl == TPM_RH_NULL) {
            TPM2_ForceZero(&hash->handle.auth,
                sizeof(hash->handle.auth));
            TPM2_ForceZero(&dev->session[0].auth,
                sizeof(dev->session[0].auth));
            dev->session[0].auth.size = 0;
        }
    }
    else {
        /* mark hash handle as done */
        hash->handle.hndl = TPM_RH_NULL;
        TPM2_ForceZero(&hash->handle.auth, sizeof(hash->handle.auth));
        TPM2_ForceZero(&dev->session[0].auth, sizeof(dev->session[0].auth));
        dev->session[0].auth.size = 0;

        if (out.result.size > *digestSz) {
            *digestSz = out.result.size;
            rc = BUFFER_E;
        }
        else {
            *digestSz = out.result.size;
            (void)XMEMCPY(digest, out.result.buffer, *digestSz);

        #ifdef DEBUG_WOLFTPM
            printf("wolfTPM2_HashFinish: Handle 0x%x, DigestSz %d\n",
                (word32)in.sequenceHandle, *digestSz);
        #endif
        }
    }

    /* holds a copy of the hashed input */
    TPM2_ForceZero(&in, sizeof(in));
    TPM2_ForceZero(&out, sizeof(out));
    return rc;
}

int wolfTPM2_HashFinish(WOLFTPM2_DEV* dev, WOLFTPM2_HASH* hash,
    byte* digest, word32* digestSz)
{
    return wolfTPM2_HashFinishData(dev, hash, NULL, 0, digest, digestSz);
}


static int wolfTPM2_ComputeSymmetricUnique(WOLFTPM2_DEV* dev, int hashAlg,
    const TPMT_SENSITIVE* sensitive, TPM2B_DIGEST* unique)
{
    int rc;

#ifdef WOLFTPM_USE_SYMMETRIC
    WOLFTPM2_HASH hash;
    word32 uniqueSz;
#elif !defined(WOLFTPM2_NO_WOLFCRYPT)
    wc_HashAlg hash;
    enum wc_HashType hashType;
    int hashSz;
#endif

    if (dev == NULL || sensitive == NULL || unique == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFTPM_USE_SYMMETRIC
    uniqueSz = TPM2_GetHashDigestSize(hashAlg);
    if (uniqueSz == 0 || uniqueSz > sizeof(unique->buffer)) {
        return BUFFER_E;
    }
    rc = wolfTPM2_HashStart(dev, &hash, hashAlg, NULL, 0);
    if (rc == 0) {
        /* sensitive seed */
        rc = wolfTPM2_HashUpdate(dev, &hash, sensitive->seedValue.buffer,
            sensitive->seedValue.size);
        if (rc == 0) {
            /* sensitive value */
            rc = wolfTPM2_HashUpdate(dev, &hash,
                sensitive->sensitive.any.buffer, sensitive->sensitive.any.size);
        }
        if (rc == 0) {
            rc = wolfTPM2_HashFinish(dev, &hash, unique->buffer, &uniqueSz);
            unique->size = uniqueSz;
        }
        else {
            /* Make sure hash if free'd on failure */
            wolfTPM2_UnloadHandle(dev, &hash.handle);
        }
    }
#elif !defined(WOLFTPM2_NO_WOLFCRYPT)
    hashType = TPM2_GetWcHashType((TPMI_ALG_HASH)hashAlg);
    rc = wc_HashGetDigestSize(hashType);
    if (rc < 0) {
        return rc;
    }
    hashSz = rc;

    /* Hash of data (name) goes into remainder */
    rc = wc_HashInit(&hash, hashType);
    if (rc == 0) {
        /* sensitive seed */
        rc = wc_HashUpdate(&hash, hashType, sensitive->seedValue.buffer,
            sensitive->seedValue.size);
        if (rc == 0) {
            /* sensitive value */
            rc = wc_HashUpdate(&hash, hashType, sensitive->sensitive.any.buffer,
                sensitive->sensitive.any.size);
        }
        if (rc == 0) {
            rc = wc_HashFinal(&hash, hashType, unique->buffer);
            if (rc == 0) {
                unique->size = (UINT16)hashSz;
            }
        }
        (void)wc_HashFree(&hash, hashType);
        TPM2_ForceZero(&hash, sizeof(hash));
    }
#else
    (void)hashAlg;
    rc = NOT_COMPILED_IN;
#endif

    return rc;
}

int wolfTPM2_LoadSymmetricKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key, int alg,
    const byte* keyBuf, word32 keySz)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(loadExtIn, LoadExternal_In);
    LoadExternal_Out loadExtOut;
    int hashAlg, hashAlgDigSz;

    if (dev == NULL || key == NULL || keyBuf == NULL ||
            (keySz != 16U && keySz != 32U)) {
        return BAD_FUNC_ARG;
    }
    if (keySz >
            sizeof(loadExtIn->inPrivate.sensitiveArea.sensitive.sym.buffer)) {
        return BUFFER_E;
    }

    hashAlg = WOLFTPM2_WRAP_DIGEST;
    hashAlgDigSz = TPM2_GetHashDigestSize((TPMI_ALG_HASH)hashAlg);
    if (hashAlgDigSz <= 0 ||
        hashAlgDigSz > (int)sizeof(loadExtIn->inPrivate.sensitiveArea.seedValue.buffer)) {
        return BUFFER_E;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(loadExtIn, LoadExternal_In);
    if (rc == TPM_RC_SUCCESS) {
        /* Setup load command */
        (void)XMEMSET(loadExtIn, 0, sizeof(*loadExtIn));
        loadExtIn->hierarchy = TPM_RH_NULL;

        /* Setup private key */
        loadExtIn->inPrivate.sensitiveArea.sensitiveType = TPM_ALG_SYMCIPHER;
        if (key->handle.auth.size > 0U) {
            TPM2B_AUTH* auth = &loadExtIn->inPrivate.sensitiveArea.authValue;
            auth->size = key->handle.auth.size;
            if (auth->size > sizeof(auth->buffer)) {
                auth->size = (UINT16)sizeof(auth->buffer);
            }
            (void)XMEMCPY(auth->buffer, key->handle.auth.buffer, auth->size);
        }
        loadExtIn->inPrivate.sensitiveArea.seedValue.size =
            (UINT16)hashAlgDigSz;
        rc = wolfTPM2_GetRandom(dev,
            loadExtIn->inPrivate.sensitiveArea.seedValue.buffer,
            loadExtIn->inPrivate.sensitiveArea.seedValue.size);
    }
    if (rc == TPM_RC_SUCCESS) {
        loadExtIn->inPrivate.sensitiveArea.sensitive.sym.size = (UINT16)keySz;
        (void)XMEMCPY(loadExtIn->inPrivate.sensitiveArea.sensitive.sym.buffer,
            keyBuf, keySz);

        /* Setup public key */
        rc = wolfTPM2_GetKeyTemplate_Symmetric(&loadExtIn->inPublic.publicArea,
            (int)keySz * 8, (TPM_ALG_ID)alg, YES, YES);
    }
    if (rc == TPM_RC_SUCCESS) {
        loadExtIn->inPublic.publicArea.nameAlg = (TPMI_ALG_HASH)hashAlg;
        loadExtIn->inPublic.publicArea.unique.sym.size = (UINT16)hashAlgDigSz;
        rc = wolfTPM2_ComputeSymmetricUnique(dev, hashAlg,
            &loadExtIn->inPrivate.sensitiveArea,
            &loadExtIn->inPublic.publicArea.unique.sym);
    }
    if (rc == TPM_RC_SUCCESS) {
        /* Load private key */
        rc = TPM2_LoadExternal(loadExtIn, &loadExtOut);
    }
    if (rc == TPM_RC_SUCCESS) {
        key->handle.hndl = loadExtOut.objectHandle;
        wolfTPM2_CopySymmetric(&key->handle.symmetric,
            &loadExtIn->inPublic.publicArea.parameters.asymDetail.symmetric);
        wolfTPM2_CopyPub(&key->pub, &loadExtIn->inPublic);

    #ifdef DEBUG_WOLFTPM
        printf("wolfTPM2_LoadSymmetricKey: 0x%x\n",
            (word32)loadExtOut.objectHandle);
    #endif
    }
#ifdef DEBUG_WOLFTPM
    else {
        printf("TPM2_LoadExternal: failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    }
#endif

    TPM2_ForceZero(loadExtIn, sizeof(*loadExtIn));
    WOLFTPM2_FREE_VAR(loadExtIn);
    return rc;
}

/* EncryptDecrypt */
int wolfTPM2_EncryptDecryptBlock(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* in, byte* out, word32 inOutSz, byte* iv, word32 ivSz,
    int isDecrypt)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(encDecIn, EncryptDecrypt2_In);
    WOLFTPM2_DECLARE_VAR(encDecOut, EncryptDecrypt2_Out);

    if (dev == NULL || key == NULL || in == NULL || out == NULL ||
            inOutSz == 0U) {
        return BAD_FUNC_ARG;
    }
    if (inOutSz > sizeof(encDecIn->inData.buffer)) {
        return BUFFER_E;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(encDecIn, EncryptDecrypt2_In);
    WOLFTPM2_ALLOC_VAR(encDecOut, EncryptDecrypt2_Out);
    /* Validate IV vs mode before mutating dev->session[0] so argument
     * errors don't leave the session with the key's auth. */
    if (rc == TPM_RC_SUCCESS) {
        (void)XMEMSET(encDecIn, 0, sizeof(*encDecIn));
        encDecIn->mode = key->pub.publicArea.parameters.symDetail.sym.mode.aes;
        if (iv == NULL || ivSz == 0U) {
            /* Modes other than ECB and NULL require an explicit IV */
            if (encDecIn->mode != TPM_ALG_ECB &&
                    encDecIn->mode != TPM_ALG_NULL) {
                rc = BAD_FUNC_ARG;
            }
        }
        else if (ivSz > sizeof(encDecIn->ivIn.buffer)) {
            rc = BUFFER_E;
        }
        else {
            /* nothing to do */
        }
    }

    /* Block modes require a whole-block input. Stream-style modes (CFB,
     * OFB, CTR) accept any length and silently rounding up would advance
     * the TPM-returned IV past the bytes the caller consumed, breaking
     * chained-mode encryption. */
    if (rc == TPM_RC_SUCCESS &&
            (encDecIn->mode == TPM_ALG_CBC || encDecIn->mode == TPM_ALG_ECB) &&
            (inOutSz % (word32)MAX_AES_BLOCK_SIZE_BYTES) != 0U) {
        rc = BAD_FUNC_ARG;
    }

    if (rc == TPM_RC_SUCCESS) {
        /* set session auth for key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, &key->handle);
    }
    if (rc == TPM_RC_SUCCESS) {
        encDecIn->keyHandle = key->handle.hndl;
        if (iv == NULL || ivSz == 0U) {
            encDecIn->ivIn.size = (encDecIn->mode == TPM_ALG_ECB) ? (UINT16)0 :
                (UINT16)MAX_AES_BLOCK_SIZE_BYTES; /* zeros */
        }
        else {
            encDecIn->ivIn.size = (UINT16)ivSz;
            (void)XMEMCPY(encDecIn->ivIn.buffer, iv, encDecIn->ivIn.size);
        }
        encDecIn->decrypt = (TPMI_YES_NO)isDecrypt;

        encDecIn->inData.size = (UINT16)inOutSz;
        (void)XMEMCPY(encDecIn->inData.buffer, in, inOutSz);

        /* CBC/ECB sizes are validated above as block-aligned. Stream modes
         * (CFB/OFB/CTR) pass through the caller's length unchanged so the
         * TPM-returned IV reflects exactly the bytes consumed. TPM_ALG_NULL
         * (no symmetric algorithm) is forwarded to the TPM, which rejects
         * it with TPM_RC_VALUE / TPM_RC_KEY per TPM 2.0 Part 3. */

        rc = TPM2_EncryptDecrypt2(encDecIn, encDecOut);
        if (WOLFTPM_IS_COMMAND_UNAVAILABLE(rc)) { /* some TPM's lack the command */
            /* try to enable support */
            rc = wolfTPM2_SetCommand(dev, TPM_CC_EncryptDecrypt2, YES);
            if (rc == TPM_RC_SUCCESS) {
                /* reset session auth for key */
                rc = wolfTPM2_SetAuthHandle(dev, 0, &key->handle);
            }
            if (rc == TPM_RC_SUCCESS) {
                /* try command again */
                rc = TPM2_EncryptDecrypt2(encDecIn, encDecOut);
            }
        }
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_EncryptDecrypt2 failed 0x%x: %s\n", rc,
                TPM2_GetRCString(rc));
        }
    #endif
    }

    if (rc == TPM_RC_SUCCESS) {
        /* update IV */
        if (iv != NULL) {
            if (ivSz > encDecOut->ivOut.size) {
                ivSz = encDecOut->ivOut.size;
            }
            (void)XMEMCPY(iv, encDecOut->ivOut.buffer, ivSz);
        }

        /* return block */
        if (inOutSz > encDecOut->outData.size) {
            inOutSz = encDecOut->outData.size;
        }
        (void)XMEMCPY(out, encDecOut->outData.buffer, inOutSz);
    }

    TPM2_ForceZero(encDecIn, sizeof(*encDecIn));
    TPM2_ForceZero(encDecOut, sizeof(*encDecOut));
    WOLFTPM2_FREE_VAR(encDecIn);
    WOLFTPM2_FREE_VAR(encDecOut);
    return rc;
}

int wolfTPM2_EncryptDecrypt(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* in, byte* out, word32 inOutSz,
    byte* iv, word32 ivSz, int isDecrypt)
{
    int rc = 0;
    word32 pos = 0, xfer;

    while (pos < inOutSz) {
        xfer = inOutSz - pos;
        if (xfer > (word32)MAX_DIGEST_BUFFER) {
            xfer = MAX_DIGEST_BUFFER;
        }

        rc = wolfTPM2_EncryptDecryptBlock(dev, key, &in[pos], &out[pos],
            xfer, iv, ivSz, isDecrypt);
        if (rc != TPM_RC_SUCCESS) {
            break;
        }

        pos += xfer;
    }

    if (rc != TPM_RC_SUCCESS && isDecrypt != 0 && pos > 0U) {
        TPM2_ForceZero(out, pos);
    }

#ifdef DEBUG_WOLFTPM
    printf("wolfTPM2_EncryptDecrypt: 0x%x: %s, %d bytes\n",
        rc, TPM2_GetRCString(rc), inOutSz);
#endif

    return rc;
}


int wolfTPM2_SetCommand(WOLFTPM2_DEV* dev, TPM_CC commandCode, int enableFlag)
{
    int rc = TPM_RC_COMMAND_CODE; /* not supported */
#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
    if (TPM2_GetVendorID() == TPM_VENDOR_STM) {
        SetCommandSet_In in;

        /* set blank platform auth */
        (void)wolfTPM2_SetAuthPassword(dev, 0, NULL);

        /* Enable commands (like TPM2_EncryptDecrypt2) */
        (void)XMEMSET(&in, 0, sizeof(in));
        in.authHandle = TPM_RH_PLATFORM;
        in.commandCode = commandCode;
        if (enableFlag != 0) {
            in.enableFlag = 1U;
        }
        rc = TPM2_SetCommandSet(&in);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_SetCommandSet failed 0x%x: %s\n", rc,
                TPM2_GetRCString(rc));
        #endif
        }
    }
#else
    (void)commandCode;
    (void)enableFlag;
#endif
    (void)dev;
    return rc;
}



/* HMAC */
int wolfTPM2_LoadKeyedHashKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    WOLFTPM2_HANDLE* parent, int hashAlg, const byte* keyBuf, word32 keySz,
    const byte* usageAuth, word32 usageAuthSz)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(createIn, Create_In);
    WOLFTPM2_DECLARE_VAR(createOut, Create_Out);
    WOLFTPM2_DECLARE_VAR(loadIn, Load_In);
    Load_Out loadOut;
    int hashAlgDigSz;

    if (dev == NULL || key == NULL || parent == NULL || keyBuf == NULL) {
        return BAD_FUNC_ARG;
    }
    if (keySz == 0U || keySz > (word32)MAX_SYM_DATA) {
        return BUFFER_E;
    }
    if (usageAuth != NULL && usageAuthSz >
            sizeof(createIn->inSensitive.sensitive.userAuth.buffer)) {
        return BUFFER_E;
    }

    hashAlgDigSz = TPM2_GetHashDigestSize((TPMI_ALG_HASH)hashAlg);
    if (hashAlgDigSz <= 0) {
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(createIn, Create_In);
    WOLFTPM2_ALLOC_VAR(createOut, Create_Out);
    WOLFTPM2_ALLOC_VAR(loadIn, Load_In);
    if (rc == TPM_RC_SUCCESS) {
        /* clear output key buffer */
        (void)XMEMSET(key, 0, sizeof(WOLFTPM2_KEY));

        /* set session auth for parent key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
    }
    if (rc == TPM_RC_SUCCESS) {
        (void)XMEMSET(createIn, 0, sizeof(*createIn));
        createIn->parentHandle = parent->hndl;
        if (usageAuth != NULL) {
            createIn->inSensitive.sensitive.userAuth.size = (UINT16)usageAuthSz;
            (void)XMEMCPY(createIn->inSensitive.sensitive.userAuth.buffer,
                usageAuth,
                usageAuthSz);
        }
        createIn->inSensitive.sensitive.data.size = (UINT16)keySz;
        (void)XMEMCPY(createIn->inSensitive.sensitive.data.buffer, keyBuf,
            keySz);

        rc = wolfTPM2_GetKeyTemplate_KeyedHash(&createIn->inPublic.publicArea,
            (TPMI_ALG_HASH)hashAlg, YES, NO);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_Create(createIn, createOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_Create key failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_Create key: pub %d, priv %d\n", createOut->outPublic.size,
            createOut->outPrivate.size);
        TPM2_PrintPublicArea(&createOut->outPublic);
    #endif
        wolfTPM2_CopySymmetric(&key->handle.symmetric,
            &createOut->outPublic.publicArea.parameters.asymDetail.symmetric);
        wolfTPM2_CopyPub(&key->pub, &createOut->outPublic);

        /* Load new key */
        (void)XMEMSET(loadIn, 0, sizeof(*loadIn));
        loadIn->parentHandle = parent->hndl;
        wolfTPM2_CopyPriv(&loadIn->inPrivate, &createOut->outPrivate);
        wolfTPM2_CopyPub(&loadIn->inPublic, &key->pub);
        rc = TPM2_Load(loadIn, &loadOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_Load key failed %d: %s\n", rc,
                wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
        key->handle.hndl = loadOut.objectHandle;
        wolfTPM2_CopyAuth(&key->handle.auth,
            &createIn->inSensitive.sensitive.userAuth);
        wolfTPM2_CopyName(&key->handle.name, &loadOut.name);

    #ifdef DEBUG_WOLFTPM
        printf("wolfTPM2_LoadKeyedHashKey Key Handle 0x%x\n",
            (word32)key->handle.hndl);
    #endif
    }

    TPM2_ForceZero(createIn, sizeof(*createIn));
    TPM2_ForceZero(createOut, sizeof(*createOut));
    TPM2_ForceZero(loadIn, sizeof(*loadIn));
    WOLFTPM2_FREE_VAR(createIn);
    WOLFTPM2_FREE_VAR(createOut);
    WOLFTPM2_FREE_VAR(loadIn);
    return rc;
}

int wolfTPM2_HmacStart(WOLFTPM2_DEV* dev, WOLFTPM2_HMAC* hmac,
    WOLFTPM2_HANDLE* parent, TPMI_ALG_HASH hashAlg, const byte* keyBuf,
    word32 keySz, const byte* usageAuth, word32 usageAuthSz)
{
    int rc = TPM_RC_SUCCESS;
    int newKeyLoaded = 0;
    int authSet = 0;
    HMAC_Start_In in;
    HMAC_Start_Out out;

    if (dev == NULL || hmac == NULL || hashAlg == TPM_ALG_NULL) {
        return BAD_FUNC_ARG;
    }
    if (usageAuth != NULL &&
            usageAuthSz > sizeof(hmac->hash.handle.auth.buffer)) {
        return BUFFER_E;
    }

    if (usageAuth != NULL) {
        /* Capture usage auth, clearing any longer prior value first */
        TPM2_ForceZero(hmac->hash.handle.auth.buffer,
            sizeof(hmac->hash.handle.auth.buffer));
        hmac->hash.handle.auth.size = (UINT16)usageAuthSz;
        (void)XMEMCPY(hmac->hash.handle.auth.buffer, usageAuth, usageAuthSz);
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    if (hmac->hmacKeyLoaded == 0U) {
        if (hmac->key.handle.hndl == 0U ||
                hmac->key.handle.hndl == TPM_RH_NULL){
            /* Load Keyed Hash Key */
            rc = wolfTPM2_LoadKeyedHashKey(dev, &hmac->key, parent,
                (int)hashAlg,
                keyBuf, keySz, usageAuth, usageAuthSz);
            if (rc == TPM_RC_SUCCESS) {
                newKeyLoaded = 1;
            }
        }
        if (rc == TPM_RC_SUCCESS) {
            hmac->hmacKeyLoaded = 1;
        }
    }

    if (rc == TPM_RC_SUCCESS) {
        /* set session auth for hmac key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, &hmac->hash.handle);
    }
    if (rc == TPM_RC_SUCCESS) {
        authSet = 1;
        /* the authorized handle is the key, so a session cpHash needs its Name */
        wolfTPM2_CopyName(&dev->session[0].name, &hmac->key.handle.name);

        /* Setup HMAC start command */
        in.handle = hmac->key.handle.hndl;
        wolfTPM2_CopyAuth(&in.auth, &hmac->hash.handle.auth);
        in.hashAlg = hashAlg;
        rc = TPM2_HMAC_Start(&in, &out);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("TPM2_HMAC_Start failed 0x%x: %s\n", rc,
                TPM2_GetRCString(rc));
        }
    #endif
    }

    if (rc == TPM_RC_SUCCESS) {
        /* Capture hash sequence handle */
        hmac->hash.handle.hndl = out.sequenceHandle;

    #ifdef DEBUG_WOLFTPM
        printf("wolfTPM2_HmacStart: Handle 0x%x\n",
            (word32)out.sequenceHandle);
    #endif
    }
    else {
        TPM2_ForceZero(&hmac->hash.handle.auth,
            sizeof(hmac->hash.handle.auth));
        if (authSet != 0) {
            TPM2_ForceZero(&dev->session[0].auth,
                sizeof(dev->session[0].auth));
            dev->session[0].auth.size = 0;
        }
        if (newKeyLoaded != 0) {
            (void)wolfTPM2_UnloadHandle(dev, &hmac->key.handle);
            if (hmac->key.handle.hndl == 0U ||
                    hmac->key.handle.hndl == TPM_RH_NULL) {
                hmac->hmacKeyLoaded = 0;
            }
            /* FlushContext does not require object authorization. */
            TPM2_ForceZero(&hmac->key.handle.auth,
                sizeof(hmac->key.handle.auth));
        }
    }

    TPM2_ForceZero(&in.auth, sizeof(in.auth));
    return rc;
}

int wolfTPM2_HmacUpdate(WOLFTPM2_DEV* dev, WOLFTPM2_HMAC* hmac,
    const byte* data, word32 dataSz)
{
    if (dev == NULL || hmac == NULL) {
        return BAD_FUNC_ARG;
    }

    return wolfTPM2_HashUpdate(dev, &hmac->hash, data, dataSz);
}

int wolfTPM2_HmacFinish(WOLFTPM2_DEV* dev, WOLFTPM2_HMAC* hmac,
    byte* digest, word32* digestSz)
{
    int rc;

    if (dev == NULL || hmac == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = wolfTPM2_HashFinish(dev, &hmac->hash, digest, digestSz);

    if (hmac->hmacKeyKeep == 0U) {
        /* unload HMAC key */
        (void)wolfTPM2_UnloadHandle(dev, &hmac->key.handle);
        if (hmac->key.handle.hndl == 0U ||
                hmac->key.handle.hndl == TPM_RH_NULL) {
            hmac->hmacKeyLoaded = 0;
        }
        if (hmac->hash.handle.hndl == 0U ||
                hmac->hash.handle.hndl == TPM_RH_NULL) {
            TPM2_ForceZero(&hmac->hash.handle.auth,
                sizeof(hmac->hash.handle.auth));
        }
        TPM2_ForceZero(&hmac->key.handle.auth,
            sizeof(hmac->key.handle.auth));
    }

    return rc;
}

/* performs a reset, shutdown, or startup sequence */
int wolfTPM2_Reset(WOLFTPM2_DEV* dev, int doShutdown, int doStartup)
{
    int rc = TPM_RC_SUCCESS;
#if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_WINAPI)
    Shutdown_In shutdownIn;
    Startup_In startupIn;
#endif

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_WINAPI)
    /* The kernel driver and Windows TBS own TPM startup state, as they own the
     * locality (see wolfTPM2_SetLocality, which returns NOT_COMPILED_IN here
     * for the same reason). On the shared /dev/tpmrm0 a TPM_SU_CLEAR from one
     * caller would hit every other process using the TPM, and the kernel does
     * not block it - on Linux 5.15 it passes through and succeeds. */
    if (doShutdown == 0 && doStartup == 0) {
        /* nothing was asked for, so nothing was declined */
        rc = TPM_RC_SUCCESS;
    }
    else {
        rc = NOT_COMPILED_IN;
    }
#else

#ifdef WOLFTPM_LINUX_DEV_AUTODETECT
    /* Autodetect resolved to the kernel driver, which owns startup as above.
     * Clear both requests so the common tail still runs, and only report a
     * decline if something was actually requested. */
    if (dev->ctx.fd >= 0) {
        if (doShutdown == 1 || doStartup == 1) {
            rc = NOT_COMPILED_IN;
        }
        doShutdown = 0;
        doStartup = 0;
    }
#endif

    /* shutdown */
    if (doShutdown == 1) {
        (void)XMEMSET(&shutdownIn, 0, sizeof(shutdownIn));
        shutdownIn.shutdownType = TPM_SU_CLEAR;
        rc = TPM2_Shutdown(&shutdownIn);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_Shutdown failed 0x%x: %s\n",
                rc, TPM2_GetRCString(rc));
        #endif
        }
    }

    /* startup */
    if (doStartup == 1 && rc == TPM_RC_SUCCESS) {
        (void)XMEMSET(&startupIn, 0, sizeof(startupIn));
        startupIn.startupType = TPM_SU_CLEAR;
        rc = TPM2_Startup(&startupIn);
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_Startup failed %d: %s\n",
                rc, wolfTPM2_GetRCString(rc));
        #endif
        }
    }
#endif /* !WOLFTPM_LINUX_DEV && !WOLFTPM_WINAPI */

#ifdef DEBUG_WOLFTPM
    printf("wolfTPM2_Reset complete\n");
#endif

    return rc;
}

/* performs a shutdown or reset sequence */
int wolfTPM2_Shutdown(WOLFTPM2_DEV* dev, int doStartup)
{
    return wolfTPM2_Reset(dev, 1, doStartup);
}

int wolfTPM2_UnloadHandles(WOLFTPM2_DEV* dev, word32 handleStart,
    word32 handleCount)
{
    int rc = TPM_RC_SUCCESS;
    word32 i;
    WOLFTPM2_HANDLE handle;
    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }
    if (handleCount != 0U &&
            handleStart > (word32)0xFFFFFFFFU - (handleCount - 1U)) {
        return BAD_FUNC_ARG;
    }
    (void)XMEMSET(&handle, 0, sizeof(handle));
    wolfTPM2_CopyAuth(&handle.auth, &dev->session[0].auth);

    for (i = 0; i < handleCount; i++) {
        handle.hndl = handleStart + i;
        /* ignore return code failures */
        (void)wolfTPM2_UnloadHandle(dev, &handle);
    }
    TPM2_ForceZero(&handle, sizeof(handle));
    return rc;
}

int wolfTPM2_UnloadHandles_AllTransient(WOLFTPM2_DEV* dev)
{
    int rc;
    int flushRc;
    int firstFlushRc = TPM_RC_SUCCESS;
    word32 i;
    TPM_HANDLE next = TRANSIENT_FIRST;
    GetCapability_In  in;
    GetCapability_Out out;
    TPML_HANDLE* handles = &out.capabilityData.data.handles;
    WOLFTPM2_HANDLE handle;
    int more;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    /* flush only the handles the TPM reports as loaded */
    (void)XMEMSET(&handle, 0, sizeof(handle));
    wolfTPM2_CopyAuth(&handle.auth, &dev->session[0].auth);
    do {
        more = 0;
        (void)XMEMSET(&in, 0, sizeof(in));
        in.capability = TPM_CAP_HANDLES;
        in.property = next;
        in.propertyCount = MAX_CAP_HANDLES;
        rc = TPM2_GetCapability(&in, &out);
        if (rc == TPM_RC_SUCCESS &&
                out.capabilityData.capability != TPM_CAP_HANDLES) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == TPM_RC_SUCCESS) {
            for (i = 0; i < handles->count; i++) {
                if (handles->handle[i] < next ||
                        (handles->handle[i] & HR_RANGE_MASK) != HR_TRANSIENT) {
                    break;
                }
                next = handles->handle[i] + 1U;
                handle.hndl = handles->handle[i];
                flushRc = wolfTPM2_UnloadHandle(dev, &handle);
                if (flushRc != TPM_RC_SUCCESS &&
                        firstFlushRc == TPM_RC_SUCCESS) {
                    firstFlushRc = flushRc;
                }
            }
            /* continue only after a non-empty page of ascending transient
             * handles that reports more data */
            if (out.moreData != 0U && handles->count != 0U &&
                    i >= handles->count) {
                more = 1;
            }
        }
    } while (more != 0);
    TPM2_ForceZero(&handle, sizeof(handle));

    /* The fixed range ignores individual flush results, so it cannot confirm
     * anything was unloaded: try it, but report that discovery failed. */
    if (rc != TPM_RC_SUCCESS && next == TRANSIENT_FIRST) {
        (void)wolfTPM2_UnloadHandles(dev, TRANSIENT_FIRST, MAX_HANDLE_NUM);
    }
    return (rc != TPM_RC_SUCCESS) ? rc : firstFlushRc;
}

int wolfTPM2_ChangeHierarchyAuth(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session,
    TPMI_RH_HIERARCHY_AUTH authHandle)
{
    int rc = 0;
    HierarchyChangeAuth_In in;
#ifdef DEBUG_WOLFTPM
    const char* desc = NULL;
#endif

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.authHandle = authHandle;

    /* use parameter encryption if session supplied */
    if (session != NULL) {
        rc = wolfTPM2_SetAuthSession(dev, 1, session, (TPMA_SESSION_decrypt |
            TPMA_SESSION_encrypt | TPMA_SESSION_continueSession));
    }
    if (rc == 0) {
        /* TPM 2.0 PCR's are typically SHA-1 and SHA2-256 */
        in.newAuth.size = (UINT16)TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST);
        if (in.newAuth.size == 0U) {
            rc = BAD_FUNC_ARG;
        }
    }
    if (rc == 0) {
        rc = TPM2_GetNonceNoLock(in.newAuth.buffer, (int)in.newAuth.size);
    }
    if (rc == 0) {
        rc = TPM2_HierarchyChangeAuth(&in);
        /* hand the rolled nonceTPM back for continued use of the session */
        if (session != NULL) {
            (void)XMEMCPY(&session->nonceTPM, &dev->session[1].nonceTPM,
                sizeof(TPM2B_NONCE));
        }
    }
#ifdef DEBUG_WOLFTPM
    desc = TPM2_GetHierarchyDesc(authHandle);

    if (rc == 0) {
        printf("%s auth set to %d bytes of random\n", desc, in.newAuth.size);
        #ifdef WOLFTPM_DEBUG_VERBOSE
            printf("\tAuth Sz %d\n", in.newAuth.size);
            #ifdef WOLFTPM_DEBUG_SECRETS
                TPM2_PrintBin(in.newAuth.buffer, in.newAuth.size);
            #endif
        #endif
    } else {
        printf("Error %d setting %s auth! %s\n",
            rc, desc, wolfTPM2_GetRCString(rc));
    }
#endif
    /* ensure the random secret is not left in stack */
    TPM2_ForceZero(in.newAuth.buffer, in.newAuth.size);
    return rc;
}

int wolfTPM2_ChangePlatformAuth(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session)
{
    return wolfTPM2_ChangeHierarchyAuth(dev, session, TPM_RH_PLATFORM);
}

/******************************************************************************/
/* --- END Wrapper Device Functions-- */
/******************************************************************************/


/******************************************************************************/
/* --- BEGIN Utility Functions -- */
/******************************************************************************/

int GetKeyTemplateRSA(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, int keyBits, long exponent,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash)
{
    if (publicTemplate == NULL || keyBits < 0) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_RSA;
    publicTemplate->unique.rsa.size = (UINT16)((UINT32)keyBits / 8U);
    publicTemplate->nameAlg = nameAlg;
    publicTemplate->objectAttributes = objectAttributes;
    publicTemplate->parameters.rsaDetail.keyBits = (UINT16)keyBits;
    publicTemplate->parameters.rsaDetail.exponent = (UINT32)exponent;
    publicTemplate->parameters.rsaDetail.scheme.scheme = sigScheme;
    publicTemplate->parameters.rsaDetail.scheme.details.anySig.hashAlg = sigHash;
    /* For restricted decryption key enable symmetric */
    if (((objectAttributes & TPMA_OBJECT_decrypt) != 0U) &&
        ((objectAttributes & TPMA_OBJECT_restricted) != 0U)) {
        publicTemplate->parameters.rsaDetail.symmetric.algorithm = TPM_ALG_AES;
        publicTemplate->parameters.rsaDetail.symmetric.keyBits.aes =
            (keyBits > 2048) ? 256U : 128U;
        publicTemplate->parameters.rsaDetail.symmetric.mode.aes = TPM_ALG_CFB;
    }
    else {
        publicTemplate->parameters.rsaDetail.symmetric.algorithm = TPM_ALG_NULL;
    }

    return TPM_RC_SUCCESS;
}

int GetKeyTemplateECC(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, TPM_ECC_CURVE curve,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash)
{
    int curveSz;

    if (publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef NO_ECC256
    /* P256 compiled out; substitute an enabled curve (availability-driven, all
     * callers) since the build cannot honor P256. */
    if (curve == TPM_ECC_NIST_P256) {
        curve = WOLFTPM2_ECC_DEFAULT_CURVE;
        nameAlg = TPM2_GetCurveHashAlg(curve);
        if (sigHash != TPM_ALG_NULL) {
            sigHash = nameAlg;
        }
    }
#endif

    /* Compute curve size after any substitution so coordinate sizes and the
     * AES wrap strength below match the curve actually used. */
    curveSz = TPM2_GetCurveSize(curve);
    if (curveSz == 0) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_ECC;
    publicTemplate->nameAlg = nameAlg;
    publicTemplate->unique.ecc.x.size = (UINT16)curveSz;
    publicTemplate->unique.ecc.y.size = (UINT16)curveSz;
    publicTemplate->objectAttributes = objectAttributes;
    /* For restricted decryption key enable symmetric */
    if (((objectAttributes & TPMA_OBJECT_decrypt) != 0U) &&
        ((objectAttributes & TPMA_OBJECT_restricted) != 0U)) {
        publicTemplate->parameters.eccDetail.symmetric.algorithm = TPM_ALG_AES;
        publicTemplate->parameters.eccDetail.symmetric.keyBits.aes =
            (curveSz >= 48) ? 256U : 128U;
        publicTemplate->parameters.eccDetail.symmetric.mode.aes = TPM_ALG_CFB;
    }
    else {
        publicTemplate->parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
    }
    /* TPM_ALG_ECDSA or TPM_ALG_ECDH */
    publicTemplate->parameters.eccDetail.scheme.scheme = sigScheme;
    publicTemplate->parameters.eccDetail.scheme.details.ecdsa.hashAlg = sigHash;
    publicTemplate->parameters.eccDetail.curveID = curve;
    publicTemplate->parameters.eccDetail.kdf.scheme = TPM_ALG_NULL;

    return TPM_RC_SUCCESS;
}

int wolfTPM2_GetKeyTemplate_RSA_ex(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, int keyBits, long exponent,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash)
{
    return GetKeyTemplateRSA(publicTemplate, nameAlg,
        objectAttributes, keyBits, exponent, sigScheme, sigHash);
}

int wolfTPM2_GetKeyTemplate_RSA(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes)
{
    return GetKeyTemplateRSA(publicTemplate, WOLFTPM2_WRAP_DIGEST,
        objectAttributes, WOLFTPM2_WRAP_RSA_KEY_BITS, WOLFTPM2_WRAP_RSA_EXPONENT,
        TPM_ALG_NULL, WOLFTPM2_WRAP_DIGEST);
}

/* Resolve a P256 "use the library default" request to the build-configured
 * WOLFTPM2_ECC_DEFAULT_CURVE, pairing the name/sig hash via TPM2_GetCurveHashAlg.
 * No-op when the default is P256 (the shipped default). Used only by the
 * no-explicit-curve named templates (SRK/AIK) so a build can make P384 the
 * default - e.g. wolfTPM2_CreateSRK(TPM_ALG_ECC). The explicit-curve APIs
 * (_ECC/_ex, EK, IAK/IDevID) and the crypto callback honor the exact curve. */
static void wolfTPM2_ResolveDefaultEccCurve(TPM_ECC_CURVE* curve,
    TPM_ALG_ID* nameAlg, TPM_ALG_ID* sigHash)
{
    if (*curve == TPM_ECC_NIST_P256 &&
            WOLFTPM2_ECC_DEFAULT_CURVE != TPM_ECC_NIST_P256) {
        *curve = WOLFTPM2_ECC_DEFAULT_CURVE;
        if (nameAlg != NULL) {
            *nameAlg = TPM2_GetCurveHashAlg(*curve);
        }
        if (sigHash != NULL && *sigHash != TPM_ALG_NULL) {
            *sigHash = TPM2_GetCurveHashAlg(*curve);
        }
    }
}

int wolfTPM2_GetKeyTemplate_ECC_ex(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, TPM_ECC_CURVE curve,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash)
{
    /* Explicit-curve API: the requested curve is honored exactly (an explicit
     * P256 is NOT remapped to WOLFTPM2_ECC_DEFAULT_CURVE - protocol-bound
     * callers such as ECDH depend on the exact curve). */
    return GetKeyTemplateECC(publicTemplate, nameAlg,
        objectAttributes, curve, sigScheme, sigHash);
}

int wolfTPM2_GetKeyTemplate_ECC(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPM_ECC_CURVE curve, TPM_ALG_ID sigScheme)
{
    /* Explicit-curve API: the requested curve is honored exactly. */
    return GetKeyTemplateECC(publicTemplate, WOLFTPM2_WRAP_DIGEST,
        objectAttributes, curve, sigScheme, WOLFTPM2_WRAP_DIGEST);
}

int wolfTPM2_GetKeyTemplate_Symmetric(TPMT_PUBLIC* publicTemplate, int keyBits,
    TPM_ALG_ID algMode, int isSign, int isDecrypt)
{
    if (publicTemplate == NULL || keyBits < 0) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFTPM_MICROCHIP
    isSign = 0; /* Microchip TPM does not like "sign" set for symmetric keys */
#endif

    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_SYMCIPHER;
    publicTemplate->nameAlg = WOLFTPM2_WRAP_DIGEST;
    publicTemplate->unique.sym.size = (UINT16)((UINT32)keyBits / 8U);
    publicTemplate->objectAttributes = (
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA | (isSign != 0 ? TPMA_OBJECT_sign : 0) |
        (isDecrypt != 0 ? TPMA_OBJECT_decrypt : 0));
    publicTemplate->parameters.symDetail.sym.algorithm = TPM_ALG_AES;
    publicTemplate->parameters.symDetail.sym.keyBits.sym = (UINT16)keyBits;
    publicTemplate->parameters.symDetail.sym.mode.sym = algMode;

    return TPM_RC_SUCCESS;
}

int wolfTPM2_GetKeyTemplate_KeyedHash(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID hashAlg, int isSign, int isDecrypt)
{
    if (publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_KEYEDHASH;
    publicTemplate->nameAlg = WOLFTPM2_WRAP_DIGEST;
    publicTemplate->objectAttributes = (
        TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA |
        (isSign != 0 ? TPMA_OBJECT_sign : 0) |
        (isDecrypt != 0 ? TPMA_OBJECT_decrypt : 0));
    /* HMAC scheme requires the sign attribute. When the caller asks for
     * neither sign nor decrypt, treat this as a data/seal-style keyed-hash
     * object and use TPM_ALG_NULL so the template is loadable and not
     * stuck with an unusable HMAC binding. */
    if (isSign != 0 || isDecrypt != 0) {
        publicTemplate->parameters.keyedHashDetail.scheme.scheme =
            TPM_ALG_HMAC;
        publicTemplate->parameters.keyedHashDetail.scheme.details.hmac.hashAlg
            = hashAlg;
    }
    else {
        publicTemplate->parameters.keyedHashDetail.scheme.scheme =
            TPM_ALG_NULL;
    }
    return TPM_RC_SUCCESS;
}

int wolfTPM2_GetKeyTemplate_KeySeal(TPMT_PUBLIC* publicTemplate, TPM_ALG_ID nameAlg)
{
    if (publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }
    /* Seal Object can be only of type KEYEDHASH and can not be used for
     * signing or encryption. Hash algorithm can be chosen by the developer.
     */
    (void)XMEMSET(publicTemplate, 0, sizeof(TPMT_PUBLIC));
    publicTemplate->type = TPM_ALG_KEYEDHASH;
    publicTemplate->nameAlg = nameAlg;
    publicTemplate->objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA);
    publicTemplate->parameters.keyedHashDetail.scheme.scheme = TPM_ALG_NULL;
    return TPM_RC_SUCCESS;
}

int wolfTPM2_GetKeyTemplate_EK(TPMT_PUBLIC* publicTemplate, TPM_ALG_ID alg,
    int keyBits, TPM_ECC_CURVE curveID, TPM_ALG_ID nameAlg, int highRange)
{
    int rc;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_adminWithPolicy |
        TPMA_OBJECT_restricted | TPMA_OBJECT_decrypt);
    if (highRange != 0) {
        /* High range requires userWithAuth=1 */
        objectAttributes |= TPMA_OBJECT_userWithAuth;
    }

    if (alg == TPM_ALG_RSA) {
        rc = GetKeyTemplateRSA(publicTemplate, nameAlg,
            objectAttributes, keyBits, 0, TPM_ALG_NULL, TPM_ALG_NULL);
        if (rc == 0 && highRange != 0) { /* high range uses 0 unique size */
            publicTemplate->unique.rsa.size = 0;
        }
    }
    else if (alg == TPM_ALG_ECC) {
        rc = GetKeyTemplateECC(publicTemplate, nameAlg,
            objectAttributes, curveID, TPM_ALG_NULL, TPM_ALG_NULL);
        if (rc == 0 && highRange != 0) { /* high range uses 0 unique size */
            publicTemplate->unique.ecc.x.size = 0;
            publicTemplate->unique.ecc.y.size = 0;
        }

    }
    else {
        rc = BAD_FUNC_ARG; /* not supported */
    }

    if (rc == 0) {
        /* Select the auth policy from the resolved publicTemplate->nameAlg, not
         * the local nameAlg: under NO_ECC256 GetKeyTemplateECC may have
         * substituted the curve and rewritten nameAlg to the paired hash, and
         * the policy must match the name hash actually used. */
        TPM_ALG_ID policyNameAlg = publicTemplate->nameAlg;
        if (policyNameAlg == TPM_ALG_SHA256 && highRange == 0) {
            publicTemplate->authPolicy.size =
                (UINT16)sizeof(TPM_20_EK_AUTH_POLICY);
            (void)XMEMCPY(publicTemplate->authPolicy.buffer,
                TPM_20_EK_AUTH_POLICY, publicTemplate->authPolicy.size);
        }
        else if (policyNameAlg == TPM_ALG_SHA256) {
            publicTemplate->authPolicy.size =
                (UINT16)sizeof(TPM_20_EK_AUTH_POLICY_SHA256);
            (void)XMEMCPY(publicTemplate->authPolicy.buffer,
                TPM_20_EK_AUTH_POLICY_SHA256, publicTemplate->authPolicy.size);
        }
    #ifdef WOLFSSL_SHA384
        else if (policyNameAlg == TPM_ALG_SHA384) {
            publicTemplate->authPolicy.size =
                (UINT16)sizeof(TPM_20_EK_AUTH_POLICY_SHA384);
            (void)XMEMCPY(publicTemplate->authPolicy.buffer,
                TPM_20_EK_AUTH_POLICY_SHA384, publicTemplate->authPolicy.size);
        }
    #endif
    #ifdef WOLFSSL_SHA512
        else if (policyNameAlg == TPM_ALG_SHA512) {
            publicTemplate->authPolicy.size =
                (UINT16)sizeof(TPM_20_EK_AUTH_POLICY_SHA512);
            (void)XMEMCPY(publicTemplate->authPolicy.buffer,
                TPM_20_EK_AUTH_POLICY_SHA512, publicTemplate->authPolicy.size);
        }
    #endif
        else {
            /* nothing to do */
        }
    }

    return rc;
}

int wolfTPM2_GetKeyTemplate_EKIndex(word32 nvIndex,
    TPMT_PUBLIC* publicTemplate)
{
    TPM_ALG_ID alg = TPM_ALG_NULL;
    TPM_ALG_ID nameAlg = TPM_ALG_NULL;
    TPM_ECC_CURVE curveID = TPM_ECC_NONE;
    uint32_t keyBits = 0;
    int highRange = 0;
    word32 offset;

    /* Validate index is in TCG NV space */
    if (nvIndex < TPM_20_TCG_NV_SPACE ||
        nvIndex > TPM_20_TCG_NV_SPACE + 0x7FFFU) {
        return BAD_FUNC_ARG;
    }

    offset = nvIndex - TPM_20_TCG_NV_SPACE;

    /* Reject indices in dead zones that cannot produce valid templates:
     * - Between High Range (0x1FF) and Policy Indices (0x7F01)
     * - After Policy Indices (0x7F04) */
    if ((offset > 0x1FFU && offset < 0x7F01U) || offset > 0x7F04U) {
        return BAD_FUNC_ARG;
    }

    /* determine if low or high range */
    if (nvIndex >= TPM2_NV_EK_RSA2048) {
        highRange = 1;
    }

    /* Determine algorithm based on index */
    switch (nvIndex) {
        case TPM2_NV_RSA_EK_CERT: /* EK (Low Range): RSA 2048 */
        case TPM2_NV_EK_RSA2048:  /* EK (High Range) */
            alg = TPM_ALG_RSA;
            nameAlg = TPM_ALG_SHA256;
            keyBits = 2048;
            break;
        case TPM2_NV_EK_RSA3072:
            alg = TPM_ALG_RSA;
            nameAlg = TPM_ALG_SHA384;
            keyBits = 3072;
            break;
        case TPM2_NV_EK_RSA4096:
            alg = TPM_ALG_RSA;
            nameAlg = TPM_ALG_SHA512;
            keyBits = 4096;
            break;
        case TPM2_NV_ECC_EK_CERT: /* EK (Low Range): ECC P256 */
        case TPM2_NV_EK_ECC_P256: /* EK (High Range) */
            alg = TPM_ALG_ECC;
            curveID = TPM_ECC_NIST_P256;
            nameAlg = TPM_ALG_SHA256;
            keyBits = 256;
            break;
        case TPM2_NV_EK_ECC_P384:
            alg = TPM_ALG_ECC;
            curveID = TPM_ECC_NIST_P384;
            nameAlg = TPM_ALG_SHA384;
            keyBits = 384;
            break;
        case TPM2_NV_EK_ECC_P521:
            alg = TPM_ALG_ECC;
            curveID = TPM_ECC_NIST_P521;
            nameAlg = TPM_ALG_SHA512;
            keyBits = 521;
            break;
        case TPM2_NV_EK_ECC_SM2:
            alg = TPM_ALG_SM2;
            curveID = TPM_ECC_SM2_P256;
            nameAlg = TPM_ALG_SHA256;
            keyBits = 256;
            break;
        default:
            alg = TPM_ALG_NULL;
            curveID = TPM_ECC_NONE;
            nameAlg = TPM_ALG_NULL;
            keyBits = 0;
            break;
    }

    return wolfTPM2_GetKeyTemplate_EK(publicTemplate, alg, (int)keyBits,
        curveID,
            nameAlg, highRange);
}

int wolfTPM2_GetKeyTemplate_RSA_EK(TPMT_PUBLIC* publicTemplate)
{
    return wolfTPM2_GetKeyTemplate_EK(publicTemplate, TPM_ALG_RSA, 2048,
        TPM_ALG_NULL, TPM_ALG_SHA256, 0);
}

int wolfTPM2_GetKeyTemplate_ECC_EK(TPMT_PUBLIC* publicTemplate)
{
    return wolfTPM2_GetKeyTemplate_EK(publicTemplate, TPM_ALG_ECC, 256,
        TPM_ECC_NIST_P256, TPM_ALG_SHA256, 0);
}

int wolfTPM2_GetKeyTemplate_RSA_SRK(TPMT_PUBLIC* publicTemplate)
{
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_restricted | TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA);

    return GetKeyTemplateRSA(publicTemplate, TPM_ALG_SHA256,
        objectAttributes, 2048, 0, TPM_ALG_NULL, TPM_ALG_NULL);
}

int wolfTPM2_GetKeyTemplate_ECC_SRK(TPMT_PUBLIC* publicTemplate)
{
    TPM_ECC_CURVE curve = TPM_ECC_NIST_P256;
    TPM_ALG_ID nameAlg = TPM_ALG_SHA256;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_restricted | TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA);

    /* Storage primary defaults to P256 but follows WOLFTPM2_ECC_DEFAULT_CURVE. */
    wolfTPM2_ResolveDefaultEccCurve(&curve, &nameAlg, NULL);
    return GetKeyTemplateECC(publicTemplate, nameAlg,
        objectAttributes, curve, TPM_ALG_NULL, TPM_ALG_NULL);
}

int wolfTPM2_GetKeyTemplate_RSA_AIK(TPMT_PUBLIC* publicTemplate)
{
    int ret;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_restricted | TPMA_OBJECT_sign | TPMA_OBJECT_noDA);

    ret = GetKeyTemplateRSA(publicTemplate, TPM_ALG_SHA256,
        objectAttributes, 2048, 0, TPM_ALG_RSASSA, TPM_ALG_SHA256);
    if (ret == 0) {
        publicTemplate->parameters.rsaDetail.symmetric.algorithm = TPM_ALG_NULL;
    }
    return ret;
}

int wolfTPM2_GetKeyTemplate_ECC_AIK(TPMT_PUBLIC* publicTemplate)
{
    int ret;
    TPM_ECC_CURVE curve = TPM_ECC_NIST_P256;
    TPM_ALG_ID nameAlg = TPM_ALG_SHA256;
    TPM_ALG_ID sigHash = TPM_ALG_SHA256;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_restricted | TPMA_OBJECT_sign | TPMA_OBJECT_noDA);

    /* Attestation signing key defaults to P256 but follows the configured
     * default curve. */
    wolfTPM2_ResolveDefaultEccCurve(&curve, &nameAlg, &sigHash);
    ret = GetKeyTemplateECC(publicTemplate, nameAlg,
        objectAttributes, curve, TPM_ALG_ECDSA, sigHash);
    if (ret == 0) {
        publicTemplate->parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
    }
    return ret;
}

#ifdef WOLFTPM_PROVISIONING
static int wolfTPM2_SetKeyTemplate_IAK(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID hashAlg)
{
    int ret = 0;
    if (hashAlg == TPM_ALG_SHA256) {
        publicTemplate->authPolicy.size = (UINT16)sizeof(TPM_20_IAK_POLICY);
        (void)XMEMCPY(publicTemplate->authPolicy.buffer,
            TPM_20_IAK_POLICY, publicTemplate->authPolicy.size);
    }
#ifdef WOLFSSL_SHA384
    else if (hashAlg == TPM_ALG_SHA384) {
        publicTemplate->authPolicy.size =
            (UINT16)sizeof(TPM_20_IAK_POLICY_SHA384);
        (void)XMEMCPY(publicTemplate->authPolicy.buffer,
            TPM_20_IAK_POLICY_SHA384, publicTemplate->authPolicy.size);
    }
#endif
#ifdef WOLFSSL_SHA512
    else if (hashAlg == TPM_ALG_SHA512) {
        publicTemplate->authPolicy.size =
            (UINT16)sizeof(TPM_20_IAK_POLICY_SHA512);
        (void)XMEMCPY(publicTemplate->authPolicy.buffer,
            TPM_20_IAK_POLICY_SHA512, publicTemplate->authPolicy.size);
    }
#endif
    else {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        const char* IAKStr = "IAK";
        ret = wolfTPM2_SetKeyTemplate_Unique(publicTemplate,
            (const byte*)IAKStr, (int)XSTRLEN(IAKStr));
    }
    return ret;
}

int wolfTPM2_GetKeyTemplate_RSA_IAK(TPMT_PUBLIC* publicTemplate, int keyBits,
    TPM_ALG_ID hashAlg)
{
    int ret;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_adminWithPolicy | TPMA_OBJECT_restricted |
        TPMA_OBJECT_sign);

    ret = GetKeyTemplateRSA(publicTemplate, hashAlg,
        objectAttributes, keyBits, 0, TPM_ALG_RSASSA, hashAlg);
    if (ret == 0) {
        publicTemplate->parameters.rsaDetail.symmetric.algorithm = TPM_ALG_NULL;
        ret = wolfTPM2_SetKeyTemplate_IAK(publicTemplate, hashAlg);
    }
    return ret;
}
int wolfTPM2_GetKeyTemplate_ECC_IAK(TPMT_PUBLIC* publicTemplate,
    TPM_ECC_CURVE curveID, TPM_ALG_ID hashAlg)
{
    int ret;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_adminWithPolicy | TPMA_OBJECT_restricted |
        TPMA_OBJECT_sign);

    ret = GetKeyTemplateECC(publicTemplate, hashAlg,
        objectAttributes, curveID, TPM_ALG_ECDSA, hashAlg);
    if (ret == 0) {
        publicTemplate->parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
        ret = wolfTPM2_SetKeyTemplate_IAK(publicTemplate, hashAlg);
    }
    return ret;
}

static int wolfTPM2_SetKeyTemplate_IDevID(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID hashAlg)
{
    int ret = 0;
    if (hashAlg == TPM_ALG_SHA256) {
        publicTemplate->authPolicy.size = (UINT16)sizeof(TPM_20_IDEVID_POLICY);
        (void)XMEMCPY(publicTemplate->authPolicy.buffer,
            TPM_20_IDEVID_POLICY, publicTemplate->authPolicy.size);
    }
#ifdef WOLFSSL_SHA384
    else if (hashAlg == TPM_ALG_SHA384) {
        publicTemplate->authPolicy.size =
            (UINT16)sizeof(TPM_20_IDEVID_POLICY_SHA384);
        (void)XMEMCPY(publicTemplate->authPolicy.buffer,
            TPM_20_IDEVID_POLICY_SHA384, publicTemplate->authPolicy.size);
    }
#endif
#ifdef WOLFSSL_SHA512
    else if (hashAlg == TPM_ALG_SHA512) {
        publicTemplate->authPolicy.size =
            (UINT16)sizeof(TPM_20_IDEVID_POLICY_SHA512);
        (void)XMEMCPY(publicTemplate->authPolicy.buffer,
            TPM_20_IDEVID_POLICY_SHA512, publicTemplate->authPolicy.size);
    }
#endif
    else {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        const char* IDevIDStr = "IDEVID";
        ret = wolfTPM2_SetKeyTemplate_Unique(publicTemplate,
            (const byte*)IDevIDStr, (int)XSTRLEN(IDevIDStr));
    }
    return ret;
}
int wolfTPM2_GetKeyTemplate_RSA_IDevID(TPMT_PUBLIC* publicTemplate, int keyBits,
    TPM_ALG_ID hashAlg)
{
    int ret;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_adminWithPolicy | TPMA_OBJECT_sign);

    ret = GetKeyTemplateRSA(publicTemplate, hashAlg,
        objectAttributes, keyBits, 0, TPM_ALG_NULL, TPM_ALG_NULL);
    if (ret == 0) {
        publicTemplate->parameters.rsaDetail.symmetric.algorithm = TPM_ALG_NULL;
        ret = wolfTPM2_SetKeyTemplate_IDevID(publicTemplate, hashAlg);
    }
    return ret;
}
int wolfTPM2_GetKeyTemplate_ECC_IDevID(TPMT_PUBLIC* publicTemplate,
    TPM_ECC_CURVE curveID, TPM_ALG_ID hashAlg)
{
    int ret;
    TPMA_OBJECT objectAttributes = (
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_adminWithPolicy | TPMA_OBJECT_sign);

    ret = GetKeyTemplateECC(publicTemplate, hashAlg,
        objectAttributes, curveID, TPM_ALG_ECDSA, hashAlg);
    if (ret == 0) {
        publicTemplate->parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
        ret = wolfTPM2_SetKeyTemplate_IDevID(publicTemplate, hashAlg);
    }
    return ret;
}
#endif /* WOLFTPM_PROVISIONING */

/* Returns key size (in bytes) for the public template */
static int GetKeyTemplateSize(TPMT_PUBLIC* publicTemplate)
{
    int ret;
    if (publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }
    switch (publicTemplate->type) {
        case TPM_ALG_RSA:
            ret = (int)publicTemplate->parameters.rsaDetail.keyBits / 8;
            break;
        case TPM_ALG_ECC:
            ret = TPM2_GetCurveSize(
                publicTemplate->parameters.eccDetail.curveID);
            break;
        case TPM_ALG_SYMCIPHER:
            ret = (int)publicTemplate->parameters.symDetail.sym.keyBits.sym / 8;
            break;
    #ifdef WOLFTPM_MLDSA
        case TPM_ALG_MLDSA:
        case TPM_ALG_HASH_MLDSA: {
            TPMI_MLDSA_PARAMETER_SET ps =
                (publicTemplate->type == TPM_ALG_MLDSA)
                    ? publicTemplate->parameters.mldsaDetail.parameterSet
                    : publicTemplate->parameters.hash_mldsaDetail.parameterSet;
            /* Per Part 2 Table 207 MLDSA public-key sizes. */
            if (ps == (UINT16)TPM_MLDSA_44) {
                ret = 1312;
            }
            else if (ps == (UINT16)TPM_MLDSA_65) {
                ret = 1952;
            }
            else if (ps == (UINT16)TPM_MLDSA_87) {
                ret = 2592;
            }
            else {
                ret = BAD_FUNC_ARG;
            }
            break;
        }
    #endif /* WOLFTPM_MLDSA */
    #ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM: {
            TPMI_MLKEM_PARAMETER_SET ps =
                publicTemplate->parameters.mlkemDetail.parameterSet;
            /* Per Part 2 Table 204 MLKEM public-key sizes. */
            if (ps == (UINT16)TPM_MLKEM_512) {
                ret = 800;
            }
            else if (ps == (UINT16)TPM_MLKEM_768) {
                ret = 1184;
            }
            else if (ps == (UINT16)TPM_MLKEM_1024) {
                ret = 1568;
            }
            else {
                ret = BAD_FUNC_ARG;
            }
            break;
        }
    #endif /* WOLFTPM_MLKEM */
        case TPM_ALG_KEYEDHASH:
        default:
            ret = BAD_FUNC_ARG;
            break;
    }
    return ret;
}

int wolfTPM2_SetKeyTemplate_Unique(TPMT_PUBLIC* publicTemplate,
    const byte* unique, int uniqueSz)
{
    int ret = 0;
    int keySz;

    if (publicTemplate == NULL || uniqueSz < 0 ||
            (unique != NULL && uniqueSz == 0)) {
        return BAD_FUNC_ARG;
    }

    keySz = GetKeyTemplateSize(publicTemplate);
    if (keySz <= 0) {
        return BAD_FUNC_ARG;
    }

    switch (publicTemplate->type) {
        case TPM_ALG_RSA:
            if (uniqueSz == 0) {
                uniqueSz = keySz;
            }
            else if (uniqueSz > keySz) {
                uniqueSz = keySz;
            }
            else {
                /* nothing to do */
            }
            if (uniqueSz > (int)sizeof(publicTemplate->unique.rsa.buffer)) {
                uniqueSz = (int)sizeof(publicTemplate->unique.rsa.buffer); /* truncate */
            }
            if (unique == NULL) {
                (void)XMEMSET(publicTemplate->unique.rsa.buffer, 0,
                    (size_t)uniqueSz);
            }
            else {
                (void)XMEMCPY(publicTemplate->unique.rsa.buffer, unique,
                    (size_t)uniqueSz);
            }
            publicTemplate->unique.rsa.size = (UINT16)uniqueSz;
            break;
        case TPM_ALG_ECC:
            /* ECC uses X and Y */
            if (uniqueSz == 0) {
                uniqueSz = keySz * 2;
            }
            else if (uniqueSz > keySz * 2) {
                uniqueSz = keySz * 2;
            }
            else {
                /* nothing to do */
            }
            uniqueSz /= 2;
            if (uniqueSz > (int)sizeof(publicTemplate->unique.ecc.x.buffer)) {
                uniqueSz = (int)sizeof(publicTemplate->unique.ecc.x.buffer);
            }
            if (unique == NULL) {
                (void)XMEMSET(publicTemplate->unique.ecc.x.buffer, 0,
                    (size_t)uniqueSz);
                (void)XMEMSET(publicTemplate->unique.ecc.y.buffer, 0,
                    (size_t)uniqueSz);
            }
            else {
                (void)XMEMCPY(publicTemplate->unique.ecc.x.buffer, unique,
                    (size_t)uniqueSz);
                (void)XMEMCPY(publicTemplate->unique.ecc.y.buffer,
                    unique + uniqueSz,
                    (size_t)uniqueSz);
            }
            publicTemplate->unique.ecc.x.size = (UINT16)uniqueSz;
            publicTemplate->unique.ecc.y.size = (UINT16)uniqueSz;
            break;
        case TPM_ALG_SYMCIPHER:
            if (uniqueSz == 0) {
                uniqueSz = keySz;
            }
            else if (uniqueSz > keySz) {
                uniqueSz = keySz;
            }
            else {
                /* nothing to do */
            }
            if (uniqueSz > (int)sizeof(publicTemplate->unique.sym.buffer)) {
                uniqueSz = (int)sizeof(publicTemplate->unique.sym.buffer);
            }
            if (unique == NULL) {
                (void)XMEMSET(publicTemplate->unique.sym.buffer, 0,
                    (size_t)uniqueSz);
            }
            else {
                (void)XMEMCPY(publicTemplate->unique.sym.buffer, unique,
                    (size_t)uniqueSz);
            }
            publicTemplate->unique.sym.size = (UINT16)uniqueSz;
            break;
#ifdef WOLFTPM_MLDSA
        /* TPMU_PUBLIC_ID shares the mldsa arm between MLDSA and HASH_MLDSA
         * (Part 2 Table 225 note — one union field, two selectors). */
        case TPM_ALG_MLDSA:
        case TPM_ALG_HASH_MLDSA:
            if (uniqueSz == 0) {
                uniqueSz = keySz;
            }
            else if (uniqueSz > keySz) {
                uniqueSz = keySz;
            }
            else {
                /* nothing to do */
            }
            if (uniqueSz > (int)sizeof(publicTemplate->unique.mldsa.buffer)) {
                uniqueSz =
                    (int)sizeof(publicTemplate->unique.mldsa.buffer); /* truncate */
            }
            if (unique == NULL) {
                (void)XMEMSET(publicTemplate->unique.mldsa.buffer, 0,
                    (size_t)uniqueSz);
            }
            else {
                (void)XMEMCPY(publicTemplate->unique.mldsa.buffer, unique,
                    (size_t)uniqueSz);
            }
            publicTemplate->unique.mldsa.size = (UINT16)uniqueSz;
            break;
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM:
            if (uniqueSz == 0) {
                uniqueSz = keySz;
            }
            else if (uniqueSz > keySz) {
                uniqueSz = keySz;
            }
            else {
                /* nothing to do */
            }
            if (uniqueSz > (int)sizeof(publicTemplate->unique.mlkem.buffer)) {
                uniqueSz =
                    (int)sizeof(publicTemplate->unique.mlkem.buffer); /* truncate */
            }
            if (unique == NULL) {
                (void)XMEMSET(publicTemplate->unique.mlkem.buffer, 0,
                    (size_t)uniqueSz);
            }
            else {
                (void)XMEMCPY(publicTemplate->unique.mlkem.buffer, unique,
                    (size_t)uniqueSz);
            }
            publicTemplate->unique.mlkem.size = (UINT16)uniqueSz;
            break;
#endif /* WOLFTPM_MLKEM */
        case TPM_ALG_KEYEDHASH:
            /* not supported */
            ret = BAD_FUNC_ARG;
            break;
        default:
            ret = BAD_FUNC_ARG;
            break;
    }
    return ret;
}

int wolfTPM2_GetNvAttributesTemplate(TPM_HANDLE auth, word32* nvAttributes)
{
    if (nvAttributes == NULL) {
        return BAD_FUNC_ARG;
    }

    *nvAttributes = (
        TPMA_NV_AUTHWRITE  |     /* password or HMAC can authorize writing */
        TPMA_NV_AUTHREAD   |     /* password or HMAC can authorize reading */
        TPMA_NV_OWNERREAD  |     /* Allow owner to read */
        TPMA_NV_NO_DA            /* Don't increment dictionary attack counter */
    );

    if (auth == TPM_RH_PLATFORM) {
        *nvAttributes |= (
            TPMA_NV_PLATFORMCREATE | /* Platform created NV */
            TPMA_NV_PPWRITE |        /* Write may be authorized by platform */
            TPMA_NV_PPREAD           /* Read may be authorized by platform */
        );
    }
    else if (auth == TPM_RH_OWNER) {
        *nvAttributes |= (
            (TPMA_NV)TPMA_NV_OWNERWRITE /* Write with Owner Hierarchy auth */
        );
    }
    else {
        /* nothing to do */
    }

    return 0;
}

int wolfTPM2_CreateEK(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* ekKey, TPM_ALG_ID alg)
{
    int rc;
    TPMT_PUBLIC publicTemplate;

    if (alg == TPM_ALG_RSA) {
        rc = wolfTPM2_GetKeyTemplate_RSA_EK(&publicTemplate);
    }
    else if (alg == TPM_ALG_ECC) {
        rc = wolfTPM2_GetKeyTemplate_ECC_EK(&publicTemplate);
    }
    else {
        /* Supported algorithms for EK are only RSA 2048-bit & ECC P256 */
        return BAD_FUNC_ARG;
    }
    /* GetKeyTemplate check */
    if (rc != 0) {
        return rc;
    }

    rc = wolfTPM2_CreatePrimaryKey(dev, ekKey, TPM_RH_ENDORSEMENT,
        &publicTemplate, NULL, 0);

    return rc;
}

int wolfTPM2_CreateSRK(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* srkKey, TPM_ALG_ID alg,
    const byte* auth, int authSz)
{
    int rc;
    TPMT_PUBLIC publicTemplate;

    /* Supported algorithms for SRK are only 2048bit RSA & ECC */
    if (alg == TPM_ALG_RSA) {
        rc = wolfTPM2_GetKeyTemplate_RSA_SRK(&publicTemplate);
    }
    else if (alg == TPM_ALG_ECC) {
        rc = wolfTPM2_GetKeyTemplate_ECC_SRK(&publicTemplate);
    }
    else {
        /* Supported algorithms for SRK are only RSA 2048-bit & ECC P256 */
        return BAD_FUNC_ARG;
    }
    /* GetKeyTemplate check */
    if (rc != 0) {
        return rc;
    }

    rc = wolfTPM2_CreatePrimaryKey(dev, srkKey, TPM_RH_OWNER,
        &publicTemplate, auth, authSz);

    return rc;
}

int wolfTPM2_CreateAndLoadAIK(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* aikKey,
    TPM_ALG_ID alg, WOLFTPM2_KEY* srkKey, const byte* auth, int authSz)
{
    int rc;
    TPMT_PUBLIC publicTemplate;

    if (alg == TPM_ALG_RSA) {
        rc = wolfTPM2_GetKeyTemplate_RSA_AIK(&publicTemplate);
    }
    else if (alg == TPM_ALG_ECC) {
        rc = wolfTPM2_GetKeyTemplate_ECC_AIK(&publicTemplate);
    }
    else {
        return BAD_FUNC_ARG;
    }
    /* GetKeyTemplate check */
    if (rc != 0) {
        return rc;
    }

    rc = wolfTPM2_CreateAndLoadKey(dev, aikKey, &srkKey->handle,
        &publicTemplate, auth, authSz);

    return rc;
}

int wolfTPM2_CreateKeySeal(WOLFTPM2_DEV* dev, WOLFTPM2_KEYBLOB* keyBlob,
    WOLFTPM2_HANDLE* parent, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz, const byte* sealData, int sealSize)
{
    return wolfTPM2_CreateKeySeal_ex(dev, keyBlob, parent, publicTemplate, auth,
        authSz, TPM_ALG_NULL, NULL, 0, sealData, sealSize);
}

int wolfTPM2_CreateKeySeal_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEYBLOB* keyBlob,
    WOLFTPM2_HANDLE* parent, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz, TPM_ALG_ID pcrAlg, byte* pcrArray,
    word32 pcrArraySz, const byte* sealData, int sealSize)
{
    int rc;
    WOLFTPM2_DECLARE_VAR(createIn, Create_In);
    WOLFTPM2_DECLARE_VAR(createOut, Create_Out);

    if (dev == NULL || keyBlob == NULL || parent == NULL ||
            publicTemplate == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Seal size is limited to TCG defined MAX_SYM_DATA, which is 128 bytes */
    if (sealSize < 0 || sealSize > MAX_SYM_DATA) {
#ifdef DEBUG_WOLFTPM
        printf("Seal size %d should not be larger than %d bytes\n",
            sealSize, MAX_SYM_DATA);
#endif
        return BAD_FUNC_ARG;
    }

    /* Seal size must be 0 when data pointer is NULL */
    if (sealSize > 0 && sealData == NULL) {
#ifdef DEBUG_WOLFTPM
        printf("Seal size %d specified with NULL data pointer\n",
            sealSize);
#endif
        return BAD_FUNC_ARG;
    }

    rc = TPM_RC_SUCCESS;
    WOLFTPM2_ALLOC_VAR(createIn, Create_In);
    WOLFTPM2_ALLOC_VAR(createOut, Create_Out);
    if (rc == TPM_RC_SUCCESS) {
        /* clear output key buffer */
        (void)XMEMSET(keyBlob, 0, sizeof(WOLFTPM2_KEYBLOB));
        (void)XMEMSET(createIn, 0, sizeof(*createIn));
        (void)XMEMSET(createOut, 0,
            sizeof(*createOut)); /* make sure pub struct is zero init */

        /* set session auth for parent key */
        rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
    }
    if (rc == TPM_RC_SUCCESS && auth != NULL) {
        TPM2B_AUTH* pAuth = &createIn->inSensitive.sensitive.userAuth;
        if (authSz < 0) {
            rc = BAD_FUNC_ARG;
        }
        else if (authSz > (int)sizeof(pAuth->buffer)) {
            rc = BUFFER_E;
        }
        else {
            pAuth->size = (UINT16)authSz;
            (void)XMEMCPY(pAuth->buffer, auth, (size_t)authSz);
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        createIn->parentHandle = parent->hndl;
        wolfTPM2_CopyPubT(&createIn->inPublic.publicArea, publicTemplate);

        /* Seal user (arbitrary) data in the newly generated TPM key */
        createIn->inSensitive.sensitive.data.size = (UINT16)sealSize;
        (void)XMEMCPY(createIn->inSensitive.sensitive.data.buffer, sealData,
            (size_t)sealSize);

        /* set the pcr selection if passed in */
        if (pcrArray != NULL) {
            TPM2_SetupPCRSelArray(&createIn->creationPCR, pcrAlg, pcrArray,
                pcrArraySz);
        }

        rc = TPM2_Create(createIn, createOut);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("wolfTPM2_CreateKeySeal failed %d: %s\n",
                rc, wolfTPM2_GetRCString(rc));
        }
    #endif
    }
    if (rc == TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("wolfTPM2_CreateKeySeal generated key with: pub %d, priv %d\n",
            createOut->outPublic.size, createOut->outPrivate.size);
        TPM2_PrintPublicArea(&createOut->outPublic);
    #endif

        wolfTPM2_CopyAuth(&keyBlob->handle.auth,
            &createIn->inSensitive.sensitive.userAuth);
        wolfTPM2_CopySymmetric(&keyBlob->handle.symmetric,
            &createOut->outPublic.publicArea.parameters.asymDetail.symmetric);

        wolfTPM2_CopyPub(&keyBlob->pub, &createOut->outPublic);
        wolfTPM2_CopyPriv(&keyBlob->priv, &createOut->outPrivate);
    }

    TPM2_ForceZero(createIn, sizeof(*createIn));
    TPM2_ForceZero(createOut, sizeof(*createOut));
    WOLFTPM2_FREE_VAR(createIn);
    WOLFTPM2_FREE_VAR(createOut);
    return rc;
}

int wolfTPM2_GetTime(WOLFTPM2_KEY* aikKey, GetTime_Out* getTimeOut)
{
    int rc;
    GetTime_In getTimeCmd;

    if (getTimeOut == NULL) {
        return BAD_FUNC_ARG;
    }

    /* GetTime */
    (void)XMEMSET(&getTimeCmd, 0, sizeof(getTimeCmd));
    (void)XMEMSET(getTimeOut, 0, sizeof(*getTimeOut));
    getTimeCmd.privacyAdminHandle = TPM_RH_ENDORSEMENT;
    if (aikKey != NULL) {
        TPMT_ASYM_SCHEME* scheme =
            &aikKey->pub.publicArea.parameters.asymDetail.scheme;
        getTimeCmd.signHandle = aikKey->handle.hndl;
        getTimeCmd.inScheme.scheme = scheme->scheme;
        getTimeCmd.inScheme.details.any.hashAlg =
            scheme->details.anySig.hashAlg;
    }
    else {
        getTimeCmd.signHandle = TPM_RH_NULL;
    }
    getTimeCmd.qualifyingData.size = 0; /* optional */
    rc = TPM2_GetTime(&getTimeCmd, getTimeOut);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_GetTime failed 0x%x: %s\n", rc, wolfTPM2_GetRCString(rc));
    #endif
    }

    return rc;
}

static void wolfTPM2_CopySymmetric(TPMT_SYM_DEF* out, const TPMT_SYM_DEF* in)
{
    if (out == NULL || in == NULL) {
        return;
    }

    out->algorithm = in->algorithm;
    switch (out->algorithm) {
        case TPM_ALG_XOR:
            out->keyBits.xorr = in->keyBits.xorr;
            break;
        case TPM_ALG_AES:
            out->keyBits.aes = in->keyBits.aes;
            out->mode.aes = in->mode.aes;
            break;
        case TPM_ALG_NULL:
            break;
        default:
            out->keyBits.sym = in->keyBits.sym;
            out->mode.sym = in->mode.sym;
            break;
    }
}

static void wolfTPM2_CopyName(TPM2B_NAME* out, const TPM2B_NAME* in)
{
    if (out != NULL && in != NULL) {
        out->size = in->size;
        if (out->size > (UINT16)sizeof(out->name)) {
            out->size = (UINT16)sizeof(out->name);
        }
        (void)XMEMCPY(out->name, in->name, out->size);
    }
}

static void wolfTPM2_CopyAuth(TPM2B_AUTH* out, const TPM2B_AUTH* in)
{
    if (out != NULL && in != NULL) {
        UINT16 copySz = in->size;

        if (copySz > (UINT16)sizeof(out->buffer)) {
            copySz = (UINT16)sizeof(out->buffer);
        }
        (void)XMEMMOVE(out->buffer, in->buffer, copySz);
        if (copySz < (UINT16)sizeof(out->buffer)) {
            TPM2_ForceZero(&out->buffer[copySz],
                sizeof(out->buffer) - (size_t)copySz);
        }
        out->size = copySz;
    }
}

static void wolfTPM2_CopyPubT(TPMT_PUBLIC* out, const TPMT_PUBLIC* in)
{
    if (out == NULL || in == NULL) {
        return;
    }

    out->type = in->type;
    out->nameAlg = in->nameAlg;
    out->objectAttributes = in->objectAttributes;
    out->authPolicy.size = in->authPolicy.size;
    if (out->authPolicy.size > 0U) {
        if (out->authPolicy.size > (UINT16)sizeof(out->authPolicy.buffer)) {
            out->authPolicy.size =
                (UINT16)sizeof(out->authPolicy.buffer); /* truncate */
        }
        (void)XMEMCPY(out->authPolicy.buffer, in->authPolicy.buffer,
            out->authPolicy.size);
    }

    switch (out->type) {
    case TPM_ALG_KEYEDHASH:
        out->parameters.keyedHashDetail.scheme =
            in->parameters.keyedHashDetail.scheme;

        out->unique.keyedHash.size =
            in->unique.keyedHash.size;
        if (out->unique.keyedHash.size >
                (UINT16)sizeof(out->unique.keyedHash.buffer)) {
            out->unique.keyedHash.size =
                (UINT16)sizeof(out->unique.keyedHash.buffer); /* truncate */
        }
        (void)XMEMCPY(out->unique.keyedHash.buffer, in->unique.keyedHash.buffer,
            out->unique.keyedHash.size);
        break;
    case TPM_ALG_SYMCIPHER:
        out->parameters.symDetail.sym.algorithm =
            in->parameters.symDetail.sym.algorithm;
        out->parameters.symDetail.sym.keyBits.sym =
            in->parameters.symDetail.sym.keyBits.sym;
        out->parameters.symDetail.sym.mode.sym =
            in->parameters.symDetail.sym.mode.sym;

        out->unique.sym.size =
            in->unique.sym.size;
        if (out->unique.sym.size > (UINT16)sizeof(out->unique.sym.buffer)) {
            out->unique.sym.size =
                (UINT16)sizeof(out->unique.sym.buffer); /* truncate */
        }
        (void)XMEMCPY(out->unique.sym.buffer, in->unique.sym.buffer,
                      out->unique.sym.size);
        break;
    case TPM_ALG_RSA:
        wolfTPM2_CopySymmetric(&out->parameters.rsaDetail.symmetric,
            &in->parameters.rsaDetail.symmetric);
        out->parameters.rsaDetail.scheme.scheme =
            in->parameters.rsaDetail.scheme.scheme;
        if (out->parameters.rsaDetail.scheme.scheme != TPM_ALG_NULL) {
            out->parameters.rsaDetail.scheme.details.anySig.hashAlg =
                in->parameters.rsaDetail.scheme.details.anySig.hashAlg;
        }
        out->parameters.rsaDetail.keyBits =
            in->parameters.rsaDetail.keyBits;
        out->parameters.rsaDetail.exponent =
            in->parameters.rsaDetail.exponent;

        out->unique.rsa.size =
            in->unique.rsa.size;
        if (out->unique.rsa.size > (UINT16)sizeof(out->unique.rsa.buffer)) {
            out->unique.rsa.size =
                (UINT16)sizeof(out->unique.rsa.buffer); /* truncate */
        }
        (void)XMEMCPY(out->unique.rsa.buffer, in->unique.rsa.buffer,
            out->unique.rsa.size);
        break;
    case TPM_ALG_ECC:
        wolfTPM2_CopySymmetric(&out->parameters.eccDetail.symmetric,
            &in->parameters.eccDetail.symmetric);
        out->parameters.eccDetail.scheme.scheme =
            in->parameters.eccDetail.scheme.scheme;
        out->parameters.eccDetail.scheme.details.any.hashAlg =
            in->parameters.eccDetail.scheme.details.any.hashAlg;
        if (in->parameters.eccDetail.scheme.scheme == TPM_ALG_ECDAA) {
            out->parameters.eccDetail.scheme.details.ecdaa.count =
                in->parameters.eccDetail.scheme.details.ecdaa.count;
        }
        out->parameters.eccDetail.curveID =
            in->parameters.eccDetail.curveID;
        out->parameters.eccDetail.kdf.scheme =
            in->parameters.eccDetail.kdf.scheme;
        out->parameters.eccDetail.kdf.details.any.hashAlg =
            in->parameters.eccDetail.kdf.details.any.hashAlg;
        wolfTPM2_CopyEccParam(&out->unique.ecc.x,
            &in->unique.ecc.x);
        wolfTPM2_CopyEccParam(&out->unique.ecc.y,
            &in->unique.ecc.y);
        break;
#ifdef WOLFTPM_MLDSA
    case TPM_ALG_MLDSA:
        out->parameters.mldsaDetail.parameterSet =
            in->parameters.mldsaDetail.parameterSet;
        out->parameters.mldsaDetail.allowExternalMu =
            in->parameters.mldsaDetail.allowExternalMu;
        out->unique.mldsa.size = in->unique.mldsa.size;
        if (out->unique.mldsa.size > (UINT16)sizeof(out->unique.mldsa.buffer)) {
            out->unique.mldsa.size = (UINT16)sizeof(out->unique.mldsa.buffer);
        }
        (void)XMEMCPY(out->unique.mldsa.buffer, in->unique.mldsa.buffer,
            out->unique.mldsa.size);
        break;
    case TPM_ALG_HASH_MLDSA:
        out->parameters.hash_mldsaDetail.parameterSet =
            in->parameters.hash_mldsaDetail.parameterSet;
        out->parameters.hash_mldsaDetail.hashAlg =
            in->parameters.hash_mldsaDetail.hashAlg;
        /* TPMU_PUBLIC_ID shares the mldsa arm between MLDSA and HASH_MLDSA
         * (Part 2 Table 225 note — one union field, two selectors). */
        out->unique.mldsa.size = in->unique.mldsa.size;
        if (out->unique.mldsa.size > (UINT16)sizeof(out->unique.mldsa.buffer)) {
            out->unique.mldsa.size = (UINT16)sizeof(out->unique.mldsa.buffer);
        }
        (void)XMEMCPY(out->unique.mldsa.buffer, in->unique.mldsa.buffer,
            out->unique.mldsa.size);
        break;
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
    case TPM_ALG_MLKEM:
        wolfTPM2_CopySymmetric(&out->parameters.mlkemDetail.symmetric,
            &in->parameters.mlkemDetail.symmetric);
        out->parameters.mlkemDetail.parameterSet =
            in->parameters.mlkemDetail.parameterSet;
        out->unique.mlkem.size = in->unique.mlkem.size;
        if (out->unique.mlkem.size > (UINT16)sizeof(out->unique.mlkem.buffer)) {
            out->unique.mlkem.size = (UINT16)sizeof(out->unique.mlkem.buffer);
        }
        (void)XMEMCPY(out->unique.mlkem.buffer, in->unique.mlkem.buffer,
            out->unique.mlkem.size);
        break;
#endif /* WOLFTPM_MLKEM */
    default:
        wolfTPM2_CopySymmetric(&out->parameters.asymDetail.symmetric,
            &in->parameters.asymDetail.symmetric);
        out->parameters.asymDetail.scheme.scheme =
            in->parameters.asymDetail.scheme.scheme;
        out->parameters.asymDetail.scheme.details.anySig.hashAlg =
            in->parameters.asymDetail.scheme.details.anySig.hashAlg;
        break;
    }
}

static void wolfTPM2_CopyPub(TPM2B_PUBLIC* out, const TPM2B_PUBLIC* in)
{
    if (out != NULL && in != NULL) {
        out->size = in->size;
        wolfTPM2_CopyPubT(&out->publicArea, &in->publicArea);
    }
}

static void wolfTPM2_CopyPriv(TPM2B_PRIVATE* out, const TPM2B_PRIVATE* in)
{
    if (out != NULL && in != NULL) {
        /* Clear any longer prior blob so its tail does not remain resident */
        TPM2_ForceZero(out->buffer, sizeof(out->buffer));
        out->size = in->size;
        if (out->size > (UINT16)sizeof(out->buffer)) {
            out->size = (UINT16)sizeof(out->buffer);
        }
        (void)XMEMCPY(out->buffer, in->buffer, out->size);
    }
}

static void wolfTPM2_CopyEccParam(TPM2B_ECC_PARAMETER* out,
    const TPM2B_ECC_PARAMETER* in)
{
    if (out != NULL && in != NULL) {
        out->size = in->size;
        if (out->size > (UINT16)sizeof(out->buffer)) {
            out->size = (UINT16)sizeof(out->buffer);
        }
        (void)XMEMCPY(out->buffer, in->buffer, out->size);
    }
}

static void wolfTPM2_CopyKeyFromBlob(WOLFTPM2_KEY* key, const WOLFTPM2_KEYBLOB* keyBlob)
{
    if (key != NULL && keyBlob != NULL) {
        key->handle.hndl = keyBlob->handle.hndl;
        wolfTPM2_CopyAuth(&key->handle.auth, &keyBlob->handle.auth);
        wolfTPM2_CopyName(&key->handle.name, &keyBlob->handle.name);
        wolfTPM2_CopySymmetric(&key->handle.symmetric, &keyBlob->handle.symmetric);
        wolfTPM2_CopyPub(&key->pub, &keyBlob->pub);
    }
}

static void wolfTPM2_CopyNvPublic(TPMS_NV_PUBLIC* out, const TPMS_NV_PUBLIC* in)
{
    if (out != NULL && in != NULL) {
        out->attributes = in->attributes;
        out->authPolicy.size = in->authPolicy.size;
        if (out->authPolicy.size > 0U) {
            if (out->authPolicy.size > (UINT16)sizeof(out->authPolicy.buffer)) {
                out->authPolicy.size =
                    (UINT16)sizeof(out->authPolicy.buffer); /* truncate */
            }
            (void)XMEMCPY(out->authPolicy.buffer, in->authPolicy.buffer,
                out->authPolicy.size);
        }
        out->dataSize = in->dataSize;
        out->nameAlg = in->nameAlg;
        out->nvIndex = in->nvIndex;
    }
}

/******************************************************************************/
/* --- END Utility Functions -- */
/******************************************************************************/


/******************************************************************************/
/* --- BEGIN Certificate Signing Request (CSR) Functions -- */
/******************************************************************************/

#if defined(WOLFTPM2_CERT_GEN) && defined(WOLFTPM_CRYPTOCB)

/* Distinguished Name Strings */
typedef struct DNTags {
    const char* tag;
    size_t certNameOff;
} DNTags;

static int CSR_Parse_DN(CertName* name, const char* subject)
{
    int rc = 0;
    size_t i;
    const DNTags tags[] = {
        {"/CN=",     OFFSETOF(CertName, commonName)}, /* Common Name */
        {"/C=",      OFFSETOF(CertName, country)},    /* Country */
        {"/ST=",     OFFSETOF(CertName, state)},      /* State */
        {"/L=",      OFFSETOF(CertName, locality)},   /* Locality */
        {"/SN=",     OFFSETOF(CertName, sur)},        /* Surname */
        {"/O=",      OFFSETOF(CertName, org)},        /* Organization */
        {"/OU=",     OFFSETOF(CertName, unit)},       /* Organization Unit */
        {"/serialNumber=", OFFSETOF(CertName, serialDev)},  /* Serial Number */
        {"/emailAddress=", OFFSETOF(CertName, email)},      /* Email Address */
    #if defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX > 0x05000000
        {"/street=", OFFSETOF(CertName, street)},     /* Street */
        {"/postalCode=",   OFFSETOF(CertName, postalCode)}, /* PostalCode */
    #endif
    #if defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX > 0x05003000
        {"/userid=",       OFFSETOF(CertName, userId)},     /* UserID */
    #endif
    #ifdef WOLFSSL_CERT_EXT
        {"/businessCategory=", OFFSETOF(CertName, busCat)}, /* Business Category */
    #endif
    };

    for (i = 0; i < sizeof(tags) / sizeof(DNTags); i++) {
        const char *begin, *end;
        char* dst;
        word32 len = 0;
        /* find start tag */
        begin = XSTRSTR(subject, tags[i].tag);
        if (begin != NULL) {
            /* find end of string or / */
            begin += XSTRLEN(tags[i].tag);
            end = XSTRSTR(begin, "/");
            if (end == NULL) {
                end = begin + XSTRLEN(begin); /* remainder of string */
            }
            if (end > begin) {
                len = (word32)(XSTRLEN(begin) - XSTRLEN(end));
            }
            if (len > (word32)CTC_NAME_SIZE - 1U) {
                /* leave room for null term */
                len = (word32)CTC_NAME_SIZE - 1U;
            }
            /* Clear only the component being written: SetSubject may be
             * called more than once to build a DN, so components absent from
             * this subject must survive */
            dst = (char*)name + tags[i].certNameOff;
            (void)XMEMSET(dst, 0, CTC_NAME_SIZE);
            (void)XMEMCPY(dst, begin, len);
            dst[len] = '\0';
        }
    }
    return rc;
}

typedef struct CSRKey {
    int keyType;
    int tpmDevId;
    WOLFTPM2_KEY* tpmKey;
    union {
    #ifndef NO_RSA
        RsaKey rsa;
    #endif
    #ifdef HAVE_ECC
        ecc_key ecc;
    #endif
    } key;
    TpmCryptoDevCtx tpmCtx;
} CSRKey;

#ifdef WOLFSSL_CERT_SIGN_CB
/*
 * Internal callback function for wc_SignCert_cb that uses TPM for signing.
 *
 * This callback implements the wc_SignCertCb interface to perform certificate
 * and CSR signing using the TPM. It is used internally by CSR_MakeAndSign_Cb
 * when the callback-based signing approach is selected.
 *
 * For RSA keys:
 *   - Input is PKCS#1 v1.5 padded digest (already encoded by wolfSSL)
 *   - Uses wolfTPM2_RsaDecrypt with TPM_ALG_NULL (no padding) to perform
 *     the private key operation for signing
 *
 * For ECC keys:
 *   - Input is the raw hash to sign
 *   - Uses wolfTPM2_SignHash to sign with TPM
 *   - Converts TPM's R||S format to DER-encoded ECDSA signature
 *
 * Parameters:
 *   in       - Data to sign (encoded for RSA, raw hash for ECC)
 *   inLen    - Length of input data
 *   out      - Output buffer for signature
 *   outLen   - Input: buffer size, Output: signature size
 *   sigAlgo  - Signature algorithm (not used, determined by keyType)
 *   keyType  - Key type (RSA_TYPE or ECC_TYPE)
 *   ctx      - TpmSignCbCtx containing TPM device and key
 *
 * Returns:
 *   0 on success
 *   BAD_FUNC_ARG on invalid parameters
 *   NOT_COMPILED_IN if key type not supported
 *   A positive TPM_RC_* code on TPM errors
 */
static int wolfTPM2_SignCertCb(const byte* in, word32 inLen,
    byte* out, word32* outLen, int sigAlgo, int keyType, void* ctx)
{
    int rc;
    TpmSignCbCtx* tpmCtx = (TpmSignCbCtx*)ctx;

    if (tpmCtx == NULL || tpmCtx->dev == NULL || tpmCtx->key == NULL ||
            in == NULL || out == NULL || outLen == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)sigAlgo; /* Algorithm determined by key type */

    if (keyType == ECC_TYPE) {
#ifdef HAVE_ECC
        byte sigRS[MAX_ECC_BYTES * 2];
        int rsLen = (int)sizeof(sigRS);

        /* Sign using TPM */
        rc = wolfTPM2_SignHash(tpmCtx->dev, tpmCtx->key,
            in, (int)inLen, sigRS, &rsLen);

        if (rc == 0) {
            byte *r, *s;
            word32 rLen, sLen;

            /* Validate concatenated R||S length before splitting */
            if (rsLen <= 0 || ((word32)rsLen & 1U) != 0U) {
                rc = BAD_FUNC_ARG;
            }
            else {
                /* Split R and S from concatenated signature */
                rLen = (word32)rsLen / 2U;
                sLen = rLen;
                r = &sigRS[0];
                s = &sigRS[rLen];

                /* Encode as DER ECDSA signature */
                rc = wc_ecc_rs_raw_to_sig(r, rLen, s, sLen, out, outLen);
            }
        }
#else
        rc = NOT_COMPILED_IN;
#endif
    }
    else if (keyType == RSA_TYPE) {
#ifndef NO_RSA
        int outSz = (int)*outLen;

        /* For RSA, input is already PKCS#1 v1.5 padded digest
         * Use RSA decrypt (private key operation) for signing */
        rc = wolfTPM2_RsaDecrypt(tpmCtx->dev, tpmCtx->key,
            TPM_ALG_NULL, /* No padding - input is pre-padded */
            in, (int)inLen, out, &outSz);

        if (rc == 0) {
            *outLen = (word32)outSz;
        }
#else
        rc = NOT_COMPILED_IN;
#endif
    }
    else {
        rc = BAD_FUNC_ARG;
    }

    return rc;
}
#endif /* WOLFSSL_CERT_SIGN_CB */


static int CSR_MakeAndSign(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr, CSRKey* key,
    int outFormat, byte* out, int outSz, int selfSignCert)
{
    int rc = 0;

    if (dev == NULL || csr == NULL || key == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    if (rc == 0 && selfSignCert != 0) {
    #ifdef WOLFSSL_CERT_GEN
        rc = wc_MakeCert_ex(&csr->req, out, (word32)outSz, key->keyType,
            &key->key,
            wolfTPM2_GetRng(dev));
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    if (rc == 0 && selfSignCert == 0) {
        rc = wc_MakeCertReq_ex(&csr->req, out, (word32)outSz, key->keyType,
            &key->key);
    }

    if (rc >= 0) {
        rc = wc_SignCert_ex(csr->req.bodySz, csr->req.sigType, out,
            (word32)outSz, key->keyType, &key->key, wolfTPM2_GetRng(dev));
    }

    /* Optionally convert to PEM */
    if (rc >= 0 && outFormat == ENCODING_TYPE_PEM) {
    #ifdef WOLFSSL_DER_TO_PEM
    #ifdef WOLFTPM_SMALL_STACK
        byte* tmp = (byte*)XMALLOC(rc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) {
            rc = MEMORY_E;
        }
        else
    #else
        byte tmp[MAX_CONTEXT_SIZE];
        if (rc > (int)sizeof(tmp)) {
            rc = BUFFER_E;
        }
        else
    #endif
        {
            int derSz = rc;
            (void)XMEMCPY(tmp, out, (size_t)derSz);
            (void)XMEMSET(out, 0, (size_t)outSz);
            rc = wc_DerToPem(tmp, (word32)derSz, out, (word32)outSz,
                selfSignCert != 0 ? CERT_TYPE : CERTREQ_TYPE);
        #ifdef WOLFTPM_SMALL_STACK
            XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        #endif
        }
    #else
        #ifdef DEBUG_WOLFTPM
        printf("CSR_MakeAndSign PEM not supported\n");
        #endif
        rc = NOT_COMPILED_IN;
    #endif
    }

    return rc;
}

#ifdef WOLFSSL_CERT_SIGN_CB
/*
 * Internal function for CSR/Certificate generation and signing using the
 * callback-based approach.
 *
 * This function generates and signs a Certificate Signing Request (CSR) or
 * self-signed certificate using the new wc_SignCert_cb() API. Unlike the
 * legacy CSR_MakeAndSign() function which requires crypto callback setup,
 * this function calls TPM signing directly via wolfTPM2_SignCertCb().
 *
 * Advantages of this approach:
 *   - FIPS compliant (no wolfCrypt crypto offloading)
 *   - Simpler code path (no crypto callback infrastructure)
 *   - Direct TPM signing without intermediate key structures
 *
 * Parameters:
 *   dev          - Initialized TPM device
 *   csr          - CSR structure with subject, extensions, etc.
 *   key          - TPM key to use for signing
 *   keyType      - Key type (RSA_TYPE or ECC_TYPE)
 *   outFormat    - Output format (ENCODING_TYPE_PEM or ENCODING_TYPE_ASN1)
 *   out          - Output buffer
 *   outSz        - Size of output buffer
 *   selfSignCert - 1 to create self-signed cert, 0 for CSR
 *
 * Returns:
 *   Positive value: size of generated CSR/certificate
 *   BAD_FUNC_ARG: invalid parameters
 *   BUFFER_E: output buffer too small
 *   Other negative: error code from wolfSSL or TPM
 */
static int CSR_MakeAndSign_Cb(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    WOLFTPM2_KEY* key, int keyType, int outFormat, byte* out, int outSz,
    int selfSignCert)
{
    int rc = 0;
    int keyInited = 0;
    TpmSignCbCtx signCtx;
    union {
    #ifndef NO_RSA
        RsaKey rsa;
    #endif
    #ifdef HAVE_ECC
        ecc_key ecc;
    #endif
    } wolfKey;

    if (dev == NULL || csr == NULL || key == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&signCtx, 0, sizeof(signCtx));
    (void)XMEMSET(&wolfKey, 0, sizeof(wolfKey));

    /* Extract public key from TPM key into wolfCrypt key structure */
    if (keyType == ECC_TYPE) {
    #ifdef HAVE_ECC
        rc = wc_ecc_init(&wolfKey.ecc);
        if (rc == 0) {
            keyInited = 1;
            /* load public portion of key into wolf ECC Key */
            rc = wolfTPM2_EccKey_TpmToWolf(dev, key, &wolfKey.ecc);
        }
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else if (keyType == RSA_TYPE) {
    #ifndef NO_RSA
        rc = wc_InitRsaKey(&wolfKey.rsa, NULL);
        if (rc == 0) {
            keyInited = 1;
            /* load public portion of key into wolf RSA Key */
            rc = wolfTPM2_RsaKey_TpmToWolf(dev, key, &wolfKey.rsa);
        }
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else {
        rc = BAD_FUNC_ARG;
    }

    /* Setup signing context */
    if (rc == 0) {
        signCtx.dev = dev;
        signCtx.key = key;
    }

#ifdef WOLFSSL_CERT_EXT
    /* add SKID from the Public Key */
    if (rc == 0) {
        rc = wc_SetSubjectKeyIdFromPublicKey_ex(&csr->req, keyType, &wolfKey);
    }
#endif

    /* Create certificate body with public key */
    if (rc == 0 && selfSignCert != 0) {
#ifdef WOLFSSL_CERT_GEN
        rc = wc_MakeCert_ex(&csr->req, out, (word32)outSz, keyType, &wolfKey,
            wolfTPM2_GetRng(dev));
#else
        rc = NOT_COMPILED_IN;
#endif
    }
    if (rc == 0 && selfSignCert == 0) {
        rc = wc_MakeCertReq_ex(&csr->req, out, (word32)outSz, keyType,
            &wolfKey);
    }

    /* Sign using TPM via callback */
    if (rc >= 0) {
        rc = wc_SignCert_cb(csr->req.bodySz, csr->req.sigType, out,
            (word32)outSz, keyType, wolfTPM2_SignCertCb, &signCtx,
            wolfTPM2_GetRng(dev));
    }

    /* Optionally convert to PEM */
    if (rc >= 0 && outFormat == ENCODING_TYPE_PEM) {
#ifdef WOLFSSL_DER_TO_PEM
    #ifdef WOLFTPM_SMALL_STACK
        byte* tmp = (byte*)XMALLOC(rc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) {
            rc = MEMORY_E;
        }
        else
    #else
        byte tmp[MAX_CONTEXT_SIZE];
        if (rc > (int)sizeof(tmp)) {
            rc = BUFFER_E;
        }
        else
    #endif
        {
            int derSz = rc;
            (void)XMEMCPY(tmp, out, (size_t)derSz);
            (void)XMEMSET(out, 0, (size_t)outSz);
            rc = wc_DerToPem(tmp, (word32)derSz, out, (word32)outSz,
                selfSignCert != 0 ? CERT_TYPE : CERTREQ_TYPE);
        #ifdef WOLFTPM_SMALL_STACK
            XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        #endif
        }
#else
        #ifdef DEBUG_WOLFTPM
        printf("CSR_MakeAndSign_Cb PEM not supported\n");
        #endif
        rc = NOT_COMPILED_IN;
#endif
    }

    /* Cleanup wolfCrypt key structure */
    if (keyInited != 0) {
        if (keyType == ECC_TYPE) {
        #ifdef HAVE_ECC
            (void)wc_ecc_free(&wolfKey.ecc);
        #endif
        }
        else if (keyType == RSA_TYPE) {
        #ifndef NO_RSA
            (void)wc_FreeRsaKey(&wolfKey.rsa);
        #endif
        }
        else {
            /* nothing to do */
        }
    }

    return rc;
}
#endif /* WOLFSSL_CERT_SIGN_CB */


static int CSR_KeySetup(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr, WOLFTPM2_KEY* key,
    CSRKey* csrKey, int sigType, int devId)
{
    int rc;

    if (dev == NULL || key == NULL || csrKey == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(csrKey, 0, sizeof(CSRKey));
    csrKey->tpmDevId = INVALID_DEVID;
    csrKey->tpmKey = key;

    /* confirm crypto callback is setup */
    if (devId == INVALID_DEVID) {
        /* Setup the wolf crypto device callback */
    #ifndef NO_RSA
        csrKey->tpmCtx.rsaKey = key;
    #endif
    #ifdef HAVE_ECC
        csrKey->tpmCtx.eccKey = key;
    #endif

        rc = wolfTPM2_GetTpmDevId(dev);
        if (rc >= 0) {
            devId = rc;
            devId += 1; /* use a different devId for the CSR callback */
            rc = 0;
        }
        if (rc == 0) {
            csrKey->tpmCtx.dev = dev;
            rc = wc_CryptoCb_RegisterDevice(devId, wolfTPM2_CryptoDevCb,
                &csrKey->tpmCtx);
        }
        if (rc != 0) {
            return rc;
        }
        csrKey->tpmDevId = devId;
    }

    /* determine the type of key in WOLFTPM2_KEY */
    if (key->pub.publicArea.type == TPM_ALG_ECC) {
        csrKey->keyType = ECC_TYPE;

    #ifdef HAVE_ECC
        /* setup wolf ECC key with TPM deviceID, so crypto callbacks are used */
        rc = wc_ecc_init_ex(&csrKey->key.ecc, NULL, devId);
        if (rc == 0) {
            /* load public portion of key into wolf ECC Key */
            rc = wolfTPM2_EccKey_TpmToWolf(dev, key, &csrKey->key.ecc);
        }
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else if (key->pub.publicArea.type == TPM_ALG_RSA) {
        csrKey->keyType = RSA_TYPE;

    #ifndef NO_RSA
        /* setup wolf RSA key with TPM deviceID, so crypto callbacks are used */
        rc = wc_InitRsaKey_ex(&csrKey->key.rsa, NULL, devId);
        if (rc == 0) {
            /* load public portion of key into wolf RSA Key */
            rc = wolfTPM2_RsaKey_TpmToWolf(dev, key, &csrKey->key.rsa);
        }
    #else
        rc = NOT_COMPILED_IN;
    #endif
    }
    else {
    #ifdef DEBUG_WOLFTPM
        printf("CSR_KeySetup invalid input key\n");
    #endif
        rc = BAD_FUNC_ARG;
    }

    /* Set the signature type */
    if (rc == 0) {
        if (sigType == 0 && csrKey != NULL) {
            /* Choose defaults if sigType is zero */
            if (csrKey->keyType == RSA_TYPE) {
                csr->req.sigType = CTC_SHA256wRSA;
            }
            else if (csrKey->keyType == ECC_TYPE) {
                csr->req.sigType = CTC_SHA256wECDSA;
            }
            else {
                /* nothing to do */
            }
        }
        else if (sigType != 0) {
            csr->req.sigType = sigType;
        }
        else {
            /* nothing to do */
        }
    }

#ifdef WOLFSSL_CERT_EXT
    /* add SKID from the Public Key */
    if (rc == 0 && csrKey != NULL) {
        rc = wc_SetSubjectKeyIdFromPublicKey_ex(&csr->req, csrKey->keyType,
            &csrKey->key);
    }
#endif

    return rc;
}

static void CSR_KeyCleanup(WOLFTPM2_DEV* dev, CSRKey* csrKey)
{
    if (dev != NULL && csrKey != NULL) {
    #ifdef HAVE_ECC
        if (csrKey->keyType == ECC_TYPE) {
            (void)wc_ecc_free(&csrKey->key.ecc);
        }
    #endif
    #ifndef NO_RSA
        if (csrKey->keyType == RSA_TYPE) {
            (void)wc_FreeRsaKey(&csrKey->key.rsa);
        }
    #endif
        if (csrKey->tpmDevId != INVALID_DEVID) {
            (void)wolfTPM2_ClearCryptoDevCb(dev, csrKey->tpmDevId);
        }
    }
}

int wolfTPM2_CSR_SetCustomExt(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    int critical, const char *oid, const byte *der, word32 derSz)
{
    int rc;
    if (csr == NULL) {
        return BAD_FUNC_ARG;
    }
#if defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_CUSTOM_OID) && \
    defined(HAVE_OID_ENCODING)
    rc = wc_SetCustomExtension(&csr->req, critical, oid, der, derSz);
#else
    (void)critical;
    (void)oid;
    (void)der;
    (void)derSz;
    /* Requires:
     * ./configure --enable-wolftpm --enable-certgen --enable-asn=template \
                 CFLAGS="-DWOLFSSL_CUSTOM_OID -DHAVE_OID_ENCODING"
     */
    rc = NOT_COMPILED_IN;
#endif
    (void)dev; /* not used */
    return rc;
}

int wolfTPM2_CSR_SetSubject(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    const char* subject)
{
    int rc = BAD_FUNC_ARG;
    if (csr != NULL && subject != NULL) {
        rc = CSR_Parse_DN(&csr->req.subject, subject);
    }
    (void)dev; /* not used */
    return rc;
}

int wolfTPM2_CSR_SetKeyUsage(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    const char* keyUsage)
{
    int rc;

    if (csr == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_CERT_EXT
    if (keyUsage == NULL) {
        /* use a default key usage value */
        keyUsage = "serverAuth,clientAuth,codeSigning";
    }

    /* add Extended Key Usage */
    rc = wc_SetExtKeyUsage(&csr->req, keyUsage);
    if (rc == EXTKEYUSAGE_E) {
        /* try setting key usage values */
        rc = wc_SetKeyUsage(&csr->req, keyUsage);
    }
#else
#ifdef DEBUG_WOLFTPM
    printf("CSR_Generate key usage supplied, but not available\n");
#endif
    rc = NOT_COMPILED_IN;
#endif
    (void)dev; /* not used */
    return rc;
}

int wolfTPM2_CSR_MakeAndSign_ex(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    WOLFTPM2_KEY* key, int outFormat, byte* out, int outSz,
    int sigType, int selfSignCert, int devId)
{
    int rc;

    if (dev == NULL || key == NULL || csr == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Set version to 2 for self-signed certificates, 0 for regular CSRs per RFC2986 */
    if (selfSignCert != 0) {
        csr->req.version = 2;
    }
    else {
        csr->req.version = 0;
    }

#ifdef WOLFSSL_CERT_SIGN_CB
    /* Use new callback-based signing if devId not specified */
    if (devId == INVALID_DEVID) {
        int keyType;

        /* Determine key type from TPM key */
        if (key->pub.publicArea.type == TPM_ALG_ECC) {
            keyType = ECC_TYPE;
        }
        else if (key->pub.publicArea.type == TPM_ALG_RSA) {
            keyType = RSA_TYPE;
        }
        else {
            return BAD_FUNC_ARG;
        }

        /* Set signature type if not specified */
        if (sigType == 0) {
            if (keyType == RSA_TYPE) {
                csr->req.sigType = CTC_SHA256wRSA;
            }
            else if (keyType == ECC_TYPE) {
                csr->req.sigType = CTC_SHA256wECDSA;
            }
            else {
                /* nothing to do */
            }
        }
        else {
            csr->req.sigType = sigType;
        }
        rc = CSR_MakeAndSign_Cb(dev, csr, key, keyType, outFormat, out, outSz,
            selfSignCert);
    }
    else
#endif /* WOLFSSL_CERT_SIGN_CB */
    {
        /* Use crypto callback approach */
        CSRKey csrKey;
        rc = CSR_KeySetup(dev, csr, key, &csrKey, sigType, devId);
        if (rc == 0) {
            rc = CSR_MakeAndSign(dev, csr, &csrKey, outFormat, out, outSz,
                selfSignCert);
        }
        CSR_KeyCleanup(dev, &csrKey);
    }

    return rc;
}
int wolfTPM2_CSR_MakeAndSign(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    WOLFTPM2_KEY* key, int outFormat, byte* out, int outSz)
{
    return wolfTPM2_CSR_MakeAndSign_ex(dev, csr, key, outFormat, out, outSz,
        0, 0, INVALID_DEVID);
}

int wolfTPM2_CSR_Generate_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const char* subject, const char* keyUsage, int outFormat,
    byte* out, int outSz, int sigType, int selfSignCert, int devId)
{
    int rc;
    WOLFTPM2_CSR csr;
    CSRKey csrKey;

    if (dev == NULL || key == NULL || subject == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&csrKey, 0, sizeof(csrKey));
    rc = wc_InitCert(&csr.req);
    if (rc == 0) {
        /* Set version to 2 for self-signed certificates, 0 for regular CSRs per RFC2986 */
        if (selfSignCert != 0) {
            csr.req.version = 2;
        }
        else {
            csr.req.version = 0;
        }

        rc = CSR_KeySetup(dev, &csr, key, &csrKey, sigType, devId);
    }
    if (rc == 0) {
        rc = wolfTPM2_CSR_SetSubject(dev, &csr, subject);
    }
    if (rc == 0) {
        rc = wolfTPM2_CSR_SetKeyUsage(dev, &csr, keyUsage);
    }
    if (rc == 0) {
        rc = CSR_MakeAndSign(dev, &csr, &csrKey, outFormat, out, outSz,
            selfSignCert);
    }
    CSR_KeyCleanup(dev, &csrKey);

    return rc;
}

int wolfTPM2_CSR_Generate(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const char* subject, const char* keyUsage, int outFormat,
    byte* out, int outSz)
{
    return wolfTPM2_CSR_Generate_ex(dev, key, subject, keyUsage, outFormat,
        out, outSz, 0, 0, INVALID_DEVID);
}

#endif /* WOLFTPM2_CERT_GEN && WOLFTPM_CRYPTOCB */

/******************************************************************************/
/* --- END Certificate Signing Request (CSR) Functions -- */
/******************************************************************************/



/******************************************************************************/
/* --- BEGIN Policy Support -- */
/******************************************************************************/

/* After a policy restart the TPM no longer expects a password or an authValue
 * HMAC, so only the session key stays in front */
static void wolfTPM2_TrimPolicyAuth(TPM2B_AUTH* auth, TPMI_ALG_HASH authHash,
    int noSessionKey, int hasPolicyAuth)
{
    UINT16 keySz = (noSessionKey != 0) ? (UINT16)0 :
        (UINT16)TPM2_GetHashDigestSize(authHash);

    if (auth->size > sizeof(auth->buffer)) {
        auth->size = (UINT16)sizeof(auth->buffer);
    }
    if (hasPolicyAuth != 0 && auth->size > keySz) {
        TPM2_ForceZero(&auth->buffer[keySz],
            (size_t)auth->size - (size_t)keySz);
        auth->size = keySz;
    }
}

int wolfTPM2_PolicyRestart(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle)
{
    int rc;
    int i;
    TPM2_AUTH_SESSION* session;
    PolicyRestart_In policyRestartIn[1];

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(policyRestartIn, 0, sizeof(PolicyRestart_In));

    policyRestartIn->sessionHandle = sessionHandle;

    rc = TPM2_PolicyRestart(policyRestartIn);
    if (rc == TPM_RC_SUCCESS) {
        for (i = 0; i < MAX_SESSION_NUM; i++) {
            session = &dev->session[i];
            if (session->sessionHandle == sessionHandle) {
                wolfTPM2_TrimPolicyAuth(&session->auth, session->authHash,
                    (int)session->noSessionKey,
                    (session->policyPass != 0U ||
                        session->policyAuth != 0U) ? 1 : 0);
                session->policyPass = 0;
                session->policyAuth = 0;
            }
        }
    }

    return rc;
}

int wolfTPM2_PolicyRestart_ex(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession)
{
    int rc;

    if (dev == NULL || tpmSession == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = wolfTPM2_PolicyRestart(dev, tpmSession->handle.hndl);
    if (rc == TPM_RC_SUCCESS) {
        wolfTPM2_TrimPolicyAuth(&tpmSession->handle.auth,
            tpmSession->authHash, (int)tpmSession->handle.noSessionKey,
            (tpmSession->handle.policyPass != 0U ||
             tpmSession->handle.policyAuth != 0U) ? 1 : 0);
        tpmSession->handle.policyPass = 0;
        tpmSession->handle.policyAuth = 0;
    }

    return rc;
}

int wolfTPM2_GetPolicyDigest(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle,
    byte* policyDigest, word32* policyDigestSz)
{
    int rc;
    PolicyGetDigest_In policyGetDigestIn[1];
    PolicyGetDigest_Out policyGetDigestOut[1];

    if (dev == NULL || policyDigestSz == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(policyGetDigestIn, 0, sizeof(PolicyGetDigest_In));
    (void)XMEMSET(policyGetDigestOut, 0, sizeof(PolicyGetDigest_Out));

    policyGetDigestIn->policySession = sessionHandle;

    rc = TPM2_PolicyGetDigest(policyGetDigestIn, policyGetDigestOut);

    if (rc == 0) {
        if (policyDigest == NULL) {
            rc = LENGTH_ONLY_E;
        }
        else if (policyGetDigestOut->policyDigest.size > *policyDigestSz) {
            rc = BUFFER_E;
        }
        else {
            (void)XMEMCPY(policyDigest, policyGetDigestOut->policyDigest.buffer,
                policyGetDigestOut->policyDigest.size);
        }

        *policyDigestSz = policyGetDigestOut->policyDigest.size;
    }

    return rc;
}

/* TPM2_SetupPCRSelArray skips an index it cannot select, which would leave
 * a policy bound to fewer PCRs than the caller asked for */
static int wolfTPM2_CheckPcrArray(const byte* pcrArray, word32 pcrArraySz)
{
    word32 i;

    for (i = 0; i < pcrArraySz; i++) {
        if (pcrArray[i] > PCR_LAST) {
            return BAD_FUNC_ARG;
        }
    }
    return TPM_RC_SUCCESS;
}

int wolfTPM2_PolicyPCR(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz)
{
    int rc;
    PolicyPCR_In policyPcr[1];

    if (dev == NULL || pcrArray == NULL || pcrArraySz == 0U) {
        return BAD_FUNC_ARG;
    }
    rc = wolfTPM2_CheckPcrArray(pcrArray, pcrArraySz);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    (void)XMEMSET(policyPcr, 0, sizeof(PolicyPCR_In));

    /* add PolicyPCR to the policy */
    policyPcr->policySession = sessionHandle;
    TPM2_SetupPCRSelArray(&policyPcr->pcrs, pcrAlg, pcrArray, pcrArraySz);

    rc = TPM2_PolicyPCR(policyPcr);

    return rc;
}

#ifdef WOLFTPM_SPDM
int wolfTPM2_PolicyTransportSPDM(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle,
    const TPM2B_NAME* reqKeyName, const TPM2B_NAME* tpmKeyName)
{
    int rc;
    PolicyTransportSPDM_In in;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.policySession = sessionHandle;
    if (reqKeyName != NULL) {
        if (reqKeyName->size > sizeof(in.reqKeyName.name)) {
            return BUFFER_E;
        }
        in.reqKeyName.size = reqKeyName->size;
        (void)XMEMCPY(in.reqKeyName.name, reqKeyName->name, reqKeyName->size);
    }
    if (tpmKeyName != NULL) {
        if (tpmKeyName->size > sizeof(in.tpmKeyName.name)) {
            return BUFFER_E;
        }
        in.tpmKeyName.size = tpmKeyName->size;
        (void)XMEMCPY(in.tpmKeyName.name, tpmKeyName->name, tpmKeyName->size);
    }

    rc = TPM2_PolicyTransportSPDM(&in);
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("wolfTPM2_PolicyTransportSPDM failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}
#endif /* WOLFTPM_SPDM */

/* An installed session holds its own copy of the authValue and its mode. The
 * session key in front of the authValue stays as it is. */
static void wolfTPM2_UpdatePolicyAuth(WOLFTPM2_DEV* dev,
    const WOLFTPM2_SESSION* tpmSession, int keySz, int setAuth, int password)
{
    int i;
    TPM2_AUTH_SESSION* session;

    for (i = 0; i < MAX_SESSION_NUM; i++) {
        session = &dev->session[i];
        if (session->sessionHandle != tpmSession->handle.hndl) {
            continue;
        }
        if (setAuth != 0) {
            (void)XMEMCPY(&session->auth.buffer[keySz],
                &tpmSession->handle.auth.buffer[keySz],
                sizeof(session->auth.buffer) - (size_t)keySz);
            session->auth.size = tpmSession->handle.auth.size;
        }
        session->policyPass = ((password != 0) ? 1U : 0U);
        session->policyAuth = ((password == 0) ? 1U : 0U);
    }
}

/* Use this password (in clear) for the policy session instead of the HMAC */
int wolfTPM2_PolicyPassword(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    const byte* auth, int authSz)
{
    int rc;
    int authDigestSz = 0;
    int totalSz;
    PolicyPassword_In policyPasswordIn;

    /* no auth with a size of 0 is an empty password */
    if (dev == NULL || tpmSession == NULL || authSz < 0 ||
            (auth == NULL && authSz > 0)) {
        return BAD_FUNC_ARG;
    }

    /* the session key stays in front for parameter encryption */
    if (tpmSession->handle.noSessionKey == 0U) {
        authDigestSz = TPM2_GetHashDigestSize(tpmSession->authHash);
        if (authDigestSz <= 0 ||
            authDigestSz > (int)sizeof(tpmSession->handle.auth.buffer)) {
            return BUFFER_E;
        }
    }
    if (authSz > (int)sizeof(tpmSession->handle.auth.buffer) - authDigestSz) {
        return BUFFER_E;
    }

    (void)XMEMSET(&policyPasswordIn, 0, sizeof(policyPasswordIn));
    policyPasswordIn.policySession = tpmSession->handle.hndl;

    rc = TPM2_PolicyPassword(&policyPasswordIn);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    if (authSz > 0) {
        (void)XMEMMOVE(&tpmSession->handle.auth.buffer[authDigestSz], auth,
            (size_t)authSz);
    }
    totalSz = authDigestSz + authSz;
    tpmSession->handle.auth.size = (UINT16)totalSz;
    if (tpmSession->handle.auth.size <
            sizeof(tpmSession->handle.auth.buffer)) {
        TPM2_ForceZero(&tpmSession->handle.auth.buffer[
                tpmSession->handle.auth.size],
            sizeof(tpmSession->handle.auth.buffer) -
                (size_t)tpmSession->handle.auth.size);
    }
    tpmSession->handle.policyPass = 1;
    tpmSession->handle.policyAuth = 0;
    wolfTPM2_UpdatePolicyAuth(dev, tpmSession, authDigestSz, 1, 1);

    return rc;
}

/* Use this auth with HMAC key on HMAC computation */
int wolfTPM2_PolicyAuthValue(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    const byte* auth, int authSz)
{
    int rc;
    int authDigestSz = 0;
    int totalSz;
    int setAuth = 0;
    PolicyAuthValue_In policyAuthValueIn;

    if (dev == NULL || tpmSession == NULL || authSz < 0 ||
            (auth == NULL && authSz > 0)) {
        return BAD_FUNC_ARG;
    }

    /* no auth keeps the value the session already has */
    if (auth != NULL) {
        setAuth = 1;
        authDigestSz = TPM2_GetHashDigestSize(tpmSession->authHash);
        if (authDigestSz <= 0 ||
            authDigestSz > (int)sizeof(tpmSession->handle.auth.buffer)) {
            return BUFFER_E;
        }
        /* leave room for the computed HMAC key */
        if (tpmSession->handle.noSessionKey != 0U) {
            authDigestSz = 0;
        }
        if (authSz > (int)sizeof(tpmSession->handle.auth.buffer) -
                authDigestSz) {
            return BUFFER_E;
        }
    }

    (void)XMEMSET(&policyAuthValueIn, 0, sizeof(policyAuthValueIn));
    policyAuthValueIn.policySession = tpmSession->handle.hndl;

    rc = TPM2_PolicyAuthValue(&policyAuthValueIn);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    if (setAuth != 0) {
        (void)XMEMMOVE(&tpmSession->handle.auth.buffer[authDigestSz], auth,
            (size_t)authSz);
        totalSz = authDigestSz + authSz;
        tpmSession->handle.auth.size = (UINT16)totalSz;
        if (tpmSession->handle.auth.size <
                sizeof(tpmSession->handle.auth.buffer)) {
            TPM2_ForceZero(&tpmSession->handle.auth.buffer[
                    tpmSession->handle.auth.size],
                sizeof(tpmSession->handle.auth.buffer) -
                    (size_t)tpmSession->handle.auth.size);
        }
    }
    tpmSession->handle.policyAuth = 1;
    /* the TPM takes an HMAC again after a PolicyPassword */
    tpmSession->handle.policyPass = 0;
    wolfTPM2_UpdatePolicyAuth(dev, tpmSession, authDigestSz, setAuth, 0);

    return rc;
}

int wolfTPM2_PolicyCommandCode(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    TPM_CC cc)
{
    PolicyCommandCode_In policyCC;

    if (dev == NULL || tpmSession == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&policyCC, 0, sizeof(policyCC));
    policyCC.policySession = tpmSession->handle.hndl;
    policyCC.code = cc;
    return TPM2_PolicyCommandCode(&policyCC);
}

/* Satisfy a policy session with a compound OR of pre-computed policy digests.
 * The digest list is hash-agnostic (each branch carries its own size), so it
 * works for SHA2-256 as well as SHA2-512 policy branches. */
int wolfTPM2_PolicyOR(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    const TPML_DIGEST* pHashList)
{
    PolicyOR_In policyOR;
    word32 i;

    if (dev == NULL || tpmSession == NULL || pHashList == NULL) {
        return BAD_FUNC_ARG;
    }
    /* TPM 2.0 Part 3 Sec.23.6 requires at least two digests, so reject a
     * one-branch list here rather than letting the TPM return TPM_RC_VALUE. */
    if (pHashList->count < 2U ||
            pHashList->count > (word32)(sizeof(pHashList->digests) /
                sizeof(pHashList->digests[0]))) {
        return BAD_FUNC_ARG;
    }
    /* Validate each branch digest size against its buffer so TPM2_PolicyOR
     * cannot marshal past the fixed digest buffer (out-of-bounds read). */
    for (i = 0; i < pHashList->count; i++) {
        if (pHashList->digests[i].size >
                (UINT16)sizeof(pHashList->digests[i].buffer)) {
            return BAD_FUNC_ARG;
        }
    }

    (void)XMEMSET(&policyOR, 0, sizeof(policyOR));
    policyOR.policySession = tpmSession->handle.hndl;
    (void)XMEMCPY(&policyOR.pHashList, pHashList, sizeof(policyOR.pHashList));
    return TPM2_PolicyOR(&policyOR);
}

/* Set (or clear) the authPolicy for a hierarchy (owner/endorsement/platform/
 * lockout). Pass authPolicy=NULL/authPolicySz=0 with hashAlg=TPM_ALG_NULL to
 * clear an existing policy. */
int wolfTPM2_SetPrimaryPolicy(WOLFTPM2_DEV* dev,
    TPMI_RH_HIERARCHY_AUTH authHandle, TPM_ALG_ID hashAlg,
    const byte* authPolicy, word32 authPolicySz)
{
    SetPrimaryPolicy_In in;

    if (dev == NULL) {
        return BAD_FUNC_ARG;
    }
    if (authPolicySz > (word32)sizeof(in.authPolicy.buffer)) {
        return BAD_FUNC_ARG;
    }
    /* Reject NULL policy with a non-zero size: setting size 0 here would clear
     * the policy, silently downgrading "set" to "remove all policy" */
    if (authPolicy == NULL && authPolicySz > 0U) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&in, 0, sizeof(in));
    in.authHandle = authHandle;
    in.hashAlg = hashAlg;
    if (authPolicy != NULL && authPolicySz > 0U) {
        in.authPolicy.size = (UINT16)authPolicySz;
        (void)XMEMCPY(in.authPolicy.buffer, authPolicy, authPolicySz);
    }
    return TPM2_SetPrimaryPolicy(&in);
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
/* Authorize a policy based on external key for a verified policy digiest signature */
int wolfTPM2_PolicyAuthorize(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle,
    const TPM2B_PUBLIC* pub, const TPMT_TK_VERIFIED* checkTicket,
    const byte* pcrDigest, word32 pcrDigestSz,
    const byte* policyRef, word32 policyRefSz)
{
    int rc;
    PolicyAuthorize_In policyAuthIn;

    if (dev == NULL || pub == NULL || checkTicket == NULL || pcrDigest == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&policyAuthIn, 0, sizeof(policyAuthIn));
    policyAuthIn.policySession = sessionHandle;
    (void)XMEMCPY(&policyAuthIn.checkTicket, checkTicket,
        sizeof(TPMT_TK_VERIFIED));

    /* set the approved policy digest */
    if (pcrDigestSz > sizeof(policyAuthIn.approvedPolicy.buffer)) {
        return BUFFER_E;
    }
    policyAuthIn.approvedPolicy.size = (UINT16)pcrDigestSz;
    (void)XMEMCPY(policyAuthIn.approvedPolicy.buffer, pcrDigest, pcrDigestSz);

    /* policyRef (nonce) */
    if (policyRefSz > sizeof(policyAuthIn.policyRef.buffer)) {
        return BUFFER_E;
    }
    policyAuthIn.policyRef.size = (UINT16)policyRefSz;
    if (policyRef != NULL) {
        (void)XMEMCPY(policyAuthIn.policyRef.buffer, policyRef, policyRefSz);
    }

    /* Compute name for the authoring public key for policy */
    rc = wolfTPM2_ComputeName(pub, &policyAuthIn.keySign);
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_PolicyAuthorize(&policyAuthIn);
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("PolicyAuthorize failed %d: %s\n", rc, wolfTPM2_GetRCString(rc));
    }
#endif
    return rc;
}

/* Build Hash of PCR's */
int wolfTPM2_PCRGetDigest(WOLFTPM2_DEV* dev, TPM_ALG_ID pcrAlg,
    byte* pcrArray, word32 pcrArraySz, byte* pcrDigest, word32* pcrDigestSz)
{
    int rc;
    int digestSz;
    word32 i;
    enum wc_HashType hashType;
    wc_HashAlg hash_ctx;
    TPML_PCR_SELECTION pcrSel;
    const byte* pcrSelect;

    if (dev == NULL || pcrArray == NULL || pcrArraySz == 0U ||
            pcrDigest == NULL || pcrDigestSz == NULL) {
        return BAD_FUNC_ARG;
    }
    for (i = 0; i < pcrArraySz; i++) {
        if (pcrArray[i] > PCR_LAST) {
            return BAD_FUNC_ARG;
        }
    }

    hashType = TPM2_GetWcHashType(pcrAlg);
    rc = wc_HashGetDigestSize(hashType);
    if (rc < 0) {
        return rc;
    }
    *pcrDigestSz = (word32)rc; /* set actual size */

    rc = wc_HashInit(&hash_ctx, hashType);
    if (rc != 0) {
        return rc;
    }

    /* PCR(s) hash. The TPM digests each selected PCR once in ascending
     * index order, whatever order the selection was built in. */
    (void)XMEMSET(&pcrSel, 0, sizeof(pcrSel));
    TPM2_SetupPCRSelArray(&pcrSel, pcrAlg, pcrArray, pcrArraySz);
    pcrSelect = pcrSel.pcrSelections[0].pcrSelect;
    for (i = 0; i <= PCR_LAST; i++) {
        if (rc != 0 || (pcrSelect[i >> 3] & (1U << (i & 0x7U))) == 0U) {
            continue;
        }
        digestSz = (int)*pcrDigestSz;
        rc = wolfTPM2_ReadPCR(dev, (int)i, (int)pcrAlg, pcrDigest, &digestSz);
        *pcrDigestSz = (word32)digestSz;
        if (rc == 0) {
            rc = wc_HashUpdate(&hash_ctx, hashType, pcrDigest, *pcrDigestSz);
        }
    }
    if (rc == 0) {
        rc = wc_HashFinal(&hash_ctx, hashType, pcrDigest);
    }
    (void)wc_HashFree(&hash_ctx, hashType);
    TPM2_ForceZero(&hash_ctx, sizeof(hash_ctx));

#ifdef DEBUG_WOLFTPM
    if (rc != 0) {
        printf("wolfTPM2_PCRGetDigest failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    }
    #ifdef WOLFTPM_DEBUG_VERBOSE
    else {
        printf("wolfTPM2_PCRGetDigest: %d\n", *pcrDigestSz);
        TPM2_PrintBin(pcrDigest, *pcrDigestSz);
    }
    #endif
#endif
    return rc;
}

/* Generic Policy Hashing Function */
/* digest is in/out (input "old" / output "new") */
/* policyDigestnew = hash(policyDigestOld || [cc] || [Input]) */
int wolfTPM2_PolicyHash(TPM_ALG_ID hashAlg,
    byte* digest, word32* digestSz, TPM_CC cc,
    const byte* input, word32 inputSz)
{
    int rc;
    word32 val;
    enum wc_HashType hashType;
    wc_HashAlg hash_ctx;
    word32 inSz;

    if (digest == NULL || digestSz == NULL ||
        (input == NULL && inputSz > 0U)) {
        return BAD_FUNC_ARG;
    }

    inSz = *digestSz; /* capture input digest size (for policyDigestOld) */
    hashType = TPM2_GetWcHashType(hashAlg);
    rc = wc_HashGetDigestSize(hashType);
    if (rc < 0) {
        return rc;
    }
    *digestSz = (word32)rc;

    rc = wc_HashInit(&hash_ctx, hashType);
    if (rc != 0) {
        return rc;
    }

    /* policyDigestOld */
    if (rc == 0 && inSz > 0U) {
        /* old digest cannot be larger than digest size */
        if (inSz > *digestSz) {
            inSz = *digestSz;
        }
        rc = wc_HashUpdate(&hash_ctx, hashType, digest, inSz);
    }
    /* Command Code (optional) */
    if (rc == 0 && cc >= TPM_CC_FIRST) {
        val = TPM2_Packet_SwapU32(cc);
        rc = wc_HashUpdate(&hash_ctx, hashType, (byte*)&val,
            (word32)sizeof(val));
    }
    /* Input (optional) */
    if (rc == 0 && input != NULL && inputSz > 0U) {
        rc = wc_HashUpdate(&hash_ctx, hashType, input, inputSz);
    }
    if (rc == 0) {
        rc = wc_HashFinal(&hash_ctx, hashType, digest);
    }
    (void)wc_HashFree(&hash_ctx, hashType);
    TPM2_ForceZero(&hash_ctx, sizeof(hash_ctx));

#ifdef DEBUG_WOLFTPM
    if (rc != 0) {
        printf("wolfTPM2_PolicyHash failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    }
    #ifdef WOLFTPM_DEBUG_VERBOSE
    else {
        printf("wolfTPM2_PolicyHash: %d\n", *digestSz);
        TPM2_PrintBin(digest, *digestSz);
    }
    #endif
#endif
    return rc;
}

/* Assemble a PolicyCommandCode digest for a fresh policy session */
/* policyDigest = hash(zeroDigest || TPM_CC_PolicyCommandCode || cc) */
/* digestSz is in/out: input is the digest buffer capacity, output is the
 * hash size actually written */
int wolfTPM2_PolicyCommandCodeMake(TPM_ALG_ID hashAlg,
    byte* digest, word32* digestSz, TPM_CC cc)
{
    int hashSz;
    byte val[4]; /* command code big-endian, matching the TPM wire format */

    if (digest == NULL || digestSz == NULL) {
        return BAD_FUNC_ARG;
    }
    hashSz = TPM2_GetHashDigestSize(hashAlg);
    if (hashSz <= 0) {
        return BAD_FUNC_ARG;
    }
    /* The whole hash is written to digest, so the caller must supply at least
     * that much room. Checked before any write, since *digestSz (the capacity)
     * is overwritten with the output size below. */
    if (*digestSz < (word32)hashSz) {
        return BUFFER_E;
    }
    /* fresh policy session starts from a zero digest of the hash size */
    (void)XMEMSET(digest, 0, (size_t)hashSz);
    *digestSz = (word32)hashSz;

    val[0] = (byte)((cc >> 24) & 0xFFU);
    val[1] = (byte)((cc >> 16) & 0xFFU);
    val[2] = (byte)((cc >> 8) & 0xFFU);
    val[3] = (byte)(cc & 0xFFU);
    return wolfTPM2_PolicyHash(hashAlg, digest, digestSz,
        TPM_CC_PolicyCommandCode, val, (word32)sizeof(val));
}

/* Assemble a PCR policy */
/* policyDigestnew = hash(policyDigestOld || TPM_CC_PolicyPCR  || PCRS ||
 *                        pcrDigest) */
int wolfTPM2_PolicyPCRMake(TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz,
    const byte* pcrDigest, word32 pcrDigestSz, byte* digest, word32* digestSz)
{
    int rc;
    int hashSz;
    TPM2_Packet packet;
    byte buf[sizeof(TPML_PCR_SELECTION) + (size_t)WC_MAX_DIGEST_SIZE];
    TPML_PCR_SELECTION pcr;

    if (digest == NULL || digestSz == NULL || pcrArray == NULL ||
        pcrArraySz == 0U || (pcrDigest == NULL && pcrDigestSz > 0U)) {
        return BAD_FUNC_ARG;
    }
    rc = wolfTPM2_CheckPcrArray(pcrArray, pcrArraySz);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
    hashSz = TPM2_GetHashDigestSize(pcrAlg);
    if (hashSz <= 0) {
        return BAD_FUNC_ARG;
    }
    if (*digestSz < (word32)hashSz) {
        return BUFFER_E;
    }

    /* Build PCRS (PCR Count and PCR Selection) */
    (void)XMEMSET(&pcr, 0, sizeof(pcr));
    (void)XMEMSET(&packet, 0, sizeof(packet));
    TPM2_SetupPCRSelArray(&pcr, pcrAlg, pcrArray, pcrArraySz);
    packet.buf = buf;
    packet.size = (int)sizeof(buf);
    TPM2_Packet_AppendPCR(&packet, &pcr);

    /* Copy the pcrDigest to the end of buffer */
    if (packet.overflow != 0U || packet.pos > packet.size) {
        return BUFFER_E;
    }
    if (pcrDigestSz > 0U) {
        int remaining = packet.size - packet.pos;
        if (remaining <= 0 || pcrDigestSz > (word32)remaining) {
            return BUFFER_E;
        }
        (void)XMEMCPY(buf + packet.pos, pcrDigest, pcrDigestSz);
        packet.pos += (int)pcrDigestSz;
    }

    rc = wolfTPM2_PolicyHash(pcrAlg, digest, digestSz, TPM_CC_PolicyPCR,
        buf, (word32)packet.pos);

#ifdef DEBUG_WOLFTPM
    if (rc != 0) {
        printf("wolfTPM2_PolicyPCRMake failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    }
    #ifdef WOLFTPM_DEBUG_VERBOSE
    else {
        printf("wolfTPM2_PolicyPCRMake: %d\n", *digestSz);
        TPM2_PrintBin(digest, *digestSz);
    }
    #endif
#endif
    return rc;
}

#ifdef WOLFTPM_SPDM
/* A non-empty SPDM key name is nameAlg(2) || digest and must match the hash
 * the TPM would require; empty names are allowed. Mirrors the TPM-side check
 * so an offline authPolicy cannot be built from a name the TPM rejects. */
static int wolfTPM2_CheckSpdmName(const TPM2B_NAME* name)
{
    UINT16 alg;
    int digestSz;

    if (name == NULL || name->size == 0U) {
        return TPM_RC_SUCCESS;
    }
    if (name->size < 2U || name->size > sizeof(name->name)) {
        return BAD_FUNC_ARG;
    }
    alg = (UINT16)(((UINT16)name->name[0] << 8) | name->name[1]);
    digestSz = TPM2_GetHashDigestSize(alg);
    if (digestSz <= 0 || (int)name->size - 2 != digestSz) {
        return BAD_FUNC_ARG;
    }
    return TPM_RC_SUCCESS;
}

/* Part 3 PolicyTransportSPDM: when either name is present the policy binds
 * scKeyNameHash = H(req.size || req.name || tpm.size || tpm.name), else an
 * empty buffer. digest is policyDigestOld in and policyDigestNew out. */
int wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_ID hashAlg,
    const TPM2B_NAME* reqKeyName, const TPM2B_NAME* tpmKeyName,
    byte* digest, word32* digestSz)
{
    int rc;
    int hashSz;
    word32 pos = 0;
    word32 scSz = 0;
    byte sc[TPM_MAX_DIGEST_SIZE];
    byte buf[2U * (sizeof(UINT16) + sizeof(TPM2B_NAME))];
    UINT16 reqSz = (reqKeyName != NULL) ? reqKeyName->size : 0U;
    UINT16 tpmSz = (tpmKeyName != NULL) ? tpmKeyName->size : 0U;

    if (digest == NULL || digestSz == NULL ||
        reqSz > sizeof(reqKeyName->name) || tpmSz > sizeof(tpmKeyName->name)) {
        return BAD_FUNC_ARG;
    }
    if (wolfTPM2_CheckSpdmName(reqKeyName) != TPM_RC_SUCCESS ||
        wolfTPM2_CheckSpdmName(tpmKeyName) != TPM_RC_SUCCESS) {
        return BAD_FUNC_ARG;
    }
    hashSz = TPM2_GetHashDigestSize(hashAlg);
    if (hashSz <= 0) {
        return BAD_FUNC_ARG;
    }
    if (*digestSz < (word32)hashSz) {
        return BUFFER_E;
    }

    rc = TPM_RC_SUCCESS;
    if (reqSz > 0U || tpmSz > 0U) {
        buf[pos] = (byte)(reqSz >> 8);
        pos++;
        buf[pos] = (byte)reqSz;
        pos++;
        if (reqSz > 0U) {
            (void)XMEMCPY(buf + pos, reqKeyName->name, reqSz);
            pos += reqSz;
        }
        buf[pos] = (byte)(tpmSz >> 8);
        pos++;
        buf[pos] = (byte)tpmSz;
        pos++;
        if (tpmSz > 0U) {
            (void)XMEMCPY(buf + pos, tpmKeyName->name, tpmSz);
            pos += tpmSz;
        }
        scSz = 0; /* no policyDigestOld for the key name hash */
        rc = wolfTPM2_PolicyHash(hashAlg, sc, &scSz, 0, buf, pos);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_PolicyHash(hashAlg, digest, digestSz,
            TPM_CC_PolicyTransportSPDM, sc, scSz);
    }

#ifdef DEBUG_WOLFTPM
    if (rc != 0) {
        printf("wolfTPM2_PolicyTransportSPDMMake failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    }
#endif
    return rc;
}
#endif /* WOLFTPM_SPDM */

/* Assemble a PCR policy ref - optional */
/* aHash = hash(approvedPolicy || policyRef) */
int wolfTPM2_PolicyRefMake(TPM_ALG_ID pcrAlg, byte* digest, word32* digestSz,
    const byte* policyRef, word32 policyRefSz)
{
    int hashSz;

    if (digest == NULL || digestSz == NULL) {
        return BAD_FUNC_ARG;
    }
    /* the digest is replaced in place by one of the hash size */
    hashSz = TPM2_GetHashDigestSize(pcrAlg);
    if (hashSz > 0 && *digestSz < (word32)hashSz) {
        return BUFFER_E;
    }
    return wolfTPM2_PolicyHash(pcrAlg, digest, digestSz, 0,
        policyRef, policyRefSz);
}

/* Assemble a PCR Authorization for a public key */
/* policyDigestnew = hash(policyDigestOld || TPM_CC_PolicyAuthorize ||
 *                        Public.Name || PolicyRef) */
int wolfTPM2_PolicyAuthorizeMake(TPM_ALG_ID pcrAlg,
    const TPM2B_PUBLIC* pub, byte* digest, word32* digestSz,
    const byte* policyRef, word32 policyRefSz)
{
    int rc;
    int hashSz;
    TPM2B_NAME name;

    if (digest == NULL || digestSz == NULL || pub == NULL) {
        return BAD_FUNC_ARG;
    }
    /* the digest is replaced in place by one of the hash size */
    hashSz = TPM2_GetHashDigestSize(pcrAlg);
    if (hashSz > 0 && *digestSz < (word32)hashSz) {
        return BUFFER_E;
    }

    rc = wolfTPM2_ComputeName(pub, &name);
    if (rc == 0) {
        rc = wolfTPM2_PolicyHash(pcrAlg, digest, digestSz,
            TPM_CC_PolicyAuthorize, name.name, name.size);
    }
    if (rc == 0) {
        rc = wolfTPM2_PolicyRefMake(pcrAlg, digest, digestSz,
            policyRef, policyRefSz);
    }

#ifdef DEBUG_WOLFTPM
    if (rc != 0) {
        printf("wolfTPM2_PolicyAuthorizeMake failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    }
    #ifdef WOLFTPM_DEBUG_VERBOSE
    else {
        printf("wolfTPM2_PolicyAuthorizeMake: %d\n", *digestSz);
        TPM2_PrintBin(digest, *digestSz);
    }
    #endif
#endif
    return rc;
}

#endif /* !WOLFTPM2_NO_WOLFCRYPT */

/******************************************************************************/
/* --- END Policy Support -- */
/******************************************************************************/


/******************************************************************************/
/* --- BEGIN Provisioned TPM Support -- */
/******************************************************************************/

/* pre-provisioned IAK and IDevID key/cert from TPM vendor */
#ifdef WOLFTPM_MFG_IDENTITY

#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
static const uint8_t TPM2_IAK_SAMPLE_MASTER_PASSWORD[] = {
    0xFE, 0xEF, 0x8C, 0xDF, 0x1B, 0x77, 0xBD, 0x00,
    0x30, 0x58, 0x5E, 0x47, 0xB8, 0x21, 0x46, 0x0B
};
#endif

int wolfTPM2_SetIdentityAuth(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* handle,
    uint8_t* masterPassword, uint16_t masterPasswordSz)
{
    int rc;
    uint8_t serialNum[7];
    wc_HashAlg hash_ctx;
    enum wc_HashType hashType = WC_HASH_TYPE_SHA256;
    uint8_t digest[TPM_SHA256_DIGEST_SIZE];

    if (handle == NULL) {
        return BAD_FUNC_ARG;
    }

#if !defined(WOLFTPM_ST33) && !defined(WOLFTPM_AUTODETECT)
    /* The sample master password only provisions ST33 sample parts; require an
     * explicit secret on other targets rather than deriving from a public value */
    if (masterPassword == NULL || masterPasswordSz == 0U) {
        return BAD_FUNC_ARG;
    }
#endif

    /* Get TPM serial number */
    rc = TPM2_GetProductInfo(serialNum, (uint16_t)sizeof(serialNum));
    if (rc != 0) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2_GetProductInfo failed %d: %s\n",
            rc, wolfTPM2_GetRCString(rc));
    #endif
        return rc;
    }
#ifdef DEBUG_WOLFTPM
    printf("TPM Serial Number (%d bytes)\n", (int)sizeof(serialNum));
    TPM2_PrintBin(serialNum, sizeof(serialNum));
#endif

    /* Hash both values */
    rc = wc_HashInit(&hash_ctx, hashType);
    if (rc == 0) {
        rc = wc_HashUpdate(&hash_ctx, hashType, serialNum,
            (word32)sizeof(serialNum));
        if (rc == 0) {
            if (masterPassword != NULL && masterPasswordSz > 0U) {
                rc = wc_HashUpdate(&hash_ctx, hashType,
                    masterPassword, masterPasswordSz);
            }
        #if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
            else {
                rc = wc_HashUpdate(&hash_ctx, hashType,
                    TPM2_IAK_SAMPLE_MASTER_PASSWORD,
                    (word32)sizeof(TPM2_IAK_SAMPLE_MASTER_PASSWORD));
            }
        #endif
        }
        if (rc == 0) {
            rc = wc_HashFinal(&hash_ctx, hashType, digest);
        }

        (void)wc_HashFree(&hash_ctx, hashType);
        /* scrub the hash state: it retains trailing plaintext of the input */
        TPM2_ForceZero(&hash_ctx, sizeof(hash_ctx));
    }

    /* Only copy digest to handle auth when hashing succeeded — otherwise
     * `digest` contains uninitialized stack data. */
    TPM2_ForceZero(&handle->auth, sizeof(handle->auth));
    if (rc == 0) {
        /* Hash Final truncate to 16 bytes — use 16-byte auth for key access */
        handle->auth.size = 16;
        (void)XMEMCPY(handle->auth.buffer, &digest[16], 16);
    #ifdef DEBUG_WOLFTPM
        printf("Handle 0x%x, Auth %d\n", handle->hndl, handle->auth.size);
        #ifdef WOLFTPM_DEBUG_SECRETS
            TPM2_PrintBin(handle->auth.buffer, handle->auth.size);
        #endif
    #endif
    }
    TPM2_ForceZero(digest, sizeof(digest));
    TPM2_ForceZero(serialNum, sizeof(serialNum));

    (void)dev;

    return rc;
}

#endif /* WOLFTPM_MFG_IDENTITY */

/******************************************************************************/
/* --- END Provisioned TPM Support -- */
/******************************************************************************/


/******************************************************************************/
/* --- BEGIN Firmware Upgrade Support -- */
/******************************************************************************/

#ifdef WOLFTPM_FIRMWARE_UPGRADE

/* Validate a caller-supplied firmware-start authorization session.
 *
 * The vendor FieldUpgradeStart commands are hand-marshalled (see
 * TPM2_IFX_FieldUpgradeStart / TPM2_ST33_FieldUpgradeStart in tpm2.c): they
 * emit a TPMS_AUTH_COMMAND carrying only the session handle, with an empty
 * nonceCaller, zero sessionAttributes and an empty HMAC. That wire format is
 * only correct for an unsalted, unbound policy session with no auth value. Any
 * session that would require a computed session HMAC or parameter encryption
 * is rejected here instead of failing on the wire with TPM_RC_AUTH_FAIL. */
static int tpm2_firmware_check_session(WOLFTPM2_SESSION* startSession)
{
    if (startSession == NULL) {
        return TPM_RC_SUCCESS; /* library-managed authorization */
    }
    /* must be a policy session; an HMAC session always needs a session HMAC */
    if (!TPM2_IS_POLICY_SESSION(startSession->handle.hndl)) {
        return BAD_FUNC_ARG;
    }
    /* PolicyAuthValue / PolicyPassword require the entity auth value to be
     * carried in the auth area, which this command does not serialize */
    if (startSession->handle.policyAuth != 0U ||
            startSession->handle.policyPass != 0U) {
        return BAD_FUNC_ARG;
    }
    /* an attached auth value, a bound session or a salted session all imply a
     * non-empty session HMAC */
    if (startSession->handle.auth.size > 0U || startSession->bind != NULL ||
            startSession->salt.size > 0U) {
        return BAD_FUNC_ARG;
    }
    /* parameter encryption and audit are not applied on this raw path */
    if ((startSession->sessionAttributes &
            (TPMA_SESSION_encrypt | TPMA_SESSION_decrypt |
             TPMA_SESSION_audit)) != 0) {
        return BAD_FUNC_ARG;
    }
    return TPM_RC_SUCCESS;
}

#if defined(WOLFTPM_IFX_FW_UPGRADE) || defined(WOLFTPM_IFX_FW_UPGRADE_TPM12)

/* Maximum size of firmware chunks */
#define IFX_FW_MAX_CHUNK_SZ 1024

/* Setup the policy to enable firmware upgrade start */
static int tpm2_ifx_firmware_enable_policy(WOLFTPM2_DEV* dev)
{
    int rc;
    byte policyDigest[TPM_MAX_DIGEST_SIZE];
    word32 policySz = (word32)sizeof(policyDigest);
    WOLFTPM2_SESSION tpmSession;

    (void)XMEMSET(&tpmSession, 0, sizeof(tpmSession));
    (void)XMEMSET(policyDigest, 0, sizeof(policyDigest));

    rc = wolfTPM2_StartSession(dev, &tpmSession, NULL, NULL,
        TPM_SE_POLICY, TPM_ALG_NULL);
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_PolicyCommandCode(dev, &tpmSession,
            TPM_CC_FieldUpgradeStartVendor);
        if (rc == TPM_RC_SUCCESS) {
            policySz = (word32)sizeof(policyDigest);
            rc = wolfTPM2_GetPolicyDigest(dev, tpmSession.handle.hndl,
                policyDigest, &policySz);
        }
        (void)wolfTPM2_UnloadHandle(dev, &tpmSession.handle);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_SetPrimaryPolicy(dev, TPM_RH_PLATFORM, TPM_ALG_SHA256,
            policyDigest, policySz);
    }

#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("Enable firmware start policy failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}
#endif /* WOLFTPM_IFX_FW_UPGRADE || WOLFTPM_IFX_FW_UPGRADE_TPM12 */

#ifdef WOLFTPM_IFX_FW_UPGRADE_TPM12

/* TPM header (10) + sub-command (1) + size (2) + LRC (1) */
#define IFX12_FU_OVERHEAD 14
/* Largest data block sent per TPM_FieldUpgrade update command. The TPM
 * reports the largest block it takes (1180 on firmware 7.85) and accepts
 * smaller ones, so a smaller command buffer sends smaller blocks. */
#ifndef IFX12_MAX_CHUNK_SZ
    #if MAX_COMMAND_SIZE >= (2048 + IFX12_FU_OVERHEAD)
        #define IFX12_MAX_CHUNK_SZ 2048
    #else
        #define IFX12_MAX_CHUNK_SZ (MAX_COMMAND_SIZE - IFX12_FU_OVERHEAD)
    #endif
#endif
/* Wait for the boot loader after the start command */
#define IFX12_START_RETRIES     16
#define IFX12_START_RETRY_MS    1000
#define IFX12_COMPLETE_WAIT_MS  2000

static int tpm2_ifx12_firmware_start(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz, WOLFTPM2_SESSION* startSession)
{
    int rc;
    WOLFTPM2_SESSION tpmSession;
    TPM_HANDLE sessionHandle = TPM_RH_NULL;
    int ownSession = 0;

    if (manifest == NULL || manifest_sz == 0U) {
        return BAD_FUNC_ARG;
    }
    if (manifest_sz > 0xFFFFU) {
        return BUFFER_E;
    }

    (void)XMEMSET(&tpmSession, 0, sizeof(tpmSession));

    if (startSession != NULL) {
        /* Caller has already satisfied the platform policy on this session */
        sessionHandle = startSession->handle.hndl;
        rc = TPM_RC_SUCCESS;
    }
    else {
        rc = wolfTPM2_StartSession(dev, &tpmSession, NULL, NULL,
            TPM_SE_POLICY, TPM_ALG_NULL);
        if (rc == TPM_RC_SUCCESS) {
            ownSession = 1;
            sessionHandle = tpmSession.handle.hndl;
            rc = wolfTPM2_PolicyCommandCode(dev, &tpmSession,
                TPM_CC_FieldUpgradeStartVendor);
        }
    }

    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_IFX_FieldUpgradeStart12(sessionHandle,
            manifest, (uint16_t)manifest_sz);
    }

    if (rc == TPM_RC_SUCCESS) {
        /* The TPM consumed the session entering the boot loader; mark a
         * caller-supplied session released so the caller does not flush it */
        if (startSession != NULL) {
            startSession->handle.hndl = TPM_RH_NULL;
        }

        /* delay to give the TPM time to switch modes */
        XSLEEP_MS(300);

    #if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_SWTPM) && \
        !defined(WOLFTPM_OPTEE) && !defined(WOLFTPM_WINAPI) && \
        !defined(WOLFTPM_PIKEOS) && !defined(WOLFTPM_USER_TRANSPORT)
        /* Do chip startup and request locality again */
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        if (dev->ctx.fd < 0) { /* Only needed for SPI path */
            rc = TPM2_ChipStartup(&dev->ctx, 10);
        }
    #else
        rc = TPM2_ChipStartup(&dev->ctx, 10);
    #endif
    #endif
    }
    else if (ownSession != 0) {
        /* only release a session we started ourselves */
        (void)wolfTPM2_UnloadHandle(dev, &tpmSession.handle);
    }
    else {
        /* nothing to do */
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("Firmware upgrade start failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

static int tpm2_ifx12_firmware_data(word16 maxDataSz,
    wolfTPM2FwDataCb cb, void* cb_ctx)
{
    int rc;
    uint32_t offset, chunk_sz;
    uint8_t data[IFX12_MAX_CHUNK_SZ];

    offset = 0;
    do {
        chunk_sz = 0;
        /* get chunk */
        rc = cb(data, maxDataSz, offset, cb_ctx);
        if (rc > 0 && rc <= (int)maxDataSz) {
            chunk_sz = (uint32_t)rc;
        #ifdef DEBUG_WOLFTPM
            printf("Firmware data chunk offset %u\n", offset);
        #endif

            rc = TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_UPDATE,
                data, (uint16_t)chunk_sz, NULL, NULL);
            offset += chunk_sz;
        }
        else if (rc == 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Firmware data done\n");
        #endif
        }
        else {
        #ifdef DEBUG_WOLFTPM
            printf("Firmware data callback error! %d\n", rc);
        #endif
            if (rc > 0) {
                rc = BUFFER_E;
            }
        }
    } while (rc == TPM_RC_SUCCESS && chunk_sz > 0U);
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("Firmware upgrade data failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

static int tpm2_ifx12_firmware_final(WOLFTPM2_DEV* dev)
{
    int rc;
    uint8_t cmd[1];
    uint16_t respSz = 0;

    (void)dev;
    cmd[0] = 0;
    rc = TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_COMPLETE,
        cmd, (uint16_t)sizeof(cmd), NULL, &respSz);
    if (rc == TPM_RC_SUCCESS && respSz != 0U) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == TPM_RC_SUCCESS) {
        /* Give the TPM time to activate the new firmware. It answers
         * TPM_RC_REBOOT until it is reset. */
        XSLEEP_MS(IFX12_COMPLETE_WAIT_MS);

    #if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_SWTPM) && \
        !defined(WOLFTPM_OPTEE) && !defined(WOLFTPM_WINAPI) && \
        !defined(WOLFTPM_PIKEOS) && !defined(WOLFTPM_USER_TRANSPORT)
        /* The TPM left the boot loader, so request locality again or the
         * next command waits out the TIS timeout */
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        if (dev->ctx.fd < 0) { /* Only needed for SPI path */
            rc = TPM2_ChipStartup(&dev->ctx, 10);
        }
    #else
        rc = TPM2_ChipStartup(&dev->ctx, 10);
    #endif
    #endif
    }
#ifdef DEBUG_WOLFTPM
    else {
        printf("Firmware complete failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

/* The policy parameter block starts with a tag (2), a version (2) and the
 * size of the rest (2). An image for a part that shares its firmware with
 * another model (SLI9670 and SLM9670) names the part after the block, and the
 * TPM does not check that, so compare it with the vendor string here. */
#define IFX12_BLOCK_HDR_SZ      6U
static int tpm2_ifx12_manifest_model(WOLFTPM2_DEV* dev,
    const uint8_t* manifest, uint32_t* manifest_sz)
{
    int rc = TPM_RC_SUCCESS;
    WOLFTPM2_CAPS caps;
    uint32_t blockSz, modelSz;

    if (manifest == NULL || *manifest_sz < IFX12_BLOCK_HDR_SZ) {
        return BAD_FUNC_ARG;
    }
    blockSz = IFX12_BLOCK_HDR_SZ +
        (((uint32_t)manifest[4] << 8) | (uint32_t)manifest[5]);
    if (blockSz > *manifest_sz) {
        return BUFFER_E;
    }
    modelSz = *manifest_sz - blockSz;
    while (modelSz > 0U && manifest[blockSz + modelSz - 1U] == 0U) {
        modelSz--;
    }
    *manifest_sz = blockSz;

    rc = wolfTPM2_GetCapabilities(dev, &caps);
    if (rc == TPM_RC_SUCCESS && modelSz == 0U) {
        /* a part that shares its firmware only takes an image that names it */
        if (XSTRNCMP(caps.vendorStr, "SLI9670", 7) == 0 ||
                XSTRNCMP(caps.vendorStr, "SLM9670", 7) == 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Firmware does not name the part, the TPM is %s\n",
                caps.vendorStr);
        #endif
            rc = BAD_FUNC_ARG;
        }
    }
    /* the vendor string can go on after the name, as in "SLB9670 FIPS" */
    else if (rc == TPM_RC_SUCCESS && (XSTRLEN(caps.vendorStr) < modelSz ||
            XSTRNCMP(caps.vendorStr, (const char*)&manifest[blockSz],
                modelSz) != 0 ||
            (caps.vendorStr[modelSz] != '\0' &&
             caps.vendorStr[modelSz] != ' '))) {
    #ifdef DEBUG_WOLFTPM
        printf("Firmware is for %.*s, the TPM is %s\n", (int)modelSz,
            (const char*)&manifest[blockSz], caps.vendorStr);
    #endif
        rc = BAD_FUNC_ARG;
    }
    else {
        /* nothing to do */
    }
    return rc;
}

/* The manifest is the signed policy parameter block from the firmware image.
 * A TPM found in the boot loader resumes with the data, which must come from
 * the same image the interrupted update used. */
static int tpm2_ifx12_firmware_upgrade(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession)
{
    int rc;
    TPM2_IFX_FU_INFO info;
    int tries;

    if (dev == NULL || cb == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = tpm2_ifx12_info_cap(&info);
    if (rc == TPM_RC_SUCCESS) {
        /* normal TPM 2.0 mode: check the limits before the start command,
         * which uses up one of the remaining field upgrades */
        if (info.fwCounter == 0U) {
        #ifdef DEBUG_WOLFTPM
            printf("No firmware updates remaining\n");
        #endif
            rc = TPM_RC_FAILURE;
        }
        else if (info.maxDataSz == 0U) {
            rc = BUFFER_E;
        }
        else {
            /* nothing to do */
        }
        if (rc == TPM_RC_SUCCESS) {
            rc = tpm2_ifx12_manifest_model(dev, manifest, &manifest_sz);
        }
        if (rc == TPM_RC_SUCCESS && startSession == NULL) {
            rc = tpm2_ifx_firmware_enable_policy(dev);
        }
        if (rc == TPM_RC_SUCCESS) {
            rc = tpm2_ifx12_firmware_start(dev, manifest, manifest_sz,
                startSession);
        }
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
    }

    for (tries = 0; tries < IFX12_START_RETRIES; tries++) {
        rc = TPM2_IFX_FieldUpgradeInfo12(&info);
        if (rc == TPM_RC_SUCCESS &&
                info.status == TPM_IFX_FU_STATUS_BOOTLOADER) {
            break;
        }
        XSLEEP_MS(IFX12_START_RETRY_MS);
    }
    if (rc == TPM_RC_SUCCESS && info.status != TPM_IFX_FU_STATUS_BOOTLOADER) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == TPM_RC_SUCCESS && info.maxDataSz == 0U) {
        rc = BUFFER_E;
    }
    if (rc == TPM_RC_SUCCESS && (int)info.maxDataSz > IFX12_MAX_CHUNK_SZ) {
        info.maxDataSz = IFX12_MAX_CHUNK_SZ;
    }
#ifdef DEBUG_WOLFTPM
    if (rc == TPM_RC_SUCCESS) {
        printf("Firmware boot loader active, max data %u, updates left %u\n",
            info.maxDataSz, info.fwCounter);
    }
#endif
    if (rc == TPM_RC_SUCCESS) {
        rc = tpm2_ifx12_firmware_data(info.maxDataSz, cb, cb_ctx);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = tpm2_ifx12_firmware_final(dev);
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("Firmware update failed 0x%x: %s\n", rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

#endif /* WOLFTPM_IFX_FW_UPGRADE_TPM12 */

#ifdef WOLFTPM_IFX_FW_UPGRADE

static int tpm2_ifx_firmware_start(WOLFTPM2_DEV* dev, TPM_ALG_ID hashAlg,
    uint8_t* manifest_hash, uint32_t manifest_hash_sz,
    WOLFTPM2_SESSION* startSession)
{
    int rc;
    WOLFTPM2_SESSION tpmSession;
    TPM_HANDLE sessionHandle = TPM_RH_NULL;
    int ownSession = 0;

    if (dev == NULL || manifest_hash == NULL || manifest_hash_sz == 0U ||
            manifest_hash_sz > (uint32_t)TPM_SHA512_DIGEST_SIZE) {
        return BAD_FUNC_ARG;
    }
    if (manifest_hash_sz != (uint32_t)TPM2_GetHashDigestSize(hashAlg)) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(&tpmSession, 0, sizeof(tpmSession));

    if (startSession != NULL) {
        /* Caller has already satisfied the platform policy on this session */
        sessionHandle = startSession->handle.hndl;
        rc = TPM_RC_SUCCESS;
    }
    else {
        /* Default: internal policy session asserting the firmware start
         * command code, matching the policy installed on the platform
         * hierarchy by tpm2_ifx_firmware_enable_policy */
        rc = wolfTPM2_StartSession(dev, &tpmSession, NULL, NULL,
            TPM_SE_POLICY, TPM_ALG_NULL);
        if (rc == TPM_RC_SUCCESS) {
            ownSession = 1;
            sessionHandle = tpmSession.handle.hndl;
            rc = wolfTPM2_PolicyCommandCode(dev, &tpmSession,
                TPM_CC_FieldUpgradeStartVendor);
        }
    }

    if (rc == TPM_RC_SUCCESS) {
        /* build command for manifest header */
        uint16_t val16;
        /* max cmd: type (1) + data sz (2) + hash alg (2) + max digest (64) */
        uint8_t cmd[1 + 2 + 2 + TPM_SHA512_DIGEST_SIZE];
        cmd[0] = 0x01; /* type */
        val16 = be16_to_cpu((UINT16)(manifest_hash_sz + 2U));
        (void)XMEMCPY(&cmd[1], &val16, sizeof(val16)); /* data size */
        val16 = be16_to_cpu(hashAlg);
        (void)XMEMCPY(&cmd[3], &val16, sizeof(val16)); /* hash algorithm */
        (void)XMEMCPY(&cmd[5], manifest_hash, manifest_hash_sz);

        rc = TPM2_IFX_FieldUpgradeStart(sessionHandle,
            cmd, 5U + manifest_hash_sz);
    }

    if (rc == TPM_RC_SUCCESS) {
        /* The TPM consumed the session entering firmware upgrade mode; mark a
         * caller-supplied session as released so the caller does not flush it */
        if (startSession != NULL) {
            startSession->handle.hndl = TPM_RH_NULL;
        }

        /* delay to give the TPM time to switch modes */
        XSLEEP_MS(300);
        /* it is not required to release session handle,
         * since TPM reset into firmware upgrade mode */

    #if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_SWTPM) && \
        !defined(WOLFTPM_OPTEE) && !defined(WOLFTPM_WINAPI) && \
        !defined(WOLFTPM_PIKEOS) && !defined(WOLFTPM_USER_TRANSPORT)
        /* Do chip startup and request locality again */
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        if (dev->ctx.fd < 0) { /* Only needed for SPI path */
            rc = TPM2_ChipStartup(&dev->ctx, 10);
        }
    #else
        rc = TPM2_ChipStartup(&dev->ctx, 10);
    #endif
    #endif
    }
    else if (ownSession != 0) {
        /* only release a session we started ourselves */
        (void)wolfTPM2_UnloadHandle(dev, &tpmSession.handle);
    }
    else {
        /* nothing to do */
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("Firmware upgrade start failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

static int tpm2_ifx_firmware_manifest(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz)
{
    int rc = TPM_RC_FAILURE;
    uint32_t offset, chunk_sz;
    uint8_t state; /* 1=start, 2=more, 0=done */

    (void)dev;
    for (offset = 0; offset < manifest_sz; offset += chunk_sz) {
        /* max cmd: type (1) + chunk sz (2) + max chunk (1024) */
        uint8_t cmd[1 + 2 + IFX_FW_MAX_CHUNK_SZ];
        uint16_t val16;

        chunk_sz = manifest_sz - offset;
        if (chunk_sz > (uint32_t)IFX_FW_MAX_CHUNK_SZ) {
            chunk_sz = IFX_FW_MAX_CHUNK_SZ;
            state = (offset == 0U) ? 1U : 2U;
        }
        else {
            state = 0;
        }
    #ifdef DEBUG_WOLFTPM
        printf("Firmware manifest chunk %u offset (%u / %u), state %d\n",
            chunk_sz, offset, manifest_sz, state);
    #endif

        cmd[0] = state;
        val16 = be16_to_cpu((UINT16)chunk_sz);
        (void)XMEMCPY(&cmd[1], &val16, sizeof(val16)); /* chunk size */
        (void)XMEMCPY(&cmd[3], &manifest[offset], chunk_sz);

        rc = TPM2_IFX_FieldUpgradeCommand(TPM_CC_FieldUpgradeManifestVendor,
            cmd, 3U + chunk_sz);
        if (rc != TPM_RC_SUCCESS) {
            break;
        }
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("Firmware upgrade manifest failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

static int tpm2_ifx_firmware_data(WOLFTPM2_DEV* dev,
    wolfTPM2FwDataCb cb, void* cb_ctx)
{
    int rc;
    uint32_t offset, chunk_sz;
    uint8_t cmd[2 + IFX_FW_MAX_CHUNK_SZ];
    uint16_t val16;

    (void)dev;
    offset = 0;
    do {
        chunk_sz = 0;
        (void)XMEMSET(cmd, 0, sizeof(cmd));

        /* get chunk */
        rc = cb(&cmd[2], IFX_FW_MAX_CHUNK_SZ, offset, cb_ctx);
        if (rc > 0 && rc <= IFX_FW_MAX_CHUNK_SZ) {
            chunk_sz = (uint32_t)rc;
        #ifdef DEBUG_WOLFTPM
            printf("Firmware data chunk offset %u\n", offset);
        #endif

            val16 = be16_to_cpu((UINT16)chunk_sz);
            (void)XMEMCPY(&cmd[0], &val16, sizeof(val16)); /* chunk size */

            rc = TPM2_IFX_FieldUpgradeCommand(TPM_CC_FieldUpgradeDataVendor,
                cmd, 2U + chunk_sz);
            offset += chunk_sz;
        }
        else if (rc == 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Firmware data done\n");
        #endif
        }
        else {
        #ifdef DEBUG_WOLFTPM
            printf("Firmware data callback error! %d\n", rc);
        #endif
        }
    } while (rc == TPM_RC_SUCCESS && chunk_sz > 0U);

    if (rc == TPM_RC_SUCCESS) {
        /* Give the TPM time to start the new firmware */
        XSLEEP_MS(300);

    #if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_SWTPM) && \
        !defined(WOLFTPM_OPTEE) && !defined(WOLFTPM_WINAPI) && \
        !defined(WOLFTPM_PIKEOS) && !defined(WOLFTPM_USER_TRANSPORT)
        /* Do chip startup and request locality again */
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        if (dev->ctx.fd < 0) { /* Only needed for SPI path */
            rc = TPM2_ChipStartup(&dev->ctx, 10);
        }
    #else
        rc = TPM2_ChipStartup(&dev->ctx, 10);
    #endif
    #endif
    }
#ifdef DEBUG_WOLFTPM
    else {
        printf("Firmware upgrade data failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

static int tpm2_ifx_firmware_final(WOLFTPM2_DEV* dev)
{
    int rc;
    uint8_t cmd[2];
    uint16_t val16;

    (void)dev;

    val16 = 0;
    (void)XMEMCPY(&cmd[0], &val16, sizeof(val16)); /* data size */

    rc = TPM2_IFX_FieldUpgradeCommand(TPM_CC_FieldUpgradeFinalizeVendor,
        cmd, (word32)sizeof(cmd));
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("Firmware finalize failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

#endif /* WOLFTPM_IFX_FW_UPGRADE */

/* Public Firmware Upgrade APIs - routes to appropriate vendor implementation
 * Available when any firmware upgrade vendor support is enabled */
#if (defined(WOLFTPM_IFX_FW_UPGRADE) || \
     defined(WOLFTPM_IFX_FW_UPGRADE_TPM12) || \
     defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT))

/* Forward declarations for vendor-specific firmware functions */
#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
static int tpm2_st33_firmware_upgrade_hash(WOLFTPM2_DEV* dev, TPM_ALG_ID hashAlg,
    uint8_t* manifest_hash, uint32_t manifest_hash_sz,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession);
static int tpm2_st33_firmware_cancel(WOLFTPM2_DEV* dev);
#endif

int wolfTPM2_FirmwareUpgradeHash(WOLFTPM2_DEV* dev, TPM_ALG_ID hashAlg,
    uint8_t* manifest_hash, uint32_t manifest_hash_sz,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx)
{
    /* Default behavior: library-managed platform authorization */
    return wolfTPM2_FirmwareUpgradeHash_ex(dev, hashAlg,
        manifest_hash, manifest_hash_sz, manifest, manifest_sz,
        cb, cb_ctx, NULL);
}

int wolfTPM2_FirmwareUpgradeHash_ex(WOLFTPM2_DEV* dev, TPM_ALG_ID hashAlg,
    uint8_t* manifest_hash, uint32_t manifest_hash_sz,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession)
{
    int rc;
    WOLFTPM2_CAPS caps;

    /* Check the caller session before any TPM traffic, so an unsupported
     * session is reported without leaving the TPM in a partial state */
    rc = tpm2_firmware_check_session(startSession);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

#ifdef WOLFTPM_IFX_FW_UPGRADE_TPM12
    /* The boot loader does not answer TPM2_GetCapability, so route on the
     * TIS vendor id first. The start command carries the manifest itself,
     * which leaves the manifest hash unused. */
    (void)hashAlg;
    (void)manifest_hash;
    (void)manifest_hash_sz;
    if (TPM2_GetVendorID() == TPM_VENDOR_INFINEON) {
        return tpm2_ifx12_firmware_upgrade(dev, manifest, manifest_sz,
            cb, cb_ctx, startSession);
    }
#endif

    /* Get capabilities to determine manufacturer */
    rc = wolfTPM2_GetCapabilities(dev, &caps);
#ifdef WOLFTPM_IFX_FW_UPGRADE_TPM12
    if (rc != TPM_RC_SUCCESS) {
        if (tpm2_ifx12_in_bootloader() != 0) {
            return tpm2_ifx12_firmware_upgrade(dev, manifest, manifest_sz,
                cb, cb_ctx, startSession);
        }
    }
#endif
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

#ifdef WOLFTPM_IFX_FW_UPGRADE_TPM12
    /* transports that do not read the TIS vendor id */
    if (caps.mfg == TPM_MFG_INFINEON) {
        return tpm2_ifx12_firmware_upgrade(dev, manifest, manifest_sz,
            cb, cb_ctx, startSession);
    }
#endif

#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
    if (caps.mfg == TPM_MFG_STM) {
        /* Route to ST33 firmware update - LMS vs non-LMS is
         * auto-detected from manifest size */
        return tpm2_st33_firmware_upgrade_hash(dev, hashAlg,
            manifest_hash, manifest_hash_sz,
            manifest, manifest_sz,
            cb, cb_ctx, startSession);
    }
#endif

#ifdef WOLFTPM_IFX_FW_UPGRADE
    if (caps.mfg == TPM_MFG_INFINEON) {
        /* Route to Infineon firmware update implementation */
        /* check the operational mode */
        if (caps.opMode == 0x03U) {
            /* firmware update is done, just needs finalized and TPM reset */
        #ifdef DEBUG_WOLFTPM
            printf("Firmware update done, finalizing\n");
        #endif
            return tpm2_ifx_firmware_final(dev);
        }
        if (caps.opMode == 0x00U) {
            /* Ensure rc is assigned in this scope regardless of the branch
             * below (the caller-session path does not call enable_policy). */
            rc = TPM_RC_SUCCESS;
            /* When the caller supplies a session it must already satisfy the
             * platform authPolicy, so do not overwrite the platform primary
             * policy - only manage it for the library-default path */
            if (startSession == NULL) {
                rc = tpm2_ifx_firmware_enable_policy(dev);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = tpm2_ifx_firmware_start(dev, hashAlg,
                    manifest_hash, manifest_hash_sz, startSession);
            }
        }
        if (rc == TPM_RC_SUCCESS) {
            rc = tpm2_ifx_firmware_manifest(dev, manifest, manifest_sz);
        }
        if (rc == TPM_RC_SUCCESS) {
            rc = tpm2_ifx_firmware_data(dev, cb, cb_ctx);
        }
        if (rc == TPM_RC_SUCCESS) {
            rc = tpm2_ifx_firmware_final(dev);
        }
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("Firmware update failed 0x%x: %s\n",
                rc, TPM2_GetRCString(rc));
        }
    #endif
        return rc;
    }
#endif

    /* Unsupported manufacturer */
#ifdef DEBUG_WOLFTPM
    printf("Firmware update not supported for manufacturer %d\n", caps.mfg);
#endif
    return TPM_RC_COMMAND_CODE;
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
int wolfTPM2_FirmwareUpgrade_ex(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession)
{
#ifdef WOLFSSL_SHA384
    int rc;
    uint8_t manifest_hash[TPM_SHA384_DIGEST_SIZE];

    /* hash the manifest */
    rc = wc_Sha384Hash(manifest, manifest_sz, manifest_hash);
    if (rc == 0) {
        rc = wolfTPM2_FirmwareUpgradeHash_ex(dev, TPM_ALG_SHA384,
            manifest_hash, (uint32_t)sizeof(manifest_hash),
            manifest, manifest_sz, cb, cb_ctx, startSession);
    }
    return rc;
#else
    (void)dev; (void)manifest; (void)manifest_sz;
    (void)cb; (void)cb_ctx; (void)startSession;
    return NOT_COMPILED_IN;
#endif
}

int wolfTPM2_FirmwareUpgrade(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx)
{
    /* Default behavior: library-managed platform authorization */
    return wolfTPM2_FirmwareUpgrade_ex(dev, manifest, manifest_sz,
        cb, cb_ctx, NULL);
}
#endif

int wolfTPM2_FirmwareUpgradeRecover_ex(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession)
{
    uint8_t manifest_hash[TPM_SHA384_DIGEST_SIZE];

    /* recovery mode manifest hash is all 0x3C */
    (void)XMEMSET(manifest_hash, 0x3C, sizeof(manifest_hash));

    return wolfTPM2_FirmwareUpgradeHash_ex(dev, TPM_ALG_SHA384,
            manifest_hash, (uint32_t)sizeof(manifest_hash),
            manifest, manifest_sz, cb, cb_ctx, startSession);
}

int wolfTPM2_FirmwareUpgradeRecover(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx)
{
    /* Default behavior: library-managed platform authorization */
    return wolfTPM2_FirmwareUpgradeRecover_ex(dev, manifest, manifest_sz,
        cb, cb_ctx, NULL);
}

/* terminate a firmware update */
int wolfTPM2_FirmwareUpgradeCancel(WOLFTPM2_DEV* dev)
{
    int rc;
    WOLFTPM2_CAPS caps;

    /* Get capabilities to determine manufacturer */
    rc = wolfTPM2_GetCapabilities(dev, &caps);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
    if (caps.mfg == TPM_MFG_STM) {
        /* Route to ST33 firmware cancel */
        return tpm2_st33_firmware_cancel(dev);
    }
#endif

#ifdef WOLFTPM_IFX_FW_UPGRADE
    if (caps.mfg == TPM_MFG_INFINEON) {
        /* Route to Infineon firmware cancel */
        uint8_t cmd[2];
        uint16_t val16;

        val16 = 0; /* data size */
        (void)XMEMCPY(&cmd[0], &val16, sizeof(val16));

        rc = TPM2_IFX_FieldUpgradeCommand(TPM_CC_FieldUpgradeAbandonVendor,
            cmd, (word32)sizeof(cmd));
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("Firmware abandon failed 0x%x: %s\n",
                rc, TPM2_GetRCString(rc));
        }
    #endif
        return rc;
    }
#endif

    /* Unsupported manufacturer */
#ifdef DEBUG_WOLFTPM
    printf("Firmware cancel not supported for manufacturer %d\n", caps.mfg);
#endif
    return TPM_RC_COMMAND_CODE;
}

#endif /* WOLFTPM_IFX_FW_UPGRADE || WOLFTPM_IFX_FW_UPGRADE_TPM12 ||
        * WOLFTPM_ST33 || WOLFTPM_AUTODETECT */

#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)

/* Maximum size of firmware chunks for ST33 */
#define ST33_FW_MAX_CHUNK_SZ 2048U /* Must be large enough for firmware blobs */

/* The manifest format follows the silicon family, which the firmware major
 * version identifies. ST33TPHF2X (majors 1, 2 and the older 74 line) signs
 * with SHA-256 + RSA-PSS; ST33KTPM (majors 9 and 10) signs with ECDSA P-384,
 * and from minor 512 with LMS. A major outside both lists is unknown and no
 * size is asserted for it, rather than guessing an upgrade into a rejection. */
#define ST33_FW_FAMILY_UNKNOWN 0
#define ST33_FW_FAMILY_TPHF2X  1
#define ST33_FW_FAMILY_KTPM    2
#define ST33_FW_VERSION_LMS_REQUIRED 512U

static int tpm2_st33_family(word16 fwVerMajor)
{
    int family = ST33_FW_FAMILY_UNKNOWN;

    switch (fwVerMajor) {
        case 1:  /* ST33TPHF2X, SPI firmware line */
        case 2:  /* ST33TPHF2X, I2C firmware line */
        case 74: /* ST33TPHF2X, older line both buses (74.8 SPI, 74.9 I2C) */
            family = ST33_FW_FAMILY_TPHF2X;
            break;
        case 9:  /* ST33KTPM2X */
        case 10: /* ST33KTPM2A */
            family = ST33_FW_FAMILY_KTPM;
            break;
        /* Uncharacterized majors stay unknown so no size or family rule is
         * asserted against them, even ones the tool can name */
        default:
            /* no other value is handled */
            break;
    }
    return family;
}

/* ST33 manifest (blob0) sizes determine firmware format. The manifest is a
 * 33 byte fixed header followed by the firmware digest and the signature over
 * it, so its size follows the algorithms that generation signs with. */
/* gen 1: SHA-256 + RSAPSS-2048 */
#define ST33_MANIFEST_SIZE_NON_LMS_RSA 321U
/* gen 9 below 512: SHA-384 + ECDSA P-384 */
#define ST33_MANIFEST_SIZE_NON_LMS     177U
/* gen 9 at 512 and above: embedded LMS signature */
#define ST33_MANIFEST_SIZE_LMS         2697U

/* Manifest size the running firmware expects for its next update. Returns 0
 * when the family is unknown, meaning no size can be asserted. */
static uint32_t tpm2_st33_expected_manifest_sz(const WOLFTPM2_CAPS* caps)
{
    uint32_t manifestSz = 0;

    switch (tpm2_st33_family(caps->fwVerMajor)) {
        case ST33_FW_FAMILY_TPHF2X:
            manifestSz = ST33_MANIFEST_SIZE_NON_LMS_RSA;
            break;
        case ST33_FW_FAMILY_KTPM:
            if (caps->fwVerMinor < ST33_FW_VERSION_LMS_REQUIRED) {
                manifestSz = ST33_MANIFEST_SIZE_NON_LMS;
            }
            else {
                manifestSz = ST33_MANIFEST_SIZE_LMS;
            }
            break;
        default:
            /* no other value is handled */
            break;
    }
    return manifestSz;
}

/* Target firmware version carried in the manifest (blob0) header. The header
 * opens with a zero byte followed by the version the image upgrades to, laid
 * out exactly like TPM_PT_FIRMWARE_VERSION_1: UINT16 major then UINT16 minor,
 * big endian (for example 00 | 00 02 02 00 for 2.512). */
#define ST33_MANIFEST_VERSION_OFFSET 1U

int wolfTPM2_ST33_ManifestVersion(const uint8_t* manifest,
    uint32_t manifest_sz, word16* major, word16* minor)
{
    const uint8_t* ver;

    if (manifest == NULL ||
            manifest_sz < ST33_MANIFEST_VERSION_OFFSET + 4U) {
        return BAD_FUNC_ARG;
    }
    ver = &manifest[ST33_MANIFEST_VERSION_OFFSET];
    if (major != NULL) {
        *major = (word16)(((word16)ver[0] << 8) | ver[1]);
    }
    if (minor != NULL) {
        *minor = (word16)(((word16)ver[2] << 8) | ver[3]);
    }
    return TPM_RC_SUCCESS;
}

/* ST33 implements the field upgrade with one of two command code pairs and
 * the wrong one is answered with TPM_RC_COMMAND_CODE. This mirrors the
 * selection in ST's reference tool (TPM_FU_STM_V1.py), which uses the
 * standard TPM command codes when the running firmware minor version is
 * below 256, or when the image targets firmware generation 2, and the
 * ST33KTPM vendor codes otherwise. Exposed so the example tool and the unit
 * tests exercise the same implementation the library sends from. It is only
 * a fallback: wolfTPM2_ST33_GetFwUpgradeCommands asks the TPM first, as the
 * heuristic does not hold on every firmware line (an ST33KTPMQ at 11.1
 * implements only the vendor pair despite a minor version below 256). */
#define ST33_FW_VERSION_STD_CC_MINOR 256U
#define ST33_FW_GENERATION_STD_CC    2U

int wolfTPM2_ST33_FwUpgradeCommands(word16 fwVerMinor, int haveFwVer,
    word16 manifestMajor, TPM_CC* ccStart, TPM_CC* ccData)
{
    int useStd = 0;

    if (ccStart == NULL || ccData == NULL) {
        return BAD_FUNC_ARG;
    }
    if (manifestMajor == ST33_FW_GENERATION_STD_CC ||
            (haveFwVer != 0 && fwVerMinor < ST33_FW_VERSION_STD_CC_MINOR)) {
        useStd = 1;
    }
    if (useStd != 0) {
        *ccStart = TPM_CC_FieldUpgradeStart;
        *ccData  = TPM_CC_FieldUpgradeData;
    }
    else {
        *ccStart = TPM_CC_FieldUpgradeStartVendor_ST33;
        *ccData  = TPM_CC_FieldUpgradeDataVendor_ST33;
    }
    return TPM_RC_SUCCESS;
}

/* Report whether the TPM implements a command code. TPM_CAP_COMMANDS returns
 * commands with a code at or above the requested property, so a match at
 * index 0 of a single-property query means it is implemented. The attributes
 * carry the command index with the vendor bit separate, so the full code has
 * to be put back together before comparing. */
int wolfTPM2_ST33_CmdImplemented(TPM_CC cc, int* isImpl)
{
    int rc;
    GetCapability_In in;
    GetCapability_Out out;
    TPML_CCA* cmds;
    TPM_CC got;

    if (isImpl == NULL) {
        return BAD_FUNC_ARG;
    }
    *isImpl = 0;
    (void)XMEMSET(&in, 0, sizeof(in));
    (void)XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_COMMANDS;
    in.property = cc;
    in.propertyCount = 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
    /* capabilityData.data is a union - confirm the TPM answered with the
     * capability that was asked for before reading the command member */
    if (out.capabilityData.capability != TPM_CAP_COMMANDS) {
        return TPM_RC_VALUE;
    }
    cmds = &out.capabilityData.data.command;
    if (cmds->count > 0U) {
        got = (TPM_CC)(cmds->commandAttributes[0] & TPMA_CC_commandIndex);
        if ((cmds->commandAttributes[0] & TPMA_CC_V) != 0U) {
            got |= CC_VEND;
        }
        if (got == cc) {
            *isImpl = 1;
        }
    }
    return TPM_RC_SUCCESS;
}

/* Select the field upgrade command codes. The TPM's own command list is
 * authoritative, so ask it rather than infer: ST33 firmware lines do not
 * follow the version heuristic consistently (an ST33KTPMQ at 11.1 implements
 * only the vendor pair even though its minor version is below 256). Only the
 * start codes are queried, the data code always follows its start code.
 * wolfTPM2_ST33_FwUpgradeCommands decides when the TPM will not answer -
 * which is the case in firmware upgrade mode - or the answer is ambiguous.
 * Pass caps as NULL when the running firmware version is not known. */
int wolfTPM2_ST33_GetFwUpgradeCommands(const WOLFTPM2_CAPS* caps,
    word16 manifestMajor, TPM_CC* ccStart, TPM_CC* ccData, int* fromTpm)
{
    int vendorImpl = 0, stdImpl = 0;
    int rcVendor, rcStd;

    if (ccStart == NULL || ccData == NULL) {
        return BAD_FUNC_ARG;
    }
    if (fromTpm != NULL) {
        *fromTpm = 0;
    }

    /* caps NULL means the TPM is already in firmware upgrade mode, where it
     * accepts only FieldUpgradeData - any other command leaves that mode. No
     * capability query may be issued here, so the image decides alone. */
    if (caps == NULL) {
        return wolfTPM2_ST33_FwUpgradeCommands(0, 0, manifestMajor, ccStart,
            ccData);
    }

    rcVendor = wolfTPM2_ST33_CmdImplemented(TPM_CC_FieldUpgradeStartVendor_ST33,
        &vendorImpl);
    rcStd = wolfTPM2_ST33_CmdImplemented(TPM_CC_FieldUpgradeStart, &stdImpl);

    if (rcVendor == TPM_RC_SUCCESS && rcStd == TPM_RC_SUCCESS &&
            vendorImpl != stdImpl) {
        if (vendorImpl != 0) {
            *ccStart = TPM_CC_FieldUpgradeStartVendor_ST33;
            *ccData  = TPM_CC_FieldUpgradeDataVendor_ST33;
        }
        else {
            *ccStart = TPM_CC_FieldUpgradeStart;
            *ccData  = TPM_CC_FieldUpgradeData;
        }
        if (fromTpm != NULL) {
            *fromTpm = 1;
        }
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Field upgrade command codes from TPM_CAP_COMMANDS\n");
    #endif
        return TPM_RC_SUCCESS;
    }

#ifdef DEBUG_WOLFTPM
    /* A TPM that lists neither pair may simply not enumerate its vendor
     * commands, so the version rule still gets a turn rather than refusing
     * an image the part would have taken */
    if (rcVendor == TPM_RC_SUCCESS && rcStd == TPM_RC_SUCCESS &&
            !vendorImpl && !stdImpl) {
        printf("ST33 TPM lists neither field upgrade pair, using the "
            "firmware version rule\n");
    }
    else {
        printf("ST33 Field upgrade command set inconclusive (vendor rc 0x%x "
            "impl %d, standard rc 0x%x impl %d), using the firmware version "
            "rule\n", (unsigned int)rcVendor, vendorImpl, (unsigned int)rcStd,
            stdImpl);
    }
#endif
    return wolfTPM2_ST33_FwUpgradeCommands(caps->fwVerMinor, 1,
        manifestMajor, ccStart, ccData);
}

/* ST33 uses password auth (TPM_RS_PW) for firmware update, not policy */

/* Common firmware upgrade start function
 * Sends manifest (blob0) via FieldUpgradeStart
 * 300ms delay: ST reference implementation uses this delay to allow
 * TPM to switch modes after FieldUpgradeStart command */
static int tpm2_st33_firmware_start_common(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz, int is_lms, TPM_CC ccStart,
    WOLFTPM2_SESSION* startSession)
{
    int rc;
    TPM_HANDLE sessionHandle;

    (void)dev;

    /* By default ST33 uses password auth (TPM_RS_PW) for FieldUpgradeStart,
     * matching the ST reference implementation behavior. When the caller
     * supplies a session (for example a policy session that satisfies a
     * custom platform authPolicy), use it instead.
     * For LMS format, the manifest (blob0) already contains the embedded
     * LMS signature. Send the full manifest directly. */
    sessionHandle = (startSession != NULL) ?
        startSession->handle.hndl : (TPM_HANDLE)TPM_RS_PW;
    rc = TPM2_ST33_FieldUpgradeStart_ex(sessionHandle, ccStart, manifest,
        manifest_sz);

    if (rc == TPM_RC_SUCCESS) {
        /* The TPM consumed the session entering firmware upgrade mode; mark a
         * caller-supplied session as released so the caller does not flush it */
        if (startSession != NULL) {
            startSession->handle.hndl = TPM_RH_NULL;
        }

        /* 300ms delay: ST reference implementation uses this delay to allow
         * TPM to switch modes after FieldUpgradeStart command */
        XSLEEP_MS(300);

    #if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_SWTPM) && \
        !defined(WOLFTPM_OPTEE) && !defined(WOLFTPM_WINAPI) && \
        !defined(WOLFTPM_PIKEOS) && !defined(WOLFTPM_USER_TRANSPORT)
        /* Do chip startup and request locality again */
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        if (dev->ctx.fd < 0) { /* Only needed for SPI path */
            rc = TPM2_ChipStartup(&dev->ctx, 10);
        }
    #else
        rc = TPM2_ChipStartup(&dev->ctx, 10);
    #endif
    #endif
    }
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("ST33 Firmware upgrade start%s (cc 0x%08x) failed 0x%x: %s\n",
            is_lms ? " (LMS)" : "", (unsigned int)ccStart, rc,
            TPM2_GetRCString(rc));
    }
#else
    (void)is_lms;  /* Suppress unused parameter warning when DEBUG_WOLFTPM not defined */
#endif
    return rc;
}

/* Reads one blob from the callback and sends it to the TPM. Sets done at the
 * end of the data. */
static int tpm2_st33_send_blob(TPM_CC ccData, wolfTPM2FwDataCb cb,
    void* cb_ctx, uint8_t* blob_buf, uint32_t* offset, int* done)
{
    int rc;
    uint8_t blob_header[3];
    uint32_t blob_len;
    uint32_t blob_total;

    /* Read blob header: type (1 byte) + length (2 bytes big-endian) */
    rc = cb(blob_header, 3, *offset, cb_ctx);
    if (rc < 0) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Firmware data callback error %d at offset %u\n",
            rc, *offset);
    #endif
        return rc;
    }

    /* Check for end of data or end marker (type byte = 0) */
    if (rc == 0 || blob_header[0] == 0U) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Firmware data done at offset %u\n", *offset);
    #endif
        *done = 1;
        return TPM_RC_SUCCESS;
    }

    if (rc < 3) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Firmware data truncated at offset %u\n", *offset);
    #endif
        return BUFFER_E;
    }

    /* Parse blob length from bytes 1-2 (big-endian) */
    blob_len = ((uint32_t)blob_header[1] << 8) | blob_header[2];
    blob_total = blob_len + 3U; /* total blob size including header */

    if (blob_total > ST33_FW_MAX_CHUNK_SZ + 3U) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Blob too large: %u bytes at offset %u\n",
            blob_total, *offset);
    #endif
        return BUFFER_E;
    }

#ifdef DEBUG_WOLFTPM
    printf("ST33 Firmware blob offset %u, type 0x%02x, len %u\n",
        *offset, blob_header[0], blob_len);
#endif

    /* Read complete blob (header + data) */
    rc = cb(blob_buf, blob_total, *offset, cb_ctx);
    if (rc != (int)blob_total) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Failed to read blob data at offset %u\n", *offset);
    #endif
        if (rc >= 0) {
            rc = BUFFER_E;
        }
        return rc;
    }

    /* Send blob to TPM - blob is sent as-is per ST reference */
    rc = TPM2_ST33_FieldUpgradeCommand(ccData, blob_buf, blob_total);
    if (rc == TPM_RC_SUCCESS) {
        *offset += blob_total;
    }
#ifdef DEBUG_WOLFTPM
    else {
        printf("ST33 FieldUpgradeData failed at offset %u: 0x%x\n",
            *offset, rc);
    }
#endif
    return rc;
}

/* ST33 sends full manifest (blob0) directly in FieldUpgradeStart */

/* Send firmware data as blobs per ST reference implementation
 * Firmware data format (after blob0/manifest):
 * - Byte 0: blob type
 * - Bytes 1-2: blob data length (big-endian)
 * - Bytes 3+: blob data
 * Each blob is sent complete to the TPM via FieldUpgradeData command */
static int tpm2_st33_firmware_data(WOLFTPM2_DEV* dev, TPM_CC ccData,
    wolfTPM2FwDataCb cb, void* cb_ctx)
{
    int rc = TPM_RC_SUCCESS;
    int done = 0;
    uint32_t offset = 0;
    /* Holds the largest possible blob */
#ifdef WOLFTPM2_NO_HEAP
    uint8_t blob_buf[ST33_FW_MAX_CHUNK_SZ + 3U];
#else
    uint8_t* blob_buf;
#endif

    (void)dev;

#ifndef WOLFTPM2_NO_HEAP
    blob_buf = (uint8_t*)XMALLOC(ST33_FW_MAX_CHUNK_SZ + 3U, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (blob_buf == NULL) {
        return MEMORY_E;
    }
#endif

    while (rc == TPM_RC_SUCCESS && done == 0) {
        rc = tpm2_st33_send_blob(ccData, cb, cb_ctx, blob_buf, &offset, &done);
    }

#ifndef WOLFTPM2_NO_HEAP
    XFREE(blob_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    if (rc == TPM_RC_SUCCESS) {
        /* 300ms delay: ST reference implementation uses this delay to allow
         * TPM to process firmware data blobs */
        XSLEEP_MS(300);

    #if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_SWTPM) && \
        !defined(WOLFTPM_OPTEE) && !defined(WOLFTPM_WINAPI) && \
        !defined(WOLFTPM_PIKEOS) && !defined(WOLFTPM_USER_TRANSPORT)
        /* Do chip startup and request locality again */
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        if (dev->ctx.fd < 0) { /* Only needed for SPI path */
            rc = TPM2_ChipStartup(&dev->ctx, 10);
        }
    #else
        rc = TPM2_ChipStartup(&dev->ctx, 10);
    #endif
    #endif
    }
#ifdef DEBUG_WOLFTPM
    else {
        printf("ST33 Firmware upgrade data failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}


/* Main ST33 firmware upgrade function. The manifest size selects the format
 * and must match what the running firmware generation expects:
 * - 321 bytes:  Non-LMS, generation 1 (e.g. 1.257, 1.771)
 * - 177 bytes:  Non-LMS, generation 9 below 512 (e.g. 9.257)
 * - 2697 bytes: LMS, generation 9 at 512 and above
 */
static int tpm2_st33_firmware_upgrade_hash(WOLFTPM2_DEV* dev, TPM_ALG_ID hashAlg,
    uint8_t* manifest_hash, uint32_t manifest_hash_sz,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession)
{
    int rc;
    WOLFTPM2_CAPS caps;
    int is_lms;
    uint32_t expected_sz;
    word16 manifestMajor = 0, manifestMinor = 0;
    TPM_CC ccStart, ccData;

    /* ST33 sends full manifest directly, not hash */
    (void)hashAlg;
    (void)manifest_hash;
    (void)manifest_hash_sz;

    /* Auto-detect LMS format from manifest size */
    if (manifest_sz == ST33_MANIFEST_SIZE_LMS) {
        is_lms = 1;
    }
    else if (manifest_sz == ST33_MANIFEST_SIZE_NON_LMS ||
             manifest_sz == ST33_MANIFEST_SIZE_NON_LMS_RSA) {
        is_lms = 0;
    }
    else {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Error: Invalid manifest size %u (expected %u or %u "
            "for non-LMS or %u for LMS)\n", manifest_sz,
            ST33_MANIFEST_SIZE_NON_LMS_RSA, ST33_MANIFEST_SIZE_NON_LMS,
            ST33_MANIFEST_SIZE_LMS);
    #endif
        return BAD_FUNC_ARG;
    }

    /* Get capabilities to check firmware version */
    rc = wolfTPM2_GetCapabilities(dev, &caps);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 GetCapabilities failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    #endif
        return rc;
    }

    rc = wolfTPM2_ST33_ManifestVersion(manifest, manifest_sz, &manifestMajor,
        &manifestMinor);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Error: manifest too small to hold a version header\n");
    #endif
        return rc;
    }
    rc = wolfTPM2_ST33_GetFwUpgradeCommands(&caps, manifestMajor, &ccStart,
        &ccData, NULL);
    if (rc != TPM_RC_SUCCESS) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Could not select field upgrade command codes 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    #endif
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("ST33 Firmware version: Major=%u, Minor=%u, Vendor=0x%x\n",
        caps.fwVerMajor, caps.fwVerMinor, caps.fwVerVendor);
    printf("ST33 Manifest size: %u bytes, format: %s, targets %u.%u\n",
        manifest_sz, is_lms ? "LMS" : "non-LMS", manifestMajor, manifestMinor);
    printf("ST33 Field upgrade command codes: start 0x%08x, data 0x%08x\n",
        (unsigned int)ccStart, (unsigned int)ccData);
#endif

    /* Validate the manifest matches what this firmware generation expects */
    expected_sz = tpm2_st33_expected_manifest_sz(&caps);
    if (expected_sz != 0U && manifest_sz != expected_sz) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Error: manifest size %u does not match the %u bytes "
            "firmware %u.%u expects\n", manifest_sz, expected_sz,
            caps.fwVerMajor, caps.fwVerMinor);
    #endif
        return BAD_FUNC_ARG;
    }

    /* The manifest carries the firmware line it upgrades. Within a family a
     * version jump is normal and expected - an ST33TPHF2X goes 74.9 to 2.512 -
     * so only an image from a different silicon family is refused. The TPM
     * would otherwise report that as a signature or command code failure. */
    if (tpm2_st33_family(manifestMajor) != ST33_FW_FAMILY_UNKNOWN &&
            tpm2_st33_family(caps.fwVerMajor) != ST33_FW_FAMILY_UNKNOWN &&
            tpm2_st33_family(manifestMajor) !=
                tpm2_st33_family(caps.fwVerMajor)) {
    #ifdef DEBUG_WOLFTPM
        printf("ST33 Error: firmware image targets %u.%u, a different part "
            "family than this TPM running %u.%u\n", manifestMajor,
            manifestMinor, caps.fwVerMajor, caps.fwVerMinor);
    #endif
        return BAD_FUNC_ARG;
    }

    /* Send manifest - the common function handles both LMS and non-LMS */
    rc = tpm2_st33_firmware_start_common(dev, manifest, manifest_sz, is_lms,
        ccStart, startSession);

    if (rc == TPM_RC_SUCCESS) {
        rc = tpm2_st33_firmware_data(dev, ccData, cb, cb_ctx);
    }
    /* Note: ST33 doesn't require a finalize command - the firmware update
     * is complete after all blobs are sent. The TPM will automatically
     * apply the update on next reset/power cycle. */
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("ST33 Firmware update failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

/* Cancel/abandon firmware upgrade */
static int tpm2_st33_firmware_cancel(WOLFTPM2_DEV* dev)
{
    int rc;
    uint8_t cmd[2];
    uint16_t val16;

    (void)dev;

    val16 = 0; /* data size */
    (void)XMEMCPY(&cmd[0], &val16, sizeof(val16));

    rc = TPM2_ST33_FieldUpgradeCommand(TPM_CC_FieldUpgradeAbandonVendor_ST33,
        cmd, (word32)sizeof(cmd));
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("ST33 Firmware abandon failed 0x%x: %s\n",
            rc, TPM2_GetRCString(rc));
    }
#endif
    return rc;
}

#endif /* WOLFTPM_ST33 || WOLFTPM_AUTODETECT */
#endif /* WOLFTPM_FIRMWARE_UPGRADE */

/******************************************************************************/
/* --- END Firmware Upgrade Support -- */
/******************************************************************************/

#endif /* !WOLFTPM2_NO_WRAPPER */
