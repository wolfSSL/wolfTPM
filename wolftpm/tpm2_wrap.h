/* tpm2_wrap.h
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

#ifndef WOLFTPM_TPM2_WRAP_H
#define WOLFTPM_TPM2_WRAP_H

#include <wolftpm/tpm2.h>
#ifdef WOLFTPM_SPDM
#include <wolftpm/tpm2_spdm.h>
#endif

#ifdef __cplusplus
    extern "C" {
#endif


typedef struct WOLFTPM2_HANDLE {
    TPM_HANDLE      hndl;
    TPM2B_AUTH      auth;
    TPMT_SYM_DEF    symmetric;
    TPM2B_NAME      name;

    /* bit-fields */
    unsigned int    policyPass : 1;
    unsigned int    policyAuth : 1; /* Handle requires policy auth */
    unsigned int    nameLoaded : 1; /* flag to indicate if "name" was loaded and computed */
    unsigned int    noSessionKey : 1; /* Session is not salted or bound, so it has no session key */
} WOLFTPM2_HANDLE;

#define TPM_SES_PWD 0xFF /* Session type for Password that fits in one byte */

typedef struct WOLFTPM2_SESSION {
    TPM_ST          type;         /* Trial, Policy or HMAC; or TPM_SES_PWD */
    WOLFTPM2_HANDLE handle;       /* Session handle from StartAuthSession */
    TPM2B_NONCE     nonceTPM;     /* Value from StartAuthSession */
    TPM2B_NONCE     nonceCaller;  /* Fresh nonce at each command */
    TPM2B_DIGEST    salt;         /* User defined */
    TPMI_ALG_HASH   authHash;
    TPMA_SESSION    sessionAttributes;
    TPM2B_AUTH*     bind;         /* pointer to bind auth password */
} WOLFTPM2_SESSION;

typedef struct WOLFTPM2_DEV {
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION session[MAX_SESSION_NUM];
#ifdef WOLFTPM_SPDM
    WOLFTPM2_SPDM_CTX  spdmCtxData;
    WOLFTPM2_SPDM_CTX* spdmCtx; /* NULL = not initialized */
#endif
} WOLFTPM2_DEV;

/* Public Key with Handle.
 *   Must have "handle" and "pub" as first members */
typedef struct WOLFTPM2_KEY {
    WOLFTPM2_HANDLE   handle;
    TPM2B_PUBLIC      pub;
} WOLFTPM2_KEY;

/* Primary Key - From TPM2_CreatePrimary that include creation hash and ticket.
 * WOLFTPM2_PKEY can be cast to WOLFTPM2_KEY.
 *   Must have "handle" and "pub" as first members */
typedef struct WOLFTPM2_PKEY {
    WOLFTPM2_HANDLE   handle;
    TPM2B_PUBLIC      pub;

    TPM2B_DIGEST      creationHash;
    TPMT_TK_CREATION  creationTicket;
} WOLFTPM2_PKEY;

/* Private/Public Key:
 * WOLFTPM2_KEYBLOB can be cast to WOLFTPM2_KEY
 * Must have "handle" and "pub" as first members */
typedef struct WOLFTPM2_KEYBLOB {
    WOLFTPM2_HANDLE   handle;
    TPM2B_PUBLIC      pub;
    TPM2B_PRIVATE     priv;
    /* Note: Member "name" moved to "handle.name" */
} WOLFTPM2_KEYBLOB;

typedef struct WOLFTPM2_HASH {
    WOLFTPM2_HANDLE handle;
} WOLFTPM2_HASH;

typedef struct WOLFTPM2_NV {
    WOLFTPM2_HANDLE handle;
    TPMA_NV attributes;
} WOLFTPM2_NV;

typedef struct WOLFTPM2_HMAC {
    WOLFTPM2_HASH   hash;
    WOLFTPM2_KEY    key;

    /* option bits */
    word16 hmacKeyLoaded:1;
    word16 hmacKeyKeep:1;
} WOLFTPM2_HMAC;

#ifdef WOLFTPM2_CERT_GEN
typedef struct WOLFTPM2_CSR {
    Cert req;
} WOLFTPM2_CSR;

#ifdef WOLFSSL_CERT_SIGN_CB
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Context structure for TPM-based certificate signing callback.

    This structure holds the TPM device and key references needed for the
    certificate signing callback (wc_SignCertCb). It is used internally by
    wolfTPM2_CSR_MakeAndSign_ex when using the callback-based signing approach.

    \sa wolfTPM2_CSR_MakeAndSign_ex
    \sa wc_SignCert_cb
*/
typedef struct TpmSignCbCtx {
    WOLFTPM2_DEV* dev;  /*!< Pointer to initialized TPM device */
    WOLFTPM2_KEY* key;  /*!< Pointer to TPM key used for signing */
} TpmSignCbCtx;
#endif /* WOLFSSL_CERT_SIGN_CB */
#endif /* WOLFTPM2_CERT_GEN */

/* buffer similar to TPM2B_MAX_BUFFER that can be used */
typedef struct WOLFTPM2_BUFFER {
    int size;
    byte buffer[MAX_DIGEST_BUFFER];
} WOLFTPM2_BUFFER;

typedef enum WOLFTPM2_MFG {
    TPM_MFG_UNKNOWN = 0,
    TPM_MFG_INFINEON,
    TPM_MFG_STM,
    TPM_MFG_MCHP,
    TPM_MFG_NUVOTON,
    TPM_MFG_NATIONTECH,
    TPM_MFG_SEALSQ,
    TPM_MFG_MSFT, /* Microsoft reference firmware TPM (e.g. OP-TEE fTPM TA) */
} WOLFTPM2_MFG;

typedef struct WOLFTPM2_CAPS {
    WOLFTPM2_MFG mfg;
    char mfgStr[4 + 1];
    char vendorStr[(4 * 4) + 1];
    word32 tpmType;
    word16 fwVerMajor;
    word16 fwVerMinor;
    word32 fwVerVendor;
#if defined(WOLFTPM_IFX_FW_UPGRADE) || defined(WOLFTPM_IFX_FW_UPGRADE_TPM12)
    word32 keyGroupId;
    word16 fwCounter;
    word16 fwCounterSame;
    byte   opMode;
#endif

    /* bits */
    word16 fips140_2 : 1; /* FIPS 140-2 mode (TPMA_MODES bit 0) */
    word16 cc_eal4   : 1; /* Common Criteria EAL4+ */
    word16 req_wait_state : 1; /* requires SPI wait state */
    word16 fips140_3 : 1; /* FIPS 140-3 mode (TPMA_MODES bit 1, spec v1.83+) */
#ifdef WOLFTPM_SPDM
    word32 acHandleCount;  /* Number of AC handles discovered */
    TPM_HANDLE acHandles[MAX_AC_HANDLES];  /* AC handles */
#endif
} WOLFTPM2_CAPS;


/* Wrapper API's to simplify TPM use */

/** @defgroup wolfTPM2_Wrappers wolfTPM2 Wrappers
 *
 * This module describes the rich API of wolfTPM called wrappers.
 *
 * wolfTPM wrappers are used in two main cases:
 * * Perform common TPM 2.0 tasks, like key generation and storage
 * * Perform complex TPM 2.0 tasks, like attestation and parameter encryption
 *
 * wolfTPM enables quick and rapid use of TPM 2.0 thanks to its many wrapper functions.
 *
 */

/* For devtpm and swtpm builds, the ioCb and userCtx are not used and should be set to NULL */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Test initialization of a TPM and optionally the TPM capabilities can be received

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param ioCb function pointer to a IO callback (see hal/tpm_io.h)
    \param userCtx pointer to a user context (can be NULL)
    \param caps to a structure of WOLFTPM2_CAPS type for returning the TPM capabilities (can be NULL)

    \sa wolfTPM2_Init
    \sa TPM2_Init
*/
WOLFTPM_API int wolfTPM2_Test(TPM2HalIoCb ioCb, void* userCtx, WOLFTPM2_CAPS* caps);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Complete initialization of a TPM
    On failure after argument validation, the device is fully torn down,
    except for TPM_RC_UPGRADE, which leaves an active context for the vendor
    firmware-recovery flow.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO communication)
    \return TPM_RC_UPGRADE: TPM firmware recovery is active; call cleanup
    when the recovery flow is complete
    \return BAD_FUNC_ARG: check the provided arguments
    \return WOLFSPDM_E_BAD_STATE: TPM is in SPDM-only mode and no trusted
    identity key or PSK was supplied; use the matching SPDM init API

    \param dev pointer to an empty structure of WOLFTPM2_DEV type
    \param ioCb function pointer to a IO callback (see hal/tpm_io.h)
    \param userCtx pointer to a user context (can be NULL)

    _Example_
    \code
    int rc;
    WOLFTPM2_DEV dev;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, userCtx);
    if (rc != TPM_RC_SUCCESS) {
        printf("Failure 0x%x: %s\n", rc, wolfTPM2_GetRCString(rc));
    }
    \endcode

    \sa wolfTPM2_OpenExisting
    \sa wolfTPM2_InitWithSpdmKey
    \sa wolfTPM2_InitWithSpdmPsk
    \sa wolfTPM2_Test
    \sa TPM2_Init
*/
WOLFTPM_API int wolfTPM2_Init(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb, void* userCtx);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Check that the application and the library were built with the same
    structure sizes. Use wolfTPM2_CheckAbi(), which fills in the sizes the
    application was built with, before any other call.

    \return TPM_RC_SUCCESS: the sizes match
    \return BAD_FUNC_ARG: a size differs; rebuild the application with the
    options the library was built with

    \param devSz sizeof(WOLFTPM2_DEV)
    \param keySz sizeof(WOLFTPM2_KEY)
    \param keyBlobSz sizeof(WOLFTPM2_KEYBLOB)
    \param sigSz sizeof(TPMT_SIGNATURE)
    \param bufferSz sizeof(WOLFTPM2_BUFFER)
    \param capsSz sizeof(WOLFTPM2_CAPS)
    \param contextSz sizeof(TPMS_CONTEXT)
    \param contextBufSz MAX_CONTEXT_SIZE, as the structure padding can hide a
    different value
    \param cmdListSz sizeof(TPML_CCA)

    \sa wolfTPM2_Init
*/
WOLFTPM_API int wolfTPM2_CheckAbi_ex(word32 devSz, word32 keySz,
    word32 keyBlobSz, word32 sigSz, word32 bufferSz, word32 capsSz,
    word32 contextSz, word32 contextBufSz, word32 cmdListSz);
#define wolfTPM2_CheckAbi() \
    wolfTPM2_CheckAbi_ex((word32)sizeof(WOLFTPM2_DEV), \
        (word32)sizeof(WOLFTPM2_KEY), (word32)sizeof(WOLFTPM2_KEYBLOB), \
        (word32)sizeof(TPMT_SIGNATURE), (word32)sizeof(WOLFTPM2_BUFFER), \
        (word32)sizeof(WOLFTPM2_CAPS), (word32)sizeof(TPMS_CONTEXT), \
        (word32)(MAX_CONTEXT_SIZE), (word32)sizeof(TPML_CCA))

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Initialize a TPM and pin a trusted SPDM responder public key.
    A successful call establishes an authenticated SPDM session even when the
    TPM accepted the initial cleartext startup probe. When the TPM is already
    in SPDM-only identity mode, startup is retried over that secure session.
    The identity mode is chosen for you: the one vendor adapter the build
    carries, generic TCG when it carries none, and otherwise from the TPM's
    DID/VID. That last case needs a transport that exposes DID/VID; use
    wolfTPM2_InitWithSpdmKey_ex to name the mode when it does not.
    On failure after argument validation, the device is fully torn down,
    except for TPM_RC_UPGRADE, which leaves an active context for the vendor
    firmware-recovery flow.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_UPGRADE: TPM firmware recovery is active; call cleanup
    when the recovery flow is complete
    \return BAD_FUNC_ARG: invalid parameters or responder key size
    \return WOLFSPDM_E_BAD_STATE: SPDM identity mode cannot be initialized,
    or the DID/VID matches no compiled adapter
    \return a WOLFSPDM_E_* error if the authenticated handshake fails

    \param dev pointer to an empty WOLFTPM2_DEV structure
    \param ioCb function pointer to an I/O callback
    \param userCtx pointer to a user context (can be NULL)
    \param rspPubKey trusted raw P-384 responder key in X||Y format
    \param rspPubKeySz size of rspPubKey; must be 96 bytes

    \sa wolfTPM2_Init
    \sa wolfTPM2_SpdmSetResponderPubKey
    \sa wolfTPM2_SpdmConnect
    \sa wolfTPM2_SpdmIsConnected
*/
WOLFTPM_API int wolfTPM2_InitWithSpdmKey(WOLFTPM2_DEV* dev,
    TPM2HalIoCb ioCb, void* userCtx, const byte* rspPubKey,
    word32 rspPubKeySz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Initialize with a trusted responder key and explicit identity mode.
    Use this form when the build carries more than one identity adapter and
    the transport does not expose TPM DID/VID. WOLFSPDM_MODE_TCG is the
    generic TCG identity flow and needs no vendor adapter; a vendor mode is
    accepted only when its adapter is compiled in, and BAD_FUNC_ARG is
    returned before the device is touched when it is not. WOLFSPDM_MODE_AUTO
    resolves from DID/VID and fails closed rather than guessing a vendor
    handshake. TPM_RC_UPGRADE leaves an active context for the vendor
    firmware-recovery flow; call cleanup when that flow is complete.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_UPGRADE: TPM firmware recovery is active
    \return BAD_FUNC_ARG: invalid parameters, or an identity mode whose
    vendor adapter is not compiled in
    \return WOLFSPDM_E_BAD_STATE: automatic vendor selection is unavailable
    \return a WOLFSPDM_E_* error if the authenticated handshake fails

    \param dev pointer to an empty WOLFTPM2_DEV structure
    \param ioCb function pointer to an I/O callback
    \param userCtx pointer to a user context (can be NULL)
    \param rspPubKey trusted raw P-384 responder key in X||Y format
    \param rspPubKeySz size of rspPubKey; must be 96 bytes
    \param mode WOLFSPDM_MODE_AUTO, WOLFSPDM_MODE_TCG,
    WOLFSPDM_MODE_NUVOTON, or WOLFSPDM_MODE_NATIONS

    \sa wolfTPM2_InitWithSpdmKey
*/
WOLFTPM_API int wolfTPM2_InitWithSpdmKey_ex(WOLFTPM2_DEV* dev,
    TPM2HalIoCb ioCb, void* userCtx, const byte* rspPubKey,
    word32 rspPubKeySz, WOLFSPDM_MODE mode);

/* Test-visible helper used by automatic multi-vendor selection. */
WOLFTPM_TEST_API int wolfTPM2_SpdmModeFromDidVid(UINT32 didVid,
    WOLFSPDM_MODE* mode);
#endif

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_PSK)
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Initialize a TPM and authenticate an SPDM session with a PSK.
    This entry point also recovers a PSK-configured TPM that is already locked
    in SPDM-only mode by retrying TPM2_Startup over the secure session.
    On failure after argument validation, the device is fully torn down,
    except for TPM_RC_UPGRADE, which leaves an active context for the vendor
    firmware-recovery flow.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_UPGRADE: TPM firmware recovery is active; call cleanup
    when the recovery flow is complete
    \return BAD_FUNC_ARG: invalid parameters
    \return a WOLFSPDM_E_* error if the authenticated handshake fails

    \param dev pointer to an empty WOLFTPM2_DEV structure
    \param ioCb function pointer to an I/O callback
    \param userCtx pointer to a user context (can be NULL)
    \param psk pre-shared key bytes
    \param pskSz size of psk; must be nonzero
    \param hint optional PSK hint
    \param hintSz size of hint

    \sa wolfTPM2_Init
    \sa wolfTPM2_SpdmConnectPsk
*/
WOLFTPM_API int wolfTPM2_InitWithSpdmPsk(WOLFTPM2_DEV* dev,
    TPM2HalIoCb ioCb, void* userCtx, const byte* psk, word32 pskSz,
    const byte* hint, word32 hintSz);
#endif

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Use an already initialized TPM, in its current TPM locality

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO communication)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to an empty structure of WOLFTPM2_DEV type
    \param ioCb function pointer to a IO callback (see hal/tpm_io.h)
    \param userCtx pointer to a user context (can be NULL)

    \sa wolfTPM2_Init
    \sa wolfTPM2_Cleanup
    \sa TPM2_Init
*/
WOLFTPM_API int wolfTPM2_OpenExisting(WOLFTPM2_DEV* dev, TPM2HalIoCb ioCb, void* userCtx);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Easy to use TPM and wolfcrypt deinitialization
    \note Calls wolfTPM2_Cleanup_ex. Sends TPM2_Shutdown(CLEAR) unless an OS
    TPM driver (Linux /dev/tpm*, Windows TBS) is in use, which owns Startup
    and Shutdown.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO communication)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a populated structure of WOLFTPM2_DEV type

    _Example_
    \code
    int rc;

    rc = wolfTPM2_Cleanup(&dev);
    if (rc != TPM_RC_SUCCESS) {
        printf("Failure 0x%x: %s\n", rc, wolfTPM2_GetRCString(rc));
    }
    \endcode

    \sa wolfTPM2_OpenExisting
    \sa wolfTPM2_Test
    \sa TPM2_Init
*/
WOLFTPM_API int wolfTPM2_Cleanup(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Deinitialization of a TPM (and wolfcrypt if it was used)

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO communication)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a populated structure of WOLFTPM2_DEV type
    \param doShutdown flag value, if true a TPM2_Shutdown command will be executed

    _Example_
    \code
    int rc;

    rc = wolfTPM2_Cleanup_ex(&dev, 1);
    if (rc != TPM_RC_SUCCESS) {
        printf("Failure 0x%x: %s\n", rc, wolfTPM2_GetRCString(rc));
    }
    \endcode

    \sa wolfTPM2_OpenExisting
    \sa wolfTPM2_Test
    \sa TPM2_Init
*/
WOLFTPM_API int wolfTPM2_Cleanup_ex(WOLFTPM2_DEV* dev, int doShutdown);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Provides the device ID of a TPM

    \return an integer value of a valid TPM device ID
    \return or INVALID_DEVID if the TPM initialization could not extract DevID

    \param dev pointer to an populated structure of WOLFTPM2_DEV type

    _Example_
    \code
    int tpmDevId;

    tpmDevId = wolfTPM2_GetTpmDevId(&dev);
    if (tpmDevId == INVALID_DEVID) {
        printf("No crypto callback device ID\n");
    }
    \endcode

    \sa wolfTPM2_GetCapabilities
    \sa wolfTPM2_Init
*/
WOLFTPM_API int wolfTPM2_GetTpmDevId(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Asks the TPM to perform its self test

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO communication and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a populated structure of WOLFTPM2_DEV type

    _Example_
    \code
    int rc;

    rc = wolfTPM2_SelfTest(&dev);
    if (rc != TPM_RC_SUCCESS) {
        printf("Failure 0x%x: %s\n", rc, wolfTPM2_GetRCString(rc));
    }
    \endcode

    \sa wolfTPM2_OpenExisting
    \sa wolfTPM2_Test
    \sa TPM2_Init
*/
WOLFTPM_API int wolfTPM2_SelfTest(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Reports the available TPM capabilities

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO communication and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a populated structure of WOLFTPM2_DEV type
    \param caps pointer to an empty structure of WOLFTPM2_CAPS type to store the capabilities

    _Example_
    \code
    int rc;
    WOLFTPM2_CAPS caps;

    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    if (rc != TPM_RC_SUCCESS) {
        printf("Failure 0x%x: %s\n", rc, wolfTPM2_GetRCString(rc));
    }
    \endcode

    \sa wolfTPM2_GetTpmDevId
    \sa wolfTPM2_SelfTest
    \sa wolfTPM2_Init
*/
WOLFTPM_API int wolfTPM2_GetCapabilities(WOLFTPM2_DEV* dev, WOLFTPM2_CAPS* caps);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Decode a TPM property list into WOLFTPM2_CAPS
    \note Exposed so the decode can be unit tested against synthetic property
        lists; callers want wolfTPM2_GetCapabilities

    \return TPM_RC_SUCCESS: successful

    \param caps pointer to a WOLFTPM2_CAPS struct to fill
    \param props pointer to the tagged property list to decode

    \sa wolfTPM2_GetCapabilities
*/
WOLFTPM_TEST_API int wolfTPM2_ParseCapabilities(WOLFTPM2_CAPS* caps,
    TPML_TAGGED_TPM_PROPERTY* props);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Report whether the TPM implements a given algorithm

    \note Queries TPM_CAP_ALGS. Useful to skip a hash the TPM does not support
          (for example SHA2-512 on parts limited to SHA2-256/384) before starting
          a session with it.

    \note The result is returned through isSupported, not the return value, so a
          capability-query failure cannot be mistaken for "supported". On any
          error *isSupported is set to 0, so the call fails closed.

    \note This reports what the TPM implements, not what the local wolfCrypt
          build supports. A caller that also hashes locally (for example to
          precompute a policy digest) must check its own build as well.

    \return TPM_RC_SUCCESS: query completed; *isSupported is 1 or 0
    \return BAD_FUNC_ARG: dev or isSupported is NULL
    \return a TPM_RC (or other non-zero error) if the capability query fails

    \param dev pointer to a TPM2_DEV struct
    \param alg the algorithm identifier to test (for example TPM_ALG_SHA512)
    \param isSupported output, set to 1 if implemented by the TPM, else 0

    \sa wolfTPM2_GetCapabilities
*/
WOLFTPM_API int wolfTPM2_IsAlgSupported(WOLFTPM2_DEV* dev, TPM_ALG_ID alg,
    int* isSupported);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Gets a list of handles

    \return 0 or greater: successful, count of handles
    \return TPM_RC_FAILURE: generic failure (check TPM IO communication and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: the response did not carry a complete handle list

    \param handle handle to start from (example: PCR_FIRST, NV_INDEX_FIRST,
        HMAC_SESSION_FIRST, POLICY_SESSION_FIRST, PERMANENT_FIRST,
        TRANSIENT_FIRST or PERSISTENT_FIRST)
    \param handles pointer to TPML_HANDLE to return handle results (optional)

    _Example_
    \code
    int persistent_handle_count;

    persistent_handle_count = wolfTPM2_GetHandles(PERSISTENT_FIRST, NULL);
    \endcode

    \sa wolfTPM2_GetCapabilities
*/
WOLFTPM_API int wolfTPM2_GetHandles(TPM_HANDLE handle, TPML_HANDLE* handles);

#ifdef WOLFTPM_SPDM
/* SPDM Secure Session Wrapper API
 *
 * These functions provide a high-level interface for SPDM secure sessions.
 * All SPDM protocol logic is implemented in the wolfSPDM library.
 */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Initialize SPDM support on a wolfTPM2 device.
    Allocates and configures the SPDM context using wolfSPDM.
    After init, call wolfTPM2_SpdmConnect to establish a secure session.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: invalid parameters
    \return MEMORY_E: memory allocation failed

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmInit(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Establish an SPDM secure session (full handshake).
    Uses standard SPDM flow: GET_VERSION -> GET_CAPABILITIES ->
    NEGOTIATE_ALGORITHMS -> KEY_EXCHANGE -> FINISH.
    Identity-key modes require a responder key pinned with
    wolfTPM2_SpdmSetResponderPubKey before this call.

    \return TPM_RC_SUCCESS: session established
    \return TPM_RC_FAILURE: handshake failed
    \return WOLFSPDM_E_BAD_STATE: trusted responder key is not pinned

    \param dev pointer to a WOLFTPM2_DEV structure

    \sa wolfTPM2_SpdmSetResponderPubKey
*/
WOLFTPM_API int wolfTPM2_SpdmConnect(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Check if an SPDM secure session is currently active.

    \return 1 if connected, 0 if not

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmIsConnected(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get the current SPDM session ID.

    \return Session ID, or 0 if not connected

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API word32 wolfTPM2_SpdmGetSessionId(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Read the TPM's view of the active SPDM session
    (GetCapability TPM_CAP_SPDM_SESSION_INFO, TPM 2.0 Library v1.84).
    \note The TPM returns an empty list unless the command itself arrived
    inside an SPDM session. The names returned are the ones a
    PolicyTransportSPDM policy can bind to.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_VALUE: the TPM does not implement the capability
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a WOLFTPM2_DEV structure
    \param spdmSessionInfo output list of requester / TPM key names

    \sa wolfTPM2_PolicyTransportSPDM
    \sa wolfTPM2_PolicyTransportSPDMMake
*/
WOLFTPM_API int wolfTPM2_GetCapability_SPDMSessionInfo(WOLFTPM2_DEV* dev,
    TPML_SPDM_SESSION_INFO* spdmSessionInfo);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Disconnect the SPDM secure session.
    After this, TPM commands are sent in the clear.

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmDisconnect(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Send the SPDM GET_VERSION handshake step. Required before any
    vendor-defined SPDM command (e.g. PSK provisioning, GET_STATUS).

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmGetVersion(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Free SPDM context and resources.

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmCleanup(WOLFTPM2_DEV* dev);

#ifdef WOLFTPM_SPDM_TCG
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Pin the trusted responder key before an identity-key connection.

    \return WOLFSPDM_SUCCESS: successful
    \return BAD_FUNC_ARG: invalid device context
    \return WOLFSPDM_E_INVALID_ARG: invalid key pointer or size

    \param dev pointer to an initialized WOLFTPM2_DEV structure
    \param pubKey trusted raw P-384 responder key in X||Y format
    \param pubKeySz size of pubKey; must be 96 bytes

    \sa wolfTPM2_InitWithSpdmKey
    \sa wolfTPM2_SpdmConnect
*/
WOLFTPM_API int wolfTPM2_SpdmSetResponderPubKey(WOLFTPM2_DEV* dev,
    const byte* pubKey, word32 pubKeySz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get the TPM's SPDM-Identity public key (shared TCG function).
    \note This command runs in cleartext and its result is not a trust source.
          Use it only for diagnostics or compare it with a key obtained from a
          trusted provisioning channel. Do not install the returned key as its
          own trust anchor.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: invalid parameters

    \param dev pointer to a WOLFTPM2_DEV structure
    \param pubKey output buffer for the public key
    \param pubKeySz in/out: buffer size / actual key size

    \sa wolfTPM2_SpdmSetResponderPubKey
*/
WOLFTPM_API int wolfTPM2_SpdmGetPubKey(WOLFTPM2_DEV* dev,
    byte* pubKey, word32* pubKeySz);
#endif /* WOLFTPM_SPDM_TCG */

#ifdef WOLFSPDM_NUVOTON
/* Nuvoton-specific SPDM functions (requires wolfSPDM with --enable-nuvoton) */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Configure for Nuvoton TPM SPDM mode.
    Must be called before wolfTPM2_SpdmConnect() for Nuvoton TPMs.

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmSetNuvotonMode(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Enable SPDM on the TPM via NTC2_PreConfig vendor command.
    Requires platform hierarchy auth. TPM must be reset after this call.

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmEnable(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Disable SPDM on Nuvoton TPM via NTC2_PreConfig.
    Sets Cfg_H bit 1 to disable SPDM. Requires TPM reset to take effect.

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmDisable(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Establish Nuvoton SPDM secure session with mutual authentication.
    Uses Nuvoton flow: GET_VERSION -> GET_PUB_KEY -> KEY_EXCHANGE ->
    GIVE_PUB_KEY -> FINISH.
    Requires a responder key pinned with wolfTPM2_SpdmSetResponderPubKey.

    \return TPM_RC_SUCCESS: session established
    \return TPM_RC_FAILURE: handshake failed
    \return WOLFSPDM_E_BAD_STATE: trusted responder key is not pinned
    \return WOLFSPDM_E_NOT_AVAILABLE: host key supplied but wolfSSL lacks
        ECC_TIMING_RESISTANT

    \param dev pointer to a WOLFTPM2_DEV structure
    \param reqPubKey host's ECDSA P-384 public key (TPMT_PUBLIC format)
    \param reqPubKeySz size of reqPubKey in bytes
    \param reqPrivKey host's ECDSA P-384 private key (raw 48 bytes)
    \param reqPrivKeySz size of reqPrivKey in bytes

    \sa wolfTPM2_SpdmSetResponderPubKey
*/
WOLFTPM_API int wolfTPM2_SpdmConnectNuvoton(WOLFTPM2_DEV* dev,
    const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get SPDM status from the TPM (GET_STS_ vendor command).

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: invalid parameters

    \param dev pointer to a WOLFTPM2_DEV structure
    \param status output: SPDM status information
*/
WOLFTPM_API int wolfTPM2_SpdmGetStatus(WOLFTPM2_DEV* dev,
    WOLFSPDM_NUVOTON_STATUS* status);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Lock or unlock SPDM-only mode.
    When locked, TPM only accepts commands over SPDM secure channel.

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
    \param lock 1 to lock SPDM-only mode, 0 to unlock
*/
WOLFTPM_API int wolfTPM2_SpdmSetOnlyMode(WOLFTPM2_DEV* dev, int lock);

#endif /* WOLFSPDM_NUVOTON */

#ifdef WOLFSPDM_NATIONS
/* Nations Technology NS350 SPDM functions (requires --enable-nations --enable-spdm) */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Configure for Nations Technology NS350 SPDM mode.
    Must be called before wolfTPM2_SpdmConnectNations().

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmSetNationsMode(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Establish Nations SPDM secure session (identity key mode).
    Uses TCG flow: GET_VERSION -> GET_PUB_KEY -> KEY_EXCHANGE ->
    GIVE_PUB_KEY -> FINISH.
    Requires a responder key pinned with wolfTPM2_SpdmSetResponderPubKey.
    No host key is generated when wolfSSL lacks ECC_TIMING_RESISTANT.

    \return TPM_RC_SUCCESS: session established
    \return TPM_RC_FAILURE: handshake failed
    \return WOLFSPDM_E_BAD_STATE: trusted responder key is not pinned
    \return WOLFSPDM_E_NOT_AVAILABLE: host key supplied but wolfSSL lacks
        ECC_TIMING_RESISTANT

    \param dev pointer to a WOLFTPM2_DEV structure
    \param reqPubKey host's ECDSA P-384 public key (TPMT_PUBLIC format, or NULL for auto-gen)
    \param reqPubKeySz size of reqPubKey in bytes
    \param reqPrivKey host's ECDSA P-384 private key (raw 48 bytes, or NULL for auto-gen)
    \param reqPrivKeySz size of reqPrivKey in bytes

    \sa wolfTPM2_SpdmSetResponderPubKey
*/
WOLFTPM_API int wolfTPM2_SpdmConnectNations(WOLFTPM2_DEV* dev,
    const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Set/unset SPDM identity key provisioning on Nations NS350.
    Uses vendor command TPM2_VendorSpdmIdentityKeySet (0x20000708).

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: invalid parameters

    \param dev pointer to a WOLFTPM2_DEV structure
    \param set 1 to provision identity key, 0 to un-provision
*/
WOLFTPM_API int wolfTPM2_SpdmNationsIdentityKeySet(WOLFTPM2_DEV* dev, int set);

/* wolfTPM2_SpdmConnectNationsPsk is now an alias for the spec-flag-gated
 * wolfTPM2_SpdmConnectPsk (declared below). Kept for source compatibility. */
#define wolfTPM2_SpdmConnectNationsPsk wolfTPM2_SpdmConnectPsk

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get SPDM status from Nations TPM (PSK mode).
*/
WOLFTPM_API int wolfTPM2_SpdmNationsGetStatus(WOLFTPM2_DEV* dev,
    WOLFSPDM_NATIONS_STATUS* status);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Lock or unlock SPDM-only mode on Nations TPM (PSK mode).
*/
WOLFTPM_API int wolfTPM2_SpdmNationsSetOnlyMode(WOLFTPM2_DEV* dev, int lock);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Provision PSK on Nations TPM.
*/
WOLFTPM_API int wolfTPM2_SpdmNationsPskSet(WOLFTPM2_DEV* dev,
    const byte* psk, word32 pskSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Clear PSK from Nations TPM. Requires ClearAuth from PSK_SET.
*/
WOLFTPM_API int wolfTPM2_SpdmNationsPskClear(WOLFTPM2_DEV* dev,
    const byte* clearAuth, word32 clearAuthSz);

#endif /* WOLFSPDM_NATIONS */

#ifdef WOLFSPDM_INFINEON
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Configure for Infineon SLB9678 SPDM (PSK mode, Algorithm Set B).
    Must be called before PSK provisioning vendor commands.

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
*/
WOLFTPM_API int wolfTPM2_SpdmSetInfineonMode(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Establish an SLB9678 asymmetric session using the shared TCG flow.
    Requires firmware advertising asymmetric SPDM and a responder key pinned
    with wolfTPM2_SpdmSetResponderPubKey. No PSK fallback is attempted.
    No requester key is generated when wolfSSL lacks ECC_TIMING_RESISTANT.

    \return TPM_RC_SUCCESS: session established
    \return BAD_FUNC_ARG: invalid context or requester key arguments
    \return WOLFSPDM_E_BAD_STATE: trusted responder key is not configured
    \return WOLFSPDM_E_PEER_ERROR: unsupported capabilities or peer failure
    \return WOLFSPDM_E_NOT_AVAILABLE: requester key supplied but wolfSSL lacks
        ECC_TIMING_RESISTANT

    \param dev initialized device with an SPDM context
    \param reqPubKey requester TPMT_PUBLIC, or NULL to generate a key pair
    \param reqPubKeySz public key size, or zero when generating a key pair
    \param reqPrivKey raw P-384 private key, or NULL to generate a key pair
    \param reqPrivKeySz private key size, or zero when generating a key pair

    \sa wolfTPM2_InitWithSpdmKey_ex
    \sa wolfTPM2_SpdmConnectPsk
*/
WOLFTPM_API int wolfTPM2_SpdmConnectInfineonTcg(WOLFTPM2_DEV* dev,
    const byte* reqPubKey, word32 reqPubKeySz,
    const byte* reqPrivKey, word32 reqPrivKeySz);

/* wolfTPM2_SpdmConnectInfineon establishes the SLB9678 SPDM secure session
 * via the DSP0274 PSK handshake. This compatibility name aliases the
 * spec-pure wolfTPM2_SpdmConnectPsk (declared below). */
#define wolfTPM2_SpdmConnectInfineon wolfTPM2_SpdmConnectPsk

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get SPDM status from Infineon SLB9678 (PSK mode).
*/
WOLFTPM_API int wolfTPM2_SpdmInfineonGetStatus(WOLFTPM2_DEV* dev,
    WOLFSPDM_INFINEON_STATUS* status);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Lock or unlock SPDM-only mode on Infineon SLB9678.
*/
WOLFTPM_API int wolfTPM2_SpdmInfineonSetOnlyMode(WOLFTPM2_DEV* dev, int lock);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Enable or disable the SLB9678 SPDM-PSK secure channel via
    TPM2_SetCapability(TPM_CAP_CONFIGS, TPM_PT_CONFIG_SPDM_PSK). Requires
    Platform authorization configured in session slot zero. An unused slot
    uses empty-password authorization. Pass lock=0 to keep it reversible (enable is
    undone by disabling); lock=1 lifetime-locks the configuration.

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a WOLFTPM2_DEV structure
    \param enable 1 to enable SPDM-PSK, 0 to disable
    \param lock 1 to lifetime-lock the configuration (irreversible), 0 normally
*/
WOLFTPM_API int wolfTPM2_SpdmInfineonEnable(WOLFTPM2_DEV* dev,
    int enable, int lock);

#endif /* WOLFSPDM_INFINEON */

#ifdef WOLFTPM_SPDM_PSK
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Establish SPDM secure session via the DSP0274 PSK handshake
    (PSK_EXCHANGE / PSK_FINISH). Vendor-neutral spec implementation.
*/
WOLFTPM_API int wolfTPM2_SpdmConnectPsk(WOLFTPM2_DEV* dev,
    const byte* psk, word32 pskSz,
    const byte* hint, word32 hintSz);
#endif /* WOLFTPM_SPDM_PSK */

#endif /* WOLFTPM_SPDM */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Clears one of the TPM Authorization slots, pointed by its index number

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: unable to get lock on the TPM2 Context
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1

    \sa wolfTPM2_SetAuth
    \sa wolfTPM2_SetAuthPassword
    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_SetAuthSession
*/
WOLFTPM_API int wolfTPM2_UnsetAuth(WOLFTPM2_DEV* dev, int index);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Clears one of the TPM Authorization session slots, pointed by its index
    number and saves the nonce from the TPM so the session can continue to be used
    again with wolfTPM2_SetAuthSession

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: unable to get lock on the TPM2 Context
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1
    \param session pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession

    \sa wolfTPM2_StartSession
    \sa wolfTPM2_SetAuthSession
*/
WOLFTPM_API int wolfTPM2_UnsetAuthSession(WOLFTPM2_DEV* dev, int index, WOLFTPM2_SESSION* session);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Sets a TPM Authorization slot using the provided index, session handle, attributes and auth
    \note It is recommended to use one of the other wolfTPM2 wrappers, like wolfTPM2_SetAuthPassword.
    Because the wolfTPM2_SetAuth wrapper provides complete control over the TPM Authorization slot for
    advanced use cases. In most scenarios, wolfTPM2_SetAuthHandle and SetAuthPassword are used.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1
    \param sessionHandle integer value of TPM_HANDLE type
    \param auth pointer to a structure of type TPM2B_AUTH containing one TPM Authorization
    \param sessionAttributes integer value of type TPMA_SESSION, selecting one or more attributes for the Session
    \param name pointer to a TPM2B_NAME structure

    \sa wolfTPM2_SetAuthPassword
    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_SetAuthSession
*/
WOLFTPM_API int wolfTPM2_SetAuth(WOLFTPM2_DEV* dev, int index,
    TPM_HANDLE sessionHandle, const TPM2B_AUTH* auth, TPMA_SESSION sessionAttributes,
    const TPM2B_NAME* name);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Sets a TPM Authorization slot using the provided user auth, typically a password
    \note Often used for authorizing the loading and use of TPM keys, including Primary Keys

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1
    \param auth pointer to a structure of type TPM2B_AUTH, typically containing a TPM Key Auth

    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_SetAuthSession
    \sa wolfTPM2_SetAuth
*/
WOLFTPM_API int wolfTPM2_SetAuthPassword(WOLFTPM2_DEV* dev, int index, const TPM2B_AUTH* auth);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Sets a TPM Authorization slot using the user auth associated with a wolfTPM2 Handle
    \note This wrapper is especially useful when using a TPM key for multiple operations and TPM Authorization is required again.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1
    \param handle pointer to a populated structure of WOLFTPM2_HANDLE type

    \sa wolfTPM2_SetAuth
    \sa wolfTPM2_SetAuthPassword
    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_SetAuthSession
*/
WOLFTPM_API int wolfTPM2_SetAuthHandle(WOLFTPM2_DEV* dev, int index, const WOLFTPM2_HANDLE* handle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Sets a TPM Authorization slot using the provided TPM session handle, index and session attributes
    \note This wrapper is useful for configuring TPM sessions, e.g. session for parameter encryption

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession
    \param sessionAttributes integer value of type TPMA_SESSION, selecting one or more attributes for the Session

    \sa wolfTPM2_SetAuth
    \sa wolfTPM2_SetAuthPassword
    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_SetSessionHandle
*/
WOLFTPM_API int wolfTPM2_SetAuthSession(WOLFTPM2_DEV* dev, int index,
    WOLFTPM2_SESSION* tpmSession, TPMA_SESSION sessionAttributes);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Sets a TPM Authorization slot using the provided wolfTPM2 session object
    \note This wrapper is useful for configuring TPM sessions, e.g. session for parameter encryption

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession

    \sa wolfTPM2_SetAuth
    \sa wolfTPM2_SetAuthPassword
    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_SetAuthSession
*/
WOLFTPM_API int wolfTPM2_SetSessionHandle(WOLFTPM2_DEV* dev, int index,
    WOLFTPM2_SESSION* tpmSession);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Updates the Name used in a TPM Session with the Name associated with wolfTPM2 Handle
    \note Typically, this wrapper is used from another wrappers and in very specific use cases. For example, wolfTPM2_NVWriteAuth

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param index valid TPM authorization slot from 0 through MAX_SESSION_NUM - 1
    \param handle pointer to a populated structure of WOLFTPM2_HANDLE type

    \sa wolfTPM2_SetAuth
    \sa wolfTPM2_SetAuthPassword
    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_SetAuthSession
*/
WOLFTPM_API int wolfTPM2_SetAuthHandleName(WOLFTPM2_DEV* dev, int index, const WOLFTPM2_HANDLE* handle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create a TPM session, Policy, HMAC or Trial
    \note This wrapper can also be used to start TPM session for parameter encryption, see wolfTPM nvram or keygen example
    \note An HMAC or policy session already set in authorization slot 0 is kept; otherwise slot 0 is reset to a password session

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param session pointer to an empty WOLFTPM2_SESSION struct
    \param tpmKey pointer to a WOLFTPM2_KEY that will be used as a salt for the session
    \param bind pointer to a WOLFTPM2_HANDLE that will be used to make the session bounded
    \param sesType byte value, the session type (HMAC, Policy or Trial)
    \param encDecAlg integer value, specifying the algorithm in case of parameter encryption (TPM_ALG_CFB or TPM_ALG_XOR). Any value not CFB or XOR is considered NULL and parameter encryption is disabled.

    \sa wolfTPM2_SetAuthSession
    \sa wolfTPM2_StartSession_ex
*/
WOLFTPM_API int wolfTPM2_StartSession(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* session, WOLFTPM2_KEY* tpmKey,
    WOLFTPM2_HANDLE* bind, TPM_SE sesType, int encDecAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create a TPM session selecting the session auth/hash algorithm
    \note Use this instead of wolfTPM2_StartSession when the session digest must match a non-default hash, such as SHA-512 policy digests in post-quantum environments
    \note An HMAC or policy session already set in authorization slot 0 is kept; otherwise slot 0 is reset to a password session

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param session pointer to an empty WOLFTPM2_SESSION struct
    \param tpmKey pointer to a WOLFTPM2_KEY that will be used as a salt for the session
    \param bind pointer to a WOLFTPM2_HANDLE that will be used to make the session bounded
    \param sesType byte value, the session type (HMAC, Policy or Trial)
    \param encDecAlg integer value, specifying the algorithm in case of parameter encryption (TPM_ALG_CFB or TPM_ALG_XOR). Any value not CFB or XOR is considered NULL and parameter encryption is disabled.
    \param authHash hash algorithm for the session (for example TPM_ALG_SHA256 or TPM_ALG_SHA512). TPM_ALG_NULL selects the wrapper default.

    \sa wolfTPM2_StartSession
    \sa wolfTPM2_SetAuthSession
*/
WOLFTPM_API int wolfTPM2_StartSession_ex(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* session, WOLFTPM2_KEY* tpmKey,
    WOLFTPM2_HANDLE* bind, TPM_SE sesType, int encDecAlg,
    TPMI_ALG_HASH authHash);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Creates a TPM session with Policy Secret to satisfy the default EK policy
    \note This wrapper can be used only if the EK authorization is not changed from default

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments
    \return TPM_RC_FAILURE: check TPM return code, check available handles, check TPM IO

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to an empty WOLFTPM2_SESSION struct

    \sa wolfTPM2_SetAuthSession
    \sa wolfTPM2_StartSession
*/
WOLFTPM_API int wolfTPM2_CreateAuthSession_EkPolicy(WOLFTPM2_DEV* dev,
                                                    WOLFTPM2_SESSION* tpmSession);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Creates a TPM EK policy session selecting the session auth/hash algorithm
    \note This wrapper can be used only if the EK authorization is not changed from default

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments
    \return TPM_RC_FAILURE: check TPM return code, check available handles, check TPM IO

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to an empty WOLFTPM2_SESSION struct
    \param authHash hash algorithm for the session (for example TPM_ALG_SHA256 or TPM_ALG_SHA512). TPM_ALG_NULL selects the wrapper default.

    \sa wolfTPM2_CreateAuthSession_EkPolicy
    \sa wolfTPM2_StartSession_ex
*/
WOLFTPM_API int wolfTPM2_CreateAuthSession_EkPolicy_ex(WOLFTPM2_DEV* dev,
                                                    WOLFTPM2_SESSION* tpmSession,
                                                    TPMI_ALG_HASH authHash);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Single function to prepare and create a TPM 2.0 Primary Key
    \note TPM 2.0 allows only asymmetric RSA or ECC primary keys. Afterwards, both symmetric and asymmetric keys can be created under a TPM 2.0 Primary Key
    Typically, Primary Keys are used to create Hierarchies of TPM 2.0 Keys.
    The TPM uses a Primary Key to wrap the other keys, signing or decrypting.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param primaryHandle integer value, specifying one of four TPM 2.0 Primary Seeds: TPM_RH_OWNER, TPM_RH_ENDORSEMENT, TPM_RH_PLATFORM or TPM_RH_NULL
    \param publicTemplate pointer to a TPMT_PUBLIC structure populated manually or using one of the wolfTPM2_GetKeyTemplate_... wrappers
    \param auth pointer to a string constant, specifying the password authorization for the Primary Key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_CreateKey
    \sa wolfTPM2_CreatePrimaryKey_ex
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
*/
WOLFTPM_API int wolfTPM2_CreatePrimaryKey(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* key, TPM_HANDLE primaryHandle, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Single function to prepare and create a TPM 2.0 Primary Key
    \note TPM 2.0 allows only asymmetric RSA or ECC primary keys. Afterwards, both symmetric and asymmetric keys can be created under a TPM 2.0 Primary Key
    Typically, Primary Keys are used to create Hierarchies of TPM 2.0 Keys.
    The TPM uses a Primary Key to wrap the other keys, signing or decrypting.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param pkey pointer to an empty struct of WOLFTPM2_PKEY type including the creation hash and ticket.
    \param primaryHandle integer value, specifying one of four TPM 2.0 Primary Seeds: TPM_RH_OWNER, TPM_RH_ENDORSEMENT, TPM_RH_PLATFORM or TPM_RH_NULL
    \param publicTemplate pointer to a TPMT_PUBLIC structure populated manually or using one of the wolfTPM2_GetKeyTemplate_... wrappers
    \param auth pointer to a string constant, specifying the password authorization for the Primary Key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_CreateKey
    \sa wolfTPM2_CreatePrimaryKey
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
*/
WOLFTPM_API int wolfTPM2_CreatePrimaryKey_ex(WOLFTPM2_DEV* dev, WOLFTPM2_PKEY* pkey,
    TPM_HANDLE primaryHandle, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Change the authorization secret of a TPM 2.0 key
    \note TPM does not allow the authorization secret of a Primary Key to be changed.
    Instead, use wolfTPM2_CreatePrimary to create the same PrimaryKey with a new auth.
    \note A persistent key is refused, because its persistent copy would keep the old
    authorization. Change the loaded key, then store it with wolfTPM2_NVStoreKey. To
    reuse the persistent handle, remove the old copy with wolfTPM2_NVDeleteKey first.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments, or the key is persistent

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding the loaded key
    \param parent pointer to a struct of WOLFTPM2_HANDLE type, specifying a TPM 2.0 Primary Key to be used as the parent(Storage Key)
    \param auth pointer to a string constant, specifying the password authorization of the TPM 2.0 key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_CreatePrimaryKey
    \sa wolfTPM2_SetAuthHandle
    \sa wolfTPM2_UnloadHandle
*/
WOLFTPM_API int wolfTPM2_ChangeAuthKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    WOLFTPM2_HANDLE* parent, const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Single function to prepare and create a TPM 2.0 Key
    \note This function only creates the key material and stores it into the keyblob argument. To load the key use wolfTPM2_LoadKey

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param parent pointer to a struct of WOLFTPM2_HANDLE type, specifying the a 2.0 Primary Key to be used as the parent(Storage Key)
    \param publicTemplate pointer to a TPMT_PUBLIC structure populated manually or using one of the wolfTPM2_GetKeyTemplate_... wrappers
    \param auth pointer to a string constant, specifying the password authorization for the TPM 2.0 Key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_LoadKey
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
    \sa wolfTPM2_CreatePrimaryKey
*/
WOLFTPM_API int wolfTPM2_CreateKey(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEYBLOB* keyBlob, WOLFTPM2_HANDLE* parent,
    TPMT_PUBLIC* publicTemplate, const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Single function to load a TPM 2.0 key
    \note To load a TPM 2.0 key its parent(Primary Key) should also be loaded prior to this operation. Primary Keys are loaded when they are created.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param keyBlob pointer to a struct of WOLFTPM2_KEYBLOB type
    \param parent pointer to a struct of WOLFTPM2_HANDLE type, specifying a TPM 2.0 Primary Key to be used as the parent(Storage Key)

    \sa wolfTPM2_CreateKey
    \sa wolfTPM2_CreatePrimaryKey
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
*/
WOLFTPM_API int wolfTPM2_LoadKey(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEYBLOB* keyBlob, WOLFTPM2_HANDLE* parent);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Single function to create and load a TPM 2.0 Key in one step

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param parent pointer to a struct of WOLFTPM2_HANDLE type, specifying a TPM 2.0 Primary Key to be used as the parent(Storage Key)
    \param publicTemplate pointer to a TPMT_PUBLIC structure populated manually or using one of the wolfTPM2_GetKeyTemplate_... wrappers
    \param auth pointer to a string constant, specifying the password authorization of the TPM 2.0 key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_CreateKey
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
*/
WOLFTPM_API int wolfTPM2_CreateAndLoadKey(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* key, WOLFTPM2_HANDLE* parent, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Creates and loads a key using single TPM 2.0 operation, and stores encrypted private key material

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type, contains private key material as encrypted data
    \param parent pointer to a struct of WOLFTPM2_HANDLE type, specifying a TPM 2.0 Primary Key to be used as the parent(Storage Key)
    \param publicTemplate pointer to a TPMT_PUBLIC structure populated manually or using one of the wolfTPM2_GetKeyTemplate_... wrappers
    \param auth pointer to a string constant, specifying the password authorization of the TPM 2.0 key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_CreateAndLoadKey
    \sa wolfTPM2_CreateKey
    \sa wolfTPM2_LoadKey
*/
WOLFTPM_API int wolfTPM2_CreateLoadedKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEYBLOB* keyBlob,
    WOLFTPM2_HANDLE* parent, TPMT_PUBLIC* publicTemplate,
    const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Wrapper to load the public part of an external key
    \note The key must be formatted to the format expected by the TPM, see the 'pub' argument and the alternative wrappers.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param pub pointer to a populated structure of TPM2B_PUBLIC type

    \sa wolfTPM2_LoadRsaPublicKey
    \sa wolfTPM2_LoadEccPublicKey
    \sa wolfTPM2_wolfTPM2_LoadPrivateKey
*/
WOLFTPM_API int wolfTPM2_LoadPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const TPM2B_PUBLIC* pub);

/* Same as wolfTPM2_LoadPublicKey, but adds hierarchy option (default is owner) */
WOLFTPM_API int wolfTPM2_LoadPublicKey_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const TPM2B_PUBLIC* pub, TPM_HANDLE hierarchy);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Single function to import an external private key and load it into the TPM in one step
    \note The private key material needs to be prepared in a format that the TPM expects, see the 'sens' argument

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param pub pointer to a populated structure of TPM2B_PUBLIC type
    \param sens pointer to a populated structure of TPM2B_SENSITIVE type

    \sa wolfTPM2_CreateKey
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
*/
WOLFTPM_API int wolfTPM2_LoadPrivateKey(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEY* key, const TPM2B_PUBLIC* pub,
    TPM2B_SENSITIVE* sens);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import an external private key under a parent key. The key is returned as a key blob and is not loaded.
    \note The primary key material needs to be prepared in a format that the TPM expects, see the 'sens' argument
    \note Use wolfTPM2_LoadKey to load the returned key blob, or wolfTPM2_LoadPrivateKey to import and load in one step

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param pub pointer to a populated structure of TPM2B_PUBLIC type
    \param sens pointer to a populated structure of TPM2B_SENSITIVE type

    \sa wolfTPM2_LoadKey
    \sa wolfTPM2_LoadPrivateKey
    \sa wolfTPM2_ImportRsaPrivateKey
    \sa wolfTPM2_ImportEccPrivateKey
*/
WOLFTPM_API int wolfTPM2_ImportPrivateKey(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob, const TPM2B_PUBLIC* pub,
    TPM2B_SENSITIVE* sens);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import the public part of an external RSA key
    \note Recommended for use, because it does not require TPM format of the public part

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param rsaPub pointer to a byte buffer containing the public key material
    \param rsaPubSz integer value of word32 type, specifying the buffer size
    \param exponent integer value of word32 type, specifying the RSA exponent

    \sa wolfTPM2_LoadRsaPublicKey_ex
    \sa wolfTPM2_LoadPublicKey
    \sa wolfTPM2_LoadEccPublicKey
    \sa wolfTPM2_ReadPublicKey
*/
WOLFTPM_API int wolfTPM2_LoadRsaPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Advanced helper function to import the public part of an external RSA key
    \note Allows the developer to specify TPM hashing algorithm and RSA scheme

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param rsaPub pointer to a byte buffer containing the public key material
    \param rsaPubSz integer value of word32 type, specifying the buffer size
    \param exponent integer value of word32 type, specifying the RSA exponent
    \param scheme value of TPMI_ALG_RSA_SCHEME type, specifying the RSA scheme
    \param hashAlg value of TPMI_ALG_HASH type, specifying the TPM hashing algorithm

    \sa wolfTPM2_LoadRsaPublicKey
    \sa wolfTPM2_LoadPublicKey
    \sa wolfTPM2_LoadEccPublicKey
    \sa wolfTPM2_ReadPublicKey
*/
WOLFTPM_API int wolfTPM2_LoadRsaPublicKey_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import an external RSA private key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: arguments size is larger than what the TPM buffers allow

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param rsaPub pointer to a byte buffer, containing the public part of the RSA key
    \param rsaPubSz integer value of word32 type, specifying the public part buffer size
    \param exponent integer value of word32 type, specifying the RSA exponent
    \param rsaPriv pointer to a byte buffer, containing the private material of the RSA key
    \param rsaPrivSz integer value of word32 type, specifying the private material buffer size
    \param scheme value of TPMI_ALG_RSA_SCHEME type, specifying the RSA scheme
    \param hashAlg integer value of TPMI_ALG_HASH type, specifying a supported TPM 2.0 hash algorithm

    \note The imported key is created with both sign and decrypt usage. To
    import a single-purpose key, call wolfTPM2_ImportRsaPrivateKeySeed with a
    restricted objectAttributes set.

    \sa wolfTPM2_ImportRsaPrivateKeySeed
    \sa wolfTPM2_LoadRsaPrivateKey
    \sa wolfTPM2_LoadRsaPrivateKey_ex
    \sa wolfTPM2_LoadPrivateKey
*/
WOLFTPM_API int wolfTPM2_ImportRsaPrivateKey(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent,
    const byte* rsaPriv, word32 rsaPrivSz,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import an external RSA private key with custom seed

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: arguments size is larger than what the TPM buffers allow

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param rsaPub pointer to a byte buffer, containing the public part of the RSA key
    \param rsaPubSz integer value of word32 type, specifying the public part buffer size
    \param exponent integer value of word32 type, specifying the RSA exponent
    \param rsaPriv pointer to a byte buffer, containing the private material of the RSA key
    \param rsaPrivSz integer value of word32 type, specifying the private material buffer size
    \param scheme value of TPMI_ALG_RSA_SCHEME type, specifying the RSA scheme
    \param hashAlg integer value of TPMI_ALG_HASH type, specifying a supported TPM 2.0 hash algorithm
    \param attributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM (or 0 to automatically populate)
    \param seedSz Optional (use NULL) or supply a custom seed for KDF
    \param seed Size of the seed (use 32 bytes for SHA2-256)

    \sa wolfTPM2_ImportRsaPrivateKey
    \sa wolfTPM2_LoadRsaPrivateKey
    \sa wolfTPM2_LoadRsaPrivateKey_ex
    \sa wolfTPM2_LoadPrivateKey
*/
WOLFTPM_API int wolfTPM2_ImportRsaPrivateKeySeed(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent,
    const byte* rsaPriv, word32 rsaPrivSz,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg,
    TPMA_OBJECT attributes, byte* seed, word32 seedSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import and load an external RSA private key in one step

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param rsaPub pointer to a byte buffer, containing the public part of the RSA key
    \param rsaPubSz integer value of word32 type, specifying the public part buffer size
    \param exponent integer value of word32 type, specifying the RSA exponent
    \param rsaPriv pointer to a byte buffer, containing the private material of the RSA key
    \param rsaPrivSz integer value of word32 type, specifying the private material buffer size

    \sa wolfTPM2_ImportRsaPrivateKey
    \sa wolfTPM2_LoadRsaPrivateKey_ex
    \sa wolfTPM2_LoadPrivateKey
*/
WOLFTPM_API int wolfTPM2_LoadRsaPrivateKey(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEY* key,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent,
    const byte* rsaPriv, word32 rsaPrivSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Advanced helper function to import and load an external RSA private key in one step

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param rsaPub pointer to a byte buffer, containing the public part of the RSA key
    \param rsaPubSz integer value of word32 type, specifying the public part buffer size
    \param exponent integer value of word32 type, specifying the RSA exponent
    \param rsaPriv pointer to a byte buffer, containing the private material of the RSA key
    \param rsaPrivSz integer value of word32 type, specifying the private material buffer size
    \param scheme value of TPMI_ALG_RSA_SCHEME type, specifying the RSA scheme
    \param hashAlg value of TPMI_ALG_HASH type, specifying the TPM hashing algorithm

    \warning If key->handle.auth is empty the key is loaded with empty
    authorization and any caller holding the handle can use it. Set
    key->handle.auth (e.g. via wolfTPM2_SetKeyAuthPassword) before loading
    to require a password.

    \sa wolfTPM2_LoadRsaPrivateKey
    \sa wolfTPM2_LoadPrivateKey
    \sa wolfTPM2_ImportRsaPrivateKey
    \sa wolfTPM2_LoadEccPrivateKey
    \sa wolfTPM2_SetKeyAuthPassword
*/
WOLFTPM_API int wolfTPM2_LoadRsaPrivateKey_ex(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEY* key,
    const byte* rsaPub, word32 rsaPubSz, word32 exponent,
    const byte* rsaPriv, word32 rsaPrivSz,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import the public part of an external ECC key
    \note Recommended for use, because it does not require TPM format of the public part

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param curveId integer value, one of the accepted TPM_ECC_CURVE values
    \param eccPubX pointer to a byte buffer containing the public material of point X
    \param eccPubXSz integer value of word32 type, specifying the point X buffer size
    \param eccPubY pointer to a byte buffer containing the public material of point Y
    \param eccPubYSz integer value of word32 type, specifying the point Y buffer size

    \sa wolfTPM2_LoadPublicKey
    \sa wolfTPM2_LoadRsaPublicKey
    \sa wolfTPM2_ReadPublicKey
    \sa wolfTPM2_LoadEccPrivateKey
*/

WOLFTPM_API int wolfTPM2_LoadEccPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    int curveId, const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Variant of wolfTPM2_LoadEccPublicKey that lets the caller select
        the signing scheme, hash algorithm, and object attributes - required
        for loading ECDH peer keys (decrypt attribute) or non-default
        scheme/hash combinations.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments, or scheme is
        TPM_ALG_ECDAA (use wolfTPM2_LoadPublicKey directly for ECDAA)
    \return BUFFER_E: caller buffer is too small for ECC point coordinates

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param curveId integer value, one of the accepted TPM_ECC_CURVE values
    \param eccPubX pointer to a byte buffer containing the public material of point X
    \param eccPubXSz integer value of word32 type, specifying the point X buffer size
    \param eccPubY pointer to a byte buffer containing the public material of point Y
    \param eccPubYSz integer value of word32 type, specifying the point Y buffer size
    \param scheme ECC signing scheme (e.g. TPM_ALG_ECDSA, TPM_ALG_ECDH,
        TPM_ALG_NULL). Use TPM_ALG_ECDH for ECDH peer keys
    \param hashAlg hash algorithm bound to scheme; ignored when scheme is
        TPM_ALG_NULL
    \param objectAttributes TPMA_OBJECT bitmask. Use TPMA_OBJECT_decrypt for
        ECDH peer keys, TPMA_OBJECT_sign for verification keys; typically
        OR'd with TPMA_OBJECT_userWithAuth and TPMA_OBJECT_noDA

    \sa wolfTPM2_LoadEccPublicKey
    \sa wolfTPM2_LoadRsaPublicKey_ex
*/
WOLFTPM_API int wolfTPM2_LoadEccPublicKey_ex(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* key, int curveId,
    const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    TPMI_ALG_ECC_SCHEME scheme, TPMI_ALG_HASH hashAlg,
    TPMA_OBJECT objectAttributes);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import the private material of an external ECC key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param curveId integer value, one of the accepted TPM_ECC_CURVE values
    \param eccPubX pointer to a byte buffer containing the public material of point X
    \param eccPubXSz integer value of word32 type, specifying the point X buffer size
    \param eccPubY pointer to a byte buffer containing the public material of point Y
    \param eccPubYSz integer value of word32 type, specifying the point Y buffer size
    \param eccPriv pointer to a byte buffer containing the private material
    \param eccPrivSz integer value of word32 type, specifying the private material size

    \note The imported key is created with both sign and decrypt usage. To
    import a single-purpose key, call wolfTPM2_ImportEccPrivateKeySeed with a
    restricted objectAttributes set.

    \sa wolfTPM2_ImportEccPrivateKeySeed
    \sa wolfTPM2_LoadEccPrivateKey
    \sa wolfTPM2_LoadEccPrivateKey_ex
    \sa wolfTPM2_LoadPrivateKey
*/
WOLFTPM_API int wolfTPM2_ImportEccPrivateKey(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob, int curveId,
    const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    const byte* eccPriv, word32 eccPrivSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import the private material of an external ECC key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param curveId integer value, one of the accepted TPM_ECC_CURVE values
    \param eccPubX pointer to a byte buffer containing the public material of point X
    \param eccPubXSz integer value of word32 type, specifying the point X buffer size
    \param eccPubY pointer to a byte buffer containing the public material of point Y
    \param eccPubYSz integer value of word32 type, specifying the point Y buffer size
    \param eccPriv pointer to a byte buffer containing the private material
    \param eccPrivSz integer value of word32 type, specifying the private material size
    \param attributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM (or 0 to automatically populate)
    \param seedSz Optional (use NULL) or supply a custom seed for KDF
    \param seed Size of the seed (use 32 bytes for SHA2-256)

    \sa wolfTPM2_ImportEccPrivateKey
    \sa wolfTPM2_LoadEccPrivateKey
    \sa wolfTPM2_LoadEccPrivateKey_ex
    \sa wolfTPM2_LoadPrivateKey
*/
WOLFTPM_API int wolfTPM2_ImportEccPrivateKeySeed(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob, int curveId,
    const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    const byte* eccPriv, word32 eccPrivSz,
    TPMA_OBJECT attributes, byte* seed, word32 seedSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import and load an external ECC private key in one step

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a struct of WOLFTPM2_HANDLE type (required, must be a loaded storage key)
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param curveId integer value, one of the accepted TPM_ECC_CURVE values
    \param eccPubX pointer to a byte buffer containing the public material of point X
    \param eccPubXSz integer value of word32 type, specifying the point X buffer size
    \param eccPubY pointer to a byte buffer containing the public material of point Y
    \param eccPubYSz integer value of word32 type, specifying the point Y buffer size
    \param eccPriv pointer to a byte buffer containing the private material
    \param eccPrivSz integer value of word32 type, specifying the private material size

    \warning If key->handle.auth is empty the key is loaded with empty
    authorization and any caller holding the handle can use it. Set
    key->handle.auth (e.g. via wolfTPM2_SetKeyAuthPassword) before loading
    to require a password.

    \sa wolfTPM2_ImportEccPrivateKey
    \sa wolfTPM2_LoadEccPublicKey
    \sa wolfTPM2_LoadPrivateKey
    \sa wolfTPM2_SetKeyAuthPassword
*/
WOLFTPM_API int wolfTPM2_LoadEccPrivateKey(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEY* key,
    int curveId, const byte* eccPubX, word32 eccPubXSz,
    const byte* eccPubY, word32 eccPubYSz,
    const byte* eccPriv, word32 eccPrivSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to receive the public part of a loaded TPM object using its handle
    \note The public part of a TPM symmetric keys contains just TPM meta data

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty struct of WOLFTPM2_KEY type
    \param handle integer value of TPM_HANDLE type, specifying handle of a loaded TPM object

    \sa wolfTPM2_LoadRsaPublicKey
    \sa wolfTPM2_LoadEccPublicKey
    \sa wolfTPM2_LoadPublicKey
*/
WOLFTPM_API int wolfTPM2_ReadPublicKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const TPM_HANDLE handle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Using this wrapper a secret can be sealed inside a TPM 2.0 Key
    \note The secret size can not be larger than 128 bytes

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param parent pointer to a struct of WOLFTPM2_HANDLE type, specifying the a 2.0 Primary Key to be used as the parent(Storage Key)
    \param publicTemplate pointer to a TPMT_PUBLIC structure populated using one of the wolfTPM2_GetKeyTemplate_KeySeal
    \param auth pointer to a string constant, specifying the password authorization for the TPM 2.0 Key
    \param authSz integer value, specifying the size of the password authorization, in bytes
    \param sealData pointer to a byte buffer, containing the secret(user data) to be sealed
    \param sealSize integer value, specifying the size of the seal buffer, in bytes

    \sa wolfTPM2_GetKeyTemplate_KeySeal
    \sa TPM2_Unseal
    \sa wolfTPM2_CreatePrimary
*/
WOLFTPM_API int wolfTPM2_CreateKeySeal(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEYBLOB* keyBlob, WOLFTPM2_HANDLE* parent,
    TPMT_PUBLIC* publicTemplate, const byte* auth, int authSz,
    const byte* sealData, int sealSize);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Using this wrapper a secret can be sealed inside a TPM 2.0 Key with pcr selection
    \note The secret size can not be larger than 128 bytes

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a WOLFTPM2_DEV struct
    \param keyBlob pointer to an empty struct of WOLFTPM2_KEYBLOB type
    \param parent pointer to a struct of WOLFTPM2_HANDLE type, specifying the a 2.0 Primary Key to be used as the parent(Storage Key)
    \param publicTemplate pointer to a TPMT_PUBLIC structure populated using one of the wolfTPM2_GetKeyTemplate_KeySeal
    \param auth pointer to a string constant, specifying the password authorization for the TPM 2.0 Key
    \param authSz integer value, specifying the size of the password authorization, in bytes
    \param pcrAlg hash algorithm to use when calculating pcr digest
    \param pcrArray optional array of pcrs to be used when creating the tpm object
    \param pcrArraySz length of the pcrArray
    \param sealData pointer to a byte buffer, containing the secret(user data) to be sealed
    \param sealSize integer value, specifying the size of the seal buffer, in bytes

    \sa wolfTPM2_GetKeyTemplate_KeySeal
    \sa TPM2_Unseal
    \sa wolfTPM2_CreatePrimary
*/
WOLFTPM_API int wolfTPM2_CreateKeySeal_ex(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEYBLOB* keyBlob, WOLFTPM2_HANDLE* parent,
    TPMT_PUBLIC* publicTemplate, const byte* auth, int authSz,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz,
    const byte* sealData, int sealSize);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to generate a hash of the public area of an object in the format expected by the TPM
    \note Computed TPM name includes hash of the TPM_ALG_ID and the public are of the object

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param pub pointer to a populated structure of TPM2B_PUBLIC type, containing the public area of a TPM object
    \param out pointer to an empty struct of TPM2B_NAME type, to store the computed name

    \sa wolfTPM2_ImportPrivateKey
*/
WOLFTPM_API int wolfTPM2_ComputeName(const TPM2B_PUBLIC* pub, TPM2B_NAME* out);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to convert TPM2B_SENSITIVE to TPM2B_PRIVATE

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param sens pointer to a correctly populated structure of TPM2B_SENSITIVE type
    \param priv pointer to an empty struct of TPM2B_PRIVATE type
    \param nameAlg integer value of TPMI_ALG_HASH type, specifying a valid TPM2 hashing algorithm
    \param name pointer to a TPM2B_NAME structure
    \param parentKey pointer to a WOLFTPM2_KEY structure, specifying a parentKey, if it exists
    \param sym pointer to a structure of TPMT_SYM_DEF_OBJECT type
    \param symSeed pointer to a structure of derived secret (RSA=random, ECC=ECDHE)

    \sa wolfTPM2_ImportPrivateKey
*/
WOLFTPM_API int wolfTPM2_SensitiveToPrivate(TPM2B_SENSITIVE* sens, TPM2B_PRIVATE* priv,
    TPMI_ALG_HASH nameAlg, TPM2B_NAME* name, const WOLFTPM2_KEY* parentKey,
    TPMT_SYM_DEF_OBJECT* sym, TPM2B_DATA* symSeed);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Converts a big-endian byte array to a native word32 value.
    Used for RSA exponent conversion from ASN.1/DER format.

    \param e pointer to big-endian byte array
    \param eSz size of the byte array (max 4 bytes)

    \return word32 value in native byte order
*/
WOLFTPM_API word32 wolfTPM2_RsaKey_Exponent(const byte* e, word32 eSz);

#ifndef WOLFTPM2_NO_WOLFCRYPT
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import PEM/DER or RSA/ECC private key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param keyType The type of key (TPM_ALG_RSA or TPM_ALG_ECC)
    \param parentKey pointer to a WOLFTPM2_KEY struct, pointing to a Primary Key or TPM Hierarchy
    \param keyBlob pointer to a struct of WOLFTPM2_KEYBLOB type, to import the private key to
    \param encodingType ENCODING_TYPE_PEM or ENCODING_TYPE_ASN1 (DER)
    \param input buffer holding the rsa pem
    \param inSz length of the input pem buffer
    \param pass optional password of the key
    \param objectAttributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM
    \param seedSz Optional (use NULL) or supply a custom seed for KDF
    \param seed Size of the seed (use 32 bytes for SHA2-256)
*/
WOLFTPM_API int wolfTPM2_ImportPrivateKeyBuffer(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, int keyType, WOLFTPM2_KEYBLOB* keyBlob,
    int encodingType, const char* input, word32 inSz, const char* pass,
    TPMA_OBJECT objectAttributes, byte* seed, word32 seedSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import PEM/DER formatted RSA/ECC public key

    \return TPM_RC_SUCCESS: successful - populates key->pub
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param keyType The type of key (TPM_ALG_RSA or TPM_ALG_ECC)
    \param key pointer to a struct of WOLFTPM2_KEY type, to import the public key to
    \param encodingType ENCODING_TYPE_PEM or ENCODING_TYPE_ASN1 (DER)
    \param input buffer holding the rsa pem
    \param inSz length of the input pem buffer
    \param objectAttributes integer value of OR'd TPMA_OBJECT_* types
*/
WOLFTPM_API int wolfTPM2_ImportPublicKeyBuffer(WOLFTPM2_DEV* dev, int keyType,
    WOLFTPM2_KEY* key, int encodingType, const char* input, word32 inSz,
    TPMA_OBJECT objectAttributes);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to export a TPM RSA/ECC public key with PEM/DER formatting

    \return TPM_RC_SUCCESS: successful - populates key->pub
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BUFFER_E: insufficient space in provided buffer
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param tpmKey pointer to a WOLFTPM2_KEY with populated key
    \param encodingType ENCODING_TYPE_PEM or ENCODING_TYPE_ASN1 (DER)
    \param out buffer to export public key
    \param outSz pointer to length of the out buffer
*/
WOLFTPM_API int wolfTPM2_ExportPublicKeyBuffer(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* tpmKey,
    int encodingType, byte* out, word32* outSz);

#ifndef NO_RSA

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import Der rsa key directly

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a WOLFTPM2_KEY struct, pointing to a Primary Key or TPM Hierarchy
    \param keyBlob pointer to a struct of WOLFTPM2_KEYBLOB type, to import the rsa key to
    \param input buffer holding the rsa der
    \param inSz length of the input der buffer
    \param scheme value of TPMI_ALG_RSA_SCHEME type, specifying the RSA scheme
    \param hashAlg value of TPMI_ALG_HASH type, specifying the TPM hashing algorithm
*/
WOLFTPM_API int wolfTPM2_RsaPrivateKeyImportDer(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob, const byte* input,
    word32 inSz, TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to import Pem rsa key directly

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a WOLFTPM2_KEY struct, pointing to a Primary Key or TPM Hierarchy
    \param keyBlob pointer to a struct of WOLFTPM2_KEYBLOB type, to import the rsa key to
    \param input buffer holding the rsa pem
    \param inSz length of the input pem buffer
    \param pass optional password of the key
    \param scheme value of TPMI_ALG_RSA_SCHEME type, specifying the RSA scheme
    \param hashAlg value of TPMI_ALG_HASH type, specifying the TPM hashing algorithm
*/
WOLFTPM_API int wolfTPM2_RsaPrivateKeyImportPem(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, WOLFTPM2_KEYBLOB* keyBlob,
    const char* input, word32 inSz, char* pass,
    TPMI_ALG_RSA_SCHEME scheme, TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Extract a RSA TPM key and convert it to a wolfcrypt key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param tpmKey pointer to a struct of WOLFTPM2_KEY type, holding a TPM key
    \param wolfKey pointer to an empty struct of RsaKey type, to store the converted key

    \sa wolfTPM2_RsaKey_WolfToTpm
    \sa wolfTPM2_RsaKey_WolfToTpm_ex
*/
WOLFTPM_API int wolfTPM2_RsaKey_TpmToWolf(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* tpmKey,
    RsaKey* wolfKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Convert a public RSA TPM key to PEM format public key.
    Note: This API is a wrapper around wolfTPM2_ExportPublicKeyBuffer

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param keyBlob pointer to a struct of WOLFTPM2_KEY type, holding a TPM key
    \param pem pointer to an array of byte type, used as temporary storage for PEM conversation
    \param pemSz pointer to integer variable, to store the used buffer size

    \sa wolfTPM2_ExportPublicKeyBuffer
    \sa wolfTPM2_RsaKey_TpmToWolf
    \sa wolfTPM2_RsaKey_WolfToTpm
*/
WOLFTPM_API int wolfTPM2_RsaKey_TpmToPemPub(WOLFTPM2_DEV* dev,
                                         WOLFTPM2_KEY* keyBlob,
                                         byte* pem, word32* pemSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import a RSA wolfcrypt key into the TPM
    \note Allows the use of externally generated keys by wolfcrypt to be used with TPM 2.0

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param wolfKey pointer to a struct of RsaKey type, holding a wolfcrypt key
    \param tpmKey pointer to an empty struct of WOLFTPM2_KEY type, to hold the imported TPM key

    \sa wolfTPM2_RsaKey_TpmToWolf
*/
WOLFTPM_API int wolfTPM2_RsaKey_WolfToTpm(WOLFTPM2_DEV* dev, RsaKey* wolfKey,
    WOLFTPM2_KEY* tpmKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import a RSA wolfcrypt key into the TPM under a specific Primary Key or Hierarchy
    \note Allows the use of wolfcrypt generated keys with wolfTPM

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a WOLFTPM2_KEY struct, pointing to a Primary Key or TPM Hierarchy
    \param wolfKey pointer to a struct of RsaKey type, holding a wolfcrypt key
    \param tpmKey pointer to an empty struct of WOLFTPM2_KEY type, to hold the imported TPM key

    \sa wolfTPM2_RsaKey_WolfToTpm
    \sa wolfTPM2_RsaKey_TpmToWolf
*/
WOLFTPM_API int wolfTPM2_RsaKey_WolfToTpm_ex(WOLFTPM2_DEV* dev,
    const WOLFTPM2_KEY* parentKey, RsaKey* wolfKey, WOLFTPM2_KEY* tpmKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create an encrypted RSA key blob from a wolfCrypt key under a specific parent key
    \note Creates an encrypted version of the key in WOLFTPM2_KEYBLOB format, but does not load the key into the TPM. Use wolfTPM2_LoadKey() to load the key.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a WOLFTPM2_KEY struct, pointing to a Primary Key or TPM Hierarchy
    \param wolfKey pointer to a struct of RsaKey type, holding a wolfcrypt key
    \param tpmKey pointer to an empty struct of WOLFTPM2_KEYBLOB type, to hold the encrypted key blob

    \sa wolfTPM2_LoadKey
    \sa wolfTPM2_RsaKey_WolfToTpm_ex
    \sa wolfTPM2_CreateEccKeyBlob
*/
WOLFTPM_API int wolfTPM2_CreateRsaKeyBlob(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* parentKey,
    RsaKey* wolfKey, WOLFTPM2_KEYBLOB* tpmKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import a PEM format public key from a file into the TPM

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)

    \param dev pointer to a TPM2_DEV struct
    \param tpmKey pointer to an empty struct of WOLFTPM2_KEY type, to hold the imported TPM key
    \param pem pointer to an array of byte type, containing a PEM formatted public key material
    \param pemSz pointer to integer variable, specifying the size of PEM key data

    \sa wolfTPM2_RsaKey_WolfToTpm
    \sa wolfTPM2_RsaKey_TpmToPem
    \sa wolfTPM2_RsaKey_TpmToWolf
*/
WOLFTPM_API int wolfTPM2_RsaKey_PubPemToTpm(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* tpmKey, const byte* pem, word32 pemSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import DER RSA private or public key into TPM public and sensitive structures. This does not make any calls to TPM hardware.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)

    \param der The der encoding of the content of the extension.
    \param derSz The size in bytes of the der encoding.
    \param pub pointer to a populated structure of TPM2B_PUBLIC type
    \param sens pointer to a populated structure of TPM2B_SENSITIVE type
    \param attributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM (or 0 to automatically populate)

    \sa wolfTPM2_ImportPublicKeyBuffer
    \sa wolfTPM2_ImportPrivateKeyBuffer
    \sa wolfTPM2_DecodeEccDer
*/
WOLFTPM_API int wolfTPM2_DecodeRsaDer(const byte* der, word32 derSz,
    TPM2B_PUBLIC* pub, TPM2B_SENSITIVE* sens, TPMA_OBJECT attributes);
#endif /* !NO_RSA */

#ifdef HAVE_ECC
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Extract a ECC TPM key and convert to to a wolfcrypt key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param tpmKey pointer to a struct of WOLFTPM2_KEY type, holding a TPM key
    \param wolfKey pointer to an empty struct of ecc_key type, to store the converted key

    \sa wolfTPM2_EccKey_WolfToTpm
    \sa wolfTPM2_EccKey_WolfToTpm_ex
*/
WOLFTPM_API int wolfTPM2_EccKey_TpmToWolf(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* tpmKey,
    ecc_key* wolfKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import a ECC wolfcrypt key into the TPM
    \note Allows the use of externally generated keys by wolfcrypt to be used with TPM 2.0

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param wolfKey pointer to a struct of ecc_key type, holding a wolfcrypt key
    \param tpmKey pointer to an empty struct of WOLFTPM2_KEY type, to hold the imported TPM key

    \sa wolfTPM2_EccKey_TpmToWolf
*/
WOLFTPM_API int wolfTPM2_EccKey_WolfToTpm(WOLFTPM2_DEV* dev, ecc_key* wolfKey,
    WOLFTPM2_KEY* tpmKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import ECC wolfcrypt key into the TPM under a specific Primary Key or Hierarchy
    \note Allows the use of wolfcrypt generated keys with wolfTPM

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a WOLFTPM2_KEY struct, pointing to a Primary Key or TPM Hierarchy
    \param wolfKey pointer to a struct of ecc_key type, holding a wolfcrypt key
    \param tpmKey pointer to an empty struct of WOLFTPM2_KEY type, to hold the imported TPM key

    \sa wolfTPM2_EccKey_WolfToTPM
    \sa wolfTPM2_EccKey_TpmToWolf
*/
WOLFTPM_API int wolfTPM2_EccKey_WolfToTpm_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* parentKey,
    ecc_key* wolfKey, WOLFTPM2_KEY* tpmKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create an encrypted ECC key blob from a wolfCrypt key under a specific parent key
    \note Creates an encrypted version of the key in WOLFTPM2_KEYBLOB format, but does not load the key into the TPM. Use wolfTPM2_LoadKey() to load the key.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a WOLFTPM2_KEY struct, pointing to a Primary Key or TPM Hierarchy
    \param wolfKey pointer to a struct of ecc_key type, holding a wolfcrypt key
    \param tpmKey pointer to an empty struct of WOLFTPM2_KEYBLOB type, to hold the encrypted key blob

    \sa wolfTPM2_LoadKey
    \sa wolfTPM2_EccKey_WolfToTpm_ex
    \sa wolfTPM2_CreateRsaKeyBlob
*/
WOLFTPM_API int wolfTPM2_CreateEccKeyBlob(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* parentKey,
    ecc_key* wolfKey, WOLFTPM2_KEYBLOB* tpmKey);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import a ECC public key generated from wolfcrypt key into the TPM
    \note Allows the use of externally generated public ECC key by wolfcrypt to be used with TPM 2.0

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param wolfKey pointer to a struct of ecc_key type, holding a wolfcrypt public ECC key
    \param pubPoint pointer to an empty struct of TPM2B_ECC_POINT type

    \sa wolfTPM2_EccKey_TpmToWolf
*/
WOLFTPM_API int wolfTPM2_EccKey_WolfToPubPoint(WOLFTPM2_DEV* dev, ecc_key* wolfKey,
    TPM2B_ECC_POINT* pubPoint);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Import DER ECC private or public key into TPM public and sensitive structures. This does not make any calls to TPM hardware.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)

    \param der The der encoding of the content of the extension.
    \param derSz The size in bytes of the der encoding.
    \param pub pointer to a populated structure of TPM2B_PUBLIC type
    \param sens pointer to a populated structure of TPM2B_SENSITIVE type
    \param attributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM (or 0 to automatically populate)

    \sa wolfTPM2_ImportPublicKeyBuffer
    \sa wolfTPM2_ImportPrivateKeyBuffer
    \sa wolfTPM2_DecodeRsaDer
*/
WOLFTPM_API int wolfTPM2_DecodeEccDer(const byte* der, word32 derSz,
    TPM2B_PUBLIC* pub, TPM2B_SENSITIVE* sens, TPMA_OBJECT attributes);
#endif /* HAVE_ECC */
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to sign arbitrary data using a TPM key
    \note An RSA key without a scheme is used as RSASSA with SHA-256, so the
    digest must be 32 bytes.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM key material
    \param digest pointer to a byte buffer, containing the arbitrary data
    \param digestSz integer value, specifying the size of the digest buffer, in bytes
    \param sig pointer to a byte buffer, containing the generated signature
    \param sigSz integer value, specifying the size of the signature buffer, in bytes

    \sa wolfTPM2_VerifyHash
    \sa wolfTPM2_SignHashScheme
    \sa wolfTPM2_VerifyHashScheme
*/
WOLFTPM_API int wolfTPM2_SignHash(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, byte* sig, int* sigSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Advanced helper function to sign arbitrary data using a TPM key, and specify the signature scheme and hashing algorithm
    \note ECC signatures contain fixed-width R followed by S, each padded
    to the signing key curve size.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM key material
    \param digest pointer to a byte buffer, containing the arbitrary data
    \param digestSz integer value, specifying the size of the digest buffer, in bytes
    \param sig pointer to a byte buffer, containing the generated signature
    \param sigSz integer value, specifying the size of the signature buffer, in bytes
    \param sigAlg integer value of TPMI_ALG_SIG_SCHEME type, specifying a supported TPM 2.0 signature scheme
    \param hashAlg integer value of TPMI_ALG_HASH type, specifying a supported TPM 2.0 hash algorithm

    \sa wolfTPM2_SignHash
    \sa wolfTPM2_VerifyHash
    \sa wolfTPM2_VerifyHashScheme
*/
WOLFTPM_API int wolfTPM2_SignHashScheme(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, byte* sig, int* sigSz,
    TPMI_ALG_SIG_SCHEME sigAlg, TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to verify a TPM generated signature
    \note An RSA key without a scheme is used as RSASSA with SHA-256, so the
    digest must be 32 bytes.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM 2.0 key material
    \param sig pointer to a byte buffer, containing the generated signature
    \param sigSz integer value, specifying the size of the signature buffer, in bytes
    \param digest pointer to a byte buffer, containing the signed data
    \param digestSz integer value, specifying the size of the digest buffer, in bytes

    \sa wolfTPM2_SignHash
    \sa wolfTPM2_SignHashScheme
    \sa wolfTPM2_VerifyHashScheme
    \sa wolfTPM2_VerifyHash_ex
*/
WOLFTPM_API int wolfTPM2_VerifyHash(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* sig, int sigSz, const byte* digest, int digestSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to verify a TPM generated signature
    \note An RSA key without a scheme is verified as RSASSA with hashAlg.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM 2.0 key material
    \param sig pointer to a byte buffer, containing the generated signature
    \param sigSz integer value, specifying the size of the signature buffer, in bytes
    \param digest pointer to a byte buffer, containing the signed data
    \param digestSz integer value, specifying the size of the digest buffer, in bytes
    \param hashAlg hash algorithm used to sign

    \sa wolfTPM2_SignHash
    \sa wolfTPM2_SignHashScheme
    \sa wolfTPM2_VerifyHashScheme
*/
WOLFTPM_API int wolfTPM2_VerifyHash_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* sig, int sigSz, const byte* digest, int digestSz,
    int hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Advanced helper function to verify a TPM generated signature

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM 2.0 key material
    \param sig pointer to a byte buffer, containing the generated signature
    \param sigSz integer value, specifying the size of the signature buffer, in bytes
    \param digest pointer to a byte buffer, containing the signed data
    \param digestSz integer value, specifying the size of the digest buffer, in bytes
    \param sigAlg integer value of TPMI_ALG_SIG_SCHEME type, specifying a supported TPM 2.0 signature scheme
    \param hashAlg integer value of TPMI_ALG_HASH type, specifying a supported TPM 2.0 hash algorithm

    \sa wolfTPM2_SignHash
    \sa wolfTPM2_SignHashScheme
    \sa wolfTPM2_VerifyHash
*/
WOLFTPM_API int wolfTPM2_VerifyHashScheme(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* sig, int sigSz, const byte* digest, int digestSz,
    TPMI_ALG_SIG_SCHEME sigAlg, TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Advanced helper function to verify a TPM generated signature and return ticket

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM 2.0 key material
    \param sig pointer to a byte buffer, containing the generated signature
    \param sigSz integer value, specifying the size of the signature buffer, in bytes
    \param digest pointer to a byte buffer, containing the signed data
    \param digestSz integer value, specifying the size of the digest buffer, in bytes
    \param sigAlg integer value of TPMI_ALG_SIG_SCHEME type, specifying a supported TPM 2.0 signature scheme
    \param hashAlg integer value of TPMI_ALG_HASH type, specifying a supported TPM 2.0 hash algorithm
    \param checkTicket returns the validation ticket proving the signature for digest was checked

    \sa wolfTPM2_VerifyHashScheme
    \sa wolfTPM2_VerifyHashTicket
    \sa wolfTPM2_VerifyHash
*/
WOLFTPM_API int wolfTPM2_VerifyHashTicket(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* key, const byte* sig, int sigSz, const byte* digest,
    int digestSz, TPMI_ALG_SIG_SCHEME sigAlg, TPMI_ALG_HASH hashAlg,
    TPMT_TK_VERIFIED* checkTicket);

#ifdef WOLFTPM_PQC
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Start a signing sequence with context support
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param key Signing key
    \param context Signature context (for PQ algorithms like ML-DSA)
    \param contextSz Size of context buffer
    \param sequenceHandle Output sequence handle

    _Example_
    \code
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    TPM_HANDLE sequenceHandle;
    byte context[1024];
    int contextSz = sizeof(context);

    rc = wolfTPM2_SignSequenceStart(&dev, &key, context, contextSz, &sequenceHandle);
    \endcode

    \sa wolfTPM2_SignSequenceUpdate
    \sa wolfTPM2_SignSequenceComplete
    \sa wolfTPM2_VerifySequenceStart
*/
WOLFTPM_API int wolfTPM2_SignSequenceStart(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* context, int contextSz, TPM_HANDLE* sequenceHandle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Update a signing sequence with data
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param sequenceHandle Sequence handle from SignSequenceStart
    \param data Data to add to sequence
    \param dataSz Size of data buffer

    _Example_
    \code
    byte data[256];
    rc = wolfTPM2_SignSequenceUpdate(&dev, sequenceHandle, data, sizeof(data));
    \endcode

    \sa wolfTPM2_SignSequenceStart
    \sa wolfTPM2_SignSequenceComplete
*/
WOLFTPM_API int wolfTPM2_SignSequenceUpdate(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, const byte* data, int dataSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Complete a signing sequence
    \note ECC signatures contain fixed-width R followed by S, each padded
    to the signing key curve size.
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param sequenceHandle Sequence handle from SignSequenceStart
    \param key Signing key
    \param data Final data to add to sequence
    \param dataSz Size of data buffer
    \param sig Output signature buffer
    \param sigSz Input/output signature size
    \note This call always ends the sequence: the TPM consumes it on success
        and the wrapper flushes it on any failure (unless dev is NULL), so the
        caller must not use or flush sequenceHandle afterwards.

    _Example_
    \code
    byte sig[2048];
    int sigSz = sizeof(sig);
    rc = wolfTPM2_SignSequenceComplete(&dev, sequenceHandle, &key, data, dataSz, sig, &sigSz);
    \endcode

    \sa wolfTPM2_SignSequenceStart
    \sa wolfTPM2_SignSequenceUpdate
*/
WOLFTPM_API int wolfTPM2_SignSequenceComplete(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, WOLFTPM2_KEY* key, const byte* data, int dataSz,
    byte* sig, int* sigSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Start a verification sequence with context support
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param key Verification key
    \param context Signature context (for PQ algorithms like ML-DSA)
    \param contextSz Size of context buffer
    \param sequenceHandle Output sequence handle

    _Example_
    \code
    TPM_HANDLE sequenceHandle;
    byte context[1024];
    rc = wolfTPM2_VerifySequenceStart(&dev, &key, context, sizeof(context), &sequenceHandle);
    \endcode

    \sa wolfTPM2_VerifySequenceUpdate
    \sa wolfTPM2_VerifySequenceComplete
    \sa wolfTPM2_SignSequenceStart
*/
WOLFTPM_API int wolfTPM2_VerifySequenceStart(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* context, int contextSz, TPM_HANDLE* sequenceHandle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Update a verification sequence with data
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param sequenceHandle Sequence handle from VerifySequenceStart
    \param data Data to add to sequence
    \param dataSz Size of data buffer

    _Example_
    \code
    rc = wolfTPM2_VerifySequenceUpdate(&dev, sequenceHandle, data, sizeof(data));
    \endcode

    \sa wolfTPM2_VerifySequenceStart
    \sa wolfTPM2_VerifySequenceComplete
*/
WOLFTPM_API int wolfTPM2_VerifySequenceUpdate(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, const byte* data, int dataSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Complete a verification sequence
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param sequenceHandle Sequence handle from VerifySequenceStart
    \param key Verification key
    \param data Optional final chunk of message data; if non-NULL it is folded
        into the sequence via an internal TPM2_SequenceUpdate before the
        Complete is sent (Part 3 Sec.20.3 — the wire command itself only carries
        the signature; the message must already be accumulated in the
        sequence object on the TPM).
    \param dataSz Size of data buffer; pass 0 to skip the internal update.
    \param sig Signature to verify
    \param sigSz Size of signature buffer
    \param validation Optional output validation ticket
    \note This call always ends the sequence: the TPM consumes it on success
        and the wrapper flushes it on any failure (unless dev is NULL), so the
        caller must not use or flush sequenceHandle afterwards.

    _Example_
    \code
    TPMT_TK_VERIFIED validation;
    rc = wolfTPM2_VerifySequenceComplete(&dev, sequenceHandle, &key, data, dataSz, sig, sigSz, &validation);
    \endcode

    \sa wolfTPM2_VerifySequenceStart
    \sa wolfTPM2_VerifySequenceUpdate
*/
WOLFTPM_API int wolfTPM2_VerifySequenceComplete(WOLFTPM2_DEV* dev,
    TPM_HANDLE sequenceHandle, WOLFTPM2_KEY* key, const byte* data, int dataSz,
    const byte* sig, int sigSz, TPMT_TK_VERIFIED* validation);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Sign a digest with context support
    \note ECC signatures contain fixed-width R followed by S, each padded
    to the signing key curve size.
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param key Signing key
    \param digest Digest to sign
    \param digestSz Size of digest buffer
    \param context Signature context (for PQ algorithms like ML-DSA)
    \param contextSz Size of context buffer
    \param sig Output signature buffer
    \param sigSz Input/output signature size

    _Example_
    \code
    byte digest[64], sig[2048];
    int sigSz = sizeof(sig);
    byte context[1024];
    rc = wolfTPM2_SignDigest(&dev, &key, digest, sizeof(digest), context, sizeof(context), sig, &sigSz);
    \endcode

    \sa wolfTPM2_VerifyDigestSignature
    \sa wolfTPM2_SignHash
*/
WOLFTPM_API int wolfTPM2_SignDigest(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, const byte* context, int contextSz,
    byte* sig, int* sigSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: Verify a digest signature with context support
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param key Verification key
    \param digest Digest that was signed
    \param digestSz Size of digest buffer
    \param sig Signature to verify
    \param sigSz Size of signature buffer
    \param context Signature context (for PQ algorithms like ML-DSA)
    \param contextSz Size of context buffer
    \param validation Optional output validation ticket

    _Example_
    \code
    TPMT_TK_VERIFIED validation;
    rc = wolfTPM2_VerifyDigestSignature(&dev, &key, digest, sizeof(digest), sig, sigSz, context, sizeof(context), &validation);
    \endcode

    \sa wolfTPM2_SignDigest
    \sa wolfTPM2_VerifyHash
*/
WOLFTPM_API int wolfTPM2_VerifyDigestSignature(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* digest, int digestSz, const byte* sig, int sigSz,
    const byte* context, int contextSz, TPMT_TK_VERIFIED* validation);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: KEM Encapsulate (public key operation)
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param key Public key for encapsulation
    \param ciphertext Output ciphertext buffer
    \param ciphertextSz Input/output ciphertext size
    \param sharedSecret Output shared secret buffer
    \param sharedSecretSz Input/output shared secret size

    _Example_
    \code
    byte ciphertext[2048], sharedSecret[64];
    int ciphertextSz = sizeof(ciphertext);
    int sharedSecretSz = sizeof(sharedSecret);
    rc = wolfTPM2_Encapsulate(&dev, &key, ciphertext, &ciphertextSz, sharedSecret, &sharedSecretSz);
    \endcode

    \sa wolfTPM2_Decapsulate
*/
WOLFTPM_API int wolfTPM2_Encapsulate(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    byte* ciphertext, int* ciphertextSz, byte* sharedSecret, int* sharedSecretSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Post-Quantum Cryptography: KEM Decapsulate (private key operation)
    \return 0 on success, a negative error or a positive TPM_RC_* code
    \param dev Device structure
    \param key Private key for decapsulation
    \param ciphertext Ciphertext to decapsulate
    \param ciphertextSz Size of ciphertext buffer
    \param sharedSecret Output shared secret buffer
    \param sharedSecretSz Input/output shared secret size

    _Example_
    \code
    byte sharedSecret[64];
    int sharedSecretSz = sizeof(sharedSecret);
    rc = wolfTPM2_Decapsulate(&dev, &key, ciphertext, ciphertextSz, sharedSecret, &sharedSecretSz);
    \endcode

    \sa wolfTPM2_Encapsulate
*/
WOLFTPM_API int wolfTPM2_Decapsulate(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* ciphertext, int ciphertextSz, byte* sharedSecret, int* sharedSecretSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create a key template for ML-DSA signing keys (TCG v185)
    \return TPM_RC_SUCCESS on success, BAD_FUNC_ARG if publicTemplate is NULL
    \param publicTemplate Pointer to TPMT_PUBLIC structure to populate
    \param objectAttributes Key attributes (sign flag will be enforced, decrypt cleared)
    \param parameterSet ML-DSA parameter set (TPM_MLDSA_44, TPM_MLDSA_65, or TPM_MLDSA_87)
    \param allowExternalMu Non-zero to allow TPM2_SignDigest/VerifyDigestSignature

    \sa wolfTPM2_GetKeyTemplate_HASH_MLDSA
    \sa wolfTPM2_GetKeyTemplate_MLKEM
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_MLDSA(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    int allowExternalMu);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create an ML-DSA key template selecting the name algorithm (TCG v185)
    \return TPM_RC_SUCCESS on success, BAD_FUNC_ARG if publicTemplate is NULL
    \param publicTemplate Pointer to TPMT_PUBLIC structure to populate
    \param objectAttributes Key attributes (sign flag will be enforced, decrypt cleared)
    \param parameterSet ML-DSA parameter set (TPM_MLDSA_44, TPM_MLDSA_65, or TPM_MLDSA_87)
    \param allowExternalMu Non-zero to allow TPM2_SignDigest/VerifyDigestSignature
    \param nameAlg Object name algorithm (e.g. TPM_ALG_SHA512). TPM_ALG_NULL selects the wrapper default.

    \sa wolfTPM2_GetKeyTemplate_MLDSA
*/
#ifdef WOLFTPM_MLDSA
WOLFTPM_API int wolfTPM2_GetKeyTemplate_MLDSA_ex(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    int allowExternalMu, TPMI_ALG_HASH nameAlg);
#endif

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create a key template for Pre-Hash ML-DSA signing keys (TCG v185)
    \return TPM_RC_SUCCESS on success, BAD_FUNC_ARG if publicTemplate is NULL
    \param publicTemplate Pointer to TPMT_PUBLIC structure to populate
    \param objectAttributes Key attributes (sign flag will be enforced, decrypt cleared)
    \param parameterSet ML-DSA parameter set (TPM_MLDSA_44, TPM_MLDSA_65, or TPM_MLDSA_87)
    \param hashAlg Pre-hash algorithm (e.g., TPM_ALG_SHA256)

    \sa wolfTPM2_GetKeyTemplate_MLDSA
    \sa wolfTPM2_GetKeyTemplate_MLKEM
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_HASH_MLDSA(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create a Pre-Hash ML-DSA key template selecting the name algorithm (TCG v185)
    \return TPM_RC_SUCCESS on success, BAD_FUNC_ARG if publicTemplate is NULL
    \param publicTemplate Pointer to TPMT_PUBLIC structure to populate
    \param objectAttributes Key attributes (sign flag will be enforced, decrypt cleared)
    \param parameterSet ML-DSA parameter set (TPM_MLDSA_44, TPM_MLDSA_65, or TPM_MLDSA_87)
    \param hashAlg Pre-hash algorithm (e.g., TPM_ALG_SHA256)
    \param nameAlg Object name algorithm (e.g. TPM_ALG_SHA512). TPM_ALG_NULL selects the wrapper default.

    \sa wolfTPM2_GetKeyTemplate_HASH_MLDSA
*/
#ifdef WOLFTPM_HASH_MLDSA
WOLFTPM_API int wolfTPM2_GetKeyTemplate_HASH_MLDSA_ex(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLDSA_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH hashAlg, TPMI_ALG_HASH nameAlg);
#endif

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create a key template for ML-KEM decryption keys (TCG v185)
    \return TPM_RC_SUCCESS on success, BAD_FUNC_ARG if publicTemplate is NULL
    \param publicTemplate Pointer to TPMT_PUBLIC structure to populate
    \param objectAttributes Key attributes (decrypt flag will be enforced, sign cleared)
    \param parameterSet ML-KEM parameter set (TPM_MLKEM_512, TPM_MLKEM_768, or TPM_MLKEM_1024)

    \sa wolfTPM2_GetKeyTemplate_MLDSA
    \sa wolfTPM2_GetKeyTemplate_HASH_MLDSA
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_MLKEM(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLKEM_PARAMETER_SET parameterSet);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Create an ML-KEM key template selecting the name algorithm (TCG v185)
    \return TPM_RC_SUCCESS on success, BAD_FUNC_ARG if publicTemplate is NULL
    \param publicTemplate Pointer to TPMT_PUBLIC structure to populate
    \param objectAttributes Key attributes (decrypt flag will be enforced, sign cleared)
    \param parameterSet ML-KEM parameter set (TPM_MLKEM_512, TPM_MLKEM_768, or TPM_MLKEM_1024)
    \param nameAlg Object name algorithm (e.g. TPM_ALG_SHA512). TPM_ALG_NULL selects the wrapper default.

    \sa wolfTPM2_GetKeyTemplate_MLKEM
*/
#ifdef WOLFTPM_MLKEM
WOLFTPM_API int wolfTPM2_GetKeyTemplate_MLKEM_ex(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPMI_MLKEM_PARAMETER_SET parameterSet,
    TPMI_ALG_HASH nameAlg);
#endif
#endif /* WOLFTPM_PQC */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Generates and then loads a ECC key-pair with NULL hierarchy for Diffie-Hellman exchange

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param ecdhKey pointer to an empty structure of WOLFTPM2_KEY type
    \param curve_id integer value, specifying a valid TPM_ECC_CURVE value
    \param auth pointer to a string constant, specifying the password authorization for the TPM 2.0 Key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_ECDHGen
    \sa wolfTPM2_ECDHGenZ
    \sa wolfTPM2_ECDHEGenKey
    \sa wolfTPM2_ECDHEGenZ
*/
WOLFTPM_API int wolfTPM2_ECDHGenKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* ecdhKey,
    int curve_id, const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Generates ephemeral key and computes Z (shared secret)
    \note One shot API using private key handle to generate key-pair and return public point and shared secret

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param privKey pointer to a structure of WOLFTPM2_KEY type
    \param pubPoint pointer to an empty structure of TPM2B_ECC_POINT type
    \param out pointer to a byte buffer, to store the generated shared secret
    \param outSz integer value, on input the size of the out buffer, on output the size of the shared secret in bytes, which is the curve size with leading zeros kept

    \sa wolfTPM2_ECDHGenZ
    \sa wolfTPM2_ECDHGenKey
    \sa wolfTPM2_ECDHEGenKey
    \sa wolfTPM2_ECDHEGenZ
*/
WOLFTPM_API int wolfTPM2_ECDHGen(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* privKey,
    TPM2B_ECC_POINT* pubPoint, byte* out, int* outSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Computes Z (shared secret) using pubPoint and loaded private ECC key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param privKey pointer to a structure of WOLFTPM2_KEY type, containing a valid TPM handle
    \param pubPoint pointer to a populated structure of TPM2B_ECC_POINT type
    \param out pointer to a byte buffer, to store the computed shared secret
    \param outSz integer value, on input the size of the out buffer, on output the size of the shared secret in bytes, which is the curve size with leading zeros kept

    \sa wolfTPM2_ECDHGen
    \sa wolfTPM2_ECDHGenKey
    \sa wolfTPM2_ECDHEGenKey
    \sa wolfTPM2_ECDHEGenZ
*/
WOLFTPM_API int wolfTPM2_ECDHGenZ(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* privKey,
    const TPM2B_ECC_POINT* pubPoint, byte* out, int* outSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Generates ephemeral ECC key and returns array index (2 phase method)
    \note One time use key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param ecdhKey pointer to an empty structure of WOLFTPM2_KEY type
    \param curve_id integer value, specifying a valid TPM_ECC_CURVE value

    \sa wolfTPM2_ECDHEGenZ
    \sa wolfTPM2_ECDHGen
    \sa wolfTPM2_ECDHGenKey
    \sa wolfTPM2_ECDHGenZ
*/
WOLFTPM_API int wolfTPM2_ECDHEGenKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* ecdhKey,
    int curve_id);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Computes Z (shared secret) using pubPoint and counter (2 phase method)
    \note The counter, array ID, can only be used one time

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parentKey pointer to a structure of WOLFTPM2_KEY type, containing a valid TPM handle of a primary key
    \param ecdhKey pointer to a structure of WOLFTPM2_KEY type, containing a valid TPM handle
    \param pubPoint pointer to a populated struct of TPM2B_ECC_POINT type, the public point of the peer
    \param out pointer to a byte buffer, to store the computed shared secret
    \param outSz integer value, on input the size of the out buffer, on output the size of the shared secret in bytes, which is the curve size with leading zeros kept

    \sa wolfTPM2_ECDHEGenKey
    \sa wolfTPM2_ECDHGen
    \sa wolfTPM2_ECDHGenKey
    \sa wolfTPM2_ECDHGenZ
*/
WOLFTPM_API int wolfTPM2_ECDHEGenZ(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* parentKey,
    WOLFTPM2_KEY* ecdhKey, const TPM2B_ECC_POINT* pubPoint,
    byte* out, int* outSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform RSA encryption using a TPM 2.0 key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM key material
    \param padScheme integer value of TPM_ALG_ID type, specifying the padding scheme
    \param msg pointer to a byte buffer, containing the arbitrary data for encryption
    \param msgSz integer value, specifying the size of the arbitrary data buffer
    \param out pointer to a byte buffer, where the encrypted data will be stored
    \param outSz integer value, specifying the size of the encrypted data buffer

    \sa wolfTPM2_RsaDecrypt
*/
WOLFTPM_API int wolfTPM2_RsaEncrypt(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* msg, int msgSz, byte* out, int* outSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform RSA encryption selecting the padding scheme hash algorithm

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM key material
    \param padScheme integer value of TPM_ALG_ID type, specifying the padding scheme
    \param msg pointer to a byte buffer, containing the arbitrary data for encryption
    \param msgSz integer value, specifying the size of the arbitrary data buffer
    \param out pointer to a byte buffer, where the encrypted data will be stored
    \param outSz integer value, specifying the size of the encrypted data buffer
    \param hashAlg hash for the padding scheme (e.g. TPM_ALG_SHA512 for OAEP). TPM_ALG_NULL selects the wrapper default.

    \sa wolfTPM2_RsaEncrypt
    \sa wolfTPM2_RsaDecrypt_ex
*/
WOLFTPM_API int wolfTPM2_RsaEncrypt_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* msg, int msgSz, byte* out, int* outSz,
    TPMI_ALG_HASH hashAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform RSA decryption using a TPM 2.0 key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM key material
    \param padScheme integer value of TPM_ALG_ID type, specifying the padding scheme
    \param in pointer to a byte buffer, containing the encrypted data
    \param inSz integer value, specifying the size of the encrypted data buffer
    \param msg pointer to a byte buffer, containing the decrypted data
    \param[in,out] msgSz pointer to size of the encrypted data buffer, on return set actual size

    \sa wolfTPM2_RsaEncrypt
*/
WOLFTPM_API int wolfTPM2_RsaDecrypt(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* in, int inSz, byte* msg, int* msgSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform RSA decryption selecting the padding scheme hash algorithm

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a struct of WOLFTPM2_KEY type, holding a TPM key material
    \param padScheme integer value of TPM_ALG_ID type, specifying the padding scheme
    \param in pointer to a byte buffer, containing the encrypted data
    \param inSz integer value, specifying the size of the encrypted data buffer
    \param msg pointer to a byte buffer, containing the decrypted data
    \param[in,out] msgSz pointer to size of the encrypted data buffer, on return set actual size
    \param hashAlg hash for the padding scheme (e.g. TPM_ALG_SHA512 for OAEP). TPM_ALG_NULL selects the wrapper default.

    \sa wolfTPM2_RsaDecrypt
    \sa wolfTPM2_RsaEncrypt_ex
*/
WOLFTPM_API int wolfTPM2_RsaDecrypt_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    TPM_ALG_ID padScheme, const byte* in, int inSz, byte* msg, int* msgSz,
    TPMI_ALG_HASH hashAlg);


/*!
    \ingroup wolfTPM2_Wrappers
    \brief Read the values of a specified TPM 2.0 Platform Configuration Registers(PCR)
    \note Make sure to specify the correct hashing algorithm, because there are two sets of PCR registers, one for SHA256 and the other for SHA1(deprecated, but still possible to be read)

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param pcrIndex integer value, specifying a valid PCR index, between 0 and 23 (TPM locality could have an impact on successful access)
    \param hashAlg integer value, specifying a TPM_ALG_SHA256 or TPM_ALG_SHA1 registers to be accessed
    \param digest pointer to a byte buffer, where the PCR values will be stored
    \param[in,out] pDigestLen pointer to an integer variable, where the size of the digest buffer will be stored

    \sa wolfTPM2_ExtendPCR
*/
WOLFTPM_API int wolfTPM2_ReadPCR(WOLFTPM2_DEV* dev,
    int pcrIndex, int hashAlg, byte* digest, int* pDigestLen);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Reset a PCR register to its default value
    \note Reset permission depends on the selected PCR's TPM attributes and
    locality.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param pcrIndex integer value from PCR_FIRST through PCR_LAST

    \sa wolfTPM2_ReadPCR
    \sa wolfTPM2_ExtendPCR
*/
WOLFTPM_API int wolfTPM2_ResetPCR(WOLFTPM2_DEV* dev, int pcrIndex);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Change the active TPM locality at runtime
    \note Startup uses WOLFTPM_LOCALITY_DEFAULT (0); this switches so subsequent
        commands run at the given locality (e.g. loc 2/3 to reset PCRs not
        resettable at loc 0). For the built-in TIS driver it performs the ACCESS
        handshake (request, then release-and-request if the TPM does not preempt,
        restoring the old locality on failure); for the SWTPM/mssim transport it
        records the locality (sent with each command). The Linux kernel driver and
        Windows TBS own the locality and return NOT_COMPILED_IN. Return to locality
        0 when done.

    \return TPM_RC_SUCCESS: locality granted and now active
    \return other: on the built-in TIS driver any non-success TPM_RC_* code (for
        example TPM_RC_TIMEOUT) may be returned when the locality could not be
        granted, so test rc != TPM_RC_SUCCESS rather than a specific code
    \return NOT_COMPILED_IN: locality switching is not supported for this backend
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param locality integer value, specifying the TPM locality (0 to 4)

    \sa wolfTPM2_ResetPCR
*/
WOLFTPM_API int wolfTPM2_SetLocality(WOLFTPM2_DEV* dev, int locality);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Extend a PCR register with a user provided digest
    \note Make sure to specify the correct hashing algorithm
    \note A digest shorter than the hash algorithm size is zero padded

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: digestLen is larger than the hash algorithm size

    \param dev pointer to a TPM2_DEV struct
    \param pcrIndex integer value, specifying a valid PCR index, between 0 and 23 (TPM locality could have an impact on successful access)
    \param hashAlg integer value, specifying a TPM_ALG_SHA256 or TPM_ALG_SHA1 registers to be accessed
    \param digest pointer to a byte buffer, containing the digest value to be extended into the PCR
    \param digestLen the size of the digest buffer

    \sa wolfTPM2_ReadPCR
*/
WOLFTPM_API int wolfTPM2_ExtendPCR(WOLFTPM2_DEV* dev, int pcrIndex, int hashAlg,
    const byte* digest, int digestLen);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Re-provision which PCR banks the TPM has allocated
    \note This REPLACES the allocation: hashAlgs is the complete new set and
        every bank not named in it is deallocated. Allocating SHA-384 alone on a
        SHA-256 TPM removes the SHA-256 bank. Many parts (Infineon SLB9672 and
        later) support only one active bank at a time and reject a multi-bank
        request outright with TPM_RC_PCR. A TPM that answers but lacks the
        space reports it in allocOut instead, which maps to BUFFER_E.
    \note Changing banks invalidates every PolicyPCR digest and makes every blob
        sealed to PCR values unsealable. The PCR contents are zeroed at the
        Startup(CLEAR) and re-allocating the old bank does not bring them back.
    \note Success means the change is STAGED. The TPM applies it at the next
        Startup(CLEAR) following a _TPM_Init, so the caller must power cycle
        the TPM (or restart the simulator process) and re-read the banks with
        TPM2_IsPcrBankAllocated to confirm. No TPM command performs that reset.
    \note Requires the platform hierarchy. Under an OS the platform firmware has
        usually cleared phEnable, in which case the TPM answers TPM_RC_HIERARCHY
        no matter what auth is supplied.

    \return TPM_RC_SUCCESS: the new allocation is staged for the next reset
    \return BUFFER_E: the TPM has no room for the requested bank set; see
        allocOut->sizeNeeded and allocOut->sizeAvailable
    \return TPM_RC_HASH: the TPM does not implement one of the requested algs;
        nothing was sent and the allocation is unchanged
    \return TPM_RC_PCR: the TPM refused the selection, typically because it
        keeps a single bank active and more than one was requested
    \return TPM_RC_HIERARCHY: the platform hierarchy is disabled
    \return TPM_RC_BAD_AUTH: platform auth is not the empty password; use
        wolfTPM2_AllocatePCRBanks_ex with a session
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hashAlgs array of TPM_ALG_ID hash algorithms naming the complete new
        bank set
    \param hashAlgCount number of entries in hashAlgs, 1 to HASH_COUNT; zero is
        rejected because it would leave the TPM with no PCR banks
    \param allocOut optional, receives the TPM's allocationSuccess, maxPCR,
        sizeNeeded and sizeAvailable; zeroed on entry

    \sa wolfTPM2_AllocatePCRBanks_ex
    \sa TPM2_IsPcrBankAllocated
    \sa wolfTPM2_ExtendPCR
*/
WOLFTPM_API int wolfTPM2_AllocatePCRBanks(WOLFTPM2_DEV* dev,
    const TPM_ALG_ID* hashAlgs, int hashAlgCount, PCR_Allocate_Out* allocOut);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Re-provision the TPM's PCR banks using a caller supplied session
    \note Same as wolfTPM2_AllocatePCRBanks, but takes a session for a platform
        hierarchy that carries an authPolicy. This must be a POLICY session:
        slot 0 authorization is a password or a policy session, so an HMAC
        session there is not an authorization session and the TPM answers
        TPM_RC_AUTH_MISSING. Passing NULL is identical to
        wolfTPM2_AllocatePCRBanks.
    \note Session slot 0 is saved and restored around the command, and the
        response nonce is copied back into the caller's session so it stays
        usable for a following command.

    \return TPM_RC_SUCCESS: the new allocation is staged for the next reset
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param session pointer to a WOLFTPM2_SESSION for platform auth, or NULL
    \param hashAlgs array of TPM_ALG_ID hash algorithms naming the complete new
        bank set
    \param hashAlgCount number of entries in hashAlgs, 1 to HASH_COUNT
    \param allocOut optional, receives the TPM's allocation result

    \sa wolfTPM2_AllocatePCRBanks
*/
WOLFTPM_API int wolfTPM2_AllocatePCRBanks_ex(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* session, const TPM_ALG_ID* hashAlgs, int hashAlgCount,
    PCR_Allocate_Out* allocOut);

/* Newer API's that use WOLFTPM2_NV context and support auth */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Creates a new NV Index to be later used for storing data into the TPM's NVRAM
    \note This is a wolfTPM2 wrapper around TPM2_NV_DefineSpace

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parent pointer to a WOLFTPM2_HANDLE, specifying the TPM hierarchy for the new NV Index
    \param nv pointer to an empty structure of WOLFTPM2_NV type, to hold the new NV Index
    \param nvIndex integer value, holding the NV Index Handle given by the TPM upon success
    \param nvAttributes integer value, use wolfTPM2_GetNvAttributesTemplate to create correct value
    \param maxSize integer value, specifying the maximum number of bytes written at this NV Index
    \param auth pointer to a string constant, specifying the password authorization for this NV Index
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_NVCreateAuthPolicy
    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVReadAuth
    \sa wolfTPM2_NVDeleteAuth
    \sa wolfTPM2_NVOpen
*/
WOLFTPM_API int wolfTPM2_NVCreateAuth(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    WOLFTPM2_NV* nv, word32 nvIndex, word32 nvAttributes, word32 maxSize,
    const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Creates a new NV Index to be later used for storing data into the TPM's NVRAM
    \note This is a wolfTPM2 wrapper around TPM2_NV_DefineSpace

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parent pointer to a WOLFTPM2_HANDLE, specifying the TPM hierarchy for the new NV Index
    \param nv pointer to an empty structure of WOLFTPM2_NV type, to hold the new NV Index
    \param nvIndex integer value, holding the NV Index Handle given by the TPM upon success
    \param nvAttributes integer value, use wolfTPM2_GetNvAttributesTemplate to create correct value
    \param maxSize integer value, specifying the maximum number of bytes written at this NV Index
    \param auth pointer to a string constant, specifying the password authorization for this NV Index
    \param authSz integer value, specifying the size of the password authorization, in bytes
    \param authPolicy optional policy for using this key (The policy is computed using the nameAlg of the object)
    \param authPolicySz size of the authPolicy

    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVReadAuth
    \sa wolfTPM2_NVDeleteAuth
    \sa wolfTPM2_NVOpen
*/
WOLFTPM_API int wolfTPM2_NVCreateAuthPolicy(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    WOLFTPM2_NV* nv, word32 nvIndex, word32 nvAttributes, word32 maxSize,
    const byte* auth, int authSz, const byte* authPolicy, int authPolicySz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Variant of wolfTPM2_NVCreateAuthPolicy that lets the caller pass
        an explicit nameAlg. Required when authPolicy was computed with
        SM3-256, SHA3-256, or any other non-SHA hash that the size-based
        legacy inference cannot distinguish from SHA-256.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: nameAlg digest size disagrees with authPolicySz,
        or other invalid arguments
    \return BUFFER_E: auth or authPolicy buffer too large

    \param dev pointer to a TPM2_DEV struct
    \param parent pointer to a WOLFTPM2_HANDLE for the hierarchy
    \param nv pointer to an empty WOLFTPM2_NV that receives the created index
    \param nvIndex NV index handle (e.g. 0x01400001)
    \param nvAttributes TPMA_NV bitmask
    \param maxSize NV index data size in bytes
    \param auth optional NV authValue (NULL/0 for none)
    \param authSz optional NV authValue size
    \param authPolicy optional policy digest (NULL/0 for none)
    \param authPolicySz optional policy digest size
    \param nameAlg index name hash algorithm (e.g. TPM_ALG_SHA384). Pass
        TPM_ALG_NULL to fall back to size-based inference for SHA-only
        policies, or to use WOLFTPM2_WRAP_DIGEST for the no-policy case
*/
WOLFTPM_API int wolfTPM2_NVCreateAuthPolicy_ex(WOLFTPM2_DEV* dev,
    WOLFTPM2_HANDLE* parent, WOLFTPM2_NV* nv, word32 nvIndex,
    word32 nvAttributes, word32 maxSize, const byte* auth, int authSz,
    const byte* authPolicy, int authPolicySz, TPMI_ALG_HASH nameAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Stores user data to a NV Index, at a given offset
    \note User data size should be less or equal to the NV Index maxSize specified using wolfTPM2_CreateAuth
    \note For an index with TPMA_NV_OWNERWRITE or TPMA_NV_PPWRITE set nv->handle.hndl to TPM_RH_OWNER or TPM_RH_PLATFORM and nv->handle.auth to that hierarchy auth (after wolfTPM2_NVOpen)

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param nv pointer to a populated structure of WOLFTPM2_NV type
    \param nvIndex integer value, holding an existing NV Index Handle value
    \param dataBuf pointer to a byte buffer, containing the user data to be written to the TPM's NVRAM
    \param dataSz integer value, specifying the size of the user data buffer, in bytes
    \param offset integer value of word32 type, specifying the offset from the NV Index memory start, can be zero

    \sa wolfTPM2_NVReadAuth
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
    \sa wolfTPM2_NVWriteAuthPolicy
*/
WOLFTPM_API int wolfTPM2_NVWriteAuth(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32 dataSz, word32 offset);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Stores user data to a NV Index, at a given offset. Allows using a policy session and PCR's for authentication.
    \note User data size should be less or equal to the NV Index maxSize specified using wolfTPM2_CreateAuth
    \note For an index with TPMA_NV_OWNERWRITE or TPMA_NV_PPWRITE set nv->handle.hndl to TPM_RH_OWNER or TPM_RH_PLATFORM and nv->handle.auth to that hierarchy auth (after wolfTPM2_NVOpen)
    \note pcrArray may be NULL with pcrArraySz 0 when the policy session was already satisfied by the caller (e.g. PolicySecret or PolicyCommandCode). The data must then fit in one MAX_NV_BUFFER_SIZE chunk, otherwise BUFFER_E is returned

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: data too large for a policy without PCR's

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession
    \param pcrAlg the hash algorithm to use with PCR policy
    \param pcrArray array of PCR Indexes to use when creating the policy
    \param pcrArraySz the number of PCR Indexes in the pcrArray
    \param nv pointer to a populated structure of WOLFTPM2_NV type
    \param nvIndex integer value, holding an existing NV Index Handle value
    \param dataBuf pointer to a byte buffer, containing the user data to be written to the TPM's NVRAM
    \param dataSz integer value, specifying the size of the user data buffer, in bytes
    \param offset integer value of word32 type, specifying the offset from the NV Index memory start, can be zero

    \sa wolfTPM2_NVReadAuth
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
    \sa wolfTPM2_NVWriteAuth
*/
WOLFTPM_API int wolfTPM2_NVWriteAuthPolicy(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32 dataSz, word32 offset);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Extend data to an NV index
    \note When NV index is read it will return the digest
    \note For an index with TPMA_NV_OWNERWRITE or TPMA_NV_PPWRITE set nv->handle.hndl to TPM_RH_OWNER or TPM_RH_PLATFORM and nv->handle.auth to that hierarchy auth (after wolfTPM2_NVOpen)

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: dataSz is larger than MAX_NV_BUFFER_SIZE

    \param dev pointer to a TPM2_DEV struct
    \param nv pointer to a populated structure of WOLFTPM2_NV type
    \param nvIndex integer value, holding an existing NV Index Handle value
    \param dataBuf pointer to a byte buffer, containing the user data to be written to the TPM's NVRAM
    \param dataSz integer value, specifying the size of the user data buffer, in bytes

    \sa wolfTPM2_NVReadAuth
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVOpen
    \sa wolfTPM2_NVDeleteAuth
*/
WOLFTPM_API int wolfTPM2_NVExtend(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32 dataSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Reads user data from a NV Index, starting at the given offset
    \note User data size should be less or equal to the NV Index maxSize specified using wolfTPM2_CreateAuth
    \note For an index with TPMA_NV_OWNERREAD or TPMA_NV_PPREAD set nv->handle.hndl to TPM_RH_OWNER or TPM_RH_PLATFORM and nv->handle.auth to that hierarchy auth (after wolfTPM2_NVOpen)

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param nv pointer to a populated structure of WOLFTPM2_NV type
    \param nvIndex integer value, holding an existing NV Index Handle value
    \param dataBuf pointer to an empty byte buffer, used to store the read data from the TPM's NVRAM
    \param pDataSz pointer to an integer variable, used to store the size of the data read from NVRAM, in bytes
    \param offset integer value of word32 type, specifying the offset from the NV Index memory start, can be zero

    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
    \sa wolfTPM2_NVReadAuthPolicy
*/
WOLFTPM_API int wolfTPM2_NVReadAuth(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32* pDataSz, word32 offset);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Reads user data from a NV Index, starting at the given offset. Allows using a policy session and PCR's for authentication.
    \note User data size should be less or equal to the NV Index maxSize specified using wolfTPM2_CreateAuth
    \note For an index with TPMA_NV_OWNERREAD or TPMA_NV_PPREAD set nv->handle.hndl to TPM_RH_OWNER or TPM_RH_PLATFORM and nv->handle.auth to that hierarchy auth (after wolfTPM2_NVOpen)
    \note pcrArray may be NULL with pcrArraySz 0 when the policy session was already satisfied by the caller (e.g. PolicySecret or PolicyCommandCode). The data must then fit in one MAX_NV_BUFFER_SIZE chunk, otherwise BUFFER_E is returned

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: data too large for a policy without PCR's

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession
    \param pcrAlg the hash algorithm to use with PCR policy
    \param pcrArray array of PCR Indexes to use when creating the policy
    \param pcrArraySz the number of PCR Indexes in the pcrArray
    \param nv pointer to a populated structure of WOLFTPM2_NV type
    \param nvIndex integer value, holding an existing NV Index Handle value
    \param dataBuf pointer to an empty byte buffer, used to store the read data from the TPM's NVRAM
    \param pDataSz pointer to an integer variable, used to store the size of the data read from NVRAM, in bytes
    \param offset integer value of word32 type, specifying the offset from the NV Index memory start, can be zero

    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
    \sa wolfTPM2_NVReadAuth
*/
WOLFTPM_API int wolfTPM2_NVReadAuthPolicy(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* tpmSession,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz, WOLFTPM2_NV* nv,
    word32 nvIndex, byte* dataBuf, word32* pDataSz, word32 offset);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper to get size of NV and read buffer without authentication. Typically used for reading a certificate from an NV.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param handle integer value, holding an existing NV Index Handle value
    \param buffer pointer to an empty byte buffer, used to store the read data from the TPM's NVRAM
    \param len pointer to an integer variable, used to store the size of the data read from NVRAM, in bytes

    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
*/
WOLFTPM_API int wolfTPM2_NVReadCert(WOLFTPM2_DEV* dev, TPM_HANDLE handle,
    uint8_t* buffer, uint32_t* len);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Increments an NV one-way counter

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param nv pointer to a populated structure of WOLFTPM2_NV type

    \sa wolfTPM2_NVOpen
    \sa wolfTPM2_NVCreateAuth
*/
WOLFTPM_API int wolfTPM2_NVIncrement(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Open an NV and populate the required authentication and name hash.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param nv pointer to an empty structure of WOLFTPM2_NV type, to hold the new NV Index
    \param nvIndex integer value, holding the NV Index Handle given by the TPM upon success
    \param auth pointer to a string constant, specifying the password authorization for this NV Index
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_UnloadHandle
*/
WOLFTPM_API int wolfTPM2_NVOpen(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, const byte* auth, word32 authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Lock writes on the specified NV Index

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param nv pointer to an structure of WOLFTPM2_NV type loaded using wolfTPM2_NVOpen

    \sa wolfTPM2_NVOpen
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVReadAuth
*/
WOLFTPM_API int wolfTPM2_NVWriteLock(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Destroys an existing NV Index

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param parent pointer to a WOLFTPM2_HANDLE, specifying the TPM hierarchy for the new NV Index
    \param nvIndex integer value, holding the NV Index Handle given by the TPM upon success

    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVReadAuth
*/
WOLFTPM_API int wolfTPM2_NVDeleteAuth(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    word32 nvIndex);

/* older API's with improper auth support, kept only for backwards compatibility */
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Deprecated, use newer API

    \sa wolfTPM2_NVCreateAuth
*/
WOLFTPM_API int wolfTPM2_NVCreate(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex, word32 nvAttributes, word32 maxSize, const byte* auth, int authSz);
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Deprecated, use newer API

    \sa wolfTPM2_NVWriteAuth
*/
WOLFTPM_API int wolfTPM2_NVWrite(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex, byte* dataBuf, word32 dataSz, word32 offset);
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Deprecated, use newer API

    \sa wolfTPM2_NVReadAuth
*/
WOLFTPM_API int wolfTPM2_NVRead(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex, byte* dataBuf, word32* dataSz, word32 offset);
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Deprecated, use newer API

    \sa wolfTPM2_NVDeleteAuth
*/
WOLFTPM_API int wolfTPM2_NVDelete(WOLFTPM2_DEV* dev, TPM_HANDLE authHandle,
    word32 nvIndex);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Extracts the public information about an nvIndex, such as maximum size

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param nvIndex integer value, holding the NV Index Handle given by the TPM upon success
    \param nvPublic pointer to a TPMS_NV_PUBLIC, used to store the extracted nvIndex public information

    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
    \sa wolfTPM2_NVWriteAuth
    \sa wolfTPM2_NVReadAuth
*/
WOLFTPM_API int wolfTPM2_NVReadPublic(WOLFTPM2_DEV* dev, word32 nvIndex,
    TPMS_NV_PUBLIC* nvPublic);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to store a TPM 2.0 Key into the TPM's NVRAM

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param primaryHandle integer value, specifying a TPM 2.0 Hierarchy. typically TPM_RH_OWNER
    \param key pointer to a structure of WOLFTPM2_KEY type, containing the TPM 2.0 key for storing
    \param persistentHandle integer value, specifying an existing nvIndex

    \sa wolfTPM2_NVDeleteKey
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
*/
WOLFTPM_API int wolfTPM2_NVStoreKey(WOLFTPM2_DEV* dev, TPM_HANDLE primaryHandle,
    WOLFTPM2_KEY* key, TPM_HANDLE persistentHandle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to delete a TPM 2.0 Key from the TPM's NVRAM

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param primaryHandle integer value, specifying a TPM 2.0 Hierarchy. typically TPM_RH_OWNER
    \param key pointer to a structure of WOLFTPM2_KEY type, containing the nvIndex handle value

    \sa wolfTPM2_NVDeleteKey
    \sa wolfTPM2_NVCreateAuth
    \sa wolfTPM2_NVDeleteAuth
*/
WOLFTPM_API int wolfTPM2_NVDeleteKey(WOLFTPM2_DEV* dev, TPM_HANDLE primaryHandle,
    WOLFTPM2_KEY* key);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get the wolfcrypt RNG instance used for wolfTPM
    \note Only if wolfcrypt is enabled and configured for use instead of the TPM RNG

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct

    \sa wolfTPM2_GetRandom
*/
WOLFTPM_API struct WC_RNG* wolfTPM2_GetRng(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get a set of random number, generated with the TPM RNG or wolfcrypt RNG
    \note Define WOLFTPM2_USE_HW_RNG to use the TPM RNG source.
    \warning When using WOLFTPM2_USE_HW_RNG, random data travels over the
        SPI/I2C bus unprotected. If this data is used for session nonces, an
        attacker with physical bus access can force known values. Use default
        local RNG unless the bus is physically secure.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param buf pointer to a byte buffer, used to store the generated random numbers
    \param len integer value of word32 type, used to store the size of the buffer, in bytes

    \sa wolfTPM2_GetRandom
*/
WOLFTPM_API int wolfTPM2_GetRandom(WOLFTPM2_DEV* dev, byte* buf, word32 len);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Use to discard any TPM loaded object

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param handle pointer to a structure of WOLFTPM2_HANDLE type, with a valid TPM 2.0 handle value

    \sa wolfTPM2_UnloadHandles
*/
WOLFTPM_API int wolfTPM2_UnloadHandle(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* handle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Clears the TPM with TPM2_Clear, authorized by the lockout
    hierarchy. This removes the owner and endorsement hierarchy objects and
    the NV indices created by the owner, and resets their authorizations.
    NV indices created by the platform (TPMA_NV_PLATFORMCREATE) are preserved.
    It does not deinitialize wolfTPM; use wolfTPM2_Cleanup for that.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct

    \sa wolfTPM2_Cleanup
*/
WOLFTPM_API int wolfTPM2_Clear(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Reset the dictionary attack lockout failed-tries counter

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_LOCKOUT: lockoutAuth is in its recovery interval
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct

    \sa wolfTPM2_DictionaryAttackParameters
*/
WOLFTPM_API int wolfTPM2_DictionaryAttackLockReset(WOLFTPM2_DEV* dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Set the dictionary attack lockout parameters

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_LOCKOUT: lockoutAuth is in its recovery interval
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param newMaxTries failed auths before lockout (must be non-zero: the TPM
        treats zero as lockout, which this wrapper refuses)
    \param newRecoveryTime seconds to forgive one failed try (0 = DA
        protection disabled)
    \param lockoutRecovery seconds before a failed lockoutAuth recovers (0 =
        until the next TPM reset)

    \sa wolfTPM2_DictionaryAttackLockReset
*/
WOLFTPM_API int wolfTPM2_DictionaryAttackParameters(WOLFTPM2_DEV* dev,
    word32 newMaxTries, word32 newRecoveryTime, word32 lockoutRecovery);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to start a TPM generated hash

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hash pointer to a WOLFTPM2_HASH structure
    \param hashAlg integer value, specifying a valid TPM 2.0 hash algorithm
    \param usageAuth pointer to a string constant, specifying the authorization for subsequent use of the hash
    \param usageAuthSz integer value, specifying the size of the authorization, in bytes

    \sa wolfTPM2_HashUpdate
    \sa wolfTPM2_HashFinish
*/
WOLFTPM_API int wolfTPM2_HashStart(WOLFTPM2_DEV* dev, WOLFTPM2_HASH* hash,
    TPMI_ALG_HASH hashAlg, const byte* usageAuth, word32 usageAuthSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Update a TPM generated hash with new user data
    \note Make sure the auth is correctly set

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hash pointer to a WOLFTPM2_HASH structure
    \param data pointer to a byte buffer, containing the user data to be added to the hash
    \param dataSz integer value of word32 type, specifying the size of the user data, in bytes

    \sa wolfTPM2_HashStart
    \sa wolfTPM2_HashFinish
*/
WOLFTPM_API int wolfTPM2_HashUpdate(WOLFTPM2_DEV* dev, WOLFTPM2_HASH* hash,
    const byte* data, word32 dataSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Finalize a TPM generated hash and get the digest output in a user buffer
    \note Make sure the auth is correctly set

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hash pointer to a WOLFTPM2_HASH structure
    \param digest pointer to a byte buffer, used to store the resulting digest
    \param[in,out] digestSz pointer to size of digest buffer, on return set to bytes stored in digest buffer

    \sa wolfTPM2_HashStart
    \sa wolfTPM2_HashUpdate
*/
WOLFTPM_API int wolfTPM2_HashFinish(WOLFTPM2_DEV* dev, WOLFTPM2_HASH* hash,
    byte* digest, word32* digestSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Creates and loads a new TPM key of KeyedHash type, typically used for HMAC operations
    \note To generate HMAC using the TPM it is recommended to use the wolfTPM2_Hmac wrappers

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty structure of WOLFTPM2_KEY type, to store the generated key
    \param parent pointer to a structure of WOLFTPM2_KEY type, containing a valid TPM handle of a primary key
    \param hashAlg integer value, specifying a valid TPM 2.0 hash algorithm
    \param keyBuf pointer to a byte array, containing derivation values for the new KeyedHash key
    \param keySz integer value, specifying the size of the derivation values stored in keyBuf, in bytes
    \param usageAuth pointer to a string constant, specifying the authorization of the new key
    \param usageAuthSz integer value, specifying the size of the authorization, in bytes

    \sa wolfTPM2_HmacStart
    \sa wolfTPM2_HmacUpdate
    \sa wolfTPM2_HmacFinish
*/
WOLFTPM_API int wolfTPM2_LoadKeyedHashKey(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    WOLFTPM2_HANDLE* parent, int hashAlg, const byte* keyBuf, word32 keySz,
    const byte* usageAuth, word32 usageAuthSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to start a TPM generated hmac

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hmac pointer to a WOLFTPM2_HMAC structure
    \param parent pointer to a structure of WOLFTPM2_KEY type, containing a valid TPM handle of a primary key
    \param hashAlg integer value, specifying a valid TPM 2.0 hash algorithm
    \param keyBuf pointer to a byte array, containing derivation values for the new KeyedHash key
    \param keySz integer value, specifying the size of the derivation values stored in keyBuf, in bytes
    \param usageAuth pointer to a string constant, specifying the authorization for subsequent use of the hmac
    \param usageAuthSz integer value, specifying the size of the authorization, in bytes

    \sa wolfTPM2_HmacUpdate
    \sa wolfTPM2_HmacFinish
    \sa wolfTPM2_LoadKeyedHashKey
*/
WOLFTPM_API int wolfTPM2_HmacStart(WOLFTPM2_DEV* dev, WOLFTPM2_HMAC* hmac,
    WOLFTPM2_HANDLE* parent, TPMI_ALG_HASH hashAlg, const byte* keyBuf, word32 keySz,
    const byte* usageAuth, word32 usageAuthSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Update a TPM generated hmac with new user data
    \note Make sure the TPM authorization is correctly set

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hmac pointer to a WOLFTPM2_HMAC structure
    \param data pointer to a byte buffer, containing the user data to be added to the hmac
    \param dataSz integer value of word32 type, specifying the size of the user data, in bytes

    \sa wolfTPM2_HmacStart
    \sa wolfTPM2_HMACFinish
*/

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Update an HMAC operation with data
    \note Adds data to an active HMAC sequence

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hmac pointer to an active WOLFTPM2_HMAC structure
    \param data pointer to data to add to HMAC
    \param dataSz size of data in bytes

    \sa wolfTPM2_HmacStart
    \sa wolfTPM2_HmacFinish
*/
WOLFTPM_API int wolfTPM2_HmacUpdate(WOLFTPM2_DEV* dev, WOLFTPM2_HMAC* hmac,
    const byte* data, word32 dataSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Finalize a TPM generated hmac and get the digest output in a user buffer
    \note Make sure the TPM authorization is correctly set

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hmac pointer to a WOLFTPM2_HMAC structure
    \param digest pointer to a byte buffer, used to store the resulting hmac digest
    \param digestSz integer value of word32 type, specifying the size of the digest, in bytes

    \sa wolfTPM2_HmacStart
    \sa wolfTPM2_HmacUpdate
*/
WOLFTPM_API int wolfTPM2_HmacFinish(WOLFTPM2_DEV* dev, WOLFTPM2_HMAC* hmac,
    byte* digest, word32* digestSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Loads an external symmetric key into the TPM

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty structure of WOLFTPM2_KEY type, to store the TPM handle and key information
    \param alg integer value, specifying a valid TPM 2.0 symmetric key algorithm, e.g. TPM_ALG_CFB for AES CFB
    \param keyBuf pointer to a byte array, containing private material of the symmetric key
    \param keySz integer value, specifying the size of the key material stored in keyBuf, in bytes

    \sa wolfTPM2_EncryptDecryptBlock
    \sa wolfTPM2_EncryptDecrypt
    \sa TPM2_EncryptDecrypt2
*/

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Load a symmetric key into the TPM
    \note Creates and loads a symmetric key for encryption/decryption operations

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to an empty WOLFTPM2_KEY structure to store loaded key
    \param alg algorithm type (TPM_ALG_AES, etc)
    \param keyBuf pointer to key material
    \param keySz size of key material in bytes

    \warning If key->handle.auth is empty the key is loaded with empty
    authorization and any caller holding the handle can use it. Set
    key->handle.auth (e.g. via wolfTPM2_SetKeyAuthPassword) before loading
    to require a password.

    \sa wolfTPM2_EncryptDecryptBlock
    \sa wolfTPM2_EncryptDecrypt
    \sa wolfTPM2_SetKeyAuthPassword
*/
WOLFTPM_API int wolfTPM2_LoadSymmetricKey(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* key, int alg, const byte* keyBuf, word32 keySz);

#define WOLFTPM2_ENCRYPT NO
#define WOLFTPM2_DECRYPT YES
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Encrypt or decrypt a single block of data with the symmetric key.

    Wraps TPM2_EncryptDecrypt2 (TPM 2.0 Part 3 Section 15). The TPM symmetric
    mode is taken from \p key->pub.publicArea.parameters.symDetail.sym.mode.aes.

    Length contract:
      - TPM_ALG_CBC and TPM_ALG_ECB require \p inOutSz to be a whole multiple
        of MAX_AES_BLOCK_SIZE_BYTES; otherwise BAD_FUNC_ARG is returned.
      - TPM_ALG_CFB, TPM_ALG_OFB, TPM_ALG_CTR accept any non-zero length and
        the TPM-returned IV reflects exactly the bytes consumed.
      - TPM_ALG_NULL is forwarded to the TPM, which rejects it.

    IV requirements: modes other than ECB and NULL require a non-NULL IV.
    On success the IV in \p iv is updated with the TPM's running IV so the
    next call can chain.

    \return TPM_RC_SUCCESS on success.
    \return BAD_FUNC_ARG if dev/key/in/out is NULL, inOutSz is zero, the mode
            needs an IV but none was supplied, or a CBC/ECB length is not
            block-aligned.
    \return BUFFER_E if \p inOutSz exceeds the TPM input buffer size or
            \p ivSz exceeds the TPM IV buffer size.
    \return other TPM_RC_* values surfaced from TPM2_EncryptDecrypt2.

    \param dev pointer to a TPM2_DEV (must not be NULL)
    \param key handle/template of the loaded symmetric key
    \param in input buffer
    \param out output buffer (in-place is allowed)
    \param inOutSz length of \p in / \p out in bytes
    \param iv input/output IV buffer
    \param ivSz length of \p iv in bytes
    \param isDecrypt WOLFTPM2_ENCRYPT (0) for encrypt, WOLFTPM2_DECRYPT (1)
                     for decrypt
*/
WOLFTPM_API int wolfTPM2_EncryptDecryptBlock(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* in, byte* out, word32 inOutSz, byte* iv, word32 ivSz,
    int isDecrypt);
WOLFTPM_API int wolfTPM2_EncryptDecrypt(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const byte* in, byte* out, word32 inOutSz,
    byte* iv, word32 ivSz, int isDecrypt);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Vendor specific TPM command, used to enable other restricted TPM commands

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param commandCode integer value, representing a valid vendor command
    \param enableFlag integer value, non-zero values represent "to enable"

    \sa TPM2_GPIO_Config
*/
WOLFTPM_API int wolfTPM2_SetCommand(WOLFTPM2_DEV* dev, TPM_CC commandCode,
    int enableFlag);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to shutdown, startup or reset the TPM
    \note The behavior depends on the doStartup and doShutdown flags:
    \note - Both flags set to 1: Performs a full TPM restart (shutdown then startup)
    \note - Only doStartup=1: Just starts up the TPM
    \note - Only doShutdown=1: Just shuts down the TPM
    \note On the Linux kernel driver (/dev/tpmX) and Windows TBS the OS owns
        TPM startup state, so no TPM command is sent and NOT_COMPILED_IN is
        returned. A call requesting neither a shutdown nor a startup still
        returns TPM_RC_SUCCESS, since nothing was declined. See docs/DEVTPM.md.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return NOT_COMPILED_IN: transport where the OS owns TPM startup state
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param doStartup integer value, non-zero values represent "perform Startup after Shutdown"
    \param doShutdown integer value, non-zero values represent "perform Shutdown"

    \sa wolfTPM2_Init
    \sa wolfTPM2_Reset
*/
WOLFTPM_API int wolfTPM2_Reset(WOLFTPM2_DEV* dev, int doShutdown, int doStartup);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper function to shutdown or reset the TPM
    \note If doStartup is set, then TPM2_Startup is performed right after TPM2_Shutdown
    \note On the Linux kernel driver (/dev/tpmX) and Windows TBS the OS owns
        TPM startup state, so no TPM command is sent and NOT_COMPILED_IN is
        returned. A call requesting neither a shutdown nor a startup still
        returns TPM_RC_SUCCESS, since nothing was declined. See docs/DEVTPM.md.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return NOT_COMPILED_IN: transport where the OS owns TPM startup state
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param doStartup integer value, non-zero values represent "perform Startup after Shutdown"

    \sa wolfTPM2_Init
    \sa wolfTPM2_Shutdown
*/
WOLFTPM_API int wolfTPM2_Shutdown(WOLFTPM2_DEV* dev, int doStartup);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief One-shot API to unload subsequent TPM handles

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param handleStart integer value of word32 type, specifying the value of the first TPM handle
    \param handleCount integer value of word32 type, specifying the number of handles

    \sa wolfTPM2_Init
*/
WOLFTPM_API int wolfTPM2_UnloadHandles(WOLFTPM2_DEV* dev, word32 handleStart,
    word32 handleCount);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief One-shot API to unload all transient TPM handles
    \note Flushes the transient handles the TPM reports as loaded, following TPM_CAP_HANDLES continuation pages, or the first MAX_HANDLE_NUM if the first TPM_CAP_HANDLES query fails. A failed query or flush is returned; a failed flush does not stop the remaining handles from being flushed
    \note If there are Primary Keys as transient objects, they need to be recreated before TPM keys can be used

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct

    \sa wolfTPM2_UnloadHandles
    \sa wolfTPM2_CreatePrimary
*/
WOLFTPM_API int wolfTPM2_UnloadHandles_AllTransient(WOLFTPM2_DEV* dev);

/* Utility functions */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for new RSA key based on user selected object attributes

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new RSA template
    \param objectAttributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM

    \sa wolfTPM2_GetKeyTemplate_RSA_ex
    \sa wolfTPM2_GetKeyTemplate_ECC
    \sa wolfTPM2_GetKeyTemplate_Symmetric
    \sa wolfTPM2_GetKeyTemplate_KeyedHash
    \sa wolfTPM2_GetKeyTemplate_KeySeal
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_RSA(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for new RSA key based on user selected object attributes

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new RSA template
    \param nameAlg integer value of TPM_ALG_ID type, specifying a TPM supported hashing algorithm, typically TPM_ALG_SHA256 for SHA 256
    \param objectAttributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM
    \param keyBits integer value, specifying the size of the symmetric key, typically 128 or 256 bits
    \param exponent integer value of word32 type, specifying the RSA exponent
    \param sigScheme integer value of TPM_ALG_ID type, specifying a TPM supported signature scheme
    \param sigHash integer value of TPM_ALG_ID type, specifying a TPM supported signature hash scheme

    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
    \sa wolfTPM2_GetKeyTemplate_ECC_ex
    \sa wolfTPM2_GetKeyTemplate_Symmetric
    \sa wolfTPM2_GetKeyTemplate_KeyedHash
    \sa wolfTPM2_GetKeyTemplate_KeySeal
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_RSA_ex(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, int keyBits, long exponent,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for new ECC key based on user selected object attributes

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new ECC key template
    \param objectAttributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM
    \param curve integer value of TPM_ECC_CURVE type, specifying a TPM supported ECC curve ID; the requested curve is used exactly as given (the configurable WOLFTPM2_ECC_DEFAULT_CURVE applies only to the no-curve SRK/AIK templates, not to this explicit-curve API)
    \param sigScheme integer value of TPM_ALG_ID type, specifying a TPM supported signature scheme

    \sa wolfTPM2_GetKeyTemplate_ECC_ex
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_Symmetric
    \sa wolfTPM2_GetKeyTemplate_KeyedHash
    \sa wolfTPM2_GetKeyTemplate_KeySeal
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_ECC(TPMT_PUBLIC* publicTemplate,
    TPMA_OBJECT objectAttributes, TPM_ECC_CURVE curve, TPM_ALG_ID sigScheme);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for new ECC key based on user selected object attributes

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new ECC key template
    \param nameAlg integer value of TPM_ALG_ID type, specifying a TPM supported hashing algorithm, typically TPM_ALG_SHA256 for SHA 256
    \param objectAttributes integer value of TPMA_OBJECT type, can contain one or more attributes, e.g. TPMA_OBJECT_fixedTPM
    \param curve integer value of TPM_ECC_CURVE type, specifying a TPM supported ECC curve ID; the requested curve is used exactly as given (the configurable WOLFTPM2_ECC_DEFAULT_CURVE applies only to the no-curve SRK/AIK templates, not to this explicit-curve API)
    \param sigScheme integer value of TPM_ALG_ID type, specifying a TPM supported signature scheme
    \param sigHash integer value of TPM_ALG_ID type, specifying a TPM supported signature hash scheme

    \sa wolfTPM2_GetKeyTemplate_ECC
    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_Symmetric
    \sa wolfTPM2_GetKeyTemplate_KeyedHash
    \sa wolfTPM2_GetKeyTemplate_KeySeal
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_ECC_ex(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, TPM_ECC_CURVE curve,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for new Symmetric key

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new Symmetric key template
    \param keyBits integer value, specifying the size of the symmetric key, typically 128 or 256 bits
    \param algMode integer value of TPM_ALG_ID type, specifying a TPM supported symmetric algorithm, e.g. TPM_ALG_CFB for AES CFB
    \param isSign integer value, non-zero values represent "a signing key"
    \param isDecrypt integer value, non-zero values represent "a decryption key"

    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
    \sa wolfTPM2_GetKeyTemplate_KeyedHash
    \sa wolfTPM2_GetKeyTemplate_KeySeal
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_Symmetric(TPMT_PUBLIC* publicTemplate,
    int keyBits, TPM_ALG_ID algMode, int isSign, int isDecrypt);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for new KeyedHash key

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template
    \param hashAlg integer value of TPM_ALG_ID type, specifying a TPM supported hashing algorithm, e.g. TPM_ALG_SHA256 for SHA 256
    \param isSign integer value, non-zero values represent "a signing key"
    \param isDecrypt integer value, non-zero values represent "a decryption key"

    \sa wolfTPM2_GetKeyTemplate_RSA
    \sa wolfTPM2_GetKeyTemplate_ECC
    \sa wolfTPM2_GetKeyTemplate_Symmetric
    \sa wolfTPM2_GetKeyTemplate_KeySeal
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_KeyedHash(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID hashAlg, int isSign, int isDecrypt);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for new key for sealing secrets
    \note There are strict requirements for a Key Seal, therefore most of the key parameters are predetermined by the wrapper

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template
    \param nameAlg integer value of TPM_ALG_ID type, specifying a TPM supported hashing algorithm, typically TPM_ALG_SHA256 for SHA 256

    \sa wolfTPM2_GetKeyTemplate_ECC
    \sa wolfTPM2_GetKeyTemplate_Symmetric
    \sa wolfTPM2_GetKeyTemplate_KeyedHash
    \sa wolfTPM2_GetKeyTemplate_KeySeal
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_KeySeal(TPMT_PUBLIC* publicTemplate, TPM_ALG_ID nameAlg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for generating the TPM Endorsement Key

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template
    \param alg can be only TPM_ALG_RSA or TPM_ALG_ECC, see Note above
    \param keyBits integer value, specifying bits for the key, typically 2048 (RSA) or 256 (ECC)
    \param curveID use one of the accepted TPM_ECC_CURVE values like TPM_ECC_NIST_P256 (only used when alg=TPM_ALG_ECC)
    \param nameAlg integer value of TPMI_ALG_HASH type, specifying a valid TPM2 hashing algorithm (typically TPM_ALG_SHA256)
    \param highRange integer value: 0=low range, 1=high range

    \sa wolfTPM2_GetKeyTemplate_ECC_EK
    \sa wolfTPM2_GetKeyTemplate_RSA_SRK
    \sa wolfTPM2_GetKeyTemplate_RSA_AIK
    \sa wolfTPM2_GetKeyTemplate_EKIndex
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_EK(TPMT_PUBLIC* publicTemplate, TPM_ALG_ID alg,
    int keyBits, TPM_ECC_CURVE curveID, TPM_ALG_ID nameAlg, int highRange);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper to get the Endorsement public key template by NV index

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param nvIndex handle for NV index. Typically starting from TPM_20_TCG_NV_SPACE
    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template

    \sa wolfTPM2_GetKeyTemplate_EK
    \sa wolfTPM2_GetKeyTemplate_ECC_EK
    \sa wolfTPM2_GetKeyTemplate_RSA_SRK
    \sa wolfTPM2_GetKeyTemplate_RSA_AIK
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_EKIndex(word32 nvIndex,
    TPMT_PUBLIC* publicTemplate);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for generating the TPM Endorsement Key of RSA type

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template

    \sa wolfTPM2_GetKeyTemplate_EK
    \sa wolfTPM2_GetKeyTemplate_ECC_EK
    \sa wolfTPM2_GetKeyTemplate_RSA_SRK
    \sa wolfTPM2_GetKeyTemplate_RSA_AIK
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_RSA_EK(TPMT_PUBLIC* publicTemplate);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for generating the TPM Endorsement Key of ECC type

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template

    \sa wolfTPM2_GetKeyTemplate_EK
    \sa wolfTPM2_GetKeyTemplate_RSA_EK
    \sa wolfTPM2_GetKeyTemplate_ECC_SRK
    \sa wolfTPM2_GetKeyTemplate_ECC_AIK
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_ECC_EK(TPMT_PUBLIC* publicTemplate);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for generating a new TPM Storage Key of RSA type

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template

    \sa wolfTPM2_GetKeyTemplate_ECC_SRK
    \sa wolfTPM2_GetKeyTemplate_RSA_AIK
    \sa wolfTPM2_GetKeyTemplate_RSA_EK
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_RSA_SRK(TPMT_PUBLIC* publicTemplate);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for generating a new TPM Storage Key of ECC type

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template

    \sa wolfTPM2_GetKeyTemplate_RSA_SRK
    \sa wolfTPM2_GetKeyTemplate_ECC_AIK
    \sa wolfTPM2_GetKeyTemplate_ECC_EK
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_ECC_SRK(TPMT_PUBLIC* publicTemplate);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for generating a new TPM Attestation Key of RSA type

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template

    \sa wolfTPM2_GetKeyTemplate_ECC_AIK
    \sa wolfTPM2_GetKeyTemplate_RSA_SRK
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_RSA_AIK(TPMT_PUBLIC* publicTemplate);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM public template for generating a new TPM Attestation Key of ECC type

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template

    \sa wolfTPM2_GetKeyTemplate_RSA_AIK
    \sa wolfTPM2_GetKeyTemplate_ECC_SRK
*/
WOLFTPM_API int wolfTPM2_GetKeyTemplate_ECC_AIK(TPMT_PUBLIC* publicTemplate);

#ifdef WOLFTPM_PROVISIONING
WOLFTPM_API int wolfTPM2_GetKeyTemplate_RSA_IAK(TPMT_PUBLIC* publicTemplate, int keyBits,
    TPM_ALG_ID hashAlg);
WOLFTPM_API int wolfTPM2_GetKeyTemplate_ECC_IAK(TPMT_PUBLIC* publicTemplate,
    TPM_ECC_CURVE curveID, TPM_ALG_ID hashAlg);

WOLFTPM_API int wolfTPM2_GetKeyTemplate_ECC_IDevID(TPMT_PUBLIC* publicTemplate,
    TPM_ECC_CURVE curveID, TPM_ALG_ID hashAlg);
WOLFTPM_API int wolfTPM2_GetKeyTemplate_RSA_IDevID(TPMT_PUBLIC* publicTemplate, int keyBits,
    TPM_ALG_ID hashAlg);
#endif /* WOLFTPM_PROVISIONING */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Sets the unique area of a public template used by Create or CreatePrimary.
    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to an empty structure of TPMT_PUBLIC type, to store the new template
    \param unique optional pointer to buffer to populate unique area of public template. If NULL, the buffer will be zeroized.
    \param uniqueSz size to fill the unique field. If zero the key size is used.

    \sa wolfTPM2_CreateKey
    \sa wolfTPM2_CreatePrimaryKey
*/
WOLFTPM_API int wolfTPM2_SetKeyTemplate_Unique(TPMT_PUBLIC* publicTemplate, const byte* unique, int uniqueSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Prepares a TPM NV Index template

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param auth integer value, representing the TPM Hierarchy under which the new TPM NV index will be created
    \param nvAttributes pointer to an empty integer variable, to store the NV Attributes

    \sa wolfTPM2_CreateAuth
    \sa wolfTPM2_WriteAuth
    \sa wolfTPM2_ReadAuth
    \sa wolfTPM2_DeleteAuth
*/
WOLFTPM_API int wolfTPM2_GetNvAttributesTemplate(TPM_HANDLE auth, word32* nvAttributes);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Generates a new TPM Endorsement key, based on the user selected algorithm, RSA or ECC
    \note Although only RSA and ECC can be used for EK, symmetric keys can be created and used by the TPM

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param ekKey pointer to an empty WOLFTPM2_KEY structure, to store information about the new EK
    \param alg can be only TPM_ALG_RSA or TPM_ALG_ECC, see Note above

    \sa wolfTPM2_CreateSRK
    \sa wolfTPM2_GetKeyTemplate_RSA_EK
    \sa wolfTPM2_GetKeyTemplate_ECC_EK
*/
WOLFTPM_API int wolfTPM2_CreateEK(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* ekKey, TPM_ALG_ID alg);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Generates a new TPM Primary Key that will be used as a Storage Key for other TPM keys
    \note Although only RSA and ECC can be used for EK, symmetric keys can be created and used by the TPM

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param srkKey pointer to an empty WOLFTPM2_KEY structure, to store information about the new EK
    \param alg can be only TPM_ALG_RSA or TPM_ALG_ECC, see Note above
    \param auth pointer to a string constant, specifying the password authorization for the TPM 2.0 Key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_CreateEK
    \sa wolfTPM2_CreateAndLoadAIK
    \sa wolfTPM2_GetKeyTemplate_RSA_SRK
    \sa wolfTPM2_GetKeyTemplate_ECC_SRK
*/
WOLFTPM_API int wolfTPM2_CreateSRK(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* srkKey, TPM_ALG_ID alg,
    const byte* auth, int authSz);
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Generates a new TPM Attestation Key under the provided Storage Key

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param aikKey pointer to an empty WOLFTPM2_KEY structure, to store the newly generated TPM key
    \param alg can be only TPM_ALG_RSA or TPM_ALG_ECC
    \param srkKey pointer to a WOLFTPM2_KEY structure, pointing to valid TPM handle of a loaded Storage Key
    \param auth pointer to a string constant, specifying the password authorization for the TPM 2.0 Key
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_CreateSRK
    \sa wolfTPM2_GetKeyTemplate_RSA_AIK
    \sa wolfTPM2_GetKeyTemplate_ECC_AIK
*/
WOLFTPM_API int wolfTPM2_CreateAndLoadAIK(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* aikKey,
    TPM_ALG_ID alg, WOLFTPM2_KEY* srkKey, const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief One-shot API to generate a TPM signed timestamp
    \note The attestation key must be generated and loaded prior to this call

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param aikKey pointer to a WOLFTPM2_KEY structure, containing valid TPM handle of a loaded attestation key
    \param getTimeOut pointer to an empty structure of GetTime_Out type, to store the output of the command

    \sa wolfTPM2_CreateSRK
    \sa wolfTPM2_GetKeyTemplate_RSA_EK
    \sa wolfTPM2_GetKeyTemplate_ECC_EK
*/
WOLFTPM_API int wolfTPM2_GetTime(WOLFTPM2_KEY* aikKey, GetTime_Out* getTimeOut);


#ifdef WOLFTPM2_CERT_GEN

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper for Certificate Signing Request (CSR) generation to set a
        custom request extension oid and value usage for a WOLFTPM2_CSR structure.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct (not used)
    \param csr pointer to a WOLFTPM2_CSR structure
    \param critical If 0, the extension will not be marked critical, otherwise
     it will be marked critical.
    \param oid Dot separated oid as a string. For example "1.2.840.10045.3.1.7"
    \param der The der encoding of the content of the extension.
    \param derSz The size in bytes of the der encoding.

    \sa wolfTPM2_CSR_SetSubject
    \sa wolfTPM2_CSR_SetKeyUsage
    \sa wolfTPM2_CSR_MakeAndSign
    \sa wolfTPM2_CSR_MakeAndSign_ex
*/
WOLFTPM_API int wolfTPM2_CSR_SetCustomExt(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    int critical, const char *oid, const byte *der, word32 derSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper for Certificate Signing Request (CSR) generation to set a
        extended key usage or key usage for a WOLFTPM2_CSR structure.
        Pass either extended key usage or key usage values.
        Mixed string types are not supported, however you can call `wolfTPM2_CSR_SetKeyUsage`
        twice (once for extended key usage strings and once for standard key usage strings).

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct (not used)
    \param csr pointer to a WOLFTPM2_CSR structure
    \param keyUsage string list of comma separated key usage attributes.
        Possible Extended Key Usage values: any, serverAuth, clientAuth, codeSigning, emailProtection, timeStamping and OCSPSigning
        Possible Key Usage values: digitalSignature, nonRepudiation, contentCommitment, keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, cRLSign, encipherOnly, decipherOnly
        Default: "serverAuth,clientAuth,codeSigning"

    \sa wolfTPM2_CSR_SetSubject
    \sa wolfTPM2_CSR_SetCustomExt
    \sa wolfTPM2_CSR_MakeAndSign
    \sa wolfTPM2_CSR_MakeAndSign_ex
*/
WOLFTPM_API int wolfTPM2_CSR_SetKeyUsage(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    const char* keyUsage);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper for Certificate Signing Request (CSR) generation to set a
        subject for a WOLFTPM2_CSR structure.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct (not used)
    \param csr pointer to a WOLFTPM2_CSR structure
    \param subject distinguished name string using /CN= syntax.
        Example: "/C=US/ST=Washington/L=Seattle/O=wolfSSL/OU=Development/CN=www.wolfssl.com/emailAddress=info@wolfssl.com"

    \sa wolfTPM2_CSR_SetKeyUsage
    \sa wolfTPM2_CSR_SetCustomExt
    \sa wolfTPM2_CSR_MakeAndSign
    \sa wolfTPM2_CSR_MakeAndSign_ex
*/
WOLFTPM_API int wolfTPM2_CSR_SetSubject(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    const char* subject);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper for Certificate Signing Request (CSR) generation using a TPM based key (WOLFTPM2_KEY).
        Uses a provided WOLFTPM2_CSR structure with subject and key usage already set.

    \return Success: Positive integer (size of the output)
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param csr pointer to a WOLFTPM2_CSR structure
    \param key WOLFTPM2_KEY structure
    \param outFormat CTC_FILETYPE_ASN1 or CTC_FILETYPE_PEM
    \param out destination buffer for CSR as ASN.1/DER or PEM
    \param outSz destination buffer maximum size
    \param sigType Use 0 to automatically select SHA2-256 based on keyType (CTC_SHA256wRSA or CTC_SHA256wECDSA).
        See wolfCrypt "enum Ctc_SigType" for list of possible values.
    \param selfSignCert If set to 1 (non-zero) then result will be a self signed certificate.
        Zero (0) will generate a CSR (Certificate Signing Request) to be used by a CA.
    \param devId The device identifier used when registering the crypto callback. Use INVALID_DEVID (-2) to
        automatically register the required crypto callback.

    \sa wolfTPM2_CSR_SetSubject
    \sa wolfTPM2_CSR_SetKeyUsage
    \sa wolfTPM2_CSR_SetCustomExt
    \sa wolfTPM2_CSR_MakeAndSign
*/
WOLFTPM_API int wolfTPM2_CSR_MakeAndSign_ex(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    WOLFTPM2_KEY* key, int outFormat, byte* out, int outSz,
    int sigType, int selfSignCert, int devId);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper for Certificate Signing Request (CSR) generation using a TPM based key (WOLFTPM2_KEY).
        Uses a provided WOLFTPM2_CSR structure with subject and key usage already set.

    \return Success: Positive integer (size of the output)
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param csr pointer to a WOLFTPM2_CSR structure
    \param key WOLFTPM2_KEY structure
    \param outFormat CTC_FILETYPE_ASN1 or CTC_FILETYPE_PEM
    \param out destination buffer for CSR as ASN.1/DER or PEM
    \param outSz destination buffer maximum size

    \sa wolfTPM2_CSR_SetSubject
    \sa wolfTPM2_CSR_SetKeyUsage
    \sa wolfTPM2_CSR_SetCustomExt
    \sa wolfTPM2_CSR_MakeAndSign_ex
*/
WOLFTPM_API int wolfTPM2_CSR_MakeAndSign(WOLFTPM2_DEV* dev, WOLFTPM2_CSR* csr,
    WOLFTPM2_KEY* key, int outFormat, byte* out, int outSz);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper for Certificate Signing Request (CSR) generation using a TPM based key (WOLFTPM2_KEY).
        Single shot API for outputting a CSR or self-signed cert based on TPM key.

    \return Success: Positive integer (size of the output)
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a loaded WOLFTPM2_KEY structure
    \param subject distinguished name string using /CN= syntax.
        Example: "/C=US/ST=Washington/L=Seattle/O=wolfSSL/OU=Development/CN=www.wolfssl.com/emailAddress=info@wolfssl.com"
    \param keyUsage string list of comma separated key usage attributes.
        Possible values: any, serverAuth, clientAuth, codeSigning, emailProtection, timeStamping and OCSPSigning
        Default: "serverAuth,clientAuth,codeSigning"
    \param outFormat CTC_FILETYPE_ASN1 or CTC_FILETYPE_PEM
    \param out destination buffer for CSR as ASN.1/DER or PEM
    \param outSz destination buffer maximum size
    \param sigType Use 0 to automatically select SHA2-256 based on keyType (CTC_SHA256wRSA or CTC_SHA256wECDSA).
        See wolfCrypt "enum Ctc_SigType" for list of possible values.
    \param selfSignCert If set to 1 (non-zero) then result will be a self signed certificate.
        Zero (0) will generate a CSR (Certificate Signing Request) to be used by a CA.
    \param devId The device identifier used when registering the crypto callback. Use INVALID_DEVID (-2) to
        automatically register the required crypto callback.

    \sa wolfTPM2_SetCryptoDevCb
    \sa wolfTPM2_CSR_Generate
*/

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Generate a Certificate Signing Request (CSR) or self-signed certificate with extended options
    \note Single shot API for outputting a CSR or self-signed cert based on TPM key

    \return Success: Positive integer (size of the output)
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a loaded WOLFTPM2_KEY structure
    \param subject distinguished name string using /CN= syntax
    \param keyUsage string list of comma separated key usage attributes
    \param outFormat output format (CTC_FILETYPE_ASN1 or CTC_FILETYPE_PEM)
    \param out pointer to buffer for CSR/cert output
    \param outSz size of output buffer
    \param sigType signature algorithm (0 for default SHA2-256)
    \param selfSignCert If 1, generate self-signed cert; if 0, generate CSR
    \param devId device ID for crypto callback (-2 for auto-register)

    \sa wolfTPM2_CSR_Generate
    \sa wolfTPM2_CSR_MakeAndSign_ex
*/
WOLFTPM_API int wolfTPM2_CSR_Generate_ex(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const char* subject, const char* keyUsage, int outFormat,
    byte* out, int outSz, int sigType, int selfSignCert, int devId);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper for Certificate Signing Request (CSR) generation using a TPM based key (WOLFTPM2_KEY).
        Single shot API for outputting a CSR or self-signed cert based on TPM key.

    \return Success: Positive integer (size of the output)
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param key pointer to a loaded WOLFTPM2_KEY structure
    \param subject distinguished name string using /CN= syntax.
        Example: "/C=US/ST=Washington/L=Seattle/O=wolfSSL/OU=Development/CN=www.wolfssl.com/emailAddress=info@wolfssl.com"
    \param keyUsage string list of comma separated key usage attributes.
        Possible values: any, serverAuth, clientAuth, codeSigning, emailProtection, timeStamping and OCSPSigning
        Default: "serverAuth,clientAuth,codeSigning"
    \param outFormat CTC_FILETYPE_ASN1 or CTC_FILETYPE_PEM
    \param out destination buffer for CSR as ASN.1/DER or PEM
    \param outSz destination buffer maximum size

    \sa wolfTPM2_SetCryptoDevCb
    \sa wolfTPM2_CSR_Generate_ex
*/
WOLFTPM_API int wolfTPM2_CSR_Generate(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key,
    const char* subject, const char* keyUsage, int outFormat,
    byte* out, int outSz);

#endif /* WOLFTPM2_CERT_GEN */


/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper to set the platform hierarchy authentication value to random.
        Setting the platform auth to random value is used to prevent application
        from being able to use platform hierarchy. This is defined in section 10
        of the TCG PC Client Platform specification.

    \return TPM_RC_SUCCESS (0) on success
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param session the current session, a session is required to protect the new platform auth

    \sa TPM2_HierarchyChangeAuth
    \sa wolfTPM2_ChangeHierarchyAuth
*/
WOLFTPM_API int wolfTPM2_ChangePlatformAuth(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Helper to set the hierarchy authentication value to random.
        Setting the platform auth to random value is used to prevent application
        from being able to use platform hierarchy. This is defined in section 10
        of the TCG PC Client Platform specification.

    \return TPM_RC_SUCCESS (0) on success
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \warning With WOLFTPM2_USE_HW_RNG the new auth value is read from the TPM
        with TPM2_GetRandom, which is not parameter encrypted, before the
        session protects it in TPM2_HierarchyChangeAuth.

    \param dev pointer to a TPM2_DEV struct
    \param session the current session, a session is required to protect the new platform auth
    \param authHandle the auth hierarchy (example: TPM_RH_PLATFORM or TPM_RH_LOCKOUT)

    \sa TPM2_HierarchyChangeAuth
    \sa wolfTPM2_ChangePlatformAuth
*/
WOLFTPM_API int wolfTPM2_ChangeHierarchyAuth(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session,
    TPMI_RH_HIERARCHY_AUTH authHandle);

/* moved to tpm.h native code. macros here for backwards compatibility */
#define wolfTPM2_SetupPCRSel  TPM2_SetupPCRSel
#define wolfTPM2_GetAlgName   TPM2_GetAlgName
#define wolfTPM2_GetRCString  TPM2_GetRCString
#define wolfTPM2_GetCurveSize TPM2_GetCurveSize

/* for encrypting secrets (like salt) used in auth sessions and external key import */
WOLFTPM_API int wolfTPM2_EncryptSecret(WOLFTPM2_DEV* dev, const WOLFTPM2_KEY* tpmKey,
    TPM2B_DATA *secret, TPM2B_ENCRYPTED_SECRET *encSecret, const char* label);


#if defined(WOLFTPM_CRYPTOCB) || defined(HAVE_PK_CALLBACKS)
struct TpmCryptoDevCtx;

typedef struct TpmCryptoDevCtx {
    WOLFTPM2_DEV* dev;
#ifndef NO_RSA
    WOLFTPM2_KEY* rsaKey;  /* RSA */
    #ifdef WOLFSSL_KEY_GEN
    WOLFTPM2_KEYBLOB* rsaKeyGen;  /* RSA KeyGen */
    #endif
#endif
#ifdef HAVE_ECC
    WOLFTPM2_KEY* eccKey;       /* ECDSA - public only */
    WOLFTPM2_KEYBLOB* ecdsaKey; /* ECDSA - retain encrypted private portion from keygen */
    WOLFTPM2_KEY* ecdhKey;      /* ECDH */
#endif
    WOLFTPM2_KEY* storageKey;
#ifdef WOLFTPM_USE_SYMMETRIC
    unsigned short useSymmetricOnTPM:1; /* if set indicates desire to use symmetric algorithms on TPM */
#endif
    unsigned short useFIPSMode:1; /* if set requires FIPS mode on TPM and no fallback to software algos */
#ifdef WOLFTPM_MLDSA_SIGN
    WOLFTPM2_KEY* mldsaKey; /* ML-DSA identity key; private key stays in TPM */
#endif
} TpmCryptoDevCtx;

#endif /* WOLFTPM_CRYPTOCB || HAVE_PK_CALLBACKS */

#ifdef WOLFTPM_CRYPTOCB

/* Key id asking key generation for a transient key at a handle the TPM picks */
#define WOLFTPM2_KEYID_TRANSIENT TRANSIENT_FIRST

/*!
    \ingroup wolfTPM2_Wrappers
    \brief A reference crypto callback API for using the TPM for crypto offload.
    This callback function is registered using wolfTPM2_SetCryptoDevCb or wc_CryptoDev_RegisterDevice
    \note Key generation, signing and RSA operations on an ECC, RSA or ML-DSA key whose
    key id is a 4-byte big-endian persistent or transient handle use the TPM key at that
    handle with an empty authorization value. RSA public operations on an RsaKey that
    has a modulus use that modulus instead. The TPM key must be unrestricted and must fit
    the operation: RSA with the NULL scheme and the decrypt attribute, ECC with an ECDSA
    scheme or the NULL scheme, which signs with the curve's hash, where the hash is no
    shorter than the input and no longer than the curve, or pure ML-DSA with the
    parameter set given to wc_MlDsaKey_SetParams. The
    operation also fails when the wolfCrypt key holds a different public key or only a
    private key; without either, a transient id names whatever key is loaded at that
    handle.
    Key generation creates the key under storageKey with an empty auth and noDA. A
    persistent handle stores it there, which needs an empty owner authorization.
    WOLFTPM2_KEYID_TRANSIENT leaves it loaded at a handle the TPM picks and writes that
    handle to the key id; the caller unloads it with wolfTPM2_UnloadHandle. Key generation
    fails for any other key id, for a wolfCrypt key that already holds a key and for a
    curve shorter than its hash (P-192, P-224).
    \note With WOLFTPM_USE_SYMMETRIC a copy of a SHA-1 or SHA-256 hash or of an HMAC shares
    the TPM sequence and cached data of its source, and the first Final ends the sequence
    for every object sharing it. For a hash, when wolfSSL is built with both
    WOLF_CRYPTO_CB_COPY and WOLF_CRYPTO_CB_FREE they are released through this callback
    when the last object sharing them is freed, in any order. Without both they are
    released only by the Final of the object that is not a copy: one that is updated and
    then freed without a Final keeps them, and a copy must not be used after that Final.
    For an HMAC, wc_HmacFree runs a Final through this callback when there was none, which
    releases the sequence and the loaded key in every build. wolfSSL reports the copy and
    the free of an HMAC from v5.9.4; with that and both macros a copy can outlive its
    source, and in any other build an HMAC that has been updated must not be copied.

    An ECC key whose generation falls back to software has its devId set to
    INVALID_DEVID, so later operations with that key stay in software unless a
    WOLF_CRYPTO_CB_FIND callback maps that devId to the TPM. The devId is kept when
    wolfCrypt cannot make the key in software: with WOLF_CRYPTO_CB_ONLY_ECC, or for a
    key with a label where wolfCrypt requires the device.

    \return TPM_RC_SUCCESS: successful
    \return CRYPTOCB_UNAVAILABLE: Do not use TPM hardware, fall-back to default software crypto.
    \return WC_HW_E: generic hardware failure

    \param devId The devId used when registering the callback. Any signed integer value besides INVALID_DEVID
    \param info point to wc_CryptoInfo structure with detailed information about crypto type and parameters
    \param ctx The user context supplied when callback was registered with wolfTPM2_SetCryptoDevCb

    \sa wolfTPM2_SetCryptoDevCb
    \sa wolfTPM2_ClearCryptoDevCb
*/
WOLFTPM_API int wolfTPM2_CryptoDevCb(int devId, wc_CryptoInfo* info, void* ctx);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Register a crypto callback function and return assigned devId.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param cb The wolfTPM2_CryptoDevCb API is a template, but you can also provide your own
    \param tpmCtx The user supplied context. For wolfTPM2_CryptoDevCb use TpmCryptoDevCtx, but can also be your own.
    \param pDevId Pointer to automatically assigned device ID.

    \sa wolfTPM2_CryptoDevCb
    \sa wolfTPM2_ClearCryptoDevCb
*/
WOLFTPM_API int wolfTPM2_SetCryptoDevCb(WOLFTPM2_DEV* dev, CryptoDevCallbackFunc cb,
    TpmCryptoDevCtx* tpmCtx, int* pDevId);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Clears the registered crypto callback

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param devId The devId used when registering the callback

    \sa wolfTPM2_CryptoDevCb
    \sa wolfTPM2_SetCryptoDevCb
*/
WOLFTPM_API int wolfTPM2_ClearCryptoDevCb(WOLFTPM2_DEV* dev, int devId);

#endif /* WOLFTPM_CRYPTOCB */

#if defined(HAVE_PK_CALLBACKS) && !defined(WOLFTPM2_NO_WRAPPER) && \
    !defined(WOLFCRYPT_ONLY)
#ifndef NO_RSA
WOLFTPM_API int wolfTPM2_PK_RsaSign(WOLFSSL* ssl,
    const unsigned char* in, unsigned int inSz,
    unsigned char* out, word32* outSz,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx);

WOLFTPM_API int wolfTPM2_PK_RsaSignCheck(WOLFSSL* ssl,
    unsigned char* sig, unsigned int sigSz,
    unsigned char** out,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx);

#ifdef WC_RSA_PSS
WOLFTPM_API int wolfTPM2_PK_RsaPssSign(WOLFSSL* ssl,
    const unsigned char* in, unsigned int inSz,
    unsigned char* out, unsigned int* outSz,
    int hash, int mgf,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx);

WOLFTPM_API int wolfTPM2_PK_RsaPssSignCheck(WOLFSSL* ssl,
    unsigned char* sig, unsigned int sigSz, unsigned char** out,
    int hash, int mgf,
    const unsigned char* keyDer, unsigned int keySz,
    void* ctx);
#endif /* WC_RSA_PSS */
#endif /* !NO_RSA */
#ifdef HAVE_ECC
WOLFTPM_API int wolfTPM2_PK_EccSign(WOLFSSL* ssl,
    const unsigned char* in, unsigned int inSz,
    unsigned char* out, word32* outSz,
    const unsigned char* keyDer, unsigned int keyDerSz,
    void* ctx);
#endif

/* Helpers for setting generic PK callbacks */
WOLFTPM_API int wolfTPM_PK_SetCb(WOLFSSL_CTX* ctx);
WOLFTPM_API int wolfTPM_PK_SetCbCtx(WOLFSSL* ssl, void* userCtx);

#endif /* HAVE_PK_CALLBACKS */

#ifndef WOLFTPM2_NO_HEAP

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Allocate and initialize a WOLFTPM2_DEV

    \note This convenience constructor uses uncredentialed wolfTPM2_Init.
    An SPDM-only TPM requires a caller-allocated WOLFTPM2_DEV initialized with
    wolfTPM2_InitWithSpdmKey, wolfTPM2_InitWithSpdmKey_ex, or
    wolfTPM2_InitWithSpdmPsk instead.
    \note With WOLFTPM_USER_TRANSPORT it always returns NULL, since it cannot
    take the transport callback. Allocate a WOLFTPM2_DEV and call wolfTPM2_Init.

    \return pointer to new device struct
    \return NULL: on any error

    \sa wolfTPM2_Free
    \sa wolfTPM2_InitWithSpdmKey
    \sa wolfTPM2_InitWithSpdmPsk
*/
WOLFTPM_API WOLFTPM2_DEV* wolfTPM2_New(void);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Cleanup and Free a WOLFTPM2_DEV that was allocated by wolfTPM2_New

    \return TPM_RC_SUCCESS: successful

    \param dev pointer to a TPM2_DEV struct

    \sa wolfTPM2_New
*/
WOLFTPM_API int wolfTPM2_Free(WOLFTPM2_DEV *dev);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Allocate and initialize a WOLFTPM2_KEYBLOB

    \return pointer to newly initialized WOLFTPM2_KEYBLOB
    \return NULL on any error

    \sa wolfTPM2_FreeKeyBlob
*/
WOLFTPM_API WOLFTPM2_KEYBLOB* wolfTPM2_NewKeyBlob(void);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Free a WOLFTPM2_KEYBLOB that was allocated with wolfTPM2_NewKeyBlob

    \return TPM_RC_SUCCESS: successful

    \param blob pointer to a WOLFTPM2_KEYBLOB that was allocated by wolfTPM2_NewKeyBlob

    \sa wolfTPM2_NewKeyBlob
*/
WOLFTPM_API int wolfTPM2_FreeKeyBlob(WOLFTPM2_KEYBLOB* blob);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Allocate and initialize a TPMT_PUBLIC

    \return pointer to newly initialized
    \return NULL on any error

    \sa wolfTPM2_FreePublicTemplate
*/
WOLFTPM_API TPMT_PUBLIC* wolfTPM2_NewPublicTemplate(void);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Free a TPMT_PUBLIC that was allocated with wolfTPM2_NewPublicTemplate

    \return TPM_RC_SUCCESS: successful

    \param PublicTemplate pointer to a TPMT_PUBLIC that was allocated with wolfTPM2_NewPublicTemplate

    \sa wolfTPM2_NewPublicTemplate
*/
WOLFTPM_API int wolfTPM2_FreePublicTemplate(TPMT_PUBLIC* PublicTemplate);


/*!
    \ingroup wolfTPM2_Wrappers
    \brief Allocate and initialize a WOLFTPM2_KEY

    \return pointer to newly initialized WOLFTPM2_KEY
    \return NULL on any error

    \sa wolfTPM2_FreeKey
*/
WOLFTPM_API WOLFTPM2_KEY* wolfTPM2_NewKey(void);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Free a WOLFTPM2_KEY that was allocated with wolfTPM2_NewKey

    \return TPM_RC_SUCCESS: successful

    \param key pointer to a WOLFTPM2_KEY that was allocated by wolfTPM2_NewKey

    \sa wolfTPM2_NewKey
*/
WOLFTPM_API int wolfTPM2_FreeKey(WOLFTPM2_KEY* key);


/*!
    \ingroup wolfTPM2_Wrappers
    \brief Allocate and initialize a WOLFTPM2_SESSION

    \return pointer to newly initialized WOLFTPM2_SESSION
    \return NULL on any error

    \sa wolfTPM2_FreeSession
*/
WOLFTPM_API WOLFTPM2_SESSION* wolfTPM2_NewSession(void);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Free a WOLFTPM2_SESSION that was allocated with wolfTPM2_NewSession

    \return TPM_RC_SUCCESS: successful

    \param session pointer to a WOLFTPM2_SESSION struct

    \sa wolfTPM2_NewSession
*/
WOLFTPM_API int wolfTPM2_FreeSession(WOLFTPM2_SESSION* session);

#ifdef WOLFTPM2_CERT_GEN
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Allocate and initialize a WOLFTPM2_CSR

    \return pointer to newly initialized WOLFTPM2_CSR
    \return NULL on any error

    \sa wolfTPM2_FreeCSR
*/
WOLFTPM_API WOLFTPM2_CSR* wolfTPM2_NewCSR(void);
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Free a WOLFTPM2_CSR that was allocated with wolfTPM2_NewCSR

    \return TPM_RC_SUCCESS: successful

    \param csr pointer to a WOLFTPM2_CSR that was allocated by wolfTPM2_NewCSR

    \sa wolfTPM2_NewCSR
*/
WOLFTPM_API int wolfTPM2_FreeCSR(WOLFTPM2_CSR* csr);
#endif
#endif /* !WOLFTPM2_NO_HEAP */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Retrieve the WOLFTPM2_HANDLE from a WOLFTPM2_KEY

    \return pointer to handle in the key structure
    \return NULL if key pointer is NULL

    \param key pointer to a WOLFTPM2_KEY struct
*/
WOLFTPM_API WOLFTPM2_HANDLE* wolfTPM2_GetHandleRefFromKey(WOLFTPM2_KEY* key);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Retrieve the WOLFTPM2_HANDLE from a WOLFTPM2_KEYBLOB

    \return pointer to handle in the key blob structure
    \return NULL if key pointer is NULL

    \param keyBlob pointer to a WOLFTPM2_KEYBLOB struct
*/
WOLFTPM_API WOLFTPM2_HANDLE* wolfTPM2_GetHandleRefFromKeyBlob(WOLFTPM2_KEYBLOB* keyBlob);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Retrieve the WOLFTPM2_HANDLE from a WOLFTPM2_SESSION

    \return pointer to handle in the session structure
    \return NULL if key pointer is NULL

    \param session pointer to a WOLFTPM2_SESSION struct
*/
WOLFTPM_API WOLFTPM2_HANDLE* wolfTPM2_GetHandleRefFromSession(WOLFTPM2_SESSION* session);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Get the 32-bit handle value from the WOLFTPM2_HANDLE

    \return TPM_HANDLE value from TPM

    \param handle pointer to WOLFTPM2_HANDLE structure
*/
WOLFTPM_API TPM_HANDLE wolfTPM2_GetHandleValue(WOLFTPM2_HANDLE* handle);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Set the authentication data for a key

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param key pointer to wrapper key struct
    \param auth pointer to auth data
    \param authSz length in bytes of auth data
*/
WOLFTPM_API int wolfTPM2_SetKeyAuthPassword(WOLFTPM2_KEY *key, const byte* auth,
    int authSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Marshal data from a keyblob to a binary buffer. This can be
    stored to disk for loading in a separate process or after power
    cycling. If buffer is not provided then size only will be returned.

    \return Positive integer (size of the output)
    \return BUFFER_E: insufficient space in provided buffer
    \return BAD_FUNC_ARG: check the provided arguments

    \param buffer pointer to buffer in which to store marshaled keyblob
    \param bufferSz size of the above buffer
    \param key pointer to keyblob to marshal

    \sa wolfTPM2_SetKeyBlobFromBuffer
*/
WOLFTPM_API int wolfTPM2_GetKeyBlobAsBuffer(byte *buffer, word32 bufferSz,
    WOLFTPM2_KEYBLOB* key);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Marshal data from a keyblob to a binary buffer. This can be
    stored to disk for loading in a separate process or after power
    cycling. If either buffer is NULL then the size will be returned for
    each part.

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: insufficient space in provided buffer
    \return BAD_FUNC_ARG: check the provided arguments
    \return LENGTH_ONLY_E: Returning length only (when either of the buffers is NULL)

    \param pubBuffer pointer to buffer in which to store the public part of the marshaled keyblob
    \param pubBufferSz pointer to the size of the above buffer
    \param privBuffer pointer to buffer in which to store the private part of the marshaled keyblob
    \param privBufferSz pointer to the size of the above buffer
    \param key pointer to keyblob to marshal

    \sa wolfTPM2_GetKeyBlobAsSeparateBuffers
*/
WOLFTPM_API int wolfTPM2_GetKeyBlobAsSeparateBuffers(byte* pubBuffer,
    word32* pubBufferSz, byte* privBuffer, word32* privBufferSz,
    WOLFTPM2_KEYBLOB* key);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Unmarshal data into a WOLFTPM2_KEYBLOB struct. This can be
    used to load a keyblob that was previously marshaled by
    wolfTPM2_GetKeyBlobAsBuffer

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: buffer is too small or there is extra data remaining and not unmarshalled
    \return BAD_FUNC_ARG: check the provided arguments

    \param key pointer to keyblob to load and unmarshall data into
    \param buffer pointer to buffer containing marshalled keyblob to load from
    \param bufferSz size of the above buffer

    \sa wolfTPM2_GetKeyBlobAsBuffer
*/
WOLFTPM_API int wolfTPM2_SetKeyBlobFromBuffer(WOLFTPM2_KEYBLOB* key,
    byte *buffer, word32 bufferSz);


/*!
    \ingroup wolfTPM2_Wrappers

    \brief Restart the policy digest for a policy session

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param sessionHandle the handle of the current session, a session is required to use policy pcr

    \note The caller's WOLFTPM2_SESSION is not changed. After
    wolfTPM2_PolicyPassword or wolfTPM2_PolicyAuthValue use
    wolfTPM2_PolicyRestart_ex so it is not set again with the old mode.

    \sa wolfTPM2_PolicyRestart_ex
    \sa wolfTPM2_GetPolicyDigest
    \sa wolfTPM2_PolicyPCR
    \sa wolfTPM2_PolicyAuthorize
*/
WOLFTPM_API int wolfTPM2_PolicyRestart(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Restart the policy digest for a policy session and clear the
    PolicyPassword or PolicyAuthValue mode and authValue held in the session

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to a WOLFTPM2_SESSION struct for the policy session

    \sa wolfTPM2_PolicyRestart
    \sa wolfTPM2_PolicyPassword
    \sa wolfTPM2_PolicyAuthValue
*/
WOLFTPM_API int wolfTPM2_PolicyRestart_ex(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* tpmSession);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Get the policy digest of the session that was passed in
    wolfTPM2_GetPolicyDigest

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: policyDigestSz is too small to hold the returned digest
    \return LENGTH_ONLY_E: policyDigest is NULL, policyDigestSz is set to the digest size
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param sessionHandle the handle of the current session, a session is required to use policy pcr
    \param policyDigest output digest of the policy
    \param policyDigestSz pointer to the size of the policyDigest

    \sa wolfTPM2_PolicyPCR
    \sa wolfTPM2_PolicyAuthorize
    \sa wolfTPM2_PolicyRestart
*/
WOLFTPM_API int wolfTPM2_GetPolicyDigest(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle,
    byte* policyDigest, word32* policyDigestSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Apply the PCR's to the policy digest for the policy session.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param sessionHandle the handle of the current policy session, a session is required to use policy PCR
    \param pcrAlg the hash algorithm to use with PCR policy
    \param pcrArray array of PCR Indexes to use when creating the policy
    \param pcrArraySz the number of PCR Indexes in the pcrArray

    \sa wolfTPM2_GetPolicyDigest
    \sa wolfTPM2_PolicyPCR
    \sa wolfTPM2_PolicyAuthorize
    \sa wolfTPM2_PolicyRestart
*/
WOLFTPM_API int wolfTPM2_PolicyPCR(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle,
    TPM_ALG_ID pcrAlg, byte* pcrArray, word32 pcrArraySz);

#ifdef WOLFTPM_SPDM
/*!
    \ingroup wolfTPM2_Wrappers

    \brief Add TPM2_PolicyTransportSPDM (TPM 2.0 Library v1.84) to a policy
    session. An entity whose authPolicy contains this term can only be
    authorized by a command that arrives inside an SPDM session. Optional
    key names further restrict which SPDM session qualifies.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_VALUE: PolicyTransportSPDM already applied to this session
    \return TPM_RC_HASH: a name uses an unsupported hash algorithm
    \return TPM_RC_SIZE: a name is not the size its hash algorithm requires
    \return BUFFER_E: a name is larger than TPM2B_NAME can hold
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param sessionHandle the handle of the current policy session
    \param reqKeyName requester SPDM key name to bind, or NULL for any
    \param tpmKeyName TPM SPDM key name to bind, or NULL for any

    \sa wolfTPM2_PolicyTransportSPDMMake
    \sa wolfTPM2_GetCapability_SPDMSessionInfo
    \sa wolfTPM2_GetPolicyDigest
*/
WOLFTPM_API int wolfTPM2_PolicyTransportSPDM(WOLFTPM2_DEV* dev,
    TPM_HANDLE sessionHandle, const TPM2B_NAME* reqKeyName,
    const TPM2B_NAME* tpmKeyName);
#endif

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Approve the policy digest of the policy session with a policy signed by an external key (TPM2_PolicyAuthorize).

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: pcrDigestSz or policyRefSz is too large
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param sessionHandle the handle of the current policy session
    \param pub pointer to a populated structure of TPM2B_PUBLIC type, the key that signed the approved policy
    \param checkTicket validation ticket from wolfTPM2_VerifyHashTicket, proving the signature over the approved policy was checked
    \param pcrDigest digest for the PCR(s) collected with wolfTPM2_PCRGetDigest
    \param pcrDigestSz size of the PCR digest
    \param policyRef optional nonce
    \param policyRefSz optional nonce size

    \sa wolfTPM2_GetPolicyDigest
    \sa wolfTPM2_PolicyPCR
    \sa wolfTPM2_PolicyAuthorize
    \sa wolfTPM2_PolicyRestart
    \sa wolfTPM2_PCRGetDigest
*/
WOLFTPM_API int wolfTPM2_PolicyAuthorize(WOLFTPM2_DEV* dev, TPM_HANDLE sessionHandle,
    const TPM2B_PUBLIC* pub, const TPMT_TK_VERIFIED* checkTicket,
    const byte* pcrDigest, word32 pcrDigestSz,
    const byte* policyRef, word32 policyRefSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Get a cumulative digest of the PCR's specified

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param pcrAlg the hash algorithm of the PCR bank and of the digest
    \param pcrArray array of pcr Index to include in the digest
    \param pcrArraySz the number of Index in the pcrArray
    \param pcrDigest output buffer with room for TPM2_GetHashDigestSize(pcrAlg) bytes
    \param pcrDigestSz set to the size of the digest on return, the size of pcrDigest is not read from it

    \sa wolfTPM2_PolicyPCR
    \sa wolfTPM2_PolicyAuthorize
*/
WOLFTPM_API int wolfTPM2_PCRGetDigest(WOLFTPM2_DEV* dev, TPM_ALG_ID pcrAlg,
    byte* pcrArray, word32 pcrArraySz, byte* pcrDigest, word32* pcrDigestSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Utility for generating a policy ref digest. If no policy reference
        (nonce) used then just rehash the provided digest again (update -> final)

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: digestSz is smaller than the hash size
    \return BAD_FUNC_ARG: check the provided arguments

    \param pcrAlg the hash algorithm to use with pcr policy
    \param digest input/out digest
    \param digestSz input/out digest size
    \param policyRef optional nonce
    \param policyRefSz optional nonce size

    \sa wolfTPM2_PolicyPCRMake
    \sa wolfTPM2_PolicyAuthorizeMake
*/
WOLFTPM_API int wolfTPM2_PolicyRefMake(TPM_ALG_ID pcrAlg, byte* digest, word32* digestSz,
    const byte* policyRef, word32 policyRefSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Utility for generating a policy PCR digest.

    \note To start a fresh policy chain, zero the digest buffer and set
        digestSz to the selected hash size before calling.

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: digest is too small for the selected hash or the PCR
        policy input exceeds the internal assembly buffer
    \return BAD_FUNC_ARG: check the provided arguments

    \param pcrAlg the supported hash algorithm to use with the PCR policy
    \param pcrArray non-NULL array of PCRs to include in the policy
    \param pcrArraySz number of entries in pcrArray; must be greater than zero
    \param pcrDigest digest for the PCR(s) collected (can get using
        wolfTPM2_PCRGetDigest); required when pcrDigestSz is nonzero
    \param pcrDigestSz size of the PCR digest
    \param digest input/output policy digest buffer
    \param digestSz input/output: current digest size and buffer capacity on
        input, which must be at least the selected hash size; selected hash
        size on output

    \sa wolfTPM2_PolicyPCRMake
    \sa wolfTPM2_PolicyAuthorizeMake
    \sa wolfTPM2_PCRGetDigest
*/
WOLFTPM_API int wolfTPM2_PolicyPCRMake(TPM_ALG_ID pcrAlg,
    byte* pcrArray, word32 pcrArraySz, const byte* pcrDigest, word32 pcrDigestSz,
    byte* digest, word32* digestSz);

#ifdef WOLFTPM_SPDM
/*!
    \ingroup wolfTPM2_Wrappers

    \brief Compute the policy digest that TPM2_PolicyTransportSPDM produces,
    without a TPM. Use it to build the authPolicy of an NV index or key that
    must only be reachable over an SPDM session.

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: digestSz is too small for the selected hash
    \return BAD_FUNC_ARG: check the provided arguments

    \param hashAlg the policy session hash algorithm
    \param reqKeyName requester SPDM key name to bind, or NULL for any
    \param tpmKeyName TPM SPDM key name to bind, or NULL for any
    \param digest input/output: policyDigestOld in (zeros for a fresh
        session), policyDigestNew out
    \param digestSz input/output: current digest size and buffer capacity on
        input, selected hash size on output

    \sa wolfTPM2_PolicyTransportSPDM
    \sa wolfTPM2_PolicyHash
    \sa wolfTPM2_NVCreateAuthPolicy
*/
WOLFTPM_API int wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_ID hashAlg,
    const TPM2B_NAME* reqKeyName, const TPM2B_NAME* tpmKeyName,
    byte* digest, word32* digestSz);
#endif

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Compute the policy digest for PolicyCommandCode on a fresh session

    \note policyDigest = hash(zeroDigest || TPM_CC_PolicyCommandCode || cc).
          Mirrors the running digest of a new policy session after
          wolfTPM2_PolicyCommandCode.

    \note digestSz is in/out. On input it is the capacity of the digest buffer
          in bytes, which must be at least the hash size or BUFFER_E is returned
          without writing to digest. On output it is the hash size written.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: NULL digest/digestSz or unsupported hashAlg
    \return BUFFER_E: *digestSz (the buffer capacity) is smaller than the
            hash size for hashAlg

    \param hashAlg hash algorithm for the policy digest
    \param digest output policy digest buffer
    \param digestSz in/out: input buffer capacity, output digest size
    \param cc the command code to bind (for example TPM_CC_NV_Read)

    \sa wolfTPM2_PolicyCommandCode
    \sa wolfTPM2_PolicyHash
    \sa wolfTPM2_PolicyPCRMake
*/
WOLFTPM_API int wolfTPM2_PolicyCommandCodeMake(TPM_ALG_ID hashAlg,
    byte* digest, word32* digestSz, TPM_CC cc);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Utility for creating a policy hash.
    Generic helper that takes command code and input array.
    policyDigestnew = hash(policyDigestOld || [cc] || [Input])

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param hashAlg the hash algorithm to use with pcr policy
    \param digest input/out digest (input "old" / output "new"), the buffer must hold the hash size
    \param digestSz input/out digest size
    \param cc is the command code used
    \param input pointer to a array to use (optional)
    \param inputSz size of input

    \sa wolfTPM2_PolicyPCRMake
*/
WOLFTPM_API int wolfTPM2_PolicyHash(TPM_ALG_ID hashAlg,
    byte* digest, word32* digestSz, TPM_CC cc,
    const byte* input, word32 inputSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Utility for generating a policy authorization digest based on a public key

    \return TPM_RC_SUCCESS: successful
    \return BUFFER_E: digestSz is smaller than the hash size
    \return BAD_FUNC_ARG: check the provided arguments

    \param pcrAlg the hash algorithm to use with pcr policy
    \param pub pointer to a populated structure of TPM2B_PUBLIC type
    \param digest input/out digest
    \param digestSz input/out digest size
    \param policyRef optional nonce
    \param policyRefSz optional nonce size

    \sa wolfTPM2_PolicyPCRMake
    \sa wolfTPM2_PolicyHash
*/
WOLFTPM_API int wolfTPM2_PolicyAuthorizeMake(TPM_ALG_ID pcrAlg,
    const TPM2B_PUBLIC* pub, byte* digest, word32* digestSz,
    const byte* policyRef, word32 policyRefSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Wrapper for setting a policy password and calling TPM2_PolicyPassword.
    This will set a password (in clear) for the policy session instead of HMAC.
    A session already set with wolfTPM2_SetAuthSession is updated too.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession
    \param auth pointer to a string constant, specifying the password authorization for the policy session, may be NULL with an authSz of 0 for an empty password
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_PolicyAuthValue
    \sa wolfTPM2_PolicyCommandCode
*/
WOLFTPM_API int wolfTPM2_PolicyPassword(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* tpmSession, const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Wrapper for setting a policy auth value that is added to the HMAC key for a policy session.
    A session already set with wolfTPM2_SetAuthSession is updated too.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession
    \param auth pointer to a string constant, specifying the password authorization for the policy session, may be NULL with an authSz of 0 to keep the value the session already has
    \param authSz integer value, specifying the size of the password authorization, in bytes

    \sa wolfTPM2_PolicyPassword
    \sa wolfTPM2_PolicyCommandCode
*/
WOLFTPM_API int wolfTPM2_PolicyAuthValue(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* tpmSession, const byte* auth, int authSz);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Wrapper for setting a policy command code

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession
    \param cc TPM_CC command code

    \sa wolfTPM2_PolicyPassword
    \sa wolfTPM2_PolicyAuthValue
*/
WOLFTPM_API int wolfTPM2_PolicyCommandCode(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* tpmSession, TPM_CC cc);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Wrapper for satisfying a policy session with a compound OR of digests

    \note The digest list is hash-agnostic (each branch carries its own size),
          so it supports SHA2-256 through SHA2-512 policy branches. The number of
          branches (pHashList->count) must be between 2 and the TPML_DIGEST
          capacity (the digests[] array length), and each branch's size must not
          exceed the digest buffer length; branches beyond count are ignored.

    \note A minimum of two branches is required by TPM 2.0 Part 3 Sec.23.6. A
          one-branch list is rejected here with BAD_FUNC_ARG rather than sent to
          the TPM, which would answer TPM_RC_VALUE.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: bad pointer, count out of range (< 2 or > capacity),
            or a branch size that exceeds the digest buffer

    \param dev pointer to a TPM2_DEV struct
    \param tpmSession pointer to a WOLFTPM2_SESSION struct used with wolfTPM2_StartSession and wolfTPM2_SetAuthSession
    \param pHashList list of pre-computed policy branch digests to OR together

    \sa wolfTPM2_PolicyPCR
    \sa wolfTPM2_PolicyAuthorize
    \sa wolfTPM2_GetPolicyDigest
*/
WOLFTPM_API int wolfTPM2_PolicyOR(WOLFTPM2_DEV* dev,
    WOLFTPM2_SESSION* tpmSession, const TPML_DIGEST* pHashList);

/*!
    \ingroup wolfTPM2_Wrappers

    \brief Set (or clear) the authPolicy of a hierarchy

    \note Wraps TPM2_SetPrimaryPolicy for owner/endorsement/platform/lockout.
          Pass authPolicy=NULL, authPolicySz=0 and hashAlg=TPM_ALG_NULL to clear
          an existing policy. The command itself is authorized by the hierarchy's
          current auth (set it on the device's active session beforehand).

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: NULL dev, authPolicySz exceeds the digest buffer, or
            authPolicy is NULL with a non-zero authPolicySz

    \param dev pointer to a TPM2_DEV struct
    \param authHandle the hierarchy (for example TPM_RH_PLATFORM)
    \param hashAlg the policy digest hash algorithm (TPM_ALG_NULL to clear)
    \param authPolicy the policy digest to set (NULL to clear)
    \param authPolicySz size of the policy digest (0 to clear)

    \sa wolfTPM2_PolicyOR
    \sa wolfTPM2_GetPolicyDigest
*/
WOLFTPM_API int wolfTPM2_SetPrimaryPolicy(WOLFTPM2_DEV* dev,
    TPMI_RH_HIERARCHY_AUTH authHandle, TPM_ALG_ID hashAlg,
    const byte* authPolicy, word32 authPolicySz);


/* Pre-provisioned IAK and IDevID key/cert from TPM vendor */
/* Tested with ST33KTPM devices */
/* Default assumes: ECDSA SECP384R1, SHA2-384 */
#ifdef WOLFTPM_MFG_IDENTITY

/* Initial Attestation Key (IAK):
 * Restrictive: Can only sign data generated by the TPM like a TPM2_Quote */
#ifndef TPM2_IAK_KEY_HANDLE
#define TPM2_IAK_KEY_HANDLE     0x81020001U
#endif
#ifndef TPM2_IAK_CERT_HANDLE
#define TPM2_IAK_CERT_HANDLE    0x1C90100
#endif
/* Initial Device ID (IDevID):
 * Non-Restrictive: Can sign external data */
#ifndef TPM2_IDEVID_KEY_HANDLE
#define TPM2_IDEVID_KEY_HANDLE  0x81020000U
#endif
#ifndef TPM2_IDEVID_CERT_HANDLE
#define TPM2_IDEVID_CERT_HANDLE 0x1C90200
#endif

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Set authentication for pre-provisioned identity keys
    \note Used with IAK and IDevID keys on ST33KTPM devices
    \note On ST33 (or autodetect) builds a NULL masterPassword derives auth from
        the public sample password; other targets require an explicit
        masterPassword and return BAD_FUNC_ARG when it is NULL/empty

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: NULL handle, or NULL/empty masterPassword on a
        non-ST33 build

    \param dev pointer to a TPM2_DEV struct
    \param handle pointer to WOLFTPM2_HANDLE for the identity key
    \param masterPassword pointer to master password data (NULL uses the ST33
        sample password only on ST33-capable builds)
    \param masterPasswordSz size of master password in bytes

    \sa wolfTPM2_CreateAndLoadAIK
*/
WOLFTPM_API int wolfTPM2_SetIdentityAuth(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* handle,
    uint8_t* masterPassword, uint16_t masterPasswordSz);

#endif /* WOLFTPM_MFG_IDENTITY */


/* Internal API's */
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Internal helper to create RSA key template
    \note Used internally by key creation functions

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to TPMT_PUBLIC template to populate
    \param nameAlg hash algorithm for key name
    \param objectAttributes TPM object attributes
    \param keyBits RSA key size in bits
    \param exponent RSA public exponent
    \param sigScheme signature scheme algorithm
    \param sigHash hash algorithm for signatures

    \sa GetKeyTemplateECC
*/
WOLFTPM_LOCAL int GetKeyTemplateRSA(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, int keyBits, long exponent,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash);

    /*!
    \ingroup wolfTPM2_Wrappers
    \brief Internal helper to create ECC key template
    \note Used internally by key creation functions

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param publicTemplate pointer to TPMT_PUBLIC template to populate
    \param nameAlg hash algorithm for key name
    \param objectAttributes TPM object attributes
    \param curve ECC curve identifier
    \param sigScheme signature scheme algorithm
    \param sigHash hash algorithm for signatures

    \sa GetKeyTemplateRSA
*/
WOLFTPM_LOCAL int GetKeyTemplateECC(TPMT_PUBLIC* publicTemplate,
    TPM_ALG_ID nameAlg, TPMA_OBJECT objectAttributes, TPM_ECC_CURVE curve,
    TPM_ALG_ID sigScheme, TPM_ALG_ID sigHash);

WOLFTPM_TEST_API int wolfTPM2_EccZToBuffer(byte* out, int* outSz,
    const TPM2B_ECC_PARAMETER* z);
WOLFTPM_TEST_API int wolfTPM2_EccZToBuffer_ex(byte* out, int* outSz,
    const TPM2B_ECC_PARAMETER* z, int curveSize);

/* wolfTPM2_HashFinish with a last chunk of up to MAX_DIGEST_BUFFER bytes
 * carried in the TPM2_SequenceComplete */
WOLFTPM_LOCAL int wolfTPM2_HashFinishData(WOLFTPM2_DEV* dev,
    WOLFTPM2_HASH* hash, const byte* data, word32 dataSz, byte* digest,
    word32* digestSz);


#ifdef WOLFTPM_FIRMWARE_UPGRADE
/* Copies up to data_req_sz bytes of firmware data from offset. Returns the
 * number of bytes copied, 0 at the end of the data or a negative error, which
 * stops the update. An ST33 update ends at a blob header that is empty or has a
 * zero type byte. Any other short read there fails with BUFFER_E. */
typedef int (*wolfTPM2FwDataCb)(
    uint8_t* data, uint32_t data_req_sz, uint32_t offset, void* cb_ctx);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform TPM firmware upgrade with pre-computed manifest hash
    \note Supports SHA2-384 or SHA2-512 for manifest hash
    \note For ST33KTPM: LMS vs non-LMS format is auto-detected from manifest size:
          - 177 bytes: Non-LMS format (firmware < 512, e.g., 9.257)
          - 2697 bytes: LMS format (firmware >= 512, e.g., 9.512)

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param hashAlg hash algorithm to use (TPM_ALG_SHA384 or TPM_ALG_SHA512)
    \param manifest_hash buffer to store computed manifest hash
    \param manifest_hash_sz size of manifest hash buffer
    \param manifest pointer to firmware manifest data
    \param manifest_sz size of firmware manifest
    \param cb callback function for firmware data access
    \param cb_ctx context pointer passed to callback

    \sa wolfTPM2_FirmwareUpgrade
    \sa wolfTPM2_FirmwareUpgradeRecover
*/
WOLFTPM_API int wolfTPM2_FirmwareUpgradeHash(WOLFTPM2_DEV* dev,
    TPM_ALG_ID hashAlg, /* Can use SHA2-384 or SHA2-512 for manifest hash */
    uint8_t* manifest_hash, uint32_t manifest_hash_sz,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform TPM firmware upgrade using a caller-supplied authorization session
    \note Identical to wolfTPM2_FirmwareUpgradeHash except the caller controls how
          the firmware-start command is authorized against the platform hierarchy.
    \note When startSession is NULL this behaves exactly like
          wolfTPM2_FirmwareUpgradeHash (library-managed platform authorization).
    \note When startSession is non-NULL the caller is responsible for having
          satisfied the platform authPolicy on that session (for example via
          wolfTPM2_PolicyPCR / wolfTPM2_PolicyAuthorize / wolfTPM2_PolicyOR using
          SHA2-256 or SHA2-512). For Infineon the platform primary policy is left
          untouched (the caller provisions it); for ST33 the session replaces the
          default TPM_RS_PW password authorization.

    \note The vendor firmware-start command carries a session handle with an
          empty nonceCaller, zero session attributes and an empty HMAC, so
          startSession must be an unsalted, unbound TPM_SE_POLICY session with
          no auth value and no parameter encryption. Sessions satisfied with
          wolfTPM2_PolicyAuthValue or wolfTPM2_PolicyPassword are NOT supported,
          because the required session HMAC is not serialized. Any such session
          is rejected with BAD_FUNC_ARG before the command is sent.

    \note On a successful firmware start the TPM consumes the session, and this
          function sets startSession->handle.hndl to TPM_RH_NULL to record that.
          The caller must not flush it; wolfTPM2_UnloadHandle is a no-op on
          TPM_RH_NULL, so an unconditional cleanup call remains safe.

    \note For the Infineon SLB9670 the manifest is the signed policy parameter
          block from the firmware image and the manifest hash is not used. The
          firmware data is sent with the TPM 1.2 framed TPM_FieldUpgrade
          command. A TPM found in the boot loader skips the start and resumes
          with the data, which must come from the same firmware image. The
          TPM must be reset after a successful update. A model name after
          the block, as an SLI9670 or SLM9670 image carries, must match the
          TPM vendor string or the update is refused before the start.

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments, or startSession is not
            an unsalted/unbound policy session with no auth value, or the
            firmware image is for a different part
    \return BUFFER_E: the SLB9670 manifest is shorter than its policy
            parameter block, or the TPM reports no data block size

    \param dev pointer to a TPM2_DEV struct
    \param hashAlg hash algorithm to use (TPM_ALG_SHA384 or TPM_ALG_SHA512)
    \param manifest_hash buffer to store computed manifest hash
    \param manifest_hash_sz size of manifest hash buffer
    \param manifest pointer to firmware manifest data
    \param manifest_sz size of firmware manifest
    \param cb callback function for firmware data access
    \param cb_ctx context pointer passed to callback
    \param startSession optional caller-satisfied session authorizing the
           firmware-start command (NULL for library-managed authorization)

    \sa wolfTPM2_FirmwareUpgradeHash
    \sa wolfTPM2_PolicyOR
    \sa wolfTPM2_StartSession_ex
*/
WOLFTPM_API int wolfTPM2_FirmwareUpgradeHash_ex(WOLFTPM2_DEV* dev,
    TPM_ALG_ID hashAlg, /* Can use SHA2-384 or SHA2-512 for manifest hash */
    uint8_t* manifest_hash, uint32_t manifest_hash_sz,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession);

#ifndef WOLFTPM2_NO_WOLFCRYPT
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform TPM firmware upgrade
    \note Upgrades TPM firmware using provided manifest and data callback
    \note Requires WOLFSSL_SHA384; returns NOT_COMPILED_IN otherwise
    \note For ST33KTPM: LMS vs non-LMS format is auto-detected from manifest size:
          - 177 bytes: Non-LMS format (firmware < 512, e.g., 9.257)
          - 2697 bytes: LMS format (firmware >= 512, e.g., 9.512)

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments
    \return NOT_COMPILED_IN: wolfSSL not built with WOLFSSL_SHA384

    \param dev pointer to a TPM2_DEV struct
    \param manifest pointer to firmware manifest data
    \param manifest_sz size of firmware manifest
    \param cb callback function for firmware data access
    \param cb_ctx context pointer passed to callback

    \sa wolfTPM2_FirmwareUpgradeHash
    \sa wolfTPM2_FirmwareUpgradeRecover
*/
WOLFTPM_API int wolfTPM2_FirmwareUpgrade(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Perform TPM firmware upgrade using a caller-supplied authorization session
    \note Same as wolfTPM2_FirmwareUpgrade but the caller controls how the
          firmware-start command is authorized (see wolfTPM2_FirmwareUpgradeHash_ex).
          startSession NULL preserves the default library-managed behavior.

    \return TPM_RC_SUCCESS: successful
    \return NOT_COMPILED_IN: wolfSSL not built with WOLFSSL_SHA384

    \param dev pointer to a TPM2_DEV struct
    \param manifest pointer to firmware manifest data
    \param manifest_sz size of firmware manifest
    \param cb callback function for firmware data access
    \param cb_ctx context pointer passed to callback
    \param startSession optional caller-satisfied session (NULL for default).
           See wolfTPM2_FirmwareUpgradeHash_ex for the supported session
           contract: unsalted, unbound policy session with no auth value.

    \sa wolfTPM2_FirmwareUpgrade
    \sa wolfTPM2_FirmwareUpgradeHash_ex
*/
WOLFTPM_API int wolfTPM2_FirmwareUpgrade_ex(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession);
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Recover from failed TPM firmware upgrade
    \note Attempts to recover TPM after interrupted/failed upgrade

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param manifest pointer to firmware manifest data
    \param manifest_sz size of firmware manifest
    \param cb callback function for firmware data access
    \param cb_ctx context pointer passed to callback

    \sa wolfTPM2_FirmwareUpgrade
    \sa wolfTPM2_FirmwareUpgradeHash
*/
WOLFTPM_API int wolfTPM2_FirmwareUpgradeRecover(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Recover from a failed firmware upgrade using a caller-supplied session
    \note Same as wolfTPM2_FirmwareUpgradeRecover but with caller-controlled
          authorization (see wolfTPM2_FirmwareUpgradeHash_ex). startSession NULL
          preserves the default library-managed behavior.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct
    \param manifest pointer to firmware manifest data
    \param manifest_sz size of firmware manifest
    \param cb callback function for firmware data access
    \param cb_ctx context pointer passed to callback
    \param startSession optional caller-satisfied session (NULL for default).
           See wolfTPM2_FirmwareUpgradeHash_ex for the supported session
           contract: unsalted, unbound policy session with no auth value.

    \sa wolfTPM2_FirmwareUpgradeRecover
    \sa wolfTPM2_FirmwareUpgradeHash_ex
*/
WOLFTPM_API int wolfTPM2_FirmwareUpgradeRecover_ex(WOLFTPM2_DEV* dev,
    uint8_t* manifest, uint32_t manifest_sz,
    wolfTPM2FwDataCb cb, void* cb_ctx, WOLFTPM2_SESSION* startSession);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Cancel ongoing TPM firmware upgrade
    \note Aborts current firmware upgrade process

    \return TPM_RC_SUCCESS: successful
    \return TPM_RC_FAILURE: generic failure (check TPM IO and TPM return code)
    \return BAD_FUNC_ARG: check the provided arguments

    \param dev pointer to a TPM2_DEV struct

    \sa wolfTPM2_FirmwareUpgrade
    \sa wolfTPM2_FirmwareUpgradeRecover
*/
WOLFTPM_API int wolfTPM2_FirmwareUpgradeCancel(WOLFTPM2_DEV* dev);

#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
/*!
    \ingroup wolfTPM2_Wrappers
    \brief Read the firmware version an ST33 firmware image upgrades to
    \note The manifest (blob0) header opens with a zero byte followed by the
        target version in the TPM_PT_FIRMWARE_VERSION_1 layout: UINT16 major
        then UINT16 minor, big endian (00 | 00 02 02 00 is 2.512)

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: manifest is NULL or too small to hold the version

    \param manifest pointer to the manifest (blob0) bytes
    \param manifest_sz size of the manifest in bytes
    \param major pointer to store the target major version (optional, may be NULL)
    \param minor pointer to store the target minor version (optional, may be NULL)

    \sa wolfTPM2_ST33_FwUpgradeCommands
    \sa wolfTPM2_FirmwareUpgrade
*/
WOLFTPM_API int wolfTPM2_ST33_ManifestVersion(const uint8_t* manifest,
    uint32_t manifest_sz, word16* major, word16* minor);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Report whether the TPM implements a command code
    \note Queries TPM_CAP_COMMANDS, which returns commands at or above the
        requested code, so a match at index 0 of a single-property query means
        it is implemented. Used to tell which field upgrade command pair an
        ST33 part supports

    \return TPM_RC_SUCCESS: query succeeded, isImpl set to 1 or 0
    \return BAD_FUNC_ARG: isImpl is NULL
    \return TPM_RC_VALUE: the TPM answered with a different capability

    \param cc command code to look for
    \param isImpl pointer to store 1 when implemented, 0 when not

    \sa wolfTPM2_ST33_GetFwUpgradeCommands
*/
WOLFTPM_API int wolfTPM2_ST33_CmdImplemented(TPM_CC cc, int* isImpl);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Choose the ST33 field upgrade command codes for the attached TPM
    \note Asks the TPM which pair it implements, since the firmware version
        rule does not hold on every ST33 firmware line, and falls back to
        wolfTPM2_ST33_FwUpgradeCommands when the TPM does not settle it. This
        is what the library sends, so a caller binding a PolicyCommandCode for
        the upgrade should bind the start code this returns

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: ccStart or ccData is NULL

    \param caps capabilities of the attached TPM, or NULL once it has entered
        firmware upgrade mode, where no capability query may be issued because
        the TPM accepts only FieldUpgradeData and any other command leaves the
        mode. With NULL the firmware version rule decides alone
    \param manifestMajor target major version from wolfTPM2_ST33_ManifestVersion
    \param ccStart pointer to store the field upgrade start command code
    \param ccData pointer to store the field upgrade data command code
    \param fromTpm pointer to store 1 when the TPM decided and 0 when the
        version rule did (optional, may be NULL)

    \sa wolfTPM2_ST33_CmdImplemented
    \sa wolfTPM2_ST33_ManifestVersion
*/
WOLFTPM_API int wolfTPM2_ST33_GetFwUpgradeCommands(const WOLFTPM2_CAPS* caps,
    word16 manifestMajor, TPM_CC* ccStart, TPM_CC* ccData, int* fromTpm);

/*!
    \ingroup wolfTPM2_Wrappers
    \brief Choose the ST33 field upgrade command codes from the version fields
    \note ST33 implements the field upgrade with either the standard
        TPM_CC_FieldUpgradeStart/Data or the ST33KTPM vendor codes, and the
        wrong pair is answered with TPM_RC_COMMAND_CODE. This applies the rule
        ST's reference tool uses. Callers want
        wolfTPM2_ST33_GetFwUpgradeCommands instead, which asks the TPM first
        and only falls back to this. Pass haveFwVer = 0 when the running
        version is unknown, as it is once the TPM has entered upgrade mode

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: ccStart or ccData is NULL

    \param fwVerMinor running firmware minor version from WOLFTPM2_CAPS
    \param haveFwVer set to 1 when fwVerMinor is known, 0 when it is not
    \param manifestMajor target major version from wolfTPM2_ST33_ManifestVersion
    \param ccStart pointer to store the field upgrade start command code
    \param ccData pointer to store the field upgrade data command code

    \sa wolfTPM2_ST33_ManifestVersion
    \sa wolfTPM2_FirmwareUpgrade
*/
WOLFTPM_TEST_API int wolfTPM2_ST33_FwUpgradeCommands(word16 fwVerMinor,
    int haveFwVer, word16 manifestMajor, TPM_CC* ccStart, TPM_CC* ccData);
#endif /* WOLFTPM_ST33 || WOLFTPM_AUTODETECT */

#endif /* WOLFTPM_FIRMWARE_UPGRADE */


#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFTPM_TPM2_WRAP_H */
