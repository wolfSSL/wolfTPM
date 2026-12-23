/* fwtpm_command.h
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

#ifndef _FWTPM_COMMAND_H_
#define _FWTPM_COMMAND_H_

#ifdef WOLFTPM_FWTPM

#include <wolftpm/fwtpm/fwtpm.h>

#ifdef __cplusplus
    extern "C" {
#endif

/*!
    \ingroup wolfTPM_fwTPM
    \brief Process one TPM 2.0 command. Parses the header from cmdBuf,
    dispatches the command, and writes a wire-format response into
    rspBuf. The return value signals transport-level success: a failure
    at the TPM command level (e.g. TPM_RC_AUTH_FAIL) is encoded inside
    the response and still returns TPM_RC_SUCCESS here.

    \return TPM_RC_SUCCESS on successful processing (inspect response
        header for the TPM-level return code)
    \return negative on fatal transport/parse error

    \param ctx pointer to an initialized FWTPM_CTX
    \param cmdBuf input command buffer (big-endian TPM packet)
    \param cmdSize size of cmdBuf in bytes
    \param rspBuf output response buffer (caller-allocated)
    \param rspSize out: bytes written. rspBuf must be at least
        FWTPM_MAX_COMMAND_SIZE bytes; a caller whose transport buffer is
        smaller must stage the response through one that is not.
    \param locality TPM locality (0-4) reported by the transport

    \sa FWTPM_IO_ServerLoop
    \sa FWTPM_TIS_ServerLoop
*/
WOLFTPM_API int FWTPM_ProcessCommand(FWTPM_CTX* ctx,
    const byte* cmdBuf, int cmdSize,
    byte* rspBuf, int* rspSize, int locality);

/*!
    \brief Flush all transient objects, sessions, and sequences.

    Called when the active command client connection is replaced or closed so
    a subsequent client cannot inherit the previous client's transient state.
*/
WOLFTPM_API void FWTPM_ResetCommandClient(FWTPM_CTX* ctx);

/*!
    \brief Set the client that the commands processed from now on belong to.

    For a transport with overlapping clients. Transient objects, sessions,
    sequences and saved session contexts record the client that created them,
    so FWTPM_FlushCommandClient can release one client's state. Recording
    ownership does not restrict access: all clients share one TPM and can use
    each other's handles.
*/
WOLFTPM_API void FWTPM_SetCommandClient(FWTPM_CTX* ctx, UINT32 clientId);

/*!
    \brief Flush the transient objects, sessions, sequences and saved session
    contexts of one client, leaving those of other clients in place.
*/
WOLFTPM_API void FWTPM_FlushCommandClient(FWTPM_CTX* ctx, UINT32 clientId);

/* Handle types of the handle area that are checked ahead of dispatch, as
 * the reference unmarshals them (Part 2 Sec.9): */
#define FW_HK_ANY          0 /* left to the handler */
#define FW_HK_OBJECT       1 /* TPMI_DH_OBJECT */
#define FW_HK_OBJECT_NULL  2 /* TPMI_DH_OBJECT+ */
#define FW_HK_ENTITY       3 /* TPMI_DH_ENTITY */
#define FW_HK_ENTITY_NULL  4 /* TPMI_DH_ENTITY+ */
#define FW_HK_CONTEXT      5 /* TPMI_DH_CONTEXT */
#define FW_HK_POLICY       6 /* TPMI_SH_POLICY */
#define FW_HK_NV_AUTH      7 /* TPMI_RH_NV_AUTH */
#define FW_HK_NV_INDEX     8 /* TPMI_RH_NV_INDEX */
#define FW_HK_PROVISION    9 /* TPMI_RH_PROVISION */
#define FW_HK_ENDORSEMENT 10 /* TPMI_RH_ENDORSEMENT */
#define FW_HK_PCR_NULL    11 /* TPMI_DH_PCR+ */
#define FW_HK_HMAC_SESSION 12 /* TPMI_SH_HMAC */
#define FW_HK_HIERARCHY_AUTH_NULL 13 /* TPMI_RH_HIERARCHY_AUTH+ */
#define FW_HK_NV_DEFINED  14 /* TPMI_RH_NV_DEFINED_INDEX */
#define FW_HK_PARENT_NULL 15 /* TPMI_DH_PARENT+ */

/* Internal helpers exposed only to the fwTPM unit-test build. */
#ifdef WOLFTPM_FWTPM_UNIT_TEST
    #define WOLFTPM_TEST_VIS
    int FwCmdHandleKind(TPM_CC cc, int idx);
    #ifndef FWTPM_NO_NV
    int FwSetCapAuthMatches(UINT32 capability, TPM_HANDLE authHandle);
    #endif
    int FwHashOneShot(TPMI_ALG_HASH hashAlg,
        const byte* d1, word32 d1Sz, const byte* d2, word32 d2Sz,
        byte* digestOut);
    int FwComputeRpHash(TPMI_ALG_HASH hashAlg, TPM_CC cmdCode,
        const byte* rpBytes, int rpSize, byte* hashOut, int* hashOutSz);
    int FwComputeCpHash(TPMI_ALG_HASH hashAlg, TPM_CC cmdCode,
        const byte* cmdBuf, int cmdSize, const TPM_HANDLE* handles,
        int handleCnt, FWTPM_CTX* ctx, int cpStart,
        byte* hashOut, int* hashOutSz);
    int FwComputeSessionHmac(FWTPM_Session* sess,
        const byte* pHash, int pHashSz, UINT8 sessionAttributes,
        const byte* authValue, int authValueSz,
        const TPM2B_NONCE* nonceDecrypt, const TPM2B_NONCE* nonceEncrypt,
        int isResponse, byte* hmacOut, int* hmacOutSz);
    #ifndef FWTPM_NO_ECDH
    int FwHexToBin(const char* hex, byte* out, int outSz);
    #endif
#else
    #define WOLFTPM_TEST_VIS static
#endif

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFTPM_FWTPM */

#endif /* _FWTPM_COMMAND_H_ */
