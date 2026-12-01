/* tpm2.c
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

#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_packet.h>
#include <wolftpm/tpm2_tis.h>
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_LINUX_DEV_AUTODETECT)
    #include <wolftpm/tpm2_linux.h>
    #if !defined(__UBOOT__)
        #include <unistd.h>
    #endif
#endif
#ifdef WOLFTPM_SWTPM
    #include <wolftpm/tpm2_swtpm.h>
#endif
#ifdef WOLFTPM_OPTEE
    #include <wolftpm/tpm2_optee.h>
#endif
#ifdef WOLFTPM_WINAPI
    #include <wolftpm/tpm2_winapi.h>
#endif
#ifdef WOLFTPM_PIKEOS
    #include <wolftpm/tpm2_pikeos.h>
#endif
#include <wolftpm/tpm2_param_enc.h>
#include <wolftpm/tpm12.h>
#ifdef WOLFTPM_SPDM
#include <wolftpm/tpm2_spdm.h>
#endif

#include <hal/tpm_io.h>

/******************************************************************************/
/* --- Local Variables -- */
/******************************************************************************/

#ifndef WOLFTPM2_NO_WOLFCRYPT
static volatile int gWolfCryptRefCount = 0;
#endif

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_NO_LOCK) && \
    !defined(SINGLE_THREADED)
/* if a mutex lock is supported, then don't use thread local on gActiveTPM */
#undef  WOLFTPM_NO_ACTIVE_THREAD_LS
#define WOLFTPM_NO_ACTIVE_THREAD_LS

static wolfSSL_Mutex gHwLock WOLFSSL_MUTEX_INITIALIZER_CLAUSE(gHwLock);
#endif

#ifdef WOLFTPM_NO_ACTIVE_THREAD_LS
/* if using gHwLock and want to use a shared active TPM2_CTX between threads */
static TPM2_CTX* gActiveTPM;
#else
static THREAD_LS_T TPM2_CTX* gActiveTPM;
#endif

#ifdef WOLFTPM_LINUX_DEV
#define INTERNAL_SEND_COMMAND      TPM2_LINUX_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx)
#elif defined(WOLFTPM_LINUX_DEV_AUTODETECT)
#define INTERNAL_SEND_COMMAND      TPM2_LINUX_AUTODETECT_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx)
#elif defined(WOLFTPM_SWTPM)
#define INTERNAL_SEND_COMMAND      TPM2_SWTPM_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx)
#elif defined(WOLFTPM_OPTEE)
#define INTERNAL_SEND_COMMAND      TPM2_OPTEE_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx)
#elif defined(WOLFTPM_WINAPI)
#define INTERNAL_SEND_COMMAND      TPM2_WinApi_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx) TPM2_WinApi_Cleanup(ctx)
#elif defined(WOLFTPM_PIKEOS)
#define INTERNAL_SEND_COMMAND      TPM2_PIKEOS_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx)
#elif defined(WOLFTPM_USER_TRANSPORT)
#define INTERNAL_SEND_COMMAND      TPM2_USER_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx)
#else
#define INTERNAL_SEND_COMMAND      TPM2_TIS_SendCommand
#define TPM2_INTERNAL_CLEANUP(ctx)
#endif

#ifdef WOLFTPM_USER_TRANSPORT
static int TPM2_USER_SendCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    int rc;
    UINT32 rspSz = 0;
    UINT32 declared;

    if (ctx == NULL || packet == NULL || packet->buf == NULL ||
            packet->pos <= 0 || packet->size <= 0 ||
            packet->pos > packet->size)
        return BAD_FUNC_ARG;
    if (ctx->ioCb == NULL)
        return TPM_RC_FAILURE;

    rc = ctx->ioCb(ctx, packet->buf, (UINT32)packet->pos, packet->buf,
        (UINT32)packet->size, &rspSz, ctx->userCtx);
    if (rc != 0 || rspSz < TPM2_HEADER_SIZE || rspSz > (UINT32)packet->size)
        return TPM_RC_FAILURE;

    declared = ((UINT32)packet->buf[2] << 24) |
               ((UINT32)packet->buf[3] << 16) |
               ((UINT32)packet->buf[4] << 8) |
                (UINT32)packet->buf[5];
    if (declared != rspSz)
        return TPM_RC_FAILURE;

    /* Bind the parser to the bytes actually received */
    packet->size = (int)rspSz;

    return TPM_RC_SUCCESS;
}
#endif /* WOLFTPM_USER_TRANSPORT */

#define TPM2_LOCALITY_UNINITIALIZED (-1)

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_NO_LOCK) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSL_MUTEX_INITIALIZER)
#define TPM2_DYNAMIC_HW_LOCK
#endif

/******************************************************************************/
/* --- Local Functions -- */
/******************************************************************************/
TPM_RC TPM2_AcquireLock(TPM2_CTX* ctx)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_NO_LOCK) && \
    !defined(SINGLE_THREADED)
    int ret = wc_LockMutex(&gHwLock);
    if (ret != 0) {
        return TPM_RC_FAILURE;
    }
#endif
    (void)ctx;
    return TPM_RC_SUCCESS;
}

void TPM2_ReleaseLock(TPM2_CTX* ctx)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_NO_LOCK) && \
    !defined(SINGLE_THREADED)
    wc_UnLockMutex(&gHwLock);
#endif
    (void)ctx;
}

/* A session adds an authValue to its parameter encryption key only in the
 * slot of a handle that the command authorizes */
static int TPM2_IsAuthSlot(const CmdInfo_t* info, int idx)
{
    if (idx == 0) {
        return (info->flags & (CMD_FLAG_AUTH_USER1 | CMD_FLAG_AUTH_ADMIN |
            CMD_FLAG_AUTH_DUP)) != 0;
    }
    return (idx == 1 && (info->flags & CMD_FLAG_AUTH_USER2) != 0);
}

static int TPM2_CommandProcess(TPM2_CTX* ctx, TPM2_Packet* packet,
    CmdInfo_t* info, TPM_CC cmdCode, UINT32 cmdSz)
{
    int rc = TPM_RC_SUCCESS;
    UINT32 authSz;
    BYTE *param, *encParam = NULL;
    TPM2B_AUTH* bind;
    int paramSz;
    UINT32 encParamSz = 0;
    int i, authPos;
    int authTotalSzPos = 0;
    int decIdx = -1;
    byte slots[MAX_SESSION_NUM];
#ifndef WOLFTPM2_NO_WOLFCRYPT
    UINT32 handleValue1, handleValue2, handleValue3;
    int handlePos;
#endif
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
    int encIdx = -1;
#endif

    TPM2_GetCmdInfoSlots(ctx, info, slots);

    /* Skip the header and handles area */
    packet->pos = TPM2_HEADER_SIZE + (info->inHandleCnt * sizeof(TPM_HANDLE));

    /* Parse Auth */
    TPM2_Packet_ParseU32(packet, &authSz);
    packet->pos -= sizeof(authSz);
    /* Get position for total auth size to be updated later */
    TPM2_Packet_MarkU32(packet, &authTotalSzPos);
    /* Mark the position of the Auth Area data */
    authPos = packet->pos;
    packet->pos += authSz;

    /* Mark parameter data */
    param = &packet->buf[packet->pos];
    paramSz = cmdSz - packet->pos;

    /* Mark "first" encryption parameter */
    if (info->flags & CMD_FLAG_ENC2) {
        UINT16 tempSz;
        if (paramSz < (int)sizeof(UINT16))
            return TPM_RC_SIZE;
        TPM2_Packet_ParseU16(packet, &tempSz);
        encParam = param + sizeof(UINT16);
        encParamSz = tempSz;
    }
    else if (info->flags & CMD_FLAG_ENC4) {
        UINT32 tempSz;
        if (paramSz < (int)sizeof(UINT32))
            return TPM_RC_SIZE;
        TPM2_Packet_ParseU32(packet, &tempSz);
        encParam = param + sizeof(UINT32);
        encParamSz = tempSz;
    }

    if (encParam != NULL) {
        UINT32 encOffset = (UINT32)(encParam - param);
        if (encParamSz > (UINT32)paramSz - encOffset)
            return TPM_RC_SIZE;
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("CommandProcess: Handles (Auth %d, In %d), CmdSz %d, AuthSz %d, ParamSz %d, EncSz %d\n",
        info->authCnt, info->inHandleCnt, (int)cmdSz, (int)authSz, paramSz,
        (int)encParamSz);
#else
    (void)paramSz;
#endif

    /* Get Handle */
#ifndef WOLFTPM2_NO_WOLFCRYPT
    handlePos = packet->pos;
    packet->pos = TPM2_HEADER_SIZE; /* Handles are right after header */
    TPM2_Packet_ParseU32(packet, &handleValue1);
    TPM2_Packet_ParseU32(packet, &handleValue2);
    TPM2_Packet_ParseU32(packet, &handleValue3);
    packet->pos = handlePos;
#endif

    /* Fresh nonces and parameter encryption come first so that every
     * session's cpHash covers the encrypted parameter */
    for (i=0; i<info->authCnt; i++) {
        TPM2_AUTH_SESSION* session = &ctx->session[slots[i]];

        /* the session array is caller memory; its sizes are copied below */
        if (session->nonceCaller.size > sizeof(session->nonceCaller.buffer) ||
                session->auth.size > sizeof(session->auth.buffer)) {
            return BUFFER_E;
        }
        if (session->sessionHandle == TPM_RS_PW) {
            continue;
        }
        rc = TPM2_GetNonceNoLock(session->nonceCaller.buffer,
            session->nonceCaller.size);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        if (TPM2_IS_HMAC_SESSION(session->sessionHandle) ||
                TPM2_IS_POLICY_SESSION(session->sessionHandle)) {
            if (decIdx < 0 &&
                    (session->sessionAttributes & TPMA_SESSION_decrypt) &&
                    (info->flags & (CMD_FLAG_ENC2 | CMD_FLAG_ENC4))) {
                decIdx = slots[i];
            }
        #if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
            if (encIdx < 0 &&
                    (session->sessionAttributes & TPMA_SESSION_encrypt) &&
                    (info->flags & (CMD_FLAG_DEC2 | CMD_FLAG_DEC4))) {
                encIdx = slots[i];
            }
        #endif
        }
    }
    if (encParam != NULL && decIdx >= 0) {
        /* Encrypt the first command parameter */
        bind = ctx->session[decIdx].bind;
        if (!TPM2_IsAuthSlot(info, decIdx)) {
            ctx->session[decIdx].bind = NULL;
        }
        rc = TPM2_ParamEnc_CmdRequest(&ctx->session[decIdx], encParam,
            encParamSz);
        ctx->session[decIdx].bind = bind;
        if (rc != TPM_RC_SUCCESS) {
        #ifdef DEBUG_WOLFTPM
            printf("Command parameter encryption failed\n");
        #endif
            return rc;
        }
    }

    for (i=0; i<info->authCnt; i++) {
        TPM2_AUTH_SESSION* session = &ctx->session[slots[i]];
        TPMS_AUTH_COMMAND authCmd;
        UINT16 keySz;

        /* Build auth */
        XMEMSET(&authCmd, 0, sizeof(authCmd));
        authCmd.sessionHandle = session->sessionHandle;
        authCmd.sessionAttributes = session->sessionAttributes;
        authCmd.nonce.size = session->nonceCaller.size;
        XMEMCPY(authCmd.nonce.buffer, session->nonceCaller.buffer,
            authCmd.nonce.size);

        /* Password Auth */
        if (session->sessionHandle == TPM_RS_PW) {
            authCmd.hmac.size = session->auth.size;
            XMEMCPY(authCmd.hmac.buffer, session->auth.buffer,
                session->auth.size);
        }
        /* Policy Session with PolicyPassword sends the authValue itself,
         * which follows the session key */
        else if (TPM2_IS_POLICY_SESSION(session->sessionHandle) &&
                 session->policyPass) {
            keySz = session->noSessionKey ? 0 :
                (UINT16)TPM2_GetHashDigestSize(session->authHash);
            if (session->auth.size > sizeof(session->auth.buffer) ||
                    keySz > session->auth.size ||
                    session->auth.size - keySz >
                        (int)sizeof(authCmd.hmac.buffer)) {
                TPM2_ForceZero(&authCmd, sizeof(authCmd));
                return BUFFER_E;
            }
            authCmd.hmac.size = session->auth.size - keySz;
            if (authCmd.hmac.size > 0) {
                XMEMCPY(authCmd.hmac.buffer, &session->auth.buffer[keySz],
                    authCmd.hmac.size);
            }
            if ((info->flags & (CMD_FLAG_ENC2 | CMD_FLAG_ENC4)) == 0) {
                authCmd.sessionAttributes &= ~TPMA_SESSION_decrypt;
            }
            if ((info->flags & (CMD_FLAG_DEC2 | CMD_FLAG_DEC4)) == 0) {
                authCmd.sessionAttributes &= ~TPMA_SESSION_encrypt;
            }
        }
        /* HMAC or Policy Session */
        else if (TPM2_IS_HMAC_SESSION(session->sessionHandle) ||
                 TPM2_IS_POLICY_SESSION(session->sessionHandle))
        {
        #ifndef WOLFTPM2_NO_WOLFCRYPT
            TPM2B_NAME name1, name2, name3;
            TPM2B_DIGEST hash;
        #endif
        #if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
            const TPM2B_NONCE* nonceDecrypt = NULL;
            const TPM2B_NONCE* nonceEncrypt = NULL;
        #endif

            /* default is a HMAC output (using alg authHash) */
            authCmd.hmac.size = TPM2_GetHashDigestSize(session->authHash);

            /* if param enc is not supported for this command then clear flag */
            /* session attribute flags are from TPM perspective */
            if ((info->flags & (CMD_FLAG_ENC2 | CMD_FLAG_ENC4)) == 0) {
                authCmd.sessionAttributes &= ~TPMA_SESSION_decrypt;
            }
            if ((info->flags & (CMD_FLAG_DEC2 | CMD_FLAG_DEC4)) == 0) {
                authCmd.sessionAttributes &= ~TPMA_SESSION_encrypt;
            }

        #if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
            rc = TPM2_GetName(ctx, handleValue1, info->inHandleCnt, 0, &name1);
            if (rc == TPM_RC_SUCCESS)
                rc = TPM2_GetName(ctx, handleValue2, info->inHandleCnt, 1, &name2);
            if (rc == TPM_RC_SUCCESS)
                rc = TPM2_GetName(ctx, handleValue3, info->inHandleCnt, 2, &name3);
            if (rc != TPM_RC_SUCCESS) {
            #ifdef DEBUG_WOLFTPM
                printf("Error getting names for cpHash!\n");
            #endif
                TPM2_ForceZero(&authCmd, sizeof(authCmd));
                return BAD_FUNC_ARG;
            }

            /* calculate "cpHash" hash for command code, names and parameters */
            rc = TPM2_CalcCpHash(session->authHash, cmdCode, &name1,
                &name2, &name3, param, paramSz, &hash);
            if (rc != TPM_RC_SUCCESS) {
            #ifdef DEBUG_WOLFTPM
                printf("Error calculating cpHash!\n");
            #endif
                TPM2_ForceZero(&hash, sizeof(hash));
                TPM2_ForceZero(&authCmd, sizeof(authCmd));
                return rc;
            }
            /* Part 1 Sec.19.6.5: the first session's HMAC also covers the
             * nonceTPM of a different decrypt and encrypt session */
            if (i == 0 && decIdx >= 0 && decIdx != slots[0]) {
                nonceDecrypt = &ctx->session[decIdx].nonceTPM;
            }
            if (i == 0 && encIdx >= 0 && encIdx != slots[0] &&
                    encIdx != decIdx) {
                nonceEncrypt = &ctx->session[encIdx].nonceTPM;
            }
            /* Calculate HMAC for policy, hmac or salted sessions */
            /* this is done after encryption */
            rc = TPM2_CalcHmac_ex(session->authHash, &session->auth, &hash,
                &session->nonceCaller, &session->nonceTPM, nonceDecrypt,
                nonceEncrypt, authCmd.sessionAttributes, &authCmd.hmac);
            if (rc != TPM_RC_SUCCESS) {
            #ifdef DEBUG_WOLFTPM
                printf("Error calculating command HMAC!\n");
            #endif
                TPM2_ForceZero(&hash, sizeof(hash));
                TPM2_ForceZero(&authCmd, sizeof(authCmd));
                return rc;
            }
            TPM2_ForceZero(&hash, sizeof(hash));
        #endif /* !WOLFTPM2_NO_WOLFCRYPT && !NO_HMAC */
        }

        /* Place session auth */
        packet->pos = authPos;
        TPM2_Packet_AppendAuthCmd(packet, &authCmd);
        authPos = packet->pos; /* update auth position */
        TPM2_ForceZero(&authCmd, sizeof(authCmd));
    }

    /* Update the Auth Area total size in the command packet */
    i = TPM2_Packet_PlaceU32(packet, authTotalSzPos);

    if ((int)authSz != i) {
        /* actual auth size did not match estimated size from
         * TPM2_Packet_AppendAuth */
    #ifdef DEBUG_WOLFTPM
        printf("Error: Calculated auth size %d did not match actual %d!\n",
            authSz, i);
    #endif
        return BUFFER_E;
    }

    (void)cmdCode;

    return rc;
}

int TPM2_ResponseProcess(TPM2_CTX* ctx, TPM2_Packet* packet,
    CmdInfo_t* info, TPM_CC cmdCode, UINT32 respSz)
{
    int rc = TPM_RC_SUCCESS;
    BYTE *param, *decParam = NULL;
    UINT32 paramSz, decParamSz = 0, authPos;
    int i;
    int encIdx = -1;
    int retireEnc = 0;
    TPM2B_AUTH* bind;
    byte slots[MAX_SESSION_NUM];

    TPM2_GetCmdInfoSlots(ctx, info, slots);

    /* Skip the header output handles */
    packet->pos = TPM2_HEADER_SIZE + (info->outHandleCnt * sizeof(TPM_HANDLE));

    /* Response Parameter Size */
    TPM2_Packet_ParseU32(packet, &paramSz);
    /* Bound paramSz to the response so authPos cannot wrap past the buffer */
    if ((UINT32)packet->pos > respSz ||
            paramSz > respSz - (UINT32)packet->pos) {
        return TPM_RC_SIZE;
    }
    param = &packet->buf[packet->pos]; /* Mark parameter data */
    authPos = packet->pos + paramSz;

    /* Mark "first" decryption parameter. Reject a parameter area too small to
     * hold the size prefix before parsing it, so a truncated response returns
     * TPM_RC_SIZE without reading past the declared parameter area. */
    if (info->flags & CMD_FLAG_DEC2) {
        UINT16 tempSz;
        if (paramSz < sizeof(UINT16))
            return TPM_RC_SIZE;
        TPM2_Packet_ParseU16(packet, &tempSz);
        decParam = param + sizeof(UINT16);
        decParamSz = tempSz;
    }
    else if (info->flags & CMD_FLAG_DEC4) {
        UINT32 tempSz;
        if (paramSz < sizeof(UINT32))
            return TPM_RC_SIZE;
        TPM2_Packet_ParseU32(packet, &tempSz);
        decParam = param + sizeof(UINT32);
        decParamSz = tempSz;
    }

    /* Bound the decrypt region to the parameter area so a malicious or faulty
     * TPM cannot drive an out-of-bounds parameter decryption write */
    if (decParam != NULL) {
        UINT32 decOffset = (UINT32)(decParam - param);
        if (decParamSz > paramSz - decOffset) {
            return TPM_RC_SIZE;
        }
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("ResponseProcess: Handles (Out %d), RespSz %d, ParamSz %d, DecSz %d, AuthSz %d\n",
        info->outHandleCnt, (int)respSz, (int)paramSz, (int)decParamSz, (int)(respSz - authPos));
#endif

    for (i=0; i<info->authCnt; i++) {
        TPM2_AUTH_SESSION* session = &ctx->session[slots[i]];
        TPMS_AUTH_RESPONSE authRsp;
        XMEMSET(&authRsp, 0, sizeof(authRsp));

        /* The response carries one authorization for each session sent */
        if (respSz <= authPos) {
            rc = TPM_RC_SIZE;
            break;
        }
        packet->pos = authPos;
        TPM2_Packet_ParseAuth(packet, &authRsp);
        authPos = packet->pos;
        if (packet->overflow) {
            TPM2_ForceZero(&authRsp, sizeof(authRsp));
            rc = TPM_RC_SIZE;
            break;
        }

        if (session->sessionHandle != TPM_RS_PW) {
            /* update nonceTPM */
            if (authRsp.nonce.size > 0) {
                session->nonceTPM.size = authRsp.nonce.size;
                XMEMCPY(session->nonceTPM.buffer, authRsp.nonce.buffer,
                    authRsp.nonce.size);
            }

        #if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
            if (TPM2_IS_POLICY_SESSION(session->sessionHandle) &&
                session->policyPass)
            {
                /* the TPM answers a PolicyPassword authorization with an
                 * empty HMAC */
                if (authRsp.hmac.size != 0) {
                    TPM2_ForceZero(&authRsp, sizeof(authRsp));
                    rc = TPM_RC_HMAC;
                    break;
                }
            }
            else if (TPM2_IS_HMAC_SESSION(session->sessionHandle) ||
                TPM2_IS_POLICY_SESSION(session->sessionHandle))
            {
                UINT16 expectedHmacSz = TPM2_GetHashDigestSize(session->authHash);
                TPM2B_DIGEST hash;
                TPM2B_AUTH hmac;
                int sizeMismatch;
                int diff;

                XMEMSET(&hash, 0, sizeof(hash));
                XMEMSET(&hmac, 0, sizeof(hmac));

                if (expectedHmacSz == 0) {
                #ifdef DEBUG_WOLFTPM
                    printf("Response HMAC size invalid! expected=%u\n",
                        expectedHmacSz);
                #endif
                    TPM2_ForceZero(&authRsp, sizeof(authRsp));
                    rc = TPM_RC_HMAC;
                    break;
                }
                sizeMismatch = (authRsp.hmac.size != expectedHmacSz);
                #ifdef DEBUG_WOLFTPM
                if (sizeMismatch) {
                    printf("Response HMAC size mismatch! expected=%u got=%u\n",
                        expectedHmacSz, authRsp.hmac.size);
                }
                #endif

                /* calculate "rpHash" hash for command code and parameters */
                rc = TPM2_CalcRpHash(session->authHash, cmdCode, param, paramSz,
                    &hash);
                if (rc != TPM_RC_SUCCESS) {
                #ifdef DEBUG_WOLFTPM
                    printf("Error calculating rpHash!\n");
                #endif
                    TPM2_ForceZero(&hash, sizeof(hash));
                    TPM2_ForceZero(&authRsp, sizeof(authRsp));
                    break;
                }

                /* Calculate HMAC prior to decryption */
                rc = TPM2_CalcHmac(session->authHash, &session->auth, &hash,
                    &session->nonceTPM, &session->nonceCaller,
                    authRsp.sessionAttributes, &hmac);
                if (rc != TPM_RC_SUCCESS) {
                #ifdef DEBUG_WOLFTPM
                    printf("Error calculating response HMAC!\n");
                #endif
                    TPM2_ForceZero(&hmac, sizeof(hmac));
                    TPM2_ForceZero(&hash, sizeof(hash));
                    TPM2_ForceZero(&authRsp, sizeof(authRsp));
                    break;
                }

                /* Verify HMAC using constant-time comparison. A wire-size
                 * mismatch captured above is combined here rather than
                 * rejected early, so this always reads expectedHmacSz
                 * bytes regardless of the attacker-supplied wire size. */
                sizeMismatch |= (hmac.size != authRsp.hmac.size);
                diff = TPM2_ConstantCompare(hmac.buffer, authRsp.hmac.buffer,
                    expectedHmacSz);
                if (sizeMismatch | diff) {
                #ifdef DEBUG_WOLFTPM
                    printf("Response HMAC verification failed!\n");
                #endif
                    TPM2_ForceZero(&hmac, sizeof(hmac));
                    TPM2_ForceZero(&hash, sizeof(hash));
                    TPM2_ForceZero(&authRsp, sizeof(authRsp));
                    rc = TPM_RC_HMAC;
                    break;
                }

                TPM2_ForceZero(&hmac, sizeof(hmac));
                TPM2_ForceZero(&hash, sizeof(hash));
            }

            /* Save off last known HMAC */
            session->hmac.size = authRsp.hmac.size;
            XMEMCPY(session->hmac.buffer, authRsp.hmac.buffer,
                authRsp.hmac.size);
        #else
            (void)cmdCode;
            /* Note: TPM session HMAC response verification is disabled
             * when NO_HMAC is defined */
        #endif /* !WOLFTPM2_NO_WOLFCRYPT && !NO_HMAC */

            /* Decrypt only after every session's rpHash is verified, since
             * rpHash covers the encrypted response parameter */
            if (decParam && encIdx < 0 &&
                    (authRsp.sessionAttributes & TPMA_SESSION_encrypt)) {
                encIdx = slots[i];
            }
            /* Retire a one-shot session: when the TPM clears
             * continueSession the session is consumed, so clear the local
             * slot to prevent reuse of a stale handle. */
            if ((authRsp.sessionAttributes & TPMA_SESSION_continueSession)
                    == 0) {
                if (slots[i] == encIdx) {
                    retireEnc = 1; /* still needed to decrypt */
                }
                else {
                    TPM2_ForceZero(session, sizeof(TPM2_AUTH_SESSION));
                    session->sessionHandle = TPM_RS_PW;
                }
            }
        }

        TPM2_ForceZero(&authRsp, sizeof(authRsp));
    }

    if (encIdx >= 0) {
        if (rc == TPM_RC_SUCCESS) {
            /* Decrypt the first response parameter */
            bind = ctx->session[encIdx].bind;
            if (!TPM2_IsAuthSlot(info, encIdx)) {
                ctx->session[encIdx].bind = NULL;
            }
            rc = TPM2_ParamDec_CmdResponse(&ctx->session[encIdx], decParam,
                decParamSz);
            ctx->session[encIdx].bind = bind;
        #ifdef DEBUG_WOLFTPM
            if (rc != TPM_RC_SUCCESS) {
                printf("Response parameter decryption failed\n");
            }
        #endif
        }
        if (retireEnc) {
            TPM2_ForceZero(&ctx->session[encIdx], sizeof(TPM2_AUTH_SESSION));
            ctx->session[encIdx].sessionHandle = TPM_RS_PW;
        }
    }

    return rc;
}

#ifdef WOLFTPM_SPDM
/* SPDM intercept: if SPDM session is active, send TPM command through
 * the encrypted SPDM channel instead of raw SPI/I2C.
 * Returns TPM_RC_SUCCESS on success, negative if SPDM not active
 * (caller should use normal transport), or positive error code. */
static TPM_RC TPM2_SPDM_SendCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    WOLFTPM2_SPDM_CTX* spdmCtx;
    byte tpmResp[WOLFSPDM_MAX_MSG_SIZE];
    word32 tpmRespSz = sizeof(tpmResp);
    TPM_RC rc;

    if (ctx->spdmCtx == NULL)
        return -1; /* SPDM not configured */
    spdmCtx = (WOLFTPM2_SPDM_CTX*)ctx->spdmCtx;
    if (spdmCtx->spdmCtx == NULL || !wolfSPDM_IsConnected(spdmCtx->spdmCtx))
        return -1; /* SPDM not connected */

    rc = wolfTPM2_SPDM_SecuredExchange(spdmCtx,
        packet->buf, packet->pos, tpmResp, &tpmRespSz);
    if (rc != 0) {
        TPM2_ForceZero(tpmResp, sizeof(tpmResp));
    #ifdef DEBUG_WOLFTPM
        printf("SPDM secured exchange failed: %d\n", rc);
    #endif
        /* SPDM is active: never downgrade to cleartext. Map the (negative)
         * transport error to a positive TPM RC so the caller treats it as a
         * hard failure instead of "SPDM not active". */
        return TPM_RC_FAILURE;
    }

    if (tpmRespSz > MAX_RESPONSE_SIZE || packet->size < 0 ||
            tpmRespSz > (word32)packet->size ||
            tpmRespSz < TPM2_HEADER_SIZE) {
        TPM2_ForceZero(tpmResp, sizeof(tpmResp));
        return TPM_RC_SIZE;
    }
    XMEMCPY(packet->buf, tpmResp, tpmRespSz);
    packet->pos = 0;
    packet->size = tpmRespSz;
    TPM2_ForceZero(tpmResp, sizeof(tpmResp));
    return TPM_RC_SUCCESS;
}
#endif /* WOLFTPM_SPDM */

/* Send the finalized command in packet over the SPDM secured channel when a
 * session is active, otherwise over the raw transport. Once SPDM is active an
 * exchange failure is returned as-is and never falls back to a cleartext send,
 * so a forced SPDM failure cannot downgrade the link. */
static TPM_RC TPM2_DispatchCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    TPM_RC rc;

    /* A command that did not fit the packet buffer would otherwise go out
     * silently truncated, since the marshalling helpers drop what does not
     * fit and TPM2_Packet_Finalize then stamps the short length. The buffer
     * is ctx->cmdBuf[XFER_MAX_SIZE], the larger of MAX_COMMAND_SIZE and
     * MAX_RESPONSE_SIZE, which --enable-smallstack lowers to 1024 and 1350
     * respectively, so this is reachable on a supported build. */
    if (packet->overflow) {
    #ifdef DEBUG_WOLFTPM
        printf("Command exceeds the %d byte packet buffer\n", packet->size);
    #endif
        return (TPM_RC)BUFFER_E;
    }

#ifdef WOLFTPM_SPDM
    rc = TPM2_SPDM_SendCommand(ctx, packet);
    if (rc >= 0)
        return rc; /* SPDM active: success or hard failure, no cleartext */
    /* rc < 0: SPDM not active, use normal transport */
#endif
    rc = (TPM_RC)INTERNAL_SEND_COMMAND(ctx, packet);

    return rc;
}

/* Preserve the header for the caller, but remove any request or response data
 * that a failed transport may have left in the shared packet buffer. */
static void TPM2_WipePacketTail(TPM2_Packet* packet, int bufferSz)
{
    if (bufferSz > TPM2_HEADER_SIZE) {
        TPM2_ForceZero(packet->buf + TPM2_HEADER_SIZE,
            bufferSz - TPM2_HEADER_SIZE);
    }
}

#ifdef WOLFTPM_NO_RETRY
/* Submit the finalized command in packet (length cmdSz) and parse the
 * response, returning the TPM response code. */
static TPM_RC TPM2_TransmitCommand(TPM2_CTX* ctx, TPM2_Packet* packet,
    UINT32 cmdSz)
{
    TPM_RC rc;
    int origSize = packet->size;

    /* send command requires packet->pos to be the total command length */
    packet->pos = cmdSz;

    rc = TPM2_DispatchCommand(ctx, packet);
    if (rc != 0) {
        TPM2_WipePacketTail(packet, origSize);
        return rc; /* transport or SPDM error */
    }

    /* parse response header and extract the TPM response code */
    rc = TPM2_Packet_Parse(rc, packet);

    /* Keep the response header for the caller, but wipe the shared tail. */
    if (rc != TPM_RC_SUCCESS) {
        TPM2_WipePacketTail(packet, origSize);
    }
    else if (packet->size >= 0 && (UINT32)packet->size < cmdSz) {
        TPM2_ForceZero(packet->buf + packet->size,
            cmdSz - (UINT32)packet->size);
    }

    return rc;
}
#else
/* Submit the finalized command in packet (length cmdSz) and parse the
 * response, returning the TPM response code. On TPM_RC_RETRY the TPM is
 * momentarily busy (e.g. persisting the daUsed flag on first auth use of a
 * non-noDA key) and asks for the identical command to be resubmitted; the
 * error response is header-only, so restoring the command header and resending
 * up to ctx->retries times recovers transparently. */
static TPM_RC TPM2_TransmitCommand(TPM2_CTX* ctx, TPM2_Packet* packet,
    UINT32 cmdSz)
{
    TPM_RC rc;
    byte cmdHdr[TPM2_HEADER_SIZE];
    int origSize = packet->size;
    int retries = ctx->retries;

    XMEMCPY(cmdHdr, packet->buf, TPM2_HEADER_SIZE);

    for (;;) {
        /* send command requires packet->pos to be the total command length */
        packet->pos = cmdSz;

        rc = TPM2_DispatchCommand(ctx, packet);
        if (rc != 0) {
            TPM2_WipePacketTail(packet, origSize);
            return rc; /* transport or SPDM error */
        }

        /* parse response header and extract the TPM response code */
        rc = TPM2_Packet_Parse(rc, packet);

        if (TPM2_Packet_RetryRestore(rc, &retries, packet, cmdHdr, origSize)) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM_RC_RETRY: resubmitting command, %d retries left\n",
                retries);
        #endif
            continue;
        }
        break;
    }

    /* Keep the response header for the caller. Wipe the shared tail only
     * after the final attempt so a retry can resend the intact command. */
    if (rc != TPM_RC_SUCCESS) {
        TPM2_WipePacketTail(packet, origSize);
    }
    else if (packet->size >= 0 && (UINT32)packet->size < cmdSz) {
        TPM2_ForceZero(packet->buf + packet->size,
            cmdSz - (UINT32)packet->size);
    }

    return rc;
}
#endif /* WOLFTPM_NO_RETRY */

static TPM_RC TPM2_SendCommandAuth(TPM2_CTX* ctx, TPM2_Packet* packet,
    CmdInfo_t* info)
{
    TPM_RC rc = TPM_RC_FAILURE;
    TPM_ST tag;
    TPM_ST respTag;
    TPM_CC cmdCode;
    BYTE *cmd;
    UINT32 cmdSz, respSz;
    int wipeRsp = 0;

    if (ctx == NULL || packet == NULL || info == NULL)
        return BAD_FUNC_ARG;

    cmd = packet->buf;
    cmdSz = packet->pos;
    (void)cmd;
    if (packet->pos > packet->size) {
        TPM2_ForceZero(packet->buf, packet->size);
        return BUFFER_E;
    }

    /* restart the unmarshalling position */
    packet->pos = 0;
    TPM2_Packet_ParseU16(packet, &tag);
    TPM2_Packet_ParseU32(packet, NULL);
    TPM2_Packet_ParseU32(packet, &cmdCode);  /* Extract TPM Command Code */

    /* Is auth session required for this TPM command? */
    if (tag == TPM_ST_SESSIONS) {
        /* Is there at least one auth session present? */
        if (info->authCnt < 1 || ctx->session == NULL) {
            packet->pos = cmdSz; /* restore */
            TPM2_ForceZero(packet->buf, cmdSz);
            return TPM_RC_AUTH_MISSING;
        }

    #ifdef WOLFTPM_DEBUG_VERBOSE
        printf("Found %d auth sessions\n", info->authCnt);
    #endif

        rc = TPM2_CommandProcess(ctx, packet, info, cmdCode, cmdSz);
        if (rc != 0) {
            TPM2_ForceZero(packet->buf, cmdSz);
            return rc;
        }
    }

    /* submit command and parse the response */
    rc = TPM2_TransmitCommand(ctx, packet, cmdSz);
    respSz = packet->size;

    /* restart the unmarshalling position */
    packet->pos = 0;
    TPM2_Packet_ParseU16(packet, &respTag);

    /* A command sent with sessions must receive a sessioned response. A
     * man-in-the-middle flipping the response tag to TPM_ST_NO_SESSIONS
     * would otherwise skip HMAC verification entirely. */
    if (rc == TPM_RC_SUCCESS && tag == TPM_ST_SESSIONS &&
            respTag != TPM_ST_SESSIONS) {
        rc = TPM_RC_HMAC;
        wipeRsp = 1;
    }

    /* Is auth session required for this TPM command? */
    if (rc == TPM_RC_SUCCESS && respTag == TPM_ST_SESSIONS) {
        rc = TPM2_ResponseProcess(ctx, packet, info, cmdCode, respSz);
        if (rc != TPM_RC_SUCCESS)
            wipeRsp = 1;
    }

    if (wipeRsp) {
        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
    }

    /* Caller expects packet position to be at end of header */
    packet->pos = TPM2_HEADER_SIZE;

    return rc;
}

TPM_RC TPM2_SendCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    TPM_RC rc;

    if (ctx == NULL || packet == NULL)
        return BAD_FUNC_ARG;

    /* submit command and parse the response */
    rc = TPM2_TransmitCommand(ctx, packet, (UINT32)packet->pos);

    return rc;
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
#ifdef HAVE_FIPS
static void WolfFipsCb(int ok, int err, const char* hash)
{
    printf("in my Fips callback, ok = %d, err = %d\n", ok, err);
    printf("message = %s\n", wc_GetErrorString(err));
    printf("hash = %s\n", hash);

    if (err == IN_CORE_FIPS_E) {
        printf("In core integrity hash check failure, copy above hash\n");
        printf("into verifyCore[] in fips_test.c and rebuild\n");
    }
}
#endif
static inline int TPM2_WolfCrypt_Init(void)
{
    int rc = 0;

#if !defined(WOLFTPM_NO_LOCK) && !defined(SINGLE_THREADED) && \
    defined(WOLFSSL_MUTEX_INITIALIZER)
    /* gHwLock is statically initialized, so it can guard the reference count
     * before wolfCrypt is initialized */
    if (wc_LockMutex(&gHwLock) != 0)
        return TPM_RC_FAILURE;
#endif

    /* track reference count for wolfCrypt initialization */
    if (gWolfCryptRefCount == 0) {
    #ifdef DEBUG_WOLFSSL
        wolfSSL_Debugging_ON();
    #endif
    #ifdef HAVE_FIPS
        wolfCrypt_SetCb_fips(WolfFipsCb);
    #endif
        rc = wolfCrypt_Init();
    #ifdef WC_RNG_SEED_CB
        if (rc == 0)
            rc = wc_SetSeed_Cb(wc_GenerateSeed);
    #endif
    #if !defined(WOLFTPM_NO_LOCK) && !defined(SINGLE_THREADED) && \
        !defined(WOLFSSL_MUTEX_INITIALIZER)
        if (rc == 0)
            wc_InitMutex(&gHwLock);
    #endif
    }
    if (rc == 0)
        gWolfCryptRefCount++;

#if !defined(WOLFTPM_NO_LOCK) && !defined(SINGLE_THREADED) && \
    defined(WOLFSSL_MUTEX_INITIALIZER)
    wc_UnLockMutex(&gHwLock);
#endif

    return rc;
}

static inline void TPM2_WolfCrypt_Cleanup(void)
{
#if !defined(WOLFTPM_NO_LOCK) && !defined(SINGLE_THREADED) && \
    defined(WOLFSSL_MUTEX_INITIALIZER)
    int locked = (wc_LockMutex(&gHwLock) == 0);
#endif

    /* track wolf initialize reference count in wolfTPM. wolfCrypt does not
     * properly track reference count in v4.1 or older releases */
    gWolfCryptRefCount--;
    if (gWolfCryptRefCount < 0)
        gWolfCryptRefCount = 0;
    if (gWolfCryptRefCount == 0) {
    #if !defined(WOLFTPM_NO_LOCK) && !defined(SINGLE_THREADED) && \
        !defined(WOLFSSL_MUTEX_INITIALIZER)
        wc_FreeMutex(&gHwLock);
    #endif
        wolfCrypt_Cleanup();
    }

#if !defined(WOLFTPM_NO_LOCK) && !defined(SINGLE_THREADED) && \
    defined(WOLFSSL_MUTEX_INITIALIZER)
    if (locked)
        wc_UnLockMutex(&gHwLock);
#endif
}
#endif

/******************************************************************************/
/* --- Public Functions -- */
/******************************************************************************/
TPM2_CTX* TPM2_GetActiveCtx(void)
{
    return gActiveTPM;
}

void TPM2_SetActiveCtx(TPM2_CTX* ctx)
{
    gActiveTPM = ctx;
}

TPM_RC TPM2_SetSessionAuth(TPM2_AUTH_SESSION* session)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        ctx->session = session;

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

/* Finds the number of active Auth Session in the given TPM2 context */
int TPM2_GetSessionAuthCount(TPM2_CTX* ctx)
{
    int rc;
    if (ctx == NULL)
        rc = BAD_FUNC_ARG;
    else if (ctx->session == NULL)
        rc = 0;
    else
        rc = TPM2_GetCmdAuthCount(ctx, NULL);
    return rc;
}

TPM_RC TPM2_ChipStartup(TPM2_CTX* ctx, int timeoutTries)
{
#ifdef WOLFTPM_USER_TRANSPORT
    /* No TIS layer: the transport owns chip startup and locality */
    (void)ctx;
    (void)timeoutTries;
    return NOT_COMPILED_IN;
#else
    TPM_RC rc;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {

        /* Wait for chip startup to complete */
        rc = TPM2_TIS_StartupWait(ctx, timeoutTries);
        if (rc == TPM_RC_SUCCESS) {

            /* Request locality for TPM module. When built with
             * WOLFTPM_TIS_RESET_STALE_LOCALITY this also relinquishes a stale
             * non-default locality left active by a prior session (for example
             * after wolfTPM2_SetLocality) that would otherwise block acquiring
             * the default one on TPMs that do not preempt. That self-heal is
             * off by default, so a default build simply requests the default
             * locality without relinquishing anything. */
            rc = TPM2_TIS_RequestLocality(ctx, timeoutTries);
            if (rc == TPM_RC_SUCCESS) {

                /* Get device information */
                rc = TPM2_TIS_GetInfo(ctx);
            }
        }

        TPM2_ReleaseLock(ctx);
    }

    return rc;
#endif /* WOLFTPM_USER_TRANSPORT */
}

TPM_RC TPM2_SetHalIoCb(TPM2_CTX* ctx, TPM2HalIoCb ioCb, void* userCtx)
{
    TPM_RC rc;

    if (ctx == NULL || ioCb == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        ctx->ioCb = ioCb;
        ctx->userCtx = userCtx;

        TPM2_ReleaseLock(ctx);
    }

    return rc;
}

#ifndef WOLFTPM_NO_RETRY
TPM_RC TPM2_SetCommandRetries(TPM2_CTX* ctx, int retries)
{
    TPM_RC rc;

    if (ctx == NULL || retries < 0) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        ctx->retries = retries;

        TPM2_ReleaseLock(ctx);
    }

    return rc;
}

int TPM2_GetCommandRetries(TPM2_CTX* ctx)
{
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    return ctx->retries;
}
#endif /* !WOLFTPM_NO_RETRY */

/* If timeoutTries <= 0 then it will not try and startup chip and will
 * use existing default locality */
TPM_RC TPM2_Init_ex(TPM2_CTX* ctx, TPM2HalIoCb ioCb, void* userCtx,
    int timeoutTries)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    if (TPM2_GetActiveCtx() == ctx)
        TPM2_SetActiveCtx(NULL);

    XMEMSET(ctx, 0, sizeof(TPM2_CTX));
    ctx->locality = TPM2_LOCALITY_UNINITIALIZED;
    ctx->initialized = 1;

#if defined(WOLFTPM_SWTPM)
    /* set before any early return so cleanup cannot act on fd 0 */
    ctx->tcpCtx.fd = -1;
#endif
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_LINUX_DEV_AUTODETECT)
    /* set before any early return so cleanup cannot act on fd 0 */
    ctx->fd = -1;
#endif

#ifndef WOLFTPM_NO_RETRY
    ctx->retries = WOLFTPM_MAX_RETRIES;
#endif

#ifndef WOLFTPM2_NO_WOLFCRYPT
    rc = TPM2_WolfCrypt_Init();
    if (rc != 0)
        return rc;
#endif

#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_SWTPM) || \
    defined(WOLFTPM_WINAPI) || defined(WOLFTPM_OPTEE) || \
    defined(WOLFTPM_PIKEOS)
    if (ioCb != NULL || userCtx != NULL) {
        rc = BAD_FUNC_ARG;
        goto exit;
    }
#ifdef WOLFTPM_PIKEOS
    /* No TIS layer to wait on: the driver owns chip startup and locality */
    if (timeoutTries > 0) {
        rc = BAD_FUNC_ARG;
        goto exit;
    }
#endif
#elif defined(WOLFTPM_LINUX_DEV_AUTODETECT)
    /* Accept IO callback for SPI fallback path */
    if (ioCb != NULL) {
        rc = TPM2_SetHalIoCb(ctx, ioCb, userCtx);
        if (rc != TPM_RC_SUCCESS)
            goto exit;
    }
#else
    #ifdef WOLFTPM_MMIO
    if (ioCb == NULL)
        ioCb = TPM2_IoCb_Mmio;
    #endif
    /* Setup HAL IO Callback */
    rc = TPM2_SetHalIoCb(ctx, ioCb, userCtx);
    if (rc != TPM_RC_SUCCESS)
        goto exit;
#endif

#ifdef WOLFTPM_LINUX_DEV_AUTODETECT
    /* Probe here, not only in wolfTPM2_Init_ex, so the native API autodetects
     * /dev/tpmX too. TryOpen leaves fd < 0 whether the node was absent or
     * merely unopenable (EACCES), and neither is fatal on its own: with an IO
     * callback the SPI path is still viable, which is what this build mode
     * exists for. Reject only when no transport can serve AND the caller asked
     * to bring one up - otherwise TPM2_TIS_SendCommand would call a NULL
     * ctx->ioCb on the first command. TPM2_Init_minimal passes timeoutTries 0
     * and performs no IO, so it keeps succeeding either way. */
    /* Only fd matters here; the return code adds nothing this branch needs. */
    (void)TPM2_LINUX_TryOpen(ctx);
    if (ctx->fd < 0 && ctx->ioCb == NULL && timeoutTries > 0) {
    #ifdef DEBUG_WOLFTPM
        printf("TPM2: Kernel driver not available and no IO callback for SPI\n");
    #endif
        rc = TPM_RC_FAILURE;
        goto exit;
    }
    rc = TPM_RC_SUCCESS;
#endif

    if (timeoutTries > 0
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        /* skip TIS startup if the kernel driver answered, or SPI has no IO cb */
        && ctx->fd < 0 && ctx->ioCb != NULL
    #endif
    ) {
    #ifdef WOLFTPM_USER_TRANSPORT
        /* No TIS layer: the transport owns chip startup and locality */
        rc = BAD_FUNC_ARG;
    #else
        /* Perform chip startup and assign locality */
        rc = TPM2_ChipStartup(ctx, timeoutTries);
    #endif
    }
    else {
        /* use existing locality */
        ctx->locality = WOLFTPM_LOCALITY_DEFAULT;
    }

    if (rc == TPM_RC_SUCCESS)
        TPM2_SetActiveCtx(ctx);

exit:
    if (rc != TPM_RC_SUCCESS) {
        ctx->locality = TPM2_LOCALITY_UNINITIALIZED;
    #ifndef WOLFTPM2_NO_WOLFCRYPT
        TPM2_WolfCrypt_Cleanup();
    #endif
    }

    return rc;
}

TPM_RC TPM2_Init_minimal(TPM2_CTX* ctx)
{
    return TPM2_Init_ex(ctx, NULL, NULL, 0);
}

TPM_RC TPM2_Init(TPM2_CTX* ctx, TPM2HalIoCb ioCb, void* userCtx)
{
    return TPM2_Init_ex(ctx, ioCb, userCtx, TPM_TIMEOUT_TRIES);
}

TPM_RC TPM2_Cleanup(TPM2_CTX* ctx)
{
    TPM_RC rc;
#ifdef WOLFTPM_PIKEOS
    TPM_RC closeRc;
#endif
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int wolfCryptInit;
    #ifdef TPM2_DYNAMIC_HW_LOCK
    int lockCtx;
    #endif
#endif

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    /* A context that never reached TPM2_Init_ex holds no wolfCrypt reference,
     * lock or descriptor, and its zero fields are not valid ones to release. */
    if (!ctx->initialized) {
        if (TPM2_GetActiveCtx() == ctx)
            TPM2_SetActiveCtx(NULL);
        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        return TPM_RC_SUCCESS;
    }

#ifndef WOLFTPM2_NO_WOLFCRYPT
    wolfCryptInit = (ctx->locality != TPM2_LOCALITY_UNINITIALIZED);
    #ifdef TPM2_DYNAMIC_HW_LOCK
    lockCtx = wolfCryptInit;
    #endif
#endif

    /* clear global */
    #ifdef TPM2_DYNAMIC_HW_LOCK
    if (lockCtx) {
        rc = TPM2_AcquireLock(ctx);
    }
    else {
        rc = TPM_RC_SUCCESS;
    }
    #else
    rc = TPM2_AcquireLock(ctx);
    #endif
    if (rc == TPM_RC_SUCCESS) {

        if (TPM2_GetActiveCtx() == ctx) {
        #ifdef TPM2_DYNAMIC_HW_LOCK
            if (lockCtx) {
                TPM2_INTERNAL_CLEANUP(ctx);
            }
        #else
            TPM2_INTERNAL_CLEANUP(ctx);
        #endif
            /* set non-active */
            TPM2_SetActiveCtx(NULL);
        }

        /* Last command/response still holds plaintext (unsealed data,
         * auth values, decrypted parameters) */
        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));

    #ifdef TPM2_DYNAMIC_HW_LOCK
        if (lockCtx) {
            TPM2_ReleaseLock(ctx);
        }
    #else
        TPM2_ReleaseLock(ctx);
    #endif
    }
    else {
        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
    }

#ifndef WOLFTPM2_NO_WOLFCRYPT
    #ifdef WOLFTPM2_USE_WOLF_RNG
    if (ctx->rngInit) {
        ctx->rngInit = 0;
        wc_FreeRng(&ctx->rng);
    }
    #endif

    if (wolfCryptInit) {
        TPM2_WolfCrypt_Cleanup();
    }
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

#if (defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_LINUX_DEV_AUTODETECT)) \
    && !defined(__UBOOT__)
    if (ctx->fd >= 0) {
        close(ctx->fd);
        ctx->fd = -1; /* keep repeat cleanup idempotent */
    }
#endif

#ifdef WOLFTPM_SWTPM
    TPM2_SwtpmClose(ctx);
#endif

#ifdef WOLFTPM_OPTEE
    TPM2_OpteeClose(ctx);
#endif

#ifdef WOLFTPM_PIKEOS
    /* Report a failed driver close without masking an earlier failure */
    closeRc = TPM2_PIKEOS_Cleanup(ctx);
    if (rc == TPM_RC_SUCCESS) {
        rc = closeRc;
    }
#else
    rc = TPM_RC_SUCCESS;
#endif

    ctx->locality = TPM2_LOCALITY_UNINITIALIZED;

    return rc;
}


/******************************************************************************/
/* --- BEGIN Standard TPM API's -- */
/******************************************************************************/
TPM_RC TPM2_Startup(Startup_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU16(&packet, in->startupType);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_Startup);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Shutdown(Shutdown_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU16(&packet, in->shutdownType);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_Shutdown);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


TPM_RC TPM2_SelfTest(SelfTest_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU8(&packet, in->fullTest);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_SelfTest);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_IncrementalSelfTest(IncrementalSelfTest_In* in,
    IncrementalSelfTest_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        int i;
        UINT32 count;
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        count = in->toTest.count;
        if (count > MAX_ALG_LIST_SIZE)
            count = MAX_ALG_LIST_SIZE;
        TPM2_Packet_AppendU32(&packet, count);
        for (i=0; i<(int)count; i++) {
            TPM2_Packet_AppendU16(&packet, in->toTest.algorithms[i]);
        }
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS,
            TPM_CC_IncrementalSelfTest);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU32(&packet, &out->toDoList.count);
            if (out->toDoList.count > MAX_ALG_LIST_SIZE) {
                out->toDoList.count = MAX_ALG_LIST_SIZE;
            }
            for (i=0; i<(int)out->toDoList.count; i++) {
                TPM2_Packet_ParseU16(&packet, &out->toDoList.algorithms[i]);
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_GetTestResult(GetTestResult_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_GetTestResult);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            UINT16 wireSize;
            TPM2_Packet_ParseU16(&packet, &wireSize);
            out->outData.size = wireSize;
            if (out->outData.size > (UINT16)sizeof(out->outData.buffer))
                out->outData.size = (UINT16)sizeof(out->outData.buffer);
            TPM2_Packet_ParseBytes(&packet, out->outData.buffer,
                out->outData.size);
            if (wireSize > out->outData.size)
                TPM2_Packet_ParseBytes(&packet, NULL,
                    wireSize - out->outData.size);
            TPM2_Packet_ParseU32(&packet, &out->testResult);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

#ifdef WOLFTPM_SPDM
/* Parse a TPM2B_NAME from a capability response, rejecting truncated names
 * and lengths that exceed the local buffer. */
static int TPM2_ParseSpdmName(TPM2_Packet* packet, TPM2B_NAME* name)
{
    UINT16 wireSz = 0;
    int avail;

    TPM2_Packet_ParseU16(packet, &wireSz);
    avail = packet->size - packet->pos;
    /* A short size field, a declared length past the packet, or a length
     * larger than the Name buffer is a malformed capability response. */
    if (packet->overflow || avail < 0 || (int)wireSz > avail ||
            (int)wireSz > (int)sizeof(name->name)) {
        return TPM_RC_SIZE;
    }
    name->size = wireSz;
    TPM2_Packet_ParseBytes(packet, name->name, (int)wireSz);
    return TPM_RC_SUCCESS;
}

int TPM2_ParseSpdmSessionInfo(TPM2_Packet* packet,
    TPML_SPDM_SESSION_INFO* sessInfo)
{
    int rc = TPM_RC_SUCCESS;
    int i;

    if (packet == NULL || sessInfo == NULL)
        return BAD_FUNC_ARG;

    TPM2_Packet_ParseU32(packet, &sessInfo->count);
    if (packet->overflow)
        return TPM_RC_SIZE;
    if (sessInfo->count > MAX_SPDM_SESS_INFO)
        sessInfo->count = MAX_SPDM_SESS_INFO;
    for (i = 0; i < (int)sessInfo->count && rc == TPM_RC_SUCCESS; i++) {
        TPMS_SPDM_SESSION_INFO* si = &sessInfo->spdmSessionInfo[i];
        rc = TPM2_ParseSpdmName(packet, &si->reqKeyName);
        if (rc == TPM_RC_SUCCESS)
            rc = TPM2_ParseSpdmName(packet, &si->tpmKeyName);
    }
    return rc;
}
#endif /* WOLFTPM_SPDM */

/* Parse a TPML_TAGGED_PCR_PROPERTY capability list, rejecting a count that
 * claims more entries than the response holds. */
int TPM2_ParsePcrProperties(TPM2_Packet* packet,
    TPML_TAGGED_PCR_PROPERTY* pcrProp)
{
    UINT32 wireCount = 0;
    UINT32 i;
    UINT32 tag;
    UINT8 wireSizeofSelect;

    if (packet == NULL || pcrProp == NULL)
        return BAD_FUNC_ARG;

    TPM2_Packet_ParseU32(packet, &wireCount);
    pcrProp->count = wireCount;
    if (pcrProp->count > MAX_PCR_PROPERTIES)
        pcrProp->count = MAX_PCR_PROPERTIES;
    for (i = 0; i < wireCount && !packet->overflow; i++) {
        TPM2_Packet_ParseU32(packet, &tag);
        TPM2_Packet_ParseU8(packet, &wireSizeofSelect);
        if (i < pcrProp->count) {
            TPMS_TAGGED_PCR_SELECT* sel = &pcrProp->pcrProperty[i];
            sel->tag = tag;
            sel->sizeofSelect = wireSizeofSelect;
            if (sel->sizeofSelect > PCR_SELECT_MAX)
                sel->sizeofSelect = PCR_SELECT_MAX;
            TPM2_Packet_ParseBytes(packet, sel->pcrSelect,
                sel->sizeofSelect);
            if (wireSizeofSelect > sel->sizeofSelect) {
                TPM2_Packet_ParseBytes(packet, NULL,
                    wireSizeofSelect - sel->sizeofSelect);
            }
        }
        else {
            /* Skip entries beyond array capacity */
            TPM2_Packet_ParseBytes(packet, NULL, wireSizeofSelect);
        }
    }
    if (packet->overflow) {
        pcrProp->count = 0;
        return TPM_RC_SIZE;
    }
    return TPM_RC_SUCCESS;
}

TPM_RC TPM2_GetCapability(GetCapability_In* in, GetCapability_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        int i;
        TPM2_Packet packet;
        TPML_TAGGED_CONFIG* cfgs;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->capability);
        TPM2_Packet_AppendU32(&packet, in->property);
        TPM2_Packet_AppendU32(&packet, in->propertyCount);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_GetCapability);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU8(&packet, &out->moreData);
            TPM2_Packet_ParseU32(&packet, &out->capabilityData.capability);

            switch (out->capabilityData.capability) {
                case TPM_CAP_ALGS:
                {
                    TPML_ALG_PROPERTY* algorithms =
                        &out->capabilityData.data.algorithms;
                    TPM2_Packet_ParseU32(&packet, &algorithms->count);
                    if (algorithms->count > MAX_CAP_ALGS)
                        algorithms->count = MAX_CAP_ALGS;
                    for (i=0; i<(int)algorithms->count; i++) {
                        TPM2_Packet_ParseU16(&packet,
                            &algorithms->algProperties[i].alg);
                        TPM2_Packet_ParseU32(&packet,
                            &algorithms->algProperties[i].algProperties);
                    }
                    break;
                }
                case TPM_CAP_HANDLES:
                {
                    TPML_HANDLE* handles =
                        &out->capabilityData.data.handles;
                    TPM2_Packet_ParseU32(&packet, &handles->count);
                    if (handles->count > MAX_CAP_HANDLES)
                        handles->count = MAX_CAP_HANDLES;
                    for (i=0; i<(int)handles->count; i++) {
                        TPM2_Packet_ParseU32(&packet, &handles->handle[i]);
                    }
                    break;
                }
                case TPM_CAP_COMMANDS:
                {
                    TPML_CCA* cmdAttribs =
                        &out->capabilityData.data.command;
                    TPM2_Packet_ParseU32(&packet, &cmdAttribs->count);
                    if (cmdAttribs->count > MAX_CAP_CC)
                        cmdAttribs->count = MAX_CAP_CC;
                    for (i=0; i<(int)cmdAttribs->count; i++) {
                        TPM2_Packet_ParseU32(&packet,
                            &cmdAttribs->commandAttributes[i]);
                    }
                    break;
                }
                case TPM_CAP_PP_COMMANDS:
                case TPM_CAP_AUDIT_COMMANDS:
                {
                    TPML_CC* cmdCodes =
                        &out->capabilityData.data.ppCommands;
                    TPM2_Packet_ParseU32(&packet, &cmdCodes->count);
                    if (cmdCodes->count > MAX_CAP_CC)
                        cmdCodes->count = MAX_CAP_CC;
                    for (i=0; i<(int)cmdCodes->count; i++) {
                        TPM2_Packet_ParseU32(&packet,
                            &cmdCodes->commandCodes[i]);
                    }
                    break;
                }
                case TPM_CAP_PCRS:
                {
                    TPML_PCR_SELECTION* assignedPCR =
                        &out->capabilityData.data.assignedPCR;
                    TPM2_Packet_ParsePCR(&packet, assignedPCR);
                    break;
                }
                case TPM_CAP_TPM_PROPERTIES:
                {
                    TPML_TAGGED_TPM_PROPERTY* prop =
                        &out->capabilityData.data.tpmProperties;
                    TPM2_Packet_ParseU32(&packet, &prop->count);
                    if (prop->count > MAX_TPM_PROPERTIES)
                        prop->count = MAX_TPM_PROPERTIES;
                    for (i=0; i<(int)prop->count; i++) {
                        TPM2_Packet_ParseU32(&packet,
                            &prop->tpmProperty[i].property);
                        TPM2_Packet_ParseU32(&packet,
                            &prop->tpmProperty[i].value);
                    }
                    break;
                }
                case TPM_CAP_PCR_PROPERTIES:
                {
                    rc = TPM2_ParsePcrProperties(&packet,
                        &out->capabilityData.data.pcrProperties);
                    break;
                }
                case TPM_CAP_ECC_CURVES:
                {
                    TPML_ECC_CURVE* eccCurves =
                        &out->capabilityData.data.eccCurves;
                    TPM2_Packet_ParseU32(&packet, &eccCurves->count);
                    if (eccCurves->count > MAX_ECC_CURVES)
                        eccCurves->count = MAX_ECC_CURVES;
                    for (i=0; i<(int)eccCurves->count; i++) {
                        TPM2_Packet_ParseU16(&packet,
                            &eccCurves->eccCurves[i]);
                    }
                    break;
                }
                case TPM_CAP_CONFIGS:
                    cfgs = &out->capabilityData.data.tpmConfigs;
                    TPM2_Packet_ParseU32(&packet, &cfgs->count);
                    /* Callers read enable and lock as a security
                     * configuration report, so a count past the local
                     * capacity or a truncated entry is refused rather than
                     * shortened into a partial answer that looks complete. */
                    if (packet.overflow || cfgs->count > MAX_TAGGED_CONFIGS) {
                        cfgs->count = 0;
                        rc = TPM_RC_SIZE;
                        break;
                    }
                    for (i=0; i<(int)cfgs->count; i++) {
                        TPMS_TAGGED_CONFIG* cfg = &cfgs->configs[i];
                        TPM2_Packet_ParseU32(&packet, &cfg->configuration);
                        TPM2_Packet_ParseU8(&packet, &cfg->enable);
                        TPM2_Packet_ParseU8(&packet, &cfg->lock);
                    }
                    if (packet.overflow) {
                        cfgs->count = 0;
                        rc = TPM_RC_SIZE;
                    }
                    break;
                case TPM_CAP_AUTH_POLICIES:
                {
                    TPML_TAGGED_POLICY* authPol =
                        &out->capabilityData.data.authPolicies;
                    TPM2_Packet_ParseU32(&packet, &authPol->count);
                    if (authPol->count > MAX_TAGGED_POLICIES)
                        authPol->count = MAX_TAGGED_POLICIES;
                    for (i=0; i<(int)authPol->count; i++) {
                        int digSz;
                        TPMS_TAGGED_POLICY* pol = &authPol->policies[i];
                        TPM2_Packet_ParseU32(&packet, &pol->handle);
                        TPM2_Packet_ParseU16(&packet, &pol->policyHash.hashAlg);
                        digSz = (int)TPM2_GetHashDigestSize(
                            pol->policyHash.hashAlg);
                        if (digSz > (int)sizeof(pol->policyHash.digest)) {
                            digSz = (int)sizeof(pol->policyHash.digest);
                        }
                        TPM2_Packet_ParseBytes(&packet,
                            pol->policyHash.digest.H, digSz);
                    }
                    break;
                }
                case TPM_CAP_ACT:
                {
                    TPML_ACT_DATA* actData =
                        &out->capabilityData.data.actData;
                    TPM2_Packet_ParseU32(&packet, &actData->count);
                    if (actData->count > MAX_ACT_DATA)
                        actData->count = MAX_ACT_DATA;
                    for (i=0; i<(int)actData->count; i++) {
                        TPM2_Packet_ParseU32(&packet,
                            &actData->actData[i].handle);
                        TPM2_Packet_ParseU32(&packet,
                            &actData->actData[i].timeout);
                        TPM2_Packet_ParseU32(&packet,
                            &actData->actData[i].attributes);
                    }
                    break;
                }
            #if defined(WOLFTPM_NATIONS) || defined(WOLFTPM_AUTODETECT) || \
                defined(WOLFTPM_SPDM)
                case TPM_CAP_PUB_KEYS:
                    /* TPML_PUB_KEY is not parsed, TPMU_CAPABILITIES has no
                     * member for it. The TPM answered: a refusal of its own
                     * carries parameter or handle bits with TPM_RC_VALUE. */
                    rc = TPM_RC_VALUE;
                    break;
            #endif
            #ifdef WOLFTPM_SPDM
                case TPM_CAP_SPDM_SESSION_INFO:
                {
                    TPML_SPDM_SESSION_INFO* sessInfo =
                        &out->capabilityData.data.spdmSessionInfo;
                    rc = TPM2_ParseSpdmSessionInfo(&packet, sessInfo);
                    break;
                }
            #endif /* WOLFTPM_SPDM */
                case TPM_CAP_VENDOR_PROPERTY:
                {
                    out->capabilityData.data.vendor.size =
                        packet.size - packet.pos;
                    if (out->capabilityData.data.vendor.size >
                            sizeof(out->capabilityData.data.vendor.buffer)) {
                        out->capabilityData.data.vendor.size =
                            sizeof(out->capabilityData.data.vendor.buffer);
                    }
                    TPM2_Packet_ParseBytes(&packet,
                        out->capabilityData.data.vendor.buffer,
                        out->capabilityData.data.vendor.size);
                    break;
                }
                default:
            #ifdef DEBUG_WOLFTPM
                    printf("Unknown capability type 0x%x\n",
                        (unsigned int)out->capabilityData.capability);
            #endif
                    break;
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_SetCapability(SetCapability_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (in == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_AUTH_USER1;

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        /* TPM2B_SET_CAPABILITY_DATA: size, capability selector and one
         * TPMS_TAGGED_CONFIG (UINT32 configuration + two BOOL values). */
        TPM2_Packet_AppendU16(&packet, 10);
        TPM2_Packet_AppendU32(&packet, in->capability);
        TPM2_Packet_AppendU32(&packet, in->config.configuration);
        TPM2_Packet_AppendU8(&packet, in->config.enable);
        TPM2_Packet_AppendU8(&packet, in->config.lock);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SetCapability);

        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

#ifdef WOLFTPM_READONLY
TPM_RC TPM2_ReadOnlyControl(ReadOnlyControl_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (in == NULL || ctx == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_AUTH_USER1;

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU8(&packet, in->state);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_ReadOnlyControl);

        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_READONLY */

TPM_RC TPM2_GetRandom(GetRandom_In* in, GetRandom_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU16(&packet, in->bytesRequested);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_GetRandom);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU16Buf(&packet, &out->randomBytes.size,
                out->randomBytes.buffer,
                (UINT16)sizeof(out->randomBytes.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_StirRandom(StirRandom_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU16(&packet, in->inData.size);
        TPM2_Packet_AppendBytes(&packet, in->inData.buffer, in->inData.size);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_StirRandom);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


TPM_RC TPM2_PCR_Read(PCR_Read_In* in, PCR_Read_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        int i;
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendPCR(&packet, &in->pcrSelectionIn);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_PCR_Read);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU32(&packet, &out->pcrUpdateCounter);
            TPM2_Packet_ParsePCR(&packet, &out->pcrSelectionOut);
            TPM2_Packet_ParseU32(&packet, &out->pcrValues.count);
            if (out->pcrValues.count > 8) {
                out->pcrValues.count = 8;
            }
            for (i=0; i<(int)out->pcrValues.count; i++) {
                TPM2_Packet_ParseU16(&packet, &out->pcrValues.digests[i].size);
                if (out->pcrValues.digests[i].size >
                        sizeof(out->pcrValues.digests[i].buffer)) {
                    out->pcrValues.digests[i].size =
                        sizeof(out->pcrValues.digests[i].buffer);
                }
                TPM2_Packet_ParseBytes(&packet,
                    out->pcrValues.digests[i].buffer,
                    out->pcrValues.digests[i].size);
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PCR_Extend(PCR_Extend_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        int i;
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        UINT32 count;
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        count = in->digests.count;
        if (count > HASH_COUNT)
            count = HASH_COUNT;

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->pcrHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, count);
        for (i=0; i<(int)count; i++) {
            UINT16 hashAlg = in->digests.digests[i].hashAlg;
            int digestSz = TPM2_GetHashDigestSize(hashAlg);
            TPM2_Packet_AppendU16(&packet, hashAlg);
            TPM2_Packet_AppendBytes(&packet, in->digests.digests[i].digest.H,
                digestSz);
        }
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PCR_Extend);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


TPM_RC TPM2_Create(Create_In* in, Create_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->parentHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendSensitiveCreate(&packet, &in->inSensitive);
        TPM2_Packet_AppendPublic(&packet, &in->inPublic);
        TPM2_Packet_AppendU16(&packet, in->outsideInfo.size);
        TPM2_Packet_AppendBytes(&packet, in->outsideInfo.buffer,
            in->outsideInfo.size);
        TPM2_Packet_AppendPCR(&packet, &in->creationPCR);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Create);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outPrivate.size,
                out->outPrivate.buffer,
                (UINT16)sizeof(out->outPrivate.buffer));

            TPM2_Packet_ParsePublic(&packet, &out->outPublic);

            TPM2_Packet_ParseU16(&packet, &out->creationData.size);
            TPM2_Packet_ParsePCR(&packet,
                &out->creationData.creationData.pcrSelect);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.pcrDigest.size,
                out->creationData.creationData.pcrDigest.buffer,
                (UINT16)sizeof(out->creationData.creationData.pcrDigest.buffer));
            TPM2_Packet_ParseU8(&packet,
                &out->creationData.creationData.locality);
            TPM2_Packet_ParseU16(&packet,
                &out->creationData.creationData.parentNameAlg);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.parentName.size,
                out->creationData.creationData.parentName.name,
                (UINT16)sizeof(out->creationData.creationData.parentName.name));
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.parentQualifiedName.size,
                out->creationData.creationData.parentQualifiedName.name,
                (UINT16)sizeof(out->creationData.creationData.parentQualifiedName.name));
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.outsideInfo.size,
                out->creationData.creationData.outsideInfo.buffer,
                (UINT16)sizeof(out->creationData.creationData.outsideInfo.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->creationHash.size,
                out->creationHash.buffer,
                (UINT16)sizeof(out->creationHash.buffer));

            TPM2_Packet_ParseU16(&packet, &out->creationTicket.tag);
            TPM2_Packet_ParseU32(&packet, &out->creationTicket.hierarchy);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationTicket.digest.size,
                out->creationTicket.digest.buffer,
                (UINT16)sizeof(out->creationTicket.digest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_CreateLoaded(CreateLoaded_In* in, CreateLoaded_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.outHandleCnt = 1; /* response returns the loaded object handle */
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->parentHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendSensitiveCreate(&packet, &in->inSensitive);
        TPM2_Packet_AppendPublic(&packet, &in->inPublic);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_CreateLoaded);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &out->objectHandle);
            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outPrivate.size,
                out->outPrivate.buffer,
                (UINT16)sizeof(out->outPrivate.buffer));

            TPM2_Packet_ParsePublic(&packet, &out->outPublic);

            TPM2_Packet_ParseU16Buf(&packet, &out->name.size,
                out->name.name, (UINT16)sizeof(out->name.name));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_CreatePrimary(CreatePrimary_In* in, CreatePrimary_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.outHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->primaryHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendSensitiveCreate(&packet, &in->inSensitive);
        TPM2_Packet_AppendPublic(&packet, &in->inPublic);
        TPM2_Packet_AppendU16(&packet, in->outsideInfo.size);
        TPM2_Packet_AppendBytes(&packet, in->outsideInfo.buffer,
            in->outsideInfo.size);
        TPM2_Packet_AppendPCR(&packet, &in->creationPCR);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_CreatePrimary);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &out->objectHandle);

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParsePublic(&packet, &out->outPublic);

            TPM2_Packet_ParseU16(&packet, &out->creationData.size);
            TPM2_Packet_ParsePCR(&packet,
                &out->creationData.creationData.pcrSelect);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.pcrDigest.size,
                out->creationData.creationData.pcrDigest.buffer,
                (UINT16)sizeof(out->creationData.creationData.pcrDigest.buffer));
            TPM2_Packet_ParseU8(&packet,
                &out->creationData.creationData.locality);
            TPM2_Packet_ParseU16(&packet,
                &out->creationData.creationData.parentNameAlg);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.parentName.size,
                out->creationData.creationData.parentName.name,
                (UINT16)sizeof(out->creationData.creationData.parentName.name));
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.parentQualifiedName.size,
                out->creationData.creationData.parentQualifiedName.name,
                (UINT16)sizeof(out->creationData.creationData.parentQualifiedName.name));
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationData.creationData.outsideInfo.size,
                out->creationData.creationData.outsideInfo.buffer,
                (UINT16)sizeof(out->creationData.creationData.outsideInfo.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->creationHash.size,
                out->creationHash.buffer,
                (UINT16)sizeof(out->creationHash.buffer));

            TPM2_Packet_ParseU16(&packet, &out->creationTicket.tag);
            TPM2_Packet_ParseU32(&packet, &out->creationTicket.hierarchy);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->creationTicket.digest.size,
                out->creationTicket.digest.buffer,
                (UINT16)sizeof(out->creationTicket.digest.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->name.size,
                out->name.name, (UINT16)sizeof(out->name.name));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


TPM_RC TPM2_Load(Load_In* in, Load_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.outHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->parentHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU16(&packet, in->inPrivate.size);
        TPM2_Packet_AppendBytes(&packet, in->inPrivate.buffer,
            in->inPrivate.size);
        TPM2_Packet_AppendPublic(&packet, &in->inPublic);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Load);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;
            TPM2_Packet_ParseU32(&packet, &out->objectHandle);
            TPM2_Packet_ParseU32(&packet, &paramSz);
            TPM2_Packet_ParseU16Buf(&packet, &out->name.size,
                out->name.name, (UINT16)sizeof(out->name.name));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_FlushContext(FlushContext_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->flushHandle);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_FlushContext);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Unseal(Unseal_In* in, Unseal_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->itemHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Unseal);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;
            TPM2_Packet_ParseU32(&packet, &paramSz);
            TPM2_Packet_ParseU16Buf(&packet, &out->outData.size,
                out->outData.buffer,
                (UINT16)sizeof(out->outData.buffer));
        }

        /* Wipe the shared buffer so the unsealed plaintext does not linger in
         * the caller-owned context on any post-send path */
        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_StartAuthSession(StartAuthSession_In* in, StartAuthSession_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->tpmKey);
        TPM2_Packet_AppendU32(&packet, in->bind);
        TPM2_Packet_AppendU16(&packet, in->nonceCaller.size);
        TPM2_Packet_AppendBytes(&packet, in->nonceCaller.buffer,
            in->nonceCaller.size);
        TPM2_Packet_AppendU16(&packet, in->encryptedSalt.size);
        TPM2_Packet_AppendBytes(&packet, in->encryptedSalt.secret,
            in->encryptedSalt.size);
        TPM2_Packet_AppendU8(&packet, in->sessionType);
        TPM2_Packet_AppendSymmetric(&packet, &in->symmetric);
        TPM2_Packet_AppendU16(&packet, in->authHash);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS,
            TPM_CC_StartAuthSession);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU32(&packet, &out->sessionHandle);
            TPM2_Packet_ParseU16Buf(&packet, &out->nonceTPM.size,
                out->nonceTPM.buffer,
                (UINT16)sizeof(out->nonceTPM.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


TPM_RC TPM2_PolicyRestart(PolicyRestart_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->sessionHandle);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_PolicyRestart);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_LoadExternal(LoadExternal_In* in, LoadExternal_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.outHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2);

        TPM2_Packet_Init(ctx, &packet);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);
        /* Reading sensitive.any.size is valid regardless of sensitiveType:
         * every TPM2B variant in TPMU_SENSITIVE_COMPOSITE has UINT16 size
         * at offset 0, so the .any view reliably reflects the populated
         * typed member (common-initial-sequence aliasing). */
        if (in->inPrivate.sensitiveArea.authValue.size > 0 ||
            in->inPrivate.sensitiveArea.seedValue.size > 0 ||
            in->inPrivate.sensitiveArea.sensitive.any.size > 0) {
            TPM2_Packet_AppendSensitive(&packet, &in->inPrivate);
        }
        else {
            TPM2_Packet_AppendU16(&packet, 0);
        }

        TPM2_Packet_AppendPublic(&packet, &in->inPublic);
        TPM2_Packet_AppendU32(&packet, in->hierarchy);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_LoadExternal);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &out->objectHandle);

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16Buf(&packet, &out->name.size,
                out->name.name, (UINT16)sizeof(out->name.name));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ReadPublic(ReadPublic_In* in, ReadPublic_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->objectHandle);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_ReadPublic);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParsePublic(&packet, &out->outPublic);

            TPM2_Packet_ParseU16Buf(&packet, &out->name.size,
                out->name.name, (UINT16)sizeof(out->name.name));

            TPM2_Packet_ParseU16Buf(&packet, &out->qualifiedName.size,
                out->qualifiedName.name,
                (UINT16)sizeof(out->qualifiedName.name));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ActivateCredential(ActivateCredential_In* in,
    ActivateCredential_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_ADMIN |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->activateHandle);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU16(&packet, in->credentialBlob.size);
        TPM2_Packet_AppendBytes(&packet, in->credentialBlob.buffer,
            in->credentialBlob.size);
        TPM2_Packet_AppendU16(&packet, in->secret.size);
        TPM2_Packet_AppendBytes(&packet, in->secret.secret, in->secret.size);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_ActivateCredential);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;
            TPM2_Packet_ParseU32(&packet, &paramSz);
            TPM2_Packet_ParseU16Buf(&packet, &out->certInfo.size,
                out->certInfo.buffer,
                (UINT16)sizeof(out->certInfo.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_MakeCredential(MakeCredential_In* in, MakeCredential_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->handle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->credential.size);
        TPM2_Packet_AppendBytes(&packet, in->credential.buffer,
            in->credential.size);

        TPM2_Packet_AppendU16(&packet, in->objectName.size);
        TPM2_Packet_AppendBytes(&packet, in->objectName.name,
            in->objectName.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_MakeCredential);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16Buf(&packet, &out->credentialBlob.size,
                out->credentialBlob.buffer,
                (UINT16)sizeof(out->credentialBlob.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->secret.size,
                out->secret.secret,
                (UINT16)sizeof(out->secret.secret));
        }

        /* the credential is in the shared command buffer */
        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ObjectChangeAuth(ObjectChangeAuth_In* in, ObjectChangeAuth_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_ADMIN);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->objectHandle);
        TPM2_Packet_AppendU32(&packet, in->parentHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->newAuth.size);
        TPM2_Packet_AppendBytes(&packet, in->newAuth.buffer,
            in->newAuth.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_ObjectChangeAuth);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;
            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outPrivate.size,
                out->outPrivate.buffer,
                (UINT16)sizeof(out->outPrivate.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Duplicate(Duplicate_In* in, Duplicate_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_DUP);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->objectHandle);
        TPM2_Packet_AppendU32(&packet, in->newParentHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->encryptionKeyIn.size);
        TPM2_Packet_AppendBytes(&packet, in->encryptionKeyIn.buffer,
            in->encryptionKeyIn.size);

        TPM2_Packet_AppendSymmetric(&packet,
            (TPMT_SYM_DEF*)&in->symmetricAlg);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Duplicate);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->encryptionKeyOut.size,
                out->encryptionKeyOut.buffer,
                (UINT16)sizeof(out->encryptionKeyOut.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->duplicate.size,
                out->duplicate.buffer,
                (UINT16)sizeof(out->duplicate.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->outSymSeed.size,
                out->outSymSeed.secret,
                (UINT16)sizeof(out->outSymSeed.secret));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Rewrap(Rewrap_In* in, Rewrap_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->oldParent);
        TPM2_Packet_AppendU32(&packet, in->newParent);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->inDuplicate.size);
        TPM2_Packet_AppendBytes(&packet, in->inDuplicate.buffer,
            in->inDuplicate.size);

        TPM2_Packet_AppendU16(&packet, in->name.size);
        TPM2_Packet_AppendBytes(&packet, in->name.name, in->name.size);

        TPM2_Packet_AppendU16(&packet, in->inSymSeed.size);
        TPM2_Packet_AppendBytes(&packet, in->inSymSeed.secret,
            in->inSymSeed.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Rewrap);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outDuplicate.size,
                out->outDuplicate.buffer,
                (UINT16)sizeof(out->outDuplicate.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->outSymSeed.size,
                out->outSymSeed.secret,
                (UINT16)sizeof(out->outSymSeed.secret));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Import(Import_In* in, Import_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->parentHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU16(&packet, in->encryptionKey.size);
        TPM2_Packet_AppendBytes(&packet, in->encryptionKey.buffer,
            in->encryptionKey.size);
        TPM2_Packet_AppendPublic(&packet, &in->objectPublic);
        TPM2_Packet_AppendU16(&packet, in->duplicate.size);
        TPM2_Packet_AppendBytes(&packet, in->duplicate.buffer,
            in->duplicate.size);
        TPM2_Packet_AppendU16(&packet, in->inSymSeed.size);
        TPM2_Packet_AppendBytes(&packet, in->inSymSeed.secret,
            in->inSymSeed.size);
        TPM2_Packet_AppendSymmetric(&packet, &in->symmetricAlg);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Import);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outPrivate.size,
                out->outPrivate.buffer,
                (UINT16)sizeof(out->outPrivate.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_RSA_Encrypt(RSA_Encrypt_In* in, RSA_Encrypt_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->message.size);
        TPM2_Packet_AppendBytes(&packet, in->message.buffer, in->message.size);

        TPM2_Packet_AppendU16(&packet, in->inScheme.scheme);
        if (in->inScheme.scheme != TPM_ALG_NULL &&
            in->inScheme.scheme != TPM_ALG_RSAES)
            TPM2_Packet_AppendU16(&packet, in->inScheme.details.anySig.hashAlg);

        TPM2_Packet_AppendU16(&packet, in->label.size);
        TPM2_Packet_AppendBytes(&packet, in->label.buffer, in->label.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_RSA_Encrypt);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16Buf(&packet, &out->outData.size,
                out->outData.buffer,
                (UINT16)sizeof(out->outData.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_RSA_Decrypt(RSA_Decrypt_In* in, RSA_Decrypt_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->cipherText.size);
        TPM2_Packet_AppendBytes(&packet, in->cipherText.buffer,
            in->cipherText.size);

        TPM2_Packet_AppendU16(&packet, in->inScheme.scheme);
        if (in->inScheme.scheme != TPM_ALG_NULL &&
            in->inScheme.scheme != TPM_ALG_RSAES)
            TPM2_Packet_AppendU16(&packet, in->inScheme.details.anySig.hashAlg);

        TPM2_Packet_AppendU16(&packet, in->label.size);
        TPM2_Packet_AppendBytes(&packet, in->label.buffer, in->label.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_RSA_Decrypt);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->message.size,
                out->message.buffer,
                (UINT16)sizeof(out->message.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ECDH_KeyGen(ECDH_KeyGen_In* in, ECDH_KeyGen_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_DEC2);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_ECDH_KeyGen);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            /* results of P ≔ h[de]Qs */
            TPM2_Packet_ParsePoint(&packet, &out->zPoint);
            /* generated ephemeral public point (Qe) */
            TPM2_Packet_ParsePoint(&packet, &out->pubPoint);
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ECDH_ZGen(ECDH_ZGen_In* in, ECDH_ZGen_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendPoint(&packet, &in->inPoint);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_ECDH_ZGen);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            /* X and Y coordinates of the product of the multiplication
               Z = (xZ , yZ) ≔ [hdS]QB */
            TPM2_Packet_ParsePoint(&packet, &out->outPoint);
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

#if defined(WOLFTPM_MLKEM_ENCAP) || defined(WOLFTPM_MLKEM_DECAP) || \
    defined(WOLFTPM_ECC_ENCRYPT) || defined(WOLFTPM_NV_PUBLIC_2)
/* Limit parsing to the declared response parameter area, so the
 * authorization area cannot satisfy a parameter length. */
static TPM_RC TPM2_LimitToParamArea(TPM2_Packet* packet)
{
    UINT32 paramSz = 0;

    TPM2_Packet_ParseU32(packet, &paramSz);
    if (packet->overflow ||
            paramSz > (UINT32)(packet->size - packet->pos)) {
        return TPM_RC_SIZE;
    }
    packet->size = packet->pos + (int)paramSz;
    return TPM_RC_SUCCESS;
}
#endif /* WOLFTPM_MLKEM_ENCAP || WOLFTPM_MLKEM_DECAP || WOLFTPM_ECC_ENCRYPT ||
        * WOLFTPM_NV_PUBLIC_2 */

#ifdef WOLFTPM_ECC_ENCRYPT
TPM_RC TPM2_ECC_Encrypt(ECC_Encrypt_In* in, ECC_Encrypt_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;
    if (in->plainText.size > sizeof(in->plainText.buffer))
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->plainText.size);
        TPM2_Packet_AppendBytes(&packet, in->plainText.buffer,
            in->plainText.size);
        TPM2_Packet_AppendKdfScheme(&packet, &in->inScheme);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_ECC_Encrypt);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            int pointPos;

            if (st == TPM_ST_SESSIONS) {
                rc = TPM2_LimitToParamArea(&packet);
            }
            TPM2_Packet_ParseU16(&packet, &out->C1.size);
            pointPos = packet.pos;
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet,
                    &out->C1.point.x.size, out->C1.point.x.buffer,
                    (UINT16)sizeof(out->C1.point.x.buffer));
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet,
                    &out->C1.point.y.size, out->C1.point.y.buffer,
                    (UINT16)sizeof(out->C1.point.y.buffer));
            }
            if (rc == TPM_RC_SUCCESS &&
                    packet.pos != pointPos + out->C1.size) {
                rc = TPM_RC_SIZE;
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet, &out->C2.size,
                    out->C2.buffer, (UINT16)sizeof(out->C2.buffer));
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet, &out->C3.size,
                    out->C3.buffer, (UINT16)sizeof(out->C3.buffer));
            }
            if (rc == TPM_RC_SUCCESS && packet.pos != packet.size) {
                rc = TPM_RC_SIZE;
            }
            if (rc != TPM_RC_SUCCESS) {
                XMEMSET(out, 0, sizeof(*out));
            }
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ECC_Decrypt(ECC_Decrypt_In* in, ECC_Decrypt_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;
    if (in->C1.point.x.size > sizeof(in->C1.point.x.buffer) ||
            in->C1.point.y.size > sizeof(in->C1.point.y.buffer) ||
            in->C2.size > sizeof(in->C2.buffer) ||
            in->C3.size > sizeof(in->C3.buffer))
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendPoint(&packet, &in->C1);
        TPM2_Packet_AppendU16(&packet, in->C2.size);
        TPM2_Packet_AppendBytes(&packet, in->C2.buffer, in->C2.size);
        TPM2_Packet_AppendU16(&packet, in->C3.size);
        TPM2_Packet_AppendBytes(&packet, in->C3.buffer, in->C3.size);
        TPM2_Packet_AppendKdfScheme(&packet, &in->inScheme);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_ECC_Decrypt);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            rc = TPM2_LimitToParamArea(&packet);
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet,
                    &out->plainText.size, out->plainText.buffer,
                    (UINT16)sizeof(out->plainText.buffer));
            }
            if (rc == TPM_RC_SUCCESS && packet.pos != packet.size) {
                rc = TPM_RC_SIZE;
            }
            if (rc != TPM_RC_SUCCESS) {
                TPM2_ForceZero(out, sizeof(*out));
            }
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_ECC_ENCRYPT */

TPM_RC TPM2_ECC_Parameters(ECC_Parameters_In* in,
    ECC_Parameters_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU16(&packet, in->curveID);

        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS,
            TPM_CC_ECC_Parameters);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU16(&packet, &out->parameters.curveID);
            TPM2_Packet_ParseU16(&packet, &out->parameters.keySize);

            TPM2_Packet_ParseU16(&packet, &out->parameters.kdf.scheme);
            if (out->parameters.kdf.scheme != TPM_ALG_NULL)
                TPM2_Packet_ParseU16(&packet,
                    &out->parameters.kdf.details.any.hashAlg);

            TPM2_Packet_ParseEccScheme(&packet, &out->parameters.sign);

            TPM2_Packet_ParseU16Buf(&packet, &out->parameters.p.size,
                out->parameters.p.buffer,
                (UINT16)sizeof(out->parameters.p.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->parameters.a.size,
                out->parameters.a.buffer,
                (UINT16)sizeof(out->parameters.a.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->parameters.b.size,
                out->parameters.b.buffer,
                (UINT16)sizeof(out->parameters.b.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->parameters.gX.size,
                out->parameters.gX.buffer,
                (UINT16)sizeof(out->parameters.gX.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->parameters.gY.size,
                out->parameters.gY.buffer,
                (UINT16)sizeof(out->parameters.gY.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->parameters.n.size,
                out->parameters.n.buffer,
                (UINT16)sizeof(out->parameters.n.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->parameters.h.size,
                out->parameters.h.buffer,
                (UINT16)sizeof(out->parameters.h.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ZGen_2Phase(ZGen_2Phase_In* in, ZGen_2Phase_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyA);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendPoint(&packet, &in->inQsB);
        TPM2_Packet_AppendPoint(&packet, &in->inQeB);
        TPM2_Packet_AppendU16(&packet, in->inScheme);
        TPM2_Packet_AppendU16(&packet, in->counter);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_ZGen_2Phase);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParsePoint(&packet, &out->outZ1);
            TPM2_Packet_ParsePoint(&packet, &out->outZ2);
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

/* Deprecated version, use TPM2_EncryptDecrypt2 because it allows
    encryption of the input data */
TPM_RC TPM2_EncryptDecrypt(EncryptDecrypt_In* in, EncryptDecrypt_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU8(&packet, in->decrypt);
        TPM2_Packet_AppendU16(&packet, in->mode);

        TPM2_Packet_AppendU16(&packet, in->ivIn.size);
        TPM2_Packet_AppendBytes(&packet, in->ivIn.buffer, in->ivIn.size);

        TPM2_Packet_AppendU16(&packet, in->inData.size);
        TPM2_Packet_AppendBytes(&packet, in->inData.buffer, in->inData.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_EncryptDecrypt);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outData.size,
                out->outData.buffer,
                (UINT16)sizeof(out->outData.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->ivOut.size,
                out->ivOut.buffer, (UINT16)sizeof(out->ivOut.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_EncryptDecrypt2(EncryptDecrypt2_In* in, EncryptDecrypt2_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->inData.size);
        TPM2_Packet_AppendBytes(&packet, in->inData.buffer, in->inData.size);

        TPM2_Packet_AppendU8(&packet, in->decrypt);
        TPM2_Packet_AppendU16(&packet, in->mode);

        TPM2_Packet_AppendU16(&packet, in->ivIn.size);
        TPM2_Packet_AppendBytes(&packet, in->ivIn.buffer, in->ivIn.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_EncryptDecrypt2);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outData.size,
                out->outData.buffer,
                (UINT16)sizeof(out->outData.buffer));

            TPM2_Packet_ParseU16Buf(&packet, &out->ivOut.size,
                out->ivOut.buffer, (UINT16)sizeof(out->ivOut.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Hash(Hash_In* in, Hash_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2);

        TPM2_Packet_Init(ctx, &packet);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->data.size);
        TPM2_Packet_AppendBytes(&packet, in->data.buffer, in->data.size);

        TPM2_Packet_AppendU16(&packet, in->hashAlg);
        TPM2_Packet_AppendU32(&packet, in->hierarchy);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_Hash);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16Buf(&packet, &out->outHash.size,
                out->outHash.buffer,
                (UINT16)sizeof(out->outHash.buffer));

            TPM2_Packet_ParseU16(&packet, &out->validation.tag);
            TPM2_Packet_ParseU32(&packet, &out->validation.hierarchy);

            TPM2_Packet_ParseU16Buf(&packet, &out->validation.digest.size,
                out->validation.digest.buffer,
                (UINT16)sizeof(out->validation.digest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_HMAC(HMAC_In* in, HMAC_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->handle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->buffer.size);
        TPM2_Packet_AppendBytes(&packet, in->buffer.buffer, in->buffer.size);

        TPM2_Packet_AppendU16(&packet, in->hashAlg);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_HMAC);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->outHMAC.size,
                out->outHMAC.buffer,
                (UINT16)sizeof(out->outHMAC.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_HMAC_Start(HMAC_Start_In* in, HMAC_Start_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.outHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->handle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->auth.size);
        TPM2_Packet_AppendBytes(&packet, in->auth.buffer, in->auth.size);

        TPM2_Packet_AppendU16(&packet, in->hashAlg);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_HMAC_Start);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &out->sequenceHandle);
            TPM2_Packet_ParseU32(&packet, &paramSz);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_HashSequenceStart(HashSequenceStart_In* in,
    HashSequenceStart_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.outHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2);

        TPM2_Packet_Init(ctx, &packet);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->auth.size);
        TPM2_Packet_AppendBytes(&packet, in->auth.buffer, in->auth.size);

        TPM2_Packet_AppendU16(&packet, in->hashAlg);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_HashSequenceStart);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU32(&packet, &out->sequenceHandle);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_SequenceUpdate(SequenceUpdate_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->sequenceHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->buffer.size);
        TPM2_Packet_AppendBytes(&packet, in->buffer.buffer, in->buffer.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SequenceUpdate);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_SequenceComplete(SequenceComplete_In* in, SequenceComplete_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->sequenceHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->buffer.size);
        TPM2_Packet_AppendBytes(&packet, in->buffer.buffer, in->buffer.size);

        TPM2_Packet_AppendU32(&packet, in->hierarchy);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SequenceComplete);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->result.size,
                out->result.buffer,
                (UINT16)sizeof(out->result.buffer));

            TPM2_Packet_ParseU16(&packet, &out->validation.tag);
            TPM2_Packet_ParseU32(&packet, &out->validation.hierarchy);

            TPM2_Packet_ParseU16Buf(&packet, &out->validation.digest.size,
                out->validation.digest.buffer,
                (UINT16)sizeof(out->validation.digest.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_EventSequenceComplete(EventSequenceComplete_In* in,
    EventSequenceComplete_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1 |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->pcrHandle);
        TPM2_Packet_AppendU32(&packet, in->sequenceHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->buffer.size);
        TPM2_Packet_AppendBytes(&packet, in->buffer.buffer, in->buffer.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_EventSequenceComplete);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            int i, digestSz;
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU32(&packet, &out->results.count);
            if (out->results.count > HASH_COUNT) {
                out->results.count = HASH_COUNT;
            }
            for (i=0; i<(int)out->results.count; i++) {
                TPM2_Packet_ParseU16(&packet,
                    &out->results.digests[i].hashAlg);
                digestSz = TPM2_GetHashDigestSize(
                    out->results.digests[i].hashAlg);
                TPM2_Packet_ParseBytes(&packet,
                    out->results.digests[i].digest.H, digestSz);
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Certify(Certify_In* in, Certify_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_ADMIN |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->objectHandle);
        TPM2_Packet_AppendU32(&packet, in->signHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->qualifyingData.size);
        TPM2_Packet_AppendBytes(&packet, in->qualifyingData.buffer,
            in->qualifyingData.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Certify);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->certifyInfo.size,
                out->certifyInfo.attestationData,
                (UINT16)sizeof(out->certifyInfo.attestationData));

            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_CertifyCreation(CertifyCreation_In* in, CertifyCreation_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->signHandle);
        TPM2_Packet_AppendU32(&packet, in->objectHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->qualifyingData.size);
        TPM2_Packet_AppendBytes(&packet, in->qualifyingData.buffer,
            in->qualifyingData.size);

        TPM2_Packet_AppendU16(&packet, in->creationHash.size);
        TPM2_Packet_AppendBytes(&packet, in->creationHash.buffer,
            in->creationHash.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_AppendU16(&packet, in->creationTicket.tag);
        TPM2_Packet_AppendU32(&packet, in->creationTicket.hierarchy);
        TPM2_Packet_AppendU16(&packet, in->creationTicket.digest.size);
        TPM2_Packet_AppendBytes(&packet,
                    in->creationTicket.digest.buffer,
                    in->creationTicket.digest.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_CertifyCreation);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->certifyInfo.size,
                out->certifyInfo.attestationData,
                (UINT16)sizeof(out->certifyInfo.attestationData));

            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Quote(Quote_In* in, Quote_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->signHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->qualifyingData.size);
        TPM2_Packet_AppendBytes(&packet, in->qualifyingData.buffer,
            in->qualifyingData.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_AppendPCR(&packet, &in->PCRselect);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Quote);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->quoted.size,
                out->quoted.attestationData,
                (UINT16)sizeof(out->quoted.attestationData));

            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_GetSessionAuditDigest(GetSessionAuditDigest_In* in,
    GetSessionAuditDigest_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 3;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1 |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->privacyAdminHandle);
        TPM2_Packet_AppendU32(&packet, in->signHandle);
        TPM2_Packet_AppendU32(&packet, in->sessionHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->qualifyingData.size);
        TPM2_Packet_AppendBytes(&packet, in->qualifyingData.buffer,
            in->qualifyingData.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_GetSessionAuditDigest);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->auditInfo.size,
                out->auditInfo.attestationData,
                (UINT16)sizeof(out->auditInfo.attestationData));

            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_GetCommandAuditDigest(GetCommandAuditDigest_In* in,
    GetCommandAuditDigest_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1 |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->privacyHandle);
        TPM2_Packet_AppendU32(&packet, in->signHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->qualifyingData.size);
        TPM2_Packet_AppendBytes(&packet, in->qualifyingData.buffer,
            in->qualifyingData.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_GetCommandAuditDigest);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->auditInfo.size,
                out->auditInfo.attestationData,
                (UINT16)sizeof(out->auditInfo.attestationData));

            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_GetTime(GetTime_In* in, GetTime_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1 |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->privacyAdminHandle);
        TPM2_Packet_AppendU32(&packet, in->signHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->qualifyingData.size);
        TPM2_Packet_AppendBytes(&packet, in->qualifyingData.buffer,
            in->qualifyingData.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_GetTime);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->timeInfo.size,
                out->timeInfo.attestationData,
                (UINT16)sizeof(out->timeInfo.attestationData));

            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Commit(Commit_In* in, Commit_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->signHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendPoint(&packet, &in->P1);

        TPM2_Packet_AppendU16(&packet, in->s2.size);
        TPM2_Packet_AppendBytes(&packet, in->s2.buffer, in->s2.size);

        TPM2_Packet_AppendU16(&packet, in->y2.size);
        TPM2_Packet_AppendBytes(&packet, in->y2.buffer, in->y2.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Commit);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParsePoint(&packet, &out->K);
            TPM2_Packet_ParsePoint(&packet, &out->L);
            TPM2_Packet_ParsePoint(&packet, &out->E);
            TPM2_Packet_ParseU16(&packet, &out->counter);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_EC_Ephemeral(EC_Ephemeral_In* in, EC_Ephemeral_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU16(&packet, in->curveID);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_EC_Ephemeral);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParsePoint(&packet, &out->Q);
            TPM2_Packet_ParseU16(&packet, &out->counter);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_VerifySignature(VerifySignature_In* in,
    VerifySignature_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->digest.size);
        TPM2_Packet_AppendBytes(&packet, in->digest.buffer, in->digest.size);

        TPM2_Packet_AppendSignature(&packet, &in->signature);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_VerifySignature);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16(&packet, &out->validation.tag);
            TPM2_Packet_ParseU32(&packet, &out->validation.hierarchy);
#ifdef WOLFTPM_MLDSA_VERIFY
            /* TPM2_VerifySignature should produce TPM_ST_VERIFIED (metadata
             * TPMS_EMPTY, no wire bytes) per Part 3 Sec.20.4.1. Parse
             * defensively so a non-conformant TPM returning
             * TPM_ST_DIGEST_VERIFIED does not shift the 2-byte metadata
             * into the digest-size slot. NULL Verified Tickets always omit
             * metadata regardless of tag. */
            if (out->validation.tag == TPM_ST_DIGEST_VERIFIED &&
                out->validation.hierarchy != TPM_RH_NULL) {
                TPM2_Packet_ParseU16(&packet, &out->validation.metaAlg);
            }
            else {
                out->validation.metaAlg = TPM_ALG_NULL;
            }
#endif
            TPM2_Packet_ParseU16Buf(&packet, &out->validation.digest.size,
                out->validation.digest.buffer,
                (UINT16)sizeof(out->validation.digest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_Sign(Sign_In* in, Sign_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->digest.size);
        TPM2_Packet_AppendBytes(&packet, in->digest.buffer, in->digest.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_AppendU16(&packet, in->validation.tag);
        TPM2_Packet_AppendU32(&packet, in->validation.hierarchy);

        TPM2_Packet_AppendU16(&packet, in->validation.digest.size);
        TPM2_Packet_AppendBytes(&packet, in->validation.digest.buffer,
            in->validation.digest.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Sign);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);
            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

/* Post-Quantum Cryptography (PQC) Commands - TPM 2.0 v185 */

#ifdef WOLFTPM_MLDSA_SIGN
TPM_RC TPM2_SignSequenceStart(SignSequenceStart_In* in,
    SignSequenceStart_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.outHandleCnt = 1;
        /* Part 3 Sec.17.6.3 Auth Index: None — keyHandle has no mandatory auth.
         * Mirror TPM2_VerifySequenceStart: ENC2 only, dynamic tag from
         * AppendAuth so the caller can drive ST_NO_SESSIONS or ST_SESSIONS
         * (the fwTPM handler accepts both). */
        info.flags = (CMD_FLAG_ENC2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        /* v185 rc4 Part 3 Sec.17.6.3 Table 89 parameter order: auth, context. */
        TPM2_Packet_AppendU16(&packet, in->auth.size);
        TPM2_Packet_AppendBytes(&packet, in->auth.buffer, in->auth.size);

        TPM2_Packet_AppendU16(&packet, in->context.size);
        TPM2_Packet_AppendBytes(&packet, in->context.buffer, in->context.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_SignSequenceStart);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &out->sequenceHandle);
            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
TPM_RC TPM2_VerifySequenceStart(VerifySequenceStart_In* in,
    VerifySequenceStart_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.outHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        /* v185 rc4 Part 3 Sec.17.6.2 Table 87 parameter order: auth, hint, context. */
        TPM2_Packet_AppendU16(&packet, in->auth.size);
        TPM2_Packet_AppendBytes(&packet, in->auth.buffer, in->auth.size);

        TPM2_Packet_AppendU16(&packet, in->hint.size);
        TPM2_Packet_AppendBytes(&packet, in->hint.buffer, in->hint.size);

        TPM2_Packet_AppendU16(&packet, in->context.size);
        TPM2_Packet_AppendBytes(&packet, in->context.buffer, in->context.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_VerifySequenceStart);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &out->sequenceHandle);
            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_MLDSA_SIGN
TPM_RC TPM2_SignSequenceComplete(SignSequenceComplete_In* in,
    SignSequenceComplete_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        /* Part 3 Sec.20.6 Table 124: both @sequenceHandle and @keyHandle
         * require USER authorization. */
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1 |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->sequenceHandle);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->buffer.size);
        TPM2_Packet_AppendBytes(&packet, in->buffer.buffer, in->buffer.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SignSequenceComplete);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);
            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
TPM_RC TPM2_VerifySequenceComplete(VerifySequenceComplete_In* in,
    VerifySequenceComplete_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    /* Part 3 Sec.20.3.2 Table 118: tag is unconditionally TPM_ST_SESSIONS
     * (Auth Role: USER on @sequenceHandle). A NULL session would force
     * the wrapper to emit ST_NO_SESSIONS — illegal encoding. */
    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        /* Part 3 Sec.20.3 Table 118: @sequenceHandle requires USER auth;
         * keyHandle has no auth. USER1 flag aligns the auth area with
         * what the server parses under ST_SESSIONS. The only command
         * parameter is `signature` (TPMT_SIGNATURE) — a discriminated
         * union, NOT a TPM2B with a leading UINT16 size — so omit
         * CMD_FLAG_ENC2: the dispatcher would otherwise mis-parse
         * sigAlg as a TPM2B size if a decrypt session is attached. */
        info.flags = CMD_FLAG_AUTH_USER1;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->sequenceHandle);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        /* Part 3 Sec.20.3 Table 118: parameters are {signature} only — no
         * buffer field. Message was accumulated via SequenceUpdate. */
        TPM2_Packet_AppendSignature(&packet, &in->signature);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_VerifySequenceComplete);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16(&packet, &out->validation.tag);
            TPM2_Packet_ParseU32(&packet, &out->validation.hierarchy);
#ifdef WOLFTPM_MLDSA_VERIFY
            /* Spec mandates TPM_ST_MESSAGE_VERIFIED here (Part 3
             * Sec.20.3.1, TPMS_EMPTY metadata), but parse defensively in
             * case a non-conformant TPM returns DIGEST_VERIFIED -- mirrors
             * TPM2_VerifyDigestSignature dispatch. */
            if (out->validation.tag == TPM_ST_DIGEST_VERIFIED &&
                out->validation.hierarchy != TPM_RH_NULL) {
                TPM2_Packet_ParseU16(&packet, &out->validation.metaAlg);
            }
            else {
                out->validation.metaAlg = TPM_ALG_NULL;
            }
#endif
            /* Use the helper that clamps + skips surplus bytes atomically
             * so any future field appended after validation.digest stays
             * aligned in the parser. */
            TPM2_Packet_ParseU16Buf(&packet, &out->validation.digest.size,
                out->validation.digest.buffer,
                (UINT16)sizeof(out->validation.digest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_MLDSA_SIGN
TPM_RC TPM2_SignDigest(SignDigest_In* in, SignDigest_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        /* v185 rc4 Part 3 Sec.20.7.2 Table 126 parameter order:
         * context, digest, validation. */
        TPM2_Packet_AppendU16(&packet, in->context.size);
        TPM2_Packet_AppendBytes(&packet, in->context.buffer, in->context.size);

        TPM2_Packet_AppendU16(&packet, in->digest.size);
        TPM2_Packet_AppendBytes(&packet, in->digest.buffer, in->digest.size);

        TPM2_Packet_AppendU16(&packet, in->validation.tag);
        TPM2_Packet_AppendU32(&packet, in->validation.hierarchy);
        TPM2_Packet_AppendU16(&packet, in->validation.digest.size);
        TPM2_Packet_AppendBytes(&packet, in->validation.digest.buffer,
            in->validation.digest.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SignDigest);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);
            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
TPM_RC TPM2_VerifyDigestSignature(VerifyDigestSignature_In* in,
    VerifyDigestSignature_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        /* v185 rc4 Part 3 Sec.20.4.2 Table 120 parameter order:
         * context, digest, signature. */
        TPM2_Packet_AppendU16(&packet, in->context.size);
        TPM2_Packet_AppendBytes(&packet, in->context.buffer, in->context.size);

        TPM2_Packet_AppendU16(&packet, in->digest.size);
        TPM2_Packet_AppendBytes(&packet, in->digest.buffer, in->digest.size);

        TPM2_Packet_AppendSignature(&packet, &in->signature);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_VerifyDigestSignature);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16(&packet, &out->validation.tag);
            TPM2_Packet_ParseU32(&packet, &out->validation.hierarchy);
#ifdef WOLFTPM_MLDSA_VERIFY
            /* v185 rc4 Part 2 Sec.10.6.4 Table 110 — TPMU_TK_VERIFIED_META.
             * TPM2_VerifyDigestSignature produces TPM_ST_DIGEST_VERIFIED whose
             * metadata carries a TPM_ALG_ID (the hash/XOF used). Other tag
             * values carry TPMS_EMPTY metadata (zero bytes on wire).
             * Per Part 2 Sec.10.6.5, NULL Verified Tickets always omit the
             * metadata field — the 3-tuple is <tag, RH_NULL, 0x0000>. */
            if (out->validation.tag == TPM_ST_DIGEST_VERIFIED &&
                out->validation.hierarchy != TPM_RH_NULL) {
                TPM2_Packet_ParseU16(&packet, &out->validation.metaAlg);
            }
            else {
                out->validation.metaAlg = TPM_ALG_NULL;
            }
#endif
            /* Atomic clamp + skip surplus, matches sibling parsers. */
            TPM2_Packet_ParseU16Buf(&packet, &out->validation.digest.size,
                out->validation.digest.buffer,
                (UINT16)sizeof(out->validation.digest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_MLKEM_ENCAP
TPM_RC TPM2_Encapsulate(Encapsulate_In* in, Encapsulate_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.outHandleCnt = 0;
        /* TPM2_Encapsulate has no TPM2B command parameters; the protected
         * value is the FIRST RESPONSE parameter (sharedSecret). Use
         * CMD_FLAG_DEC2 so an attached encrypt session can decrypt the
         * response — CMD_FLAG_ENC2 would mark a nonexistent command-side
         * TPM2B and never enable response decryption. */
        info.flags = (CMD_FLAG_DEC2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_Encapsulate);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            if (st == TPM_ST_SESSIONS) {
                rc = TPM2_LimitToParamArea(&packet);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet,
                    &out->sharedSecret.size, out->sharedSecret.buffer,
                    (UINT16)sizeof(out->sharedSecret.buffer));
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet,
                    &out->ciphertext.size, out->ciphertext.buffer,
                    (UINT16)sizeof(out->ciphertext.buffer));
            }
            if (rc == TPM_RC_SUCCESS && packet.pos != packet.size) {
                rc = TPM_RC_SIZE;
            }
            if (rc != TPM_RC_SUCCESS) {
                TPM2_ForceZero(&out->sharedSecret, sizeof(out->sharedSecret));
                XMEMSET(&out->ciphertext, 0, sizeof(out->ciphertext));
            }
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLKEM_ENCAP */

#ifdef WOLFTPM_MLKEM_DECAP
TPM_RC TPM2_Decapsulate(Decapsulate_In* in, Decapsulate_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->keyHandle);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->ciphertext.size);
        TPM2_Packet_AppendBytes(&packet, in->ciphertext.buffer,
            in->ciphertext.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Decapsulate);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            rc = TPM2_LimitToParamArea(&packet);
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet,
                    &out->sharedSecret.size, out->sharedSecret.buffer,
                    (UINT16)sizeof(out->sharedSecret.buffer));
            }
            if (rc == TPM_RC_SUCCESS && packet.pos != packet.size) {
                rc = TPM_RC_SIZE;
            }
            if (rc != TPM_RC_SUCCESS) {
                TPM2_ForceZero(&out->sharedSecret, sizeof(out->sharedSecret));
            }
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_MLKEM_DECAP */

TPM_RC TPM2_SetCommandCodeAuditStatus(SetCommandCodeAuditStatus_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        int i;
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        UINT32 setCount;
        UINT32 clearCount;
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        setCount = in->setList.count;
        clearCount = in->clearList.count;
        if (setCount > MAX_CAP_CC)
            setCount = MAX_CAP_CC;
        if (clearCount > MAX_CAP_CC)
            clearCount = MAX_CAP_CC;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->auth);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->auditAlg);

        TPM2_Packet_AppendU32(&packet, setCount);
        for (i=0; i<(int)setCount; i++) {
            TPM2_Packet_AppendU32(&packet, in->setList.commandCodes[i]);
        }

        TPM2_Packet_AppendU32(&packet, clearCount);
        for (i=0; i<(int)clearCount; i++) {
            TPM2_Packet_AppendU32(&packet, in->clearList.commandCodes[i]);
        }

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_SetCommandCodeAuditStatus);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PCR_Event(PCR_Event_In* in, PCR_Event_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->pcrHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->eventData.size);
        TPM2_Packet_AppendBytes(&packet, in->eventData.buffer,
            in->eventData.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PCR_Event);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            int i;
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU32(&packet, &out->digests.count);
            if (out->digests.count > HASH_COUNT) {
                out->digests.count = HASH_COUNT;
            }
            for (i=0; i < (int)out->digests.count; i++) {
                int digestSz;
                TPM2_Packet_ParseU16(&packet, &out->digests.digests[i].hashAlg);
                digestSz = TPM2_GetHashDigestSize(
                    out->digests.digests[i].hashAlg);
                TPM2_Packet_ParseBytes(&packet,
                    out->digests.digests[i].digest.H, digestSz);
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PCR_Allocate(PCR_Allocate_In* in, PCR_Allocate_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendPCR(&packet, &in->pcrAllocation);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PCR_Allocate);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU8(&packet, &out->allocationSuccess);
            TPM2_Packet_ParseU32(&packet, &out->maxPCR);
            TPM2_Packet_ParseU32(&packet, &out->sizeNeeded);
            TPM2_Packet_ParseU32(&packet, &out->sizeAvailable);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PCR_SetAuthPolicy(PCR_SetAuthPolicy_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->authPolicy.size);
        TPM2_Packet_AppendBytes(&packet, in->authPolicy.buffer,
            in->authPolicy.size);

        TPM2_Packet_AppendU16(&packet, in->hashAlg);
        TPM2_Packet_AppendU32(&packet, in->pcrNum);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_PCR_SetAuthPolicy);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PCR_SetAuthValue(PCR_SetAuthValue_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->pcrHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->auth.size);
        TPM2_Packet_AppendBytes(&packet, in->auth.buffer, in->auth.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PCR_SetAuthValue);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PCR_Reset(PCR_Reset_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->pcrHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PCR_Reset);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicySigned(PolicySigned_In* in, PolicySigned_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authObject);
        TPM2_Packet_AppendU32(&packet, in->policySession);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->nonceTPM.size);
        TPM2_Packet_AppendBytes(&packet, in->nonceTPM.buffer,
            in->nonceTPM.size);

        TPM2_Packet_AppendU16(&packet, in->cpHashA.size);
        TPM2_Packet_AppendBytes(&packet, in->cpHashA.buffer,
            in->cpHashA.size);

        TPM2_Packet_AppendU16(&packet, in->policyRef.size);
        TPM2_Packet_AppendBytes(&packet, in->policyRef.buffer,
            in->policyRef.size);

        TPM2_Packet_AppendS32(&packet, in->expiration);

        TPM2_Packet_AppendSignature(&packet, &in->auth);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicySigned);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16Buf(&packet, &out->timeout.size,
                out->timeout.buffer,
                (UINT16)sizeof(out->timeout.buffer));

            TPM2_Packet_ParseU16(&packet, &out->policyTicket.tag);
            TPM2_Packet_ParseU32(&packet, &out->policyTicket.hierarchy);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->policyTicket.digest.size,
                out->policyTicket.digest.buffer,
                (UINT16)sizeof(out->policyTicket.digest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicySecret(PolicySecret_In* in, PolicySecret_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->policySession);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->nonceTPM.size);
        TPM2_Packet_AppendBytes(&packet, in->nonceTPM.buffer,
            in->nonceTPM.size);

        TPM2_Packet_AppendU16(&packet, in->cpHashA.size);
        TPM2_Packet_AppendBytes(&packet, in->cpHashA.buffer,
            in->cpHashA.size);

        TPM2_Packet_AppendU16(&packet, in->policyRef.size);
        TPM2_Packet_AppendBytes(&packet, in->policyRef.buffer,
            in->policyRef.size);

        TPM2_Packet_AppendS32(&packet, in->expiration);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PolicySecret);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->timeout.size,
                out->timeout.buffer,
                (UINT16)sizeof(out->timeout.buffer));

            TPM2_Packet_ParseU16(&packet, &out->policyTicket.tag);
            TPM2_Packet_ParseU32(&packet, &out->policyTicket.hierarchy);
            TPM2_Packet_ParseU16Buf(&packet,
                &out->policyTicket.digest.size,
                out->policyTicket.digest.buffer,
                (UINT16)sizeof(out->policyTicket.digest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyTicket(PolicyTicket_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->timeout.size);
        TPM2_Packet_AppendBytes(&packet, in->timeout.buffer,
            in->timeout.size);

        TPM2_Packet_AppendU16(&packet, in->cpHashA.size);
        TPM2_Packet_AppendBytes(&packet, in->cpHashA.buffer,
            in->cpHashA.size);

        TPM2_Packet_AppendU16(&packet, in->policyRef.size);
        TPM2_Packet_AppendBytes(&packet, in->policyRef.buffer,
            in->policyRef.size);

        TPM2_Packet_AppendU16(&packet, in->authName.size);
        TPM2_Packet_AppendBytes(&packet, in->authName.name,
            in->authName.size);

        TPM2_Packet_AppendU16(&packet, in->ticket.tag);
        TPM2_Packet_AppendU32(&packet, in->ticket.hierarchy);
        TPM2_Packet_AppendU16(&packet, in->ticket.digest.size);
        TPM2_Packet_AppendBytes(&packet, in->ticket.digest.buffer,
            in->ticket.digest.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyTicket);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyOR(PolicyOR_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        int i;
        TPM2_Packet packet;
        const UINT32 digestsMax =
            (UINT32)(sizeof(in->pHashList.digests) /
                     sizeof(in->pHashList.digests[0]));
        UINT32 count = in->pHashList.count;
        if (count > digestsMax)
            count = digestsMax;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);

        TPM2_Packet_AppendU32(&packet, count);
        for (i=0; i<(int)count; i++) {
            TPM2_Packet_AppendU16(&packet, in->pHashList.digests[i].size);
            TPM2_Packet_AppendBytes(&packet,
                in->pHashList.digests[i].buffer,
                in->pHashList.digests[i].size);
        }

        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_PolicyOR);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyPCR(PolicyPCR_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->pcrDigest.size);
        TPM2_Packet_AppendBytes(&packet, in->pcrDigest.buffer,
            in->pcrDigest.size);

        TPM2_Packet_AppendPCR(&packet, &in->pcrs);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyPCR);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

#ifdef WOLFTPM_SPDM
TPM_RC TPM2_PolicyTransportSPDM(PolicyTransportSPDM_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;
    if (in->reqKeyName.size > sizeof(in->reqKeyName.name) ||
        in->tpmKeyName.size > sizeof(in->tpmKeyName.name))
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->reqKeyName.size);
        TPM2_Packet_AppendBytes(&packet, in->reqKeyName.name,
            in->reqKeyName.size);

        TPM2_Packet_AppendU16(&packet, in->tpmKeyName.size);
        TPM2_Packet_AppendBytes(&packet, in->tpmKeyName.name,
            in->tpmKeyName.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyTransportSPDM);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_SPDM */

TPM_RC TPM2_PolicyLocality(PolicyLocality_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);
        TPM2_Packet_AppendU8(&packet, in->locality);

        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS,
            TPM_CC_PolicyLocality);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyNV(PolicyNV_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 3;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendU32(&packet, in->policySession);

        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->operandB.size);
        TPM2_Packet_AppendBytes(&packet, in->operandB.buffer,
            in->operandB.size);

        TPM2_Packet_AppendU16(&packet, in->offset);
        TPM2_Packet_AppendU16(&packet, in->operation);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PolicyNV);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyCounterTimer(PolicyCounterTimer_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->operandB.size);
        TPM2_Packet_AppendBytes(&packet, in->operandB.buffer,
            in->operandB.size);

        TPM2_Packet_AppendU16(&packet, in->offset);
        TPM2_Packet_AppendU16(&packet, in->operation);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyCounterTimer);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyCommandCode(PolicyCommandCode_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);

        TPM2_Packet_AppendU32(&packet, in->code);

        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS,
            TPM_CC_PolicyCommandCode);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyCpHash(PolicyCpHash_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->cpHashA.size);
        TPM2_Packet_AppendBytes(&packet, in->cpHashA.buffer, in->cpHashA.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyCpHash);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

#ifdef WOLFTPM_POLICY_CAP_PARAMS
TPM_RC TPM2_PolicyCapability(PolicyCapability_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;
    if (in->operandB.size > sizeof(in->operandB.buffer))
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_ENC2;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->operandB.size);
        TPM2_Packet_AppendBytes(&packet, in->operandB.buffer,
            in->operandB.size);
        TPM2_Packet_AppendU16(&packet, in->offset);
        TPM2_Packet_AppendU16(&packet, in->operation);
        TPM2_Packet_AppendU32(&packet, in->capability);
        TPM2_Packet_AppendU32(&packet, in->property);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyCapability);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyParameters(PolicyParameters_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;
    if (in->pHash.size > sizeof(in->pHash.buffer))
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_ENC2;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->pHash.size);
        TPM2_Packet_AppendBytes(&packet, in->pHash.buffer, in->pHash.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyParameters);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_POLICY_CAP_PARAMS */

TPM_RC TPM2_PolicyNameHash(PolicyNameHash_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->nameHash.size);
        TPM2_Packet_AppendBytes(&packet, in->nameHash.buffer,
            in->nameHash.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyNameHash);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyDuplicationSelect(PolicyDuplicationSelect_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->objectName.size);
        TPM2_Packet_AppendBytes(&packet, in->objectName.name,
            in->objectName.size);

        TPM2_Packet_AppendU16(&packet, in->newParentName.size);
        TPM2_Packet_AppendBytes(&packet, in->newParentName.name,
            in->newParentName.size);

        TPM2_Packet_AppendU8(&packet, in->includeObject);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyDuplicationSelect);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyAuthorize(PolicyAuthorize_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->approvedPolicy.size);
        TPM2_Packet_AppendBytes(&packet, in->approvedPolicy.buffer,
            in->approvedPolicy.size);

        TPM2_Packet_AppendU16(&packet, in->policyRef.size);
        TPM2_Packet_AppendBytes(&packet, in->policyRef.buffer,
            in->policyRef.size);

        TPM2_Packet_AppendU16(&packet, in->keySign.size);
        TPM2_Packet_AppendBytes(&packet, in->keySign.name, in->keySign.size);

#ifdef WOLFTPM_MLDSA_VERIFY
        TPM2_Packet_AppendVerifiedTicket(&packet, &in->checkTicket);
#else
        TPM2_Packet_AppendU16(&packet, in->checkTicket.tag);
        TPM2_Packet_AppendU32(&packet, in->checkTicket.hierarchy);
        TPM2_Packet_AppendU16(&packet, in->checkTicket.digest.size);
        TPM2_Packet_AppendBytes(&packet,
                    in->checkTicket.digest.buffer,
                    in->checkTicket.digest.size);
#endif

        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyAuthorize);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


static TPM_RC TPM2_PolicySessionOnly(TPM_CC cc, TPMI_SH_POLICY policy)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, policy);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, cc);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


TPM_RC TPM2_PolicyPhysicalPresence(PolicyPhysicalPresence_In* in)
{
    if (in == NULL)
        return BAD_FUNC_ARG;
    return TPM2_PolicySessionOnly(TPM_CC_PolicyPhysicalPresence,
        in->policySession);
}

TPM_RC TPM2_PolicyAuthValue(PolicyAuthValue_In* in)
{
    if (in == NULL)
        return BAD_FUNC_ARG;
    return TPM2_PolicySessionOnly(TPM_CC_PolicyAuthValue, in->policySession);
}

TPM_RC TPM2_PolicyPassword(PolicyPassword_In* in)
{
    if (in == NULL)
        return BAD_FUNC_ARG;
    return TPM2_PolicySessionOnly(TPM_CC_PolicyPassword, in->policySession);
}

TPM_RC TPM2_PolicyGetDigest(PolicyGetDigest_In* in, PolicyGetDigest_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyGetDigest);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16Buf(&packet, &out->policyDigest.size,
                out->policyDigest.buffer,
                (UINT16)sizeof(out->policyDigest.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyNvWritten(PolicyNvWritten_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->policySession);
        TPM2_Packet_AppendU8(&packet, in->writtenSet);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS,
            TPM_CC_PolicyNvWritten);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyTemplate(PolicyTemplate_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->policySession);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU16(&packet, in->templateHash.size);
        TPM2_Packet_AppendBytes(&packet, in->templateHash.buffer,
            in->templateHash.size);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_PolicyTemplate);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PolicyAuthorizeNV(PolicyAuthorizeNV_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 3;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendU32(&packet, in->policySession);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_PolicyAuthorizeNV);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}


TPM_RC TPM2_HierarchyControl(HierarchyControl_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, in->enable);
        TPM2_Packet_AppendU8(&packet, in->state);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_HierarchyControl);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_SetPrimaryPolicy(SetPrimaryPolicy_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU16(&packet, in->authPolicy.size);
        TPM2_Packet_AppendBytes(&packet, in->authPolicy.buffer,
            in->authPolicy.size);
        TPM2_Packet_AppendU16(&packet, in->hashAlg);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SetPrimaryPolicy);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

static TPM_RC TPM2_ChangeSeed(ChangeSeed_In* in, TPM_CC cc)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, cc);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ChangePPS(ChangePPS_In* in)
{
    return TPM2_ChangeSeed(in, TPM_CC_ChangePPS);
}

TPM_RC TPM2_ChangeEPS(ChangeEPS_In* in)
{
    return TPM2_ChangeSeed(in, TPM_CC_ChangeEPS);
}

TPM_RC TPM2_Clear(Clear_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_Clear);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ClearControl(ClearControl_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->auth);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU8(&packet, in->disable);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_ClearControl);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_HierarchyChangeAuth(HierarchyChangeAuth_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU16(&packet, in->newAuth.size);
        TPM2_Packet_AppendBytes(&packet, in->newAuth.buffer, in->newAuth.size);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_HierarchyChangeAuth);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_DictionaryAttackLockReset(DictionaryAttackLockReset_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->lockHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_DictionaryAttackLockReset);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_DictionaryAttackParameters(DictionaryAttackParameters_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->lockHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, in->newMaxTries);
        TPM2_Packet_AppendU32(&packet, in->newRecoveryTime);
        TPM2_Packet_AppendU32(&packet, in->lockoutRecovery);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_DictionaryAttackParameters);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_PP_Commands(PP_Commands_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        int i;
        UINT32 setCount, clearCount;
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->auth);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        setCount = in->setList.count;
        if (setCount > MAX_CAP_CC)
            setCount = MAX_CAP_CC;
        clearCount = in->clearList.count;
        if (clearCount > MAX_CAP_CC)
            clearCount = MAX_CAP_CC;
        TPM2_Packet_AppendU32(&packet, setCount);
        for (i=0; i<(int)setCount; i++) {
            TPM2_Packet_AppendU32(&packet, in->setList.commandCodes[i]);
        }
        TPM2_Packet_AppendU32(&packet, clearCount);
        for (i=0; i<(int)clearCount; i++) {
            TPM2_Packet_AppendU32(&packet, in->clearList.commandCodes[i]);
        }

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_PP_Commands);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_SetAlgorithmSet(SetAlgorithmSet_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU32(&packet, in->algorithmSet);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SetAlgorithmSet);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_FieldUpgradeStart(FieldUpgradeStart_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_ADMIN);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authorization);
        TPM2_Packet_AppendU32(&packet, in->keyHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->fuDigest.size);
        TPM2_Packet_AppendBytes(&packet, in->fuDigest.buffer,
            in->fuDigest.size);

        TPM2_Packet_AppendSignature(&packet, &in->manifestSignature);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_FieldUpgradeStart);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_FieldUpgradeData(FieldUpgradeData_In* in, FieldUpgradeData_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->fuData.size);
        TPM2_Packet_AppendBytes(&packet, in->fuData.buffer, in->fuData.size);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_FieldUpgradeData);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            int digestSz;
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16(&packet, &out->nextDigest.hashAlg);
            digestSz = TPM2_GetHashDigestSize(out->nextDigest.hashAlg);
            TPM2_Packet_ParseBytes(&packet, out->nextDigest.digest.H, digestSz);

            TPM2_Packet_ParseU16(&packet, &out->firstDigest.hashAlg);
            digestSz = TPM2_GetHashDigestSize(out->firstDigest.hashAlg);
            TPM2_Packet_ParseBytes(&packet,
                out->firstDigest.digest.H, digestSz);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_FirmwareRead(FirmwareRead_In* in, FirmwareRead_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, in->sequenceNumber);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_FirmwareRead);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16Buf(&packet, &out->fuData.size,
                out->fuData.buffer,
                (UINT16)sizeof(out->fuData.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ContextSave(ContextSave_In* in, ContextSave_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->saveHandle);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_ContextSave);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU64(&packet, &out->context.sequence);
            TPM2_Packet_ParseU32(&packet, &out->context.savedHandle);
            TPM2_Packet_ParseU32(&packet, &out->context.hierarchy);

            TPM2_Packet_ParseU16Buf(&packet, &out->context.contextBlob.size,
                out->context.contextBlob.buffer,
                (UINT16)sizeof(out->context.contextBlob.buffer));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ContextLoad(ContextLoad_In* in, ContextLoad_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU64(&packet, in->context.sequence);
        TPM2_Packet_AppendU32(&packet, in->context.savedHandle);
        TPM2_Packet_AppendU32(&packet, in->context.hierarchy);

        TPM2_Packet_AppendU16(&packet, in->context.contextBlob.size);
        TPM2_Packet_AppendBytes(&packet, in->context.contextBlob.buffer,
            in->context.contextBlob.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_ContextLoad);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU32(&packet, &out->loadedHandle);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_EvictControl(EvictControl_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->auth);
        TPM2_Packet_AppendU32(&packet, in->objectHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, in->persistentHandle);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_EvictControl);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ReadClock(ReadClock_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};

        TPM2_Packet_Init(ctx, &packet);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_ReadClock);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU64(&packet, &out->currentTime.time);
            TPM2_Packet_ParseU64(&packet, &out->currentTime.clockInfo.clock);
            TPM2_Packet_ParseU32(&packet,
                &out->currentTime.clockInfo.resetCount);
            TPM2_Packet_ParseU32(&packet,
                &out->currentTime.clockInfo.restartCount);
            TPM2_Packet_ParseU8(&packet, &out->currentTime.clockInfo.safe);
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ClockSet(ClockSet_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->auth);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU64(&packet, in->newTime);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_ClockSet);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_ClockRateAdjust(ClockRateAdjust_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->auth);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU8(&packet, in->rateAdjust);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_ClockRateAdjust);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_TestParms(TestParms_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};

        TPM2_Packet_Init(ctx, &packet);

        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->parameters.type);
        TPM2_Packet_AppendPublicParms(&packet, in->parameters.type,
            &in->parameters.parameters);
        TPM2_Packet_Finalize(&packet, st, TPM_CC_TestParms);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_DefineSpace(NV_DefineSpace_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        /* 1st TPM2B parameter, TPM2B_AUTH different from Authorization Area */
        TPM2_Packet_AppendU16(&packet, in->auth.size);
        TPM2_Packet_AppendBytes(&packet, in->auth.buffer, in->auth.size);
        /* 2nd TPM2B parameter, TPM2B_PUBLIC */
        in->publicInfo.size = 4 + 2 + 4 + 2 +
            in->publicInfo.nvPublic.authPolicy.size + 2;
        TPM2_Packet_AppendU16(&packet, in->publicInfo.size);
        TPM2_Packet_AppendU32(&packet, in->publicInfo.nvPublic.nvIndex);
        TPM2_Packet_AppendU16(&packet, in->publicInfo.nvPublic.nameAlg);
        TPM2_Packet_AppendU32(&packet, in->publicInfo.nvPublic.attributes);

        TPM2_Packet_AppendU16(&packet, in->publicInfo.nvPublic.authPolicy.size);
        TPM2_Packet_AppendBytes(&packet,
            in->publicInfo.nvPublic.authPolicy.buffer,
            in->publicInfo.nvPublic.authPolicy.size);

        TPM2_Packet_AppendU16(&packet, in->publicInfo.nvPublic.dataSize);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_DefineSpace);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_UndefineSpace(NV_UndefineSpace_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_UndefineSpace);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_UndefineSpaceSpecial(NV_UndefineSpaceSpecial_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_AUTH_ADMIN | CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendU32(&packet, in->platform);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_NV_UndefineSpaceSpecial);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_ReadPublic(NV_ReadPublic_In* in, NV_ReadPublic_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_NV_ReadPublic);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            if (st == TPM_ST_SESSIONS) {
                TPM2_Packet_ParseU32(&packet, &paramSz);
            }

            TPM2_Packet_ParseU16(&packet, &out->nvPublic.size);
            TPM2_Packet_ParseU32(&packet, &out->nvPublic.nvPublic.nvIndex);
            TPM2_Packet_ParseU16(&packet, &out->nvPublic.nvPublic.nameAlg);
            TPM2_Packet_ParseU32(&packet, &out->nvPublic.nvPublic.attributes);

            TPM2_Packet_ParseU16Buf(&packet,
                &out->nvPublic.nvPublic.authPolicy.size,
                out->nvPublic.nvPublic.authPolicy.buffer,
                (UINT16)sizeof(out->nvPublic.nvPublic.authPolicy.buffer));

            TPM2_Packet_ParseU16(&packet, &out->nvPublic.nvPublic.dataSize);

            TPM2_Packet_ParseU16Buf(&packet, &out->nvName.size,
                out->nvName.name, (UINT16)sizeof(out->nvName.name));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

#ifdef WOLFTPM_NV_PUBLIC_2
TPM_RC TPM2_NV_DefineSpace2(NV_DefineSpace2_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM2B_DIGEST* authPolicy = NULL;

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;
    if (in->publicInfo.nvPublic.handleType == TPM_HT_EXTERNAL_NV) {
        authPolicy = &in->publicInfo.nvPublic.publicArea.externalNV.authPolicy;
    }
    else if (in->publicInfo.nvPublic.handleType == TPM_HT_NV_INDEX ||
            in->publicInfo.nvPublic.handleType == TPM_HT_PERMANENT_NV) {
        authPolicy = &in->publicInfo.nvPublic.publicArea.nvIndex.authPolicy;
    }
    if (in->auth.size > sizeof(in->auth.buffer) || (authPolicy != NULL &&
            authPolicy->size > sizeof(authPolicy->buffer)))
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->auth.size);
        TPM2_Packet_AppendBytes(&packet, in->auth.buffer, in->auth.size);
        TPM2_Packet_AppendNvPublic2(&packet, &in->publicInfo);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_NV_DefineSpace2);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_ReadPublic2(NV_ReadPublic2_In* in, NV_ReadPublic2_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM_ST st;

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_NONE;

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        st = TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, st, TPM_CC_NV_ReadPublic2);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            if (st == TPM_ST_SESSIONS) {
                rc = TPM2_LimitToParamArea(&packet);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseNvPublic2(&packet, &out->nvPublic);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = TPM2_Packet_ParseU16BufStrict(&packet, &out->nvName.size,
                    out->nvName.name, (UINT16)sizeof(out->nvName.name));
            }
            if (rc == TPM_RC_SUCCESS && packet.pos != packet.size) {
                rc = TPM_RC_SIZE;
            }
            if (rc != TPM_RC_SUCCESS) {
                XMEMSET(out, 0, sizeof(*out));
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_NV_PUBLIC_2 */

TPM_RC TPM2_NV_Write(NV_Write_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        /* When using an HMAC or Policy session make sure the NV "name" is
         * populated in the TPM2_AUTH_SESSION name.name. This is a computed
         * hash (see TPM2_HashNvPublic) */
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->data.size);
        TPM2_Packet_AppendBytes(&packet, in->data.buffer, in->data.size);

        TPM2_Packet_AppendU16(&packet, in->offset);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_Write);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_Increment(NV_Increment_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_Increment);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_Extend(NV_Extend_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        /* When using an HMAC or Policy session make sure the NV "name" is
         * populated in the TPM2_AUTH_SESSION name.name. This is a computed
         * hash (see TPM2_HashNvPublic) */
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->data.size);
        TPM2_Packet_AppendBytes(&packet, in->data.buffer, in->data.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_Extend);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_SetBits(NV_SetBits_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU64(&packet, in->bits);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_SetBits);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_WriteLock(NV_WriteLock_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_WriteLock);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_GlobalWriteLock(NV_GlobalWriteLock_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_NV_GlobalWriteLock);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_Read(NV_Read_In* in, NV_Read_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->size);
        TPM2_Packet_AppendU16(&packet, in->offset);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_Read);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->data.size,
                out->data.buffer, (UINT16)sizeof(out->data.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_ReadLock(NV_ReadLock_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 2;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_ReadLock);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_ChangeAuth(NV_ChangeAuth_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_AUTH_ADMIN);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->newAuth.size);
        TPM2_Packet_AppendBytes(&packet, in->newAuth.buffer, in->newAuth.size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_ChangeAuth);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_NV_Certify(NV_Certify_In* in, NV_Certify_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 3;
        info.flags = (CMD_FLAG_ENC2 | CMD_FLAG_DEC2 | CMD_FLAG_AUTH_USER1 |
            CMD_FLAG_AUTH_USER2);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->signHandle);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendU32(&packet, in->nvIndex);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);

        TPM2_Packet_AppendU16(&packet, in->qualifyingData.size);
        TPM2_Packet_AppendBytes(&packet, in->qualifyingData.buffer,
            in->qualifyingData.size);

        TPM2_Packet_AppendEccScheme(&packet, &in->inScheme);

        TPM2_Packet_AppendU16(&packet, in->size);
        TPM2_Packet_AppendU16(&packet, in->offset);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NV_Certify);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);
        if (rc == TPM_RC_SUCCESS) {
            UINT32 paramSz = 0;

            TPM2_Packet_ParseU32(&packet, &paramSz);

            TPM2_Packet_ParseU16Buf(&packet, &out->certifyInfo.size,
                out->certifyInfo.attestationData,
                (UINT16)sizeof(out->certifyInfo.attestationData));

            TPM2_Packet_ParseSignature(&packet, &out->signature);
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

/******************************************************************************/
/* --- END Standard TPM API's -- */
/******************************************************************************/


/******************************************************************************/
/* --- BEGIN Manufacture Specific TPM API's -- */
/******************************************************************************/
#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
int TPM2_SetCommandSet(SetCommandSet_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, in->commandCode);
        TPM2_Packet_AppendU32(&packet, in->enableFlag);
        TPM2_Packet_AppendU32(&packet, in->lockFlag);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SetCommandSet);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

int TPM2_SetMode(SetMode_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || ctx->session == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = (CMD_FLAG_AUTH_USER1);

        TPM2_Packet_Init(ctx, &packet);

        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU8(&packet, in->modeSet.CmdToLowPower);
        TPM2_Packet_AppendU8(&packet, in->modeSet.BootToLowPower);
        TPM2_Packet_AppendU8(&packet, in->modeSet.modeLock);
        TPM2_Packet_AppendU8(&packet, in->modeSet.mode);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_SetMode);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

TPM_RC TPM2_GetRandom2(GetRandom2_In* in, GetRandom2_Out* out)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || in == NULL || out == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU16(&packet, in->bytesRequested);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_GetRandom2);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU16Buf(&packet, &out->randomBytes.size,
                out->randomBytes.buffer,
                (UINT16)sizeof(out->randomBytes.buffer));
        }

        TPM2_ForceZero(ctx->cmdBuf, sizeof(ctx->cmdBuf));
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_ST33 || WOLFTPM_AUTODETECT */

#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT) || \
    defined(WOLFTPM_MFG_IDENTITY)
TPM_RC TPM2_GetProductInfo(uint8_t* info, uint16_t size)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL || info == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, TPM_CAP_VENDOR_PROPERTY);
        TPM2_Packet_AppendU32(&packet, 3); /* cTPM_SUBCAP_VENDOR_GET_PRODUCT_INFO */
        TPM2_Packet_AppendU32(&packet, 1); /* only 1 property */
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_GetCapability);

        /* send command */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            /* Product info is:
             * Serial Number (7 bytes)
             * Pad (1 byte)
             * Product ID (PIN) (2 bytes)
             * Master Product ID (MPIN) (2 bytes)
             * Product Internal Revision (1 byte)
             * Pad (3 bytes)
             * Firmware kernel version (4 bytes)
             */

            /* start of product info starts at byte 26 */
            if (packet.size <= 26) {
                rc = TPM_RC_SIZE;
            }
            else if (size > 0) {
                size_t payloadSz = (size_t)(packet.size - 26);
                if (payloadSz > (size_t)size) {
                    payloadSz = (size_t)size;
                }
                XMEMCPY(info, &packet.buf[26], payloadSz);
            }
        }
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_ST33 || WOLFTPM_AUTODETECT || WOLFTPM_MFG_IDENTITY */

/* GPIO Vendor Specific API's */
#ifdef WOLFTPM_ST33
int TPM2_GPIO_Config(GpioConfig_In* in)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    UINT32 i;

    if (ctx == NULL || in == NULL || ctx->session == NULL ||
        in->config.count > MAX_GPIO_COUNT)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_AUTH_USER1;

        TPM2_Packet_Init(ctx, &packet);
        /* Process the nvIndex used for GPIO configuration */
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, in->config.count);
        /* Process the GPIO configuration */
        for (i=0; i < in->config.count; i++) {
            TPM2_Packet_AppendU32(&packet, in->config.gpio[i].name);
            TPM2_Packet_AppendU32(&packet, in->config.gpio[i].index);
            TPM2_Packet_AppendU32(&packet, in->config.gpio[i].mode);
        }
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_GPIO_Config);

        /* send command */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

#elif defined(WOLFTPM_NUVOTON)

int TPM2_NTC2_PreConfig(NTC2_PreConfig_In* in)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (in == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_AUTH_USER1;

        TPM2_Packet_Init(ctx, &packet);
        /* Process the auth handle for GPIO configuration */
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        /* Process the NPCT7xx configuration */
        TPM2_Packet_AppendBytes(&packet, (byte*)&in->preConfig, sizeof(in->preConfig));
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, TPM_CC_NTC2_PreConfig);

        /* Send the new NPCT7xx configuration */
        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

int TPM2_NTC2_GetConfig(NTC2_GetConfig_Out* out)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (out == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_NTC2_GetConfig);

        /* Request the current NPCT7xx configuration */
        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseBytes(&packet, (byte*)&out->preConfig, sizeof(out->preConfig));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_NUVOTON */

/* NTC2 PreConfig/GetConfig for runtime vendor detection (WOLFTPM_AUTODETECT).
 * Identical to the WOLFTPM_NUVOTON implementations above. */
#if defined(WOLFTPM_AUTODETECT) && !defined(WOLFTPM_NUVOTON) && \
    !defined(WOLFTPM_ST33)

int TPM2_NTC2_PreConfig(NTC2_PreConfig_In* in)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (in == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_AUTH_USER1;

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendBytes(&packet, (byte*)&in->preConfig,
                                sizeof(in->preConfig));
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
                             TPM_CC_NTC2_PreConfig);

        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

int TPM2_NTC2_GetConfig(NTC2_GetConfig_Out* out)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (out == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS,
                             TPM_CC_NTC2_GetConfig);

        rc = TPM2_SendCommand(ctx, &packet);
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseBytes(&packet, (byte*)&out->preConfig,
                                   sizeof(out->preConfig));
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_AUTODETECT && !WOLFTPM_NUVOTON && !WOLFTPM_ST33 */


#ifdef WOLFTPM_NATIONS
/* Nations Technology NS350 Vendor Commands */
int TPM2_Nations_IdentityKeySet(Nations_IdentityKeySet_In* in)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (in == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        CmdInfo_t info = {0,0,0,0};
        info.inHandleCnt = 1;
        info.flags = CMD_FLAG_AUTH_USER1;

        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, in->authHandle);
        TPM2_Packet_AppendAuth(&packet, ctx, &info);
        TPM2_Packet_AppendU32(&packet, in->configuration);
        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
                             TPM_CC_Nations_IdentityKeySet);

        rc = TPM2_SendCommandAuth(ctx, &packet, &info);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_NATIONS */

#ifdef WOLFTPM_FIRMWARE_UPGRADE
#ifdef WOLFTPM_IFX_FW_UPGRADE
int TPM2_IFX_FieldUpgradeStart(TPM_HANDLE sessionHandle,
    uint8_t* data, uint32_t size)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPMS_AUTH_COMMAND session;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        int tmpSz = 0;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, TPM_RH_PLATFORM);

        XMEMSET(&session, 0, sizeof(session));
        session.sessionHandle = sessionHandle;

        TPM2_Packet_MarkU32(&packet, &tmpSz);
        TPM2_Packet_AppendAuthCmd(&packet, &session);
        TPM2_Packet_PlaceU32(&packet, tmpSz);

        TPM2_Packet_AppendBytes(&packet, data, size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_FieldUpgradeStartVendor);

        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
int TPM2_IFX_FieldUpgradeCommand(TPM_CC cc, uint8_t* data, uint32_t size)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendBytes(&packet, data, size);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, cc);
        rc = TPM2_SendCommand(ctx, &packet);
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_IFX_FW_UPGRADE */

#ifdef WOLFTPM_IFX_FW_UPGRADE_TPM12
/* Field upgrade information, big endian:
 *   version (2), max data size (2),
 *   logic: version (2), hardware id (4), reserved (34), boot loader package
 *   package count (2), packages
 *   status (2), process package,
 *   serial number size (2), serial number, field upgrade counter (2) */
#define IFX_FU_INFO_PKG_SZ      12
#define IFX_FU_INFO_PKG_MAX     2
#define IFX_FU_INFO_LOGIC_SZ    (2 + 4 + 34 + IFX_FU_INFO_PKG_SZ)
#define IFX_FU_INFO_MAX_SZ      160

int TPM2_IFX_FieldUpgradeStart12(TPM_HANDLE sessionHandle,
    const uint8_t* block, uint16_t blockSz)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPMS_AUTH_COMMAND session;
    TPM2_Packet packet;
    int tmpSz = 0;

    if (ctx == NULL || block == NULL || blockSz == 0) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, TPM_RH_PLATFORM);

        XMEMSET(&session, 0, sizeof(session));
        session.sessionHandle = sessionHandle;

        TPM2_Packet_MarkU32(&packet, &tmpSz);
        TPM2_Packet_AppendAuthCmd(&packet, &session);
        TPM2_Packet_PlaceU32(&packet, tmpSz);

        TPM2_Packet_AppendU8(&packet, TPM_IFX_FU_START);
        TPM2_Packet_AppendU16(&packet, blockSz);
        TPM2_Packet_AppendBytes(&packet, (byte*)block, blockSz);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS,
            TPM_CC_FieldUpgradeStartVendor);

        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

int TPM2_IFX_FieldUpgradeCommand12(uint8_t subCmd, const uint8_t* in,
    uint16_t inSz, uint8_t* out, uint16_t* outSz)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM2_Packet packet;
    UINT16 respSz = 0;
    uint8_t lrc = subCmd;
    uint16_t i;

    if (ctx == NULL || (in == NULL && inSz > 0) ||
            (out != NULL && outSz == NULL)) {
        return BAD_FUNC_ARG;
    }
    /* sub-command (1), size (2) and checksum (1) around the data */
    if ((int)inSz > (int)sizeof(ctx->cmdBuf) - TPM2_HEADER_SIZE - 4) {
        return BUFFER_E;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU8(&packet, subCmd);
        TPM2_Packet_AppendU16(&packet, inSz);
        TPM2_Packet_AppendBytes(&packet, (byte*)in, inSz);
        if (subCmd != TPM_IFX_FU_INFO_REQUEST2) {
            /* XOR of the sub-command, size and data bytes */
            lrc ^= (uint8_t)(inSz >> 8);
            lrc ^= (uint8_t)(inSz & 0xFF);
            for (i = 0; i < inSz; i++) {
                lrc ^= in[i];
            }
            TPM2_Packet_AppendU8(&packet, lrc);
        }

        rc = TPM12_Packet_Send(ctx, &packet, TPM_ORD_FieldUpgrade);
        if (rc == TPM_RC_SUCCESS &&
                packet.size - packet.pos < (int)sizeof(UINT16)) {
            rc = TPM_RC_SIZE;
        }
        if (rc == TPM_RC_SUCCESS) {
            TPM2_Packet_ParseU16(&packet, &respSz);
            if ((int)respSz > packet.size - packet.pos) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == TPM_RC_SUCCESS) {
            if (out != NULL) {
                if (respSz > *outSz) {
                    rc = BUFFER_E;
                }
                else {
                    TPM2_Packet_ParseBytes(&packet, out, respSz);
                }
            }
            if (outSz != NULL) {
                *outSz = respSz;
            }
        }

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

int TPM2_IFX_ParseFieldUpgradeInfo(const uint8_t* buf, int bufSz,
    TPM2_IFX_FU_INFO* info)
{
    TPM2_Packet packet;
    UINT16 count = 0, serialSz = 0;

    if (buf == NULL || bufSz < 0 || info == NULL) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(info, 0, sizeof(*info));
    TPM2_Packet_InitBuf(&packet, (byte*)buf, bufSz);
    packet.pos = (int)sizeof(UINT16); /* no command header, skip version */

    TPM2_Packet_ParseU16(&packet, &info->maxDataSz);
    TPM2_Packet_ParseBytes(&packet, NULL, IFX_FU_INFO_LOGIC_SZ);
    TPM2_Packet_ParseU16(&packet, &count);
    if (count > IFX_FU_INFO_PKG_MAX) {
        return TPM_RC_SIZE;
    }
    TPM2_Packet_ParseBytes(&packet, NULL, count * IFX_FU_INFO_PKG_SZ);
    TPM2_Packet_ParseU16(&packet, &info->status);
    TPM2_Packet_ParseBytes(&packet, NULL, IFX_FU_INFO_PKG_SZ);
    TPM2_Packet_ParseU16(&packet, &serialSz);
    TPM2_Packet_ParseBytes(&packet, NULL, serialSz);
    TPM2_Packet_ParseU16(&packet, &info->fwCounter);

    return packet.overflow ? TPM_RC_SIZE : TPM_RC_SUCCESS;
}

int TPM2_IFX_FieldUpgradeInfo12(TPM2_IFX_FU_INFO* info)
{
    int rc;
    uint8_t buf[IFX_FU_INFO_MAX_SZ];
    uint16_t sz = (uint16_t)sizeof(buf);

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_INFO_REQUEST2, NULL, 0,
        buf, &sz);
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_IFX_ParseFieldUpgradeInfo(buf, sz, info);
    }
    return rc;
}
#endif /* WOLFTPM_IFX_FW_UPGRADE_TPM12 */

#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
/* ST33 Firmware Update Vendor Command Functions */
int TPM2_ST33_FieldUpgradeStart_ex(TPM_HANDLE sessionHandle, TPM_CC cc,
    uint8_t* data, uint32_t size)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPMS_AUTH_COMMAND session;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        int tmpSz = 0;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendU32(&packet, TPM_RH_PLATFORM);

        XMEMSET(&session, 0, sizeof(session));
        session.sessionHandle = sessionHandle;

        TPM2_Packet_MarkU32(&packet, &tmpSz);
        TPM2_Packet_AppendAuthCmd(&packet, &session);
        TPM2_Packet_PlaceU32(&packet, tmpSz);

        TPM2_Packet_AppendBytes(&packet, data, size);

        TPM2_Packet_Finalize(&packet, TPM_ST_SESSIONS, cc);

        rc = TPM2_SendCommand(ctx, &packet);

        TPM2_ReleaseLock(ctx);
    }
    return rc;
}

int TPM2_ST33_FieldUpgradeStart(TPM_HANDLE sessionHandle,
    uint8_t* data, uint32_t size)
{
    return TPM2_ST33_FieldUpgradeStart_ex(sessionHandle,
        TPM_CC_FieldUpgradeStartVendor_ST33, data, size);
}

int TPM2_ST33_FieldUpgradeCommand(TPM_CC cc, uint8_t* data, uint32_t size)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet packet;
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendBytes(&packet, data, size);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, cc);
        rc = TPM2_SendCommand(ctx, &packet);
        TPM2_ReleaseLock(ctx);
    }
    return rc;
}
#endif /* WOLFTPM_ST33 || WOLFTPM_AUTODETECT */
#endif /* WOLFTPM_FIRMWARE_UPGRADE */

/******************************************************************************/
/* --- END Manufacture Specific TPM API's -- */
/******************************************************************************/



/******************************************************************************/
/* --- BEGIN Helpful API's -- */
/******************************************************************************/

/* TPM2_GetHashDigestSize, TPM2_GetTpmHashType, TPM2_GetHashType are in
 * tpm2_util.c (shared between libwolftpm and fwtpm_server) */

int TPM2_GetNonceNoLock(byte* nonceBuf, int nonceSz)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
#ifdef WOLFTPM2_USE_WOLF_RNG
    WC_RNG* rng = NULL;
#else
    TPM2_Packet packet;
    byte buffer[TPM2_HEADER_SIZE + sizeof(GetRandom_Out)];
    int randSz = 0;
#endif

    if (ctx == NULL || nonceBuf == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("TPM2_GetNonce (%d bytes)\n", nonceSz);
#endif

#ifdef WOLFTPM2_USE_WOLF_RNG
    rc = TPM2_GetWolfRng(&rng);
    if (rc == 0) {
        /* Use wolfCrypt */
        rc = wc_RNG_GenerateBlock(rng, nonceBuf, nonceSz);
    }
#else
    /* Call GetRandom directly, so a custom packet buffer can be used.
     * This won't conflict when being called from TPM2_CommandProcess. */
    rc = 0; /* default to success */
    while (randSz < nonceSz) {
        UINT16 inSz = nonceSz - randSz, outSz = 0;
        if (inSz > MAX_RNG_REQ_SIZE) {
            inSz = MAX_RNG_REQ_SIZE;
        }

        TPM2_Packet_InitBuf(&packet, buffer, (int)sizeof(buffer));
        TPM2_Packet_AppendU16(&packet, inSz);
        TPM2_Packet_Finalize(&packet, TPM_ST_NO_SESSIONS, TPM_CC_GetRandom);
        rc = TPM2_SendCommand(ctx, &packet);
    #ifdef WOLFTPM_DEBUG_VERBOSE
        printf("TPM2_GetNonce (%d bytes at %d): %d (%s)\n",
            inSz, randSz, rc, TPM2_GetRCString(rc));
    #endif
        if (rc != TPM_RC_SUCCESS) {
            break;
        }

        TPM2_Packet_ParseU16(&packet, &outSz);
        if (outSz == 0 || outSz > MAX_RNG_REQ_SIZE ||
            randSz > nonceSz || outSz > (nonceSz - randSz)) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_GetNonce out size error\n");
        #endif
            rc = BAD_FUNC_ARG;
            break;
        }
        TPM2_Packet_ParseBytes(&packet, &nonceBuf[randSz], outSz);
        randSz += outSz;
    }
    /* response buffer held freshly generated random; wipe before return */
    TPM2_ForceZero(buffer, sizeof(buffer));
    if (rc != TPM_RC_SUCCESS && randSz > 0) {
        /* wipe partial nonce bytes already written from earlier chunks */
        TPM2_ForceZero(nonceBuf, (word32)randSz);
    }
#endif

    return rc;
}

int TPM2_GetNonce(byte* nonceBuf, int nonceSz)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_GetNonceNoLock(nonceBuf, nonceSz);
        TPM2_ReleaseLock(ctx);
    }

    return rc;
}

/* Get name for object/handle */
int TPM2_GetName(TPM2_CTX* ctx, UINT32 handleValue, int handleCnt, int idx, TPM2B_NAME* name)
{
    TPM2_AUTH_SESSION* session;

    if (ctx == NULL || name == NULL) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(name, 0, sizeof(TPM2B_NAME));

    if (idx >= handleCnt)
        return TPM_RC_SUCCESS;

    session = &ctx->session[idx];

    if ((handleValue >= TRANSIENT_FIRST) ||
        (handleValue >= NV_INDEX_FIRST && handleValue <= NV_INDEX_LAST)) {
        if (session->name.size > sizeof(name->name)) {
            return BUFFER_E;
        }
        if (session->name.size > 0) {
            name->size = session->name.size;
            XMEMCPY(name->name, session->name.name, name->size);
        }
    }
    else {
        handleValue = TPM2_Packet_SwapU32(handleValue);
        name->size = sizeof(handleValue);
        XMEMCPY(name->name, (byte*)&handleValue, name->size);
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Name %d: %d\n", idx, name->size);
    TPM2_PrintBin(name->name, name->size);
#endif
    return TPM_RC_SUCCESS;
}

/* Caller must zeroize/memset(0) pcr (TPML_PCR_SELECTION) */
void TPM2_SetupPCRSel(TPML_PCR_SELECTION* pcr, TPM_ALG_ID alg, int pcrIndex)
{
    int i = 0;

    if (pcr && pcrIndex >= (int)PCR_FIRST && pcrIndex <= (int)PCR_LAST) {
        if (pcr->count > HASH_COUNT) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM2_SetupPCRSel: Hash algorithm count error\n");
        #endif
            return;
        }
        /* if we have no banks in use, use the 0th one */
        if (pcr->count == 0) {
            pcr->count = 1;
        }
        else {
            /* iterate over all banks until the alg matches */
            for (i = 0; (word32)i < pcr->count; i++) {
                if (pcr->pcrSelections[i].hash == alg)
                    break;
            }

            /* if no match increase the number of banks */
            if ((word32)i >= pcr->count) {
                if (pcr->count + 1 > HASH_COUNT) {
                #ifdef DEBUG_WOLFTPM
                    printf("TPM2_SetupPCRSel: Hash algorithm count error\n");
                #endif
                    return;
                }
                pcr->count++;
            }
        }

        pcr->pcrSelections[i].hash = alg;
        pcr->pcrSelections[i].sizeofSelect = PCR_SELECT_MAX;
        pcr->pcrSelections[i].pcrSelect[pcrIndex >> 3] |=
            (1 << (pcrIndex & 0x7));
    }
#ifdef DEBUG_WOLFTPM
    else {
        printf("Invalid PCR Index %d\n", pcrIndex);
    }
#endif
}

/* Caller must zeroize/memset(0) pcr (TPML_PCR_SELECTION) */
void TPM2_SetupPCRSelArray(TPML_PCR_SELECTION* pcr, TPM_ALG_ID alg,
    byte* pcrArray, word32 pcrArraySz)
{
    int i;
    for (i = 0; i < (int)pcrArraySz; i++) {
        TPM2_SetupPCRSel(pcr, alg, (int)pcrArray[i]);
    }
}


#define TPM_RC_STRINGIFY(rc) #rc
#ifdef DEBUG_WOLFTPM
    #define TPM_RC_STR(rc, desc) case rc: return TPM_RC_STRINGIFY(rc) ": " desc
#else
    #define TPM_RC_STR(rc, desc) case rc: return TPM_RC_STRINGIFY(rc)
#endif

const char* TPM2_GetRCString(int rc)
{
    /* for negative return codes use wolfCrypt */
    if (rc < 0) {
        switch (rc) {
            TPM_RC_STR(TPM_RC_TIMEOUT,           "Hardware timeout");
            default:
                break;
        }
    #ifndef WOLFTPM2_NO_WOLFCRYPT
        #if !defined(WOLFCRYPT_ONLY) && \
            (!defined(NO_WOLFSSL_SERVER) || !defined(NO_WOLFSSL_CLIENT))
            /* include TLS error codes */
            return wolfSSL_ERR_reason_error_string(rc);
        #else
            return wc_GetErrorString(rc);
        #endif
    #else
        switch (rc) {
            /* copy of the error code strings from wolfCrypt */
            TPM_RC_STR(BAD_FUNC_ARG,             "Bad function argument");
            TPM_RC_STR(BUFFER_E,                 "Buffer error, output too small or input too big");
            TPM_RC_STR(NOT_COMPILED_IN,          "Feature not compiled in");
            TPM_RC_STR(BAD_MUTEX_E,              "Bad mutex, operation failed");
            TPM_RC_STR(MEMORY_E,                 "Out of memory error");
            TPM_RC_STR(LENGTH_ONLY_E,            "Output length only set, not for other use error");
            TPM_RC_STR(WC_TIMEOUT_E,             "Timeout error");

            default:
                break;
        }
    #endif
    }
    else if (rc == TPM_RC_SUCCESS) {
        return "Success";
    }

    /* Format-zero codes carry the vendor bit (T, bit 10). This has to be
     * checked before the format-zero decode below, which masks with
     * RC_MAX_FM0 and would otherwise report a vendor code as whichever
     * standard code shares its low bits - an ST33 field upgrade rejection of
     * 0x501 reads as TPM_RC_FAILURE. Format-one codes have no vendor bit, and
     * negative values are wolfCrypt errors, not TPM response codes. */
    if (rc > 0 && (rc & RC_FMT1) == 0 && (rc & 0x400)) { /* bit 10 */
        return "Vendor defined response code";
    }

    if ((rc & RC_WARN) == RC_WARN && (rc & RC_FMT1) == 0) {
        int rc_warn = rc & RC_MAX_WARN;

        switch (rc_warn) {
            TPM_RC_STR(TPM_RC_CONTEXT_GAP,       "Gap for context ID is too large");
            TPM_RC_STR(TPM_RC_OBJECT_MEMORY,     "Out of memory for object contexts");
            TPM_RC_STR(TPM_RC_SESSION_MEMORY,    "Out of memory for session contexts");
            TPM_RC_STR(TPM_RC_MEMORY,            "Out of shared object/session memory or need space for internal operations");
            TPM_RC_STR(TPM_RC_SESSION_HANDLES,   "Out of session handles; a session must be flushed before a new session may be created");
            TPM_RC_STR(TPM_RC_OBJECT_HANDLES,    "Out of object handles");
            TPM_RC_STR(TPM_RC_LOCALITY,          "Bad locality");
            TPM_RC_STR(TPM_RC_YIELDED,           "The TPM has suspended operation on the command");
            TPM_RC_STR(TPM_RC_CANCELED,          "The command was canceled");
            TPM_RC_STR(TPM_RC_TESTING,           "TPM is performing self-tests");
            TPM_RC_STR(TPM_RC_NV_RATE,           "The TPM is rate-limiting accesses to prevent wearout of NV");
            TPM_RC_STR(TPM_RC_LOCKOUT,           "Authorizations for objects subject to DA protection are not allowed at "
                                                    "this time because the TPM is in DA lockout mode");
            TPM_RC_STR(TPM_RC_RETRY,             "The TPM was not able to start the command");
            TPM_RC_STR(TPM_RC_NV_UNAVAILABLE,    "The command may require writing of NV and NV is not current accessible");
            TPM_RC_STR(TPM_RC_NOT_USED,          "This value is reserved and shall not be returned by the TPM");
        default:
            break;
        }
    }

    else if ((rc & RC_VER1) && (rc & RC_FMT1) == 0) {
        int rc_fm0 = rc & RC_MAX_FM0;

        switch (rc_fm0) {
            TPM_RC_STR(TPM_RC_BAD_TAG,           "Bad Tag");
            TPM_RC_STR(TPM_RC_INITIALIZE,        "TPM not initialized by TPM2_Startup or already initialized");
            TPM_RC_STR(TPM_RC_FAILURE,           "Commands not being accepted because of a TPM failure");
            TPM_RC_STR(TPM_RC_SEQUENCE,          "Improper use of a sequence handle");
            TPM_RC_STR(TPM_RC_DISABLED,          "The command is disabled");
            TPM_RC_STR(TPM_RC_EXCLUSIVE,         "Command failed because audit sequence required exclusivity");
            TPM_RC_STR(TPM_RC_AUTH_TYPE,         "Authorization handle is not correct for command");
            TPM_RC_STR(TPM_RC_AUTH_MISSING,      "Command requires an authorization session for handle and it is not present");
            TPM_RC_STR(TPM_RC_POLICY,            "Policy failure in math operation or an invalid authPolicy value");
            TPM_RC_STR(TPM_RC_PCR,               "PCR check fail");
            TPM_RC_STR(TPM_RC_PCR_CHANGED,       "PCR have changed since checked");
            TPM_RC_STR(TPM_RC_UPGRADE,           "Indicates that the TPM is in field upgrade mode");
            TPM_RC_STR(TPM_RC_TOO_MANY_CONTEXTS, "Context ID counter is at maximum");
            TPM_RC_STR(TPM_RC_AUTH_UNAVAILABLE,  "The authValue or authPolicy is not available for selected entity");
            TPM_RC_STR(TPM_RC_REBOOT,            "A _TPM_Init and Startup(CLEAR) is required before the TPM can resume operation");
            TPM_RC_STR(TPM_RC_UNBALANCED,        "The protection algorithms (hash and symmetric) are not reasonably balanced");
            TPM_RC_STR(TPM_RC_COMMAND_SIZE,      "Command commandSize value is inconsistent with contents of the command buffer");
            TPM_RC_STR(TPM_RC_COMMAND_CODE,      "Command code not supported");
            TPM_RC_STR(TPM_RC_AUTHSIZE,          "The value of authorizationSize is out of range or the number of octets "
                                                    "in the Authorization Area is greater than required");
            TPM_RC_STR(TPM_RC_AUTH_CONTEXT,      "Use of an authorization session with a context command or another command "
                                                    "that cannot have an authorization session");
            TPM_RC_STR(TPM_RC_NV_RANGE,          "NV offset+size is out of range");
            TPM_RC_STR(TPM_RC_NV_SIZE,           "Requested allocation size is larger than allowed");
            TPM_RC_STR(TPM_RC_NV_LOCKED,         "NV access locked");
            TPM_RC_STR(TPM_RC_NV_AUTHORIZATION,  "NV access authorization fails in command actions");
            TPM_RC_STR(TPM_RC_NV_UNINITIALIZED,  "An NV Index is used before being initialized or the state saved by "
                                                    "TPM2_Shutdown(STATE) could not be restored");
            TPM_RC_STR(TPM_RC_NV_SPACE,          "Insufficient space for NV allocation");
            TPM_RC_STR(TPM_RC_NV_DEFINED,        "NV Index or persistent object already defined");
            TPM_RC_STR(TPM_RC_BAD_CONTEXT,       "Context in TPM2_ContextLoad() is not valid");
            TPM_RC_STR(TPM_RC_CPHASH,            "The cpHash value already set or not correct for use");
            TPM_RC_STR(TPM_RC_PARENT,            "Handle for parent is not a valid parent");
            TPM_RC_STR(TPM_RC_NEEDS_TEST,        "Some function needs testing");
            TPM_RC_STR(TPM_RC_NO_RESULT,         "Cannot process a request due to an unspecified problem");
            TPM_RC_STR(TPM_RC_SENSITIVE,         "The sensitive area did not unmarshal correctly after decryption");
            TPM_RC_STR(TPM_RC_READ_ONLY,         "The TPM is in Read-Only mode and the command would modify state");
        default:
            break;
        }
    }

    /* Format-One Response Codes */
    else if (rc & RC_FMT1) {
        int rc_fmt1 = rc & RC_MAX_FMT1;

        /* Bits:
         *   0-5: Error Number
         *     6: 1=Parameter Number, 0=Session or Handle
         *     7: Format selector
         *  8-11: Number of handle, session or parameter
         *    11: 1=Session, 0=Handle
         */
        if (rc & 0x40) { /* bit 6 */
            /* bits 8-11 */
            int param_num = (rc & 0xF00) >> 8;
        #ifdef DEBUG_WOLFTPM
            printf("Error: Parameter Number %d\n", param_num);
        #endif
            (void)param_num;
        }
        else if (rc & 0x800) { /* bit 11 */
            /* bits 8-10 */
            int session_num = (rc & 0x700) >> 8;
        #ifdef DEBUG_WOLFTPM
            printf("Error: Session Number %d\n", session_num);
        #endif
            (void)session_num;
        }
        else {
            /* bits 8-10 */
            int handle_num = (rc & 0x700) >> 8;
        #ifdef DEBUG_WOLFTPM
            printf("Error: Handle Number %d\n", handle_num);
        #endif
            (void)handle_num;
        }

        switch (rc_fmt1) {
            TPM_RC_STR(TPM_RC_ASYMMETRIC,        "Asymmetric algorithm not supported or not correct");
            TPM_RC_STR(TPM_RC_ATTRIBUTES,        "Inconsistent attributes");
            TPM_RC_STR(TPM_RC_HASH,              "Hash algorithm not supported or not appropriate");
            TPM_RC_STR(TPM_RC_VALUE,             "Value is out of range or is not correct for the context");
            TPM_RC_STR(TPM_RC_HIERARCHY,         "Hierarchy is not enabled or is not correct for the use");
            TPM_RC_STR(TPM_RC_KEY_SIZE,          "Key size is not supported");
            TPM_RC_STR(TPM_RC_MGF,               "Mask generation function not supported");
            TPM_RC_STR(TPM_RC_MODE,              "Mode of operation not supported");
            TPM_RC_STR(TPM_RC_TYPE,              "The type of the value is not appropriate for the use");
            TPM_RC_STR(TPM_RC_HANDLE,            "The handle is not correct for the use");
            TPM_RC_STR(TPM_RC_KDF,               "Unsupported key derivation function or function not appropriate for use");
            TPM_RC_STR(TPM_RC_RANGE,             "Value was out of allowed range");
            TPM_RC_STR(TPM_RC_AUTH_FAIL,         "The authorization HMAC check failed and DA counter incremented");
            TPM_RC_STR(TPM_RC_NONCE,             "Invalid nonce size or nonce value mismatch");
            TPM_RC_STR(TPM_RC_PP,                "Authorization requires assertion of PP");
            TPM_RC_STR(TPM_RC_SCHEME,            "Unsupported or incompatible scheme");
            TPM_RC_STR(TPM_RC_SIZE,              "Structure is the wrong size");
            TPM_RC_STR(TPM_RC_SYMMETRIC,         "Unsupported symmetric algorithm or key size, or not appropriate for instance");
            TPM_RC_STR(TPM_RC_TAG,               "Incorrect structure tag");
            TPM_RC_STR(TPM_RC_SELECTOR,          "Union selector is incorrect");
            TPM_RC_STR(TPM_RC_INSUFFICIENT,      "The TPM was unable to unmarshal a value because there were not enough "
                                                    "octets in the input buffer");
            TPM_RC_STR(TPM_RC_SIGNATURE,         "The signature is not valid");
            TPM_RC_STR(TPM_RC_KEY,               "Key fields are not compatible with the selected use");
            TPM_RC_STR(TPM_RC_POLICY_FAIL,       "A policy check failed");
            TPM_RC_STR(TPM_RC_INTEGRITY,         "Integrity check failed");
            TPM_RC_STR(TPM_RC_TICKET,            "Invalid ticket");
            TPM_RC_STR(TPM_RC_RESERVED_BITS,     "Reserved bits not set to zero as required");
            TPM_RC_STR(TPM_RC_BAD_AUTH,          "Authorization failure without DA implications");
            TPM_RC_STR(TPM_RC_EXPIRED,           "The policy has expired");
            TPM_RC_STR(TPM_RC_POLICY_CC,         "The commandCode in the policy is not the commandCode of the command or "
                                                    "the command code in a policy command references a command that is "
                                                    "not implemented");
            TPM_RC_STR(TPM_RC_BINDING,           "Public and sensitive portions of an object are not cryptographically bound");
            TPM_RC_STR(TPM_RC_CURVE,             "Curve not supported");
            TPM_RC_STR(TPM_RC_ECC_POINT,         "Point is not on the required curve");
        #if defined(WOLFTPM_V185) || defined(WOLFTPM_SPDM)
            TPM_RC_STR(TPM_RC_CHANNEL,           "Command is not protected by a secure channel required by the policy");
            TPM_RC_STR(TPM_RC_CHANNEL_KEY,       "Secure channel key does not match the key required by the policy");
        #endif
        default:
            break;
        }
    }

    return "Unknown";
}

const char* TPM2_GetAlgName(TPM_ALG_ID alg)
{
    switch (alg) {
        case TPM_ALG_RSA:
            return "RSA";
        case TPM_ALG_SHA1:
            return "SHA1";
        case TPM_ALG_HMAC:
            return "HMAC";
        case TPM_ALG_AES:
            return "AES";
        case TPM_ALG_MGF1:
            return "MGF1";
        case TPM_ALG_KEYEDHASH:
            return "KEYEDHASH";
        case TPM_ALG_XOR:
            return "XOR";
        case TPM_ALG_SHA256:
            return "SHA256";
        case TPM_ALG_SHA384:
            return "SHA384";
        case TPM_ALG_SHA512:
            return "SHA512";
        case TPM_ALG_SHA3_256:
            return "SHA3_256";
        case TPM_ALG_SHA3_384:
            return "SHA3_384";
        case TPM_ALG_SHA3_512:
            return "SHA3_512";
        case TPM_ALG_NULL:
            return "NULL";
        case TPM_ALG_SM3_256:
            return "SM3_256";
        case TPM_ALG_SM4:
            return "SM4";
        case TPM_ALG_RSASSA:
            return "RSASSA";
        case TPM_ALG_RSAES:
            return "RSAES";
        case TPM_ALG_RSAPSS:
            return "RSAPSS";
        case TPM_ALG_OAEP:
            return "OAEP";
        case TPM_ALG_ECDSA:
            return "ECDSA";
        case TPM_ALG_ECDH:
            return "ECDH";
        case TPM_ALG_ECDAA:
            return "ECDAA";
        case TPM_ALG_SM2:
            return "SM2";
        case TPM_ALG_ECSCHNORR:
            return "ECSCHNORR";
        case TPM_ALG_ECMQV:
            return "ECMQV";
        case TPM_ALG_KDF1_SP800_56A:
            return "KDF1_SP800_56A";
        case TPM_ALG_KDF2:
            return "KDF2";
        case TPM_ALG_KDF1_SP800_108:
            return "KDF1_SP800_108";
        case TPM_ALG_ECC:
            return "ECC";
        case TPM_ALG_SYMCIPHER:
            return "SYMCIPHER";
        case TPM_ALG_CTR:
            return "AES-CTR";
        case TPM_ALG_OFB:
            return "AES-OFB";
        case TPM_ALG_CBC:
            return "AES-CBC";
        case TPM_ALG_CFB:
            return "AES-CFB";
        case TPM_ALG_ECB:
            return "AES-ECB";
#ifdef WOLFTPM_PQC
        case TPM_ALG_MLKEM:
            return "ML-KEM";
        case TPM_ALG_MLDSA:
            return "ML-DSA";
        case TPM_ALG_HASH_MLDSA:
            return "HashML-DSA";
#endif
        default:
            break;
    }
    return "Unknown";
}

TPM_ALG_ID TPM2_GetAlgId(const char* name)
{
    if (!name)
        return TPM_ALG_ERROR;

    if (!XSTRCMP(name, "RSA"))
        return TPM_ALG_RSA;
    if (!XSTRCMP(name, "SHA1"))
        return TPM_ALG_SHA1;
    if (!XSTRCMP(name, "HMAC"))
        return TPM_ALG_HMAC;
    if (!XSTRCMP(name, "AES"))
        return TPM_ALG_AES;
    if (!XSTRCMP(name, "MGF1"))
        return TPM_ALG_MGF1;
    if (!XSTRCMP(name, "KEYEDHASH"))
        return TPM_ALG_KEYEDHASH;
    if (!XSTRCMP(name, "XOR"))
        return TPM_ALG_XOR;
    if (!XSTRCMP(name, "SHA256"))
        return TPM_ALG_SHA256;
    if (!XSTRCMP(name, "SHA384"))
        return TPM_ALG_SHA384;
    if (!XSTRCMP(name, "SHA512"))
        return TPM_ALG_SHA512;
    if (!XSTRCMP(name, "NULL"))
        return TPM_ALG_NULL;
    if (!XSTRCMP(name, "SM3_256"))
        return TPM_ALG_SM3_256;
    if (!XSTRCMP(name, "SM4"))
        return TPM_ALG_SM4;
    if (!XSTRCMP(name, "RSASSA"))
        return TPM_ALG_RSASSA;
    if (!XSTRCMP(name, "RSAES"))
        return TPM_ALG_RSAES;
    if (!XSTRCMP(name, "RSAPSS"))
        return TPM_ALG_RSAPSS;
    if (!XSTRCMP(name, "OAEP"))
        return TPM_ALG_OAEP;
    if (!XSTRCMP(name, "ECDSA"))
        return TPM_ALG_ECDSA;
    if (!XSTRCMP(name, "ECDH"))
        return TPM_ALG_ECDH;
    if (!XSTRCMP(name, "ECDAA"))
        return TPM_ALG_ECDAA;
    if (!XSTRCMP(name, "SM2"))
        return TPM_ALG_SM2;
    if (!XSTRCMP(name, "ECSCHNORR"))
        return TPM_ALG_ECSCHNORR;
    if (!XSTRCMP(name, "ECMQV"))
        return TPM_ALG_ECMQV;
    if (!XSTRCMP(name, "KDF1_SP800_56A"))
        return TPM_ALG_KDF1_SP800_56A;
    if (!XSTRCMP(name, "KDF2"))
        return TPM_ALG_KDF2;
    if (!XSTRCMP(name, "KDF1_SP800_108"))
        return TPM_ALG_KDF1_SP800_108;
    if (!XSTRCMP(name, "ECC"))
        return TPM_ALG_ECC;
    if (!XSTRCMP(name, "SYMCIPHER"))
        return TPM_ALG_SYMCIPHER;
    if (!XSTRCMP(name, "AES-CTR"))
        return TPM_ALG_CTR;
    if (!XSTRCMP(name, "AES-OFB"))
        return TPM_ALG_OFB;
    if (!XSTRCMP(name, "AES-CBC"))
        return TPM_ALG_CBC;
    if (!XSTRCMP(name, "AES-CFB"))
        return TPM_ALG_CFB;
    if (!XSTRCMP(name, "AES-ECB"))
        return TPM_ALG_ECB;
    if (!XSTRCMP(name, "SHA3_256"))
        return TPM_ALG_SHA3_256;
    if (!XSTRCMP(name, "SHA3_384"))
        return TPM_ALG_SHA3_384;
    if (!XSTRCMP(name, "SHA3_512"))
        return TPM_ALG_SHA3_512;
#ifdef WOLFTPM_PQC
    if (!XSTRCMP(name, "ML-KEM"))
        return TPM_ALG_MLKEM;
    if (!XSTRCMP(name, "ML-DSA"))
        return TPM_ALG_MLDSA;
    if (!XSTRCMP(name, "HashML-DSA"))
        return TPM_ALG_HASH_MLDSA;
#endif

    return TPM_ALG_ERROR;
}

#ifdef DEBUG_WOLFTPM
const char* TPM2_GetHierarchyDesc(TPMI_RH_HIERARCHY_AUTH authHandle)
{
    switch (authHandle) {
        case TPM_RH_LOCKOUT:
            return "Lockout";
        case TPM_RH_ENDORSEMENT:
            return "Endorsement";
        case TPM_RH_OWNER:
            return "Owner";
        case TPM_RH_PLATFORM:
            return "Platform";
        default:
            return "Unknown";
    }
}
#endif /* DEBUG_WOLFTPM */

int TPM2_GetCurveSize(TPM_ECC_CURVE curveID)
{
    switch (curveID) {
        case TPM_ECC_NIST_P192:
            return 24;
        case TPM_ECC_NIST_P224:
            return 28;
        case TPM_ECC_NIST_P256:
        case TPM_ECC_BN_P256:
        case TPM_ECC_SM2_P256:
        case TPM_ECC_BP_P256_R1:
            return 32;
        case TPM_ECC_NIST_P384:
        case TPM_ECC_BP_P384_R1:
            return 48;
        case TPM_ECC_BP_P512_R1:
            return 64;
        case TPM_ECC_NIST_P521:
            return 66;
        case TPM_ECC_BN_P638:
            return 80;
    }
    return 0;
}

TPM_ALG_ID TPM2_GetCurveHashAlg(TPM_ECC_CURVE curveID)
{
    int curveSz = TPM2_GetCurveSize(curveID);

    /* Pair digest strength to curve size per TCG (P256/SHA256, P384/SHA384, P521/SHA512). */
    if (curveSz >= 64) /* P521 (66), BP512 (64) */
        return TPM_ALG_SHA512;
    if (curveSz == 48) /* P384, BP384 */
        return TPM_ALG_SHA384;
    return TPM_ALG_SHA256; /* P256 and smaller */
}

int TPM2_GetTpmCurve(int curve_id)
{
    int ret = -1;
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    switch (curve_id) {
        case ECC_SECP192R1:
            ret = TPM_ECC_NIST_P192;
            break;
        case ECC_SECP224R1:
            ret = TPM_ECC_NIST_P224;
            break;
        case ECC_SECP256R1:
            ret = TPM_ECC_NIST_P256;
            break;
        case ECC_SECP384R1:
            ret = TPM_ECC_NIST_P384;
            break;
        case ECC_SECP521R1:
            ret = TPM_ECC_NIST_P521;
            break;
        case ECC_BRAINPOOLP256R1:
            ret = TPM_ECC_BP_P256_R1;
            break;
        case ECC_BRAINPOOLP384R1:
            ret = TPM_ECC_BP_P384_R1;
            break;
        case ECC_BRAINPOOLP512R1:
            ret = TPM_ECC_BP_P512_R1;
            break;
        case TPM_ECC_BN_P638:
        default:
            ret = ECC_CURVE_OID_E;
    }
#endif
    (void)curve_id;
    return ret;
}

int TPM2_GetWolfCurve(int curve_id)
{
    int ret = -1;
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    switch (curve_id) {
        case TPM_ECC_NIST_P192:
            ret = ECC_SECP192R1;
            break;
        case TPM_ECC_NIST_P224:
            ret = ECC_SECP224R1;
            break;
        case TPM_ECC_NIST_P256:
            ret = ECC_SECP256R1;
            break;
        case TPM_ECC_NIST_P384:
            ret = ECC_SECP384R1;
            break;
        case TPM_ECC_NIST_P521:
            ret = ECC_SECP521R1;
            break;
        case TPM_ECC_BP_P256_R1:
            ret = ECC_BRAINPOOLP256R1;
            break;
        case TPM_ECC_BP_P384_R1:
            ret = ECC_BRAINPOOLP384R1;
            break;
        case TPM_ECC_BP_P512_R1:
            ret = ECC_BRAINPOOLP512R1;
            break;
        case TPM_ECC_BN_P256:
        case TPM_ECC_BN_P638:
        default:
            ret = ECC_CURVE_OID_E;
    }
#endif
    (void)curve_id;
    return ret;
}

#ifdef WOLFTPM2_USE_WOLF_RNG
int TPM2_GetWolfRng(WC_RNG** rng)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    if (!ctx->rngInit) {
        /* Use did_vid for devId (conforms with wolfTPM2_GetTpmDevId) */
        rc = wc_InitRng_ex(&ctx->rng, NULL, ctx->did_vid);
        if (rc < 0) {
        #ifdef DEBUG_WOLFTPM
            printf("wc_InitRng_ex failed %d: %s\n",
                (int)rc, wc_GetErrorString(rc));
        #endif
            if (rng) {
                *rng = NULL;
            }
            return rc;
        }
        ctx->rngInit = 1;
    }
    if (rng) {
        *rng = &ctx->rng;
    }

    return 0;
}
#endif /* WOLFTPM2_USE_WOLF_RNG */

int TPM2_ParseAttest(const TPM2B_ATTEST* in, TPMS_ATTEST* out)
{
    TPM2_Packet packet;

    if (in == NULL || out == NULL)
        return BAD_FUNC_ARG;
    if (in->size > sizeof(in->attestationData))
        return TPM_RC_SIZE;

    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = (byte*)in->attestationData;
    packet.size = in->size;

    return TPM2_Packet_ParseAttest(&packet, out);
}

UINT16 TPM2_GetVendorID(void)
{
    UINT16 vid = 0;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    if (ctx) {
        vid = (UINT16)(ctx->did_vid & 0xFFFF);
    }
    return vid;
}

/* Stores nameAlg + the digest of nvPublic in buffer, total size in size */
int TPM2_HashNvPublic(TPMS_NV_PUBLIC* nvPublic, byte* buffer, UINT16* size)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    int hashSize, nameAlgSize;
    int hashInitialized = 0;
    UINT16 nameAlgValue;
    wc_HashAlg hash;
    enum wc_HashType hashType;
    byte appending[sizeof(TPMS_NV_PUBLIC)];
    TPM2_Packet packet;

    if (nvPublic == NULL || buffer == NULL || size == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Prepare temporary buffer */
    packet.buf = appending;
    packet.pos = 0;
    packet.size = sizeof(appending);

    /* nvPublic must be in Marshaled state for hashing */
    TPM2_Packet_AppendU32(&packet, nvPublic->nvIndex);
    TPM2_Packet_AppendU16(&packet, nvPublic->nameAlg);
    TPM2_Packet_AppendU32(&packet, nvPublic->attributes);
    TPM2_Packet_AppendU16(&packet, nvPublic->authPolicy.size);
    TPM2_Packet_AppendBytes(&packet, nvPublic->authPolicy.buffer,
        nvPublic->authPolicy.size);
    TPM2_Packet_AppendU16(&packet, nvPublic->dataSize);

    /* Hashing nvPublic */
    rc = TPM2_GetHashType(nvPublic->nameAlg);
    hashType = (enum wc_HashType)rc;
    rc = wc_HashGetDigestSize(hashType);
    if (rc < 0) {
        goto exit;
    }
    hashSize = rc;

    rc = wc_HashInit(&hash, hashType);
    if (rc == 0) {
        hashInitialized = 1;
        rc = wc_HashUpdate(&hash, hashType, packet.buf, packet.pos);
    }
    if (rc == 0) {
        rc = wc_HashFinal(&hash, hashType, &buffer[2]);
    }

    if (rc == 0) {
        /* Concatenate the nvPublic digest with nameAlg at the front */
        nameAlgValue = TPM2_Packet_SwapU16(nvPublic->nameAlg);
        nameAlgSize = sizeof(nvPublic->nameAlg);
        XMEMCPY(buffer, (byte*)&nameAlgValue, nameAlgSize);
        /* account for nameAlg concatenation */
        *size = hashSize + nameAlgSize;
        rc = TPM_RC_SUCCESS;
    }

exit:
    if (hashInitialized) {
        wc_HashFree(&hash, hashType);
    }
    TPM2_ForceZero(&hash, sizeof(hash));
    TPM2_ForceZero(appending, sizeof(appending));

    return rc;
#else
    (void)nvPublic;
    (void)buffer;
    (void)size;
    return NOT_COMPILED_IN;
#endif
}

int TPM2_AppendPublic(byte* buf, word32 size, int* sizeUsed, TPM2B_PUBLIC* pub)
{
    TPM2_Packet packet;

    if (buf == NULL || pub == NULL || sizeUsed == NULL)
        return BAD_FUNC_ARG;

    /* Prepare temporary buffer. The append helpers bounds-check against
     * packet.size and set packet.overflow, so an exact-fit buffer is
     * accepted and only an actually-too-small buffer is rejected. */
    packet.buf = buf;
    packet.pos = 0;
    packet.size = (int)size;
    packet.overflow = 0;

    TPM2_Packet_AppendPublic(&packet, pub);
    if (packet.overflow) {
    #ifdef DEBUG_WOLFTPM
        printf("Insufficient buffer size for TPM2B_PUBLIC operations\n");
    #endif
        return TPM_RC_FAILURE;
    }
    *sizeUsed = packet.pos;

    return TPM_RC_SUCCESS;
}

int TPM2_ParsePublic(TPM2B_PUBLIC* pub, byte* buf, word32 size, int* sizeUsed)
{
    TPM2_Packet packet;

    if (buf == NULL || pub == NULL || sizeUsed == NULL)
        return BAD_FUNC_ARG;

    /* Prepare temporary buffer */
    packet.buf = buf;
    packet.pos = 0;
    packet.size = (int)size;
    packet.overflow = 0;

    TPM2_Packet_ParsePublic(&packet, pub);

    if (packet.overflow) {
        *sizeUsed = 0;
        return TPM_RC_SIZE;
    }
    *sizeUsed = packet.pos;

    return TPM_RC_SUCCESS;
}

/* TPM2_ForceZero and TPM2_PrintBin are in tpm2_util.c */

/* TPM2_ConstantCompare moved to tpm2_util.c (shared with fwtpm_server) */

#ifdef DEBUG_WOLFTPM

/* TPM2_PrintAuth moved to tpm2_util.c (shared with fwtpm_server) */

void TPM2_PrintPublicArea(const TPM2B_PUBLIC* pub)
{
    printf("Public Area (size %d):\n", pub->size);

    /* Sanity check */
    if (pub->size > (sizeof(TPM2B_PUBLIC))) {
        printf("Invalid TPM2B_PUBLIC size\n");
        return;
    }
    printf("  Type: %s (0x%X), name: %s (0x%X), objAttr: 0x%X, authPolicy sz: %d\n",
        TPM2_GetAlgName(pub->publicArea.type), pub->publicArea.type,
        TPM2_GetAlgName(pub->publicArea.nameAlg), pub->publicArea.nameAlg,
        (unsigned int)pub->publicArea.objectAttributes,
        pub->publicArea.authPolicy.size);
    #ifdef WOLFTPM_DEBUG_VERBOSE
    TPM2_PrintBin(pub->publicArea.authPolicy.buffer, pub->publicArea.authPolicy.size);
    #endif

    /* parameters and unique field depend on algType */
    switch (pub->publicArea.type) {
        case TPM_ALG_KEYEDHASH:
            printf("  Keyed Hash: scheme: %s (0x%X), scheme hash: %s (0x%X), unique size %d\n",
                TPM2_GetAlgName(pub->publicArea.parameters.keyedHashDetail.scheme.scheme),
                pub->publicArea.parameters.keyedHashDetail.scheme.scheme,
                TPM2_GetAlgName(pub->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg),
                pub->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg,
                pub->publicArea.unique.keyedHash.size);
            #ifdef WOLFTPM_DEBUG_VERBOSE
            TPM2_PrintBin(pub->publicArea.unique.keyedHash.buffer, pub->publicArea.unique.keyedHash.size);
            #endif
            break;
        case TPM_ALG_SYMCIPHER:
            printf("  Symmetric Cipher: algorithm: %s (0x%X), keyBits: %d, mode: %s (0x%X), unique size %d\n",
                TPM2_GetAlgName(pub->publicArea.parameters.symDetail.sym.algorithm),
                pub->publicArea.parameters.symDetail.sym.algorithm,
                pub->publicArea.parameters.symDetail.sym.keyBits.sym,
                TPM2_GetAlgName(pub->publicArea.parameters.symDetail.sym.mode.sym),
                pub->publicArea.parameters.symDetail.sym.mode.sym,
                pub->publicArea.unique.sym.size);
            #ifdef WOLFTPM_DEBUG_VERBOSE
            TPM2_PrintBin(pub->publicArea.unique.sym.buffer, pub->publicArea.unique.sym.size);
            #endif
            break;
        case TPM_ALG_RSA:
            printf("  RSA: sym algorithm: %s (0x%X), sym keyBits: %d, sym mode: %s (0x%X)\n",
                TPM2_GetAlgName(pub->publicArea.parameters.rsaDetail.symmetric.algorithm),
                pub->publicArea.parameters.rsaDetail.symmetric.algorithm,
                pub->publicArea.parameters.rsaDetail.symmetric.keyBits.sym,
                TPM2_GetAlgName(pub->publicArea.parameters.rsaDetail.symmetric.mode.sym),
                pub->publicArea.parameters.rsaDetail.symmetric.mode.sym);
            printf("       scheme: %s (0x%X), scheme hash: %s (0x%X)\n",
                TPM2_GetAlgName(pub->publicArea.parameters.rsaDetail.scheme.scheme),
                pub->publicArea.parameters.rsaDetail.scheme.scheme,
                TPM2_GetAlgName(pub->publicArea.parameters.rsaDetail.scheme.details.anySig.hashAlg),
                pub->publicArea.parameters.rsaDetail.scheme.details.anySig.hashAlg);
            printf("       keyBits: %d, exponent: 0x%X, unique size %d\n",
                pub->publicArea.parameters.rsaDetail.keyBits,
                (unsigned int)pub->publicArea.parameters.rsaDetail.exponent,
                pub->publicArea.unique.rsa.size);
            #ifdef WOLFTPM_DEBUG_VERBOSE
            TPM2_PrintBin(pub->publicArea.unique.rsa.buffer, pub->publicArea.unique.rsa.size);
            #endif
            break;
        case TPM_ALG_ECC:
            printf("  ECC: sym algorithm: %s (0x%X), sym keyBits: %d, sym mode: %s (0x%X)\n",
                TPM2_GetAlgName(pub->publicArea.parameters.eccDetail.symmetric.algorithm),
                pub->publicArea.parameters.eccDetail.symmetric.algorithm,
                pub->publicArea.parameters.eccDetail.symmetric.keyBits.sym,
                TPM2_GetAlgName(pub->publicArea.parameters.eccDetail.symmetric.mode.sym),
                pub->publicArea.parameters.eccDetail.symmetric.mode.sym);
            printf("       scheme: %s (0x%X), scheme hash: %s (0x%X), curveID: size %d, 0x%X\n",
                TPM2_GetAlgName(pub->publicArea.parameters.eccDetail.scheme.scheme),
                pub->publicArea.parameters.eccDetail.scheme.scheme,
                TPM2_GetAlgName(pub->publicArea.parameters.eccDetail.scheme.details.any.hashAlg),
                pub->publicArea.parameters.eccDetail.scheme.details.any.hashAlg,
                TPM2_GetCurveSize(pub->publicArea.parameters.eccDetail.curveID),
                pub->publicArea.parameters.eccDetail.curveID);
            printf("       KDF scheme: %s (0x%X), KDF alg: %s (0x%X), unique X/Y size %d/%d\n",
                TPM2_GetAlgName(pub->publicArea.parameters.eccDetail.kdf.scheme),
                pub->publicArea.parameters.eccDetail.kdf.scheme,
                TPM2_GetAlgName(pub->publicArea.parameters.eccDetail.kdf.details.any.hashAlg),
                pub->publicArea.parameters.eccDetail.kdf.details.any.hashAlg,
                pub->publicArea.unique.ecc.x.size,
                pub->publicArea.unique.ecc.y.size);
            #ifdef WOLFTPM_DEBUG_VERBOSE
            TPM2_PrintBin(pub->publicArea.unique.ecc.x.buffer, pub->publicArea.unique.ecc.x.size);
            TPM2_PrintBin(pub->publicArea.unique.ecc.y.buffer, pub->publicArea.unique.ecc.y.size);
            #endif
            break;
#ifdef WOLFTPM_PQC
        case TPM_ALG_MLDSA:
        case TPM_ALG_HASH_MLDSA:
            printf("  %s: parameterSet 0x%X, unique size %d\n",
                (pub->publicArea.type == TPM_ALG_MLDSA)
                    ? "ML-DSA" : "Hash-ML-DSA",
                (pub->publicArea.type == TPM_ALG_MLDSA)
                    ? pub->publicArea.parameters.mldsaDetail.parameterSet
                    : pub->publicArea.parameters.hash_mldsaDetail.parameterSet,
                pub->publicArea.unique.mldsa.size);
            #ifdef WOLFTPM_DEBUG_VERBOSE
            TPM2_PrintBin(pub->publicArea.unique.mldsa.buffer,
                pub->publicArea.unique.mldsa.size);
            #endif
            break;
        case TPM_ALG_MLKEM:
            printf("  ML-KEM: parameterSet 0x%X, unique size %d\n",
                pub->publicArea.parameters.mlkemDetail.parameterSet,
                pub->publicArea.unique.mlkem.size);
            #ifdef WOLFTPM_DEBUG_VERBOSE
            TPM2_PrintBin(pub->publicArea.unique.mlkem.buffer,
                pub->publicArea.unique.mlkem.size);
            #endif
            break;
#endif /* WOLFTPM_PQC */
        default:
            /* derive does not seem to have specific fields in the parameters struct */
            printf("Derive Type: unique label size %d, context size %d\n",
                pub->publicArea.unique.derive.label.size,
                pub->publicArea.unique.derive.context.size);
            #ifdef WOLFTPM_DEBUG_VERBOSE
            TPM2_PrintBin(pub->publicArea.unique.derive.label.buffer,pub->publicArea.unique.derive.label.size);
            TPM2_PrintBin(pub->publicArea.unique.derive.context.buffer, pub->publicArea.unique.derive.context.size);
            #endif
            break;
    }
}
#endif /* DEBUG_WOLFTPM */

/* TPM_CAP_ALGS returns algorithms with ID >= property, so a match at index 0
 * means implemented. Fails closed: *isSupported is 0 on any error. */
int TPM2_IsAlgSupported(TPM_ALG_ID alg, int* isSupported)
{
    int rc;
    GetCapability_In in;
    GetCapability_Out out;
    TPML_ALG_PROPERTY* algs;

    if (isSupported == NULL) {
        return BAD_FUNC_ARG;
    }
    *isSupported = 0;

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_ALGS;
    in.property = alg;
    in.propertyCount = 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
        return rc; /* query failure, distinct from "not supported" */
    }
    /* union - confirm the capability asked for */
    if (out.capabilityData.capability != TPM_CAP_ALGS) {
        return TPM_RC_VALUE;
    }

    algs = &out.capabilityData.data.algorithms;
    if (algs->count >= 1 && algs->algProperties[0].alg == alg) {
        *isSupported = 1;
    }
    return TPM_RC_SUCCESS;
}

/* Implementing a hash and allocating a bank for it are separate: a TPM may
 * offer SHA-1 while allocating no SHA-1 bank, and a selection naming an
 * unallocated bank is rejected. Ask before TPM2_SetupPCRSel(). Fails closed. */
int TPM2_IsPcrBankAllocated(TPM_ALG_ID hashAlg, int pcrIndex, int* isAllocated)
{
    int rc;
    word32 i;
    GetCapability_In in;
    GetCapability_Out out;
    TPML_PCR_SELECTION* banks;

    if (isAllocated == NULL) {
        return BAD_FUNC_ARG;
    }
    *isAllocated = 0;
    if (pcrIndex < 0) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_PCRS;
    in.property = 0;
    in.propertyCount = HASH_COUNT; /* all assigned banks */
    rc = TPM2_GetCapability(&in, &out);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
    if (out.capabilityData.capability != TPM_CAP_PCRS) {
        return TPM_RC_VALUE;
    }

    banks = &out.capabilityData.data.assignedPCR;
    /* HASH_COUNT is this build's TPML capacity, not the TPM's bank count, so a
     * TPM with more banks returns a partial page. Reporting "not allocated"
     * from a truncated list would be a false negative. */
    if (out.moreData == YES) {
        return TPM_RC_SIZE;
    }
    for (i = 0; i < banks->count; i++) {
        if (banks->pcrSelections[i].hash != hashAlg) {
            continue;
        }
        if ((pcrIndex / 8) < (int)banks->pcrSelections[i].sizeofSelect &&
                (banks->pcrSelections[i].pcrSelect[pcrIndex / 8] &
                    (1 << (pcrIndex % 8))) != 0) {
            *isAllocated = 1;
            break;
        }
    }
    return TPM_RC_SUCCESS;
}

/******************************************************************************/
/* --- END Helpful API's -- */
/******************************************************************************/
