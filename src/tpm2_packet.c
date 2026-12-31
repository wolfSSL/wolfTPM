/* tpm2_packet.c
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

#include <wolftpm/tpm2_packet.h>

/******************************************************************************/
/* --- BEGIN TPM Packet Assembly / Parsing -- */
/******************************************************************************/

/* Big-endian byte-array store helpers */
void TPM2_Packet_U16ToByteArray(UINT16 val, BYTE* b)
{
    if (b != NULL) {
        b[0] = (byte)(val >> 8);
        b[1] = (byte)(val);
    }
}
void TPM2_Packet_U32ToByteArray(UINT32 val, BYTE* b)
{
    if (b != NULL) {
        b[0] = (byte)(val >> 24);
        b[1] = (byte)(val >> 16);
        b[2] = (byte)(val >> 8);
        b[3] = (byte)(val);
    }
}
void TPM2_Packet_U64ToByteArray(UINT64 val, BYTE* b)
{
    if (b != NULL) {
        b[0] = (byte)(val >> 56);
        b[1] = (byte)(val >> 48);
        b[2] = (byte)(val >> 40);
        b[3] = (byte)(val >> 32);
        b[4] = (byte)(val >> 24);
        b[5] = (byte)(val >> 16);
        b[6] = (byte)(val >> 8);
        b[7] = (byte)(val);
    }
}

/* Big-endian byte-array load helpers. Mirror the NULL-guard convention of the
 * U*ToByteArray store helpers above so callers get 0 for a NULL input rather
 * than a crash. */
UINT16 TPM2_Packet_ByteArrayToU16(const BYTE* b)
{
    if (b == NULL) {
        return 0;
    }
    return (UINT16)(((UINT16)b[0] << 8) | b[1]);
}
UINT32 TPM2_Packet_ByteArrayToU32(const BYTE* b)
{
    if (b == NULL) {
        return 0;
    }
    return ((UINT32)b[0] << 24) | ((UINT32)b[1] << 16) |
           ((UINT32)b[2] << 8)  | b[3];
}
UINT64 TPM2_Packet_ByteArrayToU64(const BYTE* b)
{
    if (b == NULL) {
        return 0;
    }
    return ((UINT64)b[0] << 56) | ((UINT64)b[1] << 48) |
           ((UINT64)b[2] << 40) | ((UINT64)b[3] << 32) |
           ((UINT64)b[4] << 24) | ((UINT64)b[5] << 16) |
           ((UINT64)b[6] << 8)  | (UINT64)b[7];
}

/* Little-endian byte-array helpers (NV storage format, fwTPM only) */
#ifdef WOLFTPM_FWTPM
void TPM2_Packet_U16ToByteArrayLE(UINT16 val, BYTE* b)
{
    if (b != NULL) {
        b[0] = (byte)(val);
        b[1] = (byte)(val >> 8);
    }
}
void TPM2_Packet_U32ToByteArrayLE(UINT32 val, BYTE* b)
{
    if (b != NULL) {
        b[0] = (byte)(val);
        b[1] = (byte)(val >> 8);
        b[2] = (byte)(val >> 16);
        b[3] = (byte)(val >> 24);
    }
}
UINT16 TPM2_Packet_ByteArrayToU16LE(const BYTE* b)
{
    return (UINT16)(b[0] | ((UINT16)b[1] << 8));
}
UINT32 TPM2_Packet_ByteArrayToU32LE(const BYTE* b)
{
    return (UINT32)(b[0] | ((UINT32)b[1] << 8) |
           ((UINT32)b[2] << 16) | ((UINT32)b[3] << 24));
}
#endif /* WOLFTPM_FWTPM */

UINT16 TPM2_Packet_SwapU16(UINT16 data)
{
    return cpu_to_be16(data);
}
UINT32 TPM2_Packet_SwapU32(UINT32 data)
{
    return cpu_to_be32(data);
}
UINT64 TPM2_Packet_SwapU64(UINT64 data)
{
    return cpu_to_be64(data);
}

void TPM2_Packet_InitBuf(TPM2_Packet* packet, byte* buf, int size)
{
    if (packet != NULL) {
        packet->buf  = buf;
        packet->pos = TPM2_HEADER_SIZE; /* skip header (fill during finalize) */
        packet->size = size;
        packet->overflow = 0;
    }
}

void TPM2_Packet_Init(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    if (ctx != NULL) {
        TPM2_Packet_InitBuf(packet, ctx->cmdBuf, (int)sizeof(ctx->cmdBuf));
    }
}

void TPM2_Packet_AppendU8(TPM2_Packet* packet, UINT8 data)
{
    if (packet != NULL && (packet->pos + (int)sizeof(UINT8) <= packet->size)) {
        packet->buf[packet->pos] = data;
        packet->pos += (int)sizeof(UINT8);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
}
void TPM2_Packet_ParseU8(TPM2_Packet* packet, UINT8* data)
{
    UINT8 value = 0;
    if (packet != NULL && (packet->pos + (int)sizeof(UINT8) <= packet->size)) {
        if (data != NULL) {
            value = packet->buf[packet->pos];
        }
        packet->pos += (int)sizeof(UINT8);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
    if (data != NULL) {
        *data = value;
    }
}

void TPM2_Packet_AppendU16(TPM2_Packet* packet, UINT16 data)
{
    if (packet != NULL && (packet->pos + (int)sizeof(UINT16) <= packet->size)) {
        data = cpu_to_be16(data);
        (void)XMEMCPY(&packet->buf[packet->pos], &data, sizeof(UINT16));
        packet->pos += (int)sizeof(UINT16);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
}
void TPM2_Packet_ParseU16(TPM2_Packet* packet, UINT16* data)
{
    UINT16 value = 0;
    if (packet != NULL && (packet->pos + (int)sizeof(UINT16) <= packet->size)) {
        (void)XMEMCPY(&value, &packet->buf[packet->pos], sizeof(UINT16));
        value = be16_to_cpu(value);
        packet->pos += (int)sizeof(UINT16);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
    if (data != NULL) {
        *data = value;
    }
}

void TPM2_Packet_AppendU32(TPM2_Packet* packet, UINT32 data)
{
    if (packet != NULL && (packet->pos + (int)sizeof(UINT32) <= packet->size)) {
        data = cpu_to_be32(data);
        (void)XMEMCPY(&packet->buf[packet->pos], &data, sizeof(UINT32));
        packet->pos += (int)sizeof(UINT32);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
}
void TPM2_Packet_ParseU32(TPM2_Packet* packet, UINT32* data)
{
    UINT32 value = 0;
    if (packet != NULL && (packet->pos + (int)sizeof(UINT32) <= packet->size)) {
        if (data != NULL) {
            (void)XMEMCPY(&value, &packet->buf[packet->pos], sizeof(UINT32));
            value = be32_to_cpu(value);
        }
        packet->pos += (int)sizeof(UINT32);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
    if (data != NULL) {
        *data = value;
    }
}

void TPM2_Packet_AppendU64(TPM2_Packet* packet, UINT64 data)
{
    if (packet != NULL && (packet->pos + (int)sizeof(UINT64) <= packet->size)) {
        data = cpu_to_be64(data);
        (void)XMEMCPY(&packet->buf[packet->pos], &data, sizeof(UINT64));
        packet->pos += (int)sizeof(UINT64);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
}
void TPM2_Packet_ParseU64(TPM2_Packet* packet, UINT64* data)
{
    UINT64 value = 0;
    if (packet != NULL && (packet->pos + (int)sizeof(UINT64) <= packet->size)) {
        if (data != NULL) {
            (void)XMEMCPY(&value, &packet->buf[packet->pos], sizeof(UINT64));
            value = be64_to_cpu(value);
        }
        packet->pos += (int)sizeof(UINT64);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
    if (data != NULL) {
        *data = value;
    }
}

void TPM2_Packet_AppendS32(TPM2_Packet* packet, INT32 data)
{
    if (packet != NULL && (packet->pos + (int)sizeof(INT32) <= packet->size)) {
        UINT32 value = cpu_to_be32((UINT32)data);
        (void)XMEMCPY(&packet->buf[packet->pos], &value, sizeof(INT32));
        packet->pos += (int)sizeof(INT32);
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
}

void TPM2_Packet_AppendBytes(TPM2_Packet* packet, const byte* buf, UINT32 size)
{
    if (packet != NULL && packet->pos <= packet->size &&
            size <= (UINT32)packet->size - (UINT32)packet->pos) {
        if (buf != NULL) {
            (void)XMEMCPY(&packet->buf[packet->pos], buf, size);
        }
        packet->pos += (int)size;
    }
    else if (packet != NULL) {
        packet->overflow = 1;
    }
    else {
        /* nothing to do */
    }
}
#ifdef WOLFTPM_MLDSA_VERIFY
void TPM2_Packet_AppendVerifiedTicket(TPM2_Packet* packet,
    TPMT_TK_VERIFIED* ticket)
{
    TPM2_Packet_AppendU16(packet, ticket->tag);
    TPM2_Packet_AppendU32(packet, ticket->hierarchy);
    if (ticket->tag == TPM_ST_DIGEST_VERIFIED &&
            ticket->hierarchy != TPM_RH_NULL) {
        TPM2_Packet_AppendU16(packet, ticket->metaAlg);
    }
    TPM2_Packet_AppendU16(packet, ticket->digest.size);
    TPM2_Packet_AppendBytes(packet, ticket->digest.buffer,
        ticket->digest.size);
}
#endif
void TPM2_Packet_ParseBytes(TPM2_Packet* packet, byte* buf, UINT32 size)
{
    UINT32 remaining = 0;

    if (packet != NULL) {
        if (packet->pos < packet->size) {
            remaining = (UINT32)packet->size - (UINT32)packet->pos;
        }
        if (buf != NULL && remaining > 0U) {
            /* truncate result */
            (void)XMEMCPY(buf, &packet->buf[packet->pos],
                (size < remaining) ? size : remaining);
        }
        if (size > remaining) {
            /* Clamp pos on truncated read */
            packet->overflow = 1;
            packet->pos = packet->size;
        }
        else {
            packet->pos += (int)size;
        }
    }
}

/* Parse a UINT16 size followed by that many bytes, clamping to maxBufSz.
 * Keeps packet position synchronized by skipping any excess bytes. */
void TPM2_Packet_ParseU16Buf(TPM2_Packet* packet, UINT16* size, byte* buf,
    UINT16 maxBufSz)
{
    /* Init to 0 so a NULL packet (TPM2_Packet_ParseU16 is a no-op in that
     * case) leaves wireSize well-defined for the arithmetic below. */
    int startPos = packet != NULL ? packet->pos : 0;
    int remaining = 0; /* bytes left in the packet after the size field */
    UINT16 wireSize = 0;
    UINT16 copySz;

    TPM2_Packet_ParseU16(packet, &wireSize);
    if (packet != NULL) {
        remaining = packet->size - packet->pos;
    }
    /* Clamp to remaining packet bytes to prevent pos from going past size.
     * Compare in int: a cast of the difference to UINT16 would truncate a
     * count above 65535 and clamp to the wrong size. */
    if (packet != NULL && packet->pos == startPos) {
        wireSize = 0;
    }
    else if (packet != NULL && (int)wireSize > remaining) {
        packet->overflow = 1;
        wireSize = (remaining > 0) ? (UINT16)remaining : (UINT16)0;
    }
    else {
        /* nothing to do */
    }
    copySz = wireSize;
    if (copySz > maxBufSz) {
        copySz = maxBufSz;
    }
    if (size != NULL) {
        *size = copySz;
    }
    TPM2_Packet_ParseBytes(packet, buf, copySz);
    /* Skip any remaining bytes to keep packet position synchronized */
    if (wireSize > copySz) {
        TPM2_Packet_ParseBytes(packet, NULL, (UINT32)wireSize - copySz);
    }
}

/* Parse a UINT16-prefixed buffer, failing with TPM_RC_SIZE instead of
 * truncating when the size exceeds maxBufSz or the bytes left in the packet. */
int TPM2_Packet_ParseU16BufStrict(TPM2_Packet* packet, UINT16* size,
    byte* buf, UINT16 maxBufSz)
{
    UINT16 wireSize = 0;

    if (packet == NULL || size == NULL || buf == NULL) {
        return BAD_FUNC_ARG;
    }

    *size = 0;
    TPM2_Packet_ParseU16(packet, &wireSize);
    if (packet->overflow != 0U || wireSize > maxBufSz ||
            (int)wireSize > packet->size - packet->pos) {
        packet->overflow = 1;
        return TPM_RC_SIZE;
    }
    TPM2_Packet_ParseBytes(packet, buf, wireSize);
    *size = wireSize;
    return TPM_RC_SUCCESS;
}

void TPM2_Packet_MarkU16(TPM2_Packet* packet, int* markSz)
{
    if (packet != NULL) {
        /* mark placeholder for final size */
        if (markSz != NULL) {
            *markSz = packet->pos;
        }
        TPM2_Packet_AppendU16(packet, 0);
    }
}
int TPM2_Packet_PlaceU16(TPM2_Packet* packet, int markSz)
{
    int rc = 0;
    /* update with actual size */
    if (packet != NULL) {
        UINT16 data;
        byte* sizePtr = &packet->buf[markSz];
        markSz += (int)sizeof(UINT16); /* skip marker */
        if (markSz <= packet->pos) {
            rc = packet->pos - markSz;

            data = cpu_to_be16((UINT16)rc);
            (void)XMEMCPY(sizePtr, &data, sizeof(UINT16));
        }
    }
    return rc;
}

void TPM2_Packet_MarkU32(TPM2_Packet* packet, int* markSz)
{
    if (packet != NULL) {
        /* mark placeholder for final size */
        if (markSz != NULL) {
            *markSz = packet->pos;
        }
        TPM2_Packet_AppendU32(packet, 0);
    }
}
int TPM2_Packet_PlaceU32(TPM2_Packet* packet, int markSz)
{
    int actSz = 0;
    /* update with actual size */
    if (packet != NULL) {
        UINT32 data;
        byte* sizePtr = &packet->buf[markSz];
        markSz += (int)sizeof(UINT32); /* skip marker */
        if (markSz <= packet->pos) {
            actSz = packet->pos - markSz;

            data = cpu_to_be32((UINT32)actSz);
            (void)XMEMCPY(sizePtr, &data, sizeof(UINT32));
        }
    }
    return actSz;
}

void TPM2_Packet_AppendAuthCmd(TPM2_Packet* packet, TPMS_AUTH_COMMAND* authCmd)
{
    if (packet == NULL || authCmd == NULL) {
        return;
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    TPM2_PrintAuth(authCmd);
#endif

    TPM2_Packet_AppendU32(packet, authCmd->sessionHandle);
    TPM2_Packet_AppendU16(packet, authCmd->nonce.size);
    TPM2_Packet_AppendBytes(packet, authCmd->nonce.buffer, authCmd->nonce.size);
    TPM2_Packet_AppendU8(packet, authCmd->sessionAttributes);
    TPM2_Packet_AppendU16(packet, authCmd->hmac.size);
    TPM2_Packet_AppendBytes(packet, authCmd->hmac.buffer, authCmd->hmac.size);
}

/* Finds the session slots a command sends, in wire order. Without the info
 * the leading populated slots are counted. With it, the slots the command
 * needs for authorization come first and a further HMAC session is added
 * when one of its attributes applies to the command. A slot that is not
 * used does not hide a later one. A command with no authorization sends a
 * session only if it flags a parameter for encryption. slots may be NULL. */
int TPM2_GetCmdAuthSlots(TPM2_CTX* ctx, const CmdInfo_t* info, byte* slots)
{
    int authSessCount = 0, sessionCount;
    TPMI_SH_AUTH_SESSION sessionHandle;
    TPMA_SESSION sessionAttributes;
    unsigned char flags = 0xFFU;
    int use;

    if (info != NULL) {
        flags = info->flags;
    }

    for (sessionCount = 0; sessionCount < MAX_SESSION_NUM; sessionCount++) {
        int authReq = 0;
        sessionHandle = ctx->session[sessionCount].sessionHandle;
        sessionAttributes = ctx->session[sessionCount].sessionAttributes;
        use = 0;

        if (info == NULL) {
            /* count the leading populated slots */
            if (sessionHandle != TPM_RS_PW &&
                    !TPM2_IS_HMAC_SESSION(sessionHandle) &&
                    !TPM2_IS_POLICY_SESSION(sessionHandle)) {
                break;
            }
            use = 1;
        }
        else if ((sessionCount == 0 && (flags &
                (CMD_FLAG_AUTH_USER1 |
                 CMD_FLAG_AUTH_ADMIN |
                 CMD_FLAG_AUTH_DUP)) != 0U) ||
             (sessionCount == 1 && (flags & CMD_FLAG_AUTH_USER2) != 0U)) {
            authReq = 1;
        }
        else {
            /* nothing to do */
        }

        if (use != 0) {
            /* counted above */
        }
        /* A required authorization is a password, HMAC or policy session */
        else if (authReq != 0 && (sessionHandle == TPM_RS_PW ||
                TPM2_IS_HMAC_SESSION(sessionHandle) ||
                TPM2_IS_POLICY_SESSION(sessionHandle))) {
            use = 1;
        }
        else if (authReq != 0) {
            /* This will result in a TPM_RC_AUTH_MISSING auth error from the TPM
             * Make sure the wolfTPM2_SetAuth* API is called for the index! */
        #ifdef DEBUG_WOLFTPM
            printf("Warning: Command requires auth at index %d!\n",
                sessionCount);
        #endif
        }
        /* Additional HMAC sessions need attributes. A command with no
         * authorization takes one for parameter encryption only. */
        else if (TPM2_IS_HMAC_SESSION(sessionHandle) &&
                (authSessCount > 0 || (flags & (CMD_FLAG_AUTH_USER1 |
                    CMD_FLAG_AUTH_USER2 | CMD_FLAG_AUTH_ADMIN |
                    CMD_FLAG_AUTH_DUP)) == 0U)) {
            if ((((sessionAttributes & TPMA_SESSION_decrypt) != 0) && (flags &
                    (CMD_FLAG_ENC2 | CMD_FLAG_ENC4)) != 0U) ||
                (((sessionAttributes & TPMA_SESSION_encrypt) != 0) && (flags &
                    (CMD_FLAG_DEC2 | CMD_FLAG_DEC4)) != 0U) ||
                 (authSessCount > 0 &&
                    ((sessionAttributes & TPMA_SESSION_audit) != 0))) {
                use = 1;
            }
        }
        else {
            /* nothing to do */
        }

        if (use != 0) {
            if (slots != NULL) {
                slots[authSessCount] = (byte)sessionCount;
            }
            authSessCount++;
        }
    }
    return authSessCount;
}

/* Finds the number of active Auth Session in the given TPM2 context.
 * If the info is not provided then returns the leading populated ctx->session
 * slots, otherwise adjusted based on the command information provided.
 */
int TPM2_GetCmdAuthCount(TPM2_CTX* ctx, const CmdInfo_t* info)
{
    return TPM2_GetCmdAuthSlots(ctx, info, NULL);
}

/* The slots for the info->authCnt sessions of a command. A caller that set
 * authCnt itself gets the leading slots. */
void TPM2_GetCmdInfoSlots(TPM2_CTX* ctx, const CmdInfo_t* info, byte* slots)
{
    int i;

    if (TPM2_GetCmdAuthSlots(ctx, info, slots) != (int)info->authCnt) {
        for (i = 0; i < MAX_SESSION_NUM; i++) {
            slots[i] = (byte)i;
        }
    }
}

TPM_ST TPM2_Packet_AppendAuth(TPM2_Packet* packet, TPM2_CTX* ctx, CmdInfo_t* info)
{
    TPM_ST st = TPM_ST_NO_SESSIONS;
    byte slots[MAX_SESSION_NUM];

    /* the return type is a wire tag, so a negative error cannot be encoded */
    if (ctx == NULL || info == NULL) {
        return st;
    }
    if (ctx->session == NULL) {
        return st;
    }

    info->authCnt = (unsigned char)TPM2_GetCmdAuthSlots(ctx, info, slots);
    if (info->authCnt > 0U) {
        int i, authTotalSzPos = 0;
        TPM2_Packet_MarkU32(packet, &authTotalSzPos);
        for (i=0; i<(int)info->authCnt; i++) {
            TPM2_AUTH_SESSION* session = &ctx->session[slots[i]];

            /* TPM2_CommandProcess refuses an auth larger than its buffer */
            if (session->auth.size > sizeof(session->auth.buffer)) {
                continue;
            }

            /* Determine auth size - appended later in TPM2_CommandProcess */

            /* sessionHandle */
            packet->pos += (int)sizeof(UINT32);

            /* Nonce size:
             * Determined by us and TPM matches it on reply
             * Typically use SHA2-256 digest size (16 bytes). The random nonce
             * is populated in TPM2_CommandProcess */
            packet->pos += (int)sizeof(UINT16); /* nonceSz */
            if (session->sessionHandle != TPM_RS_PW) {
                session->nonceCaller.size =
                    (UINT16)TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST);
                packet->pos += (int)session->nonceCaller.size;
            }

            /* sessionAttributes */
            packet->pos += (int)sizeof(UINT8);
            if (session->sessionHandle == TPM_RS_PW) {
                /* make sure continueSession is set for TPM_RS_PW */
                session->sessionAttributes |= TPMA_SESSION_continueSession;
            }

            /* Password Auth */
            packet->pos += (int)sizeof(UINT16); /* hmac.size */
            if (session->sessionHandle == TPM_RS_PW) {
                packet->pos += (int)session->auth.size;
            }
            /* HMAC size follows its hash, not the authorization key size. */
            else if (TPM2_IS_HMAC_SESSION(session->sessionHandle)) {
                packet->pos += TPM2_GetHashDigestSize(session->authHash);
            }
            /* Policy Session */
            else if (TPM2_IS_POLICY_SESSION(session->sessionHandle)) {
                if (session->policyPass != 0U) {
                    /* the password follows the session key */
                    int keySz = (session->noSessionKey != 0U) ? 0 :
                        TPM2_GetHashDigestSize(session->authHash);
                    if ((int)session->auth.size > keySz) {
                        packet->pos += (int)session->auth.size - keySz;
                    }
                }
                else if (session->policyAuth == 0U && session->auth.size > 0U) {
                    packet->pos += (int)session->auth.size;
                }
                else {
                    /* auth is always HMAC result */
                    packet->pos += TPM2_GetHashDigestSize(session->authHash);
                }
            }
            else {
                /* nothing to do */
            }
        }
        /* based on position difference places calculated size at marked U32 above */
        (void)TPM2_Packet_PlaceU32(packet, authTotalSzPos);
        st = TPM_ST_SESSIONS;
    }
    return st;
}

void TPM2_Packet_ParseAuth(TPM2_Packet* packet, TPMS_AUTH_RESPONSE* authRsp)
{
    UINT16 wireSize;

    if (authRsp == NULL) {
        return;
    }

    TPM2_Packet_ParseU16(packet, &wireSize);
    authRsp->nonce.size = wireSize;
    if (authRsp->nonce.size > sizeof(authRsp->nonce.buffer)) {
        authRsp->nonce.size = (UINT16)sizeof(authRsp->nonce.buffer);
    }
    TPM2_Packet_ParseBytes(packet, authRsp->nonce.buffer, authRsp->nonce.size);
    /* Skip any remaining bytes to keep packet position synchronized */
    if (wireSize > authRsp->nonce.size) {
        TPM2_Packet_ParseBytes(packet, NULL,
            (UINT32)wireSize - authRsp->nonce.size);
    }
    TPM2_Packet_ParseU8(packet, &authRsp->sessionAttributes);
    TPM2_Packet_ParseU16(packet, &wireSize);
    authRsp->hmac.size = wireSize;
    if (authRsp->hmac.size > sizeof(authRsp->hmac.buffer)) {
        authRsp->hmac.size = (UINT16)sizeof(authRsp->hmac.buffer);
    }
    TPM2_Packet_ParseBytes(packet, authRsp->hmac.buffer, authRsp->hmac.size);
    /* Skip any remaining bytes to keep packet position synchronized */
    if (wireSize > authRsp->hmac.size) {
        TPM2_Packet_ParseBytes(packet, NULL,
            (UINT32)wireSize - authRsp->hmac.size);
    }
}

void TPM2_Packet_AppendPCR(TPM2_Packet* packet, TPML_PCR_SELECTION* pcr)
{
    int i;
    UINT32 count = pcr->count;
    const UINT32 maxCount = HASH_COUNT;
    if (count > maxCount) {
        count = HASH_COUNT;
    }
    TPM2_Packet_AppendU32(packet, count);
    for (i=0; i<(int)count; i++) {
        UINT8 selectSz = pcr->pcrSelections[i].sizeofSelect;
        if (selectSz > sizeof(pcr->pcrSelections[i].pcrSelect)) {
            selectSz = PCR_SELECT_MAX;
        }
        TPM2_Packet_AppendU16(packet, pcr->pcrSelections[i].hash);
        TPM2_Packet_AppendU8(packet, selectSz);
        TPM2_Packet_AppendBytes(packet,
            pcr->pcrSelections[i].pcrSelect, selectSz);
    }
}
void TPM2_Packet_ParsePCR(TPM2_Packet* packet, TPML_PCR_SELECTION* pcr)
{
    int i;
    UINT32 wireCount;
    UINT32 loopCount;
    const UINT32 maxCount = HASH_COUNT;
    UINT32 parsedCount;
    UINT16 hash;
    UINT8 wireSizeofSelect;
    TPM2_Packet_ParseU32(packet, &wireCount);
    pcr->count = wireCount;
    if (pcr->count > maxCount) {
        pcr->count = HASH_COUNT;
    }
    /* Cap loop iterations against an attacker-controlled wireCount: bound by
     * HASH_COUNT (max legitimate selections) AND remaining packet bytes
     * (each entry is at least 3 bytes: U16 hash + U8 sizeofSelect). Without
     * this, a crafted wireCount of e.g. 0x7FFFFFFF would spin in no-op
     * Parse* calls and trigger fuzzer timeouts. */
    loopCount = wireCount;
    if (loopCount > maxCount) {
        loopCount = maxCount;
    }
    if (packet != NULL && packet->pos < packet->size) {
        int remaining = packet->size - packet->pos;
        UINT32 maxByRemaining = (UINT32)remaining / 3U;
        if (loopCount > maxByRemaining) {
            loopCount = maxByRemaining;
        }
    }
    else {
        loopCount = 0;
    }
    /* remaining/3 assumes a zero-length select, so it over-estimates how
     * many entries the wire actually carries; count what is really parsed */
    parsedCount = 0;
    for (i = 0; i < (int)loopCount; i++) {
        if (packet == NULL || packet->pos + 3 > packet->size) {
            break;
        }
        TPM2_Packet_ParseU16(packet, &hash);
        TPM2_Packet_ParseU8(packet, &wireSizeofSelect);
        if (i < (int)pcr->count) {
            pcr->pcrSelections[i].hash = hash;
            pcr->pcrSelections[i].sizeofSelect = wireSizeofSelect;
            if (wireSizeofSelect > sizeof(pcr->pcrSelections[i].pcrSelect)) {
                pcr->pcrSelections[i].sizeofSelect = PCR_SELECT_MAX;
            }
            TPM2_Packet_ParseBytes(packet,
                pcr->pcrSelections[i].pcrSelect,
                pcr->pcrSelections[i].sizeofSelect);
            /* Skip excess select bytes */
            if (wireSizeofSelect > pcr->pcrSelections[i].sizeofSelect) {
                TPM2_Packet_ParseBytes(packet, NULL,
                    (UINT32)wireSizeofSelect -
                    pcr->pcrSelections[i].sizeofSelect);
            }
        }
        else {
            /* Skip entire entry for overflow iterations */
            TPM2_Packet_ParseBytes(packet, NULL, wireSizeofSelect);
        }
        parsedCount++;
    }
    if (pcr->count > parsedCount) {
        pcr->count = parsedCount;
    }
    /* Skip remaining wire entries beyond the capped loop so packet->pos
     * stays synchronized with the wire format for subsequent parsing.
     * Break when the packet is exhausted to avoid spinning on an
     * attacker-controlled wireCount (same threat as the first loop). */
    for (; i < (int)wireCount; i++) {
        if (packet == NULL || packet->pos >= packet->size) {
            break;
        }
        TPM2_Packet_ParseU16(packet, &hash);
        TPM2_Packet_ParseU8(packet, &wireSizeofSelect);
        TPM2_Packet_ParseBytes(packet, NULL, wireSizeofSelect);
    }
    if (packet != NULL && (UINT32)i < wireCount) {
        packet->overflow = 1;
    }
}

void TPM2_Packet_AppendSymmetric(TPM2_Packet* packet,
    const TPMT_SYM_DEF* symmetric)
{
    TPM2_Packet_AppendU16(packet, symmetric->algorithm);
    switch (symmetric->algorithm) {
        case TPM_ALG_XOR:
            TPM2_Packet_AppendU16(packet, symmetric->keyBits.xorr);
            break;
        case TPM_ALG_AES:
            TPM2_Packet_AppendU16(packet, symmetric->keyBits.aes);
            TPM2_Packet_AppendU16(packet, symmetric->mode.aes);
            break;
        case TPM_ALG_NULL:
            break;
        default:
            TPM2_Packet_AppendU16(packet, symmetric->keyBits.sym);
            TPM2_Packet_AppendU16(packet, symmetric->mode.sym);
            break;
    }
}
void TPM2_Packet_ParseSymmetric(TPM2_Packet* packet, TPMT_SYM_DEF* symmetric)
{
    (void)XMEMSET(symmetric, 0, sizeof(TPMT_SYM_DEF));
    TPM2_Packet_ParseU16(packet, &symmetric->algorithm);
    switch (symmetric->algorithm) {
        case TPM_ALG_XOR:
            TPM2_Packet_ParseU16(packet, &symmetric->keyBits.xorr);
            break;
        case TPM_ALG_AES:
            TPM2_Packet_ParseU16(packet, &symmetric->keyBits.aes);
            TPM2_Packet_ParseU16(packet, &symmetric->mode.aes);
            break;
        case TPM_ALG_NULL:
            break;
        default:
            TPM2_Packet_ParseU16(packet, &symmetric->keyBits.sym);
            TPM2_Packet_ParseU16(packet, &symmetric->mode.sym);
            break;
    }
}

void TPM2_Packet_AppendEccScheme(TPM2_Packet* packet,
    const TPMT_SIG_SCHEME* scheme)
{
    TPM2_Packet_AppendU16(packet, scheme->scheme);
    if (scheme->scheme == TPM_ALG_ECDAA) {
        TPM2_Packet_AppendU16(packet, scheme->details.ecdaa.hashAlg);
        TPM2_Packet_AppendU16(packet, scheme->details.ecdaa.count);
    }
#ifdef WOLFTPM_PQC
    else if (scheme->scheme == TPM_ALG_MLDSA ||
             scheme->scheme == TPM_ALG_HASH_MLDSA) {
        /* ML-DSA scheme union arms are TPMS_EMPTY (TCG v185 errata): the
         * selector carries no trailing hash. */
    }
#endif
    else if (scheme->scheme != TPM_ALG_NULL) {
        TPM2_Packet_AppendU16(packet, scheme->details.any.hashAlg);
    }
    else {
        /* nothing to do */
    }
}
void TPM2_Packet_ParseEccScheme(TPM2_Packet* packet, TPMT_SIG_SCHEME* scheme)
{
    TPM2_Packet_ParseU16(packet, &scheme->scheme);
    if (scheme->scheme == TPM_ALG_ECDAA) {
        TPM2_Packet_ParseU16(packet, &scheme->details.ecdaa.hashAlg);
        TPM2_Packet_ParseU16(packet, &scheme->details.ecdaa.count);
    }
#ifdef WOLFTPM_PQC
    else if (scheme->scheme == TPM_ALG_MLDSA ||
             scheme->scheme == TPM_ALG_HASH_MLDSA) {
    }
#endif
    else if (scheme->scheme != TPM_ALG_NULL) {
        TPM2_Packet_ParseU16(packet, &scheme->details.any.hashAlg);
    }
    else {
        /* nothing to do */
    }
}

void TPM2_Packet_AppendRsaScheme(TPM2_Packet* packet,
    const TPMT_RSA_SCHEME* scheme)
{
    TPM2_Packet_AppendU16(packet, scheme->scheme);
    if (scheme->scheme != TPM_ALG_NULL &&
        scheme->scheme != TPM_ALG_RSAES) {
        TPM2_Packet_AppendU16(packet, scheme->details.anySig.hashAlg);
    }
}
void TPM2_Packet_ParseRsaScheme(TPM2_Packet* packet, TPMT_RSA_SCHEME* scheme)
{
    TPM2_Packet_ParseU16(packet, &scheme->scheme);
    if (scheme->scheme != TPM_ALG_NULL &&
        scheme->scheme != TPM_ALG_RSAES) {
        TPM2_Packet_ParseU16(packet, &scheme->details.anySig.hashAlg);
    }
}

void TPM2_Packet_AppendKeyedHashScheme(TPM2_Packet* packet,
    const TPMT_KEYEDHASH_SCHEME* scheme)
{
    TPM2_Packet_AppendU16(packet, scheme->scheme);
    if (scheme->scheme == TPM_ALG_HMAC) {
        TPM2_Packet_AppendU16(packet, scheme->details.hmac.hashAlg);
    }
    else if (scheme->scheme == TPM_ALG_XOR) {
        TPM2_Packet_AppendU16(packet, scheme->details.xorr.hashAlg);
        TPM2_Packet_AppendU16(packet, scheme->details.xorr.kdf);
    }
    else {
        /* nothing to do */
    }
}
void TPM2_Packet_ParseKeyedHashScheme(TPM2_Packet* packet, TPMT_KEYEDHASH_SCHEME* scheme)
{
    TPM2_Packet_ParseU16(packet, &scheme->scheme);
    if (scheme->scheme == TPM_ALG_HMAC) {
        TPM2_Packet_ParseU16(packet, &scheme->details.hmac.hashAlg);
    }
    else if (scheme->scheme == TPM_ALG_XOR) {
        TPM2_Packet_ParseU16(packet, &scheme->details.xorr.hashAlg);
        TPM2_Packet_ParseU16(packet, &scheme->details.xorr.kdf);
    }
    else {
        /* nothing to do */
    }
}

void TPM2_Packet_AppendKdfScheme(TPM2_Packet* packet,
    const TPMT_KDF_SCHEME* scheme)
{
    TPM2_Packet_AppendU16(packet, scheme->scheme);
    if (scheme->scheme != TPM_ALG_NULL) {
        TPM2_Packet_AppendU16(packet, scheme->details.any.hashAlg);
    }
}
void TPM2_Packet_ParseKdfScheme(TPM2_Packet* packet, TPMT_KDF_SCHEME* scheme)
{
    TPM2_Packet_ParseU16(packet, &scheme->scheme);
    if (scheme->scheme != TPM_ALG_NULL) {
        TPM2_Packet_ParseU16(packet, &scheme->details.any.hashAlg);
    }
}

void TPM2_Packet_AppendAsymScheme(TPM2_Packet* packet,
    const TPMT_ASYM_SCHEME* scheme)
{
    TPM2_Packet_AppendU16(packet, scheme->scheme);
    if (scheme->scheme != TPM_ALG_NULL &&
        scheme->scheme != TPM_ALG_RSAES) {
        TPM2_Packet_AppendU16(packet, scheme->details.anySig.hashAlg);
    }
}
void TPM2_Packet_ParseAsymScheme(TPM2_Packet* packet, TPMT_ASYM_SCHEME* scheme)
{
    TPM2_Packet_ParseU16(packet, &scheme->scheme);
    if (scheme->scheme != TPM_ALG_NULL &&
        scheme->scheme != TPM_ALG_RSAES) {
        TPM2_Packet_ParseU16(packet, &scheme->details.anySig.hashAlg);
    }
}

void TPM2_Packet_AppendEccPoint(TPM2_Packet* packet, TPMS_ECC_POINT* point)
{
    if (point->x.size > sizeof(point->x.buffer)) {
        point->x.size = (UINT16)sizeof(point->x.buffer);
    }
    TPM2_Packet_AppendU16(packet, point->x.size);
    TPM2_Packet_AppendBytes(packet, point->x.buffer, point->x.size);
    if (point->y.size > sizeof(point->y.buffer)) {
        point->y.size = (UINT16)sizeof(point->y.buffer);
    }
    TPM2_Packet_AppendU16(packet, point->y.size);
    TPM2_Packet_AppendBytes(packet, point->y.buffer, point->y.size);
}
void TPM2_Packet_ParseEccPoint(TPM2_Packet* packet, TPMS_ECC_POINT* point)
{
    UINT16 wireSize;

    if (point == NULL) {
#ifdef DEBUG_WOLFTPM
        printf("Error null argument passed to TPM2_Packet_ParseEccPoint()\n");
#endif
        return; /* help out static analysis */
    }

    TPM2_Packet_ParseU16(packet, &wireSize);
    point->x.size = wireSize;
    if (point->x.size > sizeof(point->x.buffer)) {
        point->x.size = (UINT16)sizeof(point->x.buffer);
    }
    TPM2_Packet_ParseBytes(packet, point->x.buffer, point->x.size);
    /* Skip any remaining bytes to keep packet position synchronized */
    if (wireSize > point->x.size) {
        TPM2_Packet_ParseBytes(packet, NULL,
            (UINT32)wireSize - point->x.size);
    }
    TPM2_Packet_ParseU16(packet, &wireSize);
    point->y.size = wireSize;
    if (point->y.size > sizeof(point->y.buffer)) {
        point->y.size = (UINT16)sizeof(point->y.buffer);
    }
    TPM2_Packet_ParseBytes(packet, point->y.buffer, point->y.size);
    /* Skip any remaining bytes to keep packet position synchronized */
    if (wireSize > point->y.size) {
        TPM2_Packet_ParseBytes(packet, NULL,
            (UINT32)wireSize - point->y.size);
    }
}

void TPM2_Packet_AppendPoint(TPM2_Packet* packet, TPM2B_ECC_POINT* point)
{
    int tmpSz = 0;

    TPM2_Packet_MarkU16(packet, &tmpSz);
    TPM2_Packet_AppendEccPoint(packet, &point->point);
    (void)TPM2_Packet_PlaceU16(packet, tmpSz);
}
void TPM2_Packet_ParsePoint(TPM2_Packet* packet, TPM2B_ECC_POINT* point)
{
    int pointStartPos;

    TPM2_Packet_ParseU16(packet, &point->size);
    pointStartPos = (packet != NULL) ? packet->pos : 0;
    /* Skip the inner ECC point parse when the outer size is zero. A
     * malformed blob with size=0 but nonzero inner x.size/y.size would
     * otherwise advance packet->pos and desync subsequent fields. */
    if (point->size > 0U) {
        TPM2_Packet_ParseEccPoint(packet, &point->point);
    }
    else {
        (void)XMEMSET(&point->point, 0, sizeof(point->point));
    }

    /* Resync packet position to end of declared outer size so inner
     * x.size / y.size disagreement can't desynchronize subsequent fields.
     * If the declared outer size runs past the buffer, clamp to packet end
     * so subsequent reads return an out-of-bounds sentinel rather than
     * leaving the position wherever the inner parses landed. */
    if (packet != NULL) {
        if (pointStartPos + (int)point->size <= packet->size) {
            packet->pos = pointStartPos + (int)point->size;
        }
        else {
            packet->pos = packet->size;
            packet->overflow = 1;
        }
    }
}

#ifdef WOLFTPM_NV_PUBLIC_2
/* The two public area forms differ only in the width of the attributes */
void TPM2_Packet_AppendNvPublic2(TPM2_Packet* packet,
    TPM2B_NV_PUBLIC_2* nvPublic)
{
    int tmpSz = 0;
    TPMS_NV_PUBLIC* pub = &nvPublic->nvPublic.publicArea.nvIndex;
    TPMS_NV_PUBLIC_EXP_ATTR* ext = &nvPublic->nvPublic.publicArea.externalNV;
    TPM2B_DIGEST* authPolicy = &pub->authPolicy;
    UINT16 dataSize = pub->dataSize;
    TPM_HT handleType = nvPublic->nvPublic.handleType;

    TPM2_Packet_MarkU16(packet, &tmpSz);
    TPM2_Packet_AppendU8(packet, handleType);
    if (handleType == TPM_HT_NV_INDEX || handleType == TPM_HT_PERMANENT_NV ||
            handleType == TPM_HT_EXTERNAL_NV) {
        /* nvIndex and nameAlg are at the same place in both forms */
        TPM2_Packet_AppendU32(packet, pub->nvIndex);
        TPM2_Packet_AppendU16(packet, pub->nameAlg);
        if (handleType == TPM_HT_EXTERNAL_NV) {
            TPM2_Packet_AppendU64(packet, ext->attributes);
            authPolicy = &ext->authPolicy;
            dataSize = ext->dataSize;
        }
        else {
            TPM2_Packet_AppendU32(packet, pub->attributes);
        }
        if (authPolicy->size > sizeof(authPolicy->buffer)) {
            authPolicy->size = (UINT16)sizeof(authPolicy->buffer);
        }
        TPM2_Packet_AppendU16(packet, authPolicy->size);
        TPM2_Packet_AppendBytes(packet, authPolicy->buffer, authPolicy->size);
        TPM2_Packet_AppendU16(packet, dataSize);
    }
    nvPublic->size = (UINT16)TPM2_Packet_PlaceU16(packet, tmpSz);
}
/* Fails with TPM_RC_SIZE unless the public area fills its declared size */
int TPM2_Packet_ParseNvPublic2(TPM2_Packet* packet,
    TPM2B_NV_PUBLIC_2* nvPublic)
{
    int rc = TPM_RC_SUCCESS;
    int endPos;
    int packetSz;
    TPMS_NV_PUBLIC* pub;
    TPMS_NV_PUBLIC_EXP_ATTR* ext;
    TPM2B_DIGEST* authPolicy;
    UINT16* dataSize;
    TPM_HT handleType = 0;

    if (packet == NULL || nvPublic == NULL) {
        return BAD_FUNC_ARG;
    }

    pub = &nvPublic->nvPublic.publicArea.nvIndex;
    ext = &nvPublic->nvPublic.publicArea.externalNV;
    authPolicy = &pub->authPolicy;
    dataSize = &pub->dataSize;

    nvPublic->size = 0;
    (void)XMEMSET(&nvPublic->nvPublic, 0, sizeof(nvPublic->nvPublic));
    TPM2_Packet_ParseU16(packet, &nvPublic->size);
    if (packet->overflow != 0U ||
            (int)nvPublic->size > packet->size - packet->pos) {
        packet->overflow = 1;
        nvPublic->size = 0;
        return TPM_RC_SIZE;
    }
    endPos = packet->pos + (int)nvPublic->size;
    /* the fields are read from the declared size only */
    packetSz = packet->size;
    packet->size = endPos;

    if (nvPublic->size > 0U) {
        TPM2_Packet_ParseU8(packet, &handleType);
        nvPublic->nvPublic.handleType = handleType;
    }
    if (handleType == TPM_HT_NV_INDEX || handleType == TPM_HT_PERMANENT_NV ||
            handleType == TPM_HT_EXTERNAL_NV) {
        TPM2_Packet_ParseU32(packet, &pub->nvIndex);
        TPM2_Packet_ParseU16(packet, &pub->nameAlg);
        if (handleType == TPM_HT_EXTERNAL_NV) {
            TPM2_Packet_ParseU64(packet, &ext->attributes);
            authPolicy = &ext->authPolicy;
            dataSize = &ext->dataSize;
        }
        else {
            TPM2_Packet_ParseU32(packet, &pub->attributes);
        }
        rc = TPM2_Packet_ParseU16BufStrict(packet, &authPolicy->size,
            authPolicy->buffer, (UINT16)sizeof(authPolicy->buffer));
        TPM2_Packet_ParseU16(packet, dataSize);
        if (rc == TPM_RC_SUCCESS &&
                (packet->overflow != 0U || packet->pos != endPos)) {
            rc = TPM_RC_SIZE;
        }
    }

    /* the Name follows the declared size, whatever the selector was */
    packet->size = packetSz;
    packet->pos = endPos;
    if (rc != TPM_RC_SUCCESS) {
        packet->overflow = 1;
        nvPublic->size = 0;
        (void)XMEMSET(&nvPublic->nvPublic, 0, sizeof(nvPublic->nvPublic));
    }
    return rc;
}
#endif /* WOLFTPM_NV_PUBLIC_2 */

void TPM2_Packet_AppendSensitive(TPM2_Packet* packet, TPM2B_SENSITIVE* sensitive)
{
    int tmpSz = 0;
    TPMU_SENSITIVE_COMPOSITE* sens = &sensitive->sensitiveArea.sensitive;

    TPM2_Packet_MarkU16(packet, &tmpSz);

    TPM2_Packet_AppendU16(packet, sensitive->sensitiveArea.sensitiveType);

    TPM2_Packet_AppendU16(packet, sensitive->sensitiveArea.authValue.size);
    TPM2_Packet_AppendBytes(packet, sensitive->sensitiveArea.authValue.buffer,
        sensitive->sensitiveArea.authValue.size);

    TPM2_Packet_AppendU16(packet, sensitive->sensitiveArea.seedValue.size);
    TPM2_Packet_AppendBytes(packet, sensitive->sensitiveArea.seedValue.buffer,
        sensitive->sensitiveArea.seedValue.size);

    switch (sensitive->sensitiveArea.sensitiveType) {
    case TPM_ALG_RSA:
        if (sens->rsa.size > sizeof(sens->rsa.buffer)) {
            sens->rsa.size = (UINT16)sizeof(sens->rsa.buffer);
        }
        TPM2_Packet_AppendU16(packet, sens->rsa.size);
        TPM2_Packet_AppendBytes(packet, sens->rsa.buffer, sens->rsa.size);
        break;
    case TPM_ALG_ECC:
        if (sens->ecc.size > sizeof(sens->ecc.buffer)) {
            sens->ecc.size = (UINT16)sizeof(sens->ecc.buffer);
        }
        TPM2_Packet_AppendU16(packet, sens->ecc.size);
        TPM2_Packet_AppendBytes(packet, sens->ecc.buffer, sens->ecc.size);
        break;
    case TPM_ALG_KEYEDHASH:
        if (sens->bits.size > sizeof(sens->bits.buffer)) {
            sens->bits.size = (UINT16)sizeof(sens->bits.buffer);
        }
        TPM2_Packet_AppendU16(packet, sens->bits.size);
        TPM2_Packet_AppendBytes(packet, sens->bits.buffer, sens->bits.size);
        break;
    case TPM_ALG_SYMCIPHER:
        if (sens->sym.size > sizeof(sens->sym.buffer)) {
            sens->sym.size = (UINT16)sizeof(sens->sym.buffer);
        }
        TPM2_Packet_AppendU16(packet, sens->sym.size);
        TPM2_Packet_AppendBytes(packet, sens->sym.buffer, sens->sym.size);
        break;
#ifdef WOLFTPM_MLDSA
    case TPM_ALG_MLDSA:
    case TPM_ALG_HASH_MLDSA:
        if (sens->mldsa.size > sizeof(sens->mldsa.buffer)) {
            sens->mldsa.size = (UINT16)sizeof(sens->mldsa.buffer);
        }
        TPM2_Packet_AppendU16(packet, sens->mldsa.size);
        TPM2_Packet_AppendBytes(packet, sens->mldsa.buffer, sens->mldsa.size);
        break;
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
    case TPM_ALG_MLKEM:
        if (sens->mlkem.size > sizeof(sens->mlkem.buffer)) {
            sens->mlkem.size = (UINT16)sizeof(sens->mlkem.buffer);
        }
        TPM2_Packet_AppendU16(packet, sens->mlkem.size);
        TPM2_Packet_AppendBytes(packet, sens->mlkem.buffer, sens->mlkem.size);
        break;
#endif /* WOLFTPM_MLKEM */
    default:
        /* no other value is handled */
        break;
    }

    (void)TPM2_Packet_PlaceU16(packet, tmpSz);
}

void TPM2_Packet_ParseSensitive(TPM2_Packet* packet, TPM2B_SENSITIVE* sensitive)
{
    TPMU_SENSITIVE_COMPOSITE* sens = &sensitive->sensitiveArea.sensitive;
    int sensStartPos;
    int sensEndPos = 0;
    int packetSize = 0;

    TPM2_Packet_ParseU16(packet, &sensitive->size);
    if (sensitive->size == 0U) {
        (void)XMEMSET(&sensitive->sensitiveArea, 0,
            sizeof(sensitive->sensitiveArea));
        return;
    }
    sensStartPos = (packet != NULL) ? packet->pos : 0;
    if (packet != NULL) {
        packetSize = packet->size;
        sensEndPos = packetSize;
        if (sensStartPos <= packetSize &&
                (int)sensitive->size <= packetSize - sensStartPos) {
            sensEndPos = sensStartPos + (int)sensitive->size;
        }
        else {
            packet->overflow = 1;
        }
        packet->size = sensEndPos;
    }

    TPM2_Packet_ParseU16(packet, &sensitive->sensitiveArea.sensitiveType);

    TPM2_Packet_ParseU16Buf(packet, &sensitive->sensitiveArea.authValue.size,
        sensitive->sensitiveArea.authValue.buffer,
        (UINT16)sizeof(sensitive->sensitiveArea.authValue.buffer));

    TPM2_Packet_ParseU16Buf(packet, &sensitive->sensitiveArea.seedValue.size,
        sensitive->sensitiveArea.seedValue.buffer,
        (UINT16)sizeof(sensitive->sensitiveArea.seedValue.buffer));

    switch (sensitive->sensitiveArea.sensitiveType) {
    case TPM_ALG_RSA:
        TPM2_Packet_ParseU16Buf(packet, &sens->rsa.size,
            sens->rsa.buffer, (UINT16)sizeof(sens->rsa.buffer));
        break;
    case TPM_ALG_ECC:
        TPM2_Packet_ParseU16Buf(packet, &sens->ecc.size,
            sens->ecc.buffer, (UINT16)sizeof(sens->ecc.buffer));
        break;
    case TPM_ALG_KEYEDHASH:
        TPM2_Packet_ParseU16Buf(packet, &sens->bits.size,
            sens->bits.buffer, (UINT16)sizeof(sens->bits.buffer));
        break;
    case TPM_ALG_SYMCIPHER:
        TPM2_Packet_ParseU16Buf(packet, &sens->sym.size,
            sens->sym.buffer, (UINT16)sizeof(sens->sym.buffer));
        break;
#ifdef WOLFTPM_MLDSA
    case TPM_ALG_MLDSA:
    case TPM_ALG_HASH_MLDSA:
        /* Mirror the AppendSensitive arms above so PQC TPM2B_SENSITIVE
         * round-trips correctly. The append side stores the ML-DSA seed
         * (xi) in the .mldsa arm; HASH_MLDSA shares the same arm because
         * the wire layout is identical (TPM2B_PRIVATE_VENDOR_SPECIFIC
         * bounded by MAX_MLDSA_PRIV_SEED_SIZE). */
        TPM2_Packet_ParseU16Buf(packet, &sens->mldsa.size,
            sens->mldsa.buffer, (UINT16)sizeof(sens->mldsa.buffer));
        break;
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
    case TPM_ALG_MLKEM:
        TPM2_Packet_ParseU16Buf(packet, &sens->mlkem.size,
            sens->mlkem.buffer, (UINT16)sizeof(sens->mlkem.buffer));
        break;
#endif /* WOLFTPM_MLKEM */
    default:
        /* Unknown sensitiveType — skip composite to keep packet position
         * synchronized with the declared outer size */
        break;
    }

    if (packet != NULL) {
        packet->size = packetSize;
        packet->pos = sensEndPos;
    }
}

void TPM2_Packet_AppendSensitiveCreate(TPM2_Packet* packet, TPM2B_SENSITIVE_CREATE* sensitive)
{
    int tmpSz = 0;

    TPM2_Packet_MarkU16(packet, &tmpSz);

    TPM2_Packet_AppendU16(packet, sensitive->sensitive.userAuth.size);
    TPM2_Packet_AppendBytes(packet, sensitive->sensitive.userAuth.buffer,
        sensitive->sensitive.userAuth.size);
    TPM2_Packet_AppendU16(packet, sensitive->sensitive.data.size);
    TPM2_Packet_AppendBytes(packet, sensitive->sensitive.data.buffer,
        sensitive->sensitive.data.size);

    (void)TPM2_Packet_PlaceU16(packet, tmpSz);
}

/* Parse TPM2B_SENSITIVE_CREATE (userAuth + optional data).
 * Used by Create, CreateLoaded, CreatePrimary.
 * If sensData is NULL, the data portion is skipped (CreatePrimary). */
#ifdef WOLFTPM_FWTPM
TPM_RC TPM2_Packet_ParseSensitiveCreate(TPM2_Packet* packet, int maxSize,
    TPM2B_AUTH* userAuth, byte* sensData, int sensDataBufSz,
    UINT16* sensDataSize)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 inSensSize;
    UINT16 dataSz = 0;
    int sensStartPos;

    if (packet == NULL || userAuth == NULL) {
        return BAD_FUNC_ARG;
    }
    if (packet->pos + 2 > maxSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(packet, &inSensSize);
        sensStartPos = packet->pos;
        /* Validate outer TPM2B size fits within remaining command */
        if (inSensSize > 0 &&
            packet->pos + inSensSize > maxSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        (void)XMEMSET(userAuth, 0, sizeof(*userAuth));
        if (rc == 0 && packet->pos + 2 > maxSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(packet, &userAuth->size);
        if (userAuth->size > sizeof(userAuth->buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && userAuth->size > 0) {
        if (packet->pos + userAuth->size > maxSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(packet, userAuth->buffer, userAuth->size);
        }
    }
    /* data (TPM2B_SENSITIVE_DATA) */
    if (rc == 0) {
        if (packet->pos + 2 > maxSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(packet, &dataSz);
        if (sensData != NULL) {
            if (dataSz > (UINT16)sensDataBufSz) {
                rc = TPM_RC_SIZE;
            }
        }
    }
    if (rc == 0 && dataSz > 0) {
        if (packet->pos + dataSz > maxSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            if (sensData != NULL) {
                TPM2_Packet_ParseBytes(packet, sensData, dataSz);
            }
            else {
                packet->pos += dataSz; /* skip */
            }
        }
    }
    if (rc == 0 && sensDataSize != NULL) {
        *sensDataSize = dataSz;
    }
    /* Ensure packet pos is aligned to end of TPM2B_SENSITIVE_CREATE, even if
     * inner fields didn't consume all bytes (prevents desync on malformed input).
     * Inner fields that overrun the declared size are rejected so the
     * following inPublic always starts at the declared boundary. */
    if (rc == 0) {
        int expectedEnd = sensStartPos + (int)inSensSize;
        if (packet->pos > expectedEnd) {
            rc = TPM_RC_SIZE;
        }
        else if (packet->pos < expectedEnd && expectedEnd <= maxSize) {
            packet->pos = expectedEnd;
        }
        else {
            /* nothing to do */
        }
    }
    return rc;
}
#endif /* WOLFTPM_FWTPM */

void TPM2_Packet_AppendPublicParms(TPM2_Packet* packet, TPMI_ALG_PUBLIC type,
    const TPMU_PUBLIC_PARMS* parameters)
{
    switch (type) {
        case TPM_ALG_KEYEDHASH:
            TPM2_Packet_AppendKeyedHashScheme(packet, &parameters->keyedHashDetail.scheme);
            break;
        case TPM_ALG_SYMCIPHER:
            TPM2_Packet_AppendSymmetric(packet,
                (const TPMT_SYM_DEF*)&parameters->symDetail.sym);
            break;
        case TPM_ALG_RSA:
            TPM2_Packet_AppendSymmetric(packet, &parameters->rsaDetail.symmetric);
            TPM2_Packet_AppendRsaScheme(packet, &parameters->rsaDetail.scheme);
            TPM2_Packet_AppendU16(packet, parameters->rsaDetail.keyBits);
            TPM2_Packet_AppendU32(packet, parameters->rsaDetail.exponent);
            break;
        case TPM_ALG_ECC:
            TPM2_Packet_AppendSymmetric(packet, &parameters->eccDetail.symmetric);
            TPM2_Packet_AppendEccScheme(packet, &parameters->eccDetail.scheme);
            TPM2_Packet_AppendU16(packet, parameters->eccDetail.curveID);
            TPM2_Packet_AppendKdfScheme(packet, &parameters->eccDetail.kdf);
            break;
#ifdef WOLFTPM_MLDSA
        case TPM_ALG_MLDSA:
            TPM2_Packet_AppendU16(packet, parameters->mldsaDetail.parameterSet);
            TPM2_Packet_AppendU8(packet, parameters->mldsaDetail.allowExternalMu);
            break;
        case TPM_ALG_HASH_MLDSA:
            TPM2_Packet_AppendU16(packet, parameters->hash_mldsaDetail.parameterSet);
            TPM2_Packet_AppendU16(packet, parameters->hash_mldsaDetail.hashAlg);
            break;
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM:
            TPM2_Packet_AppendSymmetric(packet, &parameters->mlkemDetail.symmetric);
            TPM2_Packet_AppendU16(packet, parameters->mlkemDetail.parameterSet);
            break;
#endif /* WOLFTPM_MLKEM */
        default:
            TPM2_Packet_AppendSymmetric(packet, &parameters->asymDetail.symmetric);
            TPM2_Packet_AppendAsymScheme(packet, &parameters->asymDetail.scheme);
            break;
    }
}
void TPM2_Packet_ParsePublicParms(TPM2_Packet* packet, TPMI_ALG_PUBLIC type,
    TPMU_PUBLIC_PARMS* parameters)
{
    switch (type) {
        case TPM_ALG_KEYEDHASH:
            TPM2_Packet_ParseKeyedHashScheme(packet, &parameters->keyedHashDetail.scheme);
            break;
        case TPM_ALG_SYMCIPHER:
            TPM2_Packet_ParseSymmetric(packet,
                (TPMT_SYM_DEF*)&parameters->symDetail.sym);
            break;
        case TPM_ALG_RSA:
            TPM2_Packet_ParseSymmetric(packet, &parameters->rsaDetail.symmetric);
            TPM2_Packet_ParseRsaScheme(packet, &parameters->rsaDetail.scheme);
            TPM2_Packet_ParseU16(packet, &parameters->rsaDetail.keyBits);
            TPM2_Packet_ParseU32(packet, &parameters->rsaDetail.exponent);
            break;
        case TPM_ALG_ECC:
            TPM2_Packet_ParseSymmetric(packet, &parameters->eccDetail.symmetric);
            TPM2_Packet_ParseEccScheme(packet, &parameters->eccDetail.scheme);
            TPM2_Packet_ParseU16(packet, &parameters->eccDetail.curveID);
            TPM2_Packet_ParseKdfScheme(packet, &parameters->eccDetail.kdf);
            break;
#ifdef WOLFTPM_MLDSA
        case TPM_ALG_MLDSA:
            TPM2_Packet_ParseU16(packet, &parameters->mldsaDetail.parameterSet);
            TPM2_Packet_ParseU8(packet, (BYTE*)&parameters->mldsaDetail.allowExternalMu);
            break;
        case TPM_ALG_HASH_MLDSA:
            TPM2_Packet_ParseU16(packet, &parameters->hash_mldsaDetail.parameterSet);
            TPM2_Packet_ParseU16(packet, (UINT16*)&parameters->hash_mldsaDetail.hashAlg);
            break;
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM:
            TPM2_Packet_ParseSymmetric(packet, &parameters->mlkemDetail.symmetric);
            TPM2_Packet_ParseU16(packet, &parameters->mlkemDetail.parameterSet);
            break;
#endif /* WOLFTPM_MLKEM */
        default:
            TPM2_Packet_ParseSymmetric(packet, &parameters->asymDetail.symmetric);
            TPM2_Packet_ParseAsymScheme(packet, &parameters->asymDetail.scheme);
            break;
    }
}

void TPM2_Packet_AppendPublicArea(TPM2_Packet* packet, TPMT_PUBLIC* publicArea)
{
    TPM2_Packet_AppendU16(packet, publicArea->type);
    TPM2_Packet_AppendU16(packet, publicArea->nameAlg);
    TPM2_Packet_AppendU32(packet, publicArea->objectAttributes);
    if (publicArea->authPolicy.size > sizeof(publicArea->authPolicy.buffer)) {
        publicArea->authPolicy.size =
            (UINT16)sizeof(publicArea->authPolicy.buffer);
    }
    TPM2_Packet_AppendU16(packet, publicArea->authPolicy.size);
    TPM2_Packet_AppendBytes(packet, publicArea->authPolicy.buffer,
        publicArea->authPolicy.size);

    TPM2_Packet_AppendPublicParms(packet, publicArea->type,
        &publicArea->parameters);

    switch (publicArea->type) {
    case TPM_ALG_KEYEDHASH:
        if (publicArea->unique.keyedHash.size >
                sizeof(publicArea->unique.keyedHash.buffer)) {
            publicArea->unique.keyedHash.size =
                (UINT16)sizeof(publicArea->unique.keyedHash.buffer);
        }
        TPM2_Packet_AppendU16(packet, publicArea->unique.keyedHash.size);
        TPM2_Packet_AppendBytes(packet, publicArea->unique.keyedHash.buffer,
            publicArea->unique.keyedHash.size);
        break;
    case TPM_ALG_SYMCIPHER:
        if (publicArea->unique.sym.size >
                sizeof(publicArea->unique.sym.buffer)) {
            publicArea->unique.sym.size =
                (UINT16)sizeof(publicArea->unique.sym.buffer);
        }
        TPM2_Packet_AppendU16(packet, publicArea->unique.sym.size);
        TPM2_Packet_AppendBytes(packet, publicArea->unique.sym.buffer,
            publicArea->unique.sym.size);
        break;
    case TPM_ALG_RSA:
        if (publicArea->unique.rsa.size >
                sizeof(publicArea->unique.rsa.buffer)) {
            publicArea->unique.rsa.size =
                (UINT16)sizeof(publicArea->unique.rsa.buffer);
        }
        TPM2_Packet_AppendU16(packet, publicArea->unique.rsa.size);
        TPM2_Packet_AppendBytes(packet, publicArea->unique.rsa.buffer,
            publicArea->unique.rsa.size);
        break;
    case TPM_ALG_ECC:
        TPM2_Packet_AppendEccPoint(packet, &publicArea->unique.ecc);
        break;
#ifdef WOLFTPM_MLDSA
    case TPM_ALG_MLDSA:
    case TPM_ALG_HASH_MLDSA:
        if (publicArea->unique.mldsa.size >
                sizeof(publicArea->unique.mldsa.buffer)) {
            publicArea->unique.mldsa.size =
                (UINT16)sizeof(publicArea->unique.mldsa.buffer);
        }
        TPM2_Packet_AppendU16(packet, publicArea->unique.mldsa.size);
        TPM2_Packet_AppendBytes(packet, publicArea->unique.mldsa.buffer,
            publicArea->unique.mldsa.size);
        break;
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
    case TPM_ALG_MLKEM:
        if (publicArea->unique.mlkem.size >
                sizeof(publicArea->unique.mlkem.buffer)) {
            publicArea->unique.mlkem.size =
                (UINT16)sizeof(publicArea->unique.mlkem.buffer);
        }
        TPM2_Packet_AppendU16(packet, publicArea->unique.mlkem.size);
        TPM2_Packet_AppendBytes(packet, publicArea->unique.mlkem.buffer,
            publicArea->unique.mlkem.size);
        break;
#endif /* WOLFTPM_MLKEM */
    default:
        /* TPMS_DERIVE derive; ? */
        break;
    }
}
/* Serializes pub into packet and writes the encoded size back to pub->size
 * as a side effect. Callers (TPM2_AppendPublic, wolfTPM2_GetKeyBlobAsBuffer)
 * rely on this side effect to determine the serialized public-area size. */
void TPM2_Packet_AppendPublic(TPM2_Packet* packet, TPM2B_PUBLIC* pub)
{
    int tmpSz = 0;

    TPM2_Packet_MarkU16(packet, &tmpSz);
    TPM2_Packet_AppendPublicArea(packet, &pub->publicArea);
    pub->size = (UINT16)TPM2_Packet_PlaceU16(packet, tmpSz);
}
void TPM2_Packet_ParsePublic(TPM2_Packet* packet, TPM2B_PUBLIC* pub)
{
    int pubStartPos;

    TPM2_Packet_ParseU16(packet, &pub->size);
    pubStartPos = (packet != NULL) ? packet->pos : 0;
    if (pub->size == 0U) {
        (void)XMEMSET(&pub->publicArea, 0, sizeof(pub->publicArea));
    }
    if (pub->size > 0U) {
        TPM2_Packet_ParseU16(packet, &pub->publicArea.type);
        TPM2_Packet_ParseU16(packet, &pub->publicArea.nameAlg);
        TPM2_Packet_ParseU32(packet, &pub->publicArea.objectAttributes);
        TPM2_Packet_ParseU16Buf(packet, &pub->publicArea.authPolicy.size,
            pub->publicArea.authPolicy.buffer,
            (UINT16)sizeof(pub->publicArea.authPolicy.buffer));

        TPM2_Packet_ParsePublicParms(packet, pub->publicArea.type,
            &pub->publicArea.parameters);

        switch (pub->publicArea.type) {
        case TPM_ALG_KEYEDHASH:
            TPM2_Packet_ParseU16Buf(packet,
                &pub->publicArea.unique.keyedHash.size,
                pub->publicArea.unique.keyedHash.buffer,
                (UINT16)sizeof(pub->publicArea.unique.keyedHash.buffer));
            break;
        case TPM_ALG_SYMCIPHER:
            TPM2_Packet_ParseU16Buf(packet,
                &pub->publicArea.unique.sym.size,
                pub->publicArea.unique.sym.buffer,
                (UINT16)sizeof(pub->publicArea.unique.sym.buffer));
            break;
        case TPM_ALG_RSA:
            TPM2_Packet_ParseU16Buf(packet,
                &pub->publicArea.unique.rsa.size,
                pub->publicArea.unique.rsa.buffer,
                (UINT16)sizeof(pub->publicArea.unique.rsa.buffer));
            break;
        case TPM_ALG_ECC:
            TPM2_Packet_ParseEccPoint(packet, &pub->publicArea.unique.ecc);
            break;
#ifdef WOLFTPM_MLDSA
        case TPM_ALG_MLDSA:
        case TPM_ALG_HASH_MLDSA:
        {
            UINT16 wireSize;
            TPM2_Packet_ParseU16(packet, &wireSize);
            pub->publicArea.unique.mldsa.size = wireSize;
            if (pub->publicArea.unique.mldsa.size >
                    (UINT16)MAX_MLDSA_PUB_SIZE) {
                pub->publicArea.unique.mldsa.size = MAX_MLDSA_PUB_SIZE;
            }
            TPM2_Packet_ParseBytes(packet, pub->publicArea.unique.mldsa.buffer,
                pub->publicArea.unique.mldsa.size);
            /* Skip remaining bytes to keep packet position synchronized */
            if (wireSize > pub->publicArea.unique.mldsa.size) {
                TPM2_Packet_ParseBytes(packet, NULL,
                    (UINT32)wireSize - pub->publicArea.unique.mldsa.size);
            }
            break;
        }
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM:
        {
            UINT16 wireSize;
            TPM2_Packet_ParseU16(packet, &wireSize);
            pub->publicArea.unique.mlkem.size = wireSize;
            if (pub->publicArea.unique.mlkem.size >
                    (UINT16)MAX_MLKEM_PUB_SIZE) {
                pub->publicArea.unique.mlkem.size = MAX_MLKEM_PUB_SIZE;
            }
            TPM2_Packet_ParseBytes(packet, pub->publicArea.unique.mlkem.buffer,
                pub->publicArea.unique.mlkem.size);
            /* Skip remaining bytes to keep packet position synchronized */
            if (wireSize > pub->publicArea.unique.mlkem.size) {
                TPM2_Packet_ParseBytes(packet, NULL,
                    (UINT32)wireSize - pub->publicArea.unique.mlkem.size);
            }
            break;
        }
#endif /* WOLFTPM_MLKEM */
        default:
            /* TPMS_DERIVE derive; ? */
            break;
        }

        /* Resync packet position to end of declared outer size so inner
         * parses can't cause field drift if declared size and actual
         * inner consumption disagree. If the declared outer size runs
         * past the buffer, clamp to packet end so subsequent reads
         * return an out-of-bounds sentinel. */
        if (packet != NULL) {
            if (pubStartPos + (int)pub->size <= packet->size) {
                packet->pos = pubStartPos + (int)pub->size;
            }
            else {
                packet->pos = packet->size;
                packet->overflow = 1;
            }
        }
    }
}

void TPM2_Packet_AppendSignature(TPM2_Packet* packet, TPMT_SIGNATURE* sig)
{
    int digestSz;

    TPM2_Packet_AppendU16(packet, sig->sigAlg);

    switch (sig->sigAlg) {
    case TPM_ALG_ECDSA:
    case TPM_ALG_ECDAA:
    case TPM_ALG_ECSCHNORR:
    case TPM_ALG_SM2:
        TPM2_Packet_AppendU16(packet, sig->signature.ecdsa.hash);

        TPM2_Packet_AppendU16(packet, sig->signature.ecdsa.signatureR.size);
        TPM2_Packet_AppendBytes(packet, sig->signature.ecdsa.signatureR.buffer,
            sig->signature.ecdsa.signatureR.size);

        TPM2_Packet_AppendU16(packet, sig->signature.ecdsa.signatureS.size);
        TPM2_Packet_AppendBytes(packet, sig->signature.ecdsa.signatureS.buffer,
            sig->signature.ecdsa.signatureS.size);
        break;
    case TPM_ALG_RSASSA:
    case TPM_ALG_RSAPSS:
        TPM2_Packet_AppendU16(packet, sig->signature.rsassa.hash);

        TPM2_Packet_AppendU16(packet, sig->signature.rsassa.sig.size);
        TPM2_Packet_AppendBytes(packet, sig->signature.rsassa.sig.buffer,
            sig->signature.rsassa.sig.size);
        break;
    case TPM_ALG_HMAC:
        TPM2_Packet_AppendU16(packet, sig->signature.hmac.hashAlg);
        digestSz = TPM2_GetHashDigestSize(sig->signature.hmac.hashAlg);
        TPM2_Packet_AppendBytes(packet, sig->signature.hmac.digest.H,
            (UINT32)digestSz);
        break;
    case TPM_ALG_NULL:
        /* Legitimate zero-payload signature - nothing to append. */
        break;
#ifdef WOLFTPM_MLDSA
    /* v185 rc4 Part 2 Sec.11.3.5 Table 217 note: Pure ML-DSA is a TPM2B
     * (size + bytes, no hash field); HashML-DSA is a TPMS (hash + size + bytes).
     * The union arms differ in type; the switch dispatches accordingly. */
    case TPM_ALG_MLDSA:
        TPM2_Packet_AppendU16(packet, sig->signature.mldsa.size);
        TPM2_Packet_AppendBytes(packet, sig->signature.mldsa.buffer,
            sig->signature.mldsa.size);
        break;
    case TPM_ALG_HASH_MLDSA:
        TPM2_Packet_AppendU16(packet, sig->signature.hash_mldsa.hash);
        TPM2_Packet_AppendU16(packet,
            sig->signature.hash_mldsa.signature.size);
        TPM2_Packet_AppendBytes(packet,
            sig->signature.hash_mldsa.signature.buffer,
            sig->signature.hash_mldsa.signature.size);
        break;
#endif /* WOLFTPM_MLDSA */
    default:
    #ifdef DEBUG_WOLFTPM
        printf("AppendSignature: unrecognized sigAlg 0x%x\n", sig->sigAlg);
    #endif
        /* an unknown algorithm appends nothing */
        break;
    }
}
void TPM2_Packet_ParseSignature(TPM2_Packet* packet, TPMT_SIGNATURE* sig)
{
    int digestSz;
    UINT16 wireSize;

    TPM2_Packet_ParseU16(packet, &sig->sigAlg);

    switch (sig->sigAlg) {
    case TPM_ALG_ECDSA:
    case TPM_ALG_ECDAA:
    case TPM_ALG_ECSCHNORR:
    case TPM_ALG_SM2:
        TPM2_Packet_ParseU16(packet, &sig->signature.ecdsa.hash);

        TPM2_Packet_ParseU16(packet, &wireSize);
        sig->signature.ecdsa.signatureR.size = wireSize;
        if (sig->signature.ecdsa.signatureR.size >
                sizeof(sig->signature.ecdsa.signatureR.buffer)) {
            sig->signature.ecdsa.signatureR.size =
                (UINT16)sizeof(sig->signature.ecdsa.signatureR.buffer);
        }
        TPM2_Packet_ParseBytes(packet, sig->signature.ecdsa.signatureR.buffer,
            sig->signature.ecdsa.signatureR.size);
        /* Skip any remaining bytes to keep packet position synchronized */
        if (wireSize > sig->signature.ecdsa.signatureR.size) {
            TPM2_Packet_ParseBytes(packet, NULL,
                (UINT32)wireSize - sig->signature.ecdsa.signatureR.size);
        }

        TPM2_Packet_ParseU16(packet, &wireSize);
        sig->signature.ecdsa.signatureS.size = wireSize;
        if (sig->signature.ecdsa.signatureS.size >
                sizeof(sig->signature.ecdsa.signatureS.buffer)) {
            sig->signature.ecdsa.signatureS.size =
                (UINT16)sizeof(sig->signature.ecdsa.signatureS.buffer);
        }
        TPM2_Packet_ParseBytes(packet, sig->signature.ecdsa.signatureS.buffer,
            sig->signature.ecdsa.signatureS.size);
        /* Skip any remaining bytes to keep packet position synchronized */
        if (wireSize > sig->signature.ecdsa.signatureS.size) {
            TPM2_Packet_ParseBytes(packet, NULL,
                (UINT32)wireSize - sig->signature.ecdsa.signatureS.size);
        }
        break;
    case TPM_ALG_RSASSA:
    case TPM_ALG_RSAPSS:
        TPM2_Packet_ParseU16(packet, &sig->signature.rsassa.hash);

        TPM2_Packet_ParseU16(packet, &wireSize);
        sig->signature.rsassa.sig.size = wireSize;
        if (sig->signature.rsassa.sig.size >
                sizeof(sig->signature.rsassa.sig.buffer)) {
            sig->signature.rsassa.sig.size =
                (UINT16)sizeof(sig->signature.rsassa.sig.buffer);
        }
        TPM2_Packet_ParseBytes(packet, sig->signature.rsassa.sig.buffer,
            sig->signature.rsassa.sig.size);
        /* Skip any remaining bytes to keep packet position synchronized */
        if (wireSize > sig->signature.rsassa.sig.size) {
            TPM2_Packet_ParseBytes(packet, NULL,
                (UINT32)wireSize - sig->signature.rsassa.sig.size);
        }
        break;
    case TPM_ALG_HMAC:
        TPM2_Packet_ParseU16(packet, &sig->signature.hmac.hashAlg);
        digestSz = TPM2_GetHashDigestSize(sig->signature.hmac.hashAlg);
        TPM2_Packet_ParseBytes(packet, sig->signature.hmac.digest.H,
            (UINT32)digestSz);
        break;
    case TPM_ALG_NULL:
        /* Legitimate zero-payload signature - nothing to consume. */
        break;
#ifdef WOLFTPM_MLDSA
    case TPM_ALG_MLDSA:
        /* Pure ML-DSA signature is a bare TPM2B: size + bytes, no hash. */
        TPM2_Packet_ParseU16(packet, &wireSize);
        sig->signature.mldsa.size = wireSize;
        if (sig->signature.mldsa.size >
                sizeof(sig->signature.mldsa.buffer)) {
            sig->signature.mldsa.size =
                (UINT16)sizeof(sig->signature.mldsa.buffer);
        }
        TPM2_Packet_ParseBytes(packet, sig->signature.mldsa.buffer,
            sig->signature.mldsa.size);
        /* Skip remaining bytes to keep packet position synchronized */
        if (wireSize > sig->signature.mldsa.size) {
            TPM2_Packet_ParseBytes(packet, NULL,
                (UINT32)wireSize - sig->signature.mldsa.size);
        }
        break;
    case TPM_ALG_HASH_MLDSA:
        /* HashML-DSA: hash alg + TPM2B signature. */
        TPM2_Packet_ParseU16(packet, &sig->signature.hash_mldsa.hash);
        TPM2_Packet_ParseU16(packet, &wireSize);
        sig->signature.hash_mldsa.signature.size = wireSize;
        if (sig->signature.hash_mldsa.signature.size >
                sizeof(sig->signature.hash_mldsa.signature.buffer)) {
            sig->signature.hash_mldsa.signature.size =
                (UINT16)sizeof(sig->signature.hash_mldsa.signature.buffer);
        }
        TPM2_Packet_ParseBytes(packet,
            sig->signature.hash_mldsa.signature.buffer,
            sig->signature.hash_mldsa.signature.size);
        if (wireSize > sig->signature.hash_mldsa.signature.size) {
            TPM2_Packet_ParseBytes(packet, NULL,
                (UINT32)wireSize - sig->signature.hash_mldsa.signature.size);
        }
        break;
#endif /* WOLFTPM_MLDSA */
    default:
    #ifdef DEBUG_WOLFTPM
        printf("ParseSignature: unrecognized sigAlg 0x%x\n", sig->sigAlg);
    #endif
        /* an unknown algorithm is not parsed */
        break;
    }
}

int TPM2_Packet_ParseAttest(TPM2_Packet* packet, TPMS_ATTEST* out)
{
    int rc = TPM_RC_SUCCESS;

    if (packet == NULL || out == NULL || packet->buf == NULL ||
        packet->pos < 0 || packet->size < 0 || packet->pos > packet->size) {
        return BAD_FUNC_ARG;
    }

    (void)XMEMSET(out, 0, sizeof(TPMS_ATTEST));

    TPM2_Packet_ParseU32(packet, &out->magic);
    if (packet->overflow != 0U) {
        return TPM_RC_SIZE;
    }
    if (out->magic != TPM_GENERATED_VALUE) {
    #ifdef DEBUG_WOLFTPM
        printf("Attestation magic invalid!\n");
    #endif
        return TPM_RC_VALUE;
    }

    TPM2_Packet_ParseU16(packet, &out->type);

    TPM2_Packet_ParseU16Buf(packet, &out->qualifiedSigner.size,
        out->qualifiedSigner.name,
        (UINT16)sizeof(out->qualifiedSigner.name));

    TPM2_Packet_ParseU16Buf(packet, &out->extraData.size,
        out->extraData.buffer,
        (UINT16)sizeof(out->extraData.buffer));

    TPM2_Packet_ParseU64(packet, &out->clockInfo.clock);
    TPM2_Packet_ParseU32(packet, &out->clockInfo.resetCount);
    TPM2_Packet_ParseU32(packet, &out->clockInfo.restartCount);
    TPM2_Packet_ParseU8(packet, &out->clockInfo.safe);

    TPM2_Packet_ParseU64(packet, &out->firmwareVersion);
    if (packet->overflow != 0U) {
        return TPM_RC_SIZE;
    }

    switch (out->type) {
        case TPM_ST_ATTEST_CERTIFY:
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.certify.name.size,
                out->attested.certify.name.name,
                (UINT16)sizeof(out->attested.certify.name.name));
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.certify.qualifiedName.size,
                out->attested.certify.qualifiedName.name,
                (UINT16)sizeof(out->attested.certify.qualifiedName.name));
            break;
        case TPM_ST_ATTEST_CREATION:
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.creation.objectName.size,
                out->attested.creation.objectName.name,
                (UINT16)sizeof(out->attested.creation.objectName.name));
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.creation.creationHash.size,
                out->attested.creation.creationHash.buffer,
                (UINT16)sizeof(out->attested.creation.creationHash.buffer));
            break;
        case TPM_ST_ATTEST_QUOTE:
            TPM2_Packet_ParsePCR(packet, &out->attested.quote.pcrSelect);
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.quote.pcrDigest.size,
                out->attested.quote.pcrDigest.buffer,
                (UINT16)sizeof(out->attested.quote.pcrDigest.buffer));
            break;
        case TPM_ST_ATTEST_COMMAND_AUDIT:
            TPM2_Packet_ParseU64(packet, &out->attested.commandAudit.auditCounter);
            TPM2_Packet_ParseU16(packet, &out->attested.commandAudit.digestAlg);
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.commandAudit.auditDigest.size,
                out->attested.commandAudit.auditDigest.buffer,
                (UINT16)sizeof(out->attested.commandAudit.auditDigest.buffer));
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.commandAudit.commandDigest.size,
                out->attested.commandAudit.commandDigest.buffer,
                (UINT16)sizeof(out->attested.commandAudit.commandDigest.buffer));
            break;
        case TPM_ST_ATTEST_SESSION_AUDIT:
            TPM2_Packet_ParseU8(packet, &out->attested.sessionAudit.exclusiveSession);
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.sessionAudit.sessionDigest.size,
                out->attested.sessionAudit.sessionDigest.buffer,
                (UINT16)sizeof(out->attested.sessionAudit.sessionDigest.buffer));
            break;
        case TPM_ST_ATTEST_TIME:
            TPM2_Packet_ParseU64(packet, &out->attested.time.time.time);
            TPM2_Packet_ParseU64(packet, &out->attested.time.time.clockInfo.clock);
            TPM2_Packet_ParseU32(packet, &out->attested.time.time.clockInfo.resetCount);
            TPM2_Packet_ParseU32(packet, &out->attested.time.time.clockInfo.restartCount);
            TPM2_Packet_ParseU8(packet, &out->attested.time.time.clockInfo.safe);
            TPM2_Packet_ParseU64(packet, &out->attested.time.firmwareVersion);
            break;
        case TPM_ST_ATTEST_NV:
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.nv.indexName.size,
                out->attested.nv.indexName.name,
                (UINT16)sizeof(out->attested.nv.indexName.name));
            TPM2_Packet_ParseU16(packet, &out->attested.nv.offset);
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.nv.nvContents.size,
                out->attested.nv.nvContents.buffer,
                (UINT16)sizeof(out->attested.nv.nvContents.buffer));
            break;
        case TPM_ST_ATTEST_NV_DIGEST:
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.nvDigest.indexName.size,
                out->attested.nvDigest.indexName.name,
                (UINT16)sizeof(out->attested.nvDigest.indexName.name));
            TPM2_Packet_ParseU16Buf(packet,
                &out->attested.nvDigest.nvDigest.size,
                out->attested.nvDigest.nvDigest.buffer,
                (UINT16)sizeof(out->attested.nvDigest.nvDigest.buffer));
            break;
        default:
            /* unknown attestation type */
        #ifdef DEBUG_WOLFTPM
            printf("Unknown attestation type: 0x%x\n", out->type);
        #endif
            rc = TPM_RC_VALUE;
            break;
    }
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

    if (packet->overflow != 0U || packet->pos != packet->size) {
        return TPM_RC_SIZE;
    }
    return TPM_RC_SUCCESS;
}

TPM_RC TPM2_Packet_Parse(TPM_RC rc, TPM2_Packet* packet)
{
    if (rc == TPM_RC_SUCCESS && packet != NULL) {
        UINT32 tmpRc;
        UINT32 respSz;
        packet->pos = 0; /* reset position */
        TPM2_Packet_ParseU16(packet, NULL);     /* tag */
        TPM2_Packet_ParseU32(packet, &respSz);  /* response size */
        TPM2_Packet_ParseU32(packet, &tmpRc);   /* response code */
        /* Reject a wire respSz that exceeds the physical buffer size
         * captured in packet->size at entry. Without this guard a
         * malicious or MITM responder could inflate respSz and cause
         * downstream parsers (bounded only by packet->size) to read
         * past the physical allocation. */
        if (respSz < (UINT32)TPM2_HEADER_SIZE ||
                respSz > (UINT32)packet->size) {
            return TPM_RC_SIZE;
        }
        packet->size = (int)respSz;
        rc = (TPM_RC)tmpRc;
    }
    return rc;
}

#ifndef WOLFTPM_NO_RETRY
int TPM2_Packet_RetryRestore(TPM_RC rc, int* retries, TPM2_Packet* packet,
    const byte* cmdHdr, int origSize)
{
    if (rc != TPM_RC_RETRY || retries == NULL || *retries <= 0 ||
            packet == NULL || packet->buf == NULL || cmdHdr == NULL) {
        return 0;
    }
    (*retries)--;
    /* A TPM_RC_RETRY response is header-only, so the command body survives;
     * restore the clobbered header and the buffer size for an identical resend */
    (void)XMEMCPY(packet->buf, cmdHdr, TPM2_HEADER_SIZE);
    packet->size = origSize;
    /* The command body is intact again, so any overflow flagged while parsing
     * the truncated retry response does not belong to the resend */
    packet->overflow = 0;
    return 1;
}
#endif /* !WOLFTPM_NO_RETRY */

int TPM2_Packet_Finalize(TPM2_Packet* packet, TPM_ST tag, TPM_CC cc)
{
    word32 cmdSz = (word32)packet->pos; /* get total packet size */
    packet->pos = 0; /* reset position to front */
    TPM2_Packet_AppendU16(packet, tag);    /* tag */
    TPM2_Packet_AppendU32(packet, cmdSz);  /* command size */
    TPM2_Packet_AppendU32(packet, cc);     /* command code */
    packet->pos = (int)cmdSz; /* restore total size */
    return (int)cmdSz;
}


/******************************************************************************/
/* --- END TPM Packet Assembly / Parsing -- */
/******************************************************************************/
