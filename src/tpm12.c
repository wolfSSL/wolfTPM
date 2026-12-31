/* tpm12.c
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
#include <wolftpm/tpm12.h>
#include <wolftpm/tpm2_packet.h>

#ifdef WOLFTPM_V12

int TPM12_Packet_Send(TPM2_CTX* ctx, struct TPM2_Packet* packet,
    UINT32 ordinal)
{
    (void)TPM2_Packet_Finalize(packet, TPM_TAG_RQU_COMMAND, ordinal);
    return TPM2_SendCommand(ctx, packet);
}

int TPM12_SendCommand(UINT32 ordinal, const byte* in, int inSz,
    byte* out, int* outSz)
{
    int rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM2_Packet packet;
    int respSz;

    if (ctx == NULL || inSz < 0 || (in == NULL && inSz > 0) ||
            (out != NULL && outSz == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (inSz > (int)sizeof(ctx->cmdBuf) - TPM2_HEADER_SIZE) {
        return BUFFER_E;
    }

    rc = TPM2_AcquireLock(ctx);
    if (rc == TPM_RC_SUCCESS) {
        TPM2_Packet_Init(ctx, &packet);
        TPM2_Packet_AppendBytes(&packet, in, (UINT32)inSz);

        rc = TPM12_Packet_Send(ctx, &packet, ordinal);
        if (rc == TPM_RC_SUCCESS) {
            respSz = packet.size - packet.pos;
            if (out != NULL) {
                if (respSz > *outSz) {
                    rc = BUFFER_E;
                }
                else {
                    TPM2_Packet_ParseBytes(&packet, out, (UINT32)respSz);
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

#endif /* WOLFTPM_V12 */
