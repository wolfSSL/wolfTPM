/* tpm12.h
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

/* TPM 1.2 framed commands (WOLFTPM_V12). A TPM 1.2 command uses the same
 * 10 byte header as TPM 2.0 (tag, size, ordinal), so the TPM2_Packet helpers
 * and the TPM 2.0 transport carry it unchanged. */

#ifndef WOLFTPM_TPM12_H
#define WOLFTPM_TPM12_H

#include <wolftpm/tpm2.h>

#ifdef __cplusplus
    extern "C" {
#endif

#ifdef WOLFTPM_V12

#define TPM_TAG_RQU_COMMAND     0x00C1

/*!
    \ingroup TPM2_Proprietary
    \brief Sends a TPM 1.2 framed command without authorization and returns
    the response parameters that follow the response header.

    \return TPM_RC_SUCCESS: successful
    \return BAD_FUNC_ARG: check the provided arguments
    \return BUFFER_E: in does not fit the command buffer, or the response
            parameters do not fit in out
    \return other: the TPM 1.2 return code

    \param ordinal TPM 1.2 command ordinal
    \param in command parameters (can be NULL when inSz is 0)
    \param inSz size of in
    \param out buffer for the response parameters (can be NULL)
    \param outSz on input the size of out, on return the response
           parameter size, also when the response did not fit in out
           (can be NULL when out is NULL)
*/
WOLFTPM_API int TPM12_SendCommand(UINT32 ordinal, const byte* in, int inSz,
    byte* out, int* outSz);

/* Internal API: finalize a packet built by the caller as a TPM 1.2 command
 * and send it. The caller holds the lock. On return the packet is positioned
 * at the response parameters. */
struct TPM2_Packet;
WOLFTPM_LOCAL int TPM12_Packet_Send(TPM2_CTX* ctx, struct TPM2_Packet* packet,
    UINT32 ordinal);

#endif /* WOLFTPM_V12 */

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFTPM_TPM12_H */
