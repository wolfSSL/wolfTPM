/* fwtpm_hvc_client.c
 *
 * Bare-metal client of the fwTPM in an EL2 monitor: the wolfTPM application
 * transport (WOLFTPM_USER_TRANSPORT) over the hypervisor calls of
 * wolftpm/fwtpm/fwtpm_hvc.h, for a bootloader running at EL1.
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2.h>
#include <wolftpm/fwtpm/fwtpm_hvc.h>

#if defined(WOLFTPM_USER_TRANSPORT) && defined(WOLFTPM_FWTPM_HVC_CLIENT)

#ifndef FWTPM_HVC_BUSY_RETRIES
#define FWTPM_HVC_BUSY_RETRIES  1000
#endif

#ifndef FWTPM_HVC_CALL
#ifndef __aarch64__
#error "The fwTPM HVC client needs AArch64 (or define FWTPM_HVC_CALL)"
#endif
#define FWTPM_HVC_CALL FWTPM_HVC_Call

/* One SMCCC call; x[0..3] carry the arguments in and the results out. */
static void FWTPM_HVC_Call(word64* x)
{
    register word64 x0 __asm__("x0") = x[0];
    register word64 x1 __asm__("x1") = x[1];
    register word64 x2 __asm__("x2") = x[2];
    register word64 x3 __asm__("x3") = x[3];

    __asm__ volatile("hvc #0"
        : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
        :
        : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
          "x14", "x15", "x16", "x17", "memory", "cc");
    x[0] = x0;
    x[1] = x1;
    x[2] = x2;
    x[3] = x3;
}
#endif /* !FWTPM_HVC_CALL */

int FWTPM_HVC_ClientIoCb(TPM2_CTX* ctx, const BYTE* cmd, UINT32 cmdSz,
    BYTE* rsp, UINT32 rspMax, UINT32* rspSz, void* userCtx)
{
    word64 x[4];
    int tries = 0;
    int rc = TPM_RC_FAILURE;

    (void)ctx;
    if (cmd == NULL || rsp == NULL || rspSz == NULL || userCtx == NULL ||
            ((size_t)userCtx & (FWTPM_HVC_BUF_ALIGN - 1)) != 0 ||
            cmdSz > FWTPM_HVC_BUF_SIZE)
        return BAD_FUNC_ARG;

    do {
        XMEMCPY(userCtx, cmd, cmdSz);
        x[0] = FWTPM_HVC_COMMAND;
        x[1] = (word64)(size_t)userCtx;
        x[2] = cmdSz;
        x[3] = 0;
        FWTPM_HVC_CALL(x);
        while (x[0] == FWTPM_HVC_PREEMPTED) {
            x[0] = FWTPM_HVC_RESUME;
            x[1] = 0;
            x[2] = 0;
            x[3] = 0;
            FWTPM_HVC_CALL(x);
        }
    } while ((int)x[0] == FWTPM_HVC_E_BUSY &&
             ++tries < FWTPM_HVC_BUSY_RETRIES);

    if (x[0] == 0 && x[1] <= FWTPM_HVC_BUF_SIZE && x[1] <= rspMax) {
        XMEMCPY(rsp, userCtx, (size_t)x[1]);
        *rspSz = (UINT32)x[1];
        rc = TPM_RC_SUCCESS;
    }
    TPM2_ForceZero(userCtx, FWTPM_HVC_BUF_SIZE);
    return rc;
}

#endif /* WOLFTPM_USER_TRANSPORT && WOLFTPM_FWTPM_HVC_CLIENT */
