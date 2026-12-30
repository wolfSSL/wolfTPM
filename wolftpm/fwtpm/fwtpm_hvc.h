/* fwtpm_hvc.h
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

/* fwTPM in an Arm hypervisor (EL2) monitor, reached by the EL1 operating
 * system with SMCCC hypervisor calls, and its NV kept in a sealed image the
 * operating system stores.
 *
 * The calls are SMCCC fast calls in the vendor specific hypervisor service
 * range; src/fwtpm/ports/hvc/linux/tpm_fwtpm_hvc.c carries the same numbers.
 *
 * FWTPM_HVC_INFO
 *   out: x0 = 0, x1 = FWTPM_HVC_MAGIC, x2 = interface version,
 *        x3 = largest command and response size in bytes
 * FWTPM_HVC_COMMAND
 *   in:  x1 = physical address of a buffer of FWTPM_HVC_BUF_SIZE bytes, 4 KB
 *             aligned, in one RAM range of the device tree below 4 GB; it
 *             holds the command
 *        x2 = command size in bytes
 *   out: x0 = 0 with the response in the buffer and x1 = response size,
 *        x0 = FWTPM_HVC_PREEMPTED, or a negative FWTPM_HVC_E_* value;
 *        x2 = NV generation, which changes whenever the NV journal does
 *        (in every result, errors included)
 * FWTPM_HVC_RESUME
 *   Continue a command that returned FWTPM_HVC_PREEMPTED. Same results as
 *   FWTPM_HVC_COMMAND.
 * FWTPM_HVC_NV_INFO (version 2)
 *   out: x0 = 0, x1 = FWTPM_HVC_NV_* flags,
 *        x2 = largest sealed NV image in bytes, 0 without persistent NV
 * FWTPM_HVC_NV_EXPORT (version 2)
 *   in:  x1 = physical address of a buffer, 4 KB aligned, in one RAM range
 *             below 4 GB
 *        x2 = buffer size in bytes
 *   out: x0 = 0 with the sealed NV image in the buffer, x1 = image size,
 *        x2 = NV generation it holds; FWTPM_HVC_E_INVALID with x1 = the size
 *        needed when the buffer is too small; can also be preempted. On an
 *        error x2 is the current NV generation.
 *   The operating system stores the image where the boot firmware loads it
 *   at the next boot. It is encrypted and authenticated by the monitor.
 *
 * A command is preempted when an interrupt for the caller's CPU arrives while
 * it runs: the monitor parks it and returns so the interrupt can be taken.
 * This only happens when the caller has interrupts enabled; a call made with
 * interrupts masked runs to completion.
 */

#ifndef _FWTPM_HVC_H_
#define _FWTPM_HVC_H_

#define FWTPM_HVC_INFO          0xC6005400U
#define FWTPM_HVC_COMMAND       0xC6005401U
#define FWTPM_HVC_RESUME        0xC6005402U
#define FWTPM_HVC_NV_EXPORT     0xC6005403U
#define FWTPM_HVC_NV_INFO       0xC6005404U

#define FWTPM_HVC_MAGIC         0x4D505457U /* "WTPM" */
#define FWTPM_HVC_VERSION       2
#define FWTPM_HVC_BUF_SIZE      8192
#define FWTPM_HVC_BUF_ALIGN     4096

#define FWTPM_HVC_PREEMPTED          1
#define FWTPM_HVC_E_NOT_SUPPORTED   (-1) /* SMCCC unknown function */
#define FWTPM_HVC_E_INVALID         (-2)
#define FWTPM_HVC_E_BUSY            (-3) /* another command is in progress */
#define FWTPM_HVC_E_FAILURE         (-4)

#define FWTPM_HVC_NV_PERSISTENT     0x1U /* NV survives a reboot */
#define FWTPM_HVC_NV_DEVICE_KEY     0x2U /* sealed with a device-unique key */

/* Sealed NV image. The fwTPM NV journal lives in monitor RAM and leaves it
 * only as an image sealed with AES-256-GCM under keys derived (HKDF-SHA256)
 * from a 32-byte root secret the port supplies:
 *
 *   off size
 *    0   8   magic "FWTPMNV1"
 *    8   4   version
 *   12   4   key source (port defined, nonzero)
 *   16   4   journal bytes sealed
 *   20   4   journal region size (FWTPM_NV_MAX_SIZE)
 *   24   8   generation
 *   32   8   lineage
 *   40   8   seed check
 *   48  12   GCM nonce
 *   60  16   GCM tag
 *   76   4   reserved
 *   80       ciphertext
 *   then a 16-byte tail: image length (4), 0 (4), "FWNVTAIL" (8)
 *
 * Bytes 0-47 are the GCM additional data. The tail lets a port find an image
 * appended to other data (for example an initramfs) from its end. The lineage
 * is a random ID chosen when the TPM gets new seeds and carried by every later
 * image; the seed check catches a TPM that started new seeds from a journal it
 * could not use, so that it gets a new lineage too. */
#define FWTPM_HVC_NV_HDR_SIZE       80
#define FWTPM_HVC_NV_TAIL_SIZE      16
#define FWTPM_HVC_NV_AAD_SIZE       48
#define FWTPM_HVC_NV_LINEAGE        32
#define FWTPM_HVC_NV_LINEAGE_SIZE   8
#define FWTPM_HVC_NV_SEEDCHK        40
#define FWTPM_HVC_NV_SEEDCHK_SIZE   8
#define FWTPM_HVC_NV_NONCE          48
#define FWTPM_HVC_NV_NONCE_SIZE     12
#define FWTPM_HVC_NV_TAG            60
#define FWTPM_HVC_NV_TAG_SIZE       16
#define FWTPM_HVC_NV_ROOT_SIZE      32

#define FWTPM_HVC_NV_FRESH          1   /* no image: new TPM seeds */
#define FWTPM_HVC_NV_E_FORMAT       (-20)
#define FWTPM_HVC_NV_E_KEY_SOURCE   (-21)
#define FWTPM_HVC_NV_E_AUTH         (-22)
#define FWTPM_HVC_NV_E_SIZE         (-23)
#define FWTPM_HVC_NV_E_RNG          (-24)

#ifdef WOLFTPM_FWTPM_HVC_CLIENT

#include <wolftpm/tpm2.h>

#ifdef WOLFTPM_USER_TRANSPORT

#ifdef __cplusplus
    extern "C" {
#endif

/* Bare-metal client: the ioCb of wolfTPM2_Init or TPM2_Init in a
 * WOLFTPM_USER_TRANSPORT build. userCtx is a buffer of FWTPM_HVC_BUF_SIZE
 * bytes, FWTPM_HVC_BUF_ALIGN aligned, in RAM below 4 GB that the caller maps
 * cacheable and at its physical address. */
WOLFTPM_API int FWTPM_HVC_ClientIoCb(TPM2_CTX* ctx, const BYTE* cmd,
    UINT32 cmdSz, BYTE* rsp, UINT32 rspMax, UINT32* rspSz, void* userCtx);

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFTPM_USER_TRANSPORT */
#endif /* WOLFTPM_FWTPM_HVC_CLIENT */

#if defined(WOLFTPM_FWTPM) && defined(WOLFTPM_FWTPM_HVC)

#include <wolftpm/fwtpm/fwtpm.h>
#include <wolftpm/fwtpm/fwtpm_nv.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* Largest sealed image. */
#define FWTPM_HVC_NV_EXPORT_MAX \
    (FWTPM_HVC_NV_HDR_SIZE + FWTPM_NV_MAX_SIZE + FWTPM_HVC_NV_TAIL_SIZE)

/* Derive the sealing and journal keys from a root secret. source is a nonzero
 * port-defined value stored in each image; an image of another source is
 * refused. domain names the port in the key derivation ("<domain> seal v1",
 * "<domain> journal v1"), so two ports never share keys. */
WOLFTPM_API int FWTPM_HVC_NvSetRoot(const byte* root, word32 source,
    const char* domain);

/* Fill in a HAL for FWTPM_NV_SetHAL: the journal in RAM. */
WOLFTPM_API void FWTPM_HVC_NvGetHAL(FWTPM_NV_HAL* hal);

/* Find an image that ends at buf + bufLen by its tail. Returns 0 with
 * *imgLen set, FWTPM_HVC_NV_FRESH when there is no tail, or
 * FWTPM_HVC_NV_E_FORMAT when the tail's length does not fit; BAD_FUNC_ARG
 * when imgLen is NULL. */
WOLFTPM_API int FWTPM_HVC_NvLocate(const byte* buf, word32 bufLen,
    word32* imgLen);

/* Unseal img into the journal, or with img NULL start a new TPM (new
 * lineage). Returns 0, FWTPM_HVC_NV_FRESH or a FWTPM_HVC_NV_E_* error; on an
 * error the journal is empty and the lineage is new, except that after
 * FWTPM_HVC_NV_E_RNG there is no new lineage. */
WOLFTPM_API int FWTPM_HVC_NvLoad(const byte* img, word32 imgLen);

/* After FWTPM_Init: check the seeds the TPM ended up with against the loaded
 * image. Returns 1 when they differ (a new lineage was started), 0 when they
 * match or the TPM is new, BAD_FUNC_ARG when ctx is NULL, or another negative
 * error. Every later export records the seeds ctx holds at that moment. */
WOLFTPM_API int FWTPM_HVC_NvBindSeeds(const FWTPM_CTX* ctx);

/* Seal the journal into out. FWTPM_HVC_NV_E_SIZE with *outSz the size needed
 * when outMax is too small; *gen is the generation sealed. BAD_FUNC_ARG when
 * any pointer is NULL. */
WOLFTPM_API int FWTPM_HVC_NvExport(byte* out, word32 outMax, word32* outSz,
    word64* gen);

/* The journal generation, incremented by every change. Safe to read from any
 * core. */
WOLFTPM_API word64 FWTPM_HVC_NvGeneration(void);

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFTPM_FWTPM && WOLFTPM_FWTPM_HVC */

#endif /* _FWTPM_HVC_H_ */
