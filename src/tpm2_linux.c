/* tpm2_linux.c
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

#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_LINUX_DEV_AUTODETECT)
#include <wolftpm/tpm2_linux.h>
#include <wolftpm/tpm2_packet.h>

#if defined(__UBOOT__)

#include <config.h>
#include <tpm-common.h>

/* import u-boot function helper to get device */
extern int tcg2_platform_get_tpm2(struct udevice **dev);

/* Use the U-Boot TPM device and TIS layer */
int TPM2_LINUX_SendCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    int rc;
    struct udevice *dev;
    size_t rspSz = 0;

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Command size: %d\n", packet->pos);
    TPM2_PrintBin(packet->buf, packet->pos);
#endif

    /* Get the TPM2 U-boot device */
    rc = tcg2_platform_get_tpm2(&dev);
    if (rc != 0 || dev == NULL) {
    #ifdef DEBUG_WOLFTPM
        printf("Failed to find TPM2 U-boot device: %d\n", rc);
    #endif
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        /* Transfer the device data using tpm_xfer */
        rspSz = packet->size;
        rc = tpm_xfer(dev, packet->buf, packet->pos, packet->buf, &rspSz);
        if (rc != 0) {
        #ifdef DEBUG_WOLFTPM
            printf("tpm_xfer failed with error: %d\n", rc);
        #endif
            rc = TPM_RC_FAILURE;
        }
        else {
            packet->size = (int)rspSz;
        }
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    if (rspSz > 0) {
        printf("Response size: %d\n", (int)rspSz);
        TPM2_PrintBin(packet->buf, rspSz);
    }
#endif

    (void)ctx;

    return rc;
}

#else /* __linux__ */

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>
#include <string.h>

/* TPM Device Path Configuration:
 * - /dev/tpmrm0: TPM resource manager (requires kernel 5.12+), preferred as it
 *                isolates and flushes per-connection transient objects/sessions
 * - /dev/tpm0: TPM raw device, no in-kernel resource management
 * The default prefers the resource manager and falls back to the raw device
 * when it is unavailable. Define WOLFTPM_USE_TPMRM for resource manager only,
 * or set TPM2_LINUX_DEV to pin a specific device.
 */
#ifndef TPM2_LINUX_DEV
#ifdef WOLFTPM_USE_TPMRM
    #define TPM2_LINUX_DEV "/dev/tpmrm0"
#else
    #define TPM2_LINUX_DEV "/dev/tpmrm0"
    #define TPM2_LINUX_DEV_FALLBACK "/dev/tpm0"
#endif
#endif

#ifndef TPM2_LINUX_DEV_POLL_TIMEOUT
#define TPM2_LINUX_DEV_POLL_TIMEOUT (-1) /* Infinite time for poll events */
#endif

/* Open a TPM device node that exec'd child processes do not inherit */
static int TPM2_LINUX_OpenDev(const char* devPath)
{
    int fd;
#ifdef O_CLOEXEC
    fd = open(devPath, O_RDWR | O_NONBLOCK | O_CLOEXEC);
#else
    int fdFlags;
    int savedErrno;

    fd = open(devPath, O_RDWR | O_NONBLOCK);
    if (fd >= 0) {
        fdFlags = fcntl(fd, F_GETFD);
        if (fdFlags >= 0) {
            fdFlags = fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC);
        }
        if (fdFlags < 0) {
            savedErrno = errno;
            (void)close(fd);
            errno = savedErrno;
            fd = -1;
        }
    }
#endif
    return fd;
}

/* Linux kernels older than v4.20 (before December 2018) do not support
 * partial reads. The only way to receive a complete response is to read
 * the maximum allowed TPM response from the kernel, which is 4K. And most
 * of the ARM systems use older kernels, such as the RPI that uses v4.12
 */

/* Talk to a TPM device exposed by the Linux tpm_tis driver */
int TPM2_LINUX_SendCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    int rc = TPM_RC_FAILURE;
    int rc_poll, nfds = 1; /* Polling single TPM dev file */
    struct pollfd fds;
    int rspSz = 0;
    int errPrimary = 0;
#ifdef TPM2_LINUX_DEV_FALLBACK
    int errFallback = 0;
#endif
#ifdef DEBUG_WOLFTPM
    const char* devName = TPM2_LINUX_DEV;
#endif

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Command size: %d\n", packet->pos);
    TPM2_PrintBin(packet->buf, packet->pos);
#endif

    if (ctx->fd < 0) {
        ctx->fd = TPM2_LINUX_OpenDev(TPM2_LINUX_DEV);
        if (ctx->fd < 0) {
            errPrimary = errno;
        }
#ifdef TPM2_LINUX_DEV_FALLBACK
        if (ctx->fd < 0) {
        #ifdef DEBUG_WOLFTPM
            devName = TPM2_LINUX_DEV_FALLBACK;
        #endif
            ctx->fd = TPM2_LINUX_OpenDev(TPM2_LINUX_DEV_FALLBACK);
            if (ctx->fd < 0) {
                errFallback = errno;
            }
        }
#endif
    }
    if (ctx->fd >= 0) {
        /* Send the TPM command */
        if (write(ctx->fd, packet->buf, (size_t)packet->pos) == packet->pos) {
            fds.fd = ctx->fd;
            fds.events = POLLIN;
            /* Wait for response to be available */
            rc_poll = poll(&fds, (nfds_t)nfds, TPM2_LINUX_DEV_POLL_TIMEOUT);
            if (rc_poll > 0 && ((word16)fds.revents & (word16)POLLIN) != 0U) {
                ssize_t ret = read(ctx->fd, packet->buf,
                    (size_t)packet->size);
                /* The caller parses the TPM_Packet for correctness */
                if (ret >= TPM2_HEADER_SIZE) {
                    /* Enough bytes for a TPM response */
                    rspSz = (int)ret;
                    packet->size = rspSz;
                    rc = TPM_RC_SUCCESS;
                }
                else {
                #ifdef DEBUG_WOLFTPM
                    if (ret == 0) {
                        printf("Received EOF from %s\n", devName);
                    }
                    else {
                        printf("Failed to read from %s (ret %zd):"
                            " errno %d = %s\n", devName, ret,
                            errno, strerror(errno));
                    }
                #endif
                    rc = TPM_RC_FAILURE;
                }
            }
            else {
            #ifdef DEBUG_WOLFTPM
                printf("Failed poll on %s: errno %d = %s\n",
                    devName, errno, strerror(errno));
            #endif
                rc = TPM_RC_FAILURE;
            }
        }
        else {
        #ifdef DEBUG_WOLFTPM
            printf("Failed write to %s: errno %d = %s\n",
                devName, errno, strerror(errno));
        #endif
            rc = TPM_RC_FAILURE;
        }
    }
    else if (ctx->fd == -1 && errPrimary == EACCES) {
        (void)printf("Permission denied on %s\n"
            "Use sudo or add tss group to user.\n", TPM2_LINUX_DEV);
    }
#ifdef TPM2_LINUX_DEV_FALLBACK
    else if (ctx->fd == -1 && errFallback == EACCES) {
        (void)printf("Permission denied on %s\n"
            "Use sudo or add tss group to user.\n", TPM2_LINUX_DEV_FALLBACK);
    }
#endif
    else {
    #ifdef DEBUG_WOLFTPM
        printf("Failed to open %s: errno %d = %s\n",
            devName, errno, strerror(errno));
    #endif
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    if (rspSz > 0) {
        printf("Response size: %d\n", (int)rspSz);
        TPM2_PrintBin(packet->buf, rspSz);
    }
#else
    (void)rspSz;
#endif
    return rc;
}
#endif /* __UBOOT__ __linux__ */

#ifdef WOLFTPM_LINUX_DEV_AUTODETECT
#include <wolftpm/tpm2_tis.h>

int TPM2_LINUX_TryOpen(TPM2_CTX* ctx)
{
    int errPrimary = 0;
#ifdef TPM2_LINUX_DEV_FALLBACK
    int errFallback = 0;
#endif

    /* Idempotent: callers may probe more than once (TPM2_Init_ex, then the
     * wrapper). Returning early keeps a second call from leaking the fd. */
    if (ctx->fd >= 0) {
        return TPM_RC_SUCCESS;
    }

    /* Honor the same overrides as TPM2_LINUX_SendCommand: TPM2_LINUX_DEV pins
     * a node, and WOLFTPM_USE_TPMRM leaves TPM2_LINUX_DEV_FALLBACK undefined
     * so the raw device is never tried. */
    ctx->fd = TPM2_LINUX_OpenDev(TPM2_LINUX_DEV);
    if (ctx->fd >= 0) {
    #ifdef DEBUG_WOLFTPM
        printf("Opened %s\n", TPM2_LINUX_DEV);
    #endif
        return TPM_RC_SUCCESS;
    }
    errPrimary = errno;

#ifdef TPM2_LINUX_DEV_FALLBACK
    ctx->fd = TPM2_LINUX_OpenDev(TPM2_LINUX_DEV_FALLBACK);
    if (ctx->fd >= 0) {
    #ifdef DEBUG_WOLFTPM
        printf("Opened %s\n", TPM2_LINUX_DEV_FALLBACK);
    #endif
        return TPM_RC_SUCCESS;
    }
    errFallback = errno;
#endif

    /* Distinguish "not available" from "permission denied", per node. Testing
     * a single errno would hide EACCES on one node behind ENOENT on the other
     * (a container that maps only /dev/tpmrm0 does exactly that), turning a
     * permissions problem into a misleading "device absent". The nodes can
     * differ in owner/group, so name the one that was actually refused. */
    if (errPrimary == EACCES) {
        (void)printf("Permission denied on %s\n"
            "Use sudo or add tss group to user.\n", TPM2_LINUX_DEV);
        return TPM_RC_FAILURE;
    }
#ifdef TPM2_LINUX_DEV_FALLBACK
    if (errFallback == EACCES) {
        (void)printf("Permission denied on %s\n"
            "Use sudo or add tss group to user.\n", TPM2_LINUX_DEV_FALLBACK);
        return TPM_RC_FAILURE;
    }
#endif

    /* ENOENT or other: device not present, caller should try SPI */
    return TPM_RC_INITIALIZE; /* sentinel: "not found, try next" */
}

int TPM2_LINUX_AUTODETECT_SendCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    if (ctx->fd >= 0) {
        return TPM2_LINUX_SendCommand(ctx, packet);
    }
    return TPM2_TIS_SendCommand(ctx, packet);
}
#endif /* WOLFTPM_LINUX_DEV_AUTODETECT */

#endif /* WOLFTPM_LINUX_DEV || WOLFTPM_LINUX_DEV_AUTODETECT */
