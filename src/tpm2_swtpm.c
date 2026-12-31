/* tpm2_swtpm.c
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



/**
 * This implements a subset of TPM TCP protocol as described in
 * "TPM-Rev-2.0-Part-4-Supporting-Routines-01.38-code"
 *
 * This is intended for testing with a simulator such as
 * http://ibmswtpm.sourceforge.net/ or
 * https://github.com/stefanberger/swtpm
 *
 * See docs/SWTPM.md
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_types.h>

#ifdef WOLFTPM_SWTPM
#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_swtpm.h>
#include <wolftpm/tpm2_packet.h>

#ifdef WOLFTPM_ZEPHYR
#include <zephyr/posix/unistd.h>
#include <zephyr/net/socket.h>
#elif defined(HAVE_UNISTD_H)
#include <unistd.h>
#endif
#include <errno.h>
#include <string.h>
#include <stdio.h>
#if !defined(WOLFTPM_ZEPHYR) && !defined(_WIN32)
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>
#endif
#if !defined(NO_GETENV) || defined(WOLFTPM_SWTPM_UART)
#include <stdlib.h> /* getenv / atoi */
#endif
#ifdef WOLFTPM_SWTPM_UART
#include <fcntl.h>
#include <termios.h>
#include <sys/stat.h>
#include <time.h>
#include <poll.h>
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
/* Cumulative wall-clock timeout for SwTpmReceive. Bounds the total wait for
 * a response, which can exceed one VTIME period (e.g. RSA key generation on
 * an MCU), and defends against trickle senders that repeatedly reset the
 * per-read VMIN/VTIME timer. */
#ifndef WOLFTPM_SWTPM_UART_RX_TIMEOUT_SECS
#define WOLFTPM_SWTPM_UART_RX_TIMEOUT_SECS 60
#endif
/* Per-read timeout in tenths of a second, used with VMIN=0 */
#ifndef WOLFTPM_SWTPM_UART_VTIME
#define WOLFTPM_SWTPM_UART_VTIME 200
#endif
#endif

#include <wolftpm/tpm2_socket.h>

#ifdef WOLFTPM_SWTPM_UART
    /* UART transport: HOST = device path, PORT = baud rate */
    #ifndef TPM2_SWTPM_HOST
        #ifdef __APPLE__
            #define TPM2_SWTPM_HOST "/dev/cu.usbmodem"
        #else
            #define TPM2_SWTPM_HOST "/dev/ttyACM0"
        #endif
    #endif
    #ifndef TPM2_SWTPM_PORT
        #define TPM2_SWTPM_PORT 115200
    #endif
#else
    /* Socket transport: HOST = hostname, PORT = TCP port */
    #ifndef TPM2_SWTPM_HOST
        #define TPM2_SWTPM_HOST "localhost"
    #endif
    #ifndef TPM2_SWTPM_PORT
        #define TPM2_SWTPM_PORT 2321
    #endif
#endif

#ifndef NO_GETENV
    /* Longest TPM2_SWTPM_HOST value accepted, including the terminator */
    #ifndef SWTPM_HOST_MAX_SZ
        #define SWTPM_HOST_MAX_SZ 256
    #endif
#endif

/* How the transport reaches its descriptor. Everywhere except Windows a
 * socket is a file descriptor and the ordinary calls work on it. A Winsock
 * SOCKET is not a CRT descriptor: read(), write() and close() do not accept
 * one, it is unsigned so a negative test never fires, and the invalid value
 * is INVALID_SOCKET rather than -1. UART mode really does use a descriptor,
 * so it keeps the POSIX calls on every platform. */
#if defined(_WIN32) && !defined(WOLFTPM_SWTPM_UART)
    typedef uintptr_t SWTPM_FD_T;
    #define SWTPM_FD_INVALID    ((uintptr_t)INVALID_SOCKET)
    #define SWTPM_FD_IS_VALID(fd) ((fd) != SWTPM_FD_INVALID)
    #define SWTPM_READ(fd, p, n)  recv((SOCKET)(fd), (p), (int)(n), 0)
    #define SWTPM_WRITE(fd, p, n) send((SOCKET)(fd), (p), (int)(n), 0)
    #define SWTPM_CLOSE(fd)       closesocket((SOCKET)(fd))
    /* Winsock does not set errno; a transfer that fails leaves whatever was
     * there before, so the retry decision has to come from Winsock. */
    #define SWTPM_SHOULD_RETRY()  (WSAGetLastError() == WSAEINTR)
#else
    typedef int SWTPM_FD_T;
    #define SWTPM_FD_INVALID    (-1)
    #define SWTPM_FD_IS_VALID(fd) ((fd) >= 0)
    #define SWTPM_READ(fd, p, n)  read((fd), (p), (n))
    #define SWTPM_WRITE(fd, p, n) write((fd), (p), (n))
    #define SWTPM_CLOSE(fd)       close(fd)
    #if defined(EWOULDBLOCK) && (!defined(EAGAIN) || EWOULDBLOCK != EAGAIN)
        #define SWTPM_SHOULD_RETRY() \
            (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
    #elif defined(EAGAIN)
        #define SWTPM_SHOULD_RETRY()  (errno == EINTR || errno == EAGAIN)
    #else
        #define SWTPM_SHOULD_RETRY()  (errno == EINTR)
    #endif
#endif

static TPM_RC SwTpmTransmit(TPM2_CTX* ctx, const void* buffer, ssize_t bufSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    ssize_t wrc = 0;
    const char* ptr;
    ssize_t remaining;

    if (ctx == NULL || !SWTPM_FD_IS_VALID(ctx->tcpCtx.fd) ||
            buffer == NULL || bufSz <= 0) {
        return BAD_FUNC_ARG;
    }

    ptr = (const char*)buffer;
    remaining = bufSz;
    while (rc == TPM_RC_SUCCESS && remaining > 0) {
    #if !defined(WOLFTPM_SWTPM_UART) && !defined(WOLFTPM_ZEPHYR) && \
        defined(MSG_NOSIGNAL)
        /* a dead peer must return an error, not raise SIGPIPE */
        wrc = send(ctx->tcpCtx.fd, ptr, (size_t)remaining, MSG_NOSIGNAL);
    #else
        wrc = SWTPM_WRITE(ctx->tcpCtx.fd, ptr, remaining);
    #endif
        if (wrc < 0) {
            /* Retry a signal, and the transient would-block cases that a
             * blocking descriptor should not produce but sometimes does. */
            if (!SWTPM_SHOULD_RETRY()) {
            #ifdef WOLFTPM_DEBUG_VERBOSE
                printf("Failed to send the TPM command to fd %d, got errno %d ="
                       "%s\n", (int)ctx->tcpCtx.fd, errno, strerror(errno));
            #endif
                rc = TPM_RC_FAILURE;
            }
        }
        else if (wrc == 0) {
            /* write() returning 0 on a regular fd is unspecified: fail rather
             * than spin */
            rc = TPM_RC_FAILURE;
        }
        else {
            remaining -= wrc;
            ptr = &ptr[wrc];
        }
    }

    return rc;
}

#if defined(WOLFTPM_SWTPM_UART) && defined(CLOCK_MONOTONIC)
/* Monotonic milliseconds. Returns 0 on success. */
static int SwTpmUartNowMs(uint64_t* nowMs)
{
    int rc = -1;
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        *nowMs = ((uint64_t)ts.tv_sec * 1000) +
                 ((uint64_t)ts.tv_nsec / 1000000);
        rc = 0;
    }
    return rc;
}

/* Wait for the UART to become readable, bounded by the time left on the
 * cumulative receive deadline. A hung-up TTY returns a zero-byte read with
 * no delay, so a hangup is reported rather than retried. */
static TPM_RC SwTpmUartWait(int fd, uint64_t deadlineMs)
{
    TPM_RC rc = TPM_RC_FAILURE;
    struct pollfd pfd;
    uint64_t nowMs = 0;
    int prc;

    pfd.fd = fd;
    pfd.events = POLLIN;

    for (;;) {
        if (SwTpmUartNowMs(&nowMs) != 0) {
            break;
        }
        if (nowMs >= deadlineMs) {
        #ifdef DEBUG_WOLFTPM
            printf("SwTpmReceive: cumulative UART timeout after %ds\n",
                   WOLFTPM_SWTPM_UART_RX_TIMEOUT_SECS);
        #endif
            break;
        }
        pfd.revents = 0;
        prc = poll(&pfd, 1, (int)(deadlineMs - nowMs));
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
        #ifdef DEBUG_WOLFTPM
            printf("Failed to poll TPM UART %d, got errno %d = %s\n",
                   fd, errno, strerror(errno));
        #endif
            break;
        }
        if (prc == 0) {
        #ifdef DEBUG_WOLFTPM
            printf("SwTpmReceive: cumulative UART timeout after %ds\n",
                   WOLFTPM_SWTPM_UART_RX_TIMEOUT_SECS);
        #endif
            break;
        }
        if ((pfd.revents & POLLIN) != 0) {
            rc = TPM_RC_SUCCESS;
            break;
        }
        #ifdef DEBUG_WOLFTPM
        printf("TPM UART hangup, poll events 0x%x\n", pfd.revents);
        #endif
        break;
    }

    return rc;
}
#endif /* WOLFTPM_SWTPM_UART && CLOCK_MONOTONIC */

static TPM_RC SwTpmReceive(TPM2_CTX* ctx, void* buffer, size_t rxSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    ssize_t wrc = 0;
    size_t bytes_remaining = rxSz;
    char* ptr = (char*)buffer;
#if defined(WOLFTPM_SWTPM_UART) && defined(CLOCK_MONOTONIC)
    uint64_t nowMs = 0;
    uint64_t deadlineMs = 0;
    int haveDeadline = 0;
#endif

    if (ctx == NULL || !SWTPM_FD_IS_VALID(ctx->tcpCtx.fd) || buffer == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFTPM_SWTPM_UART) && defined(CLOCK_MONOTONIC)
    if (SwTpmUartNowMs(&nowMs) == 0) {
        deadlineMs = nowMs +
            ((uint64_t)WOLFTPM_SWTPM_UART_RX_TIMEOUT_SECS * 1000);
        haveDeadline = 1;
    }
#endif

    while (rc == TPM_RC_SUCCESS && bytes_remaining > 0U) {
#if defined(WOLFTPM_SWTPM_UART) && defined(CLOCK_MONOTONIC)
        /* Wait within the cumulative deadline, so a response that takes
         * longer than one VTIME period is not treated as EOF */
        if (haveDeadline != 0) {
            rc = SwTpmUartWait(ctx->tcpCtx.fd, deadlineMs);
            if (rc != TPM_RC_SUCCESS) {
                break;
            }
        }
#endif
        wrc = SWTPM_READ(ctx->tcpCtx.fd, ptr, bytes_remaining);
        if (wrc < 0) {
            if (!SWTPM_SHOULD_RETRY()) {
            #ifdef DEBUG_WOLFTPM
                printf("Failed to read from TPM socket %d, got errno %d"
                       " = %s\n", (int)ctx->tcpCtx.fd, errno, strerror(errno));
            #endif
                rc = TPM_RC_FAILURE;
            }
        }
        else if (wrc == 0) {
        #ifdef DEBUG_WOLFTPM
            printf("Failed to read from TPM socket: EOF\n");
        #endif
            rc = TPM_RC_FAILURE;
        }
        else {
            bytes_remaining -= (size_t)wrc;
            ptr = &ptr[wrc];

        #ifdef WOLFTPM_DEBUG_VERBOSE
            printf("TPM socket received %zd waiting for %zu more\n",
                   wrc, bytes_remaining);
        #endif
        }
    }

    return rc;
}

static TPM_RC SwTpmConnect(TPM2_CTX* ctx, const char* host, const char* port)
{
    TPM_RC rc = TPM_RC_FAILURE;
    /* Must be the width of the field it ends up in: narrowing a Windows
     * SOCKET into an int here would undo the widening in the context. */
    SWTPM_FD_T fd = SWTPM_FD_INVALID;

#ifdef WOLFTPM_SWTPM_UART
    /* UART transport: open serial device with termios */
    struct termios tty;
    speed_t baud;
    int baudInt;
    struct stat devStat;
    int fdFlags;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    /* Note: TPM2_SWTPM_HOST env var is checked by caller
     * (TPM2_SWTPM_SendCommand) before invoking SwTpmConnect */

    /* Allow symlinked serial paths (no O_NOFOLLOW); S_ISCHR below rejects
     * non-char-device swaps and O_NOCTTY avoids tty hijack. O_NONBLOCK keeps
     * open() from hanging on a FIFO/no-carrier line; cleared after validation. */
    fd = open(host, O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
    #ifdef DEBUG_WOLFTPM
        printf("Failed to open UART device %s: %s\n", host, strerror(errno));
    #endif
        return TPM_RC_FAILURE;
    }
    /* If O_CLOEXEC wasn't available at compile time, set FD_CLOEXEC now. */
    if (O_CLOEXEC == 0) {
        int flags = fcntl(fd, F_GETFD);
        if (flags != -1) {
            (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }
    /* Verify the opened path is a character device */
    if (fstat(fd, &devStat) != 0 || !S_ISCHR(devStat.st_mode)) {
        close(fd);
        return TPM_RC_FAILURE;
    }
    /* Restore blocking mode now that the target is a validated char device, so
     * reads honor the termios VMIN/VTIME timeouts configured below. Fail hard if
     * it cannot be cleared, rather than leaving a non-blocking fd for reads. */
    fdFlags = fcntl(fd, F_GETFL);
    if (fdFlags == -1 ||
            fcntl(fd, F_SETFL, fdFlags & ~O_NONBLOCK) == -1) {
        close(fd);
        return TPM_RC_FAILURE;
    }

    /* Configure serial port: 8N1, raw mode, no flow control */
    (void)XMEMSET(&tty, 0, sizeof(tty));
    if (tcgetattr(fd, &tty) != 0) {
        close(fd);
        return TPM_RC_FAILURE;
    }

    /* Baud rate from port string or default */
    baudInt = (port != NULL) ? atoi(port) : 0;
    if (baudInt <= 0) {
        baudInt = TPM2_SWTPM_PORT;
    }
    switch (baudInt) {
        case 9600:   baud = B9600; break;
        case 19200:  baud = B19200; break;
        case 38400:  baud = B38400; break;
        case 57600:  baud = B57600; break;
        case 115200: baud = B115200; break;
    #ifdef B230400
        case 230400: baud = B230400; break;
    #endif
    #ifdef B460800
        case 460800: baud = B460800; break;
    #endif
    #ifdef B921600
        case 921600: baud = B921600; break;
    #endif
        default:     baud = B115200; break;
    }
    if (cfsetospeed(&tty, baud) != 0 || cfsetispeed(&tty, baud) != 0) {
    #ifdef DEBUG_WOLFTPM
        printf("Failed to set UART baud rate %d: %s\n",
            baudInt, strerror(errno));
    #endif
        close(fd);
        return TPM_RC_FAILURE;
    }

    /* 8N1: 8 data bits, no parity, 1 stop bit */
    tty.c_cflag = (tty.c_cflag & ~CSIZE) | CS8;
    tty.c_cflag &= ~(PARENB | PARODD | CSTOPB);
#ifdef CRTSCTS
    tty.c_cflag &= ~CRTSCTS;
#endif
    tty.c_cflag |= (CLOCAL | CREAD);

    /* Raw mode: no special input/output processing */
    tty.c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP |
                      INLCR | IGNCR | ICRNL | IXON | IXOFF | IXANY);
    tty.c_oflag &= ~OPOST;
    tty.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);

    /* Per-read timeout. With VMIN=0 and VTIME>0, read() returns after the
     * timeout even if no byte is received; SwTpmReceive polls up to
     * WOLFTPM_SWTPM_UART_RX_TIMEOUT_SECS, since RSA key generation on
     * embedded targets can take longer than one period. */
    tty.c_cc[VMIN] = 0;    /* allow timeout without requiring first byte */
    tty.c_cc[VTIME] = WOLFTPM_SWTPM_UART_VTIME;

    if (tcsetattr(fd, TCSANOW, &tty) != 0) {
        close(fd);
        return TPM_RC_FAILURE;
    }

    /* Flush any stale data */
    tcflush(fd, TCIOFLUSH);

    ctx->tcpCtx.fd = fd;
    rc = TPM_RC_SUCCESS;

#ifdef DEBUG_WOLFTPM
    printf("UART connected: %s @ %d baud\n", host, baudInt);
#endif

#elif defined(WOLFTPM_ZEPHYR)
    /* Zephyr doesn't support getaddrinfo;
     * so we need to use Zephyr's socket API
     */
    int s;
    struct zsock_addrinfo hints;
    struct zsock_addrinfo *result, *rp;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    s = zsock_getaddrinfo(host, port, &hints, &result);
    if (s != 0) {
    #ifdef DEBUG_WOLFTPM
        printf("zsock_getaddrinfo(%s %s) failed: %d\n", host, port, s);
    #endif
        return rc;
    }

    for (rp = result; rp != NULL; rp = rp->ai_next) {
        fd = zsock_socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (zsock_connect(fd, rp->ai_addr, rp->ai_addrlen) < 0) {
        #ifdef DEBUG_WOLFTPM
            printf("zsock_connect attempt failed for %s %s\n", host, port);
        #endif
            zsock_close(fd);
        } else {
            break;
        }
    }
    zsock_freeaddrinfo(result);

    if (rp != NULL) {
        ctx->tcpCtx.fd = fd;
        rc = TPM_RC_SUCCESS;
    }
    #ifdef DEBUG_WOLFTPM
    else {
        printf("Failed to connect to %s %s\n", host, port);
    }
    #endif
#else /* !WOLFTPM_ZEPHYR */
    int s;
    int sockOpt = 1;
    struct addrinfo hints;
    struct addrinfo *result, *rp;
#ifdef _WIN32
    static int wsaStarted = 0;
    WSADATA wsd;
#endif

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef _WIN32
    /* Nothing may call a socket function before Winsock is started, and this
     * transport is usually the first thing in the process to do so: a TLS
     * example reaches its TPM here before it opens a socket of its own.
     *
     * Started once and deliberately never matched with WSACleanup: the
     * library has no teardown hook that runs after the last connection, and
     * a cleanup on disconnect would pull Winsock out from under a caller
     * that is still using sockets of its own. Winsock is released when the
     * process exits. The flag is not synchronized, so a caller that first
     * connects from two threads at once should serialize that. */
    if (!wsaStarted) {
        if (WSAStartup(MAKEWORD(2, 2), &wsd) != 0) {
            fprintf(stderr, "WSAStartup failed\n");
            return rc;
        }
        wsaStarted = 1;
    }
#endif

    (void)XMEMSET(&hints, 0, sizeof(struct addrinfo));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    s = getaddrinfo(host, port, &hints, &result);
    if (s != 0) {
        (void)fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(s));
        return rc;
    }

    rp = result;
    while (rp != NULL) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (SWTPM_FD_IS_VALID(fd)) {
            if (connect(fd, rp->ai_addr, rp->ai_addrlen) != -1) {
                break;
            }
            if (SWTPM_CLOSE(fd) != 0) {
            #ifdef DEBUG_WOLFTPM
                printf("Failed to close the TPM socket\n");
            #endif
            }
        }
        rp = rp->ai_next;
    }
    freeaddrinfo(result);

    if (rp != NULL) {
        (void)sockOpt;
    #ifdef FD_CLOEXEC
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) {
        #ifdef DEBUG_WOLFTPM
            printf("Failed to set close-on-exec on the TPM socket\n");
        #endif
        }
    #endif
    #ifdef SO_NOSIGPIPE
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE,
            (const char*)&sockOpt, sizeof(sockOpt));
    #endif
    #ifdef TCP_NODELAY
        /* Winsock takes a char* here where POSIX takes a void*. */
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
            (const char*)&sockOpt, (word32)sizeof(sockOpt));
    #endif
        ctx->tcpCtx.fd = fd;
        rc = TPM_RC_SUCCESS;
    }
    #ifdef DEBUG_WOLFTPM
    else {
        printf("Failed to connect to %s %s\n", host, port);
    }
    #endif
#endif /* WOLFTPM_ZEPHYR */

    return rc;
}

static TPM_RC SwTpmDisconnect(TPM2_CTX* ctx)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    uint32_t tss_cmd;

    if (ctx == NULL || !SWTPM_FD_IS_VALID(ctx->tcpCtx.fd)) {
        return BAD_FUNC_ARG;
    }

    /* end swtpm session */
    tss_cmd = TPM2_Packet_SwapU32(TPM_SESSION_END);
    rc = SwTpmTransmit(ctx, &tss_cmd, (int)sizeof(uint32_t));
    #ifdef WOLFTPM_DEBUG_VERBOSE
    if (rc != TPM_RC_SUCCESS) {
        printf("Failed to transmit SESSION_END\n");
    }
    #endif

#ifdef WOLFTPM_SWTPM_UART
    /* Keep the port open unless SESSION_END fails. */
    if (rc != TPM_RC_SUCCESS) {
        SWTPM_CLOSE(ctx->tcpCtx.fd);
        ctx->tcpCtx.fd = SWTPM_FD_INVALID;
    }
#else
    if (0 != SWTPM_CLOSE(ctx->tcpCtx.fd)) {
        rc = TPM_RC_FAILURE;

        #ifdef WOLFTPM_DEBUG_VERBOSE
        printf("Failed to close fd %d, got errno %d ="
               "%s\n", (int)ctx->tcpCtx.fd, errno, strerror(errno));
        #endif
    }

    ctx->tcpCtx.fd = SWTPM_FD_INVALID;
#endif

    return rc;
}

/* Validate a swtpm-reported response size against the receive buffer before
 * it is used to read into packet->buf. Rejects undersized headers and any
 * length that would overflow the buffer. */
int TPM2_SwtpmValidateRspSz(int packetSize, uint32_t rspSz)
{
    int rc = TPM_RC_SUCCESS;
    if (rspSz < (uint32_t)TPM2_HEADER_SIZE || rspSz > (uint32_t)packetSize) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}

/* Talk to a TPM through socket
 * return TPM_RC_SUCCESS on success,
 *        BAD_FUNC_ARG on a NULL argument,
 *        TPM_RC_FAILURE on other errors
 */
int TPM2_SWTPM_SendCommand(TPM2_CTX* ctx, TPM2_Packet* packet)
{
    int rc = TPM_RC_SUCCESS;
    uint32_t rspSz = 0;
    uint32_t tss_word;
    byte localityByte;
    const char* swtpmHost = TPM2_SWTPM_HOST;
    const char* swtpmPort = XSTRINGIFY(TPM2_SWTPM_PORT);
#ifndef NO_GETENV
    const char* envVal;
    char hostBuf[SWTPM_HOST_MAX_SZ];
#endif

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    if (!SWTPM_FD_IS_VALID(ctx->tcpCtx.fd)) {
    #ifndef NO_GETENV
        envVal = getenv("TPM2_SWTPM_HOST");
        if (envVal != NULL && envVal[0] != '\0') {
            /* the next getenv() call may overwrite the string at envVal */
            if (XSTRLEN(envVal) >= sizeof(hostBuf)) {
                return BAD_FUNC_ARG;
            }
            (void)XMEMCPY(hostBuf, envVal, XSTRLEN(envVal) + 1U);
            swtpmHost = hostBuf;
        }
        envVal = getenv("TPM2_SWTPM_PORT");
        if (envVal != NULL && envVal[0] != '\0') {
            swtpmPort = envVal;
        }
    #endif
        rc = SwTpmConnect(ctx, swtpmHost, swtpmPort);
    }
    else {
        rc = TPM_RC_SUCCESS; /* already connected (e.g. UART persistent fd) */
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    printf("Command size: %d\n", packet->pos);
    TPM2_PrintBin(packet->buf, packet->pos);
#endif

    /* send start */
    tss_word = TPM2_Packet_SwapU32(TPM_SEND_COMMAND);
    if (rc == TPM_RC_SUCCESS) {
        rc = SwTpmTransmit(ctx, &tss_word, (int)sizeof(uint32_t));
    }

    /* locality (single byte; copy through a byte so the value - not the
     * low byte of the host-endian int ctx->locality - is what goes on the
     * wire, otherwise localities 1-4 serialize as 0 on big-endian hosts) */
    if (rc == TPM_RC_SUCCESS) {
        localityByte = (byte)ctx->locality;
        rc = SwTpmTransmit(ctx, &localityByte, (int)sizeof(localityByte));
    }

    /* buffer size */
    tss_word = TPM2_Packet_SwapU32((UINT32)packet->pos);
    if (rc == TPM_RC_SUCCESS) {
        rc = SwTpmTransmit(ctx, &tss_word, (int)sizeof(uint32_t));
    }

    /* Send the TPM command buffer */
    if (rc == TPM_RC_SUCCESS) {
        rc = SwTpmTransmit(ctx, packet->buf, packet->pos);
    }

    /* receive response */
    if (rc == TPM_RC_SUCCESS) {
        rc = SwTpmReceive(ctx, &tss_word, sizeof(uint32_t));
        rspSz = TPM2_Packet_SwapU32(tss_word);
        if (rc == TPM_RC_SUCCESS) {
            rc = TPM2_SwtpmValidateRspSz(packet->size, rspSz);
            if (rc != TPM_RC_SUCCESS) {
                #ifdef WOLFTPM_DEBUG_VERBOSE
                printf("Response size(%u) out of range (header=%d, buf=%d)\n",
                       rspSz, TPM2_HEADER_SIZE, packet->size);
                #endif
            }
        }
    }

    /* This performs a blocking read and could hang. This means a
     * misbehaving actor on the other end of the socket
     */
    if (rc == TPM_RC_SUCCESS) {
        rc = SwTpmReceive(ctx, packet->buf, rspSz);
    }

    /* receive ack */
    if (rc == TPM_RC_SUCCESS) {
        rc = SwTpmReceive(ctx, &tss_word, sizeof(uint32_t));
        tss_word = TPM2_Packet_SwapU32(tss_word);
        if (rc == TPM_RC_SUCCESS && tss_word != 0U) {
            #ifdef WOLFTPM_DEBUG
            printf("SWTPM ack %d\n", tss_word);
            #endif
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        packet->size = (int)rspSz;
    }

#ifdef WOLFTPM_DEBUG_VERBOSE
    if (rspSz > 0) {
        printf("Response size: %u\n", rspSz);
        TPM2_PrintBin(packet->buf, rspSz);
    }
#endif

#ifdef WOLFTPM_SWTPM_UART
    if (SWTPM_FD_IS_VALID(ctx->tcpCtx.fd)) {
        TPM_RC rc_disconnect = SwTpmDisconnect(ctx);
        if (rc == TPM_RC_SUCCESS) {
            rc = rc_disconnect;
        }
    }
#else
    /* Reconnect after a transport failure. */
    if (rc != TPM_RC_SUCCESS && SWTPM_FD_IS_VALID(ctx->tcpCtx.fd)) {
        (void)SwTpmDisconnect(ctx);
    }
#endif

    return rc;
}

void TPM2_SwtpmClose(TPM2_CTX* ctx)
{
    if (ctx != NULL && SWTPM_FD_IS_VALID(ctx->tcpCtx.fd)) {
    #ifdef WOLFTPM_SWTPM_UART
        SWTPM_CLOSE(ctx->tcpCtx.fd);
        ctx->tcpCtx.fd = SWTPM_FD_INVALID;
    #else
        (void)SwTpmDisconnect(ctx);
    #endif
    }
}
#endif /* WOLFTPM_SWTPM */
