/* fwtpm-nvd.c
 *
 * Keeps the fwTPM's sealed NV image in a file, typically on the boot
 * partition, where the boot firmware loads it for the monitor at the next
 * boot (on Raspberry Pi, listed after the initramfs in config.txt). Waits
 * on /dev/fwtpm-nv for a change to the TPM state and replaces the file with
 * the new image through a synced temporary file and a rename. Changes within
 * the delay (default 500 ms) are stored once; a failed store is retried every
 * 5 s.
 *
 *   fwtpm-nvd [-1] [-d ms] [image file]   default /boot/firmware/fwtpm-nv.bin
 *
 * -1 stores the current image once and exits. On SIGTERM the driver sends
 * TPM2_Shutdown(CLEAR) and seals the NV in one step, and the daemon stores
 * that, so the next boot sees an orderly shutdown. Writers hold
 * /run/fwtpm-nvd.lock from reading an image to renaming it into place.
 *
 * Before an image of another lineage (a random ID chosen when the TPM got new
 * seeds) replaces the file, the file is copied to <file>.<lineage>.bak.
 *
 * Exit status 2: /dev/fwtpm-nv did not appear (no monitor, or volatile NV).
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE     /* ppoll */
#endif

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NV_DEVICE       "/dev/fwtpm-nv"
#define LOCK_FILE       "/run/fwtpm-nvd.lock"
#define NV_IMAGE        "/boot/firmware/fwtpm-nv.bin"
#define NV_IMAGE_MAX    (1024 * 1024)
#define OPEN_WAIT_S     30
#define SAVE_DELAY_MS   500
#define RETRY_MS        5000
#define EXIT_NO_DEVICE  2

/* Image header fields the daemon reads (see wolftpm/fwtpm/fwtpm_hvc.h) */
#define HDR_MAGIC       "FWTPMNV1"
#define HDR_MAGIC_SIZE  8
#define HDR_LINEAGE     32
#define HDR_LINEAGE_SIZE 8

static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

static int write_all(int fd, const unsigned char* buf, size_t len)
{
    ssize_t n;

    while (len > 0) {
        n = write(fd, buf, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int is_image(const unsigned char* buf, size_t len)
{
    return len >= HDR_LINEAGE + HDR_LINEAGE_SIZE &&
        memcmp(buf, HDR_MAGIC, HDR_MAGIC_SIZE) == 0;
}

/* Write len bytes of buf to a new file next to path (template path.XXXXXX)
 * and sync it; its name is left in tmp. */
static int write_temp(const char* path, const unsigned char* buf, size_t len,
    char* tmp, size_t tmpSz)
{
    int fd, rc = -1;
    mode_t old;

    if (snprintf(tmp, tmpSz, "%s.XXXXXX", path) >= (int)tmpSz)
        return -1;
    old = umask(077);
    fd = mkstemp(tmp);
    (void)umask(old);
    if (fd < 0)
        return -1;
    if (write_all(fd, buf, len) == 0 && fsync(fd) == 0)
        rc = 0;
    if (close(fd) != 0)
        rc = -1;
    if (rc != 0)
        (void)unlink(tmp);
    return rc;
}

/* Sync a file under its new name, then its directory. On FAT the renamed
 * file's directory entry is written with the file's inode, not with the
 * directory. */
static int sync_renamed(const char* path)
{
    char dirBuf[4096];
    int fd, rc;

    if (snprintf(dirBuf, sizeof(dirBuf), "%s", path) >= (int)sizeof(dirBuf))
        return -1;
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    rc = fsync(fd);
    close(fd);
    if (rc != 0)
        return -1;
    fd = open(dirname(dirBuf), O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return -1;
    rc = fsync(fd);
    close(fd);
    return rc;
}

/* Copy the file at path to path.<lineage>.bak when it holds a different TPM
 * than buf (another lineage, or not an image at all). The file itself stays
 * where it is until the new image replaces it. */
static int keep_other(const char* path, const unsigned char* buf, size_t len,
    unsigned char* old)
{
    static const char hex[] = "0123456789abcdef";
    char bak[4096], tmp[4096], tag[24]; /* lineage in hex, or a time_t */
    struct stat st;
    ssize_t n = 0, r;
    int fd, i, off;

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    /* the whole file is copied aside or nothing is replaced */
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    if (st.st_size > NV_IMAGE_MAX) {
        fprintf(stderr, "fwtpm-nvd: %s is larger than an NV image, not "
            "replaced\n", path);
        close(fd);
        return -1;
    }
    while (n < st.st_size) {
        r = read(fd, old + n, (size_t)(st.st_size - n));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        n += r;
    }
    close(fd);
    if (n != st.st_size)
        return -1;
    if (n == 0)
        return 0;
    if (is_image(old, (size_t)n) && is_image(buf, len) &&
            memcmp(old + HDR_LINEAGE, buf + HDR_LINEAGE,
            HDR_LINEAGE_SIZE) == 0)
        return 0;

    if (is_image(old, (size_t)n)) {
        for (i = 0; i < HDR_LINEAGE_SIZE; i++) {
            tag[2 * i] = hex[old[HDR_LINEAGE + i] >> 4];
            tag[2 * i + 1] = hex[old[HDR_LINEAGE + i] & 0xf];
        }
        tag[2 * HDR_LINEAGE_SIZE] = '\0';
    }
    else {
        snprintf(tag, sizeof(tag), "%ld", (long)time(NULL));
    }
    off = snprintf(bak, sizeof(bak), "%s.%s.bak", path, tag);
    if (off < 0 || off >= (int)sizeof(bak))
        return -1;
    if (write_temp(bak, old, (size_t)n, tmp, sizeof(tmp)) != 0)
        return -1;
    if (rename(tmp, bak) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    /* the copy must survive a power loss before the original is replaced */
    if (sync_renamed(bak) != 0)
        return -1;
    fprintf(stderr, "fwtpm-nvd: %s held another TPM state, copied to %s\n",
        path, bak);
    return 0;
}

/* Replace path with buf. The new image is written and synced first, any other
 * TPM state is copied aside, and one rename then swaps the file, so the name
 * the boot firmware loads always exists. FAT updates the directory entry of the
 * renamed file in one sector write, so after a power loss either the old or the
 * new image is there. */
static int store(const char* path, const unsigned char* buf, size_t len,
    unsigned char* scratch)
{
    char tmp[4096];

    if (write_temp(path, buf, len, tmp, sizeof(tmp)) != 0)
        return -1;
    if (keep_other(path, buf, len, scratch) != 0 || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return sync_renamed(path);
}

/* Writers hold this lock from reading an image to renaming it into place, so
 * the writer that read last also renames last. Returns the lock fd or -1. */
static int lock_writers(void)
{
    struct flock fl;
    int lfd;

    lfd = open(LOCK_FILE, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    if (lfd < 0 || fcntl(lfd, F_SETLKW, &fl) != 0) {
        fprintf(stderr, "fwtpm-nvd: lock %s: %s\n", LOCK_FILE,
            strerror(errno));
        if (lfd >= 0)
            close(lfd);
        return -1;
    }
    return lfd;
}

/* Read an image and store it; the caller holds the writers' lock. */
static int save_locked(int fd, const char* path, unsigned char* buf,
    unsigned char* scratch)
{
    ssize_t n;

    n = read(fd, buf, NV_IMAGE_MAX);
    if (n <= 0) {
        fprintf(stderr, "fwtpm-nvd: read %s: %s\n", NV_DEVICE,
            n < 0 ? strerror(errno) : "empty");
        return -1;
    }
    if (store(path, buf, (size_t)n, scratch) != 0) {
        fprintf(stderr, "fwtpm-nvd: store %s: %s\n", path, strerror(errno));
        return -1;
    }
    printf("fwtpm-nvd: stored %zd-byte NV image in %s\n", n, path);
    fflush(stdout);
    return 0;
}

static int save(int fd, const char* path, unsigned char* buf,
    unsigned char* scratch)
{
    int lfd, rc;

    lfd = lock_writers();
    if (lfd < 0)
        return -1;
    rc = save_locked(fd, path, buf, scratch);
    close(lfd);
    return rc;
}

/* Wait for fd to become readable, for at most ms (-1: no limit), with the
 * stop signals let through only while waiting. Returns >0 readable, 0 timeout
 * or signal, <0 error. */
static int wait_for(struct pollfd* pfd, long ms, const sigset_t* waitMask)
{
    struct timespec ts;
    int rc;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    rc = ppoll(pfd, pfd != NULL ? 1 : 0, ms < 0 ? NULL : &ts, waitMask);
    if (rc < 0 && errno == EINTR)
        return 0;
    if (rc > 0 && pfd != NULL && (pfd->revents & POLLIN) == 0)
        return -1;
    return rc;
}

int main(int argc, char** argv)
{
    const char* path = NV_IMAGE;
    unsigned char* buf;
    unsigned char* scratch;
    struct pollfd pfd;
    struct sigaction sa;
    sigset_t block, waitMask;
    int once = 0, pending = 0, fd = -1, lfd, i, rc, status;
    long delayMs = SAVE_DELAY_MS;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-1") == 0)
            once = 1;
        else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc)
            delayMs = strtol(argv[++i], NULL, 10);
        else
            path = argv[i];
    }
    if (delayMs < 0)
        delayMs = 0;
    buf = (unsigned char*)malloc(NV_IMAGE_MAX);
    scratch = (unsigned char*)malloc(NV_IMAGE_MAX);
    if (buf == NULL || scratch == NULL) {
        free(buf);
        free(scratch);
        return 1;
    }

    /* A stop while the device is still missing must not kill the daemon
     * before it can store the shutdown image. */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    if (!once) {
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
    }

    /* The driver may still be loading when the service starts. */
    for (i = 0; i < OPEN_WAIT_S && fd < 0 && !stopping; i++) {
        fd = open(NV_DEVICE, O_RDWR);
        if (fd < 0 && errno == ENOENT)
            sleep(1);
        else if (fd < 0)
            break;
    }
    if (fd < 0 && stopping)
        fd = open(NV_DEVICE, O_RDWR);
    if (fd < 0) {
        rc = (errno == ENOENT) ? EXIT_NO_DEVICE : 1;
        fprintf(stderr, "fwtpm-nvd: open %s: %s\n", NV_DEVICE,
            strerror(errno));
        free(buf);
        free(scratch);
        return rc;
    }
    if (once) {
        rc = save(fd, path, buf, scratch);
        close(fd);
        free(buf);
        free(scratch);
        return rc == 0 ? 0 : 1;
    }

    /* The stop signals are blocked except inside ppoll(), so one cannot
     * slip in between the stopping check and the wait. */
    sigemptyset(&block);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGINT);
    sigprocmask(SIG_BLOCK, &block, &waitMask);
    sigdelset(&waitMask, SIGTERM);
    sigdelset(&waitMask, SIGINT);

    pfd.fd = fd;
    pfd.events = POLLIN;
    status = 0;
    while (!stopping) {
        /* after a failed store, wait out the retry interval; the next
         * read gets the newest state anyway */
        if (pending) {
            (void)wait_for(NULL, RETRY_MS, &waitMask);
        }
        else {
            rc = wait_for(&pfd, -1, &waitMask);
            if (rc < 0) {
                perror("fwtpm-nvd: poll");
                status = 1;
                break;
            }
            if (rc == 0)
                continue;
            if (delayMs > 0)
                (void)wait_for(NULL, delayMs, &waitMask);
        }
        if (!stopping)
            pending = (save(fd, path, buf, scratch) != 0);
    }

    /* Only a requested stop shuts the TPM down: after a failure the system
     * keeps running, and the service is restarted. The next read returns the
     * image sealed with the shutdown; the lock covers sealing as well, so no
     * other writer stores in between. */
    lfd = (status == 0) ? lock_writers() : -1;
    if (status == 0 && lfd < 0)
        status = 1;
    if (lfd >= 0) {
        if (write(fd, "shutdown", 8) != 8) {
            fprintf(stderr, "fwtpm-nvd: shutdown request: %s\n",
                strerror(errno));
            status = 1;
        }
        else if (save_locked(fd, path, buf, scratch) != 0) {
            status = 1;
        }
        close(lfd);
    }
    close(fd);
    free(buf);
    free(scratch);
    return status;
}
