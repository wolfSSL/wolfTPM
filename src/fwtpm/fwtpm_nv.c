/* fwtpm_nv.c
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

/* fwTPM NV Storage — TLV Journal Format
 *
 * NV image layout:
 *   [FWTPM_NV_HEADER: 16 bytes]
 *   [TLV entry 1] [TLV entry 2] ... [TLV entry N]
 *   [0xFF... free space]
 *
 * Each TLV entry: [UINT16 tag][UINT16 length][byte value[length]]
 * Journal semantics: latest entry with same tag+key wins.
 * Compaction: on FWTPM_NV_Save(), writes only latest entries.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_types.h>

#ifdef WOLFTPM_FWTPM

#include <wolftpm/fwtpm/fwtpm.h>
#include <wolftpm/fwtpm/fwtpm_nv.h>

#include <wolfssl/wolfcrypt/hmac.h>

#if !defined(NO_FILESYSTEM) && !defined(_WIN32)
    #include <sys/stat.h>
    #ifndef FWTPM_NV_FILE_NO_ATOMIC
        #include <sys/file.h>
    #endif
    #include <unistd.h>
    #include <fcntl.h>
#endif

#define FWTPM_NV_KEY_SIZE       32
#define FWTPM_NV_MAC_SIZE       WC_SHA256_DIGEST_SIZE

#include <stdio.h>
#include <string.h>
#ifndef NO_FILESYSTEM
    #include <errno.h>
    #ifdef _WIN32
        #include <stdlib.h>
    #endif
#endif

/* TLV header size: tag(2) + length(2) */
#define TLV_HDR_SIZE  4

/* A structurally valid record whose contents are no longer accepted is
 * ignored for compatibility with journals written by older versions. */
#define FWTPM_NV_SKIP_ENTRY  -1
/* FWTPM_NV_Init has the state from a format 5 journal */
#define FWTPM_NV_LOADED      -2

/* Append-only is active only when both the HAL opts in and the feature is
 * built. Reading the field through this macro keeps the byte-addressable MAC
 * write/verify and writePos validation active if a port sets appendOnly
 * without WOLFTPM_FWTPM_NV_APPEND_ONLY (rather than silently dropping them). */
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    #define FW_NV_APPEND_ONLY(hal)  ((hal)->appendOnly)
#else
    #define FW_NV_APPEND_ONLY(hal)  (0)
#endif

/* ========================================================================= */
/* File-based NV backend                                                     */
/* ========================================================================= */

#ifndef NO_FILESYSTEM

#ifdef WOLFTPM_FWTPM_UNIT_TEST
static FWTPM_NV_TestFileCb fwNvFileTestCb;
static int fwNvFileTestDead;

void FWTPM_NV_TestFileHook(FWTPM_NV_TestFileCb cb, int dead)
{
    fwNvFileTestCb = cb;
    fwNvFileTestDead = dead;
}

/* Step 0 only asks whether the backend is stopped */
static int FwNvFileTestStep(int step)
{
    int ret;

    if (!fwNvFileTestDead && step != 0 && fwNvFileTestCb != NULL) {
        ret = fwNvFileTestCb(step);
        if (ret == FWTPM_NV_TEST_IO_ERROR) {
            return 1;
        }
        if (ret != 0) {
            fwNvFileTestDead = 1;
        }
    }
    return fwNvFileTestDead;
}
    #define FW_NV_FILE_TEST_STEP(step)  FwNvFileTestStep(step)
#else
    #define FW_NV_FILE_TEST_STEP(step)  (0)
#endif

/* Longest path of the integrity key file, with its NUL */
#define FW_NV_KEY_PATH_MAX  256

static int FwNvIsDirSep(char c)
{
#ifdef _WIN32
    return c == '/' || c == '\\' || c == ':';
#else
    return c == '/';
#endif
}

/* Length of the directory in a path, with its last slash */
static size_t FwNvDirLen(const char* path)
{
    size_t len = XSTRLEN(path);

    while (len > 0 && !FwNvIsDirSep(path[len - 1])) {
        len--;
    }
    return len;
}

/* Whether the first len characters are the same but for their case, which
 * not every file system tells apart */
static int FwNvSameText(const char* a, const char* b, size_t len)
{
    size_t i;
    char ca, cb;

    for (i = 0; i < len; i++) {
        ca = a[i];
        cb = b[i];
        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return 0;
        }
    }
    return 1;
}

/* Room for the directory of the journal or key file and a "." */
#define FW_NV_DIR_MAX  (sizeof(FWTPM_NV_FILE) + FW_NV_KEY_PATH_MAX)

static int FwNvDirPath(const char* path, size_t dirLen, char* dir,
    size_t dirSz)
{
    if (dirLen + 2 > dirSz) {
        return -1;
    }
    XMEMCPY(dir, path, dirLen);
    XMEMCPY(dir + dirLen, ".", 2);
    return 0;
}

/* Whether two paths are in one directory, which they can spell differently */
static int FwNvSameDir(const char* a, const char* b)
{
    size_t aLen = FwNvDirLen(a);
    size_t bLen = FwNvDirLen(b);
    int same = (aLen == bLen && XMEMCMP(a, b, aLen) == 0);
    char aDir[FW_NV_DIR_MAX];
    char bDir[FW_NV_DIR_MAX];
#ifndef _WIN32
    struct stat aSt, bSt;
#else
    char aFull[_MAX_PATH];
    char bFull[_MAX_PATH];
#endif

    if (!same && FwNvDirPath(a, aLen, aDir, sizeof(aDir)) == 0 &&
            FwNvDirPath(b, bLen, bDir, sizeof(bDir)) == 0) {
#ifndef _WIN32
        if (stat(aDir, &aSt) == 0 && stat(bDir, &bSt) == 0) {
            same = (aSt.st_dev == bSt.st_dev && aSt.st_ino == bSt.st_ino);
        }
#else
        if (_fullpath(aFull, aDir, sizeof(aFull)) != NULL &&
                _fullpath(bFull, bDir, sizeof(bFull)) != NULL) {
            aLen = XSTRLEN(aFull);
            same = (aLen == XSTRLEN(bFull) &&
                FwNvSameText(aFull, bFull, aLen));
        }
#endif
    }
    return same;
}

/* Length of a file name without what the file system ignores at its end */
static size_t FwNvNameLen(const char* name)
{
    size_t len = XSTRLEN(name);

#ifdef _WIN32
    while (len > 0 && (name[len - 1] == '.' || name[len - 1] == ' ')) {
        len--;
    }
#endif
    return len;
}

/* Whether other is the file name, or its ".new", in any case */
static int FwNvIsNameOrNew(const char* name, const char* other)
{
    size_t len = FwNvNameLen(name);
    size_t otherLen = FwNvNameLen(other);

    return (otherLen == len || otherLen == len + 4) &&
        FwNvSameText(other, name, len) &&
        FwNvSameText(other + len, ".new", otherLen - len);
}

/* Whether the journal or key file is the other one or its ".new", which a
 * commit replaces and a start removes */
static int FwNvKeyFileOverlaps(const char* nvPath, const char* keyPath)
{
    const char* nvName = nvPath + FwNvDirLen(nvPath);
    const char* keyName = keyPath + FwNvDirLen(keyPath);

    return (FwNvIsNameOrNew(nvName, keyName) ||
            FwNvIsNameOrNew(keyName, nvName)) &&
        FwNvSameDir(nvPath, keyPath);
}

#ifdef WOLFTPM_FWTPM_UNIT_TEST
int FWTPM_NV_TestKeyFileOverlaps(const char* nvPath, const char* keyPath)
{
    return FwNvKeyFileOverlaps(nvPath, keyPath);
}
#endif

/* Path of the integrity key file of a journal: FWTPM_NV_KEY_FILE for the
 * FWTPM_NV_FILE journal, else the journal path with ".key". Returns 1 with
 * the path, 0 when the journal path with ".key" does not fit in out, and -1
 * when a FWTPM_NV_KEY_FILE set by the build does not fit, or when one of the
 * two files is the other or its ".new". */
static int FwNvKeyFilePath(const char* nvPath, char* out, size_t outSz)
{
    const char* base = nvPath;
    const char* suffix = ".key";
    size_t len;
    size_t suffixLen;
    int named = 0;

    if (nvPath == NULL) {
        return 0;
    }
#ifdef FWTPM_NV_KEY_FILE_SET
    if (XSTRCMP(nvPath, FWTPM_NV_FILE) == 0) {
        base = FWTPM_NV_KEY_FILE;
        suffix = "";
        named = 1;
    }
#endif
    len = XSTRLEN(base);
    suffixLen = XSTRLEN(suffix) + 1;
    if (len + suffixLen > outSz) {
        return named ? -1 : 0;
    }
    if (named && FwNvKeyFileOverlaps(nvPath, base)) {
        return -1;
    }
    XMEMCPY(out, base, len);
    XMEMCPY(out + len, suffix, suffixLen);
    return 1;
}

/* The journal file is replaced as a whole on every commit, unless the build
 * opts out with FWTPM_NV_FILE_NO_ATOMIC or has no rename over an open file
 * and no directory fsync to make it durable. It is then written in place. */
#if !defined(_WIN32) && !defined(FWTPM_NV_FILE_NO_ATOMIC)
    #define FWTPM_NV_FILE_ATOMIC
#endif

#ifdef FWTPM_NV_FILE_ATOMIC
/* Longest journal path, with its NUL. The names beside it are built on the
 * stack. */
#ifndef FWTPM_NV_PATH_MAX
#define FWTPM_NV_PATH_MAX  256
#endif
#define FWTPM_NV_SIDE_MAX  (FWTPM_NV_PATH_MAX + 4) /* room for ".new" */
#define FW_NV_KEY_SIDE_MAX (FW_NV_KEY_PATH_MAX + 4)

/* Name of a file beside the journal or key file: its path with a suffix.
 * outSz limits the path. */
static int FwNvFilePath(const char* path, const char* suffix, char* out,
    size_t outSz)
{
    size_t len;
    size_t suffixLen = XSTRLEN(suffix) + 1;

    if (path == NULL) {
        return TPM_RC_FAILURE;
    }
    len = XSTRLEN(path);
    if (len + suffixLen > outSz) {
        return TPM_RC_FAILURE;
    }
    XMEMCPY(out, path, len);
    XMEMCPY(out + len, suffix, suffixLen);
    return TPM_RC_SUCCESS;
}

/* The commit that is being built, in <path>.new. There is one journal file
 * and one commit at a time. */
static int fwNvFileNewFd = -1;
static int fwNvFileNewEmpty; /* the journal has not been copied into it yet */
/* The last rename is in effect but its directory fsync failed. The
 * directory stays open when it could be opened, so that the sync is repeated
 * on the directory of that journal. */
static int fwNvFileDirPending;
static int fwNvFileDirFd = -1;
/* The key file is durable: it was synced since the start. A journal does not
 * show that, because the key file can have been moved to its path. */
static int fwNvFileKeySynced;

static int FwNvFileOpenFlags(int oflags)
{
    #ifdef O_CLOEXEC
    oflags |= O_CLOEXEC;
    #endif
    #ifdef O_NOFOLLOW
    oflags |= O_NOFOLLOW;
    #endif
    return oflags;
}

static int FwNvFilePwrite(int fd, word32 offset, const byte* buf, word32 size)
{
    ssize_t n;

    while (size > 0) {
        n = pwrite(fd, buf, size, (off_t)offset);
        if (n <= 0) {
            return TPM_RC_FAILURE;
        }
        buf += n;
        offset += (word32)n;
        size -= (word32)n;
    }
    return TPM_RC_SUCCESS;
}

/* Copy the journal into the new file before its first read or write. A full
 * save erases first and so skips the copy. */
static int FwNvFileNewLoad(const char* path)
{
    byte chunk[1024];
    word32 offset = 0;
    ssize_t n;
    int rc = TPM_RC_SUCCESS;
    int fd;

    if (!fwNvFileNewEmpty) {
        return TPM_RC_SUCCESS;
    }
    fd = open(path, FwNvFileOpenFlags(O_RDONLY));
    if (fd < 0) {
        if (errno != ENOENT) {
            return TPM_RC_FAILURE;
        }
        fwNvFileNewEmpty = 0;
        return TPM_RC_SUCCESS;
    }
    while (rc == TPM_RC_SUCCESS) {
        n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            rc = TPM_RC_FAILURE;
        }
        else if (n == 0) {
            break;
        }
        else {
            rc = FwNvFilePwrite(fwNvFileNewFd, offset, chunk, (word32)n);
            offset += (word32)n;
        }
    }
    close(fd);
    wc_ForceZero(chunk, sizeof(chunk));
    if (rc == TPM_RC_SUCCESS) {
        fwNvFileNewEmpty = 0;
    }
    return rc;
}

/* Open the directory of a file. Returns the descriptor, or -1. */
static int FwNvFileOpenDir(const char* path)
{
#if FWTPM_NV_PATH_MAX > FW_NV_KEY_PATH_MAX
    char dir[FWTPM_NV_PATH_MAX];
#else
    char dir[FW_NV_KEY_PATH_MAX];
#endif
    size_t len = XSTRLEN(path);
    int oflags = O_RDONLY;

    while (len > 0 && path[len - 1] != '/') {
        len--;
    }
    if (len == 0) {
        dir[0] = '.';
        dir[1] = '\0';
    }
    else {
        /* keep the slash of the root directory only */
        if (len > 1) {
            len--;
        }
        if (len + 1 > sizeof(dir)) {
            return -1;
        }
        XMEMCPY(dir, path, len);
        dir[len] = '\0';
    }
    #ifdef O_DIRECTORY
    oflags |= O_DIRECTORY;
    #endif
    #ifdef O_CLOEXEC
    oflags |= O_CLOEXEC;
    #endif
    return open(dir, oflags);
}

/* fsync the directory of a file, which makes a rename in it durable */
static int FwNvFileSyncDir(const char* path)
{
    int fd = FwNvFileOpenDir(path);
    int rc = TPM_RC_SUCCESS;

    if (fd < 0) {
        return TPM_RC_FAILURE;
    }
    if (fsync(fd) != 0) {
        rc = TPM_RC_FAILURE;
    }
    close(fd);
    return rc;
}

/* Repeat the directory fsync that failed after the last rename. The commit
 * stays pending when it fails again. */
static int FwNvFileSyncPending(const char* path)
{
    int rc;

    if (!fwNvFileDirPending) {
        return TPM_RC_SUCCESS;
    }
    if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_DIRSYNC)) {
        return TPM_RC_FAILURE;
    }
    if (fwNvFileDirFd >= 0) {
        rc = (fsync(fwNvFileDirFd) == 0) ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
    }
    else {
        rc = FwNvFileSyncDir(path);
    }
    if (rc == TPM_RC_SUCCESS) {
        if (fwNvFileDirFd >= 0) {
            close(fwNvFileDirFd);
            fwNvFileDirFd = -1;
        }
        fwNvFileDirPending = 0;
    }
    return rc;
}

/* Start a commit. Its reads, writes and erase go to <path>.new, and the
 * journal is not touched until FwNvFileCommit renames the new file over it. */
static int FwNvFileBegin(void* ctx)
{
    const char* path = (const char*)ctx;
    char newPath[FWTPM_NV_SIDE_MAX];

    if (fwNvFileNewFd >= 0 ||
            FwNvFilePath(path, ".new", newPath, sizeof(newPath)) != 0) {
        return TPM_RC_FAILURE;
    }
    /* The commit before this one has to be durable first */
    if (FwNvFileSyncPending(path) != TPM_RC_SUCCESS) {
        return TPM_RC_FAILURE;
    }
    if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_CREATE)) {
        return TPM_RC_FAILURE;
    }
    /* A power loss can leave one behind */
    (void)unlink(newPath);
    fwNvFileNewFd = open(newPath,
        FwNvFileOpenFlags(O_RDWR | O_CREAT | O_EXCL), S_IRUSR | S_IWUSR);
    if (fwNvFileNewFd < 0) {
        return TPM_RC_FAILURE;
    }
    /* The mode of open() is subject to the umask, and this file becomes the
     * journal */
    if (fchmod(fwNvFileNewFd, S_IRUSR | S_IWUSR) != 0) {
        close(fwNvFileNewFd);
        fwNvFileNewFd = -1;
        (void)unlink(newPath);
        return TPM_RC_FAILURE;
    }
    fwNvFileNewEmpty = 1;
    return TPM_RC_SUCCESS;
}

/* End a commit: fsync the new file, rename it over the journal and fsync the
 * directory. After a power loss the directory names the old journal or the
 * new one, each complete. An aborted commit removes the new file. Returns
 * non-zero only while the journal is still the old one. */
static int FwNvFileCommit(void* ctx, int aborted)
{
    const char* path = (const char*)ctx;
    char newPath[FWTPM_NV_SIDE_MAX];
    int fd = fwNvFileNewFd;
    int dirFd;
    int rc = TPM_RC_SUCCESS;

    if (fd < 0) {
        return aborted ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
    }
    if (!aborted) {
        rc = FwNvFileNewLoad(path);
    }
    if (rc == TPM_RC_SUCCESS && !aborted &&
            (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_FSYNC) || fsync(fd) != 0)) {
        rc = TPM_RC_FAILURE;
    }
    fwNvFileNewFd = -1;
    close(fd);
    if (FwNvFilePath(path, ".new", newPath, sizeof(newPath)) != 0) {
        return TPM_RC_FAILURE;
    }
    if (rc == TPM_RC_SUCCESS && !aborted) {
        if (!FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_RENAME) &&
                rename(newPath, path) == 0) {
            /* When this fails the journal is the new one, so the commit is
             * in effect, but a power loss can still bring the old one back.
             * FwNvFileBegin syncs the directory before the next commit. */
            dirFd = FwNvFileOpenDir(path);
            if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_DIRSYNC) || dirFd < 0 ||
                    fsync(dirFd) != 0) {
                fwNvFileDirPending = 1;
                fwNvFileDirFd = dirFd;
            }
            else {
                close(dirFd);
            }
            return TPM_RC_SUCCESS;
        }
        rc = TPM_RC_FAILURE;
    }
    if (!FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_UNLINK)) {
        (void)unlink(newPath);
    }
    return rc;
}

/* Lock fd, opened at newPath. Servers that share a key file use the same
 * newPath, and only the one that holds its lock may change or remove it.
 * Returns 1 when newPath still names fd, 0 when it does not or the lock is
 * taken, and -1 on error. */
static int FwNvFileLockNew(const char* newPath, int fd, int op)
{
    struct stat fdSt;
    struct stat pathSt;

    if (flock(fd, op) != 0) {
        if (errno == EWOULDBLOCK) {
            return 0;
        }
        /* A file system without locks has no servers to keep apart */
        if (errno != EOPNOTSUPP && errno != ENOSYS
            #if ENOTSUP != EOPNOTSUPP
                && errno != ENOTSUP
            #endif
            ) {
            return -1;
        }
    }
    if (fstat(fd, &fdSt) != 0) {
        return -1;
    }
    if (lstat(newPath, &pathSt) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    return fdSt.st_dev == pathSt.st_dev && fdSt.st_ino == pathSt.st_ino;
}

/* Remove a <key file>.new that no running server is writing. It can be a
 * second name of the key file, so its content is never changed. Returns 1
 * when removed, 0 when there is nothing to remove, and -1 on error. NFS
 * gives an exclusive lock only on a file that is open for writing. */
static int FwNvFileDiscardKeyNew(const char* newPath, int op)
{
    int fd = open(newPath, FwNvFileOpenFlags(O_WRONLY | O_NONBLOCK));
    int rc = 1;

    /* With a umask that takes permissions from the owner, a server has its
     * new file open before fchmod() lets another open it, and can stop there.
     * The mode is set only on a file that cannot be read, which is no key. */
    if (fd < 0 && errno == EACCES) {
        fd = open(newPath, FwNvFileOpenFlags(O_RDONLY | O_NONBLOCK));
    }
    if (fd < 0 && errno == EACCES &&
            fchmodat(AT_FDCWD, newPath, S_IRUSR | S_IWUSR,
                AT_SYMLINK_NOFOLLOW) == 0) {
        fd = open(newPath, FwNvFileOpenFlags(O_WRONLY | O_NONBLOCK));
    }
    /* Another server can create the file from here on */
    if (fd < 0 && errno == ENOENT) {
        return 0;
    }
    /* A symlink or a FIFO is not a file that a server is writing. Any other
     * error does not tell. */
    if (fd < 0 && errno != ELOOP && errno != EMLINK && errno != ENXIO) {
        return -1;
    }
    if (fd >= 0) {
        rc = FwNvFileLockNew(newPath, fd, op);
    }
    if (rc == 1 && unlink(newPath) != 0) {
        rc = (errno == ENOENT) ? 0 : -1;
    }
    if (fd >= 0) {
        close(fd);
    }
    return rc;
}

/* Remove what a power loss during a commit, or during the creation of the
 * key file, left behind */
static void FwNvFileDiscardNew(const char* path)
{
    char newPath[FWTPM_NV_SIDE_MAX];
    char keyPath[FW_NV_KEY_PATH_MAX];
    char newKeyPath[FW_NV_KEY_SIDE_MAX];
    int keyPathRc = FwNvKeyFilePath(path, keyPath, sizeof(keyPath));
    int removed = 0;
    int keyRemoved = 0;

    fwNvFileKeySynced = 0;
    /* The start is about to fail, and a ".new" may be the key or journal */
    if (keyPathRc < 0) {
        return;
    }
    /* A commit that is not durable yet stays pending over a start, and holds
     * back the next commit, while the directory cannot be synced. Nothing in
     * the directory is changed then. */
    if (FwNvFileSyncPending(path) != TPM_RC_SUCCESS) {
        return;
    }
    /* A start loads the journal that the directory names */
    fwNvFileDirPending = 0;
    if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_UNLINK)) {
        return;
    }
    if (FwNvFilePath(path, ".new", newPath, sizeof(newPath)) == 0 &&
            unlink(newPath) == 0) {
        removed = 1;
    }
    if (keyPathRc == 1 &&
            FwNvFilePath(keyPath, ".new", newKeyPath,
                sizeof(newKeyPath)) == 0 &&
            FwNvFileDiscardKeyNew(newKeyPath, LOCK_EX | LOCK_NB) == 1) {
        keyRemoved = 1;
    }
    if ((removed || keyRemoved) &&
            !FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_DIRSYNC)) {
        if (removed) {
            (void)FwNvFileSyncDir(path);
        }
        if (keyRemoved) {
            (void)FwNvFileSyncDir(keyPath);
        }
    }
}

/* Create the key file so that it is complete: written to <keyPath>.new,
 * fsynced and linked to its name. link() fails when a key file is there, so
 * one is never replaced. A server that shares the key file can have published
 * its own key in between, so the caller reads the file back and uses the key
 * it holds. The directory is fsynced first, so that no key is published where
 * its name cannot be made durable. */
#define FW_NV_KEY_NEW_TRIES 100
static int FwNvFileCreateKey(const char* keyPath, const byte* key)
{
    char newPath[FW_NV_KEY_SIDE_MAX];
    int fd;
    int locked = 0;
    int tries = 0;
    int rc = TPM_RC_SUCCESS;

    if (FwNvFilePath(keyPath, ".new", newPath, sizeof(newPath)) != 0 ||
            FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY | FWTPM_NV_TEST_CREATE) ||
            FwNvFileSyncDir(keyPath) != TPM_RC_SUCCESS) {
        return TPM_RC_FAILURE;
    }
    do {
        fd = open(newPath, FwNvFileOpenFlags(O_WRONLY | O_CREAT | O_EXCL),
            S_IRUSR | S_IWUSR);
        if (fd >= 0) {
            locked = FwNvFileLockNew(newPath, fd, LOCK_EX);
            if (locked != 1) {
                close(fd);
            }
        }
        else if (errno != EEXIST ||
                FwNvFileDiscardKeyNew(newPath, LOCK_EX) < 0) {
            locked = -1;
        }
    } while (locked == 0 && ++tries < FW_NV_KEY_NEW_TRIES);
    if (locked != 1) {
        return TPM_RC_FAILURE;
    }
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0 ||
            FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY | FWTPM_NV_TEST_WRITE) ||
            FwNvFilePwrite(fd, 0, key, FWTPM_NV_KEY_SIZE) != 0 ||
            FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY | FWTPM_NV_TEST_FSYNC) ||
            fsync(fd) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == TPM_RC_SUCCESS &&
            (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY | FWTPM_NV_TEST_RENAME) ||
             (link(newPath, keyPath) != 0 && errno != EEXIST))) {
        rc = TPM_RC_FAILURE;
    }
    if (!FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY | FWTPM_NV_TEST_UNLINK)) {
        (void)unlink(newPath);
    }
    close(fd); /* releases the lock */
    return rc;
}

/* fsync a path of the key file. A file system that is read-only or has no
 * fsync, or a directory that the server cannot read, holds a key that was
 * there before the server. */
static int FwNvFileKeyFsync(int fd, int created)
{
    int rc = TPM_RC_SUCCESS;

    if (fd < 0) {
        return (!created && errno == EACCES) ? TPM_RC_SUCCESS :
            TPM_RC_FAILURE;
    }
    if (fsync(fd) != 0 && (created || (errno != EINVAL && errno != EROFS))) {
        rc = TPM_RC_FAILURE;
    }
    close(fd);
    return rc;
}

/* Make the key file and its name durable, before the first save of a start.
 * Its directory can be another one than that of the journal, and a start that
 * created it can have stopped before its fsync. */
static int FwNvFileKeySync(const char* keyPath, int created)
{
    if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY | FWTPM_NV_TEST_DIRSYNC) ||
            FwNvFileKeyFsync(open(keyPath, FwNvFileOpenFlags(O_RDONLY)),
                created) != TPM_RC_SUCCESS ||
            FwNvFileKeyFsync(FwNvFileOpenDir(keyPath), created) !=
                TPM_RC_SUCCESS) {
        return TPM_RC_FAILURE;
    }
    fwNvFileKeySynced = 1;
    return TPM_RC_SUCCESS;
}
#endif /* FWTPM_NV_FILE_ATOMIC */

static int FwNvFileRead(void* ctx, word32 offset, byte* buf, word32 size)
{
    const char* path = (const char*)ctx;
    FILE* f;
    int ret;

    if (FW_NV_FILE_TEST_STEP(0)) {
        return TPM_RC_FAILURE;
    }
#ifdef FWTPM_NV_FILE_ATOMIC
    if (fwNvFileNewFd >= 0) {
        ssize_t n = 0;
        word32 done = 0;

        if (FwNvFileNewLoad(path) != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        while (done < size) {
            n = pread(fwNvFileNewFd, buf + done, size - done,
                (off_t)(offset + done));
            if (n <= 0) {
                break;
            }
            done += (word32)n;
        }
        if (n < 0) {
            return TPM_RC_FAILURE;
        }
        XMEMSET(buf + done, 0xFF, size - done);
        return TPM_RC_SUCCESS;
    }
#endif

    /* A missing file and the region past its end read as erased NV, which is
     * how the journal recognizes first use. Anything else is a read error,
     * and FWTPM_NV_Init fails on it rather than regenerating. */
    f = fopen(path, "rb");
    if (f == NULL) {
        if (errno != ENOENT) {
            return TPM_RC_FAILURE;
        }
        XMEMSET(buf, 0xFF, size);
        return TPM_RC_SUCCESS;
    }

    if (fseek(f, (long)offset, SEEK_SET) != 0) {
        fclose(f);
        return TPM_RC_FAILURE;
    }

    ret = (int)fread(buf, 1, size, f);
    if (ret != (int)size && ferror(f)) {
        fclose(f);
        return TPM_RC_FAILURE;
    }
    fclose(f);

    if (ret < (int)size) {
        XMEMSET(buf + ret, 0xFF, size - (word32)ret);
    }

    return TPM_RC_SUCCESS;
}

static int FwNvFileWrite(void* ctx, word32 offset, const byte* buf,
    word32 size)
{
    const char* path = (const char*)ctx;
    FILE* f;
    int ret;
    long fileSize;

    /* The journal holds plaintext hierarchy seeds, auth values and private
     * keys, so it must never be created (or left) group/other readable. */
#if !defined(_WIN32)
    int fd;
    int oflags = O_RDWR | O_CREAT;
#endif

    if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_WRITE)) {
        return TPM_RC_FAILURE;
    }
#ifdef FWTPM_NV_FILE_ATOMIC
    if (fwNvFileNewFd >= 0) {
        if (FwNvFileNewLoad(path) != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        return FwNvFilePwrite(fwNvFileNewFd, offset, buf, size);
    }
#endif
#if !defined(_WIN32)
    #ifdef O_CLOEXEC
    oflags |= O_CLOEXEC;
    #endif
    #ifdef O_NOFOLLOW
    oflags |= O_NOFOLLOW;
    #endif
    fd = open(path, oflags, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        return TPM_RC_FAILURE;
    }
    /* Tighten an existing journal a prior umask left too permissive. */
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        return TPM_RC_FAILURE;
    }
    f = fdopen(fd, "r+b");
    if (f == NULL) {
        close(fd);
        return TPM_RC_FAILURE;
    }
#else
    /* Open for read+write if exists, otherwise create */
    f = fopen(path, "r+b");
    if (f == NULL) {
        f = fopen(path, "wb");
        if (f == NULL) {
            return TPM_RC_FAILURE;
        }
    }
#endif

    /* If writing past current end, extend with zeros */
    fseek(f, 0, SEEK_END);
    fileSize = ftell(f);
    if ((long)offset > fileSize) {
        byte zero = 0;
        long i;
        for (i = fileSize; i < (long)offset; i++) {
            if (fwrite(&zero, 1, 1, f) != 1) {
                fclose(f);
                return TPM_RC_FAILURE;
            }
        }
    }

    if (fseek(f, (long)offset, SEEK_SET) != 0) {
        fclose(f);
        return TPM_RC_FAILURE;
    }

    ret = (int)fwrite(buf, 1, size, f);
    /* Flush to stable storage so a crash cannot lose committed NV state */
    if (fflush(f) != 0) {
        fclose(f);
        return TPM_RC_FAILURE;
    }
#if !defined(_WIN32)
    if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_FSYNC) || fsync(fileno(f)) != 0) {
        fclose(f);
        return TPM_RC_FAILURE;
    }
#endif
    fclose(f);

    if (ret != (int)size) {
        return TPM_RC_FAILURE;
    }

    return TPM_RC_SUCCESS;
}

static int FwNvFileErase(void* ctx, word32 offset, word32 size)
{
    const char* path = (const char*)ctx;
#if !defined(_WIN32)
    int fd;
    int oflags = O_WRONLY | O_CREAT;
#else
    FILE* f;
#endif
    (void)offset;
    (void)size;

    if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_TRUNCATE)) {
        return TPM_RC_FAILURE;
    }
#ifdef FWTPM_NV_FILE_ATOMIC
    if (fwNvFileNewFd >= 0) {
        fwNvFileNewEmpty = 0;
        return (ftruncate(fwNvFileNewFd, 0) == 0) ?
            TPM_RC_SUCCESS : TPM_RC_FAILURE;
    }
#endif

    /* For file-based backend, truncate the file (owner-only, see write).
     * Truncate only after the permission check so a failed hardening does
     * not destroy an existing journal. */
#if !defined(_WIN32)
    #ifdef O_CLOEXEC
    oflags |= O_CLOEXEC;
    #endif
    #ifdef O_NOFOLLOW
    oflags |= O_NOFOLLOW;
    #endif
    fd = open(path, oflags, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        return TPM_RC_FAILURE;
    }
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        return TPM_RC_FAILURE;
    }
    if (ftruncate(fd, 0) != 0) {
        close(fd);
        return TPM_RC_FAILURE;
    }
    close(fd);
#else
    f = fopen(path, "wb");
    if (f == NULL) {
        return TPM_RC_FAILURE;
    }
    fclose(f);
#endif
    return TPM_RC_SUCCESS;
}

/* Default file-based HAL */
static FWTPM_NV_HAL fwNvDefaultHal = {
    FwNvFileRead,
    FwNvFileWrite,
    FwNvFileErase,
    (void*)FWTPM_NV_FILE,
    FWTPM_NV_MAX_SIZE,
    NULL, /* get_integrity_key: file backend uses a key file */
    0,    /* writeAlign: none */
    0,    /* appendOnly: 0 (byte-addressable) */
    0,    /* twoRegions: a full save replaces the file */
#ifdef FWTPM_NV_FILE_ATOMIC
    FwNvFileBegin,
    FwNvFileCommit,
#else
    NULL, /* begin, commit: the journal is written in place */
    NULL,
#endif
    NULL, /* read_counter, advance_counter: no rollback counter */
    NULL
};

#endif /* !NO_FILESYSTEM */

/* ========================================================================= */
/* TLV Marshal Helpers                                                       */
/* ========================================================================= */

static int FwNvMarshalU16(byte* buf, word32* pos, word32 maxSz, UINT16 val)
{
    if (*pos + 2 > maxSz) {
        return TPM_RC_FAILURE;
    }
    FwStoreU16LE(buf + *pos, val);
    *pos += 2;
    return 0;
}

static int FwNvMarshalU32(byte* buf, word32* pos, word32 maxSz, UINT32 val)
{
    if (*pos + 4 > maxSz) {
        return TPM_RC_FAILURE;
    }
    FwStoreU32LE(buf + *pos, val);
    *pos += 4;
    return 0;
}

static int FwNvMarshalBytes(byte* buf, word32* pos, word32 maxSz,
    const byte* data, word32 len)
{
    if (*pos + len > maxSz) {
        return TPM_RC_FAILURE;
    }
    if (len > 0) {
        XMEMCPY(buf + *pos, data, len);
    }
    *pos += len;
    return 0;
}

static int FwNvMarshalU8(byte* buf, word32* pos, word32 maxSz, UINT8 val)
{
    if (*pos + 1 > maxSz) {
        return TPM_RC_FAILURE;
    }
    buf[*pos] = val;
    *pos += 1;
    return 0;
}

static int FwNvUnmarshalU8(const byte* buf, word32* pos, word32 maxSz,
    UINT8* val)
{
    if (*pos + 1 > maxSz) {
        return TPM_RC_FAILURE;
    }
    *val = buf[*pos];
    *pos += 1;
    return 0;
}

static int FwNvUnmarshalU16(const byte* buf, word32* pos, word32 maxSz,
    UINT16* val)
{
    if (*pos + 2 > maxSz) {
        return TPM_RC_FAILURE;
    }
    *val = FwLoadU16LE(buf + *pos);
    *pos += 2;
    return 0;
}

static int FwNvUnmarshalU32(const byte* buf, word32* pos, word32 maxSz,
    UINT32* val)
{
    if (*pos + 4 > maxSz) {
        return TPM_RC_FAILURE;
    }
    *val = FwLoadU32LE(buf + *pos);
    *pos += 4;
    return 0;
}

static int FwNvUnmarshalBytes(const byte* buf, word32* pos, word32 maxSz,
    byte* data, word32 len)
{
    if (*pos + len > maxSz) {
        return TPM_RC_FAILURE;
    }
    if (len > 0) {
        XMEMCPY(data, buf + *pos, len);
    }
    *pos += len;
    return 0;
}

/* Marshal TPM2B_AUTH: UINT16 size + byte[size] */
static int FwNvMarshalAuth(byte* buf, word32* pos, word32 maxSz,
    const TPM2B_AUTH* auth)
{
    int rc;
    UINT16 sz = auth->size;
    if (sz > sizeof(auth->buffer)) {
        sz = 0;
    }
    rc = FwNvMarshalU16(buf, pos, maxSz, sz);
    if (rc == 0 && sz > 0) {
        rc = FwNvMarshalBytes(buf, pos, maxSz, auth->buffer, sz);
    }
    return rc;
}

static int FwNvUnmarshalAuth(const byte* buf, word32* pos, word32 maxSz,
    TPM2B_AUTH* auth)
{
    int rc;
    rc = FwNvUnmarshalU16(buf, pos, maxSz, &auth->size);
    if (rc == 0) {
        if (auth->size > sizeof(auth->buffer)) {
            auth->size = 0;
            return TPM_RC_FAILURE;
        }
        if (auth->size > 0) {
            rc = FwNvUnmarshalBytes(buf, pos, maxSz,
                auth->buffer, auth->size);
        }
    }
    return rc;
}

/* Marshal TPM2B_DIGEST: same as Auth */
static int FwNvMarshalDigest(byte* buf, word32* pos, word32 maxSz,
    const TPM2B_DIGEST* digest)
{
    return FwNvMarshalAuth(buf, pos, maxSz, (const TPM2B_AUTH*)digest);
}

static int FwNvUnmarshalDigest(const byte* buf, word32* pos, word32 maxSz,
    TPM2B_DIGEST* digest)
{
    return FwNvUnmarshalAuth(buf, pos, maxSz, (TPM2B_AUTH*)digest);
}

/* Marshal TPMT_PUBLIC using TPM2_Packet infrastructure.
 * Uses TPM2_Packet_AppendPublic which writes a BE size prefix + public area. */
static int FwNvMarshalPublic(byte* buf, word32* pos, word32 maxSz,
    TPMT_PUBLIC* pub)
{
    TPM2_Packet pkt;
    int markSz = 0;

    XMEMSET(&pkt, 0, sizeof(pkt));
    pkt.buf = buf + *pos;
    pkt.pos = 0;
    pkt.size = (int)(maxSz - *pos);

    TPM2_Packet_MarkU16(&pkt, &markSz);
    TPM2_Packet_AppendPublicArea(&pkt, pub);
    TPM2_Packet_PlaceU16(&pkt, markSz);

    if (pkt.overflow || pkt.pos <= 0 ||
            (word32)pkt.pos > (maxSz - *pos)) {
        return TPM_RC_FAILURE;
    }
    *pos += pkt.pos;
    return 0;
}

static int FwNvUnmarshalPublic(const byte* buf, word32* pos, word32 maxSz,
    TPMT_PUBLIC* pub)
{
    TPM2_Packet pkt;
    FWTPM_DECLARE_VAR(pub2b, TPM2B_PUBLIC);
    UINT16 pubSz;
    int rc = TPM_RC_SUCCESS;

    if (*pos > maxSz || maxSz - *pos < 2) {
        return TPM_RC_FAILURE;
    }
    pubSz = (UINT16)(((UINT16)buf[*pos] << 8) | buf[*pos + 1]);
    if ((word32)pubSz > maxSz - *pos - 2) {
        return TPM_RC_FAILURE;
    }

    FWTPM_CALLOC_VAR(pub2b, TPM2B_PUBLIC);
    if (rc == TPM_RC_SUCCESS) {
        XMEMSET(&pkt, 0, sizeof(pkt));
        pkt.buf = (byte*)(buf + *pos);
        pkt.pos = 0;
        pkt.size = (int)pubSz + 2;

        TPM2_Packet_ParsePublic(&pkt, pub2b);

        if (pkt.overflow || pkt.pos != pkt.size || pub2b->size != pubSz) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        /* authPolicy.size must equal the nameAlg digest size (Part 3
         * Sec.31.3) */
        if (pub2b->publicArea.authPolicy.size > 0 &&
                (int)pub2b->publicArea.authPolicy.size !=
                    TPM2_GetHashDigestSize(pub2b->publicArea.nameAlg)) {
            rc = FWTPM_NV_SKIP_ENTRY;
        }
        XMEMCPY(pub, &pub2b->publicArea, sizeof(TPMT_PUBLIC));

        *pos += pkt.pos;
    }
    FWTPM_FREE_VAR(pub2b);
    return rc;
}

/* Marshal TPM2B_NAME: UINT16 size + byte[size] */
static int FwNvMarshalName(byte* buf, word32* pos, word32 maxSz,
    const TPM2B_NAME* name)
{
    int rc;
    UINT16 sz = name->size;
    if (sz > sizeof(name->name)) {
        sz = 0;
    }
    rc = FwNvMarshalU16(buf, pos, maxSz, sz);
    if (rc == 0 && sz > 0) {
        rc = FwNvMarshalBytes(buf, pos, maxSz, name->name, sz);
    }
    return rc;
}

static int FwNvUnmarshalName(const byte* buf, word32* pos, word32 maxSz,
    TPM2B_NAME* name)
{
    int rc;
    rc = FwNvUnmarshalU16(buf, pos, maxSz, &name->size);
    if (rc == 0) {
        if (name->size > sizeof(name->name)) {
            name->size = 0;
            return TPM_RC_FAILURE;
        }
        if (name->size > 0) {
            rc = FwNvUnmarshalBytes(buf, pos, maxSz,
                name->name, name->size);
        }
    }
    return rc;
}

/* PCR state value: every digest in a TPM_MAX_DIGEST_SIZE field, zero padded,
 * then the update counter */
#define FWTPM_NV_PCR_STATE_SIZE ((word32)(IMPLEMENTATION_PCR * \
    FWTPM_PCR_BANKS * TPM_MAX_DIGEST_SIZE + 4))

static void FwNvMarshalPcrState(byte* buf, word32* pos, word32 maxSz,
    const FWTPM_CTX* ctx)
{
    int i;
    byte* field;

    if (*pos + FWTPM_NV_PCR_STATE_SIZE > maxSz) {
        return;
    }
    for (i = 0; i < IMPLEMENTATION_PCR * FWTPM_PCR_BANKS; i++) {
        field = buf + *pos;
        XMEMSET(field, 0, TPM_MAX_DIGEST_SIZE);
        XMEMCPY(field, FWTPM_PCR_DIGEST(ctx, i / FWTPM_PCR_BANKS,
            i % FWTPM_PCR_BANKS), FWTPM_PCR_BANK_SIZE(i % FWTPM_PCR_BANKS));
        *pos += TPM_MAX_DIGEST_SIZE;
    }
    FwNvMarshalU32(buf, pos, maxSz, ctx->pcrUpdateCounter);
}

/* PCR auth value at its largest: the bank mask, the auth, policy and policy
 * algorithm of every PCR, the staged allocation and the excluded PCR */
#define FWTPM_NV_PCR_AUTH_SIZE ((word32)(1 + IMPLEMENTATION_PCR * \
    (2 + 64 + 2 + 64 + 2) + 2 + 1 + FWTPM_PCR_BANKS * PCR_SELECT_MAX * 2))

static int FwNvPcrAnyExcluded(const FWTPM_CTX* ctx)
{
    int b, i;
    byte any = 0;

    for (b = 0; b < FWTPM_PCR_BANKS; b++) {
        for (i = 0; i < PCR_SELECT_MAX; i++) {
            any |= ctx->pcrExcluded[b][i] | ctx->pcrExcludedPending[b][i];
        }
    }
    return any != 0;
}

/* Bank count, then the current and staged excluded PCR of each bank. Nothing
 * is written when no PCR is excluded. */
static int FwNvMarshalPcrExcluded(const FWTPM_CTX* ctx, byte* buf,
    word32* pos, word32 maxSz)
{
    int rc;
    int b, i;

    if (!FwNvPcrAnyExcluded(ctx)) {
        return 0;
    }
    rc = FwNvMarshalU8(buf, pos, maxSz, FWTPM_PCR_BANKS);
    for (b = 0; b < FWTPM_PCR_BANKS; b++) {
        for (i = 0; i < PCR_SELECT_MAX && rc == 0; i++) {
            rc = FwNvMarshalU8(buf, pos, maxSz, ctx->pcrExcluded[b][i]);
        }
        for (i = 0; i < PCR_SELECT_MAX && rc == 0; i++) {
            rc = FwNvMarshalU8(buf, pos, maxSz,
                ctx->pcrExcludedPending[b][i]);
        }
    }
    return rc;
}

#ifndef FWTPM_NO_NV
/* Marshal TPMS_NV_PUBLIC manually (no packet function exists) */
static int FwNvMarshalNvPublic(byte* buf, word32* pos, word32 maxSz,
    const TPMS_NV_PUBLIC* nvPub)
{
    int rc;
    rc = FwNvMarshalU32(buf, pos, maxSz, nvPub->nvIndex);
    if (rc == 0) {
        rc = FwNvMarshalU16(buf, pos, maxSz, nvPub->nameAlg);
    }
    if (rc == 0) {
        rc = FwNvMarshalU32(buf, pos, maxSz, nvPub->attributes);
    }
    if (rc == 0) {
        rc = FwNvMarshalDigest(buf, pos, maxSz, &nvPub->authPolicy);
    }
    if (rc == 0) {
        rc = FwNvMarshalU16(buf, pos, maxSz, nvPub->dataSize);
    }
    return rc;
}

static int FwNvUnmarshalNvPublic(const byte* buf, word32* pos, word32 maxSz,
    TPMS_NV_PUBLIC* nvPub)
{
    int rc;
    UINT32 nvType = TPM_NT_ORDINARY;

    rc = FwNvUnmarshalU32(buf, pos, maxSz, &nvPub->nvIndex);
    if (rc == 0) {
        rc = FwNvUnmarshalU16(buf, pos, maxSz, &nvPub->nameAlg);
    }
    if (rc == 0) {
        rc = FwNvUnmarshalU32(buf, pos, maxSz, &nvPub->attributes);
    }
    if (rc == 0) {
        nvType = (nvPub->attributes & TPMA_NV_TPM_NT) >> 4;
    }
    if (rc == 0) {
        rc = FwNvUnmarshalDigest(buf, pos, maxSz, &nvPub->authPolicy);
    }
    if (rc == 0) {
        rc = FwNvUnmarshalU16(buf, pos, maxSz, &nvPub->dataSize);
    }

    if (rc == 0) {
        /* These checks are semantic, so perform them only after the complete
         * structure was consumed and structural truncation was ruled out. */
        if (((nvPub->nvIndex & HR_RANGE_MASK) != HR_NV_INDEX &&
                 (nvPub->nvIndex & HR_RANGE_MASK) != HR_EXTERNAL_NV) ||
                (nvType != TPM_NT_ORDINARY &&
                 nvType != TPM_NT_COUNTER &&
                 nvType != TPM_NT_BITS &&
                 nvType != TPM_NT_EXTEND) ||
                (nvPub->attributes & FWTPM_NV_RESERVED_ATTR_MASK) != 0 ||
                (nvPub->authPolicy.size > 0 &&
                 (int)nvPub->authPolicy.size !=
                    TPM2_GetHashDigestSize(nvPub->nameAlg)) ||
                nvPub->dataSize > FWTPM_MAX_NV_DATA) {
            rc = FWTPM_NV_SKIP_ENTRY;
        }
    }
    return rc;
}

/* ========================================================================= */
/* Entry-level marshal/unmarshal                                             */
/* ========================================================================= */

/* Marshal FWTPM_NvIndex → value bytes (variable length) */
static int FwNvMarshalNvIndex(byte* buf, word32* pos, word32 maxSz,
    const FWTPM_NvIndex* nv)
{
    int rc;
    UINT16 dataLen;

    /* nvHandle is embedded in nvPublic.nvIndex */
    rc = FwNvMarshalNvPublic(buf, pos, maxSz, &nv->nvPublic);
    if (rc == 0) {
        rc = FwNvMarshalAuth(buf, pos, maxSz, &nv->authValue);
    }
    if (rc == 0) {
        rc = FwNvMarshalU8(buf, pos, maxSz, (UINT8)nv->written);
    }
    /* Only marshal actual data bytes, not full FWTPM_MAX_NV_DATA */
    dataLen = nv->nvPublic.dataSize;
    if (dataLen > FWTPM_MAX_NV_DATA) {
        dataLen = FWTPM_MAX_NV_DATA;
    }
    if (rc == 0) {
        rc = FwNvMarshalU16(buf, pos, maxSz, dataLen);
    }
    if (rc == 0 && dataLen > 0) {
        rc = FwNvMarshalBytes(buf, pos, maxSz, nv->data, dataLen);
    }
    return rc;
}

static int FwNvUnmarshalNvIndex(const byte* buf, word32* pos, word32 maxSz,
    FWTPM_NvIndex* nv, UINT16* dataSz)
{
    int rc;
    int skipEntry = 0;
    UINT16 dataLen;
    UINT8 written = 0;

    XMEMSET(nv, 0, sizeof(FWTPM_NvIndex));
    nv->inUse = 1;
    *dataSz = 0;

    rc = FwNvUnmarshalNvPublic(buf, pos, maxSz, &nv->nvPublic);
    if (rc == FWTPM_NV_SKIP_ENTRY) {
        skipEntry = 1;
        rc = TPM_RC_SUCCESS;
    }
    if (rc == 0) {
        rc = FwNvUnmarshalAuth(buf, pos, maxSz, &nv->authValue);
    }
    if (rc == 0) {
        rc = FwNvUnmarshalU8(buf, pos, maxSz, &written);
        nv->written = (int)written;
    }
    if (rc == 0) {
        rc = FwNvUnmarshalU16(buf, pos, maxSz, &dataLen);
    }
    if (rc == 0) {
        if (dataLen > FWTPM_MAX_NV_DATA || *pos + dataLen > maxSz) {
            return TPM_RC_FAILURE;
        }
        /* The data stay in the record: the caller copies them to the pool */
        nv->data = (byte*)buf + *pos;
        *dataSz = dataLen;
        *pos += dataLen;
    }
    if (rc == TPM_RC_SUCCESS && skipEntry) {
        rc = FWTPM_NV_SKIP_ENTRY;
    }
    return rc;
}
#endif /* !FWTPM_NO_NV */

/* Set in the size of a private key in a record: the key is the prime p of
 * an RSA key. A size with it set is above FWTPM_MAX_PRIVKEY_DER. */
#define FWTPM_NV_PRIVKEY_PRIME  0x8000

/* Take the form of a private key out of its size in a record */
static int FwNvPrivKeyForm(const TPMT_PUBLIC* pub, UINT16* privSz,
    int* isPrime)
{
    *isPrime = 0;
    if (*privSz & FWTPM_NV_PRIVKEY_PRIME) {
        *privSz &= (UINT16)~FWTPM_NV_PRIVKEY_PRIME;
        if (pub->type != TPM_ALG_RSA || *privSz == 0 ||
                *privSz > pub->unique.rsa.size) {
            return TPM_RC_FAILURE;
        }
        *isPrime = 1;
    }
    if (*privSz > FWTPM_MAX_PRIVKEY_DER) {
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

/* A journal that needs more than a pool holds does not load */
static int FwNvPoolFull(int rc)
{
    if (rc == TPM_RC_MEMORY) {
        return rc;
    }
#ifdef DEBUG_WOLFTPM
    printf("fwTPM: the NV journal needs more than the private key pool or "
        "the NV data pool holds. FWTPM_FULL_POOLS sizes both for any "
        "journal.\n");
#endif
    return TPM_RC_NV_SPACE;
}

/* Marshal FWTPM_Object → value bytes */
static int FwNvMarshalObject(FWTPM_CTX* ctx, byte* buf, word32* pos,
    word32 maxSz, const FWTPM_Object* obj)
{
    int rc;
    UINT16 privSz;
    const byte* privKey;
    int privKeySize;
    int isPrime;

    FwPersistentStoredKey(ctx, obj, &privKey, &privKeySize, &isPrime);

    rc = FwNvMarshalU32(buf, pos, maxSz, obj->handle);
    if (rc == 0) {
        rc = FwNvMarshalPublic(buf, pos, maxSz, (TPMT_PUBLIC*)&obj->pub);
    }
    if (rc == 0) {
        rc = FwNvMarshalAuth(buf, pos, maxSz, &obj->authValue);
    }
    /* Only marshal actual private key bytes */
    privSz = (UINT16)privKeySize;
    if (privSz > FWTPM_MAX_PRIVKEY_DER) {
        privSz = 0;
    }
    if (rc == 0) {
        rc = FwNvMarshalU16(buf, pos, maxSz, (UINT16)(privSz |
            (isPrime ? FWTPM_NV_PRIVKEY_PRIME : 0)));
    }
    if (rc == 0 && privSz > 0) {
        rc = FwNvMarshalBytes(buf, pos, maxSz, privKey, privSz);
    }
    if (rc == 0) {
        rc = FwNvMarshalName(buf, pos, maxSz, &obj->name);
    }
    /* Hierarchy trails the historic layout so a pre-existing journal (which
     * lacks it) still unmarshals; access control needs it to enforce a
     * disabled hierarchy against reloaded persistent objects. */
    if (rc == 0) {
        rc = FwNvMarshalU32(buf, pos, maxSz, obj->hierarchy);
    }
    /* Appended last so an older record still parses */
    if (rc == 0) {
        rc = FwNvMarshalName(buf, pos, maxSz, &obj->qualifiedName);
    }
    if (rc == 0) {
        rc = FwNvMarshalDigest(buf, pos, maxSz, &obj->seedValue);
    }
    if (rc == 0) {
        rc = FwNvMarshalU8(buf, pos, maxSz, (UINT8)(obj->publicOnly != 0));
    }
    return rc;
}

static int FwNvUnmarshalObject(const byte* buf, word32* pos, word32 maxSz,
    FWTPM_Object* obj)
{
    int rc;
    int skipEntry = 0;
    UINT16 privSz;
    UINT8 publicOnly = 0;

    XMEMSET(obj, 0, sizeof(FWTPM_Object));

    rc = FwNvUnmarshalU32(buf, pos, maxSz, &obj->handle);
    if (rc == 0) {
        rc = FwNvUnmarshalPublic(buf, pos, maxSz, &obj->pub);
        if (rc == FWTPM_NV_SKIP_ENTRY) {
            skipEntry = 1;
            rc = TPM_RC_SUCCESS;
        }
    }
    if (rc == 0) {
        rc = FwNvUnmarshalAuth(buf, pos, maxSz, &obj->authValue);
    }
    if (rc == 0) {
        rc = FwNvUnmarshalU16(buf, pos, maxSz, &privSz);
    }
    if (rc == 0) {
        rc = FwNvPrivKeyForm(&obj->pub, &privSz, &obj->privKeyPrime);
    }
    if (rc == 0 && *pos + privSz > maxSz) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        /* The key stays in the record: the caller copies it to the pool */
        obj->privKeySize = (int)privSz;
        obj->privKey = (byte*)buf + *pos;
        *pos += privSz;
    }
    if (rc == 0) {
        rc = FwNvUnmarshalName(buf, pos, maxSz, &obj->name);
    }
    /* Optional trailing hierarchy. A pre-existing journal lacks it: a
     * platform-range record is unambiguously platform, but an owner-range
     * record's owner-vs-endorsement provenance is unknown, so it is left 0
     * and the access-control gate enforces both storage and endorsement
     * disables conservatively for it. */
    if (rc == 0 && *pos + 4 <= maxSz) {
        rc = FwNvUnmarshalU32(buf, pos, maxSz, &obj->hierarchy);
    }
    else if (rc == 0 && obj->handle >= PLATFORM_PERSISTENT) {
        obj->hierarchy = TPM_RH_PLATFORM;
    }
    /* Optional trailing Qualified Name. A record written without it does
     * not say what the parent was, so the Name stands in. */
    if (rc == 0 && *pos + 2 <= maxSz) {
        rc = FwNvUnmarshalName(buf, pos, maxSz, &obj->qualifiedName);
    }
    else if (rc == 0) {
        obj->qualifiedName = obj->name;
    }
    /* Optional trailing seedValue, empty in a record written without it */
    if (rc == 0 && *pos + 2 <= maxSz) {
        rc = FwNvUnmarshalDigest(buf, pos, maxSz, &obj->seedValue);
    }
    /* Optional trailing public-only flag. A record written without it holds
     * a public-only object when it has no private data. */
    if (rc == 0 && *pos + 1 <= maxSz) {
        rc = FwNvUnmarshalU8(buf, pos, maxSz, &publicOnly);
        obj->publicOnly = (publicOnly != 0);
    }
    else if (rc == 0) {
        obj->publicOnly = (obj->privKeySize == 0);
    }
    if (rc == 0) {
        /* Validate the handle after consuming the complete record so a
         * truncated entry cannot be mistaken for a legacy semantic reject. */
        if (obj->handle < PERSISTENT_FIRST ||
                obj->handle > PERSISTENT_LAST) {
            skipEntry = 1;
        }
        if (skipEntry) {
            rc = FWTPM_NV_SKIP_ENTRY;
        }
        else {
            obj->used = 1;
        }
    }
    return rc;
}

/* Marshal FWTPM_PrimaryCache → value bytes */
static int FwNvMarshalPrimaryCache(byte* buf, word32* pos, word32 maxSz,
    const FWTPM_PrimaryCache* cache)
{
    int rc;
    UINT16 privSz;

    rc = FwNvMarshalU32(buf, pos, maxSz, cache->hierarchy);
    if (rc == 0) {
        rc = FwNvMarshalBytes(buf, pos, maxSz, cache->templateHash,
            WC_SHA256_DIGEST_SIZE);
    }
    if (rc == 0) {
        rc = FwNvMarshalPublic(buf, pos, maxSz, (TPMT_PUBLIC*)&cache->pub);
    }
    privSz = (UINT16)cache->privKeySize;
    if (privSz > FWTPM_MAX_PRIVKEY_DER) {
        privSz = 0;
    }
    if (rc == 0) {
        rc = FwNvMarshalU16(buf, pos, maxSz, (UINT16)(privSz |
            (cache->privKeyPrime ? FWTPM_NV_PRIVKEY_PRIME : 0)));
    }
    if (rc == 0 && privSz > 0) {
        rc = FwNvMarshalBytes(buf, pos, maxSz, cache->privKey, privSz);
    }
    return rc;
}

static int FwNvUnmarshalPrimaryCache(const byte* buf, word32* pos,
    word32 maxSz, FWTPM_PrimaryCache* cache)
{
    int rc;
    int skipEntry = 0;
    UINT16 privSz;

    XMEMSET(cache, 0, sizeof(FWTPM_PrimaryCache));

    rc = FwNvUnmarshalU32(buf, pos, maxSz, &cache->hierarchy);
    if (rc == 0) {
        rc = FwNvUnmarshalBytes(buf, pos, maxSz, cache->templateHash,
            WC_SHA256_DIGEST_SIZE);
    }
    if (rc == 0) {
        rc = FwNvUnmarshalPublic(buf, pos, maxSz, &cache->pub);
        if (rc == FWTPM_NV_SKIP_ENTRY) {
            skipEntry = 1;
            rc = TPM_RC_SUCCESS;
        }
    }
    if (rc == 0) {
        rc = FwNvUnmarshalU16(buf, pos, maxSz, &privSz);
    }
    if (rc == 0) {
        rc = FwNvPrivKeyForm(&cache->pub, &privSz, &cache->privKeyPrime);
    }
    if (rc == 0 && *pos + privSz > maxSz) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        cache->privKeySize = (int)privSz;
        cache->privKey = (byte*)buf + *pos;
        *pos += privSz;
    }
    if (rc == 0) {
        if (skipEntry) {
            rc = FWTPM_NV_SKIP_ENTRY;
        }
        else {
            cache->used = 1;
        }
    }
    return rc;
}

/* ========================================================================= */
/* Journal Integrity                                                         */
/* ========================================================================= */

#if !defined(NO_FILESYSTEM)
#if !defined(_WIN32)
/* Returns 1 with the key, 0 when the key file cannot be opened, and -1 when
 * it is not trusted or not complete */
static int FwNvKeyFileRead(const char* keyPath, byte* key)
{
    int fd;
    int ret = -1;
    int flags = O_RDONLY;
    struct stat st;

    /* O_NOFOLLOW blocks a symlink swap to an attacker-chosen target */
    #ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
    #endif
    fd = open(keyPath, flags);
    if (fd < 0) {
        return 0;
    }
    /* Only trust a regular file we own with no group/other access */
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_uid == geteuid() &&
            (st.st_mode & (S_IRWXG | S_IRWXO)) == 0 &&
            read(fd, key, FWTPM_NV_KEY_SIZE) == (ssize_t)FWTPM_NV_KEY_SIZE) {
        ret = 1;
    }
    close(fd);
    return ret;
}
#endif

/* Load, or create on first use, the integrity key file of the default file
 * backend so journal integrity is enabled without integrator action. Returns
 * 1 with the key, and a negative value when the key file is there but not
 * trusted or not readable, or cannot be created: the journal is then not
 * taken as one without a key. Without create a missing key file is an error,
 * for a journal that is already sealed with one. */
static int FwNvLoadOrCreateKeyFile(FWTPM_CTX* ctx, byte* key, word32* keySz,
    int create)
{
    const char* nvPath = (const char*)ctx->nvHal.ctx;
    char keyPath[FW_NV_KEY_PATH_MAX];
    int ok = 0;
    int pathRc;
#if !defined(_WIN32)
    #ifndef FWTPM_NV_FILE_ATOMIC
    int kfd;
    int kflags = O_CREAT | O_EXCL | O_WRONLY;
    #else
    int created = 0;
    #endif
    int state;
#else
    FILE* f;
#endif

    if (nvPath == NULL) {
        return 0;
    }
    if (FW_NV_FILE_TEST_STEP(0)) {
        return -1;
    }
    pathRc = FwNvKeyFilePath(nvPath, keyPath, sizeof(keyPath));
    if (pathRc != 1) {
        return pathRc;
    }

#if !defined(_WIN32)
    state = FwNvKeyFileRead(keyPath, key);
    ok = (state == 1);
    if (state == 0) {
        if (!create ||
                wc_RNG_GenerateBlock(&ctx->rng, key, FWTPM_NV_KEY_SIZE) != 0) {
            return -1;
        }
    #ifdef FWTPM_NV_FILE_ATOMIC
        ok = (FwNvFileCreateKey(keyPath, key) == TPM_RC_SUCCESS &&
            FwNvKeyFileRead(keyPath, key) == 1);
        created = 1;
    #else
        /* O_EXCL prevents a pre-creation race */
        #ifdef O_NOFOLLOW
        kflags |= O_NOFOLLOW;
        #endif
        if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY | FWTPM_NV_TEST_CREATE)) {
            return -1;
        }
        kfd = open(keyPath, kflags, S_IRUSR | S_IWUSR);
        if (kfd >= 0) {
            if (FW_NV_FILE_TEST_STEP(FWTPM_NV_TEST_KEY |
                    FWTPM_NV_TEST_WRITE)) {
                close(kfd);
                return -1;
            }
            ok = (write(kfd, key, FWTPM_NV_KEY_SIZE) ==
                (ssize_t)FWTPM_NV_KEY_SIZE);
            close(kfd);
            /* A short key file would be rejected on every later start */
            if (!ok) {
                (void)unlink(keyPath);
            }
        }
    #endif /* FWTPM_NV_FILE_ATOMIC */
    }
    #ifdef FWTPM_NV_FILE_ATOMIC
    if (ok && (created || (create && !fwNvFileKeySynced))) {
        ok = (FwNvFileKeySync(keyPath, created) == TPM_RC_SUCCESS);
    }
    #endif
#else
    f = fopen(keyPath, "rb");
    if (f != NULL) {
        ok = ((int)fread(key, 1, FWTPM_NV_KEY_SIZE, f) == FWTPM_NV_KEY_SIZE);
        fclose(f);
    }
    else {
        if (!create ||
                wc_RNG_GenerateBlock(&ctx->rng, key, FWTPM_NV_KEY_SIZE) != 0) {
            return -1;
        }
        f = fopen(keyPath, "wb");
        if (f != NULL) {
            ok = ((int)fwrite(key, 1, FWTPM_NV_KEY_SIZE, f)
                == FWTPM_NV_KEY_SIZE);
            fclose(f);
        }
    }
#endif

    if (ok) {
        *keySz = FWTPM_NV_KEY_SIZE;
        return 1;
    }
    TPM2_ForceZero(key, FWTPM_NV_KEY_SIZE);
    return -1;
}
#endif /* !NO_FILESYSTEM */

/* Resolve the journal integrity key: a platform-provided device secret if
 * the HAL supplies one, else the default file backend's key file. Returns 1
 * with a key and 0 when there is none. A HAL key callback that fails, or a
 * key file that can be neither read nor created, returns a negative value:
 * the journal it authenticates must then be neither loaded nor written. */
static int FwNvGetIntegrityKeyEx(FWTPM_CTX* ctx, byte* key, word32* keySz,
    int createFile)
{
    *keySz = 0;
    if (ctx->nvHal.get_integrity_key != NULL) {
        *keySz = FWTPM_NV_KEY_SIZE;
        if (ctx->nvHal.get_integrity_key(ctx->nvHal.ctx, key, keySz) == 0 &&
                *keySz > 0 && *keySz <= FWTPM_NV_KEY_SIZE) {
            return 1;
        }
        TPM2_ForceZero(key, FWTPM_NV_KEY_SIZE);
        *keySz = 0;
        return -1;
    }
#if !defined(NO_FILESYSTEM)
    if (ctx->nvHal.read == FwNvFileRead) {
        return FwNvLoadOrCreateKeyFile(ctx, key, keySz, createFile);
    }
#else
    (void)createFile;
#endif
    return 0;
}

static int FwNvGetIntegrityKey(FWTPM_CTX* ctx, byte* key, word32* keySz)
{
    return FwNvGetIntegrityKeyEx(ctx, key, keySz, 1);
}

/* A storage callback may return any non-zero value on failure. The result can
 * become the response code, so only the codes that describe a storage failure
 * are kept. */
static int FwNvHalResult(int rc)
{
    if (rc != 0 && rc != TPM_RC_FAILURE && rc != TPM_RC_NV_RATE) {
        rc = TPM_RC_NV_UNAVAILABLE;
    }
    return rc;
}

/* Write via the HAL. Byte-addressable backends pass through. In append-only
 * mode (writeAlign > 1) writes are forward into erased space; bytes accumulate
 * in a pending program granule, flushed once full so a cell is never rewritten
 * and hal->write is a plain program. A new granule must start aligned. */
static int FwNvHalWrite(FWTPM_CTX* ctx, word32 offset, const byte* buf,
    word32 size)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;

    if (hal->write == NULL) {
        return TPM_RC_FAILURE;
    }
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    if (FW_NV_APPEND_ONLY(hal) && hal->writeAlign > 1) {
        word32 align = hal->writeAlign;
        word32 src = 0;
        word32 n;
        int rc;

        if (size == 0) {
            return TPM_RC_SUCCESS;
        }
        if (size > hal->maxSize || offset > hal->maxSize - size) {
            return TPM_RC_FAILURE;
        }
        if (ctx->nvGranuleFill == 0 ||
                offset != ctx->nvGranuleBase + ctx->nvGranuleFill) {
            if (ctx->nvGranuleFill != 0 || (offset % align) != 0) {
                return TPM_RC_FAILURE; /* must start a granule aligned */
            }
            ctx->nvGranuleBase = offset;
        }
        while (src < size) {
            n = align - ctx->nvGranuleFill;
            if (n > size - src) {
                n = size - src;
            }
            XMEMCPY((byte*)ctx->nvGranule + ctx->nvGranuleFill, buf + src, n);
            ctx->nvGranuleFill += n;
            src += n;
            if (ctx->nvGranuleFill == align) {
                rc = FwNvHalResult(hal->write(hal->ctx, ctx->nvGranuleBase,
                    (const byte*)ctx->nvGranule, align));
                if (rc != 0) {
                    return rc;
                }
                ctx->nvGranuleBase += align;
                ctx->nvGranuleFill = 0;
            }
        }
        return TPM_RC_SUCCESS;
    }
#endif
    return FwNvHalResult(hal->write(hal->ctx, offset, buf, size));
}

/* Read via the HAL, overlaying the pending program granule (append-only) so a
 * freshly appended entry reads back before it is flushed (e.g. for the MAC). */
static int FwNvHalRead(FWTPM_CTX* ctx, word32 offset, byte* buf, word32 size)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    int rc;

    if (hal->read == NULL) {
        return TPM_RC_FAILURE;
    }
    rc = FwNvHalResult(hal->read(hal->ctx, offset, buf, size));
    if (rc != 0) {
        return rc;
    }
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    if (FW_NV_APPEND_ONLY(hal) && hal->writeAlign > 1 &&
            ctx->nvGranuleFill > 0 && size > 0) {
        word32 pStart = ctx->nvGranuleBase;
        word32 pEnd = ctx->nvGranuleBase + ctx->nvGranuleFill;
        word32 a = (offset > pStart) ? offset : pStart;
        word32 b = ((offset + size) < pEnd) ? (offset + size) : pEnd;
        if (a < b) {
            XMEMCPY(buf + (a - offset),
                (const byte*)ctx->nvGranule + (a - pStart), b - a);
        }
    }
#endif
    return TPM_RC_SUCCESS;
}

/* HMAC-SHA256 over the journal body [header .. writePos). */
static int FwNvComputeJournalMac(FWTPM_CTX* ctx, const byte* key,
    word32 keySz, byte* macOut)
{
    FWTPM_DECLARE_VAR(hmac, Hmac);
    byte chunk[256];
    word32 off = sizeof(FWTPM_NV_HEADER);
    int readRc = 0;
    int rc = 0;

    FWTPM_ALLOC_VAR(hmac, Hmac);

    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256, key, keySz);
    }
    while (rc == 0 && off < ctx->nvWritePos) {
        word32 n = ctx->nvWritePos - off;
        if (n > sizeof(chunk)) {
            n = sizeof(chunk);
        }
        readRc = FwNvHalRead(ctx, off, chunk, n);
        rc = readRc;
        if (rc == 0) {
            rc = wc_HmacUpdate(hmac, chunk, n);
        }
        off += n;
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmac, macOut);
    }
    wc_ForceZero(chunk, sizeof(chunk));
    wc_HmacFree(hmac);
    FWTPM_FREE_VAR(hmac);
    if (rc != 0 && readRc == 0 && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}

/* ========================================================================= */
/* Journal Operations                                                        */
/* ========================================================================= */

/* Write NV header at offset 0. The caller resolves the integrity key, as it
 * has to be there before the journal is touched; keySz is 0 without one. */
static int FwNvWriteHeader(FWTPM_CTX* ctx, const byte* key, word32 keySz)
{
    byte hdr[sizeof(FWTPM_NV_HEADER)]; /* 4 x UINT32 = 16 bytes */
    FWTPM_NV_HAL* hal = &ctx->nvHal;

    byte mac[FWTPM_NV_MAC_SIZE];
    int rc;

    FwStoreU32LE(hdr + 0,  FWTPM_NV_MAGIC);
    FwStoreU32LE(hdr + 4,  FWTPM_NV_VERSION);
    FwStoreU32LE(hdr + 8,  ctx->nvWritePos);
    FwStoreU32LE(hdr + 12, hal->maxSize);

    rc = FwNvHalWrite(ctx, 0, hdr, sizeof(hdr));

    /* Rewrite the trailing MAC in place (byte-addressable only; append-only
     * commits integrity via FwNvAppendCheckpoint instead). */
    if (rc == TPM_RC_SUCCESS && !FW_NV_APPEND_ONLY(hal) && keySz > 0) {
        rc = FwNvComputeJournalMac(ctx, key, keySz, mac);
        if (rc == TPM_RC_SUCCESS) {
            rc = FwNvHalWrite(ctx, ctx->nvWritePos, mac, sizeof(mac));
        }
    }
    return rc;
}

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
/* Append-only commit: append a MAC-checkpoint entry over the body so far, with
 * 0xFF pad in its value to round writePos up to writeAlign (the next commit
 * then starts on a fresh program granule; the loader skips it on replay). */
static int FwNvAppendCheckpoint(FWTPM_CTX* ctx)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte key[FWTPM_NV_KEY_SIZE];
    byte mac[FWTPM_NV_MAC_SIZE];
    byte tlvHdr[TLV_HDR_SIZE];
    byte ff[64];
    word32 keySz = 0;
    word32 macLen = 0;
    word32 align;
    word32 padLen;
    word32 valueLen;
    word32 padDone;
    word32 padChunk;
    int haveKey;
    int rc = TPM_RC_SUCCESS;

    if (hal->write == NULL) {
        return TPM_RC_FAILURE;
    }

    /* MAC over [header .. current writePos) (this entry not included). */
    haveKey = FwNvGetIntegrityKey(ctx, key, &keySz);
    if (haveKey < 0) {
        return TPM_RC_FAILURE;
    }
    if (haveKey) {
        rc = FwNvComputeJournalMac(ctx, key, keySz, mac);
        TPM2_ForceZero(key, sizeof(key));
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        macLen = FWTPM_NV_MAC_SIZE;
    }

    /* Pad so writePos lands on a writeAlign boundary after this entry. */
    align = hal->writeAlign;
    if (align < 1) {
        align = 1;
    }
    padLen = (align - ((ctx->nvWritePos + TLV_HDR_SIZE + macLen) % align))
        % align;
    valueLen = macLen + padLen;
    if (valueLen > 0xFFFF) {
        return TPM_RC_FAILURE; /* writeAlign too large for a TLV length */
    }

    FwStoreU16LE(tlvHdr, FWTPM_NV_TAG_MAC);
    FwStoreU16LE(tlvHdr + 2, (UINT16)valueLen);
    rc = FwNvHalWrite(ctx, ctx->nvWritePos, tlvHdr, TLV_HDR_SIZE);
    if (rc == TPM_RC_SUCCESS && macLen > 0) {
        rc = FwNvHalWrite(ctx, ctx->nvWritePos + TLV_HDR_SIZE, mac, macLen);
    }
    /* Write 0xFF alignment pad (0xFF leaves write-once cells erased). */
    XMEMSET(ff, 0xFF, sizeof(ff));
    padDone = 0;
    while (rc == TPM_RC_SUCCESS && padDone < padLen) {
        padChunk = padLen - padDone;
        if (padChunk > sizeof(ff)) {
            padChunk = sizeof(ff);
        }
        rc = FwNvHalWrite(ctx,
            ctx->nvWritePos + TLV_HDR_SIZE + macLen + padDone, ff, padChunk);
        padDone += padChunk;
    }
    if (rc == TPM_RC_SUCCESS) {
        ctx->nvWritePos += TLV_HDR_SIZE + valueLen;
    }
    return rc;
}
#endif /* WOLFTPM_FWTPM_NV_APPEND_ONLY */

/* A byte-addressable HAL may take a journal commit as a whole */
static int FwNvHalHasCommit(const FWTPM_NV_HAL* hal)
{
    return !FW_NV_APPEND_ONLY(hal) && hal->begin != NULL &&
        hal->commit != NULL;
}

#ifndef FWTPM_NO_NV
/* Journal tag of an NV index record, chosen by the index handle range */
static UINT16 FwNvIndexTag(TPMI_RH_NV_INDEX nvIndex)
{
    UINT16 tag = FWTPM_NV_TAG_NV_INDEX;
    if ((nvIndex & HR_RANGE_MASK) == HR_EXTERNAL_NV) {
        tag = FWTPM_NV_TAG_NV_INDEX_EXT;
    }
    return tag;
}

static UINT32 FwNvIndexRangeForTag(UINT16 tag)
{
    UINT32 range = HR_NV_INDEX;
    if (tag == FWTPM_NV_TAG_NV_INDEX_EXT) {
        range = HR_EXTERNAL_NV;
    }
    return range;
}
#endif /* !FWTPM_NO_NV */

/* A deletion cannot be captured by compaction of the live context (which
 * still holds the item), so these tombstone tags must not be treated as
 * committed-by-compaction. */
static int FwNvTagIsDelete(UINT16 tag)
{
    return tag == FWTPM_NV_TAG_NV_INDEX_DEL ||
           tag == FWTPM_NV_TAG_PERSISTENT_DEL ||
           tag == FWTPM_NV_TAG_PRIMARY_CACHE_DEL;
}

#ifdef FWTPM_STATE_RESUME_REQUIRES_COUNTER
#ifdef WOLFTPM_FWTPM_UNIT_TEST
static int fwNvTestAnyResume;

void FWTPM_NV_TestAnyResume(int on)
{
    fwNvTestAnyResume = on;
}
    #define FW_NV_TEST_ANY_RESUME  fwNvTestAnyResume
#else
    #define FW_NV_TEST_ANY_RESUME  0
#endif

/* Only a format 5 journal has a generation to check */
int FWTPM_NV_HasRollbackCheck(const FWTPM_CTX* ctx)
{
    if (FW_NV_TEST_ANY_RESUME) {
        return 1;
    }
#ifdef FWTPM_NV_FORMAT4
    (void)ctx;
    return 0;
#else
    return ctx->nvFmt5 && ctx->nvHal.read_counter != NULL &&
        ctx->nvHal.advance_counter != NULL &&
        ctx->nvHal.get_integrity_key != NULL;
#endif
}

int FWTPM_NV_IsCounted(const FWTPM_CTX* ctx)
{
#ifdef FWTPM_NV_FORMAT4
    (void)ctx;
    return 1;
#else
    return !ctx->nvUncounted;
#endif
}
#endif /* FWTPM_STATE_RESUME_REQUIRES_COUNTER */

#ifndef FWTPM_NV_FORMAT4
/* ========================================================================= */
/* Format 5 journal                                                          */
/* ========================================================================= */

/* The image starts with a 32-byte header that is written once:
 *   magic(4) version(4) seq(4) size(4) writeAlign(2) flags(2) base(4) 0(8)
 * padded with 0xFF to the write granule, then a retire slot of one granule
 * (4 bytes on byte-writable media) that stays erased while the image is in
 * use, then the entries. A commit is the entries of one change followed by a
 * commit record, whose MAC is chained:
 *   C0 = HMAC(key, "fwTPM-NV5" || header)
 *   Cn = HMAC(key, Cn-1 || bytes since the record before || tag and length)
 * so nothing that is committed is written again. */
static const byte fwNv5Label[9] = {
    'f', 'w', 'T', 'P', 'M', '-', 'N', 'V', '5'
};
/* Without an integrity key the chain only detects accidental damage */
static const byte fwNv5NoKey[FWTPM_NV_KEY_SIZE] = { 0 };

#ifdef WOLFTPM_FWTPM_UNIT_TEST
static int fwNvTestFormat4;

void FWTPM_NV_TestFormat4(int on)
{
    fwNvTestFormat4 = on;
}
#endif

/* Every HAL but the file backend, which commits by replacing its file */
static int FwNvWantFormat5(const FWTPM_NV_HAL* hal)
{
#ifdef WOLFTPM_FWTPM_UNIT_TEST
    if (fwNvTestFormat4) {
        return 0;
    }
#endif
#ifndef NO_FILESYSTEM
    if (hal->read == FwNvFileRead) {
        return 0;
    }
#endif
    (void)hal;
    return 1;
}

static word32 FwNvAlign(const FWTPM_NV_HAL* hal)
{
    if (FW_NV_APPEND_ONLY(hal) && hal->writeAlign > 1) {
        return hal->writeAlign;
    }
    return 1;
}

static word32 FwNvRoundUp(word32 val, word32 align)
{
    word32 rem = val % align;

    return (rem == 0) ? val : val + (align - rem);
}

/* A format 5 commit record: TLV header, MAC, then the UINT32 generation,
 * which the MAC also covers */
#define FW_NV5_GEN_SIZE      4
#define FW_NV5_COMMIT_FIXED  (TLV_HDR_SIZE + FWTPM_NV_MAC_SIZE + \
                              FW_NV5_GEN_SIZE)

static int FwNv5HasCounter(const FWTPM_NV_HAL* hal)
{
    return hal->read_counter != NULL && hal->advance_counter != NULL;
}

/* Move the counter to the commit that is now durable */
static int FwNv5Advance(FWTPM_CTX* ctx)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;

    if (!FwNv5HasCounter(hal)) {
        return TPM_RC_SUCCESS;
    }
    if (hal->advance_counter(hal->ctx, ctx->nvGen) != 0) {
        ctx->nvUncounted = 1;
        return TPM_RC_NV_UNAVAILABLE;
    }
    ctx->nvUncounted = 0;
    return TPM_RC_SUCCESS;
}

/* A commit whose advance failed is counted before another is written: two
 * ahead of the counter does not load */
static int FwNv5Counted(FWTPM_CTX* ctx)
{
    return ctx->nvUncounted ? FwNv5Advance(ctx) : TPM_RC_SUCCESS;
}

static word32 FwNv5DataStart(word32 align)
{
    return FwNvRoundUp(FWTPM_NV5_HDR_SIZE, align) + FwNvRoundUp(4, align);
}

/* Where the image in use ends */
static word32 FwNv5Limit(const FWTPM_CTX* ctx)
{
    if (ctx->nvTwo) {
        return ctx->nvBase + ctx->nvHal.maxSize / 2;
    }
    return ctx->nvHal.maxSize;
}

/* HMAC-SHA256 over chain || pre || journal[from .. to) || post */
static int FwNv5Mac(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    const byte* chain, const byte* pre, word32 preSz, word32 from, word32 to,
    const byte* post, word32 postSz, byte* macOut)
{
    FWTPM_DECLARE_VAR(hmac, Hmac);
    byte chunk[64];
    word32 n;
    int readRc = 0;
    int rc = 0;

    FWTPM_ALLOC_VAR(hmac, Hmac);

    if (keySz == 0) {
        key = fwNv5NoKey;
        keySz = (word32)sizeof(fwNv5NoKey);
    }
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(hmac, WC_SHA256, key, keySz);
    }
    if (rc == 0 && chain != NULL) {
        rc = wc_HmacUpdate(hmac, chain, FWTPM_NV_MAC_SIZE);
    }
    if (rc == 0 && preSz > 0) {
        rc = wc_HmacUpdate(hmac, pre, preSz);
    }
    while (rc == 0 && from < to) {
        n = to - from;
        if (n > sizeof(chunk)) {
            n = sizeof(chunk);
        }
        readRc = FwNvHalRead(ctx, from, chunk, n);
        rc = readRc;
        if (rc == 0) {
            rc = wc_HmacUpdate(hmac, chunk, n);
        }
        from += n;
    }
    if (rc == 0 && postSz > 0) {
        rc = wc_HmacUpdate(hmac, post, postSz);
    }
    if (rc == 0) {
        rc = wc_HmacFinal(hmac, macOut);
    }
    wc_ForceZero(chunk, sizeof(chunk));
    wc_HmacFree(hmac);
    FWTPM_FREE_VAR(hmac);
    if (rc != 0 && readRc == 0 && rc != TPM_RC_MEMORY) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}

static int FwNv5WritePad(FWTPM_CTX* ctx, word32 offset, word32 len)
{
    byte ff[64];
    word32 n;
    int rc = TPM_RC_SUCCESS;

    XMEMSET(ff, 0xFF, sizeof(ff));
    while (rc == TPM_RC_SUCCESS && len > 0) {
        n = (len > sizeof(ff)) ? (word32)sizeof(ff) : len;
        rc = FwNvHalWrite(ctx, offset, ff, n);
        offset += n;
        len -= n;
    }
    return rc;
}

/* Start an image at base and make it the one the context writes to */
static int FwNv5WriteHeader(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    word32 base, word32 limit, word32 seq, UINT16 flags)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte hdr[FWTPM_NV5_HDR_SIZE];
    word32 align = FwNvAlign(hal);
    word32 span = FwNvRoundUp(FWTPM_NV5_HDR_SIZE, align);
    int rc;

    if (seq == 0 || seq == 0xFFFFFFFFUL) {
        return TPM_RC_NV_UNAVAILABLE;
    }
    if (FW_NV_APPEND_ONLY(hal)) {
        flags |= FWTPM_NV5_FLAG_APPEND_ONLY;
    }
    XMEMSET(hdr, 0, sizeof(hdr));
    FwStoreU32LE(hdr + 0, FWTPM_NV5_MAGIC);
    FwStoreU32LE(hdr + 4, FWTPM_NV5_VERSION);
    FwStoreU32LE(hdr + 8, seq);
    FwStoreU32LE(hdr + 12, limit - base);
    FwStoreU16LE(hdr + 16, (UINT16)align);
    FwStoreU16LE(hdr + 18, flags);
    FwStoreU32LE(hdr + 20, base);

    ctx->nvFmt5 = 1;
    ctx->nvOldAlign = 0;
    ctx->nvBase = base;
    ctx->nvSeq = seq;
    ctx->nvWritePos = base + FwNv5DataStart(align);
    ctx->nvCommitEnd = ctx->nvWritePos;
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    ctx->nvGranuleBase = base;
    ctx->nvGranuleFill = 0;
#endif

    rc = FwNvHalWrite(ctx, base, hdr, sizeof(hdr));
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNv5WritePad(ctx, base + (word32)sizeof(hdr),
            span - (word32)sizeof(hdr));
    }
    /* Erased cells are left alone; byte-writable media may hold old bytes */
    if (rc == TPM_RC_SUCCESS && !FW_NV_APPEND_ONLY(hal)) {
        rc = FwNv5WritePad(ctx, base + span, 4);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNv5Mac(ctx, key, keySz, NULL, fwNv5Label,
            (word32)sizeof(fwNv5Label), 0, 0, hdr, (word32)sizeof(hdr),
            ctx->nvChain);
    }
    return rc;
}

/* Size of a commit record written at pos: it ends on a write granule. With
 * write granules a seal of zeros follows the MAC in a granule of its own,
 * programmed after it (see FwNv5Sealed). */
static word32 FwNv5CommitSize(const FWTPM_NV_HAL* hal, word32 pos)
{
    word32 align = FwNvAlign(hal);

    return FwNvRoundUp(pos + FW_NV5_COMMIT_FIXED, align) - pos +
        ((align > 1) ? align : 0);
}

/* Commit everything written since the last commit record */
static int FwNv5WriteCommit(FWTPM_CTX* ctx, const byte* key, word32 keySz)
{
    byte rec[TLV_HDR_SIZE + FW_NV5_GEN_SIZE];
    byte mac[FWTPM_NV_MAC_SIZE];
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    byte seal[FWTPM_NV_MAX_WRITE_ALIGN];
#endif
    word32 pos = ctx->nvWritePos;
    word32 sealLen = FwNvAlign(&ctx->nvHal);
    word32 padLen;
    int rc;

    if (sealLen <= 1) {
        sealLen = 0;
    }
    if (ctx->nvGen == 0xFFFFFFFFUL) {
        return TPM_RC_NV_UNAVAILABLE;
    }
    padLen = FwNv5CommitSize(&ctx->nvHal, pos) - FW_NV5_COMMIT_FIXED;
    if (FWTPM_NV_MAC_SIZE + FW_NV5_GEN_SIZE + padLen > 0xFFFF) {
        return TPM_RC_FAILURE;
    }
    if (pos + FW_NV5_COMMIT_FIXED + padLen > FwNv5Limit(ctx)) {
        return TPM_RC_NV_SPACE;
    }
    FwStoreU16LE(rec, FWTPM_NV_TAG_COMMIT);
    FwStoreU16LE(rec + 2,
        (UINT16)(FWTPM_NV_MAC_SIZE + FW_NV5_GEN_SIZE + padLen));
    FwStoreU32LE(rec + TLV_HDR_SIZE, ctx->nvGen + 1);

    rc = FwNv5Mac(ctx, key, keySz, ctx->nvChain, NULL, 0, ctx->nvCommitEnd,
        pos, rec, sizeof(rec), mac);
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNvHalWrite(ctx, pos, rec, TLV_HDR_SIZE);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNvHalWrite(ctx, pos + TLV_HDR_SIZE, mac, sizeof(mac));
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNvHalWrite(ctx, pos + TLV_HDR_SIZE + FWTPM_NV_MAC_SIZE,
            rec + TLV_HDR_SIZE, FW_NV5_GEN_SIZE);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNv5WritePad(ctx, pos + FW_NV5_COMMIT_FIXED, padLen - sealLen);
    }
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    if (rc == TPM_RC_SUCCESS && sealLen > 0) {
        XMEMSET(seal, 0, sizeof(seal));
        rc = FwNvHalWrite(ctx, pos + FW_NV5_COMMIT_FIXED + padLen - sealLen,
            seal, sealLen);
    }
#endif
    if (rc == TPM_RC_SUCCESS) {
        ctx->nvWritePos = pos + FW_NV5_COMMIT_FIXED + padLen;
        ctx->nvCommitEnd = ctx->nvWritePos;
        ctx->nvGen++;
        XMEMCPY(ctx->nvChain, mac, sizeof(mac));
    }
    return rc;
}

/* The journal a full save started from. A save that writes its image
 * beside that journal goes back to it when it fails. */
typedef struct FwNv5Saved {
    word32 writePos;
    word32 base;
    word32 commitEnd;
    word32 seq;
    word32 gen;
    word32 target;      /* where the image of this save starts */
    byte chain[FWTPM_NV_MAC_SIZE];
    byte fmt5;
    byte staged;
    byte two;
    byte oldAlign;
    byte mode;
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    word32 granuleBase;
    word32 granuleFill;
    int rebuild;
#endif
} FwNv5Saved;

/* Where a full save writes its image */
#define FW_NV5_SAVE_INPLACE 0 /* at offset 0, after erasing everything */
#define FW_NV5_SAVE_STAGED  1 /* behind a format 4 journal */
#define FW_NV5_SAVE_REGION  2 /* in the region that is not in use */

/* Returns 1 when the save leaves the journal in use as it is */
static int FwNv5SaveEnter(FWTPM_CTX* ctx, FwNv5Saved* sv)
{
    sv->two = ctx->nvTwo;
    sv->oldAlign = ctx->nvOldAlign;
    sv->mode = ctx->nvSaveMode;
    sv->target = ctx->nvSaveBase;
    if (sv->mode == FW_NV5_SAVE_INPLACE && ctx->nvTwo && ctx->nvFmt5) {
        sv->mode = FW_NV5_SAVE_REGION;
        sv->target = (ctx->nvBase == 0) ? ctx->nvHal.maxSize / 2 : 0;
    }
    sv->writePos = ctx->nvWritePos;
    sv->base = ctx->nvBase;
    sv->commitEnd = ctx->nvCommitEnd;
    sv->seq = ctx->nvSeq;
    sv->gen = ctx->nvGen;
    XMEMCPY(sv->chain, ctx->nvChain, sizeof(sv->chain));
    sv->fmt5 = ctx->nvFmt5;
    sv->staged = ctx->nvStaged;
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    sv->granuleBase = ctx->nvGranuleBase;
    sv->granuleFill = ctx->nvGranuleFill;
    sv->rebuild = ctx->nvRebuild;
#endif
    return sv->mode != FW_NV5_SAVE_INPLACE;
}

static void FwNv5SaveRestore(FWTPM_CTX* ctx, const FwNv5Saved* sv)
{
    ctx->nvWritePos = sv->writePos;
    ctx->nvBase = sv->base;
    ctx->nvCommitEnd = sv->commitEnd;
    ctx->nvSeq = sv->seq;
    ctx->nvGen = sv->gen;
    XMEMCPY(ctx->nvChain, sv->chain, sizeof(sv->chain));
    ctx->nvFmt5 = sv->fmt5;
    ctx->nvStaged = sv->staged;
    ctx->nvTwo = sv->two;
    ctx->nvOldAlign = sv->oldAlign;
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    ctx->nvGranuleBase = sv->granuleBase;
    ctx->nvGranuleFill = sv->granuleFill;
    ctx->nvRebuild = sv->rebuild;
#endif
}

/* Write the header of the image a full save builds */
static int FwNv5SaveBegin(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    const FwNv5Saved* sv)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    word32 half = hal->maxSize / 2;
    word32 seq = sv->fmt5 ? sv->seq + 1 : 1;
    int rc;

    if (sv->mode == FW_NV5_SAVE_STAGED) {
        return FwNv5WriteHeader(ctx, key, keySz, sv->target, hal->maxSize, 1,
            FWTPM_NV5_FLAG_STAGED);
    }
    if (sv->mode == FW_NV5_SAVE_REGION) {
        rc = TPM_RC_FAILURE;
        if (hal->erase != NULL) {
            rc = FwNvHalResult(hal->erase(hal->ctx, sv->target, half));
        }
        if (rc == TPM_RC_SUCCESS) {
            ctx->nvTwo = 1;
            rc = FwNv5WriteHeader(ctx, key, keySz, sv->target,
                sv->target + half, seq, FWTPM_NV5_FLAG_TWO_REGIONS);
        }
        return rc;
    }
    if (ctx->nvTwo) {
        return FwNv5WriteHeader(ctx, key, keySz, 0, half, seq,
            FWTPM_NV5_FLAG_TWO_REGIONS);
    }
    return FwNv5WriteHeader(ctx, key, keySz, 0, hal->maxSize, seq, 0);
}

/* Mark the two-region image at base as replaced by a later one: its retire
 * slot is programmed, which write-once media allow because the slot is a
 * granule of its own. An image with another granule is erased instead. */
static int FwNv5Retire(FWTPM_CTX* ctx, word32 base, int sameAlign)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    static const byte zero[4] = { 0, 0, 0, 0 };
    word32 align = FwNvAlign(hal);
    word32 slot = base + FwNvRoundUp(FWTPM_NV5_HDR_SIZE, align);
    int rc;
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    word32 granuleBase = ctx->nvGranuleBase;
    word32 granuleFill = ctx->nvGranuleFill;
#endif

    if (!sameAlign) {
        return FwNvHalResult(hal->erase(hal->ctx, base, hal->maxSize / 2));
    }
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    if (granuleFill != 0) {
        return TPM_RC_FAILURE;
    }
#endif
    rc = FwNvHalWrite(ctx, slot, zero, sizeof(zero));
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNv5WritePad(ctx, slot + (word32)sizeof(zero),
            FwNvRoundUp((word32)sizeof(zero), align) - (word32)sizeof(zero));
    }
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    ctx->nvGranuleBase = granuleBase;
    ctx->nvGranuleFill = 0;
#endif
    return rc;
}

/* The image of a full save has its commit record */
static void FwNv5SaveEnd(FWTPM_CTX* ctx, const FwNv5Saved* sv)
{
    ctx->nvStaged = (sv->mode == FW_NV5_SAVE_STAGED);
    /* The image it replaces is retired again at the next start, when this
     * fails */
    if (sv->mode == FW_NV5_SAVE_REGION && sv->fmt5 && sv->two) {
        (void)FwNv5Retire(ctx, sv->base, !sv->oldAlign);
    }
}

/* Void records are looked for at multiples of this */
static word32 FwNv5VoidStep(word32 align)
{
    return FwNvRoundUp(16, align);
}

static const byte fwNv5VoidLabel[4] = { 'v', 'o', 'i', 'd' };

/* Set the bytes between the last commit record and at aside. Write-once
 * media cannot write over the tail a cut left; the journal goes on behind a
 * record that names it. */
static int FwNv5WriteVoid(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    word32 at)
{
    byte rec[TLV_HDR_SIZE + 8];
    byte mac[FWTPM_NV_MAC_SIZE];
    word32 end = FwNvRoundUp(at + (word32)sizeof(rec) + FWTPM_NV_MAC_SIZE,
        FwNvAlign(&ctx->nvHal));
    int rc;

    if (end > FwNv5Limit(ctx)) {
        return TPM_RC_NV_SPACE;
    }
    FwStoreU16LE(rec, FWTPM_NV_TAG_VOID);
    FwStoreU16LE(rec + 2, (UINT16)(end - at - TLV_HDR_SIZE));
    FwStoreU32LE(rec + 4, ctx->nvCommitEnd);
    FwStoreU32LE(rec + 8, at);
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    ctx->nvGranuleBase = at;
    ctx->nvGranuleFill = 0;
#endif
    rc = FwNv5Mac(ctx, key, keySz, ctx->nvChain, fwNv5VoidLabel,
        (word32)sizeof(fwNv5VoidLabel), 0, 0, rec + TLV_HDR_SIZE, 8, mac);
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNvHalWrite(ctx, at, rec, sizeof(rec));
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNvHalWrite(ctx, at + (word32)sizeof(rec), mac, sizeof(mac));
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNv5WritePad(ctx, at + (word32)sizeof(rec) + FWTPM_NV_MAC_SIZE,
            end - at - (word32)sizeof(rec) - FWTPM_NV_MAC_SIZE);
    }
    if (rc == TPM_RC_SUCCESS) {
        ctx->nvWritePos = end;
        ctx->nvCommitEnd = end;
        XMEMCPY(ctx->nvChain, mac, sizeof(mac));
    }
    return rc;
}

/* Append one entry and its commit record. During a full save only the entry
 * is written: the save commits all of them at once. */
static int FwNv5AppendEntry(FWTPM_CTX* ctx, UINT16 tag, const byte* value,
    UINT16 valueLen, int* compacted)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    word32 entrySize = TLV_HDR_SIZE + valueLen;
    word32 reserve = FwNv5CommitSize(hal, ctx->nvWritePos + entrySize);
    byte tlvHdr[TLV_HDR_SIZE];
    byte key[FWTPM_NV_KEY_SIZE];
    byte savedChain[FWTPM_NV_MAC_SIZE];
    word32 keySz = 0;
    word32 savedWritePos;
    word32 savedGen;
    int inCommit = 0;
    int rc;

    if (!ctx->nvCompacting) {
        rc = FwNv5Counted(ctx);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
    }
    if (ctx->nvWritePos + entrySize + reserve > FwNv5Limit(ctx)) {
        if (ctx->nvCompacting) {
            return TPM_RC_NV_SPACE;
        }
        rc = FWTPM_NV_Save(ctx);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        if (!FwNvTagIsDelete(tag) || ctx->nvDeleteHandle != 0) {
            if (compacted != NULL) {
                *compacted = 1;
            }
            return TPM_RC_SUCCESS;
        }
        /* The full save is a commit that the next one has to wait for */
        rc = FwNv5Counted(ctx);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        reserve = FwNv5CommitSize(hal, ctx->nvWritePos + entrySize);
        if (ctx->nvWritePos + entrySize + reserve > FwNv5Limit(ctx)) {
            return TPM_RC_NV_SPACE;
        }
    }

    FwStoreU16LE(tlvHdr, tag);
    FwStoreU16LE(tlvHdr + 2, valueLen);

    if (ctx->nvCompacting) {
        rc = FwNvHalWrite(ctx, ctx->nvWritePos, tlvHdr, TLV_HDR_SIZE);
        if (rc == TPM_RC_SUCCESS && valueLen > 0) {
            rc = FwNvHalWrite(ctx, ctx->nvWritePos + TLV_HDR_SIZE, value,
                valueLen);
        }
        if (rc == TPM_RC_SUCCESS) {
            ctx->nvWritePos += entrySize;
        }
        return rc;
    }

    if (FwNvGetIntegrityKey(ctx, key, &keySz) < 0) {
        return TPM_RC_FAILURE;
    }
    if (FwNvHalHasCommit(hal)) {
        rc = FwNvHalResult(hal->begin(hal->ctx));
        if (rc != TPM_RC_SUCCESS) {
            TPM2_ForceZero(key, sizeof(key));
            return rc;
        }
        inCommit = 1;
    }

    savedWritePos = ctx->nvWritePos;
    savedGen = ctx->nvGen;
    XMEMCPY(savedChain, ctx->nvChain, sizeof(savedChain));
    rc = FwNvHalWrite(ctx, ctx->nvWritePos, tlvHdr, TLV_HDR_SIZE);
    if (rc == TPM_RC_SUCCESS && valueLen > 0) {
        rc = FwNvHalWrite(ctx, ctx->nvWritePos + TLV_HDR_SIZE, value,
            valueLen);
    }
    if (rc == TPM_RC_SUCCESS) {
        ctx->nvWritePos += entrySize;
        rc = FwNv5WriteCommit(ctx, key, keySz);
    }
    if (rc == TPM_RC_SUCCESS && inCommit) {
        inCommit = 0;
        rc = FwNvHalResult(hal->commit(hal->ctx, 0));
    }
    TPM2_ForceZero(key, sizeof(key));
    if (rc != TPM_RC_SUCCESS) {
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
        /* Write-once media keep what was written: no more appends until a
         * restart has set the torn tail aside. */
        if (FW_NV_APPEND_ONLY(hal)) {
            ctx->nvRebuild = 1;
            return rc;
        }
#endif
        /* The next append goes over the entry. Until then a restart must
         * not find it, should its commit record have reached the media. */
        ctx->nvWritePos = savedWritePos;
        ctx->nvCommitEnd = savedWritePos;
        ctx->nvGen = savedGen;
        XMEMCPY(ctx->nvChain, savedChain, sizeof(savedChain));
        if (inCommit) {
            (void)hal->commit(hal->ctx, 1);
        }
        else if (!FwNvHalHasCommit(hal)) {
            (void)FwNv5WritePad(ctx, savedWritePos, TLV_HDR_SIZE);
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        /* The change is durable: a failed advance holds back the next one */
        (void)FwNv5Advance(ctx);
    }
    return rc;
}
#elif defined(WOLFTPM_FWTPM_UNIT_TEST)
void FWTPM_NV_TestFormat4(int on)
{
    (void)on;
}
#endif /* !FWTPM_NV_FORMAT4 */

#if defined(FWTPM_NV_FORMAT4) || defined(WOLFTPM_FWTPM_UNIT_TEST)
#define FW_NV_REFUSE_FORMAT5

/* Custom HALs, which another build may have left a format 5 journal on */
static int FwNvKeepsFormat4(const FWTPM_NV_HAL* hal)
{
#ifndef NO_FILESYSTEM
    if (hal->read == FwNvFileRead) {
        return 0;
    }
#endif
    (void)hal;
#ifdef FWTPM_NV_FORMAT4
    return 1;
#else
    return fwNvTestFormat4;
#endif
}

static int FwNvIsFormat5(const byte* hdr)
{
    return FwLoadU32LE(hdr) == FWTPM_NV5_MAGIC &&
        FwLoadU32LE(hdr + 4) == FWTPM_NV5_VERSION;
}

static int FwNvFormat5Found(void)
{
    static const char msg[] = "fwTPM NV journal is format 5, which this "
        "build does not read, and is kept as it is.\n";

#ifdef WOLFSSL_OPTEE
    printf("%s", msg);
#else
    fprintf(stderr, "%s", msg);
#endif
    return TPM_RC_FAILURE;
}

/* Fail the start over a format 5 journal in place of replacing it */
static int FwNvRefuseFormat5(FWTPM_CTX* ctx)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte hdr[FWTPM_NV5_HDR_SIZE];
    int i;

    if (!FwNvKeepsFormat4(hal)) {
        return TPM_RC_SUCCESS;
    }
    for (i = 0; i < (hal->twoRegions ? 2 : 1); i++) {
        if (hal->read(hal->ctx, (word32)i * (hal->maxSize / 2), hdr,
                (word32)sizeof(hdr)) != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        if (FwNvIsFormat5(hdr)) {
            return FwNvFormat5Found();
        }
    }
    return TPM_RC_SUCCESS;
}

/* The same for the image a conversion wrote behind the format 4 journal that
 * ends at from. Without an erase what is there may be left over from an
 * earlier journal, so it is not looked at. */
static int FwNvRefuseStaged5(FWTPM_CTX* ctx, word32 from)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte hdr[FWTPM_NV5_HDR_SIZE];
    word32 pos;

    if (!FwNvKeepsFormat4(hal) || hal->erase == NULL) {
        return TPM_RC_SUCCESS;
    }
    for (pos = (from + 15) & ~(word32)15;
            pos + (word32)sizeof(hdr) <= hal->maxSize; pos += 16) {
        if (hal->read(hal->ctx, pos, hdr, (word32)sizeof(hdr)) !=
                TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        if (FwNvIsFormat5(hdr) && FwLoadU32LE(hdr + 20) == pos) {
            return FwNvFormat5Found();
        }
    }
    return TPM_RC_SUCCESS;
}
#endif /* FWTPM_NV_FORMAT4 || WOLFTPM_FWTPM_UNIT_TEST */

/* Append a single TLV entry to the journal */
/* compacted (optional) is set when the entry was committed by a compaction
 * of the live context instead of being appended. */
static int FwNvAppendEntryEx(FWTPM_CTX* ctx, UINT16 tag,
    const byte* value, UINT16 valueLen, int* compacted)
{
    FWTPM_NV_HAL* hal;
    word32 entrySize = TLV_HDR_SIZE + valueLen;
    word32 reserve = FWTPM_NV_MAC_SIZE;
    byte tlvHdr[TLV_HDR_SIZE];
    byte key[FWTPM_NV_KEY_SIZE];
    word32 keySz = 0;
    word32 savedWritePos;
    int hasCommit;
    int inCommit = 0;
    int rc;

    if (compacted != NULL) {
        *compacted = 0;
    }
#ifdef FWTPM_NO_NV
    (void)ctx;
    (void)tag;
    (void)value;
    (void)valueLen;
    return TPM_RC_SUCCESS;
#endif

    hal = &ctx->nvHal;
    if (hal->write == NULL) {
        return TPM_RC_FAILURE;
    }

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    /* A rejected append left an unsealed entry on the log that the next
     * checkpoint would authenticate. Rewriting the single region now would
     * erase the last committed image while the medium may still be failing,
     * so refuse further mutations; the loader compacts the tail on restart. */
    if (FW_NV_APPEND_ONLY(hal) && ctx->nvRebuild && !ctx->nvCompacting) {
        return TPM_RC_NV_UNAVAILABLE;
    }
#endif

#ifndef FWTPM_NV_FORMAT4
    if (ctx->nvFmt5) {
        return FwNv5AppendEntry(ctx, tag, value, valueLen, compacted);
    }
#endif

    /* Append-only also appends a checkpoint and rounds up to a granule. */
    if (FW_NV_APPEND_ONLY(hal)) {
        reserve = TLV_HDR_SIZE + FWTPM_NV_MAC_SIZE + hal->writeAlign;
    }

    /* Reserve room for the trailing journal MAC written after each append */
    if (ctx->nvWritePos + entrySize + reserve > hal->maxSize) {
        /* If already compacting, NV is genuinely full */
        if (ctx->nvCompacting) {
            return TPM_RC_NV_SPACE;
        }
        /* Compact. The rewrite from the live context is the commit for a
         * non-delete change, and for a deletion whose target the rewrite
         * omitted; appending a redundant record afterwards would only put the
         * compacted journal's seal at risk. */
        rc = FWTPM_NV_Save(ctx);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        if (!FwNvTagIsDelete(tag) || ctx->nvDeleteHandle != 0) {
            if (compacted != NULL) {
                *compacted = 1;
            }
            return TPM_RC_SUCCESS;
        }
        if (ctx->nvWritePos + entrySize + reserve > hal->maxSize) {
            return TPM_RC_NV_SPACE;
        }
    }

    /* The entry overwrites the journal MAC of a byte-addressable backend, so
     * the key for the new MAC has to be there first */
    if (!FW_NV_APPEND_ONLY(hal) &&
            FwNvGetIntegrityKey(ctx, key, &keySz) < 0) {
        return TPM_RC_FAILURE;
    }

    /* One appended entry is one commit; a compaction is one as a whole */
    hasCommit = FwNvHalHasCommit(hal);
    if (hasCommit && !ctx->nvCompacting) {
        rc = FwNvHalResult(hal->begin(hal->ctx));
        if (rc != TPM_RC_SUCCESS) {
            TPM2_ForceZero(key, sizeof(key));
            return rc;
        }
        inCommit = 1;
    }

    /* Write TLV header */
    FwStoreU16LE(tlvHdr, tag);
    FwStoreU16LE(tlvHdr + 2, valueLen);

    savedWritePos = ctx->nvWritePos;
    rc = FwNvHalWrite(ctx, ctx->nvWritePos, tlvHdr, TLV_HDR_SIZE);
    if (rc == TPM_RC_SUCCESS && valueLen > 0) {
        rc = FwNvHalWrite(ctx, ctx->nvWritePos + TLV_HDR_SIZE,
            value, valueLen);
    }
    if (rc == TPM_RC_SUCCESS) {
        ctx->nvWritePos += entrySize;
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
        /* Commit via a checkpoint; compaction emits one at the end instead. An
         * entry whose checkpoint fails is not durable, yet it stays on the log
         * where the next checkpoint would seal it: no more appends until the
         * loader has compacted it away. */
        if (FW_NV_APPEND_ONLY(hal)) {
            if (!ctx->nvCompacting) {
                rc = FwNvAppendCheckpoint(ctx);
                if (rc != TPM_RC_SUCCESS) {
                    ctx->nvRebuild = 1;
                }
            }
        }
        else
#endif
        if (!ctx->nvCompacting) {
            /* byte-addressable: header + MAC, which a compaction writes
             * itself once it is complete */
            rc = FwNvWriteHeader(ctx, key, keySz);
        }
    }
    if (rc == TPM_RC_SUCCESS && inCommit) {
        inCommit = 0;
        rc = FwNvHalResult(hal->commit(hal->ctx, 0));
    }
    if (rc != TPM_RC_SUCCESS) {
        /* A failed append must leave no committable remnant. On a byte-
         * addressable backend roll the write cursor back so the partial entry
         * is overwritten by the next append and never sealed into the journal
         * by a later header write. Append-only flash cannot overwrite, so its
         * cursor and granule state are left intact for recovery at the next
         * compaction. */
        if (!FW_NV_APPEND_ONLY(hal)) {
            ctx->nvWritePos = savedWritePos;
            /* The entry went over the journal MAC. Put the header and MAC of
             * the last commit back, or a restart would discard the journal;
             * a medium that still fails leaves this to the next append. A
             * HAL with commit boundaries drops the commit instead. */
            if (inCommit) {
                (void)hal->commit(hal->ctx, 1);
            }
            else if (keySz > 0 && !ctx->nvCompacting && !hasCommit) {
                (void)FwNvWriteHeader(ctx, key, keySz);
            }
        }
    }
    TPM2_ForceZero(key, sizeof(key));
    return rc;
}

static int FwNvAppendEntry(FWTPM_CTX* ctx, UINT16 tag,
    const byte* value, UINT16 valueLen)
{
    return FwNvAppendEntryEx(ctx, tag, value, valueLen, NULL);
}

#ifndef FWTPM_NO_AUDIT
#define FWTPM_NV_AUDIT_SZ (2 + 8 + FWTPM_AUDIT_CMD_BYTES)

static word32 FwNvMarshalAudit(FWTPM_CTX* ctx, byte* buf, word32 bufSz)
{
    word32 pos = 0;

    FwNvMarshalU16(buf, &pos, bufSz, ctx->auditHashAlg);
    FwNvMarshalU32(buf, &pos, bufSz,
        (UINT32)(ctx->auditCounter & 0xFFFFFFFF));
    FwNvMarshalU32(buf, &pos, bufSz,
        (UINT32)(ctx->auditCounter >> 32));
    FwNvMarshalBytes(buf, &pos, bufSz, ctx->auditCmds,
        FWTPM_AUDIT_CMD_BYTES);
    return pos;
}

/* Matches FwAuditDefaults: the record is written only once that changes */
static int FwNvAuditIsDefault(FWTPM_CTX* ctx)
{
    byte cmds[FWTPM_AUDIT_CMD_BYTES];
    word32 bit = TPM_CC_SetCommandCodeAuditStatus - TPM_CC_FIRST;

    XMEMSET(cmds, 0, sizeof(cmds));
    cmds[bit / 8] = (byte)(1u << (bit % 8));
    return ctx->auditHashAlg == TPM_ALG_SHA256 && ctx->auditCounter == 0 &&
        XMEMCMP(cmds, ctx->auditCmds, sizeof(cmds)) == 0;
}
#endif

/* ========================================================================= */
/* Journal Load (Init)                                                       */
/* ========================================================================= */

#ifndef FWTPM_NO_NV
/* Find NV index slot by handle, or allocate empty slot */
static int FwNvFindOrAllocNvSlot(FWTPM_CTX* ctx, UINT32 nvHandle)
{
    int i;
    int freeSlot = -1;

    for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
        if (ctx->nvIndices[i].inUse &&
            ctx->nvIndices[i].nvPublic.nvIndex == nvHandle) {
            return i;
        }
        if (!ctx->nvIndices[i].inUse && freeSlot < 0) {
            freeSlot = i;
        }
    }
    return freeSlot;
}
#endif /* !FWTPM_NO_NV */

/* Find persistent object slot by handle, or allocate empty slot */
static int FwNvFindOrAllocPersSlot(FWTPM_CTX* ctx, UINT32 handle)
{
    int i;
    int freeSlot = -1;

    for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
        if (ctx->persistent[i].used &&
            ctx->persistent[i].handle == handle) {
            return i;
        }
        if (!ctx->persistent[i].used && freeSlot < 0) {
            freeSlot = i;
        }
    }
    return freeSlot;
}

/* Find primary cache slot by hierarchy + templateHash, or allocate */
static int FwNvFindOrAllocCacheSlot(FWTPM_CTX* ctx, UINT32 hierarchy,
    const byte* templateHash)
{
    int i;
    int freeSlot = -1;

    for (i = 0; i < FWTPM_MAX_PRIMARY_CACHE; i++) {
        if (ctx->primaryCache[i].used &&
            ctx->primaryCache[i].hierarchy == hierarchy &&
            XMEMCMP(ctx->primaryCache[i].templateHash, templateHash,
                WC_SHA256_DIGEST_SIZE) == 0) {
            return i;
        }
        if (!ctx->primaryCache[i].used && freeSlot < 0) {
            freeSlot = i;
        }
    }
    return freeSlot;
}

#ifndef FWTPM_NO_NV
/* Write-lock every NV index that has TPMA_NV_GLOBALLOCK */
static void FwNvApplyGlobalLock(FWTPM_CTX* ctx)
{
    int i;

    for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
        if (ctx->nvIndices[i].inUse &&
                (ctx->nvIndices[i].nvPublic.attributes &
                    TPMA_NV_GLOBALLOCK) != 0) {
            ctx->nvIndices[i].nvPublic.attributes |= TPMA_NV_WRITELOCKED;
        }
    }
}
#endif /* !FWTPM_NO_NV */

/* Process a single TLV entry during journal scan */
static int FwNvProcessEntry(FWTPM_CTX* ctx, UINT16 tag,
    const byte* value, UINT16 valueLen)
{
    int rc = TPM_RC_SUCCESS;
    word32 vPos = 0;
    word32 vMax = (word32)valueLen;

    switch (tag) {
        case FWTPM_NV_TAG_OWNER_SEED:
            if (valueLen == FWTPM_SEED_SIZE) {
                XMEMCPY(ctx->ownerSeed, value, FWTPM_SEED_SIZE);
            }
            else {
                rc = TPM_RC_FAILURE;
            }
            break;

        case FWTPM_NV_TAG_ENDORSEMENT_SEED:
            if (valueLen == FWTPM_SEED_SIZE) {
                XMEMCPY(ctx->endorsementSeed, value, FWTPM_SEED_SIZE);
            }
            else {
                rc = TPM_RC_FAILURE;
            }
            break;

        case FWTPM_NV_TAG_PLATFORM_SEED:
            if (valueLen == FWTPM_SEED_SIZE) {
                XMEMCPY(ctx->platformSeed, value, FWTPM_SEED_SIZE);
            }
            else {
                rc = TPM_RC_FAILURE;
            }
            break;

        case FWTPM_NV_TAG_OWNER_AUTH:
        case FWTPM_NV_TAG_ENDORSEMENT_AUTH:
        case FWTPM_NV_TAG_LOCKOUT_AUTH: {
            TPM2B_AUTH auth;
            TPM2B_AUTH* target;

            XMEMSET(&auth, 0, sizeof(auth));
            rc = FwNvUnmarshalAuth(value, &vPos, vMax, &auth);
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == TPM_RC_SUCCESS) {
                if (tag == FWTPM_NV_TAG_OWNER_AUTH) {
                    target = &ctx->ownerAuth;
                }
                else if (tag == FWTPM_NV_TAG_ENDORSEMENT_AUTH) {
                    target = &ctx->endorsementAuth;
                }
                else {
                    target = &ctx->lockoutAuth;
                }
                XMEMCPY(target, &auth, sizeof(auth));
            }
            wc_ForceZero(&auth, sizeof(auth));
            break;
        }

        case FWTPM_NV_TAG_PLATFORM_AUTH: {
            TPM2B_AUTH auth;
            TPM2B_DIGEST policy;
            UINT16 alg = TPM_ALG_NULL;
            int havePolicy = 0;

            XMEMSET(&auth, 0, sizeof(auth));
            XMEMSET(&policy, 0, sizeof(policy));
            rc = FwNvUnmarshalAuth(value, &vPos, vMax, &auth);
            if (rc == TPM_RC_SUCCESS && vPos < vMax) {
                rc = FwNvUnmarshalU16(value, &vPos, vMax, &alg);
                if (rc == TPM_RC_SUCCESS) {
                    rc = FwNvUnmarshalDigest(value, &vPos, vMax, &policy);
                }
                if (rc == TPM_RC_SUCCESS && policy.size > 0 &&
                        (int)policy.size != TPM2_GetHashDigestSize(alg)) {
                    rc = TPM_RC_FAILURE;
                }
                havePolicy = 1;
            }
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == TPM_RC_SUCCESS) {
                XMEMCPY(&ctx->platformAuth, &auth, sizeof(auth));
                if (havePolicy) {
                    XMEMCPY(&ctx->platformPolicy, &policy, sizeof(policy));
                    ctx->platformPolicyAlg = alg;
                }
            }
            wc_ForceZero(&auth, sizeof(auth));
            wc_ForceZero(&policy, sizeof(policy));
            break;
        }

        case FWTPM_NV_TAG_PCR_STATE: {
            UINT32 updateCounter = 0;
            int i;

            if (valueLen != FWTPM_NV_PCR_STATE_SIZE) {
                rc = TPM_RC_FAILURE;
                break;
            }
            vPos = FWTPM_NV_PCR_STATE_SIZE - 4;
            rc = FwNvUnmarshalU32(value, &vPos, vMax, &updateCounter);
            if (rc == TPM_RC_SUCCESS && vPos == vMax) {
                for (i = 0; i < IMPLEMENTATION_PCR * FWTPM_PCR_BANKS; i++) {
                    XMEMCPY(FWTPM_PCR_DIGEST(ctx, i / FWTPM_PCR_BANKS,
                            i % FWTPM_PCR_BANKS),
                        value + i * TPM_MAX_DIGEST_SIZE,
                        FWTPM_PCR_BANK_SIZE(i % FWTPM_PCR_BANKS));
                }
                ctx->pcrUpdateCounter = updateCounter;
            }
            else {
                rc = TPM_RC_FAILURE;
            }
            break;
        }

        case FWTPM_NV_TAG_PCR_AUTH: {
            int idx;
            UINT8 allocBanks = FWTPM_PCR_ALLOC_DEFAULT;
            UINT8 allocPending = 0;
            UINT8 banksPending = 0;
            UINT8 exclBanks = 0;
            UINT8 exclByte = 0;
            byte excl[FWTPM_PCR_BANKS][PCR_SELECT_MAX * 2];
            TPM2B_AUTH auth;
            TPM2B_DIGEST policy;
            UINT16 policyAlg = 0;

            XMEMSET(&auth, 0, sizeof(auth));
            XMEMSET(&policy, 0, sizeof(policy));
            XMEMSET(excl, 0, sizeof(excl));
            rc = FwNvUnmarshalU8(value, &vPos, vMax, &allocBanks);
            for (idx = 0; idx < IMPLEMENTATION_PCR &&
                    rc == TPM_RC_SUCCESS; idx++) {
                rc = FwNvUnmarshalAuth(value, &vPos, vMax, &auth);
                if (rc == TPM_RC_SUCCESS) {
                    rc = FwNvUnmarshalDigest(value, &vPos, vMax, &policy);
                }
                if (rc == TPM_RC_SUCCESS) {
                    rc = FwNvUnmarshalU16(value, &vPos, vMax, &policyAlg);
                }
            }
            /* Absent in records written before staging existed */
            if (rc == TPM_RC_SUCCESS && vPos < vMax) {
                rc = FwNvUnmarshalU8(value, &vPos, vMax, &allocPending);
                if (rc == TPM_RC_SUCCESS) {
                    rc = FwNvUnmarshalU8(value, &vPos, vMax,
                        &banksPending);
                }
            }
            /* Only present when a PCR is excluded from a bank */
            if (rc == TPM_RC_SUCCESS && vPos < vMax) {
                rc = FwNvUnmarshalU8(value, &vPos, vMax, &exclBanks);
                for (idx = 0; idx < (int)exclBanks * PCR_SELECT_MAX * 2 &&
                        rc == TPM_RC_SUCCESS; idx++) {
                    rc = FwNvUnmarshalU8(value, &vPos, vMax, &exclByte);
                    if (rc == TPM_RC_SUCCESS &&
                            idx / (PCR_SELECT_MAX * 2) < FWTPM_PCR_BANKS) {
                        excl[idx / (PCR_SELECT_MAX * 2)]
                            [idx % (PCR_SELECT_MAX * 2)] = exclByte;
                    }
                }
            }
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            TPM2_ForceZero(&auth, sizeof(auth));
            TPM2_ForceZero(&policy, sizeof(policy));

            if (rc == TPM_RC_SUCCESS) {
                vPos = 0;
                rc = FwNvUnmarshalU8(value, &vPos, vMax,
                    &ctx->pcrAllocatedBanks);
                for (idx = 0; idx < IMPLEMENTATION_PCR; idx++) {
                    if (rc == TPM_RC_SUCCESS) {
                        rc = FwNvUnmarshalAuth(value, &vPos, vMax,
                            &ctx->pcrAuth[idx]);
                    }
                    if (rc == TPM_RC_SUCCESS) {
                        rc = FwNvUnmarshalDigest(value, &vPos, vMax,
                            &ctx->pcrPolicy[idx]);
                    }
                    if (rc == TPM_RC_SUCCESS) {
                        rc = FwNvUnmarshalU16(value, &vPos, vMax,
                            &ctx->pcrPolicyAlg[idx]);
                    }
                }
                if (rc == TPM_RC_SUCCESS && vPos < vMax) {
                    ctx->pcrAllocPending = allocPending;
                    ctx->pcrAllocatedBanksPending = banksPending;
                }
                if (rc == TPM_RC_SUCCESS) {
                    for (idx = 0; idx < FWTPM_PCR_BANKS; idx++) {
                        XMEMCPY(ctx->pcrExcluded[idx], excl[idx],
                            PCR_SELECT_MAX);
                        XMEMCPY(ctx->pcrExcludedPending[idx],
                            excl[idx] + PCR_SELECT_MAX, PCR_SELECT_MAX);
                    }
                }
            }
            break;
        }

        case FWTPM_NV_TAG_FLAGS: {
            UINT8 flags8 = 0;
            UINT8 proofVersion = 0;
            UINT8 shutdownState = 0;
            UINT32 resetCount = ctx->resetCount;
            UINT32 restartCount = 0;
        #ifndef FWTPM_NO_NV
            UINT32 counterLo = 0;
            UINT32 counterHi = 0;
            UINT64 counterMax = ctx->nvCounterMax;
        #endif
        #ifndef FWTPM_NO_DA
            UINT32 maxTries = 0;
            UINT32 recoveryTime = 0;
            UINT32 lockoutRecovery = 0;
            UINT32 failedTries = 0;
            int haveFailedTries = 0;
            UINT8 noTries = 0;
        #endif

            rc = FwNvUnmarshalU8(value, &vPos, vMax, &flags8);
        #ifndef FWTPM_NO_DA
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &maxTries);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &recoveryTime);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax,
                    &lockoutRecovery);
            }
        #endif
            /* resetCount trails the DA fields in newer journals */
            if (rc == TPM_RC_SUCCESS && vPos + 4 <= vMax) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &resetCount);
            }
        #ifndef FWTPM_NO_DA
            /* daFailedTries trails resetCount in journals that record it.
             * Older journals lack it: treat as a clean orderly checkpoint so
             * an upgrade does not trigger a spurious lockout penalty. */
            if (rc == TPM_RC_SUCCESS && vPos + 4 <= vMax) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &failedTries);
                haveFailedTries = 1;
            }
        #endif
            /* Old journals end here and keep their original proof/KDF. */
            if (rc == TPM_RC_SUCCESS && vPos < vMax) {
                rc = FwNvUnmarshalU8(value, &vPos, vMax, &proofVersion);
            }
            if (rc == TPM_RC_SUCCESS && vPos + 4 <= vMax) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &restartCount);
            }
            if (rc == TPM_RC_SUCCESS && vPos < vMax) {
                rc = FwNvUnmarshalU8(value, &vPos, vMax, &shutdownState);
            }
        #ifndef FWTPM_NO_NV
            if (rc == TPM_RC_SUCCESS && vPos + 8 <= vMax) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &counterLo);
                if (rc == TPM_RC_SUCCESS) {
                    rc = FwNvUnmarshalU32(value, &vPos, vMax, &counterHi);
                }
                counterMax = (UINT64)counterLo | ((UINT64)counterHi << 32);
            }
        #endif
        #ifndef FWTPM_NO_DA
            /* Only a journal saved with daMaxTries of zero ends with this
             * marker. A zero without it was saved before zero was a setting
             * and loads as the default. */
            if (rc == TPM_RC_SUCCESS && vPos < vMax) {
                rc = FwNvUnmarshalU8(value, &vPos, vMax, &noTries);
                if (rc == TPM_RC_SUCCESS && (noTries != 1 || maxTries != 0)) {
                    rc = TPM_RC_FAILURE;
                }
            }
        #endif
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == TPM_RC_SUCCESS) {
                ctx->disableClear = (flags8 & 0x01) ? 1 : 0;
                ctx->globalNvWriteLock = (flags8 & 0x02) ? 1 : 0;
                /* Inverted bits: a pre-existing journal (clear) leaves every
                 * hierarchy enabled. */
                ctx->shDisabled = (flags8 & 0x10) ? 1 : 0;
                ctx->ehDisabled = (flags8 & 0x20) ? 1 : 0;
                ctx->phDisabled = (flags8 & 0x40) ? 1 : 0;
                ctx->phNvDisabled = (flags8 & 0x80) ? 1 : 0;
                ctx->resetCount = resetCount;
            #ifndef FWTPM_NO_DA
                if (maxTries == 0 && !noTries) {
                    maxTries = FWTPM_DA_DEFAULT_MAX_TRIES;
                }
            #if FWTPM_DA_MAX_TRIES_LIMIT < 0xFFFFFFFFUL
                if (maxTries > FWTPM_DA_MAX_TRIES_LIMIT) {
                    maxTries = FWTPM_DA_DEFAULT_MAX_TRIES;
                }
            #endif
                ctx->daMaxTries = maxTries;
                ctx->daRecoveryTime = recoveryTime;
                ctx->daLockoutRecovery = lockoutRecovery;
                ctx->daUsed = 0;
                if (haveFailedTries) {
                    if (failedTries > 0xFFFF && failedTries > maxTries) {
                        failedTries = maxTries;
                    }
                    ctx->daFailedTries = failedTries;
                    ctx->orderly = (flags8 & 0x04) ? 1 : 0;
                    ctx->lockoutAuthFailed = (flags8 & 0x08) ? 1 : 0;
                }
                else {
                    ctx->daFailedTries = 0;
                    ctx->orderly = 1;
                    ctx->lockoutAuthFailed = 0;
                }
            #endif
                ctx->endorsementProofVersion =
                    (proofVersion == 1) ? 1 : 0;
                ctx->restartCount = restartCount;
                ctx->shutdownStateSaved = shutdownState ? 1 : 0;
                ctx->nvOrderly = 0;
                ctx->clockSafe = 0;
            #ifndef FWTPM_NO_NV
                if (counterMax > ctx->nvCounterMax) {
                    ctx->nvCounterMax = counterMax;
                }
            #endif
            }
            break;
        }

        case FWTPM_NV_TAG_SHUTDOWN_STATE:
            /* Legacy markers do not preserve Clock safety. */
            if (valueLen == 1 && value[0] <= 1) {
                /* Legacy orderly Shutdown(STATE) marker. */
                ctx->shutdownStateSaved = value[0] != 0;
                ctx->nvOrderly = value[0] != 0;
                ctx->clockSafe = 0;
            #ifndef FWTPM_NO_READONLY
                /* This marker carries no Read-Only bit, and it supersedes
                 * any earlier one, so an older marker's bit must not stay. */
                ctx->readOnly = 0;
            #endif
            }
            else if (valueLen == 2 && value[0] <= 1 && value[1] == 1) {
                /* Extended marker also distinguishes clean Shutdown(CLEAR).
                 * Older readers reject this length instead of resuming it. */
                ctx->shutdownStateSaved = value[0] != 0;
                ctx->nvOrderly = 1;
                ctx->clockSafe = 0;
            #ifndef FWTPM_NO_READONLY
                ctx->readOnly = 0;
            #endif
            }
            else if (valueLen == 3 && value[0] <= 1 && value[1] == 1 &&
                    value[2] <= 1) {
                ctx->shutdownStateSaved = value[0] != 0;
                ctx->nvOrderly = 1;
                ctx->clockSafe = value[2] != 0;
            #ifndef FWTPM_NO_READONLY
                ctx->readOnly = 0;
            #endif
            }
            else if (valueLen == 4 && value[0] <= 1 && value[1] == 1 &&
                    value[2] <= 1 && value[3] <= 1) {
                /* Adds the Read-Only mode bit. Startup(CLEAR) clears it
                 * again, so only Resume actually restores it. Accepted even
                 * when Read-Only mode is compiled out, so a journal from a
                 * build that has it stays readable; the bit is ignored. */
                ctx->shutdownStateSaved = value[0] != 0;
                ctx->nvOrderly = 1;
                ctx->clockSafe = value[2] != 0;
#ifndef FWTPM_NO_READONLY
                ctx->readOnly = value[3] != 0;
#endif
            }
            else {
                rc = TPM_RC_FAILURE;
            }
        #ifndef FWTPM_NO_DA
            /* The flags entry before the marker may predate the Shutdown */
            if (rc == TPM_RC_SUCCESS && ctx->nvOrderly) {
                ctx->orderly = 1;
            }
        #endif
            break;

        case FWTPM_NV_TAG_CLOCK: {
            UINT32 lo = 0, hi = 0;
            rc = FwNvUnmarshalU32(value, &vPos, vMax, &lo);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &hi);
            }
            if (rc == TPM_RC_SUCCESS && vPos == vMax) {
                ctx->clockOffset = (UINT64)lo | ((UINT64)hi << 32);
                ctx->clockNvValue = ctx->clockOffset;
            }
            else {
                rc = TPM_RC_FAILURE;
            }
            break;
        }

        case FWTPM_NV_TAG_HIERARCHY_POLICY: {
            UINT32 hier = 0;
            UINT16 alg = 0;
            TPM2B_DIGEST policy;
            XMEMSET(&policy, 0, sizeof(policy));
            rc = FwNvUnmarshalU32(value, &vPos, vMax, &hier);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalU16(value, &vPos, vMax, &alg);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalDigest(value, &vPos, vMax, &policy);
            }
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc != TPM_RC_SUCCESS) {
                break;
            }
            /* Per TPM 2.0 Part 3 Sec.23.1, policy.size must equal the
             * digest size of alg. Discard a journal entry where the
             * sizes diverge so it cannot lock the hierarchy out by
             * forcing every legitimate policy session to fail the
             * size check at policyDigest enforcement time. */
            if (policy.size > 0 &&
                    (int)policy.size != TPM2_GetHashDigestSize(alg)) {
                XMEMSET(&policy, 0, sizeof(policy));
                break;
            }
            switch (hier) {
                case TPM_RH_OWNER:
                    XMEMCPY(&ctx->ownerPolicy, &policy,
                        sizeof(TPM2B_DIGEST));
                    ctx->ownerPolicyAlg = alg;
                    break;
                case TPM_RH_ENDORSEMENT:
                    XMEMCPY(&ctx->endorsementPolicy, &policy,
                        sizeof(TPM2B_DIGEST));
                    ctx->endorsementPolicyAlg = alg;
                    break;
                case TPM_RH_PLATFORM:
                    XMEMCPY(&ctx->platformPolicy, &policy,
                        sizeof(TPM2B_DIGEST));
                    ctx->platformPolicyAlg = alg;
                    break;
                case TPM_RH_LOCKOUT:
                    XMEMCPY(&ctx->lockoutPolicy, &policy,
                        sizeof(TPM2B_DIGEST));
                    ctx->lockoutPolicyAlg = alg;
                    break;
            }
            break;
        }

    #ifndef FWTPM_NO_NV
        case FWTPM_NV_TAG_NV_INDEX:
        case FWTPM_NV_TAG_NV_INDEX_EXT: {
            FWTPM_DECLARE_VAR(nv, FWTPM_NvIndex);
            const byte* data;
            UINT16 dataSz;
            UINT32 nvType;
            UINT64 counter;
            int i;
            int slot;

            FWTPM_ALLOC_VAR(nv, FWTPM_NvIndex);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalNvIndex(value, &vPos, vMax, nv, &dataSz);
            }
            if ((rc == TPM_RC_SUCCESS || rc == FWTPM_NV_SKIP_ENTRY) &&
                    vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            /* The handle range must be the one the tag names */
            if ((rc == TPM_RC_SUCCESS || rc == FWTPM_NV_SKIP_ENTRY) &&
                    (nv->nvPublic.nvIndex & HR_RANGE_MASK) !=
                    FwNvIndexRangeForTag(tag)) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == FWTPM_NV_SKIP_ENTRY) {
                for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
                    if (ctx->nvIndices[i].inUse &&
                        ctx->nvIndices[i].nvPublic.nvIndex ==
                            nv->nvPublic.nvIndex) {
                        FwNvIndexFree(&ctx->nvIndices[i]);
                        break;
                    }
                }
            }
            if (rc == TPM_RC_SUCCESS) {
                nvType = (nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4;
                data = nv->data;
                if (nvType == TPM_NT_COUNTER && nv->written && dataSz >= 8) {
                    counter = FwLoadU64BE(data);
                    if (counter > ctx->nvCounterMax) {
                        ctx->nvCounterMax = counter;
                    }
                }
                slot = FwNvFindOrAllocNvSlot(ctx, nv->nvPublic.nvIndex);
                if (slot >= 0) {
                    FwNvIndexFree(&ctx->nvIndices[slot]);
                    XMEMCPY(&ctx->nvIndices[slot], nv,
                        sizeof(FWTPM_NvIndex));
                    if (FwNvDataAlloc(ctx, &ctx->nvIndices[slot]) != 0) {
                        XMEMSET(&ctx->nvIndices[slot], 0,
                            sizeof(FWTPM_NvIndex));
                        rc = FwNvPoolFull(TPM_RC_NV_SPACE);
                    }
                    else {
                        if (dataSz > nv->nvPublic.dataSize) {
                            dataSz = nv->nvPublic.dataSize;
                        }
                        XMEMCPY(ctx->nvIndices[slot].data, data, dataSz);
                    }
                }
                else {
                    WOLFSSL_MSG("fwTPM NV: no free NV slot, entry dropped");
                }
            }
            TPM2_ForceZero(nv, sizeof(*nv));
            FWTPM_FREE_VAR(nv);
            break;
        }

        case FWTPM_NV_TAG_NV_INDEX_DEL: {
            UINT32 nvHandle = 0;
            int i;
            rc = FwNvUnmarshalU32(value, &vPos, vMax, &nvHandle);
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == TPM_RC_SUCCESS) {
                for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
                    if (ctx->nvIndices[i].inUse &&
                        ctx->nvIndices[i].nvPublic.nvIndex == nvHandle) {
                        FwNvIndexFree(&ctx->nvIndices[i]);
                        break;
                    }
                }
            }
            break;
        }

        case FWTPM_NV_TAG_NV_GLOBAL_LOCK:
            if (valueLen != 0) {
                rc = TPM_RC_FAILURE;
            }
            else {
                FwNvApplyGlobalLock(ctx);
            }
            break;
    #endif /* !FWTPM_NO_NV */

        case FWTPM_NV_TAG_PERSISTENT: {
            FWTPM_DECLARE_VAR(obj, FWTPM_Object);
            int i;
            int slot;

            FWTPM_ALLOC_VAR(obj, FWTPM_Object);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalObject(value, &vPos, vMax, obj);
            }
            if ((rc == TPM_RC_SUCCESS || rc == FWTPM_NV_SKIP_ENTRY) &&
                    vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == FWTPM_NV_SKIP_ENTRY) {
                if (obj->handle < PERSISTENT_FIRST ||
                        obj->handle > PERSISTENT_LAST) {
                    rc = TPM_RC_FAILURE;
                }
                else {
                    for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
                        if (ctx->persistent[i].used &&
                                ctx->persistent[i].handle == obj->handle) {
                            FwPersistentFree(&ctx->persistent[i]);
                            break;
                        }
                    }
                }
            }
            if (rc == TPM_RC_SUCCESS) {
                slot = FwNvFindOrAllocPersSlot(ctx, obj->handle);
                if (slot >= 0) {
                    FwPersistentFree(&ctx->persistent[slot]);
                    XMEMCPY(&ctx->persistent[slot], obj,
                        sizeof(FWTPM_Object));
                    rc = FwKeyStore(ctx, &ctx->persistent[slot].privKey,
                        &ctx->persistent[slot].privKeySize,
                        &ctx->persistent[slot].privKeyPrime, &obj->pub,
                        obj->privKey, obj->privKeySize, obj->privKeyPrime);
                    if (rc != TPM_RC_SUCCESS) {
                        TPM2_ForceZero(&ctx->persistent[slot],
                            sizeof(FWTPM_Object));
                        rc = FwNvPoolFull(rc);
                    }
                }
            }
            TPM2_ForceZero(obj, sizeof(*obj));
            FWTPM_FREE_VAR(obj);
            break;
        }

        case FWTPM_NV_TAG_PERSISTENT_DEL: {
            UINT32 handle = 0;
            int i;
            rc = FwNvUnmarshalU32(value, &vPos, vMax, &handle);
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == TPM_RC_SUCCESS && handle >= PERSISTENT_FIRST &&
                    handle <= PERSISTENT_LAST) {
                for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
                    if (ctx->persistent[i].used &&
                        ctx->persistent[i].handle == handle) {
                        FwPersistentFree(&ctx->persistent[i]);
                        break;
                    }
                }
            }
            break;
        }

        case FWTPM_NV_TAG_PRIMARY_CACHE: {
            FWTPM_DECLARE_VAR(cache, FWTPM_PrimaryCache);
            int i;
            int slot;

            FWTPM_ALLOC_VAR(cache, FWTPM_PrimaryCache);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalPrimaryCache(value, &vPos, vMax, cache);
            }
            if ((rc == TPM_RC_SUCCESS || rc == FWTPM_NV_SKIP_ENTRY) &&
                    vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == FWTPM_NV_SKIP_ENTRY) {
                for (i = 0; i < FWTPM_MAX_PRIMARY_CACHE; i++) {
                    if (ctx->primaryCache[i].used &&
                        ctx->primaryCache[i].hierarchy == cache->hierarchy &&
                        XMEMCMP(ctx->primaryCache[i].templateHash,
                            cache->templateHash, WC_SHA256_DIGEST_SIZE) == 0) {
                        FwPrimaryCacheFree(&ctx->primaryCache[i]);
                        break;
                    }
                }
            }
            if (rc == TPM_RC_SUCCESS) {
                slot = FwNvFindOrAllocCacheSlot(ctx, cache->hierarchy,
                    cache->templateHash);
                if (slot >= 0) {
                    FwPrimaryCacheFree(&ctx->primaryCache[slot]);
                    XMEMCPY(&ctx->primaryCache[slot], cache,
                        sizeof(FWTPM_PrimaryCache));
                    rc = FwKeyStore(ctx, &ctx->primaryCache[slot].privKey,
                        &ctx->primaryCache[slot].privKeySize,
                        &ctx->primaryCache[slot].privKeyPrime, &cache->pub,
                        cache->privKey, cache->privKeySize,
                        cache->privKeyPrime);
                    if (rc != TPM_RC_SUCCESS) {
                        TPM2_ForceZero(&ctx->primaryCache[slot],
                            sizeof(FWTPM_PrimaryCache));
                        rc = FwNvPoolFull(rc);
                    }
                }
            }
            TPM2_ForceZero(cache, sizeof(*cache));
            FWTPM_FREE_VAR(cache);
            break;
        }

        case FWTPM_NV_TAG_PRIMARY_CACHE_DEL: {
            UINT32 hierarchy = 0;
            byte tmplHash[WC_SHA256_DIGEST_SIZE];
            int i;
            rc = FwNvUnmarshalU32(value, &vPos, vMax, &hierarchy);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalBytes(value, &vPos, vMax, tmplHash,
                    WC_SHA256_DIGEST_SIZE);
            }
            if (rc == TPM_RC_SUCCESS && vPos != vMax) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == TPM_RC_SUCCESS) {
                for (i = 0; i < FWTPM_MAX_PRIMARY_CACHE; i++) {
                    if (ctx->primaryCache[i].used &&
                        ctx->primaryCache[i].hierarchy == hierarchy &&
                        XMEMCMP(ctx->primaryCache[i].templateHash, tmplHash,
                            WC_SHA256_DIGEST_SIZE) == 0) {
                        FwPrimaryCacheFree(&ctx->primaryCache[i]);
                        break;
                    }
                }
            }
            break;
        }

        case FWTPM_NV_TAG_CONFIGS:
            /* enable/lock byte pairs in TPM_PT_CONFIG_* order. A journal from
             * a build with a different FWTPM_CONFIG_COUNT is read for as many
             * pairs as both sides share. */
            if (valueLen == 0 || (valueLen & 1) != 0) {
                rc = TPM_RC_FAILURE;
            }
            else {
                int cfgCnt = (int)(valueLen / 2);
                int ci;
                if (cfgCnt > FWTPM_CONFIG_COUNT) {
                    cfgCnt = FWTPM_CONFIG_COUNT;
                }
                for (ci = 0; ci < cfgCnt; ci++) {
                    if (value[ci * 2] > 1 || value[ci * 2 + 1] > 1) {
                        rc = TPM_RC_FAILURE;
                        break;
                    }
                    ctx->configEnable[ci] = value[ci * 2];
                    ctx->configLock[ci] = value[ci * 2 + 1];
                }
            }
            break;

    #ifndef FWTPM_NO_AUDIT
        case FWTPM_NV_TAG_AUDIT: {
            UINT16 alg = 0;
            UINT32 lo = 0, hi = 0;
            word32 cmdSz;
            rc = FwNvUnmarshalU16(value, &vPos, vMax, &alg);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &lo);
            }
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNvUnmarshalU32(value, &vPos, vMax, &hi);
            }
            if (rc == TPM_RC_SUCCESS && TPM2_GetHashDigestSize(alg) <= 0) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == TPM_RC_SUCCESS) {
                ctx->auditHashAlg = alg;
                ctx->auditCounter = (UINT64)lo | ((UINT64)hi << 32);
                cmdSz = vMax - vPos;
                if (cmdSz > FWTPM_AUDIT_CMD_BYTES) {
                    cmdSz = FWTPM_AUDIT_CMD_BYTES;
                }
                XMEMSET(ctx->auditCmds, 0, sizeof(ctx->auditCmds));
                XMEMCPY(ctx->auditCmds, value + vPos, cmdSz);
                ctx->auditDigest.size = 0;
            }
            break;
        }

        case FWTPM_NV_TAG_AUDIT_DIGEST:
            if ((int)valueLen != TPM2_GetHashDigestSize(ctx->auditHashAlg) ||
                    valueLen > sizeof(ctx->auditDigest.buffer)) {
                rc = TPM_RC_FAILURE;
            }
            else {
                XMEMCPY(ctx->auditDigest.buffer, value, valueLen);
                ctx->auditDigest.size = valueLen;
            }
            break;
    #endif

        default:
            /* Unknown tag - skip */
            break;
    }

    return rc;
}

/* ========================================================================= */
/* Public API                                                                */
/* ========================================================================= */

int FWTPM_NV_SetHAL(FWTPM_CTX* ctx, FWTPM_NV_HAL* hal)
{
    if (ctx == NULL || hal == NULL) {
        return BAD_FUNC_ARG;
    }
    XMEMCPY(&ctx->nvHal, hal, sizeof(FWTPM_NV_HAL));
    return TPM_RC_SUCCESS;
}

/* Generate fresh hierarchy seeds and default state, then persist via a compact
 * save. Used on first run and whenever an existing journal cannot be loaded or
 * authenticated. */
static int FwNvGenFreshState(FWTPM_CTX* ctx)
{
    int rc;

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: No NV state found, generating fresh seeds\n");
#endif

    rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->ownerSeed, FWTPM_SEED_SIZE);
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->endorsementSeed,
            FWTPM_SEED_SIZE);
    }
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->platformSeed,
            FWTPM_SEED_SIZE);
    }
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->nullSeed, FWTPM_SEED_SIZE);
    }
    if (rc != 0) {
        return TPM_RC_FAILURE;
    }

    ctx->endorsementProofVersion = 1;

    /* Auth values start empty */
    XMEMSET(&ctx->ownerAuth, 0, sizeof(ctx->ownerAuth));
    XMEMSET(&ctx->endorsementAuth, 0, sizeof(ctx->endorsementAuth));
    XMEMSET(&ctx->platformAuth, 0, sizeof(ctx->platformAuth));
    XMEMSET(&ctx->lockoutAuth, 0, sizeof(ctx->lockoutAuth));

#ifndef FWTPM_NO_AUDIT
    FwAuditDefaults(ctx);
#endif

#ifndef FWTPM_NO_DA
    /* DA protection defaults */
    ctx->daMaxTries = FWTPM_DA_DEFAULT_MAX_TRIES;
    ctx->daRecoveryTime = FWTPM_DA_DEFAULT_RECOVERY;
    ctx->daLockoutRecovery = FWTPM_DA_DEFAULT_LOCKOUT_RECOVERY;
    ctx->daFailedTries = 0;
    ctx->daUsed = 0;
    ctx->orderly = 1;
#endif

    /* PCR auth/policy defaults */
    ctx->pcrAllocatedBanks = FWTPM_PCR_ALLOC_DEFAULT;
    XMEMSET(ctx->pcrExcluded, 0, sizeof(ctx->pcrExcluded));
    XMEMSET(ctx->pcrExcludedPending, 0, sizeof(ctx->pcrExcludedPending));
    ctx->clockSafe = 1;

    /* Save initial state (compact write) */
    rc = FWTPM_NV_Save(ctx);
#ifdef DEBUG_WOLFTPM
    if (rc != TPM_RC_SUCCESS) {
        printf("fwTPM: Warning: Failed to save initial NV state (%d)\n", rc);
    }
#endif
    return rc;
}

#if !defined(NO_FILESYSTEM) && defined(FWTPM_NV_FILE_ATOMIC)
/* Blank media read as erased over the whole region. Returns 1 when they do,
 * 0 when not, and a negative value on a read error. */
static int FwNvIsErased(FWTPM_NV_HAL* hal)
{
    byte chunk[256];
    word32 pos = 0;
    word32 n;
    word32 i;

    while (pos < hal->maxSize) {
        n = hal->maxSize - pos;
        if (n > sizeof(chunk)) {
            n = sizeof(chunk);
        }
        if (hal->read(hal->ctx, pos, chunk, n) != TPM_RC_SUCCESS) {
            wc_ForceZero(chunk, sizeof(chunk));
            return -1;
        }
        for (i = 0; i < n; i++) {
            if (chunk[i] != 0xFF) {
                wc_ForceZero(chunk, sizeof(chunk));
                return 0;
            }
        }
        pos += n;
    }
    return 1;
}
#endif

/* Every save writes the three hierarchy seeds, so a journal without one of
 * them is not a state to start from. Scans the entries below end. Returns 1
 * when all three are there, 0 when not, and a negative value on a read
 * error. */
static int FwNvJournalHasSeeds(FWTPM_CTX* ctx, word32 end)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte tlvHdr[TLV_HDR_SIZE];
    word32 pos = (word32)sizeof(FWTPM_NV_HEADER);
    UINT16 tag, len;
    int seen = 0;

    while (pos + TLV_HDR_SIZE <= end) {
        if (hal->read(hal->ctx, pos, tlvHdr, TLV_HDR_SIZE)
                != TPM_RC_SUCCESS) {
            return -1;
        }
        tag = FwLoadU16LE(tlvHdr);
        len = FwLoadU16LE(tlvHdr + 2);
        if (tag == FWTPM_NV_TAG_FREE || pos + TLV_HDR_SIZE + len > end) {
            break;
        }
        if (len == FWTPM_SEED_SIZE) {
            if (tag == FWTPM_NV_TAG_OWNER_SEED) {
                seen |= 1;
            }
            else if (tag == FWTPM_NV_TAG_ENDORSEMENT_SEED) {
                seen |= 2;
            }
            else if (tag == FWTPM_NV_TAG_PLATFORM_SEED) {
                seen |= 4;
            }
        }
        pos += TLV_HDR_SIZE + len;
    }
    return seen == 7;
}

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
/* Decide whether a checkpoint entry that failed authentication is a torn
 * (power-loss) write rather than tamper. Append-only programs whole writeAlign
 * granules in order, so a torn checkpoint leaves its trailing granule erased
 * (all 0xFF); a completely written checkpoint always has real bytes there. A
 * storage attacker can only program bits (1->0), so an erased trailing granule
 * cannot be forged. Returns 1 if the entry looks torn, 0 if fully written. */
static int FwNvCheckpointTorn(FWTPM_CTX* ctx, word32 entryPos, word32 entryLen)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte tail[FWTPM_NV_MAX_WRITE_ALIGN];
    word32 align = hal->writeAlign;
    word32 i;

    if (align <= 1 || align > sizeof(tail) || entryLen < align) {
        return 0; /* no granule semantics: treat a failing checkpoint as tamper */
    }
    if (hal->read(hal->ctx, entryPos + entryLen - align, tail, align)
            != TPM_RC_SUCCESS) {
        return 0;
    }
    for (i = 0; i < align; i++) {
        if (tail[i] != 0xFF) {
            return 0; /* trailing granule programmed: fully written */
        }
    }
    return 1; /* trailing granule erased: torn write */
}

/* Load an append-only journal: scan for the last MAC checkpoint that
 * authenticates the body before it, replay only the entries it covers, and
 * rewrite cleanly if a torn trailing commit remains. A fully written
 * checkpoint that fails authentication after a valid one is treated as
 * tamper/rollback and rejected (only a torn trailing granule is recovered).
 * Returns TPM_RC_SUCCESS (loaded), TPM_RC_NV_UNINITIALIZED (regenerate), or
 * another TPM_RC_* code on error. */
static int FwNvInitAppendOnly(FWTPM_CTX* ctx, byte** valueBufP,
    word32* valueBufSzP)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte tlvHdr[TLV_HDR_SIZE];
    byte vKey[FWTPM_NV_KEY_SIZE];
    byte storedMac[FWTPM_NV_MAC_SIZE];
    byte calcMac[FWTPM_NV_MAC_SIZE];
    byte* valueBuf = *valueBufP;
    word32 valueBufSz = *valueBufSzP;
    word32 vKeySz = 0;
    word32 scanPos;
    word32 lastMacStart = 0;
    word32 lastMacEnd = 0;
    word32 committedEnd;
    word32 pos;
    UINT16 tag, len;
    int haveKey;
    int haveSeeds;
    int tamper = 0;
    int dirtyTail = 0;
    int rc = TPM_RC_SUCCESS;

    haveKey = FwNvGetIntegrityKey(ctx, vKey, &vKeySz);
    if (haveKey < 0) {
        return TPM_RC_FAILURE;
    }

    /* Pass 1: locate the last authenticated MAC checkpoint. */
    scanPos = (word32)sizeof(FWTPM_NV_HEADER);
    while (scanPos + TLV_HDR_SIZE <= hal->maxSize) {
        if (hal->read(hal->ctx, scanPos, tlvHdr, TLV_HDR_SIZE)
                != TPM_RC_SUCCESS) {
            rc = TPM_RC_FAILURE;
            break;
        }
        tag = FwLoadU16LE(tlvHdr);
        len = FwLoadU16LE(tlvHdr + 2);
        if (tag == FWTPM_NV_TAG_FREE) {
            break; /* erased space: end of journal */
        }
        if (scanPos + TLV_HDR_SIZE + len > hal->maxSize) {
            /* Non-free tag with no room for its body: a torn partial header
             * (e.g. tag programmed, length still erased) left at the append
             * offset. Mark the tail dirty so it is compacted away. */
            dirtyTail = 1;
            break;
        }
        if (tag == FWTPM_NV_TAG_MAC) {
            int ok = 1;
            if (haveKey) {
                ok = 0;
                if (len >= FWTPM_NV_MAC_SIZE) {
                    /* MAC covers [header, scanPos). */
                    ctx->nvWritePos = scanPos;
                    if (hal->read(hal->ctx, scanPos + TLV_HDR_SIZE, storedMac,
                            FWTPM_NV_MAC_SIZE) != TPM_RC_SUCCESS ||
                        FwNvComputeJournalMac(ctx, vKey, vKeySz, calcMac)
                            != TPM_RC_SUCCESS) {
                        rc = TPM_RC_FAILURE;
                        break;
                    }
                    if (TPM2_ConstantCompare(storedMac, calcMac,
                            FWTPM_NV_MAC_SIZE) == 0) {
                        ok = 1;
                    }
                }
            }
            if (ok) {
                lastMacStart = scanPos;
                lastMacEnd = scanPos + TLV_HDR_SIZE + len;
            }
            else if (haveKey && len >= FWTPM_NV_MAC_SIZE && lastMacEnd != 0 &&
                    !FwNvCheckpointTorn(ctx, scanPos, TLV_HDR_SIZE + len)) {
                /* A fully written checkpoint that fails authentication after a
                 * valid one is tamper/rollback, not a torn tail: reject. */
                tamper = 1;
                break;
            }
        }
        scanPos += TLV_HDR_SIZE + len;
    }
    if (haveKey) {
        TPM2_ForceZero(vKey, sizeof(vKey));
    }
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }

#ifdef FW_NV_REFUSE_FORMAT5
    if (lastMacEnd != 0) {
        rc = FwNvRefuseStaged5(ctx, lastMacEnd);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
    }
#endif

    if (tamper || lastMacEnd == 0) {
        /* Detected tamper, or no authenticated checkpoint at all. A valid save
         * always ends with a checkpoint (keyed or not), so an uncheckpointed
         * image is incomplete: discard (caller regenerates fresh state). */
        return TPM_RC_NV_UNINITIALIZED;
    }

    committedEnd = lastMacStart;   /* replay data before this checkpoint */
    ctx->nvWritePos = lastMacEnd;  /* next append position (aligned) */

    haveSeeds = FwNvJournalHasSeeds(ctx, committedEnd);
    if (haveSeeds < 0) {
        return TPM_RC_FAILURE;
    }
    if (!haveSeeds) {
        return TPM_RC_NV_UNINITIALIZED;
    }

    /* Pass 2: replay committed data entries (skip MAC checkpoints). */
    pos = (word32)sizeof(FWTPM_NV_HEADER);
    while (pos + TLV_HDR_SIZE <= committedEnd) {
        if (hal->read(hal->ctx, pos, tlvHdr, TLV_HDR_SIZE) != TPM_RC_SUCCESS) {
            rc = TPM_RC_FAILURE;
            break;
        }
        tag = FwLoadU16LE(tlvHdr);
        len = FwLoadU16LE(tlvHdr + 2);
        if (tag == FWTPM_NV_TAG_FREE) {
            break;
        }
        if (pos + TLV_HDR_SIZE + len > committedEnd) {
            break;
        }
        if (tag != FWTPM_NV_TAG_MAC) {
            if (len > valueBufSz) {
                byte* newBuf;
                newBuf = (byte*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                if (newBuf == NULL) {
                    rc = TPM_RC_MEMORY;
                    break;
                }
                TPM2_ForceZero(valueBuf, valueBufSz);
                XFREE(valueBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                valueBuf = newBuf;
                valueBufSz = len;
            }
            if (len > 0) {
                if (hal->read(hal->ctx, pos + TLV_HDR_SIZE, valueBuf, len)
                        != TPM_RC_SUCCESS) {
                    rc = TPM_RC_FAILURE;
                    break;
                }
            }
            rc = FwNvProcessEntry(ctx, tag, valueBuf, len);
            if (rc == FWTPM_NV_SKIP_ENTRY) {
                rc = TPM_RC_SUCCESS;
            }
            else if (rc != TPM_RC_SUCCESS) {
                break;
            }
        }
        pos += TLV_HDR_SIZE + len;
    }

    *valueBufP = valueBuf;
    *valueBufSzP = valueBufSz;

    /* A torn commit after the last good checkpoint (trailing data entries, or
     * a partial header at the append offset) leaves un-erased cells that block
     * future appends; rewrite the recovered state cleanly. */
    if (rc == TPM_RC_SUCCESS && (scanPos > lastMacEnd || dirtyTail)
    #ifndef FWTPM_NV_FORMAT4
            && !ctx->nvMigrate /* converted instead */
    #endif
            ) {
        rc = FWTPM_NV_Save(ctx);
    }

    return rc;
}
#endif /* WOLFTPM_FWTPM_NV_APPEND_ONLY */

#ifndef FWTPM_NV_FORMAT4
/* What is found where a format 5 image may start */
#define FW_NV5_BLANK       0 /* erased */
#define FW_NV5_LIVE        1 /* its first commit record verifies */
#define FW_NV5_RETIRED     2 /* replaced by a later image */
#define FW_NV5_INCOMPLETE  3 /* header, but no first commit */
#define FW_NV5_OTHER       4

typedef struct FwNv5Image {
    word32 base;
    word32 limit;
    word32 seq;
    word32 align;       /* the granule it was written with */
    word32 end;         /* end of the last commit record that verifies */
    word32 gen;         /* ... and its generation */
    int state;
    int commits;
    byte chain[FWTPM_NV_MAC_SIZE]; /* C0, then the chain value at end */
} FwNv5Image;

/* Returns 1 when [from .. to) reads as erased, 0 when not, negative on a
 * read error. */
static int FwNv5IsErased(FWTPM_CTX* ctx, word32 from, word32 to)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte chunk[64];
    word32 n, i;

    while (from < to) {
        n = to - from;
        if (n > sizeof(chunk)) {
            n = sizeof(chunk);
        }
        if (hal->read(hal->ctx, from, chunk, n) != TPM_RC_SUCCESS) {
            return -1;
        }
        for (i = 0; i < n; i++) {
            if (chunk[i] != 0xFF) {
                wc_ForceZero(chunk, sizeof(chunk));
                return 0;
            }
        }
        from += n;
    }
    return 1;
}

/* Offset behind the last byte of [from .. to) that is not erased, or from */
static int FwNv5LastUsed(FWTPM_CTX* ctx, word32 from, word32 to,
    word32* used)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte chunk[64];
    word32 n, i;

    *used = from;
    while (from < to) {
        n = to - from;
        if (n > sizeof(chunk)) {
            n = sizeof(chunk);
        }
        if (hal->read(hal->ctx, from, chunk, n) != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        for (i = 0; i < n; i++) {
            if (chunk[i] != 0xFF) {
                *used = from + i + 1;
            }
        }
        from += n;
    }
    wc_ForceZero(chunk, sizeof(chunk));
    return TPM_RC_SUCCESS;
}

static int FwNv5Damaged(void);

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
/* Look for the void record that sets the tail at from aside. When there is
 * one, *next is where the journal goes on and the chain value is its MAC. */
static int FwNv5FindVoid(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    FwNv5Image* img, word32 from, word32* next, int* isVoid)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte rec[TLV_HDR_SIZE + 8];
    byte mac[FWTPM_NV_MAC_SIZE];
    byte stored[FWTPM_NV_MAC_SIZE];
    word32 step = FwNv5VoidStep(img->align);
    word32 at;
    word32 len;
    int rc;

    *isVoid = 0;
    for (at = FwNvRoundUp(from + 1, step);
            at + sizeof(rec) + sizeof(mac) <= img->limit; at += step) {
        if (hal->read(hal->ctx, at, rec, sizeof(rec)) != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        len = FwNvRoundUp(at + (word32)sizeof(rec) + (word32)sizeof(mac),
            img->align) - at - TLV_HDR_SIZE;
        if (FwLoadU16LE(rec) != FWTPM_NV_TAG_VOID ||
                at + TLV_HDR_SIZE + len > img->limit ||
                FwLoadU32LE(rec + 4) != from || FwLoadU32LE(rec + 8) != at) {
            continue;
        }
        rc = FwNv5Mac(ctx, key, keySz, img->chain, fwNv5VoidLabel,
            (word32)sizeof(fwNv5VoidLabel), 0, 0, rec + TLV_HDR_SIZE, 8, mac);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        if (hal->read(hal->ctx, at + (word32)sizeof(rec), stored,
                sizeof(stored)) != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        if (TPM2_ConstantCompare(stored, mac, sizeof(mac)) == 0) {
            /* The MAC does not cover the length, which is the one the
             * record was written with */
            if (FwLoadU16LE(rec + 2) != len) {
                return FwNv5Damaged();
            }
            XMEMCPY(img->chain, mac, sizeof(mac));
            *next = at + TLV_HDR_SIZE + len;
            *isVoid = 1;
            break;
        }
    }
    return TPM_RC_SUCCESS;
}
#endif /* WOLFTPM_FWTPM_NV_APPEND_ONLY */

/* Replay the entries of one commit */
static int FwNv5Replay(FWTPM_CTX* ctx, word32 pos, word32 end,
    byte** valueBufP, word32* valueBufSzP)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte tlvHdr[TLV_HDR_SIZE];
    byte* newBuf;
    UINT16 tag, len;
    int rc = TPM_RC_SUCCESS;

    while (rc == TPM_RC_SUCCESS && pos + TLV_HDR_SIZE <= end) {
        if (hal->read(hal->ctx, pos, tlvHdr, TLV_HDR_SIZE)
                != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        tag = FwLoadU16LE(tlvHdr);
        len = FwLoadU16LE(tlvHdr + 2);
        if (len > *valueBufSzP) {
            newBuf = (byte*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (newBuf == NULL) {
                return TPM_RC_MEMORY;
            }
            TPM2_ForceZero(*valueBufP, *valueBufSzP);
            XFREE(*valueBufP, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            *valueBufP = newBuf;
            *valueBufSzP = len;
        }
        if (len > 0 && hal->read(hal->ctx, pos + TLV_HDR_SIZE, *valueBufP,
                len) != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        rc = FwNvProcessEntry(ctx, tag, *valueBufP, len);
        if (rc == FWTPM_NV_SKIP_ENTRY) {
            rc = TPM_RC_SUCCESS;
        }
        pos += TLV_HDR_SIZE + len;
    }
    return rc;
}

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
/* Returns 1 when the commit record at pos has its seal: it was written whole.
 * A cut leaves the seal erased, or under a void record, which is never all
 * zeros. The seal is where a record at pos has it, whatever its length says.
 * Returns 0 when not, negative on a read error. */
static int FwNv5Sealed(FWTPM_CTX* ctx, const FwNv5Image* img, word32 pos)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte seal[FWTPM_NV_MAX_WRITE_ALIGN];
    word32 at = FwNvRoundUp(pos + FW_NV5_COMMIT_FIXED, img->align);
    word32 i;

    if (img->align > sizeof(seal) || at + img->align > img->limit) {
        return 0;
    }
    if (hal->read(hal->ctx, at, seal, img->align) != TPM_RC_SUCCESS) {
        return -1;
    }
    for (i = 0; i < img->align; i++) {
        if (seal[i] != 0) {
            return 0;
        }
    }
    return 1;
}
#endif

/* Follow the commit records of an image from its header on. Each one that
 * verifies moves img->end past it and, with a value buffer, has its entries
 * replayed. Without one the walk stops after the first. The first commit is
 * a full save, so it holds the three seeds. Whatever follows the last commit
 * record that verifies is not part of the journal: it is the tail of a
 * commit that a power cut tore, and the journal is the state before it. */
static int FwNv5Walk(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    FwNv5Image* img, byte** valueBufP, word32* valueBufSzP)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte tlvHdr[TLV_HDR_SIZE];
    byte rec[TLV_HDR_SIZE + FW_NV5_GEN_SIZE];
    byte mac[FWTPM_NV_MAC_SIZE];
    byte stored[FWTPM_NV_MAC_SIZE];
    word32 start = img->base + FwNv5DataStart(img->align);
    word32 pos;
    UINT16 tag = FWTPM_NV_TAG_FREE;
    UINT16 len = 0;
    int seeds;
    int found;
    int rc = TPM_RC_SUCCESS;

    img->end = start;
    img->commits = 0;
    while (rc == TPM_RC_SUCCESS) {
        pos = start;
    #ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
        tag = FWTPM_NV_TAG_FREE;
    #endif
        seeds = 0;
        found = 0;
        while (pos + TLV_HDR_SIZE <= img->limit) {
            if (hal->read(hal->ctx, pos, tlvHdr, TLV_HDR_SIZE)
                    != TPM_RC_SUCCESS) {
                return TPM_RC_FAILURE;
            }
            tag = FwLoadU16LE(tlvHdr);
            len = FwLoadU16LE(tlvHdr + 2);
            if (tag == FWTPM_NV_TAG_FREE ||
                    pos + TLV_HDR_SIZE + len > img->limit) {
                break;
            }
            if (tag == FWTPM_NV_TAG_COMMIT) {
                found = (len >= FWTPM_NV_MAC_SIZE + FW_NV5_GEN_SIZE);
                break;
            }
            if (len == FWTPM_SEED_SIZE) {
                if (tag == FWTPM_NV_TAG_OWNER_SEED) {
                    seeds |= 1;
                }
                else if (tag == FWTPM_NV_TAG_ENDORSEMENT_SEED) {
                    seeds |= 2;
                }
                else if (tag == FWTPM_NV_TAG_PLATFORM_SEED) {
                    seeds |= 4;
                }
            }
            pos += TLV_HDR_SIZE + len;
        }
        if (found && (img->commits > 0 || seeds == 7)) {
            XMEMCPY(rec, tlvHdr, TLV_HDR_SIZE);
            if (hal->read(hal->ctx, pos + TLV_HDR_SIZE + FWTPM_NV_MAC_SIZE,
                    rec + TLV_HDR_SIZE, FW_NV5_GEN_SIZE) != TPM_RC_SUCCESS) {
                return TPM_RC_FAILURE;
            }
            rc = FwNv5Mac(ctx, key, keySz, img->chain, NULL, 0, start, pos,
                rec, sizeof(rec), mac);
            if (rc != TPM_RC_SUCCESS) {
                break;
            }
            if (hal->read(hal->ctx, pos + TLV_HDR_SIZE, stored,
                    sizeof(stored)) != TPM_RC_SUCCESS) {
                return TPM_RC_FAILURE;
            }
            found = (TPM2_ConstantCompare(stored, mac, sizeof(mac)) == 0);
        }
        else {
            found = 0;
        }
    #ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
        if (!found && tag == FWTPM_NV_TAG_COMMIT && img->commits > 0 &&
                keySz > 0 && img->align > 1 && FW_NV_APPEND_ONLY(hal)) {
            rc = FwNv5Sealed(ctx, img, pos);
            if (rc > 0) {
                return FwNv5Damaged();
            }
            if (rc < 0) {
                return TPM_RC_FAILURE;
            }
        }
    #endif
        if (!found) {
            /* The tail of a commit that was cut, unless an earlier start
             * has set it aside on write-once media */
        #ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
            if (valueBufP != NULL && img->commits > 0 &&
                    FW_NV_APPEND_ONLY(hal)) {
                rc = FwNv5FindVoid(ctx, key, keySz, img, start, &start,
                    &found);
            }
            if (rc == TPM_RC_SUCCESS && found) {
                img->end = start;
                continue;
            }
        #endif
            break;
        }
        if (valueBufP != NULL) {
            rc = FwNv5Replay(ctx, start, pos, valueBufP, valueBufSzP);
        }
        XMEMCPY(img->chain, mac, sizeof(mac));
        img->gen = FwLoadU32LE(rec + TLV_HDR_SIZE);
        start = pos + TLV_HDR_SIZE + len;
        img->end = start;
        img->commits++;
        if (valueBufP == NULL) {
            break;
        }
    }
    return rc;
}

/* Look at what starts at base. flags are the header flags an image there
 * has to have. */
static int FwNv5Probe(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    word32 base, word32 limit, UINT16 flags, FwNv5Image* img)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte hdr[FWTPM_NV5_HDR_SIZE];
    byte first[FWTPM_NV_MAC_SIZE];
    byte slot[4];
    word32 align;
    int erased;
    int rc;

    XMEMSET(img, 0, sizeof(*img));
    img->base = base;
    img->limit = limit;
    img->state = FW_NV5_OTHER;
    if (limit < base || limit - base < sizeof(hdr) ||
            hal->read(hal->ctx, base, hdr, sizeof(hdr)) != TPM_RC_SUCCESS) {
        return TPM_RC_FAILURE;
    }
    align = FwLoadU16LE(hdr + 16);
    img->seq = FwLoadU32LE(hdr + 8);
    if (FwLoadU32LE(hdr + 0) != FWTPM_NV5_MAGIC ||
            FwLoadU32LE(hdr + 4) != FWTPM_NV5_VERSION ||
            img->seq == 0 || img->seq == 0xFFFFFFFFUL ||
            align == 0 || FwNv5DataStart(align) >= limit - base ||
            (FwLoadU16LE(hdr + 18) & (UINT16)~FWTPM_NV5_FLAG_APPEND_ONLY)
                != flags ||
            FwLoadU32LE(hdr + 20) != base) {
        erased = FwNv5IsErased(ctx, base, limit);
        if (erased == 0 && (flags & FWTPM_NV5_FLAG_TWO_REGIONS)) {
            /* a header that was cut, with nothing behind it */
            erased = FwNv5IsErased(ctx, base + FwNvRoundUp(
                (word32)sizeof(hdr), FwNvAlign(hal)), limit);
            if (erased > 0) {
                img->state = FW_NV5_INCOMPLETE;
                img->seq = 1;
                return TPM_RC_SUCCESS;
            }
        }
        if (erased < 0) {
            return TPM_RC_FAILURE;
        }
        if (erased) {
            img->state = FW_NV5_BLANK;
        }
        return TPM_RC_SUCCESS;
    }
    img->align = align;

    if (hal->read(hal->ctx, base + FwNvRoundUp((word32)sizeof(hdr), align),
            slot, sizeof(slot)) != TPM_RC_SUCCESS) {
        return TPM_RC_FAILURE;
    }
    if ((slot[0] & slot[1] & slot[2] & slot[3]) != 0xFF) {
        img->state = FW_NV5_RETIRED;
        return TPM_RC_SUCCESS;
    }

    rc = FwNv5Mac(ctx, key, keySz, NULL, fwNv5Label,
        (word32)sizeof(fwNv5Label), 0, 0, hdr, (word32)sizeof(hdr),
        img->chain);
    if (rc == TPM_RC_SUCCESS) {
        XMEMCPY(first, img->chain, sizeof(first));
        rc = FwNv5Walk(ctx, key, keySz, img, NULL, NULL);
        /* back to C0 for the replay */
        XMEMCPY(img->chain, first, sizeof(first));
    }
    if (rc == TPM_RC_SUCCESS) {
        img->state = (img->commits > 0) ? FW_NV5_LIVE : FW_NV5_INCOMPLETE;
    }
    return rc;
}

/* Replay a live image and make it the one the context appends to */
static int FwNv5Load(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    FwNv5Image* img, byte** valueBufP, word32* valueBufSzP)
{
    int advance = 0;
    int rc;

    rc = FwNv5Walk(ctx, key, keySz, img, valueBufP, valueBufSzP);
    if (rc == TPM_RC_SUCCESS && img->commits == 0) {
        rc = TPM_RC_FAILURE;
    }
    /* ctx->nvGen holds the counter. One behind the last commit is a cut
     * between the commit and the advance. */
    if (rc == TPM_RC_SUCCESS && FwNv5HasCounter(&ctx->nvHal)) {
        if (ctx->nvGen != 0xFFFFFFFFUL && img->gen == ctx->nvGen + 1) {
            advance = 1;
        }
        else if (img->gen != ctx->nvGen) {
            rc = FwNv5Damaged();
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        ctx->nvGen = img->gen;
        if (advance) {
            (void)FwNv5Advance(ctx);
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        ctx->nvFmt5 = 1;
        ctx->nvOldAlign = (img->align != FwNvAlign(&ctx->nvHal));
        ctx->nvBase = img->base;
        ctx->nvSeq = img->seq;
        ctx->nvWritePos = img->end;
        ctx->nvCommitEnd = img->end;
        XMEMCPY(ctx->nvChain, img->chain, sizeof(ctx->nvChain));
    }
    return rc;
}

/* A format 4 journal is converted by a format 5 image that is written behind
 * it, where nothing of it is overwritten: until the image has its commit
 * record the format 4 journal is the one that loads. Look for such an image.
 * The last one that is live counts. */
static int FwNv5FindStaged(FWTPM_CTX* ctx, const byte* key, word32 keySz,
    FwNv5Image* img, int* isLive)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    FwNv5Image cand;
    byte magic[4];
    word32 step = FwNv5VoidStep(FwNvAlign(hal));
    word32 at;
    int rc;

    *isLive = 0;
    for (at = step; at < hal->maxSize &&
            hal->maxSize - at > FWTPM_NV5_HDR_SIZE; at += step) {
        if (hal->read(hal->ctx, at, magic, sizeof(magic))
                != TPM_RC_SUCCESS) {
            return TPM_RC_FAILURE;
        }
        if (FwLoadU32LE(magic) != FWTPM_NV5_MAGIC) {
            continue;
        }
        rc = FwNv5Probe(ctx, key, keySz, at, hal->maxSize,
            FWTPM_NV5_FLAG_STAGED, &cand);
        if (rc != TPM_RC_SUCCESS) {
            return rc;
        }
        if (cand.state == FW_NV5_LIVE) {
            XMEMCPY(img, &cand, sizeof(*img));
            *isLive = 1;
        }
    }
    return TPM_RC_SUCCESS;
}

static int FwNvNoRead(void* ctx, word32 offset, byte* buf, word32 size)
{
    (void)ctx;
    (void)offset;
    XMEMSET(buf, 0xFF, size);
    return TPM_RC_SUCCESS;
}

static int FwNvNoWrite(void* ctx, word32 offset, const byte* buf, word32 size)
{
    (void)ctx;
    (void)offset;
    (void)buf;
    (void)size;
    return TPM_RC_SUCCESS;
}

/* Size of the image a full save writes now: it is run on a HAL that keeps
 * nothing, and the context goes back to the journal it has. */
static int FwNv5Measure(FWTPM_CTX* ctx, word32* need)
{
    FWTPM_NV_HAL hal;
    UINT64 clockNvValue = ctx->clockNvValue;
    word32 gen = ctx->nvGen;
    int clockSafe = ctx->clockSafe;
    int rc;

    XMEMCPY(&hal, &ctx->nvHal, sizeof(hal));
    ctx->nvHal.read = FwNvNoRead;
    ctx->nvHal.write = FwNvNoWrite;
    ctx->nvHal.erase = NULL;
    ctx->nvHal.begin = NULL;
    ctx->nvHal.commit = NULL;
    ctx->nvHal.read_counter = NULL;
    ctx->nvHal.advance_counter = NULL;
    ctx->nvHal.maxSize = 0x7FFFFFFFUL;
    ctx->nvSaveMode = FW_NV5_SAVE_STAGED;
    ctx->nvSaveBase = 0;
    rc = FWTPM_NV_Save(ctx);
    *need = ctx->nvWritePos;
    ctx->nvSaveMode = FW_NV5_SAVE_INPLACE;
    XMEMCPY(&ctx->nvHal, &hal, sizeof(hal));
    ctx->nvGen = gen;
    ctx->clockNvValue = clockNvValue;
    ctx->clockSafe = clockSafe;
    return rc;
}

/* Region 0 holds the journal of a HAL that had one region, and it ends at
 * end. When it and a full save both fit a region, write the state to region
 * 1 as the first image of a two-region journal, and then to region 0 so
 * that nothing of the journal before is left. A cut before the commit
 * record in region 1 leaves that journal, and one behind it finds region 1
 * live. */
static int FwNv5ToRegions(FWTPM_CTX* ctx, word32 end, word32 need,
    int* done)
{
    word32 half = ctx->nvHal.maxSize / 2;
    int rc;

    *done = 0;
    if (!ctx->nvHal.twoRegions || end > half || need > half) {
        return TPM_RC_SUCCESS;
    }
    *done = 1;
    ctx->nvSaveMode = FW_NV5_SAVE_REGION;
    ctx->nvSaveBase = half;
    rc = FWTPM_NV_Save(ctx);
    ctx->nvSaveMode = FW_NV5_SAVE_INPLACE;
    if (rc == TPM_RC_SUCCESS) {
        /* the next start does this when it fails here */
        (void)FWTPM_NV_Save(ctx);
    }
    /* The journal before is intact and stays in use when the image could
     * not be written */
    return TPM_RC_SUCCESS;
}

static int FwNv5MeasureKeep(FWTPM_CTX* ctx, word32* need)
{
    FwNv5Saved sv;
    int rc;

    (void)FwNv5SaveEnter(ctx, &sv);
    rc = FwNv5Measure(ctx, need);
    FwNv5SaveRestore(ctx, &sv);
    return rc;
}

/* Convert the format 4 journal the context was loaded from */
static int FwNv5Migrate(FWTPM_CTX* ctx)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    word32 end = ctx->nvWritePos + FWTPM_NV_MAC_SIZE;
    word32 need = 0;
    word32 at;
    int dirty = 0;
    int done = 0;
    int rc = TPM_RC_SUCCESS;

    /* A torn tail of an append-only journal is still there */
    if (FW_NV_APPEND_ONLY(hal)) {
        rc = FwNv5LastUsed(ctx, ctx->nvWritePos, hal->maxSize, &end);
        dirty = (end > ctx->nvWritePos);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNv5MeasureKeep(ctx, &need);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwNv5ToRegions(ctx, end, need, &done);
    }
    if (rc != TPM_RC_SUCCESS || done) {
        return rc;
    }
    at = FwNvRoundUp(end, FwNv5VoidStep(FwNvAlign(hal)));
    if (at < hal->maxSize && need <= hal->maxSize - at) {
        ctx->nvSaveMode = FW_NV5_SAVE_STAGED;
        ctx->nvSaveBase = at;
        rc = FWTPM_NV_Save(ctx);
        ctx->nvSaveMode = FW_NV5_SAVE_INPLACE;
        if (rc != TPM_RC_SUCCESS) {
            /* The format 4 journal is intact and stays in use. Write-once
             * media may hold a part of the image where it would append. */
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
            if (FW_NV_APPEND_ONLY(hal)) {
                ctx->nvRebuild = 1;
            }
#endif
            rc = TPM_RC_SUCCESS;
        }
    }
    else if (FwNvHalHasCommit(hal) || dirty) {
        /* No room behind the journal. The HAL makes the rewrite one commit,
         * or the torn tail has to go before the next append as it always
         * had. */
        rc = FWTPM_NV_Save(ctx);
    }
    /* Otherwise the journal stays format 4 until the next full save, which
     * rewrites the region either way. */
    return rc;
}

/* A two-region journal that no power loss leaves behind is kept as it is */
static int FwNv5Damaged(void)
{
    static const char msg[] = "fwTPM NV journal is damaged and is kept as it "
        "is. Erase both regions to start with a new state.\n";

#ifdef WOLFSSL_OPTEE
    printf("%s", msg);
#else
    fprintf(stderr, "%s", msg);
#endif
    return TPM_RC_FAILURE;
}

/* Returns 1 when region 0 starts with the header of a journal that is not a
 * two-region one, 0 when not, negative on a read error. */
static int FwNv5IsOneRegion(FWTPM_CTX* ctx)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    byte hdr[20];

    if (hal->read(hal->ctx, 0, hdr, sizeof(hdr)) != TPM_RC_SUCCESS) {
        return -1;
    }
    if (FwLoadU32LE(hdr) == FWTPM_NV_MAGIC) {
        return FwLoadU32LE(hdr + 4) == FWTPM_NV_VERSION;
    }
    return FwLoadU32LE(hdr) == FWTPM_NV5_MAGIC &&
        FwLoadU32LE(hdr + 4) == FWTPM_NV5_VERSION &&
        (FwLoadU16LE(hdr + 18) & FWTPM_NV5_FLAG_TWO_REGIONS) == 0;
}

/* The HAL has two regions and img is loaded. Bring a journal that had one
 * region to two, when it fits. *saved is set when a full save was made. */
static int FwNv5TwoUp(FWTPM_CTX* ctx, const FwNv5Image* img,
    const FwNv5Image* other, int* saved)
{
    word32 need = 0;
    int old = 0;
    int rc = TPM_RC_SUCCESS;

    ctx->nvMigrate = 1; /* these saves keep the Clock value that was loaded */
    if (!ctx->nvTwo) {
        if (!ctx->nvStaged) {
            rc = FwNv5MeasureKeep(ctx, &need);
            if (rc == TPM_RC_SUCCESS) {
                rc = FwNv5ToRegions(ctx, img->end, need, saved);
            }
        }
    }
    /* Region 0 still has the journal that the image in region 1 replaced */
    else if (img->base != 0 && other->state == FW_NV5_OTHER) {
        old = FwNv5IsOneRegion(ctx);
        if (old < 0) {
            rc = TPM_RC_FAILURE;
        }
        else if (old) {
            *saved = 1;
            rc = FWTPM_NV_Save(ctx);
        }
    }
    ctx->nvMigrate = 0;
    return rc;
}

/* Load a format 5 journal. Returns FWTPM_NV_LOADED when there is one,
 * TPM_RC_SUCCESS when the media hold something else, and an error code. */
static int FwNv5Init(FWTPM_CTX* ctx, byte** valueBufP, word32* valueBufSzP)
{
    FWTPM_NV_HAL* hal = &ctx->nvHal;
    FwNv5Image img;
    FwNv5Image alt;
    FwNv5Image* win = &img;
    FwNv5Image* lose = &alt;
    byte key[FWTPM_NV_KEY_SIZE];
    byte hdr[8];
    word32 keySz = 0;
    word32 half = hal->maxSize / 2;
    word32 used;
    int isLive = 0;
    int freshOk = 0;
    int saved = 0;
    int rc;

    ctx->nvFmt5 = 0;
    ctx->nvStaged = 0;
    ctx->nvSaveMode = FW_NV5_SAVE_INPLACE;
    ctx->nvMigrate = 0;
    ctx->nvTwo = 0;
    ctx->nvOldAlign = 0;
    if (hal->twoRegions && ((hal->maxSize & 1) != 0 || hal->erase == NULL ||
            (half % FwNv5VoidStep(FwNvAlign(hal))) != 0 ||
            half <= FwNv5DataStart(FwNvAlign(hal)))) {
        return BAD_FUNC_ARG;
    }
    if (hal->maxSize <= FWTPM_NV5_HDR_SIZE) {
        return TPM_RC_SUCCESS;
    }
    /* A new journal continues from the counter */
    ctx->nvGen = 0;
    ctx->nvUncounted = 0;
    if (FwNv5HasCounter(hal) &&
            hal->read_counter(hal->ctx, &ctx->nvGen) != 0) {
        return TPM_RC_FAILURE;
    }
    if (FwNvGetIntegrityKey(ctx, key, &keySz) < 0) {
        return TPM_RC_FAILURE;
    }
    XMEMSET(&alt, 0, sizeof(alt));
    rc = TPM_RC_SUCCESS;
    if (hal->twoRegions) {
        rc = FwNv5Probe(ctx, key, keySz, 0, half,
            FWTPM_NV5_FLAG_TWO_REGIONS, &img);
        if (rc == TPM_RC_SUCCESS) {
            rc = FwNv5Probe(ctx, key, keySz, half, hal->maxSize,
                FWTPM_NV5_FLAG_TWO_REGIONS, &alt);
        }
        if (rc == TPM_RC_SUCCESS) {
            /* The later of two live images; the other is the one before
             * it, whose retirement was cut. */
            if (alt.state == FW_NV5_LIVE && (img.state != FW_NV5_LIVE ||
                    alt.seq > img.seq)) {
                win = &alt;
                lose = &img;
            }
            isLive = (win->state == FW_NV5_LIVE);
            if (isLive && lose->state == FW_NV5_LIVE &&
                    lose->seq == win->seq) {
                rc = FwNv5Damaged();
            }
            ctx->nvTwo = (byte)isLive;
            /* First use, or a cut in the very first full save */
            freshOk = (img.state == FW_NV5_BLANK &&
                    (alt.state == FW_NV5_BLANK ||
                     (alt.state == FW_NV5_INCOMPLETE && alt.seq == 1))) ||
                (alt.state == FW_NV5_BLANK &&
                    img.state == FW_NV5_INCOMPLETE && img.seq == 1);
        }
    }
    if (rc == TPM_RC_SUCCESS && !isLive) {
        win = &img;
        lose = &alt;
        rc = FwNv5Probe(ctx, key, keySz, 0, hal->maxSize, 0, &img);
        isLive = (rc == TPM_RC_SUCCESS && img.state == FW_NV5_LIVE);
        if (rc == TPM_RC_SUCCESS && !isLive) {
            /* A format 4 journal is converted, unless that was done
             * already */
            if (hal->read(hal->ctx, 0, hdr, sizeof(hdr)) != TPM_RC_SUCCESS) {
                rc = TPM_RC_FAILURE;
            }
            else if (FwLoadU32LE(hdr) == FWTPM_NV_MAGIC &&
                    FwLoadU32LE(hdr + 4) == FWTPM_NV_VERSION) {
                rc = FwNv5FindStaged(ctx, key, keySz, &img, &isLive);
                if (rc == TPM_RC_SUCCESS && !isLive) {
                    ctx->nvMigrate = 1;
                }
            }
        }
        if (rc == TPM_RC_SUCCESS && hal->twoRegions && !isLive &&
                !ctx->nvMigrate) {
            if (freshOk) {
                ctx->nvTwo = 1;
            }
            else {
                rc = FwNv5Damaged();
            }
        }
    }
    if (rc == TPM_RC_SUCCESS && isLive) {
        rc = FwNv5Load(ctx, key, keySz, win, valueBufP, valueBufSzP);
        if (rc == TPM_RC_SUCCESS) {
            ctx->nvStaged = (!ctx->nvTwo && win->base != 0);
        }
        if (rc == TPM_RC_SUCCESS && ctx->nvTwo &&
                lose->state == FW_NV5_LIVE) {
            rc = FwNv5Retire(ctx, lose->base,
                lose->align == FwNvAlign(hal));
        }
        if (rc == TPM_RC_SUCCESS && hal->twoRegions && !ctx->nvUncounted) {
            rc = FwNv5TwoUp(ctx, win, lose, &saved);
        }
        /* A granule the HAL no longer writes is dropped by a full save */
        if (rc == TPM_RC_SUCCESS && !saved && ctx->nvOldAlign) {
            rc = FWTPM_NV_Save(ctx);
        }
        /* Byte-writable media take the next commit over a torn tail.
         * Write-once media need a void record behind it, or a full save
         * when there is no room for one. */
        else if (rc == TPM_RC_SUCCESS && !saved && FW_NV_APPEND_ONLY(hal)) {
            rc = FwNv5LastUsed(ctx, win->end, win->limit, &used);
            if (rc == TPM_RC_SUCCESS && used > win->end) {
                rc = FwNv5WriteVoid(ctx, key, keySz,
                    FwNvRoundUp(used, FwNv5VoidStep(win->align)));
                if (rc == TPM_RC_NV_SPACE) {
                    rc = FWTPM_NV_Save(ctx);
                }
            }
        }
        if (rc == TPM_RC_SUCCESS) {
            rc = FWTPM_NV_LOADED;
        }
    }
    TPM2_ForceZero(key, sizeof(key));
    return rc;
}
#endif /* !FWTPM_NV_FORMAT4 */

int FWTPM_NV_Init(FWTPM_CTX* ctx)
{
    int rc = TPM_RC_SUCCESS;
    FWTPM_NV_HEADER hdr;
    byte hdrBuf[sizeof(FWTPM_NV_HEADER)];
    FWTPM_NV_HAL* hal;
    word32 pos;
    byte tlvHdr[TLV_HDR_SIZE];
    byte* valueBuf = NULL;
    word32 valueBufSz = FWTPM_NV_MAX_ENTRY;
    byte vKey[FWTPM_NV_KEY_SIZE];
    word32 vKeySz = 0;
    int haveKey;
    int haveSeeds;
    int failClosed = 0;
#if !defined(NO_FILESYSTEM) && defined(FWTPM_NV_FILE_ATOMIC)
    int erased;
#endif

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    /* The journal only carries a PCR_AUTH record when the allocation is
     * non-default or a PCR has auth set, so a replay would otherwise leave
     * this at zero - no banks allocated - on every restart. Seed the default;
     * FwNvGenFreshState and a replayed record both override it. */
    ctx->pcrAllocatedBanks = FWTPM_PCR_ALLOC_DEFAULT;
    ctx->pcrAllocatedBanksPending = 0;
    ctx->pcrAllocPending = 0;
    XMEMSET(ctx->pcrExcluded, 0, sizeof(ctx->pcrExcluded));
    XMEMSET(ctx->pcrExcludedPending, 0, sizeof(ctx->pcrExcludedPending));
#ifndef FWTPM_NO_DA
    /* Zero is lockout, so a journal with no FLAGS record must not leave
     * daMaxTries there. */
    ctx->daMaxTries = FWTPM_DA_DEFAULT_MAX_TRIES;
#endif

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    ctx->nvRebuild = 0;
#endif

    /* Use custom HAL if set, otherwise default file-based */
    if (ctx->nvHal.read != NULL && ctx->nvHal.write != NULL) {
        hal = &ctx->nvHal;
    }
#ifndef NO_FILESYSTEM
    else {
        hal = &fwNvDefaultHal;
        XMEMCPY(&ctx->nvHal, hal, sizeof(FWTPM_NV_HAL));
    }
#else
    else {
        return BAD_FUNC_ARG; /* No NV HAL registered and no filesystem */
    }
#endif
#ifndef NO_FILESYSTEM
    if (hal->read == FwNvFileRead && hal->ctx == NULL) {
        return BAD_FUNC_ARG;
    }
#endif

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    /* Append-only program granule must fit the in-context staging buffer. */
    if (FW_NV_APPEND_ONLY(hal) && hal->writeAlign > FWTPM_NV_MAX_WRITE_ALIGN) {
        return BAD_FUNC_ARG;
    }
#endif

#if !defined(NO_FILESYSTEM) && defined(FWTPM_NV_FILE_ATOMIC)
    if (hal->read == FwNvFileRead) {
        FwNvFileDiscardNew((const char*)hal->ctx);
        /* Every commit replaces the journal file as a whole, so no power
         * loss leaves one that is there but does not load. Such a journal is
         * damaged, and it is kept: FWTPM_NV_Init fails instead of replacing
         * the state with a new one. */
        failClosed = (hal->begin == FwNvFileBegin);
    }
#endif

    /* Allocate value read buffer */
    valueBuf = (byte*)XMALLOC(valueBufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (valueBuf == NULL) {
        return TPM_RC_MEMORY;
    }

#ifndef FWTPM_NV_FORMAT4
    if (FwNvWantFormat5(hal)) {
        rc = FwNv5Init(ctx, &valueBuf, &valueBufSz);
    }
#endif

    /* Try to read existing NV header */
    XMEMSET(hdrBuf, 0, sizeof(hdrBuf));
    XMEMSET(&hdr, 0, sizeof(hdr));
    /* A read error is not an empty journal: fail rather than regenerate, so
     * a transient storage fault cannot replace the seeds. */
    if (rc == TPM_RC_SUCCESS &&
            hal->read(hal->ctx, 0, hdrBuf, sizeof(hdrBuf)) != TPM_RC_SUCCESS) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == TPM_RC_SUCCESS) {
        hdr.magic    = FwLoadU32LE(hdrBuf + 0);
        hdr.version  = FwLoadU32LE(hdrBuf + 4);
        hdr.writePos = FwLoadU32LE(hdrBuf + 8);
        hdr.maxSize  = FwLoadU32LE(hdrBuf + 12);
    }
#ifdef FW_NV_REFUSE_FORMAT5
    if (rc == TPM_RC_SUCCESS && (hdr.magic != FWTPM_NV_MAGIC ||
            hdr.version != FWTPM_NV_VERSION)) {
        rc = FwNvRefuseFormat5(ctx);
    }
#endif

    if (rc == TPM_RC_SUCCESS && !FW_NV_APPEND_ONLY(hal) &&
        hdr.magic == FWTPM_NV_MAGIC &&
        hdr.version == FWTPM_NV_VERSION) {
        /* Validate writePos against HAL bounds before using it */
        if (hdr.writePos < sizeof(FWTPM_NV_HEADER) ||
            hdr.writePos > hal->maxSize) {
            /* Corrupt — treat as uninitialized, will generate fresh state */
            rc = TPM_RC_NV_UNINITIALIZED;
        }
    }

    /* Authenticate the journal before replaying it; a failed MAC discards it
     * and regenerates rather than loading forged state. (Append-only
     * authenticates per-checkpoint in FwNvInitAppendOnly instead.) */
    if (rc == TPM_RC_SUCCESS && !FW_NV_APPEND_ONLY(hal) &&
        hdr.magic == FWTPM_NV_MAGIC &&
        hdr.version == FWTPM_NV_VERSION) {
        ctx->nvWritePos = hdr.writePos;
        haveKey = FwNvGetIntegrityKeyEx(ctx, vKey, &vKeySz, !failClosed);
        if (haveKey < 0) {
            rc = TPM_RC_FAILURE;
        }
        else if (haveKey) {
            byte storedMac[FWTPM_NV_MAC_SIZE];
            byte calcMac[FWTPM_NV_MAC_SIZE];
            if (ctx->nvWritePos + FWTPM_NV_MAC_SIZE > hal->maxSize) {
                rc = TPM_RC_NV_UNINITIALIZED;
            }
            else if (hal->read(hal->ctx, ctx->nvWritePos, storedMac,
                    FWTPM_NV_MAC_SIZE) != TPM_RC_SUCCESS ||
                FwNvComputeJournalMac(ctx, vKey, vKeySz, calcMac)
                    != TPM_RC_SUCCESS) {
                rc = TPM_RC_FAILURE;
            }
            else if (TPM2_ConstantCompare(storedMac, calcMac,
                    FWTPM_NV_MAC_SIZE) != 0) {
                rc = TPM_RC_NV_UNINITIALIZED;
            }
            TPM2_ForceZero(vKey, sizeof(vKey));
        }
        if (rc == TPM_RC_SUCCESS) {
            haveSeeds = FwNvJournalHasSeeds(ctx, hdr.writePos);
            if (haveSeeds < 0) {
                rc = TPM_RC_FAILURE;
            }
            else if (!haveSeeds) {
                rc = TPM_RC_NV_UNINITIALIZED;
            }
        }
    }

#if !defined(NO_FILESYSTEM) && defined(FWTPM_NV_FILE_ATOMIC)
    if (failClosed) {
        /* Only blank media, or a journal of another format version, start
         * with a new state */
        if (rc == TPM_RC_SUCCESS && hdr.magic != FWTPM_NV_MAGIC) {
            erased = FwNvIsErased(hal);
            if (erased <= 0) {
                rc = (erased < 0) ? TPM_RC_FAILURE : TPM_RC_NV_UNINITIALIZED;
            }
        }
        if (rc == TPM_RC_NV_UNINITIALIZED) {
            fprintf(stderr, "fwTPM NV journal %s is damaged and is kept as "
                "it is. Remove it to start with a new state.\n",
                (const char*)hal->ctx);
            rc = TPM_RC_FAILURE;
        }
    }
#endif

    /* Append-only journals derive writePos by scanning (see FwNvInitAppendOnly). */
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    if (rc == TPM_RC_SUCCESS && FW_NV_APPEND_ONLY(hal) &&
        hdr.magic == FWTPM_NV_MAGIC &&
        hdr.version == FWTPM_NV_VERSION) {
        rc = FwNvInitAppendOnly(ctx, &valueBuf, &valueBufSz);
        if (rc == TPM_RC_NV_UNINITIALIZED) {
    #ifndef FWTPM_NV_FORMAT4
            if (ctx->nvMigrate && hal->twoRegions) {
                rc = FwNv5Damaged();
            }
            else
    #endif
            rc = FwNvGenFreshState(ctx); /* no authenticated journal */
        }
    }
    else
#endif
    if (rc == TPM_RC_SUCCESS &&
        hdr.magic == FWTPM_NV_MAGIC &&
        hdr.version == FWTPM_NV_VERSION) {
        /* Valid v3 TLV journal — scan entries */
        ctx->nvWritePos = hdr.writePos;

        pos = (word32)sizeof(FWTPM_NV_HEADER);
    #ifdef FW_NV_REFUSE_FORMAT5
        rc = FwNvRefuseStaged5(ctx, hdr.writePos);
    #endif
        while (rc == TPM_RC_SUCCESS && pos + TLV_HDR_SIZE <= ctx->nvWritePos) {
            UINT16 tag, len;

            rc = hal->read(hal->ctx, pos, tlvHdr, TLV_HDR_SIZE);
            if (rc != TPM_RC_SUCCESS) {
                break;
            }

            tag = FwLoadU16LE(tlvHdr);
            len = FwLoadU16LE(tlvHdr + 2);

            /* Check for free space marker (end of journal) */
            if (tag == FWTPM_NV_TAG_FREE) {
                break;
            }

            /* Validate entry bounds */
            if (pos + TLV_HDR_SIZE + len > ctx->nvWritePos) {
                break; /* Truncated entry - stop here */
            }

            /* Read value and dynamically expand buffer if needed */
            if (len > valueBufSz) {
                byte* newBuf;
                newBuf = (byte*)XMALLOC(len, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
                if (newBuf == NULL) {
                    /* Do not silently report success on an allocation
                     * failure mid-journal */
                    rc = TPM_RC_MEMORY;
                    break;
                }
                TPM2_ForceZero(valueBuf, valueBufSz);
                XFREE(valueBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                valueBuf = newBuf;
                valueBufSz = len;
            }

            if (len > 0) {
                rc = hal->read(hal->ctx, pos + TLV_HDR_SIZE,
                    valueBuf, len);
                if (rc != TPM_RC_SUCCESS) {
                    break;
                }
            }

            rc = FwNvProcessEntry(ctx, tag, valueBuf, len);
            if (rc == FWTPM_NV_SKIP_ENTRY) {
                rc = TPM_RC_SUCCESS;
            }
            else if (rc != TPM_RC_SUCCESS) {
                break;
            }
            pos += TLV_HDR_SIZE + len;
        }

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: NV journal loaded (v%d, %d bytes, %d entries)\n",
            (int)hdr.version, (int)ctx->nvWritePos,
            (int)((ctx->nvWritePos - sizeof(FWTPM_NV_HEADER))));
    #endif
        /* rc already reflects the scan: SUCCESS for a clean or
         * end-of-journal stop, or a genuine read/alloc error to propagate
         * rather than masking as success. */
    }
    else if (rc == TPM_RC_SUCCESS || rc == TPM_RC_NV_UNINITIALIZED) {
        /* No valid NV image — generate fresh hierarchy seeds */
        if (rc == TPM_RC_SUCCESS && hdr.magic == FWTPM_NV_MAGIC &&
            hdr.version != FWTPM_NV_VERSION) {
            /* Unguarded on purpose: it reports that all NV state was just
             * discarded. libutee has no stdio streams, so a trusted
             * application cannot link fprintf; every other build keeps
             * stderr, so nothing starts writing diagnostics to a stdout that
             * the caller may be using as a data channel. */
        #ifdef WOLFSSL_OPTEE
            printf("WARNING: fwTPM NV version mismatch "
                "(found %d, expected %d), regenerating seeds\n",
                (int)hdr.version, (int)FWTPM_NV_VERSION);
        #else
            fprintf(stderr, "WARNING: fwTPM NV version mismatch "
                "(found %d, expected %d), regenerating seeds\n",
                (int)hdr.version, (int)FWTPM_NV_VERSION);
        #endif
        }
    #ifndef FWTPM_NV_FORMAT4
        if (ctx->nvMigrate && hal->twoRegions) {
            rc = FwNv5Damaged();
        }
        else
    #endif
        rc = FwNvGenFreshState(ctx);
    }
#ifndef FWTPM_NV_FORMAT4
    if (rc == FWTPM_NV_LOADED) {
        rc = TPM_RC_SUCCESS;
    }
    /* A format 4 journal was loaded and none written: convert it */
    else if (rc == TPM_RC_SUCCESS && ctx->nvMigrate && !ctx->nvFmt5) {
    #ifdef FWTPM_STATE_RESUME_REQUIRES_COUNTER
        /* No generation of a format 4 journal was checked against the
         * counter, so it does not resume */
        if (!FW_NV_TEST_ANY_RESUME) {
            ctx->shutdownStateSaved = 0;
        }
    #endif
        rc = FwNv5Migrate(ctx);
    }
    ctx->nvMigrate = 0;
#endif

#ifndef FWTPM_NO_NV
    /* An image saved with the global write lock flag set has no lock record
     * and its indexes do not carry the lock */
    if (rc == TPM_RC_SUCCESS && ctx->globalNvWriteLock) {
        FwNvApplyGlobalLock(ctx);
    }
#endif

    TPM2_ForceZero(valueBuf, valueBufSz);
    XFREE(valueBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
}

/* ========================================================================= */
/* Full Save (Compaction)                                                    */
/* ========================================================================= */

/* Write all current state as a clean set of TLV entries (no duplicates).
 * This is used on Shutdown, Clear, and when journal space runs out. */
#define FWTPM_NV_MARKER_SZ 4

/* The orderly-state marker, written last by an orderly shutdown */
static UINT16 FwNvMarshalMarker(FWTPM_CTX* ctx, int clockSafe, byte* out)
{
    UINT16 sz = 3;

    out[0] = ctx->shutdownStateSaved ? 1 : 0;
    out[1] = 1;
    out[2] = clockSafe ? 1 : 0;
#ifndef FWTPM_NO_READONLY
    /* readOnly is preserved by TPM Resume (Part 2 Table 43), so it rides
     * the orderly marker rather than the flags byte, which is full. A
     * build without Read-Only mode writes the shorter legacy marker. */
    out[3] = ctx->readOnly ? 1 : 0;
    sz = 4;
#endif
    return sz;
}

int FWTPM_NV_Save(FWTPM_CTX* ctx)
{
    FWTPM_NV_HAL* hal;
    int rc = TPM_RC_SUCCESS;
    int i;
    byte* buf = NULL;
    word32 bufSz = FWTPM_NV_MAX_ENTRY;
    word32 pos;
    byte key[FWTPM_NV_KEY_SIZE];
    byte blank[sizeof(FWTPM_NV_HEADER)];
    word32 keySz = 0;
    int haveKey;
    int erased = 0;
    int fmt5 = 0;
    int keep = 0;
#ifndef FWTPM_NV_FORMAT4
    FwNv5Saved sv;
#endif
    int hasCommit;
    int commitRc;
    UINT64 clockValue = 0;
    int clockSafe;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    clockSafe = ctx->clockSafe;

#ifdef FWTPM_NO_NV
    return TPM_RC_SUCCESS;
#endif

    hal = &ctx->nvHal;
    if (hal->write == NULL) {
        return TPM_RC_FAILURE;
    }
#ifndef FWTPM_NV_FORMAT4
    rc = FwNv5Counted(ctx);
    if (rc != TPM_RC_SUCCESS) {
        return rc;
    }
#endif

    /* Keep the journal when the new one could not be authenticated */
    haveKey = FwNvGetIntegrityKey(ctx, key, &keySz);
    if (haveKey < 0) {
        return TPM_RC_FAILURE;
    }

    /* Allocate marshal buffer for largest single entry */
    buf = (byte*)XMALLOC(bufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        TPM2_ForceZero(key, sizeof(key));
        return TPM_RC_MEMORY;
    }

    hasCommit = FwNvHalHasCommit(hal);
    if (hasCommit) {
        rc = FwNvHalResult(hal->begin(hal->ctx));
    }
    if (rc != TPM_RC_SUCCESS) {
        TPM2_ForceZero(key, sizeof(key));
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return rc;
    }

    ctx->nvCompacting = 1;
#ifndef FWTPM_NV_FORMAT4
    XMEMSET(&sv, 0, sizeof(sv));
    fmt5 = FwNvWantFormat5(hal);
    if (fmt5) {
        keep = FwNv5SaveEnter(ctx, &sv);
    }
#endif

    /* Erase NV storage */
    if (hal->erase != NULL && !keep) {
        rc = FwNvHalResult(hal->erase(hal->ctx, 0, hal->maxSize));
    }

#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    /* Freshly erased: reset the pending granule so the rewrite streams from 0. */
    if (rc == 0) {
        ctx->nvGranuleBase = 0;
        ctx->nvGranuleFill = 0;
    }
#endif

    /* Reset write position to after header (only if erase succeeded) */
    if (rc == 0) {
        ctx->nvWritePos = (word32)sizeof(FWTPM_NV_HEADER);
    }

    /* An append-only journal is committed by its checkpoint. A byte-
     * addressable one has no valid header until every entry is written, so
     * that an interrupted rewrite never loads as the complete state. */
    if (rc == 0 && !fmt5) {
        erased = 1;
        if (FW_NV_APPEND_ONLY(hal)) {
            rc = FwNvWriteHeader(ctx, key, keySz);
        }
        else {
            XMEMSET(blank, 0xFF, sizeof(blank));
            rc = FwNvHalWrite(ctx, 0, blank, sizeof(blank));
        }
    }
#ifndef FWTPM_NV_FORMAT4
    /* A format 5 image is not loaded before its first commit record */
    if (rc == 0 && fmt5) {
        erased = !keep;
        rc = FwNv5SaveBegin(ctx, key, keySz, &sv);
    }
#endif

    /* --- Seeds --- */
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_OWNER_SEED,
            ctx->ownerSeed, FWTPM_SEED_SIZE);
    }
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_ENDORSEMENT_SEED,
            ctx->endorsementSeed, FWTPM_SEED_SIZE);
    }
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PLATFORM_SEED,
            ctx->platformSeed, FWTPM_SEED_SIZE);
    }
    /* Note: null seed is NOT persisted (re-randomized on Startup) */

    /* --- Auth values --- */
    if (rc == 0) {
        pos = 0;
        FwNvMarshalAuth(buf, &pos, bufSz, &ctx->ownerAuth);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_OWNER_AUTH,
            buf, (UINT16)pos);
    }
    if (rc == 0) {
        pos = 0;
        FwNvMarshalAuth(buf, &pos, bufSz, &ctx->endorsementAuth);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_ENDORSEMENT_AUTH,
            buf, (UINT16)pos);
    }
    if (rc == 0) {
        pos = 0;
        FwNvMarshalAuth(buf, &pos, bufSz, &ctx->platformAuth);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PLATFORM_AUTH,
            buf, (UINT16)pos);
    }
    if (rc == 0) {
        pos = 0;
        FwNvMarshalAuth(buf, &pos, bufSz, &ctx->lockoutAuth);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_LOCKOUT_AUTH,
            buf, (UINT16)pos);
    }

    /* --- PCR state --- */
    if (rc == 0) {
        pos = 0;
        FwNvMarshalPcrState(buf, &pos, bufSz, ctx);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PCR_STATE,
            buf, (UINT16)pos);
    }

    /* --- PCR auth/policy (only if any are set) --- */
    if (rc == 0) {
        int hasPcrAuth = 0;
        for (i = 0; i < IMPLEMENTATION_PCR; i++) {
            if (ctx->pcrAuth[i].size > 0 || ctx->pcrPolicy[i].size > 0) {
                hasPcrAuth = 1;
                break;
            }
        }
        if (hasPcrAuth || ctx->pcrAllocPending || FwNvPcrAnyExcluded(ctx) ||
                ctx->pcrAllocatedBanks != FWTPM_PCR_ALLOC_DEFAULT) {
            word32 needed = FWTPM_NV_PCR_AUTH_SIZE;
            if (needed > bufSz) {
                byte* newBuf;
                newBuf = (byte*)XMALLOC(needed, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
                if (newBuf == NULL) {
                    rc = TPM_RC_MEMORY;
                }
                else {
                    TPM2_ForceZero(buf, bufSz);
                    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    buf = newBuf;
                    bufSz = needed;
                }
            }
            if (rc == 0) {
                pos = 0;
                rc = FwNvMarshalU8(buf, &pos, bufSz, ctx->pcrAllocatedBanks);
            }
            for (i = 0; i < IMPLEMENTATION_PCR && rc == 0; i++) {
                rc = FwNvMarshalAuth(buf, &pos, bufSz, &ctx->pcrAuth[i]);
                if (rc == 0) {
                    rc = FwNvMarshalDigest(buf, &pos, bufSz,
                        &ctx->pcrPolicy[i]);
                }
                if (rc == 0) {
                    rc = FwNvMarshalU16(buf, &pos, bufSz,
                        ctx->pcrPolicyAlg[i]);
                }
            }
            /* Appended last so an older record still parses */
            if (rc == 0) {
                rc = FwNvMarshalU8(buf, &pos, bufSz, ctx->pcrAllocPending);
            }
            if (rc == 0) {
                rc = FwNvMarshalU8(buf, &pos, bufSz,
                    ctx->pcrAllocatedBanksPending);
            }
            if (rc == 0) {
                rc = FwNvMarshalPcrExcluded(ctx, buf, &pos, bufSz);
            }
            if (rc == 0) {
                rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PCR_AUTH,
                    buf, (UINT16)pos);
            }
        }
    }

    /* --- Flags --- */
    if (rc == 0) {
        pos = 0;
        FwNvMarshalU8(buf, &pos, bufSz,
            (UINT8)((ctx->disableClear ? 0x01 : 0x00) |
            (ctx->globalNvWriteLock ? 0x02 : 0x00)
        #ifndef FWTPM_NO_DA
            | (ctx->orderly ? 0x04 : 0x00)
            | (ctx->lockoutAuthFailed ? 0x08 : 0x00)
        #endif
            /* Hierarchy-disabled bits are inverted so a pre-existing journal
             * (bits clear) loads as all hierarchies enabled. */
            | (ctx->shDisabled ? 0x10 : 0x00)
            | (ctx->ehDisabled ? 0x20 : 0x00)
            | (ctx->phDisabled ? 0x40 : 0x00)
            | (ctx->phNvDisabled ? 0x80 : 0x00)
            ));
    #ifndef FWTPM_NO_DA
        FwNvMarshalU32(buf, &pos, bufSz, ctx->daMaxTries);
        FwNvMarshalU32(buf, &pos, bufSz, ctx->daRecoveryTime);
        FwNvMarshalU32(buf, &pos, bufSz, ctx->daLockoutRecovery);
    #endif
        FwNvMarshalU32(buf, &pos, bufSz, ctx->resetCount);
    #ifndef FWTPM_NO_DA
        FwNvMarshalU32(buf, &pos, bufSz, ctx->daFailedTries);
    #endif
        FwNvMarshalU8(buf, &pos, bufSz,
            ctx->endorsementProofVersion != 0 ? 1 : 0);
        FwNvMarshalU32(buf, &pos, bufSz, ctx->restartCount);
        /* A full snapshot authorizes resume only with its final marker. */
        FwNvMarshalU8(buf, &pos, bufSz, 0);
    #ifndef FWTPM_NO_NV
        FwNvMarshalU32(buf, &pos, bufSz,
            (UINT32)(ctx->nvCounterMax & 0xFFFFFFFF));
        FwNvMarshalU32(buf, &pos, bufSz,
            (UINT32)(ctx->nvCounterMax >> 32));
    #endif
    #ifndef FWTPM_NO_DA
        if (ctx->daMaxTries == 0) {
            FwNvMarshalU8(buf, &pos, bufSz, 1);
        }
    #endif
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_FLAGS, buf, (UINT16)pos);
    }

    /* --- Clock checkpoint --- */
    if (rc == 0) {
        /* An unsafe Shutdown must retain NV Clock (Part 1, 33.3.3).
         * Other snapshots may establish safety after the recovery interval. */
        if (ctx->nvOrderly && !clockSafe) {
            clockValue = ctx->clockNvValue;
        }
    #ifndef FWTPM_NV_FORMAT4
        /* Converting a journal changes nothing it holds */
        else if (ctx->nvMigrate) {
            clockValue = ctx->clockNvValue;
        }
    #endif
        else {
            clockValue = FWTPM_Clock_GetMs(ctx);
            if (clockValue >= ctx->clockUnsafeUntil) {
                clockSafe = 1;
            }
        }
        pos = 0;
        FwNvMarshalU32(buf, &pos, bufSz,
            (UINT32)(clockValue & 0xFFFFFFFF));
        FwNvMarshalU32(buf, &pos, bufSz,
            (UINT32)(clockValue >> 32));
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_CLOCK, buf, (UINT16)pos);
    }

    /* --- Settable feature configuration (TPM_CAP_CONFIGS) --- */
    if (rc == 0) {
        int haveConfig = 0;
        pos = 0;
        for (i = 0; i < FWTPM_CONFIG_COUNT; i++) {
            FwNvMarshalU8(buf, &pos, bufSz, ctx->configEnable[i]);
            FwNvMarshalU8(buf, &pos, bufSz, ctx->configLock[i]);
            if (ctx->configEnable[i] != 0 || ctx->configLock[i] != 0) {
                haveConfig = 1;
            }
        }
        /* Only written once something has been set, so an untouched journal
         * stays byte-identical to one from a build without this feature. */
        if (haveConfig) {
            rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_CONFIGS, buf, (UINT16)pos);
        }
    }

#ifndef FWTPM_NO_AUDIT
    /* --- Command audit --- */
    if (rc == 0 && !FwNvAuditIsDefault(ctx)) {
        pos = FwNvMarshalAudit(ctx, buf, bufSz);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_AUDIT, buf, (UINT16)pos);
    }
    if (rc == 0 && ctx->nvOrderly && ctx->shutdownStateSaved &&
            ctx->auditDigest.size > 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_AUDIT_DIGEST,
            ctx->auditDigest.buffer, ctx->auditDigest.size);
    }
#endif

    /* --- Hierarchy policies --- */
    for (i = 0; i < 4 && rc == 0; i++) {
        UINT32 hier;
        TPM2B_DIGEST* policy;
        TPMI_ALG_HASH alg;

        switch (i) {
            case 0:
                hier = TPM_RH_OWNER;
                policy = &ctx->ownerPolicy;
                alg = ctx->ownerPolicyAlg;
                break;
            case 1:
                hier = TPM_RH_ENDORSEMENT;
                policy = &ctx->endorsementPolicy;
                alg = ctx->endorsementPolicyAlg;
                break;
            case 2:
                hier = TPM_RH_PLATFORM;
                policy = &ctx->platformPolicy;
                alg = ctx->platformPolicyAlg;
                break;
            default:
                hier = TPM_RH_LOCKOUT;
                policy = &ctx->lockoutPolicy;
                alg = ctx->lockoutPolicyAlg;
                break;
        }

        if (policy->size > 0) {
            pos = 0;
            FwNvMarshalU32(buf, &pos, bufSz, hier);
            FwNvMarshalU16(buf, &pos, bufSz, alg);
            FwNvMarshalDigest(buf, &pos, bufSz, policy);
            rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_HIERARCHY_POLICY,
                buf, (UINT16)pos);
        }
    }

    #ifndef FWTPM_NO_NV
    /* --- NV indices (only used slots, minus a pending deletion) --- */
    for (i = 0; i < FWTPM_MAX_NV_INDICES && rc == 0; i++) {
        if (ctx->nvIndices[i].inUse &&
                ctx->nvIndices[i].nvPublic.nvIndex != ctx->nvDeleteHandle) {
            word32 needed;
            pos = 0;
            /* Estimate: ensure buf is large enough */
            needed = 4 + 2 + 4 + FWTPM_NV_NAME_EST + 2 + /* nvPublic */
                     FWTPM_NV_AUTH_EST + /* auth */
                     1 + 2 + ctx->nvIndices[i].nvPublic.dataSize;
            if (needed > bufSz) {
                byte* newBuf;
                newBuf = (byte*)XMALLOC(needed, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
                if (newBuf == NULL) {
                    rc = TPM_RC_MEMORY;
                    break;
                }
                TPM2_ForceZero(buf, bufSz);
                XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                buf = newBuf;
                bufSz = needed;
            }
            rc = FwNvMarshalNvIndex(buf, &pos, bufSz, &ctx->nvIndices[i]);
            if (rc == 0) {
                rc = FwNvAppendEntry(ctx,
                    FwNvIndexTag(ctx->nvIndices[i].nvPublic.nvIndex),
                    buf, (UINT16)pos);
            }
        }
    }
    #endif /* !FWTPM_NO_NV */

    /* --- Persistent objects (only used slots, minus a pending deletion) --- */
    for (i = 0; i < FWTPM_MAX_PERSISTENT && rc == 0; i++) {
        if (ctx->persistent[i].used &&
                ctx->persistent[i].handle != ctx->nvDeleteHandle) {
            word32 needed;
            pos = 0;
            needed = 4 + FWTPM_NV_PUBAREA_EST + FWTPM_NV_NAME_EST + 2 +
                     ctx->persistent[i].privKeySize + FWTPM_NV_AUTH_EST +
                     2 + FWTPM_NV_NAME_EST + FWTPM_NV_AUTH_EST + 1;
            if (needed > bufSz) {
                byte* newBuf;
                newBuf = (byte*)XMALLOC(needed, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
                if (newBuf == NULL) {
                    rc = TPM_RC_MEMORY;
                    break;
                }
                TPM2_ForceZero(buf, bufSz);
                XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                buf = newBuf;
                bufSz = needed;
            }
            rc = FwNvMarshalObject(ctx, buf, &pos, bufSz,
                &ctx->persistent[i]);
            if (rc == 0) {
                rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PERSISTENT,
                    buf, (UINT16)pos);
            }
        }
    }

    /* --- Primary cache (only used slots) --- */
    for (i = 0; i < FWTPM_MAX_PRIMARY_CACHE && rc == 0; i++) {
        if (ctx->primaryCache[i].used) {
            word32 needed;
            pos = 0;
            needed = 4 + 32 + FWTPM_NV_PUBAREA_EST + 2 +
                     ctx->primaryCache[i].privKeySize;
            if (needed > bufSz) {
                byte* newBuf;
                newBuf = (byte*)XMALLOC(needed, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
                if (newBuf == NULL) {
                    rc = TPM_RC_MEMORY;
                    break;
                }
                TPM2_ForceZero(buf, bufSz);
                XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                buf = newBuf;
                bufSz = needed;
            }
            rc = FwNvMarshalPrimaryCache(buf, &pos, bufSz,
                &ctx->primaryCache[i]);
            if (rc == 0) {
                rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PRIMARY_CACHE,
                    buf, (UINT16)pos);
            }
        }
    }

    /* Commit the orderly-state marker after every snapshot entry. */
    if (rc == 0 && ctx->nvOrderly) {
        byte stateSaved[FWTPM_NV_MARKER_SZ];
        UINT16 stateSavedSz = FwNvMarshalMarker(ctx, clockSafe, stateSaved);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_SHUTDOWN_STATE,
            stateSaved, stateSavedSz);
    }

    /* The commit comes after every entry is written: a checkpoint for an
     * append-only journal, the header and MAC for a byte-addressable one. */
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    if (rc == 0 && FW_NV_APPEND_ONLY(hal) && !fmt5) {
        rc = FwNvAppendCheckpoint(ctx);
    }
#endif
    if (rc == 0 && !FW_NV_APPEND_ONLY(hal) && !fmt5) {
        rc = FwNvWriteHeader(ctx, key, keySz);
    }
#ifndef FWTPM_NV_FORMAT4
    if (rc == 0 && fmt5) {
        rc = FwNv5WriteCommit(ctx, key, keySz);
        if (rc == 0) {
            FwNv5SaveEnd(ctx, &sv);
        }
    }
#endif
    if (hasCommit) {
        commitRc = FwNvHalResult(hal->commit(hal->ctx, rc != 0));
        if (rc == 0) {
            rc = commitRc;
        }
    }
    TPM2_ForceZero(key, sizeof(key));
    /* An append must not seal what an incomplete rewrite left behind: a full
     * journal makes the next one compact first. */
    if (rc != 0 && erased && !FW_NV_APPEND_ONLY(hal)) {
        ctx->nvWritePos = hal->maxSize;
    }
#ifdef WOLFTPM_FWTPM_NV_APPEND_ONLY
    /* A compaction that did not reach its checkpoint leaves the rewritten
     * snapshot unsealed on the log, so it must be rebuilt before any append. */
    ctx->nvRebuild = (rc != TPM_RC_SUCCESS);
#endif
#ifndef FWTPM_NV_FORMAT4
    if (rc != 0 && keep) {
        FwNv5SaveRestore(ctx, &sv);
    }
#endif

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: NV saved (compact, %d bytes)\n", (int)ctx->nvWritePos);
#endif

    if (rc == TPM_RC_SUCCESS) {
        ctx->clockNvValue = clockValue;
        ctx->clockSafe = clockSafe;
    }
#ifndef FWTPM_NV_FORMAT4
    if (rc == TPM_RC_SUCCESS && fmt5) {
        (void)FwNv5Advance(ctx);
    }
#endif

    ctx->nvCompacting = 0;
    TPM2_ForceZero(buf, bufSz);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
}

/* ========================================================================= */
/* Targeted Save Functions                                                   */
/* ========================================================================= */

int FWTPM_NV_SaveSeeds(FWTPM_CTX* ctx)
{
    int rc;
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_OWNER_SEED,
        ctx->ownerSeed, FWTPM_SEED_SIZE);
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_ENDORSEMENT_SEED,
            ctx->endorsementSeed, FWTPM_SEED_SIZE);
    }
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PLATFORM_SEED,
            ctx->platformSeed, FWTPM_SEED_SIZE);
    }
    return rc;
}

int FWTPM_NV_SaveAuth(FWTPM_CTX* ctx, UINT32 hierarchy)
{
    int rc;
    byte buf[2 + TPM_MAX_DIGEST_SIZE + 2 + 2 + TPM_MAX_DIGEST_SIZE];
    word32 pos = 0;
    UINT16 tag;
    TPM2B_AUTH* auth;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (hierarchy) {
        case TPM_RH_OWNER:
            tag = FWTPM_NV_TAG_OWNER_AUTH;
            auth = &ctx->ownerAuth;
            break;
        case TPM_RH_ENDORSEMENT:
            tag = FWTPM_NV_TAG_ENDORSEMENT_AUTH;
            auth = &ctx->endorsementAuth;
            break;
        case TPM_RH_PLATFORM:
            tag = FWTPM_NV_TAG_PLATFORM_AUTH;
            auth = &ctx->platformAuth;
            break;
        case TPM_RH_LOCKOUT:
            tag = FWTPM_NV_TAG_LOCKOUT_AUTH;
            auth = &ctx->lockoutAuth;
            break;
        default:
            return TPM_RC_HIERARCHY;
    }

    rc = FwNvMarshalAuth(buf, &pos, sizeof(buf), auth);
    /* Keep platform authorization and policy in one journal entry so
     * Startup(CLEAR) can persist their reset with a single checkpoint. */
    if (rc == 0 && hierarchy == TPM_RH_PLATFORM) {
        rc = FwNvMarshalU16(buf, &pos, sizeof(buf),
            ctx->platformPolicyAlg);
        if (rc == 0) {
            rc = FwNvMarshalDigest(buf, &pos, sizeof(buf),
                &ctx->platformPolicy);
        }
    }
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, tag, buf, (UINT16)pos);
    }
    TPM2_ForceZero(buf, sizeof(buf));
    return rc;
}

int FWTPM_NV_SavePcrState(FWTPM_CTX* ctx)
{
    int rc;
    byte* buf;
    word32 pos = 0;
    word32 bufSz = FWTPM_NV_PCR_STATE_SIZE;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    buf = (byte*)XMALLOC(bufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        return TPM_RC_MEMORY;
    }

    FwNvMarshalPcrState(buf, &pos, bufSz, ctx);

    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PCR_STATE, buf, (UINT16)pos);

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
}

int FWTPM_NV_SavePcrAuth(FWTPM_CTX* ctx)
{
    int rc;
    int i;
    byte* buf;
    word32 pos = 0;
    word32 bufSz = FWTPM_NV_PCR_AUTH_SIZE;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    buf = (byte*)XMALLOC(bufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        return TPM_RC_MEMORY;
    }

    rc = FwNvMarshalU8(buf, &pos, bufSz, ctx->pcrAllocatedBanks);
    for (i = 0; i < IMPLEMENTATION_PCR && rc == 0; i++) {
        rc = FwNvMarshalAuth(buf, &pos, bufSz, &ctx->pcrAuth[i]);
        if (rc == 0) {
            rc = FwNvMarshalDigest(buf, &pos, bufSz, &ctx->pcrPolicy[i]);
        }
        if (rc == 0) {
            rc = FwNvMarshalU16(buf, &pos, bufSz, ctx->pcrPolicyAlg[i]);
        }
    }
    /* Appended last so an older record still parses */
    if (rc == 0) {
        rc = FwNvMarshalU8(buf, &pos, bufSz, ctx->pcrAllocPending);
    }
    if (rc == 0) {
        rc = FwNvMarshalU8(buf, &pos, bufSz, ctx->pcrAllocatedBanksPending);
    }
    if (rc == 0) {
        rc = FwNvMarshalPcrExcluded(ctx, buf, &pos, bufSz);
    }

    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PCR_AUTH, buf, (UINT16)pos);
    }

    TPM2_ForceZero(buf, bufSz);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
}

#ifndef FWTPM_NO_NV
static int FwNvAppendFlags(FWTPM_CTX* ctx)
{
    byte buf[1 + 12 + 4 + 4 + 1 + 4 + 1 + 8 + 1];
    word32 pos = 0;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    FwNvMarshalU8(buf, &pos, sizeof(buf),
        (UINT8)((ctx->disableClear ? 0x01 : 0x00) |
            (ctx->globalNvWriteLock ? 0x02 : 0x00)
#ifndef FWTPM_NO_DA
            | (ctx->orderly ? 0x04 : 0x00)
            | (ctx->lockoutAuthFailed ? 0x08 : 0x00)
#endif
            | (ctx->shDisabled ? 0x10 : 0x00)
            | (ctx->ehDisabled ? 0x20 : 0x00)
            | (ctx->phDisabled ? 0x40 : 0x00)
            | (ctx->phNvDisabled ? 0x80 : 0x00)
            ));
#ifndef FWTPM_NO_DA
    FwNvMarshalU32(buf, &pos, sizeof(buf), ctx->daMaxTries);
    FwNvMarshalU32(buf, &pos, sizeof(buf), ctx->daRecoveryTime);
    FwNvMarshalU32(buf, &pos, sizeof(buf), ctx->daLockoutRecovery);
#endif
    FwNvMarshalU32(buf, &pos, sizeof(buf), ctx->resetCount);
#ifndef FWTPM_NO_DA
    FwNvMarshalU32(buf, &pos, sizeof(buf), ctx->daFailedTries);
#endif
    FwNvMarshalU8(buf, &pos, sizeof(buf),
        ctx->endorsementProofVersion != 0 ? 1 : 0);
    FwNvMarshalU32(buf, &pos, sizeof(buf), ctx->restartCount);
    FwNvMarshalU8(buf, &pos, sizeof(buf),
        ctx->shutdownStateSaved ? 1 : 0);
    FwNvMarshalU32(buf, &pos, sizeof(buf),
        (UINT32)(ctx->nvCounterMax & 0xFFFFFFFF));
    FwNvMarshalU32(buf, &pos, sizeof(buf),
        (UINT32)(ctx->nvCounterMax >> 32));
#ifndef FWTPM_NO_DA
    if (ctx->daMaxTries == 0) {
        FwNvMarshalU8(buf, &pos, sizeof(buf), 1);
    }
#endif

    return FwNvAppendEntry(ctx, FWTPM_NV_TAG_FLAGS, buf, (UINT16)pos);
}
#endif /* !FWTPM_NO_NV */

int FWTPM_NV_SaveFlags(FWTPM_CTX* ctx)
{
#ifdef FWTPM_NO_NV
    /* No persistence without NV; nothing to save (callers treat as success) */
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    return TPM_RC_SUCCESS;
#else
    int rc;
    int oldOrderly;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Compaction consumes current RAM state instead of appending this
     * entry. It must see the dirty state before it writes a snapshot. */
    oldOrderly = ctx->nvOrderly;
    ctx->nvOrderly = 0;
    rc = FwNvAppendFlags(ctx);
    if (rc != TPM_RC_SUCCESS) {
        ctx->nvOrderly = oldOrderly;
    }
    return rc;
#endif /* FWTPM_NO_NV */
}

int FWTPM_NV_SaveConfigs(FWTPM_CTX* ctx)
{
#ifdef FWTPM_NO_NV
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    return TPM_RC_SUCCESS;
#else
    int rc;
    int oldOrderly;
    int i;
    byte buf[FWTPM_CONFIG_COUNT * 2];
    word32 pos = 0;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    for (i = 0; i < FWTPM_CONFIG_COUNT; i++) {
        FwNvMarshalU8(buf, &pos, sizeof(buf), ctx->configEnable[i]);
        FwNvMarshalU8(buf, &pos, sizeof(buf), ctx->configLock[i]);
    }

    oldOrderly = ctx->nvOrderly;
    ctx->nvOrderly = 0;
    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_CONFIGS, buf, (UINT16)pos);
    if (rc != TPM_RC_SUCCESS) {
        ctx->nvOrderly = oldOrderly;
    }
    return rc;
#endif /* FWTPM_NO_NV */
}

int FWTPM_NV_SaveAudit(FWTPM_CTX* ctx)
{
#if defined(FWTPM_NO_NV) || defined(FWTPM_NO_AUDIT)
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    return TPM_RC_SUCCESS;
#else
    int rc;
    int oldOrderly;
    byte buf[FWTPM_NV_AUDIT_SZ];
    word32 pos;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    pos = FwNvMarshalAudit(ctx, buf, sizeof(buf));
    oldOrderly = ctx->nvOrderly;
    ctx->nvOrderly = 0;
    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_AUDIT, buf, (UINT16)pos);
    if (rc != TPM_RC_SUCCESS) {
        ctx->nvOrderly = oldOrderly;
    }
    return rc;
#endif
}

int FWTPM_NV_SaveClock(FWTPM_CTX* ctx)
{
    int rc;
    byte buf[8]; /* UINT64 as two U32 (lo, hi) */
    word32 pos = 0;
    UINT64 clockValue;
    int compacted = 0;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    clockValue = FWTPM_Clock_GetMs(ctx);
    FwNvMarshalU32(buf, &pos, sizeof(buf),
        (UINT32)(clockValue & 0xFFFFFFFF));
    FwNvMarshalU32(buf, &pos, sizeof(buf),
        (UINT32)(clockValue >> 32));

    rc = FwNvAppendEntryEx(ctx, FWTPM_NV_TAG_CLOCK, buf, (UINT16)pos,
        &compacted);
    if (rc == TPM_RC_FAILURE || rc < 0) {
        rc = TPM_RC_NV_UNAVAILABLE;
    }
    /* A compaction already committed its own Clock checkpoint and safety. */
    if (rc == TPM_RC_SUCCESS && !compacted) {
        ctx->clockNvValue = clockValue;
        if (clockValue >= ctx->clockUnsafeUntil) {
            ctx->clockSafe = 1;
        }
    }
    return rc;
}

/* A clean checkpoint: the next Startup applies no non-orderly DA penalty */
static int FwNvSaveOrderly(FWTPM_CTX* ctx)
{
    int rc;
#ifndef FWTPM_NO_DA
    int oldOrderly = ctx->orderly;

    ctx->orderly = 1;
#endif
    rc = FWTPM_NV_Save(ctx);
#ifndef FWTPM_NO_DA
    if (rc != 0) {
        ctx->orderly = oldOrderly;
    }
#endif
    return rc;
}

int FWTPM_NV_SaveShutdown(FWTPM_CTX* ctx)
{
#if defined(FWTPM_NO_NV) || !defined(WOLFTPM_FWTPM_NV_APPEND_ONLY)
    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    return FwNvSaveOrderly(ctx);
#else
    int rc;
    int i;
    int stateSaved;
    int compacted = 0;
    byte buf[8]; /* UINT64 as two U32 (lo, hi) */
    byte marker[FWTPM_NV_MARKER_SZ];
    word32 pos = 0;
    UINT16 markerSz;
    UINT64 clockValue = 0;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    if (!FW_NV_APPEND_ONLY(&ctx->nvHal)) {
        return FwNvSaveOrderly(ctx);
    }

    /* A compaction from any append below is then the full orderly save */
    ctx->nvOrderly = 1;
    /* Only the final marker authorizes a resume and, on load, sets the DA
     * orderly flag, so this entry keeps the flag from before the Shutdown */
    stateSaved = ctx->shutdownStateSaved;
    ctx->shutdownStateSaved = 0;
    rc = FwNvAppendFlags(ctx);
    ctx->shutdownStateSaved = stateSaved;

    if (rc == 0) {
        /* An unsafe Shutdown must retain NV Clock (Part 1, 33.3.3) */
        clockValue = ctx->clockSafe ? FWTPM_Clock_GetMs(ctx) :
            ctx->clockNvValue;
        FwNvMarshalU32(buf, &pos, sizeof(buf),
            (UINT32)(clockValue & 0xFFFFFFFF));
        FwNvMarshalU32(buf, &pos, sizeof(buf),
            (UINT32)(clockValue >> 32));
        rc = FwNvAppendEntryEx(ctx, FWTPM_NV_TAG_CLOCK, buf, (UINT16)pos,
            &compacted);
        if (rc == 0 && !compacted) {
            ctx->clockNvValue = clockValue;
        }
    }
    /* An odd orderly counter value is held in RAM until Shutdown */
    for (i = 0; rc == 0 && i < FWTPM_MAX_NV_INDICES; i++) {
        const FWTPM_NvIndex* nv = &ctx->nvIndices[i];
        if (nv->inUse && nv->written &&
                (nv->nvPublic.attributes & TPMA_NV_ORDERLY) != 0 &&
                ((nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4) ==
                    TPM_NT_COUNTER) {
            rc = FWTPM_NV_SaveNvIndex(ctx, i);
        }
    }
    if (rc == 0 && stateSaved) {
        rc = FWTPM_NV_SavePcrState(ctx);
    }
#ifndef FWTPM_NO_AUDIT
    if (rc == 0 && stateSaved && ctx->auditDigest.size > 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_AUDIT_DIGEST,
            ctx->auditDigest.buffer, ctx->auditDigest.size);
    }
    else if (rc == 0 && stateSaved) {
        /* The audit record clears an older digest still in the journal */
        byte audit[FWTPM_NV_AUDIT_SZ];
        pos = FwNvMarshalAudit(ctx, audit, sizeof(audit));
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_AUDIT, audit, (UINT16)pos);
    }
#endif
    if (rc == 0) {
        markerSz = FwNvMarshalMarker(ctx, ctx->clockSafe, marker);
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_SHUTDOWN_STATE,
            marker, markerSz);
    }
#ifndef FWTPM_NO_DA
    if (rc == 0) {
        ctx->orderly = 1;
    }
#endif
    /* A journal that refused an append is rewritten by a full save */
    if (rc != 0) {
        ctx->nvOrderly = 1;
        rc = FwNvSaveOrderly(ctx);
    }
    return rc;
#endif
}

int FWTPM_NV_SaveHierarchyPolicy(FWTPM_CTX* ctx, UINT32 hierarchy)
{
    int rc;
    byte buf[4 + 2 + 2 + 64]; /* hierarchy + alg + digest */
    word32 pos = 0;
    TPM2B_DIGEST* policy;
    TPMI_ALG_HASH alg;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (hierarchy) {
        case TPM_RH_OWNER:
            policy = &ctx->ownerPolicy;
            alg = ctx->ownerPolicyAlg;
            break;
        case TPM_RH_ENDORSEMENT:
            policy = &ctx->endorsementPolicy;
            alg = ctx->endorsementPolicyAlg;
            break;
        case TPM_RH_PLATFORM:
            policy = &ctx->platformPolicy;
            alg = ctx->platformPolicyAlg;
            break;
        case TPM_RH_LOCKOUT:
            policy = &ctx->lockoutPolicy;
            alg = ctx->lockoutPolicyAlg;
            break;
        default:
            return TPM_RC_HIERARCHY;
    }

    FwNvMarshalU32(buf, &pos, sizeof(buf), hierarchy);
    FwNvMarshalU16(buf, &pos, sizeof(buf), alg);
    FwNvMarshalDigest(buf, &pos, sizeof(buf), policy);

    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_HIERARCHY_POLICY,
        buf, (UINT16)pos);
    return rc;
}

int FWTPM_NV_SaveNvIndex(FWTPM_CTX* ctx, int slot)
{
#ifdef FWTPM_NO_NV
    (void)ctx;
    (void)slot;
    return NOT_COMPILED_IN;
#else
    int rc;
    byte* buf;
    word32 pos = 0;
    word32 bufSz;
    const FWTPM_NvIndex* nv;

    if (ctx == NULL || slot < 0 || slot >= FWTPM_MAX_NV_INDICES) {
        return BAD_FUNC_ARG;
    }

    nv = &ctx->nvIndices[slot];
    if (!nv->inUse) {
        return BAD_FUNC_ARG;
    }

    /* Estimate buffer size */
    bufSz = 4 + 2 + 4 + 2 + FWTPM_NV_NAME_EST + 2 + /* nvPublic */
            FWTPM_NV_AUTH_EST + /* auth */
            1 + 2 + nv->nvPublic.dataSize; /* written + data */

    buf = (byte*)XMALLOC(bufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        return TPM_RC_MEMORY;
    }

    rc = FwNvMarshalNvIndex(buf, &pos, bufSz, nv);
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FwNvIndexTag(nv->nvPublic.nvIndex),
            buf, (UINT16)pos);
    }

    TPM2_ForceZero(buf, bufSz);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
#endif /* FWTPM_NO_NV */
}

int FWTPM_NV_DeleteNvIndex(FWTPM_CTX* ctx, UINT32 nvHandle)
{
#ifdef FWTPM_NO_NV
    (void)ctx;
    (void)nvHandle;
    return NOT_COMPILED_IN;
#else
    int rc;
    byte buf[4];
    word32 pos = 0;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    FwNvMarshalU32(buf, &pos, sizeof(buf), nvHandle);
    ctx->nvDeleteHandle = nvHandle;
    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_NV_INDEX_DEL, buf, (UINT16)pos);
    ctx->nvDeleteHandle = 0;
    return rc;
#endif /* FWTPM_NO_NV */
}

int FWTPM_NV_GlobalWriteLock(FWTPM_CTX* ctx)
{
#ifdef FWTPM_NO_NV
    (void)ctx;
    return NOT_COMPILED_IN;
#else
    int rc;
    int compacted = 0;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    rc = FwNvAppendEntryEx(ctx, FWTPM_NV_TAG_NV_GLOBAL_LOCK, NULL, 0,
        &compacted);
    /* A compaction rewrote the indexes as they are and left the record out,
     * so the lock is still to be committed. */
    if (rc == TPM_RC_SUCCESS && compacted) {
        rc = FwNvAppendEntryEx(ctx, FWTPM_NV_TAG_NV_GLOBAL_LOCK, NULL, 0,
            &compacted);
        if (rc == TPM_RC_SUCCESS && compacted) {
            rc = TPM_RC_NV_SPACE;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        FwNvApplyGlobalLock(ctx);
    }
    return rc;
#endif /* FWTPM_NO_NV */
}

int FWTPM_NV_SavePersistent(FWTPM_CTX* ctx, int slot)
{
    int rc;
    byte* buf;
    word32 pos = 0;
    word32 bufSz;
    const FWTPM_Object* obj;

    if (ctx == NULL || slot < 0 || slot >= FWTPM_MAX_PERSISTENT) {
        return BAD_FUNC_ARG;
    }

    obj = &ctx->persistent[slot];
    if (!obj->used) {
        return BAD_FUNC_ARG;
    }

    bufSz = 4 + FWTPM_NV_PUBAREA_EST + 2 + FWTPM_NV_NAME_EST + 2 +
            obj->privKeySize + 2 + FWTPM_NV_AUTH_EST +
            2 + FWTPM_NV_NAME_EST + FWTPM_NV_AUTH_EST + 1;

    buf = (byte*)XMALLOC(bufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        return TPM_RC_MEMORY;
    }

    rc = FwNvMarshalObject(ctx, buf, &pos, bufSz, obj);
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PERSISTENT,
            buf, (UINT16)pos);
    }

    TPM2_ForceZero(buf, bufSz);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
}

int FWTPM_NV_DeletePersistent(FWTPM_CTX* ctx, UINT32 handle)
{
    int rc;
    byte buf[4];
    word32 pos = 0;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }

    FwNvMarshalU32(buf, &pos, sizeof(buf), handle);
    ctx->nvDeleteHandle = handle;
    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PERSISTENT_DEL, buf, (UINT16)pos);
    ctx->nvDeleteHandle = 0;
    return rc;
}

int FWTPM_NV_DeletePrimaryCache(FWTPM_CTX* ctx, int slot)
{
    int rc;
    byte buf[4 + WC_SHA256_DIGEST_SIZE];
    word32 pos = 0;
    FWTPM_PrimaryCache* cache;

    if (ctx == NULL || slot < 0 || slot >= FWTPM_MAX_PRIMARY_CACHE) {
        return BAD_FUNC_ARG;
    }
    cache = &ctx->primaryCache[slot];
    if (!cache->used) {
        return BAD_FUNC_ARG;
    }

    FwNvMarshalU32(buf, &pos, sizeof(buf), cache->hierarchy);
    FwNvMarshalBytes(buf, &pos, sizeof(buf), cache->templateHash,
        WC_SHA256_DIGEST_SIZE);
    /* Hide the slot so that a compaction omits it and is then the commit. No
     * NV index or persistent object has a hierarchy as its handle. */
    cache->used = 0;
    ctx->nvDeleteHandle = cache->hierarchy;
    rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PRIMARY_CACHE_DEL, buf,
        (UINT16)pos);
    ctx->nvDeleteHandle = 0;
    cache->used = 1;
    return rc;
}

int FWTPM_NV_SavePrimaryCache(FWTPM_CTX* ctx, int slot)
{
    int rc;
    byte* buf;
    word32 pos = 0;
    word32 bufSz;
    const FWTPM_PrimaryCache* cache;

    if (ctx == NULL || slot < 0 || slot >= FWTPM_MAX_PRIMARY_CACHE) {
        return BAD_FUNC_ARG;
    }

    cache = &ctx->primaryCache[slot];
    if (!cache->used) {
        return BAD_FUNC_ARG;
    }

    bufSz = 4 + 32 + FWTPM_NV_PUBAREA_EST + 2 + cache->privKeySize;

    buf = (byte*)XMALLOC(bufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        return TPM_RC_MEMORY;
    }

    rc = FwNvMarshalPrimaryCache(buf, &pos, bufSz, cache);
    if (rc == 0) {
        rc = FwNvAppendEntry(ctx, FWTPM_NV_TAG_PRIMARY_CACHE,
            buf, (UINT16)pos);
    }

    TPM2_ForceZero(buf, bufSz);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rc;
}

#endif /* WOLFTPM_FWTPM */
