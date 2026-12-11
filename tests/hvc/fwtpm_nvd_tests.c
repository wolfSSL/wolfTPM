/* fwtpm_nvd_tests.c
 *
 * Host test of the fwTPM HVC port's NV daemon (src/fwtpm/ports/hvc/linux/
 * fwtpm-nvd.c): how store() replaces the image file, when it copies another
 * TPM state aside first, and that a failure leaves the stored image in place.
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

#if defined(__linux__)

/* the daemon itself, with its main() renamed */
#define main fwtpm_nvd_main
int fwtpm_nvd_main(int argc, char** argv);
#include "fwtpm-nvd.c"
#undef main

#include <dirent.h>

#define IMG_LEN 96

static int failures;
static char dir[64];
static char path[128];
static unsigned char scratch[NV_IMAGE_MAX];

static void expect(const char* name, int ok)
{
    if (!ok) {
        printf("FAIL %s\n", name);
        failures++;
    }
}

/* An image header with lineage byte lin, filled with fill. */
static void make_image(unsigned char* buf, unsigned char lin,
    unsigned char fill)
{
    memset(buf, fill, IMG_LEN);
    memcpy(buf, HDR_MAGIC, HDR_MAGIC_SIZE);
    memset(buf + HDR_LINEAGE, lin, HDR_LINEAGE_SIZE);
}

static int write_file(const char* p, const void* buf, size_t len)
{
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    int rc;

    if (fd < 0)
        return -1;
    rc = write(fd, buf, len) == (ssize_t)len ? 0 : -1;
    if (close(fd) != 0)
        rc = -1;
    return rc;
}

/* 1 when the file at p holds exactly buf */
static int file_is(const char* p, const unsigned char* buf, size_t len)
{
    unsigned char got[IMG_LEN + 1];
    FILE* f = fopen(p, "rb");
    size_t n;

    if (f == NULL)
        return 0;
    n = fread(got, 1, sizeof(got), f);
    fclose(f);
    return n == len && memcmp(got, buf, len) == 0;
}

/* Count the directory entries other than the image whose names end in
 * suffix ("" counts them all); the name of the last one goes to last. */
static int count_others(const char* suffix, char* last, size_t lastSz)
{
    DIR* d = opendir(dir);
    struct dirent* e;
    size_t sl = strlen(suffix), nl;
    int n = 0;

    if (d == NULL)
        return -1;
    while ((e = readdir(d)) != NULL) {
        nl = strlen(e->d_name);
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0 ||
                strcmp(e->d_name, "nv.bin") == 0)
            continue;
        if (nl < sl || strcmp(e->d_name + nl - sl, suffix) != 0)
            continue;
        n++;
        if (last != NULL)
            snprintf(last, lastSz, "%s/%s", dir, e->d_name);
    }
    closedir(d);
    return n;
}

static void clean_dir(void)
{
    DIR* d = opendir(dir);
    struct dirent* e;
    char p[512];

    if (d == NULL)
        return;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
        (void)unlink(p);
    }
    closedir(d);
}

int main(void)
{
    unsigned char a1[IMG_LEN], a2[IMG_LEN], b1[IMG_LEN];
    const unsigned char junk[] = "not an NV image";
    char bak[512], want[512], longPath[4200];
    int fd;

    snprintf(dir, sizeof(dir), "/tmp/fwtpm_nvd_test.XXXXXX");
    if (mkdtemp(dir) == NULL) {
        printf("fwtpm_nvd: cannot create a temporary directory\n");
        return 99;
    }
    snprintf(path, sizeof(path), "%s/nv.bin", dir);
    make_image(a1, 0xA1, 0x11);
    make_image(a2, 0xA1, 0x22);    /* same lineage as a1, newer state */
    make_image(b1, 0xB1, 0x33);    /* another TPM */

    expect("no file yet: stored", store(path, a1, IMG_LEN, scratch) == 0 &&
        file_is(path, a1, IMG_LEN) && count_others("", NULL, 0) == 0);

    expect("same lineage: replaced, no copy",
        store(path, a2, IMG_LEN, scratch) == 0 &&
        file_is(path, a2, IMG_LEN) && count_others("", NULL, 0) == 0);

    expect("other lineage: stored", store(path, b1, IMG_LEN, scratch) == 0 &&
        file_is(path, b1, IMG_LEN));
    snprintf(want, sizeof(want), "%s.a1a1a1a1a1a1a1a1.bak", path);
    expect("other lineage: old state copied under its lineage",
        count_others(".bak", bak, sizeof(bak)) == 1 &&
        strcmp(bak, want) == 0 && file_is(bak, a2, IMG_LEN));

    clean_dir();
    expect("not an image: written", write_file(path, junk, sizeof(junk)) ==
        0);
    expect("not an image: replaced", store(path, a1, IMG_LEN, scratch) == 0 &&
        file_is(path, a1, IMG_LEN));
    expect("not an image: kept as a copy",
        count_others(".bak", bak, sizeof(bak)) == 1 &&
        file_is(bak, junk, sizeof(junk)));

    clean_dir();
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    expect("oversized file: created", fd >= 0 &&
        ftruncate(fd, NV_IMAGE_MAX + 1) == 0);
    if (fd >= 0)
        close(fd);
    expect("oversized file: not replaced",
        store(path, a1, IMG_LEN, scratch) != 0);
    expect("oversized file: left as it was, nothing else written",
        count_others("", NULL, 0) == 0 && access(path, F_OK) == 0);

    clean_dir();
    memset(longPath, 'p', sizeof(longPath) - 1);
    longPath[0] = '/';
    longPath[sizeof(longPath) - 1] = '\0';
    expect("path too long: refused",
        store(longPath, a1, IMG_LEN, scratch) != 0);

    /* root writes a read-only directory anyway */
    if (geteuid() != 0) {
        expect("read-only directory: setup", store(path, a1, IMG_LEN,
            scratch) == 0 && chmod(dir, 0500) == 0);
        expect("read-only directory: store fails",
            store(path, b1, IMG_LEN, scratch) != 0);
        expect("read-only directory: image kept, no copy or temp file",
            file_is(path, a1, IMG_LEN) && count_others("", NULL, 0) == 0);
        (void)chmod(dir, 0700);
    }

    clean_dir();
    (void)rmdir(dir);
    printf("fwtpm_nvd: %s, %d failure%s\n", failures ? "FAIL" : "PASS",
        failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}

#else

#include <stdio.h>

int main(void)
{
    printf("fwtpm_nvd: skipped (Linux only)\n");
    return 77;
}

#endif
