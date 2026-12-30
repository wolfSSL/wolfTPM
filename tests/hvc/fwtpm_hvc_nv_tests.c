/* fwtpm_hvc_nv_tests.c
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

/* Host test of the fwTPM HVC sealed NV image: the journal HAL, export and
 * the size reply, finding an image by its tail behind other data, every
 * header and tail field (authenticated or checked), the key source, a wrong
 * root, lineage and the seed check. */

#include <wolftpm/tpm2_types.h>

#include <stdio.h>
#include <string.h>

#if defined(WOLFTPM_FWTPM) && defined(WOLFTPM_FWTPM_HVC) && \
    defined(HAVE_AESGCM) && defined(HAVE_HKDF)

#include <wolftpm/fwtpm/fwtpm_hvc.h>

#define PREFIX_LEN  4096
#define IMG_MAX     FWTPM_HVC_NV_EXPORT_MAX
#define KEY_TEST    1
#define KEY_DEVICE  2
#define DOMAIN      "fwtpm-test nv"

static int failures;
static byte mem[PREFIX_LEN + IMG_MAX];
static byte img[IMG_MAX];
static byte img2[IMG_MAX];
static FWTPM_CTX tpmA, tpmB;

static void expect(const char* name, int ok)
{
    if (!ok) {
        printf("FAIL %s\n", name);
        failures++;
    }
}

/* Put image behind PREFIX_LEN bytes of other data, find it from the end and
 * load it, as a port does with an image appended to an initramfs. */
static int place_load(const byte* image, word32 len)
{
    word32 imgLen = 0;
    int rc;

    XMEMSET(mem, 'I', PREFIX_LEN);
    XMEMCPY(mem + PREFIX_LEN, image, len);
    rc = FWTPM_HVC_NvLocate(mem, PREFIX_LEN + len, &imgLen);
    if (rc != 0)
        return rc;
    return FWTPM_HVC_NvLoad(mem + PREFIX_LEN + len - imgLen, imgLen);
}

/* Load img with byte off XORed with x (no change when off < 0). */
static int load_changed(word32 len, int off, byte x)
{
    XMEMCPY(img2, img, len);
    if (off >= 0)
        img2[off] ^= x;
    return place_load(img2, len);
}

int main(void)
{
    byte root[32], other[32], pattern[1000], back[1000], lin[8];
    byte keyBuf[40];
    byte* shortImg;
    FWTPM_NV_HAL hal;
    word32 sz = 0, need = 0, i, len = 0;
    word64 gen = 0;
    int rc;

    XMEMSET(root, 0x11, sizeof(root));
    XMEMSET(other, 0x22, sizeof(other));
    for (i = 0; i < sizeof(pattern); i++)
        pattern[i] = (byte)(i * 7);

    expect("no source refused", FWTPM_HVC_NvSetRoot(root, 0, DOMAIN) ==
        BAD_FUNC_ARG);
    expect("set root", FWTPM_HVC_NvSetRoot(root, KEY_TEST, DOMAIN) == 0);
    FWTPM_HVC_NvGetHAL(&hal);
    expect("HAL size", hal.maxSize == FWTPM_NV_MAX_SIZE);
    XMEMSET(keyBuf, 0xA5, sizeof(keyBuf));
    sz = 16;
    expect("integrity key: short buffer refused, untouched",
        hal.get_integrity_key(NULL, keyBuf, &sz) == BAD_FUNC_ARG &&
        sz == 16 && keyBuf[0] == 0xA5 && keyBuf[16] == 0xA5);
    sz = sizeof(keyBuf);
    expect("integrity key: 32 bytes into a larger buffer",
        hal.get_integrity_key(NULL, keyBuf, &sz) == 0 && sz == 32 &&
        keyBuf[32] == 0xA5 && keyBuf[39] == 0xA5);
    expect("integrity key: NULL size refused",
        hal.get_integrity_key(NULL, keyBuf, NULL) == BAD_FUNC_ARG);
    sz = 0;
    expect("new TPM", FWTPM_HVC_NvLoad(NULL, 0) == FWTPM_HVC_NV_FRESH);

    expect("journal write", hal.write(NULL, 0, pattern, sizeof(pattern)) ==
        0 && hal.write(NULL, 5000, pattern, 100) == 0);
    expect("write past the region", hal.write(NULL, FWTPM_NV_MAX_SIZE - 10,
        pattern, 11) != 0);
    expect("offset at the end of the region refused",
        hal.read(NULL, FWTPM_NV_MAX_SIZE, back, 0) != 0 &&
        hal.write(NULL, FWTPM_NV_MAX_SIZE, pattern, 0) != 0 &&
        hal.erase(NULL, FWTPM_NV_MAX_SIZE, 0) != 0);
    expect("last byte of the region read",
        hal.read(NULL, FWTPM_NV_MAX_SIZE - 1, back, 1) == 0);
    expect("export: NULL pointers refused",
        FWTPM_HVC_NvExport(NULL, sizeof(img), &sz, &gen) == BAD_FUNC_ARG &&
        FWTPM_HVC_NvExport(img, sizeof(img), NULL, &gen) == BAD_FUNC_ARG &&
        FWTPM_HVC_NvExport(img, sizeof(img), &sz, NULL) == BAD_FUNC_ARG);
    FWTPM_HVC_NvGetHAL(NULL);
    rc = FWTPM_HVC_NvExport(img, 64, &need, &gen);
    expect("small buffer: size needed", rc == FWTPM_HVC_NV_E_SIZE &&
        need == FWTPM_HVC_NV_HDR_SIZE + 5100 + FWTPM_HVC_NV_TAIL_SIZE);
    rc = FWTPM_HVC_NvExport(img, sizeof(img), &sz, &gen);
    expect("export", rc == 0 && sz == need &&
        gen == FWTPM_HVC_NvGeneration());
    XMEMCPY(lin, img + FWTPM_HVC_NV_LINEAGE, sizeof(lin));

    XMEMSET(back, 0, sizeof(back));
    (void)hal.write(NULL, 0, back, sizeof(back));
    expect("load", load_changed(sz, -1, 0) == 0);
    expect("journal restored", hal.read(NULL, 0, back, sizeof(back)) == 0 &&
        XMEMCMP(back, pattern, sizeof(pattern)) == 0);
    rc = FWTPM_HVC_NvExport(img2, sizeof(img2), &need, &gen);
    expect("lineage kept across a load", rc == 0 &&
        XMEMCMP(img2 + FWTPM_HVC_NV_LINEAGE, lin, sizeof(lin)) == 0);

    expect("ciphertext changed", load_changed(sz, FWTPM_HVC_NV_HDR_SIZE + 10,
        1) == FWTPM_HVC_NV_E_AUTH);
    expect("journal cleared after a refusal", hal.read(NULL, 0, back,
        sizeof(back)) == 0 && back[0] == 0xFF && back[999] == 0xFF);
    expect("generation changed (AAD)", load_changed(sz, 24, 1) ==
        FWTPM_HVC_NV_E_AUTH);
    expect("lineage changed (AAD)", load_changed(sz, FWTPM_HVC_NV_LINEAGE,
        1) == FWTPM_HVC_NV_E_AUTH);
    expect("seed check changed (AAD)", load_changed(sz,
        FWTPM_HVC_NV_SEEDCHK, 1) == FWTPM_HVC_NV_E_AUTH);
    expect("nonce changed", load_changed(sz, FWTPM_HVC_NV_NONCE, 1) ==
        FWTPM_HVC_NV_E_AUTH);
    expect("nonce end changed", load_changed(sz, FWTPM_HVC_NV_NONCE +
        FWTPM_HVC_NV_NONCE_SIZE - 1, 1) == FWTPM_HVC_NV_E_AUTH);
    expect("tag changed", load_changed(sz, FWTPM_HVC_NV_TAG, 1) ==
        FWTPM_HVC_NV_E_AUTH);
    expect("tag end changed", load_changed(sz, FWTPM_HVC_NV_TAG +
        FWTPM_HVC_NV_TAG_SIZE - 1, 1) == FWTPM_HVC_NV_E_AUTH);
    expect("header magic changed", load_changed(sz, 0, 1) ==
        FWTPM_HVC_NV_E_FORMAT);
    expect("version changed", load_changed(sz, 8, 1) ==
        FWTPM_HVC_NV_E_FORMAT);
    expect("region size changed", load_changed(sz, 20, 1) ==
        FWTPM_HVC_NV_E_FORMAT);
    expect("journal length changed", load_changed(sz, 16, 1) ==
        FWTPM_HVC_NV_E_FORMAT);
    expect("key source changed", load_changed(sz, 12, 3) ==
        FWTPM_HVC_NV_E_KEY_SOURCE);

    expect("tail magic changed: no image", load_changed(sz, (int)sz - 1, 1) ==
        FWTPM_HVC_NV_FRESH);
    XMEMCPY(img2, img, sz);
    img2[sz - 16] = 0xff;
    img2[sz - 15] = 0xff;
    img2[sz - 14] = 0;
    img2[sz - 13] = 0;
    expect("tail length past the data", place_load(img2, sz) ==
        FWTPM_HVC_NV_E_FORMAT);
    img2[sz - 16] = 8;
    img2[sz - 15] = 0;
    expect("tail length too short", place_load(img2, sz) ==
        FWTPM_HVC_NV_E_FORMAT);
    expect("too little data for an image", FWTPM_HVC_NvLocate(img, 50, &len) ==
        FWTPM_HVC_NV_FRESH && len == 0);
    expect("no data", FWTPM_HVC_NvLocate(NULL, 0, &len) ==
        FWTPM_HVC_NV_FRESH);
    expect("locate: NULL length refused", FWTPM_HVC_NvLocate(img, sz,
        NULL) == BAD_FUNC_ARG);
    /* an exact-size copy, so a read past its end is caught by ASan */
    shortImg = (byte*)XMALLOC(FWTPM_HVC_NV_HDR_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    expect("allocation", shortImg != NULL);
    if (shortImg != NULL) {
        XMEMCPY(shortImg, img, FWTPM_HVC_NV_HDR_SIZE);
        expect("load, empty image", FWTPM_HVC_NvLoad(shortImg, 0) ==
            FWTPM_HVC_NV_E_FORMAT);
        expect("load, header only", FWTPM_HVC_NvLoad(shortImg,
            FWTPM_HVC_NV_HDR_SIZE) == FWTPM_HVC_NV_E_FORMAT);
        XFREE(shortImg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    expect("load again", load_changed(sz, -1, 0) == 0);
    expect("set device root", FWTPM_HVC_NvSetRoot(root, KEY_DEVICE, DOMAIN) ==
        0);
    expect("test image, device key", load_changed(sz, -1, 0) ==
        FWTPM_HVC_NV_E_KEY_SOURCE);
    expect("set other root", FWTPM_HVC_NvSetRoot(other, KEY_TEST, DOMAIN) ==
        0);
    expect("other root", load_changed(sz, -1, 0) == FWTPM_HVC_NV_E_AUTH);
    expect("set other domain", FWTPM_HVC_NvSetRoot(root, KEY_TEST,
        "fwtpm-other nv") == 0);
    expect("other domain", load_changed(sz, -1, 0) == FWTPM_HVC_NV_E_AUTH);
    expect("domain too long", FWTPM_HVC_NvSetRoot(root, KEY_TEST,
        "0123456789012345678901234567890123456789012345678901234567890") ==
        BAD_FUNC_ARG);

    expect("set root back", FWTPM_HVC_NvSetRoot(root, KEY_TEST, DOMAIN) == 0);
    expect("fresh 1", FWTPM_HVC_NvLoad(NULL, 0) == FWTPM_HVC_NV_FRESH &&
        FWTPM_HVC_NvExport(img, sizeof(img), &sz, &gen) == 0);
    XMEMCPY(lin, img + FWTPM_HVC_NV_LINEAGE, sizeof(lin));
    expect("fresh 2", FWTPM_HVC_NvLoad(NULL, 0) == FWTPM_HVC_NV_FRESH &&
        FWTPM_HVC_NvExport(img, sizeof(img), &sz, &gen) == 0);
    expect("a fresh TPM gets a new lineage",
        XMEMCMP(img + FWTPM_HVC_NV_LINEAGE, lin, sizeof(lin)) != 0);
    XMEMCPY(lin, img + FWTPM_HVC_NV_LINEAGE, sizeof(lin));
    expect("refused image", load_changed(sz, FWTPM_HVC_NV_TAG, 1) ==
        FWTPM_HVC_NV_E_AUTH &&
        FWTPM_HVC_NvExport(img, sizeof(img), &sz, &gen) == 0);
    expect("a refused image gets a new lineage",
        XMEMCMP(img + FWTPM_HVC_NV_LINEAGE, lin, sizeof(lin)) != 0);
    XMEMCPY(lin, img + FWTPM_HVC_NV_LINEAGE, sizeof(lin));
    expect("image too short", FWTPM_HVC_NvLoad(img, FWTPM_HVC_NV_HDR_SIZE) ==
        FWTPM_HVC_NV_E_FORMAT &&
        FWTPM_HVC_NvExport(img, sizeof(img), &sz, &gen) == 0);
    expect("an image too short gets a new lineage",
        XMEMCMP(img + FWTPM_HVC_NV_LINEAGE, lin, sizeof(lin)) != 0);
    expect("empty journal exports header and tail only",
        sz == FWTPM_HVC_NV_HDR_SIZE + FWTPM_HVC_NV_TAIL_SIZE);

    /* seed check: a loaded image whose seeds the TPM did not keep gets a new
     * lineage */
    XMEMSET(tpmA.endorsementSeed, 0xA1, sizeof(tpmA.endorsementSeed));
    XMEMSET(tpmB.endorsementSeed, 0xB2, sizeof(tpmB.endorsementSeed));
    expect("fresh, then bound", FWTPM_HVC_NvLoad(NULL, 0) ==
        FWTPM_HVC_NV_FRESH && FWTPM_HVC_NvBindSeeds(&tpmA) == 0);
    expect("bind: NULL context refused", FWTPM_HVC_NvBindSeeds(NULL) ==
        BAD_FUNC_ARG);
    expect("export bound", FWTPM_HVC_NvExport(img, sizeof(img), &sz, &gen) ==
        0);
    XMEMCPY(lin, img + FWTPM_HVC_NV_LINEAGE, sizeof(lin));
    expect("same seeds: same lineage", load_changed(sz, -1, 0) == 0 &&
        FWTPM_HVC_NvBindSeeds(&tpmA) == 0 &&
        FWTPM_HVC_NvExport(img2, sizeof(img2), &need, &gen) == 0 &&
        XMEMCMP(img2 + FWTPM_HVC_NV_LINEAGE, lin, sizeof(lin)) == 0);
    expect("new seeds: new lineage", load_changed(sz, -1, 0) == 0 &&
        FWTPM_HVC_NvBindSeeds(&tpmB) == 1 &&
        FWTPM_HVC_NvExport(img2, sizeof(img2), &need, &gen) == 0 &&
        XMEMCMP(img2 + FWTPM_HVC_NV_LINEAGE, lin, sizeof(lin)) != 0);
    /* a seed change while running (TPM2_Clear) is the same TPM */
    expect("bound again", load_changed(sz, -1, 0) == 0 &&
        FWTPM_HVC_NvBindSeeds(&tpmA) == 0);
    XMEMSET(tpmA.ownerSeed, 0xC3, sizeof(tpmA.ownerSeed));
    expect("export after Clear", FWTPM_HVC_NvExport(img, sizeof(img), &sz,
        &gen) == 0 && XMEMCMP(img + FWTPM_HVC_NV_LINEAGE, lin,
        sizeof(lin)) == 0);
    expect("Clear keeps the lineage", load_changed(sz, -1, 0) == 0 &&
        FWTPM_HVC_NvBindSeeds(&tpmA) == 0);

    printf("fwtpm_hvc_nv: %s, %d failure%s\n", failures ? "FAIL" : "PASS",
        failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}

#else

int main(void)
{
    printf("fwtpm_hvc_nv: skipped (needs the fwTPM, AES-GCM and HKDF)\n");
    return 77;
}

#endif
