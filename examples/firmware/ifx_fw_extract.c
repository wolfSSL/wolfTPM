/* ifx_fw_extract.c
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

/* Tool source based on simple-update example from
 * Infineon Technologies AG (www.infineon.com).
 * This is a stand-alone host side tool for extracting the firmware
 * manifest and data files from a supplied .bin
 */

#define _DEFAULT_SOURCE
#include <fcntl.h>
#include <sys/stat.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>

/* Endianness helpers */
#if defined(__MACH__) || defined(__APPLE__)
    #include <machine/endian.h>
    #include <libkern/OSByteOrder.h>

    #define htobe16(x) OSSwapHostToBigInt16(x)
    #define htole16(x) OSSwapHostToLittleInt16(x)
    #define be16toh(x) OSSwapBigToHostInt16(x)
    #define le16toh(x) OSSwapLittleToHostInt16(x)

    #define htobe32(x) OSSwapHostToBigInt32(x)
    #define htole32(x) OSSwapHostToLittleInt32(x)
    #define be32toh(x) OSSwapBigToHostInt32(x)
    #define le32toh(x) OSSwapLittleToHostInt32(x)

    #define htobe64(x) OSSwapHostToBigInt64(x)
    #define htole64(x) OSSwapHostToLittleInt64(x)
    #define be64toh(x) OSSwapBigToHostInt64(x)
    #define le64toh(x) OSSwapLittleToHostInt64(x)
#else
    #include <endian.h>
#endif

/* Helper to print file and line */
#define LOG(t) { printf(__FILE__":%i: %s\n", __LINE__, t); }

#define READ_BE16(dest, buf, size, off) { \
    if ((off) + sizeof(dest) > (size)) { \
        LOG("FW file too short"); \
        return -1; \
    } \
    memcpy(&(dest), &(buf)[(off)], sizeof(dest)); \
    (dest) = be16toh(dest); \
    (off) += sizeof(dest); \
}

#define READ_BE32(dest, buf, size, off) { \
    if ((off) + sizeof(dest) > (size)) { \
        LOG("FW file too short"); \
        return -1; \
    } \
    memcpy(&(dest), &(buf)[(off)], sizeof(dest)); \
    (dest) = be32toh(dest); \
    (off) += sizeof(dest); \
}


/* portability macros for stdio */
#define XFILE      FILE*
#define XFOPEN     fopen
#define XFSEEK     fseek
#define XFTELL     ftell
#define XREWIND    rewind
#define XFREAD     fread
#define XFWRITE    fwrite
#define XFCLOSE    fclose
#define XSEEK_END  SEEK_END
#define XBADFILE   NULL
#define XFGETS     fgets
#define XFEOF      feof


/* The last GUID byte selects the image layout */
#define FW_GUID_SLB9670 0x93 /* single signed policy parameter block */
#define FW_GUID_SLB967X 0x94 /* manifest per key group */

/* Additional data after the firmware of a policy parameter block image:
 * structure version (2), target state (4), capabilities (4), source version
 * count (2) and versions (32), from structure version 5 the size (2) and
 * name of the part, then the signature key id (2) and signature (256) */
#define FW_ADDL_HEAD_SZ     44
#define FW_ADDL_TAIL_SZ     258
#define FW_ADDL_MODEL_VER   5

static uint32_t fwCrc32(const uint8_t* buf, size_t len)
{
    uint32_t crc = 0xFFFFFFFF;
    size_t i;
    int bit;

    for (i = 0; i < len; i++) {
        crc ^= buf[i];
        for (bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ (0xEDB88320 & (0 - (crc & 1)));
        }
    }
    return ~crc;
}

/* Print a list of NUL terminated UTF-16LE version strings */
static void printVersions(const char* desc, const uint8_t* buf, size_t len)
{
    size_t i;
    int newStr = 1;

    printf("%s:", desc);
    for (i = 0; i + 1 < len; i += 2) {
        if (buf[i] == 0 && buf[i+1] == 0) {
            newStr = 1;
        }
        else {
            if (newStr) {
                printf(" ");
                newStr = 0;
            }
            printf("%c", (buf[i+1] == 0 && buf[i] >= 0x20 && buf[i] < 0x7F) ?
                buf[i] : '?');
        }
    }
    printf("\n");
}

/* Helper function to split .bin into manifest and firmware file
 * based on key group id */
/* Can also display the key group */
static int extractFW(
    uint8_t *fw, size_t fw_size, uint32_t keygroup_id,
    uint8_t **manifest, size_t *manifest_size,
    uint8_t **data, size_t *data_size,
    uint8_t **model, size_t *model_size)
{
    size_t offset = 0, offset2;
    uint16_t size16, num;
    uint32_t size32, group, crc;
    int i;
    uint8_t guidType;

    /* all Infineon firmware.bin files have this GUID header */
    const uint8_t guid[] = { 0x1a, 0x53, 0x66, 0x7a,
                             0xfb, 0x12, 0x47, 0x9e,
                             0xac, 0x58, 0xec, 0x99,
                             0x58, 0x86, 0x10 };

    if (offset + sizeof(guid) + 1 > fw_size) {
        LOG("FW file too short");
        return -1;
    }
    guidType = fw[offset + sizeof(guid)];
    if (memcmp(&fw[offset], &guid[0], sizeof(guid)) != 0 ||
            (guidType != FW_GUID_SLB9670 && guidType != FW_GUID_SLB967X)) {
        LOG("Wrong GUID");
        return -1;
    }
    offset += sizeof(guid) + 1 + 1;

    READ_BE16(size16, fw, fw_size, offset);
    offset += size16 + 1;
    if (offset > fw_size) { LOG("FW file too short"); return -1; }
    if (guidType == FW_GUID_SLB9670) {
        printVersions("Source versions", &fw[offset - size16 - 1], size16);
    }

    READ_BE16(size16, fw, fw_size, offset);
    offset += size16;
    if (offset > fw_size) { LOG("FW file too short"); return -1; }
    if (guidType == FW_GUID_SLB9670) {
        printVersions("Target version", &fw[offset - size16], size16);
    }

    READ_BE16(size16, fw, fw_size, offset);
    offset2 = offset;
    offset += size16;
    if (offset > fw_size) { LOG("FW file too short"); return -1; }

    *manifest = NULL;
    if (guidType == FW_GUID_SLB9670) {
        /* the section is the policy parameter block sent with the start */
        *manifest = &fw[offset2];
        *manifest_size = size16;
        offset2 = offset;
    }
    else {
        READ_BE16(size16, fw, offset, offset2);
        offset2 += size16;
        if (offset2 > offset) { LOG("Bad manifest header size"); return -1; }

        READ_BE16(num, fw, offset, offset2);

        for (i = 0; i < num; i++) {
            READ_BE32(group, fw, offset, offset2);
            printf("Found group %08x\n", group);

            READ_BE16(size16, fw, offset, offset2);

            if ((size_t)offset2 + size16 > offset) {
                LOG("Bad manifest entry size");
                return -1;
            }
            if (group == keygroup_id) {
                printf("Chosen group found: %08x\n", group);
                *manifest = &fw[offset2];
                *manifest_size = size16;
            }
            offset2 += size16;
        }
    }
    if (*manifest == NULL) {
        if (keygroup_id == 0) {
            /* just list key groups */
            return 0;
        }
        LOG("Chosen group not found");
        return -1;
    }

    printf("Manifest size is %zi\n", *manifest_size);
    if (offset2 != offset) {
        LOG("Bad Manifest size");
        return -1;
    }

    READ_BE32(size32, fw, fw_size, offset);
    /* offset <= fw_size here; subtract to avoid size_t wrap on 32-bit */
    if (size32 > fw_size - offset) {
        LOG("FW file too short");
        return -1;
    }
    *data = &fw[offset];
    *data_size = size32;
    offset += size32;
    printf("Data size is %zi\n", *data_size);

    READ_BE16(size16, fw, fw_size, offset);
    *model = NULL;
    *model_size = 0;
    if (guidType == FW_GUID_SLB9670 &&
            size16 > FW_ADDL_HEAD_SZ + FW_ADDL_TAIL_SZ + sizeof(num) &&
            (size_t)size16 + 4 <= fw_size - offset) {
        offset2 = offset;
        READ_BE16(num, fw, fw_size, offset2);
        if (num >= FW_ADDL_MODEL_VER) {
            offset2 = offset + FW_ADDL_HEAD_SZ;
            READ_BE16(num, fw, fw_size, offset2);
            if (num > 0 && num <= size16 -
                    (FW_ADDL_HEAD_SZ + FW_ADDL_TAIL_SZ + sizeof(num))) {
                for (i = 0; i < num; i++) {
                    if (fw[offset2 + i] != 0 && (fw[offset2 + i] < 0x20 ||
                            fw[offset2 + i] >= 0x7F)) {
                        break;
                    }
                }
                if (i == num) {
                    /* a part that shares its firmware line with another
                     * model, checked against the TPM before the update */
                    *model = &fw[offset2];
                    *model_size = num;
                    printf("Model: %.*s\n", (int)num, (char*)*model);
                }
            }
        }
    }
    offset += size16 + 4;

    if (offset != fw_size) {
        LOG("Wrong FW file size");
        printf("offset at %zi, fw_size at %zi\n", offset, fw_size);
        return -1;
    }

    if (guidType == FW_GUID_SLB9670) {
        /* CRC-32 of everything before the trailing checksum */
        offset = fw_size - sizeof(size32);
        crc = fwCrc32(fw, offset);
        READ_BE32(size32, fw, fw_size, offset);
        if (size32 != crc) {
            LOG("Bad FW file CRC");
            return -1;
        }
        printf("CRC 0x%08x\n", crc);
    }

    return 0;
}

static int readfile(const char* fname, uint8_t** buf, size_t* bufLen)
{
    int ret = 0;
    ssize_t fileSz, readLen;
    XFILE fp;

    if (fname == NULL || buf == NULL || bufLen == NULL)
        return -1;

    /* open file (read-only binary) */
    fp = XFOPEN(fname, "rb");
    if (fp == XBADFILE) {
        fprintf(stderr, "Error loading %s\n", fname);
        return -1;
    }

    XFSEEK(fp, 0, XSEEK_END);
    fileSz = XFTELL(fp);
    XREWIND(fp);
    if (fileSz > 0) {
        if (*buf == NULL) {
            *buf = (uint8_t*)malloc(fileSz);
            if (*buf == NULL)
                ret = -1;
        }
        else if (*buf != NULL && fileSz > (ssize_t)*bufLen) {
            ret = -1;
        }
        *bufLen = (size_t)fileSz;
        if (ret == 0) {
            readLen = XFREAD(*buf, 1, *bufLen, fp);
            ret = (readLen == (ssize_t)*bufLen) ? 0 : -1;
        }
    }
    else {
        ret = -1;
    }
    XFCLOSE(fp);
    return ret;
}

static int writefile(const char* filename, const uint8_t *buf, size_t bufSz)
{
    int rc = -1;
    XFILE fp;
    size_t fileSz = 0;

    if (filename == NULL || buf == NULL)
        return -1;

    fp = XFOPEN(filename, "wb");
    if (fp != XBADFILE) {
        fileSz = XFWRITE(buf, 1, bufSz, fp);
        /* sanity check */
        if (fileSz == bufSz) {
            rc = 0;
        }
        printf("Wrote %d bytes to %s\n", (int)fileSz, filename);
        XFCLOSE(fp);
    }

    return rc;
}

int main(int argc, char **argv)
{
    int rc;
    uint8_t *manifest = NULL, *data = NULL, *fw = NULL, *model = NULL;
    uint8_t *manifestOut = NULL;
    size_t manifest_size = 0, data_size = 0, fw_size = 0, model_size = 0;
    uint32_t keygroup_id = 0;

    if (argc <= 1 ||
        strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[argc-1], "-h") == 0 || strcmp(argv[argc-1], "--help") == 0)
    {
        printf("Usage:\n");
        printf("  ifx_fw_extract <fw-file>\n");
        printf("  ifx_fw_extract <fw-file> "
                    "<keygroup_id> <manifest-file> <data-file>\n");
        exit(1);
    }

    if (argc >= 2) {
        if (readfile(argv[1], &fw, &fw_size) < 0) {
            LOG("Cannot read FW file.");
            rc = EXIT_FAILURE;
            goto exit;
        }

        if (argc >= 3) {
            if (sscanf(argv[2], "0x%08x", &keygroup_id) != 1 &&
                sscanf(argv[2], "%08x", &keygroup_id) != 1)
            {
                LOG("Cannot read keygroup_id.");
                rc = EXIT_FAILURE;
                goto exit;
            }
        }
        rc = extractFW(fw, fw_size, keygroup_id,
                       &manifest, &manifest_size,
                       &data, &data_size, &model, &model_size);
        if (rc != 0) {
            printf(__FILE__":%i: Received error 0x%08x\n", __LINE__, rc);
            goto exit;
        }

        if (argc >= 5 && manifest == NULL) {
            LOG("No key group chosen, pass one of the groups listed.");
            rc = EXIT_FAILURE;
            goto exit;
        }
        if (argc >= 5) {
            if (model_size > 0) {
                /* the model follows the policy parameter block */
                manifestOut = (uint8_t*)malloc(manifest_size + model_size);
                if (manifestOut == NULL) {
                    rc = EXIT_FAILURE;
                    goto exit;
                }
                memcpy(manifestOut, manifest, manifest_size);
                memcpy(&manifestOut[manifest_size], model, model_size);
                manifest = manifestOut;
                manifest_size += model_size;
            }
            if (writefile(argv[3], manifest, manifest_size) < 0) {
                rc = EXIT_FAILURE;
                goto exit;
            }
            if (writefile(argv[4], data, data_size) < 0) {
                rc = EXIT_FAILURE;
                goto exit;
            }
        }
        rc = 0; /* success */
    }
    else {
        printf("Bad arguments.\n");
        rc = EXIT_FAILURE;
    }

exit:
    if (manifestOut != NULL)
        free(manifestOut);
    if (fw != NULL)
        free(fw);
    return rc;
}
