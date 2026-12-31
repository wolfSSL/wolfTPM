/* tpm2_util.c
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

/* Shared utility functions used by both libwolftpm and fwtpm_server.
 * These were previously in tpm2.c but are extracted here so fwtpm_server
 * can use them without pulling in the full TPM client transport stack.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_types.h>
#include <wolftpm/tpm2.h>
#ifndef WOLFTPM_NO_STD_HEADERS
#include <stdio.h>
#endif

#ifndef WOLFTPM2_NO_WOLFCRYPT
#include <wolfssl/wolfcrypt/hash.h>
#endif

int TPM2_GetHashDigestSize(TPMI_ALG_HASH hashAlg)
{
    int digestSz = 0;

    switch (hashAlg) {
        case TPM_ALG_SHA1:
            digestSz = TPM_SHA_DIGEST_SIZE;
            break;
        case TPM_ALG_SHA256:
        case TPM_ALG_SM3_256:
        case TPM_ALG_SHA3_256:
            digestSz = TPM_SHA256_DIGEST_SIZE;
            break;
        case TPM_ALG_SHA384:
        case TPM_ALG_SHA3_384:
            digestSz = TPM_SHA384_DIGEST_SIZE;
            break;
        case TPM_ALG_SHA512:
        case TPM_ALG_SHA3_512:
            digestSz = TPM_SHA512_DIGEST_SIZE;
            break;
        default:
            /* no other value is handled */
            break;
    }
    return digestSz;
}

TPMI_ALG_HASH TPM2_GetTpmHashType(int hashType)
{
    TPMI_ALG_HASH hashAlg = TPM_ALG_ERROR;

#ifndef WOLFTPM2_NO_WOLFCRYPT
    switch (hashType) {
        case (int)WC_HASH_TYPE_SHA:
            hashAlg = TPM_ALG_SHA1;
            break;
        case (int)WC_HASH_TYPE_SHA256:
            hashAlg = TPM_ALG_SHA256;
            break;
        case (int)WC_HASH_TYPE_SHA384:
            hashAlg = TPM_ALG_SHA384;
            break;
        case (int)WC_HASH_TYPE_SHA512:
            hashAlg = TPM_ALG_SHA512;
            break;
    #ifdef WOLFSSL_SHA3
        case (int)WC_HASH_TYPE_SHA3_256:
            hashAlg = TPM_ALG_SHA3_256;
            break;
        case (int)WC_HASH_TYPE_SHA3_384:
            hashAlg = TPM_ALG_SHA3_384;
            break;
        case (int)WC_HASH_TYPE_SHA3_512:
            hashAlg = TPM_ALG_SHA3_512;
            break;
    #endif
    #ifdef WOLFSSL_SM3
        case (int)WC_HASH_TYPE_SM3:
            hashAlg = TPM_ALG_SM3_256;
            break;
    #endif
        default:
            /* no other value is handled */
            break;
    }
#endif
    (void)hashType;
    return hashAlg;
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
enum wc_HashType TPM2_GetWcHashType(TPMI_ALG_HASH hashAlg)
{
    enum wc_HashType hashType = WC_HASH_TYPE_NONE;

    switch (hashAlg) {
        case TPM_ALG_SHA1:
            hashType = WC_HASH_TYPE_SHA;
            break;
        case TPM_ALG_SHA256:
            hashType = WC_HASH_TYPE_SHA256;
            break;
        case TPM_ALG_SHA384:
            hashType = WC_HASH_TYPE_SHA384;
            break;
        case TPM_ALG_SHA512:
            hashType = WC_HASH_TYPE_SHA512;
            break;
    #ifdef WOLFSSL_SHA3
        case TPM_ALG_SHA3_256:
            hashType = WC_HASH_TYPE_SHA3_256;
            break;
        case TPM_ALG_SHA3_384:
            hashType = WC_HASH_TYPE_SHA3_384;
            break;
        case TPM_ALG_SHA3_512:
            hashType = WC_HASH_TYPE_SHA3_512;
            break;
    #endif
    #ifdef WOLFSSL_SM3
        case TPM_ALG_SM3_256:
            hashType = WC_HASH_TYPE_SM3;
            break;
    #endif
        default:
            /* no other value is handled */
            break;
    }
    return hashType;
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

int TPM2_GetHashType(TPMI_ALG_HASH hashAlg)
{
    int hashType = 0;

#ifndef WOLFTPM2_NO_WOLFCRYPT
    enum wc_HashType wcHashType = TPM2_GetWcHashType(hashAlg);

    if (wcHashType != WC_HASH_TYPE_NONE) {
        hashType = (int)wcHashType;
    }
#endif
    (void)hashAlg;
    return hashType;
}

/* Constant time memory comparison. Returns 0 if equal, non-zero if different.
 * Compares all bytes regardless of early match to prevent timing attacks. */
int TPM2_ConstantCompare(const byte* a, const byte* b, word32 len)
{
    word32 i;
    volatile word32 result = 0;
    for (i = 0; i < len; i++) {
        result |= (word32)a[i] ^ (word32)b[i];
    }
    return (result != 0U) ? 1 : 0;
}

/* This routine fills the first len bytes of the memory area pointed by mem
   with zeros. It ensures compiler optimizations doesn't skip it  */
void TPM2_ForceZero(void* mem, size_t len)
{
    volatile byte* z = (volatile byte*)mem;
    if (mem == NULL) {
        return;
    }
    while (len-- != 0U) {
        *z = 0;
        z++;
    }
}

#ifdef DEBUG_WOLFTPM
#define LINE_LEN 16
void TPM2_PrintBin(const byte* buffer, word32 length)
{
    word32 i, sz;

    if (!buffer) {
        printf("\tNULL\n");
        return;
    }

    while (length > 0) {
        sz = length;
        if (sz > LINE_LEN) {
            sz = LINE_LEN;
        }

        printf("\t");
        for (i = 0; i < LINE_LEN; i++) {
            if (i < length) {
                printf("%02x ", buffer[i]);
            }
            else {
                printf("   ");
            }
        }
        printf("| ");
        for (i = 0; i < sz; i++) {
            if (buffer[i] > 31 && buffer[i] < 127) {
                printf("%c", buffer[i]);
            }
            else {
                printf(".");
            }
        }
        printf("\r\n");

        buffer += sz;
        length -= sz;
    }
}

void TPM2_PrintAuth(const TPMS_AUTH_COMMAND* authCmd)
{
    if (authCmd == NULL) {
        return;
    }

    printf("authCmd:\n");
    printf("sessionHandle=0x%08X\n", (unsigned int)authCmd->sessionHandle);
    printf("nonceSize=%u nonceBuffer:\n", authCmd->nonce.size);
    TPM2_PrintBin(authCmd->nonce.buffer, authCmd->nonce.size);
    printf("sessionAttributes=0x%02X\n", authCmd->sessionAttributes);
    printf("hmacSize=%u hmacBuffer:\n", authCmd->hmac.size);
    TPM2_PrintBin(authCmd->hmac.buffer, authCmd->hmac.size);
}
#endif /* DEBUG_WOLFTPM */

const char* TPM2_GetCapsFipsStr(int fips140_3, int fips140_2)
{
    if (fips140_3 != 0) {
        return "140-3";
    }
    if (fips140_2 != 0) {
        return "140-2";
    }
    return "none";
}
