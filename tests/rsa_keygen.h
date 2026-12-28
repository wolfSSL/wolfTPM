/* rsa_keygen.h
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

#ifndef WOLFTPM_TESTS_RSA_KEYGEN_H
#define WOLFTPM_TESTS_RSA_KEYGEN_H

#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

/* wc_MakeRsaKey with retries: FIPS wolfCrypt limits the candidates it tries for
 * a prime, and can run out of them. */
static int test_MakeRsaKey(RsaKey* key, int bits, long e, WC_RNG* rng)
{
    int rc = wc_MakeRsaKey(key, bits, e, rng);
    int tries = 1;

    while (rc == PRIME_GEN_E && tries < 4) {
        wc_FreeRsaKey(key);
        rc = wc_InitRsaKey(key, NULL);
        if (rc == 0) {
            rc = wc_MakeRsaKey(key, bits, e, rng);
        }
        tries++;
    }

    return rc;
}

#endif /* WOLFTPM_TESTS_RSA_KEYGEN_H */
