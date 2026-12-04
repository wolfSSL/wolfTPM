/* keygen.c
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

/* Tool and example for creating, storing and loading keys using TPM2.0 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_wrap.h>

#include <stdio.h>

#ifndef WOLFTPM2_NO_WRAPPER

#include <examples/keygen/keygen.h>

/* autoconf SKIP status: the TPM lacks the required Hash-ML-DSA pre-hash */
#define KEYGEN_RC_SKIP 77
#include <hal/tpm_io.h>
#include <examples/tpm_test.h>
#include <examples/tpm_test_keys.h>

/* Output file path defines with defaults */
#ifndef OUTPUT_FILE
    #define OUTPUT_FILE "keyblob.bin"
#endif
#ifndef EK_PUB_FILE
    #define EK_PUB_FILE "ek.pub"
#endif
#ifndef SRK_PUB_FILE
    #define SRK_PUB_FILE "srk.pub"
#endif
#ifndef KEYGEN_MAX_PUB_PEM_SZ
    /* PEM of an RSA public key: base64 of the modulus plus encoding */
    #define KEYGEN_MAX_PUB_PEM_SZ (MAX_RSA_KEY_BYTES * 2)
#endif

#if !defined(NO_FILESYSTEM) && !defined(NO_WRITE_TEMP_FILES)
    #ifndef AK_NAME_FILE
        #define AK_NAME_FILE "ak.name"
    #endif
    #if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_ASN)
        /* PEM_FILE is NULL by default, but can be overridden */
        #ifndef PEM_FILE
            #define PEM_FILE NULL
        #endif
    #endif
#endif

/******************************************************************************/
/* --- BEGIN TPM Keygen Example -- */
/******************************************************************************/
static void usage(void)
{
    printf("Expected usage:\n");
    printf("./examples/keygen/keygen [keyblob.bin] [-ecc/-rsa/-sym] [-t] [-aes/xor] [-eh] [-pem] [-auth=pass]\n");
    printf("* -pem: Store the primary and child public keys as PEM formatted files\n");
    printf("\t child public key filename: ak.pem or key.pem\n");
    printf("\t primary public key filename: ek.pem or srk.pem\n");
    printf("* -eh: Create keys under the Endorsement Hierarchy (EK)\n");
    printf("* -rsa: Use RSA for asymmetric key generation (DEFAULT)\n");
    printf("* -ecc: Use ECC for asymmetric key generation \n");
    printf("* -sym: Use Symmetric Cipher for key generation\n");
    printf("\tDefault Symmetric Cipher is AES CTR with 256 bits\n");
    printf("* -keyedhash: Use Keyed Hash for key generation\n");
#ifdef WOLFTPM_MLDSA
    printf("* -mldsa[=44|65|87]: Use ML-DSA for signing (v1.85, default 65)\n");
#endif
#ifdef WOLFTPM_HASH_MLDSA
    printf("* -hash_mldsa[=44|65|87]: Use Hash-ML-DSA for signing "
#ifdef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
           "(v1.85, SHA-256 compatibility pre-hash)\n");
#else
           "(v1.85, default 65; SHA-256/384/512 pre-hash for 44/65/87)\n");
#endif
#endif
#ifdef WOLFTPM_MLKEM
    printf("* -mlkem[=512|768|1024]: Use ML-KEM for key encapsulation "
           "(v1.85, default 768)\n");
#endif
    printf("* -t: Use default template (otherwise AIK)\n");
    printf("* -aes/xor: Use Parameter Encryption\n");
#ifdef WOLFTPM_MLKEM
    printf("* -paramkey=mlkem[=512|768|1024]: Use an ML-KEM key as the "
           "param-enc session salt (v1.85, default 768)\n");
#endif
#ifdef WOLFTPM_MLDSA
    printf("* -paramkey=mldsa[=44|65|87]: Use an ML-DSA key as the "
           "param-enc session bind (v1.85, default 65)\n");
#endif
    printf("* -unique=[value]\n");
    printf("\t* Used for the KDF of the create\n");
    printf("* -auth=pass: Use custom password for key authentication\n");
    printf("\t* If not specified, default key auth is used\n");

    printf("Example usage:\n");
    printf("\t* RSA, default template\n");
    printf("\t\t keygen -t\n");
    printf("\t* ECC, Attestation Key template "\
           "with AES CFB parameter encryption\n");
    printf("\t\t keygen -ecc -aes\n");
    printf("\t* Symmetric key, AES, CTR mode, 128 bits\n");
    printf("\t\t keygen -sym=aesctr128\n");
    printf("\t* Symmetric key, AES, CFB mode, 256 bits\n");
    printf("\t\t keygen -sym=aescfb256\n");
    printf("\t* Symmetric key, AES, CBC mode, 128 bits, "\
           "with XOR parameter encryption\n");
    printf("\t\t keygen -sym=aescbc256 -xor\n");
#ifdef WOLFTPM_MLDSA
    printf("\t* ML-DSA-65 signing key\n");
    printf("\t\t keygen -mldsa\n");
#endif
#ifdef WOLFTPM_HASH_MLDSA
#ifdef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
    printf("\t* Hash-ML-DSA-87 with SHA-256 compatibility pre-hash\n");
#else
    printf("\t* Hash-ML-DSA-87 with SHA-512 pre-hash\n");
#endif
    printf("\t\t keygen -hash_mldsa=87\n");
#endif
#ifdef WOLFTPM_MLKEM
    printf("\t* ML-KEM-1024 key encapsulation key\n");
    printf("\t\t keygen -mlkem=1024\n");
#endif
}

#ifdef WOLFTPM_MLDSA
static int mldsaParamSet(const char* optVal, TPMI_MLDSA_PARAMETER_SET* ps)
{
    int n = XATOI(optVal);
    switch (n) {
        case 0:  /* missing or empty suffix, use default */
        case 65: *ps = TPM_MLDSA_65; return TPM_RC_SUCCESS;
        case 44: *ps = TPM_MLDSA_44; return TPM_RC_SUCCESS;
        case 87: *ps = TPM_MLDSA_87; return TPM_RC_SUCCESS;
        default: return TPM_RC_FAILURE;
    }
}
#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
static int mlkemParamSet(const char* optVal, TPMI_MLKEM_PARAMETER_SET* ps)
{
    int n = XATOI(optVal);
    switch (n) {
        case 0:    /* missing or empty suffix, use default */
        case 768:  *ps = TPM_MLKEM_768;  return TPM_RC_SUCCESS;
        case 512:  *ps = TPM_MLKEM_512;  return TPM_RC_SUCCESS;
        case 1024: *ps = TPM_MLKEM_1024; return TPM_RC_SUCCESS;
        default:   return TPM_RC_FAILURE;
    }
}
#endif /* WOLFTPM_MLKEM */

static int symChoice(const char* symMode, TPM_ALG_ID* algSym, int* keyBits)
{
    if (XSTRNCMP(symMode, "aescfb", 6) == 0) {
        *algSym = TPM_ALG_CFB;
    }
    else if (XSTRNCMP(symMode, "aesctr", 6) == 0) {
        *algSym = TPM_ALG_CTR;
    }
    else if (XSTRNCMP(symMode, "aescbc", 6) == 0) {
        *algSym = TPM_ALG_CBC;
    }
    else {
        return TPM_RC_FAILURE;
    }

    *keyBits = XATOI(&symMode[6]);
    if (*keyBits != 128 && *keyBits != 192 && *keyBits != 256) {
        return TPM_RC_FAILURE;
    }

    return TPM_RC_SUCCESS;
}

int TPM2_Keygen_Example(void* userCtx, int argc, char *argv[])
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY endorse; /* EK */
    WOLFTPM2_KEY storage; /* SRK */
    WOLFTPM2_KEY *primary = NULL;
    WOLFTPM2_KEY aesKey; /* Symmetric key */
    WOLFTPM2_KEYBLOB newKeyBlob; /* newKey as WOLFTPM2_KEYBLOB */
    WOLFTPM2_KEYBLOB primaryBlob; /* Primary key as WOLFTPM2_KEYBLOB */
    TPMT_PUBLIC publicTemplate;
    TPMI_ALG_PUBLIC alg = TPM_ALG_RSA; /* default, see usage() for options */
    TPMI_ALG_PUBLIC srkAlg = TPM_ALG_RSA; /* default matches seal.c / keyload.c */
    TPM_ALG_ID algSym = TPM_ALG_CTR; /* default Symmetric Cipher, see usage */
    TPM_ALG_ID paramEncAlg = TPM_ALG_NULL;
#if defined(WOLFTPM_MLKEM) || defined(WOLFTPM_MLDSA)
    TPM_ALG_ID pqcParamEncAlg = TPM_ALG_NULL;
    int pqcParamSet = 0;
    WOLFTPM2_KEY pqcKey;
#endif
#ifdef WOLFTPM_MLDSA
    TPMI_MLDSA_PARAMETER_SET mldsaPs = TPM_MLDSA_65;   /* default */
#endif
#ifdef WOLFTPM_HASH_MLDSA
    TPMI_ALG_HASH mldsaPreHash = TPM_ALG_SHA256;
#endif
#ifdef WOLFTPM_MLKEM
    TPMI_MLKEM_PARAMETER_SET mlkemPs = TPM_MLKEM_768;  /* default */
#endif
    WOLFTPM2_SESSION tpmSession;
    WOLFTPM2_SESSION paramEncSession;
    TPM2B_AUTH auth;
    int endorseKey = 0;
    int pemFiles = 0;
    int bAIK = 1;
    int keyBits = 256;
    const char* uniqueStr = NULL;
    const char* authStr = NULL;
    const char *outputFile = OUTPUT_FILE;
    const char *ekPubFile = EK_PUB_FILE;
    const char *srkPubFile = SRK_PUB_FILE;
    const char *pubFilename = NULL;
#if !defined(NO_FILESYSTEM) && !defined(NO_WRITE_TEMP_FILES)
    const char *nameFile = AK_NAME_FILE; /* Name Digest for attestation purposes */
    #if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_ASN)
    const char *pemFilename = PEM_FILE;
    #endif
#endif
    const char* symMode = "aesctr";

    if (argc >= 2) {
        if (XSTRCMP(argv[1], "-?") == 0 ||
            XSTRCMP(argv[1], "-h") == 0 ||
            XSTRCMP(argv[1], "--help") == 0) {
            usage();
            return 0;
        }
    }
    while (argc > 1) {
        if (XSTRCMP(argv[argc-1], "-rsa") == 0) {
            alg = TPM_ALG_RSA;
        }
        else if (XSTRCMP(argv[argc-1], "-ecc") == 0) {
            alg = TPM_ALG_ECC;
        }
        else if (XSTRNCMP(argv[argc-1], "-sym=", XSTRLEN("-sym=")) == 0) {
            symMode = argv[argc-1] + XSTRLEN("-sym=");
            alg = TPM_ALG_SYMCIPHER;
            bAIK = 0;
        }
        else if (XSTRCMP(argv[argc-1], "-sym") == 0) {
            alg = TPM_ALG_SYMCIPHER;
            bAIK = 0;
        }
        else if (XSTRCMP(argv[argc-1], "-keyedhash") == 0) {
            alg = TPM_ALG_KEYEDHASH;
            bAIK = 0;
        }
#ifdef WOLFTPM_MLDSA
        else if (XSTRCMP(argv[argc-1], "-mldsa") == 0 ||
                 XSTRNCMP(argv[argc-1], "-mldsa=",
                     XSTRLEN("-mldsa=")) == 0) {
            const char* optVal = (argv[argc-1][6] == '=') ?
                argv[argc-1] + 7 : "";
            if (mldsaParamSet(optVal, &mldsaPs) != TPM_RC_SUCCESS) {
                usage();
                return 0;
            }
            alg = TPM_ALG_MLDSA;
            bAIK = 0;
        }
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_HASH_MLDSA
        else if (XSTRCMP(argv[argc-1], "-hash_mldsa") == 0 ||
                 XSTRNCMP(argv[argc-1], "-hash_mldsa=",
                     XSTRLEN("-hash_mldsa=")) == 0) {
            const char* optVal = (argv[argc-1][11] == '=') ?
                argv[argc-1] + 12 : "";
            if (mldsaParamSet(optVal, &mldsaPs) != TPM_RC_SUCCESS) {
                usage();
                return 0;
            }
            alg = TPM_ALG_HASH_MLDSA;
            bAIK = 0;
        }
#endif /* WOLFTPM_HASH_MLDSA */
#ifdef WOLFTPM_MLKEM
        else if (XSTRCMP(argv[argc-1], "-mlkem") == 0 ||
                 XSTRNCMP(argv[argc-1], "-mlkem=",
                     XSTRLEN("-mlkem=")) == 0) {
            const char* optVal = (argv[argc-1][6] == '=') ?
                argv[argc-1] + 7 : "";
            if (mlkemParamSet(optVal, &mlkemPs) != TPM_RC_SUCCESS) {
                usage();
                return 0;
            }
            alg = TPM_ALG_MLKEM;
            bAIK = 0;
        }
#endif /* WOLFTPM_MLKEM */
        else if (XSTRCMP(argv[argc-1], "-t") == 0) {
            bAIK = 0;
        }
        else if (XSTRCMP(argv[argc-1], "-eh") == 0) {
            endorseKey = 1;
        }
        else if (XSTRCMP(argv[argc-1], "-pem") == 0) {
            pemFiles = 1;
        }
        else if (XSTRCMP(argv[argc-1], "-aes") == 0) {
            paramEncAlg = TPM_ALG_CFB;
        }
        else if (XSTRCMP(argv[argc-1], "-xor") == 0) {
            paramEncAlg = TPM_ALG_XOR;
        }
#if defined(WOLFTPM_MLKEM) || defined(WOLFTPM_MLDSA)
        else if (XSTRNCMP(argv[argc-1], "-paramkey=",
                     XSTRLEN("-paramkey=")) == 0) {
            /* PQC key for the param-enc session, e.g. "mlkem=768"/"mldsa=65" */
            const char* pkVal = argv[argc-1] + XSTRLEN("-paramkey=");
            if (parsePqcParamSet(pkVal, &pqcParamEncAlg, &pqcParamSet) != 1) {
                printf("Invalid -paramkey value: %s\n", pkVal);
                usage();
                return 0;
            }
        }
#endif
        else if (XSTRNCMP(argv[argc-1], "-unique=", XSTRLEN("-unique=")) == 0) {
            uniqueStr = argv[argc-1] + XSTRLEN("-unique=");
        }
        else if (XSTRNCMP(argv[argc-1], "-auth=", XSTRLEN("-auth=")) == 0) {
            authStr = argv[argc-1] + XSTRLEN("-auth=");
            if (XSTRLEN(authStr) > sizeof(auth.buffer)) {
                printf("-auth value too long (max %zu)\n",
                    sizeof(auth.buffer));
                usage();
                return 0;
            }
        }
        else if (argv[argc-1][0] != '-') {
            outputFile = argv[argc-1];
        }
        else {
            printf("Warning: Unrecognized option: %s\n", argv[argc-1]);
        }

        argc--;
    }

    XMEMSET(&endorse, 0, sizeof(endorse));
    XMEMSET(&storage, 0, sizeof(storage));
    XMEMSET(&aesKey, 0, sizeof(aesKey));
    XMEMSET(&newKeyBlob, 0, sizeof(newKeyBlob));
    XMEMSET(&primaryBlob, 0, sizeof(primaryBlob));
    XMEMSET(&tpmSession, 0, sizeof(tpmSession));
    XMEMSET(&paramEncSession, 0, sizeof(paramEncSession));
    XMEMSET(&auth, 0, sizeof(auth));
#if defined(WOLFTPM_MLKEM) || defined(WOLFTPM_MLDSA)
    XMEMSET(&pqcKey, 0, sizeof(pqcKey));
#endif

    /* Only use the ECC SRK for ECC child keys; RSA, SYMCIPHER, KEYEDHASH
     * all stay on the RSA SRK so that keyload/seal can round-trip them. */
    if (alg == TPM_ALG_ECC)
        srkAlg = TPM_ALG_ECC;
    if (alg == TPM_ALG_SYMCIPHER) {
        rc = symChoice(symMode, &algSym, &keyBits);
        if (rc != TPM_RC_SUCCESS) {
            usage();
            return 0;
        }
    }

#if defined(WOLFTPM_MLKEM) || defined(WOLFTPM_MLDSA)
    /* A PQC param-enc key only supplies the salt/bind material; a symmetric
     * session cipher is still required. Default to AES-CFB if none given. */
    if (pqcParamEncAlg != TPM_ALG_NULL && paramEncAlg == TPM_ALG_NULL) {
        paramEncAlg = TPM_ALG_CFB;
        printf("PQC param-enc key selected; defaulting session cipher to "
            "AES-CFB.\n");
    }
#endif

    printf("TPM2.0 Key generation example\n");
    printf("\tKey Blob: %s\n", outputFile);
    printf("\tAlgorithm: %s\n", TPM2_GetAlgName(alg));
    if (alg == TPM_ALG_SYMCIPHER) {
        printf("\t\t %s mode, %d keybits\n", symMode, keyBits);
    }
    printf("\tTemplate: %s\n", bAIK ? "AIK" : "Default");
    printf("\tSRK: %s\n", TPM2_GetAlgName(srkAlg));
    printf("\tUse Parameter Encryption: %s\n", TPM2_GetAlgName(paramEncAlg));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, userCtx);
    if (rc != TPM_RC_SUCCESS) {
        printf("\nwolfTPM2_Init failed\n");
        goto exit;
    }

    if (endorseKey) {
        /* endorsement key (EK) */
        rc = wolfTPM2_CreateEK(&dev, &endorse, srkAlg);
        endorse.handle.policyAuth = 1; /* EK requires Policy auth, not Password */
        pubFilename = ekPubFile;
        primary = &endorse;
    }
    else {
        /* storage root key (SRK) */
        rc = getPrimaryStoragekey(&dev, &storage, srkAlg);
        pubFilename = srkPubFile;
        primary = &storage;
    }
    if (rc != 0) goto exit;

    if (paramEncAlg != TPM_ALG_NULL) {
        WOLFTPM2_KEY* bindKey = primary;
    #ifndef HAVE_ECC
        if (srkAlg == TPM_ALG_ECC)
            bindKey = NULL; /* cannot bind to key without ECC enabled */
    #endif
    #ifdef NO_RSA
        if (srkAlg == TPM_ALG_RSA)
            bindKey = NULL; /* cannot bind to key without RSA enabled */
    #endif
    #if defined(WOLFTPM_MLKEM) || defined(WOLFTPM_MLDSA)
        if (pqcParamEncAlg != TPM_ALG_NULL) {
            /* Use a PQC primary as the param-enc session key: ML-KEM salt
             * or ML-DSA bind. This replaces the salted-to-SRK session. */
            rc = getPrimaryParamEncKey(&dev, &paramEncSession, &pqcKey,
                pqcParamEncAlg, pqcParamSet, paramEncAlg);
        }
        else
    #endif
        {
            /* Start an authenticated session (salted / unbound) with parameter encryption */
            rc = wolfTPM2_StartSession(&dev, &paramEncSession, bindKey, NULL,
                TPM_SE_HMAC, paramEncAlg);
        }
        if (rc != 0) goto exit;
        printf("HMAC Session: Handle 0x%x\n",
            (word32)paramEncSession.handle.hndl);

        /* set session for authorization of the primary key */
        rc = wolfTPM2_SetAuthSession(&dev, 1, &paramEncSession,
            (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
             TPMA_SESSION_continueSession));
        if (rc != 0) goto exit;
    }

    if (endorseKey) {
        /* Endorsement Key requires authorization with Policy */
        rc = wolfTPM2_CreateAuthSession_EkPolicy(&dev, &tpmSession);
        if (rc != 0) goto exit;
        printf("EK Policy Session: Handle 0x%x\n",
            (word32)tpmSession.handle.hndl);

        /* Set the created Policy Session for use in next operation */
        rc = wolfTPM2_SetAuthSession(&dev, 0, &tpmSession, 0);
        if (rc != 0) goto exit;
    }

    /* Create new key */
    if (bAIK) {
        if (alg == TPM_ALG_RSA) {
            printf("RSA AIK template\n");
            rc = wolfTPM2_GetKeyTemplate_RSA_AIK(&publicTemplate);
        }
        else if (alg == TPM_ALG_ECC) {
            printf("ECC AIK template\n");
            rc = wolfTPM2_GetKeyTemplate_ECC_AIK(&publicTemplate);
        }
        else if (alg == TPM_ALG_SYMCIPHER || alg == TPM_ALG_KEYEDHASH) {
            printf("AIK are expected to be RSA or ECC only, "
                "not symmetric or keyedhash keys.\n");
            rc = BAD_FUNC_ARG;
        }
#if defined(WOLFTPM_MLDSA) || defined(WOLFTPM_MLKEM)
        else if (alg == TPM_ALG_MLDSA || alg == TPM_ALG_HASH_MLDSA ||
                 alg == TPM_ALG_MLKEM) {
            printf("AIK template is RSA or ECC only; PQC keys use their "
                "own template (pass -t to skip AIK).\n");
            rc = BAD_FUNC_ARG;
        }
#endif
        else {
            rc = BAD_FUNC_ARG;
        }
        if (rc != 0) goto exit;

        /* set session for authorization key */
        if (authStr != NULL) {
            /* Use provided custom auth */
            auth.size = (int)XSTRLEN(authStr);
            XMEMCPY(auth.buffer, authStr, auth.size);
        }
        else {
            auth.size = (int)sizeof(gAiKeyAuth)-1;
            XMEMCPY(auth.buffer, gAiKeyAuth, auth.size);
        }
    }
    else {
        if (alg == TPM_ALG_RSA) {
            printf("RSA template\n");
            rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
                     TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
                     TPMA_OBJECT_decrypt | TPMA_OBJECT_sign | TPMA_OBJECT_noDA);
        }
        else if (alg == TPM_ALG_ECC) {
            printf("ECC template\n");
            rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
                     TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
                     TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
                     TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
        }
        else if (alg == TPM_ALG_SYMCIPHER) {
            printf("Symmetric template\n");
            rc = wolfTPM2_GetKeyTemplate_Symmetric(&publicTemplate, keyBits,
                    algSym, YES, YES);
        }
        else if (alg == TPM_ALG_KEYEDHASH) {
            printf("Keyed Hash template\n");
            rc = wolfTPM2_GetKeyTemplate_KeyedHash(&publicTemplate,
                TPM_ALG_SHA256, YES, NO);
            publicTemplate.objectAttributes |= TPMA_OBJECT_sensitiveDataOrigin;
        }
#ifdef WOLFTPM_MLDSA
        else if (alg == TPM_ALG_MLDSA) {
            printf("ML-DSA template (parameter set %u)\n",
                (unsigned)mldsaPs);
            rc = wolfTPM2_GetKeyTemplate_MLDSA(&publicTemplate,
                TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM |
                TPMA_OBJECT_fixedParent | TPMA_OBJECT_sensitiveDataOrigin |
                TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA,
                mldsaPs, 0 /* allowExternalMu - TPM_RC_EXT_MU at create
                            * per Part 2 Sec.12.2.3.6 when SET on a TPM
                            * without mu-direct sign support */);
        }
#endif /* WOLFTPM_MLDSA */
#ifdef WOLFTPM_HASH_MLDSA
        else if (alg == TPM_ALG_HASH_MLDSA) {
#ifndef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
            /* FIPS 204 Sec.5.4: pre-hash must match the set's strength */
            if (mldsaPs == TPM_MLDSA_87)
                mldsaPreHash = TPM_ALG_SHA512;
            else if (mldsaPs == TPM_MLDSA_65)
                mldsaPreHash = TPM_ALG_SHA384;
#endif
            printf("Hash-ML-DSA template (parameter set %u, pre-hash %s)\n",
                (unsigned)mldsaPs, TPM2_GetAlgName(mldsaPreHash));
            rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(&publicTemplate,
                TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM |
                TPMA_OBJECT_fixedParent | TPMA_OBJECT_sensitiveDataOrigin |
                TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA,
                mldsaPs, mldsaPreHash);
        }
#endif /* WOLFTPM_HASH_MLDSA */
#ifdef WOLFTPM_MLKEM
        else if (alg == TPM_ALG_MLKEM) {
            printf("ML-KEM template (parameter set %u)\n",
                (unsigned)mlkemPs);
            rc = wolfTPM2_GetKeyTemplate_MLKEM(&publicTemplate,
                TPMA_OBJECT_decrypt | TPMA_OBJECT_fixedTPM |
                TPMA_OBJECT_fixedParent | TPMA_OBJECT_sensitiveDataOrigin |
                TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA,
                mlkemPs);
        }
#endif /* WOLFTPM_MLKEM */
        else {
            rc = BAD_FUNC_ARG;
        }

        /* set session for authorization key */
        if (authStr != NULL) {
            /* Use provided custom auth key */
            auth.size = (int)XSTRLEN(authStr);
            XMEMCPY(auth.buffer, authStr, auth.size);
        }
        else {
            auth.size = (int)sizeof(gKeyAuth)-1;
            XMEMCPY(auth.buffer, gKeyAuth, auth.size);
        }
    }
    if (rc != 0) goto exit;

    /* optionally set a unique field */
    if (uniqueStr != NULL) {
        rc = wolfTPM2_SetKeyTemplate_Unique(&publicTemplate, (byte*)uniqueStr,
            (int)XSTRLEN(uniqueStr));
        if (rc != 0) goto exit;
    }

    printf("Creating new %s key...\n", TPM2_GetAlgName(alg));

    rc = wolfTPM2_CreateKey(&dev, &newKeyBlob, &primary->handle,
                            &publicTemplate, auth.buffer, auth.size);
#ifdef WOLFTPM_HASH_MLDSA
    if (alg == TPM_ALG_HASH_MLDSA && rc > 0 &&
            (rc & (RC_FMT1 | 0x3F)) == TPM_RC_HASH) {
        printf("Skipping: %s pre-hash not supported by this TPM\n",
            TPM2_GetAlgName(mldsaPreHash));
        rc = KEYGEN_RC_SKIP;
        goto exit;
    }
#endif
    if (rc != TPM_RC_SUCCESS) {
        printf("wolfTPM2_CreateKey failed\n");
        goto exit;
    }
    if (endorseKey) {
        /* Endorsement policy session is closed after use, so start another */
        rc = wolfTPM2_CreateAuthSession_EkPolicy(&dev, &tpmSession);
        if (rc == 0) {
            rc = wolfTPM2_SetAuthSession(&dev, 0, &tpmSession, 0);
        }
        if (rc != 0) goto exit;
    }
    rc = wolfTPM2_LoadKey(&dev, &newKeyBlob, &primary->handle);
    if (rc != TPM_RC_SUCCESS) {
        printf("wolfTPM2_LoadKey failed\n");
        goto exit;
    }
    if (endorseKey) {
        /* The policy session is closed after use.
         * Reset handle, so we don't try and free it */
        tpmSession.handle.hndl = TPM_RH_NULL;
    }

    printf("New key created and loaded (pub %d, priv %d bytes)\n",
        newKeyBlob.pub.size, newKeyBlob.priv.size);

    /* Save key as encrypted blob to the disk */
#if !defined(NO_FILESYSTEM) && !defined(NO_WRITE_TEMP_FILES)
    rc = writeKeyBlob(outputFile, &newKeyBlob);
    /* Generate key artifacts needed for remote attestation */
    if (rc == 0 && bAIK) {
        /* Store primary public key */
        XMEMCPY(&primaryBlob.pub, &primary->pub, sizeof(primaryBlob.pub));
        rc = writeKeyBlob(pubFilename, &primaryBlob);

        /* Write AK's Name digest */
        if (rc == 0) {
            rc = writeBin(nameFile, (byte*)&newKeyBlob.handle.name,
                sizeof(newKeyBlob.handle.name));
        }
        if (rc == 0) {
            printf("Wrote AK Name digest\n");
        }
    }
    if (rc != TPM_RC_SUCCESS) goto exit;
#else
    if (alg == TPM_ALG_SYMCIPHER) {
        printf("The Public Part of a symmetric key contains only meta data\n");
    }
    printf("Key Public Blob %d\n", newKeyBlob.pub.size);
    TPM2_PrintBin((const byte*)&newKeyBlob.pub.publicArea, newKeyBlob.pub.size);
    printf("Key Private Blob %d\n", newKeyBlob.priv.size);
    TPM2_PrintBin(newKeyBlob.priv.buffer, newKeyBlob.priv.size);
#endif

    /* Save EK public key as PEM format file to the disk */
#if !defined(NO_FILESYSTEM) && !defined(NO_WRITE_TEMP_FILES) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_ASN)
    if (pemFiles) {
        byte pem[KEYGEN_MAX_PUB_PEM_SZ];
        word32 pemSz;

        pemFilename = (endorseKey) ? pemFileEk : pemFileSrk;
        pemSz = (word32)sizeof(pem);
        rc = wolfTPM2_ExportPublicKeyBuffer(&dev, primary,
            ENCODING_TYPE_PEM, pem, &pemSz);
        if (rc == 0) {
            rc = writeBin(pemFilename, pem, pemSz);
        }
        if (rc != 0) goto exit;

        pemFilename = (bAIK) ? pemFileAk : pemFileKey;
        pemSz = (word32)sizeof(pem);
        rc = wolfTPM2_ExportPublicKeyBuffer(&dev, (WOLFTPM2_KEY*)&newKeyBlob,
            ENCODING_TYPE_PEM, pem, &pemSz);
        if (rc == 0) {
            rc = writeBin(pemFilename, pem, pemSz);
        }
        wolfTPM2_UnloadHandle(&dev, &newKeyBlob.handle);

    #if 0
        /* example for loading public pem to TPM */
        rc = wolfTPM2_RsaKey_PubPemToTpm(&dev, (WOLFTPM2_KEY*)&newKeyBlob, pem, pemSz);
        printf("wolfTPM2_RsaKey_PubPemToTpm rc=%d\n", rc);
        rc = 0;
    #endif
    }
#else
    (void)pemFiles;
    (void)pubFilename;
    printf("Unable to store EK pub as PEM file. Lack of file support\n");
#endif

exit:

    if (rc != 0 && rc != KEYGEN_RC_SKIP) {
        printf("\nFailure 0x%x: %s\n\n", rc, wolfTPM2_GetRCString(rc));
    }

    /* Close handles */
    if (primary != NULL)
        wolfTPM2_UnloadHandle(&dev, &primary->handle);
    wolfTPM2_UnloadHandle(&dev, &newKeyBlob.handle);
    wolfTPM2_UnloadHandle(&dev, &tpmSession.handle);
    wolfTPM2_UnloadHandle(&dev, &paramEncSession.handle);
#if defined(WOLFTPM_MLKEM) || defined(WOLFTPM_MLDSA)
    wolfTPM2_UnloadHandle(&dev, &pqcKey.handle);
#endif

    wolfTPM2_Cleanup(&dev);
    return rc;
}

/******************************************************************************/
/* --- END TPM Keygen Example -- */
/******************************************************************************/
#endif /* !WOLFTPM2_NO_WRAPPER */

#ifndef NO_MAIN_DRIVER
int main(int argc, char *argv[])
{
    int rc = NOT_COMPILED_IN;

#ifndef WOLFTPM2_NO_WRAPPER
    rc = TPM2_Keygen_Example(NULL, argc, argv);
#else
    printf("KeyGen code not compiled in\n");
    (void)argc;
    (void)argv;
#endif

    return rc;
}
#endif
