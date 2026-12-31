/* unit_tests.c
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

/* wolfTPM 2.0 unit tests */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

/* tpm2_asn.h otherwise redefines TPM_RC_VALUE as an ASN error */
#ifndef WOLFTPM_NO_DEPRECATED_ASN_RC
    #define WOLFTPM_NO_DEPRECATED_ASN_RC
#endif

#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_wrap.h>
#include <wolftpm/tpm2_param_enc.h>
#include <wolftpm/tpm2_packet.h>
#include <wolftpm/tpm12.h>
#include <wolftpm/tpm2_asn.h>
#include <wolftpm/tpm2_swtpm.h>
#include <wolftpm/tpm2_tis.h>
#include <wolftpm/tpm2_spdm.h>
#if defined(WOLFTPM_MLDSA_SIGN) && !defined(WOLFTPM2_NO_WOLFCRYPT)
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif

#include <hal/tpm_io.h>
#include <examples/tpm_test.h>
#include <examples/tpm_test_keys.h>
#include <examples/wrap/wrap_test.h>
#include <examples/firmware/st33_blob0.h>

#include <stdio.h>
#if defined(__linux__) || defined(__APPLE__) || defined(__unix__)
#include <fcntl.h>
#endif
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_LINUX_DEV_AUTODETECT)
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#ifdef WOLFTPM_SPDM
#include <stdlib.h>
#endif

/* Test Fail Helpers */
#ifndef NO_ABORT
    #ifndef XABORT
    #include <stdlib.h>
    #define XABORT() abort()
    #endif
#else
    #undef  XABORT
    #define XABORT()
#endif

#define Fail(description, result) do {                                         \
    printf("\nERROR - %s line %d failed with:", __FILE__, __LINE__);           \
    printf("\n    expected: "); printf description;                            \
    printf("\n    result:   "); printf result; printf("\n\n");                 \
    fflush(stdout);                                                            \
    XABORT();                                                                  \
} while(0)
#define Assert(test, description, result) if (!(test)) Fail(description, result)
#define AssertTrue(x)    Assert( (x), ("%s is true",     #x), (#x " => FALSE"))
#define AssertFalse(x)   Assert(!(x), ("%s is false",    #x), (#x " => TRUE"))
#define AssertNotNull(x) Assert( (x), ("%s is not null", #x), (#x " => NULL"))
#define AssertNull(x) do {                                                     \
    void* _x = (void *) (x);                                                   \
    Assert(!_x, ("%s is null", #x), (#x " => %p", _x));                        \
} while(0)
#define AssertInt(x, y, op, er) do {                                           \
    int _x = (int)x;                                                           \
    int _y = (int)y;                                                           \
    Assert(_x op _y, ("%s " #op " %s", #x, #y), ("%d(0x%x) " #er " %d(0x%x)",  \
    _x, _x, _y, _y)); \
} while(0)
#define AssertIntEQ(x, y) AssertInt(x, y, ==, !=)
#define AssertIntNE(x, y) AssertInt(x, y, !=, ==)
#define AssertIntGT(x, y) AssertInt(x, y,  >, <=)
#define AssertIntLT(x, y) AssertInt(x, y,  <, >=)
#define AssertIntGE(x, y) AssertInt(x, y, >=,  <)
#define AssertIntLE(x, y) AssertInt(x, y, <=,  >)
#define AssertStr(x, y, op, er) do {                                           \
    const char* _x = x;                                                        \
    const char* _y = y;                                                        \
    int   _z = (_x && _y) ? strcmp(_x, _y) : -1;                               \
    Assert(_z op 0, ("%s " #op " %s", #x, #y),                                 \
                                            ("\"%s\" " #er " \"%s\"", _x, _y));\
} while(0)
#define AssertStrEQ(x, y) AssertStr(x, y, ==, !=)
#define AssertStrNE(x, y) AssertStr(x, y, !=, ==)
#define AssertStrGT(x, y) AssertStr(x, y,  >, <=)
#define AssertStrLT(x, y) AssertStr(x, y,  <, >=)
#define AssertStrGE(x, y) AssertStr(x, y, >=,  <)
#define AssertStrLE(x, y) AssertStr(x, y, <=,  >)

/* A v1.85 key creation failed on a TPM that does not list alg */
#define TEST_V185_UNSUPPORTED(rc, alg) ((rc) != 0 && !test_alg_supported(alg))

#ifndef WOLFTPM2_NO_WRAPPER

#if (defined(WOLFTPM_MLDSA_SIGN) && defined(WOLFTPM_MLDSA_VERIFY) && \
     defined(WOLFTPM_MLKEM_ENCAP) && defined(WOLFTPM_MLKEM_DECAP)) || \
    (defined(WOLFTPM_MLKEM_ENCAP) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
     (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
      defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))) || \
    (defined(WOLFTPM_CRYPTOCB) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
     defined(WOLFTPM_MLDSA_SIGN))
/* Returns 1 if the connected TPM advertises alg in its TPM_CAP_ALGS list */
static int test_alg_supported(TPM_ALG_ID alg)
{
    GetCapability_In in;
    GetCapability_Out out;
    TPML_ALG_PROPERTY* algs;
    word32 i;

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_ALGS;
    in.property = TPM_ALG_FIRST;
    in.propertyCount = MAX_CAP_ALGS;
    if (TPM2_GetCapability(&in, &out) != TPM_RC_SUCCESS)
        return 0;

    algs = &out.capabilityData.data.algorithms;
    for (i = 0; i < algs->count; i++) {
        if (algs->algProperties[i].alg == alg)
            return 1;
    }
    return 0;
}
#endif

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    !defined(WOLFTPM2_NO_ASN)
/* Query TPM_CAP_ALGS to see if a given algorithm is supported.
 * Returns 1 if supported, 0 otherwise. Used to skip test iterations on TPMs
 * that don't implement a given hash (e.g. Nuvoton NPCT75x lacks SHA512).
 * Guarded by the same ifdef as its only caller (test_wolfTPM2_EccSignVerifyDig)
 * so non-ECC builds don't trip -Werror=unused-function. */
static int test_tpm_alg_supported(TPM_ALG_ID alg)
{
    GetCapability_In  in;
    GetCapability_Out out;
    word32 i;

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability    = TPM_CAP_ALGS;
    in.property      = alg;
    in.propertyCount = 1;
    if (TPM2_GetCapability(&in, &out) != TPM_RC_SUCCESS) {
        return 1; /* On error, assume supported and let the real call fail */
    }
    for (i = 0; i < out.capabilityData.data.algorithms.count; i++) {
        if (out.capabilityData.data.algorithms.algProperties[i].alg == alg) {
            return 1;
        }
    }
    return 0;
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT && HAVE_ECC && !WOLFTPM2_NO_ASN */

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG) && \
    !defined(NO_GETENV)
static int TestWolfTPM2_HasResponderPin(void)
{
    const char* keyHex = getenv("SPDM_RESPONDER_PUBKEY");

    return keyHex != NULL && keyHex[0] != '\0';
}

static int TestWolfTPM2_InitConfigured(WOLFTPM2_DEV* dev,
    TPM2HalIoCb ioCb, void* userCtx)
{
    const char* keyHex = getenv("SPDM_RESPONDER_PUBKEY");
    const char* vendor = getenv("SPDM_IDENTITY_VENDOR");
    byte key[WOLFSPDM_ECC_POINT_SIZE];
    WOLFSPDM_MODE mode = WOLFSPDM_MODE_AUTO;
    int keySz;

    if (keyHex == NULL || keyHex[0] == '\0') {
        return wolfTPM2_Init(dev, ioCb, userCtx);
    }
    if (XSTRLEN(keyHex) != sizeof(key) * 2U) {
        return BAD_FUNC_ARG;
    }
    keySz = hexToByte(keyHex, key, (unsigned long)XSTRLEN(keyHex));
    if (keySz != (int)sizeof(key)) {
        return BAD_FUNC_ARG;
    }
    if (vendor != NULL && XSTRCMP(vendor, "nuvoton") == 0) {
        mode = WOLFSPDM_MODE_NUVOTON;
    }
    else if (vendor != NULL && XSTRCMP(vendor, "nations") == 0) {
        mode = WOLFSPDM_MODE_NATIONS;
    }
    else if (vendor != NULL && (XSTRCMP(vendor, "infineon") == 0 ||
            XSTRCMP(vendor, "slb9678") == 0)) {
        /* Both spellings, as spdm_ctrl's --vendor= takes them. */
        mode = WOLFSPDM_MODE_TCG;
    }
    else if (vendor != NULL && vendor[0] != '\0') {
        return BAD_FUNC_ARG;
    }
    return wolfTPM2_InitWithSpdmKey_ex(dev, ioCb, userCtx, key,
        (word32)sizeof(key), mode);
}
#else
static int TestWolfTPM2_HasResponderPin(void)
{
    return 0;
}

static int TestWolfTPM2_InitConfigured(WOLFTPM2_DEV* dev,
    TPM2HalIoCb ioCb, void* userCtx)
{
    return wolfTPM2_Init(dev, ioCb, userCtx);
}
#endif

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
static void test_wolfTPM2_SpdmModeFromDidVid(void)
{
    WOLFSPDM_MODE mode;
    int rc;

#ifdef WOLFSPDM_NUVOTON
    mode = WOLFSPDM_MODE_AUTO;
    rc = wolfTPM2_SpdmModeFromDidVid(
        0x12340000U | TPM_VENDOR_NUVOTON, &mode);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(mode, WOLFSPDM_MODE_NUVOTON);

#endif
#ifdef WOLFSPDM_NATIONS
    mode = WOLFSPDM_MODE_AUTO;
    rc = wolfTPM2_SpdmModeFromDidVid(
        0x56780000U | TPM_VENDOR_NATIONTECH, &mode);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(mode, WOLFSPDM_MODE_NATIONS);

#endif
#ifdef WOLFSPDM_INFINEON
    rc = wolfTPM2_SpdmModeFromDidVid(
        0x56780000U | TPM_VENDOR_INFINEON, &mode);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(mode, WOLFSPDM_MODE_TCG);
#endif
    mode = WOLFSPDM_MODE_NUVOTON;
    rc = wolfTPM2_SpdmModeFromDidVid(0x12345678U, &mode);
    AssertIntEQ(rc, WOLFSPDM_E_BAD_STATE);
    AssertIntEQ(mode, WOLFSPDM_MODE_AUTO);
    AssertIntEQ(wolfTPM2_SpdmModeFromDidVid(0, NULL), BAD_FUNC_ARG);

    printf("Test TPM Wrapper: %-40s Passed\n", "SPDM DID/VID mode:");
}
#endif

#ifdef WOLFTPM_SPDM
static void test_wolfTPM2_PolicyTransportSPDM_live(WOLFTPM2_DEV* dev);
#endif

#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_PSK) && \
    !defined(NO_GETENV)
static void test_wolfTPM2_InitWithSpdmPsk_success(void)
{
    const char* pskHex = getenv("WOLFTPM_TEST_SPDM_PSK");
    byte psk[128];
    size_t hexSz;
    int pskSz;
    int rc;
    WOLFTPM2_DEV dev;

    if (pskHex == NULL || pskHex[0] == '\0') {
        return;
    }

    hexSz = XSTRLEN(pskHex);
    AssertTrue((hexSz & 1U) == 0U);
    AssertTrue(hexSz <= sizeof(psk) * 2U);
    if ((hexSz & 1U) != 0U || hexSz > sizeof(psk) * 2U) {
        return;
    }
    pskSz = hexToByte(pskHex, psk, (unsigned long)hexSz);
    AssertIntGT(pskSz, 0);
    if (pskSz <= 0) {
        wc_ForceZero(psk, sizeof(psk));
        return;
    }

    rc = wolfTPM2_InitWithSpdmPsk(&dev, TPM2_IoCb, NULL, psk,
        (word32)pskSz, NULL, 0);
    wc_ForceZero(psk, sizeof(psk));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(wolfTPM2_SpdmIsConnected(&dev), 1);
    AssertIntNE(wolfTPM2_SpdmGetSessionId(&dev), 0);
    test_wolfTPM2_PolicyTransportSPDM_live(&dev);
    AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);
    AssertNull(dev.spdmCtx);
}
#endif

#ifdef WOLFTPM_SPDM
/* Format-1 TPM_RC_VALUE carries parameter bits; Nuvoton answers 0x1c4 */
static int spdm_cap_unsupported(int rc)
{
    return (rc > 0 && (rc & RC_MAX_FMT1) == TPM_RC_VALUE) ||
        WOLFTPM_IS_COMMAND_UNAVAILABLE(rc);
}

static void test_wolfTPM2_PolicyTransportSPDMMake(void)
{
    /* SHA-256 of (zeros[32] || 0x000001A1 || scKeyNameHash), scKeyNameHash =
     * SHA-256(reqSz || req || tpmSz || tpm) or absent when both are empty */
    static const byte noNames[TPM_SHA256_DIGEST_SIZE] = {
        0xf9,0x63,0xdc,0x07,0x41,0x29,0x97,0x27,0x0c,0xb4,0x3f,0xf9,0x3f,0x56,0xd3,0x58,
        0x61,0xe1,0xc9,0x5c,0x3c,0x5d,0x07,0xc7,0x33,0x9b,0x5c,0xf5,0xbb,0xa1,0x58,0x2d
    };
    static const byte bothNames[TPM_SHA256_DIGEST_SIZE] = {
        0x95,0x2f,0x41,0x84,0xb8,0x29,0x2a,0x66,0xa4,0x5e,0xb6,0x61,0xb9,0xfd,0xad,0x4c,
        0x6d,0x7e,0x49,0x0a,0xe7,0x4b,0x0b,0x7c,0x0b,0x7f,0x12,0x54,0x1c,0x9d,0x4d,0x95
    };
    static const byte reqOnly[TPM_SHA256_DIGEST_SIZE] = {
        0x1b,0x94,0xc1,0xb4,0x82,0x5a,0x35,0xd5,0x08,0x7e,0x75,0xba,0x0e,0xee,0x72,0xf8,
        0xef,0xff,0x32,0xf1,0xc9,0x86,0x0c,0xbf,0xec,0x51,0x84,0x28,0xbd,0xc0,0x56,0x3c
    };
    int rc;
    TPM2B_NAME reqName;
    TPM2B_NAME tpmName;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    word32 digestSz;

    XMEMSET(&reqName, 0, sizeof(reqName));
    XMEMSET(&tpmName, 0, sizeof(tpmName));
    reqName.size = 2 + TPM_SHA256_DIGEST_SIZE;
    reqName.name[0] = 0x00; reqName.name[1] = TPM_ALG_SHA256;
    XMEMSET(reqName.name + 2, 0x11, TPM_SHA256_DIGEST_SIZE);
    tpmName.size = 2 + TPM_SHA256_DIGEST_SIZE;
    tpmName.name[0] = 0x00; tpmName.name[1] = TPM_ALG_SHA256;
    XMEMSET(tpmName.name + 2, 0x22, TPM_SHA256_DIGEST_SIZE);

    XMEMSET(digest, 0, sizeof(digest));
    digestSz = 0;
    rc = wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, NULL, NULL,
        digest, &digestSz);
    AssertIntEQ(rc, BUFFER_E);

    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, NULL, NULL,
        NULL, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, NULL, NULL,
        digest, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_NULL, NULL, NULL,
        digest, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    XMEMSET(digest, 0, sizeof(digest));
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, NULL, NULL,
        digest, &digestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(digestSz, TPM_SHA256_DIGEST_SIZE);
    AssertIntEQ(XMEMCMP(digest, noNames, sizeof(noNames)), 0);

    XMEMSET(digest, 0, sizeof(digest));
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, &reqName, &tpmName,
        digest, &digestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(digest, bothNames, sizeof(bothNames)), 0);

    XMEMSET(digest, 0, sizeof(digest));
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, &reqName, NULL,
        digest, &digestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(digest, reqOnly, sizeof(reqOnly)), 0);

    /* Malformed names the TPM would reject must also be rejected offline */
    digestSz = (word32)sizeof(digest);
    reqName.size = 1; /* too short for a nameAlg */
    AssertIntEQ(wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, &reqName,
        NULL, digest, &digestSz), BAD_FUNC_ARG);
    reqName.size = 2 + TPM_SHA256_DIGEST_SIZE;
    reqName.name[0] = 0x00; reqName.name[1] = 0x99; /* unsupported nameAlg */
    AssertIntEQ(wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, &reqName,
        NULL, digest, &digestSz), BAD_FUNC_ARG);
    reqName.name[1] = TPM_ALG_SHA256;
    reqName.size = 2 + TPM_SHA256_DIGEST_SIZE - 1; /* digest length mismatch */
    AssertIntEQ(wolfTPM2_PolicyTransportSPDMMake(TPM_ALG_SHA256, &reqName,
        NULL, digest, &digestSz), BAD_FUNC_ARG);

    /* Wrapper NULL handling */
    rc = wolfTPM2_PolicyTransportSPDM(NULL, 0, NULL, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_GetCapability_SPDMSessionInfo(NULL, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_PolicyTransportSPDM(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    AssertIntEQ(spdm_cap_unsupported(TPM_RC_VALUE), 1);
    AssertIntEQ(spdm_cap_unsupported(TPM_RC_VALUE | TPM_RC_P | TPM_RC_1), 1);
    AssertIntEQ(spdm_cap_unsupported(TPM_RC_COMMAND_CODE), 1);
    AssertIntEQ(spdm_cap_unsupported(TPM_RC_SIZE | TPM_RC_P | TPM_RC_1), 0);
    AssertIntEQ(spdm_cap_unsupported(TPM_RC_SUCCESS), 0);
    AssertIntEQ(spdm_cap_unsupported(BAD_FUNC_ARG), 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "PolicyTransportSPDM make:");
}

/* Inside a live SPDM session the TPM reports the session's key names and
 * extends a policy exactly as the offline helper predicts. */
static void test_wolfTPM2_PolicyTransportSPDM_live(WOLFTPM2_DEV* dev)
{
    int rc;
    TPML_SPDM_SESSION_INFO info;
    TPMS_SPDM_SESSION_INFO* si;
    WOLFTPM2_SESSION session;
    byte expected[TPM_MAX_DIGEST_SIZE];
    word32 expectedSz;
    byte actual[TPM_MAX_DIGEST_SIZE];
    word32 actualSz;

    AssertIntEQ(wolfTPM2_SpdmIsConnected(dev), 1);

    XMEMSET(&info, 0, sizeof(info));
    rc = wolfTPM2_GetCapability_SPDMSessionInfo(dev, &info);
    /* PolicyTransportSPDM and its capability are optional (TPM 2.0 v1.84).
     * A connected SPDM TPM that does not implement them is not a failure. */
    if (spdm_cap_unsupported(rc)) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "PolicyTransportSPDM live:");
        return;
    }
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(info.count, 1);
    si = &info.spdmSessionInfo[0];

    XMEMSET(&session, 0, sizeof(session));
    rc = wolfTPM2_StartSession(dev, &session, NULL, NULL, TPM_SE_TRIAL,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_PolicyTransportSPDM(dev, session.handle.hndl,
        &si->reqKeyName, &si->tpmKeyName);
    if (rc == TPM_RC_COMMAND_CODE) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "PolicyTransportSPDM live:");
        wolfTPM2_UnloadHandle(dev, &session.handle);
        return;
    }
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    actualSz = (word32)sizeof(actual);
    rc = wolfTPM2_GetPolicyDigest(dev, session.handle.hndl, actual,
        &actualSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(expected, 0, sizeof(expected));
    expectedSz = (word32)sizeof(expected);
    rc = wolfTPM2_PolicyTransportSPDMMake(session.authHash, &si->reqKeyName,
        &si->tpmKeyName, expected, &expectedSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(actualSz, expectedSz);
    AssertIntEQ(XMEMCMP(actual, expected, actualSz), 0);

    wolfTPM2_UnloadHandle(dev, &session.handle);
    printf("Test TPM Wrapper: %-40s Passed\n", "PolicyTransportSPDM live:");
}
#endif /* WOLFTPM_SPDM */

#if defined(WOLFTPM_SPDM) && defined(WOLFSPDM_INFINEON)
static void test_wolfTPM2_SpdmConnectInfineonTcg(void)
{
    WOLFTPM2_DEV dev;
    byte key[48];
    int rc;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(key, 0, sizeof(key));
    AssertIntEQ(wolfTPM2_SpdmConnectInfineonTcg(NULL, NULL, 0, NULL, 0),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_SpdmConnectInfineonTcg(&dev, NULL, 0, NULL, 0),
        BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmInit(&dev);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(wolfTPM2_SpdmConnectInfineonTcg(&dev, key, sizeof(key),
        NULL, 0), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_SpdmConnectInfineonTcg(&dev, NULL, 1, NULL, 0),
        BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmCleanup(&dev);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    printf("Test TPM Wrapper:\tSLB9678 asymmetric arguments:\tPassed\n");
}
#endif

static void test_wolfTPM2_CheckAbi(void)
{
    word32 sz[9];
    int i;

    AssertIntEQ(wolfTPM2_CheckAbi(), 0);
    for (i = 0; i < 9; i++) {
        sz[0] = (word32)sizeof(WOLFTPM2_DEV);
        sz[1] = (word32)sizeof(WOLFTPM2_KEY);
        sz[2] = (word32)sizeof(WOLFTPM2_KEYBLOB);
        sz[3] = (word32)sizeof(TPMT_SIGNATURE);
        sz[4] = (word32)sizeof(WOLFTPM2_BUFFER);
        sz[5] = (word32)sizeof(WOLFTPM2_CAPS);
        sz[6] = (word32)sizeof(TPMS_CONTEXT);
        sz[7] = (word32)(MAX_CONTEXT_SIZE);
        sz[8] = (word32)sizeof(TPML_CCA);
        sz[i]++;
        AssertIntEQ(wolfTPM2_CheckAbi_ex(sz[0], sz[1], sz[2], sz[3], sz[4],
            sz[5], sz[6], sz[7], sz[8]), BAD_FUNC_ARG);
    }
    printf("Test TPM Wrapper:\tCheck ABI:\tPassed\n");
}

static void test_wolfTPM2_Init(void)
{
    int rc;
    WOLFTPM2_DEV dev;
#ifdef WOLFTPM_LINUX_DEV
    TPM2_CTX initCtx;
#endif
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
    byte rspPubKey[WOLFSPDM_ECC_POINT_SIZE];
#endif
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_PSK)
    byte psk[32];
#endif

#ifdef WOLFTPM_LINUX_DEV
    rc = TPM2_Init_ex(&initCtx, NULL, &initCtx, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    AssertIntEQ(initCtx.fd, -1);
    AssertIntEQ(TPM2_Cleanup(&initCtx), TPM_RC_SUCCESS);
#endif
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
    XMEMSET(rspPubKey, 0xA5, sizeof(rspPubKey));
    rc = wolfTPM2_InitWithSpdmKey(NULL, TPM2_IoCb, NULL,
        rspPubKey, sizeof(rspPubKey));
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_InitWithSpdmKey(&dev, TPM2_IoCb, NULL, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_InitWithSpdmKey(&dev, TPM2_IoCb, NULL,
        rspPubKey, sizeof(rspPubKey) - 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_InitWithSpdmKey_ex(&dev, TPM2_IoCb, NULL,
        rspPubKey, sizeof(rspPubKey), (WOLFSPDM_MODE)99);
    AssertIntEQ(rc, BAD_FUNC_ARG);

#endif
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_PSK)
    XMEMSET(psk, 0x5A, sizeof(psk));
    rc = wolfTPM2_InitWithSpdmPsk(NULL, TPM2_IoCb, NULL, psk,
        sizeof(psk), NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_InitWithSpdmPsk(&dev, TPM2_IoCb, NULL, NULL, 0,
        NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_InitWithSpdmPsk(&dev, TPM2_IoCb, NULL, psk,
        sizeof(psk), NULL, 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    #ifndef NO_GETENV
    test_wolfTPM2_InitWithSpdmPsk_success();
    #endif
#endif

    /* Test first argument, wolfTPM2 context */
    rc = wolfTPM2_Init(NULL, TPM2_IoCb, NULL);
    AssertIntNE(rc, 0);
#if defined(WOLFTPM_SPDM) && !defined(NO_GETENV)
    if (getenv("WOLFTPM_TEST_SPDM_ONLY") != NULL) {
        rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
        AssertIntEQ(rc, WOLFSPDM_E_BAD_STATE);
        AssertNull(TPM2_GetActiveCtx());
        AssertIntEQ(dev.ctx.locality, -1);
        AssertNull(dev.spdmCtx);
    }
#endif
    /* Test second argument, TPM2 IO Callbacks */
    rc = TestWolfTPM2_InitConfigured(&dev, NULL, NULL);
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_SWTPM) || \
    defined(WOLFTPM_WINAPI)
    /* Custom IO Callbacks are not needed for Linux TIS driver */
    AssertIntEQ(rc, 0);
    wolfTPM2_Cleanup(&dev);
#else
    /* IO Callbacks are required for SPIdev/I2C and must be valid */
    AssertIntNE(rc, 0);
#endif

    /* Test success */
    rc = TestWolfTPM2_InitConfigured(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
#ifdef WOLFTPM_SPDM
    if (wolfTPM2_SpdmIsConnected(&dev)) {
        test_wolfTPM2_PolicyTransportSPDM_live(&dev);
    }
#endif

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s %s\n", "Init:",
        rc == 0 ? "Passed" : "Failed");
}

#if defined(WOLFTPM_SWTPM) && !defined(NO_GETENV)
/* The test server returns TPM_RC_UPGRADE from Startup. The wrapper must keep
 * the active context so the caller can issue vendor recovery commands. */
static void test_wolfTPM2_InitUpgrade(void)
{
    int rc;
    WOLFTPM2_DEV dev;

    rc = wolfTPM2_Init(&dev, NULL, NULL);
    AssertIntEQ(rc, TPM_RC_UPGRADE);
    AssertTrue(TPM2_GetActiveCtx() == &dev.ctx);
    AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);
    AssertNull(TPM2_GetActiveCtx());

    printf("Test TPM Wrapper: %-40s Passed\n", "Init upgrade context:");
}

/* The test server answers StartAuthSession with TPM_RS_PW as the session
 * handle. A handle that is not of the requested session type must be refused
 * rather than installed as a password authorization. */
static void test_wolfTPM2_StartSession_HandleType(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;

    rc = wolfTPM2_Init(&dev, NULL, NULL);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_FAILURE);
    AssertIntEQ(session.handle.hndl, 0);

    session.handle.hndl = TPM_RS_PW;
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session, TPMA_SESSION_decrypt);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    AssertIntEQ(dev.session[1].sessionHandle, 0);

    AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);

    printf("Test TPM Wrapper: %-40s Passed\n", "Session handle type:");
}

/* The test server answers a TPM_CAP_HANDLES query with a different capability
 * selector, which leaves the handle list in the response unfilled. */
static void test_wolfTPM2_GetHandles_Selector(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    TPML_HANDLE handles;

    rc = wolfTPM2_Init(&dev, NULL, NULL);
    AssertIntEQ(rc, 0);

    XMEMSET(&handles, 0xA5, sizeof(handles));
    rc = wolfTPM2_GetHandles(TRANSIENT_FIRST, &handles);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(handles.count, 0);
    rc = wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL);
    AssertIntEQ(rc, BUFFER_E);

    AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);

    printf("Test TPM Wrapper: %-40s Passed\n", "Get handles selector:");
}

/* The test server fails GetRandom and would accept StartAuthSession. When the
 * caller nonce comes from the TPM the session must not start without it. */
static void test_wolfTPM2_StartSession_NonceFail(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;

    rc = wolfTPM2_Init(&dev, NULL, NULL);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_NULL);
#ifdef WOLFTPM2_USE_WOLF_RNG
    AssertIntEQ(rc, 0);
    AssertTrue(TPM2_IS_HMAC_SESSION(session.handle.hndl));
#else
    AssertIntEQ(rc, TPM_RC_FAILURE);
    AssertIntEQ(session.handle.hndl, 0);
#endif

    AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);

    printf("Test TPM Wrapper: %-40s Passed\n", "Session nonce failure:");
}

/* The test server fails Startup. A failed open must not leave the caller's
 * context registered as the active one. */
static void test_wolfTPM2_OpenExisting_Fail(void)
{
    int rc;
    WOLFTPM2_DEV dev;

    rc = wolfTPM2_OpenExisting(&dev, NULL, NULL);
    AssertIntEQ(rc, TPM_RC_FAILURE);
    AssertNull(TPM2_GetActiveCtx());
    AssertIntEQ(dev.ctx.locality, -1);

    printf("Test TPM Wrapper: %-40s Passed\n", "Open existing failure:");
}

/* The test server reports an input buffer of 2048 bytes and a command size of
 * 1500, with another property between the two, and counts the queries: one for
 * each size check when its reply holds both limits, two when the reply stops
 * before TPM_PT_MAX_COMMAND_SIZE. It fails the run on any other count. */
static void test_wolfTPM2_SigInputBuffer_Queries(void)
{
    int rc;
    int fitSz;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte digest[32];
    byte sig[64];

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(digest, 0, sizeof(digest));
    XMEMSET(sig, 0, sizeof(sig));

    rc = wolfTPM2_Init(&dev, NULL, NULL);
    AssertIntEQ(rc, 0);

    /* the overhead is TPM_SIG_CMD_OVERHEAD, and the empty key is refused
     * once past the size check */
    fitSz = 1500 - 176 - (int)sizeof(digest);
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, fitSz, digest,
        (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, fitSz + 1, digest,
        (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL), BUFFER_E);

    AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);

    printf("Test TPM Wrapper: %-40s Passed\n", "SigInputBuffer queries:");
}

/* The test server reports an input buffer of 1024 bytes and a command size of
 * 6144. A signature between the two needs an ML-DSA key type that the TPM
 * lists, and a build without ML-DSA refuses the signature unasked. */
static void test_wolfTPM2_SigInputBuffer_Mldsa(int expMldsa, int expHashMldsa)
{
    int i;
    int expected;
    int fitSz;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte digest[32];
    byte sig[64];

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(digest, 0, sizeof(digest));
    XMEMSET(sig, 0, sizeof(sig));
#ifndef WOLFTPM_PQC
    expMldsa = BUFFER_E;
    expHashMldsa = BUFFER_E;
#endif

    AssertIntEQ(wolfTPM2_Init(&dev, NULL, NULL), 0);

    /* this call takes no ML-DSA key, so it refuses one once past the size
     * check */
    fitSz = 6144 - 176 - (int)sizeof(digest);
    for (i = 0; i < 2; i++) {
        expected = (i == 0) ? expMldsa : expHashMldsa;
    #ifdef WOLFTPM_PQC
        key.pub.publicArea.type = (i == 0) ? TPM_ALG_MLDSA :
            TPM_ALG_HASH_MLDSA;
    #endif
        AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, 1024, digest,
            (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL),
            BAD_FUNC_ARG);
        AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, fitSz, digest,
            (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL),
            expected);
        AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, fitSz + 1,
            digest, (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL),
            (expected == BAD_FUNC_ARG) ? BUFFER_E : expected);
    }

    /* other keys stay within the input buffer */
    key.pub.publicArea.type = TPM_ALG_ECC;
    key.pub.publicArea.parameters.eccDetail.curveID = TPM_ECC_NIST_P256;
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, 1025, digest,
        (int)sizeof(digest), TPM_ALG_ECDSA, TPM_ALG_SHA256, NULL), BUFFER_E);
    key.pub.publicArea.type = TPM_ALG_RSA;
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, 1025, digest,
        (int)sizeof(digest), TPM_ALG_RSASSA, TPM_ALG_SHA256, NULL), BUFFER_E);

    AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);

    printf("Test TPM Wrapper: %-40s Passed\n", "SigInputBuffer ML-DSA:");
}
#endif

/* When the SPDM integration harness supplies a trusted pin, route the
 * remaining wrapper tests through authenticated initialization. */
#define wolfTPM2_Init TestWolfTPM2_InitConfigured


/* test for WOLFTPM2_DEV restore */
static void test_wolfTPM2_OpenExisting(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_CAPS caps;

    /* Init the TPM2 device */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Test access to TPM by getting capabilities */
    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);

    /* Perform cleanup, but don't shutdown TPM module */
    rc = wolfTPM2_Cleanup_ex(&dev, 0);
    AssertIntEQ(rc, 0);

    /* OpenExisting deliberately does not recreate transport sessions. The
     * pinned SPDM integration run covers authenticated reinitialization in
     * every other wrapper test. */
    if (TestWolfTPM2_HasResponderPin()) {
        printf("Test TPM Wrapper: %-40s Skipped (SPDM pinned mode)\n",
            "Open Existing:");
        return;
    }


    /* Restore TPM access */
    rc = wolfTPM2_OpenExisting(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Test access to TPM by getting capabilities */
    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s %s\n", "Open Existing:",
        rc == 0 ? "Passed" : "Failed");
}

/* test for wolfTPM2_GetCapabilities */
static void test_wolfTPM2_GetCapabilities(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_CAPS caps;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Test Arguments */
    rc = wolfTPM2_GetCapabilities(NULL, &caps);
    AssertIntNE(rc, 0);
    rc = wolfTPM2_GetCapabilities(&dev, NULL);
    AssertIntNE(rc, 0);

    /* Test success */
    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);

#ifdef DEBUG_WOLFTPM
    printf("Mfg %s (%d), Vendor %s, Fw %u.%u (%u), FIPS %s, CC-EAL4 %d\n",
        caps.mfgStr, caps.mfg, caps.vendorStr, caps.fwVerMajor,
        caps.fwVerMinor, caps.fwVerVendor,
        TPM2_GetCapsFipsStr(caps.fips140_3, caps.fips140_2),
        caps.cc_eal4);
#endif

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s %s\n", "Get Capabilities:",
        rc == 0 ? "Passed" : "Failed");
}

static void test_wolfTPM2_DictionaryAttack(void)
{
    /* Argument validation (non-destructive; the functional lockout/recovery
     * path is exercised by examples/management/da_check and the fwTPM unit
     * tests). */
    AssertIntEQ(wolfTPM2_DictionaryAttackLockReset(NULL), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_DictionaryAttackParameters(NULL, 32, 0, 0),
        BAD_FUNC_ARG);
    /* newMaxTries of 0 is rejected client-side */
    AssertIntEQ(wolfTPM2_DictionaryAttackParameters((WOLFTPM2_DEV*)1, 0, 0, 0),
        BAD_FUNC_ARG);

    printf("Test TPM Wrapper: %-40s %s\n", "Dictionary Attack args:",
        "Passed");
}

/* test for wolfTPM2_ReadPublicKey */
static void test_wolfTPM2_ReadPublicKey(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY storageKey;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Test arguments */
    rc = wolfTPM2_ReadPublicKey(NULL, &storageKey, TPM2_DEMO_STORAGE_KEY_HANDLE);
    AssertIntNE(rc, 0);
    rc = wolfTPM2_ReadPublicKey(&dev, NULL, TPM2_DEMO_STORAGE_KEY_HANDLE);
    AssertIntNE(rc, 0);

    /* Test success: read storage primary key */
    rc = wolfTPM2_ReadPublicKey(&dev, &storageKey,
        TPM2_DEMO_STORAGE_KEY_HANDLE);
    if ((rc & RC_MAX_FMT1) == TPM_RC_HANDLE) {
        rc = 0; /* okay if not found */
    }
    AssertIntEQ(rc, 0);
    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s %s\n", "Read Public Key:",
        rc == 0 ? "Passed" : "Failed");
}

#ifdef WOLFTPM_FIRMWARE_UPGRADE
#ifdef WOLFTPM_IFX_FW_UPGRADE_TPM12
static void test_TPM2_IFX_FieldUpgrade12(void)
{
    int rc;
    TPM2_CTX* savedCtx;
    uint8_t buf[4];
    UINT16 bufSz = (UINT16)sizeof(buf);

    /* A missing active context must fail before raw packet marshalling. */
    savedCtx = TPM2_GetActiveCtx();
    TPM2_SetActiveCtx(NULL);
    rc = TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_INFO_REQUEST2, NULL, 0,
        buf, &bufSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_IFX_FieldUpgradeStart12(TPM_RS_PW, buf, sizeof(buf));
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM12_SendCommand(TPM_ORD_FieldUpgrade, NULL, 0, NULL, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    TPM2_SetActiveCtx(savedCtx);

    /* data size without data, and an output buffer without its size */
    rc = TPM2_IFX_FieldUpgradeStart12(TPM_RS_PW, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_UPDATE, NULL, 1,
        NULL, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_INFO_REQUEST2, NULL, 0,
        buf, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_IFX_FieldUpgradeInfo12(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM12_SendCommand(TPM_ORD_FieldUpgrade, NULL, 1, NULL, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    printf("Test TPM Wrapper:\tIFX FieldUpgrade TPM 1.2 args:\tPassed\n");
}

static void test_TPM2_IFX_ParseFieldUpgradeInfo(void)
{
    int rc;
    TPM2_IFX_FU_INFO info;
    /* header (4), logic (52), package count (2), one package (12),
     * status (2), process package (12), serial size (2), serial (6),
     * counter (2) */
    byte buf[4 + 52 + 2 + 12 + 2 + 12 + 2 + 6 + 2];

    XMEMSET(buf, 0, sizeof(buf));
    buf[2] = 0x04; buf[3] = 0x9C; /* max data size 1180 */
    buf[57] = 1;                  /* package count */
    buf[70] = 0x5A; buf[71] = 0x3C;
    buf[85] = 6;                  /* serial number size */
    buf[93] = 63;                 /* field upgrade counter */

    rc = TPM2_IFX_ParseFieldUpgradeInfo(buf, (int)sizeof(buf), &info);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(info.maxDataSz, 1180);
    AssertIntEQ(info.status, TPM_IFX_FU_STATUS_BOOTLOADER);
    AssertIntEQ(info.fwCounter, 63);

    /* truncated before the counter */
    rc = TPM2_IFX_ParseFieldUpgradeInfo(buf, (int)sizeof(buf) - 1, &info);
    AssertIntEQ(rc, TPM_RC_SIZE);
    /* serial number runs past the end */
    buf[85] = 7;
    rc = TPM2_IFX_ParseFieldUpgradeInfo(buf, (int)sizeof(buf), &info);
    AssertIntEQ(rc, TPM_RC_SIZE);
    buf[85] = 6;
    /* more packages than the structure allows */
    buf[57] = 3;
    rc = TPM2_IFX_ParseFieldUpgradeInfo(buf, (int)sizeof(buf), &info);
    AssertIntEQ(rc, TPM_RC_SIZE);

    rc = TPM2_IFX_ParseFieldUpgradeInfo(NULL, (int)sizeof(buf), &info);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_IFX_ParseFieldUpgradeInfo(buf, (int)sizeof(buf), NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    printf("Test TPM Wrapper:\tIFX ParseFieldUpgradeInfo:\tPassed\n");
}
#endif /* WOLFTPM_IFX_FW_UPGRADE_TPM12 */
#if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
/* Test ST33 firmware upgrade APIs (function availability and
 * parameter validation). LMS vs non-LMS format is auto-detected
 * from manifest size (177 bytes = non-LMS, 2697 bytes = LMS). */
static void test_wolfTPM2_ST33_FirmwareUpgrade(void)
{
    int rc;
    int rcEx;
    int isImpl;
    int fromTpm = 0;
    TPM_CC ccStart, ccData, ccStartRule, ccDataRule;
    TPM2_CTX* savedCtx;
    WOLFTPM2_DEV dev;
    WOLFTPM2_CAPS caps;
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_SHA384)
    /* Invalid manifest size (not 321, 177 or 2697) for auto-detection */
    uint8_t dummy_manifest[10] = {0};
#endif

    /* A missing active context must fail before raw packet marshalling. */
    savedCtx = TPM2_GetActiveCtx();
    TPM2_SetActiveCtx(NULL);
    rc = TPM2_ST33_FieldUpgradeCommand(TPM_CC_FieldUpgradeData, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_ST33_FieldUpgradeStart_ex(TPM_RS_PW,
        TPM_CC_FieldUpgradeStartVendor_ST33, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
#ifdef WOLFTPM_IFX_FW_UPGRADE
    rc = TPM2_IFX_FieldUpgradeStart(TPM_RS_PW, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_IFX_FieldUpgradeCommand(TPM_CC_FieldUpgradeData, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
#endif
    TPM2_SetActiveCtx(savedCtx);

    /* Initialize TPM */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test ST33 FW:     %-40s Skipped (TPM not available)\n", "Init:");
        return;
    }

    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);

#ifdef DEBUG_WOLFTPM
    /* Display firmware version info */
    if (caps.mfg == TPM_MFG_STM) {
        printf("ST33 TPM - Firmware: %u.%u (0x%x), Format: %s\n",
            caps.fwVerMajor, caps.fwVerMinor, caps.fwVerVendor,
            (caps.fwVerMajor >= 9 && caps.fwVerMinor >= 512) ?
                "LMS" : "non-LMS");
    }
#endif

    /* ===== Test NULL dev parameter handling ===== */

    /* wolfTPM2_FirmwareUpgradeCancel - NULL dev */
    rc = wolfTPM2_FirmwareUpgradeCancel(NULL);
    AssertIntNE(rc, 0);

    /* wolfTPM2_FirmwareUpgradeHash - NULL dev */
    rc = wolfTPM2_FirmwareUpgradeHash(NULL, TPM_ALG_SHA384, NULL, 0, NULL,
        0, NULL, NULL);
    AssertIntNE(rc, 0);

    /* wolfTPM2_FirmwareUpgradeRecover - NULL dev */
    rc = wolfTPM2_FirmwareUpgradeRecover(NULL, NULL, 0, NULL, NULL);
    AssertIntNE(rc, 0);

    /* _ex variants with caller session - NULL dev */
    rc = wolfTPM2_FirmwareUpgradeHash_ex(NULL, TPM_ALG_SHA384, NULL, 0, NULL,
        0, NULL, NULL, NULL);
    AssertIntNE(rc, 0);
    rc = wolfTPM2_FirmwareUpgradeRecover_ex(NULL, NULL, 0, NULL, NULL, NULL);
    AssertIntNE(rc, 0);

    /* startSession == NULL delegates to the legacy call (same rc). Use a NULL
     * dev so this never reaches the TPM (a live dev under autodetect could
     * otherwise push an Infineon part into firmware-upgrade mode). */
    rc = wolfTPM2_FirmwareUpgradeHash(NULL, TPM_ALG_SHA384,
        NULL, 0, NULL, 0, NULL, NULL);
    rcEx = wolfTPM2_FirmwareUpgradeHash_ex(NULL, TPM_ALG_SHA384,
        NULL, 0, NULL, 0, NULL, NULL, NULL);
    AssertIntEQ(rc, rcEx);

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_SHA384)
    /* wolfTPM2_FirmwareUpgrade - NULL dev */
    rc = wolfTPM2_FirmwareUpgrade(NULL, NULL, 0, NULL, NULL);
    AssertIntNE(rc, 0);

    /* wolfTPM2_FirmwareUpgrade_ex - NULL dev */
    rc = wolfTPM2_FirmwareUpgrade_ex(NULL, NULL, 0, NULL, NULL, NULL);
    AssertIntNE(rc, 0);
#endif /* !WOLFTPM2_NO_WOLFCRYPT && WOLFSSL_SHA384 */

    /* ===== Test NULL/invalid parameter combinations ===== */

    /* wolfTPM2_FirmwareUpgradeHash - valid dev, NULL manifest */
    rc = wolfTPM2_FirmwareUpgradeHash(&dev, TPM_ALG_SHA384, NULL, 0, NULL,
        0, NULL, NULL);
    AssertIntNE(rc, 0);

    /* wolfTPM2_FirmwareUpgradeRecover - valid dev, NULL manifest */
    rc = wolfTPM2_FirmwareUpgradeRecover(&dev, NULL, 0, NULL, NULL);
    AssertIntNE(rc, 0);

    /* wolfTPM2_FirmwareUpgradeCancel - valid dev (may succeed or fail
     * depending on TPM state) */
    rc = wolfTPM2_FirmwareUpgradeCancel(&dev);
    /* Note: This may return success or error depending on TPM state -
     * just verify it doesn't crash */
    (void)rc;

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_SHA384)
    /* wolfTPM2_FirmwareUpgrade - valid dev, NULL manifest */
    rc = wolfTPM2_FirmwareUpgrade(&dev, NULL, 0, NULL, NULL);
    AssertIntNE(rc, 0);

    /* wolfTPM2_FirmwareUpgrade - valid dev, NULL callback */
    rc = wolfTPM2_FirmwareUpgrade(&dev, dummy_manifest, sizeof(dummy_manifest),
        NULL, NULL);
    AssertIntNE(rc, 0);

    /* Test ST33-specific manifest size validation if we have an ST33 TPM.
     * The manifest must be exactly 321 (generation 1, RSA signed), 177
     * (generation 9 below 512, ECDSA signed) or 2697 (LMS) bytes, and must
     * also match the generation the TPM is running. Any other size is
     * rejected before the size is compared against the running firmware. */
    if (caps.mfg == TPM_MFG_STM) {
        rc = wolfTPM2_FirmwareUpgradeHash(&dev, TPM_ALG_SHA384, NULL, 0,
            dummy_manifest, sizeof(dummy_manifest), NULL, NULL);
        AssertIntEQ(rc, BAD_FUNC_ARG);
    }
#endif /* !WOLFTPM2_NO_WOLFCRYPT && WOLFSSL_SHA384 */

    /* The probe rebuilds a command code from TPMA_CC. Every TPM implements
     * GetCapability and none a top of range vendor code, so no ST33 needed */
    isImpl = -1;
    AssertIntEQ(wolfTPM2_ST33_CmdImplemented(TPM_CC_GetCapability, &isImpl),
        TPM_RC_SUCCESS);
    AssertIntEQ(isImpl, 1);
    isImpl = -1;
    AssertIntEQ(wolfTPM2_ST33_CmdImplemented((TPM_CC)(CC_VEND + 0x7FFE),
        &isImpl), TPM_RC_SUCCESS);
    AssertIntEQ(isImpl, 0);
    AssertIntEQ(wolfTPM2_ST33_CmdImplemented(TPM_CC_GetCapability, NULL),
        BAD_FUNC_ARG);

    /* Selection stays self consistent on any TPM: a settled command list
     * gives a real pair, an unsettled one gives exactly the version rule */
    AssertIntEQ(wolfTPM2_ST33_GetFwUpgradeCommands(&caps, 9, &ccStart, &ccData,
        &fromTpm), TPM_RC_SUCCESS);
    if (fromTpm) {
        AssertIntEQ(ccStart == TPM_CC_FieldUpgradeStartVendor_ST33 ||
            ccStart == TPM_CC_FieldUpgradeStart, 1);
        AssertIntEQ(ccData == TPM_CC_FieldUpgradeDataVendor_ST33 ||
            ccData == TPM_CC_FieldUpgradeData, 1);
    }
    else {
        AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(caps.fwVerMinor, 1, 9,
            &ccStartRule, &ccDataRule), TPM_RC_SUCCESS);
        AssertIntEQ((int)ccStart, (int)ccStartRule);
        AssertIntEQ((int)ccData, (int)ccDataRule);
    }

    /* Once the TPM is in firmware upgrade mode it accepts only
     * FieldUpgradeData, so selection must issue no capability query at all.
     * caps NULL is that mode, and it has to resolve from the image alone. */
    AssertIntEQ(wolfTPM2_ST33_GetFwUpgradeCommands(NULL, 2, &ccStart, &ccData,
        &fromTpm), TPM_RC_SUCCESS);
    AssertIntEQ(fromTpm, 0);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStart);
    AssertIntEQ((int)ccData, (int)TPM_CC_FieldUpgradeData);
    AssertIntEQ(wolfTPM2_ST33_GetFwUpgradeCommands(NULL, 9, &ccStart, &ccData,
        &fromTpm), TPM_RC_SUCCESS);
    AssertIntEQ(fromTpm, 0);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStartVendor_ST33);
    AssertIntEQ(wolfTPM2_ST33_GetFwUpgradeCommands(&caps, 9, NULL, &ccData,
        NULL), BAD_FUNC_ARG);

    wolfTPM2_Cleanup(&dev);

    printf("Test ST33 FW:     %-40s Passed\n", "API Availability:");
}
#endif /* WOLFTPM_ST33 || WOLFTPM_AUTODETECT */
#endif /* WOLFTPM_FIRMWARE_UPGRADE */

#ifdef WOLFTPM_FIRMWARE_UPGRADE
/* The vendor FieldUpgradeStart commands serialize an authorization area that
 * carries only the session handle - empty nonceCaller, zero attributes, empty
 * HMAC. A caller session that would need a computed session HMAC or parameter
 * encryption must therefore be rejected by wolfTPM2_FirmwareUpgradeHash_ex
 * before any command is sent, rather than failing on the wire.
 *
 * These cases run against the simulator only (and only when it reports an
 * unknown manufacturer) so a real TPM is never pushed toward firmware-upgrade
 * mode by the accepted-session case. */
static void test_wolfTPM2_FirmwareUpgrade_ex_session(void)
{
#if defined(WOLFTPM_SWTPM)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_CAPS caps;
    WOLFTPM2_SESSION sess;
    TPM2B_AUTH bindAuth;
    uint8_t hash[TPM_SHA384_DIGEST_SIZE];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&caps, 0, sizeof(caps));
    XMEMSET(&bindAuth, 0, sizeof(bindAuth));
    XMEMSET(hash, 0, sizeof(hash));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);
    if (caps.mfg != TPM_MFG_UNKNOWN) {
        /* not the simulator - do not exercise firmware upgrade paths.
         * NOTE this gate means "wolfTPM recognizes the manufacturer", which
         * is only a proxy for "real hardware". TPM_MFG_MSFT covers both the
         * ms-tpm-20-ref simulator and firmware TPMs built from it (e.g. the
         * Jetson OP-TEE fTPM), so against that simulator these tests skip
         * rather than run. Skipping is the safe direction; distinguishing
         * the two needs a real simulator check. */
        wolfTPM2_Cleanup(&dev);
        printf("Test FW Upgr _ex: %-40s Skipped (real TPM)\n",
            "Session Validation:");
        return;
    }

    /* A clean, unsalted, unbound policy session passes validation and reaches
     * the manufacturer dispatch, which rejects the simulator with
     * TPM_RC_COMMAND_CODE. This proves the checks below are real rejections
     * and not just the generic argument handling. */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    rc = wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess);
    AssertIntEQ(rc, TPM_RC_COMMAND_CODE);

    /* An HMAC (non-policy) session handle always needs a session HMAC */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = HMAC_SESSION_FIRST;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess),
        BAD_FUNC_ARG);

    /* wolfTPM2_PolicyAuthValue marks the session; the auth value it needs is
     * not serialized by the vendor command */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    sess.handle.policyAuth = 1;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess),
        BAD_FUNC_ARG);

    /* wolfTPM2_PolicyPassword likewise */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    sess.handle.policyPass = 1;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess),
        BAD_FUNC_ARG);

    /* an attached auth value implies a non-empty session HMAC */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    sess.handle.auth.size = 4;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess),
        BAD_FUNC_ARG);

    /* a bound session implies a non-empty session HMAC */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    sess.bind = &bindAuth;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess),
        BAD_FUNC_ARG);

    /* a salted session implies a non-empty session HMAC */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    sess.salt.size = 16;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess),
        BAD_FUNC_ARG);

    /* parameter encryption is not applied on this raw path */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    sess.sessionAttributes = TPMA_SESSION_encrypt;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeHash_ex(&dev, TPM_ALG_SHA384,
        hash, (uint32_t)sizeof(hash), NULL, 0, NULL, NULL, &sess),
        BAD_FUNC_ARG);

    /* the same validation guards the recover entry point */
    XMEMSET(&sess, 0, sizeof(sess));
    sess.handle.hndl = POLICY_SESSION_FIRST;
    sess.handle.policyAuth = 1;
    AssertIntEQ(wolfTPM2_FirmwareUpgradeRecover_ex(&dev, NULL, 0, NULL, NULL,
        &sess), BAD_FUNC_ARG);

    wolfTPM2_Cleanup(&dev);
    printf("Test FW Upgr _ex: %-40s Passed\n", "Session Validation:");
#else
    printf("Test FW Upgr _ex: %-40s Skipped (requires SWTPM)\n",
        "Session Validation:");
#endif /* WOLFTPM_SWTPM */
}
#endif /* WOLFTPM_FIRMWARE_UPGRADE */

/* Regression test for hierarchy authorization after SetPrimaryPolicy.
 *
 * Per TPM 2.0 Part 1 Sec.19.7 a hierarchy is authorized by EITHER its
 * authValue OR its authPolicy. Installing an authPolicy therefore does not
 * lock out the password path, which is what lets the firmware examples roll
 * back a policy they provisioned (see examples/firmware/firmware_policy.c).
 * This pins that behavior: a password session can still clear the policy, and
 * a policy session with a non-matching digest is still rejected (so the
 * password success above is not simply an unchecked auth path).
 *
 * Simulator only - never provision a platform policy on a real TPM. */
static void test_wolfTPM2_SetPrimaryPolicy_rollback(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    int startRc = 0, authRc = 0, clearRc = 0;
    int mismatchRc = TPM_RC_SUCCESS; /* must end up != SUCCESS */
    WOLFTPM2_DEV dev;
    WOLFTPM2_CAPS caps;
    WOLFTPM2_SESSION sess;
    byte policy[TPM_MAX_DIGEST_SIZE];
    word32 policySz = (word32)sizeof(policy);

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&caps, 0, sizeof(caps));
    XMEMSET(&sess, 0, sizeof(sess));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);
    if (caps.mfg != TPM_MFG_UNKNOWN) {
        /* see the TPM_MFG_MSFT note on the first such gate above */
        wolfTPM2_Cleanup(&dev);
        printf("Test SetPrimPol:  %-40s Skipped (real TPM)\n", "Rollback:");
        return;
    }
    /* defensive: clear any policy a previously aborted run left behind */
    (void)wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM, TPM_ALG_NULL,
        NULL, 0);

    /* Provision a platform authPolicy, mirroring what the firmware examples do
     * before an upgrade. Use the same digest shape: PolicyCommandCode. */
    rc = wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, policy, &policySz,
        TPM_CC_SetPrimaryPolicy);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM, TPM_ALG_SHA256,
        policy, policySz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* From here the platform hierarchy is gated by that policy. Assert*() is
     * abort(), so record results into locals and do not assert until the
     * policy has been cleared again - otherwise a failure here would leave a
     * persistent swtpm state dir with a policy-gated platform hierarchy,
     * wedging every later run. */

    /* A policy session whose running digest does not match the installed
     * authPolicy must be rejected - proves the policy is actually enforced. */
    startRc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    if (startRc == 0) {
        authRc = wolfTPM2_SetAuthSession(&dev, 0, &sess, 0);
        if (authRc == 0) {
            /* expected to FAIL: digest does not match */
            mismatchRc = wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM,
                TPM_ALG_NULL, NULL, 0);
        }
        /* restore default password authorization and release the session */
        wolfTPM2_SetAuthPassword(&dev, 0, NULL);
        wolfTPM2_UnloadHandle(&dev, &sess.handle);
    }

    /* The password path still authorizes the hierarchy, so the example's
     * rollback works without a session that satisfies the installed policy.
     * This also restores the simulator to a clean state. */
    clearRc = wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM, TPM_ALG_NULL,
        NULL, 0);

    wolfTPM2_Cleanup(&dev);

    /* safe to abort now - the platform hierarchy carries no policy */
    AssertIntEQ(startRc, 0);
    AssertIntEQ(authRc, 0);
    AssertIntNE(mismatchRc, TPM_RC_SUCCESS);
    AssertIntEQ(clearRc, TPM_RC_SUCCESS);
    printf("Test SetPrimPol:  %-40s Passed\n", "Rollback:");
#else
    printf("Test SetPrimPol:  %-40s Skipped (requires SWTPM)\n", "Rollback:");
#endif /* WOLFTPM_SWTPM && !WOLFTPM2_NO_WOLFCRYPT */
}

/* Cover the mechanism behind firmware_policy_clear_by_policy(): when
 * platformAuth is NOT the default empty password, the password rollback path
 * fails and the example falls back to authorizing TPM2_SetPrimaryPolicy under
 * the provisioned PolicyOR's PolicyCommandCode(TPM_CC_SetPrimaryPolicy)
 * branch. The example helper itself lives in examples/ and is not linked into
 * the unit suite, so this exercises the same library call sequence directly.
 *
 * Simulator only - this sets and clears platformAuth. */
static void test_wolfTPM2_PolicyClear_underPolicy(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    int pwClearRc = 0, polClearRc = 0, finalRc = 0;
    WOLFTPM2_DEV dev;
    WOLFTPM2_CAPS caps;
    WOLFTPM2_SESSION sess;
    TPML_DIGEST orList;
    TPM2B_AUTH platAuth;
    HierarchyChangeAuth_In changeIn;
    byte branchFu[TPM_MAX_DIGEST_SIZE];
    byte branchSpp[TPM_MAX_DIGEST_SIZE];
    byte concat[2 * TPM_MAX_DIGEST_SIZE];
    byte policy[TPM_MAX_DIGEST_SIZE];
    word32 aSz, bSz, polSz;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&caps, 0, sizeof(caps));
    XMEMSET(&sess, 0, sizeof(sess));
    XMEMSET(&orList, 0, sizeof(orList));
    XMEMSET(&platAuth, 0, sizeof(platAuth));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);
    if (caps.mfg != TPM_MFG_UNKNOWN) {
        /* see the TPM_MFG_MSFT note on the first such gate above */
        wolfTPM2_Cleanup(&dev);
        printf("Test PolicyClear: %-40s Skipped (real TPM)\n", "Under Policy:");
        return;
    }
    (void)wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM, TPM_ALG_NULL,
        NULL, 0);

    /* Build the two branches the example provisions: the firmware-start
     * branch (stood in for by NV_Read here, since the vendor CC is not
     * meaningful to the simulator) and the SetPrimaryPolicy rollback branch. */
    aSz = (word32)sizeof(branchFu);
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, branchFu, &aSz,
        TPM_CC_NV_Read), 0);
    bSz = (word32)sizeof(branchSpp);
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, branchSpp, &bSz,
        TPM_CC_SetPrimaryPolicy), 0);
    XMEMCPY(concat, branchFu, aSz);
    XMEMCPY(&concat[aSz], branchSpp, bSz);
    XMEMSET(policy, 0, sizeof(policy));
    polSz = TPM_SHA256_DIGEST_SIZE;
    AssertIntEQ(wolfTPM2_PolicyHash(TPM_ALG_SHA256, policy, &polSz,
        TPM_CC_PolicyOR, concat, aSz + bSz), 0);

    /* provision the platform authPolicy while platformAuth is still empty */
    AssertIntEQ(wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM,
        TPM_ALG_SHA256, policy, polSz), TPM_RC_SUCCESS);

    /* Now make the password path unusable, the situation the fallback exists
     * for. Use TPM2_HierarchyChangeAuth directly with a KNOWN value rather
     * than wolfTPM2_ChangeHierarchyAuth, which sets a random auth that could
     * never be restored - that would permanently wedge the simulator's
     * platform hierarchy for every later test. Everything from here records
     * into locals so an abort cannot leave the hierarchy modified. */
    XMEMSET(&changeIn, 0, sizeof(changeIn));
    changeIn.authHandle = TPM_RH_PLATFORM;
    changeIn.newAuth.size = 4;
    XMEMCPY(changeIn.newAuth.buffer, "hier", 4);
    rc = TPM2_HierarchyChangeAuth(&changeIn);
    /* Deliberately leave dev->session[0] holding the EMPTY password: that is
     * what makes the example's first rollback attempt fail below, which is the
     * condition the policy fallback exists to handle. platAuth is kept so the
     * restore at the end can authorize itself. */
    platAuth.size = 4;
    XMEMCPY(platAuth.buffer, "hier", 4);

    if (rc == 0) {
        /* the example's first attempt - password auth - must now fail */
        pwClearRc = wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM,
            TPM_ALG_NULL, NULL, 0);

        /* fallback: satisfy the SetPrimaryPolicy branch, then clear */
        if (wolfTPM2_StartSession(&dev, &sess, NULL, NULL, TPM_SE_POLICY,
                TPM_ALG_NULL) == 0) {
            if (wolfTPM2_PolicyCommandCode(&dev, &sess,
                    TPM_CC_SetPrimaryPolicy) == 0) {
                orList.count = 2;
                orList.digests[0].size = (UINT16)aSz;
                XMEMCPY(orList.digests[0].buffer, branchFu, aSz);
                orList.digests[1].size = (UINT16)bSz;
                XMEMCPY(orList.digests[1].buffer, branchSpp, bSz);
                if (wolfTPM2_PolicyOR(&dev, &sess, &orList) == 0 &&
                        wolfTPM2_SetAuthSession(&dev, 0, &sess, 0) == 0) {
                    polClearRc = wolfTPM2_SetPrimaryPolicy(&dev,
                        TPM_RH_PLATFORM, TPM_ALG_NULL, NULL, 0);
                }
            }
            wolfTPM2_SetAuthPassword(&dev, 0, NULL);
            wolfTPM2_UnloadHandle(&dev, &sess.handle);
        }
    }

    /* restore the default empty platformAuth so later tests are unaffected.
     * The current (known) auth authorizes this change. */
    wolfTPM2_SetAuthPassword(&dev, 0, &platAuth);
    XMEMSET(&changeIn, 0, sizeof(changeIn));
    changeIn.authHandle = TPM_RH_PLATFORM;
    changeIn.newAuth.size = 0;
    finalRc = TPM2_HierarchyChangeAuth(&changeIn);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    (void)wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM, TPM_ALG_NULL,
        NULL, 0);
    wolfTPM2_Cleanup(&dev);

    /* safe to abort now - hierarchy state has been restored */
    AssertIntEQ(rc, 0);
    AssertIntNE(pwClearRc, TPM_RC_SUCCESS);   /* password path must fail */
    AssertIntEQ(polClearRc, TPM_RC_SUCCESS);  /* policy fallback must work */
    AssertIntEQ(finalRc, 0);
    printf("Test PolicyClear: %-40s Passed\n", "Under Policy:");
#else
    printf("Test PolicyClear: %-40s Skipped (requires SWTPM)\n",
        "Under Policy:");
#endif /* WOLFTPM_SWTPM && !WOLFTPM2_NO_WOLFCRYPT */
}

/* Argument-validation coverage for wolfTPM2_PolicyOR (host-side, no TPM). */
static void test_wolfTPM2_PolicyOR(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION sess;
    TPML_DIGEST list;
    word32 cap = (word32)(sizeof(list.digests) / sizeof(list.digests[0]));

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&sess, 0, sizeof(sess));
    XMEMSET(&list, 0, sizeof(list));
    list.count = 2;
    list.digests[0].size = TPM_SHA256_DIGEST_SIZE;
    list.digests[1].size = TPM_SHA256_DIGEST_SIZE;

    /* NULL pointer arguments */
    AssertIntEQ(wolfTPM2_PolicyOR(NULL, &sess, &list), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyOR(&dev, NULL, &list), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyOR(&dev, &sess, NULL), BAD_FUNC_ARG);

    /* count of 0 is invalid */
    list.count = 0;
    AssertIntEQ(wolfTPM2_PolicyOR(&dev, &sess, &list), BAD_FUNC_ARG);

    /* TPM2_PolicyOR requires at least two digests (TPM 2.0 Part 3 Sec.23.6),
     * so a one-branch list must be rejected here rather than sent to the TPM,
     * which would answer TPM_RC_VALUE. */
    list.count = 1;
    AssertIntEQ(wolfTPM2_PolicyOR(&dev, &sess, &list), BAD_FUNC_ARG);

    /* count beyond the TPML_DIGEST capacity is invalid */
    list.count = cap + 1;
    AssertIntEQ(wolfTPM2_PolicyOR(&dev, &sess, &list), BAD_FUNC_ARG);

    /* a branch digest size larger than the buffer is invalid (CWE-125). Use a
     * valid count so this fails for the size reason, not the count reason. */
    list.count = 2;
    list.digests[0].size = (UINT16)(sizeof(list.digests[0].buffer) + 1);
    AssertIntEQ(wolfTPM2_PolicyOR(&dev, &sess, &list), BAD_FUNC_ARG);

    printf("Test PolicyOR:    %-40s Passed\n", "Arg Validation:");
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
/* Known-answer + arg-validation for wolfTPM2_PolicyCommandCodeMake (no TPM).
 * Requires wolfCrypt for the policy hash. Vectors are the offline digest
 * H(zeros(hashSz) || TPM_CC_PolicyCommandCode || TPM_CC_NV_Read). */
static void test_wolfTPM2_PolicyCommandCodeMake(void)
{
    int rc;
    byte digest[TPM_MAX_DIGEST_SIZE];
    byte guard[TPM_MAX_DIGEST_SIZE]; /* canary to detect any write */
    word32 digestSz = 0;
    /* SHA2-256 (also in examples/nvram/extend.c) */
    static const byte expected256[] = {
        0x47,0xce,0x30,0x32,0xd8,0xba,0xd1,0xf3,
        0x08,0x9c,0xb0,0xc0,0x90,0x88,0xde,0x43,
        0x50,0x14,0x91,0xd4,0x60,0x40,0x2b,0x90,
        0xcd,0x1b,0x7f,0xc0,0xb6,0x8c,0xa9,0x2f
    };
#ifdef WOLFSSL_SHA384
    static const byte expected384[] = {
        0xfb,0xdd,0x14,0x92,0x1c,0x8b,0xd9,0x5c,
        0x9f,0x35,0x96,0x79,0xd2,0xbf,0x75,0x78,
        0xb1,0x47,0xe8,0x29,0x83,0x21,0xf8,0xe9,
        0xea,0xc4,0x4c,0x11,0x77,0x2f,0xfa,0x6e,
        0xe5,0x91,0x78,0x43,0x47,0x83,0x9b,0xef,
        0xf1,0x22,0xf2,0x14,0x4d,0xd0,0xb0,0xf0
    };
#endif
#ifdef WOLFSSL_SHA512
    static const byte expected512[] = {
        0x31,0x38,0x6a,0xba,0x16,0xd8,0xf0,0x64,
        0xbd,0x51,0x4d,0x1d,0xd9,0x48,0x1c,0x65,
        0x6d,0x0e,0x32,0xe2,0xad,0x84,0x8e,0x1b,
        0xe9,0xb9,0xab,0x1d,0xd6,0x6f,0xfa,0xd2,
        0xc5,0xc0,0x2d,0x22,0x1c,0x61,0xd2,0x01,
        0x99,0x4e,0xd8,0x30,0x6b,0x77,0x0e,0x56,
        0xbb,0x13,0x05,0x32,0xdf,0x62,0xea,0x8d,
        0x06,0xc6,0xdf,0x53,0x5f,0x19,0xb8,0x21
    };
#endif

    /* NULL argument rejection */
    digestSz = (word32)sizeof(digest);
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, NULL, &digestSz,
        TPM_CC_NV_Read), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, digest, NULL,
        TPM_CC_NV_Read), BAD_FUNC_ARG);
    /* Unsupported hash algorithm rejection */
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_NULL, digest, &digestSz,
        TPM_CC_NV_Read), BAD_FUNC_ARG);

    /* digestSz is in/out: on input it is the buffer capacity. A capacity
     * smaller than the hash size must return BUFFER_E and must not write to
     * digest (which the function would otherwise zero and hash into) nor
     * clobber the caller's capacity value. */
    XMEMSET(guard, 0xA5, sizeof(guard));
    XMEMCPY(digest, guard, sizeof(guard));
    digestSz = TPM_SHA256_DIGEST_SIZE - 1;
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, digest,
        &digestSz, TPM_CC_NV_Read), BUFFER_E);
    AssertIntEQ(XMEMCMP(digest, guard, sizeof(guard)), 0);
    AssertIntEQ((int)digestSz, TPM_SHA256_DIGEST_SIZE - 1);

    /* one-byte capacity must not be overrun either */
    digestSz = 1;
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, digest,
        &digestSz, TPM_CC_NV_Read), BUFFER_E);
    AssertIntEQ(XMEMCMP(digest, guard, sizeof(guard)), 0);
#ifdef WOLFSSL_SHA512
    /* a SHA2-512 digest does not fit a SHA2-256 sized buffer */
    digestSz = TPM_SHA256_DIGEST_SIZE;
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA512, digest,
        &digestSz, TPM_CC_NV_Read), BUFFER_E);
    AssertIntEQ(XMEMCMP(digest, guard, sizeof(guard)), 0);
#endif
    /* exactly the hash size is sufficient */
    digestSz = TPM_SHA256_DIGEST_SIZE;
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, digest,
        &digestSz, TPM_CC_NV_Read), 0);
    AssertIntEQ((int)digestSz, TPM_SHA256_DIGEST_SIZE);

    /* SHA2-256 known-answer */
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, digest, &digestSz,
        TPM_CC_NV_Read);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)digestSz, (int)sizeof(expected256));
    AssertIntEQ(XMEMCMP(digest, expected256, sizeof(expected256)), 0);
#ifdef WOLFSSL_SHA384
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA384, digest, &digestSz,
        TPM_CC_NV_Read);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)digestSz, (int)sizeof(expected384));
    AssertIntEQ(XMEMCMP(digest, expected384, sizeof(expected384)), 0);
#endif
#ifdef WOLFSSL_SHA512
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA512, digest, &digestSz,
        TPM_CC_NV_Read);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)digestSz, (int)sizeof(expected512));
    AssertIntEQ(XMEMCMP(digest, expected512, sizeof(expected512)), 0);
#endif

    printf("Test PolicyCCMake:%-40s Passed\n", "Known Vectors:");
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

/* Arg-validation for wolfTPM2_SetPrimaryPolicy (no TPM). */
static void test_wolfTPM2_SetPrimaryPolicy(void)
{
    WOLFTPM2_DEV dev;
    byte pol[TPM_MAX_DIGEST_SIZE + 4];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(pol, 0, sizeof(pol));

    /* NULL dev */
    AssertIntEQ(wolfTPM2_SetPrimaryPolicy(NULL, TPM_RH_PLATFORM,
        TPM_ALG_SHA256, pol, TPM_SHA256_DIGEST_SIZE), BAD_FUNC_ARG);
    /* policy digest larger than the buffer */
    AssertIntEQ(wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM,
        TPM_ALG_SHA256, pol, (word32)sizeof(pol)), BAD_FUNC_ARG);
    /* NULL policy with a non-zero size must not silently clear the policy */
    AssertIntEQ(wolfTPM2_SetPrimaryPolicy(&dev, TPM_RH_PLATFORM,
        TPM_ALG_SHA256, NULL, TPM_SHA256_DIGEST_SIZE), BAD_FUNC_ARG);

    printf("Test SetPrimPol:  %-40s Passed\n", "Arg Validation:");
}

/* Argument handling and, against the simulator, the success paths of
 * wolfTPM2_IsAlgSupported. */
static void test_wolfTPM2_IsAlgSupported(void)
{
    int isSupported = 1; /* seeded true to prove the error paths clear it */
#if defined(WOLFTPM_SWTPM)
    int rc;
    WOLFTPM2_DEV dev;
#endif

    /* NULL dev must fail and must not leave the out-param saying "supported" */
    AssertIntEQ(wolfTPM2_IsAlgSupported(NULL, TPM_ALG_SHA256, &isSupported),
        BAD_FUNC_ARG);
    AssertIntEQ(isSupported, 0);
    /* NULL out-param */
    AssertIntEQ(wolfTPM2_IsAlgSupported(NULL, TPM_ALG_SHA256, NULL),
        BAD_FUNC_ARG);

#if defined(WOLFTPM_SWTPM)
    XMEMSET(&dev, 0, sizeof(dev));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* SHA2-256 is mandatory for a TPM 2.0 part, so it must report supported
     * with a success rc */
    isSupported = 0;
    AssertIntEQ(wolfTPM2_IsAlgSupported(&dev, TPM_ALG_SHA256, &isSupported),
        TPM_RC_SUCCESS);
    AssertIntEQ(isSupported, 1);

    /* an algorithm identifier no TPM implements must report unsupported, still
     * with a success rc (the query itself worked) */
    isSupported = 1;
    AssertIntEQ(wolfTPM2_IsAlgSupported(&dev, (TPM_ALG_ID)0x7FFF,
        &isSupported), TPM_RC_SUCCESS);
    AssertIntEQ(isSupported, 0);

    wolfTPM2_Cleanup(&dev);
    printf("Test IsAlgSupp:   %-40s Passed\n", "Args + Query:");
#else
    printf("Test IsAlgSupp:   %-40s Passed\n", "Arg Validation:");
#endif /* WOLFTPM_SWTPM */
}

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM2_PRIVATE_IMPORT)
/* wolfTPM2_SensitiveToPrivate with a parent that exists only as a public
 * area, which is how a key is wrapped offline for a TPM that is not present.
 * No TPM is contacted. */
static void test_wolfTPM2_SensitiveToPrivate_parentPub(void)
{
    WOLFTPM2_KEY parent;
    TPM2B_PUBLIC pub;
    TPM2B_SENSITIVE sens;
    TPM2B_PRIVATE priv;
    TPM2B_NAME name;
    TPM2B_DATA symSeed;
    TPMT_SYM_DEF_OBJECT symAlg;
    int i;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_KEYEDHASH;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.objectAttributes = (TPMA_OBJECT_sign |
        TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA);
    pub.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM_ALG_HMAC;
    pub.publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg =
        TPM_ALG_SHA256;
    pub.publicArea.unique.keyedHash.size = TPM_SHA256_DIGEST_SIZE;

    XMEMSET(&sens, 0, sizeof(sens));
    sens.sensitiveArea.sensitiveType = TPM_ALG_KEYEDHASH;
    sens.sensitiveArea.seedValue.size = TPM_SHA256_DIGEST_SIZE;
    sens.sensitiveArea.sensitive.bits.size = TPM_SHA256_DIGEST_SIZE;
    for (i = 0; i < TPM_SHA256_DIGEST_SIZE; i++) {
        pub.publicArea.unique.keyedHash.buffer[i] = (byte)i;
        sens.sensitiveArea.seedValue.buffer[i] = (byte)(0x40 + i);
        sens.sensitiveArea.sensitive.bits.buffer[i] = (byte)(0x80 + i);
    }

    /* a storage parent carrying its symmetric definition in the public area
     * only: handle.symmetric stays zero, as it does for a parent that was
     * never loaded here */
    XMEMSET(&parent, 0, sizeof(parent));
    parent.pub.publicArea.type = TPM_ALG_RSA;
    parent.pub.publicArea.nameAlg = TPM_ALG_SHA256;
    parent.pub.publicArea.parameters.asymDetail.symmetric.algorithm =
        TPM_ALG_AES;
    parent.pub.publicArea.parameters.asymDetail.symmetric.keyBits.sym = 128;
    parent.pub.publicArea.parameters.asymDetail.symmetric.mode.aes =
        TPM_ALG_CFB;

    /* a non-empty seed selects the outer wrap */
    XMEMSET(&symSeed, 0, sizeof(symSeed));
    symSeed.size = TPM_SHA256_DIGEST_SIZE;
    for (i = 0; i < TPM_SHA256_DIGEST_SIZE; i++) {
        symSeed.buffer[i] = (byte)(0xC0 + i);
    }
    XMEMSET(&symAlg, 0, sizeof(symAlg));
    symAlg.algorithm = TPM_ALG_NULL;

    AssertIntEQ(wolfTPM2_ComputeName(&pub, &name), TPM_RC_SUCCESS);

    XMEMSET(&priv, 0, sizeof(priv));
    AssertIntEQ(wolfTPM2_SensitiveToPrivate(&sens, &priv,
        pub.publicArea.nameAlg, &name, &parent, &symAlg, &symSeed),
        TPM_RC_SUCCESS);
    AssertIntGT(priv.size, 0);

    /* an ECC storage parent takes the same path through eccDetail */
    XMEMSET(&parent, 0, sizeof(parent));
    parent.pub.publicArea.type = TPM_ALG_ECC;
    parent.pub.publicArea.nameAlg = TPM_ALG_SHA256;
    parent.pub.publicArea.parameters.eccDetail.symmetric.algorithm =
        TPM_ALG_AES;
    parent.pub.publicArea.parameters.eccDetail.symmetric.keyBits.sym = 128;
    parent.pub.publicArea.parameters.eccDetail.symmetric.mode.aes =
        TPM_ALG_CFB;
    XMEMSET(&priv, 0, sizeof(priv));
    AssertIntEQ(wolfTPM2_SensitiveToPrivate(&sens, &priv,
        pub.publicArea.nameAlg, &name, &parent, &symAlg, &symSeed),
        TPM_RC_SUCCESS);
    AssertIntGT(priv.size, 0);

    /* a type that cannot be a storage parent must be refused, not read
     * through the wrong member of the parameters union */
    XMEMSET(&parent, 0, sizeof(parent));
    parent.pub.publicArea.type = TPM_ALG_KEYEDHASH;
    parent.pub.publicArea.nameAlg = TPM_ALG_SHA256;
    parent.pub.publicArea.parameters.keyedHashDetail.scheme.scheme =
        TPM_ALG_HMAC;
    /* a value that, read through the wrong union member, would look like a
     * valid AES-128 key size and yield a silently wrong wrapping key */
    parent.pub.publicArea.parameters.keyedHashDetail.scheme.details.hmac
        .hashAlg = 128;
    XMEMSET(&priv, 0, sizeof(priv));
    AssertIntEQ(wolfTPM2_SensitiveToPrivate(&sens, &priv,
        pub.publicArea.nameAlg, &name, &parent, &symAlg, &symSeed),
        BAD_FUNC_ARG);

    /* with no symmetric definition anywhere the wrap must be refused rather
     * than derive a zero length key */
    XMEMSET(&parent, 0, sizeof(parent));
    parent.pub.publicArea.type = TPM_ALG_RSA;
    parent.pub.publicArea.nameAlg = TPM_ALG_SHA256;
    XMEMSET(&priv, 0, sizeof(priv));
    AssertIntEQ(wolfTPM2_SensitiveToPrivate(&sens, &priv,
        pub.publicArea.nameAlg, &name, &parent, &symAlg, &symSeed),
        BAD_FUNC_ARG);

    printf("Test SensToPriv:  %-40s Passed\n", "Parent Public Area:");
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT && WOLFTPM2_PRIVATE_IMPORT */

/* TPM2_IsPcrBankAllocated: argument validation always, plus a live query on
 * the simulator. Mirrors test_wolfTPM2_IsAlgSupported. */
static void test_TPM2_IsPcrBankAllocated(void)
{
    int isAllocated = 1; /* seeded true to prove the error paths clear it */
#if defined(WOLFTPM_SWTPM)
    int rc;
    WOLFTPM2_DEV dev;
#endif

    /* NULL out-param */
    AssertIntEQ(TPM2_IsPcrBankAllocated(TPM_ALG_SHA256, 0, NULL),
        BAD_FUNC_ARG);
    /* negative index must fail and must not leave the out-param set */
    AssertIntEQ(TPM2_IsPcrBankAllocated(TPM_ALG_SHA256, -1, &isAllocated),
        BAD_FUNC_ARG);
    AssertIntEQ(isAllocated, 0);

#if defined(WOLFTPM_SWTPM)
    XMEMSET(&dev, 0, sizeof(dev));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Every TPM 2.0 part allocates a SHA2-256 bank covering PCR 0 */
    isAllocated = 0;
    AssertIntEQ(TPM2_IsPcrBankAllocated(TPM_ALG_SHA256, 0, &isAllocated),
        TPM_RC_SUCCESS);
    AssertIntEQ(isAllocated, 1);

    /* A hash no bank uses reports not-allocated, with a success rc because
     * the query itself worked - the distinction this API exists to make. */
    isAllocated = 1;
    AssertIntEQ(TPM2_IsPcrBankAllocated((TPM_ALG_ID)0x7FFF, 0, &isAllocated),
        TPM_RC_SUCCESS);
    AssertIntEQ(isAllocated, 0);

    /* An index beyond the PCR count is not allocated in any bank */
    isAllocated = 1;
    AssertIntEQ(TPM2_IsPcrBankAllocated(TPM_ALG_SHA256, 250, &isAllocated),
        TPM_RC_SUCCESS);
    AssertIntEQ(isAllocated, 0);

    wolfTPM2_Cleanup(&dev);
    printf("Test PcrBank:     %-40s Passed\n", "Args + Query:");
#else
    printf("Test PcrBank:     %-40s Passed\n", "Arg Validation:");
#endif /* WOLFTPM_SWTPM */
}

static void test_wolfTPM2_AllocatePCRBanks(void)
{
    WOLFTPM2_DEV dev;
    PCR_Allocate_Out allocOut;
    TPM_ALG_ID algs[4];
#if defined(WOLFTPM_SWTPM)
    TPM_ALG_ID origAlgs[4];
    WOLFTPM2_SESSION sess;
    int origCount = 0;
    int isAllocated;
    int i;
    int rc;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    algs[0] = TPM_ALG_SHA256;
    algs[1] = TPM_ALG_SHA384;

    /* Seeded non-zero to prove a rejection still clears the out-param */
    XMEMSET(&allocOut, 0xFF, sizeof(allocOut));
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(NULL, algs, 1, &allocOut),
        BAD_FUNC_ARG);
    AssertIntEQ(allocOut.allocationSuccess, 0);
    AssertIntEQ((int)allocOut.maxPCR, 0);
    AssertIntEQ((int)allocOut.sizeNeeded, 0);
    AssertIntEQ((int)allocOut.sizeAvailable, 0);

    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, NULL, 1, &allocOut),
        BAD_FUNC_ARG);
    /* Zero banks is legal at the TPM; the wrapper must make it unreachable */
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, algs, 0, &allocOut),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, algs, -1, &allocOut),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, algs, HASH_COUNT + 1,
        &allocOut), BAD_FUNC_ARG);

    algs[0] = TPM_ALG_NULL;
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, algs, 1, &allocOut),
        BAD_FUNC_ARG);
    algs[0] = TPM_ALG_SHA256;

    /* Duplicates would silently halve the requested set */
    algs[1] = TPM_ALG_SHA256;
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, algs, 2, &allocOut),
        BAD_FUNC_ARG);
    algs[1] = TPM_ALG_SHA384;

    /* _ex applies the same checks before touching session[0] */
    AssertIntEQ(wolfTPM2_AllocatePCRBanks_ex(NULL, NULL, algs, 1, &allocOut),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_AllocatePCRBanks_ex(&dev, NULL, NULL, 1, &allocOut),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_AllocatePCRBanks_ex(&dev, NULL, algs, 0, &allocOut),
        BAD_FUNC_ARG);

#if defined(WOLFTPM_SWTPM)
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Record the current set to restore later - the fwTPM persists this to
     * NV, so a leaked change breaks later PCR tests and subsequent runs */
    algs[0] = TPM_ALG_SHA256;
    algs[1] = TPM_ALG_SHA384;
    for (i = 0; i < 2; i++) {
        isAllocated = 0;
        AssertIntEQ(TPM2_IsPcrBankAllocated(algs[i], (int)PCR_FIRST,
            &isAllocated), TPM_RC_SUCCESS);
        if (isAllocated) {
            origAlgs[origCount++] = algs[i];
        }
    }
    AssertIntGT(origCount, 0);

    /* Refused before sending: the TPM would silently ignore it */
    algs[0] = (TPM_ALG_ID)0x7FFF;
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, algs, 1, &allocOut),
        TPM_RC_HASH);
    isAllocated = 0;
    AssertIntEQ(TPM2_IsPcrBankAllocated(origAlgs[0], (int)PCR_FIRST,
        &isAllocated), TPM_RC_SUCCESS);
    AssertIntEQ(isAllocated, 1); /* unchanged - no command was sent */

    /* The TPM accepts the request and reports sensible sizing. The resulting
     * allocation is deliberately not asserted: it takes effect at the next
     * Startup(CLEAR) following a _TPM_Init, which no command can trigger, so
     * a correct TPM still reports the old banks here. Replace semantics are
     * covered by tests/fwtpm_unit_tests.c across a restart. */
    algs[0] = TPM_ALG_SHA256;
    XMEMSET(&allocOut, 0, sizeof(allocOut));
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, algs, 1, &allocOut),
        TPM_RC_SUCCESS);
    AssertIntEQ(allocOut.allocationSuccess, YES);
    AssertIntGT((int)allocOut.maxPCR, 0);
    AssertIntLE((int)allocOut.sizeNeeded, (int)allocOut.sizeAvailable);

    /* Stage the original set again so nothing is left pending for the next
     * reset, whichever way this TPM applies the change */
    XMEMSET(&allocOut, 0, sizeof(allocOut));
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, origAlgs, origCount,
        &allocOut), TPM_RC_SUCCESS);
    AssertIntEQ(allocOut.allocationSuccess, YES);

    /* allocOut is optional */
    AssertIntEQ(wolfTPM2_AllocatePCRBanks(&dev, origAlgs, origCount, NULL),
        TPM_RC_SUCCESS);

    /* _ex with a NULL session is the path the base function takes */
    AssertIntEQ(wolfTPM2_AllocatePCRBanks_ex(&dev, NULL, origAlgs, origCount,
        NULL), TPM_RC_SUCCESS);

    /* Slot 0 authorization is a password or a policy session (see
     * TPM2_GetCmdAuthCount); an HMAC session there is not an auth session.
     * Prove the policy session is wired into the auth area: the TPM must
     * evaluate it and answer, not reject the command as unauthorized.
     * Authorizing for real needs a platform authPolicy this TPM has not been
     * provisioned with, so the result itself is not asserted. */
    XMEMSET(&sess, 0, sizeof(sess));
    rc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_AllocatePCRBanks_ex(&dev, &sess, origAlgs, origCount,
            NULL);
        AssertIntNE(rc, BAD_FUNC_ARG);
        AssertIntNE(rc, TPM_RC_AUTH_MISSING);
        wolfTPM2_UnloadHandle(&dev, &sess.handle);
    }

    wolfTPM2_Cleanup(&dev);
    printf("Test PcrAlloc:    %-40s Passed\n", "Args + Allocate:");
#else
    printf("Test PcrAlloc:    %-40s Passed\n", "Arg Validation:");
#endif /* WOLFTPM_SWTPM */
}

/* Success path for wolfTPM2_PolicyOR: satisfy one branch of a real two-branch
 * OR on a live policy session and confirm the TPM's running policy digest
 * matches the offline computation. Simulator only. */
static void test_wolfTPM2_PolicyOR_success(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION sess;
    TPML_DIGEST list;
    byte branchA[TPM_MAX_DIGEST_SIZE];
    byte branchB[TPM_MAX_DIGEST_SIZE];
    byte concat[2 * TPM_MAX_DIGEST_SIZE];
    byte expected[TPM_MAX_DIGEST_SIZE];
    byte got[TPM_MAX_DIGEST_SIZE];
    word32 aSz, bSz, expSz, gotSz;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&sess, 0, sizeof(sess));
    XMEMSET(&list, 0, sizeof(list));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* two distinct PolicyCommandCode branches */
    aSz = (word32)sizeof(branchA);
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, branchA, &aSz,
        TPM_CC_NV_Read), 0);
    bSz = (word32)sizeof(branchB);
    AssertIntEQ(wolfTPM2_PolicyCommandCodeMake(TPM_ALG_SHA256, branchB, &bSz,
        TPM_CC_Unseal), 0);

    /* offline expected digest = H(zeros || TPM_CC_PolicyOR || A || B) */
    XMEMCPY(concat, branchA, aSz);
    XMEMCPY(&concat[aSz], branchB, bSz);
    XMEMSET(expected, 0, sizeof(expected));
    expSz = TPM_SHA256_DIGEST_SIZE;
    AssertIntEQ(wolfTPM2_PolicyHash(TPM_ALG_SHA256, expected, &expSz,
        TPM_CC_PolicyOR, concat, aSz + bSz), 0);

    /* satisfy branch A on a live session, then OR against {A,B} */
    rc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wolfTPM2_PolicyCommandCode(&dev, &sess, TPM_CC_NV_Read), 0);

    list.count = 2;
    list.digests[0].size = (UINT16)aSz;
    XMEMCPY(list.digests[0].buffer, branchA, aSz);
    list.digests[1].size = (UINT16)bSz;
    XMEMCPY(list.digests[1].buffer, branchB, bSz);
    AssertIntEQ(wolfTPM2_PolicyOR(&dev, &sess, &list), 0);

    /* the TPM's running digest must match the offline value */
    gotSz = (word32)sizeof(got);
    AssertIntEQ(wolfTPM2_GetPolicyDigest(&dev, sess.handle.hndl, got, &gotSz),
        0);
    AssertIntEQ((int)gotSz, (int)expSz);
    AssertIntEQ(XMEMCMP(got, expected, expSz), 0);

    wolfTPM2_UnloadHandle(&dev, &sess.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test PolicyOR:    %-40s Passed\n", "Two-Branch Success:");
#else
    printf("Test PolicyOR:    %-40s Skipped (requires SWTPM)\n",
        "Two-Branch Success:");
#endif /* WOLFTPM_SWTPM && !WOLFTPM2_NO_WOLFCRYPT */
}

/* A ticket from TPM2_PolicySigned with a negative expiration must satisfy
 * the same policy on a second session through TPM2_PolicyTicket. */
static void test_TPM2_PolicyTicket(void)
{
#ifdef WOLFTPM_SWTPM
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    WOLFTPM2_SESSION sess;
    WOLFTPM2_SESSION sess2;
    TPMT_PUBLIC publicTemplate;
    Hash_In hashCmd;
    Hash_Out hashOut;
    Sign_In signCmd;
    Sign_Out signOut;
    PolicySigned_In signedCmd;
    PolicySigned_Out signedOut;
    PolicyTicket_In ticketCmd;
    byte digest1[TPM_MAX_DIGEST_SIZE];
    byte digest2[TPM_MAX_DIGEST_SIZE];
    word32 digest1Sz, digest2Sz;
    const INT32 expiration = -60;
    int i;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&sess, 0, sizeof(sess));
    XMEMSET(&sess2, 0, sizeof(sess2));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_CreatePrimaryKey(&dev, &key, TPM_RH_OWNER, &publicTemplate,
        NULL, 0);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, 0);

    /* aHash = H(nonceTPM || expiration), no cpHashA and no policyRef */
    XMEMSET(&hashCmd, 0, sizeof(hashCmd));
    XMEMSET(&hashOut, 0, sizeof(hashOut));
    XMEMCPY(hashCmd.data.buffer, sess.nonceTPM.buffer, sess.nonceTPM.size);
    for (i = 0; i < 4; i++) {
        hashCmd.data.buffer[sess.nonceTPM.size + i] =
            (byte)((UINT32)expiration >> (24 - (i * 8)));
    }
    hashCmd.data.size = (UINT16)(sess.nonceTPM.size + 4);
    hashCmd.hashAlg = TPM_ALG_SHA256;
    hashCmd.hierarchy = TPM_RH_NULL;
    rc = TPM2_Hash(&hashCmd, &hashOut);
    AssertIntEQ(rc, 0);

    wolfTPM2_SetAuthHandle(&dev, 0, &key.handle);
    XMEMSET(&signCmd, 0, sizeof(signCmd));
    XMEMSET(&signOut, 0, sizeof(signOut));
    signCmd.keyHandle = key.handle.hndl;
    signCmd.digest = hashOut.outHash;
    signCmd.inScheme.scheme = TPM_ALG_ECDSA;
    signCmd.inScheme.details.ecdsa.hashAlg = TPM_ALG_SHA256;
    signCmd.validation.tag = TPM_ST_HASHCHECK;
    signCmd.validation.hierarchy = TPM_RH_NULL;
    rc = TPM2_Sign(&signCmd, &signOut);
    AssertIntEQ(rc, 0);

    XMEMSET(&signedCmd, 0, sizeof(signedCmd));
    XMEMSET(&signedOut, 0, sizeof(signedOut));
    signedCmd.authObject = key.handle.hndl;
    signedCmd.policySession = sess.handle.hndl;
    signedCmd.nonceTPM = sess.nonceTPM;
    signedCmd.expiration = expiration;
    signedCmd.auth = signOut.signature;
    rc = TPM2_PolicySigned(&signedCmd, &signedOut);
    AssertIntEQ(rc, 0);
    AssertIntEQ(signedOut.policyTicket.tag, TPM_ST_AUTH_SIGNED);
    AssertIntGT(signedOut.policyTicket.digest.size, 0);
    digest1Sz = (word32)sizeof(digest1);
    rc = wolfTPM2_GetPolicyDigest(&dev, sess.handle.hndl, digest1, &digest1Sz);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_StartSession(&dev, &sess2, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, 0);
    XMEMSET(&ticketCmd, 0, sizeof(ticketCmd));
    ticketCmd.policySession = sess2.handle.hndl;
    ticketCmd.timeout = signedOut.timeout;
    ticketCmd.authName = key.handle.name;
    ticketCmd.ticket = signedOut.policyTicket;
    rc = TPM2_PolicyTicket(&ticketCmd);
    AssertIntEQ(rc, 0);
    digest2Sz = (word32)sizeof(digest2);
    rc = wolfTPM2_GetPolicyDigest(&dev, sess2.handle.hndl, digest2,
        &digest2Sz);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)digest2Sz, (int)digest1Sz);
    AssertIntEQ(XMEMCMP(digest2, digest1, digest1Sz), 0);

    /* a ticket that was not issued by the TPM is refused */
    ticketCmd.ticket.digest.buffer[0] ^= 0x01;
    rc = TPM2_PolicyTicket(&ticketCmd);
    AssertIntNE(rc, 0);

    wolfTPM2_UnloadHandle(&dev, &sess2.handle);
    wolfTPM2_UnloadHandle(&dev, &sess.handle);
    wolfTPM2_UnloadHandle(&dev, &key.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test PolicyTicket: %-39s Passed\n", "PolicySigned Ticket:");
#else
    printf("Test PolicyTicket: %-39s Skipped (requires SWTPM)\n",
        "PolicySigned Ticket:");
#endif /* WOLFTPM_SWTPM */
}

/* Read-Only mode is reported in TPMA_STARTUP_CLEAR and refuses
 * TPM2_ClockRateAdjust. Later tests share the TPM, so the mode is turned off
 * again before anything about it is asserted. */
static void test_TPM2_ReadOnlyControl(void)
{
#if defined(WOLFTPM_SWTPM) && defined(WOLFTPM_READONLY)
    int rc;
    int rcOn, rcDenied, rcOff;
    WOLFTPM2_DEV dev;
    ReadOnlyControl_In in;
    ClockRateAdjust_In clockIn;
    GetCapability_In capIn;
    GetCapability_Out capOut;
    UINT32 startupOn = 0;

    XMEMSET(&dev, 0, sizeof(dev));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM2: %-47s Skipped\n", "ReadOnlyControl:");
        return;
    }
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);

    AssertIntEQ(TPM2_ReadOnlyControl(NULL), BAD_FUNC_ARG);

    /* not a TPMI_YES_NO */
    XMEMSET(&in, 0, sizeof(in));
    in.authHandle = TPM_RH_PLATFORM;
    in.state = 2;
    rc = TPM2_ReadOnlyControl(&in);
    if (WOLFTPM_IS_COMMAND_UNAVAILABLE(rc)) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM2: %-47s Skipped\n", "ReadOnlyControl:");
        return;
    }
    AssertIntEQ(rc & ~(0xF00 | TPM_RC_P), TPM_RC_VALUE);

    /* only the platform hierarchy may change the mode */
    in.authHandle = TPM_RH_OWNER;
    in.state = NO;
    AssertIntNE(TPM2_ReadOnlyControl(&in), TPM_RC_SUCCESS);

    XMEMSET(&capIn, 0, sizeof(capIn));
    capIn.capability = TPM_CAP_TPM_PROPERTIES;
    capIn.property = TPM_PT_STARTUP_CLEAR;
    capIn.propertyCount = 1;
    XMEMSET(&clockIn, 0, sizeof(clockIn));
    clockIn.auth = TPM_RH_PLATFORM;
    clockIn.rateAdjust = TPM_CLOCK_NO_CHANGE;

    in.authHandle = TPM_RH_PLATFORM;
    in.state = YES;
    rcOn = TPM2_ReadOnlyControl(&in);
    XMEMSET(&capOut, 0, sizeof(capOut));
    rc = TPM2_GetCapability(&capIn, &capOut);
    if (rc == TPM_RC_SUCCESS) {
        startupOn =
            capOut.capabilityData.data.tpmProperties.tpmProperty[0].value;
    }
    rcDenied = TPM2_ClockRateAdjust(&clockIn);
    in.state = NO;
    rcOff = TPM2_ReadOnlyControl(&in);

    AssertIntEQ(rcOn, TPM_RC_SUCCESS);
    AssertIntEQ(rcOff, TPM_RC_SUCCESS);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(startupOn & TPMA_STARTUP_CLEAR_readOnly,
        TPMA_STARTUP_CLEAR_readOnly);
    AssertIntEQ(rcDenied, TPM_RC_READ_ONLY);

    XMEMSET(&capOut, 0, sizeof(capOut));
    AssertIntEQ(TPM2_GetCapability(&capIn, &capOut), TPM_RC_SUCCESS);
    AssertIntEQ(capOut.capabilityData.data.tpmProperties.tpmProperty[0].value &
        TPMA_STARTUP_CLEAR_readOnly, 0);
    AssertIntEQ(TPM2_ClockRateAdjust(&clockIn), TPM_RC_SUCCESS);

    wolfTPM2_Cleanup(&dev);
    printf("Test TPM2: %-47s Passed\n", "ReadOnlyControl:");
#else
    printf("Test TPM2: %-47s Skipped\n", "ReadOnlyControl:");
#endif
}

/* ECC_Encrypt then ECC_Decrypt returns the plaintext, with and without a
 * parameter encryption session. */
static void test_TPM2_ECC_EncryptDecrypt(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    defined(HAVE_ECC) && !defined(NO_SHA256) && MAX_SESSION_NUM > 1 && \
    defined(WOLFTPM_ECC_ENCRYPT)
    int rc;
    int i;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    WOLFTPM2_SESSION encSess;
    TPMT_PUBLIC publicTemplate;
    TPM2B_NONCE nonceTPM;
    ECC_Encrypt_In encIn;
    ECC_Encrypt_Out encOut;
    ECC_Decrypt_In decIn;
    ECC_Decrypt_Out decOut;
    const byte msg[] = "ecc encrypt round trip";

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&encSess, 0, sizeof(encSess));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM2: %-47s Skipped\n", "ECC_Encrypt/ECC_Decrypt:");
        return;
    }

    AssertIntEQ(TPM2_ECC_Encrypt(NULL, &encOut), BAD_FUNC_ARG);
    AssertIntEQ(TPM2_ECC_Encrypt(&encIn, NULL), BAD_FUNC_ARG);
    AssertIntEQ(TPM2_ECC_Decrypt(NULL, &decOut), BAD_FUNC_ARG);
    AssertIntEQ(TPM2_ECC_Decrypt(&decIn, NULL), BAD_FUNC_ARG);

    /* a size past its buffer is refused before anything is sent */
    XMEMSET(&encIn, 0, sizeof(encIn));
    encIn.plainText.size = (UINT16)sizeof(encIn.plainText.buffer) + 1;
    AssertIntEQ(TPM2_ECC_Encrypt(&encIn, &encOut), BAD_FUNC_ARG);
    XMEMSET(&decIn, 0, sizeof(decIn));
    decIn.C1.point.x.size = (UINT16)sizeof(decIn.C1.point.x.buffer) + 1;
    AssertIntEQ(TPM2_ECC_Decrypt(&decIn, &decOut), BAD_FUNC_ARG);
    decIn.C1.point.x.size = 0;
    decIn.C1.point.y.size = (UINT16)sizeof(decIn.C1.point.y.buffer) + 1;
    AssertIntEQ(TPM2_ECC_Decrypt(&decIn, &decOut), BAD_FUNC_ARG);
    decIn.C1.point.y.size = 0;
    decIn.C2.size = (UINT16)sizeof(decIn.C2.buffer) + 1;
    AssertIntEQ(TPM2_ECC_Decrypt(&decIn, &decOut), BAD_FUNC_ARG);
    decIn.C2.size = 0;
    decIn.C3.size = (UINT16)sizeof(decIn.C3.buffer) + 1;
    AssertIntEQ(TPM2_ECC_Decrypt(&decIn, &decOut), BAD_FUNC_ARG);

    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDH);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreatePrimaryKey(&dev, &key, TPM_RH_OWNER, &publicTemplate,
        NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthHandle(&dev, 0, &key.handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* the key has no KDF, so the command has to name one */
    XMEMSET(&encIn, 0, sizeof(encIn));
    encIn.keyHandle = key.handle.hndl;
    encIn.plainText.size = (UINT16)sizeof(msg);
    XMEMCPY(encIn.plainText.buffer, msg, sizeof(msg));
    encIn.inScheme.scheme = TPM_ALG_NULL;
    XMEMSET(&encOut, 0, sizeof(encOut));
    rc = TPM2_ECC_Encrypt(&encIn, &encOut);
    if (WOLFTPM_IS_COMMAND_UNAVAILABLE(rc)) {
        wolfTPM2_UnloadHandle(&dev, &key.handle);
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM2: %-47s Skipped\n", "ECC_Encrypt/ECC_Decrypt:");
        return;
    }
    AssertIntEQ(rc & ~(0xF00 | TPM_RC_P), TPM_RC_SCHEME);

    encIn.inScheme.scheme = TPM_ALG_KDF2;
    encIn.inScheme.details.kdf2.hashAlg = TPM_ALG_SHA256;
    for (i = 0; i < 2; i++) {
        if (i == 1) {
            rc = wolfTPM2_StartSession(&dev, &encSess, NULL, NULL,
                TPM_SE_HMAC, TPM_ALG_CFB);
            AssertIntEQ(rc, TPM_RC_SUCCESS);
            rc = wolfTPM2_SetAuthSession(&dev, 1, &encSess,
                (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
                 TPMA_SESSION_continueSession));
            AssertIntEQ(rc, TPM_RC_SUCCESS);
            /* starting the session cleared the key Name in slot 0 */
            rc = wolfTPM2_SetAuthHandle(&dev, 0, &key.handle);
            AssertIntEQ(rc, TPM_RC_SUCCESS);
        }

        XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
        XMEMSET(&encOut, 0, sizeof(encOut));
        rc = TPM2_ECC_Encrypt(&encIn, &encOut);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        AssertIntEQ(encOut.C1.point.x.size, 32);
        AssertIntEQ(encOut.C1.point.y.size, 32);
        AssertIntEQ(encOut.C2.size, (int)sizeof(msg));
        AssertIntNE(XMEMCMP(encOut.C2.buffer, msg, sizeof(msg)), 0);
        AssertIntEQ(encOut.C3.size, TPM_SHA256_DIGEST_SIZE);
        if (i == 1) {
            AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
                sizeof(nonceTPM)), 0);
        }

        XMEMSET(&decIn, 0, sizeof(decIn));
        decIn.keyHandle = key.handle.hndl;
        XMEMCPY(&decIn.C1, &encOut.C1, sizeof(decIn.C1));
        XMEMCPY(&decIn.C2, &encOut.C2, sizeof(decIn.C2));
        XMEMCPY(&decIn.C3, &encOut.C3, sizeof(decIn.C3));
        decIn.inScheme = encIn.inScheme;
        XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
        XMEMSET(&decOut, 0, sizeof(decOut));
        rc = TPM2_ECC_Decrypt(&decIn, &decOut);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        AssertIntEQ(decOut.plainText.size, (int)sizeof(msg));
        AssertIntEQ(XMEMCMP(decOut.plainText.buffer, msg, sizeof(msg)), 0);
        if (i == 1) {
            AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
                sizeof(nonceTPM)), 0);
        }

        /* the integrity value covers the plaintext */
        decIn.C3.buffer[0] ^= 0x01;
        rc = TPM2_ECC_Decrypt(&decIn, &decOut);
        AssertIntNE(rc, TPM_RC_SUCCESS);
    }

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &encSess.handle);
    wolfTPM2_UnloadHandle(&dev, &key.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM2: %-47s Passed\n", "ECC_Encrypt/ECC_Decrypt:");
#else
    printf("Test TPM2: %-47s Skipped\n", "ECC_Encrypt/ECC_Decrypt:");
#endif
}

/* PolicyCapability extends a trial and a policy session with the digest
 * Part 3 gives for it, and a policy session only when the comparison holds. */
static void test_TPM2_PolicyCapability(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    !defined(NO_SHA256) && defined(WOLFTPM_POLICY_CAP_PARAMS)
    int rc;
    int i;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION sess;
    WOLFTPM2_SESSION encSess;
    TPM2B_NONCE nonceTPM;
    GetCapability_In capIn;
    GetCapability_Out capOut;
    PolicyCapability_In in;
    UINT32 revision;
    byte args[4 + 2 + 2 + 4 + 4];
    byte argsHash[TPM_SHA256_DIGEST_SIZE];
    byte expected[TPM_SHA256_DIGEST_SIZE];
    byte got[TPM_MAX_DIGEST_SIZE];
    word32 expSz, gotSz;

    XMEMSET(&dev, 0, sizeof(dev));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM2: %-47s Skipped\n", "PolicyCapability:");
        return;
    }

    AssertIntEQ(TPM2_PolicyCapability(NULL), BAD_FUNC_ARG);
    /* a size past its buffer is refused before anything is sent */
    XMEMSET(&in, 0, sizeof(in));
    in.operandB.size = (UINT16)sizeof(in.operandB.buffer) + 1;
    AssertIntEQ(TPM2_PolicyCapability(&in), BAD_FUNC_ARG);

    XMEMSET(&capIn, 0, sizeof(capIn));
    XMEMSET(&capOut, 0, sizeof(capOut));
    capIn.capability = TPM_CAP_TPM_PROPERTIES;
    capIn.property = TPM_PT_REVISION;
    capIn.propertyCount = 1;
    AssertIntEQ(TPM2_GetCapability(&capIn, &capOut), TPM_RC_SUCCESS);
    AssertIntEQ(capOut.capabilityData.data.tpmProperties.tpmProperty[0]
        .property, TPM_PT_REVISION);
    revision = capOut.capabilityData.data.tpmProperties.tpmProperty[0].value;

    /* operandA is the TPMS_TAGGED_PROPERTY, its value at offset 4 */
    XMEMSET(&in, 0, sizeof(in));
    in.operandB.size = 4;
    in.operandB.buffer[0] = (byte)(revision >> 24);
    in.operandB.buffer[1] = (byte)(revision >> 16);
    in.operandB.buffer[2] = (byte)(revision >> 8);
    in.operandB.buffer[3] = (byte)revision;
    in.offset = 4;
    in.operation = TPM_EO_EQ;
    in.capability = TPM_CAP_TPM_PROPERTIES;
    in.property = TPM_PT_REVISION;

    /* args = H(operandB || offset || operation || capability || property) */
    XMEMSET(args, 0, sizeof(args));
    XMEMCPY(args, in.operandB.buffer, 4);
    args[5] = (byte)in.offset;
    args[7] = (byte)in.operation;
    args[8] = (byte)((UINT32)in.capability >> 24);
    args[9] = (byte)((UINT32)in.capability >> 16);
    args[10] = (byte)((UINT32)in.capability >> 8);
    args[11] = (byte)in.capability;
    args[12] = (byte)((UINT32)in.property >> 24);
    args[13] = (byte)((UINT32)in.property >> 16);
    args[14] = (byte)((UINT32)in.property >> 8);
    args[15] = (byte)in.property;
    AssertIntEQ(wc_Sha256Hash(args, (word32)sizeof(args), argsHash), 0);
    XMEMSET(expected, 0, sizeof(expected));
    expSz = (word32)sizeof(expected);
    AssertIntEQ(wolfTPM2_PolicyHash(TPM_ALG_SHA256, expected, &expSz,
        TPM_CC_PolicyCapability, argsHash, (word32)sizeof(argsHash)), 0);

    /* a trial session, a policy session, then one with operandB encrypted */
    for (i = 0; i < 3; i++) {
        XMEMSET(&sess, 0, sizeof(sess));
        rc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL,
            (i == 0) ? TPM_SE_TRIAL : TPM_SE_POLICY, TPM_ALG_NULL);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        if (i == 2) {
            XMEMSET(&encSess, 0, sizeof(encSess));
            rc = wolfTPM2_StartSession(&dev, &encSess, NULL, NULL,
                TPM_SE_HMAC, TPM_ALG_CFB);
            AssertIntEQ(rc, TPM_RC_SUCCESS);
            rc = wolfTPM2_SetAuthSession(&dev, 0, &encSess,
                (TPMA_SESSION_decrypt | TPMA_SESSION_continueSession));
            AssertIntEQ(rc, TPM_RC_SUCCESS);
        }

        in.policySession = sess.handle.hndl;
        XMEMCPY(&nonceTPM, &dev.session[0].nonceTPM, sizeof(nonceTPM));
        rc = TPM2_PolicyCapability(&in);
        if (i == 0 && WOLFTPM_IS_COMMAND_UNAVAILABLE(rc)) {
            wolfTPM2_UnloadHandle(&dev, &sess.handle);
            wolfTPM2_Cleanup(&dev);
            printf("Test TPM2: %-47s Skipped\n", "PolicyCapability:");
            return;
        }
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        if (i == 2) {
            AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[0].nonceTPM,
                sizeof(nonceTPM)), 0);
            wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
            wolfTPM2_UnloadHandle(&dev, &encSess.handle);
        }

        gotSz = (word32)sizeof(got);
        AssertIntEQ(wolfTPM2_GetPolicyDigest(&dev, sess.handle.hndl, got,
            &gotSz), 0);
        AssertIntEQ((int)gotSz, (int)expSz);
        AssertIntEQ(XMEMCMP(got, expected, expSz), 0);
        wolfTPM2_UnloadHandle(&dev, &sess.handle);
    }

    /* a comparison that fails and an operation that is not a TPM_EO */
    XMEMSET(&sess, 0, sizeof(sess));
    rc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    in.policySession = sess.handle.hndl;
    in.operation = TPM_EO_NEQ;
    AssertIntEQ(TPM2_PolicyCapability(&in), TPM_RC_POLICY);
    in.operation = TPM_EO_BITCLEAR + 1;
    rc = TPM2_PolicyCapability(&in);
    AssertIntEQ(rc & ~(0xF00 | TPM_RC_P), TPM_RC_VALUE);
    wolfTPM2_UnloadHandle(&dev, &sess.handle);

    wolfTPM2_Cleanup(&dev);
    printf("Test TPM2: %-47s Passed\n", "PolicyCapability:");
#else
    printf("Test TPM2: %-47s Skipped\n", "PolicyCapability:");
#endif
}

/* PolicyParameters extends the policy digest with pHash and takes the one
 * command-binding slot of the session. */
static void test_TPM2_PolicyParameters(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    !defined(NO_SHA256) && defined(WOLFTPM_POLICY_CAP_PARAMS)
    int rc;
    int i;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION sess;
    WOLFTPM2_SESSION encSess;
    TPM2B_NONCE nonceTPM;
    PolicyParameters_In in;
    byte expected[TPM_SHA256_DIGEST_SIZE];
    byte got[TPM_MAX_DIGEST_SIZE];
    word32 expSz, gotSz;

    XMEMSET(&dev, 0, sizeof(dev));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM2: %-47s Skipped\n", "PolicyParameters:");
        return;
    }

    AssertIntEQ(TPM2_PolicyParameters(NULL), BAD_FUNC_ARG);
    /* a size past its buffer is refused before anything is sent */
    XMEMSET(&in, 0, sizeof(in));
    in.pHash.size = (UINT16)sizeof(in.pHash.buffer) + 1;
    AssertIntEQ(TPM2_PolicyParameters(&in), BAD_FUNC_ARG);

    XMEMSET(&in, 0, sizeof(in));
    in.pHash.size = TPM_SHA256_DIGEST_SIZE;
    for (i = 0; i < TPM_SHA256_DIGEST_SIZE; i++) {
        in.pHash.buffer[i] = (byte)(i + 1);
    }
    XMEMSET(expected, 0, sizeof(expected));
    expSz = (word32)sizeof(expected);
    AssertIntEQ(wolfTPM2_PolicyHash(TPM_ALG_SHA256, expected, &expSz,
        TPM_CC_PolicyParameters, in.pHash.buffer, in.pHash.size), 0);

    /* a trial session, a policy session, then one with pHash encrypted */
    for (i = 0; i < 3; i++) {
        XMEMSET(&sess, 0, sizeof(sess));
        rc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL,
            (i == 0) ? TPM_SE_TRIAL : TPM_SE_POLICY, TPM_ALG_NULL);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        if (i == 2) {
            XMEMSET(&encSess, 0, sizeof(encSess));
            rc = wolfTPM2_StartSession(&dev, &encSess, NULL, NULL,
                TPM_SE_HMAC, TPM_ALG_CFB);
            AssertIntEQ(rc, TPM_RC_SUCCESS);
            rc = wolfTPM2_SetAuthSession(&dev, 0, &encSess,
                (TPMA_SESSION_decrypt | TPMA_SESSION_continueSession));
            AssertIntEQ(rc, TPM_RC_SUCCESS);
        }

        in.policySession = sess.handle.hndl;
        XMEMCPY(&nonceTPM, &dev.session[0].nonceTPM, sizeof(nonceTPM));
        rc = TPM2_PolicyParameters(&in);
        if (i == 0 && WOLFTPM_IS_COMMAND_UNAVAILABLE(rc)) {
            wolfTPM2_UnloadHandle(&dev, &sess.handle);
            wolfTPM2_Cleanup(&dev);
            printf("Test TPM2: %-47s Skipped\n", "PolicyParameters:");
            return;
        }
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        if (i == 2) {
            AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[0].nonceTPM,
                sizeof(nonceTPM)), 0);
            wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
            wolfTPM2_UnloadHandle(&dev, &encSess.handle);
        }

        gotSz = (word32)sizeof(got);
        AssertIntEQ(wolfTPM2_GetPolicyDigest(&dev, sess.handle.hndl, got,
            &gotSz), 0);
        AssertIntEQ((int)gotSz, (int)expSz);
        AssertIntEQ(XMEMCMP(got, expected, expSz), 0);

        /* the slot is taken now */
        if (i == 1) {
            AssertIntEQ(TPM2_PolicyParameters(&in), TPM_RC_CPHASH);
        }
        wolfTPM2_UnloadHandle(&dev, &sess.handle);
    }

    /* pHash has to be a digest of the session hash */
    XMEMSET(&sess, 0, sizeof(sess));
    rc = wolfTPM2_StartSession(&dev, &sess, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    in.policySession = sess.handle.hndl;
    in.pHash.size = TPM_SHA256_DIGEST_SIZE - 1;
    rc = TPM2_PolicyParameters(&in);
    AssertIntEQ(rc & ~(0xF00 | TPM_RC_P), TPM_RC_SIZE);
    wolfTPM2_UnloadHandle(&dev, &sess.handle);

    wolfTPM2_Cleanup(&dev);
    printf("Test TPM2: %-47s Passed\n", "PolicyParameters:");
#else
    printf("Test TPM2: %-47s Skipped\n", "PolicyParameters:");
#endif
}

/* A TPM2B_NV_PUBLIC_2 keeps its 64-bit attributes in the external form, and
 * what follows it is found by its size when the selector is not known. */
static void test_TPM2_Packet_NvPublic2(void)
{
#ifdef WOLFTPM_NV_PUBLIC_2
    int rc;
    TPM2_Packet packet;
    byte buf[96];
    TPM2B_NV_PUBLIC_2 in;
    TPM2B_NV_PUBLIC_2 out;
    TPMS_NV_PUBLIC_EXP_ATTR* ext;
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_SHA256)
    TPMS_NV_PUBLIC* perm;
    TPM2B_NAME name;
    TPM2B_NAME legacyName;
#endif

    XMEMSET(&in, 0, sizeof(in));
    in.nvPublic.handleType = TPM_HT_EXTERNAL_NV;
    ext = &in.nvPublic.publicArea.externalNV;
    ext->nvIndex = ((UINT32)TPM_HT_EXTERNAL_NV << 24) + 5;
    ext->nameAlg = TPM_ALG_SHA256;
    ext->attributes = TPMA_EXTERNAL_NV_INTEGRITY | TPMA_NV_AUTHREAD |
        TPMA_NV_AUTHWRITE;
    ext->authPolicy.size = 4;
    XMEMSET(ext->authPolicy.buffer, 0xA5, 4);
    ext->dataSize = 48;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = (int)sizeof(buf);
    TPM2_Packet_AppendNvPublic2(&packet, &in);
    /* handleType, nvIndex, nameAlg, attributes, authPolicy, dataSize */
    AssertIntEQ(in.size, 1 + 4 + 2 + 8 + 2 + 4 + 2);
    AssertIntEQ(packet.pos, 2 + in.size);
    AssertIntEQ(buf[1], in.size);
    AssertIntEQ(buf[2], TPM_HT_EXTERNAL_NV);
    /* attributes are big-endian: bit 33 is in the fourth byte */
    AssertIntEQ(buf[2 + 1 + 4 + 2 + 3], 0x02);

    packet.size = packet.pos;
    packet.pos = 0;
    XMEMSET(&out, 0, sizeof(out));
    rc = TPM2_Packet_ParseNvPublic2(&packet, &out);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(packet.pos, packet.size);
    AssertIntEQ(out.size, in.size);
    AssertIntEQ(out.nvPublic.handleType, TPM_HT_EXTERNAL_NV);
    AssertIntEQ(XMEMCMP(&out.nvPublic.publicArea.externalNV, ext,
        sizeof(*ext)), 0);

    /* an unknown selector: skip the body */
    buf[2] = TPM_HT_TRANSIENT;
    packet.pos = 0;
    XMEMSET(&out, 0, sizeof(out));
    rc = TPM2_Packet_ParseNvPublic2(&packet, &out);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(packet.pos, packet.size);
    AssertIntEQ(packet.overflow, 0);
    AssertIntEQ(out.nvPublic.publicArea.nvIndex.nvIndex, 0);
    buf[2] = TPM_HT_EXTERNAL_NV;

    /* a size that ends before the fields do */
    buf[1] = 1;
    packet.pos = 0;
    rc = TPM2_Packet_ParseNvPublic2(&packet, &out);
    AssertIntEQ(rc, TPM_RC_SIZE);
    AssertIntEQ(packet.overflow, 1);
    AssertIntEQ(out.nvPublic.publicArea.externalNV.nvIndex, 0);

    /* a size that runs on after the fields */
    buf[1] = (byte)(in.size + 2);
    packet.size += 2;
    packet.pos = 0;
    packet.overflow = 0;
    rc = TPM2_Packet_ParseNvPublic2(&packet, &out);
    AssertIntEQ(rc, TPM_RC_SIZE);
    AssertIntEQ(packet.overflow, 1);
    packet.size -= 2;

    /* a size past the end of the response */
    buf[1] = (byte)(in.size + 1);
    packet.pos = 0;
    packet.overflow = 0;
    rc = TPM2_Packet_ParseNvPublic2(&packet, &out);
    AssertIntEQ(rc, TPM_RC_SIZE);
    AssertIntEQ(packet.overflow, 1);

    /* a response cut short inside the fields */
    buf[1] = (byte)in.size;
    packet.size -= 3;
    packet.pos = 0;
    packet.overflow = 0;
    rc = TPM2_Packet_ParseNvPublic2(&packet, &out);
    AssertIntEQ(rc, TPM_RC_SIZE);
    AssertIntEQ(packet.overflow, 1);

    /* a policy size past its buffer is cut to the buffer */
    ext->authPolicy.size = (UINT16)sizeof(ext->authPolicy.buffer) + 1;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = (int)sizeof(buf);
    TPM2_Packet_AppendNvPublic2(&packet, &in);
    AssertIntEQ(packet.overflow, 0);
    AssertIntEQ(ext->authPolicy.size, sizeof(ext->authPolicy.buffer));
    AssertIntEQ(in.size, 1 + 4 + 2 + 8 + 2 + ext->authPolicy.size + 2);

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_SHA256)
    /* Only the three Part 2 Table 238 selectors have a Name */
    in.nvPublic.handleType = TPM_HT_TRANSIENT;
    name.size = (UINT16)sizeof(name.name);
    AssertIntEQ(TPM2_HashNvPublic2(&in.nvPublic, name.name, &name.size),
        BAD_FUNC_ARG);
    XMEMSET(&in, 0, sizeof(in));
    in.nvPublic.handleType = TPM_HT_PERMANENT_NV;
    perm = &in.nvPublic.publicArea.permanentNV;
    perm->nvIndex = ((UINT32)TPM_HT_PERMANENT_NV << 24) + 5;
    perm->nameAlg = TPM_ALG_SHA256;
    perm->attributes = TPMA_NV_AUTHREAD | TPMA_NV_AUTHWRITE;
    perm->dataSize = 16;
    name.size = (UINT16)sizeof(name.name);
    AssertIntEQ(TPM2_HashNvPublic2(&in.nvPublic, name.name, &name.size), 0);
    legacyName.size = (UINT16)sizeof(legacyName.name);
    AssertIntEQ(TPM2_HashNvPublic(perm, legacyName.name, &legacyName.size),
        0);
    AssertIntEQ(name.size, legacyName.size);
    AssertIntEQ(XMEMCMP(name.name, legacyName.name, name.size), 0);
#endif

    printf("Test TPM2: %-47s Passed\n", "NV public 2 marshal:");
#else
    printf("Test TPM2: %-47s Skipped\n", "NV public 2 marshal:");
#endif
}

/* NV_DefineSpace2 defines an ordinary index that NV_ReadPublic2 reports with
 * the same public area and Name as NV_ReadPublic, with and without a
 * parameter encryption session. */
static void test_TPM2_NV_DefineSpace2_ReadPublic2(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    !defined(NO_SHA256) && MAX_SESSION_NUM > 1 && defined(WOLFTPM_NV_PUBLIC_2)
    int rc;
    int i;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION encSess;
    WOLFTPM2_HANDLE nvHandle;
    TPM2B_NONCE nonceTPM;
    NV_DefineSpace2_In defineIn;
    NV_ReadPublic2_In readPubIn;
    NV_ReadPublic2_Out readOut;
    NV_ReadPublic_In read1In;
    NV_ReadPublic_Out read1Out;
    NV_UndefineSpace_In undefIn;
    TPMS_NV_PUBLIC* pub;
    const word32 nvIndex = TPM_20_OWNER_NV_SPACE + 0x218;
    const byte nvAuth[] = "definespace2";

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&encSess, 0, sizeof(encSess));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM2: %-47s Skipped\n", "NV_DefineSpace2/NV_ReadPublic2:");
        return;
    }
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);

    AssertIntEQ(TPM2_NV_DefineSpace2(NULL), BAD_FUNC_ARG);
    AssertIntEQ(TPM2_NV_ReadPublic2(NULL, &readOut), BAD_FUNC_ARG);
    AssertIntEQ(TPM2_NV_ReadPublic2(&readPubIn, NULL), BAD_FUNC_ARG);

    /* a size past its buffer is refused before anything is sent */
    XMEMSET(&defineIn, 0, sizeof(defineIn));
    defineIn.authHandle = TPM_RH_OWNER;
    defineIn.publicInfo.nvPublic.handleType = TPM_HT_NV_INDEX;
    defineIn.auth.size = (UINT16)sizeof(defineIn.auth.buffer) + 1;
    AssertIntEQ(TPM2_NV_DefineSpace2(&defineIn), BAD_FUNC_ARG);
    defineIn.auth.size = 0;
    pub = &defineIn.publicInfo.nvPublic.publicArea.nvIndex;
    pub->authPolicy.size = (UINT16)sizeof(pub->authPolicy.buffer) + 1;
    AssertIntEQ(TPM2_NV_DefineSpace2(&defineIn), BAD_FUNC_ARG);
    XMEMSET(&defineIn.publicInfo, 0, sizeof(defineIn.publicInfo));
    defineIn.publicInfo.nvPublic.handleType = TPM_HT_EXTERNAL_NV;
    defineIn.publicInfo.nvPublic.publicArea.externalNV.authPolicy.size =
        (UINT16)sizeof(pub->authPolicy.buffer) + 1;
    AssertIntEQ(TPM2_NV_DefineSpace2(&defineIn), BAD_FUNC_ARG);

    XMEMSET(&undefIn, 0, sizeof(undefIn));
    undefIn.authHandle = TPM_RH_OWNER;
    undefIn.nvIndex = nvIndex;
    (void)TPM2_NV_UndefineSpace(&undefIn);

    XMEMSET(&readPubIn, 0, sizeof(readPubIn));
    readPubIn.nvIndex = nvIndex;
    XMEMSET(&read1In, 0, sizeof(read1In));
    read1In.nvIndex = nvIndex;

    /* a handle type that selects no public area */
    XMEMSET(&defineIn, 0, sizeof(defineIn));
    defineIn.authHandle = TPM_RH_OWNER;
    defineIn.publicInfo.nvPublic.handleType = TPM_HT_TRANSIENT;
    rc = TPM2_NV_DefineSpace2(&defineIn);
    if (WOLFTPM_IS_COMMAND_UNAVAILABLE(rc)) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM2: %-47s Skipped\n", "NV_DefineSpace2/NV_ReadPublic2:");
        return;
    }
    AssertIntEQ(rc & ~(0xF00 | TPM_RC_P), TPM_RC_SELECTOR);

    defineIn.auth.size = (UINT16)sizeof(nvAuth) - 1;
    XMEMCPY(defineIn.auth.buffer, nvAuth, defineIn.auth.size);
    defineIn.publicInfo.nvPublic.handleType = TPM_HT_NV_INDEX;
    pub = &defineIn.publicInfo.nvPublic.publicArea.nvIndex;
    pub->nvIndex = nvIndex;
    pub->nameAlg = TPM_ALG_SHA256;
    pub->attributes = (TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD |
        TPMA_NV_AUTHREAD | TPMA_NV_NO_DA);
    pub->dataSize = 32;

    XMEMSET(&nvHandle, 0, sizeof(nvHandle));
    nvHandle.hndl = nvIndex;
    nvHandle.name.size = (UINT16)sizeof(nvHandle.name.name);
    AssertIntEQ(TPM2_HashNvPublic(pub, nvHandle.name.name,
        &nvHandle.name.size), 0);

    for (i = 0; i < 2; i++) {
        if (i == 1) {
            rc = wolfTPM2_StartSession(&dev, &encSess, NULL, NULL,
                TPM_SE_HMAC, TPM_ALG_CFB);
            AssertIntEQ(rc, TPM_RC_SUCCESS);
            rc = wolfTPM2_SetAuthSession(&dev, 1, &encSess,
                (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
                 TPMA_SESSION_continueSession));
            AssertIntEQ(rc, TPM_RC_SUCCESS);
        }

        XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
        rc = TPM2_NV_DefineSpace2(&defineIn);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        if (i == 1) {
            AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
                sizeof(nonceTPM)), 0);
        }
        AssertIntEQ(TPM2_NV_DefineSpace2(&defineIn), TPM_RC_NV_DEFINED);

        /* a session HMAC would cover the Name, which this is the way to
         * learn, so the read takes no session */
        XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
        XMEMSET(&readOut, 0, sizeof(readOut));
        rc = TPM2_NV_ReadPublic2(&readPubIn, &readOut);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        AssertIntEQ(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
            sizeof(nonceTPM)), 0);
        XMEMSET(&read1Out, 0, sizeof(read1Out));
        rc = TPM2_NV_ReadPublic(&read1In, &read1Out);
        AssertIntEQ(rc, TPM_RC_SUCCESS);

        AssertIntEQ(readOut.nvPublic.nvPublic.handleType, TPM_HT_NV_INDEX);
        AssertIntEQ(readOut.nvPublic.size, read1Out.nvPublic.size + 1);
        pub = &readOut.nvPublic.nvPublic.publicArea.nvIndex;
        AssertIntEQ(pub->nvIndex, nvIndex);
        AssertIntEQ(pub->nameAlg, TPM_ALG_SHA256);
        AssertIntEQ(pub->attributes, read1Out.nvPublic.nvPublic.attributes);
        AssertIntEQ(pub->attributes & ~TPMA_NV_WRITTEN,
            (TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD | TPMA_NV_AUTHREAD |
             TPMA_NV_NO_DA));
        AssertIntEQ(pub->authPolicy.size, 0);
        AssertIntEQ(pub->dataSize, 32);
        AssertIntEQ(readOut.nvName.size, nvHandle.name.size);
        AssertIntEQ(XMEMCMP(readOut.nvName.name, nvHandle.name.name,
            nvHandle.name.size), 0);
        AssertIntEQ(read1Out.nvName.size, nvHandle.name.size);
        AssertIntEQ(XMEMCMP(read1Out.nvName.name, nvHandle.name.name,
            nvHandle.name.size), 0);

        if (i == 1) {
            wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
            wolfTPM2_UnloadHandle(&dev, &encSess.handle);
        }
        wolfTPM2_SetAuthPassword(&dev, 0, NULL);
        AssertIntEQ(TPM2_NV_UndefineSpace(&undefIn), TPM_RC_SUCCESS);
        AssertIntNE(TPM2_NV_ReadPublic2(&readPubIn, &readOut), TPM_RC_SUCCESS);
        pub = &defineIn.publicInfo.nvPublic.publicArea.nvIndex;
    }

    wolfTPM2_Cleanup(&dev);
    printf("Test TPM2: %-47s Passed\n", "NV_DefineSpace2/NV_ReadPublic2:");
#else
    printf("Test TPM2: %-47s Skipped\n", "NV_DefineSpace2/NV_ReadPublic2:");
#endif
}

/* An external NV index (TPM_HT_EXTERNAL_NV) is written and read with owner
 * authorization under a parameter encryption session, whose HMAC covers the
 * index Name: the wrapper must hash the TPMS_NV_PUBLIC_EXP_ATTR form. The
 * index type is optional, so a TPM that refuses it skips the test. */
static void test_wolfTPM2_NV_External(void)
{
#if defined(WOLFTPM_SWTPM) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    !defined(NO_SHA256) && MAX_SESSION_NUM > 1 && defined(WOLFTPM_NV_PUBLIC_2)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION encSess;
    WOLFTPM2_NV nv;
    NV_DefineSpace2_In defineIn;
    NV_ReadPublic2_In readPubIn;
    NV_ReadPublic2_Out readOut;
    NV_UndefineSpace_In undefIn;
    TPMS_NV_PUBLIC_EXP_ATTR* ext;
    TPMS_NV_PUBLIC legacy;
    TPM2B_NAME name;
    byte data[16];
    byte readBuf[16];
    word32 readSz;
    const word32 nvIndex = ((word32)TPM_HT_EXTERNAL_NV << 24) + 0x218;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&encSess, 0, sizeof(encSess));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM2: %-47s Skipped\n", "NV external index (client):");
        return;
    }
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);

    XMEMSET(&undefIn, 0, sizeof(undefIn));
    undefIn.authHandle = TPM_RH_OWNER;
    undefIn.nvIndex = nvIndex;
    (void)TPM2_NV_UndefineSpace(&undefIn);

    XMEMSET(&defineIn, 0, sizeof(defineIn));
    defineIn.authHandle = TPM_RH_OWNER;
    defineIn.publicInfo.nvPublic.handleType = TPM_HT_EXTERNAL_NV;
    ext = &defineIn.publicInfo.nvPublic.publicArea.externalNV;
    ext->nvIndex = nvIndex;
    ext->nameAlg = TPM_ALG_SHA256;
    ext->attributes = TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD | TPMA_NV_NO_DA;
    ext->dataSize = (UINT16)sizeof(data);
    rc = TPM2_NV_DefineSpace2(&defineIn);
    /* A TPM without DefineSpace2 or without external NV support */
    if (rc == TPM_RC_COMMAND_CODE ||
            (rc & ~(TPM_RC_N_MASK | TPM_RC_P)) == TPM_RC_HANDLE ||
            (rc & ~(TPM_RC_N_MASK | TPM_RC_P)) == TPM_RC_SELECTOR) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM2: %-47s Skipped\n", "NV external index (client):");
        return;
    }
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* The Name hashes the 64-bit attribute form */
    XMEMSET(&readPubIn, 0, sizeof(readPubIn));
    readPubIn.nvIndex = nvIndex;
    XMEMSET(&readOut, 0, sizeof(readOut));
    AssertIntEQ(TPM2_NV_ReadPublic2(&readPubIn, &readOut), TPM_RC_SUCCESS);
    AssertIntEQ(readOut.nvPublic.nvPublic.handleType, TPM_HT_EXTERNAL_NV);
    AssertIntEQ(readOut.nvPublic.size, 1 + 4 + 2 + 8 + 2 + 2);
    AssertIntEQ(readOut.nvPublic.nvPublic.publicArea.externalNV.attributes,
        ext->attributes);
    name.size = (UINT16)sizeof(name.name);
    AssertIntEQ(TPM2_HashNvPublic2(&readOut.nvPublic.nvPublic, name.name,
        &name.size), 0);
    AssertIntEQ(readOut.nvName.size, name.size);
    AssertIntEQ(XMEMCMP(readOut.nvName.name, name.name, name.size), 0);
    XMEMSET(&legacy, 0, sizeof(legacy));
    legacy.nvIndex = ext->nvIndex;
    legacy.nameAlg = ext->nameAlg;
    legacy.attributes = (TPMA_NV)ext->attributes;
    legacy.dataSize = ext->dataSize;
    name.size = (UINT16)sizeof(name.name);
    AssertIntEQ(TPM2_HashNvPublic(&legacy, name.name, &name.size), 0);
    AssertIntNE(XMEMCMP(readOut.nvName.name, name.name, name.size), 0);

    rc = wolfTPM2_StartSession(&dev, &encSess, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &encSess,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(data, 0x5C, sizeof(data));
    XMEMSET(&nv, 0, sizeof(nv));
    nv.handle.hndl = TPM_RH_OWNER;
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, data, sizeof(data), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(data));
    AssertIntEQ(XMEMCMP(readBuf, data, sizeof(data)), 0);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &encSess.handle);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    AssertIntEQ(TPM2_NV_UndefineSpace(&undefIn), TPM_RC_SUCCESS);

    wolfTPM2_Cleanup(&dev);
    printf("Test TPM2: %-47s Passed\n", "NV external index (client):");
#else
    printf("Test TPM2: %-47s Skipped\n", "NV external index (client):");
#endif
}

static void test_wolfTPM2_GetRandom(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_BUFFER rngData;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Test arguments */
    rc = wolfTPM2_GetRandom(NULL, rngData.buffer, sizeof(rngData.buffer));
    AssertIntNE(rc, 0);
    rc = wolfTPM2_GetRandom(&dev, NULL, sizeof(rngData.buffer));
    AssertIntNE(rc, 0);
    rc = wolfTPM2_GetRandom(&dev, rngData.buffer, 0);
    AssertIntEQ(rc, 0);

    /* Test success */
    rc = wolfTPM2_GetRandom(&dev, rngData.buffer, sizeof(rngData.buffer));

    AssertIntEQ(rc, 0);
    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s %s\n", "Get Random:",
        rc == 0 ? "Passed" : "Failed");
}

static void test_wolfTPM2_UnloadHandles_AllTransient(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    int eccSupported = 0;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_UnloadHandles_AllTransient(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    AssertIntEQ(wolfTPM2_IsAlgSupported(&dev, TPM_ALG_ECC, &eccSupported), 0);
    XMEMSET(&srk, 0, sizeof(srk));
    rc = wolfTPM2_CreateSRK(&dev, &srk,
        eccSupported ? TPM_ALG_ECC : TPM_ALG_RSA, NULL, 0);
    AssertIntEQ(rc, 0);
    AssertIntGE(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), 1);

    rc = wolfTPM2_UnloadHandles_AllTransient(&dev);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), 0);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s %s\n", "Unload All Transient:",
        rc == 0 ? "Passed" : "Failed");
}

static void test_wolfTPM2_HashFinish_BufferTooSmall(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_HASH hash;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    word32 digestSz;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    XMEMSET(&hash, 0, sizeof(hash));
    rc = wolfTPM2_HashStart(&dev, &hash, TPM_ALG_SHA256, NULL, 0);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_HashUpdate(&dev, &hash, (const byte*)"abc", 3);
    AssertIntEQ(rc, 0);

    /* Undersized buffer must be rejected, not silently truncated, and the
     * required size reported back to the caller. */
    digestSz = 1;
    rc = wolfTPM2_HashFinish(&dev, &hash, digest, &digestSz);
    AssertIntEQ(BUFFER_E, rc);
    AssertIntEQ(TPM_SHA256_DIGEST_SIZE, (int)digestSz);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s Passed\n", "HashFinish BufferTooSmall:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "HashFinish BufferTooSmall:");
#endif
}

static void test_TPM2_PCRSel(void)
{
    int rc = 0;
    TPML_PCR_SELECTION pcr;
    /* A selection followed by the storage one more bank would occupy */
    union {
        TPML_PCR_SELECTION pcr;
        byte raw[sizeof(TPML_PCR_SELECTION) + sizeof(TPMS_PCR_SELECTION)];
    } over;
    byte* past;
    TPMS_PCR_SELECTION pastSel;
    /* This array holds PCR indexes, not a select bitmap, so it is sized by the
     * number of indexes the test uses. PCR_SELECT_MAX is a byte count and is
     * only 1 in a reduced-PCR build (IMPLEMENTATION_PCR <= 8). */
    byte   pcrArray[3];
    word32 pcrArraySz;

    XMEMSET(&pcr, 0, sizeof(pcr));
    XMEMSET(pcrArray, 0, sizeof(pcrArray));

    pcrArraySz = 0;
    pcrArray[pcrArraySz++] = 1;
    pcrArray[pcrArraySz++] = 2;
    pcrArray[pcrArraySz++] = 3;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA, pcrArray, pcrArraySz);

    pcrArraySz = 0;
    pcrArray[pcrArraySz++] = 4;
    pcrArray[pcrArraySz++] = 5;
    pcrArray[pcrArraySz++] = 6;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA256, pcrArray, pcrArraySz);

    if (pcr.count != 2 ||
        pcr.pcrSelections[0].hash != TPM_ALG_SHA ||
        pcr.pcrSelections[0].pcrSelect[0] != 0x0E ||
        pcr.pcrSelections[1].hash != TPM_ALG_SHA256 ||
        pcr.pcrSelections[1].pcrSelect[0] != 0x70
    ) {
        rc = BAD_FUNC_ARG;
    }
    AssertIntEQ(rc, 0);

    /* Test bad case - invalid PCR */
    XMEMSET(&pcr, 0, sizeof(pcr));
    pcrArray[0] = PCR_LAST+1;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA256, pcrArray, 1);
    if (pcr.count != 0) {
        rc = BAD_FUNC_ARG;
    }
    AssertIntEQ(rc, 0);

    /* Test bad case - too many hash algorithms */
    XMEMSET(&pcr, 0, sizeof(pcr));
    pcrArray[0] = 1;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA, pcrArray, 1);
    pcrArray[0] = 2;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA256, pcrArray, 1);
    pcrArray[0] = 3;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA384, pcrArray, 1);
    pcrArray[0] = 4;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA512, pcrArray, 1);
    pcrArray[0] = 5;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA3_256, pcrArray, 1);
    pcrArray[0] = 6;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA3_384, pcrArray, 1);
    pcrArray[0] = 7;
    TPM2_SetupPCRSelArray(&pcr, TPM_ALG_SHA3_512, pcrArray, 1);
    if (pcr.count != HASH_COUNT) {
        rc = BAD_FUNC_ARG;
    }
    AssertIntEQ(rc, 0);

    /* Test bad case - count beyond the array. The slot past the end holds
     * the requested algorithm, so a search that runs off the array finds it
     * and would then set a PCR bit there. */
    XMEMSET(&over, 0, sizeof(over));
    XMEMSET(&pastSel, 0, sizeof(pastSel));
    pastSel.hash = TPM_ALG_SHA256;
    past = over.raw + ((byte*)over.pcr.pcrSelections - (byte*)&over.pcr) +
        (HASH_COUNT * sizeof(TPMS_PCR_SELECTION));
    XMEMCPY(past, &pastSel, sizeof(pastSel));
    over.pcr.count = HASH_COUNT + 1;
    TPM2_SetupPCRSel(&over.pcr, TPM_ALG_SHA256, 1);
    AssertIntEQ(over.pcr.count, HASH_COUNT + 1);
    AssertIntEQ(XMEMCMP(past, &pastSel, sizeof(pastSel)), 0);

    printf("Test TPM Wrapper: %-40s %s\n", "PCR Select Array:",
        rc == 0 ? "Passed" : "Failed");
}

/* Test NULL input handling for policy commands (security fix) */
static void test_TPM2_Policy_NULL_Args(void)
{
    int rc;
    #ifndef WOLFTPM2_NO_WOLFCRYPT
    const byte expectedDigest[TPM_SHA256_DIGEST_SIZE] = {
        0x4e, 0x35, 0x3a, 0xbb, 0x5b, 0x73, 0xa0, 0x8b,
        0x9c, 0x1c, 0x53, 0x1e, 0x02, 0x27, 0x9a, 0xa9,
        0x39, 0xb6, 0xb5, 0x61, 0x2d, 0xe3, 0x59, 0x6d,
        0x74, 0xfe, 0xd8, 0x99, 0x9b, 0xef, 0x13, 0xdf
    };
    byte pcrArray[1] = {0};
    byte pcrDigest[sizeof(TPML_PCR_SELECTION) + WC_MAX_DIGEST_SIZE + 1] = {0};
    byte digest[TPM_SHA256_DIGEST_SIZE];
    word32 digestSz = (word32)sizeof(digest);
    #endif

    /* Test NULL input handling for policy commands */
    rc = TPM2_PolicyPhysicalPresence(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    rc = TPM2_PolicyAuthValue(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    rc = TPM2_PolicyPassword(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    #ifndef WOLFTPM2_NO_WOLFCRYPT
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrArray,
        (word32)sizeof(pcrArray), NULL, 0, NULL, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrArray,
        (word32)sizeof(pcrArray), NULL, 0, digest, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, NULL,
        (word32)sizeof(pcrArray), NULL, 0, digest, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrArray, 0,
        NULL, 0, digest, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_NULL, pcrArray,
        (word32)sizeof(pcrArray), NULL, 0, digest, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* A nonzero PCR digest size requires backing digest data. */
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrArray,
        (word32)sizeof(pcrArray), NULL, 1, digest, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* An empty PCR digest is valid. */
    XMEMSET(digest, 0, sizeof(digest));
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrArray,
        (word32)sizeof(pcrArray), NULL, 0, digest, &digestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(digestSz, (word32)sizeof(expectedDigest));
    AssertIntEQ(XMEMCMP(digest, expectedDigest, sizeof(expectedDigest)), 0);

    /* Reject a caller-declared output capacity below the hash size. */
    digestSz = (word32)sizeof(digest) - 1;
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrArray,
        (word32)sizeof(pcrArray), NULL, 0, digest, &digestSz);
    AssertIntEQ(rc, BUFFER_E);

    /* Reject a PCR digest that cannot fit in the assembly buffer. */
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrArray,
        (word32)sizeof(pcrArray), pcrDigest, (word32)sizeof(pcrDigest), digest,
        &digestSz);
    AssertIntEQ(rc, BUFFER_E);
    #endif

    printf("Test TPM2:        %-40s Passed\n", "Policy NULL Args:");
}

/* A PCR index the selection cannot hold must be an error, not a policy that
 * is silently bound to fewer PCRs. */
static void test_wolfTPM2_PolicyPCR_IndexRange(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION trial;
    byte pcrLast[1];
    byte pcrPastLast[1];
    byte pcrMixed[2];
#ifndef WOLFTPM2_NO_WOLFCRYPT
    byte pcrDigest[TPM_SHA256_DIGEST_SIZE];
    byte digest[TPM_SHA256_DIGEST_SIZE];
    word32 digestSz;
#endif

    pcrLast[0] = (byte)PCR_LAST;
    pcrPastLast[0] = (byte)(PCR_LAST + 1);
    pcrMixed[0] = 7;
    pcrMixed[1] = (byte)(PCR_LAST + 1);

#ifndef WOLFTPM2_NO_WOLFCRYPT
    XMEMSET(pcrDigest, 0, sizeof(pcrDigest));
    XMEMSET(digest, 0, sizeof(digest));
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrPastLast,
        (word32)sizeof(pcrPastLast), pcrDigest, (word32)sizeof(pcrDigest),
        digest, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrMixed,
        (word32)sizeof(pcrMixed), pcrDigest, (word32)sizeof(pcrDigest),
        digest, &digestSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyPCRMake(TPM_ALG_SHA256, pcrLast,
        (word32)sizeof(pcrLast), pcrDigest, (word32)sizeof(pcrDigest),
        digest, &digestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&trial, 0, sizeof(trial));
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "PolicyPCR index range:");
        return;
    }
    rc = wolfTPM2_StartSession(&dev, &trial, NULL, NULL, TPM_SE_TRIAL,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyPCR(&dev, trial.handle.hndl, TPM_ALG_SHA256,
        pcrPastLast, (word32)sizeof(pcrPastLast));
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_PolicyPCR(&dev, trial.handle.hndl, TPM_ALG_SHA256,
        pcrMixed, (word32)sizeof(pcrMixed));
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_PolicyPCR(&dev, trial.handle.hndl, TPM_ALG_SHA256,
        pcrLast, (word32)sizeof(pcrLast));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    wolfTPM2_UnloadHandle(&dev, &trial.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "PolicyPCR index range:");
}

static void test_wolfTPM2_SetLocality(void)
{
    int rc = 0;
    WOLFTPM2_DEV dev;

    XMEMSET(&dev, 0, sizeof(dev));

    /* Argument validation. The Linux-kernel driver and Windows TBS backends
     * return NOT_COMPILED_IN before validating args, so only assert
     * BAD_FUNC_ARG on the SWTPM and built-in TIS backends. */
#if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_WINAPI)
    rc = wolfTPM2_SetLocality(NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SetLocality(&dev, -1);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SetLocality(&dev, 5);
    AssertIntEQ(rc, BAD_FUNC_ARG);
#endif

#if defined(WOLFTPM_SWTPM)
    /* SWTPM/mssim record-only path: records the locality for subsequent
     * commands with no TIS handshake, so it needs no live connection. */
    rc = wolfTPM2_SetLocality(&dev, 2);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.ctx.locality, 2);
#endif
    (void)rc;

    printf("Test TPM Wrapper: %-40s Passed\n", "SetLocality args/SWTPM:");
}

static void test_wolfTPM2_PolicyAuthValue_AuthOffset(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    const byte testAuth[] = {0x11, 0x22, 0x33, 0x44};
    int authDigestSz;
    int i;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "PolicyAuthValue Offset:");
        return;
    }
    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Configure session with SHA-256 auth hash and room for a session key */
    session.authHash = TPM_ALG_SHA256;
    session.handle.noSessionKey = 0;
    authDigestSz = TPM2_GetHashDigestSize(TPM_ALG_SHA256);
    AssertIntEQ(authDigestSz, TPM_SHA256_DIGEST_SIZE);

    /* Pre-fill the HMAC key region with a sentinel */
    XMEMSET(session.handle.auth.buffer, 0xFF, authDigestSz);

    rc = wolfTPM2_PolicyAuthValue(&dev, &session, testAuth,
        (int)sizeof(testAuth));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Verify auth.size = authDigestSz + authSz */
    AssertIntEQ(session.handle.auth.size,
        authDigestSz + (int)sizeof(testAuth));

    /* Verify HMAC key slot [0..authDigestSz-1] is preserved (still 0xFF) */
    for (i = 0; i < authDigestSz; i++) {
        AssertIntEQ(session.handle.auth.buffer[i], 0xFF);
    }

    /* Verify auth placed at offset [authDigestSz..authDigestSz+authSz-1] */
    AssertIntEQ(XMEMCMP(&session.handle.auth.buffer[authDigestSz],
        testAuth, sizeof(testAuth)), 0);

    /* Verify policyAuth flag is set */
    AssertIntEQ(session.handle.policyAuth, 1);

    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s Passed\n", "PolicyAuthValue Offset:");
#endif
}

/* Without a session key the authValue has the whole auth buffer, which is
 * what an authValue as long as a SHA-512 digest needs. */
static void test_wolfTPM2_PolicyAuthValue_NoSessionKey(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    byte testAuth[sizeof(session.handle.auth.buffer)];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(testAuth, 0x5A, sizeof(testAuth));

    /* a session key in front leaves that much less room */
    session.authHash = TPM_ALG_SHA256;
    rc = wolfTPM2_PolicyAuthValue(&dev, &session, testAuth,
        (int)sizeof(testAuth) - TPM_SHA256_DIGEST_SIZE + 1);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(session.handle.auth.size, 0);

#ifndef WOLFTPM_WINAPI
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "PolicyAuthValue no key:");
        return;
    }
    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.noSessionKey, 1);

    rc = wolfTPM2_PolicyAuthValue(&dev, &session, testAuth,
        (int)sizeof(testAuth));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.auth.size, (int)sizeof(testAuth));
    AssertIntEQ(XMEMCMP(session.handle.auth.buffer, testAuth,
        sizeof(testAuth)), 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_Cleanup(&dev);
#endif

    printf("Test TPM Wrapper: %-40s Passed\n", "PolicyAuthValue no key:");
#endif
}

static void test_wolfTPM2_SetAuthHandle_PolicyAuthOffset(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_HANDLE handle;
    TPM2_AUTH_SESSION sessionBefore;
    int authDigestSz;
    int maxAuthSz;
    int i;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&handle, 0, sizeof(handle));
    XMEMSET(&sessionBefore, 0, sizeof(sessionBefore));

    (void)wolfTPM2_Init(&dev, TPM2_IoCb, NULL);

    /* Configure session 0 with SHA-256 auth hash and a non-PW session handle */
    dev.session[0].authHash = TPM_ALG_SHA256;
    dev.session[0].sessionHandle = 0x02000000; /* HMAC session handle */
    authDigestSz = TPM2_GetHashDigestSize(TPM_ALG_SHA256);
    AssertIntEQ(authDigestSz, TPM_SHA256_DIGEST_SIZE);

    /* Pre-fill the HMAC key region with sentinel */
    XMEMSET(dev.session[0].auth.buffer, 0xFF, authDigestSz);

    /* Set up handle with policyAuth and auth data */
    handle.policyAuth = 1;
    handle.auth.size = 4;
    handle.auth.buffer[0] = 0x11;
    handle.auth.buffer[1] = 0x22;
    handle.auth.buffer[2] = 0x33;
    handle.auth.buffer[3] = 0x44;
    handle.name.size = 2;
    handle.name.name[0] = 0xAA;
    handle.name.name[1] = 0xBB;

    /* Test wolfTPM2_SetAuthHandle policyAuth branch */
    rc = wolfTPM2_SetAuthHandle(&dev, 0, &handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Verify auth.size = authDigestSz + authSz */
    AssertIntEQ(dev.session[0].auth.size,
        authDigestSz + (int)handle.auth.size);

    /* Verify HMAC key slot [0..authDigestSz-1] preserved */
    for (i = 0; i < authDigestSz; i++) {
        AssertIntEQ(dev.session[0].auth.buffer[i], 0xFF);
    }

    /* Verify auth at offset [authDigestSz..] */
    AssertIntEQ(XMEMCMP(&dev.session[0].auth.buffer[authDigestSz],
        handle.auth.buffer, handle.auth.size), 0);

    /* Now test wolfTPM2_SetAuthHandleName policyAuth branch */
    XMEMSET(dev.session[0].auth.buffer, 0xEE, authDigestSz);
    dev.session[0].auth.size = 0;

    rc = wolfTPM2_SetAuthHandleName(&dev, 0, &handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Verify auth.size = authDigestSz + authSz */
    AssertIntEQ(dev.session[0].auth.size,
        authDigestSz + (int)handle.auth.size);

    /* Verify HMAC key slot [0..authDigestSz-1] preserved */
    for (i = 0; i < authDigestSz; i++) {
        AssertIntEQ(dev.session[0].auth.buffer[i], 0xEE);
    }

    /* Verify auth at offset [authDigestSz..] */
    AssertIntEQ(XMEMCMP(&dev.session[0].auth.buffer[authDigestSz],
        handle.auth.buffer, handle.auth.size), 0);

    /* Verify the largest combined digest and authorization fits exactly. */
    maxAuthSz = (int)sizeof(dev.session[0].auth.buffer) - authDigestSz;
    AssertIntGT(maxAuthSz, 0);
    handle.auth.size = (word16)maxAuthSz;
    XMEMSET(handle.auth.buffer, 0x5A, handle.auth.size);
    handle.name.size = (word16)sizeof(handle.name.name);
    XMEMSET(handle.name.name, 0xA5, handle.name.size);

    rc = wolfTPM2_SetAuthHandle(&dev, 0, &handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].auth.size,
        (int)sizeof(dev.session[0].auth.buffer));
    AssertIntEQ(XMEMCMP(&dev.session[0].auth.buffer[authDigestSz],
        handle.auth.buffer, handle.auth.size), 0);
    AssertIntEQ(dev.session[0].name.size,
        (int)sizeof(dev.session[0].name.name));
    AssertIntEQ(XMEMCMP(dev.session[0].name.name, handle.name.name,
        handle.name.size), 0);

    /* Reject one byte beyond the remaining auth capacity without mutation. */
    handle.auth.size = (word16)(maxAuthSz + 1);
    XMEMCPY(&sessionBefore, &dev.session[0], sizeof(sessionBefore));
    rc = wolfTPM2_SetAuthHandle(&dev, 0, &handle);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(XMEMCMP(&dev.session[0], &sessionBefore,
        sizeof(sessionBefore)), 0);

    /* Reject an oversized name without mutating the session. */
    handle.auth.size = 4;
    handle.name.size = (word16)(sizeof(handle.name.name) + 1U);
    XMEMCPY(&sessionBefore, &dev.session[0], sizeof(sessionBefore));
    rc = wolfTPM2_SetAuthHandle(&dev, 0, &handle);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(XMEMCMP(&dev.session[0], &sessionBefore,
        sizeof(sessionBefore)), 0);

    /* Reject a non-hash session algorithm without mutating the session. */
    handle.name.size = 2;
    dev.session[0].authHash = TPM_ALG_NULL;
    XMEMCPY(&sessionBefore, &dev.session[0], sizeof(sessionBefore));
    rc = wolfTPM2_SetAuthHandle(&dev, 0, &handle);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(XMEMCMP(&dev.session[0], &sessionBefore,
        sizeof(sessionBefore)), 0);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s Passed\n", "SetAuthHandle PolicyAuth:");
#endif
}

/* Verify wolfTPM2_StartSession enables encrypt/decrypt attributes for
 * salted (tpmKey-only, bind == NULL) sessions when caller selects a
 * symmetric algorithm. Per TPM 2.0 spec, salted sessions have valid
 * shared-secret state for parameter encryption. */
static void test_wolfTPM2_StartSession_SaltedEncryptAttrs(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY tpmKey;
    WOLFTPM2_SESSION session;
    TPMA_SESSION expected = TPMA_SESSION_decrypt | TPMA_SESSION_encrypt;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmKey, 0, sizeof(tpmKey));
    XMEMSET(&session, 0, sizeof(session));

    /* Initialize so TPM2_GetNonceNoLock and dependent code paths have a
     * valid context. Skip if no TPM is reachable. */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tStartSession salted enc attrs:\tSkipped\n");
        return;
    }

    /* tpmKey with a non-NULL handle, no auth */
    tpmKey.handle.hndl = 0x80000000;

    /* The call will fail later (no real key with that handle) but the
     * SetAuth path that sets sessionAttributes runs first. */
    (void)wolfTPM2_StartSession(&dev, &session, &tpmKey, NULL,
        TPM_SE_HMAC, TPM_ALG_CFB);

    AssertIntEQ((int)(dev.session[0].sessionAttributes & expected),
        (int)expected);

    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tStartSession salted enc attrs:\tPassed\n");
#endif
}

static void test_wolfTPM2_StartSession_ex_authHash(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_SHA512)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tStartSession_ex SHA512:\tSkipped\n");
        return;
    }

    /* default (SHA-256) selected via TPM_ALG_NULL */
    rc = wolfTPM2_StartSession_ex(&dev, &session, NULL, NULL,
        TPM_SE_POLICY, TPM_ALG_NULL, TPM_ALG_NULL);
    if (rc == TPM_RC_SUCCESS) {
        AssertIntEQ(session.authHash, WOLFTPM2_WRAP_DIGEST);
        wolfTPM2_UnloadHandle(&dev, &session.handle);
    }

    /* explicit SHA-512 selection */
    rc = wolfTPM2_StartSession_ex(&dev, &session, NULL, NULL,
        TPM_SE_POLICY, TPM_ALG_NULL, TPM_ALG_SHA512);
    if (rc == TPM_RC_SUCCESS) {
        AssertIntEQ(session.authHash, TPM_ALG_SHA512);
        wolfTPM2_UnloadHandle(&dev, &session.handle);
        printf("Test TPM Wrapper:\tStartSession_ex SHA512:\tPassed\n");
    }
    else {
        printf("Test TPM Wrapper:\tStartSession_ex SHA512:\tSkipped\n");
    }

    /* a session hash weaker than the default is rejected (no TPM needed) */
#ifndef NO_SHA
    if (TPM2_GetHashDigestSize(TPM_ALG_SHA1) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        rc = wolfTPM2_StartSession_ex(&dev, &session, NULL, NULL,
            TPM_SE_POLICY, TPM_ALG_NULL, TPM_ALG_SHA1);
        AssertIntEQ(rc, BAD_FUNC_ARG);
    }
#endif

    wolfTPM2_Cleanup(&dev);
#endif
}

/* Bind an AES-CFB param-enc session to an EmptyAuth SRK and create a child
 * under it. The pre-fix code left a bound EmptyAuth sessionKey empty, breaking
 * the HMAC; this command fails pre-fix. */
static void test_wolfTPM2_BoundSession_EmptyAuth_ParamEnc(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY child;
    WOLFTPM2_SESSION session;
    TPMT_PUBLIC publicTemplate;
#if !defined(NO_RSA)
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&child, 0, sizeof(child));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));

    /* Skip cleanly when no TPM is reachable. */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tBound EmptyAuth param-enc:\tSkipped\n");
        return;
    }

    /* Storage root key with an EmptyAuth (auth NULL, authSz 0). */
    rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, NULL, 0);
    if (rc != 0) {
        /* Environmental (TPM busy / unsupported). Treat as skip. */
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tBound EmptyAuth param-enc:\tSkipped\n");
        return;
    }

    /* Bind an HMAC session to the EmptyAuth SRK with AES-CFB param enc. */
    rc = wolfTPM2_StartSession(&dev, &session, NULL, &srk.handle,
        TPM_SE_HMAC, TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Slot 1: the create/load wrappers own slot 0 (parent auth), so the
     * param-enc session lives in slot 1 to survive into the command. */
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Create+load a child under the EmptyAuth SRK; fails pre-fix. */
#if !defined(NO_RSA)
    rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA);
#else
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
#endif
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_CreateAndLoadKey(&dev, &child, &srk.handle,
        &publicTemplate, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Clear the session slot, then release handles. */
    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &child.handle);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tBound EmptyAuth param-enc:\tPassed\n");
#endif
}

/* HMAC start/update/finish with a parameter encryption session in slot 1.
 * TPM2_HMAC_Start authorizes the key handle, so the session cpHash needs the
 * key Name; the sequence handle used after that has an empty Name. */
static void test_wolfTPM2_Hmac_ParamEnc(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_HMAC hmac;
    WOLFTPM2_SESSION session;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    word32 digestSz;
    const byte keyAuth[] = "hmacparamencauth";
    /* RFC 4231 Test Case 1 */
    const byte hmacKey[] = {
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b
    };
    const byte hmacData[] = "Hi There";
    const byte hmacExp[TPM_SHA256_DIGEST_SIZE] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,
        0xaf,0x0b,0xf1,0x2b,0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,
        0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };
#if !defined(NO_RSA)
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&hmac, 0, sizeof(hmac));
    XMEMSET(&session, 0, sizeof(session));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tHMAC param-enc session:\tSkipped\n");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, NULL, 0);
    if (rc != 0) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tHMAC param-enc session:\tSkipped\n");
        return;
    }

    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_HmacStart(&dev, &hmac, &srk.handle, TPM_ALG_SHA256,
        hmacKey, (word32)sizeof(hmacKey), keyAuth, (word32)sizeof(keyAuth)-1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    /* the session stayed in slot 1 for the commands above */
    AssertIntEQ(dev.session[1].sessionHandle, session.handle.hndl);
    rc = wolfTPM2_HmacUpdate(&dev, &hmac, hmacData,
        (word32)sizeof(hmacData)-1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_HmacFinish(&dev, &hmac, digest, &digestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)digestSz, TPM_SHA256_DIGEST_SIZE);
    AssertIntEQ(XMEMCMP(digest, hmacExp, sizeof(hmacExp)), 0);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &hmac.key.handle);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tHMAC param-enc session:\tPassed\n");
#else
    printf("Test TPM Wrapper:\tHMAC param-enc session:\tSkipped\n");
#endif
}

/* TPM2_ObjectChangeAuth has two handles, so an HMAC session on it hashes the
 * Name of the parent as well as that of the key. The parent is not authorized,
 * so a session bound to it encrypts with the session key alone. */
static void test_wolfTPM2_ChangeAuthKey_ParamEnc(int bound)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY child;
    WOLFTPM2_SESSION session;
    TPMT_PUBLIC publicTemplate;
    const byte srkAuth[] = "parentauth";
    const byte oldAuth[] = "childauth";
    const byte newAuth[] = "newchildauth";
    const char* name = bound ? "ChangeAuthKey bound param-enc:" :
                               "ChangeAuthKey param-enc:";
#ifdef HAVE_ECC
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&child, 0, sizeof(child));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", name);
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, bound ? srkAuth : NULL,
        bound ? (int)sizeof(srkAuth) - 1 : 0);
    if (rc != 0) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper: %-40s Skipped\n", name);
        return;
    }

#ifdef HAVE_ECC
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
#else
    rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA);
#endif
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreateAndLoadKey(&dev, &child, &srk.handle,
        &publicTemplate, oldAuth, (int)sizeof(oldAuth) - 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &session, NULL,
        bound ? &srk.handle : NULL, TPM_SE_HMAC, TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_ChangeAuthKey(&dev, &child, &srk.handle, newAuth,
        (int)sizeof(newAuth) - 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)child.handle.auth.size, (int)sizeof(newAuth) - 1);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &child.handle);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", name);
#else
    (void)bound;
#endif
}

/* A policy session set in slot 0 is still there after a second session is
 * started, so the EK policy authorizes the command that follows. */
static void test_wolfTPM2_StartSession_KeepsSlot0(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY ek;
    WOLFTPM2_KEYBLOB child;
    WOLFTPM2_SESSION policy;
    WOLFTPM2_SESSION enc;
    TPMT_PUBLIC publicTemplate;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&ek, 0, sizeof(ek));
    XMEMSET(&child, 0, sizeof(child));
    XMEMSET(&policy, 0, sizeof(policy));
    XMEMSET(&enc, 0, sizeof(enc));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tStartSession keeps slot 0:\tSkipped\n");
        return;
    }
    rc = wolfTPM2_CreateEK(&dev, &ek, TPM_ALG_ECC);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    ek.handle.policyAuth = 1;

    rc = wolfTPM2_CreateAuthSession_EkPolicy(&dev, &policy);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &policy, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &enc, &ek, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].sessionHandle, policy.handle.hndl);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &enc,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_GetKeyTemplate_ECC_AIK(&publicTemplate);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreateKey(&dev, &child, &ek.handle, &publicTemplate,
        NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* the policy session was used up, so load with a second one */
    rc = wolfTPM2_CreateAuthSession_EkPolicy(&dev, &policy);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &policy, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_LoadKey(&dev, &child, &ek.handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    wolfTPM2_UnloadHandle(&dev, &child.handle);
    wolfTPM2_UnloadHandle(&dev, &enc.handle);
    wolfTPM2_UnloadHandle(&dev, &ek.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tStartSession keeps slot 0:\tPassed\n");
#endif
}

/* The TPM keeps an authValue without its trailing zeros, and that is what
 * goes in front of the salt in the session key of a bound and salted session.
 * wolfTPM2_CreatePrimaryKey pads a short auth with zeros. */
static void test_wolfTPM2_BoundSaltedSession_PaddedAuth(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY child;
    WOLFTPM2_SESSION session;
    TPMT_PUBLIC publicTemplate;
    const byte srkAuth[] = "shortauth";
#ifdef HAVE_ECC
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&child, 0, sizeof(child));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tBound salted padded auth:\tSkipped\n");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, srkAuth,
        (int)sizeof(srkAuth) - 1);
    if (rc != 0) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tBound salted padded auth:\tSkipped\n");
        return;
    }
    AssertIntGT((int)srk.handle.auth.size, (int)sizeof(srkAuth) - 1);

    rc = wolfTPM2_StartSession(&dev, &session, &srk, &srk.handle,
        TPM_SE_HMAC, TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

#ifdef HAVE_ECC
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
#else
    rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA);
#endif
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreateAndLoadKey(&dev, &child, &srk.handle,
        &publicTemplate, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &child.handle);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tBound salted padded auth:\tPassed\n");
#endif
}

/* A bound session that authorizes its own bind entity adds the authValue to
 * the parameter encryption key, also without its trailing zeros. The SHA-384
 * Name pads the auth past the SHA-256 block size together with the session
 * key, where the zeros would change the key. */
static void test_wolfTPM2_BoundOwnEntity_PaddedAuth(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY primary;
    WOLFTPM2_SESSION session;
    TPMT_PUBLIC publicTemplate;
    Create_In createIn;
    Create_Out createOut;
    Load_In loadIn;
    Load_Out loadOut;
    FlushContext_In flushCtx;
    const byte primaryAuth[] = "shortauth";
    const byte childAuth[] = "childauth";

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&primary, 0, sizeof(primary));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "Bound own-entity padded auth:");
        return;
    }
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_restricted | TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    publicTemplate.nameAlg = TPM_ALG_SHA384;
    rc = wolfTPM2_CreatePrimaryKey(&dev, &primary, TPM_RH_OWNER,
        &publicTemplate, primaryAuth, (int)sizeof(primaryAuth) - 1);
    if (rc != 0) {
        /* no SHA-384 */
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "Bound own-entity padded auth:");
        return;
    }
    AssertIntEQ((int)primary.handle.auth.size, TPM_SHA384_DIGEST_SIZE);

    rc = wolfTPM2_StartSession(&dev, &session, NULL, &primary.handle,
        TPM_SE_HMAC, TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthHandleName(&dev, 0, &primary.handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* the sensitive area goes out and the private area comes back encrypted,
     * so the child only loads when both used the key the TPM derived */
    XMEMSET(&createIn, 0, sizeof(createIn));
    XMEMSET(&createOut, 0, sizeof(createOut));
    createIn.parentHandle = primary.handle.hndl;
    createIn.inSensitive.sensitive.userAuth.size =
        (UINT16)sizeof(childAuth) - 1;
    XMEMCPY(createIn.inSensitive.sensitive.userAuth.buffer, childAuth,
        sizeof(childAuth) - 1);
    rc = wolfTPM2_GetKeyTemplate_ECC(&createIn.inPublic.publicArea,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = TPM2_Create(&createIn, &createOut);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(&loadIn, 0, sizeof(loadIn));
    XMEMSET(&loadOut, 0, sizeof(loadOut));
    loadIn.parentHandle = primary.handle.hndl;
    XMEMCPY(&loadIn.inPrivate, &createOut.outPrivate, sizeof(loadIn.inPrivate));
    XMEMCPY(&loadIn.inPublic, &createOut.outPublic, sizeof(loadIn.inPublic));
    rc = TPM2_Load(&loadIn, &loadOut);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    XMEMSET(&flushCtx, 0, sizeof(flushCtx));
    flushCtx.flushHandle = loadOut.objectHandle;
    TPM2_FlushContext(&flushCtx);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_UnloadHandle(&dev, &primary.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "Bound own-entity padded auth:");
#endif
}

/* Run TPM2_CreateLoaded under a salted AES-CFB param-enc session. Pre-fix the
 * missing response outHandleCnt mis-parsed the rpHash offset and the reply was
 * rejected with TPM_RC_HMAC. */
static void test_wolfTPM2_CreateLoaded_ParamEnc(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEYBLOB child;
    WOLFTPM2_SESSION session;
    TPMT_PUBLIC publicTemplate;
#if !defined(NO_RSA)
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&child, 0, sizeof(child));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));

    /* Skip cleanly when no TPM is reachable. */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tCreateLoaded param-enc:\tSkipped\n");
        return;
    }

    rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, NULL, 0);
    if (rc != 0) {
        /* Environmental (TPM busy / unsupported). Treat as skip. */
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tCreateLoaded param-enc:\tSkipped\n");
        return;
    }

    /* Salted AES-CFB parameter-encryption session in slot 1; slot 0 is left
     * for the parent auth that wolfTPM2_CreateLoadedKey sets internally. */
    rc = wolfTPM2_StartSession(&dev, &session, &srk, NULL,
        TPM_SE_HMAC, TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

#if !defined(NO_RSA)
    rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA);
#else
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
#endif
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* CreateLoaded under the param-enc session. Fails pre-fix with
     * TPM_RC_HMAC; a TPM that does not implement CreateLoaded is a skip. */
    rc = wolfTPM2_CreateLoadedKey(&dev, &child, &srk.handle,
        &publicTemplate, NULL, 0);
    if (WOLFTPM_IS_COMMAND_UNAVAILABLE(rc)) {
        printf("Test TPM Wrapper:\tCreateLoaded param-enc:\tSkipped\n");
    }
    else {
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        wolfTPM2_UnloadHandle(&dev, &child.handle);
        printf("Test TPM Wrapper:\tCreateLoaded param-enc:\tPassed\n");
    }

    /* Clear the session slot, then release handles. */
    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
#else
    printf("Test TPM Wrapper:\tCreateLoaded param-enc:\tSkipped\n");
#endif
}

/* Exercise the bound-own-entity branch of TPM2_ParamEncBindKey: the
 * parameter-encryption key for a session that authorizes its own bind entity
 * is sessionKey || authValue. An HMAC session cannot authorize in slot 0, so
 * this uses a bound policy session (the examples/nvram/extend.c pattern): write
 * a POLICYWRITE NV index (policy PolicyPCR(16), auth "cpusecret") under a bound
 * AES-CFB policy session, then read it back. A wrong param-enc key corrupts the
 * stored data even though the write command itself succeeds. */
static void test_wolfTPM2_BoundOwnEntity_ParamEnc(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    WOLFTPM2_SESSION trial;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_AUTH_INDEX;
    const byte nvAuth[] = "cpusecret";
    const int nvAuthSz = (int)sizeof(nvAuth) - 1;
    word32 nvAttributes;
    byte policyDigest[TPM_SHA256_DIGEST_SIZE];
    word32 policyDigestSz = (word32)sizeof(policyDigest);
    byte pcrArray[1];
    byte buf[8];
    byte readBuf[8];
    word32 readSz;
    UINT16 sessAuthSz;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&trial, 0, sizeof(trial));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(policyDigest, 0, sizeof(policyDigest));
    XMEMSET(buf, 0x11, sizeof(buf));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    pcrArray[0] = 16; /* resettable debug PCR */

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tBound own-entity param-enc:\tSkipped\n");
        return;
    }

    /* Compute the index authPolicy = PolicyPCR(16) with a trial session
     * (the write helper re-runs PolicyPCR with the same selection). */
    rc = wolfTPM2_StartSession(&dev, &trial, NULL, NULL, TPM_SE_TRIAL,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyPCR(&dev, trial.handle.hndl, TPM_ALG_SHA256,
        pcrArray, 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_GetPolicyDigest(&dev, trial.handle.hndl, policyDigest,
        &policyDigestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_UnloadHandle(&dev, &trial.handle);

    parent.hndl = TPM_RH_OWNER;
    nvAttributes = TPMA_NV_POLICYWRITE | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA;
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(buf), (byte*)nvAuth, nvAuthSz,
        policyDigest, (int)policyDigestSz);
    if (rc != 0 && rc != TPM_RC_NV_DEFINED) {
        /* Environmental (NV space / unsupported). Treat as skip. */
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tBound own-entity param-enc:\tSkipped\n");
        return;
    }
    /* Load the NV handle's auth and Name for the bind. */
    rc = wolfTPM2_NVOpen(&dev, &nv, nvIndex, (byte*)nvAuth, nvAuthSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Bound AES-CFB policy session (slot 0) authorizing its own bind entity. */
    rc = wolfTPM2_StartSession(&dev, &session, NULL, &nv.handle,
        TPM_SE_POLICY, TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Write under the bound policy session - the data is parameter-encrypted
     * with the folded key. */
    rc = wolfTPM2_NVWriteAuthPolicy(&dev, &session, TPM_ALG_SHA256, pcrArray, 1,
        &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* a session that cannot be set stops the command */
    sessAuthSz = session.handle.auth.size;
    session.handle.auth.size = (UINT16)sizeof(session.handle.auth.buffer) + 1;
    rc = wolfTPM2_NVWriteAuthPolicy(&dev, &session, TPM_ALG_SHA256, pcrArray, 1,
        &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, BUFFER_E);
    session.handle.auth.size = sessAuthSz;

    /* Read back with plain password auth (no param enc) and verify the data
     * round-tripped. A doubled or dropped bind authValue would have stored
     * garbage even though the write command itself succeeded. */
    wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_SetAuthHandle(&dev, 0, &nv.handle);
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);

    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tBound own-entity param-enc:\tPassed\n");
#else
    printf("Test TPM Wrapper:\tBound own-entity param-enc:\tSkipped\n");
#endif
}

/* A policy session authorizes in slot 0 while a separate AES-CFB session in
 * slot 1 encrypts the parameters, so the slot 0 HMAC must also cover the
 * slot 1 nonceTPM in both directions. */
static void test_wolfTPM2_SplitParamEncSession(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION policySess;
    WOLFTPM2_SESSION encSess;
    WOLFTPM2_SESSION trial;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_AUTH_INDEX;
    word32 nvAttributes;
    byte policyDigest[TPM_SHA256_DIGEST_SIZE];
    word32 policyDigestSz = (word32)sizeof(policyDigest);
    byte pcrArray[1];
    byte buf[16];
    byte readBuf[16];
    word32 readSz;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&policySess, 0, sizeof(policySess));
    XMEMSET(&encSess, 0, sizeof(encSess));
    XMEMSET(&trial, 0, sizeof(trial));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(policyDigest, 0, sizeof(policyDigest));
    XMEMSET(buf, 0x5A, sizeof(buf));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    pcrArray[0] = 16; /* resettable debug PCR */

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tSplit param-enc session:\tSkipped\n");
        return;
    }

    rc = wolfTPM2_StartSession(&dev, &trial, NULL, NULL, TPM_SE_TRIAL,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyPCR(&dev, trial.handle.hndl, TPM_ALG_SHA256,
        pcrArray, 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_GetPolicyDigest(&dev, trial.handle.hndl, policyDigest,
        &policyDigestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_UnloadHandle(&dev, &trial.handle);

    parent.hndl = TPM_RH_OWNER;
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    nvAttributes = TPMA_NV_POLICYWRITE | TPMA_NV_POLICYREAD | TPMA_NV_NO_DA;
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(buf), NULL, 0, policyDigest, (int)policyDigestSz);
    if (rc != 0) {
        /* Environmental (NV space / unsupported). Treat as skip. */
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tSplit param-enc session:\tSkipped\n");
        return;
    }

    /* Start both first: StartSession resets slot 0 to password auth */
    rc = wolfTPM2_StartSession(&dev, &policySess, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_StartSession(&dev, &encSess, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &policySess,
        TPMA_SESSION_continueSession);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &encSess,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_NVWriteAuthPolicy(&dev, &policySess, TPM_ALG_SHA256,
        pcrArray, 1, &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_PolicyRestart(&dev, policySess.handle.hndl);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &policySess, TPM_ALG_SHA256,
        pcrArray, 1, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &encSess.handle);
    wolfTPM2_UnloadHandle(&dev, &policySess.handle);
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tSplit param-enc session:\tPassed\n");
#else
    printf("Test TPM Wrapper:\tSplit param-enc session:\tSkipped\n");
#endif
}

/* Multi-chunk NV write plus rewrite under an HMAC parameter encryption
 * session; a stale cached NV index name would fail the session HMAC. */
static void test_wolfTPM2_NVWriteChunked(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX;
    const byte nvAuth[] = "chunkedwriteauth";
    word32 nvAttributes;
    /* 3 chunks; under the 1664 byte SLB9670 NV index max */
    byte buf[MAX_NV_BUFFER_SIZE*2 + 64];
    byte readBuf[sizeof(buf)];
    word32 readSz;
    word32 i;
    const byte rejectedData[] = "nv-write-payload";
    int residueFound = 0;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    for (i = 0; i < (word32)sizeof(buf); i++) {
        buf[i] = (byte)(i & 0xFF);
    }

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tNV write chunked:\tSkipped\n");
        return;
    }

    parent.hndl = TPM_RH_OWNER;
    rc = wolfTPM2_GetNvAttributesTemplate(parent.hndl, &nvAttributes);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_NVCreateAuth(&dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(buf), nvAuth, (int)sizeof(nvAuth)-1);
    if (rc == TPM_RC_NV_DEFINED) {
        wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
        XMEMSET(&nv, 0, sizeof(nv));
        rc = wolfTPM2_NVCreateAuth(&dev, &parent, &nv, nvIndex, nvAttributes,
            (word32)sizeof(buf), nvAuth, (int)sizeof(nvAuth)-1);
    }
    if (rc != 0) {
        /* NV limits vary by device. */
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tNV write chunked:\tSkipped\n");
        return;
    }

    /* The parameter session HMAC binds the NV index name. */
    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    wolfTPM2_SetAuthHandle(&dev, 0, &nv.handle);

    /* First write sets TPMA_NV_WRITTEN. */
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);
    for (i = 0; i < (word32)sizeof(dev.ctx.cmdBuf); i++) {
        AssertIntEQ(dev.ctx.cmdBuf[i], 0);
    }

    /* Rewrite uses the stable name. */
    for (i = 0; i < (word32)sizeof(buf); i++) {
        buf[i] = (byte)(~i & 0xFF);
    }
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(readBuf, 0, sizeof(readBuf));
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);
    for (i = 0; i < (word32)sizeof(dev.ctx.cmdBuf); i++) {
        AssertIntEQ(dev.ctx.cmdBuf[i], 0);
    }

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_SetAuthHandle(&dev, 0, &nv.handle);

    /* A rejected write must not leave its request payload in cmdBuf. */
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, (byte*)rejectedData,
        (word32)sizeof(rejectedData) - 1, (word32)sizeof(buf));
    AssertIntNE(rc, TPM_RC_SUCCESS);
    for (i = 0; i <= (word32)sizeof(dev.ctx.cmdBuf) -
            ((word32)sizeof(rejectedData) - 1); i++) {
        if (XMEMCMP(&dev.ctx.cmdBuf[i], rejectedData,
                sizeof(rejectedData) - 1) == 0) {
            residueFound = 1;
            break;
        }
    }
    AssertIntEQ(residueFound, 0);

    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tNV write chunked:\tPassed\n");
#else
    printf("Test TPM Wrapper:\tNV write chunked:\tSkipped\n");
#endif
}

/* An offset above the UINT16 wire field must be refused, not truncated to a
 * low offset inside the index. */
static void test_wolfTPM2_NVOffsetRange(void)
{
#ifndef WOLFTPM_WINAPI
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX;
    const byte nvAuth[] = "offsetrangeauth";
    word32 nvAttributes;
    byte buf[32];
    byte readBuf[sizeof(buf)];
    word32 readSz;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(buf, 0x5A, sizeof(buf));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tNV offset range:\tSkipped\n");
        return;
    }

    parent.hndl = TPM_RH_OWNER;
    rc = wolfTPM2_GetNvAttributesTemplate(parent.hndl, &nvAttributes);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_NVCreateAuth(&dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(buf), nvAuth, (int)sizeof(nvAuth)-1);
    if (rc == TPM_RC_NV_DEFINED) {
        wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
        XMEMSET(&nv, 0, sizeof(nv));
        rc = wolfTPM2_NVCreateAuth(&dev, &parent, &nv, nvIndex, nvAttributes,
            (word32)sizeof(buf), nvAuth, (int)sizeof(nvAuth)-1);
    }
    if (rc != 0) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tNV offset range:\tSkipped\n");
        return;
    }

    wolfTPM2_SetAuthHandle(&dev, 0, &nv.handle);
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* 0x10000 truncates to offset 0, which is inside the index */
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, 1, 0x10000);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, 2, 0xFFFF);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    readSz = 1;
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0x10000);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    readSz = 2;
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0xFFFF);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* the last byte of the index stays reachable */
    readSz = 1;
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz,
        (word32)sizeof(buf) - 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, 1);
    AssertIntEQ(readBuf[0], 0x5A);

    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tNV offset range:\tPassed\n");
#else
    printf("Test TPM Wrapper:\tNV offset range:\tSkipped\n");
#endif
}

/* A command that changes an NV Index attribute changes its Name. The cached
 * Name must follow, or the next command under an HMAC session fails. */
static void test_wolfTPM2_NVNameRefresh(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX + 2;
    const word32 nvCounter = TPM2_DEMO_NV_TEST_CHUNKED_INDEX + 3;
    const byte nvAuth[] = "namerefreshauth";
    word32 nvAttributes;
    byte buf[32];
    byte readBuf[sizeof(buf)];
    word32 readSz;
    TPM2B_NAME firstName;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(buf, 0x3C, sizeof(buf));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tNV name refresh:\tSkipped\n");
        return;
    }

    parent.hndl = TPM_RH_OWNER;
    rc = wolfTPM2_GetNvAttributesTemplate(parent.hndl, &nvAttributes);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    nvAttributes |= TPMA_NV_WRITEDEFINE;
    (void)wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    (void)wolfTPM2_NVDeleteAuth(&dev, &parent, nvCounter);
    rc = wolfTPM2_NVCreateAuth(&dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(buf), nvAuth, (int)sizeof(nvAuth)-1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)(nv.attributes & TPMA_NV_WRITTEN), 0);
    XMEMCPY(&firstName, &nv.handle.name, sizeof(firstName));

    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_SetAuthHandle(&dev, 0, &nv.handle);

    /* A write that fits one command sets TPMA_NV_WRITTEN. */
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE((int)(nv.attributes & TPMA_NV_WRITTEN), 0);
    AssertIntNE(XMEMCMP(&firstName, &nv.handle.name, sizeof(firstName)), 0);

    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);

    /* The write lock sets TPMA_NV_WRITELOCKED. */
    rc = wolfTPM2_NVWriteLock(&dev, &nv);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE((int)(nv.attributes & TPMA_NV_WRITELOCKED), 0);
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);

    /* The first increment of a counter sets TPMA_NV_WRITTEN. */
    XMEMSET(&nv, 0, sizeof(nv));
    rc = wolfTPM2_GetNvAttributesTemplate(parent.hndl, &nvAttributes);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    nvAttributes |= (TPMA_NV_TPM_NT & (TPM_NT_COUNTER << 4));
    rc = wolfTPM2_NVCreateAuth(&dev, &parent, &nv, nvCounter, nvAttributes,
        8, nvAuth, (int)sizeof(nvAuth)-1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_SetAuthHandle(&dev, 0, &nv.handle);
    rc = wolfTPM2_NVIncrement(&dev, &nv);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE((int)(nv.attributes & TPMA_NV_WRITTEN), 0);
    readSz = 8;
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvCounter, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, 8);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvCounter);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tNV name refresh:\tPassed\n");
#else
    printf("Test TPM Wrapper:\tNV name refresh:\tSkipped\n");
#endif
}

/* An NV index that only its policy can authorize, written and read on a
 * policy session that is not bound. usePassword selects PolicyPassword, where
 * the authValue is sent in the clear, over PolicyAuthValue, where it keys the
 * session HMAC. salted gives the session a session key and encrypts the data
 * with it, which either mode has to keep in front of the authValue. */
static void test_wolfTPM2_NVPolicyAuth(int usePassword, int salted)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    WOLFTPM2_KEY srk;
    TPMA_SESSION sessionAttributes = TPMA_SESSION_continueSession;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX + 4;
    const byte nvAuth[] = "policyauthvalue";
    const byte badAuth[] = "notthevalue";
    const int nvAuthSz = (int)sizeof(nvAuth) - 1;
    word32 nvAttributes = (TPMA_NV_POLICYWRITE | TPMA_NV_POLICYREAD |
        TPMA_NV_NO_DA);
    byte policy[TPM_MAX_DIGEST_SIZE];
    word32 policySz = (word32)sizeof(policy);
    byte buf[32];
    byte readBuf[sizeof(buf)];
    word32 readSz;
    const char* name = usePassword ?
        (salted ? "NV PolicyPassword salted:" : "NV PolicyPassword:") :
        (salted ? "NV PolicyAuthValue salted:" : "NV PolicyAuthValue:");
#ifdef HAVE_ECC
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(buf, 0x6D, sizeof(buf));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", name);
        return;
    }
    if (salted) {
        rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, NULL, 0);
        if (rc != 0) {
            wolfTPM2_Cleanup(&dev);
            printf("Test TPM Wrapper: %-40s Skipped\n", name);
            return;
        }
        sessionAttributes |= TPMA_SESSION_decrypt | TPMA_SESSION_encrypt;
    }

    /* have the TPM compute the policy digest */
    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    if (usePassword)
        rc = wolfTPM2_PolicyPassword(&dev, &session, NULL, 0);
    else
        rc = wolfTPM2_PolicyAuthValue(&dev, &session, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_GetPolicyDigest(&dev, session.handle.hndl, policy,
        &policySz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_UnloadHandle(&dev, &session.handle);

    parent.hndl = TPM_RH_OWNER;
    (void)wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &parent, &nv, nvIndex,
        nvAttributes, (word32)sizeof(buf), nvAuth, nvAuthSz,
        policy, (int)policySz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &session, salted ? &srk : NULL, NULL,
        TPM_SE_POLICY, salted ? TPM_ALG_CFB : TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    if (usePassword)
        rc = wolfTPM2_PolicyPassword(&dev, &session, nvAuth, nvAuthSz);
    else
        rc = wolfTPM2_PolicyAuthValue(&dev, &session, nvAuth, nvAuthSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session, sessionAttributes);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_NVWriteAuthPolicy(&dev, &session, TPM_ALG_NULL, NULL, 0,
        &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* the policy is consumed by each use */
    if (usePassword)
        rc = wolfTPM2_PolicyPassword(&dev, &session, nvAuth, nvAuthSz);
    else
        rc = wolfTPM2_PolicyAuthValue(&dev, &session, nvAuth, nvAuthSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &session, TPM_ALG_NULL, NULL, 0,
        &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);

    /* the other mode leaves nothing behind once the policy is restarted */
    if (usePassword)
        rc = wolfTPM2_PolicyAuthValue(&dev, &session, nvAuth, nvAuthSz);
    else
        rc = wolfTPM2_PolicyPassword(&dev, &session, nvAuth, nvAuthSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyRestart(&dev, session.handle.hndl);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    if (usePassword)
        rc = wolfTPM2_PolicyPassword(&dev, &session, nvAuth, nvAuthSz);
    else
        rc = wolfTPM2_PolicyAuthValue(&dev, &session, nvAuth, nvAuthSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    readSz = (word32)sizeof(readBuf);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &session, TPM_ALG_NULL, NULL, 0,
        &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);

    /* a wrong authValue is refused */
    if (usePassword)
        rc = wolfTPM2_PolicyPassword(&dev, &session, badAuth,
            (int)sizeof(badAuth) - 1);
    else
        rc = wolfTPM2_PolicyAuthValue(&dev, &session, badAuth,
            (int)sizeof(badAuth) - 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &session, TPM_ALG_NULL, NULL, 0,
        &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntNE(rc, TPM_RC_SUCCESS);

    wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    if (salted) {
        wolfTPM2_UnloadHandle(&dev, &srk.handle);
    }
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", name);
#else
    (void)usePassword;
    (void)salted;
#endif
}

/* A parameter encryption session in the last slot is sent with a command
 * that authorizes with slot 0 only, although the slot between them is not
 * used. */
static void test_wolfTPM2_ParamEncSession_SlotGap(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI) && \
    MAX_SESSION_NUM > 2
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION encSess;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    TPM2B_NONCE nonceTPM;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX + 5;
    const byte nvAuth[] = "slotgapauth";
    word32 nvAttributes;
    byte buf[24];
    byte readBuf[sizeof(buf)];
    word32 readSz;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&encSess, 0, sizeof(encSess));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(buf, 0x3C, sizeof(buf));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "Param-enc slot gap:");
        return;
    }

    parent.hndl = TPM_RH_OWNER;
    (void)wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    rc = wolfTPM2_GetNvAttributesTemplate(parent.hndl, &nvAttributes);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_NVCreateAuth(&dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(buf), nvAuth, (int)sizeof(nvAuth) - 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &encSess, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 2, &encSess,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[1].sessionHandle, 0);

    /* the TPM rolls the nonce of a session only when it is sent */
    XMEMCPY(&nonceTPM, &dev.session[2].nonceTPM, sizeof(nonceTPM));
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[2].sessionHandle, encSess.handle.hndl);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[2].nonceTPM,
        sizeof(nonceTPM)), 0);

    XMEMCPY(&nonceTPM, &dev.session[2].nonceTPM, sizeof(nonceTPM));
    readSz = (word32)sizeof(readBuf);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[2].nonceTPM,
        sizeof(nonceTPM)), 0);

    wolfTPM2_SetAuthSession(&dev, 2, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &encSess.handle);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "Param-enc slot gap:");
#endif
}

/* A key marked policyAuth with no policy session set: a command that needs its
 * authorization fails before it is sent, and one that does not still runs. */
static void test_wolfTPM2_PolicyAuthKey_NoSession(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY rsa;
    WOLFTPM2_KEY ecc;
    WOLFTPM2_KEYBLOB blob;
    WOLFTPM2_HASH hash;
    TPMT_PUBLIC tmpl;
    TPM2B_ECC_POINT point;
    TPM_HANDLE eccHandle;
    int eccAuthSz;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte sig[2 * MAX_ECC_BYTES];
    byte cipher[MAX_RSA_KEY_BYTES];
    byte plain[MAX_RSA_KEY_BYTES];
    int sigSz = (int)sizeof(sig);
    int cipherSz = (int)sizeof(cipher);
    int plainSz = (int)sizeof(plain);
    word32 digestSz = (word32)sizeof(digest);
    static const byte auth[] = { 'k', 'e', 'y', 'a', 'u', 't', 'h' };

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&rsa, 0, sizeof(rsa));
    XMEMSET(&ecc, 0, sizeof(ecc));
    XMEMSET(&blob, 0, sizeof(blob));
    XMEMSET(&hash, 0, sizeof(hash));
    XMEMSET(&point, 0, sizeof(point));
    XMEMSET(digest, 0x5A, sizeof(digest));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "policyAuth key, no session:");
        return;
    }
    AssertIntEQ(wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0), 0);
    /* a TPM may hold only three objects, and a create needs a free slot */
    AssertIntEQ(wolfTPM2_GetKeyTemplate_ECC(&tmpl,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_NULL), 0);
    AssertIntEQ(wolfTPM2_CreateKey(&dev, &blob, &srk.handle, &tmpl, NULL, 0),
        0);
    AssertIntEQ(wolfTPM2_CreateAndLoadKey(&dev, &ecc, &srk.handle, &tmpl,
        auth, (int)sizeof(auth)), 0);
    AssertIntEQ(wolfTPM2_SignHashScheme(&dev, &ecc, digest,
        (int)sizeof(digest), sig, &sigSz, TPM_ALG_ECDSA, TPM_ALG_SHA256), 0);
    AssertIntEQ(wolfTPM2_GetKeyTemplate_RSA(&tmpl,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA), 0);
    AssertIntEQ(wolfTPM2_CreateAndLoadKey(&dev, &rsa, &srk.handle, &tmpl,
        auth, (int)sizeof(auth)), 0);

    /* the public key needs no authorization, so the password stays out */
    rsa.handle.policyAuth = 1;
    ecc.handle.policyAuth = 1;
    AssertIntEQ(wolfTPM2_SetAuthPassword(&dev, 0, NULL), 0);
    AssertIntEQ(wolfTPM2_RsaEncrypt(&dev, &rsa, TPM_ALG_OAEP, digest,
        (int)sizeof(digest), cipher, &cipherSz), 0);
    AssertIntEQ(wolfTPM2_VerifyHashScheme(&dev, &ecc, sig, sigSz, digest,
        (int)sizeof(digest), TPM_ALG_ECDSA, TPM_ALG_SHA256), 0);
    AssertIntEQ(wolfTPM2_ECDHGen(&dev, &ecc, &point, plain, &plainSz), 0);
    AssertIntEQ(dev.session[0].auth.size, 0);
    AssertIntEQ(dev.session[0].name.size, ecc.handle.name.size);

    /* the private key does */
    plainSz = (int)sizeof(plain);
    AssertIntEQ(wolfTPM2_RsaDecrypt(&dev, &rsa, TPM_ALG_OAEP, cipher, cipherSz,
        plain, &plainSz), BUFFER_E);
    plainSz = (int)sizeof(plain);
    AssertIntEQ(wolfTPM2_ECDHGenZ(&dev, &ecc, &point, plain, &plainSz),
        BUFFER_E);
    sigSz = (int)sizeof(sig);
    AssertIntEQ(wolfTPM2_SignHashScheme(&dev, &ecc, digest,
        (int)sizeof(digest), sig, &sigSz, TPM_ALG_ECDSA, TPM_ALG_SHA256),
        BUFFER_E);

    /* and so does a parent */
    srk.handle.policyAuth = 1;
    AssertIntEQ(wolfTPM2_LoadKey(&dev, &blob, &srk.handle), BUFFER_E);
    AssertIntEQ(wolfTPM2_CreateKey(&dev, &blob, &srk.handle, &tmpl, NULL, 0),
        BUFFER_E);

    /* a new auth that cannot be loaded leaves the key as it was */
    ecc.handle.policyAuth = 0;
    eccHandle = ecc.handle.hndl;
    eccAuthSz = ecc.handle.auth.size;
    AssertIntEQ(wolfTPM2_ChangeAuthKey(&dev, &ecc, &srk.handle, digest, 8),
        BUFFER_E);
    AssertIntEQ(ecc.handle.hndl, eccHandle);
    AssertIntEQ(ecc.handle.auth.size, eccAuthSz);
    sigSz = (int)sizeof(sig);
    AssertIntEQ(wolfTPM2_SignHashScheme(&dev, &ecc, digest,
        (int)sizeof(digest), sig, &sigSz, TPM_ALG_ECDSA, TPM_ALG_SHA256), 0);

    /* a hash that cannot finish is still flushed */
    wolfTPM2_UnloadHandle(&dev, &rsa.handle);
    AssertIntEQ(wolfTPM2_HashStart(&dev, &hash, TPM_ALG_SHA256, NULL, 0), 0);
    hash.handle.policyAuth = 1;
    AssertIntEQ(wolfTPM2_SetAuthPassword(&dev, 0, NULL), 0);
    AssertIntEQ(wolfTPM2_HashUpdate(&dev, &hash, digest, 8), BUFFER_E);
    AssertIntEQ(wolfTPM2_HashFinish(&dev, &hash, digest, &digestSz), BUFFER_E);
    AssertIntEQ(hash.handle.hndl, TPM_RH_NULL);

    wolfTPM2_UnloadHandle(&dev, &ecc.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "policyAuth key, no session:");
#endif
}

/* Commands that take no authorization but carry a secret send a parameter
 * encryption session. Its HMAC covers the Name of the key handle. */
static void test_wolfTPM2_NoAuthCmd_ParamEnc(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI) && \
    defined(HAVE_ECC) && !defined(NO_SHA256) && MAX_SESSION_NUM > 1
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION encSess;
    WOLFTPM2_KEY key;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY symKey;
    TPMT_PUBLIC publicTemplate;
    TPM2B_NONCE nonceTPM;
    TPM2B_ECC_POINT pubPoint;
    ECDH_KeyGen_In keyGenIn;
    ECDH_KeyGen_Out keyGenOut;
    ECDH_ZGen_In zGenIn;
    ECDH_ZGen_Out zGenOut;
    Hash_In hashCmd;
    Hash_Out hashOut;
    WOLFTPM2_HASH hashSeq;
    word32 digestSz;
    MakeCredential_In makeCredIn;
    MakeCredential_Out makeCredOut;
    byte secret[MAX_ECC_BYTES];
    int secretSz = (int)sizeof(secret);
    byte digest[TPM_SHA256_DIGEST_SIZE];
    const byte data[] = "noauthparamenc";
    const byte symKeyBuf[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&encSess, 0, sizeof(encSess));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&symKey, 0, sizeof(symKey));
    XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));
    XMEMSET(&pubPoint, 0, sizeof(pubPoint));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "No-auth command param-enc:");
        return;
    }
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDH);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreatePrimaryKey(&dev, &key, TPM_RH_OWNER, &publicTemplate,
        NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &encSess, &srk, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &encSess,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* ECDH_KeyGen: the TPM rolls the nonce of a session only when it is
     * sent, and ZGen on the public point gives the secret it encrypted */
    XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
    rc = wolfTPM2_ECDHGen(&dev, &key, &pubPoint, secret, &secretSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
        sizeof(nonceTPM)), 0);
    XMEMSET(&zGenIn, 0, sizeof(zGenIn));
    XMEMSET(&zGenOut, 0, sizeof(zGenOut));
    zGenIn.keyHandle = key.handle.hndl;
    XMEMCPY(&zGenIn.inPoint, &pubPoint, sizeof(zGenIn.inPoint));
    rc = TPM2_ECDH_ZGen(&zGenIn, &zGenOut);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(zGenOut.outPoint.point.x.size, secretSz);
    AssertIntEQ(XMEMCMP(zGenOut.outPoint.point.x.buffer, secret, secretSz), 0);

    /* without the right key Name the session HMAC does not verify */
    dev.session[0].name.name[dev.session[0].name.size - 1] ^= 0x01;
    XMEMSET(&keyGenIn, 0, sizeof(keyGenIn));
    XMEMSET(&keyGenOut, 0, sizeof(keyGenOut));
    keyGenIn.keyHandle = key.handle.hndl;
    rc = TPM2_ECDH_KeyGen(&keyGenIn, &keyGenOut);
    AssertIntEQ(rc & ~0xF00, TPM_RC_BAD_AUTH);
    AssertIntEQ(dev.session[1].sessionHandle, encSess.handle.hndl);

    /* Hash: the data goes out encrypted and the digest comes back so */
    XMEMSET(&hashCmd, 0, sizeof(hashCmd));
    XMEMSET(&hashOut, 0, sizeof(hashOut));
    hashCmd.data.size = (UINT16)sizeof(data);
    XMEMCPY(hashCmd.data.buffer, data, sizeof(data));
    hashCmd.hashAlg = TPM_ALG_SHA256;
    hashCmd.hierarchy = TPM_RH_NULL;
    XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
    rc = TPM2_Hash(&hashCmd, &hashOut);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
        sizeof(nonceTPM)), 0);
    AssertIntEQ(wc_Sha256Hash(data, (word32)sizeof(data), digest), 0);
    AssertIntEQ(hashOut.outHash.size, (int)sizeof(digest));
    AssertIntEQ(XMEMCMP(hashOut.outHash.buffer, digest, sizeof(digest)), 0);

    /* HashSequenceStart: the sequence auth goes out encrypted */
    XMEMSET(&hashSeq, 0, sizeof(hashSeq));
    XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
    rc = wolfTPM2_HashStart(&dev, &hashSeq, TPM_ALG_SHA256,
        (const byte*)"seqauth", 7);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
        sizeof(nonceTPM)), 0);
    rc = wolfTPM2_HashUpdate(&dev, &hashSeq, data, (word32)sizeof(data));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    digestSz = (word32)sizeof(hashOut.outHash.buffer);
    rc = wolfTPM2_HashFinish(&dev, &hashSeq, hashOut.outHash.buffer,
        &digestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)digestSz, (int)sizeof(digest));
    AssertIntEQ(XMEMCMP(hashOut.outHash.buffer, digest, sizeof(digest)), 0);

    /* LoadExternal: the private part goes out encrypted */
    XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
    rc = wolfTPM2_LoadSymmetricKey(&dev, &symKey, TPM_ALG_CFB, symKeyBuf,
        (word32)sizeof(symKeyBuf));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
        sizeof(nonceTPM)), 0);
    wolfTPM2_UnloadHandle(&dev, &symKey.handle);

    /* MakeCredential: the credential goes out encrypted */
    rc = wolfTPM2_SetAuthHandleName(&dev, 0, &srk.handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMSET(&makeCredIn, 0, sizeof(makeCredIn));
    XMEMSET(&makeCredOut, 0, sizeof(makeCredOut));
    makeCredIn.handle = srk.handle.hndl;
    makeCredIn.credential.size = (UINT16)sizeof(symKeyBuf);
    XMEMCPY(makeCredIn.credential.buffer, symKeyBuf, sizeof(symKeyBuf));
    XMEMCPY(&makeCredIn.objectName, &key.handle.name,
        sizeof(makeCredIn.objectName));
    XMEMCPY(&nonceTPM, &dev.session[1].nonceTPM, sizeof(nonceTPM));
    rc = TPM2_MakeCredential(&makeCredIn, &makeCredOut);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev.session[1].nonceTPM,
        sizeof(nonceTPM)), 0);
    AssertIntGT(makeCredOut.credentialBlob.size, 0);
    AssertIntGT(makeCredOut.secret.size, 0);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &encSess.handle);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_UnloadHandle(&dev, &key.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "No-auth command param-enc:");
#endif
}

/* PolicyPassword and PolicyAuthValue also apply to a session that is already
 * set. The first NV index has an empty authValue, so the TPM refuses the
 * password that was set first. salted has a session key, which encrypts the
 * data. */
static void test_wolfTPM2_PolicyPassword_Installed(int salted)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    int i;
    int keySz = 0;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    WOLFTPM2_KEY srk;
    WOLFTPM2_NV nv;
    WOLFTPM2_NV nvWithAuth;
    WOLFTPM2_HANDLE parent;
    NV_Write_In writeIn;
    NV_Read_In nvReadCmd;
    NV_Read_Out readOut;
    TPM2B_AUTH before;
    WOLFTPM2_SESSION sessionBefore;
    TPM2_AUTH_SESSION slotBefore;
    TPMA_SESSION sessionAttributes = TPMA_SESSION_continueSession;
    const word32 nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX + 6;
    const word32 nvAuthIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX + 7;
    const byte auth[] = "policyauthvalue";
    const int authSz = (int)sizeof(auth) - 1;
    byte policy[TPM_MAX_DIGEST_SIZE];
    word32 policySz = (word32)sizeof(policy);
    byte buf[16];
    const char* name = salted ? "PolicyPassword installed salted:" :
        "PolicyPassword installed:";
#ifdef HAVE_ECC
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&nvWithAuth, 0, sizeof(nvWithAuth));
    XMEMSET(buf, 0x5A, sizeof(buf));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", name);
        return;
    }
    if (salted) {
        rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, NULL, 0);
        if (rc != 0) {
            wolfTPM2_Cleanup(&dev);
            printf("Test TPM Wrapper: %-40s Skipped\n", name);
            return;
        }
        sessionAttributes |= TPMA_SESSION_decrypt | TPMA_SESSION_encrypt;
    }

    /* the policy is PolicyPassword twice */
    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    for (i = 0; i < 2; i++) {
        rc = wolfTPM2_PolicyPassword(&dev, &session, NULL, 0);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
    }
    rc = wolfTPM2_GetPolicyDigest(&dev, session.handle.hndl, policy,
        &policySz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_UnloadHandle(&dev, &session.handle);

    parent.hndl = TPM_RH_OWNER;
    (void)wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &parent, &nv, nvIndex,
        (TPMA_NV_POLICYWRITE | TPMA_NV_POLICYREAD | TPMA_NV_NO_DA),
        (word32)sizeof(buf), NULL, 0, policy, (int)policySz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    (void)wolfTPM2_NVDeleteAuth(&dev, &parent, nvAuthIndex);
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &parent, &nvWithAuth, nvAuthIndex,
        (TPMA_NV_POLICYWRITE | TPMA_NV_POLICYREAD | TPMA_NV_NO_DA),
        (word32)sizeof(buf), auth, authSz, policy, (int)policySz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &session, salted ? &srk : NULL, NULL,
        TPM_SE_POLICY, salted ? TPM_ALG_CFB : TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    if (!session.handle.noSessionKey) {
        keySz = TPM2_GetHashDigestSize(session.authHash);
    }
    rc = wolfTPM2_PolicyPassword(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session, sessionAttributes);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].auth.size, keySz + authSz);
    XMEMCPY(&before, &dev.session[0].auth, sizeof(before));

    /* the next command has an empty password, without setting it again */
    rc = wolfTPM2_PolicyPassword(&dev, &session, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].policyPass, 1);
    AssertIntEQ(dev.session[0].policyAuth, 0);
    AssertIntEQ(dev.session[0].auth.size, keySz);
    AssertIntEQ(XMEMCMP(dev.session[0].auth.buffer, before.buffer, keySz), 0);
    AssertIntNE(XMEMCMP(&dev.session[0].auth.buffer[keySz], auth, authSz), 0);
    AssertIntEQ(dev.session[0].sessionAttributes, sessionAttributes);
    XMEMSET(&writeIn, 0, sizeof(writeIn));
    writeIn.authHandle = nvIndex;
    writeIn.nvIndex = nvIndex;
    writeIn.data.size = (UINT16)sizeof(buf);
    XMEMCPY(writeIn.data.buffer, buf, sizeof(buf));
    AssertIntEQ(TPM2_NV_Write(&writeIn), TPM_RC_SUCCESS);

    for (i = 0; i < 2; i++) {
        rc = wolfTPM2_PolicyPassword(&dev, &session, (i == 0) ? auth : NULL,
            (i == 0) ? authSz : 0);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        AssertIntEQ(dev.session[0].auth.size, keySz + ((i == 0) ? authSz : 0));
    }
    XMEMSET(&nvReadCmd, 0, sizeof(nvReadCmd));
    XMEMSET(&readOut, 0, sizeof(readOut));
    nvReadCmd.authHandle = nvIndex;
    nvReadCmd.nvIndex = nvIndex;
    nvReadCmd.size = (UINT16)sizeof(buf);
    AssertIntEQ(TPM2_NV_Read(&nvReadCmd, &readOut), TPM_RC_SUCCESS);
    AssertIntEQ(readOut.data.size, sizeof(buf));
    AssertIntEQ(XMEMCMP(readOut.data.buffer, buf, sizeof(buf)), 0);

    /* PolicyAuthValue ends the password: it must not be sent in the clear */
    rc = wolfTPM2_PolicyPassword(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyAuthValue(&dev, &session, auth, authSz - 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].policyPass, 0);
    AssertIntEQ(dev.session[0].policyAuth, 1);
    AssertIntEQ(dev.session[0].auth.size, keySz + authSz - 1);
    AssertIntEQ(XMEMCMP(dev.session[0].auth.buffer, before.buffer,
        keySz + authSz - 1), 0);
    AssertIntEQ(dev.session[0].auth.buffer[keySz + authSz - 1], 0);

    /* without an authValue the password becomes the authValue. The policy is
     * the same: both commands extend it with the same code. */
    rc = wolfTPM2_PolicyRestart(&dev, session.handle.hndl);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyPassword(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyAuthValue(&dev, &session, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.policyPass, 0);
    AssertIntEQ(session.handle.policyAuth, 1);
    AssertIntEQ(dev.session[0].policyPass, 0);
    AssertIntEQ(dev.session[0].policyAuth, 1);
    AssertIntEQ(dev.session[0].auth.size, keySz + authSz);

    /* a size that does not match the pointer leaves the TPM, the session and
     * the slot in HMAC mode, which the write below needs */
    XMEMCPY(&sessionBefore, &session, sizeof(sessionBefore));
    XMEMCPY(&slotBefore, &dev.session[0], sizeof(slotBefore));
    AssertIntEQ(wolfTPM2_PolicyPassword(&dev, &session, auth, -1),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyPassword(&dev, &session, NULL, -1),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyPassword(&dev, &session, NULL, authSz),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyAuthValue(&dev, &session, auth, -1),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyAuthValue(&dev, &session, NULL, -1),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyAuthValue(&dev, &session, NULL, authSz),
        BAD_FUNC_ARG);
    AssertIntEQ(XMEMCMP(&sessionBefore, &session, sizeof(session)), 0);
    AssertIntEQ(XMEMCMP(&slotBefore, &dev.session[0], sizeof(slotBefore)), 0);

    AssertIntEQ(wolfTPM2_SetAuthHandleName(&dev, 0, &nvWithAuth.handle), 0);
    AssertIntEQ(wolfTPM2_SetAuthHandleName(&dev, 1, &nvWithAuth.handle), 0);
    writeIn.authHandle = nvAuthIndex;
    writeIn.nvIndex = nvAuthIndex;
    XMEMCPY(writeIn.data.buffer, buf, sizeof(buf));
    AssertIntEQ(TPM2_NV_Write(&writeIn), TPM_RC_SUCCESS);

    wc_ForceZero(&before, sizeof(before));
    wc_ForceZero(&sessionBefore, sizeof(sessionBefore));
    wc_ForceZero(&slotBefore, sizeof(slotBefore));
    wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvIndex);
    wolfTPM2_NVDeleteAuth(&dev, &parent, nvAuthIndex);
    if (salted) {
        wolfTPM2_UnloadHandle(&dev, &srk.handle);
    }
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", name);
#else
    (void)salted;
#endif
}

/* The TPM takes the authValue as a password or as an HMAC key, whichever of
 * PolicyPassword and PolicyAuthValue ran last, and as neither after a
 * PolicyRestart. A flag left over from the other one would send the
 * authValue in the clear where the TPM expects an HMAC. */
static void test_wolfTPM2_PolicyPassword_ModeReset(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    WOLFTPM2_SESSION before;
    TPM2_AUTH_SESSION slotBefore;
    FlushContext_In flushCmd;
    TPM_HANDLE sessHndl;
    const byte auth[] = "policyauthvalue";
    const int authSz = (int)sizeof(auth) - 1;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "PolicyPassword reset:");
        return;
    }
    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    sessHndl = session.handle.hndl;

    rc = wolfTPM2_PolicyPassword(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.policyPass, 1);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session,
        TPMA_SESSION_continueSession);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].policyPass, 1);

    rc = wolfTPM2_PolicyRestart(&dev, session.handle.hndl);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].policyPass, 0);
    AssertIntEQ(dev.session[0].policyAuth, 0);

    /* setting the session again must not bring the password back */
    AssertIntEQ(wolfTPM2_PolicyRestart_ex(NULL, &session), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_PolicyRestart_ex(&dev, NULL), BAD_FUNC_ARG);
    AssertIntEQ(session.handle.policyPass, 1);
    rc = wolfTPM2_PolicyRestart_ex(&dev, &session);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.policyPass, 0);
    AssertIntEQ(session.handle.policyAuth, 0);
    AssertIntEQ(session.handle.auth.size, 0);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session,
        TPMA_SESSION_continueSession);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].policyPass, 0);
    AssertIntEQ(dev.session[0].policyAuth, 0);
    AssertIntEQ(dev.session[0].auth.size, 0);

    rc = wolfTPM2_PolicyAuthValue(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.policyPass, 0);
    AssertIntEQ(session.handle.policyAuth, 1);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session,
        TPMA_SESSION_continueSession);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(dev.session[0].policyPass, 0);
    AssertIntEQ(dev.session[0].policyAuth, 1);

    rc = wolfTPM2_PolicyPassword(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.policyPass, 1);
    AssertIntEQ(session.handle.policyAuth, 0);

    /* no auth with a size of 0 is an empty password */
    rc = wolfTPM2_PolicyAuthValue(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyPassword(&dev, &session, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.policyPass, 1);
    AssertIntEQ(session.handle.policyAuth, 0);
    AssertIntEQ(session.handle.auth.size, 0);

    /* a failed command leaves the session as it was */
    rc = wolfTPM2_PolicyAuthValue(&dev, &session, auth, authSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMCPY(&before, &session, sizeof(before));
    before.handle.hndl = TPM_RH_NULL;
    session.handle.hndl = TPM_RH_NULL;
    AssertIntNE(wolfTPM2_PolicyPassword(&dev, &session, NULL, 0),
        TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(&before, &session, sizeof(before)), 0);
    AssertIntNE(wolfTPM2_PolicyPassword(&dev, &session, auth, 4),
        TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(&before, &session, sizeof(before)), 0);
    AssertIntNE(wolfTPM2_PolicyAuthValue(&dev, &session, auth, 4),
        TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(&before, &session, sizeof(before)), 0);
    session.handle.hndl = sessHndl;

    /* the same for the slot, with a handle the TPM no longer has */
    rc = wolfTPM2_PolicyRestart_ex(&dev, &session);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &session,
        TPMA_SESSION_continueSession);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMSET(&flushCmd, 0, sizeof(flushCmd));
    flushCmd.flushHandle = sessHndl;
    AssertIntEQ(TPM2_FlushContext(&flushCmd), TPM_RC_SUCCESS);
    XMEMCPY(&before, &session, sizeof(before));
    XMEMCPY(&slotBefore, &dev.session[0], sizeof(slotBefore));
    AssertIntEQ(slotBefore.sessionHandle, sessHndl);
    AssertIntNE(wolfTPM2_PolicyAuthValue(&dev, &session, NULL, 0),
        TPM_RC_SUCCESS);
    AssertIntEQ(session.handle.policyAuth, 0);
    AssertIntNE(wolfTPM2_PolicyAuthValue(&dev, &session, auth, authSz),
        TPM_RC_SUCCESS);
    AssertIntNE(wolfTPM2_PolicyPassword(&dev, &session, NULL, 0),
        TPM_RC_SUCCESS);
    AssertIntNE(wolfTPM2_PolicyPassword(&dev, &session, auth, authSz),
        TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(&before, &session, sizeof(before)), 0);
    AssertIntEQ(XMEMCMP(&slotBefore, &dev.session[0], sizeof(slotBefore)), 0);

    wolfTPM2_SetAuthSession(&dev, 0, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "PolicyPassword reset:");
#endif
}

/* Data too large for one TPM2_NV_Extend is refused before the TPM is
 * contacted, since extending it in pieces would chain the digest. */
static void test_wolfTPM2_NVExtend_OneCommand(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_NV nv;
    byte buf[MAX_NV_BUFFER_SIZE + 1];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(buf, 0x11, sizeof(buf));
    nv.handle.hndl = TPM2_DEMO_NVRAM_EXTEND_INDEX;

    AssertIntEQ(wolfTPM2_NVExtend(&dev, &nv, TPM2_DEMO_NVRAM_EXTEND_INDEX,
        buf, (word32)sizeof(buf)), BUFFER_E);

    printf("Test TPM Wrapper:\tNV extend size:\t\tPassed\n");
}

/* OWNERWRITE/OWNERREAD index authorized by the owner hierarchy through the
 * existing NV wrappers, multi-chunk under an HMAC parameter encryption
 * session so the NV index name refresh is exercised. */
static void test_wolfTPM2_NVOwnerAuth(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    WOLFTPM2_SESSION policySession;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE owner;
    WOLFTPM2_HANDLE platform;
    const word32 nvIndex = TPM2_DEMO_NVRAM_AUTH_INDEX;
    const word32 ppIndex = 0x01400206;
    word32 nvAttributes = (TPMA_NV_AUTHREAD | TPMA_NV_OWNERREAD |
        TPMA_NV_OWNERWRITE | TPMA_NV_NO_DA | TPM_NT_ORDINARY);
    byte buf[MAX_NV_BUFFER_SIZE*2 + 64];
    byte readBuf[sizeof(buf)];
    word32 readSz;
    word32 i;
    byte pcrIndex = 0;
    byte policyDigest[TPM_MAX_DIGEST_SIZE];
    word32 policyDigestSz;
    byte ownerName[4];
    PolicySecret_In secIn;
    PolicySecret_Out secOut;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&session, 0, sizeof(session));
    XMEMSET(&policySession, 0, sizeof(policySession));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(&owner, 0, sizeof(owner));
    XMEMSET(&platform, 0, sizeof(platform));
    for (i = 0; i < (word32)sizeof(buf); i++) {
        buf[i] = (byte)(i & 0xFF);
    }

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tNV owner auth:\t\tSkipped\n");
        return;
    }

    owner.hndl = TPM_RH_OWNER;
    rc = wolfTPM2_NVCreateAuth(&dev, &owner, &nv, nvIndex, nvAttributes,
        (word32)sizeof(buf), NULL, 0);
    if (rc == TPM_RC_NV_DEFINED) {
        wolfTPM2_NVDeleteAuth(&dev, &owner, nvIndex);
        XMEMSET(&nv, 0, sizeof(nv));
        rc = wolfTPM2_NVCreateAuth(&dev, &owner, &nv, nvIndex, nvAttributes,
            (word32)sizeof(buf), NULL, 0);
    }
    if (rc != 0) {
        /* NV limits vary by device. */
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper:\tNV owner auth:\t\tSkipped\n");
        return;
    }

    /* No AUTHWRITE, so the NV index itself cannot authorize a write */
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, 16, 0);
    AssertIntNE(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 1, &session,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* First chunk sets TPMA_NV_WRITTEN, the name must be refreshed */
    nv.handle.hndl = TPM_RH_OWNER;
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, (word32)sizeof(buf), 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(nv.handle.hndl, TPM_RH_OWNER);

    /* OWNERREAD */
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, (int)sizeof(buf));
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);

    /* AUTHREAD with the empty NV index auth */
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    readSz = (word32)sizeof(readBuf);
    rc = wolfTPM2_NVOpen(&dev, &nv, nvIndex, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_NVReadAuth(&dev, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(readBuf, buf, sizeof(buf)), 0);

    wolfTPM2_SetAuthSession(&dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(&dev, &session.handle);

    /* A caller satisfied policy (no PCR's) only covers one chunk */
    rc = wolfTPM2_StartSession(&dev, &policySession, NULL, NULL,
        TPM_SE_POLICY, TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_NVWriteAuthPolicy(&dev, &policySession, TPM_ALG_NULL, NULL,
        0, &nv, nvIndex, buf, MAX_NV_BUFFER_SIZE + 1, 0);
    AssertIntEQ(rc, BUFFER_E);
    readSz = MAX_NV_BUFFER_SIZE + 1;
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &policySession, TPM_ALG_NULL, NULL,
        0, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, BUFFER_E);
    /* PCR array and size must be both set or both empty */
    rc = wolfTPM2_NVWriteAuthPolicy(&dev, &policySession, TPM_ALG_SHA256,
        NULL, 1, &nv, nvIndex, buf, 16, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_NVWriteAuthPolicy(&dev, &policySession, TPM_ALG_SHA256,
        &pcrIndex, 0, &nv, nvIndex, buf, 16, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    readSz = 16;
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &policySession, TPM_ALG_SHA256,
        NULL, 1, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &policySession, TPM_ALG_SHA256,
        &pcrIndex, 0, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    wolfTPM2_UnloadHandle(&dev, &policySession.handle);

    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    rc = wolfTPM2_NVDeleteAuth(&dev, &owner, nvIndex);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* POLICYREAD: PolicyCommandCode(NV_Read) + PolicySecret(owner) */
    ownerName[0] = (byte)((TPM_RH_OWNER >> 24) & 0xFF);
    ownerName[1] = (byte)((TPM_RH_OWNER >> 16) & 0xFF);
    ownerName[2] = (byte)((TPM_RH_OWNER >> 8) & 0xFF);
    ownerName[3] = (byte)(TPM_RH_OWNER & 0xFF);
    policyDigestSz = (word32)sizeof(policyDigest);
    rc = wolfTPM2_PolicyCommandCodeMake(WOLFTPM2_WRAP_DIGEST, policyDigest,
        &policyDigestSz, TPM_CC_NV_Read);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_PolicyHash(WOLFTPM2_WRAP_DIGEST, policyDigest,
        &policyDigestSz, TPM_CC_PolicySecret, ownerName, sizeof(ownerName));
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_PolicyRefMake(WOLFTPM2_WRAP_DIGEST, policyDigest,
        &policyDigestSz, NULL, 0);
    AssertIntEQ(rc, 0);

    XMEMSET(&nv, 0, sizeof(nv));
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &owner, &nv, nvIndex,
        (TPMA_NV_POLICYREAD | TPMA_NV_OWNERWRITE | TPMA_NV_NO_DA |
         TPM_NT_ORDINARY), 64, NULL, 0, policyDigest, (int)policyDigestSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    nv.handle.hndl = TPM_RH_OWNER;
    rc = wolfTPM2_NVWriteAuth(&dev, &nv, nvIndex, buf, 32, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_StartSession(&dev, &policySession, NULL, NULL,
        TPM_SE_POLICY, TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_PolicyCommandCode(&dev, &policySession, TPM_CC_NV_Read);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    wolfTPM2_SetAuthHandle(&dev, 0, &owner);
    XMEMSET(&secIn, 0, sizeof(secIn));
    secIn.authHandle = TPM_RH_OWNER;
    secIn.policySession = policySession.handle.hndl;
    rc = TPM2_PolicySecret(&secIn, &secOut);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_SetAuthSession(&dev, 0, &policySession,
        TPMA_SESSION_continueSession);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    readSz = 32;
    rc = wolfTPM2_NVReadAuthPolicy(&dev, &policySession, TPM_ALG_NULL, NULL,
        0, &nv, nvIndex, readBuf, &readSz, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ((int)readSz, 32);
    AssertIntEQ(XMEMCMP(readBuf, buf, 32), 0);
    wolfTPM2_UnloadHandle(&dev, &policySession.handle);

    wolfTPM2_SetAuthPassword(&dev, 0, NULL);
    rc = wolfTPM2_NVDeleteAuth(&dev, &owner, nvIndex);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* PPWRITE/PPREAD, best effort: platform auth is usually unavailable
     * after boot on a hardware TPM */
    platform.hndl = TPM_RH_PLATFORM;
    XMEMSET(&nv, 0, sizeof(nv));
    rc = wolfTPM2_NVCreateAuth(&dev, &platform, &nv, ppIndex,
        (TPMA_NV_PPREAD | TPMA_NV_PPWRITE | TPMA_NV_PLATFORMCREATE |
         TPMA_NV_NO_DA | TPM_NT_ORDINARY), 64, NULL, 0);
    if (rc == TPM_RC_NV_DEFINED) {
        wolfTPM2_NVDeleteAuth(&dev, &platform, ppIndex);
        XMEMSET(&nv, 0, sizeof(nv));
        rc = wolfTPM2_NVCreateAuth(&dev, &platform, &nv, ppIndex,
            (TPMA_NV_PPREAD | TPMA_NV_PPWRITE | TPMA_NV_PLATFORMCREATE |
             TPMA_NV_NO_DA | TPM_NT_ORDINARY), 64, NULL, 0);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_NVWriteAuth(&dev, &nv, ppIndex, buf, 32, 0);
        AssertIntNE(rc, TPM_RC_SUCCESS);

        nv.handle.hndl = TPM_RH_PLATFORM;
        rc = wolfTPM2_NVWriteAuth(&dev, &nv, ppIndex, buf, 32, 0);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        XMEMSET(readBuf, 0, sizeof(readBuf));
        readSz = 32;
        rc = wolfTPM2_NVReadAuth(&dev, &nv, ppIndex, readBuf, &readSz, 0);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
        AssertIntEQ(XMEMCMP(readBuf, buf, 32), 0);

        rc = wolfTPM2_NVDeleteAuth(&dev, &platform, ppIndex);
        AssertIntEQ(rc, TPM_RC_SUCCESS);
    }
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper:\tNV owner auth:\t\tPassed\n");
#else
    printf("Test TPM Wrapper:\tNV owner auth:\t\tSkipped\n");
#endif
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
static void test_TPM2_command_process_buffer_cleanup(void)
{
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION sessions[MAX_SESSION_NUM];
    NV_Write_In in;
    const byte payload[] = "pre-dispatch-data";
    word32 i;
    int rc;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(sessions, 0, sizeof(sessions));
    XMEMSET(&in, 0, sizeof(in));
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_SWTPM) || \
    defined(WOLFTPM_WINAPI)
    AssertIntEQ(TPM2_Init_minimal(&ctx), TPM_RC_SUCCESS);
#else
    AssertIntEQ(TPM2_Init_ex(&ctx, TPM2_IoCb, NULL, 0),
        TPM_RC_SUCCESS);
#endif
    ctx.session = sessions;
    sessions[0].sessionHandle = TPM_RS_PW;
    sessions[0].auth.size = 8;
    XMEMCPY(sessions[0].auth.buffer, "bad-auth", 8);
    sessions[1].sessionHandle = HMAC_SESSION_FIRST;
    sessions[1].sessionAttributes = TPMA_SESSION_decrypt;
    sessions[1].authHash = TPM_ALG_SHA256;
    sessions[1].symmetric.algorithm = TPM_ALG_NULL;

    in.authHandle = TPM_RH_OWNER;
    in.nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX;
    in.data.size = (UINT16)sizeof(payload) - 1;
    XMEMCPY(in.data.buffer, payload, sizeof(payload) - 1);
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, TPM_RC_FAILURE);
#ifdef WOLFTPM_SWTPM
    AssertIntEQ(ctx.tcpCtx.fd, -1);
#endif
    for (i = 0; i < (word32)sizeof(ctx.cmdBuf); i++) {
        AssertIntEQ(ctx.cmdBuf[i], 0);
    }

    TPM2_Cleanup(&ctx);
    printf("Test TPM Wrapper:	Command process buffer cleanup:	Passed\n");
}

/* The native session array is caller memory. A size larger than its buffer
 * must be refused before it is used as a copy length. */
static void test_TPM2_command_process_session_sizes(void)
{
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION sessions[MAX_SESSION_NUM];
    NV_Write_In in;
    int rc;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(&in, 0, sizeof(in));
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_SWTPM) || \
    defined(WOLFTPM_WINAPI)
    AssertIntEQ(TPM2_Init_minimal(&ctx), TPM_RC_SUCCESS);
#else
    AssertIntEQ(TPM2_Init_ex(&ctx, TPM2_IoCb, NULL, 0),
        TPM_RC_SUCCESS);
#endif
    ctx.session = sessions;
    in.authHandle = TPM_RH_OWNER;
    in.nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX;
    in.data.size = 1;

    /* password authorization */
    XMEMSET(sessions, 0, sizeof(sessions));
    sessions[0].sessionHandle = TPM_RS_PW;
    sessions[0].auth.size = (UINT16)sizeof(sessions[0].auth.buffer) + 1;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, BUFFER_E);
    sessions[0].auth.size = 0xFFFF;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, BUFFER_E);

    /* caller nonce; only a password slot keeps the size it was given */
    XMEMSET(sessions, 0, sizeof(sessions));
    sessions[0].sessionHandle = TPM_RS_PW;
    sessions[0].nonceCaller.size =
        (UINT16)sizeof(sessions[0].nonceCaller.buffer) + 1;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, BUFFER_E);

    /* PolicyPassword: the authValue follows the session key in auth */
    XMEMSET(sessions, 0, sizeof(sessions));
    sessions[0].sessionHandle = POLICY_SESSION_FIRST;
    sessions[0].policyPass = 1;
    sessions[0].authHash = TPM_ALG_SHA256;
    sessions[0].auth.size = TPM_SHA256_DIGEST_SIZE - 1;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, BUFFER_E);
    sessions[0].auth.size = (UINT16)sizeof(sessions[0].auth.buffer) + 1;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, BUFFER_E);

#ifndef NO_HMAC
    /* name of the second handle (the NV index) */
    XMEMSET(sessions, 0, sizeof(sessions));
    sessions[0].sessionHandle = HMAC_SESSION_FIRST;
    sessions[0].authHash = TPM_ALG_SHA256;
    sessions[0].symmetric.algorithm = TPM_ALG_NULL;
    sessions[1].name.size = (UINT16)sizeof(sessions[1].name.name) + 1;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, BAD_FUNC_ARG);
#endif

    TPM2_Cleanup(&ctx);
    printf("Test TPM Wrapper:\tCommand process session sizes:\tPassed\n");
}

/* A first parameter larger than the parameter area that was marshalled must
 * be refused before its size is used as a parameter encryption length. */
static void test_TPM2_command_process_param_size(void)
{
#if XFER_MAX_SIZE < 0xFFFF
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION sessions[MAX_SESSION_NUM];
    NV_Write_In in;
    int rc;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(&in, 0, sizeof(in));
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_SWTPM) || \
    defined(WOLFTPM_WINAPI)
    AssertIntEQ(TPM2_Init_minimal(&ctx), TPM_RC_SUCCESS);
#else
    AssertIntEQ(TPM2_Init_ex(&ctx, TPM2_IoCb, NULL, 0),
        TPM_RC_SUCCESS);
#endif
    ctx.session = sessions;
    in.authHandle = TPM_RH_OWNER;
    in.nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX;
    /* does not fit the command buffer, so only the size is marshalled */
    in.data.size = 0xFFFF;

    /* password authorization */
    XMEMSET(sessions, 0, sizeof(sessions));
    sessions[0].sessionHandle = TPM_RS_PW;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, TPM_RC_SIZE);

#ifndef NO_HMAC
    /* a decrypt session would encrypt that many bytes in place */
    XMEMSET(sessions, 0, sizeof(sessions));
    sessions[0].sessionHandle = TPM_RS_PW;
    sessions[1].sessionHandle = HMAC_SESSION_FIRST;
    sessions[1].authHash = TPM_ALG_SHA256;
    sessions[1].symmetric.algorithm = TPM_ALG_AES;
    sessions[1].symmetric.keyBits.aes = 128;
    sessions[1].symmetric.mode.aes = TPM_ALG_CFB;
    sessions[1].sessionAttributes = TPMA_SESSION_decrypt;
    rc = TPM2_NV_Write(&in);
    AssertIntEQ(rc, TPM_RC_SIZE);
#endif

    TPM2_Cleanup(&ctx);
    printf("Test TPM Wrapper:\tCommand process param size:\tPassed\n");
#else
    printf("Test TPM Wrapper:\tCommand process param size:\tSkipped\n");
#endif
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT */

#if defined(WOLFTPM_SWTPM) && !defined(NO_GETENV)
/* A failed transport leaves the command header but no password or NV data. */
static void test_TPM2_transport_buffer_cleanup(void)
{
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION sessions[MAX_SESSION_NUM];
    NV_Write_In in;
    const byte payload[] = "transport-secret";
    char savedPort[32];
    const char* envPort;
    int hadPort;
    word32 cmdSz, i;
    int rc;

    envPort = getenv("TPM2_SWTPM_PORT");
    hadPort = (envPort != NULL);
    if (hadPort) {
        for (i = 0; i < (word32)sizeof(savedPort) - 1 &&
                envPort[i] != '\0'; i++) {
            savedPort[i] = envPort[i];
        }
        savedPort[i] = '\0';
    }
    AssertIntEQ(setenv("TPM2_SWTPM_PORT", "1", 1), 0);

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(sessions, 0, sizeof(sessions));
    XMEMSET(&in, 0, sizeof(in));
    AssertIntEQ(TPM2_Init_minimal(&ctx), TPM_RC_SUCCESS);
    ctx.session = sessions;
    sessions[0].sessionHandle = TPM_RS_PW;
    sessions[0].auth.size = 8;
    XMEMCPY(sessions[0].auth.buffer, "bad-auth", 8);
    in.authHandle = TPM_RH_OWNER;
    in.nvIndex = TPM2_DEMO_NV_TEST_CHUNKED_INDEX;
    in.data.size = (UINT16)sizeof(payload) - 1;
    XMEMCPY(in.data.buffer, payload, sizeof(payload) - 1);

    rc = TPM2_NV_Write(&in);
    AssertIntNE(rc, TPM_RC_SUCCESS);
    AssertIntEQ(ctx.cmdBuf[6], (byte)(TPM_CC_NV_Write >> 24));
    AssertIntEQ(ctx.cmdBuf[7], (byte)(TPM_CC_NV_Write >> 16));
    AssertIntEQ(ctx.cmdBuf[8], (byte)(TPM_CC_NV_Write >> 8));
    AssertIntEQ(ctx.cmdBuf[9], (byte)TPM_CC_NV_Write);
    cmdSz = ((word32)ctx.cmdBuf[2] << 24) |
            ((word32)ctx.cmdBuf[3] << 16) |
            ((word32)ctx.cmdBuf[4] << 8) | (word32)ctx.cmdBuf[5];
    AssertIntGT(cmdSz, TPM2_HEADER_SIZE);
    AssertIntLE(cmdSz, sizeof(ctx.cmdBuf));
    for (i = TPM2_HEADER_SIZE; i < cmdSz; i++)
        AssertIntEQ(ctx.cmdBuf[i], 0);

    TPM2_Cleanup(&ctx);
    if (hadPort)
        setenv("TPM2_SWTPM_PORT", savedPort, 1);
    else
        unsetenv("TPM2_SWTPM_PORT");
    printf("Test TPM Wrapper:\tTransport buffer cleanup:\tPassed\n");
}
#endif /* WOLFTPM_SWTPM && !NO_GETENV */

static void test_wolfTPM2_PolicyHash(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte digest0[TPM_SHA256_DIGEST_SIZE];
    byte digestFirst[TPM_SHA256_DIGEST_SIZE];
    word32 digestSz;
    const byte input[] = {0x01, 0x02, 0x03, 0x04};
    TPM2B_PUBLIC pub;

    /* Test 1: cc=0 (no command code, used by PolicyRefMake) */
    XMEMSET(digest, 0xAA, sizeof(digest));
    digestSz = TPM_SHA256_DIGEST_SIZE;
    rc = wolfTPM2_PolicyHash(TPM_ALG_SHA256, digest, &digestSz,
        0, input, sizeof(input));
    AssertIntEQ(rc, 0);
    XMEMCPY(digest0, digest, digestSz);

    /* Test 2: cc=TPM_CC_FIRST (0x11F boundary) - must differ from cc=0 */
    XMEMSET(digest, 0xAA, sizeof(digest));
    digestSz = TPM_SHA256_DIGEST_SIZE;
    rc = wolfTPM2_PolicyHash(TPM_ALG_SHA256, digest, &digestSz,
        TPM_CC_FIRST, input, sizeof(input));
    AssertIntEQ(rc, 0);
    XMEMCPY(digestFirst, digest, digestSz);

    /* cc=0 and cc=TPM_CC_FIRST must produce different digests */
    AssertIntNE(XMEMCMP(digest0, digestFirst, digestSz), 0);

    /* Test 3: cc=TPM_CC_PolicyPCR (above boundary) - must differ from both */
    XMEMSET(digest, 0xAA, sizeof(digest));
    digestSz = TPM_SHA256_DIGEST_SIZE;
    rc = wolfTPM2_PolicyHash(TPM_ALG_SHA256, digest, &digestSz,
        TPM_CC_PolicyPCR, input, sizeof(input));
    AssertIntEQ(rc, 0);
    AssertIntNE(XMEMCMP(digest0, digest, digestSz), 0);
    AssertIntNE(XMEMCMP(digestFirst, digest, digestSz), 0);

    /* The Make helpers replace the digest in place, so a buffer smaller
     * than the hash is refused before anything is written */
    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_KEYEDHASH;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    XMEMSET(digest, 0xAA, sizeof(digest));
    digestSz = TPM_SHA256_DIGEST_SIZE - 1;
    rc = wolfTPM2_PolicyRefMake(TPM_ALG_SHA256, digest, &digestSz,
        input, sizeof(input));
    AssertIntEQ(rc, BUFFER_E);
    digestSz = TPM_SHA256_DIGEST_SIZE - 1;
    rc = wolfTPM2_PolicyAuthorizeMake(TPM_ALG_SHA256, &pub, digest, &digestSz,
        input, sizeof(input));
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(digest[0], 0xAA);
    AssertIntEQ(digest[sizeof(digest) - 1], 0xAA);
    digestSz = TPM_SHA256_DIGEST_SIZE;
    rc = wolfTPM2_PolicyRefMake(TPM_ALG_SHA256, digest, &digestSz,
        input, sizeof(input));
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)digestSz, TPM_SHA256_DIGEST_SIZE);

    printf("Test TPM Wrapper: %-40s Passed\n", "PolicyHash:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "PolicyHash:");
#endif
}

static void test_wolfTPM2_SensitiveToPrivate(void)
{
#ifdef WOLFTPM2_PRIVATE_IMPORT
    int rc;
    int i;
    TPM2B_SENSITIVE sens;
    TPM2B_PRIVATE priv;
    TPM2B_NAME name;
    TPM2B_DATA symSeed;
    TPMT_SYM_DEF_OBJECT sym;
    const byte expected[] = {
        0x00, 0x20, 0x2b, 0x59, 0xc0, 0x69, 0xf6, 0x63,
        0x7c, 0x2a, 0xe0, 0x62, 0xcf, 0x42, 0x37, 0x8b,
        0x79, 0x5d, 0xb6, 0x61, 0x4f, 0x9f, 0x93, 0x38,
        0x82, 0x06, 0x2e, 0x28, 0xbf, 0xd3, 0x5c, 0x82,
        0x1c, 0x03, 0xb5, 0x90, 0x49, 0x7a, 0x93, 0x46,
        0x31, 0x51, 0xe2, 0xdd, 0x4f, 0x0a, 0x22, 0x9b,
        0x2e, 0xd7, 0x5d, 0xc6, 0xe3, 0x97, 0xf4, 0x75,
        0xcf, 0xfd, 0xa9, 0xe9, 0xd3, 0xa4, 0x5f, 0x95,
        0xa0, 0x70, 0x2f, 0x71, 0x6c, 0xb8, 0x90, 0x39,
        0x32, 0x54, 0x91, 0x87, 0x34, 0x9b, 0xac, 0xef
    };

    /* Fixed test inputs */
    XMEMSET(&sens, 0, sizeof(sens));
    XMEMSET(&priv, 0, sizeof(priv));
    XMEMSET(&name, 0, sizeof(name));
    XMEMSET(&symSeed, 0, sizeof(symSeed));
    XMEMSET(&sym, 0, sizeof(sym));

    /* Set up a minimal sensitive area */
    sens.sensitiveArea.sensitiveType = TPM_ALG_RSA;
    sens.sensitiveArea.authValue.size = 4;
    XMEMSET(sens.sensitiveArea.authValue.buffer, 0xAA, 4);
    sens.sensitiveArea.seedValue.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sens.sensitiveArea.seedValue.buffer, 0xBB,
        TPM_SHA256_DIGEST_SIZE);

    /* Set up a name (hash alg + digest) */
    name.size = 2 + TPM_SHA256_DIGEST_SIZE;
    /* name[0..1] = TPM_ALG_SHA256 big-endian */
    name.name[0] = 0x00;
    name.name[1] = 0x0B; /* TPM_ALG_SHA256 */
    XMEMSET(&name.name[2], 0xCC, TPM_SHA256_DIGEST_SIZE);

    /* Set up symmetric algorithm (AES-128-CFB) */
    sym.algorithm = TPM_ALG_AES;
    sym.keyBits.sym = 128;
    sym.mode.sym = TPM_ALG_CFB;

    /* Set up a symmetric seed (triggers outer wrap / KDFa) */
    symSeed.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(symSeed.buffer, 0xDD, TPM_SHA256_DIGEST_SIZE);

    /* Expected output - pins KDFa "STORAGE" and "INTEGRITY" labels.
     * Bytes 0-1: integrity size (0x0020 = 32),
     * Bytes 2-33: HMAC integrity (via "INTEGRITY" label KDFa),
     * Bytes 34-79: AES-CFB encrypted sensitive (via "STORAGE" label KDFa) */
    rc = wolfTPM2_SensitiveToPrivate(&sens, &priv,
        TPM_ALG_SHA256, &name, NULL, &sym, &symSeed);
    AssertIntEQ(rc, 0);
    AssertIntEQ(priv.size, (int)sizeof(expected));
    AssertIntEQ(XMEMCMP(priv.buffer, expected, sizeof(expected)), 0);

    /* A symmetric definition without the outer wrap seed would emit the
     * sensitive unprotected. It is refused and nothing is left in priv. */
    XMEMSET(&priv, 0xA5, sizeof(priv));
    symSeed.size = 0;
    rc = wolfTPM2_SensitiveToPrivate(&sens, &priv,
        TPM_ALG_SHA256, &name, NULL, &sym, &symSeed);
    AssertIntEQ(rc, NOT_COMPILED_IN);
    AssertIntEQ(priv.size, 0);
    for (i = 0; i < (int)sizeof(priv.buffer); i++) {
        AssertIntEQ(priv.buffer[i], 0);
    }
    XMEMSET(&priv, 0xA5, sizeof(priv));
    rc = wolfTPM2_SensitiveToPrivate(&sens, &priv,
        TPM_ALG_SHA256, &name, NULL, &sym, NULL);
    AssertIntEQ(rc, NOT_COMPILED_IN);
    AssertIntEQ(priv.size, 0);
    for (i = 0; i < (int)sizeof(priv.buffer); i++) {
        AssertIntEQ(priv.buffer[i], 0);
    }

    printf("Test TPM Wrapper: %-40s Passed\n", "SensitiveToPrivate:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "SensitiveToPrivate:");
#endif
}

static void test_TPM2_KDFa_SessionLabels(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    #define TEST_KDFA_LABEL_KEYSZ TPM_SHA256_DIGEST_SIZE
    TPM2B_DATA keyIn = {
        .size = 16,
        .buffer = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                   0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10}
    };
    TPM2B_NONCE nonceTPM = {
        .size = 16,
        .buffer = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
                   0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0}
    };
    TPM2B_NONCE nonceCaller = {
        .size = 16,
        .buffer = {0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8,
                   0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF, 0xD0}
    };
    const byte expATH[] = {
        0x0d, 0x17, 0x5f, 0xf7, 0xac, 0xf9, 0x41, 0x9a,
        0x73, 0x75, 0x7c, 0xa6, 0x42, 0x82, 0x49, 0x61,
        0xa2, 0xc9, 0x72, 0xd9, 0x13, 0xdc, 0xbf, 0x72,
        0x06, 0xe6, 0x73, 0xe7, 0x21, 0x5f, 0x99, 0x6a
    };
    const byte expSECRET[] = {
        0x1a, 0xc4, 0xc1, 0x34, 0x78, 0x87, 0x67, 0x5e,
        0x91, 0xd1, 0xa2, 0xcd, 0xcb, 0xac, 0xdb, 0x62,
        0xed, 0x4e, 0xfe, 0x44, 0xed, 0x52, 0x34, 0x3b,
        0xf1, 0x87, 0xfb, 0x8b, 0xa9, 0xec, 0x43, 0x59
    };
    const byte expDUPLICATE[] = {
        0xa3, 0xe5, 0x57, 0xc6, 0x49, 0x4c, 0xe5, 0x4f,
        0x45, 0xae, 0xf7, 0x19, 0x4d, 0x9e, 0x21, 0xa2,
        0x91, 0xeb, 0x05, 0x2d, 0x43, 0x06, 0x9f, 0xfb,
        0x69, 0x67, 0x1f, 0x99, 0x00, 0xb0, 0xcc, 0x39
    };
    byte key[TEST_KDFA_LABEL_KEYSZ];

    /* Test "ATH" label (session key derivation, TPM 2.0 Part 1 s19.6.8) */
    rc = TPM2_KDFa(TPM_ALG_SHA256, &keyIn, "ATH", &nonceTPM, &nonceCaller,
        key, TEST_KDFA_LABEL_KEYSZ);
    AssertIntEQ(TEST_KDFA_LABEL_KEYSZ, rc);
    AssertIntEQ(XMEMCMP(key, expATH, sizeof(expATH)), 0);

    /* Test "SECRET" label (salt encryption, TPM 2.0 Part 1 s19.6.8) */
    rc = TPM2_KDFa(TPM_ALG_SHA256, &keyIn, "SECRET", &nonceTPM, &nonceCaller,
        key, TEST_KDFA_LABEL_KEYSZ);
    AssertIntEQ(TEST_KDFA_LABEL_KEYSZ, rc);
    AssertIntEQ(XMEMCMP(key, expSECRET, sizeof(expSECRET)), 0);

    /* Test "DUPLICATE" label (key import, TPM 2.0 Part 1 s23.3) */
    rc = TPM2_KDFa(TPM_ALG_SHA256, &keyIn, "DUPLICATE", &nonceTPM, &nonceCaller,
        key, TEST_KDFA_LABEL_KEYSZ);
    AssertIntEQ(TEST_KDFA_LABEL_KEYSZ, rc);
    AssertIntEQ(XMEMCMP(key, expDUPLICATE, sizeof(expDUPLICATE)), 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "KDFa Session Labels:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "KDFa Session Labels:");
#endif
}

static void test_wolfTPM2_EncryptSecret(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY tpmKey;
    TPM2B_DATA data;
    TPM2B_ENCRYPTED_SECRET secret;
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    !defined(WC_NO_RNG) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT)
    WOLFTPM2_KEY eccKey;
    const TPMT_PUBLIC* eccPub;
#endif
#if defined(WOLFTPM_MLKEM_ENCAP) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
     defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))
    WOLFTPM2_KEY mlkemKey;
    TPMT_PUBLIC mlkemPub;
#endif

    XMEMSET(&tpmKey, 0, sizeof(tpmKey));
    XMEMSET(&data, 0, sizeof(data));
    XMEMSET(&secret, 0, sizeof(secret));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Test NULL tpmKey returns success (unsalted session) */
    rc = wolfTPM2_EncryptSecret(&dev, NULL, &data, &secret, "SECRET");
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Test NULL dev returns BAD_FUNC_ARG */
    rc = wolfTPM2_EncryptSecret(NULL, &tpmKey, &data, &secret, "SECRET");
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Test NULL data returns BAD_FUNC_ARG */
    rc = wolfTPM2_EncryptSecret(&dev, &tpmKey, NULL, &secret, "SECRET");
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Test NULL secret returns BAD_FUNC_ARG */
    rc = wolfTPM2_EncryptSecret(&dev, &tpmKey, &data, NULL, "SECRET");
    AssertIntEQ(rc, BAD_FUNC_ARG);

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    !defined(WC_NO_RNG) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT)
    /* ECC path: the salt is the KDFe output (nameAlg digest size) and the
     * ephemeral public point (x and y, each size prefixed) goes on the wire.
     * Must work with or without ECC_TIMING_RESISTANT in wolfCrypt. */
    XMEMSET(&eccKey, 0, sizeof(eccKey));
    XMEMSET(&data, 0, sizeof(data));
    XMEMSET(&secret, 0, sizeof(secret));

    rc = wolfTPM2_CreateSRK(&dev, &eccKey, TPM_ALG_ECC, NULL, 0);
    AssertIntEQ(rc, 0);
    eccPub = &eccKey.pub.publicArea;

    rc = wolfTPM2_EncryptSecret(&dev, &eccKey, &data, &secret, "SECRET");
    AssertIntEQ(rc, 0);
    AssertIntEQ(data.size, TPM2_GetHashDigestSize(eccPub->nameAlg));
    AssertIntEQ(secret.size, 2 * ((int)sizeof(UINT16) +
        TPM2_GetCurveSize(eccPub->parameters.eccDetail.curveID)));
    printf("Test TPM Wrapper: %-40s Passed\n", "EncryptSecret ECC:");

    wolfTPM2_UnloadHandle(&dev, &eccKey.handle);
#endif

#if defined(WOLFTPM_MLKEM_ENCAP) && !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
     defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))
    /* MLKEM path (v1.85 Part 1 Sec.24): caller encapsulates under the TPM's
     * ML-KEM public key; the shared secret (32 bytes) becomes the session
     * salt, the ciphertext (1088 bytes for MLKEM-768) goes on the wire. */
    XMEMSET(&mlkemKey, 0, sizeof(mlkemKey));
    XMEMSET(&mlkemPub, 0, sizeof(mlkemPub));
    XMEMSET(&data, 0, sizeof(data));
    XMEMSET(&secret, 0, sizeof(secret));

    rc = wolfTPM2_GetKeyTemplate_MLKEM(&mlkemPub,
        TPMA_OBJECT_decrypt | TPMA_OBJECT_fixedTPM |
        TPMA_OBJECT_fixedParent | TPMA_OBJECT_sensitiveDataOrigin |
        TPMA_OBJECT_userWithAuth, TPM_MLKEM_768);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreatePrimaryKey(&dev, &mlkemKey, TPM_RH_OWNER,
        &mlkemPub, NULL, 0);
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_MLKEM)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "EncryptSecret MLKEM:");
    }
    else {
        AssertIntEQ(rc, 0);

        rc = wolfTPM2_EncryptSecret(&dev, &mlkemKey, &data, &secret,
            "SECRET");
        AssertIntEQ(rc, 0);
        AssertIntEQ(data.size, 32);      /* MLKEM shared secret */
        AssertIntEQ(secret.size, 1088);  /* MLKEM-768 ciphertext */
        printf("Test TPM Wrapper: %-40s Passed\n",
            "EncryptSecret MLKEM:");

        wolfTPM2_UnloadHandle(&dev, &mlkemKey.handle);
    }
#endif

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s %s\n", "EncryptSecret:",
        rc == 0 || rc == BAD_FUNC_ARG ? "Passed" : "Failed");
}

static void test_wolfTPM2_Cleanup(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_CAPS caps;
    TPM2_CTX zeroCtx;
#if defined(__linux__) || defined(__APPLE__) || defined(__unix__)
    int stdinOpen;
#endif

    /* Test arguments */
    rc = wolfTPM2_Cleanup(NULL);
    AssertIntNE(rc, 0);

    /* Test success */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* A zero-filled context that was never initialized owns nothing: cleanup
     * must not close descriptor 0 or release what the live device holds */
    XMEMSET(&zeroCtx, 0, sizeof(zeroCtx));
#if defined(__linux__) || defined(__APPLE__) || defined(__unix__)
    stdinOpen = (fcntl(0, F_GETFD) != -1);
#endif
    rc = TPM2_Cleanup(&zeroCtx);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
#if defined(__linux__) || defined(__APPLE__) || defined(__unix__)
    if (stdinOpen) {
        AssertIntNE(fcntl(0, F_GETFD), -1);
    }
#endif
    AssertTrue(TPM2_GetActiveCtx() == &dev.ctx);
    rc = wolfTPM2_GetCapabilities(&dev, &caps);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_Cleanup(&dev);
    AssertIntEQ(rc, 0);

#ifndef WOLFTPM2_NO_HEAP
    /* Test Free functions handle NULL safely (security fix) */
    rc = wolfTPM2_FreeKeyBlob(NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_FreeKey(NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_FreeSession(NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_FreePublicTemplate(NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
#endif

    printf("Test TPM Wrapper: %-40s %s\n", "Cleanup:",
        rc == 0 ? "Passed" : "Failed");
}

static void test_TPM2_KDFa(void)
{
    int rc;
    #define TEST_KDFA_KEYSZ 20
    TPM2B_DATA keyIn = {
        .size = TEST_KDFA_KEYSZ,
        .buffer = {0x27, 0x1F, 0xA0, 0x8B, 0xBD, 0xC5, 0x06, 0x0E, 0xC3, 0xDF,
                   0xA9, 0x28, 0xFF, 0x9B, 0x73, 0x12, 0x3A, 0x12, 0xDA, 0x0C}
    };
    const char label[] = "KDFSELFTESTLABEL";
    TPM2B_NONCE contextU = {
        .size = 8,
        .buffer = {0xCE, 0x24, 0x4F, 0x39, 0x5D, 0xCA, 0x73, 0x91}
    };
    TPM2B_NONCE contextV = {
        .size = 8,
        .buffer = {0xDA, 0x50, 0x40, 0x31, 0xDD, 0xF1, 0x2E, 0x83}
    };
    byte key[TEST_KDFA_KEYSZ];

#ifndef WOLFTPM2_NO_WOLFCRYPT
    const byte keyExp[TEST_KDFA_KEYSZ] = {
        0xbb, 0x02, 0x59, 0xe1, 0xc8, 0xba, 0x60, 0x7e, 0x6a, 0x2c,
        0xd7, 0x04, 0xb6, 0x9a, 0x90, 0x2e, 0x9a, 0xde, 0x84, 0xc4};
#endif

    rc = TPM2_KDFa_ex(TPM_ALG_SHA256, keyIn.buffer, keyIn.size, label,
        contextU.buffer, contextU.size, contextV.buffer, contextV.size,
        key, keyIn.size);
#ifdef WOLFTPM2_NO_WOLFCRYPT
    AssertIntEQ(NOT_COMPILED_IN, rc);
#else
    AssertIntEQ(sizeof(keyExp), rc);
    AssertIntEQ(XMEMCMP(key, keyExp, sizeof(keyExp)), 0);
#endif

    printf("Test TPM Wrapper: %-40s %s\n", "KDFa:",
        rc >= 0 ? "Passed" : "Failed");
}

static void test_TPM2_KDFe(void)
{
    int rc;
    enum { TEST_KDFE_KEYSZ = 32 };
    /* Use a simple known Z, label, and party info */
    const byte Z[TEST_KDFE_KEYSZ] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20};
    const char label[] = "IDENTITY";
    const byte partyU[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11};
    const byte partyV[8] = {0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99};
    byte key[TEST_KDFE_KEYSZ];
#ifndef WOLFTPM2_NO_WOLFCRYPT
    byte key2[TEST_KDFE_KEYSZ];
    /* KAT: SHA256(counter(1) || Z || "IDENTITY\0" || partyU || partyV) */
    const byte keyExp[TEST_KDFE_KEYSZ] = {
        0x36, 0xa3, 0xbc, 0x51, 0x5f, 0xe0, 0x12, 0xb8,
        0x1b, 0xac, 0x81, 0xd6, 0x21, 0x83, 0x74, 0x75,
        0xb9, 0x17, 0xf8, 0x9b, 0xcd, 0x94, 0xd4, 0xa3,
        0xa3, 0x7f, 0x31, 0x49, 0xaa, 0xe2, 0x9b, 0xa1};
#endif

    rc = TPM2_KDFe_ex(TPM_ALG_SHA256, Z, sizeof(Z), label,
        partyU, sizeof(partyU), partyV, sizeof(partyV),
        key, sizeof(key));
#ifdef WOLFTPM2_NO_WOLFCRYPT
    AssertIntEQ(NOT_COMPILED_IN, rc);
#else
    AssertIntEQ((int)sizeof(key), rc);
    /* Pin the exact output so counter, label and party order are verified */
    AssertIntEQ(0, XMEMCMP(key, keyExp, sizeof(keyExp)));
    /* Verify deterministic: same inputs produce same output */
    rc = TPM2_KDFe_ex(TPM_ALG_SHA256, Z, sizeof(Z), label,
        partyU, sizeof(partyU), partyV, sizeof(partyV),
        key2, sizeof(key2));
    AssertIntEQ((int)sizeof(key2), rc);
    AssertIntEQ(0, XMEMCMP(key, key2, sizeof(key)));
#endif

    printf("Test TPM Wrapper: %-40s %s\n", "KDFe:",
        rc >= 0 ? "Passed" : "Failed");
}

static void test_TPM2_HmacCompute(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    /* RFC 4231 Test Case 2: HMAC-SHA256 with "Jefe" key and "what do ya want
     * for nothing?" data */
    const byte hmacKey[] = "Jefe";
    const byte hmacData[] = "what do ya want for nothing?";
    const byte hmacExp[] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};
    byte digest[TPM_MAX_DIGEST_SIZE];
    word32 digestSz = sizeof(digest);

    rc = TPM2_HmacCompute(TPM_ALG_SHA256,
        hmacKey, 4, /* "Jefe" without null terminator */
        hmacData, 28, /* "what do ya want for nothing?" without null */
        NULL, 0,
        digest, &digestSz);
    AssertIntEQ(0, rc);
    AssertIntEQ(32, (int)digestSz);
    AssertIntEQ(0, XMEMCMP(digest, hmacExp, sizeof(hmacExp)));

    /* Test HmacVerify with correct expected value */
    rc = TPM2_HmacVerify(TPM_ALG_SHA256,
        hmacKey, 4, hmacData, 28, NULL, 0,
        hmacExp, sizeof(hmacExp));
    AssertIntEQ(0, rc);

    /* Test HmacVerify with wrong expected value */
    digest[0] ^= 0xFF;
    rc = TPM2_HmacVerify(TPM_ALG_SHA256,
        hmacKey, 4, hmacData, 28, NULL, 0,
        digest, digestSz);
    AssertIntEQ(TPM_RC_INTEGRITY, rc);

    /* A truncated (short) expected HMAC must be rejected on the length check */
    rc = TPM2_HmacVerify(TPM_ALG_SHA256,
        hmacKey, 4, hmacData, 28, NULL, 0,
        hmacExp, sizeof(hmacExp) - 1);
    AssertIntEQ(TPM_RC_INTEGRITY, rc);

    /* An output buffer smaller than the digest must be rejected */
    digestSz = 31;
    rc = TPM2_HmacCompute(TPM_ALG_SHA256,
        hmacKey, 4, hmacData, 28, NULL, 0,
        digest, &digestSz);
    AssertIntEQ(BUFFER_E, rc);

    printf("Test TPM Wrapper: %-40s Passed\n", "HmacCompute:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "HmacCompute:");
#endif
}

static void test_TPM2_HashCompute(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    /* SHA-256 of empty string */
    const byte hashExp[] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
    byte digest[TPM_MAX_DIGEST_SIZE];
    word32 digestSz = sizeof(digest);

    rc = TPM2_HashCompute(TPM_ALG_SHA256,
        (const byte*)"", 0,
        digest, &digestSz);
    AssertIntEQ(0, rc);
    AssertIntEQ(32, (int)digestSz);
    AssertIntEQ(XMEMCMP(digest, hashExp, sizeof(hashExp)), 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "HashCompute:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "HashCompute:");
#endif
}

static void test_TPM2_ConstantCompare(void)
{
    const byte a[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    const byte b[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    const byte c[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09};
    const byte d[] = {0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8};

    /* Identical buffers must return 0 */
    AssertIntEQ(0, TPM2_ConstantCompare(a, b, sizeof(a)));

    /* Single-byte difference must return non-zero */
    AssertIntNE(0, TPM2_ConstantCompare(a, c, sizeof(a)));

    /* Completely different buffers must return non-zero */
    AssertIntNE(0, TPM2_ConstantCompare(a, d, sizeof(a)));

    /* Zero length must return 0 (no bytes to compare) */
    AssertIntEQ(0, TPM2_ConstantCompare(a, d, 0));

    printf("Test TPM Wrapper: %-40s Passed\n", "ConstantCompare:");
}

/* WOLFTPM_IS_COMMAND_UNAVAILABLE must match TPM_RC_COMMAND_CODE even with
 * vendor bits set (NS350 returns 0x000b0143), without aliasing other codes. */
static void test_WOLFTPM_IS_COMMAND_UNAVAILABLE(void)
{
    AssertIntNE(0, WOLFTPM_IS_COMMAND_UNAVAILABLE((int)TPM_RC_COMMAND_CODE));
    AssertIntNE(0, WOLFTPM_IS_COMMAND_UNAVAILABLE(0x000b0143)); /* vendor bits */
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_UNAVAILABLE((int)TPM_RC_COMMAND_SIZE));
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_UNAVAILABLE((int)TPM_RC_SUCCESS));
    /* Negative wolfCrypt errors must not alias onto the command code. */
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_UNAVAILABLE(-189)); /* ASN_CRL_CONFIRM_E */
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_UNAVAILABLE(-1));   /* generic negative */
    /* Positive layer/vendor bits must not alias either. */
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_UNAVAILABLE(0x00000343)); /* layer bits */
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_UNAVAILABLE(0x000b0142)); /* vendor, non-cc */

    /* A command that exists but is switched off answers TPM_RC_DISABLED, which
     * must not be confused with an absent one. Same masking and >= 0 gate. */
    AssertIntNE(0, WOLFTPM_IS_COMMAND_DISABLED((int)TPM_RC_DISABLED));
    AssertIntNE(0, WOLFTPM_IS_COMMAND_DISABLED(0x000b0120)); /* vendor bits */
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_DISABLED((int)TPM_RC_COMMAND_CODE));
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_DISABLED((int)TPM_RC_SUCCESS));
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_DISABLED(-189));
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_DISABLED(-1));

    /* The combined form accepts either, and nothing else. */
    AssertIntNE(0,
        WOLFTPM_IS_COMMAND_UNAVAILABLE_OR_DISABLED((int)TPM_RC_COMMAND_CODE));
    AssertIntNE(0,
        WOLFTPM_IS_COMMAND_UNAVAILABLE_OR_DISABLED((int)TPM_RC_DISABLED));
    AssertIntEQ(0,
        WOLFTPM_IS_COMMAND_UNAVAILABLE_OR_DISABLED((int)TPM_RC_SUCCESS));
    AssertIntEQ(0, WOLFTPM_IS_COMMAND_UNAVAILABLE_OR_DISABLED(-189));

    /* The shared base macro underlying all three. */
    AssertIntNE(0, WOLFTPM_RC_IS((int)TPM_RC_DISABLED, TPM_RC_DISABLED));
    AssertIntEQ(0, WOLFTPM_RC_IS((int)TPM_RC_DISABLED, TPM_RC_COMMAND_CODE));
    AssertIntEQ(0, WOLFTPM_RC_IS(-189, TPM_RC_DISABLED));

    printf("Test TPM Wrapper: %-40s Passed\n", "IsCommandUnavailable:");
}

static void test_TPM2_AesCfbRoundtrip(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_AES) && \
    defined(WOLFSSL_AES_CFB)
    int rc;
    int i;
    const int keySizes[3] = {16, 24, 32};
    byte key[32];
    byte iv[16];
    byte pt[64];
    byte ct[64];

    XMEMSET(key, 0xA5, sizeof(key));
    XMEMSET(iv,  0x5A, sizeof(iv));
    for (i = 0; i < (int)sizeof(pt); i++) {
        pt[i] = (byte)i;
    }

    /* Encrypt -> decrypt round trip for each supported key size */
    for (i = 0; i < 3; i++) {
        XMEMCPY(ct, pt, sizeof(pt));
        rc = TPM2_AesCfbEncrypt(key, keySizes[i], iv, ct, sizeof(ct));
        AssertIntEQ(0, rc);
        AssertIntNE(0, XMEMCMP(ct, pt, sizeof(pt)));
        rc = TPM2_AesCfbDecrypt(key, keySizes[i], iv, ct, sizeof(ct));
        AssertIntEQ(0, rc);
        AssertIntEQ(0, XMEMCMP(ct, pt, sizeof(pt)));
    }

    /* NULL-IV path must be accepted (zero-fill default) */
    XMEMCPY(ct, pt, sizeof(pt));
    rc = TPM2_AesCfbEncrypt(key, 16, NULL, ct, sizeof(ct));
    AssertIntEQ(0, rc);
    rc = TPM2_AesCfbDecrypt(key, 16, NULL, ct, sizeof(ct));
    AssertIntEQ(0, rc);
    AssertIntEQ(0, XMEMCMP(ct, pt, sizeof(pt)));

    /* Reject invalid key size */
    rc = TPM2_AesCfbEncrypt(key, 15, iv, ct, sizeof(ct));
    AssertIntNE(0, rc);
    rc = TPM2_AesCfbDecrypt(key, 15, iv, ct, sizeof(ct));
    AssertIntNE(0, rc);

    printf("Test TPM Wrapper: %-40s Passed\n", "AesCfbRoundtrip:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "AesCfbRoundtrip:");
#endif
}

/* Cover KDFa multi-iteration loop (keySz > hash digest size) and
 * SHA-384 / SHA-512 code paths, with non-empty context inputs. */
static void test_TPM2_KDFa_MultiHash(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    size_t iAlg;
    size_t iSz;
    const UINT32 sizes[] = {1, 31, 32, 33, 64, 96};
    const byte keyIn[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    const char label[] = "MULTIHASHLABEL";
    const byte ctxU[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11};
    const byte ctxV[8] = {0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99};
    static const TPM_ALG_ID algs[] = {
        TPM_ALG_SHA256,
#ifdef WOLFSSL_SHA384
        TPM_ALG_SHA384,
#endif
#ifdef WOLFSSL_SHA512
        TPM_ALG_SHA512,
#endif
    };
    byte key1[96];
    byte key2[96];

    for (iAlg = 0; iAlg < sizeof(algs)/sizeof(algs[0]); iAlg++) {
        for (iSz = 0; iSz < sizeof(sizes)/sizeof(sizes[0]); iSz++) {
            UINT32 sz = sizes[iSz];
            rc = TPM2_KDFa_ex(algs[iAlg], keyIn, sizeof(keyIn), label,
                ctxU, sizeof(ctxU), ctxV, sizeof(ctxV), key1, sz);
            AssertIntEQ((int)sz, rc);
            rc = TPM2_KDFa_ex(algs[iAlg], keyIn, sizeof(keyIn), label,
                ctxU, sizeof(ctxU), ctxV, sizeof(ctxV), key2, sz);
            AssertIntEQ((int)sz, rc);
            AssertIntEQ(0, XMEMCMP(key1, key2, sz));
        }
    }

    printf("Test TPM Wrapper: %-40s Passed\n", "KDFa multi-hash:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "KDFa multi-hash:");
#endif
}

static void test_TPM2_KDFe_MultiHash(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    size_t iAlg;
    size_t iSz;
    const UINT32 sizes[] = {1, 31, 32, 33, 64, 96};
    const byte Z[32] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F};
    const char label[] = "IDENTITY";
    const byte partyU[8] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    const byte partyV[8] = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87};
    static const TPM_ALG_ID algs[] = {
        TPM_ALG_SHA256,
#ifdef WOLFSSL_SHA384
        TPM_ALG_SHA384,
#endif
#ifdef WOLFSSL_SHA512
        TPM_ALG_SHA512,
#endif
    };
    byte key1[96];
    byte key2[96];

    for (iAlg = 0; iAlg < sizeof(algs)/sizeof(algs[0]); iAlg++) {
        for (iSz = 0; iSz < sizeof(sizes)/sizeof(sizes[0]); iSz++) {
            UINT32 sz = sizes[iSz];
            rc = TPM2_KDFe_ex(algs[iAlg], Z, sizeof(Z), label,
                partyU, sizeof(partyU), partyV, sizeof(partyV), key1, sz);
            AssertIntEQ((int)sz, rc);
            rc = TPM2_KDFe_ex(algs[iAlg], Z, sizeof(Z), label,
                partyU, sizeof(partyU), partyV, sizeof(partyV), key2, sz);
            AssertIntEQ((int)sz, rc);
            AssertIntEQ(0, XMEMCMP(key1, key2, sz));
        }
    }

    printf("Test TPM Wrapper: %-40s Passed\n", "KDFe multi-hash:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "KDFe multi-hash:");
#endif
}

/* Keys below the FIPS HMAC minimum, including an empty one */
static void test_TPM2_HmacCompute_ShortKey(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
    static const byte key[] = "xxxxxxxxxxxxx";
    static const byte msg[] = "wolfTPM";
    static const word32 keySzs[3] = { 0, 3, 13 };
    static const byte exp256[3][WC_SHA256_DIGEST_SIZE] = {
        {
            0x0a, 0x49, 0x81, 0x96, 0x36, 0x9d, 0x00, 0xc7,
            0xf0, 0xc9, 0x89, 0xdc, 0xdc, 0xd4, 0xb0, 0x71,
            0xe2, 0xdc, 0xf4, 0x8b, 0x43, 0xd3, 0x20, 0xb9,
            0x89, 0xfa, 0x45, 0x1e, 0x02, 0xd4, 0x9e, 0x62
        },
        {
            0x72, 0xfb, 0xa9, 0x20, 0x9b, 0xf5, 0xab, 0xca,
            0x1c, 0x78, 0x1a, 0x19, 0xf4, 0xa9, 0xce, 0x01,
            0x79, 0x02, 0xbf, 0x34, 0x4b, 0x1e, 0x14, 0xf3,
            0xfa, 0xfb, 0x54, 0xff, 0xff, 0xdd, 0xf9, 0x8b
        },
        {
            0x2d, 0xd7, 0x0f, 0x4b, 0x9e, 0x41, 0x65, 0x71,
            0xcf, 0x8a, 0x90, 0x4d, 0x67, 0x28, 0xe6, 0xbe,
            0x64, 0x85, 0xc0, 0xb2, 0x4d, 0xa7, 0x77, 0x90,
            0xe0, 0x52, 0xa1, 0x00, 0x4a, 0xb2, 0x44, 0xa5
        }
    };
#ifdef WOLFSSL_SHA384
    static const byte exp384[3][WC_SHA384_DIGEST_SIZE] = {
        {
            0x9f, 0x88, 0x22, 0xd7, 0x47, 0x58, 0xa3, 0xf3,
            0xb4, 0xac, 0x8c, 0x9a, 0xc7, 0x84, 0xf8, 0xc0,
            0xde, 0x52, 0x81, 0x3c, 0x3a, 0x2f, 0xda, 0x09,
            0xf8, 0xe2, 0x53, 0x3b, 0xef, 0xc9, 0xf8, 0x20,
            0x61, 0xb3, 0xd9, 0x03, 0x3f, 0x6d, 0xd1, 0x91,
            0x16, 0x86, 0xfc, 0x4c, 0xab, 0xd8, 0xc9, 0xd0
        },
        {
            0xb2, 0x48, 0x35, 0x49, 0xc4, 0x15, 0x45, 0x19,
            0x9a, 0x95, 0x10, 0x40, 0xb0, 0xf3, 0xf0, 0xd5,
            0xf5, 0xb1, 0x0f, 0xbc, 0xff, 0xb9, 0xf1, 0xca,
            0x7b, 0xb5, 0x54, 0x9b, 0xbc, 0xd6, 0x6b, 0x77,
            0x81, 0x3d, 0xfc, 0x31, 0xe9, 0x97, 0xb3, 0x48,
            0x0e, 0x5b, 0x1c, 0x1b, 0x78, 0xa1, 0x3f, 0xb3
        },
        {
            0x3f, 0x53, 0x6f, 0xfb, 0xc3, 0xb2, 0x6a, 0x3a,
            0xf0, 0x45, 0xba, 0x13, 0x0f, 0x7f, 0x6e, 0xd8,
            0xd4, 0xb5, 0x11, 0x54, 0x8a, 0x11, 0x89, 0xa7,
            0xba, 0xdc, 0xaf, 0xfd, 0x97, 0x26, 0x14, 0x92,
            0x9f, 0x70, 0xe6, 0xba, 0xb5, 0x08, 0xaf, 0x7c,
            0x9b, 0x01, 0x86, 0x7c, 0xa9, 0x50, 0xb8, 0xea
        }
    };
#endif
    byte mac[WC_MAX_DIGEST_SIZE];
    word32 macSz;
    int i;

#if defined(HAVE_FIPS) && \
    (!defined(HAVE_FIPS_VERSION) || HAVE_FIPS_VERSION < 6)
    /* these modules have no way to allow a short key */
    for (i = 0; i < 3; i++) {
        macSz = (word32)sizeof(mac);
        AssertIntEQ(TPM2_HmacCompute(TPM_ALG_SHA256, key, keySzs[i],
            msg, (word32)sizeof(msg) - 1, NULL, 0, mac, &macSz),
            HMAC_MIN_KEYLEN_E);
    }
    (void)exp256;
#ifdef WOLFSSL_SHA384
    (void)exp384;
#endif
#else
    for (i = 0; i < 3; i++) {
        macSz = (word32)sizeof(mac);
        AssertIntEQ(TPM2_HmacCompute(TPM_ALG_SHA256, key, keySzs[i],
            msg, (word32)sizeof(msg) - 1, NULL, 0, mac, &macSz), 0);
        AssertIntEQ(macSz, WC_SHA256_DIGEST_SIZE);
        AssertIntEQ(XMEMCMP(mac, exp256[i], WC_SHA256_DIGEST_SIZE), 0);
    #ifdef WOLFSSL_SHA384
        macSz = (word32)sizeof(mac);
        AssertIntEQ(TPM2_HmacCompute(TPM_ALG_SHA384, key, keySzs[i],
            msg, (word32)sizeof(msg) - 1, NULL, 0, mac, &macSz), 0);
        AssertIntEQ(macSz, WC_SHA384_DIGEST_SIZE);
        AssertIntEQ(XMEMCMP(mac, exp384[i], WC_SHA384_DIGEST_SIZE), 0);
    #endif
    }
#endif
    printf("Test TPM Wrapper:\tHmacCompute short keys:\tPassed\n");
#endif
}

/* Exercise HmacCompute concat path (data2 != NULL) and multi-hash
 * branches. Reference result is computed by feeding the same bytes in
 * one call (data1 || data2) and comparing. */
static void test_TPM2_HmacCompute_MultiHash(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
    int rc;
    size_t iAlg;
    static const TPM_ALG_ID algs[] = {
        TPM_ALG_SHA256,
#ifdef WOLFSSL_SHA384
        TPM_ALG_SHA384,
#endif
#ifdef WOLFSSL_SHA512
        TPM_ALG_SHA512,
#endif
    };
    const byte hmacKey[16] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01};
    const byte data1[] = "concat-HMAC-left-half";
    const byte data2[] = "concat-HMAC-right-half";
    byte full[sizeof(data1) - 1 + sizeof(data2) - 1];
    byte d_split[TPM_MAX_DIGEST_SIZE];
    byte d_full[TPM_MAX_DIGEST_SIZE];
    word32 splitSz;
    word32 fullSz;

    XMEMCPY(full, data1, sizeof(data1) - 1);
    XMEMCPY(full + sizeof(data1) - 1, data2, sizeof(data2) - 1);

    for (iAlg = 0; iAlg < sizeof(algs)/sizeof(algs[0]); iAlg++) {
        splitSz = sizeof(d_split);
        fullSz = sizeof(d_full);
        rc = TPM2_HmacCompute(algs[iAlg], hmacKey, sizeof(hmacKey),
            data1, sizeof(data1) - 1,
            data2, sizeof(data2) - 1,
            d_split, &splitSz);
        AssertIntEQ(0, rc);
        rc = TPM2_HmacCompute(algs[iAlg], hmacKey, sizeof(hmacKey),
            full, sizeof(full),
            NULL, 0,
            d_full, &fullSz);
        AssertIntEQ(0, rc);
        AssertIntEQ((int)fullSz, (int)splitSz);
        AssertIntEQ(0, XMEMCMP(d_split, d_full, splitSz));
    }

    printf("Test TPM Wrapper: %-40s Passed\n", "HmacCompute multi-hash:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "HmacCompute multi-hash:");
#endif
}

static void test_TPM2_HashCompute_MultiHash(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    size_t i;
    static const struct { TPM_ALG_ID alg; int dsz; } cases[] = {
        { TPM_ALG_SHA256, 32 },
#ifdef WOLFSSL_SHA384
        { TPM_ALG_SHA384, 48 },
#endif
#ifdef WOLFSSL_SHA512
        { TPM_ALG_SHA512, 64 },
#endif
    };
    const byte msg[] = "wolfTPM-unit-test-hash";
    byte d1[TPM_MAX_DIGEST_SIZE];
    byte d2[TPM_MAX_DIGEST_SIZE];
    word32 sz1;
    word32 sz2;

    for (i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        sz1 = sizeof(d1);
        sz2 = sizeof(d2);
        rc = TPM2_HashCompute(cases[i].alg, msg, sizeof(msg) - 1, d1, &sz1);
        AssertIntEQ(0, rc);
        AssertIntEQ(cases[i].dsz, (int)sz1);
        rc = TPM2_HashCompute(cases[i].alg, msg, sizeof(msg) - 1, d2, &sz2);
        AssertIntEQ(0, rc);
        AssertIntEQ(0, XMEMCMP(d1, d2, sz1));
    }

    printf("Test TPM Wrapper: %-40s Passed\n", "HashCompute multi-hash:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "HashCompute multi-hash:");
#endif
}

/* Negative / input-validation coverage for KDFa_ex and KDFe_ex. */
static void test_TPM2_KDF_Errors(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    byte key[32];
    const byte buf[16] = {0};
    const char label[] = "LABEL";

    /* KDFa: NULL key returns BAD_FUNC_ARG */
    rc = TPM2_KDFa_ex(TPM_ALG_SHA256, buf, sizeof(buf), label,
        NULL, 0, NULL, 0, NULL, sizeof(key));
    AssertIntEQ(BAD_FUNC_ARG, rc);

    /* KDFa: unsupported hash returns NOT_COMPILED_IN */
    rc = TPM2_KDFa_ex(TPM_ALG_NULL, buf, sizeof(buf), label,
        NULL, 0, NULL, 0, key, sizeof(key));
    AssertIntEQ(NOT_COMPILED_IN, rc);

    /* KDFe: NULL key returns BAD_FUNC_ARG */
    rc = TPM2_KDFe_ex(TPM_ALG_SHA256, buf, sizeof(buf), label,
        NULL, 0, NULL, 0, NULL, sizeof(key));
    AssertIntEQ(BAD_FUNC_ARG, rc);

    /* KDFe: NULL Z returns BAD_FUNC_ARG */
    rc = TPM2_KDFe_ex(TPM_ALG_SHA256, NULL, 0, label,
        NULL, 0, NULL, 0, key, sizeof(key));
    AssertIntEQ(BAD_FUNC_ARG, rc);

    /* KDFe: unsupported hash returns NOT_COMPILED_IN */
    rc = TPM2_KDFe_ex(TPM_ALG_NULL, buf, sizeof(buf), label,
        NULL, 0, NULL, 0, key, sizeof(key));
    AssertIntEQ(NOT_COMPILED_IN, rc);

    printf("Test TPM Wrapper: %-40s Passed\n", "KDF error paths:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "KDF error paths:");
#endif
}

/* Round-trip TPM2_GetHashType -> TPM2_GetTpmHashType for each TPM
 * hash algorithm compiled into wolfCrypt. Unknown inputs map to
 * TPM_ALG_ERROR. */
static void test_TPM2_GetTpmHashType(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    static const TPMI_ALG_HASH algs[] = {
#ifndef NO_SHA
        TPM_ALG_SHA1,
#endif
        TPM_ALG_SHA256,
#ifdef WOLFSSL_SHA384
        TPM_ALG_SHA384,
#endif
#ifdef WOLFSSL_SHA512
        TPM_ALG_SHA512,
#endif
    };
    size_t i;
    int wcType;
    TPMI_ALG_HASH roundTrip;

    for (i = 0; i < sizeof(algs)/sizeof(algs[0]); i++) {
        wcType = TPM2_GetHashType(algs[i]);
        AssertIntNE((int)WC_HASH_TYPE_NONE, wcType);
        roundTrip = TPM2_GetTpmHashType(wcType);
        AssertIntEQ(algs[i], roundTrip);
    }

    /* Unknown wolfCrypt hash type returns TPM_ALG_ERROR */
    AssertIntEQ(TPM_ALG_ERROR, TPM2_GetTpmHashType(0xFFFF));

    printf("Test TPM Wrapper: %-40s Passed\n", "GetTpmHashType:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "GetTpmHashType:");
#endif
}

static void test_TPM2_ResponseHmacVerification(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
    int rc;
    TPM2B_AUTH auth;
    TPM2B_DIGEST hash;
    TPM2B_NONCE nonceNew, nonceOld;
    TPMA_SESSION sessionAttr = TPMA_SESSION_continueSession;
    TPM2B_AUTH hmac1, hmac2;

    /* Set up known auth key */
    auth.size = 8;
    XMEMSET(auth.buffer, 0xAA, auth.size);

    /* Set up known cpHash/rpHash */
    hash.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(hash.buffer, 0x55, hash.size);

    /* Set up nonces */
    nonceNew.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceNew.buffer, 0x11, nonceNew.size);
    nonceOld.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceOld.buffer, 0x22, nonceOld.size);

    /* Compute valid HMAC */
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &auth, &hash, &nonceNew, &nonceOld,
        sessionAttr, &hmac1);
    AssertIntEQ(0, rc);
    AssertIntGT(hmac1.size, 0);

    /* Compute same HMAC again — must be identical */
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &auth, &hash, &nonceNew, &nonceOld,
        sessionAttr, &hmac2);
    AssertIntEQ(0, rc);
    AssertIntEQ(0, TPM2_ConstantCompare(hmac1.buffer, hmac2.buffer,
        hmac1.size));

    /* Tamper one byte of the HMAC — verification must detect mismatch */
    hmac2.buffer[0] ^= 0xFF;
    AssertIntNE(0, TPM2_ConstantCompare(hmac1.buffer, hmac2.buffer,
        hmac1.size));

    printf("Test TPM Wrapper: %-40s Passed\n", "ResponseHmacVerification:");
#endif
}

static void test_TPM2_CalcHmac(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
    int rc;
    TPM2B_AUTH auth;
    TPM2B_DIGEST hash;
    TPM2B_NONCE nonceA, nonceB;
    TPMA_SESSION attr = TPMA_SESSION_continueSession;
    TPM2B_AUTH hmac1, hmac2;
    /* KAT: HMAC-SHA256("test", 0xAB*32 || 0x11*32 || 0x22*32 || attr(0x01)) */
    const byte hmacExp[TPM_SHA256_DIGEST_SIZE] = {
        0x42, 0x7f, 0xbf, 0xe1, 0x1b, 0xc3, 0x4d, 0xff,
        0x89, 0x73, 0x43, 0x79, 0x8f, 0xb6, 0xaa, 0x88,
        0xcd, 0xb3, 0xde, 0xae, 0x88, 0x21, 0xe9, 0xe6,
        0x40, 0x9a, 0x51, 0x3c, 0x68, 0xd5, 0x90, 0xdf};

    /* Known auth key */
    auth.size = 4;
    auth.buffer[0] = 't'; auth.buffer[1] = 'e';
    auth.buffer[2] = 's'; auth.buffer[3] = 't';

    /* Known cpHash */
    hash.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(hash.buffer, 0xAB, hash.size);

    /* Two distinct nonces */
    nonceA.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceA.buffer, 0x11, nonceA.size);
    nonceB.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceB.buffer, 0x22, nonceB.size);

    /* Compute HMAC with (nonceA, nonceB) order */
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &auth, &hash, &nonceA, &nonceB,
        attr, &hmac1);
    AssertIntEQ(0, rc);

    /* Pin the exact HMAC so the cpHash and sessionAttributes contributions
     * are verified, not just relative nonce ordering */
    AssertIntEQ(hmac1.size, (int)sizeof(hmacExp));
    AssertIntEQ(0, XMEMCMP(hmac1.buffer, hmacExp, sizeof(hmacExp)));

    /* Compute HMAC with (nonceB, nonceA) — reversed order */
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &auth, &hash, &nonceB, &nonceA,
        attr, &hmac2);
    AssertIntEQ(0, rc);

    /* Reversed nonces MUST produce different HMAC */
    AssertIntNE(0, XMEMCMP(hmac1.buffer, hmac2.buffer, hmac1.size));

    /* Changing only the cpHash MUST change the HMAC (binds command params) */
    XMEMSET(hash.buffer, 0xCD, hash.size);
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &auth, &hash, &nonceA, &nonceB,
        attr, &hmac2);
    AssertIntEQ(0, rc);
    AssertIntNE(0, XMEMCMP(hmac1.buffer, hmac2.buffer, hmac1.size));

    /* Changing only the sessionAttributes MUST change the HMAC */
    XMEMSET(hash.buffer, 0xAB, hash.size);
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &auth, &hash, &nonceA, &nonceB,
        (TPMA_SESSION)0, &hmac2);
    AssertIntEQ(0, rc);
    AssertIntNE(0, XMEMCMP(hmac1.buffer, hmac2.buffer, hmac1.size));

    printf("Test TPM Wrapper: %-40s Passed\n", "CalcHmac:");
#endif
}

/* With a separate decrypt and encrypt session, the first session's HMAC
 * also covers both of their nonces, the decrypt nonce first. */
static void test_TPM2_CalcHmac_ExtraNonces(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
    int rc;
    TPM2B_AUTH auth;
    TPM2B_DIGEST hash;
    TPM2B_NONCE nonceA, nonceB, nonceDec, nonceEnc;
    TPMA_SESSION attr = TPMA_SESSION_continueSession;
    TPM2B_AUTH hmac1, hmac2;
    /* KAT: HMAC-SHA256("test", 0xAB*32 || 0x11*32 || 0x22*32 || 0x33*32 ||
     *   0x44*32 || attr(0x01)) */
    const byte hmacExp[TPM_SHA256_DIGEST_SIZE] = {
        0x7a, 0xe1, 0x29, 0x15, 0x2b, 0x4e, 0x5a, 0xc5,
        0x80, 0x3e, 0x1a, 0xbe, 0xe5, 0xa8, 0xb4, 0xe6,
        0x0e, 0x9c, 0x54, 0xe5, 0x16, 0xd2, 0xed, 0xf4,
        0x2f, 0xcf, 0xfe, 0xe9, 0x3a, 0x62, 0x28, 0x41};

    auth.size = 4;
    auth.buffer[0] = 't'; auth.buffer[1] = 'e';
    auth.buffer[2] = 's'; auth.buffer[3] = 't';

    hash.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(hash.buffer, 0xAB, hash.size);
    nonceA.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceA.buffer, 0x11, nonceA.size);
    nonceB.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceB.buffer, 0x22, nonceB.size);
    nonceDec.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceDec.buffer, 0x33, nonceDec.size);
    nonceEnc.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceEnc.buffer, 0x44, nonceEnc.size);

    XMEMSET(&hmac1, 0, sizeof(hmac1));
    rc = TPM2_CalcHmac_ex(TPM_ALG_SHA256, &auth, &hash, &nonceA, &nonceB,
        &nonceDec, &nonceEnc, attr, &hmac1);
    AssertIntEQ(0, rc);
    AssertIntEQ(hmac1.size, (int)sizeof(hmacExp));
    AssertIntEQ(0, XMEMCMP(hmac1.buffer, hmacExp, sizeof(hmacExp)));

    /* the two extra nonces are not interchangeable */
    XMEMSET(&hmac2, 0, sizeof(hmac2));
    rc = TPM2_CalcHmac_ex(TPM_ALG_SHA256, &auth, &hash, &nonceA, &nonceB,
        &nonceEnc, &nonceDec, attr, &hmac2);
    AssertIntEQ(0, rc);
    AssertIntNE(0, XMEMCMP(hmac1.buffer, hmac2.buffer, hmac1.size));

    /* each extra nonce contributes on its own */
    rc = TPM2_CalcHmac_ex(TPM_ALG_SHA256, &auth, &hash, &nonceA, &nonceB,
        &nonceDec, NULL, attr, &hmac2);
    AssertIntEQ(0, rc);
    AssertIntNE(0, XMEMCMP(hmac1.buffer, hmac2.buffer, hmac1.size));
    rc = TPM2_CalcHmac_ex(TPM_ALG_SHA256, &auth, &hash, &nonceA, &nonceB,
        NULL, &nonceEnc, attr, &hmac2);
    AssertIntEQ(0, rc);
    AssertIntNE(0, XMEMCMP(hmac1.buffer, hmac2.buffer, hmac1.size));

    printf("Test TPM Wrapper: %-40s Passed\n", "CalcHmac extra nonces:");
#endif
}

static void test_TPM2_ParamEnc_XOR_Vector(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    TPMI_ALG_HASH authHash = TPM_ALG_SHA256;
    TPM2B_AUTH sessKey;
    TPM2B_NONCE nonceCaller, nonceTPM;
    const byte original[] = "XOR parameter encryption round-trip test";
    byte data[sizeof(original)];

    sessKey.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sessKey.buffer, 0xCC, sessKey.size);

    nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceCaller.buffer, 0x11, nonceCaller.size);
    nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceTPM.buffer, 0x22, nonceTPM.size);

    XMEMCPY(data, original, sizeof(original));

    /* Encrypt */
    rc = TPM2_ParamEnc_XOR(authHash, sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, sizeof(data));
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Data must differ from original */
    AssertIntNE(0, XMEMCMP(data, original, sizeof(original)));

    /* Encrypt again with same args — XOR is self-inverse */
    rc = TPM2_ParamEnc_XOR(authHash, sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, sizeof(data));
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Must match original */
    AssertIntEQ(0, XMEMCMP(data, original, sizeof(original)));

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamEnc_XOR:");
#endif
}

static void test_TPM2_ParamEnc_XOR_MaskBoundary(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    TPMI_ALG_HASH authHash = TPM_ALG_SHA256;
    TPM2B_AUTH sessKey;
    TPM2B_NONCE nonceCaller, nonceTPM;
    byte data[TPM2_XOR_MASK_MAX + 1];

    sessKey.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sessKey.buffer, 0xCC, sessKey.size);
    nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceCaller.buffer, 0x11, nonceCaller.size);
    nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceTPM.buffer, 0x22, nonceTPM.size);
    XMEMSET(data, 0, sizeof(data));

    /* exactly at capacity must succeed */
    rc = TPM2_ParamEnc_XOR(authHash, sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, TPM2_XOR_MASK_MAX);
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* one byte past capacity must be rejected */
    rc = TPM2_ParamEnc_XOR(authHash, sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, TPM2_XOR_MASK_MAX + 1);
    AssertIntEQ(BUFFER_E, rc);

#ifdef WOLFTPM_PQC
    /* the largest ML-KEM ciphertext is the first parameter of Decapsulate */
    AssertIntEQ(TPM2_XOR_MASK_MAX >= MAX_MLKEM_CT_SIZE, 1);
#endif

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamEnc_XOR mask boundary:");
#endif
}

static void test_TPM2_ParamEnc_AESCFB_Vector(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_AES_CFB)
    int rc;
    TPMI_ALG_HASH authHash = TPM_ALG_SHA256;
    UINT16 keyBits = MAX_AES_KEY_BITS;
    TPM2B_AUTH sessKey;
    TPM2B_NONCE nonceCaller, nonceTPM;
    const byte original[] = "AES-CFB parameter encryption round-trip test";
    byte data[sizeof(original)];

    sessKey.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sessKey.buffer, 0xDD, sessKey.size);

    nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceCaller.buffer, 0x33, nonceCaller.size);
    nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceTPM.buffer, 0x44, nonceTPM.size);

    XMEMCPY(data, original, sizeof(original));

    /* Encrypt with (nonceCaller, nonceTPM) */
    rc = TPM2_ParamEnc_AESCFB(authHash, keyBits,
        sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, sizeof(data), 1);
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Data must differ from original */
    AssertIntNE(0, XMEMCMP(data, original, sizeof(original)));

    /* Decrypt: same nonce order, doEncrypt=0 */
    rc = TPM2_ParamEnc_AESCFB(authHash, keyBits,
        sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, sizeof(data), 0);
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Must match original */
    AssertIntEQ(0, XMEMCMP(data, original, sizeof(original)));

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamEnc_AESCFB:");
#endif
}

static void test_TPM2_ParamEnc_AESCFB_KeyBoundary(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_AES_CFB)
    int rc;
    TPMI_ALG_HASH authHash = TPM_ALG_SHA256;
    TPM2B_AUTH sessKey;
    TPM2B_NONCE nonceCaller, nonceTPM;
    byte data[32];

    sessKey.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sessKey.buffer, 0xDD, sessKey.size);
    nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceCaller.buffer, 0x33, nonceCaller.size);
    nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceTPM.buffer, 0x44, nonceTPM.size);
    XMEMSET(data, 0, sizeof(data));

    /* keyBits above 256 (symKeySz > 32) must be rejected, not overflow symKey */
    rc = TPM2_ParamEnc_AESCFB(authHash, 512,
        sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, sizeof(data), 1);
    AssertIntEQ(BUFFER_E, rc);

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamEnc_AESCFB key boundary:");
#endif
}

/* Known-answer test cross-checking TPM2_ParamEnc_AESCFB against an
 * independent KDFa + AES-CFB reference built from wolfCrypt primitives.
 * The pure round-trip test above cannot detect mutations that affect
 * encrypt and decrypt symmetrically (IV-offset, label, KDFa output
 * split); this KAT does. */
static void test_TPM2_ParamEnc_AESCFB_KAT(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_AES_CFB)
    int rc;
    TPMI_ALG_HASH authHash = TPM_ALG_SHA256;
    UINT16 keyBits = MAX_AES_KEY_BITS;
    int keyBytes = (int)keyBits / 8;
    TPM2B_AUTH sessKey;
    TPM2B_NONCE nonceCaller, nonceTPM;
    const byte original[] = "AES-CFB KAT vector";
    byte tpmCt[sizeof(original)];
    byte refCt[sizeof(original)];
    byte symKey[MAX_AES_KEY_BYTES + MAX_AES_BLOCK_SIZE_BYTES];
    Aes aes;

    sessKey.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sessKey.buffer, 0xCC, sessKey.size);
    nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceCaller.buffer, 0x11, nonceCaller.size);
    nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceTPM.buffer, 0x22, nonceTPM.size);

    XMEMCPY(tpmCt, original, sizeof(original));
    XMEMCPY(refCt, original, sizeof(original));

    rc = TPM2_ParamEnc_AESCFB(authHash, keyBits,
        sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        tpmCt, sizeof(tpmCt), 1);
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    rc = TPM2_KDFa(authHash, (TPM2B_DATA*)&sessKey,
        "CFB", &nonceCaller, &nonceTPM,
        symKey, (UINT32)(keyBytes + MAX_AES_BLOCK_SIZE_BYTES));
    AssertIntEQ(keyBytes + MAX_AES_BLOCK_SIZE_BYTES, rc);

    AssertIntEQ(0, wc_AesInit(&aes, NULL, INVALID_DEVID));
    AssertIntEQ(0, wc_AesSetKey(&aes, symKey, (word32)keyBytes,
        &symKey[keyBytes], AES_ENCRYPTION));
    AssertIntEQ(0, wc_AesCfbEncrypt(&aes, refCt, refCt, sizeof(refCt)));
    wc_AesFree(&aes);

    AssertIntEQ(0, XMEMCMP(tpmCt, refCt, sizeof(refCt)));

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamEnc_AESCFB KAT:");
#endif
}

static void test_TPM2_ParamDec_XOR_Roundtrip(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    TPMI_ALG_HASH authHash = TPM_ALG_SHA256;
    TPM2B_AUTH sessKey;
    TPM2B_NONCE nonceCaller, nonceTPM;
    const byte original[] = "XOR parameter decryption round-trip test";
    byte data[sizeof(original)];

    sessKey.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sessKey.buffer, 0xEE, sessKey.size);

    nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceCaller.buffer, 0x55, nonceCaller.size);
    nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceTPM.buffer, 0x66, nonceTPM.size);

    XMEMCPY(data, original, sizeof(original));

    /* Decrypt direction uses (nonceTPM, nonceCaller) order. XOR is symmetric
     * so the same TPM2_ParamEnc_XOR call performs decryption. */
    rc = TPM2_ParamEnc_XOR(authHash, sessKey.buffer, sessKey.size,
        nonceTPM.buffer, nonceTPM.size,
        nonceCaller.buffer, nonceCaller.size,
        data, sizeof(data));
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Data must differ from original */
    AssertIntNE(0, XMEMCMP(data, original, sizeof(original)));

    /* Apply same XOR again — self-inverse recovers original */
    rc = TPM2_ParamEnc_XOR(authHash, sessKey.buffer, sessKey.size,
        nonceTPM.buffer, nonceTPM.size,
        nonceCaller.buffer, nonceCaller.size,
        data, sizeof(data));
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Must match original */
    AssertIntEQ(0, XMEMCMP(data, original, sizeof(original)));

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamDec_XOR_Roundtrip:");
#endif
}

static void test_TPM2_ParamDec_AESCFB_Roundtrip(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_AES_CFB)
    int rc;
    TPMI_ALG_HASH authHash = TPM_ALG_SHA256;
    UINT16 keyBits = MAX_AES_KEY_BITS;
    TPM2B_AUTH sessKey;
    TPM2B_NONCE nonceCaller, nonceTPM;
    const byte original[] = "AES-CFB parameter decryption round-trip test";
    byte data[sizeof(original)];

    sessKey.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(sessKey.buffer, 0xFF, sessKey.size);

    nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceCaller.buffer, 0x77, nonceCaller.size);
    nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(nonceTPM.buffer, 0x88, nonceTPM.size);

    XMEMCPY(data, original, sizeof(original));

    /* Encrypt: command direction uses (nonceCaller, nonceTPM), doEncrypt=1 */
    rc = TPM2_ParamEnc_AESCFB(authHash, keyBits,
        sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, sizeof(data), 1);
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Data must differ from original */
    AssertIntNE(0, XMEMCMP(data, original, sizeof(original)));

    /* Decrypt: same nonce order so KDFa produces the same key, doEncrypt=0 */
    rc = TPM2_ParamEnc_AESCFB(authHash, keyBits,
        sessKey.buffer, sessKey.size,
        nonceCaller.buffer, nonceCaller.size,
        nonceTPM.buffer, nonceTPM.size,
        data, sizeof(data), 0);
    AssertIntEQ(TPM_RC_SUCCESS, rc);

    /* Must match original */
    AssertIntEQ(0, XMEMCMP(data, original, sizeof(original)));

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamDec_AESCFB_Roundtrip:");
#endif
}

/* Test dispatch-level CmdRequest/CmdResponse nonce mapping.
 * Command direction: host encrypts with KDFa(nonceCaller, nonceTPM).
 * Response direction: TPM encrypts with KDFa(nonceTPM, nonceCaller),
 * so host decryption (CmdResponse) must derive the same key.
 * We simulate the TPM's response encryption using the standalone function
 * with the response-direction nonce order, then verify CmdResponse decrypts. */
static void test_TPM2_ParamEncDec_Dispatch_Roundtrip(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFSSL_AES_CFB)
    int rc;
    TPM2_AUTH_SESSION session;
    const byte original[] = "Dispatch-level param enc/dec roundtrip test data";
    byte data[sizeof(original)];

    /* Set up session with distinct nonces to catch any swap mutation */
    XMEMSET(&session, 0, sizeof(session));
    session.authHash = TPM_ALG_SHA256;
    session.symmetric.algorithm = TPM_ALG_AES;
    session.symmetric.keyBits.aes = MAX_AES_KEY_BITS;
    session.symmetric.mode.aes = TPM_ALG_CFB;

    session.auth.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(session.auth.buffer, 0xAA, session.auth.size);

    session.nonceCaller.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(session.nonceCaller.buffer, 0x11, session.nonceCaller.size);
    session.nonceTPM.size = TPM_SHA256_DIGEST_SIZE;
    XMEMSET(session.nonceTPM.buffer, 0x22, session.nonceTPM.size);

    XMEMCPY(data, original, sizeof(original));

    /* Test 1: Command direction — CmdRequest enc, TPM-side dec recovers.
     * Simulate TPM decryption with raw AES-CFB using command-direction
     * nonce order: KDFa(nonceCaller, nonceTPM). doEncrypt=0 */
    rc = TPM2_ParamEnc_CmdRequest(&session, data, sizeof(data));
    AssertIntEQ(TPM_RC_SUCCESS, rc);
    AssertIntNE(0, XMEMCMP(data, original, sizeof(original)));

    rc = TPM2_ParamEnc_AESCFB(session.authHash,
        session.symmetric.keyBits.aes,
        session.auth.buffer, session.auth.size,
        session.nonceCaller.buffer, session.nonceCaller.size,
        session.nonceTPM.buffer, session.nonceTPM.size,
        data, sizeof(data), 0);
    AssertIntEQ(TPM_RC_SUCCESS, rc);
    AssertIntEQ(0, XMEMCMP(data, original, sizeof(original)));

    /* Test 2: Response direction — TPM-side enc, CmdResponse dec recovers.
     * Simulate TPM encrypting a response with response-direction nonce order:
     * KDFa(nonceTPM, nonceCaller). doEncrypt=1 */
    XMEMCPY(data, original, sizeof(original));
    rc = TPM2_ParamEnc_AESCFB(session.authHash,
        session.symmetric.keyBits.aes,
        session.auth.buffer, session.auth.size,
        session.nonceTPM.buffer, session.nonceTPM.size,
        session.nonceCaller.buffer, session.nonceCaller.size,
        data, sizeof(data), 1);
    AssertIntEQ(TPM_RC_SUCCESS, rc);
    AssertIntNE(0, XMEMCMP(data, original, sizeof(original)));

    rc = TPM2_ParamDec_CmdResponse(&session, data, sizeof(data));
    AssertIntEQ(TPM_RC_SUCCESS, rc);
    AssertIntEQ(0, XMEMCMP(data, original, sizeof(original)));

    printf("Test TPM Wrapper: %-40s Passed\n", "ParamEncDec_Dispatch:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "ParamEncDec_Dispatch:");
#endif
}

/* Known-answer test for TPM2_HashNvPublic serialization and hashing.
 * Reference: independently computed SHA-256 over the marshaled NV public
 * area fields in TPM 2.0 canonical order. */
static void test_TPM2_HashNvPublic(void)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    int rc;
    TPMS_NV_PUBLIC nvPublic;
    byte nameBuffer[2 + WC_MAX_DIGEST_SIZE];
    UINT16 nameSize = 0;
    /* Expected Name: nameAlg(BE) || SHA256(nvIndex||nameAlg||attributes||
     *                authPolicy.size||dataSize) */
    static const byte expectedName[] = {
        0x00, 0x0b, 0x95, 0x61, 0x47, 0xe5, 0x81, 0xbd, 0xe0, 0xad, 0x4d, 0x95,
        0x83, 0x8d, 0x2c, 0x6b, 0x7b, 0xa5, 0x1c, 0xc0, 0xad, 0x56, 0xd8, 0xec,
        0xb7, 0x30, 0x24, 0xfa, 0x34, 0xb9, 0x95, 0x8f, 0xee, 0x45
    };

    XMEMSET(&nvPublic, 0, sizeof(nvPublic));
    nvPublic.nvIndex = 0x01500020;
    nvPublic.nameAlg = TPM_ALG_SHA256;
    nvPublic.attributes = TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA;
    nvPublic.authPolicy.size = 0;
    nvPublic.dataSize = 32;

    XMEMSET(nameBuffer, 0, sizeof(nameBuffer));
    rc = TPM2_HashNvPublic(&nvPublic, nameBuffer, &nameSize);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(nameSize, (int)sizeof(expectedName));
    AssertIntEQ(0, XMEMCMP(nameBuffer, expectedName, sizeof(expectedName)));

    /* Test NULL args */
    rc = TPM2_HashNvPublic(NULL, nameBuffer, &nameSize);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_HashNvPublic(&nvPublic, NULL, &nameSize);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_HashNvPublic(&nvPublic, nameBuffer, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    printf("Test TPM Wrapper: %-40s Passed\n", "HashNvPublic:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "HashNvPublic:");
#endif
}

/* Known-answer test for wolfTPM2_ComputeName.
 * Reference: nameAlg(BE) || SHA256(serialized TPMT_PUBLIC) computed
 * independently for an ECC P-256 key with known field values. */
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
static void test_wolfTPM2_ComputeName(void)
{
    int rc;
    TPM2B_PUBLIC pub;
    TPM2B_NAME name;
    static const byte expectedName[] = {
        0x00, 0x0b, 0x35, 0xc3, 0x57, 0x9d, 0xf1, 0xb5,
        0x24, 0x6a, 0xb7, 0x9a, 0x0a, 0xf2, 0xd5, 0x44,
        0xcb, 0x63, 0x2a, 0x80, 0xe2, 0x24, 0x1d, 0xd3,
        0x84, 0x06, 0x34, 0xe4, 0x38, 0x00, 0x61, 0xc0,
        0x2e, 0x6f
    };

    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_ECC;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.objectAttributes = (TPMA_OBJECT_sign | TPMA_OBJECT_decrypt |
        TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA);
    pub.publicArea.authPolicy.size = 0;
    pub.publicArea.parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
    pub.publicArea.parameters.eccDetail.scheme.scheme = TPM_ALG_NULL;
    pub.publicArea.parameters.eccDetail.curveID = TPM_ECC_NIST_P256;
    pub.publicArea.parameters.eccDetail.kdf.scheme = TPM_ALG_NULL;
    pub.publicArea.unique.ecc.x.size = 32;
    XMEMSET(pub.publicArea.unique.ecc.x.buffer, 0x11, 32);
    pub.publicArea.unique.ecc.y.size = 32;
    XMEMSET(pub.publicArea.unique.ecc.y.buffer, 0x22, 32);

    XMEMSET(&name, 0, sizeof(name));
    rc = wolfTPM2_ComputeName(&pub, &name);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(name.size, (int)sizeof(expectedName));
    AssertIntEQ(0, XMEMCMP(name.name, expectedName, sizeof(expectedName)));

    /* Test NULL args */
    rc = wolfTPM2_ComputeName(NULL, &name);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_ComputeName(&pub, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Test nameAlg = TPM_ALG_NULL returns success with empty name */
    pub.publicArea.nameAlg = TPM_ALG_NULL;
    XMEMSET(&name, 0xFF, sizeof(name));
    rc = wolfTPM2_ComputeName(&pub, &name);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(name.size, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ComputeName:");
}
#endif

/* Test ECC ECDAA scheme serialization roundtrip — verifies count field
 * is preserved, and RSA RSAES scheme produces no spurious hashAlg */
static void test_TPM2_SchemeSerialize(void)
{
    TPM2_Packet packet;
    byte buf[256];
    TPMT_SIG_SCHEME eccSchemeIn, eccSchemeOut;
#ifndef NO_RSA
    TPMT_RSA_SCHEME rsaSchemeIn, rsaSchemeOut;
#endif

    /* Test 1: ECDAA scheme roundtrip — count field must survive */
    XMEMSET(&eccSchemeIn, 0, sizeof(eccSchemeIn));
    eccSchemeIn.scheme = TPM_ALG_ECDAA;
    eccSchemeIn.details.ecdaa.hashAlg = TPM_ALG_SHA256;
    eccSchemeIn.details.ecdaa.count = 5;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendEccScheme(&packet, &eccSchemeIn);

    /* For ECDAA: scheme(2) + hashAlg(2) + count(2) = 6 bytes */
    AssertIntEQ(packet.pos, 6);

    /* Parse back */
    packet.pos = 0;
    XMEMSET(&eccSchemeOut, 0, sizeof(eccSchemeOut));
    TPM2_Packet_ParseEccScheme(&packet, &eccSchemeOut);

    AssertIntEQ(eccSchemeOut.scheme, TPM_ALG_ECDAA);
    AssertIntEQ(eccSchemeOut.details.ecdaa.hashAlg, TPM_ALG_SHA256);
    AssertIntEQ(eccSchemeOut.details.ecdaa.count, 5);

#ifndef NO_RSA
    /* Test 2: RSAES scheme roundtrip — no hashAlg field (TPMS_EMPTY) */
    XMEMSET(&rsaSchemeIn, 0, sizeof(rsaSchemeIn));
    rsaSchemeIn.scheme = TPM_ALG_RSAES;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendRsaScheme(&packet, &rsaSchemeIn);

    /* For RSAES: scheme(2) only, no hashAlg */
    AssertIntEQ(packet.pos, 2);

    /* Parse back */
    packet.pos = 0;
    XMEMSET(&rsaSchemeOut, 0, sizeof(rsaSchemeOut));
    TPM2_Packet_ParseRsaScheme(&packet, &rsaSchemeOut);

    AssertIntEQ(rsaSchemeOut.scheme, TPM_ALG_RSAES);
#endif

    printf("Test TPM Wrapper: %-40s Passed\n", "SchemeSerialize:");
}

/* Exercise the parse sequence used by TPM2_ECC_Parameters response: sign
 * scheme = ECDAA (scheme + hashAlg + count) followed by a trailing U16
 * size field. Ensures the ECDAA count field is consumed so the next read
 * lands at the correct offset. The wire bytes are built by hand to avoid
 * relying on non-exported packet helpers. */
static void test_TPM2_ECC_Parameters_EcdaaResponseParse(void)
{
    TPM2_Packet packet;
    byte buf[32];
    TPMT_SIG_SCHEME signOut;
    UINT16 pSizeOut = 0;

    /* Hand-built wire: TPM2B wire is big-endian.
     *   [0-1] sign.scheme    = TPM_ALG_ECDAA (0x001A)
     *   [2-3] sign.hashAlg   = TPM_ALG_SHA256 (0x000B)
     *   [4-5] sign.count     = 0x0007
     *   [6-7] p.size sentinel= 0x0030
     */
    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = 0x00; buf[1] = (byte)TPM_ALG_ECDAA;
    buf[2] = 0x00; buf[3] = (byte)TPM_ALG_SHA256;
    buf[4] = 0x00; buf[5] = 0x07;
    buf[6] = 0x00; buf[7] = 0x30;

    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    packet.pos = 0;

    XMEMSET(&signOut, 0, sizeof(signOut));
    TPM2_Packet_ParseEccScheme(&packet, &signOut);
    AssertIntEQ(signOut.scheme, TPM_ALG_ECDAA);
    AssertIntEQ(signOut.details.ecdaa.hashAlg, TPM_ALG_SHA256);
    AssertIntEQ(signOut.details.ecdaa.count, 7);

    /* After parsing the ECDAA scheme, packet.pos must be at byte 6 so the
     * next U16 read returns the sentinel 0x0030 (the simulated p.size).
     * The buggy inline parser in TPM2_ECC_Parameters consumed only
     * scheme+hashAlg (4 bytes) and left the count on the wire, which
     * would make p.size read 0x0007 instead. */
    AssertIntEQ(packet.pos, 6);
    pSizeOut = (UINT16)((buf[packet.pos] << 8) | buf[packet.pos + 1]);
    AssertIntEQ(pSizeOut, 0x0030);

    printf("Test TPM Wrapper: %-40s Passed\n", "EcdaaResponseParse:");
}

/* TPM2_Packet_AppendSignature / ParseSignature must explicitly recognize
 * TPM_ALG_NULL as a zero-payload signature so subsequent fields stay
 * aligned. The previous default-fallthrough lumped TPM_ALG_NULL together
 * with unknown algorithms, making the property "Parse(Append(NULL))
 * consumes exactly the sigAlg bytes" depend on undocumented behavior. */
static void test_TPM2_ParseSignature_NullAlg(void)
{
    TPM2_Packet packet;
    byte buf[16];
    TPMT_SIGNATURE sig;
    UINT16 sentinel;
    int pos = 0;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));

    /* sigAlg = TPM_ALG_NULL */
    buf[pos++] = (byte)((TPM_ALG_NULL >> 8) & 0xFF);
    buf[pos++] = (byte)(TPM_ALG_NULL & 0xFF);
    /* sentinel right after the (zero-length) signature payload */
    buf[pos++] = 0xDE;
    buf[pos++] = 0xAD;

    XMEMSET(&sig, 0, sizeof(sig));
    packet.buf = buf;
    packet.size = pos;
    packet.pos = 0;

    TPM2_Packet_ParseSignature(&packet, &sig);
    AssertIntEQ(sig.sigAlg, TPM_ALG_NULL);
    AssertIntEQ(packet.pos, 2);
    sentinel = (UINT16)((buf[packet.pos] << 8) | buf[packet.pos + 1]);
    AssertIntEQ(sentinel, 0xDEAD);

    /* Round-trip: Append a TPM_ALG_NULL signature into a fresh packet and
     * verify only the 2-byte sigAlg was written. A future regression that
     * drops the explicit case (defaulting to silent fallthrough) would
     * still pass for Parse but the Append side is also locked in here. */
    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(&sig, 0, sizeof(sig));
    sig.sigAlg = TPM_ALG_NULL;
    packet.buf = buf;
    packet.size = sizeof(buf);
    packet.pos = 0;
    TPM2_Packet_AppendSignature(&packet, &sig);
    AssertIntEQ(packet.pos, 2);
    AssertIntEQ(buf[0], (byte)((TPM_ALG_NULL >> 8) & 0xFF));
    AssertIntEQ(buf[1], (byte)(TPM_ALG_NULL & 0xFF));

    /* Re-parse confirms the round-trip. */
    XMEMSET(&sig, 0, sizeof(sig));
    packet.pos = 0;
    TPM2_Packet_ParseSignature(&packet, &sig);
    AssertIntEQ(sig.sigAlg, TPM_ALG_NULL);
    AssertIntEQ(packet.pos, 2);

    printf("Test TPM Wrapper:\tParseSignature NULL alg:\tPassed\n");
}

#ifdef WOLFTPM_MLDSA_VERIFY
/* The PolicyAuthorize ticket carries metaAlg only for a non-NULL
 * DIGEST_VERIFIED ticket. Test the same packet helper used by the command so
 * transport-error cleanup does not have to leave a request in cmdBuf. */
static void test_TPM2_PolicyAuthorize_DigestVerifiedMetaAlg(void)
{
    TPM2_Packet packet;
    TPMT_TK_VERIFIED ticket;
    byte buf[64];
    const byte* cmd;
    word32 digestLen, cmdLenDigest, cmdLenVerified, cmdLenNull;
    int i;

    digestLen = TPM_SHA256_DIGEST_SIZE;

    /* DIGEST_VERIFIED with a non-NULL hierarchy carries metaAlg. */
    XMEMSET(&ticket, 0, sizeof(ticket));
    ticket.tag = TPM_ST_DIGEST_VERIFIED;
    ticket.hierarchy = TPM_RH_OWNER;
    ticket.metaAlg = TPM_ALG_SHA256;
    ticket.digest.size = (UINT16)digestLen;
    for (i = 0; i < (int)digestLen; i++)
        ticket.digest.buffer[i] = (byte)(0xA0 + i);

    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.pos = TPM2_HEADER_SIZE;
    packet.size = (int)sizeof(buf);
    TPM2_Packet_AppendVerifiedTicket(&packet, &ticket);
    AssertIntEQ(packet.overflow, 0);
    cmd = buf;
    cmdLenDigest = (word32)packet.pos;

    /* Under NO_ABORT a bypassed assert above must not let a short length
     * underflow the trailing-offset math into an OOB index. */
    AssertIntGT(cmdLenDigest, digestLen + 6);

    /* Trailing layout: hierarchy(4) | metaAlg(2) | digest.size(2) | digest. */
    AssertIntEQ(cmd[cmdLenDigest - digestLen - 2], (byte)(digestLen >> 8));
    AssertIntEQ(cmd[cmdLenDigest - digestLen - 1], (byte)(digestLen & 0xFF));
    AssertIntEQ(cmd[cmdLenDigest - digestLen - 4],
        (byte)((TPM_ALG_SHA256 >> 8) & 0xFF));
    AssertIntEQ(cmd[cmdLenDigest - digestLen - 3],
        (byte)(TPM_ALG_SHA256 & 0xFF));
    AssertIntEQ(cmd[cmdLenDigest - digestLen - 6], 0x00);
    AssertIntEQ(cmd[cmdLenDigest - digestLen - 5], 0x01); /* hierarchy low */

    /* VERIFIED omits metaAlg: command is 2 bytes shorter and the hierarchy
     * low half sits directly before digest.size. */
    ticket.tag = TPM_ST_VERIFIED;
    packet.pos = TPM2_HEADER_SIZE;
    packet.overflow = 0;
    TPM2_Packet_AppendVerifiedTicket(&packet, &ticket);
    AssertIntEQ(packet.overflow, 0);
    cmdLenVerified = (word32)packet.pos;

    AssertIntGT(cmdLenVerified, digestLen + 6);
    AssertIntEQ((int)(cmdLenDigest - cmdLenVerified), 2);
    AssertIntEQ(cmd[cmdLenVerified - digestLen - 4], 0x00);
    AssertIntEQ(cmd[cmdLenVerified - digestLen - 3], 0x01); /* hierarchy low */

    /* DIGEST_VERIFIED with a NULL hierarchy also omits metaAlg, so the command
     * length matches the VERIFIED case (2 bytes shorter than non-NULL). */
    ticket.tag = TPM_ST_DIGEST_VERIFIED;
    ticket.hierarchy = TPM_RH_NULL;
    packet.pos = TPM2_HEADER_SIZE;
    packet.overflow = 0;
    TPM2_Packet_AppendVerifiedTicket(&packet, &ticket);
    AssertIntEQ(packet.overflow, 0);
    cmdLenNull = (word32)packet.pos;
    AssertIntEQ((int)cmdLenNull, (int)cmdLenVerified);

    printf("Test TPM Wrapper: %-40s Passed\n",
        "PolicyAuthorize DIGEST_VERIFIED metaAlg:");
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_SPDM
/* PR #594 must reject SPDM session-info capability responses truncated in the
 * count or either TPM2B_NAME size field. */
static void test_TPM2_ParseSpdmSessionInfo_Truncated(void)
{
    byte emptySession[] = {
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00
    };
    TPM2_Packet packet;
    TPML_SPDM_SESSION_INFO info;
    int rc;

    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(&info, 0, sizeof(info));
    packet.buf = emptySession;
    packet.size = (int)sizeof(emptySession);
    rc = TPM2_ParseSpdmSessionInfo(&packet, &info);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(info.count, 1);

    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(&info, 0, sizeof(info));
    packet.buf = emptySession;
    packet.size = 5;
    rc = TPM2_ParseSpdmSessionInfo(&packet, &info);
    AssertIntEQ(rc, TPM_RC_SIZE);

    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(&info, 0, sizeof(info));
    packet.buf = emptySession;
    packet.size = 3;
    rc = TPM2_ParseSpdmSessionInfo(&packet, &info);
    AssertIntEQ(rc, TPM_RC_SIZE);

    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(&info, 0, sizeof(info));
    packet.buf = emptySession;
    packet.size = 7;
    rc = TPM2_ParseSpdmSessionInfo(&packet, &info);
    AssertIntEQ(rc, TPM_RC_SIZE);

    printf("Test TPM Wrapper:\tSPDM session info truncation:\tPassed\n");
}
#endif /* WOLFTPM_SPDM */

static void test_TPM2_Packet_ParseU16BufStrict(void)
{
    byte field[] = { 0x00, 0x04, 0x11, 0x22, 0x33, 0x44 };
    byte out[8];
    TPM2_Packet packet;
    UINT16 size;
    int rc;

    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(out, 0, sizeof(out));
    packet.buf = field;
    packet.size = (int)sizeof(field);
    rc = TPM2_Packet_ParseU16BufStrict(&packet, &size, out, 4);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(size, 4);
    AssertIntEQ(out[3], 0x44);
    AssertIntEQ(packet.pos, packet.size);

    /* Larger than the destination: rejected, not truncated */
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = field;
    packet.size = (int)sizeof(field);
    rc = TPM2_Packet_ParseU16BufStrict(&packet, &size, out, 3);
    AssertIntEQ(rc, TPM_RC_SIZE);
    AssertIntEQ(size, 0);

    /* Larger than the bytes left in the response */
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = field;
    packet.size = (int)sizeof(field) - 1;
    rc = TPM2_Packet_ParseU16BufStrict(&packet, &size, out, sizeof(out));
    AssertIntEQ(rc, TPM_RC_SIZE);
    AssertIntEQ(size, 0);

    /* Size field itself truncated */
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = field;
    packet.size = 1;
    rc = TPM2_Packet_ParseU16BufStrict(&packet, &size, out, sizeof(out));
    AssertIntEQ(rc, TPM_RC_SIZE);
    AssertIntEQ(size, 0);

    printf("Test TPM Wrapper:\tParseU16BufStrict:\t\tPassed\n");
}

/* TPM2_Packet_ParseU16Buf clamps a size field to the bytes left in the packet
 * and sets overflow. A field that fits is read in full, including when more
 * than 65535 bytes are left. */
static void test_TPM2_Packet_ParseU16Buf_Clamp(void)
{
    byte field[] = { 0x00, 0x08, 0x11, 0x22, 0x33, 0x44 };
    byte out[16];
    byte* big;
    const int bigSz = 2 + 65536;
    TPM2_Packet packet;
    UINT16 size;

    /* Size field larger than the bytes left: clamped, overflow set */
    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(out, 0, sizeof(out));
    packet.buf = field;
    packet.size = (int)sizeof(field);
    TPM2_Packet_ParseU16Buf(&packet, &size, out, sizeof(out));
    AssertIntEQ(size, 4);
    AssertIntEQ(out[3], 0x44);
    AssertIntEQ(packet.overflow, 1);
    AssertIntEQ(packet.pos, packet.size);

    /* More than 65535 bytes left: a 16-byte field is read in full */
    big = (byte*)XMALLOC(bigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    AssertNotNull(big);
    XMEMSET(big, 0xA5, bigSz);
    big[0] = 0x00;
    big[1] = 0x10;
    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(out, 0, sizeof(out));
    packet.buf = big;
    packet.size = bigSz;
    TPM2_Packet_ParseU16Buf(&packet, &size, out, sizeof(out));
    AssertIntEQ(size, 16);
    AssertIntEQ(out[15], 0xA5);
    AssertIntEQ(packet.overflow, 0);
    AssertIntEQ(packet.pos, 2 + 16);
    XFREE(big, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    printf("Test TPM Wrapper:\tParseU16Buf clamp:\t\tPassed\n");
}

static void test_TPM2_ParsePcrProperties_Count(void)
{
    static const byte twoProps[] = {
        0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x01, 0x01, 0x03,
        0x00, 0x00, 0x00, 0x02, 0x01, 0x06
    };
    static const UINT32 badCounts[] = { 3, 0x80000000UL, 0xFFFFFFFFUL };
    byte manyProps[4 + (MAX_PCR_PROPERTIES + 1) * 5];
    byte buf[sizeof(twoProps)];
    TPM2_Packet packet;
    TPML_TAGGED_PCR_PROPERTY props;
    word32 i;
    int rc;

    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(&props, 0, sizeof(props));
    packet.buf = (byte*)twoProps;
    packet.size = (int)sizeof(twoProps);
    rc = TPM2_ParsePcrProperties(&packet, &props);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(props.count, 2);
    AssertIntEQ(props.pcrProperty[1].tag, 2);
    AssertIntEQ(props.pcrProperty[1].sizeofSelect, 1);
    AssertIntEQ(props.pcrProperty[1].pcrSelect[0], 0x06);
    AssertIntEQ(packet.pos, packet.size);

    /* Entries past the local array are skipped, not rejected */
    XMEMSET(manyProps, 0, sizeof(manyProps));
    manyProps[0] = (byte)((word32)(MAX_PCR_PROPERTIES + 1) >> 24);
    manyProps[1] = (byte)((word32)(MAX_PCR_PROPERTIES + 1) >> 16);
    manyProps[2] = (byte)((word32)(MAX_PCR_PROPERTIES + 1) >> 8);
    manyProps[3] = (byte)(MAX_PCR_PROPERTIES + 1);
    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(&props, 0, sizeof(props));
    packet.buf = manyProps;
    packet.size = (int)sizeof(manyProps);
    rc = TPM2_ParsePcrProperties(&packet, &props);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(props.count, MAX_PCR_PROPERTIES);
    AssertIntEQ(packet.pos, packet.size);

    /* A count claiming more entries than the response holds is rejected */
    for (i = 0; i < (word32)(sizeof(badCounts) / sizeof(badCounts[0])); i++) {
        XMEMCPY(buf, twoProps, sizeof(buf));
        buf[0] = (byte)(badCounts[i] >> 24);
        buf[1] = (byte)(badCounts[i] >> 16);
        buf[2] = (byte)(badCounts[i] >> 8);
        buf[3] = (byte)badCounts[i];
        XMEMSET(&packet, 0, sizeof(packet));
        XMEMSET(&props, 0, sizeof(props));
        packet.buf = buf;
        packet.size = (int)sizeof(buf);
        rc = TPM2_ParsePcrProperties(&packet, &props);
        AssertIntEQ(rc, TPM_RC_SIZE);
        AssertIntEQ(props.count, 0);
    }

    printf("Test TPM Wrapper:\tPCR properties count:\t\tPassed\n");
}

/* TPM2_Packet_ParsePoint must resync to outerStart + point->size so a
 * malformed wire blob with inner x.size / y.size disagreement can't
 * desynchronize subsequent fields. */
static void test_TPM2_ParsePoint_OuterResync(void)
{
    TPM2_Packet packet;
    byte buf[64];
    TPM2B_ECC_POINT point;
    UINT16 sentinel;
    int outerStart, fakeOuterSz;
    int pos = 0;
    int innerStart;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));

    /* Build TPM2B_ECC_POINT: outer.size + x(2+0) + y(2+0). Declare outer
     * size larger than actual inner consumption (4 bytes). */
    outerStart = pos;
    pos += 2; /* size placeholder */
    innerStart = pos;
    /* x.size = 0 */
    buf[pos++] = 0; buf[pos++] = 0;
    /* y.size = 0 */
    buf[pos++] = 0; buf[pos++] = 0;

    fakeOuterSz = (pos - innerStart) + 6; /* 6 padding bytes */
    buf[outerStart]     = (byte)((fakeOuterSz >> 8) & 0xFF);
    buf[outerStart + 1] = (byte)(fakeOuterSz & 0xFF);
    pos += 6;

    /* Sentinel U16 right after outer end */
    buf[pos++] = 0xBE;
    buf[pos++] = 0xEF;

    XMEMSET(&point, 0, sizeof(point));
    packet.buf = buf;
    packet.size = pos;
    packet.pos = 0;

    TPM2_Packet_ParsePoint(&packet, &point);

    /* Position must land at outerStart + 2 + outer.size (= 2 + 10 = 12).
     * Read sentinel by hand. */
    AssertIntEQ(packet.pos, 2 + fakeOuterSz);
    sentinel = (UINT16)((buf[packet.pos] << 8) | buf[packet.pos + 1]);
    AssertIntEQ(sentinel, 0xBEEF);

    printf("Test TPM Wrapper:\tParsePoint outer resync:\tPassed\n");
}

/* TPM2_Packet_ParsePublic must resync the packet position to outerStart +
 * pub->size so a malformed wire blob with inner-size disagreement can't
 * desynchronize subsequent fields. Pre-fix the parser left the position
 * wherever the inner parses ended, drifting from the declared outer size. */
static void test_TPM2_ParsePublic_OuterResync(void)
{
    TPM2_Packet packet;
    byte buf[256];
    TPM2B_PUBLIC pub;
    UINT16 sentinel = 0;
    int outerStart, fakeOuterSz;
    int pos = 0;
    int innerStart;

    /* Build a TPM2B_PUBLIC blob by hand with type=RSA, valid inner fields,
     * but outer.size declared larger than the actual inner consumption. A
     * sentinel is placed at outerStart + 2 + outer.size; only a parser
     * that resyncs to that anchor will read the sentinel correctly. */
    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));

    outerStart = pos;
    pos += 2; /* size placeholder */
    innerStart = pos;
    /* type = RSA (0x0001) */
    buf[pos++] = 0x00; buf[pos++] = 0x01;
    /* nameAlg = SHA256 (0x000B) */
    buf[pos++] = 0x00; buf[pos++] = 0x0B;
    /* objectAttributes = 0 */
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
    /* authPolicy: size=0 */
    buf[pos++] = 0; buf[pos++] = 0;
    /* RSA params: sym.alg=NULL(2), scheme=NULL(2), keyBits=2048(2),
     *   exponent=0(4) */
    buf[pos++] = 0x00; buf[pos++] = 0x10; /* TPM_ALG_NULL */
    buf[pos++] = 0x00; buf[pos++] = 0x10; /* scheme NULL */
    buf[pos++] = 0x08; buf[pos++] = 0x00; /* keyBits = 2048 */
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; /* exp */
    /* unique.size = 0 */
    buf[pos++] = 0; buf[pos++] = 0;

    /* Declared outer size = actual inner + 8 padding bytes. */
    fakeOuterSz = (pos - innerStart) + 8;
    buf[outerStart]     = (byte)((fakeOuterSz >> 8) & 0xFF);
    buf[outerStart + 1] = (byte)(fakeOuterSz & 0xFF);
    /* 8 zero pad bytes */
    pos += 8;

    /* Sentinel U16 at outerStart + 2 + fakeOuterSz */
    buf[pos++] = 0xCA;
    buf[pos++] = 0xFE;

    XMEMSET(&pub, 0, sizeof(pub));
    packet.buf = buf;
    packet.size = pos;
    packet.pos = 0;

    TPM2_Packet_ParsePublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.type, TPM_ALG_RSA);
    AssertIntEQ(pub.publicArea.nameAlg, TPM_ALG_SHA256);

    /* Position must land at outerStart + 2 + outer.size; the sentinel U16
     * lives at that offset. Read by hand to avoid pulling in WOLFTPM_LOCAL
     * parser helpers from the test binary. */
    AssertIntEQ(packet.pos, 2 + fakeOuterSz);
    sentinel = (UINT16)((buf[packet.pos] << 8) | buf[packet.pos + 1]);
    AssertIntEQ(sentinel, 0xCAFE);

    printf("Test TPM Wrapper:\tParsePublic outer resync:\tPassed\n");
}

/* An inner TPM2B longer than its destination is truncated to the destination
 * and the excess skipped, so the fields that follow are parsed in place. */
static void test_TPM2_ParsePublic_AuthPolicyOversize(void)
{
    TPM2_Packet packet;
    byte buf[256];
    TPM2B_PUBLIC pub;
    const byte unique[] = {0xDE, 0xAD, 0xBE, 0xEF};
    const int policySz = (int)sizeof(pub.publicArea.authPolicy.buffer) + 8;
    int pos = 0;
    int policyPos, outerSz, i;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));

    pos += 2; /* size placeholder */
    /* type = RSA (0x0001) */
    buf[pos++] = 0x00; buf[pos++] = 0x01;
    /* nameAlg = SHA256 (0x000B) */
    buf[pos++] = 0x00; buf[pos++] = 0x0B;
    /* objectAttributes = 0 */
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
    /* authPolicy: 8 bytes more than the buffer holds */
    buf[pos++] = (byte)(policySz >> 8); buf[pos++] = (byte)policySz;
    policyPos = pos;
    for (i = 0; i < policySz; i++)
        buf[pos++] = (byte)(i + 1);
    /* RSA params: sym.alg=NULL(2), scheme=NULL(2), keyBits=2048(2),
     *   exponent=0x10001(4) */
    buf[pos++] = 0x00; buf[pos++] = 0x10;
    buf[pos++] = 0x00; buf[pos++] = 0x10;
    buf[pos++] = 0x08; buf[pos++] = 0x00;
    buf[pos++] = 0x00; buf[pos++] = 0x01; buf[pos++] = 0x00; buf[pos++] = 0x01;
    /* unique */
    buf[pos++] = 0; buf[pos++] = (byte)sizeof(unique);
    XMEMCPY(&buf[pos], unique, sizeof(unique)); pos += (int)sizeof(unique);
    outerSz = pos - 2;
    buf[0] = (byte)(outerSz >> 8);
    buf[1] = (byte)outerSz;

    XMEMSET(&pub, 0, sizeof(pub));
    packet.buf = buf;
    packet.size = pos;
    packet.pos = 0;

    TPM2_Packet_ParsePublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.authPolicy.size,
        (int)sizeof(pub.publicArea.authPolicy.buffer));
    AssertIntEQ(XMEMCMP(pub.publicArea.authPolicy.buffer, &buf[policyPos],
        sizeof(pub.publicArea.authPolicy.buffer)), 0);
    AssertIntEQ(pub.publicArea.parameters.rsaDetail.symmetric.algorithm,
        TPM_ALG_NULL);
    AssertIntEQ(pub.publicArea.parameters.rsaDetail.keyBits, 2048);
    AssertIntEQ(pub.publicArea.parameters.rsaDetail.exponent, 0x10001);
    AssertIntEQ(pub.publicArea.unique.rsa.size, (int)sizeof(unique));
    AssertIntEQ(XMEMCMP(pub.publicArea.unique.rsa.buffer, unique,
        sizeof(unique)), 0);
    AssertIntEQ(packet.pos, pos);

    printf("Test TPM Wrapper:\tParsePublic oversized authPolicy:\tPassed\n");
}

/* TPM2_ParseAttest must handle TPM_ST_ATTEST_NV_DIGEST (0x801C) and decode
 * TPMS_NV_DIGEST_CERTIFY_INFO. Pre-fix, the switch fell through to default
 * and left out->attested zeroed. */
static void test_TPM2_ParseAttest_NvDigest(void)
{
    TPM2B_ATTEST attestBlob;
    TPMS_ATTEST out;
    const byte name[] = {0x00, 0x0B, 0x11, 0x22, 0x33, 0x44}; /* alg + 4 bytes */
    const byte digest[] = {0xAA, 0xBB, 0xCC, 0xDD};
    byte* buf;
    int pos = 0;
    int rc;

    XMEMSET(&attestBlob, 0, sizeof(attestBlob));
    buf = attestBlob.attestationData;

    /* magic */
    buf[pos++] = (byte)((TPM_GENERATED_VALUE >> 24) & 0xFF);
    buf[pos++] = (byte)((TPM_GENERATED_VALUE >> 16) & 0xFF);
    buf[pos++] = (byte)((TPM_GENERATED_VALUE >> 8) & 0xFF);
    buf[pos++] = (byte)(TPM_GENERATED_VALUE & 0xFF);
    /* type = TPM_ST_ATTEST_NV_DIGEST (0x801C) */
    buf[pos++] = 0x80; buf[pos++] = 0x1C;
    /* qualifiedSigner: empty */
    buf[pos++] = 0; buf[pos++] = 0;
    /* extraData: empty */
    buf[pos++] = 0; buf[pos++] = 0;
    /* clockInfo: clock(8)+resetCount(4)+restartCount(4)+safe(1) */
    XMEMSET(buf + pos, 0, 17); pos += 17;
    /* firmwareVersion */
    XMEMSET(buf + pos, 0, 8); pos += 8;
    /* TPMS_NV_DIGEST_CERTIFY_INFO: indexName + nvDigest */
    buf[pos++] = 0; buf[pos++] = (byte)sizeof(name);
    XMEMCPY(buf + pos, name, sizeof(name)); pos += sizeof(name);
    buf[pos++] = 0; buf[pos++] = (byte)sizeof(digest);
    XMEMCPY(buf + pos, digest, sizeof(digest)); pos += sizeof(digest);

    attestBlob.size = (UINT16)pos;

    XMEMSET(&out, 0, sizeof(out));
    rc = TPM2_ParseAttest(&attestBlob, &out);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    AssertIntEQ(out.magic, TPM_GENERATED_VALUE);
    AssertIntEQ(out.type, 0x801C);
    AssertIntEQ(out.attested.nvDigest.indexName.size, sizeof(name));
    AssertIntEQ(XMEMCMP(out.attested.nvDigest.indexName.name, name,
        sizeof(name)), 0);
    AssertIntEQ(out.attested.nvDigest.nvDigest.size, sizeof(digest));
    AssertIntEQ(XMEMCMP(out.attested.nvDigest.nvDigest.buffer, digest,
        sizeof(digest)), 0);

    printf("Test TPM Wrapper:\tParseAttest NV_DIGEST:\t\tPassed\n");
}

/* A quote whose PCR selection carries more select bytes than PCR_SELECT_MAX
 * keeps the bytes that fit and still finds the pcrDigest that follows. */
static void test_TPM2_ParseAttest_QuoteSelectOversize(void)
{
    TPM2B_ATTEST attestBlob;
    TPMS_ATTEST out;
    const byte digest[] = {0xAA, 0xBB, 0xCC, 0xDD};
    byte* buf;
    int pos = 0;
    int selectPos;
    int rc, i;

    XMEMSET(&attestBlob, 0, sizeof(attestBlob));
    buf = attestBlob.attestationData;

    /* magic */
    buf[pos++] = (byte)((TPM_GENERATED_VALUE >> 24) & 0xFF);
    buf[pos++] = (byte)((TPM_GENERATED_VALUE >> 16) & 0xFF);
    buf[pos++] = (byte)((TPM_GENERATED_VALUE >> 8) & 0xFF);
    buf[pos++] = (byte)(TPM_GENERATED_VALUE & 0xFF);
    /* type = TPM_ST_ATTEST_QUOTE (0x8018) */
    buf[pos++] = 0x80; buf[pos++] = 0x18;
    /* qualifiedSigner: empty */
    buf[pos++] = 0; buf[pos++] = 0;
    /* extraData: empty */
    buf[pos++] = 0; buf[pos++] = 0;
    /* clockInfo: clock(8)+resetCount(4)+restartCount(4)+safe(1) */
    XMEMSET(buf + pos, 0, 17); pos += 17;
    /* firmwareVersion */
    XMEMSET(buf + pos, 0, 8); pos += 8;
    /* TPMS_QUOTE_INFO: one SHA256 selection, one select byte too many */
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 1;
    buf[pos++] = 0x00; buf[pos++] = 0x0B;
    buf[pos++] = (byte)(PCR_SELECT_MAX + 1);
    selectPos = pos;
    for (i = 0; i < PCR_SELECT_MAX + 1; i++)
        buf[pos++] = (byte)(0x11 * (i + 1));
    buf[pos++] = 0; buf[pos++] = (byte)sizeof(digest);
    XMEMCPY(buf + pos, digest, sizeof(digest)); pos += sizeof(digest);

    attestBlob.size = (UINT16)pos;

    XMEMSET(&out, 0, sizeof(out));
    rc = TPM2_ParseAttest(&attestBlob, &out);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    AssertIntEQ(out.type, TPM_ST_ATTEST_QUOTE);
    AssertIntEQ(out.attested.quote.pcrSelect.count, 1);
    AssertIntEQ(out.attested.quote.pcrSelect.pcrSelections[0].hash,
        TPM_ALG_SHA256);
    AssertIntEQ(out.attested.quote.pcrSelect.pcrSelections[0].sizeofSelect,
        PCR_SELECT_MAX);
    AssertIntEQ(XMEMCMP(
        out.attested.quote.pcrSelect.pcrSelections[0].pcrSelect,
        buf + selectPos, PCR_SELECT_MAX), 0);
    AssertIntEQ(out.attested.quote.pcrDigest.size, sizeof(digest));
    AssertIntEQ(XMEMCMP(out.attested.quote.pcrDigest.buffer, digest,
        sizeof(digest)), 0);

    printf("Test TPM Wrapper:\tParseAttest quote select cap:\tPassed\n");
}

#if defined(WOLFTPM_MFG_IDENTITY) && \
    !defined(WOLFTPM_ST33) && !defined(WOLFTPM_AUTODETECT)
/* On non-ST33 targets, omitting the master password must fail closed rather
 * than silently deriving auth from the public sample password. */
static void test_wolfTPM2_SetIdentityAuth_RequiresPassword(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_HANDLE handle;
    byte pw[16];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&handle, 0, sizeof(handle));
    XMEMSET(pw, 0x11, sizeof(pw));

    (void)wolfTPM2_Init(&dev, TPM2_IoCb, NULL);

    /* NULL / zero-length master password is rejected */
    rc = wolfTPM2_SetIdentityAuth(&dev, &handle, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* NULL handle is rejected */
    rc = wolfTPM2_SetIdentityAuth(&dev, NULL, pw, sizeof(pw));
    AssertIntEQ(rc, BAD_FUNC_ARG);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tSetIdentityAuth requires password:\tPassed\n");
}
#endif /* WOLFTPM_MFG_IDENTITY && !WOLFTPM_ST33 && !WOLFTPM_AUTODETECT */

/* wolfTPM2_EccKey_TpmToWolf must right-align coordinates: a spec-valid TPM
 * coordinate with a stripped leading-zero byte (size < field size) would be
 * left-aligned and scaled up, corrupting the imported point. */
static void test_wolfTPM2_EccKey_TpmToWolf_ShortCoord(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(NO_ECC256)
    int rc;
    ecc_key impKey;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY tpmKey;
    byte xImp[32], yImp[32];
    word32 xImpSz, yImpSz;
    /* Valid P-256 point whose x has a zero MSB, so the spec-valid stripped
     * TPM form (size 31) is shorter than the 32-byte field */
    const byte xRaw[32] = {
        0x00, 0x4d, 0xb3, 0x2d, 0x25, 0x8e, 0x4d, 0xfd,
        0x3f, 0x47, 0xdc, 0x30, 0x9f, 0x36, 0x7a, 0x84,
        0x17, 0x7d, 0x47, 0x71, 0x47, 0x76, 0x5d, 0x04,
        0xd7, 0x11, 0xca, 0x8f, 0xba, 0x92, 0x2f, 0x2c};
    const byte yRaw[32] = {
        0xb3, 0x3d, 0x81, 0xc0, 0x73, 0x66, 0xfd, 0x51,
        0xd5, 0x6f, 0x53, 0xed, 0xac, 0x11, 0x36, 0x40,
        0xb0, 0xb5, 0x23, 0xee, 0x7e, 0x32, 0x99, 0x35,
        0x5e, 0x0d, 0x99, 0xfa, 0xb3, 0x75, 0xc7, 0x57};

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmKey, 0, sizeof(tpmKey));
    tpmKey.pub.publicArea.type = TPM_ALG_ECC;
    tpmKey.pub.publicArea.parameters.eccDetail.curveID = TPM_ECC_NIST_P256;
    tpmKey.pub.publicArea.unique.ecc.x.size = 31; /* leading zero stripped */
    XMEMCPY(tpmKey.pub.publicArea.unique.ecc.x.buffer, xRaw + 1, 31);
    tpmKey.pub.publicArea.unique.ecc.y.size = 32;
    XMEMCPY(tpmKey.pub.publicArea.unique.ecc.y.buffer, yRaw, 32);

    AssertIntEQ(0, wc_ecc_init(&impKey));
    rc = wolfTPM2_EccKey_TpmToWolf(&dev, &tpmKey, &impKey);
    AssertIntEQ(0, rc);

    /* Imported point must equal the original full-width coordinates */
    xImpSz = sizeof(xImp);
    yImpSz = sizeof(yImp);
    AssertIntEQ(0, wc_ecc_export_public_raw(&impKey, xImp, &xImpSz,
        yImp, &yImpSz));
    AssertIntEQ(0, XMEMCMP(xImp, xRaw, 32));
    AssertIntEQ(0, XMEMCMP(yImp, yRaw, 32));

    wc_ecc_free(&impKey);
    printf("Test TPM Wrapper: %-40s Passed\n", "EccKey_TpmToWolf short coord:");
#endif
}

/* wolfTPM2_RsaKey_TpmToWolf must preserve the exponent for multi-byte
 * non-palindromic values. The exponent bytes are big-endian on the wolfCrypt
 * side, so a little-endian build would corrupt e.g. 0x010003. */
static void test_wolfTPM2_RsaKey_TpmToWolf_Exponent(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY tpmKey;
    RsaKey wolfKey;
    byte eOut[8];
    byte nOut[256];
    word32 eOutSz = (word32)sizeof(eOut);
    word32 nOutSz = (word32)sizeof(nOut);
    word32 exponent = 0x010003; /* non-palindromic multi-byte exponent */

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmKey, 0, sizeof(tpmKey));

    tpmKey.pub.publicArea.type = TPM_ALG_RSA;
    tpmKey.pub.publicArea.parameters.rsaDetail.exponent = exponent;
    tpmKey.pub.publicArea.unique.rsa.size = 128;
    XMEMSET(tpmKey.pub.publicArea.unique.rsa.buffer, 0xC7, 128);

    rc = wc_InitRsaKey(&wolfKey, NULL);
    AssertIntEQ(0, rc);

    rc = wolfTPM2_RsaKey_TpmToWolf(&dev, &tpmKey, &wolfKey);
    AssertIntEQ(0, rc);

    rc = wc_RsaFlattenPublicKey(&wolfKey, eOut, &eOutSz, nOut, &nOutSz);
    AssertIntEQ(0, rc);

    /* Round-trip: decoded exponent must equal the original TPM exponent */
    AssertIntEQ((int)exponent, (int)wolfTPM2_RsaKey_Exponent(eOut, eOutSz));

    wc_FreeRsaKey(&wolfKey);
    printf("Test TPM Wrapper: %-40s Passed\n", "RsaKey_TpmToWolf exponent:");
#endif
}

/* A DER public key with a multi-byte exponent that is not a byte palindrome
 * must decode to the same exponent value on any host byte order. */
static void test_wolfTPM2_DecodeRsaDer_Exponent(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA) && !defined(NO_ASN)
    static const byte spkiHdr[] = {
        0x30, 0x82, 0x01, 0x22,
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x01, 0x01, 0x05, 0x00,
        0x03, 0x82, 0x01, 0x0F, 0x00,
        0x30, 0x82, 0x01, 0x0A,
        0x02, 0x82, 0x01, 0x01, 0x00
    };
    static const byte expDer[] = { 0x02, 0x03, 0x01, 0x00, 0x03 };
    byte der[sizeof(spkiHdr) + 256 + sizeof(expDer)];
    TPM2B_PUBLIC pub;
    int rc;

    XMEMCPY(der, spkiHdr, sizeof(spkiHdr));
    XMEMSET(&der[sizeof(spkiHdr)], 0xC7, 256);
    XMEMCPY(&der[sizeof(spkiHdr) + 256], expDer, sizeof(expDer));

    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_DecodeRsaDer(der, (word32)sizeof(der), &pub, NULL, 0);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)pub.publicArea.unique.rsa.size, 256);
    AssertIntEQ((int)pub.publicArea.parameters.rsaDetail.exponent, 0x010003);

    printf("Test TPM Wrapper: %-40s Passed\n", "DecodeRsaDer exponent:");
#endif
}

/* The ECDH shared-secret copy must reject a TPM response x-coordinate larger
 * than the caller's output buffer. TPM2_Packet_ParseEccPoint clamps only to
 * MAX_ECC_KEY_BYTES, so a MITM/crafted response can report a point.x.size
 * bigger than a curve-sized caller buffer; copying it would overflow. */
static void test_wolfTPM2_EccZToBuffer(void)
{
    int rc;
    int outSz;
    TPM2B_ECC_PARAMETER z;
    byte out[32];

    XMEMSET(&z, 0, sizeof(z));
    XMEMSET(out, 0, sizeof(out));

    /* Response larger than caller capacity must be rejected, not copied */
    z.size = (UINT16)(sizeof(out) + 16);
    outSz = (int)sizeof(out);
    rc = wolfTPM2_EccZToBuffer(out, &outSz, &z);
    AssertIntEQ(rc, BUFFER_E);

    /* Exact-fit response is accepted and reports its own size */
    z.size = (UINT16)sizeof(out);
    outSz = (int)sizeof(out);
    rc = wolfTPM2_EccZToBuffer(out, &outSz, &z);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(outSz, (int)sizeof(out));

    /* Smaller response shrinks outSz to the response size */
    z.size = 20;
    outSz = (int)sizeof(out);
    rc = wolfTPM2_EccZToBuffer(out, &outSz, &z);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(outSz, 20);

    /* NULL arguments rejected */
    outSz = (int)sizeof(out);
    AssertIntEQ(wolfTPM2_EccZToBuffer(NULL, &outSz, &z), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_EccZToBuffer(out, NULL, &z), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_EccZToBuffer(out, &outSz, NULL), BAD_FUNC_ARG);

    /* A short Z is left padded to the curve size */
    z.size = 30;
    XMEMSET(z.buffer, 0x7E, z.size);
    XMEMSET(out, 0xFF, sizeof(out));
    outSz = (int)sizeof(out);
    rc = wolfTPM2_EccZToBuffer_ex(out, &outSz, &z, 32);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(outSz, 32);
    AssertIntEQ(out[0], 0);
    AssertIntEQ(out[1], 0);
    AssertIntEQ(out[2], 0x7E);
    AssertIntEQ(out[31], 0x7E);
    /* Z longer than the curve, or a buffer shorter than it, is refused */
    z.size = 33;
    outSz = (int)sizeof(out);
    AssertIntEQ(wolfTPM2_EccZToBuffer_ex(out, &outSz, &z, 32), BUFFER_E);
    z.size = 32;
    outSz = 31;
    AssertIntEQ(wolfTPM2_EccZToBuffer_ex(out, &outSz, &z, 32), BUFFER_E);
    outSz = (int)sizeof(out);
    AssertIntEQ(wolfTPM2_EccZToBuffer_ex(out, &outSz, &z, 0), BAD_FUNC_ARG);

    printf("Test TPM Wrapper:\tECDH shared secret bounds:\tPassed\n");
}

/* wolfTPM2_LoadEccPublicKey_ex must honor caller-provided scheme, hashAlg
 * and objectAttributes (in particular, allow TPMA_OBJECT_decrypt for ECDH
 * peer keys). The legacy wolfTPM2_LoadEccPublicKey must continue to default
 * to ECDSA + sign attribute. */
static void test_wolfTPM2_LoadEccPublicKey_Ex(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY peer;
    TPMT_PUBLIC pub;
    byte xBuf[MAX_ECC_KEY_BYTES];
    byte yBuf[MAX_ECC_KEY_BYTES];
    word32 xSz, ySz;
    TPM_ECC_CURVE curve;
    TPM_ALG_ID nameAlg;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&peer, 0, sizeof(peer));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper:\tLoadEccPublicKey_ex:\tSkipped\n");
        return;
    }
    /* Flush any transient objects left by previous tests so CreatePrimary
     * does not get TPM_RC_OBJECT_MEMORY on a busy simulator. */
    (void)wolfTPM2_UnloadHandles_AllTransient(&dev);

    /* Create an ECC SRK to harvest valid X/Y coordinates from. The SRK follows
     * WOLFTPM2_ECC_DEFAULT_CURVE, so use its actual curve/nameAlg (not a
     * hardcoded P256) and size the buffers for any curve. */
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_GetKeyTemplate_ECC_SRK(&pub);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreatePrimaryKey(&dev, &srk, TPM_RH_OWNER, &pub, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    curve = srk.pub.publicArea.parameters.eccDetail.curveID;
    nameAlg = srk.pub.publicArea.nameAlg;
    xSz = srk.pub.publicArea.unique.ecc.x.size;
    ySz = srk.pub.publicArea.unique.ecc.y.size;
    AssertIntGT(xSz, 0);
    AssertIntGT(ySz, 0);
    AssertIntLE(xSz, (word32)sizeof(xBuf));
    AssertIntLE(ySz, (word32)sizeof(yBuf));
    XMEMCPY(xBuf, srk.pub.publicArea.unique.ecc.x.buffer, xSz);
    XMEMCPY(yBuf, srk.pub.publicArea.unique.ecc.y.buffer, ySz);

    /* Load same coordinates as a peer ECDH key with the decrypt attribute */
    rc = wolfTPM2_LoadEccPublicKey_ex(&dev, &peer, curve,
        xBuf, xSz, yBuf, ySz,
        TPM_ALG_ECDH, nameAlg,
        TPMA_OBJECT_decrypt | TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(peer.pub.publicArea.parameters.eccDetail.scheme.scheme,
        TPM_ALG_ECDH);
    AssertIntEQ((int)(peer.pub.publicArea.objectAttributes &
        TPMA_OBJECT_decrypt), (int)TPMA_OBJECT_decrypt);
    AssertIntEQ((int)(peer.pub.publicArea.objectAttributes &
        TPMA_OBJECT_sign), 0);
    wolfTPM2_UnloadHandle(&dev, &peer.handle);

    /* Legacy wolfTPM2_LoadEccPublicKey: still defaults to ECDSA + sign */
    XMEMSET(&peer, 0, sizeof(peer));
    rc = wolfTPM2_LoadEccPublicKey(&dev, &peer, curve,
        xBuf, xSz, yBuf, ySz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(peer.pub.publicArea.parameters.eccDetail.scheme.scheme,
        TPM_ALG_ECDSA);
    AssertIntEQ((int)(peer.pub.publicArea.objectAttributes &
        TPMA_OBJECT_sign), (int)TPMA_OBJECT_sign);
    AssertIntEQ((int)(peer.pub.publicArea.objectAttributes &
        TPMA_OBJECT_decrypt), 0);
    wolfTPM2_UnloadHandle(&dev, &peer.handle);

    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tLoadEccPublicKey_ex:\t\tPassed\n");
#endif
}

/* wolfTPM2_GetKeyTemplate_KeyedHash must default scheme to TPM_ALG_NULL
 * when neither isSign nor isDecrypt is set; an HMAC scheme without the
 * sign attribute produces an unusable keyed-hash object. */
static void test_wolfTPM2_GetKeyTemplate_KeyedHash_Scheme(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    TPMT_PUBLIC tpl;

    /* Data/seal-style: isSign=0, isDecrypt=0 -> scheme must be NULL */
    XMEMSET(&tpl, 0, sizeof(tpl));
    rc = wolfTPM2_GetKeyTemplate_KeyedHash(&tpl, TPM_ALG_SHA256, 0, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(tpl.parameters.keyedHashDetail.scheme.scheme, TPM_ALG_NULL);
    AssertIntEQ((int)(tpl.objectAttributes & TPMA_OBJECT_sign), 0);
    AssertIntEQ((int)(tpl.objectAttributes & TPMA_OBJECT_decrypt), 0);

    /* HMAC-style: isSign=1 -> scheme HMAC + hashAlg + sign attribute */
    XMEMSET(&tpl, 0, sizeof(tpl));
    rc = wolfTPM2_GetKeyTemplate_KeyedHash(&tpl, TPM_ALG_SHA256, 1, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(tpl.parameters.keyedHashDetail.scheme.scheme, TPM_ALG_HMAC);
    AssertIntEQ(tpl.parameters.keyedHashDetail.scheme.details.hmac.hashAlg,
        TPM_ALG_SHA256);
    AssertIntEQ((int)(tpl.objectAttributes & TPMA_OBJECT_sign),
        (int)TPMA_OBJECT_sign);

    printf("Test TPM Wrapper:\tKeyedHash template scheme:\tPassed\n");
#endif
}

/* wolfTPM2_VerifyHashTicket must apply the same RSA-strict / ECDSA-permissive
 * digest size policy as wolfTPM2_SignHashScheme. The bounds check fires
 * before any TPM call so this test does not require a working TPM. */
static void test_wolfTPM2_VerifyHashTicket_DigestSize(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte digest[TPM_MAX_DIGEST_SIZE];
    byte sig[MAX_RSA_KEY_BYTES];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(digest, 0xCC, sizeof(digest));
    XMEMSET(sig, 0, sizeof(sig));
    key.handle.hndl = 0x80000000;
    key.pub.publicArea.type = TPM_ALG_RSA;

    /* SHA-256 digest (32) + hashAlg=SHA512 -> RSA mismatch -> BUFFER_E */
    rc = wolfTPM2_VerifyHashTicket(&dev, &key, sig, 256, digest, 32,
        TPM_ALG_RSASSA, TPM_ALG_SHA512, NULL);
    AssertIntEQ(rc, BUFFER_E);

    /* Oversized digest (64) + hashAlg=SHA256 -> BUFFER_E */
    rc = wolfTPM2_VerifyHashTicket(&dev, &key, sig, 256, digest, 64,
        TPM_ALG_RSASSA, TPM_ALG_SHA256, NULL);
    AssertIntEQ(rc, BUFFER_E);

    /* Negative digestSz -> BUFFER_E */
    rc = wolfTPM2_VerifyHashTicket(&dev, &key, sig, 256, digest, -1,
        TPM_ALG_RSASSA, TPM_ALG_SHA256, NULL);
    AssertIntEQ(rc, BUFFER_E);

    /* An empty ECC digest would be padded to all zeros -> BUFFER_E */
    key.pub.publicArea.type = TPM_ALG_ECC;
    key.pub.publicArea.parameters.eccDetail.curveID = TPM_ECC_NIST_P256;
    rc = wolfTPM2_VerifyHashTicket(&dev, &key, sig, 64, digest, 0,
        TPM_ALG_ECDSA, TPM_ALG_SHA256, NULL);
    AssertIntEQ(rc, BUFFER_E);

    printf("Test TPM Wrapper:\tVerifyHashTicket size:\t\tPassed\n");
#endif
}

#ifndef WOLFTPM_NO_RETRY
/* Transparent TPM_RC_RETRY resubmit is configurable. Verify the default seeded
 * by init, the setter/getter round-trip, and rejection of bad arguments. */
static void test_TPM2_CommandRetries(void)
{
    int rc;
    WOLFTPM2_DEV dev;

    XMEMSET(&dev, 0, sizeof(dev));

    rc = TPM2_SetCommandRetries(NULL, 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_GetCommandRetries(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = TPM2_SetCommandRetries(&dev.ctx, -1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* retries is seeded before any HAL IO setup, so the default holds even on
     * builds without a default IO callback where init returns an error */
    (void)TPM2_Init_minimal(&dev.ctx);
    AssertIntEQ(TPM2_GetCommandRetries(&dev.ctx), WOLFTPM_MAX_RETRIES);

    rc = TPM2_SetCommandRetries(&dev.ctx, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(TPM2_GetCommandRetries(&dev.ctx), 0);

    rc = TPM2_SetCommandRetries(&dev.ctx, 7);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(TPM2_GetCommandRetries(&dev.ctx), 7);

    TPM2_Cleanup(&dev.ctx);

    printf("Test TPM Wrapper:\tCommandRetries config:\t\tPassed\n");
}

/* Exercise the TPM_RC_RETRY resubmit bookkeeping directly: header/size restore,
 * command-body preservation, retry-count decrement, and surfacing TPM_RC_RETRY
 * once the count is exhausted - the parts of the loop most likely to regress. */
static void test_TPM2_Packet_RetryRestore(void)
{
    TPM2_Packet packet;
    byte buf[TPM2_HEADER_SIZE + 4];
    byte hdr[TPM2_HEADER_SIZE];
    int retries;

    XMEMSET(hdr, 0xAA, sizeof(hdr));
    XMEMSET(buf, 0x00, sizeof(buf));
    buf[TPM2_HEADER_SIZE] = 0xBB; /* command body byte, must survive a resend */
    packet.buf = buf;
    packet.pos = 0;
    packet.size = TPM2_HEADER_SIZE; /* shrunk by a prior TPM2_Packet_Parse */

    /* A non-retry response must not resubmit and must leave state untouched */
    retries = 2;
    AssertIntEQ(TPM2_Packet_RetryRestore(TPM_RC_SUCCESS, &retries, &packet,
        hdr, (int)sizeof(buf)), 0);
    AssertIntEQ(retries, 2);
    AssertIntEQ(packet.size, TPM2_HEADER_SIZE);

    /* RETRY with budget: resubmit, header + size restored, body preserved */
    AssertIntEQ(TPM2_Packet_RetryRestore(TPM_RC_RETRY, &retries, &packet,
        hdr, (int)sizeof(buf)), 1);
    AssertIntEQ(retries, 1);
    AssertIntEQ(packet.size, (int)sizeof(buf));
    AssertIntEQ(buf[0], 0xAA);
    AssertIntEQ(buf[TPM2_HEADER_SIZE], 0xBB);

    /* Second RETRY exhausts the budget */
    AssertIntEQ(TPM2_Packet_RetryRestore(TPM_RC_RETRY, &retries, &packet,
        hdr, (int)sizeof(buf)), 1);
    AssertIntEQ(retries, 0);

    /* Budget exhausted: RETRY is surfaced to the caller, no resubmit */
    AssertIntEQ(TPM2_Packet_RetryRestore(TPM_RC_RETRY, &retries, &packet,
        hdr, (int)sizeof(buf)), 0);
    AssertIntEQ(retries, 0);

    /* NULL guards */
    retries = 1;
    AssertIntEQ(TPM2_Packet_RetryRestore(TPM_RC_RETRY, NULL, &packet,
        hdr, (int)sizeof(buf)), 0);
    AssertIntEQ(TPM2_Packet_RetryRestore(TPM_RC_RETRY, &retries, NULL,
        hdr, (int)sizeof(buf)), 0);

    printf("Test TPM Wrapper:\tRetryRestore logic:\t\tPassed\n");
}
#endif /* !WOLFTPM_NO_RETRY */

/* Transports whose commands the Cleanup test can observe */
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_LINUX_DEV_AUTODETECT)
    #define TEST_CLEANUP_FD
#endif
#if !defined(WOLFTPM_LINUX_DEV) && !defined(WOLFTPM_SWTPM) && \
    !defined(WOLFTPM_WINAPI) && !defined(WOLFTPM_OPTEE) && \
    !defined(WOLFTPM_PIKEOS)
    #define TEST_CLEANUP_IOCB
#endif

#if defined(TEST_CLEANUP_IOCB) || (defined(WOLFTPM_FIRMWARE_UPGRADE) && \
    (defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)))
/* Counts transport calls so the test can prove nothing was transmitted */
static int test_ovf_ioCalls;
#ifdef WOLFTPM_USER_TRANSPORT
static int test_ovf_ioCb(TPM2_CTX* ctx, const BYTE* cmd, UINT32 cmdSz,
    BYTE* rsp, UINT32 rspMax, UINT32* rspSz, void* userCtx)
{
    (void)ctx; (void)cmd; (void)cmdSz; (void)rsp; (void)rspMax; (void)rspSz;
    (void)userCtx;
    test_ovf_ioCalls++;
    return TPM_RC_FAILURE;
}
#elif defined(WOLFTPM_ADV_IO)
static int test_ovf_ioCb(TPM2_CTX* ctx, INT32 isRead, UINT32 addr,
    BYTE* xferBuf, UINT16 xferSz, void* userCtx)
{
    (void)ctx; (void)isRead; (void)addr; (void)xferBuf; (void)xferSz;
    (void)userCtx;
    test_ovf_ioCalls++;
    return TPM_RC_FAILURE;
}
#else
static int test_ovf_ioCb(TPM2_CTX* ctx, const BYTE* txBuf, BYTE* rxBuf,
    UINT16 xferSz, void* userCtx)
{
    (void)ctx; (void)txBuf; (void)rxBuf; (void)xferSz; (void)userCtx;
    test_ovf_ioCalls++;
    return TPM_RC_FAILURE;
}
#endif

#endif

#if defined(WOLFTPM_FIRMWARE_UPGRADE) && \
    (defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT))
/* The guard that acts on the flag. TPM2_DispatchCommand and
 * TPM2_TransmitCommand are static, so drive it through a public builder that
 * takes a caller sized payload: TPM2_ST33_FieldUpgradeCommand does
 * Packet_Init + AppendBytes + SendCommand. An oversized payload must return
 * BUFFER_E without reaching the transport; a small one must reach it, which
 * is what proves the guard is selective rather than always-on. */
static void test_TPM2_DispatchCommand_overflow(void)
{
    TPM2_CTX ctx;
    byte small[16];
    byte* big;
    word32 bigSz = (word32)XFER_MAX_SIZE + 64;
    int usesIoCb;
    int rc;

    big = (byte*)XMALLOC(bigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    AssertNotNull(big);
    XMEMSET(big, 0xA5, bigSz);
    XMEMSET(small, 0x5A, sizeof(small));
    XMEMSET(&ctx, 0, sizeof(ctx));

    /* timeoutTries 0, so this performs no IO but does set the active ctx. */
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_SWTPM) || \
    defined(WOLFTPM_WINAPI)
    AssertIntEQ(TPM2_Init_minimal(&ctx), TPM_RC_SUCCESS);
    ctx.ioCb = test_ovf_ioCb;
#else
    AssertIntEQ(TPM2_Init_ex(&ctx, test_ovf_ioCb, NULL, 0),
        TPM_RC_SUCCESS);
#endif

    /* Control: a payload that fits is not refused here, it goes on to the
     * transport and fails there instead. This is what makes the guard
     * selective rather than always-on. Builds whose transport is not the HAL
     * callback (swtpm socket, /dev/tpm0) leave the counter at zero, so it is
     * only load bearing when this control moved it. */
    test_ovf_ioCalls = 0;
    rc = TPM2_ST33_FieldUpgradeCommand(TPM_CC_FieldUpgradeDataVendor_ST33,
        small, (word32)sizeof(small));
    AssertIntNE(rc, BUFFER_E);
    usesIoCb = (test_ovf_ioCalls > 0);

    /* Too large for ctx->cmdBuf: refused before anything is transmitted */
    test_ovf_ioCalls = 0;
    rc = TPM2_ST33_FieldUpgradeCommand(TPM_CC_FieldUpgradeDataVendor_ST33,
        big, bigSz);
    AssertIntEQ(rc, BUFFER_E);
    if (usesIoCb) {
        AssertIntEQ(test_ovf_ioCalls, 0);
    }

    XFREE(big, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    TPM2_Cleanup(&ctx);

    printf("Test TPM Wrapper:\tDispatch overflow guard:\tPassed\n");
}
#endif /* WOLFTPM_FIRMWARE_UPGRADE && (WOLFTPM_ST33 || WOLFTPM_AUTODETECT) */

/* Vendor string chunks used to be appended at the current string length, so a
 * chunk starting with a zero byte left the length at zero and the next chunk
 * overwrote it - a part reporting a binary vendor string kept only its last
 * chunk. Each chunk must land at the offset its property owns, whatever the
 * bytes are and whatever order the properties arrive in. */
static void test_wolfTPM2_ParseCapabilities_vendorStr(void)
{
    WOLFTPM2_CAPS caps;
    TPML_TAGGED_TPM_PROPERTY props;
    static const byte expected[16] = {
        0x00, 0x01, 0x01, 0x02,   /* leading zero, used to be overwritten */
        0x00, 0x02, 0x01, 0x02,   /* leading zero */
        0x41, 0x42, 0x43, 0x44,   /* "ABCD" */
        0x45, 0x00, 0x00, 0x00    /* "E" plus embedded terminator */
    };
    static const UINT32 vals[4] = {
        0x00010102, 0x00020102, 0x41424344, 0x45000000
    };
    int i, pass;

    for (pass = 0; pass < 2; pass++) {
        XMEMSET(&caps, 0, sizeof(caps));
        XMEMSET(&props, 0, sizeof(props));
        props.count = 4;
        for (i = 0; i < 4; i++) {
            /* second pass delivers the same chunks in reverse, since the
             * offset has to come from the property and not the array index */
            int src = (pass == 0) ? i : (3 - i);
            props.tpmProperty[i].property =
                (TPM_PT)(TPM_PT_VENDOR_STRING_1 + src);
            props.tpmProperty[i].value = vals[src];
        }

        AssertIntEQ(wolfTPM2_ParseCapabilities(&caps, &props), TPM_RC_SUCCESS);
        for (i = 0; i < 16; i++) {
            AssertIntEQ((int)(byte)caps.vendorStr[i], (int)expected[i]);
        }
        /* still terminated, so printing the field stays safe */
        AssertIntEQ((int)caps.vendorStr[16], 0);
        /* none of these chunks is "FIPS" */
        AssertIntEQ(caps.fips140_2, 0);
    }

    /* A chunk reading "FIPS" marks the part FIPS 140-2. The value arrives in
     * host order, so the test has to hold on any host byte order. */
    XMEMSET(&caps, 0, sizeof(caps));
    XMEMSET(&props, 0, sizeof(props));
    props.count = 2;
    props.tpmProperty[0].property = TPM_PT_VENDOR_STRING_1;
    props.tpmProperty[0].value = 0x534C4239; /* "SLB9" */
    props.tpmProperty[1].property = TPM_PT_VENDOR_STRING_2;
    props.tpmProperty[1].value = 0x46495053; /* "FIPS" */
    AssertIntEQ(wolfTPM2_ParseCapabilities(&caps, &props), TPM_RC_SUCCESS);
    AssertIntEQ(XMEMCMP(caps.vendorStr, "SLB9FIPS", 8), 0);
    AssertIntEQ(caps.fips140_2, 1);

    /* TPM_PT_MODES, where the part reports it, is authoritative and
     * overrides the vendor string */
    XMEMSET(&props, 0, sizeof(props));
    props.count = 1;
    props.tpmProperty[0].property = TPM_PT_MODES;
    props.tpmProperty[0].value = 0;
    AssertIntEQ(wolfTPM2_ParseCapabilities(&caps, &props), TPM_RC_SUCCESS);
    AssertIntEQ(caps.fips140_2, 0);

    printf("Test TPM Wrapper:\tVendor string placement:\tPassed\n");
}

/* st33_detect_blob0 decides where the manifest ends and firmware data begins,
 * including in upgrade mode where the TPM cannot be consulted at all, so a
 * false positive splits the image at the wrong byte. */
static void test_st33_detect_blob0(void)
{
    byte* buf;
    size_t bufSz = 8192;
    size_t cand[ST33_BLOB0_SIZE_CNT];
    size_t candCnt, i, off, len;
    static const size_t recSz = 500;

    buf = (byte*)XMALLOC(bufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    AssertNotNull(buf);

    /* Version to expected size, grouped by silicon family. ST33TPHF2X spans
     * majors 1, 2 and the older 74 line and always signs with RSA-PSS, so a
     * 74.9 part upgrading to 2.512 must expect the same 321 bytes at both
     * ends. Getting this wrong refuses a legitimate image client side. */
    AssertIntEQ((int)st33_expected_blob0(1, 258), ST33_BLOB0_SIZE_NON_LMS_RSA);
    AssertIntEQ((int)st33_expected_blob0(1, 771), ST33_BLOB0_SIZE_NON_LMS_RSA);
    AssertIntEQ((int)st33_expected_blob0(2, 512), ST33_BLOB0_SIZE_NON_LMS_RSA);
    AssertIntEQ((int)st33_expected_blob0(74, 8), ST33_BLOB0_SIZE_NON_LMS_RSA);
    AssertIntEQ((int)st33_expected_blob0(74, 9), ST33_BLOB0_SIZE_NON_LMS_RSA);
    AssertIntEQ((int)st33_expected_blob0(9, 257), ST33_BLOB0_SIZE_NON_LMS);
    AssertIntEQ((int)st33_expected_blob0(9, 512), ST33_BLOB0_SIZE_LMS);
    AssertIntEQ((int)st33_expected_blob0(10, 512), ST33_BLOB0_SIZE_LMS);

    /* An unknown family asserts no size rather than guessing one that would
     * reject a valid image (an ST33KTPMQ reports major 11) */
    AssertIntEQ((int)st33_expected_blob0(11, 1), 0);
    AssertIntEQ(st33_blob0_family(11), ST33_BLOB0_FAMILY_UNKNOWN);
    AssertIntEQ(st33_blob0_family(2), ST33_BLOB0_FAMILY_TPHF2X);
    AssertIntEQ(st33_blob0_family(74), ST33_BLOB0_FAMILY_TPHF2X);
    AssertIntEQ(st33_blob0_family(9), ST33_BLOB0_FAMILY_KTPM);

    /* With no size to prefer, every candidate is still offered exactly once */
    candCnt = st33_blob0_candidates(11, 1, 1, cand);
    AssertIntEQ((int)candCnt, ST33_BLOB0_SIZE_CNT);

    /* Preferred candidate leads, every size still present exactly once */
    candCnt = st33_blob0_candidates(1, 771, 1, cand);
    AssertIntEQ((int)candCnt, ST33_BLOB0_SIZE_CNT);
    AssertIntEQ((int)cand[0], ST33_BLOB0_SIZE_NON_LMS_RSA);
    candCnt = st33_blob0_candidates(9, 512, 1, cand);
    AssertIntEQ((int)candCnt, ST33_BLOB0_SIZE_CNT);
    AssertIntEQ((int)cand[0], ST33_BLOB0_SIZE_LMS);
    /* No caps (upgrade mode): the fixed order, chain alone decides */
    candCnt = st33_blob0_candidates(0, 0, 0, cand);
    AssertIntEQ((int)candCnt, ST33_BLOB0_SIZE_CNT);

    /* Exact-fit chain at each known manifest size */
    for (i = 0; i < ST33_BLOB0_SIZE_CNT; i++) {
        XMEMSET(buf, 0xAB, bufSz);
        off = st33_blob0_sizes[i];
        while (off + 3 + recSz <= bufSz) {
            buf[off] = 0x01;
            buf[off + 1] = (byte)(recSz >> 8);
            buf[off + 2] = (byte)(recSz & 0xFF);
            off += 3 + recSz;
        }
        /* final short record lands exactly on the end */
        len = bufSz - off - 3;
        buf[off] = 0xFF;
        buf[off + 1] = (byte)(len >> 8);
        buf[off + 2] = (byte)(len & 0xFF);
        candCnt = st33_blob0_candidates(0, 0, 0, cand);
        AssertIntEQ((int)st33_detect_blob0(buf, bufSz, cand, candCnt),
            (int)st33_blob0_sizes[i]);

        /* Same buffer one byte short: the chain overshoots, no size fits */
        AssertIntEQ((int)st33_detect_blob0(buf, bufSz - 1, cand, candCnt), 0);
        /* And one byte long: the chain stops short */
        AssertIntEQ((int)st33_detect_blob0(buf, bufSz + 1, cand, candCnt), 0);
    }

    /* Zero-length record mid-chain is rejected, not walked forever */
    XMEMSET(buf, 0xAB, bufSz);
    off = ST33_BLOB0_SIZE_NON_LMS;
    buf[off] = 0x01; buf[off + 1] = 0; buf[off + 2] = 0;
    candCnt = st33_blob0_candidates(0, 0, 0, cand);
    AssertIntEQ((int)st33_detect_blob0(buf, bufSz, cand, candCnt), 0);

    /* A file no larger than the candidate is skipped, not read past the end */
    candCnt = st33_blob0_candidates(0, 0, 0, cand);
    AssertIntEQ((int)st33_detect_blob0(buf, ST33_BLOB0_SIZE_NON_LMS_RSA, cand,
        candCnt), 0);
    AssertIntEQ((int)st33_detect_blob0(buf, 0, cand, candCnt), 0);

    /* Ambiguous image: the chain closes on the last byte from BOTH 177 and
     * 321, so only the caps-preferred candidate may break the tie. */
    bufSz = 2000;
    XMEMSET(buf, 0xAB, bufSz);
    len = bufSz - ST33_BLOB0_SIZE_NON_LMS - 3;
    buf[ST33_BLOB0_SIZE_NON_LMS] = 0x01;
    buf[ST33_BLOB0_SIZE_NON_LMS + 1] = (byte)(len >> 8);
    buf[ST33_BLOB0_SIZE_NON_LMS + 2] = (byte)(len & 0xFF);
    len = bufSz - ST33_BLOB0_SIZE_NON_LMS_RSA - 3;
    buf[ST33_BLOB0_SIZE_NON_LMS_RSA] = 0x01;
    buf[ST33_BLOB0_SIZE_NON_LMS_RSA + 1] = (byte)(len >> 8);
    buf[ST33_BLOB0_SIZE_NON_LMS_RSA + 2] = (byte)(len & 0xFF);
    candCnt = st33_blob0_candidates(1, 771, 1, cand); /* gen 1 -> prefers 321 */
    AssertIntEQ((int)st33_detect_blob0(buf, bufSz, cand, candCnt),
        ST33_BLOB0_SIZE_NON_LMS_RSA);
    candCnt = st33_blob0_candidates(9, 257, 1, cand); /* gen 9 -> prefers 177 */
    AssertIntEQ((int)st33_detect_blob0(buf, bufSz, cand, candCnt),
        ST33_BLOB0_SIZE_NON_LMS);

    /* NULL guards */
    AssertIntEQ((int)st33_detect_blob0(NULL, bufSz, cand, candCnt), 0);
    AssertIntEQ((int)st33_detect_blob0(buf, bufSz, NULL, candCnt), 0);
    AssertIntEQ((int)st33_blob0_candidates(1, 1, 1, NULL), 0);

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    printf("Test TPM Wrapper:\tST33 blob0 detection:\t\tPassed\n");
}

/* The manifest header carries the firmware line the image upgrades, and that
 * plus the running minor version picks the field upgrade command codes when
 * the TPM's command list cannot settle it. The wrong pair is answered with
 * TPM_RC_COMMAND_CODE and no upgrade happens, so every combination that
 * reaches real parts is pinned here. These are the library's own helpers, so
 * this covers the code that actually drives hardware. */
#if defined(WOLFTPM_FIRMWARE_UPGRADE) && \
    (defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT))
static void test_st33_fu_ordinals(void)
{
    byte blob0[16];
    word16 major, minor;
    TPM_CC ccStart, ccData;

    /* Header: 00 | major:2 | minor:2, big endian. 2.512 is ST33TPHF2XI2C */
    XMEMSET(blob0, 0, sizeof(blob0));
    blob0[1] = 0x00; blob0[2] = 0x02; blob0[3] = 0x02; blob0[4] = 0x00;
    major = minor = 0xFFFF;
    AssertIntEQ(wolfTPM2_ST33_ManifestVersion(blob0, sizeof(blob0), &major,
        &minor), TPM_RC_SUCCESS);
    AssertIntEQ((int)major, 2);
    AssertIntEQ((int)minor, 512);

    /* 9.512 is ST33KTPM2X */
    blob0[2] = 0x09;
    AssertIntEQ(wolfTPM2_ST33_ManifestVersion(blob0, sizeof(blob0), &major,
        &minor), TPM_RC_SUCCESS);
    AssertIntEQ((int)major, 9);
    AssertIntEQ((int)minor, 512);

    /* Either output may be dropped, and a short buffer is refused rather
     * than read past. The version needs offset 1 through 4. */
    AssertIntEQ(wolfTPM2_ST33_ManifestVersion(blob0, sizeof(blob0), NULL,
        NULL), TPM_RC_SUCCESS);
    AssertIntEQ(wolfTPM2_ST33_ManifestVersion(blob0, 5, &major, &minor),
        TPM_RC_SUCCESS);
    AssertIntEQ(wolfTPM2_ST33_ManifestVersion(blob0, 4, &major, &minor),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_ST33_ManifestVersion(NULL, sizeof(blob0), &major,
        &minor), BAD_FUNC_ARG);

    /* Generation 2 images use the standard codes whatever the TPM reports */
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(512, 1, 2, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStart);
    AssertIntEQ((int)ccData, (int)TPM_CC_FieldUpgradeData);

    /* A running minor version below 256 also uses the standard codes */
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(8, 1, 74, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStart);
    AssertIntEQ((int)ccData, (int)TPM_CC_FieldUpgradeData);
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(255, 1, 9, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStart);

    /* Everything else is the ST33KTPM vendor pair */
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(258, 1, 1, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStartVendor_ST33);
    AssertIntEQ((int)ccData, (int)TPM_CC_FieldUpgradeDataVendor_ST33);
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(256, 1, 9, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStartVendor_ST33);
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(512, 1, 10, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStartVendor_ST33);

    /* An ST33KTPMQ at 11.1 is why the version rule is only a fallback: the
     * rule says standard, the part implements only the vendor pair, and the
     * TPM_CAP_COMMANDS probe is what gets it right on hardware. */
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(1, 1, 11, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStart);

    /* In upgrade mode the running version is unknown, so the manifest alone
     * decides and the stale minor version must not be consulted */
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(8, 0, 9, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStartVendor_ST33);
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(8, 0, 2, &ccStart, &ccData),
        TPM_RC_SUCCESS);
    AssertIntEQ((int)ccStart, (int)TPM_CC_FieldUpgradeStart);

    /* NULL outputs are refused rather than dereferenced */
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(512, 1, 2, NULL, &ccData),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_ST33_FwUpgradeCommands(512, 1, 2, &ccStart, NULL),
        BAD_FUNC_ARG);

    printf("Test TPM Wrapper:\tST33 field upgrade ordinals:\tPassed\n");
}
#endif /* WOLFTPM_FIRMWARE_UPGRADE && (WOLFTPM_ST33 || WOLFTPM_AUTODETECT) */

/* A sessioned response whose attacker-controlled parameterSize wraps UINT32
 * when added to packet->pos must be rejected up front. Without the bounds
 * check the wrapped authPos passes the "respSz > authPos" guard and the
 * oversized parameterSize flows into TPM2_CalcRpHash as an out-of-bounds
 * read length. The bounds check itself is build-independent. */
static void test_TPM2_ResponseProcess_ParamSizeOverflow(void)
{
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION session[MAX_SESSION_NUM];
    TPM2_Packet packet;
    CmdInfo_t info;
    byte buf[128];
    int rc;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(session, 0, sizeof(session));
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(buf, 0, sizeof(buf));

    /* parameterSize field at offset TPM2_HEADER_SIZE: 0xFFFFFFF8 makes
     * authPos = pos + paramSz wrap to a small in-range value */
    buf[TPM2_HEADER_SIZE + 0] = 0xFF;
    buf[TPM2_HEADER_SIZE + 1] = 0xFF;
    buf[TPM2_HEADER_SIZE + 2] = 0xFF;
    buf[TPM2_HEADER_SIZE + 3] = 0xF8;

    session[0].sessionHandle = HMAC_SESSION_FIRST;
    session[0].authHash = TPM_ALG_SHA256;
    ctx.session = session;

    info.authCnt = 1;
    info.inHandleCnt = 0;
    info.outHandleCnt = 0;
    info.flags = 0;

    packet.buf = buf;
    packet.pos = 0;
    packet.size = (int)sizeof(buf);

    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)sizeof(buf));
    AssertIntEQ(rc, TPM_RC_SIZE);

    /* A valid in-range parameterSize must not be rejected */
    XMEMSET(buf, 0, sizeof(buf));
    buf[TPM2_HEADER_SIZE + 3] = 0x04;
    info.authCnt = 0;
    packet.pos = 0;
    packet.size = (int)sizeof(buf);

    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)sizeof(buf));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* A response too small to hold the parsed parameterSize must be rejected */
    packet.pos = 0;
    packet.size = (int)sizeof(buf);
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)(TPM2_HEADER_SIZE + 2));
    AssertIntEQ(rc, TPM_RC_SIZE);

    /* An exact-fit parameterSize (paramSz == respSz - pos) must be accepted */
    XMEMSET(buf, 0, sizeof(buf));
    buf[TPM2_HEADER_SIZE + 3] = (byte)(sizeof(buf) - (TPM2_HEADER_SIZE + 4));
    packet.pos = 0;
    packet.size = (int)sizeof(buf);
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)sizeof(buf));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    printf("Test TPM Wrapper:\tResponseProcess paramSize overflow:\tPassed\n");
}

/* Each session sent has an authorization in the response. A PolicyPassword
 * session is answered with an empty HMAC, so a missing or cut short record
 * must not pass for one. */
static void test_TPM2_ResponseProcess_AuthMissing(void)
{
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION session[MAX_SESSION_NUM];
    TPM2_Packet packet;
    CmdInfo_t info;
    byte buf[32];
    const UINT32 authPos = TPM2_HEADER_SIZE + sizeof(UINT32);
    UINT32 respSz;
    int rc;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(session, 0, sizeof(session));
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(buf, 0, sizeof(buf));

    session[0].sessionHandle = POLICY_SESSION_FIRST;
    session[0].authHash = TPM_ALG_SHA256;
    session[0].policyPass = 1;
    ctx.session = session;
    info.authCnt = 1;
    packet.buf = buf;

    /* nonce size 0, continueSession, HMAC size 0 */
    buf[authPos + 2] = TPMA_SESSION_continueSession;

    for (respSz = authPos; respSz < authPos + 5; respSz++) {
        packet.pos = 0;
        packet.size = (int)respSz;
        packet.overflow = 0;
        rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0, respSz);
        AssertIntEQ(rc, TPM_RC_SIZE);
        AssertIntEQ(session[0].sessionHandle, POLICY_SESSION_FIRST);
    }

    packet.pos = 0;
    packet.size = (int)respSz;
    packet.overflow = 0;
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0, respSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session[0].sessionHandle, POLICY_SESSION_FIRST);

    printf("Test TPM Wrapper:\tResponseProcess auth missing:\tPassed\n");
}

static void test_TPM2_ResponseProcess_DecParamSizeOverflow(void)
{
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION session[MAX_SESSION_NUM];
    TPM2_Packet packet;
    CmdInfo_t info;
    byte buf[128];
    int rc;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(session, 0, sizeof(session));
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&packet, 0, sizeof(packet));
    ctx.session = session;
    packet.buf = buf;

    /* DEC2: first-parameter size larger than the parameter area must be
     * rejected before any decrypt (paramSz=4, decParamSz=0xFFFF) */
    XMEMSET(buf, 0, sizeof(buf));
    buf[TPM2_HEADER_SIZE + 3] = 0x04;
    buf[TPM2_HEADER_SIZE + 4] = 0xFF;
    buf[TPM2_HEADER_SIZE + 5] = 0xFF;
    info.authCnt = 0;
    info.flags = CMD_FLAG_DEC2;
    packet.pos = 0;
    packet.size = (int)sizeof(buf);
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)sizeof(buf));
    AssertIntEQ(rc, TPM_RC_SIZE);

    /* DEC2: paramSz smaller than the size prefix (underflow guard, paramSz=1) */
    XMEMSET(buf, 0, sizeof(buf));
    buf[TPM2_HEADER_SIZE + 3] = 0x01;
    info.flags = CMD_FLAG_DEC2;
    packet.pos = 0;
    packet.size = (int)sizeof(buf);
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)sizeof(buf));
    AssertIntEQ(rc, TPM_RC_SIZE);

    /* DEC2: exact-fit first-parameter (decParamSz == paramSz - 2) is accepted */
    XMEMSET(buf, 0, sizeof(buf));
    buf[TPM2_HEADER_SIZE + 3] = 0x04;
    buf[TPM2_HEADER_SIZE + 5] = 0x02;
    info.flags = CMD_FLAG_DEC2;
    packet.pos = 0;
    packet.size = (int)sizeof(buf);
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)sizeof(buf));
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* DEC4: 32-bit first-parameter size overflow is likewise rejected
     * (paramSz=8, decParamSz=0xFFFFFFFF) */
    XMEMSET(buf, 0, sizeof(buf));
    buf[TPM2_HEADER_SIZE + 3] = 0x08;
    buf[TPM2_HEADER_SIZE + 4] = 0xFF;
    buf[TPM2_HEADER_SIZE + 5] = 0xFF;
    buf[TPM2_HEADER_SIZE + 6] = 0xFF;
    buf[TPM2_HEADER_SIZE + 7] = 0xFF;
    info.flags = CMD_FLAG_DEC4;
    packet.pos = 0;
    packet.size = (int)sizeof(buf);
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, (TPM_CC)0,
        (UINT32)sizeof(buf));
    AssertIntEQ(rc, TPM_RC_SIZE);

    printf("Test TPM Wrapper:\tResponseProcess decParamSize overflow:\tPassed\n");
}

static void test_TPM2_ResponseProcess_HmacVerify(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_HMAC)
    TPM2_CTX ctx;
    TPM2_AUTH_SESSION session[MAX_SESSION_NUM];
    TPM2_Packet packet;
    CmdInfo_t info;
    TPM2B_DIGEST rpHash;
    TPM2B_AUTH expHmac;
    TPM2B_NONCE nonceTPM;
    byte buf[128];
    int rc, i;
    TPM_CC cmdCode = 0x17F;
    UINT16 hmacSz = 32, nonceSz = 32;
    UINT32 paramSz = 4;
    UINT32 pos, hmacOff, respSz;
    byte attr = 0x01;

    XMEMSET(&ctx, 0, sizeof(ctx));
    XMEMSET(session, 0, sizeof(session));
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&packet, 0, sizeof(packet));
    XMEMSET(buf, 0, sizeof(buf));

    /* HMAC session with a known auth value and nonces */
    session[0].sessionHandle = HMAC_SESSION_FIRST;
    session[0].authHash = TPM_ALG_SHA256;
    session[0].auth.size = 4;
    XMEMSET(session[0].auth.buffer, 0xA5, 4);
    session[0].nonceCaller.size = 32;
    XMEMSET(session[0].nonceCaller.buffer, 0x5C, 32);
    session[0].nonceTPM.size = 32;
    XMEMSET(session[0].nonceTPM.buffer, 0xC5, 32);
    ctx.session = session;
    info.authCnt = 1;

    /* header + paramSize(U32) + params + auth area (nonce, attr, hmac) */
    pos = TPM2_HEADER_SIZE;
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = (byte)paramSz;
    buf[pos++] = 0xDE; buf[pos++] = 0xAD; buf[pos++] = 0xBE; buf[pos++] = 0xEF;
    buf[pos++] = (byte)(nonceSz >> 8); buf[pos++] = (byte)(nonceSz & 0xFF);
    for (i = 0; i < nonceSz; i++)
        buf[pos++] = 0x99;                          /* response nonceTPM */
    buf[pos++] = attr;                              /* sessionAttributes */
    buf[pos++] = (byte)(hmacSz >> 8); buf[pos++] = (byte)(hmacSz & 0xFF);
    hmacOff = pos;
    pos += hmacSz;
    respSz = pos;

    /* expected HMAC uses the response nonce as nonceTPM */
    nonceTPM.size = nonceSz;
    XMEMSET(nonceTPM.buffer, 0x99, nonceSz);
    rc = TPM2_CalcRpHash(TPM_ALG_SHA256, cmdCode, &buf[TPM2_HEADER_SIZE + 4],
        paramSz, &rpHash);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMSET(&expHmac, 0, sizeof(expHmac));
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &session[0].auth, &rpHash,
        &nonceTPM, &session[0].nonceCaller, attr, &expHmac);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMCPY(&buf[hmacOff], expHmac.buffer, hmacSz);

    /* untampered response HMAC must verify and update nonceTPM */
    packet.buf = buf; packet.pos = 0; packet.size = (int)respSz;
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, cmdCode, respSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session[0].nonceTPM.buffer[0], 0x99);

    /* flipping one HMAC byte must be detected */
    buf[hmacOff] ^= 0xFF;
    packet.buf = buf; packet.pos = 0; packet.size = (int)respSz;
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, cmdCode, respSz);
    AssertIntEQ(rc, TPM_RC_HMAC);

    /* a response without continueSession retires the slot */
    attr = 0x00;
    buf[hmacOff - 3] = attr;
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &session[0].auth, &rpHash,
        &nonceTPM, &session[0].nonceCaller, attr, &expHmac);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMCPY(&buf[hmacOff], expHmac.buffer, hmacSz);
    packet.buf = buf; packet.pos = 0; packet.size = (int)respSz;
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, cmdCode, respSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(session[0].sessionHandle, TPM_RS_PW);
    AssertIntEQ(session[0].auth.size, 0);
    AssertIntEQ(session[0].nonceTPM.size, 0);
    for (i = 0; i < (int)sizeof(session[0].auth.buffer); i++) {
        AssertIntEQ(session[0].auth.buffer[i], 0);
    }

    /* an encrypt session without continueSession still decrypts the
     * response parameter before its slot is retired */
    XMEMSET(session, 0, sizeof(session));
    session[0].sessionHandle = HMAC_SESSION_FIRST;
    session[0].authHash = TPM_ALG_SHA256;
    session[0].symmetric.algorithm = TPM_ALG_XOR;
    session[0].symmetric.keyBits.xorr = TPM_ALG_SHA256;
    session[0].auth.size = 4;
    XMEMSET(session[0].auth.buffer, 0xA5, 4);
    session[0].nonceCaller.size = 32;
    XMEMSET(session[0].nonceCaller.buffer, 0x5C, 32);
    info.flags = CMD_FLAG_DEC2;
    attr = TPMA_SESSION_encrypt;
    buf[hmacOff - 3] = attr;
    buf[TPM2_HEADER_SIZE + 4] = 0x00; /* TPM2B size of the two bytes left */
    buf[TPM2_HEADER_SIZE + 5] = 0x02;
    buf[TPM2_HEADER_SIZE + 6] = 0xBE;
    buf[TPM2_HEADER_SIZE + 7] = 0xEF;
    rc = TPM2_CalcRpHash(TPM_ALG_SHA256, cmdCode, &buf[TPM2_HEADER_SIZE + 4],
        paramSz, &rpHash);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = TPM2_CalcHmac(TPM_ALG_SHA256, &session[0].auth, &rpHash,
        &nonceTPM, &session[0].nonceCaller, attr, &expHmac);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    XMEMCPY(&buf[hmacOff], expHmac.buffer, hmacSz);
    packet.buf = buf; packet.pos = 0; packet.size = (int)respSz;
    rc = TPM2_ResponseProcess(&ctx, &packet, &info, cmdCode, respSz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(buf[TPM2_HEADER_SIZE + 6] == 0xBE &&
        buf[TPM2_HEADER_SIZE + 7] == 0xEF, 0);
    AssertIntEQ(session[0].sessionHandle, TPM_RS_PW);
    AssertIntEQ(session[0].auth.size, 0);
    AssertIntEQ(session[0].symmetric.algorithm, 0);

    printf("Test TPM Wrapper:\tResponseProcess HMAC verify:\tPassed\n");
#endif
}

/* wolfTPM2_NVCreateAuthPolicy must derive nameAlg from authPolicySz so
 * the policy digest hash matches the index's nameAlg. Bug-mode hardcoded
 * SHA-256 nameAlg, which made SHA-384/SHA-512 policies unsatisfiable.
 * Mismatched digest sizes must be rejected up front. */
static void test_wolfTPM2_NVCreateAuthPolicy_NameAlg(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_HANDLE parent;
    WOLFTPM2_NV nv;
    byte policy[64];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(policy, 0xAB, sizeof(policy));

    /* No real TPM call required to exercise the new size validation - the
     * mismatch check fires before TPM2_NV_DefineSpace is contacted. */
    parent.hndl = TPM_RH_OWNER;

    /* 33 bytes is not a recognized hash digest size -> BAD_FUNC_ARG. */
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &parent, &nv, 0x01400001,
        TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD | TPMA_NV_NO_DA, 64,
        NULL, 0, policy, 33);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* 17 bytes is not a recognized hash digest size -> BAD_FUNC_ARG. */
    rc = wolfTPM2_NVCreateAuthPolicy(&dev, &parent, &nv, 0x01400002,
        TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD | TPMA_NV_NO_DA, 64,
        NULL, 0, policy, 17);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    printf("Test TPM Wrapper:\tNVCreateAuthPolicy nameAlg:\tPassed\n");
#endif
}

/* wolfTPM2_SignHashScheme must reject digest sizes that don't match the
 * declared hashAlg for RSA keys, instead of silently zero-padding. The
 * pad-to-hash-size convention is preserved for ECDSA per spec. */
static void test_wolfTPM2_SignHashScheme_DigestSize(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte digest[TPM_MAX_DIGEST_SIZE];
    byte sig[MAX_RSA_KEY_BYTES];
    int sigSz = (int)sizeof(sig);

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(digest, 0xCC, sizeof(digest));
    key.handle.hndl = 0x80000000;
    key.pub.publicArea.type = TPM_ALG_RSA;

    /* SHA-256 digest (32) but caller declared SHA-512 (64): for RSA this
     * was previously silently zero-padded; now must return BUFFER_E. */
    rc = wolfTPM2_SignHashScheme(&dev, &key, digest, 32, sig, &sigSz,
        TPM_ALG_RSASSA, TPM_ALG_SHA512);
    AssertIntEQ(rc, BUFFER_E);

    /* Oversized digest (larger than declared hashAlg) is also BUFFER_E. */
    sigSz = (int)sizeof(sig);
    rc = wolfTPM2_SignHashScheme(&dev, &key, digest, 64, sig, &sigSz,
        TPM_ALG_RSASSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, BUFFER_E);

    /* An empty ECC digest would be padded to all zeros -> BUFFER_E */
    key.pub.publicArea.type = TPM_ALG_ECC;
    key.pub.publicArea.parameters.eccDetail.curveID = TPM_ECC_NIST_P256;
    sigSz = (int)sizeof(sig);
    rc = wolfTPM2_SignHashScheme(&dev, &key, digest, 0, sig, &sigSz,
        TPM_ALG_ECDSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, BUFFER_E);

    printf("Test TPM Wrapper:\tSignHashScheme size:\t\tPassed\n");
#endif
}

/* wolfTPM2_RsaEncrypt and wolfTPM2_RsaDecrypt must reject oversized inputs
 * with BUFFER_E rather than silently truncating to the message buffer
 * length. The bounds check fires before the TPM is contacted, so this
 * test does not require a working TPM connection. */
static void test_wolfTPM2_RsaEncryptDecrypt_OversizedBufferE(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte oversized[MAX_RSA_KEY_BYTES + 16];
    byte out[MAX_RSA_KEY_BYTES];
    int outSz = (int)sizeof(out);

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(oversized, 0xAB, sizeof(oversized));
    key.handle.hndl = 0x80000000;

    rc = wolfTPM2_RsaEncrypt(&dev, &key, TPM_ALG_NULL,
        oversized, (int)sizeof(oversized), out, &outSz);
    AssertIntEQ(rc, BUFFER_E);

    outSz = (int)sizeof(out);
    rc = wolfTPM2_RsaDecrypt(&dev, &key, TPM_ALG_NULL,
        oversized, (int)sizeof(oversized), out, &outSz);
    AssertIntEQ(rc, BUFFER_E);

    printf("Test TPM Wrapper:\tRsaEncDec oversized:\t\tPassed\n");
#endif
}

/* Exercise the _ex padding-scheme hash selection (e.g. SHA-512 OAEP). The
 * BAD_FUNC_ARG and BUFFER_E paths fire before the TPM is contacted, so this
 * does not require a working TPM connection. */
static void test_wolfTPM2_RsaEncryptDecrypt_ex(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte oversized[MAX_RSA_KEY_BYTES + 16];
    byte out[MAX_RSA_KEY_BYTES];
    int outSz = (int)sizeof(out);

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(oversized, 0xAB, sizeof(oversized));
    key.handle.hndl = 0x80000000;

    rc = wolfTPM2_RsaEncrypt_ex(NULL, &key, TPM_ALG_OAEP,
        oversized, 1, out, &outSz, TPM_ALG_SHA512);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    outSz = (int)sizeof(out);
    rc = wolfTPM2_RsaEncrypt_ex(&dev, &key, TPM_ALG_OAEP,
        oversized, (int)sizeof(oversized), out, &outSz, TPM_ALG_SHA512);
    AssertIntEQ(rc, BUFFER_E);

    outSz = (int)sizeof(out);
    rc = wolfTPM2_RsaDecrypt_ex(&dev, &key, TPM_ALG_OAEP,
        oversized, (int)sizeof(oversized), out, &outSz, TPM_ALG_SHA512);
    AssertIntEQ(rc, BUFFER_E);

#ifndef NO_SHA
    /* OAEP with a hash weaker than the default is rejected */
    if (TPM2_GetHashDigestSize(TPM_ALG_SHA1) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        outSz = (int)sizeof(out);
        rc = wolfTPM2_RsaEncrypt_ex(&dev, &key, TPM_ALG_OAEP,
            oversized, 1, out, &outSz, TPM_ALG_SHA1);
        AssertIntEQ(rc, BAD_FUNC_ARG);
    }
#endif

    printf("Test TPM Wrapper:\tRsaEncDec_ex SHA512:\t\tPassed\n");
#endif
}

/* A negative size must be refused, not converted to a huge memset length */
static void test_wolfTPM2_SetKeyTemplate_Unique(void)
{
    int rc;
    TPMT_PUBLIC pub;
    const byte unique[4] = { 1, 2, 3, 4 };

    XMEMSET(&pub, 0, sizeof(pub));
    pub.type = TPM_ALG_RSA;
    pub.parameters.rsaDetail.keyBits = 2048;

    rc = wolfTPM2_SetKeyTemplate_Unique(&pub, NULL, -1);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SetKeyTemplate_Unique(&pub, unique, -1);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SetKeyTemplate_Unique(&pub, unique, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    rc = wolfTPM2_SetKeyTemplate_Unique(&pub, unique, (int)sizeof(unique));
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.unique.rsa.size, (int)sizeof(unique));
    AssertIntEQ(XMEMCMP(pub.unique.rsa.buffer, unique, sizeof(unique)), 0);

    rc = wolfTPM2_SetKeyTemplate_Unique(&pub, NULL, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.unique.rsa.size, 256);

    rc = wolfTPM2_GetKeyTemplate_RSA_ex(&pub, TPM_ALG_SHA256, 0, -1, 0,
        TPM_ALG_NULL, TPM_ALG_NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_GetKeyTemplate_Symmetric(&pub, -1, TPM_ALG_CFB, 0, 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    printf("Test TPM Wrapper:\tSetKeyTemplate_Unique:\t\tPassed\n");
}

/* Verify the PQC key-template _ex wrappers select the object name algorithm
 * and that the original wrappers keep the default. Pure struct population,
 * no TPM required. */
static void test_wolfTPM2_GetKeyTemplate_ex_nameAlg(void)
{
#if defined(WOLFTPM_PQC) && !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc;
    TPMT_PUBLIC pub;
    TPMA_OBJECT attr = TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth;

#ifdef WOLFTPM_MLDSA
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_GetKeyTemplate_MLDSA(&pub, attr, TPM_MLDSA_65, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.nameAlg, WOLFTPM2_WRAP_DIGEST);

    rc = wolfTPM2_GetKeyTemplate_MLDSA_ex(&pub, attr, TPM_MLDSA_65, 0,
        TPM_ALG_SHA512);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.nameAlg, TPM_ALG_SHA512);

    rc = wolfTPM2_GetKeyTemplate_MLDSA_ex(&pub, attr, TPM_MLDSA_65, 0,
        TPM_ALG_NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.nameAlg, WOLFTPM2_WRAP_DIGEST);
#endif

#ifdef WOLFTPM_HASH_MLDSA
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(&pub, attr, TPM_MLDSA_65,
        TPM_ALG_SHA256);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.nameAlg, WOLFTPM2_WRAP_DIGEST);

    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA_ex(&pub, attr, TPM_MLDSA_65,
        TPM_ALG_SHA256, TPM_ALG_SHA512);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.nameAlg, TPM_ALG_SHA512);
#endif

#ifdef WOLFTPM_MLKEM
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_GetKeyTemplate_MLKEM(&pub, attr, TPM_MLKEM_768);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.nameAlg, WOLFTPM2_WRAP_DIGEST);

    rc = wolfTPM2_GetKeyTemplate_MLKEM_ex(&pub, attr, TPM_MLKEM_768,
        TPM_ALG_SHA512);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pub.nameAlg, TPM_ALG_SHA512);

#ifndef NO_SHA
    /* a name algorithm weaker than the default is rejected */
    if (TPM2_GetHashDigestSize(TPM_ALG_SHA1) <
            TPM2_GetHashDigestSize(WOLFTPM2_WRAP_DIGEST)) {
        rc = wolfTPM2_GetKeyTemplate_MLKEM_ex(&pub, attr, TPM_MLKEM_768,
            TPM_ALG_SHA1);
        AssertIntEQ(rc, BAD_FUNC_ARG);
    }
#endif
#endif

    (void)attr;
    (void)rc;
    printf("Test TPM Wrapper:\tGetKeyTemplate _ex nameAlg:\tPassed\n");
#endif /* WOLFTPM_PQC */
}

/* TPM2_GetTpmCurve / TPM2_GetWolfCurve must map wolfCrypt's
 * ECC_BRAINPOOLP256R1 to TPM_ECC_BP_P256_R1 (0x0030), not
 * TPM_ECC_BN_P256 (0x0010, Barreto-Naehrig). Pre-fix the two were
 * conflated, producing an on-the-wire curve ID that is a different
 * mathematical curve. */
static void test_TPM2_BrainpoolCurveMapping(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    AssertIntEQ(TPM2_GetTpmCurve(ECC_BRAINPOOLP256R1), TPM_ECC_BP_P256_R1);
    AssertIntEQ(TPM2_GetTpmCurve(ECC_BRAINPOOLP384R1), TPM_ECC_BP_P384_R1);
    AssertIntEQ(TPM2_GetTpmCurve(ECC_BRAINPOOLP512R1), TPM_ECC_BP_P512_R1);

    AssertIntEQ(TPM2_GetWolfCurve(TPM_ECC_BP_P256_R1), ECC_BRAINPOOLP256R1);
    AssertIntEQ(TPM2_GetWolfCurve(TPM_ECC_BP_P384_R1), ECC_BRAINPOOLP384R1);
    AssertIntEQ(TPM2_GetWolfCurve(TPM_ECC_BP_P512_R1), ECC_BRAINPOOLP512R1);

    /* TPM_ECC_BN_P256 (Barreto-Naehrig pairing curve) has no wolfCrypt
     * equivalent and must report ECC_CURVE_OID_E rather than aliasing
     * to a Brainpool ID. */
    AssertIntEQ(TPM2_GetWolfCurve(TPM_ECC_BN_P256), ECC_CURVE_OID_E);

    /* Sanity: NIST mappings still round-trip. */
    AssertIntEQ(TPM2_GetTpmCurve(ECC_SECP256R1), TPM_ECC_NIST_P256);
    AssertIntEQ(TPM2_GetWolfCurve(TPM_ECC_NIST_P256), ECC_SECP256R1);

    /* TPM2_GetCurveSize must report the correct byte size for the new
     * Brainpool curve IDs (32 / 48 / 64). */
    AssertIntEQ(TPM2_GetCurveSize(TPM_ECC_BP_P256_R1), 32);
    AssertIntEQ(TPM2_GetCurveSize(TPM_ECC_BP_P384_R1), 48);
    AssertIntEQ(TPM2_GetCurveSize(TPM_ECC_BP_P512_R1), 64);

    /* TPM2_GetCurveHashAlg pairs the digest strength to the curve size,
     * per TCG recommended combinations. */
    AssertIntEQ(TPM2_GetCurveHashAlg(TPM_ECC_NIST_P256), TPM_ALG_SHA256);
    AssertIntEQ(TPM2_GetCurveHashAlg(TPM_ECC_NIST_P384), TPM_ALG_SHA384);
    AssertIntEQ(TPM2_GetCurveHashAlg(TPM_ECC_NIST_P521), TPM_ALG_SHA512);
    AssertIntEQ(TPM2_GetCurveHashAlg(TPM_ECC_BP_P256_R1), TPM_ALG_SHA256);
    AssertIntEQ(TPM2_GetCurveHashAlg(TPM_ECC_BP_P384_R1), TPM_ALG_SHA384);
    AssertIntEQ(TPM2_GetCurveHashAlg(TPM_ECC_BP_P512_R1), TPM_ALG_SHA512); /* 64 -> SHA512 */
    AssertIntEQ(TPM2_GetCurveHashAlg(TPM_ECC_BN_P638), TPM_ALG_SHA512);

    printf("Test TPM Wrapper:\tBrainpool curve mapping:\tPassed\n");
#endif
}

/* The no-explicit-curve named templates (SRK, AIK) follow the build's
 * WOLFTPM2_ECC_DEFAULT_CURVE: a no-op in the shipped P256 build, an upgrade
 * when overridden to e.g. P384. The explicit-curve APIs (general ECC/_ex) and
 * the TCG-fixed EK templates honor the exact curve requested (except under
 * NO_ECC256, where P256 is unavailable to every caller - those checks are
 * guarded for that case). */
static void test_TPM2_EccDefaultCurveTemplate(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    TPMT_PUBLIC t;

#ifndef NO_ECC256
    /* Explicit-curve APIs must honor exactly what is passed: an explicit P256
     * request stays P256 even in a WOLFTPM2_ECC_DEFAULT_CURVE override build.
     * This is the regression guard for protocol-bound callers (e.g. ECDH),
     * whose shared secret breaks if the curve is silently remapped. */
    AssertIntEQ(wolfTPM2_GetKeyTemplate_ECC(&t, TPMA_OBJECT_sign,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA), 0);
    AssertIntEQ(t.parameters.eccDetail.curveID, TPM_ECC_NIST_P256);
    AssertIntEQ(wolfTPM2_GetKeyTemplate_ECC_ex(&t, TPM_ALG_SHA256,
        TPMA_OBJECT_sign, TPM_ECC_NIST_P256, TPM_ALG_ECDSA, TPM_ALG_SHA256), 0);
    AssertIntEQ(t.parameters.eccDetail.curveID, TPM_ECC_NIST_P256);
#endif

    /* The storage primary (wolfTPM2_CreateSRK ECC path) follows the default. */
    AssertIntEQ(wolfTPM2_GetKeyTemplate_ECC_SRK(&t), 0);
    AssertIntEQ(t.parameters.eccDetail.curveID, WOLFTPM2_ECC_DEFAULT_CURVE);
    AssertIntEQ(t.nameAlg, TPM2_GetCurveHashAlg(WOLFTPM2_ECC_DEFAULT_CURVE));

    /* The attestation signing key (AIK) follows the default. This block
     * exercises the sigHash arg of the resolver, so lock in name and sig
     * hash too. */
    AssertIntEQ(wolfTPM2_GetKeyTemplate_ECC_AIK(&t), 0);
    AssertIntEQ(t.parameters.eccDetail.curveID, WOLFTPM2_ECC_DEFAULT_CURVE);
    AssertIntEQ(t.nameAlg, TPM2_GetCurveHashAlg(WOLFTPM2_ECC_DEFAULT_CURVE));
    AssertIntEQ(t.parameters.eccDetail.scheme.details.ecdsa.hashAlg,
        TPM2_GetCurveHashAlg(WOLFTPM2_ECC_DEFAULT_CURVE));

#ifndef NO_ECC256
    /* EK P256 NV index is TCG-fixed and must NOT follow the default curve. */
    AssertIntEQ(wolfTPM2_GetKeyTemplate_EKIndex(TPM2_NV_EK_ECC_P256, &t), 0);
    AssertIntEQ(t.parameters.eccDetail.curveID, TPM_ECC_NIST_P256);
    AssertIntEQ(t.nameAlg, TPM_ALG_SHA256);
    AssertIntEQ(t.authPolicy.size, sizeof(TPM_20_EK_AUTH_POLICY));
#else
    /* Under NO_ECC256 the EK P256 index is substituted to an enabled curve for
     * every caller. Verify the name hash matches the substituted curve and a
     * (non-empty) auth policy was selected for that same hash - i.e. nameAlg
     * and authPolicy stay consistent (regression guard for the prior mismatch
     * where nameAlg became SHA384/SHA512 but the SHA256 policy was copied). */
    AssertIntEQ(wolfTPM2_GetKeyTemplate_EKIndex(TPM2_NV_EK_ECC_P256, &t), 0);
    AssertIntEQ(t.parameters.eccDetail.curveID, WOLFTPM2_ECC_DEFAULT_CURVE);
    AssertIntEQ(t.nameAlg, TPM2_GetCurveHashAlg(WOLFTPM2_ECC_DEFAULT_CURVE));
    AssertIntGT(t.authPolicy.size, 0);
#endif

    printf("Test TPM Wrapper:\tECC default-curve template:\tPassed\n");
#endif
}

static void test_TPM2_KeyedHashScheme_XorSerialize(void)
{
    TPM2_Packet packet;
    byte buf[64];
    TPMT_KEYEDHASH_SCHEME schemeIn, schemeOut;

    /* XOR scheme roundtrip: scheme(2) + hashAlg(2) + kdf(2) = 6 bytes */
    XMEMSET(&schemeIn, 0, sizeof(schemeIn));
    schemeIn.scheme = TPM_ALG_XOR;
    schemeIn.details.xorr.hashAlg = TPM_ALG_SHA256;
    schemeIn.details.xorr.kdf = TPM_ALG_KDF1_SP800_108;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendKeyedHashScheme(&packet, &schemeIn);
    AssertIntEQ(packet.pos, 6);

    packet.pos = 0;
    XMEMSET(&schemeOut, 0, sizeof(schemeOut));
    TPM2_Packet_ParseKeyedHashScheme(&packet, &schemeOut);

    AssertIntEQ(schemeOut.scheme, TPM_ALG_XOR);
    AssertIntEQ(schemeOut.details.xorr.hashAlg, TPM_ALG_SHA256);
    AssertIntEQ(schemeOut.details.xorr.kdf, TPM_ALG_KDF1_SP800_108);

    /* HMAC scheme still works: scheme(2) + hashAlg(2) = 4 bytes */
    XMEMSET(&schemeIn, 0, sizeof(schemeIn));
    schemeIn.scheme = TPM_ALG_HMAC;
    schemeIn.details.hmac.hashAlg = TPM_ALG_SHA384;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendKeyedHashScheme(&packet, &schemeIn);
    AssertIntEQ(packet.pos, 4);

    packet.pos = 0;
    XMEMSET(&schemeOut, 0, sizeof(schemeOut));
    TPM2_Packet_ParseKeyedHashScheme(&packet, &schemeOut);
    AssertIntEQ(schemeOut.scheme, TPM_ALG_HMAC);
    AssertIntEQ(schemeOut.details.hmac.hashAlg, TPM_ALG_SHA384);

    /* NULL scheme: scheme(2) only */
    XMEMSET(&schemeIn, 0, sizeof(schemeIn));
    schemeIn.scheme = TPM_ALG_NULL;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendKeyedHashScheme(&packet, &schemeIn);
    AssertIntEQ(packet.pos, 2);

    printf("Test TPM Wrapper: %-40s Passed\n", "KeyedHashScheme XOR serialize:");
}

static void test_TPM2_Signature_EcSchnorrSm2Serialize(void)
{
    TPM2_Packet packet;
    byte buf[256];
    TPMT_SIGNATURE sigIn, sigOut;
    const byte rBuf[8] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88};
    const byte sBuf[8] = {0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00};

    /* ECSCHNORR: sigAlg(2) + hashAlg(2) + rSz(2) + r(8) + sSz(2) + s(8) = 24 */
    XMEMSET(&sigIn, 0, sizeof(sigIn));
    sigIn.sigAlg = TPM_ALG_ECSCHNORR;
    sigIn.signature.ecdsa.hash = TPM_ALG_SHA256;
    sigIn.signature.ecdsa.signatureR.size = sizeof(rBuf);
    XMEMCPY(sigIn.signature.ecdsa.signatureR.buffer, rBuf, sizeof(rBuf));
    sigIn.signature.ecdsa.signatureS.size = sizeof(sBuf);
    XMEMCPY(sigIn.signature.ecdsa.signatureS.buffer, sBuf, sizeof(sBuf));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSignature(&packet, &sigIn);
    AssertIntEQ(packet.pos, 24);

    packet.pos = 0;
    XMEMSET(&sigOut, 0, sizeof(sigOut));
    TPM2_Packet_ParseSignature(&packet, &sigOut);
    AssertIntEQ(sigOut.sigAlg, TPM_ALG_ECSCHNORR);
    AssertIntEQ(sigOut.signature.ecdsa.hash, TPM_ALG_SHA256);
    AssertIntEQ(sigOut.signature.ecdsa.signatureR.size, sizeof(rBuf));
    AssertIntEQ(XMEMCMP(sigOut.signature.ecdsa.signatureR.buffer,
        rBuf, sizeof(rBuf)), 0);
    AssertIntEQ(sigOut.signature.ecdsa.signatureS.size, sizeof(sBuf));
    AssertIntEQ(XMEMCMP(sigOut.signature.ecdsa.signatureS.buffer,
        sBuf, sizeof(sBuf)), 0);

    /* SM2: same wire format */
    sigIn.sigAlg = TPM_ALG_SM2;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSignature(&packet, &sigIn);
    AssertIntEQ(packet.pos, 24);

    packet.pos = 0;
    XMEMSET(&sigOut, 0, sizeof(sigOut));
    TPM2_Packet_ParseSignature(&packet, &sigOut);
    AssertIntEQ(sigOut.sigAlg, TPM_ALG_SM2);
    AssertIntEQ(sigOut.signature.ecdsa.signatureR.size, sizeof(rBuf));
    AssertIntEQ(sigOut.signature.ecdsa.signatureS.size, sizeof(sBuf));

    printf("Test TPM Wrapper: %-40s Passed\n",
        "Signature ECSCHNORR/SM2 serialize:");
}

static void test_TPM2_Signature_RsaHmacSerialize(void)
{
    TPM2_Packet packet;
    byte buf[256];
    TPMT_SIGNATURE sigIn, sigOut;
    const byte rsaSig[16] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
    };
    byte hmacDigest[TPM_MAX_DIGEST_SIZE];
    int digestSz;
    int i;

    /* RSASSA: sigAlg(2) + hash(2) + sigSz(2) + sig(16) = 22 bytes */
    XMEMSET(&sigIn, 0, sizeof(sigIn));
    sigIn.sigAlg = TPM_ALG_RSASSA;
    sigIn.signature.rsassa.hash = TPM_ALG_SHA256;
    sigIn.signature.rsassa.sig.size = sizeof(rsaSig);
    XMEMCPY(sigIn.signature.rsassa.sig.buffer, rsaSig, sizeof(rsaSig));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSignature(&packet, &sigIn);
    AssertIntEQ(packet.pos, 22);

    packet.pos = 0;
    XMEMSET(&sigOut, 0, sizeof(sigOut));
    TPM2_Packet_ParseSignature(&packet, &sigOut);
    AssertIntEQ(sigOut.sigAlg, TPM_ALG_RSASSA);
    AssertIntEQ(sigOut.signature.rsassa.hash, TPM_ALG_SHA256);
    AssertIntEQ(sigOut.signature.rsassa.sig.size, sizeof(rsaSig));
    AssertIntEQ(XMEMCMP(sigOut.signature.rsassa.sig.buffer, rsaSig,
        sizeof(rsaSig)), 0);

    /* RSAPSS: identical wire format */
    sigIn.sigAlg = TPM_ALG_RSAPSS;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSignature(&packet, &sigIn);
    AssertIntEQ(packet.pos, 22);

    packet.pos = 0;
    XMEMSET(&sigOut, 0, sizeof(sigOut));
    TPM2_Packet_ParseSignature(&packet, &sigOut);
    AssertIntEQ(sigOut.sigAlg, TPM_ALG_RSAPSS);
    AssertIntEQ(sigOut.signature.rsapss.sig.size, sizeof(rsaSig));
    AssertIntEQ(XMEMCMP(sigOut.signature.rsapss.sig.buffer, rsaSig,
        sizeof(rsaSig)), 0);

    /* HMAC: sigAlg(2) + hashAlg(2) + digest(digestSz), no length prefix -
     * on-wire length derives solely from TPM2_GetHashDigestSize(hashAlg) */
    digestSz = TPM2_GetHashDigestSize(TPM_ALG_SHA256);
    for (i = 0; i < digestSz; i++) {
        hmacDigest[i] = (byte)(0x40 + i);
    }
    XMEMSET(&sigIn, 0, sizeof(sigIn));
    sigIn.sigAlg = TPM_ALG_HMAC;
    sigIn.signature.hmac.hashAlg = TPM_ALG_SHA256;
    XMEMCPY(sigIn.signature.hmac.digest.H, hmacDigest, digestSz);

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSignature(&packet, &sigIn);
    AssertIntEQ(packet.pos, 4 + digestSz);

    packet.pos = 0;
    XMEMSET(&sigOut, 0, sizeof(sigOut));
    TPM2_Packet_ParseSignature(&packet, &sigOut);
    AssertIntEQ(sigOut.sigAlg, TPM_ALG_HMAC);
    AssertIntEQ(sigOut.signature.hmac.hashAlg, TPM_ALG_SHA256);
    AssertIntEQ(XMEMCMP(sigOut.signature.hmac.digest.H, hmacDigest,
        digestSz), 0);

    printf("Test TPM Wrapper: %-40s Passed\n",
        "Signature RSASSA/RSAPSS/HMAC serialize:");
}

static void test_TPM2_Public_RsaEcc_Roundtrip(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc, sz;
    byte buf[sizeof(TPM2B_PUBLIC)];
    TPM2B_PUBLIC pubIn, pubOut;
    const byte uniqueBytes[8] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22
    };

    /* RSA with AES-128-CFB symmetric wrapper (exercises the AES mode field)
     * and an RSASSA-SHA256 scheme */
    XMEMSET(&pubIn, 0, sizeof(pubIn));
    pubIn.publicArea.type = TPM_ALG_RSA;
    pubIn.publicArea.nameAlg = TPM_ALG_SHA256;
    pubIn.publicArea.objectAttributes = TPMA_OBJECT_sign;
    pubIn.publicArea.parameters.rsaDetail.symmetric.algorithm = TPM_ALG_AES;
    pubIn.publicArea.parameters.rsaDetail.symmetric.keyBits.aes = 128;
    pubIn.publicArea.parameters.rsaDetail.symmetric.mode.aes = TPM_ALG_CFB;
    pubIn.publicArea.parameters.rsaDetail.scheme.scheme = TPM_ALG_RSASSA;
    pubIn.publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg =
        TPM_ALG_SHA256;
    pubIn.publicArea.parameters.rsaDetail.keyBits = 2048;
    pubIn.publicArea.parameters.rsaDetail.exponent = 0x10001;
    pubIn.publicArea.unique.rsa.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.rsa.buffer, uniqueBytes,
        sizeof(uniqueBytes));

    XMEMSET(buf, 0, sizeof(buf));
    sz = 0;
    rc = TPM2_AppendPublic(buf, (word32)sizeof(buf), &sz, &pubIn);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntGT(sz, 0);

    XMEMSET(&pubOut, 0, sizeof(pubOut));
    rc = TPM2_ParsePublic(&pubOut, buf, (word32)sz, &sz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pubOut.publicArea.type, TPM_ALG_RSA);
    AssertIntEQ(pubOut.publicArea.nameAlg, TPM_ALG_SHA256);
    AssertIntEQ(pubOut.publicArea.parameters.rsaDetail.symmetric.algorithm,
        TPM_ALG_AES);
    AssertIntEQ(pubOut.publicArea.parameters.rsaDetail.symmetric.keyBits.aes,
        128);
    AssertIntEQ(pubOut.publicArea.parameters.rsaDetail.symmetric.mode.aes,
        TPM_ALG_CFB);
    AssertIntEQ(pubOut.publicArea.parameters.rsaDetail.scheme.scheme,
        TPM_ALG_RSASSA);
    AssertIntEQ(
        pubOut.publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg,
        TPM_ALG_SHA256);
    AssertIntEQ(pubOut.publicArea.parameters.rsaDetail.keyBits, 2048);
    AssertIntEQ((int)pubOut.publicArea.parameters.rsaDetail.exponent, 0x10001);
    AssertIntEQ(pubOut.publicArea.unique.rsa.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.rsa.buffer, uniqueBytes,
        sizeof(uniqueBytes)), 0);

    /* ECC P-256 with ECDSA-SHA256 scheme and NULL symmetric/kdf */
    XMEMSET(&pubIn, 0, sizeof(pubIn));
    pubIn.publicArea.type = TPM_ALG_ECC;
    pubIn.publicArea.nameAlg = TPM_ALG_SHA256;
    pubIn.publicArea.objectAttributes = TPMA_OBJECT_sign;
    pubIn.publicArea.parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
    pubIn.publicArea.parameters.eccDetail.scheme.scheme = TPM_ALG_ECDSA;
    pubIn.publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg =
        TPM_ALG_SHA256;
    pubIn.publicArea.parameters.eccDetail.curveID = TPM_ECC_NIST_P256;
    pubIn.publicArea.parameters.eccDetail.kdf.scheme = TPM_ALG_NULL;
    pubIn.publicArea.unique.ecc.x.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.ecc.x.buffer, uniqueBytes,
        sizeof(uniqueBytes));
    pubIn.publicArea.unique.ecc.y.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.ecc.y.buffer, uniqueBytes,
        sizeof(uniqueBytes));

    XMEMSET(buf, 0, sizeof(buf));
    sz = 0;
    rc = TPM2_AppendPublic(buf, (word32)sizeof(buf), &sz, &pubIn);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(&pubOut, 0, sizeof(pubOut));
    rc = TPM2_ParsePublic(&pubOut, buf, (word32)sz, &sz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pubOut.publicArea.type, TPM_ALG_ECC);
    AssertIntEQ(pubOut.publicArea.parameters.eccDetail.symmetric.algorithm,
        TPM_ALG_NULL);
    AssertIntEQ(pubOut.publicArea.parameters.eccDetail.scheme.scheme,
        TPM_ALG_ECDSA);
    AssertIntEQ(
        pubOut.publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg,
        TPM_ALG_SHA256);
    AssertIntEQ(pubOut.publicArea.parameters.eccDetail.curveID,
        TPM_ECC_NIST_P256);
    AssertIntEQ(pubOut.publicArea.parameters.eccDetail.kdf.scheme,
        TPM_ALG_NULL);
    AssertIntEQ(pubOut.publicArea.unique.ecc.x.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.ecc.x.buffer, uniqueBytes,
        sizeof(uniqueBytes)), 0);
    AssertIntEQ(pubOut.publicArea.unique.ecc.y.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.ecc.y.buffer, uniqueBytes,
        sizeof(uniqueBytes)), 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "Public RSA/ECC roundtrip:");
#endif
}

static void test_TPM2_Public_KeyedHashSym_Roundtrip(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT)
    int rc, sz;
    byte buf[sizeof(TPM2B_PUBLIC)];
    TPM2B_PUBLIC pubIn, pubOut;
    const byte uniqueBytes[8] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22
    };

    /* KEYEDHASH (the seal/unseal object type) with an HMAC-SHA256 scheme */
    XMEMSET(&pubIn, 0, sizeof(pubIn));
    pubIn.publicArea.type = TPM_ALG_KEYEDHASH;
    pubIn.publicArea.nameAlg = TPM_ALG_SHA256;
    pubIn.publicArea.objectAttributes = TPMA_OBJECT_sign;
    pubIn.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM_ALG_HMAC;
    pubIn.publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg =
        TPM_ALG_SHA256;
    pubIn.publicArea.unique.keyedHash.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.keyedHash.buffer, uniqueBytes,
        sizeof(uniqueBytes));

    XMEMSET(buf, 0, sizeof(buf));
    sz = 0;
    rc = TPM2_AppendPublic(buf, (word32)sizeof(buf), &sz, &pubIn);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntGT(sz, 0);

    XMEMSET(&pubOut, 0, sizeof(pubOut));
    rc = TPM2_ParsePublic(&pubOut, buf, (word32)sz, &sz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pubOut.publicArea.type, TPM_ALG_KEYEDHASH);
    AssertIntEQ(pubOut.publicArea.nameAlg, TPM_ALG_SHA256);
    AssertIntEQ(pubOut.publicArea.parameters.keyedHashDetail.scheme.scheme,
        TPM_ALG_HMAC);
    AssertIntEQ(pubOut.publicArea.parameters.keyedHashDetail.scheme.details.hmac
        .hashAlg, TPM_ALG_SHA256);
    AssertIntEQ(pubOut.publicArea.unique.keyedHash.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.keyedHash.buffer, uniqueBytes,
        sizeof(uniqueBytes)), 0);

    /* SYMCIPHER with an AES-128-CFB key definition */
    XMEMSET(&pubIn, 0, sizeof(pubIn));
    pubIn.publicArea.type = TPM_ALG_SYMCIPHER;
    pubIn.publicArea.nameAlg = TPM_ALG_SHA256;
    pubIn.publicArea.objectAttributes =
        (TPMA_OBJECT_sign | TPMA_OBJECT_decrypt);
    pubIn.publicArea.parameters.symDetail.sym.algorithm = TPM_ALG_AES;
    pubIn.publicArea.parameters.symDetail.sym.keyBits.aes = 128;
    pubIn.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_CFB;
    pubIn.publicArea.unique.sym.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.sym.buffer, uniqueBytes,
        sizeof(uniqueBytes));

    XMEMSET(buf, 0, sizeof(buf));
    sz = 0;
    rc = TPM2_AppendPublic(buf, (word32)sizeof(buf), &sz, &pubIn);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(&pubOut, 0, sizeof(pubOut));
    rc = TPM2_ParsePublic(&pubOut, buf, (word32)sz, &sz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pubOut.publicArea.type, TPM_ALG_SYMCIPHER);
    AssertIntEQ(pubOut.publicArea.parameters.symDetail.sym.algorithm,
        TPM_ALG_AES);
    AssertIntEQ(pubOut.publicArea.parameters.symDetail.sym.keyBits.aes, 128);
    AssertIntEQ(pubOut.publicArea.parameters.symDetail.sym.mode.aes,
        TPM_ALG_CFB);
    AssertIntEQ(pubOut.publicArea.unique.sym.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.sym.buffer, uniqueBytes,
        sizeof(uniqueBytes)), 0);

    printf("Test TPM Wrapper: %-40s Passed\n",
        "Public KEYEDHASH/SYMCIPHER roundtrip:");
#endif
}

#ifdef WOLFTPM_PQC
/* Round-trip the v1.85 PQC arms of TPMT_SIGNATURE through the packet
 * marshaler. Pure ML-DSA (Table 217 mldsa arm) is bare TPM2B + bytes —
 * no hash field. Hash-ML-DSA prefixes a hashAlg before the TPM2B. The
 * tests pin the on-wire byte counts to catch any future drift. */
static void test_TPM2_Signature_PQC_Serialize(void)
{
    TPM2_Packet packet;
    byte buf[256];
    TPMT_SIGNATURE sigIn, sigOut;
    const byte sigBytes[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
    };

    /* Pure ML-DSA: sigAlg(2) + sigSz(2) + sig(16) = 20 bytes. */
    XMEMSET(&sigIn, 0, sizeof(sigIn));
    sigIn.sigAlg = TPM_ALG_MLDSA;
    sigIn.signature.mldsa.size = sizeof(sigBytes);
    XMEMCPY(sigIn.signature.mldsa.buffer, sigBytes, sizeof(sigBytes));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSignature(&packet, &sigIn);
    AssertIntEQ(packet.pos, 2 + 2 + (int)sizeof(sigBytes));

    packet.pos = 0;
    XMEMSET(&sigOut, 0, sizeof(sigOut));
    TPM2_Packet_ParseSignature(&packet, &sigOut);
    AssertIntEQ(sigOut.sigAlg, TPM_ALG_MLDSA);
    AssertIntEQ(sigOut.signature.mldsa.size, sizeof(sigBytes));
    AssertIntEQ(XMEMCMP(sigOut.signature.mldsa.buffer,
        sigBytes, sizeof(sigBytes)), 0);

    /* Hash-ML-DSA: sigAlg(2) + hash(2) + sigSz(2) + sig(16) = 22 bytes. */
    XMEMSET(&sigIn, 0, sizeof(sigIn));
    sigIn.sigAlg = TPM_ALG_HASH_MLDSA;
    sigIn.signature.hash_mldsa.hash = TPM_ALG_SHA256;
    sigIn.signature.hash_mldsa.signature.size = sizeof(sigBytes);
    XMEMCPY(sigIn.signature.hash_mldsa.signature.buffer,
        sigBytes, sizeof(sigBytes));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSignature(&packet, &sigIn);
    AssertIntEQ(packet.pos, 2 + 2 + 2 + (int)sizeof(sigBytes));

    packet.pos = 0;
    XMEMSET(&sigOut, 0, sizeof(sigOut));
    TPM2_Packet_ParseSignature(&packet, &sigOut);
    AssertIntEQ(sigOut.sigAlg, TPM_ALG_HASH_MLDSA);
    AssertIntEQ(sigOut.signature.hash_mldsa.hash, TPM_ALG_SHA256);
    AssertIntEQ(sigOut.signature.hash_mldsa.signature.size, sizeof(sigBytes));
    AssertIntEQ(XMEMCMP(sigOut.signature.hash_mldsa.signature.buffer,
        sigBytes, sizeof(sigBytes)), 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "Signature PQC serialize:");
}

/* Round-trip the v1.85 PQC arms of TPM2B_PUBLIC through the
 * TPM2_AppendPublic / TPM2_ParsePublic public marshalers. ML-DSA +
 * Hash-ML-DSA share the unique.mldsa arm (Part 2 Table 225 note);
 * ML-KEM has its own unique.mlkem arm. Verifies every round-tripped
 * field for the three key types. */
static void test_TPM2_Public_PQC_Roundtrip(void)
{
    int rc, sz;
    /* TPM2_AppendPublic requires the scratch buffer to hold a full
     * TPM2B_PUBLIC; the v1.85 struct grows to fit the largest PQC public
     * key (MLDSA-87 = 2592 bytes). */
    byte buf[sizeof(TPM2B_PUBLIC)];
    TPM2B_PUBLIC pubIn, pubOut;
    const byte uniqueBytes[8] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22
    };

    /* ML-DSA-65 */
    XMEMSET(&pubIn, 0, sizeof(pubIn));
    pubIn.publicArea.type = TPM_ALG_MLDSA;
    pubIn.publicArea.nameAlg = TPM_ALG_SHA256;
    pubIn.publicArea.objectAttributes = TPMA_OBJECT_sign;
    pubIn.publicArea.parameters.mldsaDetail.parameterSet = TPM_MLDSA_65;
    pubIn.publicArea.parameters.mldsaDetail.allowExternalMu = NO;
    pubIn.publicArea.unique.mldsa.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.mldsa.buffer,
        uniqueBytes, sizeof(uniqueBytes));

    XMEMSET(buf, 0, sizeof(buf));
    sz = 0;
    rc = TPM2_AppendPublic(buf, (word32)sizeof(buf), &sz, &pubIn);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntGT(sz, 0);

    XMEMSET(&pubOut, 0, sizeof(pubOut));
    rc = TPM2_ParsePublic(&pubOut, buf, (word32)sz, &sz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pubOut.publicArea.type, TPM_ALG_MLDSA);
    AssertIntEQ(pubOut.publicArea.nameAlg, TPM_ALG_SHA256);
    AssertIntEQ(pubOut.publicArea.parameters.mldsaDetail.parameterSet,
        TPM_MLDSA_65);
    AssertIntEQ(pubOut.publicArea.parameters.mldsaDetail.allowExternalMu, NO);
    AssertIntEQ(pubOut.publicArea.unique.mldsa.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.mldsa.buffer,
        uniqueBytes, sizeof(uniqueBytes)), 0);

    /* Hash-ML-DSA-65 with SHA-256 — shared unique.mldsa arm. */
    XMEMSET(&pubIn, 0, sizeof(pubIn));
    pubIn.publicArea.type = TPM_ALG_HASH_MLDSA;
    pubIn.publicArea.nameAlg = TPM_ALG_SHA256;
    pubIn.publicArea.objectAttributes = TPMA_OBJECT_sign;
    pubIn.publicArea.parameters.hash_mldsaDetail.parameterSet = TPM_MLDSA_65;
    pubIn.publicArea.parameters.hash_mldsaDetail.hashAlg = TPM_ALG_SHA256;
    pubIn.publicArea.unique.mldsa.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.mldsa.buffer,
        uniqueBytes, sizeof(uniqueBytes));

    XMEMSET(buf, 0, sizeof(buf));
    sz = 0;
    rc = TPM2_AppendPublic(buf, (word32)sizeof(buf), &sz, &pubIn);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(&pubOut, 0, sizeof(pubOut));
    rc = TPM2_ParsePublic(&pubOut, buf, (word32)sz, &sz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pubOut.publicArea.type, TPM_ALG_HASH_MLDSA);
    AssertIntEQ(pubOut.publicArea.parameters.hash_mldsaDetail.parameterSet,
        TPM_MLDSA_65);
    AssertIntEQ(pubOut.publicArea.parameters.hash_mldsaDetail.hashAlg,
        TPM_ALG_SHA256);
    AssertIntEQ(pubOut.publicArea.unique.mldsa.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.mldsa.buffer,
        uniqueBytes, sizeof(uniqueBytes)), 0);

    /* ML-KEM-768 — unique.mlkem arm. */
    XMEMSET(&pubIn, 0, sizeof(pubIn));
    pubIn.publicArea.type = TPM_ALG_MLKEM;
    pubIn.publicArea.nameAlg = TPM_ALG_SHA256;
    pubIn.publicArea.objectAttributes = TPMA_OBJECT_decrypt;
    pubIn.publicArea.parameters.mlkemDetail.parameterSet = TPM_MLKEM_768;
    pubIn.publicArea.parameters.mlkemDetail.symmetric.algorithm = TPM_ALG_NULL;
    pubIn.publicArea.unique.mlkem.size = sizeof(uniqueBytes);
    XMEMCPY(pubIn.publicArea.unique.mlkem.buffer,
        uniqueBytes, sizeof(uniqueBytes));

    XMEMSET(buf, 0, sizeof(buf));
    sz = 0;
    rc = TPM2_AppendPublic(buf, (word32)sizeof(buf), &sz, &pubIn);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    XMEMSET(&pubOut, 0, sizeof(pubOut));
    rc = TPM2_ParsePublic(&pubOut, buf, (word32)sz, &sz);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(pubOut.publicArea.type, TPM_ALG_MLKEM);
    AssertIntEQ(pubOut.publicArea.parameters.mlkemDetail.parameterSet,
        TPM_MLKEM_768);
    AssertIntEQ(pubOut.publicArea.unique.mlkem.size, sizeof(uniqueBytes));
    AssertIntEQ(XMEMCMP(pubOut.publicArea.unique.mlkem.buffer,
        uniqueBytes, sizeof(uniqueBytes)), 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "Public PQC roundtrip:");
}
#endif /* WOLFTPM_PQC */

static void test_TPM2_Sensitive_Roundtrip(void)
{
    TPM2_Packet packet;
    byte buf[512];
    TPM2B_SENSITIVE sensIn, sensOut;
    const byte authBuf[4] = {0x01, 0x02, 0x03, 0x04};
    const byte seedBuf[8] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11};
    const byte rsaPriv[16] = {
        0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc
    };

    /* RSA sensitive roundtrip */
    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_RSA;
    sensIn.sensitiveArea.authValue.size = sizeof(authBuf);
    XMEMCPY(sensIn.sensitiveArea.authValue.buffer, authBuf, sizeof(authBuf));
    sensIn.sensitiveArea.seedValue.size = sizeof(seedBuf);
    XMEMCPY(sensIn.sensitiveArea.seedValue.buffer, seedBuf, sizeof(seedBuf));
    sensIn.sensitiveArea.sensitive.rsa.size = sizeof(rsaPriv);
    XMEMCPY(sensIn.sensitiveArea.sensitive.rsa.buffer, rsaPriv,
        sizeof(rsaPriv));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_RSA);
    AssertIntEQ(sensOut.sensitiveArea.authValue.size, sizeof(authBuf));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.authValue.buffer,
        authBuf, sizeof(authBuf)), 0);
    AssertIntEQ(sensOut.sensitiveArea.seedValue.size, sizeof(seedBuf));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.seedValue.buffer,
        seedBuf, sizeof(seedBuf)), 0);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.rsa.size, sizeof(rsaPriv));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.rsa.buffer,
        rsaPriv, sizeof(rsaPriv)), 0);

    /* ECC sensitive roundtrip */
    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_ECC;
    sensIn.sensitiveArea.sensitive.ecc.size = sizeof(rsaPriv);
    XMEMCPY(sensIn.sensitiveArea.sensitive.ecc.buffer, rsaPriv,
        sizeof(rsaPriv));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_ECC);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.ecc.size, sizeof(rsaPriv));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.ecc.buffer,
        rsaPriv, sizeof(rsaPriv)), 0);

    /* KEYEDHASH sensitive roundtrip */
    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_KEYEDHASH;
    sensIn.sensitiveArea.sensitive.bits.size = sizeof(rsaPriv);
    XMEMCPY(sensIn.sensitiveArea.sensitive.bits.buffer, rsaPriv,
        sizeof(rsaPriv));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_KEYEDHASH);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.bits.size, sizeof(rsaPriv));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.bits.buffer,
        rsaPriv, sizeof(rsaPriv)), 0);

    /* SYMCIPHER sensitive roundtrip */
    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_SYMCIPHER;
    sensIn.sensitiveArea.sensitive.sym.size = sizeof(rsaPriv);
    XMEMCPY(sensIn.sensitiveArea.sensitive.sym.buffer, rsaPriv,
        sizeof(rsaPriv));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_SYMCIPHER);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.sym.size, sizeof(rsaPriv));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.sym.buffer,
        rsaPriv, sizeof(rsaPriv)), 0);

#ifdef WOLFTPM_PQC
    /* ML-DSA sensitive roundtrip — regression for missing PQC arm in
     * TPM2_Packet_ParseSensitive (would silently drop the private bytes
     * before the parse-side fix). */
    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_MLDSA;
    sensIn.sensitiveArea.sensitive.mldsa.size = sizeof(rsaPriv);
    XMEMCPY(sensIn.sensitiveArea.sensitive.mldsa.buffer, rsaPriv,
        sizeof(rsaPriv));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_MLDSA);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.mldsa.size, sizeof(rsaPriv));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.mldsa.buffer,
        rsaPriv, sizeof(rsaPriv)), 0);

    /* HASH_MLDSA shares the .mldsa arm on the wire (TPM2B_PRIVATE_VENDOR_SPECIFIC
     * bounded by MAX_MLDSA_KEY_BYTES) — sensitiveType differs, layout matches. */
    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_HASH_MLDSA;
    sensIn.sensitiveArea.sensitive.mldsa.size = sizeof(rsaPriv);
    XMEMCPY(sensIn.sensitiveArea.sensitive.mldsa.buffer, rsaPriv,
        sizeof(rsaPriv));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_HASH_MLDSA);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.mldsa.size, sizeof(rsaPriv));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.mldsa.buffer,
        rsaPriv, sizeof(rsaPriv)), 0);

    /* ML-KEM sensitive roundtrip. */
    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_MLKEM;
    sensIn.sensitiveArea.sensitive.mlkem.size = sizeof(rsaPriv);
    XMEMCPY(sensIn.sensitiveArea.sensitive.mlkem.buffer, rsaPriv,
        sizeof(rsaPriv));

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_MLKEM);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.mlkem.size, sizeof(rsaPriv));
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.mlkem.buffer,
        rsaPriv, sizeof(rsaPriv)), 0);
#endif /* WOLFTPM_PQC */

    printf("Test TPM Wrapper: %-40s Passed\n", "Sensitive roundtrip:");
}

#ifdef WOLFTPM_SPDM
/* Pin the rxBuf bound in the SPDM I/O callbacks: a response larger than the
 * caller buffer must be rejected even when it fits the local I/O buffer. */
static void test_wolfTPM2_SPDM_ValidateRspSz(void)
{
    word32 ioBufSz = MAX_RESPONSE_SIZE;
    word32 rxSz = 256;

    AssertIntEQ(wolfTPM2_SPDM_ValidateRspSz(rxSz, rxSz, ioBufSz), 0);
    AssertIntEQ(wolfTPM2_SPDM_ValidateRspSz(rxSz + 1, rxSz, ioBufSz), -1);
    AssertIntEQ(wolfTPM2_SPDM_ValidateRspSz(ioBufSz + 1, ioBufSz, ioBufSz), -1);

    printf("Test TPM2:        %-40s Passed\n", "SPDM ValidateRspSz:");
}
#endif /* WOLFTPM_SPDM */

/* Pin the TIS response-size bounds so a mutation dropping the buffer-bound or
 * the MAX_RESPONSE_SIZE term is caught. */
static void test_TPM2_TIS_ValidateRspSz(void)
{
    int packetSize = 1024;

    AssertIntEQ(TPM2_TIS_ValidateRspSz(TPM2_HEADER_SIZE, packetSize),
        TPM_RC_SUCCESS);
    AssertIntEQ(TPM2_TIS_ValidateRspSz(packetSize, packetSize),
        TPM_RC_SUCCESS);

    AssertIntEQ(TPM2_TIS_ValidateRspSz(packetSize + 1, packetSize),
        TPM_RC_FAILURE);
    AssertIntEQ(TPM2_TIS_ValidateRspSz(MAX_RESPONSE_SIZE, MAX_RESPONSE_SIZE),
        TPM_RC_SUCCESS);
    AssertIntEQ(TPM2_TIS_ValidateRspSz(MAX_RESPONSE_SIZE + 1,
        MAX_RESPONSE_SIZE), TPM_RC_FAILURE);
    AssertIntEQ(TPM2_TIS_ValidateRspSz(TPM2_HEADER_SIZE - 1, packetSize),
        TPM_RC_FAILURE);
    AssertIntEQ(TPM2_TIS_ValidateRspSz(-1, packetSize),
        TPM_RC_FAILURE);

    printf("Test TPM2:        %-40s Passed\n", "TIS ValidateRspSz:");
}

/* A zero-size TPM2B_PUBLIC must clear publicArea so stale fields from a reused
 * struct cannot survive a parse. */
static void test_TPM2_ParsePublic_EmptyClears(void)
{
    TPM2_Packet packet;
    byte buf[8];
    TPM2B_PUBLIC pub;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_RSA;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.objectAttributes = 0xFFFFFFFFUL;

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_ParsePublic(&packet, &pub);

    AssertIntEQ(pub.size, 0);
    AssertIntEQ(pub.publicArea.type, 0);
    AssertIntEQ(pub.publicArea.nameAlg, 0);
    AssertIntEQ(pub.publicArea.objectAttributes, 0);

    printf("Test TPM2:        %-40s Passed\n", "ParsePublic empty clears:");
}

/* An oversized inner size on a classic arm must be clamped to the arm buffer
 * size, matching the PQC arms, so AppendBytes does not over-read the source.
 * Each arm has its own buffer member so all four are exercised. */
static void test_TPM2_AppendSensitive_Clamp(void)
{
    TPM2_Packet packet;
    byte buf[1024];
    TPM2B_SENSITIVE sens;
    word16 rsaCap, eccCap, bitsCap, symCap;

    rsaCap = (word16)sizeof(sens.sensitiveArea.sensitive.rsa.buffer);
    eccCap = (word16)sizeof(sens.sensitiveArea.sensitive.ecc.buffer);
    bitsCap = (word16)sizeof(sens.sensitiveArea.sensitive.bits.buffer);
    symCap = (word16)sizeof(sens.sensitiveArea.sensitive.sym.buffer);

    XMEMSET(&sens, 0, sizeof(sens));
    sens.sensitiveArea.sensitiveType = TPM_ALG_RSA;
    sens.sensitiveArea.sensitive.rsa.size = rsaCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendSensitive(&packet, &sens);
    AssertIntEQ(sens.sensitiveArea.sensitive.rsa.size, rsaCap);

    XMEMSET(&sens, 0, sizeof(sens));
    sens.sensitiveArea.sensitiveType = TPM_ALG_ECC;
    sens.sensitiveArea.sensitive.ecc.size = eccCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendSensitive(&packet, &sens);
    AssertIntEQ(sens.sensitiveArea.sensitive.ecc.size, eccCap);

    XMEMSET(&sens, 0, sizeof(sens));
    sens.sensitiveArea.sensitiveType = TPM_ALG_KEYEDHASH;
    sens.sensitiveArea.sensitive.bits.size = bitsCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendSensitive(&packet, &sens);
    AssertIntEQ(sens.sensitiveArea.sensitive.bits.size, bitsCap);

    XMEMSET(&sens, 0, sizeof(sens));
    sens.sensitiveArea.sensitiveType = TPM_ALG_SYMCIPHER;
    sens.sensitiveArea.sensitive.sym.size = symCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendSensitive(&packet, &sens);
    AssertIntEQ(sens.sensitiveArea.sensitive.sym.size, symCap);

    printf("Test TPM2:        %-40s Passed\n", "AppendSensitive clamp:");
}

static void test_TPM2_AppendPublic_Clamp(void)
{
    TPM2_Packet packet;
    byte buf[sizeof(TPM2B_PUBLIC)];
    TPM2B_PUBLIC pub;
    word16 policyCap, rsaCap, eccCap, khCap, symCap;
#ifdef WOLFTPM_MLDSA
    word16 mldsaCap;
#endif
#ifdef WOLFTPM_MLKEM
    word16 mlkemCap;
#endif

    policyCap = (word16)sizeof(pub.publicArea.authPolicy.buffer);
    rsaCap = (word16)sizeof(pub.publicArea.unique.rsa.buffer);
    eccCap = (word16)sizeof(pub.publicArea.unique.ecc.x.buffer);
    khCap = (word16)sizeof(pub.publicArea.unique.keyedHash.buffer);
    symCap = (word16)sizeof(pub.publicArea.unique.sym.buffer);

    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_RSA;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.authPolicy.size = policyCap + 100;
    pub.publicArea.unique.rsa.size = rsaCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendPublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.authPolicy.size, policyCap);
    AssertIntEQ(pub.publicArea.unique.rsa.size, rsaCap);

    /* ECC point x/y sizes must clamp on append too */
    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_ECC;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.unique.ecc.x.size = eccCap + 100;
    pub.publicArea.unique.ecc.y.size = eccCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendPublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.unique.ecc.x.size, eccCap);
    AssertIntEQ(pub.publicArea.unique.ecc.y.size, eccCap);

    /* keyedHash unique size must clamp */
    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_KEYEDHASH;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.unique.keyedHash.size = khCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendPublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.unique.keyedHash.size, khCap);

    /* symcipher unique size must clamp */
    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_SYMCIPHER;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.unique.sym.size = symCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendPublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.unique.sym.size, symCap);

#ifdef WOLFTPM_MLDSA
    mldsaCap = (word16)sizeof(pub.publicArea.unique.mldsa.buffer);
    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_MLDSA;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.unique.mldsa.size = mldsaCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendPublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.unique.mldsa.size, mldsaCap);
#endif
#ifdef WOLFTPM_MLKEM
    mlkemCap = (word16)sizeof(pub.publicArea.unique.mlkem.buffer);
    XMEMSET(&pub, 0, sizeof(pub));
    pub.publicArea.type = TPM_ALG_MLKEM;
    pub.publicArea.nameAlg = TPM_ALG_SHA256;
    pub.publicArea.unique.mlkem.size = mlkemCap + 100;
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);
    TPM2_Packet_AppendPublic(&packet, &pub);
    AssertIntEQ(pub.publicArea.unique.mlkem.size, mlkemCap);
#endif

    printf("Test TPM2:        %-40s Passed\n", "AppendPublic clamp:");
}

/* Roundtrip a maximum-size inner payload (size == buffer capacity) so the
 * parse-side ParseU16Buf clamp branch is exercised with valid data. */
static void test_TPM2_Sensitive_MaxRoundtrip(void)
{
    TPM2_Packet packet;
    byte buf[1024];
    TPM2B_SENSITIVE sensIn, sensOut;
    word16 cap, i;

    XMEMSET(&sensIn, 0, sizeof(sensIn));
    sensIn.sensitiveArea.sensitiveType = TPM_ALG_RSA;
    cap = (word16)sizeof(sensIn.sensitiveArea.sensitive.rsa.buffer);
    sensIn.sensitiveArea.sensitive.rsa.size = cap;
    for (i = 0; i < cap; i++) {
        sensIn.sensitiveArea.sensitive.rsa.buffer[i] = (byte)(i & 0xFF);
    }

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = buf;
    packet.size = sizeof(buf);

    TPM2_Packet_AppendSensitive(&packet, &sensIn);

    packet.pos = 0;
    XMEMSET(&sensOut, 0, sizeof(sensOut));
    TPM2_Packet_ParseSensitive(&packet, &sensOut);

    AssertIntEQ(sensOut.sensitiveArea.sensitiveType, TPM_ALG_RSA);
    AssertIntEQ(sensOut.sensitiveArea.sensitive.rsa.size, cap);
    AssertIntEQ(XMEMCMP(sensOut.sensitiveArea.sensitive.rsa.buffer,
        sensIn.sensitiveArea.sensitive.rsa.buffer, cap), 0);

    printf("Test TPM2:        %-40s Passed\n", "Sensitive max roundtrip:");
}

static void test_KeySealTemplate(void)
{
    int rc;
    TPMT_PUBLIC tmpl;

    rc = wolfTPM2_GetKeyTemplate_KeySeal(&tmpl, TPM_ALG_SHA256);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Template must include userWithAuth so password-based unseal works */
    AssertIntNE(tmpl.objectAttributes & TPMA_OBJECT_userWithAuth, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "KeySealTemplate:");
}

/* Test boundary validation for seal size and keyed hash key size.
 * Uses zero-initialized dev intentionally — only testing argument validation,
 * not TPM operations. */
static void test_SealAndKeyedHash_Boundaries(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEYBLOB keyBlob;
    WOLFTPM2_KEY key;
    WOLFTPM2_HANDLE parent;
    TPMT_PUBLIC tmpl;
    byte data[MAX_SYM_DATA + 1];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&keyBlob, 0, sizeof(keyBlob));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&tmpl, 0, sizeof(tmpl));
    XMEMSET(data, 0xAA, sizeof(data));

    /* NULL arg checks */
    rc = wolfTPM2_CreateKeySeal_ex(NULL, &keyBlob, &parent, &tmpl,
        NULL, 0, TPM_ALG_NULL, NULL, 0, data, 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* sealSize = MAX_SYM_DATA+1 (129) must be rejected */
    rc = wolfTPM2_CreateKeySeal_ex(&dev, &keyBlob, &parent, &tmpl,
        NULL, 0, TPM_ALG_NULL, NULL, 0, data, MAX_SYM_DATA + 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* sealSize = -1 must be rejected */
    rc = wolfTPM2_CreateKeySeal_ex(&dev, &keyBlob, &parent, &tmpl,
        NULL, 0, TPM_ALG_NULL, NULL, 0, data, -1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* sealSize > 0 with NULL sealData must be rejected */
    rc = wolfTPM2_CreateKeySeal_ex(&dev, &keyBlob, &parent, &tmpl,
        NULL, 0, TPM_ALG_NULL, NULL, 0, NULL, 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* keySz = MAX_SYM_DATA+1 (129) must be rejected */
    rc = wolfTPM2_LoadKeyedHashKey(&dev, &key, &parent,
        TPM_ALG_SHA256, data, MAX_SYM_DATA + 1, NULL, 0);
    AssertIntEQ(rc, BUFFER_E);

    /* keySz = 0 must be rejected */
    rc = wolfTPM2_LoadKeyedHashKey(&dev, &key, &parent,
        TPM_ALG_SHA256, data, 0, NULL, 0);
    AssertIntEQ(rc, BUFFER_E);

    /* NULL keyBuf must be rejected */
    rc = wolfTPM2_LoadKeyedHashKey(&dev, &key, &parent,
        TPM_ALG_SHA256, NULL, MAX_SYM_DATA, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    printf("Test TPM Wrapper: %-40s Passed\n", "SealKeyedHash Boundary:");
}

static void test_GetAlgId(void)
{
#ifdef WOLFTPM_NO_STRINGS
    AssertIntEQ(TPM2_GetAlgId("SHA256"), TPM_ALG_ERROR);
    AssertStrEQ(TPM2_GetAlgName(TPM_ALG_SHA256), "Unknown");
    AssertStrEQ(TPM2_GetRCString(TPM_RC_SUCCESS), "Success");
    AssertStrEQ(TPM2_GetRCString(TPM_RC_FAILURE), "Error");
    AssertStrEQ(TPM2_GetRCString(BAD_FUNC_ARG), "Error");
#else
    AssertIntEQ(TPM2_GetAlgId("SHA256"), TPM_ALG_SHA256);
    AssertIntEQ(TPM2_GetAlgId("SHA3_256"), TPM_ALG_SHA3_256);
    AssertIntEQ(TPM2_GetAlgId("SHA3_384"), TPM_ALG_SHA3_384);
    AssertIntEQ(TPM2_GetAlgId("SHA3_512"), TPM_ALG_SHA3_512);
#ifdef WOLFTPM_PQC
    AssertIntEQ(TPM2_GetAlgId("ML-KEM"), TPM_ALG_MLKEM);
    AssertIntEQ(TPM2_GetAlgId("ML-DSA"), TPM_ALG_MLDSA);
    AssertIntEQ(TPM2_GetAlgId("HashML-DSA"), TPM_ALG_HASH_MLDSA);
#endif
    AssertIntEQ(TPM2_GetAlgId("not_a_real_alg"), TPM_ALG_ERROR);
#endif
}

static void test_wolfTPM2_CSR(void)
{
#if defined(WOLFTPM2_CERT_GEN) && !defined(WOLFTPM2_NO_HEAP) && \
    defined(WOLFTPM_CRYPTOCB)
    int rc;
    WOLFTPM2_CSR* csr = wolfTPM2_NewCSR();
    AssertNotNull(csr);

    /* invalid cases */
    rc = wolfTPM2_CSR_SetSubject(NULL, NULL, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_CSR_SetSubject(NULL, csr, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* valid, but empty DH strings */
    rc = wolfTPM2_CSR_SetSubject(NULL, csr, ""); /* test no slash */
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_CSR_SetSubject(NULL, csr, "/C=/CN="); /* test blank value */
    AssertIntEQ(rc, 0);

    /* valid string */
    rc = wolfTPM2_CSR_SetSubject(NULL, csr,
        "/C=US/ST=Oregon/L=Portland/SN=Test/O=wolfSSL"
        "/OU=RSA/CN=www.wolfssl.com/emailAddress=info@wolfssl.com");
    AssertIntEQ(rc, 0);

    wolfTPM2_FreeCSR(csr);

    printf("Test TPM Wrapper: %-40s %s\n", "CSR Subject:",
        rc == 0 ? "Passed" : "Failed");
#endif
}

/* Exercise hash cache growth with small updates and verify the digest. */
static void test_wolfTPM2_CryptoDevCb_HashCacheStream(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM_USE_SYMMETRIC) && \
    defined(WOLFSSL_HASH_FLAGS) && !defined(NO_SHA256)
    int rc;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    wc_Sha256 sha;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte digestSw[TPM_SHA256_DIGEST_SIZE];
    byte data[4096];
    word32 i, pos, chunk;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    for (i = 0; i < (word32)sizeof(data); i++) {
        data[i] = (byte)(i * 7 + 1);
    }

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb hash cache:");
        return;
    }

    tpmCtx.dev = &dev;
    tpmCtx.useSymmetricOnTPM = 1;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);

    /* Force repeated growth, then a greater-than-2x allocation. */
    rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
    AssertIntEQ(rc, 0);
    pos = 0;
    chunk = 1;
    while (pos < (word32)sizeof(data) - 2048) {
        if (chunk > (word32)sizeof(data) - 2048 - pos)
            chunk = (word32)sizeof(data) - 2048 - pos;
        rc = wc_Sha256Update(&sha, &data[pos], chunk);
        AssertIntEQ(rc, 0);
        pos += chunk;
        chunk = (chunk % 96) + 1;
    }
    rc = wc_Sha256Update(&sha, &data[pos], 2048);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digest);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&sha);

    rc = wc_InitSha256_ex(&sha, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digestSw);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&sha);

    AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);

    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb hash cache:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb hash cache:");
#endif
}

/* An update whose size wraps the cached total must be refused before the
 * copy into the cache. */
static void test_wolfTPM2_CryptoDevCb_HashCacheWrap(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM_USE_SYMMETRIC) && \
    defined(WOLFSSL_HASH_FLAGS) && !defined(NO_SHA256)
    int rc;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    wc_Sha256 sha;
    byte data[16];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(data, 0x11, sizeof(data));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "CryptoDevCb hash cache wrap:");
        return;
    }

    tpmCtx.dev = &dev;
    tpmCtx.useSymmetricOnTPM = 1;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);

    rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    /* 16 cached bytes plus this size wraps a word32 to 15 */
    rc = wc_Sha256Update(&sha, data, 0xFFFFFFFFU);
    AssertIntNE(rc, 0);
    wc_Sha256Free(&sha);

    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb hash cache wrap:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb hash cache wrap:");
#endif
}

/* The cached Final sends its last chunk in the sequence complete; check the
 * digest on both sides of each TPM buffer boundary. */
static void test_wolfTPM2_CryptoDevCb_HashCacheFinal(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM_USE_SYMMETRIC) && \
    defined(WOLFSSL_HASH_FLAGS) && !defined(NO_SHA256)
    int rc;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    wc_Sha256 sha;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte digestSw[TPM_SHA256_DIGEST_SIZE];
    byte data[(MAX_DIGEST_BUFFER * 2) + 1];
    const word32 sizes[] = {
        0, 1, MAX_DIGEST_BUFFER - 1, MAX_DIGEST_BUFFER, MAX_DIGEST_BUFFER + 1,
        MAX_DIGEST_BUFFER * 2, (MAX_DIGEST_BUFFER * 2) + 1
    };
    word32 i;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    for (i = 0; i < (word32)sizeof(data); i++) {
        data[i] = (byte)(i * 5 + 3);
    }

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "CryptoDevCb hash cache final:");
        return;
    }

    tpmCtx.dev = &dev;
    tpmCtx.useSymmetricOnTPM = 1;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);

    for (i = 0; i < (word32)(sizeof(sizes) / sizeof(sizes[0])); i++) {
        rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
        AssertIntEQ(rc, 0);
        if (sizes[i] > 0) {
            rc = wc_Sha256Update(&sha, data, sizes[i]);
            AssertIntEQ(rc, 0);
        }
        rc = wc_Sha256Final(&sha, digest);
        AssertIntEQ(rc, 0);
        wc_Sha256Free(&sha);

        rc = wc_InitSha256_ex(&sha, NULL, INVALID_DEVID);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Update(&sha, data, sizes[i]);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Final(&sha, digestSw);
        AssertIntEQ(rc, 0);
        wc_Sha256Free(&sha);

        AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);
    }

    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "CryptoDevCb hash cache final:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n",
        "CryptoDevCb hash cache final:");
#endif
}

/* A hash or HMAC freed without a Final must give back its TPM sequence, the
 * loaded HMAC key and the cache. A copy shares the context of its source, and
 * the context has to last until both are freed, in either order. */
static void test_wolfTPM2_CryptoDevCb_FreeNoFinal(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM_USE_SYMMETRIC) && \
    defined(WOLFSSL_HASH_FLAGS) && !defined(NO_SHA256) && \
    defined(WOLF_CRYPTO_CB_FREE) && defined(WOLF_CRYPTO_CB_COPY)
    int rc;
    int i;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    wc_Sha256 sha;
    wc_Sha256 copy;
    wc_Sha256* first;
    wc_Sha256* last;
#ifndef NO_SHA
    wc_Sha sha1;
#endif
/* wolfSSL reports the copy and the free of an Hmac from v5.9.4 */
#if !defined(NO_HMAC) && (!defined(NO_RSA) || defined(HAVE_ECC)) && \
    defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX >= 0x05009004
    #define TEST_CRYPTOCB_FREE_HMAC
#endif
#ifdef TEST_CRYPTOCB_FREE_HMAC
    WOLFTPM2_KEY srk;
    Hmac hmac;
    Hmac hmacCopy;
    Hmac* hmacFirst;
    Hmac* hmacLast;
    byte mac[TPM_SHA256_DIGEST_SIZE];
    byte macSw[TPM_SHA256_DIGEST_SIZE];
#if !defined(NO_RSA)
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#endif
#endif
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte digestSw[TPM_SHA256_DIGEST_SIZE];
    byte digestHalf[TPM_SHA256_DIGEST_SIZE];
    byte digestTwice[TPM_SHA256_DIGEST_SIZE];
    byte data[128];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    for (i = 0; i < (int)sizeof(data); i++) {
        data[i] = (byte)(i * 3 + 1);
    }

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb free:");
        return;
    }

    tpmCtx.dev = &dev;
    tpmCtx.useSymmetricOnTPM = 1;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);

    rc = wc_InitSha256_ex(&sha, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digestSw);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digestHalf);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digestTwice);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&sha);

    /* more sequences than any TPM holds at once */
    for (i = 0; i < 16; i++) {
        rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Update(&sha, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        wc_Sha256Free(&sha);
    }
#ifndef NO_SHA
    for (i = 0; i < 16; i++) {
        rc = wc_InitSha_ex(&sha1, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_ShaUpdate(&sha1, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        wc_ShaFree(&sha1);
    }
#endif

    /* the copy shares the sequence, which has to outlive it */
    rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Copy(&sha, &copy);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&copy);
    rc = wc_Sha256Update(&sha, &data[sizeof(data) / 2],
        (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digest);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&sha);
    AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);

    /* the same for a cached hash, then free the original without a Final */
    rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Copy(&sha, &copy);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&copy);
    rc = wc_Sha256Update(&sha, &data[sizeof(data) / 2],
        (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Copy(&sha, &copy);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&copy, digest);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&copy);
    AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);
    wc_Sha256Free(&sha);

    /* a copy taken before the first Update owns what it allocates */
    for (i = 0; i < 16; i++) {
        rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Copy(&sha, &copy);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Update(&copy, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        wc_Sha256Free(&copy);
        wc_Sha256Free(&sha);
    }
    for (i = 0; i < 2; i++) {
        rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        if (i == 1) {
            rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
            AssertIntEQ(rc, 0);
        }
        rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Copy(&sha, &copy);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Update(&copy, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Final(&copy, digest);
        AssertIntEQ(rc, 0);
        wc_Sha256Free(&copy);
        wc_Sha256Free(&sha);
        AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);
    }

    /* the source or the copy is freed first and the other one carries on,
     * with a TPM sequence and with cached data */
    for (i = 0; i < 16; i++) {
        first = (i & 1) ? &sha : &copy;
        last = (i & 1) ? &copy : &sha;
        rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        if (i & 2) {
            rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
            AssertIntEQ(rc, 0);
        }
        rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
        AssertIntEQ(rc, 0);
        rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Copy(&sha, &copy);
        AssertIntEQ(rc, 0);
        wc_Sha256Free(first);
        rc = wc_Sha256Update(last, &data[sizeof(data) / 2],
            (word32)sizeof(data) / 2);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Final(last, digest);
        AssertIntEQ(rc, 0);
        wc_Sha256Free(last);
        AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);
    }
    for (i = 0; i < 16; i++) {
        rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Update(&sha, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
        AssertIntEQ(rc, 0);
        rc = wc_Sha256Copy(&sha, &copy);
        AssertIntEQ(rc, 0);
        wc_Sha256Free((i & 1) ? &sha : &copy);
        wc_Sha256Free((i & 1) ? &copy : &sha);
    }

    /* cached data stops being shared when either object adds to it */
    rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Copy(&sha, &copy);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, &data[sizeof(data) / 2],
        (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&copy, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digest);
    AssertIntEQ(rc, 0);
    AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);
    rc = wc_Sha256Final(&copy, digest);
    AssertIntEQ(rc, 0);
    AssertIntEQ(XMEMCMP(digest, digestTwice, sizeof(digest)), 0);
    wc_Sha256Free(&copy);
    wc_Sha256Free(&sha);

    /* a TPM sequence has one transcript, which the first Final ends */
    rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Copy(&sha, &copy);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&copy, digest);
    AssertIntEQ(rc, 0);
    AssertIntEQ(XMEMCMP(digest, digestHalf, sizeof(digest)), 0);
    rc = wc_Sha256Update(&sha, &data[sizeof(data) / 2],
        (word32)sizeof(data) / 2);
    AssertIntNE(rc, 0);
    wc_Sha256Free(&copy);
    wc_Sha256Free(&sha);

#ifdef TEST_CRYPTOCB_FREE_HMAC
    rc = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
    AssertIntEQ(rc, 0);
    rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_HmacFinal(&hmac, macSw);
    AssertIntEQ(rc, 0);
    wc_HmacFree(&hmac);

    XMEMSET(&srk, 0, sizeof(srk));
    rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, NULL, 0);
    AssertIntEQ(rc, 0);
    tpmCtx.storageKey = &srk;
    for (i = 0; i < 8; i++) {
        rc = wc_HmacInit(&hmac, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
        AssertIntEQ(rc, 0);
        rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        wc_HmacFree(&hmac);
    }

    /* the source or the copy is freed first and the other one carries on */
    for (i = 0; i < 8; i++) {
        hmacFirst = (i & 1) ? &hmac : &hmacCopy;
        hmacLast = (i & 1) ? &hmacCopy : &hmac;
        rc = wc_HmacInit(&hmac, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
        AssertIntEQ(rc, 0);
        rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data) / 2);
        AssertIntEQ(rc, 0);
        rc = wc_HmacCopy(&hmac, &hmacCopy);
        AssertIntEQ(rc, 0);
        wc_HmacFree(hmacFirst);
        rc = wc_HmacUpdate(hmacLast, &data[sizeof(data) / 2],
            (word32)sizeof(data) / 2);
        AssertIntEQ(rc, 0);
        rc = wc_HmacFinal(hmacLast, mac);
        AssertIntEQ(rc, 0);
        wc_HmacFree(hmacLast);
        AssertIntEQ(XMEMCMP(mac, macSw, sizeof(mac)), 0);
    }
    for (i = 0; i < 8; i++) {
        rc = wc_HmacInit(&hmac, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
        AssertIntEQ(rc, 0);
        rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        rc = wc_HmacCopy(&hmac, &hmacCopy);
        AssertIntEQ(rc, 0);
        wc_HmacFree((i & 1) ? &hmac : &hmacCopy);
        wc_HmacFree((i & 1) ? &hmacCopy : &hmac);
    }

    /* the first Final ends the sequence for both */
    rc = wc_HmacInit(&hmac, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
    AssertIntEQ(rc, 0);
    rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_HmacCopy(&hmac, &hmacCopy);
    AssertIntEQ(rc, 0);
    rc = wc_HmacFinal(&hmacCopy, mac);
    AssertIntEQ(rc, 0);
    AssertIntEQ(XMEMCMP(mac, macSw, sizeof(mac)), 0);
    rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
    AssertIntNE(rc, 0);
    wc_HmacFree(&hmacCopy);
    wc_HmacFree(&hmac);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
#endif

    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb free:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb free:");
#endif
}

/* wc_HmacFree runs a Final through the callback for an HMAC that had none, so
 * the TPM sequence and the loaded key are released with or without the
 * wolfCrypt free callback. */
static void test_wolfTPM2_CryptoDevCb_HmacFreeNoFinal(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM_USE_SYMMETRIC) && \
    !defined(NO_HMAC) && !defined(NO_SHA256) && \
    (!defined(NO_RSA) || defined(HAVE_ECC))
    int rc;
    int i;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    WOLFTPM2_KEY srk;
    Hmac hmac;
    byte mac[TPM_SHA256_DIGEST_SIZE];
    byte macSw[TPM_SHA256_DIGEST_SIZE];
    byte data[64];
#if !defined(NO_RSA)
    TPM_ALG_ID srkAlg = TPM_ALG_RSA;
#else
    TPM_ALG_ID srkAlg = TPM_ALG_ECC;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(&srk, 0, sizeof(srk));
    for (i = 0; i < (int)sizeof(data); i++) {
        data[i] = (byte)(i * 13 + 9);
    }

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb HMAC free:");
        return;
    }
    tpmCtx.dev = &dev;
    tpmCtx.useSymmetricOnTPM = 1;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_CreateSRK(&dev, &srk, srkAlg, NULL, 0);
    AssertIntEQ(rc, 0);
    tpmCtx.storageKey = &srk;

    rc = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
    AssertIntEQ(rc, 0);
    rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_HmacFinal(&hmac, macSw);
    AssertIntEQ(rc, 0);
    wc_HmacFree(&hmac);

    /* more sequences and loaded keys than any TPM holds at once */
    for (i = 0; i < 16; i++) {
        rc = wc_HmacInit(&hmac, NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
        AssertIntEQ(rc, 0);
        rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
        AssertIntEQ(rc, 0);
        wc_HmacFree(&hmac);
    }
    rc = wc_HmacInit(&hmac, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_HmacSetKey(&hmac, WC_SHA256, data, 32);
    AssertIntEQ(rc, 0);
    rc = wc_HmacUpdate(&hmac, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_HmacFinal(&hmac, mac);
    AssertIntEQ(rc, 0);
    wc_HmacFree(&hmac);
    AssertIntEQ(XMEMCMP(mac, macSw, sizeof(mac)), 0);

    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb HMAC free:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb HMAC free:");
#endif
}

#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM_USE_SYMMETRIC) && \
    defined(WOLFSSL_HASH_FLAGS) && !defined(NO_SHA256) && \
    defined(WOLF_CRYPTO_CB_FREE) && defined(WOLF_CRYPTO_CB_COPY) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
#define TEST_CRYPTOCB_COPY_FAIL
static wolfSSL_Malloc_cb gCopyFailMalloc;
static wolfSSL_Free_cb gCopyFailFree;
static int gCopyFailLive;
static int gCopyFailCount;
static int gCopyFailAt;

static void* test_copy_fail_malloc(size_t size)
{
    void* ptr;

    if (gCopyFailAt > 0 && ++gCopyFailCount == gCopyFailAt) {
        return NULL;
    }
    ptr = (gCopyFailMalloc != NULL) ? gCopyFailMalloc(size) : malloc(size);
    if (ptr != NULL) {
        gCopyFailLive++;
    }
    return ptr;
}

static void test_copy_fail_free(void* ptr)
{
    if (ptr != NULL) {
        gCopyFailLive--;
    }
    if (gCopyFailFree != NULL) {
        gCopyFailFree(ptr);
    }
    else {
        free(ptr);
    }
}
#endif

/* A copy that wolfCrypt fails part way must not keep a reference to the shared
 * context: the source's free still has to release it. With
 * WOLFSSL_SMALL_STACK_CACHE the copy allocates, so every allocation is failed
 * in turn. A copy of an object onto itself changes nothing. */
static void test_wolfTPM2_CryptoDevCb_CopyFail(void)
{
#ifdef TEST_CRYPTOCB_COPY_FAIL
    int rc;
    int i;
    int failAt;
    int live;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    wolfSSL_Realloc_cb oldRealloc;
    wc_Sha256 sha;
    wc_Sha256 copy;
#ifndef NO_SHA
    wc_Sha sha1;
    byte digest1[TPM_SHA_DIGEST_SIZE];
    byte digest1Sw[TPM_SHA_DIGEST_SIZE];
#endif
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte digestSw[TPM_SHA256_DIGEST_SIZE];
    byte data[128];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    for (i = 0; i < (int)sizeof(data); i++) {
        data[i] = (byte)(i * 11 + 7);
    }

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb copy fail:");
        return;
    }
    tpmCtx.dev = &dev;
    tpmCtx.useSymmetricOnTPM = 1;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);

    rc = wc_InitSha256_ex(&sha, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Update(&sha, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_Sha256Final(&sha, digestSw);
    AssertIntEQ(rc, 0);
    wc_Sha256Free(&sha);

    AssertIntEQ(wolfSSL_GetAllocators(&gCopyFailMalloc, &gCopyFailFree,
        &oldRealloc), 0);
    gCopyFailLive = 0;
    gCopyFailAt = 0;
    AssertIntEQ(wolfSSL_SetAllocators(test_copy_fail_malloc,
        test_copy_fail_free, oldRealloc), 0);

    /* with a TPM sequence and with cached data; more sequences than any TPM
     * holds at once */
    for (i = 0; i < 32; i++) {
        for (failAt = 1; ; failAt++) {
            live = gCopyFailLive;
            rc = wc_InitSha256_ex(&sha, NULL, tpmDevId);
            AssertIntEQ(rc, 0);
            if (i & 1) {
                rc = wc_Sha256SetFlags(&sha, WC_HASH_FLAG_WILLCOPY);
                AssertIntEQ(rc, 0);
            }
            rc = wc_Sha256Update(&sha, data, (word32)sizeof(data) / 2);
            AssertIntEQ(rc, 0);
            rc = wc_InitSha256_ex(&copy, NULL, INVALID_DEVID);
            AssertIntEQ(rc, 0);

            gCopyFailCount = 0;
            gCopyFailAt = failAt;
            rc = wc_Sha256Copy(&sha, &copy);
            gCopyFailAt = 0;
            if (rc == 0) {
                rc = wc_Sha256Update(&copy, &data[sizeof(data) / 2],
                    (word32)sizeof(data) / 2);
                AssertIntEQ(rc, 0);
                rc = wc_Sha256Final(&copy, digest);
                AssertIntEQ(rc, 0);
                AssertIntEQ(XMEMCMP(digest, digestSw, sizeof(digest)), 0);
            }
            else {
                AssertIntEQ(rc, MEMORY_E);
            }
            wc_Sha256Free(&copy);
            wc_Sha256Free(&sha);
            AssertIntEQ(gCopyFailLive, live);
            if (rc == 0) {
                break;
            }
        }
    #ifdef WOLFSSL_SMALL_STACK_CACHE
        AssertIntGT(failAt, 1);
    #endif
    }

    AssertIntEQ(wolfSSL_SetAllocators(gCopyFailMalloc, gCopyFailFree,
        oldRealloc), 0);

#ifndef NO_SHA
    rc = wc_InitSha_ex(&sha1, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_ShaUpdate(&sha1, data, (word32)sizeof(data));
    AssertIntEQ(rc, 0);
    rc = wc_ShaFinal(&sha1, digest1Sw);
    AssertIntEQ(rc, 0);
    wc_ShaFree(&sha1);

    rc = wc_InitSha_ex(&sha1, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ShaUpdate(&sha1, data, (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    /* newer wolfSSL refuses a self-copy; either way the hash must survive */
    rc = wc_ShaCopy(&sha1, &sha1);
    AssertTrue(rc == 0 || rc == BAD_FUNC_ARG);
    rc = wc_ShaUpdate(&sha1, &data[sizeof(data) / 2],
        (word32)sizeof(data) / 2);
    AssertIntEQ(rc, 0);
    rc = wc_ShaFinal(&sha1, digest1);
    AssertIntEQ(rc, 0);
    wc_ShaFree(&sha1);
    AssertIntEQ(XMEMCMP(digest1, digest1Sw, sizeof(digest1)), 0);
#endif

    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb copy fail:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb copy fail:");
#endif
}

static void test_wolfTPM2_CryptoDevCb_EccVerifyOversizedRS(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_VERIFY) && !defined(WC_NO_RNG) && (MAX_ECC_BYTES > 32)
    int rc;
    int i;
    int c, rLen, sLen;
    int verifyRes = 0;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    wc_CryptoInfo info;
    ecc_key key;
    byte digest[32];
    byte sig[128];
    word32 sigSz;

    XMEMSET(digest, 0x33, sizeof(digest));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    tpmCtx.dev = &dev;

    rc = wc_ecc_init(&key);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_make_key_ex(wolfTPM2_GetRng(&dev), 32, &key, ECC_SECP256R1);
    AssertIntEQ(rc, 0);

    /* c==0 drives the oversized-R guard, c==1 the oversized-S guard; both
     * exceed the P-256 key size and must fall back before the TPM key load */
    for (c = 0; c < 2; c++) {
        rLen = (c == 0) ? 40 : 32;
        sLen = (c == 0) ? 32 : 40;

        sigSz = 0;
        sig[sigSz++] = 0x30;
        sig[sigSz++] = (byte)(2 + rLen + 2 + sLen);
        sig[sigSz++] = 0x02;
        sig[sigSz++] = (byte)rLen;
        for (i = 0; i < rLen; i++)
            sig[sigSz++] = 0x11;
        sig[sigSz++] = 0x02;
        sig[sigSz++] = (byte)sLen;
        for (i = 0; i < sLen; i++)
            sig[sigSz++] = 0x22;

        XMEMSET(&info, 0, sizeof(info));
        info.algo_type = WC_ALGO_TYPE_PK;
        info.pk.type = WC_PK_TYPE_ECDSA_VERIFY;
        info.pk.eccverify.sig = sig;
        info.pk.eccverify.siglen = sigSz;
        info.pk.eccverify.hash = digest;
        info.pk.eccverify.hashlen = (word32)sizeof(digest);
        info.pk.eccverify.res = &verifyRes;
        info.pk.eccverify.key = &key;

        rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
        AssertIntEQ(rc, CRYPTOCB_UNAVAILABLE);
    }

    wc_ecc_free(&key);
    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb ECC oversized R/S:");
#endif
}

#define TEST_MLDSA_LONG_MSG_SZ (2 * MAX_DIGEST_BUFFER + 100)

static void test_wolfTPM2_CryptoDevCb_MlDsaSign(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM_MLDSA_SIGN)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY dummyKey;
    WOLFTPM2_KEY tpmKey;
    TPMT_PUBLIC pub;
    TpmCryptoDevCtx tpmCtx;
    wc_CryptoInfo info;
    byte msg[32];
    byte sig[64];
    byte signContext[4];
    word32 sigLen = (word32)sizeof(sig);
    byte* bigSig = NULL;
    word32 bigSigLen;
    byte* longMsg = NULL;
#ifdef WOLFTPM_MLDSA_VERIFY
    byte otherContext[4];
    TPM_HANDLE vSeq;
    TPMT_TK_VERIFIED vtk;
    word32 pos;
    word32 chunk;
#endif

    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(&dummyKey, 0, sizeof(dummyKey));
    XMEMSET(&tpmKey, 0, sizeof(tpmKey));
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(msg, 0x5A, sizeof(msg));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    tpmCtx.dev = &dev;

    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_PQC_SIG_SIGN;
    info.pk.pqc_sign.type = WC_PQC_SIG_TYPE_MLDSA;
    info.pk.pqc_sign.in = msg;
    info.pk.pqc_sign.inlen = (word32)sizeof(msg);
    info.pk.pqc_sign.out = sig;
    info.pk.pqc_sign.outlen = &sigLen;

    /* no key: fall back */
    tpmCtx.mldsaKey = NULL;
    rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
    AssertIntEQ(rc, CRYPTOCB_UNAVAILABLE);

    /* wrong PQC type: fall back */
    info.pk.pqc_sign.type = WC_PQC_SIG_TYPE_MLDSA + 1;
    tpmCtx.mldsaKey = &dummyKey;
    rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
    AssertIntEQ(rc, CRYPTOCB_UNAVAILABLE);

    /* With a TPM key set the private material is on-chip, so an unsupported
     * request must fail rather than yield to a software signer that has no
     * private key to use. */

    /* pre-hash: not pure ML-DSA */
    info.pk.pqc_sign.type = WC_PQC_SIG_TYPE_MLDSA;
    info.pk.pqc_sign.preHashType = WC_HASH_TYPE_SHA256;
    rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    info.pk.pqc_sign.preHashType = WC_HASH_TYPE_NONE;

    /* NULL outlen: reject before dereference */
    info.pk.pqc_sign.outlen = NULL;
    rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    info.pk.pqc_sign.outlen = &sigLen;

    /* happy path (needs v1.85 ML-DSA) */
    rc = wolfTPM2_GetKeyTemplate_MLDSA(&pub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA, TPM_MLDSA_65, 0);
    if (rc == 0) {
        rc = wolfTPM2_CreatePrimaryKey(&dev, &tpmKey, TPM_RH_OWNER, &pub,
            NULL, 0);
    }
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_MLDSA)) {
        /* TPM lacks ML-DSA: skip */
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "CryptoDevCb ML-DSA sign:");
    }
    else {
        AssertIntEQ(rc, 0);
        bigSig = (byte*)XMALLOC(WC_MLDSA_65_SIG_SIZE, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        AssertNotNull(bigSig);
        tpmCtx.mldsaKey = &tpmKey;
        info.pk.pqc_sign.type = WC_PQC_SIG_TYPE_MLDSA;
        info.pk.pqc_sign.out = bigSig;

        /* full buffer: signs, sets len */
        bigSigLen = (word32)WC_MLDSA_65_SIG_SIZE;
        info.pk.pqc_sign.outlen = &bigSigLen;
        rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
        AssertIntEQ(rc, 0);
        AssertIntEQ((int)bigSigLen, WC_MLDSA_65_SIG_SIZE);

        /* context passthrough: sig must verify under the same context */
        XMEMSET(signContext, 0x42, sizeof(signContext));
        bigSigLen = (word32)WC_MLDSA_65_SIG_SIZE;
        info.pk.pqc_sign.outlen = &bigSigLen;
        info.pk.pqc_sign.context = signContext;
        info.pk.pqc_sign.contextLen = (byte)sizeof(signContext);
        rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
        AssertIntEQ(rc, 0);
        AssertIntEQ((int)bigSigLen, WC_MLDSA_65_SIG_SIZE);
        info.pk.pqc_sign.context = NULL;
        info.pk.pqc_sign.contextLen = 0;

#ifdef WOLFTPM_MLDSA_VERIFY
        rc = wolfTPM2_VerifySequenceStart(&dev, &tpmKey, signContext,
            (int)sizeof(signContext), &vSeq);
        AssertIntEQ(rc, 0);
        rc = wolfTPM2_VerifySequenceUpdate(&dev, vSeq, msg, (int)sizeof(msg));
        AssertIntEQ(rc, 0);
        XMEMSET(&vtk, 0, sizeof(vtk));
        rc = wolfTPM2_VerifySequenceComplete(&dev, vSeq, &tpmKey,
            NULL, 0, bigSig, (int)bigSigLen, &vtk);
        AssertIntEQ(rc, 0);

        /* a different context must not verify the same signature */
        XMEMSET(otherContext, 0x24, sizeof(otherContext));
        rc = wolfTPM2_VerifySequenceStart(&dev, &tpmKey, otherContext,
            (int)sizeof(otherContext), &vSeq);
        AssertIntEQ(rc, 0);
        rc = wolfTPM2_VerifySequenceUpdate(&dev, vSeq, msg, (int)sizeof(msg));
        AssertIntEQ(rc, 0);
        XMEMSET(&vtk, 0, sizeof(vtk));
        rc = wolfTPM2_VerifySequenceComplete(&dev, vSeq, &tpmKey,
            NULL, 0, bigSig, (int)bigSigLen, &vtk);
        AssertIntNE(rc, 0);
#endif /* WOLFTPM_MLDSA_VERIFY */

        /* a message longer than one TPM buffer streams through the sequence */
        longMsg = (byte*)XMALLOC(TEST_MLDSA_LONG_MSG_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        AssertNotNull(longMsg);
        XMEMSET(longMsg, 0xA5, TEST_MLDSA_LONG_MSG_SZ);
        info.pk.pqc_sign.in = longMsg;
        info.pk.pqc_sign.inlen = TEST_MLDSA_LONG_MSG_SZ;
        bigSigLen = (word32)WC_MLDSA_65_SIG_SIZE;
        info.pk.pqc_sign.outlen = &bigSigLen;
        rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
        AssertIntEQ(rc, 0);
#ifdef WOLFTPM_MLDSA_VERIFY
        rc = wolfTPM2_VerifySequenceStart(&dev, &tpmKey, NULL, 0, &vSeq);
        AssertIntEQ(rc, 0);
        for (pos = 0; pos < TEST_MLDSA_LONG_MSG_SZ; pos += chunk) {
            chunk = TEST_MLDSA_LONG_MSG_SZ - pos;
            if (chunk > MAX_DIGEST_BUFFER)
                chunk = MAX_DIGEST_BUFFER;
            rc = wolfTPM2_VerifySequenceUpdate(&dev, vSeq, longMsg + pos,
                (int)chunk);
            AssertIntEQ(rc, 0);
        }
        XMEMSET(&vtk, 0, sizeof(vtk));
        rc = wolfTPM2_VerifySequenceComplete(&dev, vSeq, &tpmKey,
            NULL, 0, bigSig, (int)bigSigLen, &vtk);
        AssertIntEQ(rc, 0);
#endif /* WOLFTPM_MLDSA_VERIFY */
        info.pk.pqc_sign.in = msg;
        info.pk.pqc_sign.inlen = (word32)sizeof(msg);
        XFREE(longMsg, NULL, DYNAMIC_TYPE_TMP_BUFFER);

        /* small buffer: preserves the size-error contract, not WC_HW_E */
        bigSigLen = 16;
        info.pk.pqc_sign.outlen = &bigSigLen;
        rc = wolfTPM2_CryptoDevCb(INVALID_DEVID, &info, &tpmCtx);
        AssertIntEQ(rc, BUFFER_E);

        XFREE(bigSig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        wolfTPM2_UnloadHandle(&dev, &tpmKey.handle);
        printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb ML-DSA sign:");
    }

    wolfTPM2_Cleanup(&dev);
#endif
}

#define TEST_KEYID_ECC_HANDLE 0x81000220
#define TEST_KEYID_RSA_HANDLE 0x81000221
#define TEST_KEYID_MLDSA_HANDLE 0x81000222
#define TEST_KEYID_HASH_MLDSA_HANDLE 0x81000223
#define TEST_KEYID_HANDLE(id) (((TPM_HANDLE)(id)[0] << 24) | \
    ((TPM_HANDLE)(id)[1] << 16) | ((TPM_HANDLE)(id)[2] << 8) | \
    (TPM_HANDLE)(id)[3])

static void test_wolfTPM2_CryptoDevCb_KeyId(void)
{
/* FIPS wolfCrypt ignores the devId of a key, so a key id never reaches the
 * TPM */
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLF_PRIVATE_KEY_ID) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG) && \
    !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY persist;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    WC_RNG rng;
    ecc_key genKey;
    ecc_key idKey;
    ecc_key swKey;
    ecc_key curveKey;
    byte eccId[4] = { 0x81, 0x00, 0x02, 0x20 };
    byte pub[1 + 2 * MAX_ECC_BYTES];
    word32 pubSz = (word32)sizeof(pub);
    byte hash[TPM_SHA256_DIGEST_SIZE];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigSz = (word32)sizeof(sig);
    int verified = 0;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RsaKey rsaId;
    byte rsaSig[256];
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RsaKey rsaGen;
    byte rsaKeyId[4] = { 0x81, 0x00, 0x02, 0x21 };
    byte rsaOut[256];
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(hash, 0x5A, sizeof(hash));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb key id:");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
    AssertIntEQ(rc, 0);

    /* drop keys an earlier run left behind */
    XMEMSET(&persist, 0, sizeof(persist));
    if (wolfTPM2_ReadPublicKey(&dev, &persist, TEST_KEYID_ECC_HANDLE) == 0) {
        AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);
    }
    XMEMSET(&persist, 0, sizeof(persist));
    if (wolfTPM2_ReadPublicKey(&dev, &persist, TEST_KEYID_RSA_HANDLE) == 0) {
        AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);
    }

    tpmCtx.storageKey = &srk;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_InitRng(&rng);
    AssertIntEQ(rc, 0);

    /* keygen by id needs a storage key and leaves the handle free without */
    rc = wc_ecc_init_id(&genKey, eccId, (int)sizeof(eccId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    tpmCtx.storageKey = NULL;
    rc = wc_ecc_make_key_ex(&rng, 32, &genKey, ECC_SECP256R1);
    AssertIntEQ(rc, WC_HW_E);
    tpmCtx.storageKey = &srk;
    XMEMSET(&persist, 0, sizeof(persist));
    AssertIntNE(wolfTPM2_ReadPublicKey(&dev, &persist, TEST_KEYID_ECC_HANDLE),
        0);

    /* keygen under a handle id persists the key there */
    rc = wc_ecc_make_key_ex(&rng, 32, &genKey, ECC_SECP256R1);
    AssertIntEQ(rc, 0);
    AssertIntEQ(mp_iszero(wc_ecc_key_get_priv(&genKey)), 1);
    rc = wc_ecc_export_x963(&genKey, pub, &pubSz);
    AssertIntEQ(rc, 0);
    XMEMSET(&persist, 0, sizeof(persist));
    rc = wolfTPM2_ReadPublicKey(&dev, &persist, TEST_KEYID_ECC_HANDLE);
    AssertIntEQ(rc, 0);

    /* an occupied handle is not overwritten */
    rc = wc_ecc_init_id(&curveKey, eccId, (int)sizeof(eccId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_make_key_ex(&rng, 32, &curveKey, ECC_SECP256R1);
    AssertIntNE(rc, 0);
    wc_ecc_free(&curveKey);

    /* a key holding only the id signs with the TPM key */
    rc = wc_ecc_init_id(&idKey, eccId, (int)sizeof(eccId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &idKey);
    AssertIntEQ(rc, 0);

    rc = wc_ecc_init_ex(&swKey, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_import_x963_ex(pub, pubSz, &swKey, ECC_SECP256R1);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_verify_hash(sig, sigSz, hash, (word32)sizeof(hash), &verified,
        &swKey);
    AssertIntEQ(rc, 0);
    AssertIntEQ(verified, 1);

#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    /* a P-384 key whose id names the P-256 key is refused */
    rc = wc_ecc_init_id(&curveKey, eccId, (int)sizeof(eccId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_set_curve(&curveKey, 48, ECC_SECP384R1);
    AssertIntEQ(rc, 0);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &curveKey);
    AssertIntEQ(rc, WC_HW_E);
    wc_ecc_free(&curveKey);
#endif

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    /* an RSA key whose id names the ECC key is refused */
    rc = wc_InitRsaKey_Id(&rsaId, eccId, (int)sizeof(eccId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaSSL_Sign(hash, (word32)sizeof(hash), rsaSig,
        (word32)sizeof(rsaSig), &rsaId, &rng);
    AssertIntLT(rc, 0);
    wc_FreeRsaKey(&rsaId);
#endif

    /* a TPM error must not reach wolfCrypt as a positive signature length */
    AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &idKey);
    AssertIntEQ(rc, WC_HW_E);

    wc_ecc_free(&swKey);
    wc_ecc_free(&idKey);
    wc_ecc_free(&genKey);

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    rc = wc_InitRsaKey_Id(&rsaGen, rsaKeyId, (int)sizeof(rsaKeyId), NULL,
        tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MakeRsaKey(&rsaGen, 2048, WC_RSA_EXPONENT, &rng);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wc_RsaEncryptSize(&rsaGen), 256);
    rc = wc_InitRsaKey_Id(&rsaId, rsaKeyId, (int)sizeof(rsaKeyId), NULL,
        tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MakeRsaKey(&rsaId, 2048, WC_RSA_EXPONENT, &rng);
    AssertIntNE(rc, 0);
    wc_FreeRsaKey(&rsaId);

    /* private and public ops on an id-only key both use the TPM key */
    rc = wc_InitRsaKey_Id(&rsaId, rsaKeyId, (int)sizeof(rsaKeyId), NULL,
        tpmDevId);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wc_RsaEncryptSize(&rsaId), 256);
    rc = wc_RsaSSL_Sign(hash, (word32)sizeof(hash), rsaSig,
        (word32)sizeof(rsaSig), &rsaId, &rng);
    AssertIntEQ(rc, 256);
    rc = wc_RsaSSL_Verify(rsaSig, 256, rsaOut, (word32)sizeof(rsaOut),
        &rsaId);
    AssertIntEQ(rc, (int)sizeof(hash));
    AssertIntEQ(XMEMCMP(rsaOut, hash, sizeof(hash)), 0);

    /* the public key keygen exported verifies it in software */
    rsaGen.devId = INVALID_DEVID;
    rc = wc_RsaSSL_Verify(rsaSig, 256, rsaOut, (word32)sizeof(rsaOut),
        &rsaGen);
    AssertIntEQ(rc, (int)sizeof(hash));
    AssertIntEQ(XMEMCMP(rsaOut, hash, sizeof(hash)), 0);

    XMEMSET(&persist, 0, sizeof(persist));
    rc = wolfTPM2_ReadPublicKey(&dev, &persist, TEST_KEYID_RSA_HANDLE);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);

    /* with the handle gone, every RSA operation on the id fails */
    AssertIntEQ(wc_RsaEncryptSize(&rsaId), 0);
    rc = wc_RsaSSL_Sign(hash, (word32)sizeof(hash), rsaSig,
        (word32)sizeof(rsaSig), &rsaId, &rng);
    AssertIntLT(rc, 0);
    rc = wc_RsaSSL_Verify(rsaSig, 256, rsaOut, (word32)sizeof(rsaOut),
        &rsaId);
    AssertIntLT(rc, 0);
    wc_FreeRsaKey(&rsaId);
    wc_FreeRsaKey(&rsaGen);
#endif

    wc_FreeRng(&rng);
    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb key id:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb key id:");
#endif
}

static void test_wolfTPM2_CryptoDevCb_TransientKeyId(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLF_PRIVATE_KEY_ID) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    int rc;
    int i;
    int transients;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY tpmKey;
    WOLFTPM2_KEYBLOB blob;
    TPMT_PUBLIC publicTemplate;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    WC_RNG rng;
    ecc_key genKey;
    ecc_key idKey;
    ecc_key swKey;
    byte transientId[4] = { 0x80, 0x00, 0x00, 0x00 };
    byte swappedId[4] = { 0x20, 0x02, 0x00, 0x81 };
    byte shortId[3] = { 0x81, 0x00, 0x02 };
    byte otherId[4] = { 0x80, 0x00, 0x00, 0x01 };
    const byte* badIds[3];
    int badIdLens[3] = { 4, 3, 4 };
    byte blobId[4];
    byte pub[1 + 2 * MAX_ECC_BYTES];
    word32 pubSz = (word32)sizeof(pub);
    byte otherPub[1 + 2 * MAX_ECC_BYTES];
    word32 otherPubSz = (word32)sizeof(otherPub);
    byte priv[32];
    byte hash[TPM_SHA256_DIGEST_SIZE];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigSz = (word32)sizeof(sig);
    int verified = 0;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RsaKey rsaGen;
    RsaKey rsaId;
    byte rsaSig[256];
    byte rsaOut[256];
    byte n[256];
    word32 nSz = (word32)sizeof(n);
    byte e[4];
    word32 eSz = (word32)sizeof(e);
    byte e3[1] = { 0x03 };
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(hash, 0x5A, sizeof(hash));
    badIds[0] = swappedId;
    badIds[1] = shortId;
    badIds[2] = otherId;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "CryptoDevCb transient key id:");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
    AssertIntEQ(rc, 0);
    tpmCtx.storageKey = &srk;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_InitRng(&rng);
    AssertIntEQ(rc, 0);
    AssertIntEQ(TEST_KEYID_HANDLE(transientId), WOLFTPM2_KEYID_TRANSIENT);
    transients = wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL);

    /* keygen refuses a byte-swapped, short or non-sentinel transient id */
    for (i = 0; i < 3; i++) {
        rc = wc_ecc_init_id(&genKey, (byte*)badIds[i], badIdLens[i], NULL,
            tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_ecc_make_key_ex(&rng, 32, &genKey, ECC_SECP256R1);
        AssertIntEQ(rc, WC_HW_E);
        wc_ecc_free(&genKey);
    }
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), transients);

    /* the sentinel id makes keygen write back the handle the TPM picked */
    rc = wc_ecc_init_id(&genKey, transientId, (int)sizeof(transientId), NULL,
        tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_make_key_ex(&rng, 32, &genKey, ECC_SECP256R1);
    AssertIntEQ(rc, 0);
    AssertIntEQ(genKey.idLen, 4);
    AssertIntEQ((TEST_KEYID_HANDLE(genKey.id) >> HR_SHIFT), TPM_HT_TRANSIENT);
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), transients + 1);
    XMEMSET(&tpmKey, 0, sizeof(tpmKey));
    rc = wolfTPM2_ReadPublicKey(&dev, &tpmKey, TEST_KEYID_HANDLE(genKey.id));
    AssertIntEQ(rc, 0);
    rc = wc_ecc_export_x963(&genKey, pub, &pubSz);
    AssertIntEQ(rc, 0);

    /* a key holding only that id signs with the transient key */
    rc = wc_ecc_init_id(&idKey, genKey.id, genKey.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &idKey);
    AssertIntEQ(rc, 0);
    wc_ecc_free(&idKey);
    rc = wc_ecc_init_ex(&swKey, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_import_x963_ex(pub, pubSz, &swKey, ECC_SECP256R1);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_verify_hash(sig, sigSz, hash, (word32)sizeof(hash), &verified,
        &swKey);
    AssertIntEQ(rc, 0);
    AssertIntEQ(verified, 1);
    wc_ecc_free(&swKey);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &genKey);
    AssertIntEQ(rc, 0);

    /* an id whose key holds another public point is refused */
    rc = wc_ecc_init_ex(&swKey, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_make_key_ex(&rng, 32, &swKey, ECC_SECP256R1);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_export_x963(&swKey, otherPub, &otherPubSz);
    AssertIntEQ(rc, 0);
    wc_ecc_free(&swKey);
    rc = wc_ecc_init_id(&idKey, genKey.id, genKey.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_import_x963_ex(otherPub, otherPubSz, &idKey, ECC_SECP256R1);
    AssertIntEQ(rc, 0);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &idKey);
    AssertIntEQ(rc, WC_HW_E);
    wc_ecc_free(&idKey);

    /* an id whose key holds only a private scalar is refused */
    XMEMSET(priv, 0x11, sizeof(priv));
    rc = wc_ecc_init_id(&idKey, genKey.id, genKey.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_import_private_key_ex(priv, (word32)sizeof(priv), NULL, 0,
        &idKey, ECC_SECP256R1);
    AssertIntEQ(rc, 0);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &idKey);
    AssertIntEQ(rc, WC_HW_E);
    wc_ecc_free(&idKey);

    /* the caller unloads a generated transient key */
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), transients);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &genKey);
    AssertIntEQ(rc, WC_HW_E);

    /* keygen into a key that already holds one is refused */
    XMEMCPY(genKey.id, transientId, sizeof(transientId));
    rc = wc_ecc_make_key_ex(&rng, 32, &genKey, ECC_SECP256R1);
    AssertIntEQ(rc, WC_HW_E);
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), transients);
    wc_ecc_free(&genKey);

    /* a key blob loaded at a transient handle signs through that handle */
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_noDA, TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
    AssertIntEQ(rc, 0);
    XMEMSET(&blob, 0, sizeof(blob));
    rc = wolfTPM2_CreateKey(&dev, &blob, &srk.handle, &publicTemplate, NULL, 0);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_LoadKey(&dev, &blob, &srk.handle);
    AssertIntEQ(rc, 0);
    blobId[0] = (byte)(blob.handle.hndl >> 24);
    blobId[1] = (byte)(blob.handle.hndl >> 16);
    blobId[2] = (byte)(blob.handle.hndl >> 8);
    blobId[3] = (byte)blob.handle.hndl;
    rc = wc_ecc_init_id(&idKey, blobId, (int)sizeof(blobId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &idKey);
    AssertIntEQ(rc, 0);
    wc_ecc_free(&idKey);
    rc = wc_ecc_init_ex(&swKey, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_EccKey_TpmToWolf(&dev, (WOLFTPM2_KEY*)&blob, &swKey);
    AssertIntEQ(rc, 0);
    verified = 0;
    rc = wc_ecc_verify_hash(sig, sigSz, hash, (word32)sizeof(hash), &verified,
        &swKey);
    AssertIntEQ(rc, 0);
    AssertIntEQ(verified, 1);
    wc_ecc_free(&swKey);

    /* a byte-swapped id is refused for signing too */
    rc = wc_ecc_init_id(&idKey, swappedId, (int)sizeof(swappedId), NULL,
        tpmDevId);
    AssertIntEQ(rc, 0);
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &idKey);
    AssertIntEQ(rc, WC_HW_E);
    wc_ecc_free(&idKey);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &blob.handle), 0);

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    /* RSA keygen with the sentinel id, then a key with another modulus */
    rc = wc_InitRsaKey_Id(&rsaGen, transientId, (int)sizeof(transientId),
        NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MakeRsaKey(&rsaGen, 2048, WC_RSA_EXPONENT, &rng);
    AssertIntEQ(rc, 0);
    AssertIntEQ((TEST_KEYID_HANDLE(rsaGen.id) >> HR_SHIFT), TPM_HT_TRANSIENT);
    rc = wc_RsaSSL_Sign(hash, (word32)sizeof(hash), rsaSig,
        (word32)sizeof(rsaSig), &rsaGen, &rng);
    AssertIntEQ(rc, 256);

    rc = wc_RsaFlattenPublicKey(&rsaGen, e, &eSz, n, &nSz);
    AssertIntEQ(rc, 0);
    n[nSz - 1] ^= 0x02;
    rc = wc_InitRsaKey_Id(&rsaId, rsaGen.id, rsaGen.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaPublicKeyDecodeRaw(n, nSz, e, eSz, &rsaId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaSSL_Sign(hash, (word32)sizeof(hash), rsaOut,
        (word32)sizeof(rsaOut), &rsaId, &rng);
    AssertIntLT(rc, 0);

    /* public ops use the RsaKey's own modulus */
    rc = wc_RsaSSL_Verify(rsaSig, 256, rsaOut, (word32)sizeof(rsaOut),
        &rsaId);
    AssertIntLT(rc, 0);
    rc = wc_RsaPublicEncrypt(hash, (word32)sizeof(hash), rsaOut,
        (word32)sizeof(rsaOut), &rsaId, &rng);
    AssertIntEQ(rc, 256);
    wc_FreeRsaKey(&rsaId);

    /* the TPM modulus signs with its own exponent, not with another */
    n[nSz - 1] ^= 0x02;
    rc = wc_InitRsaKey_Id(&rsaId, rsaGen.id, rsaGen.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaPublicKeyDecodeRaw(n, nSz, e, eSz, &rsaId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaSSL_Sign(hash, (word32)sizeof(hash), rsaOut,
        (word32)sizeof(rsaOut), &rsaId, &rng);
    AssertIntEQ(rc, 256);
    wc_FreeRsaKey(&rsaId);
    rc = wc_InitRsaKey_Id(&rsaId, rsaGen.id, rsaGen.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaPublicKeyDecodeRaw(n, nSz, e3, (word32)sizeof(e3), &rsaId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaSSL_Sign(hash, (word32)sizeof(hash), rsaOut,
        (word32)sizeof(rsaOut), &rsaId, &rng);
    AssertIntLT(rc, 0);
    wc_FreeRsaKey(&rsaId);

    XMEMSET(&tpmKey, 0, sizeof(tpmKey));
    tpmKey.handle.hndl = TEST_KEYID_HANDLE(rsaGen.id);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);
    wc_FreeRsaKey(&rsaGen);
#endif
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), transients);

    wc_FreeRng(&rng);
    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb transient key id:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n",
        "CryptoDevCb transient key id:");
#endif
}

#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLF_PRIVATE_KEY_ID) && \
    !defined(NO_RSA) && defined(HAVE_ECC) && !defined(WC_NO_RNG)
/* Returns 1 if the TPM lists property under TPM_CAP_ALGS or
 * TPM_CAP_ECC_CURVES, else prints the skip and returns 0 */
static int test_KeyIdSupported(TPM_CAP cap, UINT32 property, const char* name)
{
    GetCapability_In in;
    GetCapability_Out out;
    TPMU_CAPABILITIES* data = &out.capabilityData.data;
    int found;

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability = cap;
    in.property = property;
    in.propertyCount = 1;
    AssertIntEQ(TPM2_GetCapability(&in, &out), 0);
    if (cap == TPM_CAP_ECC_CURVES) {
        found = data->eccCurves.count > 0 &&
            data->eccCurves.eccCurves[0] == property;
    }
    else {
        found = data->algorithms.count > 0 &&
            data->algorithms.algProperties[0].alg == property;
    }
    if (!found) {
        printf("Test TPM Wrapper: %-40s Skipped (%s not supported)\n",
            "CryptoDevCb key id refused:", name);
    }
    return found;
}

/* Creates a transient key from publicTemplate and writes its handle to id */
static void test_KeyIdLoad(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* srk,
    TPMT_PUBLIC* publicTemplate, WOLFTPM2_KEY* key, byte* id)
{
    XMEMSET(key, 0, sizeof(*key));
    AssertIntEQ(wolfTPM2_CreateAndLoadKey(dev, key, &srk->handle,
        publicTemplate, NULL, 0), 0);
    id[0] = (byte)(key->handle.hndl >> 24);
    id[1] = (byte)(key->handle.hndl >> 16);
    id[2] = (byte)(key->handle.hndl >> 8);
    id[3] = (byte)key->handle.hndl;
}
#endif

static void test_wolfTPM2_CryptoDevCb_KeyIdRefused(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLF_PRIVATE_KEY_ID) && \
    !defined(NO_RSA) && defined(HAVE_ECC) && !defined(WC_NO_RNG)
    int rc;
    int transients;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY rsaSrk;
    WOLFTPM2_KEY tpmKey;
    TPMT_PUBLIC publicTemplate;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    WC_RNG rng;
    RsaKey rsaId;
    ecc_key eccId;
    byte id[4];
    byte hash[TPM_SHA384_DIGEST_SIZE];
    byte out[512];
    word32 outSz = (word32)sizeof(out);
#ifdef HAVE_ECC_KEY_IMPORT
    ecc_key swKey;
    int verified = 0;
#endif
    TPMA_OBJECT attribs = TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&rsaSrk, 0, sizeof(rsaSrk));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(hash, 0x5A, sizeof(hash));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n",
            "CryptoDevCb key id refused:");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
    AssertIntEQ(rc, 0);
    tpmCtx.storageKey = &srk;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_InitRng(&rng);
    AssertIntEQ(rc, 0);
    transients = wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL);

    /* a restricted RSA storage key */
    rc = wolfTPM2_CreateSRK(&dev, &rsaSrk, TPM_ALG_RSA, NULL, 0);
    AssertIntEQ(rc, 0);
    id[0] = (byte)(rsaSrk.handle.hndl >> 24);
    id[1] = (byte)(rsaSrk.handle.hndl >> 16);
    id[2] = (byte)(rsaSrk.handle.hndl >> 8);
    id[3] = (byte)rsaSrk.handle.hndl;
    rc = wc_InitRsaKey_Id(&rsaId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wc_RsaEncryptSize(&rsaId), 0);
    rc = wc_RsaPublicEncrypt(hash, (word32)sizeof(hash), out,
        (word32)sizeof(out), &rsaId, &rng);
    AssertIntLT(rc, 0);
    wc_FreeRsaKey(&rsaId);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &rsaSrk.handle), 0);

    /* an RSA key with a padding scheme */
    rc = wolfTPM2_GetKeyTemplate_RSA_ex(&publicTemplate, TPM_ALG_SHA256,
        attribs | TPMA_OBJECT_decrypt, 2048, 0, TPM_ALG_OAEP, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    test_KeyIdLoad(&dev, &srk, &publicTemplate, &tpmKey, id);
    rc = wc_InitRsaKey_Id(&rsaId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wc_RsaEncryptSize(&rsaId), 0);
    wc_FreeRsaKey(&rsaId);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);

    /* an RSA key without the decrypt attribute */
    rc = wolfTPM2_GetKeyTemplate_RSA_ex(&publicTemplate, TPM_ALG_SHA256,
        attribs | TPMA_OBJECT_sign, 2048, 0, TPM_ALG_NULL, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    test_KeyIdLoad(&dev, &srk, &publicTemplate, &tpmKey, id);
    rc = wc_InitRsaKey_Id(&rsaId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wc_RsaEncryptSize(&rsaId), 0);
    wc_FreeRsaKey(&rsaId);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);

    /* an RSA key with exponent 0 matches its public key */
    rc = wolfTPM2_GetKeyTemplate_RSA_ex(&publicTemplate, TPM_ALG_SHA256,
        attribs | TPMA_OBJECT_decrypt, 2048, 0, TPM_ALG_NULL, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    test_KeyIdLoad(&dev, &srk, &publicTemplate, &tpmKey, id);
    rc = wc_InitRsaKey_Id(&rsaId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_RsaKey_TpmToWolf(&dev, &tpmKey, &rsaId);
    AssertIntEQ(rc, 0);
    rc = wc_RsaSSL_Sign(hash, TPM_SHA256_DIGEST_SIZE, out,
        (word32)sizeof(out), &rsaId, &rng);
    AssertIntEQ(rc, 256);
    wc_FreeRsaKey(&rsaId);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);

    /* an ECC key with a scheme other than ECDSA */
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        attribs | TPMA_OBJECT_decrypt, TPM_ECC_NIST_P256, TPM_ALG_ECDH);
    AssertIntEQ(rc, 0);
    test_KeyIdLoad(&dev, &srk, &publicTemplate, &tpmKey, id);
    rc = wc_ecc_init_id(&eccId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_sign_hash(hash, TPM_SHA256_DIGEST_SIZE, out, &outSz, &rng,
        &eccId);
    AssertIntEQ(rc, WC_HW_E);
    wc_ecc_free(&eccId);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);

#ifdef HAVE_ECC_KEY_IMPORT
    /* an ECC key with the NULL scheme signs with the curve hash */
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        attribs | TPMA_OBJECT_sign, TPM_ECC_NIST_P256, TPM_ALG_NULL);
    AssertIntEQ(rc, 0);
    test_KeyIdLoad(&dev, &srk, &publicTemplate, &tpmKey, id);
    rc = wc_ecc_init_id(&eccId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    outSz = (word32)sizeof(out);
    rc = wc_ecc_sign_hash(hash, TPM_SHA256_DIGEST_SIZE, out, &outSz, &rng,
        &eccId);
    AssertIntEQ(rc, 0);
    wc_ecc_free(&eccId);
    rc = wc_ecc_init_ex(&swKey, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_EccKey_TpmToWolf(&dev, &tpmKey, &swKey);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_verify_hash(out, outSz, hash, TPM_SHA256_DIGEST_SIZE,
        &verified, &swKey);
    AssertIntEQ(rc, 0);
    AssertIntEQ(verified, 1);
    wc_ecc_free(&swKey);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);
#endif

    /* an ECDSA scheme hash longer than the curve */
    rc = wolfTPM2_GetKeyTemplate_ECC_ex(&publicTemplate, TPM_ALG_SHA256,
        attribs | TPMA_OBJECT_sign, TPM_ECC_NIST_P256, TPM_ALG_ECDSA,
        TPM_ALG_SHA384);
    AssertIntEQ(rc, 0);
    if (test_KeyIdSupported(TPM_CAP_ALGS, TPM_ALG_SHA384, "SHA-384")) {
        test_KeyIdLoad(&dev, &srk, &publicTemplate, &tpmKey, id);
        rc = wc_ecc_init_id(&eccId, id, (int)sizeof(id), NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        outSz = (word32)sizeof(out);
        rc = wc_ecc_sign_hash(hash, TPM_SHA256_DIGEST_SIZE, out, &outSz, &rng,
            &eccId);
        AssertIntEQ(rc, WC_HW_E);
        wc_ecc_free(&eccId);
        AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);
    }

#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 384 && defined(HAVE_ECC_KEY_IMPORT)
    /* an ECDSA scheme hash shorter than the input, but not than the curve */
    rc = wolfTPM2_GetKeyTemplate_ECC_ex(&publicTemplate, TPM_ALG_SHA256,
        attribs | TPMA_OBJECT_sign, TPM_ECC_NIST_P384, TPM_ALG_ECDSA,
        TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    if (test_KeyIdSupported(TPM_CAP_ECC_CURVES, TPM_ECC_NIST_P384, "P-384")) {
        test_KeyIdLoad(&dev, &srk, &publicTemplate, &tpmKey, id);
        rc = wc_ecc_init_id(&eccId, id, (int)sizeof(id), NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        outSz = (word32)sizeof(out);
        rc = wc_ecc_sign_hash(hash, TPM_SHA384_DIGEST_SIZE, out, &outSz, &rng,
            &eccId);
        AssertIntEQ(rc, WC_HW_E);
        outSz = (word32)sizeof(out);
        rc = wc_ecc_sign_hash(hash, TPM_SHA256_DIGEST_SIZE, out, &outSz, &rng,
            &eccId);
        AssertIntEQ(rc, 0);
        wc_ecc_free(&eccId);
        rc = wc_ecc_init_ex(&swKey, NULL, INVALID_DEVID);
        AssertIntEQ(rc, 0);
        rc = wolfTPM2_EccKey_TpmToWolf(&dev, &tpmKey, &swKey);
        AssertIntEQ(rc, 0);
        rc = wc_ecc_verify_hash(out, outSz, hash, TPM_SHA256_DIGEST_SIZE,
            &verified, &swKey);
        AssertIntEQ(rc, 0);
        AssertIntEQ(verified, 1);
        wc_ecc_free(&swKey);
        AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tpmKey.handle), 0);
    }
#endif

    id[0] = 0x80;
    id[1] = id[2] = id[3] = 0;
#if (defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 224
    /* a curve shorter than its hash creates no key */
    rc = wc_ecc_init_id(&eccId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_ecc_make_key_ex(&rng, 28, &eccId, ECC_SECP224R1);
    AssertIntEQ(rc, WC_HW_E);
    wc_ecc_free(&eccId);
#endif

#ifdef WOLFSSL_KEY_GEN
    /* an RSA size the export cannot hold creates no key */
    rc = wc_InitRsaKey_Id(&rsaId, id, (int)sizeof(id), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MakeRsaKey(&rsaId, WOLFTPM2_WRAP_RSA_KEY_BITS + 1024,
        WC_RSA_EXPONENT, &rng);
    AssertIntNE(rc, 0);
    wc_FreeRsaKey(&rsaId);
#endif
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), transients);

    wc_FreeRng(&rng);
    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb key id refused:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb key id refused:");
#endif
}

static void test_wolfTPM2_CryptoDevCb_MlDsaKeyId(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && defined(WOLFTPM_CRYPTOCB) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLF_PRIVATE_KEY_ID) && \
    defined(WOLFTPM_MLDSA_SIGN) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_MLDSA_VERIFY_ONLY) && !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
    !defined(WOLFSSL_DILITHIUM_NO_MAKE_KEY) && \
    !defined(WOLFSSL_NO_ML_DSA_65) && !defined(WOLFTPM_WINAPI)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY persist;
    WOLFTPM2_KEY probe;
    TPMT_PUBLIC probePub;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    WC_RNG rng;
    wc_MlDsaKey genKey;
    wc_MlDsaKey idKey;
    wc_MlDsaKey tmpKey;
    WOLFTPM2_HANDLE tmpHandle;
    byte keyId[4] = { 0x81, 0x00, 0x02, 0x22 };
    byte transientId[4] = { 0x80, 0x00, 0x00, 0x00 };
#ifdef WOLFTPM_HASH_MLDSA
    byte hashKeyId[4] = { 0x81, 0x00, 0x02, 0x23 };
#endif
    byte pub[WC_MLDSA_65_PUB_KEY_SIZE];
    word32 pubSz = (word32)sizeof(pub);
    byte* msg = NULL;
    byte* sig = NULL;
    word32 sigSz = WC_MLDSA_65_SIG_SIZE;
    int verified = 0;
#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
    int transients;
    byte* prv = NULL;
    word32 prvSz = WC_MLDSA_65_KEY_SIZE;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb ML-DSA key id:");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
    AssertIntEQ(rc, 0);

    XMEMSET(&probe, 0, sizeof(probe));
    rc = wolfTPM2_GetKeyTemplate_MLDSA(&probePub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA, TPM_MLDSA_65, 0);
    if (rc == 0) {
        rc = wolfTPM2_CreateAndLoadKey(&dev, &probe, &srk.handle, &probePub,
            NULL, 0);
    }
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "CryptoDevCb ML-DSA key id:");
        wolfTPM2_UnloadHandle(&dev, &srk.handle);
        wolfTPM2_Cleanup(&dev);
        return;
    }
    AssertIntEQ(rc, 0);
    wolfTPM2_UnloadHandle(&dev, &probe.handle);

    XMEMSET(&persist, 0, sizeof(persist));
    if (wolfTPM2_ReadPublicKey(&dev, &persist, TEST_KEYID_MLDSA_HANDLE) == 0) {
        AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);
    }

    tpmCtx.storageKey = &srk;
    rc = wolfTPM2_SetCryptoDevCb(&dev, wolfTPM2_CryptoDevCb, &tpmCtx,
        &tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_InitRng(&rng);
    AssertIntEQ(rc, 0);
    msg = (byte*)XMALLOC(TEST_MLDSA_LONG_MSG_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    sig = (byte*)XMALLOC(WC_MLDSA_65_SIG_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    AssertNotNull(msg);
    AssertNotNull(sig);
    XMEMSET(msg, 0x3C, TEST_MLDSA_LONG_MSG_SZ);

    /* keygen under a handle id persists the key there */
    rc = wc_MlDsaKey_InitId(&genKey, keyId, (int)sizeof(keyId), NULL,
        tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&genKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_MakeKey(&genKey, &rng);
    AssertIntEQ(rc, 0);
    XMEMSET(&persist, 0, sizeof(persist));
    rc = wolfTPM2_ReadPublicKey(&dev, &persist, TEST_KEYID_MLDSA_HANDLE);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_ExportPubRaw(&genKey, pub, &pubSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)pubSz, (int)persist.pub.publicArea.unique.mldsa.size);
    AssertIntEQ(XMEMCMP(pub, persist.pub.publicArea.unique.mldsa.buffer,
        pubSz), 0);

    /* an occupied handle is not overwritten */
    rc = wc_MlDsaKey_InitId(&idKey, keyId, (int)sizeof(keyId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_MakeKey(&idKey, &rng);
    AssertIntNE(rc, 0);
    wc_MlDsaKey_Free(&idKey);

    /* a key holding only the id signs a long message with the TPM key */
    rc = wc_MlDsaKey_InitId(&idKey, keyId, (int)sizeof(keyId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SignCtx(&idKey, NULL, 0, sig, &sigSz, msg,
        TEST_MLDSA_LONG_MSG_SZ, &rng);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_VerifyCtx(&genKey, sig, sigSz, NULL, 0, msg,
        TEST_MLDSA_LONG_MSG_SZ, &verified);
    AssertIntEQ(rc, 0);
    AssertIntEQ(verified, 1);
    wc_MlDsaKey_Free(&idKey);

    /* the sentinel id makes keygen write back the handle the TPM picked */
    rc = wc_MlDsaKey_InitId(&tmpKey, transientId, (int)sizeof(transientId),
        NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&tmpKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_MakeKey(&tmpKey, &rng);
    AssertIntEQ(rc, 0);
    AssertIntEQ((TEST_KEYID_HANDLE(tmpKey.id) >> HR_SHIFT), TPM_HT_TRANSIENT);
    sigSz = WC_MLDSA_65_SIG_SIZE;
    rc = wc_MlDsaKey_SignCtx(&tmpKey, NULL, 0, sig, &sigSz, msg, 32, &rng);
    AssertIntEQ(rc, 0);
    verified = 0;
    rc = wc_MlDsaKey_VerifyCtx(&tmpKey, sig, sigSz, NULL, 0, msg, 32,
        &verified);
    AssertIntEQ(rc, 0);
    AssertIntEQ(verified, 1);

    /* an id whose key holds another public key is refused */
    rc = wc_MlDsaKey_InitId(&idKey, tmpKey.id, tmpKey.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_ImportPubRaw(&idKey, pub, pubSz);
    AssertIntEQ(rc, 0);
    sigSz = WC_MLDSA_65_SIG_SIZE;
    rc = wc_MlDsaKey_SignCtx(&idKey, NULL, 0, sig, &sigSz, msg, 32, &rng);
    AssertIntEQ(rc, WC_HW_E);
    wc_MlDsaKey_Free(&idKey);

#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
    /* a key holding only a private key is refused for signing and keygen */
    prv = (byte*)XMALLOC(prvSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    AssertNotNull(prv);
    rc = wc_MlDsaKey_Init(&idKey, NULL, INVALID_DEVID);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_MakeKey(&idKey, &rng);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_ExportPrivRaw(&idKey, prv, &prvSz);
    AssertIntEQ(rc, 0);
    wc_MlDsaKey_Free(&idKey);
    rc = wc_MlDsaKey_InitId(&idKey, tmpKey.id, tmpKey.idLen, NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_ImportPrivRaw(&idKey, prv, prvSz);
    AssertIntEQ(rc, 0);
    sigSz = WC_MLDSA_65_SIG_SIZE;
    rc = wc_MlDsaKey_SignCtx(&idKey, NULL, 0, sig, &sigSz, msg, 32, &rng);
    AssertIntEQ(rc, WC_HW_E);
    transients = wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL);
    XMEMCPY(idKey.id, transientId, sizeof(transientId));
    rc = wc_MlDsaKey_MakeKey(&idKey, &rng);
    AssertIntNE(rc, 0);
    AssertIntEQ(wolfTPM2_GetHandles(TRANSIENT_FIRST, NULL), transients);
    wc_MlDsaKey_Free(&idKey);
    XFREE(prv, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    XMEMSET(&tmpHandle, 0, sizeof(tmpHandle));
    tmpHandle.hndl = TEST_KEYID_HANDLE(tmpKey.id);
    AssertIntEQ(wolfTPM2_UnloadHandle(&dev, &tmpHandle), 0);
    sigSz = WC_MLDSA_65_SIG_SIZE;
    rc = wc_MlDsaKey_SignCtx(&tmpKey, NULL, 0, sig, &sigSz, msg, 32, &rng);
    AssertIntEQ(rc, WC_HW_E);
    wc_MlDsaKey_Free(&tmpKey);

    /* an id naming another parameter set or key type is refused */
#ifndef WOLFSSL_NO_ML_DSA_87
    rc = wc_MlDsaKey_InitId(&idKey, keyId, (int)sizeof(keyId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_87);
    AssertIntEQ(rc, 0);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    sig = (byte*)XMALLOC(WC_MLDSA_87_SIG_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    AssertNotNull(sig);
    sigSz = WC_MLDSA_87_SIG_SIZE;
    rc = wc_MlDsaKey_SignCtx(&idKey, NULL, 0, sig, &sigSz, msg, 32, &rng);
    AssertIntEQ(rc, WC_HW_E);
    wc_MlDsaKey_Free(&idKey);
#endif
#ifdef WOLFTPM_HASH_MLDSA
    XMEMSET(&probe, 0, sizeof(probe));
    if (wolfTPM2_ReadPublicKey(&dev, &probe,
            TEST_KEYID_HASH_MLDSA_HANDLE) == 0) {
        AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &probe), 0);
    }
    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(&probePub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA, TPM_MLDSA_65, TPM_ALG_SHA384);
    AssertIntEQ(rc, 0);
    XMEMSET(&probe, 0, sizeof(probe));
    rc = wolfTPM2_CreatePrimaryKey(&dev, &probe, TPM_RH_OWNER, &probePub,
        NULL, 0);
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_HASH_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "CryptoDevCb Hash-ML-DSA key id:");
    }
    else {
        AssertIntEQ(rc, 0);
        rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_OWNER, &probe,
            TEST_KEYID_HASH_MLDSA_HANDLE);
        AssertIntEQ(rc, 0);
        rc = wc_MlDsaKey_InitId(&idKey, hashKeyId, (int)sizeof(hashKeyId),
            NULL, tpmDevId);
        AssertIntEQ(rc, 0);
        rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_65);
        AssertIntEQ(rc, 0);
        sigSz = WC_MLDSA_65_SIG_SIZE;
        rc = wc_MlDsaKey_SignCtx(&idKey, NULL, 0, sig, &sigSz, msg, 32, &rng);
        AssertIntEQ(rc, WC_HW_E);
        wc_MlDsaKey_Free(&idKey);
        AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &probe), 0);
    }
#endif

    rc = wc_MlDsaKey_InitId(&idKey, keyId, (int)sizeof(keyId), NULL, tpmDevId);
    AssertIntEQ(rc, 0);
    rc = wc_MlDsaKey_SetParams(&idKey, WC_ML_DSA_65);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);
    sigSz = WC_MLDSA_65_SIG_SIZE;
    rc = wc_MlDsaKey_SignCtx(&idKey, NULL, 0, sig, &sigSz, msg,
        TEST_MLDSA_LONG_MSG_SZ, &rng);
    AssertIntEQ(rc, WC_HW_E);

    wc_MlDsaKey_Free(&idKey);
    wc_MlDsaKey_Free(&genKey);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
    wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "CryptoDevCb ML-DSA key id:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "CryptoDevCb ML-DSA key id:");
#endif
}

static void test_TPM2_ASN_DecodeX509Cert_Errors(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    int rc;
    DecodedX509 x509;
    byte garbage[16];
    byte trunc[4];

    XMEMSET(&x509, 0, sizeof(x509));
    XMEMSET(garbage, 0xFF, sizeof(garbage));

    /* NULL arguments must be rejected, not dereferenced */
    rc = TPM2_ASN_DecodeX509Cert(NULL, 0, &x509);
    AssertIntNE(rc, 0);
    rc = TPM2_ASN_DecodeX509Cert(garbage, (int)sizeof(garbage), NULL);
    AssertIntNE(rc, 0);

    /* malformed input must not report success */
    rc = TPM2_ASN_DecodeX509Cert(garbage, (int)sizeof(garbage), &x509);
    AssertIntNE(rc, 0);

    /* outer SEQUENCE whose length runs past the buffer (TPM_RC_INSUFFICIENT) */
    trunc[0] = 0x30; trunc[1] = 0x20; trunc[2] = 0x00; trunc[3] = 0x00;
    rc = TPM2_ASN_DecodeX509Cert(trunc, (int)sizeof(trunc), &x509);
    AssertIntNE(rc, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN DecodeX509Cert errors:");
#endif
}

/* A DigestInfo must fill the input exactly: bytes after the SEQUENCE or after
 * the digest OCTET STRING are refused */
static void test_TPM2_ASN_RsaDecodeSignature_Length(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    static const byte digestInfoHdr[] = {
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    byte buf[sizeof(digestInfoHdr) + TPM_SHA256_DIGEST_SIZE + 1];
    const int validSz = (int)sizeof(buf) - 1;
    uint8_t* p;
    int rc;

    XMEMCPY(buf, digestInfoHdr, sizeof(digestInfoHdr));
    XMEMSET(&buf[sizeof(digestInfoHdr)], 0x5A, TPM_SHA256_DIGEST_SIZE + 1);

    p = buf;
    rc = TPM2_ASN_RsaDecodeSignature(&p, validSz);
    AssertIntEQ(rc, TPM_SHA256_DIGEST_SIZE);
    AssertIntEQ((int)(p - buf), (int)sizeof(digestInfoHdr));

    /* one byte after the SEQUENCE */
    p = buf;
    rc = TPM2_ASN_RsaDecodeSignature(&p, validSz + 1);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    AssertIntEQ((int)(p - buf), 0);

    /* one byte after the OCTET STRING, inside the SEQUENCE */
    buf[1] = 0x32;
    p = buf;
    rc = TPM2_ASN_RsaDecodeSignature(&p, validSz + 1);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    buf[1] = 0x31;

    /* an OCTET STRING running past the SEQUENCE */
    buf[sizeof(digestInfoHdr) - 1] = 0x21;
    p = buf;
    rc = TPM2_ASN_RsaDecodeSignature(&p, validSz);
    AssertIntNE(rc, TPM_SHA256_DIGEST_SIZE + 1);
    AssertIntEQ(rc < 0, 1);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN RsaDecodeSignature length:");
#endif
}

/* The modulus INTEGER of an RSA public key must be present and fit */
static void test_TPM2_ASN_DecodeRsaPubKey_ModLen(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    static const byte validKey[] = {
        0x30, 0x0C,
        0x02, 0x05, 0x00, 0xC1, 0xC2, 0xC3, 0xC4,
        0x02, 0x03, 0x01, 0x00, 0x03
    };
    static const byte emptyMod[] = {
        0x30, 0x07,
        0x02, 0x00,
        0x02, 0x03, 0x01, 0x00, 0x01
    };
    static const byte emptyModAtEnd[] = { 0x30, 0x02, 0x02, 0x00 };
    byte bigKey[8 + MAX_RSA_KEY_BYTES + 1 + 5];
    TPM2B_PUBLIC pub;
    word32 modSz = MAX_RSA_KEY_BYTES + 1;
    word32 seqSz = 4 + modSz + 5;
    word32 idx = 0;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = TPM2_ASN_DecodeRsaPubKey((uint8_t*)validKey, (int)sizeof(validKey),
        &pub);
    AssertIntEQ(rc, 0);
    AssertIntEQ(pub.publicArea.unique.rsa.size, 4);
    AssertIntEQ(pub.publicArea.unique.rsa.buffer[0], 0xC1);
    AssertIntEQ((int)pub.publicArea.parameters.rsaDetail.keyBits, 32);
    AssertIntEQ((int)pub.publicArea.parameters.rsaDetail.exponent, 0x010003);

    XMEMSET(&pub, 0, sizeof(pub));
    rc = TPM2_ASN_DecodeRsaPubKey((uint8_t*)emptyMod, (int)sizeof(emptyMod),
        &pub);
    AssertIntNE(rc, 0);
    AssertIntEQ(pub.publicArea.unique.rsa.size, 0);
    rc = TPM2_ASN_DecodeRsaPubKey((uint8_t*)emptyModAtEnd,
        (int)sizeof(emptyModAtEnd), &pub);
    AssertIntNE(rc, 0);

    /* one byte more than the public area can hold */
    bigKey[idx++] = 0x30; bigKey[idx++] = 0x82;
    bigKey[idx++] = (byte)(seqSz >> 8); bigKey[idx++] = (byte)seqSz;
    bigKey[idx++] = 0x02; bigKey[idx++] = 0x82;
    bigKey[idx++] = (byte)(modSz >> 8); bigKey[idx++] = (byte)modSz;
    XMEMSET(&bigKey[idx], 0x7F, modSz);
    idx += modSz;
    bigKey[idx++] = 0x02; bigKey[idx++] = 0x03;
    bigKey[idx++] = 0x01; bigKey[idx++] = 0x00; bigKey[idx++] = 0x01;
    XMEMSET(&pub, 0, sizeof(pub));
    rc = TPM2_ASN_DecodeRsaPubKey(bigKey, (int)idx, &pub);
    AssertIntNE(rc, 0);
    AssertIntEQ(pub.publicArea.unique.rsa.size, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN DecodeRsaPubKey modulus:");
#endif
}

static void test_TPM2_ASN_RsaUnpadPkcsv15(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    byte blk[64];
    byte* p;
    int sz;
    int i;

    /* Well formed: 00 01 FF*8 00 then 2 data bytes */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00; blk[1] = 0x01; blk[10] = 0x00;
    blk[11] = 0xAA; blk[12] = 0xBB;
    p = blk; sz = 13;
    AssertIntEQ(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);
    AssertIntEQ(sz, 2);
    AssertIntEQ(p[0], 0xAA);
    AssertIntEQ(p[1], 0xBB);

    /* Exactly 8 pad bytes is the minimum accepted */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00; blk[1] = 0x01; blk[10] = 0x00; blk[11] = 0x5A;
    p = blk; sz = 12;
    AssertIntEQ(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);
    AssertIntEQ(sz, 1);

    /* Seven pad bytes must be rejected */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00; blk[1] = 0x01; blk[9] = 0x00; blk[10] = 0x5A;
    p = blk; sz = 11;
    AssertIntNE(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);

    /* Wrong leading byte */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x01; blk[1] = 0x01; blk[10] = 0x00;
    p = blk; sz = 12;
    AssertIntNE(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);

    /* Block type 2 must be rejected (this routine is type 1 only) */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00; blk[1] = 0x02; blk[10] = 0x00;
    p = blk; sz = 12;
    AssertIntNE(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);

    /* No separator at all (all 0xFF tail) */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00; blk[1] = 0x01;
    p = blk; sz = 16;
    AssertIntNE(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);

    /* Non-zero, non-FF byte where the separator belongs */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00; blk[1] = 0x01; blk[10] = 0x7E;
    p = blk; sz = 16;
    AssertIntNE(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);

    /* Too short to hold a block */
    for (i = 0; i < 3; i++) {
        XMEMSET(blk, 0x00, sizeof(blk));
        p = blk; sz = i;
        AssertIntNE(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);
    }

    /* Separator as the final byte yields an empty payload */
    XMEMSET(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00; blk[1] = 0x01; blk[11] = 0x00;
    p = blk; sz = 12;
    AssertIntEQ(TPM2_ASN_RsaUnpadPkcsv15(&p, &sz), 0);
    AssertIntEQ(sz, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN RsaUnpadPkcsv15:");
#endif
}

static void test_TPM2_ASN_TrimZeros(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    /* ECDSA S from a failed CI run: only the first zero may go */
    byte s[] = { 0x00, 0x71, 0x00, 0x4F, 0x95 };
    byte hi[] = { 0x00, 0x80, 0x01 };
    byte two[] = { 0x00, 0x00, 0x05 };
    byte* p;
    word32 len;

    len = (word32)sizeof(s);
    p = TPM2_ASN_TrimZeros(s, &len);
    AssertIntEQ(len, 4);
    AssertTrue(p == &s[1]);

    /* A zero before a high bit byte is kept */
    len = (word32)sizeof(hi);
    p = TPM2_ASN_TrimZeros(hi, &len);
    AssertIntEQ(len, 3);
    AssertTrue(p == &hi[0]);

    len = (word32)sizeof(two);
    p = TPM2_ASN_TrimZeros(two, &len);
    AssertIntEQ(len, 1);
    AssertTrue(p == &two[2]);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN TrimZeros:");
#endif
}

#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
#include <examples/endorsement/trusted_certs_der.h>
#endif
static void test_TPM2_ASN_DecodeX509Cert_Valid(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    int rc;
    DecodedX509 x509;

    /* a well-formed DER certificate must decode and populate the fields */
    XMEMSET(&x509, 0, sizeof(x509));
    rc = TPM2_ASN_DecodeX509Cert((uint8_t*)kSTSAFEIntCa20,
        (int)sizeof(kSTSAFEIntCa20), &x509);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntGT(x509.certSz, 0);
    AssertNotNull(x509.publicKey);
    AssertIntGT(x509.pubKeySz, 0);
    AssertNotNull(x509.signature);
    AssertIntGT(x509.sigSz, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN DecodeX509Cert valid:");
#endif
}

/* The signatureAlgorithm after the TBS certificate must repeat the one
 * inside it, and its parameters must be NULL or a SEQUENCE */
static void test_TPM2_ASN_DecodeX509Cert_SigAlg(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    static byte cert[sizeof(kSTSAFEIntCa20)];
    DecodedX509 x509;
    DecodedX509 zero;
    word32 outer, inner, algSz, oidLen, param;
    int rc;

    XMEMCPY(cert, kSTSAFEIntCa20, sizeof(cert));
    XMEMSET(&x509, 0, sizeof(x509));
    rc = TPM2_ASN_DecodeX509Cert(cert, (int)sizeof(cert), &x509);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* AlgorithmIdentifier: SEQUENCE { OBJECT IDENTIFIER, NULL } */
    outer = x509.certBegin + x509.certSz;
    AssertIntEQ(cert[outer], 0x30);
    AssertIntEQ(cert[outer + 2], 0x06);
    algSz = 2 + (word32)cert[outer + 1];
    oidLen = cert[outer + 3];
    param = 4 + oidLen;
    AssertIntEQ(param + 2, algSz);
    AssertIntEQ(cert[outer + param], 0x05);
    for (inner = 0; inner < outer; inner++) {
        if (XMEMCMP(&cert[inner], &cert[outer], algSz) == 0)
            break;
    }
    AssertIntLT(inner, outer);

    /* outer algorithm differs from the signed one */
    cert[outer + param - 1] ^= 0x01;
    rc = TPM2_ASN_DecodeX509Cert(cert, (int)sizeof(cert), &x509);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    /* nothing of the refused certificate is handed back */
    XMEMSET(&zero, 0, sizeof(zero));
    AssertIntEQ(XMEMCMP(&x509, &zero, sizeof(x509)), 0);
    cert[outer + param - 1] ^= 0x01;
    cert[inner + param - 1] ^= 0x01;
    rc = TPM2_ASN_DecodeX509Cert(cert, (int)sizeof(cert), &x509);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    cert[inner + param - 1] ^= 0x01;

    /* matching identifiers whose parameters are neither NULL nor SEQUENCE */
    cert[outer + param] = 0x04;
    cert[inner + param] = 0x04;
    rc = TPM2_ASN_DecodeX509Cert(cert, (int)sizeof(cert), &x509);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    cert[outer + param] = 0x05;
    cert[inner + param] = 0x05;

    rc = TPM2_ASN_DecodeX509Cert(cert, (int)sizeof(cert), &x509);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN DecodeX509Cert sig alg:");
#endif
}

static void test_TPM2_ASN_GetNameAttr(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    /* from wolfSSL ./certs/server-ecc.der */
    static const byte cert[] = {
        0x30, 0x82, 0x02, 0xa4, 0x30, 0x82, 0x02, 0x4a, 0xa0, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x01, 0x03, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
        0x3d, 0x04, 0x03, 0x02, 0x30, 0x81, 0x98, 0x31, 0x0b, 0x30, 0x09, 0x06,
        0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30, 0x11,
        0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x0a, 0x57, 0x61, 0x73, 0x68, 0x69,
        0x6e, 0x67, 0x74, 0x6f, 0x6e, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55,
        0x04, 0x07, 0x0c, 0x07, 0x53, 0x65, 0x61, 0x74, 0x74, 0x6c, 0x65, 0x31,
        0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x77, 0x6f,
        0x6c, 0x66, 0x53, 0x53, 0x4c, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
        0x04, 0x0b, 0x0c, 0x0b, 0x44, 0x65, 0x76, 0x65, 0x6c, 0x6f, 0x70, 0x6d,
        0x65, 0x6e, 0x74, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73,
        0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x11, 0x66, 0x61,
        0x63, 0x74, 0x73, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e,
        0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36, 0x31,
        0x31, 0x32, 0x31, 0x34, 0x34, 0x32, 0x39, 0x5a, 0x17, 0x0d, 0x32, 0x39,
        0x30, 0x33, 0x30, 0x37, 0x32, 0x31, 0x34, 0x34, 0x32, 0x39, 0x5a, 0x30,
        0x81, 0x91, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
        0x02, 0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x08,
        0x0c, 0x0a, 0x57, 0x61, 0x73, 0x68, 0x69, 0x6e, 0x67, 0x74, 0x6f, 0x6e,
        0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x53,
        0x65, 0x61, 0x74, 0x74, 0x6c, 0x65, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03,
        0x55, 0x04, 0x0a, 0x0c, 0x08, 0x45, 0x6c, 0x6c, 0x69, 0x70, 0x74, 0x69,
        0x63, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c, 0x03,
        0x45, 0x43, 0x43, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73,
        0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x11, 0x66, 0x61,
        0x63, 0x74, 0x73, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e,
        0x63, 0x6f, 0x6d, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
        0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xbb, 0x33, 0xac, 0x4c, 0x27, 0x50,
        0x4a, 0xc6, 0x4a, 0xa5, 0x04, 0xc3, 0x3c, 0xde, 0x9f, 0x36, 0xdb, 0x72,
        0x2d, 0xce, 0x94, 0xea, 0x2b, 0xfa, 0xcb, 0x20, 0x09, 0x39, 0x2c, 0x16,
        0xe8, 0x61, 0x02, 0xe9, 0xaf, 0x4d, 0xd3, 0x02, 0x93, 0x9a, 0x31, 0x5b,
        0x97, 0x92, 0x21, 0x7f, 0xf0, 0xcf, 0x18, 0xda, 0x91, 0x11, 0x02, 0x34,
        0x86, 0xe8, 0x20, 0x58, 0x33, 0x0b, 0x80, 0x34, 0x89, 0xd8, 0xa3, 0x81,
        0x89, 0x30, 0x81, 0x86, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04,
        0x16, 0x04, 0x14, 0x5d, 0x5d, 0x26, 0xef, 0xac, 0x7e, 0x36, 0xf9, 0x9b,
        0x76, 0x15, 0x2b, 0x4a, 0x25, 0x02, 0x23, 0xef, 0xb2, 0x89, 0x30, 0x30,
        0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14,
        0x56, 0x8e, 0x9a, 0xc3, 0xf0, 0x42, 0xde, 0x18, 0xb9, 0x45, 0x55, 0x6e,
        0xf9, 0x93, 0xcf, 0xea, 0xc3, 0xf3, 0xa5, 0x21, 0x30, 0x0c, 0x06, 0x03,
        0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02,
        0x03, 0xa8, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30,
        0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30,
        0x11, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01,
        0x04, 0x04, 0x03, 0x02, 0x06, 0x40, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02,
        0x20, 0x45, 0x9c, 0xf5, 0x02, 0x68, 0xb0, 0x25, 0xcf, 0x84, 0x5b, 0xba,
        0x4c, 0xab, 0x95, 0x3b, 0xf3, 0x19, 0xe0, 0x7d, 0x05, 0x2b, 0x1d, 0xae,
        0x31, 0x6e, 0xb2, 0x08, 0x14, 0x52, 0xe1, 0xed, 0x3d, 0x02, 0x21, 0x00,
        0x98, 0x47, 0x72, 0x4f, 0xae, 0xeb, 0xc4, 0xe8, 0x02, 0x46, 0x51, 0x47,
        0x3c, 0x03, 0x2f, 0x4e, 0x67, 0x3d, 0x00, 0x07, 0x18, 0xa9, 0x66, 0x80,
        0x5f, 0xfe, 0x82, 0xe9, 0x68, 0x92, 0xf5, 0x97
    };
    static const byte oidCN[] = { 0x55, 0x04, 0x03 };
    static const byte oidSerial[] = { 0x55, 0x04, 0x05 };
    static const byte oidOU[] = { 0x55, 0x04, 0x0B };
    static const byte oidO[] = { 0x55, 0x04, 0x0A };
    static const byte multiRdn[] = {
        0x30, 0x1f, 0x31, 0x1d,
        0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x01, 'x',
        0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x05, 0x13, 0x0a,
        'P', 'I', 'D', ':', 'A', ' ', 'S', 'N', ':', 'B'
    };
    /* malformed Names, all looking up commonName */
    static const byte badLen[] = { 0x30, 0x81 };
    static const byte badTag[] = { 0x31, 0x00 };
    static const byte badSet[] = { 0x30, 0x02, 0x31, 0x05 };
    static const byte badAttr[] = { 0x30, 0x04, 0x31, 0x02, 0x30, 0x05 };
    static const byte badOid[] = {
        0x30, 0x06, 0x31, 0x04, 0x30, 0x02, 0x06, 0x05
    };
    static const byte noValue[] = {
        0x30, 0x09, 0x31, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03
    };
    static const byte noValueOther[] = {
        0x30, 0x15,
        0x31, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x0a,
        0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 'a'
    };
    static const byte extraField[] = {
        0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x01, 'a', 0x05, 0x00
    };
    static const byte valueTagOnly[] = {
        0x30, 0x0a, 0x31, 0x08, 0x30, 0x06, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c
    };
    static const byte valueLen[] = {
        0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x05, 'a'
    };
    static const struct {
        const byte* name;
        word32 nameSz;
        int rc;
    } bad[] = {
        { badLen, sizeof(badLen), TPM_RC_ASN_INSUFFICIENT },
        { badTag, sizeof(badTag), TPM_RC_ASN_VALUE },
        { badSet, sizeof(badSet), TPM_RC_ASN_INSUFFICIENT },
        { badAttr, sizeof(badAttr), TPM_RC_ASN_INSUFFICIENT },
        { badOid, sizeof(badOid), TPM_RC_ASN_INSUFFICIENT },
        { noValue, sizeof(noValue), TPM_RC_ASN_VALUE },
        { noValueOther, sizeof(noValueOther), TPM_RC_ASN_VALUE },
        { extraField, sizeof(extraField), TPM_RC_ASN_VALUE },
        { valueTagOnly, sizeof(valueTagOnly), TPM_RC_ASN_INSUFFICIENT },
        { valueLen, sizeof(valueLen), TPM_RC_ASN_INSUFFICIENT },
        { noValue, 0, TPM_RC_ASN_INSUFFICIENT }
    };
    byte certBuf[sizeof(cert)];
    DecodedX509 x509;
    const byte* val = NULL;
    word32 valSz = 0;
    word32 i;
    int rc;

    XMEMCPY(certBuf, cert, sizeof(cert));
    XMEMSET(&x509, 0, sizeof(x509));
    rc = TPM2_ASN_DecodeX509Cert(certBuf, (int)sizeof(certBuf), &x509);
    AssertIntEQ(rc, 0);
    AssertNotNull(x509.subject);
    AssertNotNull(x509.issuer);
    AssertIntGT(x509.subjectSz, 0);
    AssertIntGT(x509.issuerSz, 0);

    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, oidCN,
        sizeof(oidCN), &val, &valSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(valSz, 15);
    AssertIntEQ(XMEMCMP(val, "www.wolfssl.com", 15), 0);

    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, oidO,
        sizeof(oidO), &val, &valSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(valSz, 8);
    AssertIntEQ(XMEMCMP(val, "Elliptic", 8), 0);

    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, oidOU,
        sizeof(oidOU), &val, &valSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(valSz, 3);
    AssertIntEQ(XMEMCMP(val, "ECC", 3), 0);

    rc = TPM2_ASN_GetNameAttr(x509.issuer, x509.issuerSz, oidO,
        sizeof(oidO), &val, &valSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(valSz, 7);
    AssertIntEQ(XMEMCMP(val, "wolfSSL", 7), 0);

    rc = TPM2_ASN_GetNameAttr(x509.issuer, x509.issuerSz, oidOU,
        sizeof(oidOU), &val, &valSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(valSz, 11);
    AssertIntEQ(XMEMCMP(val, "Development", 11), 0);

    /* absent attribute */
    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, oidSerial,
        sizeof(oidSerial), &val, &valSz);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);

    /* truncated Name must not read past the buffer */
    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz - 1, oidCN,
        sizeof(oidCN), &val, &valSz);
    AssertIntEQ(rc, TPM_RC_ASN_INSUFFICIENT);

    rc = TPM2_ASN_GetNameAttr(NULL, 0, oidCN, sizeof(oidCN), &val, &valSz);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, NULL,
        sizeof(oidCN), &val, &valSz);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, oidCN, 0,
        &val, &valSz);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, oidCN,
        sizeof(oidCN), NULL, &valSz);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);
    rc = TPM2_ASN_GetNameAttr(x509.subject, x509.subjectSz, oidCN,
        sizeof(oidCN), &val, NULL);
    AssertIntEQ(rc, TPM_RC_ASN_VALUE);

    for (i = 0; i < (word32)(sizeof(bad) / sizeof(bad[0])); i++) {
        rc = TPM2_ASN_GetNameAttr(bad[i].name, bad[i].nameSz, oidCN,
            sizeof(oidCN), &val, &valSz);
        if (rc != bad[i].rc) {
            printf("GetNameAttr bad case %u\n", (unsigned)i);
        }
        AssertIntEQ(rc, bad[i].rc);
    }

    /* multi-valued RDN: SET { O=x, serialNumber=PID:A SN:B } */
    rc = TPM2_ASN_GetNameAttr(multiRdn, sizeof(multiRdn), oidSerial,
        sizeof(oidSerial), &val, &valSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(valSz, 10);
    AssertIntEQ(XMEMCMP(val, "PID:A SN:B", 10), 0);
    rc = TPM2_ASN_GetNameAttr(multiRdn, sizeof(multiRdn), oidO,
        sizeof(oidO), &val, &valSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(valSz, 1);
    AssertIntEQ(val[0], 'x');

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN GetNameAttr:");
#endif
}

static void test_TPM2_ASN_DecodeTag_Errors(void)
{
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_ASN)
    int rc, idx, tagLen;
    byte buf[4];

    buf[0] = 0x30; buf[1] = 0x02; buf[2] = 0x00; buf[3] = 0x00;

    idx = 0;
    rc = TPM2_ASN_DecodeTag(buf, (int)sizeof(buf), &idx, &tagLen, 0x30);
    AssertIntEQ(rc, 0);

    /* wrong expected tag must be reported, not accepted as success */
    idx = 0;
    rc = TPM2_ASN_DecodeTag(buf, (int)sizeof(buf), &idx, &tagLen, 0x02);
    AssertIntNE(rc, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ASN DecodeTag tag mismatch:");
#endif
}

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    !defined(WOLFTPM2_NO_ASN)
#define FLAGS_USE_WOLFCRYPT (1 << 0)
#define FLAGS_USE_CRYPTO_CB (1 << 1)
#define FLAGS_USE_PK_CB     (1 << 2) /* requires TLS layer to test */
static void test_wolfTPM2_EccSignVerifyDig(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* storageKey, const byte* digest, int digestSz,
    TPM_ECC_CURVE curve, TPMI_ALG_HASH hashAlg, int flags)
{
    int rc;
    int verifyRes = 0;
    WOLFTPM2_KEYBLOB eccKey;
    TPMT_PUBLIC publicTemplate;
    byte sigRs[MAX_ECC_BYTES*2];
    word32 sigRsSz = (word32)sizeof(sigRs);
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigSz;
    byte *r, *s;
    word32 rLen, sLen;
    ecc_key wolfKey;
    int curveSize = TPM2_GetCurveSize(curve);
    int tpmDevId = INVALID_DEVID;
    char nameBuf[48];
#ifdef WOLF_CRYPTO_CB
    TpmCryptoDevCtx tpmCtx;
    byte badDigest[TPM_MAX_DIGEST_SIZE];

    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    tpmCtx.dev = dev;
    tpmCtx.ecdsaKey = &eccKey;
    tpmCtx.storageKey = storageKey;

    if (flags & FLAGS_USE_CRYPTO_CB) {
        rc = wolfTPM2_SetCryptoDevCb(dev, wolfTPM2_CryptoDevCb, &tpmCtx,
            &tpmDevId);
        AssertIntEQ(rc, 0);
    }
#endif

    /* Skip if this TPM doesn't implement the requested hash alg. Some TPMs
     * (e.g. Nuvoton NPCT75x) only support a subset of hashes; the TPM rejects
     * Create with TPM_RC_SIZE param 1, not TPM_RC_HASH, so the existing
     * post-hoc skip-check can't catch it. Query capabilities up front. */
    if (!test_tpm_alg_supported(hashAlg)) {
        printf("Hash alg 0x%x not supported by TPM... Skipping\n", hashAlg);
        goto exit;
    }

    /* -- Use TPM key to sign and verify with wolfCrypt -- */
    /* Create ECC key for signing */
    rc = wolfTPM2_GetKeyTemplate_ECC_ex(&publicTemplate, hashAlg,
        (TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
         TPMA_OBJECT_sign | TPMA_OBJECT_noDA),
         curve, TPM_ALG_ECDSA, hashAlg);
    AssertIntEQ(rc, 0);

    /* Use create key and load key directly instead to make
     * sure the private portion is populated */
    rc = wolfTPM2_CreateKey(dev, &eccKey, &storageKey->handle,
        &publicTemplate, (byte*)gKeyAuth, sizeof(gKeyAuth)-1);
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_LoadKey(dev, &eccKey, &storageKey->handle);
    }
    if ((rc & TPM_RC_HASH) == TPM_RC_HASH) {
        printf("Hash type not supported... Skipping\n");
        goto exit;
    }
    if ((rc & TPM_RC_CURVE) == TPM_RC_CURVE) {
        printf("Curve not supported... Skipping\n");
        goto exit;
    }
    AssertIntEQ(rc, 0);

    /* Sign with TPM */
    rc = wolfTPM2_SignHashScheme(dev, (WOLFTPM2_KEY*)&eccKey, digest, digestSz,
        sigRs, (int*)&sigRsSz, TPM_ALG_ECDSA, hashAlg);
    AssertIntEQ(rc, 0);

    /* Make sure leading zero's not required are trimmed */
    rLen = sLen = sigRsSz / 2;
    r = &sigRs[0];
    s = &sigRs[rLen];

    /* Encode ECDSA Header */
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_rs_raw_to_sig(r, rLen, s, sLen, sig, &sigSz);
    AssertIntEQ(rc, 0);

    /* Initialize wolfCrypt ECC key */
    rc = wc_ecc_init_ex(&wolfKey, NULL, tpmDevId);
    AssertIntEQ(rc, 0);

    /* Convert TPM key to wolfCrypt key for verification */
    rc = wolfTPM2_EccKey_TpmToWolf(dev, (WOLFTPM2_KEY*)&eccKey, &wolfKey);
    AssertIntEQ(rc, 0);

    /* Verify TPM signature with wolfCrypt */
    rc = wc_ecc_verify_hash(sig, sigSz, digest, digestSz, &verifyRes, &wolfKey);
    AssertIntEQ(rc, 0);
    AssertIntEQ(verifyRes, 1); /* 1 indicates successful verification */

#ifdef WOLF_CRYPTO_CB
    /* Drive the invalid-signature branch of the crypto callback: a tampered
     * digest must return verifyRes == 0 with rc == 0 */
    if (flags & FLAGS_USE_CRYPTO_CB) {
        XMEMCPY(badDigest, digest, digestSz);
        badDigest[0] ^= 0xFF;
        verifyRes = 1;
        rc = wc_ecc_verify_hash(sig, sigSz, badDigest, digestSz, &verifyRes,
            &wolfKey);
        AssertIntEQ(rc, 0);
        AssertIntEQ(verifyRes, 0);
    }
#endif

    /* Cleanup first wolfCrypt key */
    wc_ecc_free(&wolfKey);
    wolfTPM2_UnloadHandle(dev, &eccKey.handle);
#ifdef WOLF_CRYPTO_CB
    tpmCtx.ecdsaKey = NULL; /* create new one */
#endif

    /* -- Use wolfCrypt key to sign and verify with TPM -- */
    /* Initialize new wolfCrypt ECC key */
    rc = wc_ecc_init_ex(&wolfKey, NULL, tpmDevId);
    AssertIntEQ(rc, 0);

    /* Generate new ECC key with wolfCrypt */
    rc = wc_ecc_make_key(wolfTPM2_GetRng(dev), curveSize, &wolfKey);
    AssertIntEQ(rc, 0);

    /* Sign with wolfCrypt */
    sigSz = (word32)sizeof(sig);
    rc = wc_ecc_sign_hash(digest, digestSz, sig, &sigSz, wolfTPM2_GetRng(dev),
        &wolfKey);
    AssertIntEQ(rc, 0);
    wolfTPM2_UnloadHandle(dev, &eccKey.handle);

    /* Decode ECDSA Header */
    r = sigRs;
    s = &sigRs[MAX_ECC_BYTES];
    rLen = sLen = MAX_ECC_BYTES;
    rc = wc_ecc_sig_to_rs(sig, sigSz, r, &rLen, s, &sLen);
    AssertIntEQ(rc, 0);

    /* Convert wolfCrypt key to TPM key for verification */
    rc = wolfTPM2_EccKey_WolfToTpm(dev, &wolfKey, (WOLFTPM2_KEY*)&eccKey);
    AssertIntEQ(rc, 0);

    /* combine R and S at key size (zero pad leading) */
    XMEMMOVE(&sigRs[curveSize-rLen], r, rLen);
    XMEMSET(&sigRs[0], 0, curveSize-rLen);
    XMEMMOVE(&sigRs[curveSize + (curveSize-sLen)], s, sLen);
    XMEMSET(&sigRs[curveSize], 0, curveSize-sLen);

    /* Verify wolfCrypt signature with TPM */
    rc = wolfTPM2_VerifyHashScheme(dev, (WOLFTPM2_KEY*)&eccKey, sigRs,
        curveSize*2, digest, digestSz, TPM_ALG_ECDSA, hashAlg);
    AssertIntEQ(rc, 0);

    /* Cleanup */
    wc_ecc_free(&wolfKey);
    wolfTPM2_UnloadHandle(dev, &eccKey.handle);

    XSNPRINTF(nameBuf, sizeof(nameBuf), "Sign/Verify Dig=%d Curve=%d %s%s:",
        digestSz, TPM2_GetCurveSize(curve), TPM2_GetAlgName(hashAlg),
        (flags & FLAGS_USE_CRYPTO_CB) ? " CCB" : "");
    printf("Test TPM Wrapper: %-40s %s\n", nameBuf,
        rc == 0 ? "Passed" : "Failed");

exit:
#ifdef WOLF_CRYPTO_CB
    /* Unregister on every path (incl. skips) so a leaked registration does
     * not make the next SetCryptoDevCb return ALREADY_E on wolfSSL 5.9.2+. */
    if (flags & FLAGS_USE_CRYPTO_CB) {
        wolfTPM2_ClearCryptoDevCb(dev, tpmDevId);
    }
#endif
    (void)tpmDevId;
}

static void test_wolfTPM2_EccSignVerify_All(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* storageKey, int flags)
{
    int i;
    byte digest[TPM_MAX_DIGEST_SIZE];

    for (i = 0; i < (int)sizeof(digest); i++) {
        digest[i] = (byte)i;
    }

    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 20,
        TPM_ECC_NIST_P256, TPM_ALG_SHA256, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 32,
        TPM_ECC_NIST_P256, TPM_ALG_SHA256, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 48,
        TPM_ECC_NIST_P256, TPM_ALG_SHA256, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 64,
        TPM_ECC_NIST_P256, TPM_ALG_SHA256, flags);

#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 20,
        TPM_ECC_NIST_P384, TPM_ALG_SHA384, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 32,
        TPM_ECC_NIST_P384, TPM_ALG_SHA384, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 48,
        TPM_ECC_NIST_P384, TPM_ALG_SHA384, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 64,
        TPM_ECC_NIST_P384, TPM_ALG_SHA384, flags);
#endif

#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 521
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 20,
        TPM_ECC_NIST_P521, TPM_ALG_SHA512, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 32,
        TPM_ECC_NIST_P521, TPM_ALG_SHA512, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 48,
        TPM_ECC_NIST_P521, TPM_ALG_SHA512, flags);
    test_wolfTPM2_EccSignVerifyDig(dev, storageKey, digest, 64,
        TPM_ECC_NIST_P521, TPM_ALG_SHA512, flags);
#endif
}

/* A hash longer than the curve, such as SHA-384 with P-256, is sent whole
 * for the TPM to truncate, so the TPM's own signature verifies. */
static void test_wolfTPM2_EccSignVerify_LongHash(WOLFTPM2_DEV* dev)
{
    int rc;
    WOLFTPM2_KEY eccKey;
    TPMT_PUBLIC publicTemplate;
    byte digest[TPM_SHA384_DIGEST_SIZE];
    byte sig[MAX_ECC_BYTES * 2];
    int sigSz = (int)sizeof(sig);
    int i;

    for (i = 0; i < (int)sizeof(digest); i++) {
        digest[i] = (byte)(0xA0 + i);
    }

    /* sign and decrypt together leave the key scheme as TPM_ALG_NULL */
    rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_NULL);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_CreatePrimaryKey(dev, &eccKey, TPM_RH_OWNER,
        &publicTemplate, NULL, 0);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_SignHashScheme(dev, &eccKey, digest, (int)sizeof(digest),
        sig, &sigSz, TPM_ALG_ECDSA, TPM_ALG_SHA384);
    if (rc == 0) {
        rc = wolfTPM2_VerifyHashScheme(dev, &eccKey, sig, sigSz, digest,
            (int)sizeof(digest), TPM_ALG_ECDSA, TPM_ALG_SHA384);
        AssertIntEQ(rc, 0);

        /* no scheme given and none in the key selects ECDSA, as signing does */
        rc = wolfTPM2_VerifyHashScheme(dev, &eccKey, sig, sigSz, digest,
            (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA384);
        AssertIntEQ(rc, 0);
    }
    wolfTPM2_UnloadHandle(dev, &eccKey.handle);

    printf("Test TPM Wrapper: %-40s %s\n", "Sign/Verify P-256 with SHA-384:",
        rc == 0 ? "Passed" : "Skipped");
}

/* Test with smaller, same and larger digest sizes using different ECC curves.
 * Interop sign and verify with wolfCrypt and TPM */
static void test_wolfTPM2_EccSignVerify(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY storageKey;

    /* Initialize TPM */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Create storage key */
    rc = wolfTPM2_CreateSRK(&dev, &storageKey, TPM_ALG_ECC,
            (byte*)gStorageKeyAuth, sizeof(gStorageKeyAuth)-1);
    AssertIntEQ(rc, 0);

    test_wolfTPM2_EccSignVerify_All(&dev, &storageKey, 0);
    test_wolfTPM2_EccSignVerify_LongHash(&dev);
#ifdef WOLF_CRYPTO_CB
    test_wolfTPM2_EccSignVerify_All(&dev, &storageKey, FLAGS_USE_CRYPTO_CB);
#endif

    wolfTPM2_UnloadHandle(&dev, &storageKey.handle);
    wolfTPM2_Cleanup(&dev);
}
#endif

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM2_PEM_DECODE) && \
    !defined(NO_RSA)
static WOLFTPM2_KEY authKey; /* also used for test_wolfTPM2_PCRPolicy */

static void test_wolfTPM_ImportPublicKey(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    TPM_ALG_ID alg = TPM_ALG_RSA;
    int encType = ENCODING_TYPE_PEM;
    TPMA_OBJECT attributes = (
        TPMA_OBJECT_sign |
        TPMA_OBJECT_noDA |
        TPMA_OBJECT_userWithAuth
    );
    /* public key from ibmtss/utils/policies/rsapubkey.pem */
    const char* pemPublicKey =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAukO2Z2rjxNm7EWi82TpW\n"
        "hXmJo5fPf2enN4KzF35qVM4KjYdpVODWQ377Lq3edqriP1Ji2dUvqoUHNrkfwSOH\n"
        "EHHKWXO++if4o+kI5YdC1MzwXMVHI2Yrn7fAteGArM7Ox9GRcdzmicw38HMWWGtM\n"
        "OBUkaLZnO7rJW1VPQQw1IG9d+hFepXfrNl75zz2S2mceWecFRGBFE8DPW+zMQIMm\n"
        "qFtt9g9+LIw0b1fn13DsMW7JX3J126ZwgTH6BEmSIY04xz2Tz0Z0+GNb+mwDypP9\n"
        "1o0l0ITkETMsfabpGgEfC2x+67lQJR986MyLZ+WDK+3LeT2b4mA2bxpRa6yDrEv/\n"
        "gQIDAQAB\n"
        "-----END PUBLIC KEY-----";

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_ImportPublicKeyBuffer(&dev,
        alg,
        &authKey,
        encType,
        pemPublicKey, (word32)XSTRLEN(pemPublicKey),
        attributes
    );
    AssertIntEQ(rc, 0);

    wolfTPM2_Cleanup(&dev);
}

/* Returns 1 if the connected TPM has at least one PCR allocated in the @alg
 * bank. Lets bank-specific tests adapt to whatever the hardware exposes
 * instead of assuming a fixed bank (e.g. a TPM provisioned with SHA-384 PCRs
 * only). */
static int test_pcr_bank_allocated(TPM_ALG_ID alg)
{
    GetCapability_In in;
    GetCapability_Out out;
    TPML_PCR_SELECTION* sel;
    word32 i;
    int j;

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_PCRS;
    in.property = 0;
    in.propertyCount = 1;
    if (TPM2_GetCapability(&in, &out) != TPM_RC_SUCCESS)
        return 0;

    sel = &out.capabilityData.data.assignedPCR;
    for (i = 0; i < sel->count; i++) {
        if (sel->pcrSelections[i].hash == alg) {
            for (j = 0; j < sel->pcrSelections[i].sizeofSelect; j++) {
                if (sel->pcrSelections[i].pcrSelect[j] != 0)
                    return 1;
            }
        }
    }
    return 0;
}

/* Test vector from ibmtss policy authorize test for SHA2-256 */
static void test_wolfTPM2_PCRPolicy(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    TPM_ALG_ID pcrAlg = TPM_ALG_SHA256;
    const char* aaa = "aaa";
    byte pcrArray[1] = {TPM2_DEMO_PCR_INDEX};
    word32 pcrArraySz = 1;
    byte pcrIndex = pcrArray[0];
    byte digest[WC_SHA256_DIGEST_SIZE];
    word32 digestSz;
    byte pcrHash[WC_SHA256_DIGEST_SIZE];
    word32 pcrHashSz;
    const byte expectedPolicyAuth[] = {
        0xEB, 0xA3, 0xF9, 0x8C,  0x5E, 0xAF, 0x1E, 0xA8,
        0xF9, 0x4F, 0x51, 0x9B,  0x4D, 0x2A, 0x31, 0x83,
        0xEE, 0x79, 0x87, 0x66,  0x72, 0x39, 0x8E, 0x23,
        0x15, 0xD9, 0x33, 0xC2,  0x88, 0xA8, 0xE5, 0x03
    };
    const byte expectedPCRAuth[] = {
        0x76, 0x44, 0xF6, 0x11,  0xEA, 0x10, 0xD7, 0x60,
        0xDA, 0xB9, 0x36, 0xC3,  0x95, 0x1E, 0x1D, 0x85,
        0xEC, 0xDB, 0x84, 0xCE,  0x9A, 0x79, 0x03, 0xDD,
        0xE1, 0xC7, 0xE0, 0xA2,  0xD9, 0x09, 0xA0, 0x13
    };

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* fixup public key to match TCG test vector */
    authKey.pub.publicArea.parameters.rsaDetail.exponent = 0;

    /* Generate authorization policy for public key */
    /* Use public key from "test_wolfTPM_ImportPublicKey" */
    XMEMSET(digest, 0, sizeof(digest)); /* empty old hash */
    digestSz = WC_SHA256_DIGEST_SIZE;
    rc = wolfTPM2_PolicyAuthorizeMake(pcrAlg, &authKey.pub,
        digest, &digestSz, NULL, 0);
    AssertIntEQ(rc, 0);

    AssertIntEQ(XMEMCMP(digest, expectedPolicyAuth, sizeof(expectedPolicyAuth)),
        0);

    /* The remaining checks use fixed SHA-256 PCR vectors. A TPM without a
     * SHA-256 PCR bank allocated cannot match them, so skip that portion
     * rather than fail (the policy-authorize math above still runs). */
    if (!test_pcr_bank_allocated(pcrAlg)) {
        printf("Test TPM Wrapper: %-40s Skipped (no SHA-256 PCR bank)\n",
            "PCRPolicy bank:");
        wolfTPM2_Cleanup(&dev);
        return;
    }

    rc = wolfTPM2_ResetPCR(&dev, pcrIndex);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_ExtendPCR(&dev, pcrIndex, pcrAlg,
        (byte*)aaa, (int)XSTRLEN(aaa));
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_PCRGetDigest(&dev, pcrAlg, pcrArray, pcrArraySz,
        pcrHash, &pcrHashSz);
    AssertIntEQ(rc, 0);

    XMEMSET(digest, 0, sizeof(digest)); /* empty old hash */
    digestSz = WC_SHA256_DIGEST_SIZE;
    rc = wolfTPM2_PolicyPCRMake(pcrAlg, pcrArray, pcrArraySz,
        pcrHash, pcrHashSz, digest, &digestSz);
    AssertIntEQ(rc, 0);

    AssertIntEQ(XMEMCMP(digest, expectedPCRAuth, sizeof(expectedPCRAuth)), 0);

    wolfTPM2_Cleanup(&dev);
}

/* The digest for a PCR list must match what TPM2_PolicyPCR computes for it:
 * one value per selected PCR in ascending order, however the list is written */
static void test_wolfTPM2_PCRGetDigest_Order(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    TPM_ALG_ID pcrAlg = TPM_ALG_SHA256;
    byte pcrArray[3] = {TPM2_DEMO_PCR_INDEX, 0, TPM2_DEMO_PCR_INDEX};
    byte pcrSorted[2] = {0, TPM2_DEMO_PCR_INDEX};
    byte extend[WC_SHA256_DIGEST_SIZE + 1];
    byte pcrHash[WC_SHA256_DIGEST_SIZE];
    byte pcrHashSorted[WC_SHA256_DIGEST_SIZE];
    word32 pcrHashSz = 0;
    byte digest[WC_SHA256_DIGEST_SIZE];
    word32 digestSz;
    byte tpmDigest[WC_SHA256_DIGEST_SIZE];
    word32 tpmDigestSz;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    if (!test_pcr_bank_allocated(pcrAlg)) {
        printf("Test TPM Wrapper: %-40s Skipped (no SHA-256 PCR bank)\n",
            "PCRGetDigest order:");
        wolfTPM2_Cleanup(&dev);
        return;
    }

    /* make the two PCR values differ */
    XMEMSET(extend, 0x5C, sizeof(extend));
    rc = wolfTPM2_ExtendPCR(&dev, TPM2_DEMO_PCR_INDEX, pcrAlg, extend,
        WC_SHA256_DIGEST_SIZE);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_PCRGetDigest(&dev, pcrAlg, pcrArray, (word32)sizeof(pcrArray),
        pcrHash, &pcrHashSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)pcrHashSz, WC_SHA256_DIGEST_SIZE);
    rc = wolfTPM2_PCRGetDigest(&dev, pcrAlg, pcrSorted,
        (word32)sizeof(pcrSorted), pcrHashSorted, &pcrHashSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(XMEMCMP(pcrHash, pcrHashSorted, sizeof(pcrHash)), 0);

    XMEMSET(digest, 0, sizeof(digest));
    digestSz = (word32)sizeof(digest);
    rc = wolfTPM2_PolicyPCRMake(pcrAlg, pcrArray, (word32)sizeof(pcrArray),
        pcrHash, pcrHashSz, digest, &digestSz);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_StartSession(&dev, &session, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_PolicyPCR(&dev, session.handle.hndl, pcrAlg, pcrArray,
        (word32)sizeof(pcrArray));
    AssertIntEQ(rc, 0);
    tpmDigestSz = (word32)sizeof(tpmDigest);
    rc = wolfTPM2_GetPolicyDigest(&dev, session.handle.hndl, tpmDigest,
        &tpmDigestSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ((int)tpmDigestSz, (int)digestSz);
    AssertIntEQ(XMEMCMP(tpmDigest, digest, digestSz), 0);

    /* a NULL or over-long measurement is refused, not truncated */
    rc = wolfTPM2_ExtendPCR(&dev, TPM2_DEMO_PCR_INDEX, pcrAlg, NULL,
        WC_SHA256_DIGEST_SIZE);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_ExtendPCR(&dev, TPM2_DEMO_PCR_INDEX, pcrAlg, extend,
        (int)sizeof(extend));
    AssertIntEQ(rc, BUFFER_E);

    /* an index outside the PCR range is refused */
    pcrArray[1] = (byte)(PCR_LAST + 1);
    rc = wolfTPM2_PCRGetDigest(&dev, pcrAlg, pcrArray, (word32)sizeof(pcrArray),
        pcrHash, &pcrHashSz);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    wolfTPM2_UnloadHandle(&dev, &session.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "PCRGetDigest order:");
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT && WOLFTPM2_PEM_DECODE */

#if defined(HAVE_THREAD_LS) && defined(HAVE_PTHREAD)
#include <pthread.h>

/* Matches src/tpm2.c: with a lock the active context is shared by threads */
#if !defined(WOLFTPM_NO_ACTIVE_THREAD_LS) && (defined(WOLFTPM_NO_LOCK) || \
    defined(WOLFTPM2_NO_WOLFCRYPT) || defined(SINGLE_THREADED))
#define TEST_ACTIVE_CTX_THREAD_LS
#endif

static void* test_wolfTPM2_thread_local_storage_work_thread(void* args)
{
    TPM2_SetActiveCtx((TPM2_CTX*)args);
    return NULL;
}
#endif /* HAVE_THREAD_LS && HAVE_PTHREAD */

/* On transports where the OS owns TPM startup state, Reset/Shutdown decline the
 * command with NOT_COMPILED_IN, but a request for neither is still a success. */
static void test_wolfTPM2_Reset_contract(void)
{
#if defined(WOLFTPM_LINUX_DEV) || defined(WOLFTPM_WINAPI)
    WOLFTPM2_DEV dev;
    int rc;

    XMEMSET(&dev, 0, sizeof(dev));

    /* nothing requested - nothing declined */
    rc = wolfTPM2_Reset(&dev, 0, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* a shutdown was requested and is being refused */
    rc = wolfTPM2_Reset(&dev, 1, 0);
    AssertIntEQ(rc, NOT_COMPILED_IN);

    rc = wolfTPM2_Shutdown(&dev, 0);
    AssertIntEQ(rc, NOT_COMPILED_IN);

    AssertIntEQ(wolfTPM2_Reset(NULL, 0, 0), BAD_FUNC_ARG);

    printf("Test TPM Wrapper: %-40s Passed\n", "Reset contract:");
#elif defined(WOLFTPM_LINUX_DEV_AUTODETECT)
    WOLFTPM2_DEV dev;
    int rc;

    /* A non-negative fd is all this branch inspects: it clears both requests
     * before the shutdown/startup blocks, so no command is sent and the fd is
     * never touched. That makes the contract testable with no TPM present. */
    XMEMSET(&dev, 0, sizeof(dev));
    dev.ctx.fd = 1;

    rc = wolfTPM2_Reset(&dev, 0, 0);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_Reset(&dev, 1, 0);
    AssertIntEQ(rc, NOT_COMPILED_IN);

    rc = wolfTPM2_Shutdown(&dev, 0);
    AssertIntEQ(rc, NOT_COMPILED_IN);

    AssertIntEQ(wolfTPM2_Reset(NULL, 0, 0), BAD_FUNC_ARG);

    printf("Test TPM Wrapper: %-40s Passed\n", "Reset contract:");
#endif
}

#ifdef TEST_CLEANUP_FD
/* Run a Cleanup with a socket in place of /dev/tpmX, the response already
 * queued. Returns the command code that was sent, 0 for none. */
static UINT32 test_cleanup_fd_cc(int useEx, int doShutdown)
{
    static const byte rsp[TPM2_HEADER_SIZE] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00
    };
    WOLFTPM2_DEV dev;
    byte cmd[64];
    int sv[2];
    ssize_t n;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(cmd, 0, sizeof(cmd));
    AssertIntEQ(TPM2_Init_minimal(&dev.ctx), TPM_RC_SUCCESS);
    if (dev.ctx.fd >= 0) {
        close(dev.ctx.fd);
    }
    AssertIntEQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0);
    AssertIntEQ((int)write(sv[1], rsp, sizeof(rsp)), (int)sizeof(rsp));
    dev.ctx.fd = sv[0];

    if (useEx) {
        AssertIntEQ(wolfTPM2_Cleanup_ex(&dev, doShutdown), TPM_RC_SUCCESS);
    }
    else {
        AssertIntEQ(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);
    }

    n = recv(sv[1], cmd, sizeof(cmd), MSG_DONTWAIT);
    close(sv[1]);
    if (n < TPM2_HEADER_SIZE) {
        return 0;
    }
    return ((UINT32)cmd[6] << 24) | ((UINT32)cmd[7] << 16) |
        ((UINT32)cmd[8] << 8) | cmd[9];
}
#endif

/* wolfTPM2_Cleanup sends TPM2_Shutdown, except over an OS TPM driver */
static void test_wolfTPM2_Cleanup_shutdown(void)
{
#if defined(TEST_CLEANUP_FD) || defined(TEST_CLEANUP_IOCB)
#ifdef TEST_CLEANUP_IOCB
    WOLFTPM2_DEV dev;
#endif

#ifdef TEST_CLEANUP_FD
    AssertIntEQ(test_cleanup_fd_cc(1, 1), TPM_CC_Shutdown);
    AssertIntEQ(test_cleanup_fd_cc(1, 0), 0);
    AssertIntEQ(test_cleanup_fd_cc(0, 0), 0);
#endif

#ifdef TEST_CLEANUP_IOCB
    XMEMSET(&dev, 0, sizeof(dev));
    AssertIntEQ(TPM2_Init_ex(&dev.ctx, test_ovf_ioCb, NULL, 0),
        TPM_RC_SUCCESS);
#ifdef TEST_CLEANUP_FD
    if (dev.ctx.fd >= 0) {
        close(dev.ctx.fd);
        dev.ctx.fd = -1;
    }
#endif
    test_ovf_ioCalls = 0;
    AssertIntNE(wolfTPM2_Cleanup(&dev), TPM_RC_SUCCESS);
    AssertIntGT(test_ovf_ioCalls, 0);

    XMEMSET(&dev, 0, sizeof(dev));
    AssertIntEQ(TPM2_Init_ex(&dev.ctx, test_ovf_ioCb, NULL, 0),
        TPM_RC_SUCCESS);
    test_ovf_ioCalls = 0;
    AssertIntEQ(wolfTPM2_Cleanup_ex(&dev, 0), TPM_RC_SUCCESS);
    AssertIntEQ(test_ovf_ioCalls, 0);
#endif

    printf("Test TPM Wrapper: %-40s Passed\n", "Cleanup Shutdown:");
#endif
}

/* TPM2_ObjectChangeAuth leaves the persistent copy with its old auth, so a
 * persistent key is refused before the TPM is contacted. */
static void test_wolfTPM2_ChangeAuthKey_Persistent(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    WOLFTPM2_HANDLE parent;
    const byte auth[] = "newauth";

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&parent, 0, sizeof(parent));
    parent.hndl = TRANSIENT_FIRST;

#ifdef TEST_CLEANUP_IOCB
    AssertIntEQ(TPM2_Init_ex(&dev.ctx, test_ovf_ioCb, NULL, 0),
        TPM_RC_SUCCESS);
#ifdef TEST_CLEANUP_FD
    if (dev.ctx.fd >= 0) {
        close(dev.ctx.fd);
        dev.ctx.fd = -1;
    }
#endif
    test_ovf_ioCalls = 0;
#else
    AssertIntEQ(TPM2_Init_minimal(&dev.ctx), TPM_RC_SUCCESS);
#endif

    key.handle.hndl = PERSISTENT_FIRST;
    AssertIntEQ(wolfTPM2_ChangeAuthKey(&dev, &key, &parent, auth,
        (int)sizeof(auth) - 1), BAD_FUNC_ARG);
    key.handle.hndl = PERSISTENT_LAST;
    AssertIntEQ(wolfTPM2_ChangeAuthKey(&dev, &key, &parent, auth,
        (int)sizeof(auth) - 1), BAD_FUNC_ARG);
    AssertIntEQ(key.handle.hndl, PERSISTENT_LAST);
#ifdef TEST_CLEANUP_IOCB
    AssertIntEQ(test_ovf_ioCalls, 0);
#endif
    wolfTPM2_Cleanup_ex(&dev, 0);
    printf("Test TPM Wrapper: %-40s Passed\n", "ChangeAuthKey persistent:");
}

#ifdef TEST_CLEANUP_FD
/* A response shorter than the size in its header is refused, with a socket in
 * place of /dev/tpmX. */
static void test_TPM2_LinuxDev_ShortResponse(void)
{
    static const byte rsp[TPM2_HEADER_SIZE + 4] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x02, 0xA5, 0x5A
    };
    TPM2_CTX ctx;
    GetRandom_In in;
    GetRandom_Out out;
    int sv[2];
    int i;

    for (i = 0; i < 2; i++) {
        size_t rspSz = (i == 0) ? sizeof(rsp) : TPM2_HEADER_SIZE;

        XMEMSET(&ctx, 0, sizeof(ctx));
        XMEMSET(&in, 0, sizeof(in));
        XMEMSET(&out, 0, sizeof(out));
        AssertIntEQ(TPM2_Init_minimal(&ctx), TPM_RC_SUCCESS);
        if (ctx.fd >= 0) {
            close(ctx.fd);
        }
        AssertIntEQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0);
        AssertIntEQ((int)write(sv[1], rsp, rspSz), (int)rspSz);
        ctx.fd = sv[0];

        in.bytesRequested = 2;
        AssertIntEQ(TPM2_GetRandom(&in, &out),
            (i == 0) ? TPM_RC_SUCCESS : TPM_RC_SIZE);
        AssertIntEQ(out.randomBytes.size, (i == 0) ? 2 : 0);
        TPM2_Cleanup(&ctx);
        close(sv[1]);
    }
    printf("Test TPM Wrapper: %-40s Passed\n", "Linux device short response:");
}
#endif

static void test_wolfTPM2_thread_local_storage(void)
{
#if defined(HAVE_THREAD_LS) && defined(HAVE_PTHREAD)
    pthread_t thread;
    TPM2_CTX ctx;
    TPM2_CTX threadCtx;
    TPM2_CTX* prevCtx = TPM2_GetActiveCtx();

    TPM2_SetActiveCtx(&ctx);
    AssertIntEQ(pthread_create(&thread, NULL,
        test_wolfTPM2_thread_local_storage_work_thread, &threadCtx), 0);
    AssertIntEQ(pthread_join(thread, NULL), 0);
#ifdef TEST_ACTIVE_CTX_THREAD_LS
    AssertTrue(TPM2_GetActiveCtx() == &ctx);
#else
    AssertTrue(TPM2_GetActiveCtx() == &threadCtx);
#endif
    TPM2_SetActiveCtx(prevCtx);

    printf("Test TPM Wrapper: %-40s Passed\n", "Thread Local Storage:");
#else
    printf("Test TPM Wrapper: %-40s Skipped\n", "Thread Local Storage:");
#endif
}

#ifdef WOLFTPM_SPDM
/* Test SPDM wrapper API functions */
static void test_wolfTPM2_SPDM_Functions(void)
{
    int rc;
    WOLFTPM2_DEV dev;
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
    byte rspPubKey[WOLFSPDM_ECC_POINT_SIZE];
#endif
#ifdef WOLFSPDM_NUVOTON
    WOLFSPDM_NUVOTON_STATUS nuvStatus;
#endif
#if defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_NATIONS)
    byte pubKey[256];
    word32 pubKeySz;
#endif
#ifdef WOLFSPDM_NATIONS
    WOLFSPDM_NATIONS_STATUS nStatus;
    TPM2_AUTH_SESSION nationsOrigSess;
#endif

    AssertStrEQ(wolfSPDM_GetErrorString(WOLFSPDM_E_BAD_STATE),
        "Invalid state");
    AssertStrNE(TPM2_GetRCString(WOLFSPDM_E_BAD_STATE),
        "SPDM invalid state");

    /* Initialize device */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Test 1: Parameter validation - NULL args */
    rc = wolfTPM2_SpdmInit(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmConnect(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_SpdmIsConnected(NULL), 0);
    AssertIntEQ(wolfTPM2_SpdmGetSessionId(NULL), 0);
    rc = wolfTPM2_SpdmDisconnect(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmCleanup(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
    XMEMSET(rspPubKey, 0xA5, sizeof(rspPubKey));
    rc = wolfTPM2_SpdmSetResponderPubKey(NULL, rspPubKey,
        sizeof(rspPubKey));
    AssertIntEQ(rc, BAD_FUNC_ARG);
#endif

    /* Test 2: Context lifecycle - init, check state, cleanup */
    rc = wolfTPM2_SpdmInit(&dev);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
    rc = wolfTPM2_SpdmSetResponderPubKey(&dev, NULL, 0);
    AssertIntEQ(rc, WOLFSPDM_E_INVALID_ARG);
    rc = wolfTPM2_SpdmSetResponderPubKey(&dev, rspPubKey,
        sizeof(rspPubKey) - 1);
    AssertIntEQ(rc, WOLFSPDM_E_INVALID_ARG);
    if (!TestWolfTPM2_HasResponderPin()) {
        rc = wolfTPM2_SpdmSetResponderPubKey(&dev, rspPubKey,
            sizeof(rspPubKey));
        AssertIntEQ(rc, WOLFSPDM_SUCCESS);
    }
#endif
    /* When SPDM-only mode is active, auto-SPDM connects during Init.
     * Otherwise, just initialized but not yet connected. */
    if (!dev.ctx.spdmOnlyDetected && !TestWolfTPM2_HasResponderPin()) {
        AssertIntEQ(wolfTPM2_SpdmIsConnected(&dev), 0);
        AssertIntEQ(wolfTPM2_SpdmGetSessionId(&dev), 0);
    }
    else if (TestWolfTPM2_HasResponderPin()) {
        AssertIntEQ(wolfTPM2_SpdmIsConnected(&dev), 1);
        AssertIntNE(wolfTPM2_SpdmGetSessionId(&dev), 0);
    }
    /* Cleanup */
    if (TestWolfTPM2_HasResponderPin() &&
            wolfTPM2_SpdmIsConnected(&dev)) {
        rc = wolfTPM2_SpdmDisconnect(&dev);
        AssertIntEQ(rc, WOLFSPDM_SUCCESS);
    }
    rc = wolfTPM2_SpdmCleanup(&dev);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    /* Idempotent cleanup */
    rc = wolfTPM2_SpdmCleanup(&dev);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

#ifdef WOLFSPDM_NUVOTON
    /* Test 3: Nuvoton-specific parameter validation */
    rc = wolfTPM2_SpdmSetNuvotonMode(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmEnable(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    pubKeySz = sizeof(pubKey);
    rc = wolfTPM2_SpdmGetStatus(NULL, &nuvStatus);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmGetStatus(&dev, NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmGetPubKey(NULL, pubKey, &pubKeySz);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmSetOnlyMode(NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Test 3b: SpdmEnable/Disable must preserve session[0] */
    rc = wolfTPM2_SpdmInit(&dev);
    if (rc == 0) {
        TPM2_AUTH_SESSION origSess;
        /* Set up a distinguishable session[0] state */
        dev.session[0].sessionHandle = HMAC_SESSION_FIRST;
        dev.session[0].sessionAttributes = 0x27;
        dev.session[0].auth.size = 4;
        XMEMCPY(dev.session[0].auth.buffer, "\x01\x02\x03\x04", 4);
        XMEMCPY(&origSess, &dev.session[0], sizeof(origSess));

        /* SpdmEnable may fail (no Nuvoton HW) but must restore session[0] */
        (void)wolfTPM2_SpdmEnable(&dev);
        AssertIntEQ(dev.session[0].sessionHandle, origSess.sessionHandle);
        AssertIntEQ(dev.session[0].sessionAttributes, origSess.sessionAttributes);
        AssertIntEQ(dev.session[0].auth.size, origSess.auth.size);

        /* Restore and test SpdmDisable */
        XMEMCPY(&dev.session[0], &origSess, sizeof(origSess));
        (void)wolfTPM2_SpdmDisable(&dev);
        AssertIntEQ(dev.session[0].sessionHandle, origSess.sessionHandle);
        AssertIntEQ(dev.session[0].sessionAttributes, origSess.sessionAttributes);
        AssertIntEQ(dev.session[0].auth.size, origSess.auth.size);

        wolfTPM2_SpdmCleanup(&dev);
    }
#endif /* WOLFSPDM_NUVOTON */

#ifdef WOLFSPDM_NATIONS
    /* Test 4: Nations-specific parameter validation */
    rc = wolfTPM2_SpdmSetNationsMode(NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmNationsIdentityKeySet(NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    pubKeySz = sizeof(pubKey);
    rc = wolfTPM2_SpdmGetPubKey(NULL, pubKey, &pubKeySz);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    /* Nations PSK wrapper parameter validation */
    rc = wolfTPM2_SpdmConnectNationsPsk(NULL, NULL, 0, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmNationsGetStatus(NULL, &nStatus);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmNationsSetOnlyMode(NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmNationsPskSet(NULL, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    rc = wolfTPM2_SpdmNationsPskClear(NULL, NULL, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Test 4b: SpdmNationsIdentityKeySet must preserve session[0] */
    dev.session[0].sessionHandle = HMAC_SESSION_FIRST;
    dev.session[0].sessionAttributes = 0x27;
    dev.session[0].auth.size = 4;
    XMEMCPY(dev.session[0].auth.buffer, "\x01\x02\x03\x04", 4);
    XMEMCPY(&nationsOrigSess, &dev.session[0], sizeof(nationsOrigSess));

    /* May fail (no Nations HW) but must restore session[0] */
    (void)wolfTPM2_SpdmNationsIdentityKeySet(&dev, 1);
    AssertIntEQ(dev.session[0].sessionHandle, nationsOrigSess.sessionHandle);
    AssertIntEQ(dev.session[0].sessionAttributes,
        nationsOrigSess.sessionAttributes);
    AssertIntEQ(dev.session[0].auth.size, nationsOrigSess.auth.size);
#endif /* WOLFSPDM_NATIONS */

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s Passed\n", "SPDM Functions:");
}
#endif /* WOLFTPM_SPDM */

#ifdef WOLFTPM_SWTPM
/* Pin the swtpm response-size bounds so a mutation dropping either the
 * lower (header) or upper (buffer) bound is caught. */
static void test_TPM2_SwtpmValidateRspSz(void)
{
    int packetSize = 4096;

    AssertIntEQ(TPM2_SwtpmValidateRspSz(packetSize, TPM2_HEADER_SIZE),
        TPM_RC_SUCCESS);
    AssertIntEQ(TPM2_SwtpmValidateRspSz(packetSize, (uint32_t)packetSize),
        TPM_RC_SUCCESS);

    AssertIntEQ(TPM2_SwtpmValidateRspSz(packetSize, TPM2_HEADER_SIZE - 1),
        TPM_RC_FAILURE);
    AssertIntEQ(TPM2_SwtpmValidateRspSz(packetSize, (uint32_t)packetSize + 1),
        TPM_RC_FAILURE);
    AssertIntEQ(TPM2_SwtpmValidateRspSz(packetSize, 0xFFFFFFFFUL),
        TPM_RC_FAILURE);

    printf("Test TPM2:        %-40s Passed\n", "Swtpm ValidateRspSz:");
}
#endif /* WOLFTPM_SWTPM */

#if !defined(NO_FILESYSTEM) && !defined(NO_WRITE_TEMP_FILES) && \
    !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
/* Create a temp file for writing with owner-only permissions, so the test
 * does not leave a world-writable file as plain fopen("wb") would. */
static XFILE openTestFileWrite(const char* fn)
{
#if defined(__linux__) || defined(__APPLE__) || defined(__unix__)
    int fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return XBADFILE;
    }
    return fdopen(fd, "wb");
#else
    return XFOPEN(fn, "wb");
#endif
}

/* Craft a key-blob file with a small valid public area and an oversized
 * private tail, then load it with readKeyBlob(). A canary placed directly
 * after the keyblob catches any write past it. No TPM is required. */
static void test_readKeyBlob_PrivOverflow(void)
{
    int rc;
    int pubAreaSize = 0;
    word32 i;
    size_t privTailSz, remaining, chunk;
    UINT16 privSizeMarker;
    UINT16 bigMarker;
    XFILE fp;
    byte pubAreaBuffer[sizeof(TPM2B_PUBLIC)];
    byte filler[64];
    WOLFTPM2_KEYBLOB tmpl;
    const char* filename = "keyblob_overflow_test.raw";
    struct {
        WOLFTPM2_KEYBLOB key;
        byte canary[128];
    } guarded;

    XMEMSET(&tmpl, 0, sizeof(tmpl));

    /* Build a real minimal public area so TPM2_ParsePublic() accepts it and
     * readKeyBlob proceeds to the private read. */
    rc = wolfTPM2_GetKeyTemplate_ECC(&tmpl.pub.publicArea,
        TPMA_OBJECT_sign | TPMA_OBJECT_userWithAuth | TPMA_OBJECT_noDA,
        TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
    AssertIntEQ(rc, 0);
    rc = TPM2_AppendPublic(pubAreaBuffer, (word32)sizeof(pubAreaBuffer),
        &pubAreaSize, &tmpl.pub);
    AssertIntEQ(rc, 0);

    /* Private tail longer than the destination so the pre-fix path, which
     * reads the whole remaining file into &key->priv, overflows past the
     * keyblob. Keep the size marker small and valid so the post-read sanity
     * check passes. */
    privTailSz = sizeof(guarded.key.priv) + sizeof(filler);
    privSizeMarker = 32;

    fp = openTestFileWrite(filename);
    AssertNotNull(fp);
    XFWRITE(&tmpl.pub.size, 1, sizeof(tmpl.pub.size), fp);
    XFWRITE(pubAreaBuffer, 1, sizeof(UINT16) + tmpl.pub.size, fp);
    XFWRITE(&privSizeMarker, 1, sizeof(privSizeMarker), fp);
    XMEMSET(filler, 0xAB, sizeof(filler));
    remaining = privTailSz - sizeof(privSizeMarker);
    while (remaining > 0) {
        chunk = (remaining < sizeof(filler)) ? remaining : sizeof(filler);
        XFWRITE(filler, 1, chunk, fp);
        remaining -= chunk;
    }
    XFCLOSE(fp);

    XMEMSET(&guarded, 0, sizeof(guarded));
    XMEMSET(guarded.canary, 0x5A, sizeof(guarded.canary));

    rc = readKeyBlob(filename, &guarded.key);
    (void)rc;

    for (i = 0; i < sizeof(guarded.canary); i++) {
        AssertIntEQ(guarded.canary[i], 0x5A);
    }

    remove(filename);

    /* Rejection branch: priv.size marker larger than the destination buffer
     * must be refused with BUFFER_E before any bytes are read. */
    bigMarker = (UINT16)(sizeof(guarded.key.priv.buffer) + 1);
    fp = openTestFileWrite(filename);
    AssertNotNull(fp);
    XFWRITE(&tmpl.pub.size, 1, sizeof(tmpl.pub.size), fp);
    XFWRITE(pubAreaBuffer, 1, sizeof(UINT16) + tmpl.pub.size, fp);
    XFWRITE(&bigMarker, 1, sizeof(bigMarker), fp);
    XFCLOSE(fp);
    XMEMSET(&guarded, 0, sizeof(guarded));
    rc = readKeyBlob(filename, &guarded.key);
    AssertIntEQ(rc, BUFFER_E);
    remove(filename);

    /* Rejection branch: pub.size marker larger than the public area buffer. */
    bigMarker = (UINT16)sizeof(pubAreaBuffer);
    fp = openTestFileWrite(filename);
    AssertNotNull(fp);
    XFWRITE(&bigMarker, 1, sizeof(bigMarker), fp);
    XFCLOSE(fp);
    XMEMSET(&guarded, 0, sizeof(guarded));
    rc = readKeyBlob(filename, &guarded.key);
    AssertIntEQ(rc, BUFFER_E);
    remove(filename);

    printf("Test TPM Wrapper: %-40s Passed\n", "readKeyBlob priv overflow:");
}
#endif

/* Test creating key and exporting keyblob as buffer,
 * importing and loading key. */
static void test_wolfTPM2_KeyBlob(TPM_ALG_ID alg)
{
    int rc;
    TPM_HANDLE handle;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEYBLOB key;
    byte blob[sizeof(TPM2B_PUBLIC) + sizeof(TPM2B_PRIVATE)];
    TPMT_PUBLIC publicTemplate;
    word32 privBufferSz, pubBufferSz;
    word32 privSizeOff;
    int blobSz;
    char nameBuf[32];

    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&publicTemplate, 0, sizeof(publicTemplate));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    if (alg == TPM_ALG_ECC)
        handle = TPM2_DEMO_STORAGE_KEY_HANDLE;
    else /* RSA */
        handle = TPM2_DEMO_STORAGE_EC_KEY_HANDLE;

    /* Load or create the SRK */
    rc = wolfTPM2_ReadPublicKey(&dev, &srk, handle);
    if ((rc & RC_MAX_FMT1) == TPM_RC_HANDLE) {
        rc = wolfTPM2_CreateSRK(&dev, &srk, alg,
            (byte*)gStorageKeyAuth, sizeof(gStorageKeyAuth)-1);
        AssertIntEQ(rc, 0);
    }
    else {
        srk.handle.auth.size = sizeof(gStorageKeyAuth)-1;
        XMEMCPY(srk.handle.auth.buffer, gStorageKeyAuth, srk.handle.auth.size);
    }

    if (alg == TPM_ALG_ECC) {
        rc = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
            TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
            TPMA_OBJECT_decrypt | TPMA_OBJECT_sign | TPMA_OBJECT_noDA,
            TPM_ECC_NIST_P256, TPM_ALG_NULL);
    }
    else { /* RSA */
        rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
            TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
            TPMA_OBJECT_decrypt | TPMA_OBJECT_sign | TPMA_OBJECT_noDA);
    }
    AssertIntEQ(rc, 0);

    /* Create key under SRK and get encrypted private and public from TPM */
    rc = wolfTPM2_CreateKey(&dev, &key, &srk.handle, &publicTemplate,
        (byte*)gKeyAuth, sizeof(gKeyAuth)-1);
    AssertIntEQ(rc, 0);

    /* Test getting size only */
    rc = wolfTPM2_GetKeyBlobAsSeparateBuffers(NULL, &pubBufferSz,
        NULL, &privBufferSz, &key);
    AssertIntEQ(rc, LENGTH_ONLY_E);

    AssertIntLT(pubBufferSz + privBufferSz, sizeof(blob));

    /* Test exporting private and public parts separately */
    rc = wolfTPM2_GetKeyBlobAsSeparateBuffers(blob, &pubBufferSz,
        blob +pubBufferSz, &privBufferSz, &key);
    AssertIntEQ(rc, 0);

    /* Test getting size only */
    rc = wolfTPM2_GetKeyBlobAsBuffer(NULL, sizeof(blob), &key);
    AssertIntGT(rc, 0);

    /* Export private and public key */
    rc = wolfTPM2_GetKeyBlobAsBuffer(blob, sizeof(blob), &key);
    AssertIntGT(rc, 0);

    blobSz = rc;

    /* A private size beyond its buffer must not be exported */
    key.priv.size = (UINT16)sizeof(key.priv.buffer) + 1;
    rc = wolfTPM2_GetKeyBlobAsBuffer(NULL, sizeof(blob), &key);
    AssertIntEQ(rc, BUFFER_E);
    rc = wolfTPM2_GetKeyBlobAsBuffer(blob, sizeof(blob), &key);
    AssertIntEQ(rc, BUFFER_E);
    rc = wolfTPM2_GetKeyBlobAsSeparateBuffers(NULL, &pubBufferSz,
        NULL, &privBufferSz, &key);
    AssertIntEQ(rc, BUFFER_E);

    /* A rejected blob must not leave its sizes behind in the key */
    privSizeOff = (word32)(sizeof(key.pub.size) + sizeof(UINT16) +
        key.pub.size);
    blob[privSizeOff] ^= 0xFF;
    blob[privSizeOff + 1] ^= 0xFF;
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, blobSz);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(key.priv.size, 0);
    AssertIntEQ(key.pub.size, 0);
    blob[privSizeOff] ^= 0xFF;
    blob[privSizeOff + 1] ^= 0xFF;

    /* A public size beyond its buffer, a blob cut short and data after the
     * private area are each refused whole */
    blob[0] ^= 0xFF;
    blob[1] ^= 0xFF;
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, blobSz);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(key.pub.size, 0);
    blob[0] ^= 0xFF;
    blob[1] ^= 0xFF;
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, 1);
    AssertIntEQ(rc, BUFFER_E);
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, privSizeOff - 1);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(key.pub.size, 0);
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, privSizeOff + 1);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(key.pub.size, 0);
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, blobSz - 1);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(key.pub.size, 0);
    AssertIntEQ(key.priv.size, 0);
    AssertIntLT(blobSz, (int)sizeof(blob));
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, blobSz + 1);
    AssertIntEQ(rc, BUFFER_E);
    AssertIntEQ(key.pub.size, 0);
    AssertIntEQ(key.priv.size, 0);

    /* Reset the originally created key */
    XMEMSET(&key, 0, sizeof(key));

    /* Load key blob (private/public) from buffer */
    rc = wolfTPM2_SetKeyBlobFromBuffer(&key, blob, blobSz);
    AssertIntEQ(rc, 0);
    key.handle.auth.size = sizeof(gKeyAuth)-1;
    XMEMCPY(key.handle.auth.buffer, gKeyAuth, key.handle.auth.size);

    /* Load key to TPM and get temp handle */
    rc = wolfTPM2_LoadKey(&dev, &key, &srk.handle);
    AssertIntEQ(rc, 0);

    wolfTPM2_UnloadHandle(&dev, &key.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);

    snprintf(nameBuf, sizeof(nameBuf), "KeyBlob %s:", TPM2_GetAlgName(alg));
    printf("Test TPM Wrapper: %-40s %s\n", nameBuf,
        rc == 0 ? "Passed" : "Failed");
}

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG)
#include "rsa_keygen.h"
#endif

/* Test DecodeRsaDer/DecodeEccDer default attributes for private key imports */
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_ASN)
static void test_wolfTPM2_DecodeDer_DefaultAttribs(void)
{
#ifdef HAVE_ECC
    int rc;
    TPM2B_PUBLIC pub;
    TPM2B_SENSITIVE sens;
    TPMA_OBJECT attrs;
    /* ECC P-256 private key DER (from certs/example-ecc256-key.der) */
    static const byte eccKeyDer[] = {
        0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20, 0x45, 0xb6, 0x69, 0x02,
        0x73, 0x9c, 0x6c, 0x85, 0xa1, 0x38, 0x5b, 0x72, 0xe8, 0xe8, 0xc7,
        0xac, 0xc4, 0x03, 0x8d, 0x53, 0x35, 0x04, 0xfa, 0x6c, 0x28, 0xdc,
        0x34, 0x8d, 0xe1, 0xa8, 0x09, 0x8c, 0xa0, 0x0a, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42,
        0x00, 0x04, 0xbb, 0x33, 0xac, 0x4c, 0x27, 0x50, 0x4a, 0xc6, 0x4a,
        0xa5, 0x04, 0xc3, 0x3c, 0xde, 0x9f, 0x36, 0xdb, 0x72, 0x2d, 0xce,
        0x94, 0xea, 0x2b, 0xfa, 0xcb, 0x20, 0x09, 0x39, 0x2c, 0x16, 0xe8,
        0x61, 0x02, 0xe9, 0xaf, 0x4d, 0xd3, 0x02, 0x93, 0x9a, 0x31, 0x5b,
        0x97, 0x92, 0x21, 0x7f, 0xf0, 0xcf, 0x18, 0xda, 0x91, 0x11, 0x02,
        0x34, 0x86, 0xe8, 0x20, 0x58, 0x33, 0x0b, 0x80, 0x34, 0x89, 0xd8
    };

    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&sens, 0, sizeof(sens));

    /* Call with attributes=0 and sens!=NULL (private key import) */
    rc = wolfTPM2_DecodeEccDer(eccKeyDer, (word32)sizeof(eccKeyDer),
        &pub, &sens, 0);
    AssertIntEQ(rc, 0);

    attrs = pub.publicArea.objectAttributes;

    /* For imported private keys, restricted must NOT be set when both
     * sign and decrypt are set (TPM 2.0 Part 2 Table 31) */
    AssertIntEQ(attrs & TPMA_OBJECT_restricted, 0);

    /* sensitiveDataOrigin must NOT be set for imported keys */
    AssertIntEQ(attrs & TPMA_OBJECT_sensitiveDataOrigin, 0);

    /* sign and decrypt should both be set for general-purpose imported keys */
    AssertTrue(attrs & TPMA_OBJECT_sign);
    AssertTrue(attrs & TPMA_OBJECT_decrypt);

    /* userWithAuth should be set */
    AssertTrue(attrs & TPMA_OBJECT_userWithAuth);

    /* When both sign and decrypt are set, scheme must be NULL */
    AssertIntEQ(pub.publicArea.parameters.eccDetail.scheme.scheme,
        TPM_ALG_NULL);
#endif
    /* Note: DecodeRsaDer uses the same default attribute and scheme logic
     * as DecodeEccDer — validated by the ECC test above. RSA DER key is
     * too large (1217 bytes) to embed inline for a unit test. */

    printf("Test TPM Wrapper: %-40s Passed\n", "DecodeDer DefaultAttribs:");
}

#if defined(HAVE_ECC) && defined(HAVE_ECC_KOBLITZ) && \
    defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG)
/* A curve with no TPM curve ID is refused, and pub stays as it was */
static void test_wolfTPM2_DecodeEccDer_UnsupportedCurve(void)
{
    WC_RNG rng;
    ecc_key eccKey;
    byte derBuf[256];
    int derSz;
    TPM2B_PUBLIC pub;
    TPM2B_PUBLIC zero;

    if (wc_ecc_get_curve_idx(ECC_SECP256K1) == ECC_CURVE_INVALID) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "DecodeEccDer other curve:");
        return;
    }
    AssertIntEQ(wc_InitRng(&rng), 0);
    AssertIntEQ(wc_ecc_init(&eccKey), 0);
    AssertIntEQ(wc_ecc_make_key_ex(&rng, 32, &eccKey, ECC_SECP256K1), 0);
    PRIVATE_KEY_UNLOCK();
    derSz = wc_EccKeyToDer(&eccKey, derBuf, (word32)sizeof(derBuf));
    PRIVATE_KEY_LOCK();
    AssertIntGT(derSz, 0);
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&zero, 0, sizeof(zero));
    AssertIntEQ(wolfTPM2_DecodeEccDer(derBuf, (word32)derSz, &pub, NULL, 0),
        ECC_CURVE_OID_E);
    AssertIntEQ(XMEMCMP(&pub, &zero, sizeof(pub)), 0);
    wc_ecc_free(&eccKey);
    wc_FreeRng(&rng);
    printf("Test TPM Wrapper: %-40s Passed\n", "DecodeEccDer other curve:");
}
#endif

/* Verify the AES wrap-key strength selected by wolfTPM2_DecodeRsaDer /
 * wolfTPM2_DecodeEccDer scales with the imported parent's strength: 2048-bit
 * RSA / P-256 -> AES-128, 3072-bit RSA / P-384 -> AES-256. */
static void test_wolfTPM2_DecodeDer_WrapKeyScaling(void)
{
#if defined(HAVE_ECC) && defined(WOLFSSL_KEY_GEN) && \
    !defined(WC_NO_RNG)
    int rc;
    WC_RNG rng;
    ecc_key eccKey;
    byte derBuf[1024];
    int derSz;
    TPM2B_PUBLIC pub;
    const TPMA_OBJECT restrictedDecrypt =
        TPMA_OBJECT_restricted | TPMA_OBJECT_decrypt;
#if !defined(NO_RSA)
    RsaKey rsaKey;
    byte rsaDer[2048];
    int rsaDerSz;
#endif

    AssertIntEQ(wc_InitRng(&rng), 0);

    /* P-256 -> AES-128 */
    AssertIntEQ(wc_ecc_init(&eccKey), 0);
    AssertIntEQ(wc_ecc_make_key_ex(&rng, 32, &eccKey, ECC_SECP256R1), 0);
    PRIVATE_KEY_UNLOCK();
    derSz = wc_EccKeyToDer(&eccKey, derBuf, (word32)sizeof(derBuf));
    PRIVATE_KEY_LOCK();
    AssertIntGT(derSz, 0);
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_DecodeEccDer(derBuf, (word32)derSz, &pub, NULL,
        restrictedDecrypt);
    AssertIntEQ(rc, 0);
    AssertIntEQ(pub.publicArea.parameters.eccDetail.symmetric.algorithm,
        TPM_ALG_AES);
    AssertIntEQ(pub.publicArea.parameters.eccDetail.symmetric.keyBits.aes,
        128);
    wc_ecc_free(&eccKey);

    /* P-384 -> AES-256 */
    AssertIntEQ(wc_ecc_init(&eccKey), 0);
    AssertIntEQ(wc_ecc_make_key_ex(&rng, 48, &eccKey, ECC_SECP384R1), 0);
    PRIVATE_KEY_UNLOCK();
    derSz = wc_EccKeyToDer(&eccKey, derBuf, (word32)sizeof(derBuf));
    PRIVATE_KEY_LOCK();
    AssertIntGT(derSz, 0);
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_DecodeEccDer(derBuf, (word32)derSz, &pub, NULL,
        restrictedDecrypt);
    AssertIntEQ(rc, 0);
    AssertIntEQ(pub.publicArea.parameters.eccDetail.symmetric.algorithm,
        TPM_ALG_AES);
    AssertIntEQ(pub.publicArea.parameters.eccDetail.symmetric.keyBits.aes,
        256);
    wc_ecc_free(&eccKey);

#if !defined(NO_RSA)
    /* 2048-bit RSA -> AES-128 */
    AssertIntEQ(wc_InitRsaKey(&rsaKey, NULL), 0);
    AssertIntEQ(test_MakeRsaKey(&rsaKey, 2048, WC_RSA_EXPONENT, &rng), 0);
    rsaDerSz = wc_RsaKeyToDer(&rsaKey, rsaDer, (word32)sizeof(rsaDer));
    AssertIntGT(rsaDerSz, 0);
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_DecodeRsaDer(rsaDer, (word32)rsaDerSz, &pub, NULL,
        restrictedDecrypt);
    AssertIntEQ(rc, 0);
    AssertIntEQ(pub.publicArea.parameters.rsaDetail.symmetric.algorithm,
        TPM_ALG_AES);
    AssertIntEQ(pub.publicArea.parameters.rsaDetail.symmetric.keyBits.aes,
        128);
    wc_FreeRsaKey(&rsaKey);

    /* 3072-bit RSA -> AES-256 */
    AssertIntEQ(wc_InitRsaKey(&rsaKey, NULL), 0);
    AssertIntEQ(test_MakeRsaKey(&rsaKey, 3072, WC_RSA_EXPONENT, &rng), 0);
    rsaDerSz = wc_RsaKeyToDer(&rsaKey, rsaDer, (word32)sizeof(rsaDer));
    AssertIntGT(rsaDerSz, 0);
    XMEMSET(&pub, 0, sizeof(pub));
    rc = wolfTPM2_DecodeRsaDer(rsaDer, (word32)rsaDerSz, &pub, NULL,
        restrictedDecrypt);
    AssertIntEQ(rc, 0);
    AssertIntEQ(pub.publicArea.parameters.rsaDetail.symmetric.algorithm,
        TPM_ALG_AES);
    AssertIntEQ(pub.publicArea.parameters.rsaDetail.symmetric.keyBits.aes,
        256);
    wc_FreeRsaKey(&rsaKey);
#endif /* !NO_RSA */

    wc_FreeRng(&rng);
    printf("Test TPM Wrapper: %-40s Passed\n", "DecodeDer WrapKeyScaling:");
#endif /* HAVE_ECC && WOLFSSL_KEY_GEN && !WC_NO_RNG */
}
#endif /* !WOLFTPM2_NO_WOLFCRYPT && !NO_ASN */

#define TEST_RSA_MAX_HANDLE 0x81000230

/* An RSA key of the largest size the build supports is created, loaded,
 * signs, encrypts, is imported and persists. */
static void test_wolfTPM2_RsaMaxKeyBits(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY key;
    WOLFTPM2_KEY persist;
    WOLFTPM2_KEYBLOB blob;
    TPMT_PUBLIC publicTemplate;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte sig[MAX_RSA_KEY_BYTES];
    byte cipher[MAX_RSA_KEY_BYTES];
    byte plain[TPM_SHA256_DIGEST_SIZE];
    int sigSz, cipherSz, plainSz;
    const int modSz = MAX_RSA_KEY_BITS / 8;
#if defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG)
    WOLFTPM2_KEY imported;
    RsaKey wolfKey;
    WC_RNG rng;
    byte e[sizeof(word32)];
    byte n[MAX_RSA_KEY_BYTES];
    byte d[MAX_RSA_KEY_BYTES];
    byte p[MAX_RSA_KEY_BYTES];
    byte q[MAX_RSA_KEY_BYTES];
    word32 eSz, nSz, dSz, pSz, qSz;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&persist, 0, sizeof(persist));
    XMEMSET(&blob, 0, sizeof(blob));
    XMEMSET(digest, 0x5A, sizeof(digest));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "RSA max key bits:");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_RSA, NULL, 0);
    if (rc != 0) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper: %-40s Skipped\n", "RSA max key bits:");
        return;
    }

    rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA);
    AssertIntEQ(rc, 0);
    publicTemplate.parameters.rsaDetail.keyBits = MAX_RSA_KEY_BITS;
    rc = wolfTPM2_CreateKey(&dev, &blob, &srk.handle, &publicTemplate,
        NULL, 0);
    if (rc == (TPM_RC_VALUE | TPM_RC_P | TPM_RC_2)) {
        /* the TPM does not create RSA keys of this size */
        wolfTPM2_UnloadHandle(&dev, &srk.handle);
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "RSA max key bits:");
        return;
    }
    AssertIntEQ(rc, 0);
    AssertIntEQ(blob.pub.publicArea.unique.rsa.size, modSz);
    rc = wolfTPM2_LoadKey(&dev, &blob, &srk.handle);
    AssertIntEQ(rc, 0);
    XMEMCPY(&key.handle, &blob.handle, sizeof(key.handle));
    XMEMCPY(&key.pub, &blob.pub, sizeof(key.pub));

    sigSz = (int)sizeof(sig);
    rc = wolfTPM2_SignHashScheme(&dev, &key, digest, (int)sizeof(digest),
        sig, &sigSz, TPM_ALG_RSASSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    AssertIntEQ(sigSz, modSz);
    rc = wolfTPM2_VerifyHashScheme(&dev, &key, sig, sigSz, digest,
        (int)sizeof(digest), TPM_ALG_RSASSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);

    cipherSz = (int)sizeof(cipher);
    rc = wolfTPM2_RsaEncrypt(&dev, &key, TPM_ALG_OAEP, digest,
        (int)sizeof(digest), cipher, &cipherSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(cipherSz, modSz);
    plainSz = (int)sizeof(plain);
    rc = wolfTPM2_RsaDecrypt(&dev, &key, TPM_ALG_OAEP, cipher, cipherSz,
        plain, &plainSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(plainSz, (int)sizeof(digest));
    AssertIntEQ(XMEMCMP(plain, digest, sizeof(digest)), 0);

#if defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG)
    XMEMSET(&imported, 0, sizeof(imported));
    AssertIntEQ(wc_InitRng(&rng), 0);
    AssertIntEQ(wc_InitRsaKey(&wolfKey, NULL), 0);
    AssertIntEQ(test_MakeRsaKey(&wolfKey, MAX_RSA_KEY_BITS, WC_RSA_EXPONENT,
        &rng), 0);
    eSz = (word32)sizeof(e);
    nSz = dSz = pSz = qSz = (word32)sizeof(n);
    PRIVATE_KEY_UNLOCK();
    AssertIntEQ(wc_RsaExportKey(&wolfKey, e, &eSz, n, &nSz, d, &dSz, p, &pSz,
        q, &qSz), 0);
    PRIVATE_KEY_LOCK();
    rc = wolfTPM2_LoadRsaPrivateKey(&dev, &srk, &imported, n, nSz,
        WC_RSA_EXPONENT, q, qSz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(imported.pub.publicArea.unique.rsa.size, modSz);
    sigSz = (int)sizeof(sig);
    rc = wolfTPM2_SignHashScheme(&dev, &imported, digest,
        (int)sizeof(digest), sig, &sigSz, TPM_ALG_RSASSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    AssertIntEQ(sigSz, modSz);
    rc = wolfTPM2_VerifyHashScheme(&dev, &imported, sig, sigSz, digest,
        (int)sizeof(digest), TPM_ALG_RSASSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    wolfTPM2_UnloadHandle(&dev, &imported.handle);
    wc_FreeRsaKey(&wolfKey);
    wc_FreeRng(&rng);
#endif

    if (wolfTPM2_ReadPublicKey(&dev, &persist, TEST_RSA_MAX_HANDLE) == 0) {
        AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);
    }
    rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_OWNER, &key, TEST_RSA_MAX_HANDLE);
    AssertIntEQ(rc, 0);
    XMEMSET(&persist, 0, sizeof(persist));
    rc = wolfTPM2_ReadPublicKey(&dev, &persist, TEST_RSA_MAX_HANDLE);
    AssertIntEQ(rc, 0);
    AssertIntEQ(persist.pub.publicArea.unique.rsa.size, modSz);
    AssertIntEQ(XMEMCMP(persist.pub.publicArea.unique.rsa.buffer,
        blob.pub.publicArea.unique.rsa.buffer, (size_t)modSz), 0);
    sigSz = (int)sizeof(sig);
    rc = wolfTPM2_SignHashScheme(&dev, &persist, digest, (int)sizeof(digest),
        sig, &sigSz, TPM_ALG_RSASSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    AssertIntEQ(sigSz, modSz);
    AssertIntEQ(wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &persist), 0);

    wolfTPM2_UnloadHandle(&dev, &key.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "RSA max key bits:");
#endif
}

/* A key without a scheme of its own signs and verifies as RSASSA SHA-256 */
static void test_wolfTPM2_RsaNullScheme(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_RSA)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY key;
    TPMT_PUBLIC publicTemplate;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte sig[MAX_RSA_KEY_BYTES];
    int sigSz = (int)sizeof(sig);

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(digest, 0x5A, sizeof(digest));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "RSA NULL scheme:");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_RSA, NULL, 0);
    if (rc != 0) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper: %-40s Skipped\n", "RSA NULL scheme:");
        return;
    }
    rc = wolfTPM2_GetKeyTemplate_RSA(&publicTemplate,
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign | TPMA_OBJECT_decrypt | TPMA_OBJECT_noDA);
    AssertIntEQ(rc, 0);
    AssertIntEQ(publicTemplate.parameters.rsaDetail.scheme.scheme,
        TPM_ALG_NULL);
    rc = wolfTPM2_CreateAndLoadKey(&dev, &key, &srk.handle, &publicTemplate,
        NULL, 0);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_SignHash(&dev, &key, digest, (int)sizeof(digest), sig,
        &sigSz);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_VerifyHashScheme(&dev, &key, sig, sigSz, digest,
        (int)sizeof(digest), TPM_ALG_RSASSA, TPM_ALG_SHA256);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_VerifyHash(&dev, &key, sig, sigSz, digest,
        (int)sizeof(digest));
    AssertIntEQ(rc, 0);
    digest[0] ^= 1;
    rc = wolfTPM2_VerifyHash(&dev, &key, sig, sigSz, digest,
        (int)sizeof(digest));
    AssertIntNE(rc, 0);

    /* a hash left over from an earlier key in the struct is not used */
    key.pub.publicArea.parameters.rsaDetail.scheme.details.anySig.hashAlg =
        TPM_ALG_SHA384;
    sigSz = (int)sizeof(sig);
    rc = wolfTPM2_SignHash(&dev, &key, digest, (int)sizeof(digest), sig,
        &sigSz);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_VerifyHash(&dev, &key, sig, sigSz, digest,
        (int)sizeof(digest));
    AssertIntEQ(rc, 0);

    wolfTPM2_UnloadHandle(&dev, &key.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "RSA NULL scheme:");
#endif
}

/* An imported ECC key without a scheme of its own signs the whole digest. A
 * digest of the SHA-256 size does not need the hash of the curve, and one
 * between the two sizes is padded. */
static void test_wolfTPM2_EccImportNullScheme(void)
{
#if defined(WOLFTPM2_USE_WOLF_RNG) && defined(WOLFTPM2_PRIVATE_IMPORT) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_VERIFY) && defined(HAVE_ECC_KEY_EXPORT) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(NO_ASN) && !defined(WOLFTPM2_NO_ASN)
    static const struct {
        const char* name;
        int curveId;
        int keySz;
        int digestSz;
        TPM_ALG_ID hashAlg;
    } curves[] = {
        { "ECC P-256 import NULL scheme:", ECC_SECP256R1, 32,
            TPM_SHA256_DIGEST_SIZE, TPM_ALG_SHA256 },
        { "ECC P-384 import NULL scheme:", ECC_SECP384R1, 48,
            TPM_SHA384_DIGEST_SIZE, TPM_ALG_SHA384 },
        { "ECC P-521 import NULL scheme:", ECC_SECP521R1, 66,
            TPM_SHA512_DIGEST_SIZE, TPM_ALG_SHA512 }
    };
    int rc, i, sigSz, digestSz, verifyRes;
    word32 derSz;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEY key;
    ecc_key wolfKey;
    byte digest[TPM_SHA512_DIGEST_SIZE];
    byte sig[MAX_ECC_BYTES * 2];
    byte der[ECC_MAX_SIG_SIZE];

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(digest, 0x5A, sizeof(digest));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM Wrapper: %-40s Skipped\n", "ECC import NULL scheme:");
        return;
    }
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
    if (rc != 0) {
        wolfTPM2_Cleanup(&dev);
        printf("Test TPM Wrapper: %-40s Skipped\n", "ECC import NULL scheme:");
        return;
    }
    for (i = 0; i < (int)(sizeof(curves) / sizeof(curves[0])); i++) {
        if (curves[i].keySz > MAX_ECC_BYTES ||
                curves[i].keySz > MAX_ECC_KEY_BYTES ||
                curves[i].keySz > WOLFTPM2_WRAP_ECC_KEY_BITS / 8 ||
                wc_ecc_get_curve_idx(curves[i].curveId) < 0) {
            printf("Test TPM Wrapper: %-40s Skipped\n", curves[i].name);
            continue;
        }
        XMEMSET(&key, 0, sizeof(key));
        AssertIntEQ(wc_ecc_init_ex(&wolfKey, NULL, INVALID_DEVID), 0);
        rc = wc_ecc_make_key_ex(wolfTPM2_GetRng(&dev), curves[i].keySz,
            &wolfKey, curves[i].curveId);
        AssertIntEQ(rc, 0);
        rc = wolfTPM2_EccKey_WolfToTpm_ex(&dev, &srk, &wolfKey, &key);
        if (WOLFTPM_IS_COMMAND_UNAVAILABLE(rc) ||
                (rc > 0 && (rc & 0xBF) == TPM_RC_CURVE)) {
            /* import or curve not supported by this TPM */
            wc_ecc_free(&wolfKey);
            printf("Test TPM Wrapper: %-40s Skipped\n", curves[i].name);
            continue;
        }
        AssertIntEQ(rc, 0);
        AssertIntEQ(key.pub.publicArea.parameters.eccDetail.scheme.scheme,
            TPM_ALG_NULL);

        digestSz = TPM_SHA256_DIGEST_SIZE;
        while (digestSz != 0) {
            sigSz = (int)sizeof(sig);
            rc = wolfTPM2_SignHash(&dev, &key, digest, digestSz, sig, &sigSz);
            AssertIntEQ(rc, 0);
            AssertIntEQ(sigSz, curves[i].keySz * 2);

            /* wolfCrypt checks the signature against the whole digest */
            derSz = (word32)sizeof(der);
            rc = wc_ecc_rs_raw_to_sig(sig, (word32)curves[i].keySz,
                &sig[curves[i].keySz], (word32)curves[i].keySz, der, &derSz);
            AssertIntEQ(rc, 0);
            verifyRes = 0;
            rc = wc_ecc_verify_hash(der, derSz, digest, (word32)digestSz,
                &verifyRes, &wolfKey);
            AssertIntEQ(rc, 0);
            AssertIntEQ(verifyRes, 1);

            if (test_tpm_alg_supported(curves[i].hashAlg)) {
                rc = wolfTPM2_VerifyHash(&dev, &key, sig, sigSz, digest,
                    digestSz);
                AssertIntEQ(rc, 0);
                digestSz += 16;
                if (digestSz > curves[i].digestSz) {
                    digestSz = 0;
                }
            }
            else {
                digestSz = 0;
            }
        }

        wolfTPM2_UnloadHandle(&dev, &key.handle);
        wc_ecc_free(&wolfKey);
        printf("Test TPM Wrapper: %-40s Passed\n", curves[i].name);
    }
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wolfTPM2_Cleanup(&dev);
#endif
}

#if defined(WOLFTPM_CRYPTOCB) && defined(WOLFTPM2_USE_WOLF_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && \
    (defined(WOLFTPM_NONCE_LOCK_CHECK) || defined(WOLFTPM_NO_LOCK) || \
     defined(SINGLE_THREADED))
static int gNonceSeedCalls;
static int gNonceSeedRc;

/* The wolfTPM callback, with the last seed result recorded */
static int NonceCryptoDevCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    int rc;
#ifndef HAVE_HASHDRBG
    word32 i;

    /* No DRBG, so the callback is the only source of random blocks */
    if (info->algo_type == WC_ALGO_TYPE_RNG) {
        for (i = 0; i < info->rng.sz; i++) {
            info->rng.out[i] = (byte)i;
        }
        return 0;
    }
#endif
    rc = wolfTPM2_CryptoDevCb(devId, info, ctx);
    if (info->algo_type == WC_ALGO_TYPE_SEED) {
        gNonceSeedCalls++;
        gNonceSeedRc = rc;
    }
    return rc;
}
#endif

/* The nonce RNG is used with the TPM lock held, so the crypto callback must
 * not send a command to seed it. A failure here is a hang, as in a threaded
 * build without thread local storage, where the test is left out. */
static void test_TPM2_GetNonce_CryptoCb(void)
{
#if defined(WOLFTPM_CRYPTOCB) && defined(WOLFTPM2_USE_WOLF_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && \
    (defined(WOLFTPM_NONCE_LOCK_CHECK) || defined(WOLFTPM_NO_LOCK) || \
     defined(SINGLE_THREADED))
    int rc;
    WOLFTPM2_DEV dev;
    TpmCryptoDevCtx tpmCtx;
    int tpmDevId = INVALID_DEVID;
    byte nonce[TPM_SHA256_DIGEST_SIZE];
#ifndef HAVE_HASHDRBG
    int i;
#elif !defined(WOLFTPM_NO_LOCK) && !defined(SINGLE_THREADED)
    WC_RNG localRng;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("Test TPM2: %-47s Skipped\n", "GetNonce with crypto cb:");
        return;
    }
#if defined(WOLFTPM_USE_SYMMETRIC) && defined(WOLFTPM_NONCE_LOCK_CHECK)
    tpmCtx.useSymmetricOnTPM = 1; /* DRBG hashes reach the callback too */
#endif
    rc = wolfTPM2_SetCryptoDevCb(&dev, NonceCryptoDevCb, &tpmCtx, &tpmDevId);
    AssertIntEQ(rc, 0);

    gNonceSeedCalls = 0;
    gNonceSeedRc = 0;
    rc = TPM2_GetNonce(nonce, (int)sizeof(nonce));
#ifndef HAVE_HASHDRBG
    AssertIntEQ(rc, 0);
    for (i = 0; i < (int)sizeof(nonce); i++) {
        AssertIntEQ(nonce[i], i);
    }
#elif defined(WOLFTPM_NO_LOCK) || defined(SINGLE_THREADED)
    /* No lock, so the TPM gives the seed */
    AssertIntEQ(rc, 0);
    AssertIntEQ(gNonceSeedRc, 0);
#else
    /* A custom wolfCrypt seed source does not ask the callback */
    if (gNonceSeedCalls > 0) {
        AssertIntEQ(gNonceSeedRc, CRYPTOCB_UNAVAILABLE);
    }
    if (rc != 0) {
        /* Only expected when wolfCrypt has no seed source of its own */
        AssertIntNE(wc_InitRng_ex(&localRng, NULL, INVALID_DEVID), 0);
    }
#endif

    AssertIntEQ(wolfTPM2_ClearCryptoDevCb(&dev, tpmDevId), 0);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM2: %-47s Passed\n", "GetNonce with crypto cb:");
#endif
}

/* Test NULL parentKey handling in LoadRsaPrivateKey_ex and LoadEccPrivateKey */
static void test_wolfTPM2_LoadPrivateKey_NullParent(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
#ifndef NO_RSA
    /* Dummy RSA key material for testing NULL parentKey handling */
    byte rsaPub[1] = {0};
    byte rsaPriv[1] = {0};
#endif
#ifdef HAVE_ECC
    /* Dummy ECC key material for testing NULL parentKey handling */
    byte eccPubX[32] = {0};
    byte eccPubY[32] = {0};
    byte eccPriv[32] = {0};
#endif

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    XMEMSET(&key, 0, sizeof(key));

    /* A NULL parentKey leaves nothing to wrap the private key with, so the
     * import must be refused before anything is marshalled or sent */
#ifndef NO_RSA
    rc = wolfTPM2_LoadRsaPrivateKey_ex(&dev, NULL, &key, rsaPub, sizeof(rsaPub),
        RSA_DEFAULT_PUBLIC_EXPONENT, rsaPriv, sizeof(rsaPriv),
        TPM_ALG_NULL, TPM_ALG_NULL);
    AssertIntEQ(rc, BAD_FUNC_ARG);
#endif
#ifdef HAVE_ECC
    XMEMSET(&key, 0, sizeof(key));
    rc = wolfTPM2_LoadEccPrivateKey(&dev, NULL, &key, TPM_ECC_NIST_P256,
        eccPubX, sizeof(eccPubX), eccPubY, sizeof(eccPubY),
        eccPriv, sizeof(eccPriv));
    AssertIntEQ(rc, BAD_FUNC_ARG);
#endif

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper: %-40s Passed\n", "LoadPrivateKey NullParent:");
}

static void test_wolfTPM2_EncryptDecryptBlock(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte in[MAX_AES_BLOCK_SIZE_BYTES];
    byte out[MAX_AES_BLOCK_SIZE_BYTES];
    byte iv[MAX_AES_BLOCK_SIZE_BYTES];
    byte bigIv[MAX_SYM_BLOCK_SIZE + 1];

    XMEMSET(in, 0, sizeof(in));
    XMEMSET(out, 0, sizeof(out));
    XMEMSET(iv, 0, sizeof(iv));
    XMEMSET(bigIv, 0, sizeof(bigIv));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    XMEMSET(&key, 0, sizeof(key));

    /* CBC mode: NULL IV should return BAD_FUNC_ARG */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_CBC;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), NULL, 0, WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* CBC mode: ivSz == 0 with non-NULL iv should return BAD_FUNC_ARG */
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), iv, 0, WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* CFB mode: NULL IV should return BAD_FUNC_ARG */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_CFB;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), NULL, 0, WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* CTR mode: NULL IV should return BAD_FUNC_ARG */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_CTR;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), NULL, 0, WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* OFB mode: NULL IV should return BAD_FUNC_ARG */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_OFB;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), NULL, 0, WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Oversized IV should return BUFFER_E */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_CBC;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), bigIv, sizeof(bigIv), WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BUFFER_E);

    /* ECB mode: NULL IV should NOT return BAD_FUNC_ARG */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_ECB;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), NULL, 0, WOLFTPM2_ENCRYPT);
    AssertIntNE(rc, BAD_FUNC_ARG);

    /* NULL mode: NULL IV should NOT return BAD_FUNC_ARG */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_NULL;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        sizeof(in), NULL, 0, WOLFTPM2_ENCRYPT);
    AssertIntNE(rc, BAD_FUNC_ARG);

    /* CBC mode: non-block-aligned inOutSz must return BAD_FUNC_ARG. */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_CBC;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        MAX_AES_BLOCK_SIZE_BYTES - 1, iv, sizeof(iv), WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* ECB mode: non-block-aligned inOutSz must return BAD_FUNC_ARG. */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_ECB;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        MAX_AES_BLOCK_SIZE_BYTES + 1, NULL, 0, WOLFTPM2_ENCRYPT);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* CFB mode: non-block-aligned inOutSz is a stream length and must
     * bypass the block-alignment gate (so the return must not be the
     * BAD_FUNC_ARG produced by the alignment check). */
    key.pub.publicArea.parameters.symDetail.sym.mode.aes = TPM_ALG_CFB;
    rc = wolfTPM2_EncryptDecryptBlock(&dev, &key, in, out,
        MAX_AES_BLOCK_SIZE_BYTES - 1, iv, sizeof(iv), WOLFTPM2_ENCRYPT);
    AssertIntNE(rc, BAD_FUNC_ARG);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tEncryptDecryptBlock IV validate:\tPassed\n");
}

#ifdef HAVE_ECC
static void test_wolfTPM2_ImportEccPrivateKeySeed_ErrorPaths(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY parentKey;
    WOLFTPM2_KEYBLOB keyBlob;
    byte eccPubX[32];
    byte eccPubY[32];
    byte eccPriv[32];
    /* Wrong-size seed to trigger seed size mismatch error path.
     * WOLFTPM2_WRAP_DIGEST is SHA256 (digestSz=32), so seedSz=1 mismatches. */
    byte seed[1] = {0x42};
    TPMA_OBJECT attrs = (TPMA_OBJECT_sign | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA);
    TPM2B_SENSITIVE sens;
    byte big[MAX_ECC_KEY_BYTES];
    word32 capX, capY, capP;

    XMEMSET(eccPubX, 0x01, sizeof(eccPubX));
    XMEMSET(eccPubY, 0x02, sizeof(eccPubY));
    XMEMSET(eccPriv, 0x03, sizeof(eccPriv));
    XMEMSET(big, 0x05, sizeof(big));
    capX = (word32)sizeof(keyBlob.pub.publicArea.unique.ecc.x.buffer);
    capY = (word32)sizeof(keyBlob.pub.publicArea.unique.ecc.y.buffer);
    capP = (word32)sizeof(sens.sensitiveArea.sensitive.ecc.buffer);

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    XMEMSET(&parentKey, 0, sizeof(parentKey));
    XMEMSET(&keyBlob, 0, sizeof(keyBlob));

    /* Seed size mismatch must return BAD_FUNC_ARG (and zero sens) */
    rc = wolfTPM2_ImportEccPrivateKeySeed(&dev, &parentKey, &keyBlob,
        TPM_ECC_NIST_P256, eccPubX, sizeof(eccPubX), eccPubY, sizeof(eccPubY),
        eccPriv, sizeof(eccPriv), attrs, seed, sizeof(seed));
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Each component one byte over its TPM2B capacity must return BUFFER_E */
    rc = wolfTPM2_ImportEccPrivateKeySeed(&dev, &parentKey, &keyBlob,
        TPM_ECC_NIST_P256, big, capX + 1, big, capY, big, capP,
        attrs, seed, sizeof(seed));
    AssertIntEQ(rc, BUFFER_E);
    rc = wolfTPM2_ImportEccPrivateKeySeed(&dev, &parentKey, &keyBlob,
        TPM_ECC_NIST_P256, big, capX, big, capY + 1, big, capP,
        attrs, seed, sizeof(seed));
    AssertIntEQ(rc, BUFFER_E);
    rc = wolfTPM2_ImportEccPrivateKeySeed(&dev, &parentKey, &keyBlob,
        TPM_ECC_NIST_P256, big, capX, big, capY, big, capP + 1,
        attrs, seed, sizeof(seed));
    AssertIntEQ(rc, BUFFER_E);

    /* Exact-fit components must clear the bounds check (fail later at the
     * seed size check, not BUFFER_E) - pins '>' against '>=' and deletion */
    rc = wolfTPM2_ImportEccPrivateKeySeed(&dev, &parentKey, &keyBlob,
        TPM_ECC_NIST_P256, big, capX, big, capY, big, capP,
        attrs, seed, sizeof(seed));
    AssertIntNE(rc, BUFFER_E);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tImportEccSeed error paths:\tPassed\n");
}
#endif /* HAVE_ECC */

/* A private-only wolf ECC key has no public point, so creating the key blob
 * derives it from the private scalar. Must work with or without
 * ECC_TIMING_RESISTANT in wolfCrypt. */
static void test_wolfTPM2_CreateEccKeyBlob_PrivateOnly(void)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(NO_ECC256) && !defined(WC_NO_RNG) && \
    defined(WOLFSSL_PUBLIC_MP) && defined(WOLFSSL_AES_CFB)
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFTPM2_KEYBLOB keyBlob;
    WC_RNG rng;
    ecc_key privKey, refKey;
    const TPMS_ECC_POINT* pt;
    byte d[32], qx[32], qy[32];
    word32 qxSz = sizeof(qx), qySz = sizeof(qy);

    XMEMSET(&srk, 0, sizeof(srk));
    XMEMSET(&keyBlob, 0, sizeof(keyBlob));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
    AssertIntEQ(rc, 0);

    /* random scalar below the P-256 order and not zero */
    AssertIntEQ(wc_InitRng(&rng), 0);
    AssertIntEQ(wc_RNG_GenerateBlock(&rng, d, sizeof(d)), 0);
    d[0] &= 0x7F;
    d[sizeof(d) - 1] |= 0x01;

    /* reference public point for the same scalar */
    AssertIntEQ(wc_ecc_init(&refKey), 0);
    AssertIntEQ(wc_ecc_import_private_key_ex(d, sizeof(d), NULL, 0, &refKey,
        ECC_SECP256R1), 0);
    AssertIntEQ(wc_ecc_make_pub(&refKey, NULL), 0);
    AssertIntEQ(wc_ecc_export_public_raw(&refKey, qx, &qxSz, qy, &qySz), 0);

    AssertIntEQ(wc_ecc_init(&privKey), 0);
    AssertIntEQ(wc_ecc_import_private_key_ex(d, sizeof(d), NULL, 0, &privKey,
        ECC_SECP256R1), 0);
    AssertIntEQ(privKey.type, ECC_PRIVATEKEY_ONLY);

    rc = wolfTPM2_CreateEccKeyBlob(&dev, &srk, &privKey, &keyBlob);
    AssertIntEQ(rc, 0);
    pt = &keyBlob.pub.publicArea.unique.ecc;
    AssertIntEQ(pt->x.size, (int)qxSz);
    AssertIntEQ(pt->y.size, (int)qySz);
    AssertIntEQ(XMEMCMP(pt->x.buffer, qx, qxSz), 0);
    AssertIntEQ(XMEMCMP(pt->y.buffer, qy, qySz), 0);

    rc = wolfTPM2_LoadKey(&dev, &keyBlob, &srk.handle);
    AssertIntEQ(rc, 0);

    wolfTPM2_UnloadHandle(&dev, &keyBlob.handle);
    wolfTPM2_UnloadHandle(&dev, &srk.handle);
    wc_ecc_free(&privKey);
    wc_ecc_free(&refKey);
    wc_FreeRng(&rng);
    wc_ForceZero(d, sizeof(d));
    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tCreateEccKeyBlob private only:\tPassed\n");
#endif
}

#ifndef NO_RSA
static void test_wolfTPM2_ImportRsaPrivateKeySeed_ErrorPaths(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY parentKey;
    WOLFTPM2_KEYBLOB keyBlob;
    TPM2B_SENSITIVE sens;
    byte big[MAX_RSA_KEY_BYTES];
    byte seed[1] = {0x42};
    word32 capPub, capPriv;
    TPMA_OBJECT attrs = (TPMA_OBJECT_sign | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA);

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);
    XMEMSET(&parentKey, 0, sizeof(parentKey));
    XMEMSET(&keyBlob, 0, sizeof(keyBlob));
    XMEMSET(big, 0x05, sizeof(big));
    capPub = (word32)sizeof(keyBlob.pub.publicArea.unique.rsa.buffer);
    capPriv = (word32)sizeof(sens.sensitiveArea.sensitive.rsa.buffer);

    /* Public/private modulus one byte over capacity must return BUFFER_E */
    rc = wolfTPM2_ImportRsaPrivateKeySeed(&dev, &parentKey, &keyBlob,
        big, capPub + 1, 0x10001, big, capPriv,
        TPM_ALG_NULL, WOLFTPM2_WRAP_DIGEST, attrs, seed, sizeof(seed));
    AssertIntEQ(rc, BUFFER_E);
    rc = wolfTPM2_ImportRsaPrivateKeySeed(&dev, &parentKey, &keyBlob,
        big, capPub, 0x10001, big, capPriv + 1,
        TPM_ALG_NULL, WOLFTPM2_WRAP_DIGEST, attrs, seed, sizeof(seed));
    AssertIntEQ(rc, BUFFER_E);

    /* Exact-fit components clear the bounds check (fail later at the seed
     * size check, not BUFFER_E) - pins '>' against '>=' and deletion */
    rc = wolfTPM2_ImportRsaPrivateKeySeed(&dev, &parentKey, &keyBlob,
        big, capPub, 0x10001, big, capPriv,
        TPM_ALG_NULL, WOLFTPM2_WRAP_DIGEST, attrs, seed, sizeof(seed));
    AssertIntNE(rc, BUFFER_E);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tImportRsaSeed error paths:\tPassed\n");
}
#endif /* !NO_RSA */

static void test_wolfTPM2_NVStoreKey_BoundaryChecks(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    XMEMSET(&key, 0, sizeof(key));

    /* Owner hierarchy: handle below PERSISTENT_FIRST must fail */
    rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_OWNER, &key,
        PERSISTENT_FIRST - 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Owner hierarchy: handle above PERSISTENT_LAST must fail */
    rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_OWNER, &key,
        PERSISTENT_LAST + 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Owner hierarchy: PERSISTENT_FIRST must NOT fail with BAD_FUNC_ARG */
    key.handle.hndl = 0; /* ensure not already persistent */
    rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_OWNER, &key,
        PERSISTENT_FIRST);
    AssertIntNE(rc, BAD_FUNC_ARG);

    /* Owner hierarchy: PERSISTENT_LAST must NOT fail with BAD_FUNC_ARG */
    rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_OWNER, &key,
        PERSISTENT_LAST);
    AssertIntNE(rc, BAD_FUNC_ARG);

    /* Platform hierarchy: handle below PLATFORM_PERSISTENT must fail */
    rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_PLATFORM, &key,
        PLATFORM_PERSISTENT - 1);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    /* Platform hierarchy: PLATFORM_PERSISTENT must NOT fail with BAD_FUNC_ARG */
    rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_PLATFORM, &key,
        PLATFORM_PERSISTENT);
    AssertIntNE(rc, BAD_FUNC_ARG);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tNVStoreKey boundary checks:\tPassed\n");
}

static void test_wolfTPM2_NVDeleteKey_BoundaryChecks(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    XMEMSET(&key, 0, sizeof(key));

    /* Handle below PERSISTENT_FIRST: not persistent, early-return success */
    key.handle.hndl = PERSISTENT_FIRST - 1;
    rc = wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &key);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Handle above PERSISTENT_LAST: not persistent, early-return success */
    key.handle.hndl = PERSISTENT_LAST + 1;
    rc = wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &key);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Handle equal to PERSISTENT_FIRST: IS persistent, must NOT early-return */
    key.handle.hndl = PERSISTENT_FIRST;
    rc = wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &key);
    AssertIntNE(rc, TPM_RC_SUCCESS); /* will fail at TPM, but not early-return */

    /* Handle equal to PERSISTENT_LAST: IS persistent, must NOT early-return */
    key.handle.hndl = PERSISTENT_LAST;
    rc = wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &key);
    AssertIntNE(rc, TPM_RC_SUCCESS); /* will fail at TPM, but not early-return */

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tNVDeleteKey boundary checks:\tPassed\n");
}

static void test_wolfTPM2_UnloadHandle_PersistentGuard(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_HANDLE handle;

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    XMEMSET(&handle, 0, sizeof(handle));

    /* Persistent handles must be skipped (return SUCCESS, no FlushContext) */
    handle.hndl = PERSISTENT_FIRST;
    rc = wolfTPM2_UnloadHandle(&dev, &handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    handle.hndl = PERSISTENT_LAST;
    rc = wolfTPM2_UnloadHandle(&dev, &handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Null handle must be skipped */
    handle.hndl = TPM_RH_NULL;
    rc = wolfTPM2_UnloadHandle(&dev, &handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Zero handle must be skipped */
    handle.hndl = 0;
    rc = wolfTPM2_UnloadHandle(&dev, &handle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Handle just outside persistent range: NOT skipped (attempts flush) */
    handle.hndl = PERSISTENT_FIRST - 1;
    rc = wolfTPM2_UnloadHandle(&dev, &handle);
    AssertIntNE(rc, TPM_RC_SUCCESS);

    handle.hndl = PERSISTENT_LAST + 1;
    rc = wolfTPM2_UnloadHandle(&dev, &handle);
    AssertIntNE(rc, TPM_RC_SUCCESS);

    wolfTPM2_Cleanup(&dev);

    printf("Test TPM Wrapper:\tUnloadHandle persistent guard:\tPassed\n");
}

static void test_TPM2_GetHashDigestSize_AllAlgs(void)
{
    /* Standard algorithms already supported */
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SHA1),   TPM_SHA_DIGEST_SIZE);
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SHA256), TPM_SHA256_DIGEST_SIZE);
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SHA384), TPM_SHA384_DIGEST_SIZE);
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SHA512), TPM_SHA512_DIGEST_SIZE);

    /* SM3 and SHA3 must return correct non-zero digest sizes */
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SM3_256),  TPM_SHA256_DIGEST_SIZE);
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SHA3_256), TPM_SHA256_DIGEST_SIZE);
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SHA3_384), TPM_SHA384_DIGEST_SIZE);
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_SHA3_512), TPM_SHA512_DIGEST_SIZE);

    /* Unknown algorithm must return 0 */
    AssertIntEQ(TPM2_GetHashDigestSize(TPM_ALG_NULL), 0);

    printf("Test TPM2:\t\tGetHashDigestSize all algs:\tPassed\n");
}

/* These PQC unit tests call the ML-DSA sign and verify and the ML-KEM encap
 * and decap wrappers, so they compile only when all four are present (a
 * WOLFTPM_NO_MLDSA, WOLFTPM_NO_MLKEM or per-operation WOLFTPM_NO_* build
 * excludes the matching wrapper definitions). */
/* The signature-size gate is static, so reach it through wolfTPM2_VerifyHashTicket:
 * that caller is built in every configuration and passes sigSz straight to the
 * gate, so the gate's own checks are what answer here. */
static void test_wolfTPM2_SigInputBufferGate(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    byte digest[32];
    byte sig[64];
#if defined(WOLFTPM_SWTPM)
    int rc;
    int fitSz;
    GetCapability_In capIn;
    GetCapability_Out capOut;
    UINT32 inputBuffer;
    UINT32 maxCmd;
#endif

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(digest, 0, sizeof(digest));
    XMEMSET(sig, 0, sizeof(sig));

    /* A negative size must be refused as a size problem, not read as huge */
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, -1, digest,
        (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL), BUFFER_E);

#if defined(WOLFTPM_SWTPM)
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Below the parameter floor the gate short-circuits without a TPM query,
     * so this gets past it and fails later on the empty key instead */
    AssertIntNE(wolfTPM2_VerifyHashTicket(&dev, &key, sig, (int)sizeof(sig),
        digest, (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL),
        BUFFER_E);

    /* Above the floor the TPM's own limits decide. The overhead is
     * TPM_SIG_CMD_OVERHEAD, and the empty key is refused once past the gate */
    XMEMSET(&capIn, 0, sizeof(capIn));
    XMEMSET(&capOut, 0, sizeof(capOut));
    capIn.capability = TPM_CAP_TPM_PROPERTIES;
    capIn.property = TPM_PT_INPUT_BUFFER;
    capIn.propertyCount = 1;
    AssertIntEQ(TPM2_GetCapability(&capIn, &capOut), 0);
    AssertIntEQ(capOut.capabilityData.data.tpmProperties.tpmProperty[0]
        .property, TPM_PT_INPUT_BUFFER);
    inputBuffer =
        capOut.capabilityData.data.tpmProperties.tpmProperty[0].value;
    XMEMSET(&capIn, 0, sizeof(capIn));
    XMEMSET(&capOut, 0, sizeof(capOut));
    capIn.capability = TPM_CAP_TPM_PROPERTIES;
    capIn.property = TPM_PT_MAX_COMMAND_SIZE;
    capIn.propertyCount = 1;
    AssertIntEQ(TPM2_GetCapability(&capIn, &capOut), 0);
    AssertIntEQ(capOut.capabilityData.data.tpmProperties.tpmProperty[0]
        .property, TPM_PT_MAX_COMMAND_SIZE);
    maxCmd = capOut.capabilityData.data.tpmProperties.tpmProperty[0].value;
    AssertTrue(inputBuffer >= TPM_MIN_INPUT_BUFFER);
    AssertTrue(maxCmd >= TPM_MIN_INPUT_BUFFER);

    fitSz = TPM_MIN_INPUT_BUFFER - 176 - (int)sizeof(digest) + 1;
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, fitSz, digest,
        (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL),
        BAD_FUNC_ARG);
    fitSz = (int)maxCmd - 176 - (int)sizeof(digest);
    if (fitSz > (int)inputBuffer) {
        fitSz = (int)inputBuffer;
    }
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, fitSz, digest,
        (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL),
        BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, fitSz + 1, digest,
        (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL), BUFFER_E);

    /* Larger than any TPM input buffer must be refused up front */
    AssertIntEQ(wolfTPM2_VerifyHashTicket(&dev, &key, sig, 0x7FFFFFFF, digest,
        (int)sizeof(digest), TPM_ALG_NULL, TPM_ALG_SHA256, NULL), BUFFER_E);

    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "SigInputBuffer gate:");
#else
    printf("Test TPM Wrapper: %-40s Passed\n", "SigInputBuffer args:");
#endif
}

#if defined(WOLFTPM_MLDSA_SIGN) && defined(WOLFTPM_MLDSA_VERIFY) && \
    defined(WOLFTPM_MLKEM_ENCAP) && defined(WOLFTPM_MLKEM_DECAP)
/* Post-Quantum Cryptography (PQC) Unit Tests - TPM 2.0 v185 */

/* TODO: Remove TPM_RC_COMMAND_CODE skip logic once we have a TPM simulator
 * or hardware that supports TPM 2.0 v1.85 PQC commands. Currently the IBM SW
 * TPM does not support ML-DSA/ML-KEM, so tests skip with TPM_RC_COMMAND_CODE.
 * When real support is available, update tests to require success. */

/* Test ML-DSA Sign Sequence (Start, Update, Complete) */
/* Test ML-DSA Sign Sequence; writes sig to caller buffer on success. */
static void test_wolfTPM2_MLDSA_SignSequence(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* mldsaKey, const byte* message, int messageSz,
    byte* sig, int* sigSz)
{
    int rc;
    TPM_HANDLE sequenceHandle;
    byte context[16];
    int contextSz = 0;

    XMEMSET(context, 0, sizeof(context));

    rc = wolfTPM2_SignSequenceStart(dev, mldsaKey, context, contextSz,
        &sequenceHandle);
    if (rc == TPM_RC_SCHEME || rc == TPM_RC_COMMAND_CODE ||
        rc == (int)(RC_VER1 + 0x043)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-DSA Sign Sequence:");
        *sigSz = 0;
        return;
    }
    AssertIntEQ(rc, 0);

    /* Pure-MLDSA rejects SequenceUpdate (Sec.17.5 TPM_RC_ONE_SHOT_SIGNATURE)
     * — the message must be supplied in one shot at Complete. */
    rc = wolfTPM2_SignSequenceComplete(dev, sequenceHandle, mldsaKey,
        message, messageSz, sig, sigSz);
    AssertIntEQ(rc, 0);
    AssertIntGT(*sigSz, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ML-DSA Sign Sequence:");
}

/* Test ML-DSA Verify Sequence (Start, Update, Complete) */
static void test_wolfTPM2_MLDSA_VerifySequence(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* mldsaKey, const byte* message, int messageSz,
    const byte* sig, int sigSz)
{
    int rc;
    TPM_HANDLE sequenceHandle;

    TPMT_TK_VERIFIED validation;

    XMEMSET(&validation, 0, sizeof(validation));

    if (sigSz <= 0) {
        printf("Test TPM Wrapper: %-40s Skipped (no signature)\n",
            "ML-DSA Verify Sequence:");
        return;
    }
    rc = wolfTPM2_VerifySequenceStart(dev, mldsaKey, NULL, 0, &sequenceHandle);
    if (rc == TPM_RC_SCHEME || rc == TPM_RC_COMMAND_CODE ||
        rc == (int)(RC_VER1 + 0x043)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-DSA Verify Sequence:");
        return;
    }
    AssertIntEQ(rc, 0);

    /* Verify sequences accept SequenceUpdate per Part 3 Sec.20.3 */
    rc = wolfTPM2_VerifySequenceUpdate(dev, sequenceHandle, message, messageSz);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_VerifySequenceComplete(dev, sequenceHandle, mldsaKey,
        NULL, 0, sig, sigSz, &validation);
    AssertIntEQ(rc, 0);

    printf("Test TPM Wrapper: %-40s Passed\n", "ML-DSA Verify Sequence:");
}

/* The sequence start commands take no authorization, and their first
 * parameter is the sequence authValue, so they send a parameter encryption
 * session. */
static void test_wolfTPM2_MLDSA_SequenceStart_ParamEnc(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* mldsaKey)
{
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && MAX_SESSION_NUM > 1
    int rc;
    int i;
    WOLFTPM2_SESSION encSess;
    WOLFTPM2_HANDLE seq;
    TPM2B_NONCE nonceTPM;
    TPM2B_AUTH keyAuth;
    TPM2B_AUTH slotAuth;

    XMEMSET(&encSess, 0, sizeof(encSess));
    XMEMSET(&seq, 0, sizeof(seq));
    XMEMSET(&slotAuth, 0, sizeof(slotAuth));
    slotAuth.size = 6;
    XMEMSET(slotAuth.buffer, 0xA5, slotAuth.size);

    rc = wolfTPM2_StartSession(dev, &encSess, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_SetAuthSession(dev, 1, &encSess,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, 0);

    /* The start commands take no authorization, so slot 0 keeps its password
     * and gets only the key Name */
    keyAuth = mldsaKey->handle.auth;
    mldsaKey->handle.auth.size = 4;
    XMEMSET(mldsaKey->handle.auth.buffer, 0x5A, 4);

    for (i = 0; i < 2; i++) {
        AssertIntEQ(wolfTPM2_SetAuthPassword(dev, 0, &slotAuth), 0);
        XMEMSET(&dev->session[0].name, 0, sizeof(dev->session[0].name));
        XMEMCPY(&nonceTPM, &dev->session[1].nonceTPM, sizeof(nonceTPM));
        if (i == 0)
            rc = wolfTPM2_SignSequenceStart(dev, mldsaKey, NULL, 0, &seq.hndl);
        else
            rc = wolfTPM2_VerifySequenceStart(dev, mldsaKey, NULL, 0,
                &seq.hndl);
        if (rc == TPM_RC_SCHEME || rc == TPM_RC_COMMAND_CODE ||
            rc == (int)(RC_VER1 + 0x043)) {
            break;
        }
        AssertIntEQ(rc, 0);
        AssertIntNE(XMEMCMP(&nonceTPM, &dev->session[1].nonceTPM,
            sizeof(nonceTPM)), 0);
        AssertIntEQ(dev->session[0].auth.size, slotAuth.size);
        AssertIntEQ(XMEMCMP(dev->session[0].auth.buffer, slotAuth.buffer,
            slotAuth.size), 0);
        AssertIntEQ(dev->session[0].name.size, mldsaKey->handle.name.size);
        AssertIntEQ(XMEMCMP(dev->session[0].name.name,
            mldsaKey->handle.name.name, mldsaKey->handle.name.size), 0);
        wolfTPM2_UnloadHandle(dev, &seq);
    }

    mldsaKey->handle.auth = keyAuth;
    wolfTPM2_SetAuthPassword(dev, 0, NULL);
    wolfTPM2_SetAuthSession(dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(dev, &encSess.handle);
    printf("Test TPM Wrapper: %-40s %s\n", "ML-DSA sequence start param-enc:",
        i == 2 ? "Passed" : "Skipped (not supported)");
#else
    (void)dev;
    (void)mldsaKey;
#endif
}

/* Regression for the SignSequenceComplete slot-1 auth fix.
 * Creates a separate ML-DSA-65 primary with a NON-EMPTY user auth and runs
 * a sign sequence end-to-end. The wrapper now sets both auth slots
 * (slot 0 = sequence handle, slot 1 = key handle); if a future change drops
 * the slot-1 SetAuthHandle call, the TPM rejects Complete with TPM_RC_BAD_AUTH. */
static void test_wolfTPM2_MLDSA_SignSequence_NonEmptyAuth(WOLFTPM2_DEV* dev,
    const TPMT_PUBLIC* mldsaPub)
{
    int rc;
    WOLFTPM2_KEY key;
    TPMT_PUBLIC pub;
#ifndef WOLFTPM2_NO_WOLFCRYPT
    WOLFTPM2_SESSION sess;
    TPM2B_NONCE nonceTPM;
#endif
    static const byte gAuth[] = { 'p','q','c','_','a','u','t','h' };
    byte sig[5000];
    int sigSz = (int)sizeof(sig);
    static const byte gMsg[] = "Auth-bearing ML-DSA test message";
    int msgSz = (int)sizeof(gMsg) - 1;

    XMEMSET(&key, 0, sizeof(key));
    XMEMCPY(&pub, mldsaPub, sizeof(pub));

    rc = wolfTPM2_CreatePrimaryKey(dev, &key, TPM_RH_OWNER, &pub,
        gAuth, (int)sizeof(gAuth));
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-DSA Sign Seq w/ key auth:");
        return;
    }
    AssertIntEQ(rc, 0);

    test_wolfTPM2_MLDSA_SignSequence(dev, &key, gMsg, msgSz, sig, &sigSz);
    if (sigSz == 0) {
        /* sign sequence unsupported; the helper reported the skip */
        wolfTPM2_UnloadHandle(dev, &key.handle);
        return;
    }

#ifndef WOLFTPM2_NO_WOLFCRYPT
    /* Signing must leave a caller's slot-1 param-encryption session in
     * place; replacing it with password auth sends the next command's
     * secrets (e.g. a Decapsulate shared secret) in the clear. */
    rc = wolfTPM2_StartSession(dev, &sess, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_SetAuthSession(dev, 1, &sess, (TPMA_SESSION_decrypt |
        TPMA_SESSION_encrypt | TPMA_SESSION_continueSession));
    AssertIntEQ(rc, 0);
    XMEMCPY(&nonceTPM, &dev->session[1].nonceTPM, sizeof(nonceTPM));
    sigSz = (int)sizeof(sig);
    test_wolfTPM2_MLDSA_SignSequence(dev, &key, gMsg, msgSz, sig, &sigSz);
    AssertIntEQ(dev->session[1].sessionHandle, sess.handle.hndl);
#if MAX_SESSION_NUM > 2
    /* With a free slot 2 the sign ran the session (nonce rolled) */
    AssertIntNE(XMEMCMP(&nonceTPM, &dev->session[1].nonceTPM,
        sizeof(nonceTPM)), 0);
#endif
    /* Verifying through the session checks the encrypted message and the
     * session's nonces both survived. */
    test_wolfTPM2_MLDSA_VerifySequence(dev, &key, gMsg, msgSz, sig, sigSz);
    wolfTPM2_SetAuthSession(dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(dev, &sess.handle);

    /* Same with a session bound to the key and slot 1 holding the key's
     * Name (as the NV wrappers leave it): while the session runs from
     * slot 2 the bind authValue must stay out of the param-enc key. */
    rc = wolfTPM2_StartSession(dev, &sess, NULL, &key.handle, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_SetAuthSession(dev, 1, &sess, (TPMA_SESSION_decrypt |
        TPMA_SESSION_encrypt | TPMA_SESSION_continueSession));
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_SetAuthHandleName(dev, 1, &key.handle);
    AssertIntEQ(rc, 0);
    sigSz = (int)sizeof(sig);
    test_wolfTPM2_MLDSA_SignSequence(dev, &key, gMsg, msgSz, sig, &sigSz);
    AssertIntEQ(dev->session[1].sessionHandle, sess.handle.hndl);
    AssertIntEQ(dev->session[1].name.size, key.handle.name.size);
    /* Verify with password auth: a wrong decrypt above signed other bytes */
    wolfTPM2_SetAuthSession(dev, 1, NULL, 0);
    test_wolfTPM2_MLDSA_VerifySequence(dev, &key, gMsg, msgSz, sig, sigSz);
    wolfTPM2_UnloadHandle(dev, &sess.handle);
#endif

    wolfTPM2_UnloadHandle(dev, &key.handle);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "ML-DSA Sign Seq w/ key auth:");
}

#ifndef WOLFTPM2_NO_WOLFCRYPT
/* A policy-authorized key signs on the slot-1 policy session itself, so
 * SignSequenceComplete must leave that session in slot 1 with the nonces
 * the command rolled; a second sign on it fails if they went stale. */
static void test_wolfTPM2_MLDSA_SignSequence_PolicyAuth(WOLFTPM2_DEV* dev,
    const TPMT_PUBLIC* mldsaPub)
{
    int rc;
    WOLFTPM2_KEY key;
    WOLFTPM2_SESSION sess;
    TPM_HANDLE seqHandle = 0;
    FlushContext_In flushCtx;
    int lastSigSz;
    TPMT_PUBLIC pub;
    TPM2B_NONCE nonceTPM;
    word32 polSz;
    static const byte gAuth[] = { 'p','o','l','_','a','u','t','h' };
    byte sig[5000];
    int sigSz = (int)sizeof(sig);
    static const byte gMsg[] = "Policy-auth ML-DSA test message";
    int msgSz = (int)sizeof(gMsg) - 1;

    XMEMSET(&key, 0, sizeof(key));
    XMEMCPY(&pub, mldsaPub, sizeof(pub));
    /* policy-only: authPolicy = PolicyAuthValue, no userWithAuth */
    pub.objectAttributes &= ~TPMA_OBJECT_userWithAuth;
    XMEMSET(pub.authPolicy.buffer, 0, sizeof(pub.authPolicy.buffer));
    polSz = (word32)TPM2_GetHashDigestSize(pub.nameAlg);
    AssertIntEQ(wolfTPM2_PolicyHash(pub.nameAlg, pub.authPolicy.buffer,
        &polSz, TPM_CC_PolicyAuthValue, NULL, 0), 0);
    pub.authPolicy.size = (UINT16)polSz;

    rc = wolfTPM2_CreatePrimaryKey(dev, &key, TPM_RH_OWNER, &pub,
        gAuth, (int)sizeof(gAuth));
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-DSA Sign Seq w/ policy auth:");
        return;
    }
    AssertIntEQ(rc, 0);
    key.handle.policyAuth = 1;

    /* bound: the PolicyAuthValue HMAC key layout needs a session key */
    rc = wolfTPM2_StartSession(dev, &sess, NULL, &key.handle, TPM_SE_POLICY,
        TPM_ALG_NULL);
    AssertIntEQ(rc, 0);
    AssertIntEQ(wolfTPM2_PolicyAuthValue(dev, &sess, gAuth,
        (int)sizeof(gAuth)), 0);
    rc = wolfTPM2_SetAuthSession(dev, 1, &sess, TPMA_SESSION_continueSession);
    AssertIntEQ(rc, 0);
    XMEMCPY(&nonceTPM, &dev->session[1].nonceTPM, sizeof(nonceTPM));

    test_wolfTPM2_MLDSA_SignSequence(dev, &key, gMsg, msgSz, sig, &sigSz);
    if (sigSz == 0) {
        /* sign sequence unsupported; the helper reported the skip */
        goto done;
    }
    AssertIntEQ(dev->session[1].sessionHandle, sess.handle.hndl);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev->session[1].nonceTPM,
        sizeof(nonceTPM)), 0);

    /* the TPM reset the policy digest on use; satisfy it again and sign */
    AssertIntEQ(wolfTPM2_PolicyAuthValue(dev, &sess, NULL, 0), 0);
    sigSz = (int)sizeof(sig);
    test_wolfTPM2_MLDSA_SignSequence(dev, &key, gMsg, msgSz, sig, &sigSz);
    AssertIntEQ(dev->session[1].sessionHandle, sess.handle.hndl);
    lastSigSz = sigSz;

    wolfTPM2_SetAuthSession(dev, 1, NULL, 0);

    /* without the policy session the sequence is flushed, not signed */
    AssertIntEQ(wolfTPM2_SignSequenceStart(dev, &key, NULL, 0, &seqHandle), 0);
    sigSz = (int)sizeof(sig);
    AssertIntEQ(wolfTPM2_SignSequenceComplete(dev, seqHandle, &key, gMsg,
        msgSz, sig, &sigSz), BUFFER_E);
    XMEMSET(&flushCtx, 0, sizeof(flushCtx));
    flushCtx.flushHandle = seqHandle;
    AssertIntNE(TPM2_FlushContext(&flushCtx), 0);
    sigSz = lastSigSz;

    test_wolfTPM2_MLDSA_VerifySequence(dev, &key, gMsg, msgSz, sig, sigSz);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "ML-DSA Sign Seq w/ policy auth:");

done:
    wolfTPM2_SetAuthSession(dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(dev, &sess.handle);
    wolfTPM2_UnloadHandle(dev, &key.handle);
}
#endif

#ifdef WOLFTPM_HASH_MLDSA
/* Regression for the VerifySequenceComplete data-chain fix.
 *
 * The wrapper used to silently drop the data/dataSz arguments; the fix
 * folds them in via an internal SequenceUpdate before Complete. Uses a
 * Hash-ML-DSA-44 key (NOT the existing Pure ML-DSA + allowExternalMu key)
 * because Hash-ML-DSA derives the verified message from the SHA-256
 * digest of every byte streamed through SequenceUpdate — so dropping the
 * Complete data argument actually changes the digest the signature is
 * verified against. (Pure ML-DSA + allowExternalMu accepts a 64-byte μ
 * digest directly and would not detect the drop.)
 *
 * If the silent-drop regresses, the verify sees only the first half of
 * the message, computes a different digest from what the signature is
 * over, and TPM_RC_SIGNATURE comes back. */
static void test_wolfTPM2_MLDSA_VerifySequence_DataChain(WOLFTPM2_DEV* dev)
{
    int rc;
    WOLFTPM2_KEY hashKey;
    TPMT_PUBLIC pub;
    TPM_HANDLE seqHandle;
    TPMT_TK_VERIFIED validation;
    byte sig[5000];
    int sigSz = (int)sizeof(sig);
    static const byte msg[] =
        "Hash-ML-DSA data-chain regression message: covers HIGH-3";
    int msgSz = (int)sizeof(msg) - 1;
    int firstHalf;

    XMEMSET(&hashKey, 0, sizeof(hashKey));
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&validation, 0, sizeof(validation));

    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(&pub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth,
        TPM_MLDSA_44, TPM_ALG_SHA256);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_CreatePrimaryKey(dev, &hashKey, TPM_RH_OWNER, &pub, NULL, 0);
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_HASH_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-DSA Verify Seq data-chain:");
        return;
    }
    AssertIntEQ(rc, 0);

    /* Sign the full message in one shot via SignSequence (Hash-ML-DSA
     * accepts SequenceUpdate; doing it all via Complete's data arg here
     * is fine and simpler). */
    test_wolfTPM2_MLDSA_SignSequence(dev, &hashKey, msg, msgSz, sig, &sigSz);
    if (sigSz <= 0) {
        wolfTPM2_UnloadHandle(dev, &hashKey.handle);
        return;
    }

    /* Verify with the message split: first half via SequenceUpdate, second
     * half via Complete's data arg. The fix's internal SequenceUpdate folds
     * the second half before Complete; if the bug regresses, only the first
     * half is in the sequence and the digest diverges from the signature's. */
    firstHalf = msgSz / 2;
    rc = wolfTPM2_VerifySequenceStart(dev, &hashKey, NULL, 0, &seqHandle);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_VerifySequenceUpdate(dev, seqHandle, msg, firstHalf);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_VerifySequenceComplete(dev, seqHandle, &hashKey,
        msg + firstHalf, msgSz - firstHalf, sig, sigSz, &validation);
    AssertIntEQ(rc, 0);

    wolfTPM2_UnloadHandle(dev, &hashKey.handle);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "ML-DSA Verify Seq data-chain:");
}

/* Hash-ML-DSA streaming sign coverage: split the message across multiple
 * wolfTPM2_SignSequenceUpdate calls then sign with an empty trailing
 * buffer at Complete. Verifies the sig end-to-end. Also exercises the
 * argument-validation paths (NULL dev / NULL data / dataSz<=0 /
 * dataSz > buffer) — the wrapper is the documented streaming-update
 * mechanism for Hash-ML-DSA so it needs direct test coverage. */
static void test_wolfTPM2_HashMLDSA_SignSequence_Streaming(WOLFTPM2_DEV* dev)
{
    int rc;
    WOLFTPM2_KEY hashKey;
    TPMT_PUBLIC pub;
    TPM_HANDLE seqHandle;
    TPMT_TK_VERIFIED validation;
    byte sig[5000];
    int sigSz = (int)sizeof(sig);
    static const byte msg[] =
        "Hash-ML-DSA streaming sign test — split across SequenceUpdate calls";
    int msgSz = (int)sizeof(msg) - 1;
    int firstHalf;

    XMEMSET(&hashKey, 0, sizeof(hashKey));
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&validation, 0, sizeof(validation));

    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(&pub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth,
        TPM_MLDSA_44, TPM_ALG_SHA256);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_CreatePrimaryKey(dev, &hashKey, TPM_RH_OWNER, &pub, NULL, 0);
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_HASH_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "Hash-ML-DSA SignSeqUpdate streaming:");
        return;
    }
    AssertIntEQ(rc, 0);

    /* Argument validation — none of these should reach the TPM. */
    AssertIntEQ(wolfTPM2_SignSequenceUpdate(NULL, 0x80000000,
                    (const byte*)"x", 1), BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_SignSequenceUpdate(dev, 0x80000000, NULL, 1),
                    BAD_FUNC_ARG);
    AssertIntEQ(wolfTPM2_SignSequenceUpdate(dev, 0x80000000,
                    (const byte*)"x", 0), BAD_FUNC_ARG);
    /* dataSz larger than the SequenceUpdate buffer must reject locally. */
    AssertIntEQ(wolfTPM2_SignSequenceUpdate(dev, 0x80000000,
                    (const byte*)"x", MAX_DIGEST_BUFFER + 1), BUFFER_E);

    /* Streaming sign: SignSequenceStart → Update(part1) → Update(part2) →
     * Complete(empty trailing buffer). */
    rc = wolfTPM2_SignSequenceStart(dev, &hashKey, NULL, 0, &seqHandle);
    AssertIntEQ(rc, 0);

    firstHalf = msgSz / 2;
    rc = wolfTPM2_SignSequenceUpdate(dev, seqHandle, msg, firstHalf);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_SignSequenceUpdate(dev, seqHandle,
            msg + firstHalf, msgSz - firstHalf);
    AssertIntEQ(rc, 0);

    sigSz = (int)sizeof(sig);
    rc = wolfTPM2_SignSequenceComplete(dev, seqHandle, &hashKey,
            NULL, 0, sig, &sigSz);
    AssertIntEQ(rc, 0);
    AssertIntGT(sigSz, 0);

    /* Round-trip: verify the streamed signature matches the original
     * message via VerifySequence (also streaming). */
    rc = wolfTPM2_VerifySequenceStart(dev, &hashKey, NULL, 0, &seqHandle);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_VerifySequenceComplete(dev, seqHandle, &hashKey,
            msg, msgSz, sig, sigSz, &validation);
    AssertIntEQ(rc, 0);

    wolfTPM2_UnloadHandle(dev, &hashKey.handle);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "Hash-ML-DSA SignSeqUpdate streaming:");
}

/* Direct coverage for wolfTPM2_SignDigest + wolfTPM2_VerifyDigestSignature
 * wrappers. These are the documented one-shot digest APIs and were only
 * exercised via the pqc_mssim_e2e example — wrapper-level marshaling bugs
 * (TPMT_TK_HASHCHECK synthesis, sigAlg dispatch, ticket parse) were not
 * caught by unit tests. Sign + Verify round-trip then assert the
 * validation ticket reports DIGEST_VERIFIED. */
static void test_wolfTPM2_HashMLDSA_SignDigest_RoundTrip(WOLFTPM2_DEV* dev)
{
    int rc;
    WOLFTPM2_KEY hashKey;
    TPMT_PUBLIC pub;
    TPMT_TK_VERIFIED validation;
    byte sig[5000];
    int sigSz = (int)sizeof(sig);
    /* SHA-256 digest of an arbitrary 32-byte test vector. */
    const byte digest[32] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F
    };

    XMEMSET(&hashKey, 0, sizeof(hashKey));
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&validation, 0, sizeof(validation));

    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(&pub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth,
        TPM_MLDSA_44, TPM_ALG_SHA256);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_CreatePrimaryKey(dev, &hashKey, TPM_RH_OWNER, &pub, NULL, 0);
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_HASH_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "Hash-ML-DSA SignDigest roundtrip:");
        return;
    }
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_SignDigest(dev, &hashKey, digest, (int)sizeof(digest),
            NULL, 0, sig, &sigSz);
    AssertIntEQ(rc, 0);
    AssertIntGT(sigSz, 0);

    rc = wolfTPM2_VerifyDigestSignature(dev, &hashKey,
            digest, (int)sizeof(digest), sig, sigSz, NULL, 0, &validation);
    AssertIntEQ(rc, 0);
    /* Ticket from VerifyDigestSignature must be DIGEST_VERIFIED — a
     * downstream PolicyTicket consumer relies on this tag. */
    AssertIntEQ(validation.tag, TPM_ST_DIGEST_VERIFIED);

    wolfTPM2_UnloadHandle(dev, &hashKey.handle);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "Hash-ML-DSA SignDigest roundtrip:");
}
#endif /* WOLFTPM_HASH_MLDSA */

/* Regression for the TPM2_SignSequenceStart no-session path.
 * Per Part 3 Sec.17.6.3 the command has Auth Index: None; the native API
 * used to require ctx->session != NULL and hardcode TPM_ST_SESSIONS.
 * This test forces the no-session branch and asserts success — if a
 * future change re-adds the spurious session check or hardcodes the
 * tag, the call returns BAD_FUNC_ARG. */
static void test_TPM2_SignSequenceStart_NoSession(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* mldsaKey)
{
    TPM_RC rc;
    TPM2_CTX* ctx = TPM2_GetActiveCtx();
    TPM2_AUTH_SESSION* savedSession;
    SignSequenceStart_In in;
    SignSequenceStart_Out out;

    if (ctx == NULL) {
        printf("Test TPM Wrapper: %-40s Skipped (no ctx)\n",
            "ML-DSA SignSeqStart no-session:");
        return;
    }

    savedSession = ctx->session;
    ctx->session = NULL;

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.keyHandle = mldsaKey->handle.hndl;

    rc = TPM2_SignSequenceStart(&in, &out);

    ctx->session = savedSession;

    if (rc == TPM_RC_SCHEME || rc == TPM_RC_COMMAND_CODE ||
            rc == (TPM_RC)(RC_VER1 + 0x043)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-DSA SignSeqStart no-session:");
        return;
    }
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    /* Flush the sequence we just started */
    if (out.sequenceHandle != 0) {
        WOLFTPM2_HANDLE seqHandle;
        XMEMSET(&seqHandle, 0, sizeof(seqHandle));
        seqHandle.hndl = out.sequenceHandle;
        wolfTPM2_UnloadHandle(dev, &seqHandle);
    }

    printf("Test TPM Wrapper: %-40s Passed\n",
        "ML-DSA SignSeqStart no-session:");
}

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
     defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))
/* Test ML-KEM Encapsulate; writes ct to caller buffer on success */
static void test_wolfTPM2_MLKEM_Encapsulate(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* mlkemKey, byte* ciphertext, int* ciphertextSz)
{
    int rc;
    byte sharedSecret[64];
    int sharedSecretSz = (int)sizeof(sharedSecret);

    XMEMSET(sharedSecret, 0, sizeof(sharedSecret));

    rc = wolfTPM2_Encapsulate(dev, mlkemKey, ciphertext, ciphertextSz,
        sharedSecret, &sharedSecretSz);
    if (rc == TPM_RC_SCHEME || rc == TPM_RC_COMMAND_CODE ||
        rc == (int)(RC_VER1 + 0x043)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n", "ML-KEM Encapsulate:");
        *ciphertextSz = 0;
        return;
    }
    AssertIntEQ(rc, 0);
    AssertIntGT(*ciphertextSz, 0);
    AssertIntGT(sharedSecretSz, 0);

    printf("Test TPM Wrapper: %-40s %s\n", "ML-KEM Encapsulate:",
        rc == 0 ? "Passed" : "Failed");
}

/* Test ML-KEM Decapsulate */
static void test_wolfTPM2_MLKEM_Decapsulate(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* mlkemKey, const byte* ciphertext, int ciphertextSz)
{
    int rc;
    byte sharedSecret[64]; /* Shared secret */
    int sharedSecretSz = (int)sizeof(sharedSecret);

    XMEMSET(sharedSecret, 0, sizeof(sharedSecret));

    /* Test Decapsulate */
    rc = wolfTPM2_Decapsulate(dev, mlkemKey, ciphertext, ciphertextSz,
        sharedSecret, &sharedSecretSz);
    if (rc == TPM_RC_SCHEME || rc == TPM_RC_COMMAND_CODE ||
        rc == (int)(RC_VER1 + 0x043)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n", "ML-KEM Decapsulate:");
        return;
    }
    AssertIntEQ(rc, 0);
    AssertIntGT(sharedSecretSz, 0);

    printf("Test TPM Wrapper: %-40s %s\n", "ML-KEM Decapsulate:",
        rc == 0 ? "Passed" : "Failed");
}

/* Test ML-KEM Encapsulate/Decapsulate round-trip */
static void test_wolfTPM2_MLKEM_RoundTrip(WOLFTPM2_DEV* dev,
    WOLFTPM2_KEY* mlkemKey)
{
    int rc;
    byte ciphertext[2048];
    int ciphertextSz = (int)sizeof(ciphertext);
    byte sharedSecret1[64], sharedSecret2[64];
    int sharedSecret1Sz = (int)sizeof(sharedSecret1);
    int sharedSecret2Sz = (int)sizeof(sharedSecret2);
    UINT16 nameSz;
    TPM2B_AUTH keyAuth;
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && MAX_SESSION_NUM > 1
    WOLFTPM2_SESSION encSess;
    TPM2B_NONCE nonceTPM;
#endif

    XMEMSET(ciphertext, 0, sizeof(ciphertext));
    XMEMSET(sharedSecret1, 0, sizeof(sharedSecret1));
    XMEMSET(sharedSecret2, 0, sizeof(sharedSecret2));

    /* A Name that does not fit the session is refused */
    nameSz = mlkemKey->handle.name.size;
    mlkemKey->handle.name.size =
        (UINT16)sizeof(mlkemKey->handle.name.name) + 1;
    AssertIntEQ(wolfTPM2_Encapsulate(dev, mlkemKey, ciphertext, &ciphertextSz,
        sharedSecret1, &sharedSecret1Sz), BUFFER_E);
    mlkemKey->handle.name.size = nameSz;

    /* Encapsulate takes no authorization, so the key auth stays out of the
     * session */
    keyAuth = mlkemKey->handle.auth;
    mlkemKey->handle.auth.size = 4;
    XMEMSET(mlkemKey->handle.auth.buffer, 0x5A, 4);
    wolfTPM2_SetAuthPassword(dev, 0, NULL);
    rc = wolfTPM2_Encapsulate(dev, mlkemKey, ciphertext, &ciphertextSz,
        sharedSecret1, &sharedSecret1Sz);
    mlkemKey->handle.auth = keyAuth;
    if (rc == TPM_RC_SCHEME || rc == TPM_RC_COMMAND_CODE ||
        rc == (int)(RC_VER1 + 0x043)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n", "ML-KEM Round Trip:");
        return;
    }
    AssertIntEQ(rc, 0);
    AssertIntEQ(dev->session[0].auth.size, 0);
    AssertIntGT(ciphertextSz, 0);
    AssertIntGT(sharedSecret1Sz, 0);

    /* Decapsulate */
    rc = wolfTPM2_Decapsulate(dev, mlkemKey, ciphertext, ciphertextSz,
        sharedSecret2, &sharedSecret2Sz);
    AssertIntEQ(rc, 0);
    AssertIntGT(sharedSecret2Sz, 0);

    /* Verify shared secrets match */
    AssertIntEQ(sharedSecret1Sz, sharedSecret2Sz);
    AssertIntEQ(XMEMCMP(sharedSecret1, sharedSecret2, sharedSecret1Sz), 0);

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && MAX_SESSION_NUM > 1
    /* Encapsulate takes no authorization, and its shared secret comes back
     * under a parameter encryption session */
    XMEMSET(&encSess, 0, sizeof(encSess));
    rc = wolfTPM2_StartSession(dev, &encSess, NULL, NULL, TPM_SE_HMAC,
        TPM_ALG_CFB);
    AssertIntEQ(rc, 0);
    rc = wolfTPM2_SetAuthSession(dev, 1, &encSess,
        (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
         TPMA_SESSION_continueSession));
    AssertIntEQ(rc, 0);
    XMEMCPY(&nonceTPM, &dev->session[1].nonceTPM, sizeof(nonceTPM));
    ciphertextSz = (int)sizeof(ciphertext);
    sharedSecret1Sz = (int)sizeof(sharedSecret1);
    rc = wolfTPM2_Encapsulate(dev, mlkemKey, ciphertext, &ciphertextSz,
        sharedSecret1, &sharedSecret1Sz);
    AssertIntEQ(rc, 0);
    AssertIntNE(XMEMCMP(&nonceTPM, &dev->session[1].nonceTPM,
        sizeof(nonceTPM)), 0);
    sharedSecret2Sz = (int)sizeof(sharedSecret2);
    rc = wolfTPM2_Decapsulate(dev, mlkemKey, ciphertext, ciphertextSz,
        sharedSecret2, &sharedSecret2Sz);
    AssertIntEQ(rc, 0);
    AssertIntEQ(sharedSecret1Sz, sharedSecret2Sz);
    AssertIntEQ(XMEMCMP(sharedSecret1, sharedSecret2, sharedSecret1Sz), 0);
    wolfTPM2_SetAuthSession(dev, 1, NULL, 0);
    wolfTPM2_UnloadHandle(dev, &encSess.handle);
#endif

    printf("Test TPM Wrapper: %-40s %s\n", "ML-KEM Round Trip:",
        rc == 0 ? "Passed" : "Failed");
}
#endif /* ML-KEM support */
#endif /* ML-DSA sign and verify, ML-KEM encap and decap */

#ifdef WOLFTPM_MLDSA_VERIFY
/* Regression for the VerifySequenceComplete flush-on-error fix: looping
 * failed verifies must not exhaust transient memory (TPM_RC_OBJECT_MEMORY).
 * Uses an ECC key to cover the classical (non-PQC) wrapper path. */
static void test_wolfTPM2_VerifySequence_NoLeak(void)
{
    int rc, i;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY eccKey;
    TPMT_PUBLIC pub;
    TPM_HANDLE seqHandle;
    TPMT_TK_VERIFIED validation;
    byte msg[32];
    byte badSig[64]; /* ECC P-256 r||s, deliberately invalid */

    XMEMSET(&eccKey, 0, sizeof(eccKey));
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(msg, 0xAB, sizeof(msg));
    XMEMSET(badSig, 0xAA, sizeof(badSig));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_GetKeyTemplate_ECC(&pub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA, TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_CreatePrimaryKey(&dev, &eccKey, TPM_RH_OWNER, &pub, NULL, 0);
    if (rc != TPM_RC_SUCCESS) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "VerifySequence no-leak:");
        wolfTPM2_Cleanup(&dev);
        return;
    }

    /* More iterations than the TPM has transient slots. Without the fix the
     * leaked sequence objects exhaust memory and a later call returns
     * TPM_RC_OBJECT_MEMORY; with it each failed verify is flushed. */
    for (i = 0; i < 8; i++) {
        rc = wolfTPM2_VerifySequenceStart(&dev, &eccKey, NULL, 0, &seqHandle);
        if (rc == TPM_RC_SUCCESS) {
            rc = wolfTPM2_VerifySequenceComplete(&dev, seqHandle, &eccKey,
                msg, (int)sizeof(msg), badSig, (int)sizeof(badSig),
                &validation);
        }
        AssertIntNE(rc, TPM_RC_OBJECT_MEMORY);
        AssertIntNE(rc, TPM_RC_SUCCESS); /* bad signature must be rejected */
    }

    wolfTPM2_UnloadHandle(&dev, &eccKey.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n", "VerifySequence no-leak:");
}

/* An error return from VerifySequenceComplete that never reaches the TPM
 * must still flush the sequence, so a second flush finds nothing loaded. */
static void test_wolfTPM2_VerifySequence_EarlyErrorFlush(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY eccKey;
    WOLFTPM2_HANDLE seqObj;
    TPMT_PUBLIC pub;
    TPM_HANDLE seqHandle;
    TPMT_TK_VERIFIED validation;
    byte msg[32];
    byte badSig[64];

    XMEMSET(&eccKey, 0, sizeof(eccKey));
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(msg, 0xAB, sizeof(msg));
    XMEMSET(badSig, 0xAA, sizeof(badSig));

    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    rc = wolfTPM2_GetKeyTemplate_ECC(&pub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA, TPM_ECC_NIST_P256, TPM_ALG_ECDSA);
    AssertIntEQ(rc, TPM_RC_SUCCESS);

    rc = wolfTPM2_CreatePrimaryKey(&dev, &eccKey, TPM_RH_OWNER, &pub, NULL, 0);
    if (rc != TPM_RC_SUCCESS) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "VerifySequence early-error flush:");
        wolfTPM2_Cleanup(&dev);
        return;
    }

    /* signature length that does not match the curve */
    rc = wolfTPM2_VerifySequenceStart(&dev, &eccKey, NULL, 0, &seqHandle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_VerifySequenceComplete(&dev, seqHandle, &eccKey,
        msg, (int)sizeof(msg), badSig, (int)sizeof(badSig) - 1, &validation);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    XMEMSET(&seqObj, 0, sizeof(seqObj));
    seqObj.hndl = seqHandle;
    AssertIntNE(wolfTPM2_UnloadHandle(&dev, &seqObj), TPM_RC_SUCCESS);

    /* missing signature */
    rc = wolfTPM2_VerifySequenceStart(&dev, &eccKey, NULL, 0, &seqHandle);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_VerifySequenceComplete(&dev, seqHandle, &eccKey,
        msg, (int)sizeof(msg), NULL, (int)sizeof(badSig), &validation);
    AssertIntEQ(rc, BAD_FUNC_ARG);
    XMEMSET(&seqObj, 0, sizeof(seqObj));
    seqObj.hndl = seqHandle;
    AssertIntNE(wolfTPM2_UnloadHandle(&dev, &seqObj), TPM_RC_SUCCESS);

    wolfTPM2_UnloadHandle(&dev, &eccKey.handle);
    wolfTPM2_Cleanup(&dev);
    printf("Test TPM Wrapper: %-40s Passed\n",
        "VerifySequence early-error flush:");
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#if defined(WOLFTPM_MLDSA_SIGN) && defined(WOLFTPM_MLDSA_VERIFY) && \
    defined(WOLFTPM_MLKEM_ENCAP) && defined(WOLFTPM_MLKEM_DECAP)
/* Main PQC test function */
static void test_wolfTPM2_PQC(void)
{
    int rc;
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY storageKey;
    WOLFTPM2_KEY mldsaKey;
    TPMT_PUBLIC mldsaPub;
    byte sig[5000];
    int sigSz = (int)sizeof(sig);
    byte testMessage[] = "Test message for ML-DSA signing";
    int testMessageSz = (int)sizeof(testMessage) - 1;
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
     defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))
    WOLFTPM2_KEY mlkemKey;
    TPMT_PUBLIC mlkemPub;
    byte testCiphertext[2048];
    int testCiphertextSz;
#endif

    /* Initialize TPM */
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    AssertIntEQ(rc, 0);

    /* Create storage key (exercises CreateSRK), then flush it immediately.
     * It is not used as a parent below, and holding it would consume one of
     * the few transient object slots on constrained hardware, leaving no
     * room for a sub-test's own primary plus a sign-sequence object
     * (TPM_RC_OBJECT_MEMORY). */
    rc = wolfTPM2_CreateSRK(&dev, &storageKey, TPM_ALG_ECC,
        (byte*)gStorageKeyAuth, sizeof(gStorageKeyAuth)-1);
    AssertIntEQ(rc, 0);
    wolfTPM2_UnloadHandle(&dev, &storageKey.handle);

    /* Create a real ML-DSA-65 primary key so Sign/Verify sequence tests
     * operate on an actual handle. Pure-MLDSA SignDigest is deferred
     * until wolfCrypt exposes a mu-direct sign API (DEC-0006). */
    printf("Testing ML-DSA functions...\n");
    XMEMSET(&mldsaKey, 0, sizeof(mldsaKey));
    XMEMSET(&mldsaPub, 0, sizeof(mldsaPub));
    /* allowExternalMu=0: fwTPM does not yet implement μ-direct sign, so per
     * Part 2 Sec.12.2.3.6 keys created with allowExternalMu=YES are rejected at
     * object creation with TPM_RC_EXT_MU. Use NO for the suite key. */
    rc = wolfTPM2_GetKeyTemplate_MLDSA(&mldsaPub,
        TPMA_OBJECT_sign | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth,
        TPM_MLDSA_65, 0 /* allowExternalMu */);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreatePrimaryKey(&dev, &mldsaKey, TPM_RH_OWNER,
        &mldsaPub, NULL, 0);
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_MLDSA)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-DSA PQC suite:");
        goto mldsa_done;
    }
    AssertIntEQ(rc, 0);

    sigSz = (int)sizeof(sig);
    test_wolfTPM2_MLDSA_SignSequence(&dev, &mldsaKey,
        testMessage, testMessageSz, sig, &sigSz);

    test_wolfTPM2_MLDSA_VerifySequence(&dev, &mldsaKey,
        testMessage, testMessageSz, sig, sigSz);
    test_wolfTPM2_MLDSA_SequenceStart_ParamEnc(&dev, &mldsaKey);

    /* Bug-fix regressions: each test exercises a wrapper / native-API path
     * that no existing test covers, so a re-introduction of the underlying
     * fix would silently pass CI without these. */
#ifdef WOLFTPM_HASH_MLDSA
    /* These sub-tests each create a HASH_MLDSA key (DataChain included), so
     * only run them when the TPM advertises TPM_ALG_HASH_MLDSA. */
    if (test_alg_supported(TPM_ALG_HASH_MLDSA)) {
        test_wolfTPM2_MLDSA_VerifySequence_DataChain(&dev);
        test_wolfTPM2_HashMLDSA_SignSequence_Streaming(&dev);
        test_wolfTPM2_HashMLDSA_SignDigest_RoundTrip(&dev);
    }
    else {
        printf("Test TPM Wrapper: %-40s Skipped (no Hash-ML-DSA)\n",
            "Hash-ML-DSA:");
    }
#endif /* WOLFTPM_HASH_MLDSA */
    test_TPM2_SignSequenceStart_NoSession(&dev, &mldsaKey);
    test_wolfTPM2_MLDSA_SignSequence_NonEmptyAuth(&dev, &mldsaPub);
#ifndef WOLFTPM2_NO_WOLFCRYPT
    test_wolfTPM2_MLDSA_SignSequence_PolicyAuth(&dev, &mldsaPub);
#endif

    wolfTPM2_UnloadHandle(&dev, &mldsaKey.handle);
mldsa_done:

#if !defined(WOLFTPM2_NO_WOLFCRYPT) && \
    (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512) || \
     defined(WOLFSSL_KYBER768) || defined(WOLFSSL_KYBER1024))
    printf("Testing ML-KEM functions...\n");
    XMEMSET(&mlkemKey, 0, sizeof(mlkemKey));
    XMEMSET(&mlkemPub, 0, sizeof(mlkemPub));
    rc = wolfTPM2_GetKeyTemplate_MLKEM(&mlkemPub,
        TPMA_OBJECT_decrypt | TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth,
        TPM_MLKEM_768);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    rc = wolfTPM2_CreatePrimaryKey(&dev, &mlkemKey, TPM_RH_OWNER,
        &mlkemPub, NULL, 0);
    if (TEST_V185_UNSUPPORTED(rc, TPM_ALG_MLKEM)) {
        printf("Test TPM Wrapper: %-40s Skipped (not supported)\n",
            "ML-KEM PQC suite:");
        goto mlkem_done;
    }
    AssertIntEQ(rc, 0);

    XMEMSET(testCiphertext, 0, sizeof(testCiphertext));
    testCiphertextSz = (int)sizeof(testCiphertext);
    test_wolfTPM2_MLKEM_Encapsulate(&dev, &mlkemKey,
        testCiphertext, &testCiphertextSz);
    if (testCiphertextSz > 0) {
        test_wolfTPM2_MLKEM_Decapsulate(&dev, &mlkemKey,
            testCiphertext, testCiphertextSz);
    }

    test_wolfTPM2_MLKEM_RoundTrip(&dev, &mlkemKey);
    wolfTPM2_UnloadHandle(&dev, &mlkemKey.handle);
mlkem_done:
#endif

    wolfTPM2_UnloadHandle(&dev, &storageKey.handle);
    wolfTPM2_Cleanup(&dev);
}

/* Test PQC key template creation */
static void test_wolfTPM2_PQC_KeyTemplates(void)
{
    int rc;
    TPMT_PUBLIC mldsaTemplate, mlkemTemplate;
#ifdef WOLFTPM_HASH_MLDSA
    TPMT_PUBLIC hashMldsaTemplate;
#endif

    printf("Testing PQC Key Templates...\n");

    /* Test MLDSA template */
    rc = wolfTPM2_GetKeyTemplate_MLDSA(&mldsaTemplate,
        TPMA_OBJECT_sign | TPMA_OBJECT_userWithAuth,
        TPM_MLDSA_65, 1);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(mldsaTemplate.type, TPM_ALG_MLDSA);
    AssertIntEQ(mldsaTemplate.parameters.mldsaDetail.parameterSet, TPM_MLDSA_65);
    AssertIntEQ(mldsaTemplate.parameters.mldsaDetail.allowExternalMu, YES);
    /* Verify sign is set, decrypt is NOT set */
    AssertTrue(mldsaTemplate.objectAttributes & TPMA_OBJECT_sign);
    AssertFalse(mldsaTemplate.objectAttributes & TPMA_OBJECT_decrypt);

#ifdef WOLFTPM_HASH_MLDSA
    /* Test HASH_MLDSA template */
    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(&hashMldsaTemplate,
        TPMA_OBJECT_sign | TPMA_OBJECT_userWithAuth,
        TPM_MLDSA_87, TPM_ALG_SHA512);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(hashMldsaTemplate.type, TPM_ALG_HASH_MLDSA);
    AssertIntEQ(hashMldsaTemplate.parameters.hash_mldsaDetail.parameterSet, TPM_MLDSA_87);
    AssertIntEQ(hashMldsaTemplate.parameters.hash_mldsaDetail.hashAlg, TPM_ALG_SHA512);
#endif

    /* Test MLKEM template */
    rc = wolfTPM2_GetKeyTemplate_MLKEM(&mlkemTemplate,
        TPMA_OBJECT_decrypt | TPMA_OBJECT_userWithAuth,
        TPM_MLKEM_768);
    AssertIntEQ(rc, TPM_RC_SUCCESS);
    AssertIntEQ(mlkemTemplate.type, TPM_ALG_MLKEM);
    AssertIntEQ(mlkemTemplate.parameters.mlkemDetail.parameterSet, TPM_MLKEM_768);
    /* Verify decrypt is set, sign is NOT set */
    AssertTrue(mlkemTemplate.objectAttributes & TPMA_OBJECT_decrypt);
    AssertFalse(mlkemTemplate.objectAttributes & TPMA_OBJECT_sign);

    /* Test NULL argument handling */
    rc = wolfTPM2_GetKeyTemplate_MLDSA(NULL, 0, TPM_MLDSA_44, 0);
    AssertIntEQ(rc, BAD_FUNC_ARG);

#ifdef WOLFTPM_HASH_MLDSA
    rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(NULL, 0, TPM_MLDSA_44, TPM_ALG_SHA256);
    AssertIntEQ(rc, BAD_FUNC_ARG);
#endif

    rc = wolfTPM2_GetKeyTemplate_MLKEM(NULL, 0, TPM_MLKEM_512);
    AssertIntEQ(rc, BAD_FUNC_ARG);

    printf("Test TPM Wrapper: %-40s Passed\n", "PQC Key Templates:");
}

/* Test PQC sizes sanity check */
static void test_wolfTPM2_PQC_Sizes(void)
{
    printf("Testing PQC Sizes...\n");

    /* Verify TPMT_PUBLIC size is reasonable for embedded targets */
    printf("  TPMT_PUBLIC size with PQC: %zu bytes\n", sizeof(TPMT_PUBLIC));
    /* Warn if > 5KB, which could be large for embedded stacks */
    if (sizeof(TPMT_PUBLIC) >= 5120) {
        printf("  WARNING: TPMT_PUBLIC size (%zu bytes) may be large for "
               "embedded stacks\n", sizeof(TPMT_PUBLIC));
    }

    /* Verify key buffer sizes are correct */
    AssertIntEQ(MAX_MLDSA_PUB_SIZE, 2592);  /* ML-DSA-87 */
    AssertIntEQ(MAX_MLDSA_SIG_SIZE, 4627);  /* ML-DSA-87 */
    AssertIntEQ(MAX_MLDSA_PRIV_SEED_SIZE, 32);
    AssertIntEQ(MAX_MLKEM_PUB_SIZE, 1568);  /* ML-KEM-1024 */
    AssertIntEQ(MAX_MLKEM_PRIV_SEED_SIZE, 64);

    printf("Test TPM Wrapper: %-40s Passed\n", "PQC Sizes:");
}
#endif /* ML-DSA sign and verify, ML-KEM encap and decap */

#endif /* !WOLFTPM2_NO_WRAPPER */

#ifndef NO_MAIN_DRIVER
int main(int argc, char *argv[])
#else
int unit_tests(int argc, char *argv[])
#endif
{
#if defined(WOLFTPM_FIRMWARE_UPGRADE) && \
    defined(WOLFTPM_IFX_FW_UPGRADE_TPM12) && !defined(WOLFTPM2_NO_WRAPPER)
    /* needs no TPM */
    if (argc == 2 && XSTRCMP(argv[1], "--tpm12-parse") == 0) {
        test_TPM2_IFX_ParseFieldUpgradeInfo();
        return 0;
    }
#endif
#if defined(WOLFTPM_SWTPM) && !defined(NO_GETENV) && \
    !defined(WOLFTPM2_NO_WRAPPER)
    if (argc == 2 && XSTRCMP(argv[1], "--init-upgrade") == 0) {
        test_wolfTPM2_InitUpgrade();
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--session-handle") == 0) {
        test_wolfTPM2_StartSession_HandleType();
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--cap-selector") == 0) {
        test_wolfTPM2_GetHandles_Selector();
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--nonce-fail") == 0) {
        test_wolfTPM2_StartSession_NonceFail();
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--open-existing-fail") == 0) {
        test_wolfTPM2_OpenExisting_Fail();
        return 0;
    }
    if (argc == 2 && (XSTRCMP(argv[1], "--sig-cap-full") == 0 ||
            XSTRCMP(argv[1], "--sig-cap-short") == 0)) {
        test_wolfTPM2_SigInputBuffer_Queries();
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--sig-cap-mldsa") == 0) {
        test_wolfTPM2_SigInputBuffer_Mldsa(BAD_FUNC_ARG, BUFFER_E);
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--sig-cap-hash-mldsa") == 0) {
        test_wolfTPM2_SigInputBuffer_Mldsa(BUFFER_E, BAD_FUNC_ARG);
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--sig-cap-no-mldsa") == 0) {
        test_wolfTPM2_SigInputBuffer_Mldsa(BUFFER_E, BUFFER_E);
        return 0;
    }
    if (argc == 2 && XSTRCMP(argv[1], "--sig-cap-alg-fail") == 0) {
        test_wolfTPM2_SigInputBuffer_Mldsa(TPM_RC_FAILURE, TPM_RC_FAILURE);
        return 0;
    }
#endif
#ifndef WOLFTPM2_NO_WRAPPER
    /* needs no TPM */
    if (argc == 2 && XSTRCMP(argv[1], "--cleanup-shutdown") == 0) {
        test_wolfTPM2_Cleanup_shutdown();
        test_wolfTPM2_ChangeAuthKey_Persistent();
    #ifdef TEST_CLEANUP_FD
        test_TPM2_LinuxDev_ShortResponse();
    #endif
        return 0;
    }
#endif
#ifndef WOLFTPM2_NO_WRAPPER
    if (argc == 2 && XSTRCMP(argv[1], "nv-read-wipe") == 0) {
        test_wolfTPM2_NVWriteChunked();
        return 0;
    }
#endif
#ifndef WOLFTPM2_NO_WRAPPER
    if (argc == 2 && XSTRCMP(argv[1], "error-request-wipe") == 0) {
        test_wolfTPM2_NVWriteChunked();
        return 0;
    }
#endif
#if !defined(WOLFTPM2_NO_WRAPPER) && !defined(WOLFTPM2_NO_WOLFCRYPT)
    if (argc == 2 && XSTRCMP(argv[1], "pre-dispatch-wipe") == 0) {
        test_TPM2_command_process_buffer_cleanup();
        return 0;
    }
#endif
#if defined(WOLFTPM_SWTPM) && !defined(NO_GETENV) && \
    !defined(WOLFTPM2_NO_WRAPPER)
    if (argc == 2 && XSTRCMP(argv[1], "transport-wipe") == 0) {
        test_TPM2_transport_buffer_cleanup();
        return 0;
    }
#endif
#if defined(WOLFTPM_MLDSA_VERIFY) && !defined(WOLFTPM2_NO_WRAPPER)
    if (argc == 2 && XSTRCMP(argv[1], "policy-authorize-ticket") == 0) {
        test_TPM2_PolicyAuthorize_DigestVerifiedMetaAlg();
        return 0;
    }
#endif
    (void)argc;
    (void)argv;

#ifndef WOLFTPM2_NO_WRAPPER
#if defined(WOLFTPM_SPDM) && defined(WOLFTPM_SPDM_TCG)
    test_wolfTPM2_SpdmModeFromDidVid();
#endif
#ifdef WOLFTPM_SPDM
    test_wolfTPM2_PolicyTransportSPDMMake();
    test_TPM2_ParseSpdmSessionInfo_Truncated();
#endif
    test_TPM2_Packet_ParseU16BufStrict();
    test_TPM2_Packet_ParseU16Buf_Clamp();
    test_TPM2_ParsePcrProperties_Count();
#if defined(WOLFTPM_SPDM) && defined(WOLFSPDM_INFINEON)
    test_wolfTPM2_SpdmConnectInfineonTcg();
#endif
    test_wolfTPM2_CheckAbi();
    test_wolfTPM2_Cleanup_shutdown();
#ifdef TEST_CLEANUP_FD
    test_TPM2_LinuxDev_ShortResponse();
#endif
    test_wolfTPM2_Init();
    test_wolfTPM2_OpenExisting();
    test_wolfTPM2_GetCapabilities();
    test_wolfTPM2_GetRandom();
    test_wolfTPM2_UnloadHandles_AllTransient();
    test_wolfTPM2_DictionaryAttack();
    test_wolfTPM2_HashFinish_BufferTooSmall();
    test_TPM2_PCRSel();
    test_TPM2_Policy_NULL_Args();
    test_wolfTPM2_PolicyPCR_IndexRange();
    test_wolfTPM2_SetLocality();
    test_wolfTPM2_PolicyAuthValue_AuthOffset();
    test_wolfTPM2_PolicyAuthValue_NoSessionKey();
    test_wolfTPM2_SetAuthHandle_PolicyAuthOffset();
    test_wolfTPM2_StartSession_SaltedEncryptAttrs();
    test_wolfTPM2_StartSession_ex_authHash();
    test_wolfTPM2_BoundSession_EmptyAuth_ParamEnc();
    test_wolfTPM2_Hmac_ParamEnc();
    test_wolfTPM2_ChangeAuthKey_ParamEnc(0);
    test_wolfTPM2_ChangeAuthKey_ParamEnc(1);
    test_wolfTPM2_ChangeAuthKey_Persistent();
    test_wolfTPM2_StartSession_KeepsSlot0();
    test_wolfTPM2_BoundSaltedSession_PaddedAuth();
    test_wolfTPM2_BoundOwnEntity_PaddedAuth();
    test_wolfTPM2_CreateLoaded_ParamEnc();
    test_wolfTPM2_BoundOwnEntity_ParamEnc();
    test_wolfTPM2_SplitParamEncSession();
    test_wolfTPM2_NVWriteChunked();
    test_wolfTPM2_NVOffsetRange();
    test_wolfTPM2_NVNameRefresh();
    test_wolfTPM2_PolicyPassword_ModeReset();
    test_wolfTPM2_PolicyPassword_Installed(0);
    test_wolfTPM2_PolicyPassword_Installed(1);
    test_wolfTPM2_ParamEncSession_SlotGap();
    test_wolfTPM2_NoAuthCmd_ParamEnc();
    test_wolfTPM2_PolicyAuthKey_NoSession();
    test_wolfTPM2_NVPolicyAuth(1, 0);
    test_wolfTPM2_NVPolicyAuth(0, 0);
    test_wolfTPM2_NVPolicyAuth(1, 1);
    test_wolfTPM2_NVPolicyAuth(0, 1);
    test_wolfTPM2_NVExtend_OneCommand();
    test_wolfTPM2_NVOwnerAuth();
#ifndef WOLFTPM2_NO_WOLFCRYPT
    test_TPM2_command_process_buffer_cleanup();
    test_TPM2_command_process_session_sizes();
    test_TPM2_command_process_param_size();
#endif
#if defined(WOLFTPM_SWTPM) && !defined(NO_GETENV)
    test_TPM2_transport_buffer_cleanup();
#endif
    test_wolfTPM2_PolicyHash();
    test_wolfTPM2_SensitiveToPrivate();
    test_TPM2_KDFa();
    test_TPM2_KDFa_SessionLabels();
    test_TPM2_KDFe();
    test_TPM2_HmacCompute();
    test_TPM2_HashCompute();
    test_TPM2_ConstantCompare();
    test_WOLFTPM_IS_COMMAND_UNAVAILABLE();
    test_TPM2_AesCfbRoundtrip();
    test_TPM2_KDFa_MultiHash();
    test_TPM2_KDFe_MultiHash();
    test_TPM2_HmacCompute_ShortKey();
    test_TPM2_HmacCompute_MultiHash();
    test_TPM2_HashCompute_MultiHash();
    test_TPM2_KDF_Errors();
    test_TPM2_GetTpmHashType();
    test_TPM2_ResponseHmacVerification();
    test_TPM2_CalcHmac();
    test_TPM2_CalcHmac_ExtraNonces();
    test_TPM2_ParamEnc_XOR_Vector();
    test_TPM2_ParamEnc_XOR_MaskBoundary();
    test_TPM2_ParamEnc_AESCFB_Vector();
    test_TPM2_ParamEnc_AESCFB_KeyBoundary();
    test_TPM2_ParamEnc_AESCFB_KAT();
    test_TPM2_ParamDec_XOR_Roundtrip();
    test_TPM2_ParamDec_AESCFB_Roundtrip();
    test_TPM2_ParamEncDec_Dispatch_Roundtrip();
    test_TPM2_HashNvPublic();
    #if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    test_wolfTPM2_ComputeName();
    #endif
    test_TPM2_SchemeSerialize();
    test_TPM2_ECC_Parameters_EcdaaResponseParse();
    test_TPM2_ParseAttest_NvDigest();
    test_TPM2_ParseAttest_QuoteSelectOversize();
    test_TPM2_ParsePublic_OuterResync();
    test_TPM2_ParsePublic_AuthPolicyOversize();
    test_TPM2_ParsePoint_OuterResync();
    test_TPM2_ParseSignature_NullAlg();
#ifdef WOLFTPM_MLDSA_VERIFY
    test_TPM2_PolicyAuthorize_DigestVerifiedMetaAlg();
#endif
    test_TPM2_BrainpoolCurveMapping();
    test_TPM2_EccDefaultCurveTemplate();
    test_wolfTPM2_RsaEncryptDecrypt_OversizedBufferE();
    test_wolfTPM2_RsaEncryptDecrypt_ex();
    test_wolfTPM2_GetKeyTemplate_ex_nameAlg();
    test_wolfTPM2_SetKeyTemplate_Unique();
    test_wolfTPM2_SignHashScheme_DigestSize();
    test_wolfTPM2_VerifyHashTicket_DigestSize();
#ifndef WOLFTPM_NO_RETRY
    test_TPM2_CommandRetries();
    test_TPM2_Packet_RetryRestore();
#endif
#if defined(WOLFTPM_FIRMWARE_UPGRADE) && \
    (defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT))
    test_TPM2_DispatchCommand_overflow();
#endif
    test_wolfTPM2_ParseCapabilities_vendorStr();
    test_st33_detect_blob0();
#if defined(WOLFTPM_FIRMWARE_UPGRADE) && \
    (defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT))
    test_st33_fu_ordinals();
#endif
    test_TPM2_ResponseProcess_ParamSizeOverflow();
    test_TPM2_ResponseProcess_DecParamSizeOverflow();
    test_TPM2_ResponseProcess_AuthMissing();
    test_TPM2_ResponseProcess_HmacVerify();
    test_wolfTPM2_NVCreateAuthPolicy_NameAlg();
    test_wolfTPM2_GetKeyTemplate_KeyedHash_Scheme();
#if defined(WOLFTPM_MFG_IDENTITY) && \
    !defined(WOLFTPM_ST33) && !defined(WOLFTPM_AUTODETECT)
    test_wolfTPM2_SetIdentityAuth_RequiresPassword();
#endif
    test_wolfTPM2_EccKey_TpmToWolf_ShortCoord();
    test_wolfTPM2_RsaKey_TpmToWolf_Exponent();
    test_wolfTPM2_DecodeRsaDer_Exponent();
    test_wolfTPM2_EccZToBuffer();
    test_wolfTPM2_LoadEccPublicKey_Ex();
    test_TPM2_KeyedHashScheme_XorSerialize();
    test_TPM2_Signature_EcSchnorrSm2Serialize();
    test_TPM2_Signature_RsaHmacSerialize();
    test_TPM2_Public_RsaEcc_Roundtrip();
    test_TPM2_Public_KeyedHashSym_Roundtrip();
#ifdef WOLFTPM_PQC
    test_TPM2_Signature_PQC_Serialize();
    test_TPM2_Public_PQC_Roundtrip();
#endif
    test_TPM2_Sensitive_Roundtrip();
    test_TPM2_TIS_ValidateRspSz();
    test_TPM2_ParsePublic_EmptyClears();
    test_TPM2_AppendSensitive_Clamp();
    test_TPM2_AppendPublic_Clamp();
    test_TPM2_Sensitive_MaxRoundtrip();
    test_KeySealTemplate();
    test_SealAndKeyedHash_Boundaries();
    test_GetAlgId();
    test_wolfTPM2_ReadPublicKey();
    test_wolfTPM2_CSR();
    test_wolfTPM2_CryptoDevCb_HashCacheStream();
    test_wolfTPM2_CryptoDevCb_HashCacheWrap();
    test_wolfTPM2_CryptoDevCb_HashCacheFinal();
    test_wolfTPM2_CryptoDevCb_FreeNoFinal();
    test_wolfTPM2_CryptoDevCb_HmacFreeNoFinal();
    test_wolfTPM2_CryptoDevCb_CopyFail();
    test_wolfTPM2_CryptoDevCb_EccVerifyOversizedRS();
    test_wolfTPM2_CryptoDevCb_MlDsaSign();
    test_wolfTPM2_CryptoDevCb_KeyId();
    test_wolfTPM2_CryptoDevCb_TransientKeyId();
    test_wolfTPM2_CryptoDevCb_KeyIdRefused();
    test_wolfTPM2_CryptoDevCb_MlDsaKeyId();
    test_TPM2_ASN_DecodeX509Cert_Errors();
    test_TPM2_ASN_GetNameAttr();
    test_TPM2_ASN_RsaDecodeSignature_Length();
    test_TPM2_ASN_DecodeRsaPubKey_ModLen();
    test_TPM2_ASN_RsaUnpadPkcsv15();
    test_TPM2_ASN_TrimZeros();
    test_TPM2_ASN_DecodeX509Cert_Valid();
    test_TPM2_ASN_DecodeX509Cert_SigAlg();
    test_TPM2_ASN_DecodeTag_Errors();
    #if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM2_PEM_DECODE) && \
        !defined(NO_RSA)
    test_wolfTPM_ImportPublicKey();
    test_wolfTPM2_PCRPolicy();
    test_wolfTPM2_PCRGetDigest_Order();
    #endif
    test_wolfTPM2_EncryptSecret();
    #if !defined(WOLFTPM2_NO_WOLFCRYPT) && !defined(NO_ASN)
    test_wolfTPM2_DecodeDer_DefaultAttribs();
    test_wolfTPM2_DecodeDer_WrapKeyScaling();
    #if defined(HAVE_ECC) && defined(HAVE_ECC_KOBLITZ) && \
        defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG)
    test_wolfTPM2_DecodeEccDer_UnsupportedCurve();
    #endif
    #endif
    test_wolfTPM2_RsaMaxKeyBits();
    test_wolfTPM2_RsaNullScheme();
    test_wolfTPM2_EccImportNullScheme();
    test_TPM2_GetNonce_CryptoCb();
    test_wolfTPM2_LoadPrivateKey_NullParent();
    test_wolfTPM2_EncryptDecryptBlock();
    #ifdef HAVE_ECC
    test_wolfTPM2_ImportEccPrivateKeySeed_ErrorPaths();
    #endif
    test_wolfTPM2_CreateEccKeyBlob_PrivateOnly();
    #ifndef NO_RSA
    test_wolfTPM2_ImportRsaPrivateKeySeed_ErrorPaths();
    #endif
    test_wolfTPM2_NVStoreKey_BoundaryChecks();
    test_wolfTPM2_NVDeleteKey_BoundaryChecks();
    test_wolfTPM2_UnloadHandle_PersistentGuard();
    test_TPM2_GetHashDigestSize_AllAlgs();
    #ifdef WOLFTPM_SWTPM
    test_TPM2_SwtpmValidateRspSz();
    #endif
    #if !defined(NO_FILESYSTEM) && !defined(NO_WRITE_TEMP_FILES) && \
        !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC)
    test_readKeyBlob_PrivOverflow();
    #endif
    test_wolfTPM2_KeyBlob(TPM_ALG_RSA);
    test_wolfTPM2_KeyBlob(TPM_ALG_ECC);
    #if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(HAVE_ECC) && \
        !defined(WOLFTPM2_NO_ASN)
    test_wolfTPM2_EccSignVerify();
    #endif
    #ifdef WOLFTPM_FIRMWARE_UPGRADE
    #if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
    test_wolfTPM2_ST33_FirmwareUpgrade();
    #endif
    #endif
    test_wolfTPM2_PolicyOR();
    #ifndef WOLFTPM2_NO_WOLFCRYPT
    test_wolfTPM2_PolicyCommandCodeMake();
    #endif
    test_wolfTPM2_SetPrimaryPolicy();
    test_wolfTPM2_SetPrimaryPolicy_rollback();
    test_wolfTPM2_PolicyClear_underPolicy();
    #ifdef WOLFTPM_FIRMWARE_UPGRADE
    test_wolfTPM2_FirmwareUpgrade_ex_session();
    #ifdef WOLFTPM_IFX_FW_UPGRADE_TPM12
    test_TPM2_IFX_FieldUpgrade12();
    test_TPM2_IFX_ParseFieldUpgradeInfo();
    #endif
    #endif
    test_wolfTPM2_IsAlgSupported();
#if !defined(WOLFTPM2_NO_WOLFCRYPT) && defined(WOLFTPM2_PRIVATE_IMPORT)
    test_wolfTPM2_SensitiveToPrivate_parentPub();
#endif
    test_TPM2_IsPcrBankAllocated();
    test_wolfTPM2_AllocatePCRBanks();
    test_wolfTPM2_PolicyOR_success();
    test_TPM2_PolicyTicket();
    test_TPM2_ReadOnlyControl();
    test_TPM2_ECC_EncryptDecrypt();
    test_TPM2_PolicyCapability();
    test_TPM2_PolicyParameters();
    test_TPM2_Packet_NvPublic2();
    test_TPM2_NV_DefineSpace2_ReadPublic2();
    test_wolfTPM2_NV_External();
    #if defined(WOLFTPM_MLDSA_SIGN) && defined(WOLFTPM_MLDSA_VERIFY) && \
        defined(WOLFTPM_MLKEM_ENCAP) && defined(WOLFTPM_MLKEM_DECAP)
    /* Run non-TPM-dependent tests first */
    test_wolfTPM2_PQC_KeyTemplates();
    test_wolfTPM2_PQC_Sizes();
    /* Then run TPM-dependent PQC tests */
    test_wolfTPM2_PQC();
    #endif
    #ifdef WOLFTPM_MLDSA_VERIFY
    test_wolfTPM2_VerifySequence_NoLeak();
    test_wolfTPM2_VerifySequence_EarlyErrorFlush();
    #endif
    /* The gate guards classical RSA/ECC verifies too, so it must not sit
     * behind the post-quantum guard */
    test_wolfTPM2_SigInputBufferGate();
    test_wolfTPM2_Cleanup();
    test_wolfTPM2_Reset_contract();
    test_wolfTPM2_thread_local_storage();
#ifdef WOLFTPM_SPDM
    test_wolfTPM2_SPDM_ValidateRspSz();
    test_wolfTPM2_SPDM_Functions();
#endif
#endif /* !WOLFTPM2_NO_WRAPPER */

    return 0;
}
