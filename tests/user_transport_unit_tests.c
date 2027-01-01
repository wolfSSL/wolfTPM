/* user_transport_unit_tests.c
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

/* Runs the user command transport through the public TPM2_Init_ex,
 * TPM2_Startup and TPM2_Cleanup API so the transport dispatch is covered. */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_packet.h>
#ifndef WOLFTPM2_NO_WRAPPER
#include <wolftpm/tpm2_wrap.h>
#endif
#include <wolftpm/tpm12.h>

#include <stdio.h>
#include <string.h>

#define TEST_ERR 7

#if defined(WOLFTPM_FIRMWARE_UPGRADE) && !defined(WOLFTPM2_NO_WRAPPER)
    #if defined(WOLFTPM_IFX_FW_UPGRADE_TPM12)
        #define TEST_IFX12_FW_UPGRADE
    #elif defined(WOLFTPM_IFX_FW_UPGRADE)
        #define TEST_IFX_FW_UPGRADE
    #endif
    #if defined(WOLFTPM_ST33) || defined(WOLFTPM_AUTODETECT)
        #define TEST_ST33_FW_UPGRADE
    #endif
#endif

#if defined(WOLFTPM_CRYPTOCB) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_DHE) && defined(HAVE_ECC_SIGN) && \
    defined(HAVE_ECC_VERIFY) && \
    !defined(NO_ECC256) && (ECC_MIN_KEY_SZ <= 256) && \
    !defined(WC_NO_RNG) && !defined(WOLFTPM2_NO_WRAPPER)
    #define TEST_ECC_KEYGEN
    #if !defined(NO_ECC_SECP) && !defined(WOLFSSL_ASYNC_CRYPT) && \
        !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_SE050) && \
        !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
        !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_KCAPI_ECC) && \
        !defined(HAVE_FIPS)
        /* wolfCrypt passes ECC to the callback and falls back to software */
        #define TEST_ECC_SOFTWARE
    #endif
#endif

#if defined(WOLFTPM_CRYPTOCB) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG) && \
    !defined(WOLFTPM2_NO_WRAPPER)
    #define TEST_RSA_KEYGEN
    #if !defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLF_CRYPTO_CB_ONLY_RSA) && \
        !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
        !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(HAVE_FIPS)
        /* wolfCrypt passes RSA to the callback and falls back to software */
        #define TEST_RSA_SOFTWARE
    #endif
#endif

enum {
    RSP_OK,
    RSP_SHORT,
    RSP_OVERSIZE,
    RSP_LEN_MISMATCH,
    RSP_SEND_ERROR,
    RSP_RETRY_ONCE,
    RSP_BODY,
    RSP_CURVE
};

static const byte startupCmd[] = {
    0x80, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00
};
static const byte rspOk[] = {
    0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00
};
static const byte rspRetry[] = {
    0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x09, 0x22
};

static struct {
    int mode;
    int sends;
    void* sendCtx;
    TPM2_CTX* sendTpmCtx;
    byte lastCmd[64];
    byte firstCmd[64];
    UINT32 lastCmdSz;
    const byte* body;
    UINT32 bodySz;
} stub;

static int gUser;
static int gFailures;

#define CHECK(cond) do {                                                     \
    if (!(cond)) {                                                           \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
        gFailures++;                                                         \
    }                                                                        \
} while (0)

/* Declare the reported size in the header so only a bound check rejects it */
static void stubSetRspSize(BYTE* rsp, UINT32 sz)
{
    rsp[2] = (BYTE)(sz >> 24);
    rsp[3] = (BYTE)(sz >> 16);
    rsp[4] = (BYTE)(sz >> 8);
    rsp[5] = (BYTE)sz;
}

static int stubSend(TPM2_CTX* ctx, const BYTE* cmd, UINT32 cmdSz, BYTE* rsp,
    UINT32 rspMax, UINT32* rspSz, void* userCtx)
{
    stub.sendTpmCtx = ctx;
    stub.sends++;
    stub.sendCtx = userCtx;
    stub.lastCmdSz = cmdSz;
    if (cmdSz <= sizeof(stub.lastCmd)) {
        XMEMCPY(stub.lastCmd, cmd, cmdSz);
    }

    if (stub.mode == RSP_SEND_ERROR) {
        return TEST_ERR;
    }
    if (rspMax < sizeof(rspOk)) {
        return TEST_ERR;
    }
    if (stub.mode == RSP_RETRY_ONCE && stub.sends == 1) {
        XMEMCPY(stub.firstCmd, cmd, cmdSz);
        XMEMCPY(rsp, rspRetry, sizeof(rspRetry));
        *rspSz = (UINT32)sizeof(rspRetry);
        return 0;
    }
    XMEMCPY(rsp, rspOk, sizeof(rspOk));
    *rspSz = (UINT32)sizeof(rspOk);
    if (stub.mode == RSP_SHORT) {
        *rspSz = TPM2_HEADER_SIZE - 1;
        stubSetRspSize(rsp, *rspSz);
    }
    else if (stub.mode == RSP_OVERSIZE) {
        *rspSz = rspMax + 1;
        stubSetRspSize(rsp, *rspSz);
    }
    else if (stub.mode == RSP_LEN_MISMATCH) {
        rsp[5] = 0x0B;
    }
    else if (stub.mode == RSP_CURVE) {
        rsp[9] = (BYTE)TPM_RC_CURVE;
    }
    else if (stub.mode == RSP_BODY) {
        if (stub.bodySz > rspMax - TPM2_HEADER_SIZE) {
            return TEST_ERR;
        }
        *rspSz = TPM2_HEADER_SIZE + stub.bodySz;
        stubSetRspSize(rsp, *rspSz);
        XMEMCPY(&rsp[TPM2_HEADER_SIZE], stub.body, stub.bodySz);
    }
    return 0;
}

static TPM_RC sendStartup(void)
{
    Startup_In in;

    XMEMSET(&in, 0, sizeof(in));
    in.startupType = TPM_SU_CLEAR;
    return TPM2_Startup(&in);
}

/* The transport is the IO callback, and there is no TIS startup wait */
static void test_init_args(void)
{
    TPM2_CTX ctx;

    XMEMSET(&stub, 0, sizeof(stub));
    CHECK(TPM2_Init_ex(&ctx, NULL, &gUser, 0) == BAD_FUNC_ARG);
    CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 1) == BAD_FUNC_ARG);
    CHECK(TPM2_Init_minimal(&ctx) == BAD_FUNC_ARG);
    CHECK(TPM2_Init(&ctx, stubSend, &gUser) == TPM_RC_SUCCESS);
    CHECK(TPM2_ChipStartup(&ctx, 1) == NOT_COMPILED_IN);
    CHECK(TPM2_SetHalIoCb(&ctx, NULL, &gUser) == BAD_FUNC_ARG);
    CHECK(stub.sends == 0);
    (void)TPM2_Cleanup(&ctx);
    printf("Test user transport: init arguments done\n");
}

/* A command reaches the callback unchanged with the caller's context */
static void test_send(void)
{
    TPM2_CTX ctx;

    XMEMSET(&stub, 0, sizeof(stub));
    CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
    CHECK(sendStartup() == TPM_RC_SUCCESS);
    CHECK(stub.sends == 1);
    CHECK(stub.sendCtx == &gUser);
    CHECK(stub.sendTpmCtx == &ctx);
    CHECK(stub.lastCmdSz == sizeof(startupCmd));
    CHECK(XMEMCMP(stub.lastCmd, startupCmd, sizeof(startupCmd)) == 0);
    CHECK(TPM2_Cleanup(&ctx) == TPM_RC_SUCCESS);
    printf("Test user transport: send done\n");
}

/* A response outside the header and buffer bounds, or whose header length
 * disagrees with the received size, is rejected */
static void test_bad_responses(void)
{
    TPM2_CTX ctx;
    int mode;

    for (mode = RSP_SHORT; mode <= RSP_SEND_ERROR; mode++) {
        XMEMSET(&stub, 0, sizeof(stub));
        stub.mode = mode;
        CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
        CHECK(sendStartup() == TPM_RC_FAILURE);
        CHECK(stub.sends == 1);
        (void)TPM2_Cleanup(&ctx);
    }
    printf("Test user transport: bad responses done\n");
}

/* Responses to TPM2_GetCapability with one entry, from moreData on */
static const struct {
    UINT32 sz;
    byte body[48];
} capRsp[] = {
    /* TPM_CAP_ALGS */
    { 15, { 0, 0, 0, 0, 0x00, 0, 0, 0, 1, 0, 0x0B, 0, 0, 0, 4 } },
    /* TPM_CAP_HANDLES */
    { 13, { 0, 0, 0, 0, 0x01, 0, 0, 0, 1, 0x81, 0, 0, 1 } },
    /* TPM_CAP_COMMANDS */
    { 13, { 0, 0, 0, 0, 0x02, 0, 0, 0, 1, 0, 0, 0x01, 0x7A } },
    /* TPM_CAP_PP_COMMANDS */
    { 13, { 0, 0, 0, 0, 0x03, 0, 0, 0, 1, 0, 0, 0x01, 0x7A } },
    /* TPM_CAP_PCRS */
    { 15, { 0, 0, 0, 0, 0x05, 0, 0, 0, 1, 0, 0x0B, 3, 0xFF, 0xFF, 0xFF } },
    /* TPM_CAP_TPM_PROPERTIES */
    { 17, { 0, 0, 0, 0, 0x06, 0, 0, 0, 1, 0, 0, 1, 5, 1, 2, 3, 4 } },
    /* TPM_CAP_ECC_CURVES */
    { 11, { 0, 0, 0, 0, 0x08, 0, 0, 0, 1, 0, 3 } },
    /* TPM_CAP_AUTH_POLICIES, no policy hash */
    { 15, { 0, 0, 0, 0, 0x09, 0, 0, 0, 1, 0x40, 0, 0, 1, 0, 0x10 } },
    /* TPM_CAP_AUTH_POLICIES, SHA-256 policy hash */
    { 47, { 0, 0, 0, 0, 0x09, 0, 0, 0, 1, 0x40, 0, 0, 1, 0, 0x0B,
            0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
            0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0,
            0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8,
            0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0 } },
    /* TPM_CAP_ACT */
    { 21, { 0, 0, 0, 0, 0x0A, 0, 0, 0, 1, 0x40, 0, 1, 0x10, 0, 0, 0, 5,
            0, 0, 0, 1 } }
};

/* The entry of a complete capRsp response is decoded */
static void checkCapEntry(const GetCapability_Out* out, const byte* body)
{
    const TPMU_CAPABILITIES* data = &out->capabilityData.data;
    const TPMS_TAGGED_POLICY* pol = &data->authPolicies.policies[0];
    const TPMS_PCR_SELECTION* pcr = &data->assignedPCR.pcrSelections[0];

    switch (out->capabilityData.capability) {
        case TPM_CAP_ALGS:
            CHECK(data->algorithms.count == 1);
            CHECK(data->algorithms.algProperties[0].alg == TPM_ALG_SHA256);
            CHECK(data->algorithms.algProperties[0].algProperties == 4);
            break;
        case TPM_CAP_HANDLES:
            CHECK(data->handles.count == 1);
            CHECK(data->handles.handle[0] == 0x81000001);
            break;
        case TPM_CAP_COMMANDS:
            CHECK(data->command.count == 1);
            CHECK(data->command.commandAttributes[0] == 0x17A);
            break;
        case TPM_CAP_PP_COMMANDS:
            CHECK(data->ppCommands.count == 1);
            CHECK(data->ppCommands.commandCodes[0] == 0x17A);
            break;
        case TPM_CAP_PCRS:
            CHECK(data->assignedPCR.count == 1);
            CHECK(pcr->hash == TPM_ALG_SHA256);
            CHECK(pcr->sizeofSelect == ((PCR_SELECT_MAX < 3) ?
                PCR_SELECT_MAX : 3));
            CHECK(XMEMCMP(pcr->pcrSelect, &body[12], pcr->sizeofSelect) == 0);
            break;
        case TPM_CAP_TPM_PROPERTIES:
            CHECK(data->tpmProperties.count == 1);
            CHECK(data->tpmProperties.tpmProperty[0].property == 0x105);
            CHECK(data->tpmProperties.tpmProperty[0].value == 0x01020304);
            break;
        case TPM_CAP_ECC_CURVES:
            CHECK(data->eccCurves.count == 1);
            CHECK(data->eccCurves.eccCurves[0] == TPM_ECC_NIST_P256);
            break;
        case TPM_CAP_AUTH_POLICIES:
            CHECK(data->authPolicies.count == 1);
            CHECK(pol->handle == 0x40000001);
            CHECK(pol->policyHash.hashAlg == body[14]);
            if (body[14] == TPM_ALG_SHA256) {
                CHECK(XMEMCMP(pol->policyHash.digest.H, &body[15],
                    TPM_SHA256_DIGEST_SIZE) == 0);
            }
            break;
        case TPM_CAP_ACT:
            CHECK(data->actData.count == 1);
            CHECK(data->actData.actData[0].handle == 0x40000110);
            CHECK(data->actData.actData[0].timeout == 5);
            CHECK(data->actData.actData[0].attributes == 1);
            break;
        default:
            CHECK(0);
            break;
    }
}

/* A capability response cut short anywhere is refused */
static void test_capability_truncated(void)
{
    TPM2_CTX ctx;
    GetCapability_In in;
    GetCapability_Out out;
    UINT32 i;

    XMEMSET(&stub, 0, sizeof(stub));
    XMEMSET(&in, 0, sizeof(in));
    in.propertyCount = 1;
    CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
    stub.mode = RSP_BODY;
    for (i = 0; i < (UINT32)(sizeof(capRsp) / sizeof(capRsp[0])); i++) {
        in.capability = capRsp[i].body[4];
        stub.body = capRsp[i].body;
        stub.bodySz = capRsp[i].sz;
        XMEMSET(&out, 0, sizeof(out));
        CHECK(TPM2_GetCapability(&in, &out) == TPM_RC_SUCCESS);
        CHECK(out.capabilityData.capability == in.capability);
        checkCapEntry(&out, capRsp[i].body);
        while (stub.bodySz > 0) {
            stub.bodySz--;
            CHECK(TPM2_GetCapability(&in, &out) == TPM_RC_SIZE);
        }
    }
    (void)TPM2_Cleanup(&ctx);
    printf("Test user transport: truncated capability done\n");
}

/* Every declared entry has to be in the response, also those past the local
 * capacity */
static void test_capability_over_capacity(void)
{
    TPM2_CTX ctx;
    GetCapability_In in;
    GetCapability_Out out;
    static byte body[9 + (MAX_CAP_HANDLES + 1) * sizeof(UINT32)];
    const UINT32 count = (UINT32)MAX_CAP_HANDLES + 1;

    if (sizeof(body) > sizeof(ctx.cmdBuf) - TPM2_HEADER_SIZE) {
        return; /* no response can carry that many handles */
    }
    XMEMSET(&stub, 0, sizeof(stub));
    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    XMEMSET(body, 0, sizeof(body));
    body[4] = TPM_CAP_HANDLES;
    body[7] = (byte)(count >> 8);
    body[8] = (byte)count;
    in.capability = TPM_CAP_HANDLES;
    in.propertyCount = count;
    CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
    stub.mode = RSP_BODY;
    stub.body = body;
    stub.bodySz = (UINT32)sizeof(body);
    CHECK(TPM2_GetCapability(&in, &out) == TPM_RC_SUCCESS);
    CHECK(out.capabilityData.data.handles.count == MAX_CAP_HANDLES);
    stub.bodySz -= (UINT32)sizeof(UINT32);
    CHECK(TPM2_GetCapability(&in, &out) == TPM_RC_SIZE);
    (void)TPM2_Cleanup(&ctx);
    printf("Test user transport: capability over capacity done\n");
}

/* The digest of a policy past the local capacity has to be in the response */
static void test_policies_over_capacity(void)
{
    TPM2_CTX ctx;
    GetCapability_In in;
    GetCapability_Out out;
    static byte body[9 + (MAX_TAGGED_POLICIES + 1) *
        (6 + TPM_SHA256_DIGEST_SIZE)];
    const UINT32 count = (UINT32)MAX_TAGGED_POLICIES + 1;
    UINT32 i;

    if (sizeof(body) > sizeof(ctx.cmdBuf) - TPM2_HEADER_SIZE) {
        return; /* no response can carry that many policies */
    }
    XMEMSET(&stub, 0, sizeof(stub));
    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    XMEMSET(body, 0, sizeof(body));
    body[4] = TPM_CAP_AUTH_POLICIES;
    body[7] = (byte)(count >> 8);
    body[8] = (byte)count;
    for (i = 0; i < count; i++) {
        body[9 + i * (6 + TPM_SHA256_DIGEST_SIZE) + 5] = TPM_ALG_SHA256;
        body[9 + i * (6 + TPM_SHA256_DIGEST_SIZE) + 6] = (byte)(i + 1);
    }
    in.capability = TPM_CAP_AUTH_POLICIES;
    in.propertyCount = count;
    CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
    stub.mode = RSP_BODY;
    stub.body = body;
    stub.bodySz = (UINT32)sizeof(body);
    CHECK(TPM2_GetCapability(&in, &out) == TPM_RC_SUCCESS);
    CHECK(out.capabilityData.data.authPolicies.count == MAX_TAGGED_POLICIES);
    CHECK(out.capabilityData.data.authPolicies.policies[MAX_TAGGED_POLICIES - 1]
        .policyHash.digest.H[0] == (byte)MAX_TAGGED_POLICIES);
    for (i = 1; i <= 6 + TPM_SHA256_DIGEST_SIZE; i++) {
        stub.bodySz = (UINT32)sizeof(body) - i;
        CHECK(TPM2_GetCapability(&in, &out) == TPM_RC_SIZE);
    }
    (void)TPM2_Cleanup(&ctx);
    printf("Test user transport: policies over capacity done\n");
}

#ifndef WOLFTPM_NO_RETRY
/* A TPM_RC_RETRY response resends the identical command */
static void test_retry(void)
{
    TPM2_CTX ctx;

    XMEMSET(&stub, 0, sizeof(stub));
    stub.mode = RSP_RETRY_ONCE;
    CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
    CHECK(TPM2_SetCommandRetries(&ctx, 1) == TPM_RC_SUCCESS);
    CHECK(sendStartup() == TPM_RC_SUCCESS);
    CHECK(stub.sends == 2);
    CHECK(XMEMCMP(stub.firstCmd, startupCmd, sizeof(startupCmd)) == 0);
    CHECK(stub.lastCmdSz == sizeof(startupCmd));
    CHECK(XMEMCMP(stub.lastCmd, startupCmd, sizeof(startupCmd)) == 0);
    (void)TPM2_Cleanup(&ctx);
    printf("Test user transport: retry done\n");
}
#endif

/* Each context sends through its own callback context, and
 * TPM2_SetHalIoCb replaces it */
static void test_per_context(void)
{
    TPM2_CTX ctxA;
    TPM2_CTX ctxB;
    int other;

    XMEMSET(&stub, 0, sizeof(stub));
    CHECK(TPM2_Init_ex(&ctxA, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
    CHECK(TPM2_Init_ex(&ctxB, stubSend, &other, 0) == TPM_RC_SUCCESS);
    CHECK(sendStartup() == TPM_RC_SUCCESS);
    CHECK(stub.sendCtx == &other);
    CHECK(stub.sendTpmCtx == &ctxB);

    TPM2_SetActiveCtx(&ctxA);
    CHECK(sendStartup() == TPM_RC_SUCCESS);
    CHECK(stub.sendCtx == &gUser);
    CHECK(stub.sendTpmCtx == &ctxA);

    CHECK(TPM2_SetHalIoCb(&ctxA, stubSend, &other) == TPM_RC_SUCCESS);
    CHECK(sendStartup() == TPM_RC_SUCCESS);
    CHECK(stub.sendCtx == &other);
    CHECK(stub.sends == 3);

    CHECK(TPM2_Cleanup(&ctxA) == TPM_RC_SUCCESS);
    CHECK(TPM2_Cleanup(&ctxB) == TPM_RC_SUCCESS);
    printf("Test user transport: per context done\n");
}

#ifndef WOLFTPM2_NO_WRAPPER
/* The wrapper passes its IO callback through and starts the TPM with it */
static void test_wrapper_init(void)
{
    WOLFTPM2_DEV dev;

    XMEMSET(&stub, 0, sizeof(stub));
    CHECK(wolfTPM2_Init(&dev, NULL, NULL) == BAD_FUNC_ARG);
    CHECK(stub.sends == 0);

    CHECK(wolfTPM2_Init(&dev, stubSend, &gUser) == TPM_RC_SUCCESS);
    CHECK(stub.sends >= 1);
    CHECK(stub.sendCtx == &gUser);
    CHECK(stub.sendTpmCtx == &dev.ctx);
    CHECK(wolfTPM2_Test(stubSend, &gUser, NULL) == TPM_RC_SUCCESS);
    CHECK(TPM2_GetActiveCtx() == &dev.ctx);
    CHECK(wolfTPM2_Cleanup(&dev) == TPM_RC_SUCCESS);

    XMEMSET(&stub, 0, sizeof(stub));
    stub.mode = RSP_SEND_ERROR;
    CHECK(wolfTPM2_Init(&dev, stubSend, &gUser) != TPM_RC_SUCCESS);
    CHECK(stub.sends >= 1);
#ifndef WOLFTPM2_NO_HEAP
    /* wolfTPM2_New has no way to take the transport callback */
    CHECK(wolfTPM2_New() == NULL);
#endif
    printf("Test user transport: wrapper init done\n");
}

/* A truncated handle list is an error, not a handle count */
static void test_get_handles_truncated(void)
{
    WOLFTPM2_DEV dev;
    TPML_HANDLE handles;
    static const byte body[] = {
        0, 0, 0, 0, TPM_CAP_HANDLES, 0, 0, 0, 1, 0x81, 0, 0, 1
    };
    static byte sizeRcBody[9 + TPM_RC_SIZE * sizeof(UINT32)];

    XMEMSET(&stub, 0, sizeof(stub));
    CHECK(wolfTPM2_Init(&dev, stubSend, &gUser) == TPM_RC_SUCCESS);
    stub.mode = RSP_BODY;
    stub.body = body;
    stub.bodySz = (UINT32)sizeof(body);
    CHECK(wolfTPM2_GetHandles(PERSISTENT_FIRST, NULL) == 1);
    CHECK(wolfTPM2_GetHandles(PERSISTENT_FIRST, &handles) == 1);
    CHECK(handles.count == 1 && handles.handle[0] == 0x81000001);
    while (stub.bodySz > 0) {
        stub.bodySz--;
        CHECK(wolfTPM2_GetHandles(PERSISTENT_FIRST, NULL) == BUFFER_E);
        CHECK(wolfTPM2_GetHandles(PERSISTENT_FIRST, &handles) == BUFFER_E);
        CHECK(handles.count == 0);
    }
    /* as many handles as the value of TPM_RC_SIZE */
    if (MAX_CAP_HANDLES >= TPM_RC_SIZE &&
            sizeof(sizeRcBody) <= sizeof(dev.ctx.cmdBuf) - TPM2_HEADER_SIZE) {
        XMEMSET(sizeRcBody, 0, sizeof(sizeRcBody));
        sizeRcBody[4] = TPM_CAP_HANDLES;
        sizeRcBody[8] = TPM_RC_SIZE;
        stub.body = sizeRcBody;
        stub.bodySz = (UINT32)sizeof(sizeRcBody);
        CHECK(wolfTPM2_GetHandles(PERSISTENT_FIRST, NULL) == TPM_RC_SIZE);
        stub.bodySz -= (UINT32)sizeof(UINT32);
        CHECK(wolfTPM2_GetHandles(PERSISTENT_FIRST, NULL) == BUFFER_E);
    }
    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: truncated handle list done\n");
}
#endif

#ifdef TEST_ECC_SOFTWARE
static int eccKeyGens;
static int eccSigns;

/* Counts the ECC requests wolfCrypt passes to the TPM callback */
static int eccCountCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    if (info->algo_type == WC_ALGO_TYPE_PK) {
        eccKeyGens += (info->pk.type == WC_PK_TYPE_EC_KEYGEN);
        eccSigns += (info->pk.type == WC_PK_TYPE_ECDSA_SIGN);
    }
    return wolfTPM2_CryptoDevCb(devId, info, ctx);
}
#endif

#ifdef TEST_ECC_KEYGEN
/* A key left to software comes off the callback, except when only the callback
 * can make one or FIPS mode refuses it */
static void checkEccKeyGenFallback(wc_CryptoInfo* info, TpmCryptoDevCtx* tpmCtx)
{
    ecc_key* ecc = info->pk.eckg.key;

    ecc->devId = 1;
    tpmCtx->useFIPSMode = 1;
    CHECK(wolfTPM2_CryptoDevCb(1, info, tpmCtx) == FIPS_NOT_ALLOWED_E);
    CHECK(ecc->devId == 1);
    tpmCtx->useFIPSMode = 0;
    CHECK(wolfTPM2_CryptoDevCb(1, info, tpmCtx) == CRYPTOCB_UNAVAILABLE);
#ifdef WOLF_CRYPTO_CB_ONLY_ECC
    CHECK(ecc->devId == 1);
#else
    CHECK(ecc->devId == INVALID_DEVID);
#endif
}

/* ECC key generation with no storage key set is left to software, and so is
 * signing with the key it makes, whatever TPM key is loaded by then */
static void test_ecc_keygen_no_parent(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY key;
    WOLFTPM2_KEY parent;
    WOLFTPM2_KEYBLOB keyBlob;
    TpmCryptoDevCtx tpmCtx;
    wc_CryptoInfo info;
    ecc_key ecc;
    int sends;
#ifdef TEST_ECC_SOFTWARE
    WC_RNG rng;
    byte hash[WC_MAX_DIGEST_SIZE];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigSz = (word32)sizeof(sig);
    int devId = INVALID_DEVID;
    int verified = 0;
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    ecc_key labelKey;
    int i;
#endif
#endif

    XMEMSET(&stub, 0, sizeof(stub));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&keyBlob, 0, sizeof(keyBlob));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(&info, 0, sizeof(info));
    CHECK(wolfTPM2_Init(&dev, stubSend, &gUser) == TPM_RC_SUCCESS);
    CHECK(wc_ecc_init(&ecc) == 0);
    key.handle.auth.size = 4;
    tpmCtx.dev = &dev;
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_EC_KEYGEN;
    info.pk.eckg.size = 32;
    info.pk.eckg.key = &ecc;
    info.pk.eckg.curveId = ECC_SECP256R1;
    sends = stub.sends;

    checkEccKeyGenFallback(&info, &tpmCtx); /* no TPM key set */
#ifdef WOLFTPM2_USE_SW_ECDHE
    tpmCtx.ecdhKey = &key; /* key generation is left to software without it */
#endif
    tpmCtx.eccKey = &key;
    checkEccKeyGenFallback(&info, &tpmCtx);
    CHECK(key.handle.auth.size == 4);
    tpmCtx.ecdsaKey = &keyBlob;
    checkEccKeyGenFallback(&info, &tpmCtx);
    tpmCtx.ecdsaKey = NULL;
    info.pk.eckg.curveId = ECC_SECP256K1; /* not a TPM curve */
    checkEccKeyGenFallback(&info, &tpmCtx);
    CHECK(stub.sends == sends);

    /* the TPM itself refuses the curve */
    info.pk.eckg.curveId = ECC_SECP256R1;
    tpmCtx.storageKey = &parent;
    stub.mode = RSP_CURVE;
    checkEccKeyGenFallback(&info, &tpmCtx);
    CHECK(stub.sends == sends + 2);
    CHECK(key.handle.hndl == TPM_RH_NULL);
    stub.mode = RSP_OK;
    tpmCtx.storageKey = NULL;
    sends = stub.sends;

    /* no key is loaded at either of these handles */
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_SIGN;
    info.pk.eccsign.key = &ecc;
    key.handle.hndl = TPM_RH_NULL;
    CHECK(wolfTPM2_CryptoDevCb(1, &info, &tpmCtx) == CRYPTOCB_UNAVAILABLE);
    tpmCtx.useFIPSMode = 1;
    CHECK(wolfTPM2_CryptoDevCb(1, &info, &tpmCtx) == FIPS_NOT_ALLOWED_E);
    key.handle.hndl = 0;
    CHECK(wolfTPM2_CryptoDevCb(1, &info, &tpmCtx) == FIPS_NOT_ALLOWED_E);
    tpmCtx.useFIPSMode = 0;
    CHECK(wolfTPM2_CryptoDevCb(1, &info, &tpmCtx) == CRYPTOCB_UNAVAILABLE);
    CHECK(stub.sends == sends);
    wc_ecc_free(&ecc);

#ifdef TEST_ECC_SOFTWARE
    XMEMSET(hash, 0x5A, sizeof(hash));
    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wolfTPM2_SetCryptoDevCb(&dev, eccCountCb, &tpmCtx, &devId) == 0);
    CHECK(wc_ecc_init_ex(&ecc, NULL, devId) == 0);
    eccKeyGens = 0;
    eccSigns = 0;
    sends = stub.sends;
    CHECK(wc_ecc_make_key_ex(&rng, 32, &ecc, ECC_SECP256R1) == 0);
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    /* wolfCrypt refuses a labeled key the TPM did not make, on a retry too */
    CHECK(wc_ecc_init_label(&labelKey, "label", NULL, devId) == 0);
    for (i = 0; i < 2; i++) {
        CHECK(wc_ecc_make_key_ex(&rng, 32, &labelKey, ECC_SECP256R1) ==
            NO_VALID_DEVID);
        CHECK(labelKey.devId == devId);
    }
    wc_ecc_free(&labelKey);
    eccKeyGens -= 2;
#endif
    /* another key on the same curve is loaded before signing */
    key.handle.hndl = TRANSIENT_FIRST;
    key.pub.publicArea.type = TPM_ALG_ECC;
    key.pub.publicArea.parameters.eccDetail.curveID = TPM_ECC_NIST_P256;
    CHECK(wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &ecc) == 0);
    CHECK(eccKeyGens == 1);
    CHECK(eccSigns == 0);
    CHECK(stub.sends == sends);
    CHECK(wolfTPM2_ClearCryptoDevCb(&dev, devId) == 0);
    CHECK(wc_ecc_verify_hash(sig, sigSz, hash, (word32)sizeof(hash),
        &verified, &ecc) == 0);
    CHECK(verified == 1);

    wc_ecc_free(&ecc);
    wc_FreeRng(&rng);
#endif
    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: ECC key generation without a parent done\n");
}
#endif

#ifdef TEST_RSA_SOFTWARE
static int rsaKeyGens;
static int rsaOps;

/* Counts the RSA requests wolfCrypt passes to the TPM callback */
static int rsaCountCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    if (info->algo_type == WC_ALGO_TYPE_PK) {
        rsaKeyGens += (info->pk.type == WC_PK_TYPE_RSA_KEYGEN);
        rsaOps += (info->pk.type == WC_PK_TYPE_RSA);
    }
    return wolfTPM2_CryptoDevCb(devId, info, ctx);
}
#endif

#ifdef TEST_RSA_KEYGEN
/* RSA key generation without both a storage key and a key to fill is left to
 * software, and so is signing with the key it makes, whatever TPM key is set
 * by then */
static void test_rsa_keygen_no_parent(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_KEY parent;
    WOLFTPM2_KEYBLOB keyBlob;
    TpmCryptoDevCtx tpmCtx;
    wc_CryptoInfo info;
    RsaKey rsa;
    int sends;
    int i;
#ifdef TEST_RSA_SOFTWARE
    WOLFTPM2_KEY key;
    WC_RNG rng;
    byte digest[TPM_SHA256_DIGEST_SIZE];
    byte sig[2048 / 8];
    byte out[2048 / 8];
    int sigSz;
    int devId = INVALID_DEVID;
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    RsaKey labelKey;
#endif
#endif

    XMEMSET(&stub, 0, sizeof(stub));
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&keyBlob, 0, sizeof(keyBlob));
    XMEMSET(&tpmCtx, 0, sizeof(tpmCtx));
    XMEMSET(&info, 0, sizeof(info));
    CHECK(wolfTPM2_Init(&dev, stubSend, &gUser) == TPM_RC_SUCCESS);
    CHECK(wc_InitRsaKey(&rsa, NULL) == 0);
    tpmCtx.dev = &dev;
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_RSA_KEYGEN;
    info.pk.rsakg.size = 2048;
    info.pk.rsakg.e = WC_RSA_EXPONENT;
    info.pk.rsakg.key = &rsa;
    sends = stub.sends;

    for (i = 0; i < 3; i++) {
        tpmCtx.storageKey = (i == 1) ? &parent : NULL;
        tpmCtx.rsaKeyGen = (i == 2) ? &keyBlob : NULL;
        rsa.devId = 1;
        tpmCtx.useFIPSMode = 1;
        CHECK(wolfTPM2_CryptoDevCb(1, &info, &tpmCtx) == FIPS_NOT_ALLOWED_E);
        CHECK(rsa.devId == 1);
        tpmCtx.useFIPSMode = 0;
        CHECK(wolfTPM2_CryptoDevCb(1, &info, &tpmCtx) ==
            CRYPTOCB_UNAVAILABLE);
    #ifdef WOLF_CRYPTO_CB_ONLY_RSA
        CHECK(rsa.devId == 1);
    #else
        CHECK(rsa.devId == INVALID_DEVID);
    #endif
    }
    tpmCtx.rsaKeyGen = NULL;
    CHECK(stub.sends == sends);
    rsa.devId = INVALID_DEVID;
    wc_FreeRsaKey(&rsa);

#ifdef TEST_RSA_SOFTWARE
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(digest, 0x5A, sizeof(digest));
    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wolfTPM2_SetCryptoDevCb(&dev, rsaCountCb, &tpmCtx, &devId) == 0);
    CHECK(wc_InitRsaKey_ex(&rsa, NULL, devId) == 0);
#ifdef WC_RSA_BLINDING
    CHECK(wc_RsaSetRNG(&rsa, &rng) == 0);
#endif
    rsaKeyGens = 0;
    CHECK(wc_MakeRsaKey(&rsa, 2048, WC_RSA_EXPONENT, &rng) == 0);
    CHECK(rsaKeyGens == 1);
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    /* wolfCrypt refuses a labeled key the TPM did not make, on a retry too */
    CHECK(wc_InitRsaKey_Label(&labelKey, "label", NULL, devId) == 0);
    for (i = 0; i < 2; i++) {
        CHECK(wc_MakeRsaKey(&labelKey, 2048, WC_RSA_EXPONENT, &rng) ==
            NO_VALID_DEVID);
        CHECK(labelKey.devId == devId);
    }
    wc_FreeRsaKey(&labelKey);
#endif
    /* another key of the same size is loaded before signing */
    key.handle.hndl = TRANSIENT_FIRST;
    key.pub.publicArea.type = TPM_ALG_RSA;
    key.pub.publicArea.parameters.rsaDetail.keyBits = 2048;
    tpmCtx.rsaKey = &key;
    rsaOps = 0;
    sends = stub.sends;
    sigSz = wc_RsaSSL_Sign(digest, (word32)sizeof(digest), sig,
        (word32)sizeof(sig), &rsa, &rng);
    CHECK(sigSz == (int)sizeof(sig));
    if (sigSz == (int)sizeof(sig)) {
        CHECK(wc_RsaSSL_Verify(sig, (word32)sigSz, out, (word32)sizeof(out),
            &rsa) == (int)sizeof(digest));
        CHECK(XMEMCMP(out, digest, sizeof(digest)) == 0);
    }
    CHECK(rsaOps == 0);
    CHECK(stub.sends == sends);
    CHECK(wolfTPM2_ClearCryptoDevCb(&dev, devId) == 0);

    wc_FreeRsaKey(&rsa);
    wc_FreeRng(&rng);
#endif
    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: RSA key generation without a parent done\n");
}
#endif

#if defined(TEST_IFX12_FW_UPGRADE) || defined(TEST_IFX_FW_UPGRADE)
/* Stand-ins for Infineon parts behind the transport, so the firmware update
 * flows run with no TPM */
#define IFX_POLICY_SESSION  0x03000000
#define IFX_FW_SZ           2500
#define IFX_FW_COUNTER      64
/* header, platform handle, auth size and a password-form session */
#define IFX_START_BODY_POS  (TPM2_HEADER_SIZE + 4 + 4 + 9)
#define IFX_GETCAP_CMD_SZ   (TPM2_HEADER_SIZE + 12)

static byte ifxImage[IFX_FW_SZ];

static UINT16 ifxGet16(const BYTE* b)
{
    return (UINT16)((b[0] << 8) | b[1]);
}

static UINT32 ifxGet32(const BYTE* b)
{
    return ((UINT32)b[0] << 24) | ((UINT32)b[1] << 16) |
           ((UINT32)b[2] << 8) | b[3];
}

static void ifxPut16(BYTE* b, UINT16 v)
{
    b[0] = (BYTE)(v >> 8);
    b[1] = (BYTE)v;
}

static void ifxPut32(BYTE* b, UINT32 v)
{
    ifxPut16(b, (UINT16)(v >> 16));
    ifxPut16(&b[2], (UINT16)v);
}

static int ifxRsp(BYTE* rsp, UINT32* rspSz, UINT16 tag, UINT32 rc,
    UINT32 bodySz)
{
    ifxPut16(rsp, tag);
    ifxPut32(&rsp[2], TPM2_HEADER_SIZE + bodySz);
    ifxPut32(&rsp[6], rc);
    *rspSz = TPM2_HEADER_SIZE + bodySz;
    return 0;
}

/* TPM_CAP_TPM_PROPERTIES holding the manufacturer and the vendor string,
 * which names the part in up to sixteen characters */
static int ifxRspProperties(BYTE* rsp, UINT32* rspSz, const char* model)
{
    BYTE* out = &rsp[TPM2_HEADER_SIZE];
    BYTE name[16];
    int i;

    XMEMSET(name, 0, sizeof(name));
    XMEMCPY(name, model, XSTRLEN(model));
    out[0] = 0;
    ifxPut32(&out[1], TPM_CAP_TPM_PROPERTIES);
    ifxPut32(&out[5], 5);
    ifxPut32(&out[9], TPM_PT_MANUFACTURER);
    ifxPut32(&out[13], 0x49465800); /* "IFX" */
    for (i = 0; i < 4; i++) {
        ifxPut32(&out[17 + (i * 8)], TPM_PT_VENDOR_STRING_1 + i);
        XMEMCPY(&out[21 + (i * 8)], &name[i * 4], 4);
    }
    return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, 0, 49);
}

static void ifxFill(byte* buf, UINT32 sz, byte seed)
{
    UINT32 i;

    for (i = 0; i < sz; i++) {
        buf[i] = (byte)(i * 7 + seed);
    }
}

static int ifxDataCb(uint8_t* data, uint32_t data_req_sz, uint32_t offset,
    void* cb_ctx)
{
    uint32_t sz = (uint32_t)sizeof(ifxImage) - offset;

    if (sz > data_req_sz) {
        sz = data_req_sz;
    }
    XMEMCPY(data, &((byte*)cb_ctx)[offset], sz);
    return (int)sz;
}

/* The start command up to its vendor specific body */
static void ifxCheckStart(const byte* start, UINT32 startSz, UINT32 expSz)
{
    CHECK(startSz == expSz);
    CHECK(ifxGet16(start) == TPM_ST_SESSIONS);
    CHECK(ifxGet32(&start[2]) == expSz);
    CHECK(ifxGet32(&start[6]) == TPM_CC_FieldUpgradeStartVendor);
    CHECK(ifxGet32(&start[10]) == TPM_RH_PLATFORM);
    CHECK(ifxGet32(&start[14]) == 9);
    CHECK(ifxGet32(&start[18]) == IFX_POLICY_SESSION);
}
#endif /* TEST_IFX12_FW_UPGRADE || TEST_IFX_FW_UPGRADE */

#ifdef TEST_IFX12_FW_UPGRADE
/* Infineon SLB9670: the start of an update is a TPM 2.0 command and the rest
 * are TPM 1.2 framed commands to its boot loader. What the part answers to a
 * command in the wrong framing, and that the boot loader takes the image
 * from its beginning again after an interruption, are assumptions here. */
enum {
    IFX12_NORMAL,
    IFX12_BOOTLOADER,
    IFX12_DONE
};

#define IFX12_DID_VID       0x001B15D1
#define IFX12_TAG_RSP       0x00C4
#define IFX12_RC_BAD_PARAM  0x03
#define IFX12_INFO_SZ       94
#define IFX12_BLOCK_SZ      586
#define IFX12_MODEL_SZ      8
#define IFX12_MAX_DATA      256
/* data that fits one update command: 14 bytes of framing, 2048 at most */
#if MAX_COMMAND_SIZE >= (2048 + 14)
    #define IFX12_BUF_DATA  2048
#else
    #define IFX12_BUF_DATA  (MAX_COMMAND_SIZE - 14)
#endif

/* A transport has no TIS registers to read the vendor id from. Each test
 * runs with the id left at zero and with the transport supplying it. */
static int ifx12VendorId;

static struct {
    int state;
    int rejectStart;
    int noLength; /* sub-command answered without its size field */
    const char* model;
    UINT16 maxData;
    UINT16 fwCounter;
    int starts;
    int updates;
    int completes;
    int badCmds;
    UINT32 dataSz;
    UINT32 startCmdSz;
    byte data[IFX_FW_SZ];
    byte startCmd[IFX_START_BODY_POS + 3 + IFX12_BLOCK_SZ];
} ifx12;

/* policy parameter block, then the model when the image names one */
static byte ifx12Manifest[IFX12_BLOCK_SZ + IFX12_MODEL_SZ];
static UINT32 ifx12ManifestSz;

/* Field upgrade information with one package and a six byte serial number */
static void ifx12Info(BYTE* info)
{
    XMEMSET(info, 0, IFX12_INFO_SZ);
    ifxPut16(&info[2], ifx12.maxData);
    ifxPut16(&info[56], 1);
    ifxPut16(&info[70], (UINT16)(ifx12.state == IFX12_BOOTLOADER ?
        TPM_IFX_FU_STATUS_BOOTLOADER : TPM_IFX_FU_STATUS_NORMAL));
    ifxPut16(&info[84], 6);
    ifxPut16(&info[92], ifx12.fwCounter);
}

static int ifx12BootLoader(const BYTE* cmd, UINT32 cmdSz, BYTE* rsp,
    UINT32* rspSz)
{
    const BYTE* body = &cmd[TPM2_HEADER_SIZE];
    BYTE* out = &rsp[TPM2_HEADER_SIZE];
    BYTE subCmd;
    BYTE lrc = 0;
    UINT16 sz;
    UINT32 i;
    int hasLrc;

    if (cmdSz < TPM2_HEADER_SIZE + 3) {
        ifx12.badCmds++;
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, IFX12_RC_BAD_PARAM, 0);
    }
    subCmd = body[0];
    sz = ifxGet16(&body[1]);
    hasLrc = (subCmd != TPM_IFX_FU_INFO_REQUEST2);
    if (cmdSz != (UINT32)(TPM2_HEADER_SIZE + 3 + sz + hasLrc)) {
        ifx12.badCmds++;
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, IFX12_RC_BAD_PARAM, 0);
    }
    for (i = 0; i < (UINT32)(3 + sz); i++) {
        lrc ^= body[i];
    }
    if (hasLrc && lrc != body[3 + sz]) {
        ifx12.badCmds++;
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, IFX12_RC_BAD_PARAM, 0);
    }

    if (ifx12.noLength != 0 && subCmd == ifx12.noLength) {
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, 0, 0);
    }
    if (subCmd == TPM_IFX_FU_INFO_REQUEST2 && sz == 0) {
        ifxPut16(out, IFX12_INFO_SZ);
        ifx12Info(&out[2]);
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, 0, 2 + IFX12_INFO_SZ);
    }
    if (subCmd == TPM_IFX_FU_UPDATE && sz > 0 && sz <= ifx12.maxData &&
            ifx12.dataSz + sz <= sizeof(ifx12.data)) {
        XMEMCPY(&ifx12.data[ifx12.dataSz], &body[3], sz);
        ifx12.dataSz += sz;
        ifx12.updates++;
        ifxPut16(out, 0);
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, 0, 2);
    }
    if (subCmd == TPM_IFX_FU_COMPLETE && sz == 1 && body[3] == 0) {
        ifx12.completes++;
        ifx12.state = IFX12_DONE;
        ifxPut16(out, 0);
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, 0, 2);
    }
    ifx12.badCmds++;
    return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, IFX12_RC_BAD_PARAM, 0);
}

static int ifx12Send(TPM2_CTX* ctx, const BYTE* cmd, UINT32 cmdSz, BYTE* rsp,
    UINT32 rspMax, UINT32* rspSz, void* userCtx)
{
    BYTE* out = &rsp[TPM2_HEADER_SIZE];
    UINT16 tag;
    UINT32 cc;
    UINT32 cap = 0;

    (void)userCtx;
    if (cmdSz < TPM2_HEADER_SIZE ||
            rspMax < TPM2_HEADER_SIZE + 11 + IFX12_INFO_SZ) {
        return TEST_ERR;
    }
    ctx->did_vid = ifx12VendorId ? IFX12_DID_VID : 0;

    tag = ifxGet16(cmd);
    cc = ifxGet32(&cmd[6]);
    if (ifx12.state == IFX12_DONE) {
        return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, TPM_RC_REBOOT, 0);
    }
    if (tag == TPM_TAG_RQU_COMMAND) {
        if (ifx12.state == IFX12_BOOTLOADER && cc == TPM_ORD_FieldUpgrade) {
            return ifx12BootLoader(cmd, cmdSz, rsp, rspSz);
        }
        return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, TPM_RC_BAD_TAG, 0);
    }
    if (ifx12.state == IFX12_BOOTLOADER) {
        return ifxRsp(rsp, rspSz, IFX12_TAG_RSP, TPM_RC_BAD_TAG, 0);
    }

    if (cc == TPM_CC_GetCapability && cmdSz == IFX_GETCAP_CMD_SZ) {
        cap = ifxGet32(&cmd[TPM2_HEADER_SIZE]);
    }
    if (cap == TPM_CAP_TPM_PROPERTIES) {
        return ifxRspProperties(rsp, rspSz, ifx12.model);
    }
    if (cap == TPM_CAP_VENDOR_PROPERTY) {
        out[0] = 0;
        ifxPut32(&out[1], TPM_CAP_VENDOR_PROPERTY);
        ifxPut32(&out[5], 1);
        ifxPut16(&out[9], IFX12_INFO_SZ);
        ifx12Info(&out[11]);
        return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, 0, 11 + IFX12_INFO_SZ);
    }
    if (cc == TPM_CC_FieldUpgradeStartVendor) {
        ifx12.starts++;
        ifx12.startCmdSz = cmdSz;
        if (cmdSz <= sizeof(ifx12.startCmd)) {
            XMEMCPY(ifx12.startCmd, cmd, cmdSz);
        }
        if (ifx12.rejectStart) {
            return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, TPM_RC_VALUE, 0);
        }
        ifx12.state = IFX12_BOOTLOADER;
        ifx12.fwCounter--;
    }
    return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, 0, 0);
}

static void ifx12Setup(int state)
{
    XMEMSET(&ifx12, 0, sizeof(ifx12));
    ifx12.state = state;
    ifx12.maxData = IFX12_MAX_DATA;
    ifx12.fwCounter = IFX_FW_COUNTER;
    ifx12.model = "SLB9670";
    ifxFill(ifxImage, (UINT32)sizeof(ifxImage), 1);
    ifxFill(ifx12Manifest, IFX12_BLOCK_SZ, 3);
    /* tag, version and the size of the rest of the block */
    ifxPut16(ifx12Manifest, 0x0201);
    ifxPut16(&ifx12Manifest[2], 2);
    ifxPut16(&ifx12Manifest[4], IFX12_BLOCK_SZ - 6);
    ifx12ManifestSz = IFX12_BLOCK_SZ;
}

/* An image for a part that shares its firmware with another names the part */
static void ifx12SetModel(const char* chip, const char* image)
{
    ifx12.model = chip;
    XMEMSET(&ifx12Manifest[IFX12_BLOCK_SZ], 0, IFX12_MODEL_SZ);
    XMEMCPY(&ifx12Manifest[IFX12_BLOCK_SZ], image, XSTRLEN(image));
    ifx12ManifestSz = IFX12_BLOCK_SZ + IFX12_MODEL_SZ;
}

static int ifx12Upgrade(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session)
{
    return wolfTPM2_FirmwareUpgradeHash_ex(dev, TPM_ALG_SHA384, NULL, 0,
        ifx12Manifest, ifx12ManifestSz, ifxDataCb, ifxImage, session);
}

static void ifx12CheckImage(void)
{
    /* a block is the size the part reports or what the command buffer holds */
    int blk = ifx12.maxData;

    if (blk > IFX12_BUF_DATA) {
        blk = IFX12_BUF_DATA;
    }
    CHECK(ifx12.badCmds == 0);
    CHECK(ifx12.updates == (IFX_FW_SZ + blk - 1) / blk);
    CHECK(ifx12.dataSz == sizeof(ifxImage));
    CHECK(XMEMCMP(ifx12.data, ifxImage, sizeof(ifxImage)) == 0);
    CHECK(ifx12.completes == 1);
    CHECK(ifx12.state == IFX12_DONE);
}

/* Start under a caller's policy session, then data blocks and complete. The
 * part is recognized by its vendor id or, without one, its manufacturer. */
static void test_ifx12_fw_upgrade(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    const byte* start = ifx12.startCmd;

    ifx12Setup(IFX12_NORMAL);
    XMEMSET(&session, 0, sizeof(session));
    session.handle.hndl = IFX_POLICY_SESSION;
    CHECK(wolfTPM2_Init(&dev, ifx12Send, NULL) == TPM_RC_SUCCESS);
    CHECK(ifx12Upgrade(&dev, &session) == TPM_RC_SUCCESS);

    CHECK(ifx12.starts == 1);
    ifxCheckStart(start, ifx12.startCmdSz, (UINT32)sizeof(ifx12.startCmd));
    CHECK(start[IFX_START_BODY_POS] == TPM_IFX_FU_START);
    CHECK(ifxGet16(&start[IFX_START_BODY_POS + 1]) == IFX12_BLOCK_SZ);
    CHECK(XMEMCMP(&start[IFX_START_BODY_POS + 3], ifx12Manifest,
        IFX12_BLOCK_SZ) == 0);
    CHECK(session.handle.hndl == TPM_RH_NULL);
    CHECK(ifx12.fwCounter == IFX_FW_COUNTER - 1);
    ifx12CheckImage();

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: SLB9670 firmware upgrade done\n");
}

/* A part found in the boot loader is reported by the init and takes the
 * image again without a second start */
static void test_ifx12_fw_resume(void)
{
    WOLFTPM2_DEV dev;

    ifx12Setup(IFX12_BOOTLOADER);
    CHECK(wolfTPM2_Init(&dev, ifx12Send, NULL) == TPM_RC_UPGRADE);
    CHECK(ifx12Upgrade(&dev, NULL) == TPM_RC_SUCCESS);
    CHECK(ifx12.starts == 0);
    CHECK(ifx12.fwCounter == IFX_FW_COUNTER);
    ifx12CheckImage();

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: SLB9670 firmware resume done\n");
}

/* Every successful boot loader response starts with a size, and a command
 * that does not fit the buffer is refused before it is built */
static void test_ifx12_fw_response(void)
{
    WOLFTPM2_DEV dev;
    static byte big[XFER_MAX_SIZE];
    static const byte infoReq[3] = { TPM_IFX_FU_INFO_REQUEST2, 0, 0 };
    uint16_t need, outSz;
    int outSz12;
    int rc;

    ifx12Setup(IFX12_BOOTLOADER);
    ifx12.noLength = TPM_IFX_FU_INFO_REQUEST2;
    rc = wolfTPM2_Init(&dev, ifx12Send, NULL);
    CHECK(rc != TPM_RC_SUCCESS && rc != TPM_RC_UPGRADE);

    ifx12Setup(IFX12_BOOTLOADER);
    CHECK(wolfTPM2_Init(&dev, ifx12Send, NULL) == TPM_RC_UPGRADE);
    ifx12.noLength = TPM_IFX_FU_UPDATE;
    CHECK(ifx12Upgrade(&dev, NULL) == TPM_RC_SIZE);
    CHECK(ifx12.completes == 0);
    ifx12.noLength = TPM_IFX_FU_COMPLETE;
    CHECK(ifx12Upgrade(&dev, NULL) == TPM_RC_SIZE);
    CHECK(ifx12.state == IFX12_BOOTLOADER);
    ifx12.noLength = 0;

    XMEMSET(big, 0, sizeof(big));
    CHECK(TPM12_SendCommand(TPM_ORD_FieldUpgrade, big,
        (int)sizeof(big) - TPM2_HEADER_SIZE + 1, NULL, NULL) == BUFFER_E);
    CHECK(TPM12_SendCommand(TPM_ORD_FieldUpgrade, big, 0x7FFFFFFF, NULL,
        NULL) == BUFFER_E);
    CHECK(TPM12_SendCommand(TPM_ORD_FieldUpgrade, big,
        (int)sizeof(big) - TPM2_HEADER_SIZE, NULL, NULL) != BUFFER_E);
    CHECK(TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_UPDATE, big,
        (uint16_t)(sizeof(big) - TPM2_HEADER_SIZE - 3), NULL, NULL) ==
        BUFFER_E);
    CHECK(TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_UPDATE, big,
        (uint16_t)(sizeof(big) - TPM2_HEADER_SIZE - 4), NULL, NULL) !=
        BUFFER_E);

    /* an output buffer that is too small gets the size needed */
    need = (uint16_t)sizeof(big);
    CHECK(TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_INFO_REQUEST2, NULL, 0,
        big, &need) == TPM_RC_SUCCESS);
    CHECK(need > 1);
    outSz = (uint16_t)(need - 1);
    CHECK(TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_INFO_REQUEST2, NULL, 0,
        big, &outSz) == BUFFER_E);
    CHECK(outSz == need);
    outSz = 0;
    CHECK(TPM2_IFX_FieldUpgradeCommand12(TPM_IFX_FU_INFO_REQUEST2, NULL, 0,
        big, &outSz) == BUFFER_E);
    CHECK(outSz == need);
    outSz12 = (int)need + 1;
    CHECK(TPM12_SendCommand(TPM_ORD_FieldUpgrade, infoReq,
        (int)sizeof(infoReq), big, &outSz12) == BUFFER_E);
    CHECK(outSz12 == (int)need + 2);
    CHECK(TPM12_SendCommand(TPM_ORD_FieldUpgrade, infoReq,
        (int)sizeof(infoReq), big, &outSz12) == TPM_RC_SUCCESS);
    CHECK(outSz12 == (int)need + 2);

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: SLB9670 firmware response done\n");
}

/* Nothing is sent to the boot loader when the start is refused, and the
 * start is not sent when the part cannot take the update */
static void test_ifx12_fw_refused(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;

    ifx12Setup(IFX12_NORMAL);
    ifx12.rejectStart = 1;
    XMEMSET(&session, 0, sizeof(session));
    session.handle.hndl = IFX_POLICY_SESSION;
    CHECK(wolfTPM2_Init(&dev, ifx12Send, NULL) == TPM_RC_SUCCESS);
    CHECK(ifx12Upgrade(&dev, &session) == TPM_RC_VALUE);
    CHECK(ifx12.starts == 1);
    CHECK(ifx12.state == IFX12_NORMAL);
    CHECK(ifx12.updates == 0 && ifx12.completes == 0);

    ifx12.rejectStart = 0;
    ifx12.starts = 0;
    ifx12.fwCounter = 0;
    CHECK(ifx12Upgrade(&dev, &session) == TPM_RC_FAILURE);
    ifx12.fwCounter = IFX_FW_COUNTER;
    ifx12.maxData = 0;
    CHECK(ifx12Upgrade(&dev, &session) == BUFFER_E);
    CHECK(ifx12.starts == 0);
    CHECK(ifx12.state == IFX12_NORMAL);

    /* a block larger than the command buffer is sent in smaller ones */
    ifx12.maxData = 0xFFFF;
    session.handle.hndl = IFX_POLICY_SESSION;
    CHECK(ifx12Upgrade(&dev, &session) == TPM_RC_SUCCESS);
    ifx12CheckImage();

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: SLB9670 firmware refused done\n");
}

/* The image must name the part it is sent to. The boot loader cannot say
 * which part it is, so a resumed update is not checked. */
static void test_ifx12_fw_model(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;

    ifx12Setup(IFX12_NORMAL);
    ifx12SetModel("SLI9670 FIPS", "SLI9670");
    XMEMSET(&session, 0, sizeof(session));
    session.handle.hndl = IFX_POLICY_SESSION;
    CHECK(wolfTPM2_Init(&dev, ifx12Send, NULL) == TPM_RC_SUCCESS);
    CHECK(ifx12Upgrade(&dev, &session) == TPM_RC_SUCCESS);
    CHECK(ifx12.starts == 1);
    CHECK(ifx12.startCmdSz == sizeof(ifx12.startCmd));
    ifx12CheckImage();
    (void)wolfTPM2_Cleanup(&dev);

    ifx12Setup(IFX12_NORMAL);
    ifx12SetModel("SLI9670", "SLM9670");
    session.handle.hndl = IFX_POLICY_SESSION;
    CHECK(wolfTPM2_Init(&dev, ifx12Send, NULL) == TPM_RC_SUCCESS);
    CHECK(ifx12Upgrade(&dev, &session) == BAD_FUNC_ARG);
    ifx12SetModel("SLI9670", "SLI967");
    CHECK(ifx12Upgrade(&dev, &session) == BAD_FUNC_ARG);
    ifx12SetModel("SLI9670", "SLI96701");
    CHECK(ifx12Upgrade(&dev, &session) == BAD_FUNC_ARG);
    /* these parts do not take an image without a name */
    ifx12ManifestSz = IFX12_BLOCK_SZ;
    CHECK(ifx12Upgrade(&dev, &session) == BAD_FUNC_ARG);
    ifx12.model = "SLM9670 FIPS";
    CHECK(ifx12Upgrade(&dev, &session) == BAD_FUNC_ARG);
    ifx12.model = "SLI9670";
    ifx12ManifestSz = IFX12_BLOCK_SZ - 1;
    CHECK(ifx12Upgrade(&dev, &session) == BUFFER_E);
    CHECK(ifx12.starts == 0);
    CHECK(ifx12.state == IFX12_NORMAL);
    CHECK(ifx12.fwCounter == IFX_FW_COUNTER);
    (void)wolfTPM2_Cleanup(&dev);

    ifx12Setup(IFX12_BOOTLOADER);
    ifx12SetModel("SLI9670", "SLM9670");
    CHECK(wolfTPM2_Init(&dev, ifx12Send, NULL) == TPM_RC_UPGRADE);
    CHECK(ifx12Upgrade(&dev, NULL) == TPM_RC_SUCCESS);
    ifx12CheckImage();
    (void)wolfTPM2_Cleanup(&dev);

    printf("Test user transport: SLB9670 firmware model done\n");
}
#endif /* TEST_IFX12_FW_UPGRADE */

#ifdef TEST_IFX_FW_UPGRADE
/* Infineon SLB9672, SLB9673 or SLB9678: the whole update is TPM 2.0 vendor
 * commands, and the operational mode says how far a previous one got */
#define IFX_MODE_NORMAL     0x00
#define IFX_MODE_UPDATE     0x01
#define IFX_MODE_FINALIZE   0x03
#define IFX_PT_VENDOR_FIX   0x80000000
#define IFX_KEYGROUP_ID     7
#define IFX_MANIFEST_SZ     2500
#define IFX_CHUNK_SZ        1024
#define IFX_HASH_SZ         TPM_SHA384_DIGEST_SIZE

static struct {
    byte opMode;
    int rejectStart;
    int manifestDone;
    int starts;
    int manifestBlocks;
    int dataBlocks;
    int finals;
    int abandons;
    int badCmds;
    UINT32 manifestSz;
    UINT32 dataSz;
    UINT32 startCmdSz;
    byte manifest[IFX_MANIFEST_SZ];
    byte data[IFX_FW_SZ];
    byte startCmd[IFX_START_BODY_POS + 5 + IFX_HASH_SZ];
} ifx;

static byte ifxManifest[IFX_MANIFEST_SZ];
static byte ifxHash[IFX_HASH_SZ];

static int ifxRspVendorProp(UINT32 property, BYTE* rsp, UINT32* rspSz)
{
    BYTE* out = &rsp[TPM2_HEADER_SIZE];
    UINT16 len;

    out[0] = 0;
    ifxPut32(&out[1], TPM_CAP_VENDOR_PROPERTY);
    ifxPut32(&out[5], 1);
    if (property == IFX_PT_VENDOR_FIX + 7) {
        len = 1;
        out[11] = ifx.opMode;
    }
    else if (property == IFX_PT_VENDOR_FIX + 8) {
        len = 4;
        ifxPut32(&out[11], IFX_KEYGROUP_ID);
    }
    else if (property == IFX_PT_VENDOR_FIX + 3 ||
             property == IFX_PT_VENDOR_FIX + 4) {
        len = 2;
        ifxPut16(&out[11], IFX_FW_COUNTER);
    }
    else {
        return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, TPM_RC_VALUE, 0);
    }
    ifxPut16(&out[9], len);
    return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, 0, (UINT32)11 + len);
}

/* The manifest arrives in blocks marked first, more or last */
static int ifxManifestBlock(const BYTE* body, UINT32 bodySz)
{
    BYTE state;
    UINT16 sz;

    if (ifx.opMode != IFX_MODE_UPDATE || ifx.manifestDone || bodySz < 3) {
        return 0;
    }
    state = body[0];
    sz = ifxGet16(&body[1]);
    if (bodySz != (UINT32)3 + sz || sz == 0 || sz > IFX_CHUNK_SZ ||
            ifx.manifestSz + sz > sizeof(ifx.manifest)) {
        return 0;
    }
    if (!(state == 0 || (state == 1 && ifx.manifestSz == 0) ||
            (state == 2 && ifx.manifestSz > 0))) {
        return 0;
    }
    XMEMCPY(&ifx.manifest[ifx.manifestSz], &body[3], sz);
    ifx.manifestSz += sz;
    ifx.manifestBlocks++;
    ifx.manifestDone = (state == 0);
    return 1;
}

static int ifxDataBlock(const BYTE* body, UINT32 bodySz)
{
    UINT16 sz;

    if (ifx.opMode != IFX_MODE_UPDATE || !ifx.manifestDone || bodySz < 2) {
        return 0;
    }
    sz = ifxGet16(body);
    if (bodySz != (UINT32)2 + sz || sz == 0 || sz > IFX_CHUNK_SZ ||
            ifx.dataSz + sz > sizeof(ifx.data)) {
        return 0;
    }
    XMEMCPY(&ifx.data[ifx.dataSz], &body[2], sz);
    ifx.dataSz += sz;
    ifx.dataBlocks++;
    return 1;
}

static int ifxSend(TPM2_CTX* ctx, const BYTE* cmd, UINT32 cmdSz, BYTE* rsp,
    UINT32 rspMax, UINT32* rspSz, void* userCtx)
{
    const BYTE* body = &cmd[TPM2_HEADER_SIZE];
    UINT32 bodySz = cmdSz - TPM2_HEADER_SIZE;
    UINT32 cc;
    int ok = 1;

    (void)ctx;
    (void)userCtx;
    if (cmdSz < TPM2_HEADER_SIZE || rspMax < TPM2_HEADER_SIZE + 49) {
        return TEST_ERR;
    }

    cc = ifxGet32(&cmd[6]);
    if (cc == TPM_CC_Startup && ifx.opMode != IFX_MODE_NORMAL) {
        return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, TPM_RC_UPGRADE, 0);
    }
    if (cc == TPM_CC_GetCapability && cmdSz == IFX_GETCAP_CMD_SZ) {
        if (ifxGet32(body) == TPM_CAP_VENDOR_PROPERTY) {
            return ifxRspVendorProp(ifxGet32(&body[4]), rsp, rspSz);
        }
        return ifxRspProperties(rsp, rspSz, "SLB9672");
    }
    if (cc == TPM_CC_FieldUpgradeStartVendor) {
        ifx.starts++;
        ifx.startCmdSz = cmdSz;
        if (cmdSz <= sizeof(ifx.startCmd)) {
            XMEMCPY(ifx.startCmd, cmd, cmdSz);
        }
        if (ifx.rejectStart) {
            return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, TPM_RC_VALUE, 0);
        }
        ok = (ifx.opMode == IFX_MODE_NORMAL);
        ifx.opMode = IFX_MODE_UPDATE;
    }
    else if (cc == TPM_CC_FieldUpgradeManifestVendor) {
        ok = ifxManifestBlock(body, bodySz);
    }
    else if (cc == TPM_CC_FieldUpgradeDataVendor) {
        ok = ifxDataBlock(body, bodySz);
    }
    else if (cc == TPM_CC_FieldUpgradeFinalizeVendor) {
        ok = (bodySz == 2 && ifxGet16(body) == 0 &&
            (ifx.opMode == IFX_MODE_FINALIZE ||
             (ifx.opMode == IFX_MODE_UPDATE && ifx.dataSz > 0)));
        ifx.finals++;
    }
    else if (cc == TPM_CC_FieldUpgradeAbandonVendor) {
        ok = (bodySz == 2 && ifxGet16(body) == 0 &&
            ifx.opMode != IFX_MODE_NORMAL);
        ifx.abandons++;
        ifx.opMode = IFX_MODE_NORMAL;
    }
    if (!ok) {
        ifx.badCmds++;
        return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, TPM_RC_VALUE, 0);
    }
    return ifxRsp(rsp, rspSz, TPM_ST_NO_SESSIONS, 0, 0);
}

static void ifxSetup(byte opMode)
{
    XMEMSET(&ifx, 0, sizeof(ifx));
    ifx.opMode = opMode;
    ifxFill(ifxImage, (UINT32)sizeof(ifxImage), 1);
    ifxFill(ifxManifest, (UINT32)sizeof(ifxManifest), 5);
    ifxFill(ifxHash, (UINT32)sizeof(ifxHash), 9);
}

static int ifxUpgrade(WOLFTPM2_DEV* dev, WOLFTPM2_SESSION* session)
{
    return wolfTPM2_FirmwareUpgradeHash_ex(dev, TPM_ALG_SHA384,
        ifxHash, (uint32_t)sizeof(ifxHash),
        ifxManifest, (uint32_t)sizeof(ifxManifest), ifxDataCb, ifxImage,
        session);
}

static void ifxCheckImage(void)
{
    CHECK(ifx.badCmds == 0);
    CHECK(ifx.manifestBlocks ==
        (IFX_MANIFEST_SZ + IFX_CHUNK_SZ - 1) / IFX_CHUNK_SZ);
    CHECK(ifx.manifestSz == sizeof(ifxManifest));
    CHECK(XMEMCMP(ifx.manifest, ifxManifest, sizeof(ifxManifest)) == 0);
    CHECK(ifx.dataBlocks == (IFX_FW_SZ + IFX_CHUNK_SZ - 1) / IFX_CHUNK_SZ);
    CHECK(ifx.dataSz == sizeof(ifxImage));
    CHECK(XMEMCMP(ifx.data, ifxImage, sizeof(ifxImage)) == 0);
    CHECK(ifx.finals == 1);
}

/* Start with the manifest hash under a caller's policy session, then the
 * manifest, the data and finalize */
static void test_ifx_fw_upgrade(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;
    const byte* start = ifx.startCmd;

    ifxSetup(IFX_MODE_NORMAL);
    XMEMSET(&session, 0, sizeof(session));
    session.handle.hndl = IFX_POLICY_SESSION;
    CHECK(wolfTPM2_Init(&dev, ifxSend, NULL) == TPM_RC_SUCCESS);
    CHECK(ifxUpgrade(&dev, &session) == TPM_RC_SUCCESS);

    CHECK(ifx.starts == 1);
    ifxCheckStart(start, ifx.startCmdSz, (UINT32)sizeof(ifx.startCmd));
    CHECK(start[IFX_START_BODY_POS] == 0x01);
    CHECK(ifxGet16(&start[IFX_START_BODY_POS + 1]) == 2 + sizeof(ifxHash));
    CHECK(ifxGet16(&start[IFX_START_BODY_POS + 3]) == TPM_ALG_SHA384);
    CHECK(XMEMCMP(&start[IFX_START_BODY_POS + 5], ifxHash,
        sizeof(ifxHash)) == 0);
    CHECK(session.handle.hndl == TPM_RH_NULL);
    ifxCheckImage();

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: Infineon firmware upgrade done\n");
}

/* A part left in firmware update mode takes the manifest and data again
 * without a second start */
static void test_ifx_fw_recover(void)
{
    WOLFTPM2_DEV dev;

    ifxSetup(IFX_MODE_UPDATE);
    CHECK(wolfTPM2_Init(&dev, ifxSend, NULL) == TPM_RC_UPGRADE);
    CHECK(ifxUpgrade(&dev, NULL) == TPM_RC_SUCCESS);
    CHECK(ifx.starts == 0);
    ifxCheckImage();

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: Infineon firmware recover done\n");
}

/* A part that has the whole image only needs the finalize */
static void test_ifx_fw_finalize(void)
{
    WOLFTPM2_DEV dev;

    ifxSetup(IFX_MODE_FINALIZE);
    CHECK(wolfTPM2_Init(&dev, ifxSend, NULL) == TPM_RC_UPGRADE);
    CHECK(ifxUpgrade(&dev, NULL) == TPM_RC_SUCCESS);
    CHECK(ifx.badCmds == 0);
    CHECK(ifx.starts == 0 && ifx.manifestBlocks == 0 && ifx.dataBlocks == 0);
    CHECK(ifx.finals == 1);

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: Infineon firmware finalize done\n");
}

/* Nothing follows a refused start, and a cancel sends the abandon */
static void test_ifx_fw_refused(void)
{
    WOLFTPM2_DEV dev;
    WOLFTPM2_SESSION session;

    ifxSetup(IFX_MODE_NORMAL);
    ifx.rejectStart = 1;
    XMEMSET(&session, 0, sizeof(session));
    session.handle.hndl = IFX_POLICY_SESSION;
    CHECK(wolfTPM2_Init(&dev, ifxSend, NULL) == TPM_RC_SUCCESS);
    CHECK(ifxUpgrade(&dev, &session) == TPM_RC_VALUE);
    CHECK(ifx.starts == 1);
    CHECK(ifx.opMode == IFX_MODE_NORMAL);
    CHECK(ifx.manifestBlocks == 0 && ifx.dataBlocks == 0 && ifx.finals == 0);

    ifx.opMode = IFX_MODE_UPDATE;
    CHECK(wolfTPM2_FirmwareUpgradeCancel(&dev) == TPM_RC_SUCCESS);
    CHECK(ifx.abandons == 1);
    CHECK(ifx.badCmds == 0);

    (void)wolfTPM2_Cleanup(&dev);
    printf("Test user transport: Infineon firmware refused done\n");
}
#endif /* TEST_IFX_FW_UPGRADE */

#ifdef TEST_ST33_FW_UPGRADE
#define ST33_MANIFEST_SZ 177 /* ST33KTPM below firmware 9.512 */

/* An ST33KTPM at firmware 9.256 */
static const byte st33Properties[] = {
    0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x02,
    0x00, 0x00, 0x01, 0x05, 'S', 'T', 'M', ' ',
    0x00, 0x00, 0x01, 0x0B, 0x00, 0x09, 0x01, 0x00
};
static const byte st33NoCommands[] = {
    0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00
};
/* Two blobs and an end marker, each a type, a length and data */
static const byte st33Image[] = {
    0x01, 0x00, 0x02, 0xA1, 0xA2,
    0x02, 0x00, 0x01, 0xB1,
    0x00, 0x00, 0x00
};
#define ST33_HEADER_SZ  3
#define ST33_BLOB2_POS  5
#define ST33_MARKER_POS 9

static struct {
    uint32_t imageSz;
    uint32_t failPos; /* offset at which the callback returns failRc */
    uint32_t failSz;  /* smallest request that fails there */
    int failRc;
    int starts;
    int blobs;
} st33;

static int st33Send(TPM2_CTX* ctx, const BYTE* cmd, UINT32 cmdSz, BYTE* rsp,
    UINT32 rspMax, UINT32* rspSz, void* userCtx)
{
    TPM_CC cc = ((TPM_CC)cmd[6] << 24) | ((TPM_CC)cmd[7] << 16) |
        ((TPM_CC)cmd[8] << 8) | cmd[9];

    stub.mode = RSP_OK;
    if (cc == TPM_CC_GetCapability) {
        stub.mode = RSP_BODY;
        stub.body = st33NoCommands;
        stub.bodySz = (UINT32)sizeof(st33NoCommands);
        if (cmd[TPM2_HEADER_SIZE + 3] == TPM_CAP_TPM_PROPERTIES) {
            stub.body = st33Properties;
            stub.bodySz = (UINT32)sizeof(st33Properties);
        }
    }
    else if (cc == TPM_CC_FieldUpgradeStartVendor_ST33) {
        st33.starts++;
    }
    else if (cc == TPM_CC_FieldUpgradeDataVendor_ST33) {
        st33.blobs++;
    }
    return stubSend(ctx, cmd, cmdSz, rsp, rspMax, rspSz, userCtx);
}

static int st33DataCb(uint8_t* data, uint32_t data_req_sz, uint32_t offset,
    void* cb_ctx)
{
    uint32_t sz;

    (void)cb_ctx;
    if (offset > st33.imageSz) {
        return BUFFER_E;
    }
    if (st33.failRc != 0 && offset == st33.failPos &&
            data_req_sz >= st33.failSz) {
        XMEMSET(data, 0, data_req_sz);
        return st33.failRc;
    }
    sz = st33.imageSz - offset;
    if (sz > data_req_sz) {
        sz = data_req_sz;
    }
    if (sz > 0) {
        XMEMCPY(data, &st33Image[offset], sz);
    }
    return (int)sz;
}

static int st33Upgrade(uint32_t imageSz, uint32_t failPos, uint32_t failSz,
    int failRc)
{
    WOLFTPM2_DEV dev;
    byte manifest[ST33_MANIFEST_SZ];
    byte hash[TPM_SHA384_DIGEST_SIZE];
    int rc;

    XMEMSET(&stub, 0, sizeof(stub));
    XMEMSET(&st33, 0, sizeof(st33));
    st33.imageSz = imageSz;
    st33.failPos = failPos;
    st33.failSz = failSz;
    st33.failRc = failRc;
    XMEMSET(hash, 0, sizeof(hash));
    XMEMSET(manifest, 0, sizeof(manifest));
    manifest[2] = 9; /* targets 9.257 */
    manifest[3] = 1;
    manifest[4] = 1;

    CHECK(wolfTPM2_Init(&dev, st33Send, NULL) == TPM_RC_SUCCESS);
    rc = wolfTPM2_FirmwareUpgradeHash(&dev, TPM_ALG_SHA384, hash,
        (uint32_t)sizeof(hash), manifest, (uint32_t)sizeof(manifest),
        st33DataCb, NULL);
    CHECK(st33.starts == 1);
    (void)wolfTPM2_Cleanup(&dev);
    return rc;
}

/* The data ends at the end of the image or at an end marker */
static void test_st33_fw_upgrade(void)
{
    CHECK(st33Upgrade((uint32_t)sizeof(st33Image), 0, 0, 0) == TPM_RC_SUCCESS);
    CHECK(st33.blobs == 2);
    CHECK(st33Upgrade(ST33_MARKER_POS, 0, 0, 0) == TPM_RC_SUCCESS);
    CHECK(st33.blobs == 2);
    CHECK(st33Upgrade(ST33_MARKER_POS + 1, 0, 0, 0) == TPM_RC_SUCCESS);
    CHECK(st33.blobs == 2);
    printf("Test user transport: ST33 firmware upgrade done\n");
}

/* A callback error, a cut header or a cut blob is not the end of the data */
static void test_st33_fw_read_error(void)
{
    const uint32_t imageSz = (uint32_t)sizeof(st33Image);

    CHECK(st33Upgrade(imageSz, 0, 0, -TEST_ERR) == -TEST_ERR);
    CHECK(st33.blobs == 0);
    CHECK(st33Upgrade(imageSz, ST33_BLOB2_POS, 0, -TEST_ERR) == -TEST_ERR);
    CHECK(st33.blobs == 1);
    /* the header is read, then the read of the whole blob fails */
    CHECK(st33Upgrade(imageSz, 0, ST33_HEADER_SZ + 1, -TEST_ERR) == -TEST_ERR);
    CHECK(st33.blobs == 0);
    CHECK(st33Upgrade(imageSz, ST33_BLOB2_POS, ST33_HEADER_SZ + 1,
        -TEST_ERR) == -TEST_ERR);
    CHECK(st33.blobs == 1);
    CHECK(st33Upgrade(ST33_BLOB2_POS + ST33_HEADER_SZ, 0, 0, 0) == BUFFER_E);
    CHECK(st33.blobs == 1);
    CHECK(st33Upgrade(ST33_BLOB2_POS + 2, 0, 0, 0) == BUFFER_E);
    CHECK(st33.blobs == 1);
    printf("Test user transport: ST33 firmware read error done\n");
}

/* A size past the int range is refused before anything is sent */
static void test_st33_fw_size(void)
{
    TPM2_CTX ctx;
    byte data[16];

    XMEMSET(&stub, 0, sizeof(stub));
    XMEMSET(data, 0, sizeof(data));
    CHECK(TPM2_Init_ex(&ctx, stubSend, &gUser, 0) == TPM_RC_SUCCESS);
    CHECK(TPM2_ST33_FieldUpgradeCommand(TPM_CC_FieldUpgradeDataVendor_ST33,
        data, 0xFFFFFFFFU) == BUFFER_E);
    CHECK(TPM2_ST33_FieldUpgradeCommand(TPM_CC_FieldUpgradeDataVendor_ST33,
        data, 0x7FFFFFFFU) == BUFFER_E);
    CHECK(stub.sends == 0);
    CHECK(TPM2_ST33_FieldUpgradeCommand(TPM_CC_FieldUpgradeDataVendor_ST33,
        data, (uint32_t)sizeof(data)) == TPM_RC_SUCCESS);
    CHECK(stub.lastCmdSz == TPM2_HEADER_SIZE + sizeof(data));
    (void)TPM2_Cleanup(&ctx);
    printf("Test user transport: ST33 firmware size done\n");
}
#endif /* TEST_ST33_FW_UPGRADE */

int main(void)
{
    test_init_args();
    test_send();
    test_bad_responses();
    test_capability_truncated();
    test_capability_over_capacity();
    test_policies_over_capacity();
#ifndef WOLFTPM_NO_RETRY
    test_retry();
#endif
    test_per_context();
#ifndef WOLFTPM2_NO_WRAPPER
    test_wrapper_init();
    test_get_handles_truncated();
#endif
#ifdef TEST_ECC_KEYGEN
    test_ecc_keygen_no_parent();
#endif
#ifdef TEST_RSA_KEYGEN
    test_rsa_keygen_no_parent();
#endif
#ifdef TEST_IFX12_FW_UPGRADE
    for (ifx12VendorId = 0; ifx12VendorId <= 1; ifx12VendorId++) {
        test_ifx12_fw_upgrade();
        test_ifx12_fw_resume();
        test_ifx12_fw_response();
        test_ifx12_fw_refused();
        test_ifx12_fw_model();
    }
#endif
#ifdef TEST_IFX_FW_UPGRADE
    test_ifx_fw_upgrade();
    test_ifx_fw_recover();
    test_ifx_fw_finalize();
    test_ifx_fw_refused();
#endif
#ifdef TEST_ST33_FW_UPGRADE
    test_st33_fw_upgrade();
    test_st33_fw_read_error();
    test_st33_fw_size();
#endif

    printf("User transport tests: %s\n", gFailures == 0 ? "passed" : "failed");
    return gFailures == 0 ? 0 : 1;
}
