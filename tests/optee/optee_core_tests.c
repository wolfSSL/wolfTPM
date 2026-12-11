/* optee_core_tests.c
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

/* End-to-end tests for the fwTPM OP-TEE trusted application: the port in
 * src/fwtpm/ports/optee and the real fwTPM core, with wolfCrypt built as
 * WOLFSSL_OPTEE, driven through the TA entry points on the host against the
 * mock TEE. Covers what the stubbed tests in fwtpm_optee_port_tests.c cannot:
 * per-session ownership of transient state inside the core, and the NV
 * journal kept in secure storage across TA instances. Built by
 * optee_core.mk. */

#include <wolftpm/tpm2_types.h>
#include <wolftpm/tpm2.h>
#include <wolftpm/fwtpm/fwtpm_optee.h>
#include <wolftpm/fwtpm/fwtpm_nv.h>
#include <wolfssl/wolfcrypt/hmac.h>

#include "mock_tee.h"

#include <stdio.h>
#include <stdlib.h>

#define PERSISTENT_HANDLE 0x81000100u

static int failures;

#define CHECK(cond, msg) do {                                   \
    int ok_ = (cond) ? 1 : 0;                                   \
    printf("  %-58s %s\n", (msg), ok_ ? "passed" : "FAILED");   \
    if (!ok_) failures++;                                       \
} while (0)

typedef struct {
    byte buf[256];
    word32 len;
} Cmd;

static byte rsp[FWTPM_MAX_COMMAND_SIZE];
static word32 rspLen;

static void Put16(Cmd* c, word16 v)
{
    c->buf[c->len++] = (byte)(v >> 8);
    c->buf[c->len++] = (byte)v;
}

static void Put32(Cmd* c, word32 v)
{
    Put16(c, (word16)(v >> 16));
    Put16(c, (word16)v);
}

static word32 Get32(const byte* p)
{
    return ((word32)p[0] << 24) | ((word32)p[1] << 16) |
        ((word32)p[2] << 8) | (word32)p[3];
}

static void CmdStart(Cmd* c, word16 tag, word32 cc)
{
    c->len = 0;
    Put16(c, tag);
    Put32(c, 0); /* size, set by Send */
    Put32(c, cc);
}

/* Empty password authorization. */
static void CmdPwAuth(Cmd* c)
{
    Put32(c, 9);
    Put32(c, TPM_RS_PW);
    Put16(c, 0);
    c->buf[c->len++] = 0;
    Put16(c, 0);
}

static TEE_Result Send(void* sess, Cmd* c, size_t rspCap, uint32_t rspType)
{
    TEE_Param p[TEE_NUM_PARAMS];
    TEE_Result res;

    c->buf[2] = (byte)(c->len >> 24);
    c->buf[3] = (byte)(c->len >> 16);
    c->buf[4] = (byte)(c->len >> 8);
    c->buf[5] = (byte)c->len;

    XMEMSET(p, 0, sizeof(p));
    p[0].memref.buffer = c->buf;
    p[0].memref.size = c->len;
    p[1].memref.buffer = rsp;
    p[1].memref.size = rspCap;
    res = TA_InvokeCommandEntryPoint(sess, FWTPM_OPTEE_CMD_SUBMIT,
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, rspType,
            TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE), p);
    rspLen = (word32)p[1].memref.size;
    return res;
}

/* TPM response code, or a TEE failure as-is. */
static word32 Run(void* sess, Cmd* c)
{
    TEE_Result res = Send(sess, c, sizeof(rsp), TEE_PARAM_TYPE_MEMREF_OUTPUT);

    if (res != TEE_SUCCESS) {
        return res;
    }
    if (rspLen < TPM2_HEADER_SIZE) {
        return TEE_ERROR_GENERIC;
    }
    return Get32(rsp + 6);
}

static word32 Startup(void* sess, word16 type)
{
    Cmd c;

    CmdStart(&c, TPM_ST_NO_SESSIONS, TPM_CC_Startup);
    Put16(&c, type);
    return Run(sess, &c);
}

static word32 Shutdown(void* sess)
{
    Cmd c;

    CmdStart(&c, TPM_ST_NO_SESSIONS, TPM_CC_Shutdown);
    Put16(&c, TPM_SU_CLEAR);
    return Run(sess, &c);
}

/* ECC P-256 signing primary in the owner hierarchy. */
static word32 CreatePrimary(void* sess, word32* handle)
{
    Cmd c;
    word32 rc;

    CmdStart(&c, TPM_ST_SESSIONS, TPM_CC_CreatePrimary);
    Put32(&c, TPM_RH_OWNER);
    CmdPwAuth(&c);
    Put16(&c, 4);                       /* inSensitive */
    Put16(&c, 0);
    Put16(&c, 0);
    Put16(&c, 24);                      /* inPublic */
    Put16(&c, TPM_ALG_ECC);
    Put16(&c, TPM_ALG_SHA256);
    Put32(&c, TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_sign);
    Put16(&c, 0);                       /* authPolicy */
    Put16(&c, TPM_ALG_NULL);            /* symmetric */
    Put16(&c, TPM_ALG_ECDSA);
    Put16(&c, TPM_ALG_SHA256);
    Put16(&c, TPM_ECC_NIST_P256);
    Put16(&c, TPM_ALG_NULL);            /* kdf */
    Put16(&c, 0);                       /* unique.x */
    Put16(&c, 0);                       /* unique.y */
    Put16(&c, 0);                       /* outsideInfo */
    Put32(&c, 0);                       /* creationPCR */
    rc = Run(sess, &c);
    *handle = (rc == TPM_RC_SUCCESS) ? Get32(rsp + TPM2_HEADER_SIZE) : 0;
    return rc;
}

static word32 EvictControl(void* sess, word32 object, word32 persistent)
{
    Cmd c;

    CmdStart(&c, TPM_ST_SESSIONS, TPM_CC_EvictControl);
    Put32(&c, TPM_RH_OWNER);
    Put32(&c, object);
    CmdPwAuth(&c);
    Put32(&c, persistent);
    return Run(sess, &c);
}

/* Number of handles in the range starting at first, or -1. */
static int CountHandles(void* sess, word32 first)
{
    Cmd c;

    CmdStart(&c, TPM_ST_NO_SESSIONS, TPM_CC_GetCapability);
    Put32(&c, TPM_CAP_HANDLES);
    Put32(&c, first);
    Put32(&c, 32);
    if (Run(sess, &c) != TPM_RC_SUCCESS || rspLen < TPM2_HEADER_SIZE + 9) {
        return -1;
    }
    /* header, moreData, capability, count */
    return (int)Get32(rsp + TPM2_HEADER_SIZE + 5);
}

static void* Open(void)
{
    TEE_Param p[TEE_NUM_PARAMS];
    void* s = NULL;

    XMEMSET(p, 0, sizeof(p));
    if (TA_OpenSessionEntryPoint(0, p, &s) != TEE_SUCCESS) {
        return NULL;
    }
    return s;
}

static void test_session_ownership(void)
{
    void* a;
    void* b;
    void* c;
    word32 ha = 0;
    word32 hb = 0;
    TEE_Param p[TEE_NUM_PARAMS];

    printf("Per-session ownership in the core\n");
    MockTee_Reset();
    CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "TA created on empty storage");
    a = Open();
    b = Open();
    CHECK(Startup(a, TPM_SU_CLEAR) == TPM_RC_SUCCESS, "Startup(CLEAR)");
    CHECK(Startup(b, TPM_SU_CLEAR) == TPM_RC_INITIALIZE,
        "second client's Startup gets TPM_RC_INITIALIZE");

    CHECK(CreatePrimary(a, &ha) == TPM_RC_SUCCESS, "A creates a primary");
    CHECK(CreatePrimary(b, &hb) == TPM_RC_SUCCESS, "B creates a primary");
    CHECK(CountHandles(b, TRANSIENT_FIRST) == 2, "two transient objects");

    TA_CloseSessionEntryPoint(a);
    CHECK(CountHandles(b, TRANSIENT_FIRST) == 1,
        "closing A releases A's object only");

    c = Open();
    CHECK(CreatePrimary(c, &ha) == TPM_RC_SUCCESS, "C creates a primary");
    XMEMSET(p, 0, sizeof(p));
    CHECK(TA_InvokeCommandEntryPoint(c, FWTPM_OPTEE_CMD_RESET, 0, p) ==
        TEE_SUCCESS && CountHandles(b, TRANSIENT_FIRST) == 1,
        "CMD_RESET from C releases C's object only");

    TA_CloseSessionEntryPoint(c);
    TA_CloseSessionEntryPoint(b);
    TA_DestroyEntryPoint();
}

static void test_nv_persistence(void)
{
    void* s;
    byte* journal;
    byte* saved;
    size_t size = 0;
    size_t curSize = 0;
    byte otherKey[32];
    word32 handle = 0;

    printf("NV journal in secure storage across TA instances\n");
    MockTee_Reset();
    CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "TA created on empty storage");
    s = Open();
    CHECK(Startup(s, TPM_SU_CLEAR) == TPM_RC_SUCCESS &&
        CreatePrimary(s, &handle) == TPM_RC_SUCCESS &&
        EvictControl(s, handle, PERSISTENT_HANDLE) == TPM_RC_SUCCESS &&
        Shutdown(s) == TPM_RC_SUCCESS, "primary persisted, Shutdown(CLEAR)");
    TA_CloseSessionEntryPoint(s);
    TA_DestroyEntryPoint();

    CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "TA recreated");
    s = Open();
    CHECK(Startup(s, TPM_SU_CLEAR) == TPM_RC_SUCCESS, "Startup(CLEAR)");
    CHECK(CountHandles(s, PERSISTENT_FIRST) == 1,
        "persistent object survived the TA instance");
    CHECK(CountHandles(s, TRANSIENT_FIRST) == 0, "no transient objects");
    CHECK(Shutdown(s) == TPM_RC_SUCCESS, "Shutdown(CLEAR)");
    TA_CloseSessionEntryPoint(s);
    TA_DestroyEntryPoint();

    journal = MockTee_ObjectData(FWTPM_OPTEE_NV_OBJECT_ID, &size);
    saved = (byte*)malloc(size);
    if (journal == NULL || saved == NULL) {
        CHECK(0, "journal present");
        free(saved);
        return;
    }
    XMEMCPY(saved, journal, size);

    mockTeeFaults.deriveFail = 1;
    CHECK(TA_CreateEntryPoint() != TEE_SUCCESS,
        "PTA unavailable: TA refuses to start");
    journal = MockTee_ObjectData(FWTPM_OPTEE_NV_OBJECT_ID, &curSize);
    CHECK(journal != NULL && curSize == size &&
        XMEMCMP(journal, saved, size) == 0, "journal left untouched");
    mockTeeFaults.deriveFail = 0;

    CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "TA starts once it returns");
    s = Open();
    Startup(s, TPM_SU_CLEAR);
    CHECK(CountHandles(s, PERSISTENT_FIRST) == 1,
        "persistent object still there");
    TA_CloseSessionEntryPoint(s);
    TA_DestroyEntryPoint();

    /* A journal that fails its MAC is neither trusted nor replaced */
    XMEMSET(otherKey, 0x22, sizeof(otherKey));
    MockTee_SetDerivedKey(otherKey, sizeof(otherKey));
    MockTee_Snapshot();
    CHECK(TA_CreateEntryPoint() != TEE_SUCCESS,
        "TA refuses to start under another key");
    XMEMSET(otherKey, 0x11, sizeof(otherKey));
    MockTee_SetDerivedKey(otherKey, sizeof(otherKey));
    CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "and starts under its own");
    s = Open();
    Startup(s, TPM_SU_CLEAR);
    CHECK(CountHandles(s, PERSISTENT_FIRST) == 1,
        "persistent object still there");
    TA_CloseSessionEntryPoint(s);
    TA_DestroyEntryPoint();
    free(saved);
}

/* Response of a CreatePrimary under the owner seed in use */
static byte primary[FWTPM_MAX_COMMAND_SIZE];
static word32 primaryLen;

static int SamePrimary(void* sess)
{
    word32 handle = 0;

    return CreatePrimary(sess, &handle) == TPM_RC_SUCCESS &&
        rspLen == primaryLen && XMEMCMP(rsp, primary, rspLen) == 0;
}

/* Two persistent objects become one, and the TA is shut down */
static void RemoveOne(void)
{
    void* s;

    if (TA_CreateEntryPoint() != TEE_SUCCESS) {
        return;
    }
    s = Open();
    Startup(s, TPM_SU_CLEAR);
    EvictControl(s, PERSISTENT_HANDLE + 1, PERSISTENT_HANDLE + 1);
    Shutdown(s);
    TA_CloseSessionEntryPoint(s);
    TA_DestroyEntryPoint();
}

static void StartOnly(void)
{
    if (TA_CreateEntryPoint() == TEE_SUCCESS) {
        TA_DestroyEntryPoint();
    }
}

/* Lose power before each storage change that run makes on the stored
 * state, and start again. The TA has to start, with the seeds it had and
 * with minCount to maxCount persistent objects. Returns the number of
 * starts that did not. */
static int CutEach(void (*run)(void), int minCount, int maxCount, int* cuts)
{
    void* s;
    int total, n, count;
    int bad = 0;

    MockTee_Restore();
    XMEMSET(&mockTeeFaults, 0, sizeof(mockTeeFaults));
    run();
    total = mockTeeFaults.changes;

    for (n = 1; n <= total; n++) {
        MockTee_Restore();
        XMEMSET(&mockTeeFaults, 0, sizeof(mockTeeFaults));
        mockTeeFaults.cutAt = n;
        run();
        XMEMSET(&mockTeeFaults, 0, sizeof(mockTeeFaults));
        if (TA_CreateEntryPoint() != TEE_SUCCESS) {
            bad++;
            continue;
        }
        s = Open();
        Startup(s, TPM_SU_CLEAR);
        count = CountHandles(s, PERSISTENT_FIRST);
        if (count < minCount || count > maxCount || !SamePrimary(s)) {
            bad++;
        }
        TA_CloseSessionEntryPoint(s);
        TA_DestroyEntryPoint();
    }
    *cuts = total;
    return bad;
}

static void test_nv_power_loss(void)
{
    void* s;
    word32 handle = 0;
    byte* obj;
    size_t size = 0;
    int cuts = 0;

    printf("NV journal power loss\n");
    MockTee_Reset();
    CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "TA created on empty storage");
    s = Open();
    CHECK(Startup(s, TPM_SU_CLEAR) == TPM_RC_SUCCESS &&
        CreatePrimary(s, &handle) == TPM_RC_SUCCESS, "primary created");
    primaryLen = rspLen;
    XMEMCPY(primary, rsp, rspLen);
    CHECK(EvictControl(s, handle, PERSISTENT_HANDLE) == TPM_RC_SUCCESS &&
        EvictControl(s, handle, PERSISTENT_HANDLE + 1) == TPM_RC_SUCCESS &&
        Shutdown(s) == TPM_RC_SUCCESS, "persisted twice, Shutdown(CLEAR)");
    TA_CloseSessionEntryPoint(s);
    TA_DestroyEntryPoint();
    MockTee_Snapshot();

    CHECK(CutEach(RemoveOne, 1, 2, &cuts) == 0 && cuts > 8,
        "an append and two full saves cut before every storage call");
    printf("    %d cut points\n", cuts);

    /* The journal is in region 0 or region 1 after an odd number of full
     * saves; do the same from the other one */
    MockTee_Restore();
    StartOnly();
    obj = MockTee_ObjectData(FWTPM_OPTEE_NV_OBJECT_ID_1, &size);
    CHECK(obj != NULL && size > 0, "region 1 in use");
    MockTee_Snapshot();
    CHECK(CutEach(RemoveOne, 1, 2, &cuts) == 0 && cuts > 8,
        "the same from the other region");
}

static void Store16(byte* p, word16 v)
{
    p[0] = (byte)v;
    p[1] = (byte)(v >> 8);
}

static void Store32(byte* p, word32 v)
{
    Store16(p, (word16)v);
    Store16(p + 2, (word16)(v >> 16));
}

/* A TA of an earlier release kept a format 4 journal in the one object it
 * had: the header, the entries, and an HMAC of the entries behind them. */
static void test_nv_format4_object(void)
{
    static byte journal[16 + 3 * (4 + FWTPM_SEED_SIZE) + 32];
    static const word16 tags[3] = { FWTPM_NV_TAG_OWNER_SEED,
        FWTPM_NV_TAG_ENDORSEMENT_SEED, FWTPM_NV_TAG_PLATFORM_SEED };
    byte key[32];
    Hmac hmac;
    void* s;
    byte* obj;
    size_t size = 0;
    word32 pos = 16;
    word32 handle = 0;
    int cuts = 0;
    int i;

    printf("NV journal of an earlier release in one object\n");
    for (i = 0; i < 3; i++) {
        Store16(journal + pos, tags[i]);
        Store16(journal + pos + 2, FWTPM_SEED_SIZE);
        XMEMSET(journal + pos + 4, 0xA1 + i, FWTPM_SEED_SIZE);
        pos += 4 + FWTPM_SEED_SIZE;
    }
    Store32(journal, FWTPM_NV_MAGIC);
    Store32(journal + 4, FWTPM_NV_VERSION);
    Store32(journal + 8, pos);
    Store32(journal + 12, FWTPM_OPTEE_NV_MAX_SIZE);
    XMEMSET(key, 0x11, sizeof(key));
    CHECK(wc_HmacInit(&hmac, NULL, INVALID_DEVID) == 0 &&
        wc_HmacSetKey(&hmac, WC_SHA256, key, sizeof(key)) == 0 &&
        wc_HmacUpdate(&hmac, journal + 16, pos - 16) == 0 &&
        wc_HmacFinal(&hmac, journal + pos) == 0, "format 4 journal made");
    wc_HmacFree(&hmac);

    MockTee_Reset();
    MockTee_SetObject(FWTPM_OPTEE_NV_OBJECT_ID, journal, sizeof(journal));
    MockTee_Snapshot();
    CHECK(TA_CreateEntryPoint() == TEE_SUCCESS, "TA starts on it");
    s = Open();
    CHECK(Startup(s, TPM_SU_CLEAR) == TPM_RC_SUCCESS &&
        CreatePrimary(s, &handle) == TPM_RC_SUCCESS, "primary created");
    primaryLen = rspLen;
    XMEMCPY(primary, rsp, rspLen);
    TA_CloseSessionEntryPoint(s);
    obj = MockTee_ObjectData(FWTPM_OPTEE_NV_OBJECT_ID, &size);
    CHECK(obj != NULL && size > 40 + FWTPM_SEED_SIZE &&
        XMEMCMP(obj, "fWT5", 4) == 0 &&
        XMEMCMP(obj + 40, journal + 20, FWTPM_SEED_SIZE) == 0,
        "journal converted, with the seeds it had");
    TA_DestroyEntryPoint();

    CHECK(CutEach(StartOnly, 0, 0, &cuts) == 0 && cuts > 4,
        "conversion cut before every storage call");
    printf("    %d cut points\n", cuts);

    /* One that does not verify is kept, and the TA does not start */
    journal[20] ^= 0x01;
    MockTee_Reset();
    MockTee_SetObject(FWTPM_OPTEE_NV_OBJECT_ID, journal, sizeof(journal));
    CHECK(TA_CreateEntryPoint() != TEE_SUCCESS &&
        (obj = MockTee_ObjectData(FWTPM_OPTEE_NV_OBJECT_ID, &size)) != NULL &&
        size == sizeof(journal) && XMEMCMP(obj, journal, size) == 0,
        "damaged format 4 journal refused and kept");
}

static void test_kernel_driver_shape(void)
{
    void* s;
    Cmd c;
    TEE_Result res;

    printf("Response buffer as the Linux driver passes it\n");
    MockTee_Reset();
    TA_CreateEntryPoint();
    s = Open();
    Startup(s, TPM_SU_CLEAR);
    CmdStart(&c, TPM_ST_NO_SESSIONS, TPM_CC_GetRandom);
    Put16(&c, 32);
    XMEMSET(rsp, 0xFF, sizeof(rsp));
    res = Send(s, &c, FWTPM_OPTEE_MIN_RSP_SIZE, TEE_PARAM_TYPE_MEMREF_INOUT);
    CHECK(res == TEE_SUCCESS && rspLen == TPM2_HEADER_SIZE + 2 + 32 &&
        Get32(rsp + 2) == rspLen && Get32(rsp + 6) == TPM_RC_SUCCESS,
        "GetRandom through a 4096 INOUT");
    TA_CloseSessionEntryPoint(s);
    TA_DestroyEntryPoint();
}

int main(void)
{
    test_session_ownership();
    test_nv_persistence();
    test_nv_power_loss();
    test_nv_format4_object();
    test_kernel_driver_shape();
    printf("fwTPM OP-TEE core tests: %s (%d failure%s)\n",
        failures == 0 ? "PASSED" : "FAILED", failures,
        failures == 1 ? "" : "s");
    return failures == 0 ? 0 : 1;
}
