/* spdm_ctrl.c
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_wrap.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef WOLFTPM2_NO_WRAPPER

#include <hal/tpm_io.h>
#include <examples/tpm_test.h>

#ifdef WOLFTPM_SPDM

#include <wolftpm/tpm2_spdm.h>
#include <wolftpm/spdm/spdm.h>
#ifdef WOLFTPM_SPDM_TCG
#include <wolftpm/spdm/spdm_tcg.h>
#endif

int TPM2_SPDM_Ctrl(void* userCtx, int argc, char *argv[]);

static const char* ctrl_rc_string(int rc)
{
    /* -1 is also the HAL I/O failure code, so it keeps the TPM string */
    if (rc >= WOLFSPDM_E_CHUNK && rc < WOLFSPDM_E_INVALID_ARG) {
        return wolfSPDM_GetErrorString(rc);
    }
    return TPM2_GetRCString(rc);
}

#if defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_NATIONS)
#define CTRL_PUBK_MAX 256

/* GET_PUBK returns a TPMT_PUBLIC or a raw point; --responder-pubkey takes
 * the raw P-384 X||Y */
static int ctrl_pubkey_point(const byte* pubKey, word32 pubKeySz,
    byte* point)
{
    int rc;
    int sizeUsed = 0;
    int encSz = 0;
    TPM2B_PUBLIC pub;
    byte wire[2 + CTRL_PUBK_MAX];
    byte enc[2 + CTRL_PUBK_MAX];

    if (pubKey == NULL || point == NULL)
        return BAD_FUNC_ARG;
    if (pubKeySz == WOLFSPDM_ECC_POINT_SIZE) {
        XMEMCPY(point, pubKey, WOLFSPDM_ECC_POINT_SIZE);
        return TPM_RC_SUCCESS;
    }
    if (pubKeySz > CTRL_PUBK_MAX)
        return BUFFER_E;

    XMEMSET(&pub, 0, sizeof(pub));
    wire[0] = (byte)(pubKeySz >> 8);
    wire[1] = (byte)pubKeySz;
    XMEMCPY(wire + 2, pubKey, pubKeySz);
    rc = TPM2_ParsePublic(&pub, wire, pubKeySz + 2, &sizeUsed);
    if (rc == TPM_RC_SUCCESS && ((word32)sizeUsed != pubKeySz + 2 ||
            pub.publicArea.type != TPM_ALG_ECC ||
            pub.publicArea.parameters.eccDetail.curveID != TPM_ECC_NIST_P384 ||
            pub.publicArea.unique.ecc.x.size != WOLFSPDM_ECC_KEY_SIZE ||
            pub.publicArea.unique.ecc.y.size != WOLFSPDM_ECC_KEY_SIZE)) {
        rc = BAD_FUNC_ARG;
    }
    /* The parser clamps oversized fields, so require a lossless re-encode */
    if (rc == TPM_RC_SUCCESS) {
        rc = TPM2_AppendPublic(enc, (word32)sizeof(enc), &encSz, &pub);
        if (rc == TPM_RC_SUCCESS && (encSz != sizeUsed ||
                XMEMCMP(enc, wire, (size_t)encSz) != 0)) {
            rc = BAD_FUNC_ARG;
        }
    }
    if (rc == TPM_RC_SUCCESS) {
        XMEMCPY(point, pub.publicArea.unique.ecc.x.buffer,
            WOLFSPDM_ECC_KEY_SIZE);
        XMEMCPY(point + WOLFSPDM_ECC_KEY_SIZE,
            pub.publicArea.unique.ecc.y.buffer, WOLFSPDM_ECC_KEY_SIZE);
    }
    return rc;
}

static int ctrl_print_pubkey(const byte* pubKey, word32 pubKeySz)
{
    int rc;
    word32 i;
    byte point[WOLFSPDM_ECC_POINT_SIZE];

    printf("  Got %u bytes\n", (unsigned int)pubKeySz);
    rc = ctrl_pubkey_point(pubKey, pubKeySz, point);
    if (rc != TPM_RC_SUCCESS) {
        printf("  Not a P-384 public key: 0x%x: %s\n", rc,
            ctrl_rc_string(rc));
        return rc;
    }
    printf("  SPDM responder public key: ");
    for (i = 0; i < (word32)sizeof(point); i++) {
        printf("%02x", point[i]);
    }
    printf("\n");
    return TPM_RC_SUCCESS;
}
#endif /* WOLFSPDM_NUVOTON || WOLFSPDM_NATIONS */

static void usage(void)
{
    printf("SPDM Demo - TPM secure session\n\n"
           "Usage: spdm_ctrl [options]\n"
#ifdef WOLFSPDM_NUVOTON
           "  --enable       Enable SPDM via NTC2_PreConfig\n"
           "  --disable      Disable SPDM via NTC2_PreConfig\n"
           "  --status       Query SPDM status\n"
           "  --lock         Lock SPDM-only mode\n"
           "  --unlock       Unlock SPDM-only mode\n"
#endif
#ifdef WOLFSPDM_NATIONS
           "  --identity-key-set    Provision SPDM identity key\n"
           "  --identity-key-unset  Un-provision SPDM identity key\n"
           "  --psk-set <psk> <clearauth>  Provision PSK (64-byte PSK, 32-byte ClearAuth)\n"
           "  --psk-clear <clearauth>   Clear PSK (32-byte ClearAuth from psk-set)\n"
           "  --lock                Lock SPDM-only mode (PSK mode, use with --psk)\n"
           "  --unlock              Unlock SPDM-only mode (PSK mode, use with --psk)\n"
           "  --status              Query SPDM status\n"
#endif
#ifdef WOLFSPDM_INFINEON
           "  --vendor=slb9678      Select Infineon SLB9678 (alias: infineon)\n"
           "  --enable              Enable SPDM-PSK (TPM2_SetCapability)\n"
           "  --disable             Disable SPDM-PSK (TPM2_SetCapability)\n"
           "  --lock                Lock SPDM-only mode\n"
           "  --unlock              Unlock SPDM-only mode\n"
           "  --status              Read SPDM configuration and session state\n"
#endif
#ifdef WOLFTPM_SPDM_PSK
           "  --psk <hex>           Start a PSK session\n"
#endif
#ifdef WOLFTPM_SPDM_TCG
           "  --responder-pubkey <hex>  Trust P-384 X||Y key (192 hex chars)\n"
#endif
           "  --get-pubkey   Get TPM's SPDM-Identity public key\n"
           "  --connect      Establish SPDM session\n"
           "  --caps         Get TPM capabilities (use with --connect)\n"
           "  --session-info Show the TPM's view of the SPDM session\n"
           "  --policy-nv    Bind an NV index to the SPDM session with\n"
           "                 TPM2_PolicyTransportSPDM and access it (use with --connect)\n"
           "  -h, --help     Show this help\n\n"
#ifdef WOLFSPDM_NUVOTON
           "Build: ./configure --enable-spdm --enable-nuvoton\n"
#elif defined(WOLFSPDM_NATIONS)
           "Build: ./configure --enable-spdm --enable-nations\n"
#elif defined(WOLFSPDM_INFINEON)
           "Build: ./configure --enable-spdm --enable-infineon=slb9678\n"
#endif
           );
}

static int ctrl_caps(WOLFTPM2_DEV* dev)
{
    int rc;
    WOLFTPM2_CAPS caps;

    printf("\n=== TPM Capabilities ===\n");
    XMEMSET(&caps, 0, sizeof(caps));
    rc = wolfTPM2_GetCapabilities(dev, &caps);
    if (rc == 0) {
        printf("  wolfTPM caps read successfully\n");
    }
    else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static void ctrl_print_name(const char* label, const TPM2B_NAME* name)
{
    word32 i;
    printf("    %s (%d bytes): ", label, name->size);
    if (name->size == 0) {
        printf("(empty)");
    }
    for (i = 0; i < name->size; i++) {
        printf("%02x", name->name[i]);
    }
    printf("\n");
}

/* Ask the TPM which SPDM session (if any) this command arrived through.
 * Returns TPM_RC_SUCCESS on a successful query, else the TPM/wolfTPM code. */
static int ctrl_session_info(WOLFTPM2_DEV* dev)
{
    int rc;
    word32 i;
    TPML_SPDM_SESSION_INFO info;

    printf("\n=== SPDM Session Info (TPM_CAP_SPDM_SESSION_INFO) ===\n");
    XMEMSET(&info, 0, sizeof(info));
    rc = wolfTPM2_GetCapability_SPDMSessionInfo(dev, &info);
    /* Parameter bits ride on format-1 codes (Nuvoton answers 0x1c4) */
    if (rc > 0 && (rc & RC_MAX_FMT1) == TPM_RC_VALUE) {
        printf("  Not supported by this TPM (TPM_RC_VALUE)\n");
        return rc;
    }
    if (rc != 0) {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
        return rc;
    }
    printf("  Sessions: %u%s\n", info.count,
        info.count == 0 ? " (command was not sent inside an SPDM session)" : "");
    for (i = 0; i < info.count; i++) {
        printf("  Session %u:\n", i);
        ctrl_print_name("reqKeyName", &info.spdmSessionInfo[i].reqKeyName);
        ctrl_print_name("tpmKeyName", &info.spdmSessionInfo[i].tpmKeyName);
    }
    return TPM_RC_SUCCESS;
}

/* Run one NV op (write when writeBuf != NULL, else read) under a fresh
 * policy session whose only term is PolicyTransportSPDM. */
static int ctrl_policy_nv_op(WOLFTPM2_DEV* dev, WOLFTPM2_NV* nv,
    word32 nvIndex, const TPM2B_NAME* reqKeyName, const TPM2B_NAME* tpmKeyName,
    byte* writeBuf, byte* readBuf, word32* ioSz)
{
    int rc;
    WOLFTPM2_SESSION session;

    XMEMSET(&session, 0, sizeof(session));
    /* Refresh the NV Name: writing flips TPMA_NV_WRITTEN, which changes the
     * index's Name and therefore the policy-session authorization. */
    rc = wolfTPM2_NVOpen(dev, nv, nvIndex, NULL, 0);
    if (rc != 0) {
        return rc;
    }
    rc = wolfTPM2_StartSession(dev, &session, NULL, NULL, TPM_SE_POLICY,
        TPM_ALG_NULL);
    if (rc != 0) {
        return rc;
    }
    rc = wolfTPM2_SetAuthSession(dev, 0, &session,
        TPMA_SESSION_continueSession);
    if (rc == 0) {
        rc = wolfTPM2_PolicyTransportSPDM(dev, session.handle.hndl,
            reqKeyName, tpmKeyName);
    }
    if (rc == 0) {
        if (writeBuf != NULL) {
            rc = wolfTPM2_NVWriteAuth(dev, nv, nvIndex, writeBuf, *ioSz, 0);
        }
        else {
            rc = wolfTPM2_NVReadAuth(dev, nv, nvIndex, readBuf, ioSz, 0);
        }
    }
    wolfTPM2_UnsetAuth(dev, 0);
    wolfTPM2_UnloadHandle(dev, &session.handle);
    return rc;
}

/* Replace only an index created by this demo; track definition separately
 * from NVOpen so a post-definition failure still permits cleanup. */
static int ctrl_policy_nv_define(WOLFTPM2_DEV* dev, WOLFTPM2_HANDLE* parent,
    WOLFTPM2_NV* nv, word32 nvIndex, word32 nvAttributes, word32 dataSz,
    const byte* policyDigest, word32 policyDigestSz, int* nvOwned)
{
    int rc;
    NV_DefineSpace_In in;

    XMEMSET(&in, 0, sizeof(in));
    if (*nvOwned) {
        rc = wolfTPM2_NVDeleteAuth(dev, parent, nvIndex);
        if (rc != 0) return rc;
        *nvOwned = 0;
    }
    rc = wolfTPM2_SetAuthHandle(dev, 0, parent);
    if (rc != 0) return rc;
    in.authHandle = parent->hndl;
    in.publicInfo.nvPublic.nvIndex = nvIndex;
    in.publicInfo.nvPublic.nameAlg = WOLFTPM2_WRAP_DIGEST;
    in.publicInfo.nvPublic.attributes = nvAttributes;
    in.publicInfo.nvPublic.dataSize = (UINT16)dataSz;
    in.publicInfo.nvPublic.authPolicy.size = (UINT16)policyDigestSz;
    XMEMCPY(in.publicInfo.nvPublic.authPolicy.buffer, policyDigest,
        policyDigestSz);
    rc = TPM2_NV_DefineSpace(&in);
    if (rc != 0) return rc;
    *nvOwned = 1;
    return wolfTPM2_NVOpen(dev, nv, nvIndex, NULL, 0);
}

/* Define an NV index whose authPolicy is PolicyTransportSPDM bound to the
 * current session's key names, then write and read it. Outside an SPDM
 * session the TPM answers TPM_RC_CHANNEL. */
static int ctrl_policy_nv(WOLFTPM2_DEV* dev)
{
    int rc;
    word32 nvIndex = TPM2_DEMO_NVRAM_STORE_INDEX;
    word32 nvAttributes;
    word32 ioSz;
    byte policyDigest[TPM_MAX_DIGEST_SIZE];
    word32 policyDigestSz;
    byte writeBuf[] = "wolfTPM SPDM bound NV";
    byte readBuf[sizeof(writeBuf)];
    const TPM2B_NAME* reqKeyName = NULL;
    const TPM2B_NAME* tpmKeyName = NULL;
    TPML_SPDM_SESSION_INFO info;
    TPM2B_NAME badName;
    WOLFTPM2_HANDLE parent;
    WOLFTPM2_NV nv;
    int nvAttempted = 0;

    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&nv, 0, sizeof(nv));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    parent.hndl = TPM_RH_OWNER;

    printf("\n=== PolicyTransportSPDM NV binding ===\n");

    /* Do not replace unrelated NV data on a customer's TPM. */
    rc = wolfTPM2_NVOpen(dev, &nv, nvIndex, NULL, 0);
    if (rc == TPM_RC_SUCCESS) {
        printf("  NV index 0x%x already exists; refusing to replace it\n",
            nvIndex);
        return TPM_RC_NV_DEFINED;
    }
    if ((rc & RC_MAX_FMT1) != TPM_RC_HANDLE) {
        goto exit;
    }

    /* Bind to any SPDM session (empty key names). */
    printf("  Binding NV access to any SPDM session\n");

    XMEMSET(policyDigest, 0, sizeof(policyDigest));
    policyDigestSz = (word32)sizeof(policyDigest);
    rc = wolfTPM2_PolicyTransportSPDMMake(WOLFTPM2_WRAP_DIGEST, reqKeyName,
        tpmKeyName, policyDigest, &policyDigestSz);
    if (rc != 0) goto exit;
    printf("  authPolicy: ");
    TPM2_PrintBin(policyDigest, policyDigestSz);

    rc = wolfTPM2_GetNvAttributesTemplate(parent.hndl, &nvAttributes);
    if (rc != 0) goto exit;
    /* Policy-only: clear owner and auth access so the SPDM policy is the only
     * way in (an owner-authorized read would otherwise bypass it). */
    nvAttributes &= ~(TPMA_NV_AUTHREAD | TPMA_NV_AUTHWRITE |
        TPMA_NV_OWNERREAD | TPMA_NV_OWNERWRITE);
    nvAttributes |= (TPMA_NV_POLICYREAD | TPMA_NV_POLICYWRITE);

    rc = ctrl_policy_nv_define(dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(writeBuf), policyDigest, policyDigestSz, &nvAttempted);
    if (rc != 0) goto exit;
    printf("  Created NV index 0x%x with PolicyTransportSPDM authPolicy\n",
        nvIndex);

    ioSz = (word32)sizeof(writeBuf);
    rc = ctrl_policy_nv_op(dev, &nv, nvIndex, reqKeyName, tpmKeyName,
        writeBuf, NULL, &ioSz);
    if (rc != 0) goto exit;
    printf("  NV write through the policy session succeeded\n");

    ioSz = (word32)sizeof(readBuf);
    rc = ctrl_policy_nv_op(dev, &nv, nvIndex, reqKeyName, tpmKeyName,
        NULL, readBuf, &ioSz);
    if (rc != 0) goto exit;
    if (ioSz != (word32)sizeof(writeBuf) ||
            XMEMCMP(readBuf, writeBuf, ioSz) != 0) {
        printf("  NV read back mismatch\n");
        rc = TPM_RC_FAILURE;
        goto exit;
    }
    printf("  NV read through the policy session succeeded: \"%s\"\n",
        (const char*)readBuf);

    /* Only asymmetric sessions report a TPM identity key (PSK sessions carry
     * none), so the bound-name checks are skipped rather than failed. */
    XMEMSET(&info, 0, sizeof(info));
    rc = wolfTPM2_GetCapability_SPDMSessionInfo(dev, &info);
    if (rc != 0) goto exit;
    if (info.count != 1 || info.spdmSessionInfo[0].tpmKeyName.size == 0) {
        printf("  No TPM identity key reported; bound-name check skipped\n");
        goto exit;
    }
    tpmKeyName = &info.spdmSessionInfo[0].tpmKeyName;
    XMEMSET(policyDigest, 0, sizeof(policyDigest));
    policyDigestSz = (word32)sizeof(policyDigest);
    rc = wolfTPM2_PolicyTransportSPDMMake(WOLFTPM2_WRAP_DIGEST, NULL,
        tpmKeyName, policyDigest, &policyDigestSz);
    if (rc != 0) goto exit;
    rc = ctrl_policy_nv_define(dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(writeBuf), policyDigest, policyDigestSz, &nvAttempted);
    if (rc != 0) goto exit;
    ioSz = (word32)sizeof(writeBuf);
    rc = ctrl_policy_nv_op(dev, &nv, nvIndex, NULL, tpmKeyName,
        writeBuf, NULL, &ioSz);
    if (rc != 0) goto exit;
    ioSz = (word32)sizeof(readBuf);
    rc = ctrl_policy_nv_op(dev, &nv, nvIndex, NULL, tpmKeyName,
        NULL, readBuf, &ioSz);
    if (rc != 0) goto exit;
    if (ioSz != (word32)sizeof(writeBuf) ||
            XMEMCMP(readBuf, writeBuf, ioSz) != 0) {
        printf("  Bound NV read back mismatch\n");
        rc = TPM_RC_FAILURE;
        goto exit;
    }
    printf("  Bound tpmKeyName policy: write/read OK\n");

    /* A policy bound to a different name must be refused by the channel. */
    XMEMCPY(&badName, tpmKeyName, sizeof(badName));
    badName.name[badName.size - 1] ^= 0x01;
    XMEMSET(policyDigest, 0, sizeof(policyDigest));
    policyDigestSz = (word32)sizeof(policyDigest);
    rc = wolfTPM2_PolicyTransportSPDMMake(WOLFTPM2_WRAP_DIGEST, NULL,
        &badName, policyDigest, &policyDigestSz);
    if (rc != 0) goto exit;
    rc = ctrl_policy_nv_define(dev, &parent, &nv, nvIndex, nvAttributes,
        (word32)sizeof(writeBuf), policyDigest, policyDigestSz, &nvAttempted);
    if (rc != 0) goto exit;
    ioSz = (word32)sizeof(readBuf);
    rc = ctrl_policy_nv_op(dev, &nv, nvIndex, NULL, &badName,
        NULL, readBuf, &ioSz);
    if ((rc & RC_MAX_FMT1) != TPM_RC_CHANNEL_KEY) {
        printf("  Bound-name mismatch not rejected (0x%x)\n", rc);
        rc = TPM_RC_FAILURE;
        goto exit;
    }
    rc = TPM_RC_SUCCESS;
    printf("  Bound tpmKeyName policy: mismatch rejected (TPM_RC_CHANNEL_KEY)\n");

    if (info.spdmSessionInfo[0].reqKeyName.size != 0) {
        reqKeyName = &info.spdmSessionInfo[0].reqKeyName;
        XMEMSET(policyDigest, 0, sizeof(policyDigest));
        policyDigestSz = sizeof(policyDigest);
        rc = wolfTPM2_PolicyTransportSPDMMake(WOLFTPM2_WRAP_DIGEST,
            reqKeyName, tpmKeyName, policyDigest, &policyDigestSz);
        if (rc != 0) goto exit;
        rc = ctrl_policy_nv_define(dev, &parent, &nv, nvIndex, nvAttributes,
            sizeof(writeBuf), policyDigest, policyDigestSz, &nvAttempted);
        if (rc != 0) goto exit;
        ioSz = sizeof(writeBuf);
        rc = ctrl_policy_nv_op(dev, &nv, nvIndex, reqKeyName, tpmKeyName,
            writeBuf, NULL, &ioSz);
        if (rc != 0) goto exit;
        ioSz = sizeof(readBuf);
        rc = ctrl_policy_nv_op(dev, &nv, nvIndex, reqKeyName, tpmKeyName,
            NULL, readBuf, &ioSz);
        if (rc != 0) goto exit;
        if (ioSz != sizeof(writeBuf) ||
            XMEMCMP(readBuf, writeBuf, ioSz) != 0) {
            rc = TPM_RC_FAILURE;
            goto exit;
        }
        printf("  Bound requester and TPM key policy: write/read OK\n");

        XMEMCPY(&badName, reqKeyName, sizeof(badName));
        badName.name[badName.size - 1] ^= 1;
        XMEMSET(policyDigest, 0, sizeof(policyDigest));
        policyDigestSz = sizeof(policyDigest);
        rc = wolfTPM2_PolicyTransportSPDMMake(WOLFTPM2_WRAP_DIGEST,
            &badName, tpmKeyName, policyDigest, &policyDigestSz);
        if (rc != 0) goto exit;
        rc = ctrl_policy_nv_define(dev, &parent, &nv, nvIndex, nvAttributes,
            sizeof(writeBuf), policyDigest, policyDigestSz, &nvAttempted);
        if (rc != 0) goto exit;
        ioSz = sizeof(readBuf);
        rc = ctrl_policy_nv_op(dev, &nv, nvIndex, &badName, tpmKeyName,
            NULL, readBuf, &ioSz);
        if ((rc & RC_MAX_FMT1) != TPM_RC_CHANNEL_KEY) {
            printf("  Requester-name mismatch not rejected (0x%x)\n", rc);
            rc = TPM_RC_FAILURE;
            goto exit;
        }
        rc = TPM_RC_SUCCESS;
        printf("  Requester-name mismatch rejected (TPM_RC_CHANNEL_KEY)\n");
    }

exit:
    if (rc != 0) {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
        /* Format-one codes may carry an auth-session selector in upper bits. */
        if ((rc & RC_MAX_FMT1) == TPM_RC_CHANNEL) {
            printf("  (the policy requires the command to arrive over SPDM)\n");
        }
    }
    if (nvAttempted) {
        int cleanupRc = wolfTPM2_NVDeleteAuth(dev, &parent, nvIndex);
        if (cleanupRc != 0) {
            printf("  NV cleanup failed: 0x%x: %s\n", cleanupRc,
                ctrl_rc_string(cleanupRc));
            if (rc == 0) rc = cleanupRc;
        }
    }
    return rc;
}

#ifdef WOLFSPDM_NUVOTON
static int ctrl_enable(WOLFTPM2_DEV* dev)
{
    int rc;
    printf("\n=== Enable SPDM ===\n");
    rc = wolfTPM2_SpdmEnable(dev);
    if (rc == 0) {
        printf("  SPDM enabled (reset TPM if newly configured)\n");
    } else if (rc == (int)TPM_RC_DISABLED) {
        printf("  SPDM-only active (already enabled)\n");
        rc = 0;
    } else if (rc == TPM_RC_COMMAND_CODE) {
        printf("  NTC2_PreConfig not supported (may already be enabled)\n");
        rc = 0;
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_disable(WOLFTPM2_DEV* dev)
{
    int rc;
    printf("\n=== Disable SPDM ===\n");
    rc = wolfTPM2_SpdmDisable(dev);
    if (rc == 0) {
        printf("  SPDM disabled (reset TPM for effect)\n");
    } else if (rc == (int)TPM_RC_DISABLED) {
        printf("  SPDM-only active - unlock first, then reset and disable\n");
    } else if (rc == TPM_RC_COMMAND_CODE) {
        printf("  NTC2_PreConfig not supported\n");
        rc = 0;
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_status(WOLFTPM2_DEV* dev)
{
    int rc;
    WOLFSPDM_NUVOTON_STATUS status;

    printf("\n=== SPDM Status ===\n");
    XMEMSET(&status, 0, sizeof(status));
    rc = wolfTPM2_SpdmGetStatus(dev, &status);
    if (rc == 0) {
        int isConn = wolfTPM2_SpdmIsConnected(dev);
        printf("  Enabled: %s  Locked: %s  Session: %s\n",
            status.spdmEnabled ? "Yes" : "No",
            status.spdmOnlyLocked ? "YES" : "No",
            isConn ? "Yes" : "No");
        if (isConn) {
            byte negVer = wolfSPDM_GetNegotiatedVersion(dev->spdmCtx->spdmCtx);
            printf("  Version: SPDM %u.%u  SessionID: 0x%08x\n",
                (negVer >> 4) & 0xF, negVer & 0xF,
                wolfTPM2_SpdmGetSessionId(dev));
        }
        printf("  Nuvoton: v%u.%u\n", status.specVersionMajor,
            status.specVersionMinor);
        if (status.spdmOnlyLocked)
            printf("  NOTE: SPDM-only mode, use --unlock to restore\n");
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_get_pubkey(WOLFTPM2_DEV* dev)
{
    int rc;
    byte pubKey[CTRL_PUBK_MAX];
    word32 pubKeySz = sizeof(pubKey);

    printf("\n=== Get SPDM-Identity Public Key ===\n");
    rc = wolfTPM2_SpdmGetPubKey(dev, pubKey, &pubKeySz);
    if (rc == 0) {
        rc = ctrl_print_pubkey(pubKey, pubKeySz);
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_connect(WOLFTPM2_DEV* dev)
{
    int rc;

    printf("\n=== SPDM Connect ===\n");
    if (wolfTPM2_SpdmIsConnected(dev)) {
        printf("  Already connected (SessionID: 0x%08x)\n",
            wolfTPM2_SpdmGetSessionId(dev));
        return 0;
    }

    printf("  Handshake: VERSION -> GET_PUBK -> KEY_EXCHANGE -> "
           "GIVE_PUB -> FINISH\n");
    rc = wolfTPM2_SpdmConnectNuvoton(dev, NULL, 0, NULL, 0);
    if (rc == 0) {
        printf("  Session established (AES-256-GCM, SessionID: 0x%08x)\n",
            wolfTPM2_SpdmGetSessionId(dev));
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_lock(WOLFTPM2_DEV* dev, int lock)
{
    int rc;
    printf("\n=== SPDM-Only: %s ===\n", lock ? "LOCK" : "UNLOCK");
    rc = wolfTPM2_SpdmSetOnlyMode(dev, lock);
    if (rc == 0)
        printf("  %s\n", lock ? "LOCKED (TPM requires SPDM)" : "UNLOCKED");
    else
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    return rc;
}
#endif /* WOLFSPDM_NUVOTON */

#if defined(WOLFTPM_SPDM_TCG) || defined(WOLFTPM_SPDM_PSK) || \
    defined(WOLFSPDM_NATIONS) || defined(WOLFSPDM_INFINEON)
/* Shared hex->binary helper for PSK / ClearAuth arguments. */
static int hex2bin(const char* hex, byte* bin, word32* binSz)
{
    word32 hexLen = (word32)XSTRLEN(hex);
    word32 i;
    if (hexLen % 2 != 0 || hexLen / 2 > *binSz) return -1;
    for (i = 0; i < hexLen; i += 2) {
        byte hi, lo;
        hi = (byte)((hex[i] >= '0' && hex[i] <= '9') ? hex[i] - '0' :
             (hex[i] >= 'a' && hex[i] <= 'f') ? hex[i] - 'a' + 10 :
             (hex[i] >= 'A' && hex[i] <= 'F') ? hex[i] - 'A' + 10 : 0xFF);
        lo = (byte)((hex[i+1] >= '0' && hex[i+1] <= '9') ? hex[i+1] - '0' :
             (hex[i+1] >= 'a' && hex[i+1] <= 'f') ? hex[i+1] - 'a' + 10 :
             (hex[i+1] >= 'A' && hex[i+1] <= 'F') ? hex[i+1] - 'A' + 10 : 0xFF);
        if (hi == 0xFF || lo == 0xFF) return -1;
        bin[i / 2] = (byte)((hi << 4) | lo);
    }
    *binSz = hexLen / 2;
    return 0;
}
#endif /* WOLFTPM_SPDM_TCG || WOLFTPM_SPDM_PSK || WOLFSPDM_NATIONS ||
        * WOLFSPDM_INFINEON */

#ifdef WOLFSPDM_NATIONS
/* Returns 1 when the identity key is provisioned, 0 when it is not and -1
 * when the response does not hold the vendor property value */
static int ctrl_nations_identity_key(const GetCapability_Out* capOut)
{
    const TPM2B_MAX_BUFFER* vendor = &capOut->capabilityData.data.vendor;

    /* union - confirm the capability asked for */
    if (capOut->capabilityData.capability != TPM_CAP_VENDOR_PROPERTY ||
            vendor->size < 4) {
        return -1;
    }
    /* the property value is a big-endian UINT32 */
    return (vendor->buffer[0] | vendor->buffer[1] | vendor->buffer[2] |
        vendor->buffer[3]) != 0;
}

static int ctrl_nations_status(WOLFTPM2_DEV* dev)
{
    int rc;
    int isConn;
    int stsRc;
    const char* stsError = "GET_STS failed";
    GetCapability_In capIn;
    GetCapability_Out capOut;
    WOLFSPDM_NATIONS_STATUS status;

    printf("\n=== Nations SPDM Status ===\n");

    /* 1. Check identity key provisioning via GetCapability (always works) */
    XMEMSET(&capIn, 0, sizeof(capIn));
    capIn.capability = TPM_CAP_VENDOR_PROPERTY;
    capIn.property = 12; /* TPM_PT_VENDOR + 12: identity key status */
    capIn.propertyCount = 1;
    XMEMSET(&capOut, 0, sizeof(capOut));
    rc = TPM2_GetCapability(&capIn, &capOut);
    if (rc == 0) {
        int identityKey = ctrl_nations_identity_key(&capOut);
        if (identityKey >= 0) {
            printf("  Identity Key: %s\n",
                identityKey ? "provisioned" : "not provisioned");
        }
        else {
            printf("  Identity Key: unknown (unexpected response)\n");
        }
    } else {
        printf("  Identity Key: unknown (GetCap failed: 0x%x)\n", rc);
    }

    /* 2. GET_VERSION resets the SPDM state machine, so do not probe it when
     * credentialed initialization has already established a session. */
    isConn = wolfTPM2_SpdmIsConnected(dev);
    if (isConn) {
        XMEMSET(&status, 0, sizeof(status));
        stsRc = wolfTPM2_SpdmNationsGetStatus(dev, &status);
    }
    else {
        stsRc = wolfSPDM_GetVersion(dev->spdmCtx->spdmCtx);
        if (stsRc == 0) {
            XMEMSET(&status, 0, sizeof(status));
            stsRc = wolfTPM2_SpdmNationsGetStatus(dev, &status);
        }
        else {
            stsError = "GET_VERSION failed";
        }
    }
    if (stsRc == 0) {
        printf("  PSK: %s  SPDM-Only: %s\n",
            status.pskProvisioned ? "provisioned" : "not provisioned",
            !status.spdmOnlyLocked ? "disabled" :
            status.spdmOnlyPending ? "PENDING_DISABLE" : "ENABLED");
    }
    else {
        printf("  PSK Status: unknown (%s)\n", stsError);
    }

    /* 3. Re-sample local state after GET_STS_ so a session teardown is
     * reported instead of returning the pre-query snapshot. */
    isConn = wolfTPM2_SpdmIsConnected(dev);
    printf("  Session: %s\n", isConn ? "active" : "none");
    if (isConn) {
        printf("  SessionID: 0x%08x\n", wolfTPM2_SpdmGetSessionId(dev));
    }

    return 0; /* status is informational, don't fail */
}

static int ctrl_nations_psk_set(WOLFTPM2_DEV* dev,
    const char* pskHex, const char* clearAuthHex)
{
    int rc;
    byte psk[64];
    word32 pskSz = sizeof(psk);
    byte clearAuth[256];
    word32 clearAuthSz = sizeof(clearAuth);
    byte payload[112]; /* PSK(64) + SHA-384(ClearAuth)(48) */
    wc_Sha384 sha;

    printf("\n=== Nations PSK Set ===\n");
    rc = hex2bin(pskHex, psk, &pskSz);
    if (rc != 0 || pskSz != 64) {
        printf("  Error: PSK must be exactly 64 bytes, got %u\n", pskSz);
        wc_ForceZero(psk, sizeof(psk));
        return BAD_FUNC_ARG;
    }
    rc = hex2bin(clearAuthHex, clearAuth, &clearAuthSz);
    if (rc != 0 || clearAuthSz != 32) {
        printf("  Error: ClearAuth must be exactly 32 bytes, got %u\n",
            clearAuthSz);
        wc_ForceZero(psk, sizeof(psk));
        wc_ForceZero(clearAuth, sizeof(clearAuth));
        return BAD_FUNC_ARG;
    }

    /* Build payload: PSK(64) + SHA-384(ClearAuth)(48) */
    XMEMCPY(payload, psk, 64);
    rc = wc_InitSha384(&sha);
    if (rc == 0) rc = wc_Sha384Update(&sha, clearAuth, clearAuthSz);
    if (rc == 0) rc = wc_Sha384Final(&sha, payload + 64);
    wc_Sha384Free(&sha);
    wc_ForceZero(psk, sizeof(psk));
    wc_ForceZero(clearAuth, sizeof(clearAuth));
    if (rc != 0) {
        printf("  SHA-384 failed: %d\n", rc);
        wc_ForceZero(payload, sizeof(payload));
        return rc;
    }

    printf("  ClearAuthDigest = SHA-384(%u bytes ClearAuth)\n", clearAuthSz);

    /* PSK_SET is a vendor-defined SPDM command — needs GET_VERSION first */
    rc = wolfSPDM_GetVersion(dev->spdmCtx->spdmCtx);
    if (rc != 0) {
        printf("  GET_VERSION failed: %d: %s\n", rc, ctrl_rc_string(rc));
        wc_ForceZero(payload, sizeof(payload));
        return rc;
    }

    rc = wolfTPM2_SpdmNationsPskSet(dev, payload, sizeof(payload));
    wc_ForceZero(payload, sizeof(payload));
    if (rc == 0)
        printf("  PSK provisioned (64-byte PSK + 48-byte digest)\n");
    else
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    return rc;
}

static int ctrl_nations_psk_clear(WOLFTPM2_DEV* dev, const char* authHex)
{
    int rc;
    byte clearAuth[256];
    word32 clearAuthSz = sizeof(clearAuth);

    printf("\n=== Nations PSK Clear ===\n");

    if (authHex == NULL) {
        printf("  Error: --psk-clear requires ClearAuth hex argument\n");
        return BAD_FUNC_ARG;
    }
    rc = hex2bin(authHex, clearAuth, &clearAuthSz);
    if (rc != 0 || clearAuthSz != 32) {
        printf("  Error: ClearAuth must be exactly 32 bytes, got %u\n",
            clearAuthSz);
        wc_ForceZero(clearAuth, sizeof(clearAuth));
        return BAD_FUNC_ARG;
    }
    /* PSK_CLEAR: sends raw 32-byte ClearAuth. TPM computes SHA-384
     * internally and compares against stored ClearAuthDigest. */
    rc = wolfSPDM_Nations_PskClearWithVCA(dev->spdmCtx->spdmCtx,
        clearAuth, clearAuthSz);
    wc_ForceZero(clearAuth, sizeof(clearAuth));
    if (rc == 0)
        printf("  PSK cleared\n");
    else
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    return rc;
}

static int ctrl_nations_identity_key_set(WOLFTPM2_DEV* dev, int set)
{
    int rc;
    printf("\n=== Nations Identity Key %s ===\n", set ? "Set" : "Unset");
    rc = wolfTPM2_SpdmNationsIdentityKeySet(dev, set);
    if (rc == 0) {
        printf("  Identity key %s\n", set ? "provisioned" : "un-provisioned");
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_nations_get_pubkey(WOLFTPM2_DEV* dev)
{
    int rc;
    byte pubKey[CTRL_PUBK_MAX];
    word32 pubKeySz = sizeof(pubKey);

    printf("\n=== Get SPDM-Identity Public Key ===\n");

    /* GET_PUBK is a vendor SPDM command — needs GET_VERSION first */
    rc = wolfSPDM_GetVersion(dev->spdmCtx->spdmCtx);
    if (rc != 0) {
        printf("  GET_VERSION failed: %d: %s\n", rc, ctrl_rc_string(rc));
        return rc;
    }

    rc = wolfTPM2_SpdmGetPubKey(dev, pubKey, &pubKeySz);
    if (rc == 0) {
        rc = ctrl_print_pubkey(pubKey, pubKeySz);
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_nations_caps184(WOLFTPM2_DEV* dev)
{
    int rc;
    GetCapability_In capIn;
    GetCapability_Out capOut;
    word32 i;
    (void)dev;

    printf("\n=== Nations TPM 184 Capabilities ===\n");

    /* 1. Vendor properties (identity key status, FIPS mode, etc.) */
    printf("  Vendor Properties (TPM_CAP_VENDOR_PROPERTY):\n");
    XMEMSET(&capIn, 0, sizeof(capIn));
    capIn.capability = TPM_CAP_VENDOR_PROPERTY;
    capIn.property = 11; /* FIPS_SL2_MODE */
    capIn.propertyCount = 2; /* Read props 11 and 12 */
    XMEMSET(&capOut, 0, sizeof(capOut));
    rc = TPM2_GetCapability(&capIn, &capOut);
    if (rc == 0 &&
            capOut.capabilityData.capability != TPM_CAP_VENDOR_PROPERTY) {
        printf("    Unexpected capability 0x%x in the response\n",
            (unsigned int)capOut.capabilityData.capability);
    }
    else if (rc == 0) {
        /* Vendor props are raw UINT32 values, not tagged pairs.
         * With count=2 starting at prop 11, we get props 11 and 12 */
        TPM2B_MAX_BUFFER* vendor = &capOut.capabilityData.data.vendor;
        printf("    Raw response: ");
        for (i = 0; i < 16 && i < vendor->size; i++)
            printf("%02x", vendor->buffer[i]);
        printf("\n");
    } else {
        printf("    Failed: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }

    /* 2. TPM_CAP_PUB_KEYS (TPM 184: SPDM identity keys) */
    printf("  SPDM Public Keys (TPM_CAP_PUB_KEYS):\n");
    XMEMSET(&capIn, 0, sizeof(capIn));
    capIn.capability = TPM_CAP_PUB_KEYS;
    capIn.property = 0;
    capIn.propertyCount = 1;
    XMEMSET(&capOut, 0, sizeof(capOut));
    rc = TPM2_GetCapability(&capIn, &capOut);
    if (rc == 0) {
        byte* raw = (byte*)&capOut.capabilityData;
        word32 rawSz = sizeof(capOut.capabilityData);
        printf("    Response (%u bytes): ", rawSz);
        for (i = 0; i < rawSz && i < 64; i++)
            printf("%02x", raw[i]);
        if (rawSz > 64) printf("...");
        printf("\n");
    } else if (rc == TPM_RC_VALUE) {
        /* TPM2_GetCapability does not parse this capability: it returns a
         * bare TPM_RC_VALUE after the TPM answered successfully */
        printf("    Supported (response not parsed)\n");
    } else if (rc > 0 && (rc & RC_MAX_FMT1) == TPM_RC_VALUE) {
        printf("    Not supported (TPM_RC_VALUE)\n");
    } else {
        printf("    Failed: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }

    /* 3. TPM_CAP_SPDM_SESSION_INFO (TPM 184: SPDM session state) */
    (void)ctrl_session_info(dev);

    return 0;
}

static int ctrl_nations_connect(WOLFTPM2_DEV* dev)
{
    int rc;

    printf("\n=== SPDM Connect (Nations) ===\n");
    if (wolfTPM2_SpdmIsConnected(dev)) {
        printf("  Already connected (SessionID: 0x%08x)\n",
            wolfTPM2_SpdmGetSessionId(dev));
        return 0;
    }

    printf("  Handshake: VERSION -> GET_PUBK -> KEY_EXCHANGE -> "
           "GIVE_PUB -> FINISH\n");
    rc = wolfTPM2_SpdmConnectNations(dev, NULL, 0, NULL, 0);
    if (rc == 0) {
        printf("  Session established (AES-256-GCM, SessionID: 0x%08x)\n",
            wolfTPM2_SpdmGetSessionId(dev));
    } else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}
#endif /* WOLFSPDM_NATIONS */

#ifdef WOLFSPDM_INFINEON
/* Infineon SLB9678 controls; connection uses shared TCG or PSK code. */

static int ctrl_infineon_enable(WOLFTPM2_DEV* dev, int enable)
{
    int rc;
    printf("\n=== Infineon SPDM-PSK %s ===\n", enable ? "Enable" : "Disable");
    /* lock=0: reversible. Never lifetime-lock from the example. */
    rc = wolfTPM2_SpdmInfineonEnable(dev, enable, 0);
    if (rc == 0) {
        printf("  SPDM-PSK %s (reset TPM if newly configured)\n",
            enable ? "enabled" : "disabled");
    }
    else {
        printf("  FAILED: 0x%x: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_infineon_status(WOLFTPM2_DEV* dev)
{
    int rc;
    int isConn = wolfTPM2_SpdmIsConnected(dev);
    GetCapability_In in;
    GetCapability_Out out;

    printf("\n=== Infineon SLB9678 SPDM Status ===\n");
    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_CONFIGS;
    in.property = TPM_PT_CONFIG_SPDM_PSK;
    in.propertyCount = 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc == TPM_RC_SUCCESS &&
        out.capabilityData.capability == TPM_CAP_CONFIGS &&
        out.capabilityData.data.tpmConfigs.count == 1 &&
        out.capabilityData.data.tpmConfigs.configs[0].configuration ==
            TPM_PT_CONFIG_SPDM_PSK) {
        const TPMS_TAGGED_CONFIG* config =
            &out.capabilityData.data.tpmConfigs.configs[0];
        printf("  PSK feature: %s  Configuration: %s\n",
            config->enable ? "enabled" : "disabled",
            config->lock ? "locked" : "unlocked");
    }
    else {
        printf("  PSK configuration unavailable: 0x%x\n", rc);
        /* Report it rather than exiting clean: a transport error or an
         * unexpected capability response must be visible to automation. */
        if (rc == TPM_RC_SUCCESS) {
            rc = TPM_RC_VALUE;
        }
    }
    /* TPM capability reads preserve an authenticated session. GET_VERSION
     * would reset it; GET_STS_ is not part of the asymmetric TCG flow. */
    printf("  Session: %s\n", isConn ? "active" : "none");
    if (isConn) {
        printf("  Mode: %s  SessionID: 0x%08x\n",
            wolfSPDM_GetMode(dev->spdmCtx->spdmCtx) == WOLFSPDM_MODE_PSK ?
                "PSK" : "TCG asymmetric", wolfTPM2_SpdmGetSessionId(dev));
    }
    return rc;
}

static int ctrl_infineon_only_mode(WOLFTPM2_DEV* dev, int lock)
{
    if (!wolfTPM2_SpdmIsConnected(dev) ||
        wolfSPDM_GetMode(dev->spdmCtx->spdmCtx) != WOLFSPDM_MODE_PSK) {
        printf("  --lock/--unlock require an authenticated PSK session\n");
        return WOLFSPDM_E_BAD_STATE;
    }
    return wolfTPM2_SpdmInfineonSetOnlyMode(dev, lock);
}

static int ctrl_infineon_connect(WOLFTPM2_DEV* dev)
{
    int rc;

    printf("\n=== Infineon TCG Asymmetric Connect ===\n");
    if (wolfTPM2_SpdmIsConnected(dev)) {
        printf("  Already connected (SessionID: 0x%08x)\n",
            wolfTPM2_SpdmGetSessionId(dev));
        return TPM_RC_SUCCESS;
    }
    rc = wolfTPM2_SpdmConnectInfineonTcg(dev, NULL, 0, NULL, 0);
    if (rc != TPM_RC_SUCCESS) {
        printf("  FAILED: %d: %s\n", rc, ctrl_rc_string(rc));
    }
    return rc;
}

static int ctrl_infineon_get_pubkey(WOLFTPM2_DEV* dev)
{
    byte pubKey[512];
    word32 pubKeySz = sizeof(pubKey);
    int rc;

    if (wolfTPM2_SpdmIsConnected(dev)) {
        printf("  --get-pubkey must run outside an active session\n");
        return WOLFSPDM_E_BAD_STATE;
    }
    rc = wolfTPM2_SpdmGetVersion(dev);
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfSPDM_TCG_GetCapabilities(dev->spdmCtx->spdmCtx,
            WOLFSPDM_TCG_CAPS_FLAGS_DEFAULT);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfSPDM_TCG_NegotiateAlgorithms(dev->spdmCtx->spdmCtx);
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = wolfTPM2_SpdmGetPubKey(dev, pubKey, &pubKeySz);
    }
    if (rc == TPM_RC_SUCCESS) {
        TPM2_PrintBin(pubKey, pubKeySz);
    }
    return rc;
}

#endif /* WOLFSPDM_INFINEON */

int TPM2_SPDM_Ctrl(void* userCtx, int argc, char *argv[])
{
    int rc = TPM_RC_SUCCESS;
    int i;
    int didInit = 0;
    int useNations = 0;
    int useInfineon = 0;
#if defined(WOLFTPM_SPDM_TCG) && \
    (defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_INFINEON)) && \
    defined(WOLFSPDM_NATIONS)
    int explicitVendor = 0;
    int haveNationsOnlyCommand = 0;
    int havePskProvisionCommand = 0;
#endif
#ifdef WOLFSPDM_NATIONS
    int badPskSetArgs = 0;
    int badPskClearArgs = 0;
#endif
    WOLFTPM2_DEV dev;
#ifdef WOLFTPM_SPDM_TCG
    byte rspPubKey[WOLFSPDM_ECC_POINT_SIZE];
    word32 rspPubKeySz = 0;
    int haveRspPubKey = 0;
    WOLFSPDM_MODE identityMode = WOLFSPDM_MODE_AUTO;
#endif
#ifdef WOLFTPM_SPDM_PSK
    byte initPsk[128];
    word32 initPskSz = 0;
    int haveInitPsk = 0;
#endif

    /* In a single-vendor Infineon build, auto-select Infineon so the user
     * need not pass --vendor=infineon. */
#if defined(WOLFSPDM_INFINEON) && !defined(WOLFSPDM_NUVOTON) && \
    !defined(WOLFSPDM_NATIONS)
    useInfineon = 1;
#endif
#if defined(WOLFSPDM_NATIONS) && !defined(WOLFSPDM_NUVOTON) && \
    !defined(WOLFSPDM_INFINEON)
    useNations = 1;
#endif

    if (argc <= 1) { usage(); return 0; }
    for (i = 1; i < argc; i++) {
        if (XSTRCMP(argv[i], "-h") == 0 || XSTRCMP(argv[i], "--help") == 0) {
            usage();
        #ifdef WOLFTPM_SPDM_PSK
            wc_ForceZero(initPsk, sizeof(initPsk));
        #endif
            return 0;
        }
        if (XSTRNCMP(argv[i], "--vendor=", 9) == 0) {
            if (XSTRCMP(argv[i] + 9, "nations") == 0) {
            #ifdef WOLFSPDM_NATIONS
                useNations = 1;
                useInfineon = 0;
                #ifdef WOLFTPM_SPDM_TCG
                identityMode = WOLFSPDM_MODE_NATIONS;
                #endif
                #if defined(WOLFTPM_SPDM_TCG) && \
                    (defined(WOLFSPDM_NUVOTON) || \
                     defined(WOLFSPDM_INFINEON)) && \
                    defined(WOLFSPDM_NATIONS)
                explicitVendor = 1;
                #endif
            #else
                printf("Nations adapter is not available in this build\n");
                #ifdef WOLFTPM_SPDM_PSK
                wc_ForceZero(initPsk, sizeof(initPsk));
                #endif
                return BAD_FUNC_ARG;
            #endif
            }
            else if (XSTRCMP(argv[i] + 9, "nuvoton") == 0) {
            #ifdef WOLFSPDM_NUVOTON
                useNations = 0;
                useInfineon = 0;
                #ifdef WOLFTPM_SPDM_TCG
                identityMode = WOLFSPDM_MODE_NUVOTON;
                #endif
                #if defined(WOLFTPM_SPDM_TCG) && \
                    (defined(WOLFSPDM_NUVOTON) || \
                     defined(WOLFSPDM_INFINEON)) && \
                    defined(WOLFSPDM_NATIONS)
                explicitVendor = 1;
                #endif
            #else
                printf("Nuvoton adapter is not available in this build\n");
                #ifdef WOLFTPM_SPDM_PSK
                wc_ForceZero(initPsk, sizeof(initPsk));
                #endif
                return BAD_FUNC_ARG;
            #endif
            }
            else if (XSTRCMP(argv[i] + 9, "infineon") == 0 ||
                    XSTRCMP(argv[i] + 9, "slb9678") == 0) {
            #ifdef WOLFSPDM_INFINEON
                useNations = 0;
                useInfineon = 1;
                #ifdef WOLFTPM_SPDM_TCG
                identityMode = WOLFSPDM_MODE_TCG;
                #endif
                #if defined(WOLFTPM_SPDM_TCG) && defined(WOLFSPDM_NATIONS)
                explicitVendor = 1;
                #endif
            #else
                printf("Infineon adapter is not available in this build\n");
                #ifdef WOLFTPM_SPDM_PSK
                wc_ForceZero(initPsk, sizeof(initPsk));
                #endif
                return BAD_FUNC_ARG;
            #endif
            }
            else {
                printf("Unknown --vendor= value: %s\n", argv[i] + 9);
            #ifdef WOLFTPM_SPDM_PSK
                wc_ForceZero(initPsk, sizeof(initPsk));
            #endif
                return BAD_FUNC_ARG;
            }
            continue;
        }
#ifdef WOLFTPM_SPDM_TCG
        if (XSTRCMP(argv[i], "--responder-pubkey") == 0) {
            if (i + 1 >= argc || XSTRNCMP(argv[i + 1], "--", 2) == 0) {
                printf("--responder-pubkey requires 192 hex characters\n");
            #ifdef WOLFTPM_SPDM_PSK
                wc_ForceZero(initPsk, sizeof(initPsk));
            #endif
                return BAD_FUNC_ARG;
            }
            rspPubKeySz = sizeof(rspPubKey);
            if (hex2bin(argv[++i], rspPubKey, &rspPubKeySz) != 0 ||
                rspPubKeySz != WOLFSPDM_ECC_POINT_SIZE) {
                printf("Invalid responder public key\n");
            #ifdef WOLFTPM_SPDM_PSK
                wc_ForceZero(initPsk, sizeof(initPsk));
            #endif
                return BAD_FUNC_ARG;
            }
            haveRspPubKey = 1;
            continue;
        }
#endif
#ifdef WOLFTPM_SPDM_PSK
        if (XSTRCMP(argv[i], "--psk") == 0) {
            if (i + 1 >= argc || XSTRNCMP(argv[i + 1], "--", 2) == 0) {
                printf("--psk requires a hexadecimal key\n");
                wc_ForceZero(initPsk, sizeof(initPsk));
                return BAD_FUNC_ARG;
            }
            initPskSz = sizeof(initPsk);
            if (hex2bin(argv[++i], initPsk, &initPskSz) != 0 ||
                initPskSz == 0U) {
                printf("Invalid PSK hex string\n");
                wc_ForceZero(initPsk, sizeof(initPsk));
                return BAD_FUNC_ARG;
            }
            haveInitPsk = 1;
        #ifdef WOLFSPDM_NATIONS
            #if defined(WOLFTPM_SPDM_TCG) && \
                defined(WOLFSPDM_NUVOTON)
            if (!explicitVendor && !useInfineon) {
                useNations = 1;
            }
            #else
            if (!useInfineon) {
                useNations = 1;
            }
            #endif
        #endif
            continue;
        }
#endif
#ifdef WOLFSPDM_NATIONS
        if (XSTRCMP(argv[i], "--psk-set") == 0) {
        #if defined(WOLFTPM_SPDM_TCG) && \
            (defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_INFINEON))
            havePskProvisionCommand = 1;
            if (!explicitVendor && !useInfineon) {
                useNations = 1;
            }
        #else
            if (!useInfineon) {
                useNations = 1;
            }
        #endif
            if (i + 2 >= argc || XSTRNCMP(argv[i + 1], "--", 2) == 0 ||
                    XSTRNCMP(argv[i + 2], "--", 2) == 0) {
                badPskSetArgs = 1;
            }
            i += 2;
            continue;
        }
        if (XSTRCMP(argv[i], "--psk-clear") == 0) {
        #if defined(WOLFTPM_SPDM_TCG) && \
            (defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_INFINEON))
            havePskProvisionCommand = 1;
            if (!explicitVendor && !useInfineon) {
                useNations = 1;
            }
        #else
            if (!useInfineon) {
                useNations = 1;
            }
        #endif
            if (i + 1 >= argc || XSTRNCMP(argv[i + 1], "--", 2) == 0) {
                badPskClearArgs = 1;
            }
            i++;
            continue;
        }
        if (XSTRCMP(argv[i], "--identity-key-set") == 0 ||
            XSTRCMP(argv[i], "--identity-key-unset") == 0) {
        #if defined(WOLFTPM_SPDM_TCG) && \
            (defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_INFINEON))
            haveNationsOnlyCommand = 1;
            if (!explicitVendor && !useInfineon) {
                useNations = 1;
            }
        #else
            if (!useInfineon) {
                useNations = 1;
            }
        #endif
            continue;
        }
#endif
    }

#if defined(WOLFTPM_SPDM_PSK) && defined(WOLFTPM_SPDM_TCG) && \
    (defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_INFINEON)) && \
    defined(WOLFSPDM_NATIONS)
    if (haveInitPsk && explicitVendor && !useNations && !useInfineon) {
        printf("PSK sessions require --vendor=nations\n");
        wc_ForceZero(initPsk, sizeof(initPsk));
        return BAD_FUNC_ARG;
    }
#endif
#if defined(WOLFTPM_SPDM_TCG) && \
    (defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_INFINEON)) && \
    defined(WOLFSPDM_NATIONS)
    if (explicitVendor && !useNations && (haveNationsOnlyCommand ||
        (havePskProvisionCommand && !useInfineon))) {
        printf("Nations-only commands require --vendor=nations\n");
    #ifdef WOLFTPM_SPDM_PSK
        wc_ForceZero(initPsk, sizeof(initPsk));
    #endif
        return BAD_FUNC_ARG;
    }
#endif
#ifdef WOLFSPDM_NATIONS
    if (badPskSetArgs || badPskClearArgs) {
        printf("%s requires %s hex argument%s\n",
            badPskSetArgs ? "--psk-set" : "--psk-clear",
            badPskSetArgs ? "PSK and ClearAuth" : "a ClearAuth",
            badPskSetArgs ? "s" : "");
    #ifdef WOLFTPM_SPDM_PSK
        wc_ForceZero(initPsk, sizeof(initPsk));
    #endif
        return BAD_FUNC_ARG;
    }
#endif
#if defined(WOLFTPM_SPDM_TCG) && defined(WOLFTPM_SPDM_PSK)
    if (haveRspPubKey && haveInitPsk) {
        printf("Choose either --responder-pubkey or --psk\n");
        wc_ForceZero(initPsk, sizeof(initPsk));
        return BAD_FUNC_ARG;
    }
#endif
#ifdef WOLFTPM_SPDM_PSK
    if (haveInitPsk) {
        rc = wolfTPM2_InitWithSpdmPsk(&dev, TPM2_IoCb, userCtx,
            initPsk, initPskSz, NULL, 0);
        wc_ForceZero(initPsk, sizeof(initPsk));
        didInit = 1;
    }
#endif
#ifdef WOLFTPM_SPDM_TCG
    if (!didInit && haveRspPubKey) {
        if (useInfineon) {
            identityMode = WOLFSPDM_MODE_TCG;
        }
        rc = wolfTPM2_InitWithSpdmKey_ex(&dev, TPM2_IoCb, userCtx,
            rspPubKey, rspPubKeySz, identityMode);
        didInit = 1;
    }
#endif
    if (!didInit) {
        rc = wolfTPM2_Init(&dev, TPM2_IoCb, userCtx);
    }
    if (rc != 0) {
        printf("TPM initialization failed: 0x%x: %s\n", rc,
            ctrl_rc_string(rc));
        return rc;
    }

    rc = wolfTPM2_SpdmInit(&dev);
    if (rc != 0) {
        printf("wolfTPM2_SpdmInit failed: %s\n",
            ctrl_rc_string(rc));
        wolfTPM2_Cleanup(&dev);
        return rc;
    }

#if defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_NATIONS) || \
    defined(WOLFSPDM_INFINEON)
    /* AUTO selects from DID/VID during credentialed initialization. Keep
     * command dispatch aligned with the adapter that owns the live session. */
    if (wolfTPM2_SpdmIsConnected(&dev)) {
        WOLFSPDM_MODE mode = wolfSPDM_GetMode(dev.spdmCtx->spdmCtx);

        if (!useInfineon) {
            useNations = (mode == WOLFSPDM_MODE_NATIONS ||
                mode == WOLFSPDM_MODE_PSK);
        }
    #ifdef WOLFSPDM_INFINEON
        if (mode == WOLFSPDM_MODE_TCG) {
            useInfineon = 1;
        }
    #endif
    }
#endif

    /* Vendor selection: --vendor=nuvoton|nations chooses at runtime when
     * both adapters are built. Single-vendor builds default to that
     * vendor; dual builds default to Nuvoton unless overridden. */
#if defined(WOLFSPDM_NUVOTON) || defined(WOLFSPDM_NATIONS)
    /* Credentialed initialization may already have established the session.
     * Do not reset negotiated mode state or transport callbacks on a live
     * connection. */
    if (!useInfineon && !wolfTPM2_SpdmIsConnected(&dev)) {
    #if defined(WOLFSPDM_NUVOTON) && defined(WOLFSPDM_NATIONS)
        if (useNations) {
            wolfTPM2_SpdmSetNationsMode(&dev);
        }
        else {
            wolfTPM2_SpdmSetNuvotonMode(&dev);
        }
        wolfTPM2_SPDM_SetTisIO(dev.spdmCtx);
    #elif defined(WOLFSPDM_NUVOTON)
        (void)useNations;
        wolfTPM2_SpdmSetNuvotonMode(&dev);
        wolfTPM2_SPDM_SetTisIO(dev.spdmCtx);
    #elif defined(WOLFSPDM_NATIONS)
        (void)useNations;
        wolfTPM2_SpdmSetNationsMode(&dev);
        wolfTPM2_SPDM_SetTisIO(dev.spdmCtx);
    #endif
    }
#else
    (void)useNations;
#endif
    /* Infineon SLB9678 (PSK mode). Additive so it composes with the chain
     * above; in a single-vendor Infineon build useInfineon is auto-selected. */
#ifdef WOLFSPDM_INFINEON
    if (useInfineon && !wolfTPM2_SpdmIsConnected(&dev)) {
        wolfSPDM_SetMode(dev.spdmCtx->spdmCtx, WOLFSPDM_MODE_TCG);
        wolfTPM2_SPDM_SetTisIO(dev.spdmCtx);
    }
#endif
    (void)useInfineon;
#if defined(DEBUG_WOLFTPM) && (defined(WOLFSPDM_NUVOTON) || \
    defined(WOLFSPDM_NATIONS) || defined(WOLFSPDM_INFINEON))
    wolfSPDM_SetDebug(dev.spdmCtx->spdmCtx, 1);
#endif

    for (i = 1; i < argc; i++) {
        int matched = 0;

        /* --vendor= was consumed during the parse pass above; skip it
         * here so it isn't reported as Unknown. */
        if (XSTRNCMP(argv[i], "--vendor=", 9) == 0) {
            continue;
        }
#ifdef WOLFTPM_SPDM_TCG
        if (XSTRCMP(argv[i], "--responder-pubkey") == 0) {
            i++;
            continue;
        }
#endif
#ifdef WOLFTPM_SPDM_PSK
        if (XSTRCMP(argv[i], "--psk") == 0) {
            i++;
            printf("\n=== SPDM PSK Connect ===\n");
            if (wolfTPM2_SpdmIsConnected(&dev)) {
                printf("  Already connected (SessionID: 0x%08x)\n",
                    wolfTPM2_SpdmGetSessionId(&dev));
                rc = TPM_RC_SUCCESS;
            }
            else {
                printf("  PSK initialization did not establish a session\n");
                rc = WOLFSPDM_E_BAD_STATE;
            }
            if (rc != TPM_RC_SUCCESS) {
                break;
            }
            continue;
        }
#endif

#ifdef WOLFSPDM_NUVOTON
        /* Nuvoton wire-format adapter: TCG handshake (Nuvoton flavor -
         * skips GET_CAPABILITIES / NEGOTIATE_ALGORITHMS, fixed Algo Set B),
         * Nuvoton GET_STATUS / SPDMONLY payload format, and the proprietary
         * SPDM_ENABLE / SPDM_DISABLE vendor commands. In dual-vendor
         * builds we only enter this block when useNations == 0. */
        if (!matched && !useNations && !useInfineon && XSTRCMP(argv[i], "--connect") == 0) {
            rc = ctrl_connect(&dev); matched = 1;
        }
        else if (!matched && !useNations && !useInfineon
                && XSTRCMP(argv[i], "--get-pubkey") == 0) {
            rc = ctrl_get_pubkey(&dev); matched = 1;
        }
        else if (!matched && !useNations && !useInfineon
                && XSTRCMP(argv[i], "--enable") == 0) {
            rc = ctrl_enable(&dev); matched = 1;
        }
        else if (!matched && !useNations && !useInfineon
                && XSTRCMP(argv[i], "--disable") == 0) {
            rc = ctrl_disable(&dev); matched = 1;
        }
        else if (!matched && !useNations && !useInfineon
                && XSTRCMP(argv[i], "--status") == 0) {
            rc = ctrl_status(&dev); matched = 1;
        }
        else if (!matched && !useNations && !useInfineon
                && XSTRCMP(argv[i], "--lock") == 0) {
            rc = ctrl_lock(&dev, 1); matched = 1;
        }
        else if (!matched && !useNations && !useInfineon
                && XSTRCMP(argv[i], "--unlock") == 0) {
            rc = ctrl_lock(&dev, 0); matched = 1;
        }
#endif /* WOLFSPDM_NUVOTON */

#ifdef WOLFSPDM_INFINEON
        /* Infineon SLB9678 adapter: shared TCG asymmetric and PSK flows.
         * GET_STS_ / SPDMONLY status + PSK_SET_ / PSK_CLR_ provisioning.
         * Gated on useInfineon so it composes with other vendor blocks. */
        if (useInfineon && !matched && XSTRCMP(argv[i], "--connect") == 0) {
            rc = ctrl_infineon_connect(&dev); matched = 1;
        }
        else if (useInfineon && !matched
                && XSTRCMP(argv[i], "--get-pubkey") == 0) {
            rc = ctrl_infineon_get_pubkey(&dev); matched = 1;
        }
        else if (useInfineon && !matched
                && XSTRCMP(argv[i], "--enable") == 0) {
            rc = ctrl_infineon_enable(&dev, 1); matched = 1;
        }
        else if (useInfineon && !matched
                && XSTRCMP(argv[i], "--disable") == 0) {
            rc = ctrl_infineon_enable(&dev, 0); matched = 1;
        }
        else if (useInfineon && !matched && XSTRCMP(argv[i], "--status") == 0) {
            rc = ctrl_infineon_status(&dev); matched = 1;
        }
        else if (useInfineon && !matched && XSTRCMP(argv[i], "--lock") == 0) {
            rc = ctrl_infineon_only_mode(&dev, 1); matched = 1;
        }
        else if (useInfineon && !matched
                && XSTRCMP(argv[i], "--unlock") == 0) {
            rc = ctrl_infineon_only_mode(&dev, 0); matched = 1;
        }
#endif /* WOLFSPDM_INFINEON */

#ifdef WOLFSPDM_NATIONS
        /* Nations wire-format adapter: TCG handshake (Nations flavor -
         * always sends GET_CAPABILITIES), NSING GET_STS_ / SPDMONLY,
         * PSK_SET_ / PSK_CLR_ provisioning, IdentityKeySet TPM2 cmd. */
        if (useNations && !matched && XSTRCMP(argv[i], "--identity-key-set") == 0) {
            rc = ctrl_nations_identity_key_set(&dev, 1); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--identity-key-unset") == 0) {
            rc = ctrl_nations_identity_key_set(&dev, 0); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--get-pubkey") == 0) {
            rc = ctrl_nations_get_pubkey(&dev); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--connect") == 0) {
            rc = ctrl_nations_connect(&dev); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--status") == 0) {
            rc = ctrl_nations_status(&dev); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--psk-set") == 0
                && i + 2 < argc) {
            const char* pskArg = argv[++i];
            const char* authArg = argv[++i];
            rc = ctrl_nations_psk_set(&dev, pskArg, authArg);
            matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--psk-clear") == 0
                && i + 1 < argc) {
            rc = ctrl_nations_psk_clear(&dev, argv[++i]); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--lock") == 0) {
            rc = wolfTPM2_SpdmNationsSetOnlyMode(&dev, 1); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--unlock") == 0) {
            rc = wolfTPM2_SpdmNationsSetOnlyMode(&dev, 0); matched = 1;
        }
        else if (useNations && !matched && XSTRCMP(argv[i], "--caps184") == 0) {
            rc = ctrl_nations_caps184(&dev); matched = 1;
        }
#endif /* WOLFSPDM_NATIONS */

        /* Generic admin - available whenever the library is built. */
        if (!matched && XSTRCMP(argv[i], "--caps") == 0) {
            rc = ctrl_caps(&dev);
            matched = 1;
        }
        else if (!matched && XSTRCMP(argv[i], "--session-info") == 0) {
            rc = ctrl_session_info(&dev);
            matched = 1;
        }
        else if (!matched && XSTRCMP(argv[i], "--policy-nv") == 0) {
            rc = ctrl_policy_nv(&dev);
            matched = 1;
        }
        else if (!matched && XSTRCMP(argv[i], "--tpm-clear") == 0) {
            printf("\n=== TPM2_Clear ===\n");
            rc = wolfTPM2_Clear(&dev);
            printf("  %s (rc=0x%x)\n", rc == 0 ? "Success" : "FAILED", rc);
            matched = 1;
        }

        if (!matched) {
            printf("Unknown option: %s\n", argv[i]);
            usage();
            rc = BAD_FUNC_ARG;
        }
        if (rc != 0) break;
    }

    wolfTPM2_Cleanup(&dev);  /* TPM2_Shutdown + END_SESSION via SPDM, then free */
    wolfTPM2_SpdmCleanup(&dev);  /* no-op safety net (already freed by Cleanup) */
    return rc;
}

#ifndef NO_MAIN_DRIVER
int main(int argc, char *argv[])
{
    int rc = -1;
#ifndef WOLFTPM2_NO_WRAPPER
    rc = TPM2_SPDM_Ctrl(NULL, argc, argv);
#else
    printf("Wrapper code not compiled in\n");
    (void)argc; (void)argv;
#endif
    return (rc == 0) ? 0 : 1;
}
#endif

#endif /* WOLFTPM_SPDM */
#endif /* !WOLFTPM2_NO_WRAPPER */
