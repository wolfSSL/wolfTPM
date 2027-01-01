/* fwtpm_command.c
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

/* fwTPM Command Dispatch and Handlers
 * Implements TPM 2.0 command processing for the fwTPM server.
 * Uses TPM2_Packet API from tpm2_packet.c (compiled directly into fwtpm_server).
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2_types.h>

#ifdef WOLFTPM_FWTPM

#include <wolftpm/tpm2_packet.h>
#include <wolftpm/tpm2_param_enc.h>
#include <wolftpm/fwtpm/fwtpm.h>
#include <wolftpm/fwtpm/fwtpm_command.h>
#include <wolftpm/fwtpm/fwtpm_nv.h>
#include <wolftpm/fwtpm/fwtpm_crypto.h>
/* Responder objects are linked into fwtpm_server (FWTPM_SPDM_HAVE_RESPONDER)
 * and into libwolftpm. The fwTPM unit test and fuzz harness compile this file
 * standalone against wolfSSL only, so they drive the SPDM flag directly. */
#if defined(WOLFTPM_SPDM_RESPONDER) && \
    (defined(FWTPM_SPDM_HAVE_RESPONDER) || defined(BUILDING_WOLFTPM))
    #define FWTPM_SPDM_USE_RESPONDER
#endif
#ifdef FWTPM_SPDM_USE_RESPONDER
#include <wolftpm/spdm/spdm_responder.h>
#endif

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* fwTPM requires wolfCrypt for all cryptographic operations */
#ifdef WOLFTPM2_NO_WOLFCRYPT
    #error "fwTPM requires wolfCrypt. Do not use --disable-wolfcrypt with --enable-fwtpm."
#endif

#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/random.h>
#ifndef NO_RSA
#include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef HAVE_ECC
#include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifndef NO_AES
#include <wolfssl/wolfcrypt/aes.h>
#endif
#include <wolfssl/wolfcrypt/hmac.h>
#ifdef WOLFTPM_MLDSA
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif
#ifdef WOLFTPM_MLKEM
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

/* --- Forward declarations for command-local helpers --- */
#ifndef FWTPM_NO_ATTESTATION
static TPM_RC FwParseAttestParams(TPM2_Packet* cmd, int cmdSize,
    UINT16 cmdTag, const FWTPM_Object* sigObj, TPM2B_DATA* qualifyingData,
    UINT16* sigScheme, UINT16* sigHashAlg, UINT16* count);
#endif /* !FWTPM_NO_ATTESTATION */

/* An NV index handle this TPM can hold: ordinary or external (Part 2
 * Table 35). No permanent NV index (TPM_HT_PERMANENT_NV) is ever defined. */
#define FW_IS_NV_HANDLE(h) (((h) & HR_RANGE_MASK) == HR_NV_INDEX || \
    ((h) & HR_RANGE_MASK) == HR_EXTERNAL_NV)

#ifndef FWTPM_NO_NV
static FWTPM_NvIndex* FwFindNvIndex(FWTPM_CTX* ctx, TPMI_RH_NV_INDEX nvIndex);
static TPM_RC FwNvCheckAccess(TPM_HANDLE authHandle,
    TPMI_RH_NV_INDEX nvHandle, UINT32 attributes, int isWrite,
    int authIsPolicy);
static TPM_RC FwNvCheckHandleTypes(FWTPM_CTX* ctx, TPM_HANDLE authHandle,
    TPM_HANDLE nvHandle, TPM_RC authPos);
#endif
static FWTPM_Object* FwFindObject(FWTPM_CTX* ctx, TPM_HANDLE handle);
static int FwHandleKindValid(int kind, TPM_HANDLE handle);
#ifndef FWTPM_NO_DA
static int FwHandleIsNoDA(FWTPM_CTX* ctx, TPM_HANDLE handle);
static UINT64 FwDaNowMs(FWTPM_CTX* ctx);
#endif
#ifdef WOLFTPM_MLDSA
static FWTPM_SignSeq* FwAllocSignSeq(FWTPM_CTX* ctx, TPM_HANDLE* handle);
static FWTPM_SignSeq* FwFindSignSeq(FWTPM_CTX* ctx, TPM_HANDLE handle);

static enum wc_HashType FwGetSignSeqHashType(UINT16 hashAlg)
{
#ifdef WOLFSSL_SHAKE256
    if (hashAlg == TPM_ALG_SHAKE256) {
        return WC_HASH_TYPE_SHAKE256;
    }
#endif
    return FwGetWcHashType(hashAlg);
}
#endif
#ifndef FWTPM_NO_HASH_CMDS
static FWTPM_HashSeq* FwAllocHashSeq(FWTPM_CTX* ctx, TPM_HANDLE* handle);
static FWTPM_HashSeq* FwFindHashSeq(FWTPM_CTX* ctx, TPM_HANDLE handle);
#endif

/* Command table accessors (fwCmdTable is defined near end of file) */
static int    FwGetCmdCount(void);
static TPM_CC FwGetCmdCcAt(int idx);
static UINT32 FwGetCmdAttrsAt(int idx);
#if !defined(FWTPM_NO_POLICY) || !defined(FWTPM_NO_AUDIT)
static int    FwCommandIsImplemented(TPM_CC cc);
#endif

/* --- Response helpers using TPM2_Packet --- */

/* Initialize a response packet on the given buffer */
static void FwRspInit(TPM2_Packet* pkt, byte* buf, int bufSize)
{
    pkt->buf = buf;
    pkt->pos = TPM2_HEADER_SIZE; /* skip header, filled by Finalize */
    pkt->size = bufSize;
    pkt->overflow = 0;
    /* Zero header area so stale data doesn't confuse session detection */
    XMEMSET(buf, 0, TPM2_HEADER_SIZE);
}

/* Finalize response: writes tag + size + rc into header */
static int FwRspFinalize(TPM2_Packet* pkt, UINT16 tag, TPM_RC rc)
{
    int totalSz = pkt->pos;
    pkt->pos = 0;
    TPM2_Packet_AppendU16(pkt, tag);
    TPM2_Packet_AppendU32(pkt, (UINT32)totalSz);
    TPM2_Packet_AppendU32(pkt, rc);
    pkt->pos = totalSz;
    return totalSz;
}

/* Build a minimal error-only response */
static int FwBuildErrorResponse(byte* rsp, int rspBufSz, UINT16 tag, TPM_RC rc)
{
    TPM2_Packet pkt;
    FwRspInit(&pkt, rsp, rspBufSz);
    return FwRspFinalize(&pkt, tag, rc);
}

/* Mark the start of response parameters. Writes a parameterSize placeholder
 * when sessions are present and returns its position, or -1 without
 * sessions. Caller must call FwRspParamsEnd() after writing parameters. */
int FwRspParamsBegin(TPM2_Packet* rsp, UINT16 cmdTag)
{
    int paramSzPos = -1;

    if (cmdTag == TPM_ST_SESSIONS) {
        paramSzPos = rsp->pos;
        TPM2_Packet_AppendU32(rsp, 0); /* parameterSize placeholder */
    }
    return paramSzPos;
}

/* Patch the parameterSize placeholder and finalize the response.
 * If no sessions, writes the response header (tag + size + rc). */
void FwRspParamsEnd(TPM2_Packet* rsp, int paramSzPos)
{
    int paramStart = paramSzPos + (int)sizeof(UINT32);

    /* Patch parameterSize if sessions */
    if (paramSzPos >= 0) {
        if (rsp->pos >= paramStart) {
            int paramSize = rsp->pos - paramStart;
            int savedPos = rsp->pos;
            rsp->pos = paramSzPos;
            TPM2_Packet_AppendU32(rsp, (UINT32)paramSize);
            rsp->pos = savedPos;
        }
    }
    /* Finalize if no sessions (otherwise ProcessCommand handles it) */
    else {
        FwRspFinalize(rsp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
    }
}

/* Append a public area as a TPM2B_PUBLIC */
static void FwAppendPublic(TPM2_Packet* rsp, TPMT_PUBLIC* publicArea)
{
    int markPos = 0;

    TPM2_Packet_MarkU16(rsp, &markPos);
    TPM2_Packet_AppendPublicArea(rsp, publicArea);
    TPM2_Packet_PlaceU16(rsp, markPos);
}

/* Response with no output parameters (common for policy/management cmds) */
static void FwRspNoParams(TPM2_Packet* rsp, UINT16 cmdTag)
{
    int paramSzPos;
    paramSzPos = FwRspParamsBegin(rsp, cmdTag);
    FwRspParamsEnd(rsp, paramSzPos);
}

/* Parse an integer of a command. It is zero when the command is too short,
 * as with TPM2_Packet_ParseU8, U16 and U32. */
static UINT8 FwGetU8(TPM2_Packet* packet)
{
    UINT8 value;
    TPM2_Packet_ParseU8(packet, &value);
    return value;
}

static UINT16 FwGetU16(TPM2_Packet* packet)
{
    UINT16 value;
    TPM2_Packet_ParseU16(packet, &value);
    return value;
}

static UINT32 FwGetU32(TPM2_Packet* packet)
{
    UINT32 value;
    TPM2_Packet_ParseU32(packet, &value);
    return value;
}

/* Skip authorization area with bounds checking, when the command has one.
 * Parses the 4-byte authAreaSize and advances cmd->pos past it.
 * Returns TPM_RC_COMMAND_SIZE if the area extends past cmdSize. */
static TPM_RC FwSkipAuthArea(TPM2_Packet* cmd, int cmdSize, UINT16 cmdTag)
{
    UINT32 authAreaSize;
    if (cmdTag != TPM_ST_SESSIONS) {
        return TPM_RC_SUCCESS;
    }
    if (cmd->pos + 4 > cmdSize) {
        return TPM_RC_COMMAND_SIZE;
    }
    authAreaSize = FwGetU32(cmd);
    if (authAreaSize > (UINT32)(cmdSize - cmd->pos)) {
        return TPM_RC_COMMAND_SIZE;
    }
    cmd->pos += (int)authAreaSize;
    return TPM_RC_SUCCESS;
}

#ifndef FWTPM_NO_POLICY
/* Parse a policy TPM2B only when its complete wire value is present. */
static TPM_RC FwPolicyParseTpm2b(TPM2_Packet* cmd, int cmdSize, byte* out,
    UINT16 outSz, UINT16* size)
{
    if (cmd == NULL || out == NULL || size == NULL || cmd->overflow ||
            cmd->pos < 0 || cmd->pos > cmdSize ||
            cmdSize - cmd->pos < (int)sizeof(UINT16)) {
        return TPM_RC_COMMAND_SIZE;
    }

    *size = 0;
    XMEMSET(out, 0, outSz);
    TPM2_Packet_ParseU16(cmd, size);
    if (*size > outSz) {
        return TPM_RC_SIZE;
    }
    if ((int)*size > cmdSize - cmd->pos) {
        return TPM_RC_COMMAND_SIZE;
    }
    if (*size > 0) {
        TPM2_Packet_ParseBytes(cmd, out, *size);
    }
    return cmd->overflow ? TPM_RC_COMMAND_SIZE : TPM_RC_SUCCESS;
}
#endif

#ifdef WOLFTPM_SPDM
#ifdef FWTPM_SPDM_USE_RESPONDER
#define FWTPM_SPDM_P384_SZ 48
/* Name of a marshaled TPMT_PUBLIC: nameAlg || H_nameAlg(publicArea). The
 * publicArea is marshaled type(2) || nameAlg(2) || ..., so nameAlg is at
 * offset 2, not 0. */
static TPM_RC FwNameFromPublicArea(const byte* pub, word32 pubSz,
    TPM2B_NAME* name)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 nameAlg;
    int digestSz;
    enum wc_HashType wcHash;

    name->size = 0;
    if (pub == NULL || pubSz < 4) {
        return TPM_RC_SUCCESS;
    }
    nameAlg = (UINT16)(((UINT16)pub[2] << 8) | pub[3]);
    digestSz = TPM2_GetHashDigestSize(nameAlg);
    wcHash = FwGetWcHashType(nameAlg);
    if (digestSz <= 0 || wcHash == WC_HASH_TYPE_NONE ||
            digestSz + 2 > (int)sizeof(name->name)) {
        return TPM_RC_HASH;
    }
    name->name[0] = pub[2];
    name->name[1] = pub[3];
    if (wc_Hash(wcHash, pub, pubSz, name->name + 2, digestSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        name->size = (UINT16)(2 + digestSz);
    }
    return rc;
}

/* Compute the Name of the responder's own SPDM identity key (raw P-384
 * X||Y) using the TCG SPDM key template. */
static TPM_RC FwSpdmTpmKeyName(const byte* rawPub, word32 rawPubSz,
    TPM2B_NAME* name)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM2_Packet pkt;
    FWTPM_DECLARE_VAR(pub, TPMT_PUBLIC);
    FWTPM_DECLARE_BUF(buf, FWTPM_MAX_PUB_BUF);

    name->size = 0;
    if (rawPub == NULL || rawPubSz != 2 * FWTPM_SPDM_P384_SZ) {
        return TPM_RC_SUCCESS;
    }
    FWTPM_ALLOC_VAR(pub, TPMT_PUBLIC);
    FWTPM_ALLOC_BUF(buf, FWTPM_MAX_PUB_BUF);
    if (rc == 0) {
        XMEMSET(pub, 0, sizeof(TPMT_PUBLIC));
        pub->type = TPM_ALG_ECC;
        pub->nameAlg = TPM_ALG_SHA384;
        pub->objectAttributes = TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
            TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_restricted |
            TPMA_OBJECT_sign;
        pub->parameters.eccDetail.symmetric.algorithm = TPM_ALG_NULL;
        pub->parameters.eccDetail.scheme.scheme = TPM_ALG_ECDSA;
        pub->parameters.eccDetail.scheme.details.ecdsa.hashAlg = TPM_ALG_SHA384;
        pub->parameters.eccDetail.curveID = TPM_ECC_NIST_P384;
        pub->parameters.eccDetail.kdf.scheme = TPM_ALG_NULL;
        pub->unique.ecc.x.size = FWTPM_SPDM_P384_SZ;
        XMEMCPY(pub->unique.ecc.x.buffer, rawPub, FWTPM_SPDM_P384_SZ);
        pub->unique.ecc.y.size = FWTPM_SPDM_P384_SZ;
        XMEMCPY(pub->unique.ecc.y.buffer, rawPub + FWTPM_SPDM_P384_SZ,
            FWTPM_SPDM_P384_SZ);

        XMEMSET(&pkt, 0, sizeof(pkt));
        pkt.buf = buf;
        pkt.size = (int)FWTPM_MAX_PUB_BUF;
        TPM2_Packet_AppendPublicArea(&pkt, pub);
        if (pkt.overflow)
            rc = TPM_RC_FAILURE;
        else
            rc = FwNameFromPublicArea(buf, (word32)pkt.pos, name);
    }
    FWTPM_FREE_BUF(buf);
    FWTPM_FREE_VAR(pub);
    return rc;
}
#endif /* FWTPM_SPDM_USE_RESPONDER */

/* Returns 1 when the command being processed arrived inside an established
 * SPDM secure session. Any SPDM secure session qualifies, asymmetric (TCG
 * binding) or vendor PSK, since wolfTPM supports both SPDM session types.
 * reqKeyName is always empty: the responder performs no requester
 * mutual-authentication, so a requester key is never trusted. tpmKeyName is
 * the responder's own identity-key Name when one exists. */
static int FwSpdmSessionNames(FWTPM_CTX* ctx, TPM2B_NAME* reqKeyName,
    TPM2B_NAME* tpmKeyName)
{
#ifdef FWTPM_SPDM_USE_RESPONDER
    const byte* idPub = NULL;
    word32 idPubSz = 0;
#endif

    reqKeyName->size = 0;
    tpmKeyName->size = 0;
    if (!ctx->activeCmdOverSpdm) {
        return 0;
    }
#ifdef FWTPM_SPDM_USE_RESPONDER
    if (ctx->spdmRespCtx != NULL) {
        if (!wolfSPDM_RespIsSessionActive(ctx->spdmRespCtx)) {
            return 0;
        }
        idPubSz = wolfSPDM_RespGetIdentityKey(ctx->spdmRespCtx, &idPub);
        if (FwSpdmTpmKeyName(idPub, idPubSz, tpmKeyName) != 0) {
            tpmKeyName->size = 0;
        }
    }
#endif
    return 1;
}

#ifndef FWTPM_NO_POLICY
/* scKeyNameHash = H(req.size || req.name || tpm.size || tpm.name). A name
 * that is not checked contributes a zero size (Part 3 CompareScKeyNameHash). */
static TPM_RC FwScKeyNameHash(TPMI_ALG_HASH hashAlg,
    const TPM2B_NAME* reqKeyName, int inclReq,
    const TPM2B_NAME* tpmKeyName, int inclTpm,
    byte* out, int* outSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int digestSz = TPM2_GetHashDigestSize(hashAlg);
    byte szBuf[2];
    UINT16 sz;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);
    if (rc == 0 && (digestSz <= 0 || wcHash == WC_HASH_TYPE_NONE)) {
        rc = TPM_RC_HASH;
    }
    if (rc == 0 && wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        sz = inclReq ? reqKeyName->size : 0;
        szBuf[0] = (byte)(sz >> 8);
        szBuf[1] = (byte)sz;
        if (wc_HashUpdate(hashCtx, wcHash, szBuf, 2) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0 && sz > 0 &&
                wc_HashUpdate(hashCtx, wcHash, reqKeyName->name, sz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            sz = inclTpm ? tpmKeyName->size : 0;
            szBuf[0] = (byte)(sz >> 8);
            szBuf[1] = (byte)sz;
            if (wc_HashUpdate(hashCtx, wcHash, szBuf, 2) != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        if (rc == 0 && sz > 0 &&
                wc_HashUpdate(hashCtx, wcHash, tpmKeyName->name, sz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0 && wc_HashFinal(hashCtx, wcHash, out) != 0) {
            rc = TPM_RC_FAILURE;
        }
        wc_HashFree(hashCtx, wcHash);
        if (rc == 0) {
            *outSz = digestSz;
        }
    }
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}
#endif /* !FWTPM_NO_POLICY */
#endif /* WOLFTPM_SPDM */

/* Map hash alg to fwTPM PCR bank index */
static int FwGetPcrBankIndex(UINT16 hashAlg)
{
    switch (hashAlg) {
        case TPM_ALG_SHA256:
            return FWTPM_PCR_BANK_SHA256;
    #ifdef WOLFSSL_SHA384
        case TPM_ALG_SHA384:
            return FWTPM_PCR_BANK_SHA384;
    #endif
    #ifndef NO_SHA
        case TPM_ALG_SHA1:
            return FWTPM_PCR_BANK_SHA1;
    #endif
        default:
            return -1;
    }
}

/* The implemented PCR in octet idx of a bank's pcrSelect */
static byte FwPcrImplementedMask(int idx)
{
    int bits = IMPLEMENTATION_PCR - (idx * 8);

    if (idx < 0 || bits <= 0) {
        return 0;
    }
    return (bits >= 8) ? 0xFF : (byte)((1u << bits) - 1u);
}

/* The allocated PCR in octet idx of a bank's pcrSelect */
static byte FwPcrAllocatedMask(const FWTPM_CTX* ctx, int bank, int idx)
{
    if (bank < 0 || bank >= FWTPM_PCR_BANKS || idx < 0 ||
            idx >= PCR_SELECT_MAX ||
            (ctx->pcrAllocatedBanks & (1u << bank)) == 0) {
        return 0;
    }
    return (byte)(FwPcrImplementedMask(idx) & ~ctx->pcrExcluded[bank][idx]);
}

static int FwPcrAllocated(const FWTPM_CTX* ctx, int bank, int pcrIndex)
{
    return (FwPcrAllocatedMask(ctx, bank, pcrIndex / 8) &
        (1u << (pcrIndex % 8))) != 0;
}

/* Add a parameter or handle number to a format-one response code that has
 * none. */
static TPM_RC FwRcAddIndex(TPM_RC rc, TPM_RC index)
{
    if ((rc & RC_FMT1) != 0 && (rc & (TPM_RC_P | 0xF00)) == 0) {
        rc |= index;
    }
    return rc;
}

/* TPM_RC_INSUFFICIENT for the parameter just parsed when the command ended
 * before it, as the reference returns when unmarshalling runs out. */
static TPM_RC FwParamRead(const TPM2_Packet* cmd, TPM_RC index)
{
    return cmd->overflow ? (TPM_RC)(TPM_RC_INSUFFICIENT | TPM_RC_P | index) :
        TPM_RC_SUCCESS;
}

/* A command holds nothing after its last parameter. The dispatcher checks
 * this again after the handler, too late for one that changes state. */
static TPM_RC FwCmdEnd(const TPM2_Packet* cmd)
{
    return (!cmd->overflow && cmd->pos != cmd->size) ? TPM_RC_SIZE :
        TPM_RC_SUCCESS;
}

/* FwParamRead for the last parameter of a command. */
static TPM_RC FwParamLast(const TPM2_Packet* cmd, TPM_RC index)
{
    TPM_RC rc = FwParamRead(cmd, index);

    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    return rc;
}

/* FwSkipAuthArea for a command without parameters. */
static TPM_RC FwSkipAuthLast(TPM2_Packet* cmd, int cmdSize, UINT16 cmdTag)
{
    TPM_RC rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    return rc;
}

/* When a command ends inside the parameter just parsed, the reference
 * refuses an unknown algorithm selector in it that arrived whole, ahead of
 * the fields after it that are missing. rc is the code for a selector at
 * selPos that was refused, or zero. A cut in a later parameter is reported
 * as that parameter's TPM_RC_INSUFFICIENT. */
static TPM_RC FwSelectorRead(const TPM2_Packet* cmd, int selPos, TPM_RC rc,
    TPM_RC index)
{
    if (cmd->overflow && rc != 0 && selPos + 2 <= cmd->size) {
        return rc | TPM_RC_P | index;
    }
    return FwParamRead(cmd, index);
}

static TPM_RC FwParseSymmetric(TPM2_Packet* cmd, TPMT_SYM_DEF* sym,
    TPM_RC index)
{
    int selPos = cmd->pos;
    TPM_ALG_ID alg;

    TPM2_Packet_ParseSymmetric(cmd, sym);
    alg = sym->algorithm;
    return FwSelectorRead(cmd, selPos, (alg == TPM_ALG_NULL ||
        alg == TPM_ALG_XOR || alg == TPM_ALG_AES) ? 0 : TPM_RC_SYMMETRIC,
        index);
}

/* Validate the KDF selector of a keyedHash XOR scheme. */
static TPM_RC FwTestXorKdf(TPM_ALG_ID kdf)
{
    return (kdf == TPM_ALG_NULL || kdf == TPM_ALG_MGF1 ||
        kdf == TPM_ALG_KDF1_SP800_56A || kdf == TPM_ALG_KDF2 ||
        kdf == TPM_ALG_KDF1_SP800_108 || kdf == TPM_ALG_HKDF) ?
        0 : TPM_RC_KDF;
}

/* Walks the type, symmetric, scheme and KDF selectors of a parsed
 * TPMT_PUBLIC in wire order, from the type at *pos, using the sizes
 * TPM2_Packet_ParsePublic consumed. Returns the code the template checks
 * give the first of those they refuse, with *pos at it. nameAlg and the hash
 * inside a scheme are left to the template checks. */
static TPM_RC FwPublicSelectorRc(const TPMT_PUBLIC* area, int* pos)
{
    const TPMU_PUBLIC_PARMS* params = &area->parameters;
    TPM_ALG_ID alg;

    switch (area->type) {
        case TPM_ALG_KEYEDHASH:
            alg = params->keyedHashDetail.scheme.scheme;
            break;
        case TPM_ALG_SYMCIPHER:
            alg = params->symDetail.sym.algorithm;
            break;
        case TPM_ALG_RSA:
            alg = params->rsaDetail.symmetric.algorithm;
            break;
        case TPM_ALG_ECC:
            alg = params->eccDetail.symmetric.algorithm;
            break;
    #ifdef WOLFTPM_MLDSA
        case TPM_ALG_MLDSA:
        case TPM_ALG_HASH_MLDSA:
            return 0;
    #endif
    #ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM:
            alg = params->mlkemDetail.symmetric.algorithm;
            break;
    #endif
        default:
            return TPM_RC_TYPE;
    }
    /* type, nameAlg, objectAttributes, authPolicy */
    *pos += 2 + 2 + 4 + 2 + area->authPolicy.size;
    if (area->type == TPM_ALG_KEYEDHASH) {
        if (alg == TPM_ALG_XOR) {
            /* scheme and hashAlg */
            *pos += 2 + 2;
            return FwTestXorKdf(
                params->keyedHashDetail.scheme.details.xorr.kdf);
        }
        return (alg == TPM_ALG_NULL || alg == TPM_ALG_HMAC) ?
            0 : TPM_RC_SCHEME;
    }
    if (alg != TPM_ALG_NULL && alg != TPM_ALG_AES) {
        return TPM_RC_SYMMETRIC;
    }
    *pos += (alg == TPM_ALG_NULL) ? 2 : 6;

    if (area->type == TPM_ALG_RSA) {
        alg = params->rsaDetail.scheme.scheme;
        return (alg == TPM_ALG_NULL || alg == TPM_ALG_RSAES ||
            alg == TPM_ALG_RSASSA || alg == TPM_ALG_RSAPSS ||
            alg == TPM_ALG_OAEP) ? 0 : TPM_RC_SCHEME;
    }
    if (area->type != TPM_ALG_ECC) {
        return 0;
    }
    alg = params->eccDetail.scheme.scheme;
    if (alg != TPM_ALG_NULL && alg != TPM_ALG_ECDSA && alg != TPM_ALG_ECDH &&
            alg != TPM_ALG_ECDAA && alg != TPM_ALG_ECSCHNORR) {
        return TPM_RC_SCHEME;
    }
    /* scheme and its details, then curveID */
    *pos += 2 + ((alg == TPM_ALG_NULL) ? 0 : (alg == TPM_ALG_ECDAA) ? 4 : 2);
    *pos += 2;
    alg = params->eccDetail.kdf.scheme;
    return (alg == TPM_ALG_NULL || alg == TPM_ALG_KDF1_SP800_56A ||
        alg == TPM_ALG_KDF2 || alg == TPM_ALG_KDF1_SP800_108 ||
        alg == TPM_ALG_HKDF) ? 0 : TPM_RC_KDF;
}

/* TPMA_OBJECT bits 0, 3, 15:12 and 31:20 are reserved (Part 2 Sec.8.3) */
#define FWTPM_OBJECT_RESERVED_ATTR_MASK 0xFFF0F009UL

static TPM_RC FwParsePublic(TPM2_Packet* cmd, TPM2B_PUBLIC* pub,
    TPM_RC index)
{
    int selPos = cmd->pos + 2;
    TPM_RC rc;

    TPM2_Packet_ParsePublic(cmd, pub);
    rc = FwPublicSelectorRc(&pub->publicArea, &selPos);
    rc = FwSelectorRead(cmd, selPos, rc, index);
    if (rc == 0 && (pub->publicArea.objectAttributes &
            FWTPM_OBJECT_RESERVED_ATTR_MASK) != 0) {
        rc = TPM_RC_RESERVED_BITS | TPM_RC_P | index;
    }
    return rc;
}

static TPM_RC FwValidatePcrSelection(TPM2_Packet* cmd, int cmdSize)
{
    TPM2_Packet check;
    UINT32 count;
    UINT32 i;

    if (cmd == NULL || cmd->pos > cmdSize || cmdSize - cmd->pos < 4) {
        return TPM_RC_COMMAND_SIZE;
    }

    check = *cmd;
    count = FwGetU32(&check);
    if (count > HASH_COUNT) {
        return TPM_RC_SIZE;
    }
    if (count > (UINT32)(cmdSize - check.pos) / 3U) {
        return TPM_RC_COMMAND_SIZE;
    }

    for (i = 0; i < count; i++) {
        UINT16 hashAlg;
        UINT8 sizeofSelect;

        hashAlg = FwGetU16(&check);
        sizeofSelect = FwGetU8(&check);
        if (wc_HashGetDigestSize(FwGetWcHashType(hashAlg)) <= 0) {
            return TPM_RC_HASH;
        }

        if (sizeofSelect < PCR_SELECT_MIN ||
                sizeofSelect > PCR_SELECT_MAX) {
            return TPM_RC_VALUE;
        }
        if ((int)sizeofSelect > cmdSize - check.pos) {
            return TPM_RC_COMMAND_SIZE;
        }
        TPM2_Packet_ParseBytes(&check, NULL, sizeofSelect);
    }

    return TPM_RC_SUCCESS;
}

static UINT16 FwGetPcrBankAlg(int bank)
{
    if (bank == FWTPM_PCR_BANK_SHA256) {
        return TPM_ALG_SHA256;
    }
#ifdef WOLFSSL_SHA384
    if (bank == FWTPM_PCR_BANK_SHA384) {
        return TPM_ALG_SHA384;
    }
#endif
#ifndef NO_SHA
    if (bank == FWTPM_PCR_BANK_SHA1) {
        return TPM_ALG_SHA1;
    }
#endif
    return TPM_ALG_NULL;
}

#ifndef FWTPM_NO_HASH_CMDS
typedef struct FWTPM_EventHashCopies {
    wc_HashAlg hash[FWTPM_PCR_BANKS];
} FWTPM_EventHashCopies;
#endif

/* KDFa, KDFe, and param encryption/decryption are now shared via
 * tpm2_param_enc.c (TPM2_KDFa, TPM2_KDFe, TPM2_ParamEnc_XOR,
 * TPM2_ParamEnc_AESCFB). See wolftpm/tpm2_param_enc.h */

WOLFTPM_TEST_VIS int FwSessionIsBoundToEntity(FWTPM_CTX* ctx,
    const FWTPM_Session* sess, TPM_HANDLE handle);
static void FwLookupEntityAuth(FWTPM_CTX* ctx, TPM_HANDLE handle,
    const byte** authVal, int* authValSz);
static int FwCtAuthCompare(const byte* password, int pwSz,
    const byte* authVal, int avSz);
#ifndef FWTPM_NO_POLICY
static void FwResetPolicyData(FWTPM_Session* sess);
#endif

#ifndef FWTPM_NO_PARAM_ENC
/* Parameter encryption uses sessionKey || the authorized entity's authValue
 * regardless of session binding (TPM 2.0 Part 1 Sec.19.1). A secondary
 * encrypt-only session has no authorized entity and uses sessionKey alone.
 * TPM_RH_NULL denotes that case; zero is the valid PCR 0 handle. */
static int FwBuildParamEncKey(FWTPM_CTX* ctx, FWTPM_Session* sess,
    TPM_HANDLE authHandle, byte* keyBuf, int keyBufMax, int* keyBufSz)
{
    const byte* authValue = NULL;
    int authValueSz = 0;
    int sz = sess->sessionKey.size;

    if (sz > (int)sizeof(sess->sessionKey.buffer) || sz > keyBufMax)
        return TPM_RC_FAILURE;
    if (authHandle != TPM_RH_NULL) {
        FwLookupEntityAuth(ctx, authHandle, &authValue, &authValueSz);
    }
    if (authValueSz < 0 || authValueSz > keyBufMax - sz ||
            (authValueSz > 0 && authValue == NULL)) {
        return TPM_RC_FAILURE;
    }
    /* an authValue is used without its trailing zeros */
    while (authValueSz > 0 && authValue[authValueSz - 1] == 0) {
        authValueSz--;
    }
    XMEMCPY(keyBuf, sess->sessionKey.buffer, sz);
    if (authValueSz > 0) {
        XMEMCPY(keyBuf + sz, authValue, authValueSz);
        sz += authValueSz;
    }
    *keyBufSz = sz;
    return TPM_RC_SUCCESS;
}

/* Decrypt first TPM2B parameter of incoming command (param encryption) */
static int FwParamDecryptCmd(FWTPM_CTX* ctx, FWTPM_Session* sess,
    TPM_HANDLE authHandle, byte* paramData, UINT32 paramSz)
{
    int rc = TPM_RC_FAILURE;
    byte keyBuf[TPM_MAX_DIGEST_SIZE * 2];
    int keyBufSz = 0;

    rc = FwBuildParamEncKey(ctx, sess, authHandle, keyBuf,
        (int)sizeof(keyBuf), &keyBufSz);
    if (rc != 0)
        return rc;

    if (sess->symmetric.algorithm == TPM_ALG_XOR) {
        rc = TPM2_ParamEnc_XOR(sess->authHash, keyBuf, keyBufSz,
            sess->nonceCaller.buffer, sess->nonceCaller.size,
            sess->nonceTPM.buffer, sess->nonceTPM.size,
            paramData, paramSz);
    }
    else if (sess->symmetric.algorithm == TPM_ALG_AES &&
             sess->symmetric.mode.aes == TPM_ALG_CFB) {
        rc = TPM2_ParamEnc_AESCFB(sess->authHash,
            sess->symmetric.keyBits.aes, keyBuf, keyBufSz,
            sess->nonceCaller.buffer, sess->nonceCaller.size,
            sess->nonceTPM.buffer, sess->nonceTPM.size,
            paramData, paramSz, 0); /* decrypt */
    }
    else {
        rc = TPM_RC_SYMMETRIC; /* unsupported param-enc cipher */
    }

    TPM2_ForceZero(keyBuf, sizeof(keyBuf));
    return rc;
}

/* Encrypt first TPM2B parameter of outgoing response (param encryption) */
static int FwParamEncryptRsp(FWTPM_CTX* ctx, FWTPM_Session* sess,
    TPM_HANDLE authHandle, byte* paramData, UINT32 paramSz)
{
    int rc = TPM_RC_FAILURE;
    byte keyBuf[TPM_MAX_DIGEST_SIZE * 2];
    int keyBufSz = 0;

    rc = FwBuildParamEncKey(ctx, sess, authHandle, keyBuf,
        (int)sizeof(keyBuf), &keyBufSz);
    if (rc != 0)
        return rc;

    /* Response direction: nonceTPM first, nonceCaller second */
    if (sess->symmetric.algorithm == TPM_ALG_XOR) {
        rc = TPM2_ParamEnc_XOR(sess->authHash, keyBuf, keyBufSz,
            sess->nonceTPM.buffer, sess->nonceTPM.size,
            sess->nonceCaller.buffer, sess->nonceCaller.size,
            paramData, paramSz);
    }
    else if (sess->symmetric.algorithm == TPM_ALG_AES &&
             sess->symmetric.mode.aes == TPM_ALG_CFB) {
        rc = TPM2_ParamEnc_AESCFB(sess->authHash,
            sess->symmetric.keyBits.aes, keyBuf, keyBufSz,
            sess->nonceTPM.buffer, sess->nonceTPM.size,
            sess->nonceCaller.buffer, sess->nonceCaller.size,
            paramData, paramSz, 1); /* encrypt */
    }
    else {
        rc = TPM_RC_SYMMETRIC; /* unsupported param-enc cipher */
    }

    TPM2_ForceZero(keyBuf, sizeof(keyBuf));
    return rc;
}
#endif /* !FWTPM_NO_PARAM_ENC */

/** \brief One-shot hash over up to two input buffers.
 *
 * Initializes, updates with d1 (and optionally d2), finalizes, and frees a
 * hash context for the requested TPM algorithm. wc_HashFree is only called
 * when wc_HashInit succeeded, so a failing Init cannot corrupt an
 * uninitialized context. Either input pointer may be NULL when its length
 * is zero. */
WOLFTPM_TEST_VIS int FwHashOneShot(TPMI_ALG_HASH hashAlg,
    const byte* d1, word32 d1Sz,
    const byte* d2, word32 d2Sz,
    byte* digestOut)
{
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int dSize = TPM2_GetHashDigestSize(hashAlg);
    int rc = TPM_RC_SUCCESS;
    int initOk = 0;

    if (dSize <= 0)
        return TPM_RC_FAILURE;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0)
        rc = wc_HashInit(hashCtx, wcHash);
    if (rc == 0) {
        initOk = 1;
        if (d1 != NULL && d1Sz > 0)
            rc = wc_HashUpdate(hashCtx, wcHash, d1, d1Sz);
    }
    if (rc == 0 && d2 != NULL && d2Sz > 0) {
        rc = wc_HashUpdate(hashCtx, wcHash, d2, d2Sz);
    }
    if (rc == 0) {
        rc = wc_HashFinal(hashCtx, wcHash, digestOut);
    }

    if (initOk)
        wc_HashFree(hashCtx, wcHash);
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* Compute rpHash = H(responseCode=0 || commandCode || responseParameters)
 * Per TPM 2.0 spec Part 1 Section 18.8 */
WOLFTPM_TEST_VIS int FwComputeRpHash(TPMI_ALG_HASH hashAlg, TPM_CC cmdCode,
    const byte* rpBytes, int rpSize, byte* hashOut, int* hashOutSz)
{
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int dSize = TPM2_GetHashDigestSize(hashAlg);
    UINT32 rcZero = 0; /* responseCode is always 0 for success HMAC */
    UINT32 ccSwap;
    int rc = TPM_RC_SUCCESS;
    int initOk = 0;

    if (dSize <= 0)
        return TPM_RC_FAILURE;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0) {
        rc = wc_HashInit(hashCtx, wcHash);
        initOk = (rc == 0);
    }

    /* responseCode = 0 (success) - in native byte order like client */
    if (rc == 0)
        rc = wc_HashUpdate(hashCtx, wcHash, (byte*)&rcZero, 4);

    /* commandCode in big-endian */
    if (rc == 0) {
        ccSwap = TPM2_Packet_SwapU32(cmdCode);
        rc = wc_HashUpdate(hashCtx, wcHash, (byte*)&ccSwap, 4);
    }

    /* response parameters */
    if (rc == 0 && rpBytes != NULL && rpSize > 0)
        rc = wc_HashUpdate(hashCtx, wcHash, rpBytes, rpSize);

    if (rc == 0)
        rc = wc_HashFinal(hashCtx, wcHash, hashOut);

    if (rc == 0)
        *hashOutSz = dSize;

    if (initOk)
        wc_HashFree(hashCtx, wcHash);
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/** \brief Get the TPM name for an entity handle.
 *  Hierarchies/sessions: 4-byte big-endian handle.
 *  NV indices: nameAlg || H(nvPublic).
 *  Objects: nameAlg || H(publicArea).
 *  Sequences: the Empty Buffer, as they have no nameAlg.
 *  Returns name size, or -1 if handle not found. */
static int FwGetEntityName(FWTPM_CTX* ctx, TPM_HANDLE handle,
    byte* nameBuf, int nameBufSz)
{
    UINT32 hType = handle & 0xFF000000;
    if (handle == TPM_RH_OWNER || handle == TPM_RH_ENDORSEMENT ||
        handle == TPM_RH_PLATFORM || handle == TPM_RH_LOCKOUT ||
        handle == TPM_RH_NULL || handle == TPM_RS_PW ||
        hType == HMAC_SESSION_FIRST ||
        hType == POLICY_SESSION_FIRST ||
        handle <= PCR_LAST) {
        if (nameBufSz < 4) return 0;
        FwStoreU32BE(nameBuf, handle);
        return 4;
    }
#ifndef FWTPM_NO_NV
    else if (FW_IS_NV_HANDLE(handle)) {
        FWTPM_NvIndex* nv = FwFindNvIndex(ctx, handle);
        if (nv != NULL) {
            UINT16 nvNameSz = 0;
            if (FwComputeNvName(nv, nameBuf, &nvNameSz) == 0 &&
                    nvNameSz <= nameBufSz) {
                return (int)nvNameSz;
            }
        }
    }
#endif /* !FWTPM_NO_NV */
    else {
        FWTPM_Object* obj = FwFindObject(ctx, handle);
        if (obj != NULL) {
            if (obj->name.size == 0) {
                FwComputeObjectName(obj);
            }
            if (obj->name.size <= nameBufSz) {
                XMEMCPY(nameBuf, obj->name.name, obj->name.size);
                return obj->name.size;
            }
        }
    #ifndef FWTPM_NO_HASH_CMDS
        else if (FwFindHashSeq(ctx, handle) != NULL) {
            return 0;
        }
    #endif
    #ifdef WOLFTPM_MLDSA
        else if (FwFindSignSeq(ctx, handle) != NULL) {
            return 0;
        }
    #endif
    }
    return -1;
}

#ifndef FWTPM_NO_NV
/* Name of an NV index, with a failure as a response code */
static TPM_RC FwNvIndexName(FWTPM_NvIndex* nv, byte* buf, UINT16* sz)
{
    int ret = FwComputeNvName(nv, buf, sz);

    if (ret == (int)TPM_RC_MEMORY) {
        return TPM_RC_MEMORY;
    }
    return (ret == 0) ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
}
#endif /* !FWTPM_NO_NV */

WOLFTPM_TEST_VIS int FwSessionIsBoundToEntity(FWTPM_CTX* ctx,
    const FWTPM_Session* sess, TPM_HANDLE handle)
{
    byte entityName[sizeof(sess->bindName.name)];
    const byte* entityAuth = NULL;
    int entityNameSz;
    int entityAuthSz = 0;

    if (!sess->isBound)
        return 0;

    entityNameSz = FwGetEntityName(ctx, handle, entityName,
        (int)sizeof(entityName));
    if (entityNameSz != (int)sess->bindName.size ||
            XMEMCMP(entityName, sess->bindName.name, entityNameSz) != 0) {
        return 0;
    }

    FwLookupEntityAuth(ctx, handle, &entityAuth, &entityAuthSz);
    return FwCtAuthCompare(sess->bindAuth.buffer, sess->bindAuth.size,
        entityAuth, entityAuthSz) == 0;
}

/* Size of an authValue without its trailing zeros (Part 1 Sec.17.6.4.3).
 * Constant time: always reads TPM_MAX_DIGEST_SIZE bytes of auth, and masks
 * out the ones from authSz on. */
static UINT16 FwAuthTrimSize(const byte* auth, UINT16 authSz)
{
    UINT32 size = 0;
    UINT32 mask;
    int i;

    for (i = 0; i < TPM_MAX_DIGEST_SIZE; i++) {
        /* All ones if i < authSz and auth[i] != 0 */
        mask = (UINT32)0 - (((UINT32)(i - (int)authSz) >> 31) &
            (((UINT32)0 - (UINT32)auth[i]) >> 31));
        size = (size & ~mask) | ((UINT32)(i + 1) & mask);
    }
    return (UINT16)size;
}

/** \brief Look up the authValue for an entity by its TPM handle.
 *  Searches hierarchies, NV indices, loaded objects, and hash sequences. */
static void FwLookupEntityAuth(FWTPM_CTX* ctx, TPM_HANDLE handle,
    const byte** authVal, int* authValSz)
{
    *authVal = NULL;
    *authValSz = 0;

    if (handle == TPM_RH_OWNER) {
        *authVal = ctx->ownerAuth.buffer;
        *authValSz = ctx->ownerAuth.size;
    }
    else if (handle == TPM_RH_ENDORSEMENT) {
        *authVal = ctx->endorsementAuth.buffer;
        *authValSz = ctx->endorsementAuth.size;
    }
    else if (handle == TPM_RH_PLATFORM) {
        *authVal = ctx->platformAuth.buffer;
        *authValSz = ctx->platformAuth.size;
    }
    else if (handle == TPM_RH_LOCKOUT) {
        *authVal = ctx->lockoutAuth.buffer;
        *authValSz = ctx->lockoutAuth.size;
    }
#ifndef FWTPM_NO_NV
    else if (FW_IS_NV_HANDLE(handle)) {
        FWTPM_NvIndex* nvEnt = FwFindNvIndex(ctx, handle);
        if (nvEnt != NULL) {
            *authVal = nvEnt->authValue.buffer;
            *authValSz = nvEnt->authValue.size;
        }
    }
#endif /* !FWTPM_NO_NV */
    else if (handle <= PCR_LAST) {
        /* PCR handles carry per-index authValue set by PCR_SetAuthValue.
         * Without this case the password verifier resolves them to
         * authSz=0 and any empty-password caller passes the compare.
         * PCR_FIRST is 0, so the lower bound is implicit in the
         * unsigned type. */
        int pcrIdx = (int)(handle - PCR_FIRST);
        *authVal = ctx->pcrAuth[pcrIdx].buffer;
        *authValSz = (int)ctx->pcrAuth[pcrIdx].size;
    }
    else {
        FWTPM_Object* objEnt = FwFindObject(ctx, handle);
        if (objEnt != NULL) {
            *authVal = objEnt->authValue.buffer;
            *authValSz = objEnt->authValue.size;
        }
        else {
#ifndef FWTPM_NO_HASH_CMDS
            FWTPM_HashSeq* seqEnt = FwFindHashSeq(ctx, handle);
#endif
#ifdef WOLFTPM_MLDSA
            FWTPM_SignSeq* signEnt = NULL;
#endif
#ifndef FWTPM_NO_HASH_CMDS
            if (seqEnt != NULL) {
                *authVal = seqEnt->authValue.buffer;
                *authValSz = seqEnt->authValue.size;
            }
#endif
#ifdef WOLFTPM_MLDSA
            /* v1.85 sign/verify sequences also carry their own authValue.
             * Without this lookup the password/HMAC verifier resolves these
             * handles to authSz=0, which effectively bypasses the
             * per-sequence auth set at SignSequenceStart /
             * VerifySequenceStart. */
        #ifndef FWTPM_NO_HASH_CMDS
            if (seqEnt == NULL)
        #endif
                signEnt = FwFindSignSeq(ctx, handle);
            if (signEnt != NULL) {
                *authVal = signEnt->authValue.buffer;
                *authValSz = signEnt->authValue.size;
            }
#endif
        }
    }

    if (*authVal != NULL) {
        *authValSz = FwAuthTrimSize(*authVal, (UINT16)*authValSz);
    }
}

/* Constant-time password vs authValue comparison.
 * Iterates a fixed upper bound (TPM_MAX_DIGEST_SIZE) with bitwise masks so
 * neither the trip count nor per-iteration work depends on the secret
 * authValSz. Trailing zeros on either side are treated as insignificant
 * (matches TCG reference for authValues padded to nameAlg digest size).
 * Returns 1 on mismatch, 0 on match. Precondition: pwSz and avSz must
 * each be <= TPM_MAX_DIGEST_SIZE; out-of-range inputs fail closed. */
static int FwCtAuthCompare(const byte* password, int pwSz,
    const byte* authVal, int avSz)
{
    byte zeroAuth[TPM_MAX_DIGEST_SIZE];
    const byte* avPtr;
    volatile byte diff = 0;
    int ci;

    if (pwSz < 0 || avSz < 0 ||
            pwSz > TPM_MAX_DIGEST_SIZE || avSz > TPM_MAX_DIGEST_SIZE) {
        return 1;
    }

    XMEMSET(zeroAuth, 0, sizeof(zeroAuth));
    avPtr = (authVal != NULL) ? authVal : zeroAuth;

    for (ci = 0; ci < TPM_MAX_DIGEST_SIZE; ci++) {
        /* 0xFF if ci < bound, else 0x00. Use UINT32 (guaranteed 32-bit
         * wolfTPM typedef) so the >> 31 shift is always well-defined. */
        byte pwMask = (byte)-((UINT32)(ci - pwSz) >> 31);
        byte avMask = (byte)-((UINT32)(ci - avSz) >> 31);
        byte overlap = (byte)(pwMask & avMask);
        /* Overlap region: bytes must match */
        diff |= (byte)((password[ci] ^ avPtr[ci]) & overlap);
        /* Trailing bytes of pw past avSz must be zero */
        diff |= (byte)(password[ci] & (pwMask & (byte)~avMask));
        /* Trailing bytes of av past pwSz must be zero */
        diff |= (byte)(avPtr[ci] & (avMask & (byte)~pwMask));
    }

    return ((int)diff != 0) ? 1 : 0;
}

#ifndef FWTPM_NO_POLICY
/* Constant-time lexicographic comparison of two equal-length big-endian
 * byte strings, for the TPM_EO_* relational policy assertions.
 * Runs a fixed number of iterations with mask accumulation so the timing
 * does not reveal the index of the first differing byte.
 * Returns -1 if a < b, 1 if a > b, 0 if equal. */
static int FwCtRelCompare(const byte* a, const byte* b, int len)
{
    volatile byte gt = 0;
    volatile byte eq = 1;
    int ci;

    /* Borrow-bit form, not a sign-of-difference shift: the latter is
     * canonicalized back into icmp/select, which becomes a real branch on
     * cores without conditional execution (ARMv6-M, ARMv8-M Baseline).
     * Most significant byte first, so the first difference decides. */
    for (ci = 0; ci < len; ci++) {
        gt = (byte)(gt | ((((UINT32)((int)b[ci] - (int)a[ci])) >> 8) & eq));
        eq = (byte)(eq &
            (((((UINT32)((int)b[ci] ^ (int)a[ci]))) - 1u) >> 8));
    }

    return ((int)gt + (int)gt + (int)eq) - 1;
}

/* Apply one TPM_EO_* relation between operandA (data) and operandB, both
 * big-endian byte strings of len bytes. Shared by TPM2_PolicyCounterTimer
 * and TPM2_PolicyCapability. Sets *pass to 1 when the relation holds.
 * Returns TPM_RC_VALUE for an unknown operation. */
static TPM_RC FwPolicyEoCompare(const byte* data, const byte* operandB,
    int len, UINT16 operation, int* pass)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int cmpResult;
    int signedCmpResult;
    volatile byte bitDiff = 0;
    int i;

    *pass = 0;
    cmpResult = FwCtRelCompare(data, operandB, len);

    /* Signed comparison flips the result when the sign bits differ.
     * Selected with masks so the compared MSB is not branched on. */
    signedCmpResult = cmpResult;
    if (len > 0) {
        int diffSign = (int)(((UINT32)(data[0] ^ operandB[0])) >> 7) & 1;
        int nvNeg = (int)(((UINT32)data[0]) >> 7) & 1;
        int signRes = 1 - (2 * nvNeg);
        signedCmpResult = (signRes & -diffSign) |
                          (cmpResult & ~(-diffSign));
    }

    switch (operation) {
        case TPM_EO_EQ:          *pass = (cmpResult == 0); break;
        case TPM_EO_NEQ:         *pass = (cmpResult != 0); break;
        case TPM_EO_SIGNED_GT:   *pass = (signedCmpResult > 0); break;
        case TPM_EO_UNSIGNED_GT: *pass = (cmpResult > 0); break;
        case TPM_EO_SIGNED_LT:   *pass = (signedCmpResult < 0); break;
        case TPM_EO_UNSIGNED_LT: *pass = (cmpResult < 0); break;
        case TPM_EO_SIGNED_GE:   *pass = (signedCmpResult >= 0); break;
        case TPM_EO_UNSIGNED_GE: *pass = (cmpResult >= 0); break;
        case TPM_EO_SIGNED_LE:   *pass = (signedCmpResult <= 0); break;
        case TPM_EO_UNSIGNED_LE: *pass = (cmpResult <= 0); break;
        case TPM_EO_BITSET:
            for (i = 0; i < len; i++) {
                bitDiff |= (byte)((data[i] & operandB[i]) ^ operandB[i]);
            }
            *pass = ((int)bitDiff == 0);
            break;
        case TPM_EO_BITCLEAR:
            for (i = 0; i < len; i++) {
                bitDiff |= (byte)(data[i] & operandB[i]);
            }
            *pass = ((int)bitDiff == 0);
            break;
        default:
            rc = TPM_RC_VALUE;
            break;
    }
    return rc;
}
#endif /* !FWTPM_NO_POLICY */

/* Compute cpHash = H(commandCode || name1 || ... || cpBuffer)
 * Per TPM 2.0 Part 1 Section 18.7 */
WOLFTPM_TEST_VIS int FwComputeCpHash(TPMI_ALG_HASH hashAlg, TPM_CC cmdCode,
    const byte* cmdBuf, int cmdSize,
    const TPM_HANDLE* handles, int handleCnt,
    FWTPM_CTX* ctx, int cpStart,
    byte* hashOut, int* hashOutSz)
{
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int dSize = TPM2_GetHashDigestSize(hashAlg);
    UINT32 ccSwap;
    int rc = TPM_RC_SUCCESS;
    int i;
    int initOk = 0;

    if (dSize <= 0)
        return TPM_RC_FAILURE;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0) {
        rc = wc_HashInit(hashCtx, wcHash);
        initOk = (rc == 0);
    }

    /* commandCode in big-endian */
    if (rc == 0) {
        ccSwap = TPM2_Packet_SwapU32(cmdCode);
        rc = wc_HashUpdate(hashCtx, wcHash, (byte*)&ccSwap, 4);
    }

    /* Handle names */
    for (i = 0; i < handleCnt && rc == 0; i++) {
        byte hName[2 + TPM_MAX_DIGEST_SIZE];
        int hNameSz = FwGetEntityName(ctx, handles[i],
            hName, (int)sizeof(hName));
        if (hNameSz > 0)
            rc = wc_HashUpdate(hashCtx, wcHash, hName, hNameSz);
    }

    /* Command parameters (everything after auth area) */
    if (rc == 0 && cpStart > 0 && cpStart < cmdSize) {
        rc = wc_HashUpdate(hashCtx, wcHash,
            cmdBuf + cpStart, cmdSize - cpStart);
    }

    if (rc == 0)
        rc = wc_HashFinal(hashCtx, wcHash, hashOut);

    if (rc == 0)
        *hashOutSz = dSize;

    if (initOk)
        wc_HashFree(hashCtx, wcHash);
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

#ifndef FWTPM_NO_AUDIT
static int FwAuditIsSet(FWTPM_CTX* ctx, TPM_CC cc)
{
    word32 bit;

    if (cc < TPM_CC_FIRST || cc > TPM_CC_LAST) {
        return 0;
    }
    bit = cc - TPM_CC_FIRST;
    return (ctx->auditCmds[bit / 8] & (1u << (bit % 8))) != 0;
}

void FwAuditDefaults(FWTPM_CTX* ctx)
{
    word32 bit = TPM_CC_SetCommandCodeAuditStatus - TPM_CC_FIRST;

    ctx->auditHashAlg = TPM_ALG_SHA256;
    ctx->auditCounter = 0;
    XMEMSET(ctx->auditCmds, 0, sizeof(ctx->auditCmds));
    ctx->auditCmds[bit / 8] = (byte)(1u << (bit % 8));
    XMEMSET(&ctx->auditDigest, 0, sizeof(ctx->auditDigest));
    ctx->auditExclusive = 0;
}

/* Add (set) or remove a command from the audit list. Returns 1 if the list
 * changed. Shutdown is never audited and SetCommandCodeAuditStatus always
 * is (Part 3 Sec.21.2). */
static int FwAuditSetCmd(FWTPM_CTX* ctx, TPM_CC cc, int set)
{
    word32 bit;
    byte mask;

    if (cc < TPM_CC_FIRST || cc > TPM_CC_LAST ||
            !FwCommandIsImplemented(cc)) {
        return 0;
    }
    bit = cc - TPM_CC_FIRST;
    mask = (byte)(1u << (bit % 8));
    if (set) {
        if (cc == TPM_CC_Shutdown || (ctx->auditCmds[bit / 8] & mask) != 0) {
            return 0;
        }
        ctx->auditCmds[bit / 8] |= mask;
    }
    else {
        if (cc == TPM_CC_SetCommandCodeAuditStatus ||
                (ctx->auditCmds[bit / 8] & mask) == 0) {
            return 0;
        }
        ctx->auditCmds[bit / 8] &= (byte)~mask;
    }
    return 1;
}

/* commandDigest: the audit hash of the audited command codes, each a
 * big-endian UINT32, in ascending order */
static TPM_RC FwAuditCommandDigest(FWTPM_CTX* ctx, TPM2B_DIGEST* out)
{
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(ctx->auditHashAlg);
    int dSize = TPM2_GetHashDigestSize(ctx->auditHashAlg);
    int rc = TPM_RC_SUCCESS;
    int initOk = 0;
    TPM_CC cc;
    byte ccBuf[4];

    if (dSize <= 0) {
        return TPM_RC_HASH;
    }

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0) {
        rc = wc_HashInit(hashCtx, wcHash);
        initOk = (rc == 0);
    }
    for (cc = TPM_CC_FIRST; cc <= TPM_CC_LAST && rc == 0; cc++) {
        if (FwAuditIsSet(ctx, cc) && FwCommandIsImplemented(cc)) {
            FwStoreU32BE(ccBuf, cc);
            rc = wc_HashUpdate(hashCtx, wcHash, ccBuf, sizeof(ccBuf));
        }
    }
    if (rc == 0) {
        rc = wc_HashFinal(hashCtx, wcHash, out->buffer);
    }
    if (rc == 0) {
        out->size = (UINT16)dSize;
    }

    if (initOk) {
        wc_HashFree(hashCtx, wcHash);
    }
    FWTPM_FREE_VAR(hashCtx);
    return (rc == 0) ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
}

/* cpHash of a command for an audit digest, over its parameters as received */
static TPM_RC FwAuditCpHash(FWTPM_CTX* ctx, TPMI_ALG_HASH hashAlg,
    TPM_CC cmdCode, const byte* cmdBuf, int cmdSize, int handleCnt,
    int cpStart, byte* cpHash)
{
    TPM_HANDLE handles[4];
    int cpHashSz = 0;
    int i;

    for (i = 0; i < handleCnt && i < 4; i++) {
        handles[i] = FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE + i * 4);
    }
    if (FwComputeCpHash(hashAlg, cmdCode, cmdBuf, cmdSize, handles, i,
            ctx, cpStart, cpHash, &cpHashSz) != 0) {
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

/* digest := H(digest || cpHash || rpHash) */
static TPM_RC FwAuditExtend(TPMI_ALG_HASH hashAlg, TPM2B_DIGEST* digest,
    const byte* cpHash, TPM_CC cmdCode, const byte* rpBytes, int rpSize)
{
    byte cpRp[2 * TPM_MAX_DIGEST_SIZE];
    int dSize = TPM2_GetHashDigestSize(hashAlg);
    int rpHashSz = 0;
    TPM_RC rc = TPM_RC_SUCCESS;

    if (dSize <= 0) {
        return TPM_RC_HASH;
    }
    XMEMCPY(cpRp, cpHash, dSize);
    if (FwComputeRpHash(hashAlg, cmdCode, rpBytes, rpSize, cpRp + dSize,
            &rpHashSz) != 0 ||
        FwHashOneShot(hashAlg, digest->buffer, digest->size, cpRp,
            (word32)(2 * dSize), digest->buffer) != 0) {
        rc = TPM_RC_FAILURE;
    }
    digest->size = (UINT16)dSize;
    return rc;
}

/* After a successful command, extend the digest of its audit session and
 * update the exclusive audit session, then the command audit digest.
 * auditAttribs is the session attributes the
 * response returns. cmdAlg is the audit algorithm the command's cpHash was
 * taken with: a command that changed it is not audited. */
static TPM_RC FwAuditRecord(FWTPM_CTX* ctx, TPM_CC cmdCode,
    int sessionsAllowed, FWTPM_Session* auditSess, UINT8* auditAttribs,
    const byte* sessCpHash, int cmdAudited, TPMI_ALG_HASH cmdAlg,
    const byte* cmdCpHash, const byte* rpBytes, int rpSize)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int dSize;

    if (auditSess != NULL) {
        if (!auditSess->isAudit ||
                (*auditAttribs & TPMA_SESSION_auditReset) != 0) {
            dSize = TPM2_GetHashDigestSize(auditSess->authHash);
            auditSess->isAudit = 1;
            XMEMSET(&auditSess->auditDigest, 0,
                sizeof(auditSess->auditDigest));
            auditSess->auditDigest.size = (UINT16)dSize;
            ctx->auditExclusive = auditSess->handle;
        }
        else if (ctx->auditExclusive != auditSess->handle) {
            ctx->auditExclusive = 0;
        }
        if (ctx->auditExclusive == auditSess->handle) {
            *auditAttribs |= TPMA_SESSION_auditExclusive;
        }
        else {
            *auditAttribs &= (UINT8)~TPMA_SESSION_auditExclusive;
        }
        rc = FwAuditExtend(auditSess->authHash, &auditSess->auditDigest,
            sessCpHash, cmdCode, rpBytes, rpSize);
    }
    else if (sessionsAllowed) {
        ctx->auditExclusive = 0;
    }

    if (rc == 0 && cmdAudited && cmdAlg == ctx->auditHashAlg) {
        /* A new digest starts at zero and counts as a new audit */
        if (ctx->auditDigest.size == 0) {
            dSize = TPM2_GetHashDigestSize(ctx->auditHashAlg);
            XMEMSET(&ctx->auditDigest, 0, sizeof(ctx->auditDigest));
            ctx->auditDigest.size = (UINT16)dSize;
            ctx->auditCounter++;
            rc = (TPM_RC)FWTPM_NV_SaveAudit(ctx);
        }
        if (rc == 0) {
            rc = FwAuditExtend(ctx->auditHashAlg, &ctx->auditDigest,
                cmdCpHash, cmdCode, rpBytes, rpSize);
        }
    }
    return rc;
}
#endif /* !FWTPM_NO_AUDIT */

/** \brief Compute session HMAC for command or response authorization.
 * Command:  HMAC(key, cpHash  || nonceCaller || nonceTPM    || attrs)
 * Response: HMAC(key, rpHash  || nonceTPM    || nonceCaller || attrs)
 * The isResponse flag controls nonce order. */
WOLFTPM_TEST_VIS int FwComputeSessionHmac(FWTPM_Session* sess,
    const byte* pHash, int pHashSz, UINT8 sessionAttributes,
    const byte* authValue, int authValueSz,
    const TPM2B_NONCE* nonceDecrypt, const TPM2B_NONCE* nonceEncrypt,
    int isResponse,
    byte* hmacOut, int* hmacOutSz)
{
    FWTPM_DECLARE_VAR(hmac, Hmac);
    enum wc_HashType hashType = FwGetWcHashType(sess->authHash);
    int dSize = TPM2_GetHashDigestSize(sess->authHash);
    byte hmacKey[TPM_MAX_DIGEST_SIZE * 2]; /* sessionKey || authValue */
    int hmacKeySz = 0;
    int rc = TPM_RC_SUCCESS;
    int initOk = 0;

    if (dSize <= 0)
        return TPM_RC_FAILURE;

    /* Build HMAC key = sessionKey || authValue */
    if (sess->sessionKey.size > 0 &&
        sess->sessionKey.size <= TPM_MAX_DIGEST_SIZE) {
        XMEMCPY(hmacKey, sess->sessionKey.buffer, sess->sessionKey.size);
        hmacKeySz = sess->sessionKey.size;
    }
    if (authValue != NULL && authValueSz > 0 &&
        hmacKeySz + authValueSz <= (int)sizeof(hmacKey)) {
        XMEMCPY(hmacKey + hmacKeySz, authValue, authValueSz);
        hmacKeySz += authValueSz;
    }

    FWTPM_CALLOC_VAR(hmac, Hmac);

    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        initOk = (rc == 0);
    }

    if (rc == 0) {
        rc = WOLFTPM_HMAC_SETKEY(hmac, (int)hashType,
            hmacKeySz > 0 ? hmacKey : NULL, (word32)hmacKeySz);
    }

    /* pHash (cpHash or rpHash) */
    if (rc == 0)
        rc = WOLFTPM_HMAC_UPDATE(hmac, pHash, pHashSz);

    if (isResponse) {
        /* Response: nonceTPM first, then nonceCaller */
        if (rc == 0)
            rc = WOLFTPM_HMAC_UPDATE(hmac, sess->nonceTPM.buffer,
                sess->nonceTPM.size);
        if (rc == 0)
            rc = WOLFTPM_HMAC_UPDATE(hmac, sess->nonceCaller.buffer,
                sess->nonceCaller.size);
    }
    else {
        /* Command: nonceCaller first, then nonceTPM */
        if (rc == 0)
            rc = WOLFTPM_HMAC_UPDATE(hmac, sess->nonceCaller.buffer,
                sess->nonceCaller.size);
        if (rc == 0)
            rc = WOLFTPM_HMAC_UPDATE(hmac, sess->nonceTPM.buffer,
                sess->nonceTPM.size);
        /* Binds separate decrypt/encrypt sessions to the first auth session */
        if (rc == 0 && nonceDecrypt != NULL)
            rc = WOLFTPM_HMAC_UPDATE(hmac, nonceDecrypt->buffer,
                nonceDecrypt->size);
        if (rc == 0 && nonceEncrypt != NULL)
            rc = WOLFTPM_HMAC_UPDATE(hmac, nonceEncrypt->buffer,
                nonceEncrypt->size);
    }

    /* sessionAttributes (1 byte) */
    if (rc == 0)
        rc = WOLFTPM_HMAC_UPDATE(hmac, &sessionAttributes, 1);

    if (rc == 0)
        rc = WOLFTPM_HMAC_FINAL(hmac, hmacOut);

    if (rc == 0)
        *hmacOutSz = dSize;

    TPM2_ForceZero(hmacKey, sizeof(hmacKey));
    if (initOk)
        wc_HmacFree(hmac);
    FWTPM_FREE_VAR(hmac);
    return rc;
}

/* ================================================================== */
/* Command Handlers                                                    */
/* Each handler receives a parsed command packet (pos at header end)   */
/* and builds the response using TPM2_Packet API.                      */
/* ================================================================== */

/* Forward declarations for helpers used by Startup */
static void FwFlushAllObjects(FWTPM_CTX* ctx);
static void FwFlushAllSessions(FWTPM_CTX* ctx);
#ifndef FWTPM_NO_HASH_CMDS
static void FwFreeHashSeq(FWTPM_HashSeq* seq);
#endif
#ifdef WOLFTPM_MLDSA
static void FwFreeSignSeq(FWTPM_SignSeq* seq);
#endif

/* --- TPM2_Startup (CC 0x0144) --- */
static TPM_RC FwCmd_Startup(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 startupType = 0;
    int i;
    int stateShutdown = 0;
    UINT32 oldResetCount = 0;
    UINT32 oldRestartCount = 0;
    TPM2B_AUTH oldPlatformAuth;
    TPM2B_DIGEST oldPlatformPolicy;
    TPMI_ALG_HASH oldPlatformPolicyAlg;
#ifndef FWTPM_NO_NV
    FWTPM_DECLARE_BUF(oldNvData, FWTPM_MAX_NV_DATA);
    int oldNvDataAllocated = 0;
#endif
    FWTPM_DECLARE_BUF(oldPcrAuth, sizeof(ctx->pcrAuth));

    int wasOrderly = ctx->nvOrderly;

    (void)cmdTag;

    if (cmdSize < TPM2_HEADER_SIZE + 2) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0 && ctx->wasStarted) {
        rc = TPM_RC_INITIALIZE;
    }

    if (rc == 0) {
        startupType = FwGetU16(cmd);
        if (startupType != TPM_SU_CLEAR && startupType != TPM_SU_STATE) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0 && !ctx->powerOn) {
        rc = TPM_RC_FAILURE;
    }

    if (rc == 0) {
        stateShutdown = ctx->shutdownStateSaved;
        /* Startup(STATE) is only valid after an orderly Shutdown(STATE). */
        if (startupType == TPM_SU_STATE && !stateShutdown) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
        if (ctx->restartPending) {
            stateShutdown = 1;
            wasOrderly = ctx->restartOrderly;
        }
    }

    if (rc == 0) {
    #ifndef FWTPM_NO_DA
        /* Non-orderly shutdown penalty (Part 1 Sec.19.8.5): if the prior
         * session armed DA tracking but did not shut down cleanly, charge one
         * failed try so a power-cycle cannot reset the lockout for free. Only
         * applied when a clock HAL is present; clockless targets cannot
         * self-heal, so charging the penalty there would let routine unclean
         * power-off accumulate into lockout. */
        if (ctx->clockHal.get_ms != NULL &&
                !ctx->orderly && ctx->daFailedTries < ctx->daMaxTries) {
            ctx->daFailedTries++;
        }
        ctx->orderly = 1;
        ctx->daUsed = 0;
        /* The failed-lockoutAuth lock recovers on reboot when lockoutRecovery
         * is 0, or when there is no clock HAL to time-heal it (clockless
         * targets must keep a reboot recovery path). Otherwise it persists and
         * recovers on the timer, so a power-cycle cannot brute-force
         * lockoutAuth. The clock HAL is ms-since-boot, so re-seeding the heal
         * baseline below measures recovery as continuous post-boot uptime; a
         * power-cycle restarts the window rather than clearing the lock. */
        if (ctx->daLockoutRecovery == 0 || ctx->clockHal.get_ms == NULL) {
            ctx->lockoutAuthFailed = 0;
        }
        ctx->daSelfHealMs = FwDaNowMs(ctx);
        ctx->daLockoutHealMs = FwDaNowMs(ctx);
    #endif

        /* Every Startup invalidates transient objects, sessions, and
         * in-progress sequences. */
        FwFlushAllObjects(ctx);
        FwFlushAllSessions(ctx);
    #ifndef FWTPM_NO_HASH_CMDS
        for (i = 0; i < FWTPM_MAX_HASH_SEQ; i++) {
            if (ctx->hashSeq[i].used) {
                FwFreeHashSeq(&ctx->hashSeq[i]);
            }
        }
    #endif
    #ifdef WOLFTPM_MLDSA
        for (i = 0; i < FWTPM_MAX_SIGN_SEQ; i++) {
            if (ctx->signSeq[i].used) {
                FwFreeSignSeq(&ctx->signSeq[i]);
            }
        }
    #endif

        /* End the resume in NV before clearing any state it would restore */
        if (startupType == TPM_SU_CLEAR && ctx->shutdownStateSaved) {
            ctx->shutdownStateSaved = 0;
            rc = FWTPM_NV_SaveFlags(ctx);
            if (rc != TPM_RC_SUCCESS) {
                ctx->shutdownStateSaved = stateShutdown;
                return rc;
            }
            ctx->restartPending = 1;
            ctx->restartOrderly = wasOrderly;
        }

        if (startupType == TPM_SU_CLEAR) {
            /* Flush the primary cache and reset PCRs. A NULL hierarchy
             * entry is dead with the old null seed, so the journal must not
             * bring it back on a later resume. */
            for (i = 0; rc == 0 && i < FWTPM_MAX_PRIMARY_CACHE; i++) {
                if (ctx->primaryCache[i].used &&
                        ctx->primaryCache[i].hierarchy == TPM_RH_NULL) {
                    rc = FWTPM_NV_DeletePrimaryCache(ctx, i);
                }
                if (rc == 0) {
                    FwPrimaryCacheFree(&ctx->primaryCache[i]);
                }
            }
            XMEMSET(ctx->pcrDigest, 0, sizeof(ctx->pcrDigest));
            if (!stateShutdown) {
                ctx->pcrUpdateCounter = 0;
            }
            /* A staged TPM2_PCR_Allocate takes effect here, and only here */
            if (ctx->pcrAllocPending) {
                ctx->pcrAllocatedBanks = ctx->pcrAllocatedBanksPending;
                ctx->pcrAllocatedBanksPending = 0;
                ctx->pcrAllocPending = 0;
                XMEMCPY(ctx->pcrExcluded, ctx->pcrExcludedPending,
                    sizeof(ctx->pcrExcluded));
                XMEMSET(ctx->pcrExcludedPending, 0,
                    sizeof(ctx->pcrExcludedPending));
                (void)FWTPM_NV_Save(ctx);
            }
            ctx->globalNvWriteLock = 0;
            /* shEnable/ehEnable/phEnableNV re-enable on Reset or Restart;
             * phEnable re-enables on every startup (handled below). */
            ctx->shDisabled = 0;
            ctx->ehDisabled = 0;
            ctx->phNvDisabled = 0;
#ifndef FWTPM_NO_READONLY
            /* readOnly is CLEAR on Reset or Restart and preserved by Resume,
             * so it clears here and nowhere else (Part 2 Table 43). */
            ctx->readOnly = 0;
#endif
#ifndef FWTPM_NO_CONTEXT
            /* Saved contexts are invalidated by Startup(CLEAR). */
            ctx->contextLiveCount = 0;
            ctx->ctxProtectKeyValid = 0;
            TPM2_ForceZero(ctx->ctxProtectKey,
                sizeof(ctx->ctxProtectKey));
            if (rc == 0) {
                rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->ctxProtectKey,
                    sizeof(ctx->ctxProtectKey));
                if (rc == 0) {
                    ctx->ctxProtectKeyValid = 1;
                }
                else {
                    rc = TPM_RC_FAILURE;
                }
            }
#endif
#if defined(HAVE_ECC) && !defined(FWTPM_NO_ZGEN_2PHASE)
            ctx->ecEphemeralCounter = 0;
            ctx->ecEphemeralKeySz = 0;
#endif
#ifndef FWTPM_NO_ECDAA
            /* TPM Reset, not TPM Restart */
            if (rc == 0 && !stateShutdown) {
                ctx->commitCount = 0;
                ctx->commitArray = 0;
                if (wc_RNG_GenerateBlock(&ctx->rng, ctx->commitNonce,
                        sizeof(ctx->commitNonce)) != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
#endif

            /* Regenerate the null seed on Startup(CLEAR). */
            if (rc == 0) {
                rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->nullSeed,
                    FWTPM_SEED_SIZE);
                if (rc != 0) rc = TPM_RC_FAILURE;
            }

        #ifndef FWTPM_NO_NV
            /* Reset NV attributes that last only until Startup(CLEAR). */
            for (i = 0; i < FWTPM_MAX_NV_INDICES && rc == 0; i++) {
                FWTPM_NvIndex* nv = &ctx->nvIndices[i];
                UINT32 oldAttrs;
                UINT32 attrs;
                int oldWritten;
                int clearData;

                if (!nv->inUse)
                    continue;

                oldAttrs = nv->nvPublic.attributes;
                oldWritten = nv->written;
                attrs = oldAttrs;
                clearData = ((attrs & TPMA_NV_CLEAR_STCLEAR) != 0 ||
                        ((attrs & TPMA_NV_ORDERLY) != 0 && !stateShutdown &&
                         (attrs & TPMA_NV_WRITTEN) != 0)) &&
                    ((attrs & TPMA_NV_TPM_NT) >> 4) != TPM_NT_COUNTER;

                if (clearData) {
                    if (!oldNvDataAllocated) {
                        FWTPM_ALLOC_BUF(oldNvData, FWTPM_MAX_NV_DATA);
                        if (rc != 0)
                            break;
                        oldNvDataAllocated = 1;
                    }
                    if (nv->nvPublic.dataSize > FWTPM_MAX_NV_DATA) {
                        rc = TPM_RC_SIZE;
                        break;
                    }
                    XMEMCPY(oldNvData, nv->data, nv->nvPublic.dataSize);
                    XMEMSET(nv->data, 0, nv->nvPublic.dataSize);
                    attrs &= ~TPMA_NV_WRITTEN;
                    nv->written = 0;
                }
                if (attrs & TPMA_NV_READ_STCLEAR)
                    attrs &= ~TPMA_NV_READLOCKED;
                if (!(attrs & TPMA_NV_WRITEDEFINE) ||
                        !(attrs & TPMA_NV_WRITTEN)) {
                    attrs &= ~TPMA_NV_WRITELOCKED;
                }

                if (clearData || attrs != oldAttrs ||
                        nv->written != oldWritten) {
                    nv->nvPublic.attributes = attrs;
                    rc = FWTPM_NV_SaveNvIndex(ctx, i);
                    if (rc != 0) {
                        nv->nvPublic.attributes = oldAttrs;
                        nv->written = oldWritten;
                        if (clearData) {
                            XMEMCPY(nv->data, oldNvData,
                                nv->nvPublic.dataSize);
                        }
                    }
                }
            }
            if (oldNvDataAllocated) {
                TPM2_ForceZero(oldNvData, FWTPM_MAX_NV_DATA);
                FWTPM_FREE_BUF(oldNvData);
            }
        #endif
        }

    #ifndef FWTPM_NO_NV
        if (rc == 0 && !wasOrderly) {
            for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
                FWTPM_NvIndex* nv = &ctx->nvIndices[i];
                if (nv->inUse && nv->written &&
                        (nv->nvPublic.attributes & TPMA_NV_ORDERLY) != 0 &&
                        ((nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4) ==
                            TPM_NT_COUNTER) {
                    UINT64 count = FwLoadU64BE(nv->data) | FWTPM_ORDERLY_COUNT;
                    FwStoreU64BE(nv->data, count);
                    if (count > ctx->nvCounterMax) {
                        ctx->nvCounterMax = count;
                    }
                }
            }
        }
    #else
        (void)wasOrderly;
    #endif

        if (rc == 0 && startupType == TPM_SU_CLEAR) {
            oldPlatformAuth = ctx->platformAuth;
            oldPlatformPolicy = ctx->platformPolicy;
            oldPlatformPolicyAlg = ctx->platformPolicyAlg;
            TPM2_ForceZero(&ctx->platformAuth,
                sizeof(ctx->platformAuth));
            TPM2_ForceZero(&ctx->platformPolicy,
                sizeof(ctx->platformPolicy));
            ctx->platformPolicyAlg = TPM_ALG_NULL;
            rc = FWTPM_NV_SaveAuth(ctx, TPM_RH_PLATFORM);
            if (rc != 0) {
                ctx->platformAuth = oldPlatformAuth;
                ctx->platformPolicy = oldPlatformPolicy;
                ctx->platformPolicyAlg = oldPlatformPolicyAlg;
            }
            TPM2_ForceZero(&oldPlatformAuth, sizeof(oldPlatformAuth));
            TPM2_ForceZero(&oldPlatformPolicy, sizeof(oldPlatformPolicy));
        }

        /* PCR authValues are state-clear data (Part 3 Sec.22.7): kept by
         * Startup(STATE), reset to the Empty Auth by Startup(CLEAR). */
        if (rc == 0 && startupType == TPM_SU_CLEAR) {
            for (i = 0; i < IMPLEMENTATION_PCR; i++) {
                if (ctx->pcrAuth[i].size > 0)
                    break;
            }
            if (i < IMPLEMENTATION_PCR) {
                FWTPM_ALLOC_BUF(oldPcrAuth, sizeof(ctx->pcrAuth));
                if (rc == 0) {
                    XMEMCPY(oldPcrAuth, ctx->pcrAuth, sizeof(ctx->pcrAuth));
                    TPM2_ForceZero(ctx->pcrAuth, sizeof(ctx->pcrAuth));
                    rc = FWTPM_NV_SavePcrAuth(ctx);
                    if (rc != 0) {
                        XMEMCPY(ctx->pcrAuth, oldPcrAuth,
                            sizeof(ctx->pcrAuth));
                    }
                    TPM2_ForceZero(oldPcrAuth, sizeof(ctx->pcrAuth));
                }
                FWTPM_FREE_BUF(oldPcrAuth);
            }
        }

        /* Last of the state writes, so that a Startup that fails and is sent
         * again counts once */
        if (rc == 0) {
            oldResetCount = ctx->resetCount;
            oldRestartCount = ctx->restartCount;
            /* CLEAR after Shutdown(STATE) is Restart for clock counters. */
            if (startupType == TPM_SU_CLEAR && !stateShutdown) {
                ctx->resetCount++;
                ctx->restartCount = 0;
            }
            else {
                ctx->restartCount++;
            }
            ctx->shutdownStateSaved = 0;
            rc = FWTPM_NV_SaveFlags(ctx);
            if (rc != TPM_RC_SUCCESS) {
                ctx->shutdownStateSaved = (startupType == TPM_SU_STATE);
                ctx->resetCount = oldResetCount;
                ctx->restartCount = oldRestartCount;
            }
        #ifndef FWTPM_NO_AUDIT
            /* The sessions are gone, and TPM Reset clears the command audit
             * digest */
            if (rc == TPM_RC_SUCCESS) {
                ctx->auditExclusive = 0;
                if (startupType == TPM_SU_CLEAR && !stateShutdown) {
                    ctx->auditDigest.size = 0;
                }
            }
        #endif
        }

        /* phEnable is SET on every _TPM_Init/Startup (TPM 2.0 Part 2
         * TPMS_STARTUP_CLEAR), regardless of CLEAR vs STATE. */
        ctx->phDisabled = 0;

        /* Only report success and mark the TPM started if the state writes
         * above succeeded; otherwise the non-zero rc yields an error response. */
        if (rc == 0) {
            ctx->wasStarted = 1;
            ctx->restartPending = 0;
        #ifdef DEBUG_WOLFTPM
            printf("fwTPM: Startup(%s)\n",
                startupType == TPM_SU_CLEAR ? "CLEAR" : "STATE");
        #endif
            FwRspFinalize(rsp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
        }
    }

    return rc;
}

/* --- TPM2_Shutdown (CC 0x0145) --- */
static TPM_RC FwCmd_Shutdown(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 shutdownType = 0;
    int oldShutdownState;
    int oldOrderly;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 2) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        shutdownType = FwGetU16(cmd);
        if (shutdownType != TPM_SU_CLEAR && shutdownType != TPM_SU_STATE) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* A staged PCR_Allocate needs a TPM Reset, so the state cannot be saved
     * for a Resume (Part 3 Sec.22.5). */
    if (rc == 0 && shutdownType == TPM_SU_STATE && ctx->pcrAllocPending) {
        rc = TPM_RC_TYPE | TPM_RC_P | TPM_RC_1;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: Shutdown(%s)\n",
            shutdownType == TPM_SU_CLEAR ? "CLEAR" : "STATE");
    #endif

        /* Sessions and transient objects stay loaded until the next
         * Startup flushes them (see FwCmd_Startup), so a session that
         * authorized this command can still authorize its response. */

        oldShutdownState = ctx->shutdownStateSaved;
        oldOrderly = ctx->nvOrderly;
        ctx->nvOrderly = 1;
        ctx->shutdownStateSaved = (shutdownType == TPM_SU_STATE);
        rc = FWTPM_NV_SaveShutdown(ctx);
        if (rc != TPM_RC_SUCCESS) {
            ctx->shutdownStateSaved = oldShutdownState;
            ctx->nvOrderly = oldOrderly;
            return rc;
        }

        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_SelfTest (CC 0x0143) --- */
static TPM_RC FwCmd_SelfTest(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT8 fullTest = 0;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 1) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        fullTest = FwGetU8(cmd);
        if (fullTest > 1) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
        else {
            rc = FwCmdEnd(cmd);
        }

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: SelfTest(fullTest=%d)\n", fullTest);
    #endif
    }

    /* TODO: When built against wolfCrypt FIPS, invoke the full CAST suite
     * (e.g. wc_RunAllCast_fips / wc_GetCastStatus_fips) rather than the
     * placeholder SHA-256 KAT + RNG check below. The current checks are a
     * minimal smoke test, not a conformant TPM self-test. */

    /* Verify wolfCrypt hash produces known answer (SHA-256 KAT) */
    if (rc == 0) {
        static const byte katInput[] = "abc";
        static const byte katExpect[] = {
            0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA,
            0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
            0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C,
            0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD
        };
        byte digest[TPM_SHA256_DIGEST_SIZE];
        rc = wc_Sha256Hash(katInput, 3, digest);
        if (rc == 0) {
            if (XMEMCMP(digest, katExpect, TPM_SHA256_DIGEST_SIZE) != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        else {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Verify RNG can generate bytes */
    if (rc == 0) {
        byte rngTest[16];
        rc = wc_RNG_GenerateBlock(&ctx->rng, rngTest, sizeof(rngTest));
        TPM2_ForceZero(rngTest, sizeof(rngTest));
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc == 0) {
        ctx->selfTestRun = 1;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_IncrementalSelfTest (CC 0x0142) --- */
static TPM_RC FwCmd_IncrementalSelfTest(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 toTestCount = 0;
    UINT32 i;
    UINT16 alg;
    int paramSzPos;

    (void)ctx;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    /* Require the TPML_ALG toTest parameter (count + count*TPM_ALG_ID) */
    if (rc == 0 && cmdSize - cmd->pos < 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        toTestCount = FwGetU32(cmd);
        /* Bound by division to avoid the count*size multiply overflowing and
         * wrapping the size check (which would allow an unbounded loop). */
        if (toTestCount > (UINT32)((cmdSize - cmd->pos) /
                (int)sizeof(alg))) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        for (i = 0; i < toTestCount; i++)
            (void)FwGetU16(cmd);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0)
        printf("fwTPM: IncrementalSelfTest(toTest=%u)\n", (unsigned)toTestCount);
#endif

    /* No-op stub: report nothing left to test via an empty toDoList.
     * Acceptable for non-FIPS; must be revisited for FIPS builds. */
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU32(rsp, 0); /* toDoList count = 0 */
        FwRspParamsEnd(rsp, paramSzPos);
    }
    return rc;
}

/* --- TPM2_GetTestResult (CC 0x017C) --- */
static TPM_RC FwCmd_GetTestResult(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc;
    UINT32 testResult;
    int paramSzPos;

    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    if (rc != 0) {
        return rc;
    }

    /* Report NEEDS_TEST until TPM2_SelfTest has completed successfully */
    testResult = ctx->selfTestRun ? TPM_RC_SUCCESS : TPM_RC_NEEDS_TEST;

    paramSzPos = FwRspParamsBegin(rsp, cmdTag);
    /* outData (TPM2B_MAX_BUFFER) - empty */
    TPM2_Packet_AppendU16(rsp, 0);
    TPM2_Packet_AppendU32(rsp, testResult);
    FwRspParamsEnd(rsp, paramSzPos);
    return TPM_RC_SUCCESS;
}

/* --- TPM2_GetRandom (CC 0x017B) --- */
static TPM_RC FwCmd_GetRandom(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 bytesRequested = 0;
    int paramSzPos = -1;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 2) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        bytesRequested = FwGetU16(cmd);
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        if (bytesRequested > FWTPM_MAX_RANDOM_BYTES) {
            bytesRequested = FWTPM_MAX_RANDOM_BYTES;
        }

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: GetRandom(%d)\n", bytesRequested);
    #endif

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        /* TPM2B_DIGEST: size + data */
        TPM2_Packet_AppendU16(rsp, bytesRequested);

        /* This writes past the packet API, so bound it explicitly. */
        if (rsp->pos + (int)bytesRequested > rsp->size) {
            rsp->overflow = 1;
            bytesRequested = 0;
        }
        else {
            rc = wc_RNG_GenerateBlock(&ctx->rng,
                rsp->buf + rsp->pos, bytesRequested);
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
    }

    if (rc == 0) {
        rsp->pos += bytesRequested;
        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

/* --- TPM2_StirRandom (CC 0x0146) --- */
static TPM_RC FwCmd_StirRandom(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 inDataSize = 0;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 2) {
        rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_1;
    }

    if (rc == 0) {
        inDataSize = FwGetU16(cmd);
        if (inDataSize > MAX_SYM_DATA) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else if (cmd->pos + inDataSize > cmdSize) {
            rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_1;
        }
        else if (cmd->pos + inDataSize != cmdSize) {
            rc = TPM_RC_SIZE;
        }
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: StirRandom(%d bytes)\n", inDataSize);
    #endif

        /* Reseed the Hash DRBG with the caller-provided additional input.
         * wc_RNG_DRBG_Reseed() takes the bytes as the seed itself, which FIPS
         * builds of wolfSSL 5.9.6 and later refuse.
         * When the port uses CUSTOM_RAND_GENERATE_BLOCK (HW RNG) or the
         * Hash DRBG is not compiled in, there is nothing to reseed -
         * treat as a no-op, which is TCG-compliant for HW-RNG-backed TPMs. */
    #if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
    #ifdef WC_RNG_HAVE_RESEED_NOW
        rc = wc_RNG_DRBG_Reseed_Now(&ctx->rng, cmd->buf + cmd->pos,
            inDataSize);
    #else
        rc = wc_RNG_DRBG_Reseed(&ctx->rng, cmd->buf + cmd->pos, inDataSize);
    #endif
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    #else
        (void)inDataSize;
    #endif
    }

    if (rc == 0) {
        cmd->pos += inDataSize;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* Per-PCR reset/extend locality helper (defined with its tables below). */
static int FwPcrLocalityAllowed(int pcrIndex, int locality, int isReset);

/* PCRs 0-15 are the SRTM set that TPM_PT_PCR_SAVE reports as saved. */
#define FWTPM_PCR_SAVE_COUNT 16
/* pcrProps[].kind: how a TPM_CAP_PCR_PROPERTIES row maps to the locality table. */
#define FW_PCR_KIND_EXTEND      0  /* extend allowed at loc */
#define FW_PCR_KIND_RESET       1  /* reset allowed at loc */
#define FW_PCR_KIND_SAVE        2  /* saved across power cycles (PCR 0-15) */
#define FW_PCR_KIND_DRTM_RESET  3  /* reset allowed at locality 4 */
#define FW_PCR_KIND_AUTH        4  /* takes a policy or authValue (every PCR) */

/* Overwrite a big-endian UINT32 already appended at buf[pos]. Used to
 * back-patch a TPML count with the number of entries actually emitted, so a
 * count/payload mismatch is impossible even if two entries collapse to one. */
/* Back-patch a reserved field, but only where it actually fits. The
 * reservation is dropped silently when the buffer is already full. */
static void FwPatchU32BE(TPM2_Packet* rsp, int pos, UINT32 v)
{
    if (pos < 0 || pos + 4 > rsp->size) {
        rsp->overflow = 1;
        return;
    }
    rsp->buf[pos + 0] = (byte)(v >> 24);
    rsp->buf[pos + 1] = (byte)(v >> 16);
    rsp->buf[pos + 2] = (byte)(v >> 8);
    rsp->buf[pos + 3] = (byte)(v);
}

/* Back-patch the one-byte moreData flag with the same guard. */
static void FwPatchMoreData(TPM2_Packet* rsp, int pos, byte v)
{
    if (pos < 0 || pos + 1 > rsp->size) {
        rsp->overflow = 1;
        return;
    }
    rsp->buf[pos] = v;
}

#ifdef HAVE_ECC
typedef struct FWTPM_ECC_CURVE_INFO {
    UINT16 tpmCurve;
    UINT16 keyBits;
} FWTPM_ECC_CURVE_INFO;

static const FWTPM_ECC_CURVE_INFO gFwEccCurves[] = {
    { TPM_ECC_NIST_P256, 256 },
    { TPM_ECC_NIST_P384, 384 },
#ifdef FWTPM_HAVE_ECC521
    { TPM_ECC_NIST_P521, 521 },
#endif
};

static const FWTPM_ECC_CURVE_INFO* FwGetEccCurveInfo(UINT16 curve)
{
    int i;

    for (i = 0; i < (int)(sizeof(gFwEccCurves) /
            sizeof(gFwEccCurves[0])); i++) {
        if (gFwEccCurves[i].tpmCurve == curve) {
            return &gFwEccCurves[i];
        }
    }
    return NULL;
}

static const ecc_set_type* FwGetEccCurveParams(UINT16 curve)
{
    const FWTPM_ECC_CURVE_INFO* curveInfo;
    int wcCurve;
    int curveIdx;

    curveInfo = FwGetEccCurveInfo(curve);
    if (curveInfo == NULL || curveInfo->keyBits < ECC_MIN_KEY_SZ) {
        return NULL;
    }
    wcCurve = FwGetWcCurveId(curve);
    if (wcCurve < 0) {
        return NULL;
    }
    curveIdx = wc_ecc_get_curve_idx(wcCurve);
    if (curveIdx < 0) {
        return NULL;
    }
    return wc_ecc_get_curve_params(curveIdx);
}
#endif /* HAVE_ECC */

/* Select the numerically lowest handle in handleClass that is at or above
 * property and, after the first selection, greater than previous. The slot
 * tables are intentionally rescanned per result: their configured defaults
 * are small, and this avoids scratch storage proportional to the table sizes. */
/* The permanent handles this implementation answers for, ascending so the
 * paging below walks them in handle order. */
static const UINT32 fwPermanentHandles[] = {
    TPM_RH_OWNER, TPM_RH_NULL, TPM_RS_PW, TPM_RH_LOCKOUT,
    TPM_RH_ENDORSEMENT, TPM_RH_PLATFORM, TPM_RH_PLATFORM_NV
};

static int FwSelectCapabilityHandle(const FWTPM_CTX* ctx, UINT32 handleClass,
    UINT32 property, UINT32 previous, int havePrevious, UINT32* selected)
{
    int idx;
    int slotCount = 0;
    int found = 0;
    int used;
    UINT32 candidate;

    if (handleClass == HR_TRANSIENT) {
        slotCount = FWTPM_MAX_OBJECTS;
    #ifndef FWTPM_NO_HASH_CMDS
        slotCount += FWTPM_MAX_HASH_SEQ;
    #endif
    #ifdef WOLFTPM_MLDSA
        slotCount += FWTPM_MAX_SIGN_SEQ;
    #endif
    }
    else if (handleClass == HR_PERSISTENT) {
        slotCount = FWTPM_MAX_PERSISTENT;
    }
    else if (handleClass == HR_PERMANENT) {
        slotCount = (int)(sizeof(fwPermanentHandles) /
            sizeof(fwPermanentHandles[0]));
    }
    else if (handleClass == HR_PCR) {
        slotCount = IMPLEMENTATION_PCR;
    }
    #ifndef FWTPM_NO_NV
    else if (handleClass == HR_NV_INDEX || handleClass == HR_EXTERNAL_NV) {
        slotCount = FWTPM_MAX_NV_INDICES;
    }
    #endif
    else if (handleClass == HR_HMAC_SESSION) {
        slotCount = FWTPM_MAX_SESSIONS;
    }
#ifndef FWTPM_NO_CONTEXT
    else if (handleClass == HR_POLICY_SESSION) {
        slotCount = ctx->contextLiveCount;
    }
#endif

    for (idx = 0; idx < slotCount; idx++) {
        used = 0;
        candidate = 0;
        if (handleClass == HR_TRANSIENT) {
            if (idx < FWTPM_MAX_OBJECTS) {
                used = ctx->objects[idx].used;
                candidate = ctx->objects[idx].handle;
            }
        #ifndef FWTPM_NO_HASH_CMDS
            else if (idx < FWTPM_MAX_OBJECTS + FWTPM_MAX_HASH_SEQ) {
                used = ctx->hashSeq[idx - FWTPM_MAX_OBJECTS].used;
                candidate = ctx->hashSeq[idx - FWTPM_MAX_OBJECTS].handle;
            }
        #endif
        #ifdef WOLFTPM_MLDSA
            else {
                int seqIdx = idx - FWTPM_MAX_OBJECTS;
            #ifndef FWTPM_NO_HASH_CMDS
                seqIdx -= FWTPM_MAX_HASH_SEQ;
            #endif
                used = ctx->signSeq[seqIdx].used;
                candidate = ctx->signSeq[seqIdx].handle;
            }
        #endif
        }
        else if (handleClass == HR_PERSISTENT) {
            used = ctx->persistent[idx].used;
            candidate = ctx->persistent[idx].handle;
        }
        else if (handleClass == HR_PERMANENT) {
            used = 1;
            candidate = fwPermanentHandles[idx];
        }
        else if (handleClass == HR_PCR) {
            used = 1;
            candidate = (UINT32)(HR_PCR + (UINT32)idx);
        }
    #ifndef FWTPM_NO_NV
        else if (handleClass == HR_NV_INDEX ||
                handleClass == HR_EXTERNAL_NV) {
            used = ctx->nvIndices[idx].inUse;
            candidate = ctx->nvIndices[idx].nvPublic.nvIndex;
        }
    #endif
        else if (handleClass == HR_HMAC_SESSION) {
            used = ctx->sessions[idx].used;
            candidate = ctx->sessions[idx].handle;
        }
    #ifndef FWTPM_NO_CONTEXT
        else if (handleClass == HR_POLICY_SESSION) {
            used = 1;
            candidate = (UINT32)(HR_POLICY_SESSION |
                (ctx->contextLiveHandle[idx] & HR_HANDLE_MASK));
        }
    #endif

        /* TPM_HT_LOADED_SESSION (0x02) covers both HMAC and policy sessions,
         * each under its real 0x02/0x03 prefix so the handle stays directly
         * usable. TPM_HT_SAVED_SESSION (0x03) lists saved sessions of both
         * types; the caller reports them in the HMAC session range. */
        if (used && (handleClass == HR_HMAC_SESSION ||
                (candidate & HR_RANGE_MASK) == handleClass) &&
            candidate >= property &&
            (!havePrevious || candidate > previous) &&
            (!found || candidate < *selected)) {
            *selected = candidate;
            found = 1;
        }
    }

    return found;
}

/* --- TPM2_GetCapability (CC 0x017A) --- */
static TPM_RC FwCmd_GetCapability(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 capability = 0;
    UINT32 property = 0;
    UINT32 propertyCount = 0;
    UINT32 i;
    int paramSzPos;
    int moreDataPos;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 12) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc != 0) {
        return rc;
    }

    capability = FwGetU32(cmd);
    property = FwGetU32(cmd);
    propertyCount = FwGetU32(cmd);

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: GetCapability(cap=0x%x, prop=0x%x, count=%d)\n",
        capability, property, propertyCount);
#endif
#ifdef WOLFTPM_SPDM
    if (capability == TPM_CAP_SPDM_SESSION_INFO && property != 0) {
        return TPM_RC_VALUE;
    }
#endif
    if (capability == TPM_CAP_AUTH_POLICIES &&
            (property & HR_RANGE_MASK) != HR_PERMANENT) {
        return TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
    }
    /* TPM_CAP_PCRS always reports every bank, so property has to be zero
     * (Part 3 Sec.30.2) */
    if (capability == TPM_CAP_PCRS && property != 0) {
        return TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
    }

    paramSzPos = FwRspParamsBegin(rsp, cmdTag);

    /* moreData (TPMI_YES_NO) - default NO; a capability case that truncates its
     * list to propertyCount back-patches this byte to YES via moreDataPos. */
    moreDataPos = rsp->pos;
    TPM2_Packet_AppendU8(rsp, 0); /* NO */

    /* capability */
    TPM2_Packet_AppendU32(rsp, capability);

    switch (capability) {
        case TPM_CAP_ALGS: {
            static const struct {
                UINT16 alg;
                UINT32 attrs;
            } algList[] = {
            #ifndef NO_RSA
                { TPM_ALG_RSA, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_object },
            #endif
    #ifndef NO_SHA
                { TPM_ALG_SHA1, TPMA_ALGORITHM_hash },
    #endif
                { TPM_ALG_SHA256, TPMA_ALGORITHM_hash },
            #ifdef WOLFSSL_SHA384
                { TPM_ALG_SHA384, TPMA_ALGORITHM_hash },
            #endif
            #ifdef WOLFSSL_SHA512
                { TPM_ALG_SHA512, TPMA_ALGORITHM_hash },
            #endif
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
                { TPM_ALG_SHA3_256, TPMA_ALGORITHM_hash },
            #endif
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
                { TPM_ALG_SHA3_384, TPMA_ALGORITHM_hash },
            #endif
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
                { TPM_ALG_SHA3_512, TPMA_ALGORITHM_hash },
            #endif
            #ifdef WOLFSSL_SM3
                { TPM_ALG_SM3_256, TPMA_ALGORITHM_hash },
            #endif
                { TPM_ALG_HMAC, TPMA_ALGORITHM_hash |
                    TPMA_ALGORITHM_signing },
            #ifndef NO_AES
                { TPM_ALG_AES, TPMA_ALGORITHM_symmetric },
            #endif
            #ifdef HAVE_ECC
                { TPM_ALG_ECC, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_object },
            #endif
            #ifndef NO_RSA
                { TPM_ALG_MGF1, TPMA_ALGORITHM_hash |
                    TPMA_ALGORITHM_method },
                { TPM_ALG_RSASSA, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_signing },
                { TPM_ALG_RSAES, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_encrypting },
            #ifdef WC_RSA_PSS
                { TPM_ALG_RSAPSS, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_signing },
            #endif
            #endif
            #ifdef HAVE_ECC
                { TPM_ALG_ECDSA, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_signing },
            #ifndef FWTPM_NO_ECDAA
                { TPM_ALG_ECDAA, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_signing },
            #endif
            #ifndef FWTPM_NO_ECSCHNORR
                { TPM_ALG_ECSCHNORR, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_signing },
            #endif
                { TPM_ALG_ECDH, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_method },
            #endif
            #ifndef NO_RSA
                { TPM_ALG_OAEP, TPMA_ALGORITHM_asymmetric |
                    TPMA_ALGORITHM_encrypting },
            #endif
            #ifndef NO_AES
                { TPM_ALG_CFB, TPMA_ALGORITHM_symmetric |
                    TPMA_ALGORITHM_encrypting },
            #endif
            #if !defined(NO_AES) && !defined(FWTPM_NO_SYM_ENCRYPT)
                { TPM_ALG_CBC, TPMA_ALGORITHM_symmetric |
                    TPMA_ALGORITHM_encrypting },
                { TPM_ALG_ECB, TPMA_ALGORITHM_symmetric |
                    TPMA_ALGORITHM_encrypting },
            #endif
                { TPM_ALG_KEYEDHASH, TPMA_ALGORITHM_hash |
                    TPMA_ALGORITHM_object | TPMA_ALGORITHM_signing |
                    TPMA_ALGORITHM_encrypting },
                { TPM_ALG_XOR, TPMA_ALGORITHM_hash |
                    TPMA_ALGORITHM_symmetric },
            #ifndef NO_AES
                { TPM_ALG_SYMCIPHER, TPMA_ALGORITHM_object },
            #endif
            #ifdef WOLFTPM_V185
                /* v1.85 PQC object types per Part 2 Sec.8.2 Table 35:
                 *   bit 0 asymmetric, bit 3 object,
                 *   bit 8 signing, bit 9 encrypting.
                 * MLKEM is encrypting (encap/decap); MLDSA / Hash-MLDSA are
                 * signing. */
            #ifdef WOLFTPM_MLKEM
                { TPM_ALG_MLKEM,      0x0209 }, /* asymmetric|object|encrypting */
            #endif
            #ifdef WOLFTPM_MLDSA
                { TPM_ALG_MLDSA,      0x0109 }, /* asymmetric|object|signing */
            #endif
            #ifdef WOLFTPM_HASH_MLDSA
                { TPM_ALG_HASH_MLDSA, 0x0109 }, /* asymmetric|object|signing */
            #endif
            #endif
                { TPM_ALG_NULL, 0 },
            };
            int numAlgs = (int)(sizeof(algList) / sizeof(algList[0]));
            int avail = 0;
            int numOut;
            int k, best;
            int emitted = 0, countPos;
            UINT32 lastAlg = 0;
            int haveLast = 0;

            /* Honor the property cursor: count entries at/after the requested
             * start algorithm, then cap to propertyCount. moreData=YES only
             * when entries still remain past this page (spec-correct paging;
             * emitting from index 0 would loop a paging client forever). */
            for (k = 0; k < numAlgs; k++) {
                if ((UINT32)algList[k].alg >= property)
                    avail++;
            }
            numOut = avail;
            if ((UINT32)numOut > propertyCount)
                numOut = (int)propertyCount;
            if (avail > numOut)
                FwPatchMoreData(rsp, moreDataPos, 1); /* more entries remain */

            /* Reserve the count and back-patch it to entries actually emitted. */
            countPos = rsp->pos;
            TPM2_Packet_AppendU32(rsp, (UINT32)numOut);
            /* Emit in ascending algorithm-ID order (the static list is not
             * sorted) via repeated min-selection; n is small. */
            for (i = 0; i < (UINT32)numOut; i++) {
                best = -1;
                for (k = 0; k < numAlgs; k++) {
                    if ((UINT32)algList[k].alg < property)
                        continue;
                    if (haveLast && (UINT32)algList[k].alg <= lastAlg)
                        continue;
                    if (best < 0 || algList[k].alg < algList[best].alg)
                        best = k;
                }
                if (best < 0)
                    break; /* defensive: no further candidates */
                TPM2_Packet_AppendU16(rsp, algList[best].alg);
                TPM2_Packet_AppendU32(rsp, algList[best].attrs);
                lastAlg = algList[best].alg;
                haveLast = 1;
                emitted++;
            }
            FwPatchU32BE(rsp, countPos, (UINT32)emitted);
            break;
        }

        case TPM_CAP_COMMANDS: {
            /* Iterate the single source-of-truth dispatch table instead of
             * a parallel hand-maintained list. */
            int numCmds = FwGetCmdCount();
            int avail = 0;
            int numOut;
            int k, best;
            int emitted = 0, countPos;
            UINT32 cc, bestCc = 0, lastCc = 0;
            int haveLast = 0;

            /* Page in ascending command-code order; sort by full TPM_CC (so
             * vendor commands sort last) and emit a TPMA_CC (FwGetCmdAttrsAt). */
            for (k = 0; k < numCmds; k++) {
                cc = (UINT32)FwGetCmdCcAt(k);
                if (cc >= property)
                    avail++;
            }
            numOut = avail;
            if ((UINT32)numOut > propertyCount)
                numOut = (int)propertyCount;
            if (avail > numOut)
                FwPatchMoreData(rsp, moreDataPos, 1); /* more entries remain */

            /* Reserve the count and back-patch it to entries actually emitted. */
            countPos = rsp->pos;
            TPM2_Packet_AppendU32(rsp, (UINT32)numOut);
            for (i = 0; i < (UINT32)numOut; i++) {
                best = -1;
                for (k = 0; k < numCmds; k++) {
                    cc = (UINT32)FwGetCmdCcAt(k);
                    if (cc < property)
                        continue;
                    if (haveLast && cc <= lastCc)
                        continue;
                    if (best < 0 || cc < bestCc) {
                        best = k;
                        bestCc = cc;
                    }
                }
                if (best < 0)
                    break; /* defensive: no further candidates */
                /* Emit a TPMA_CC, not the bare command code. */
                TPM2_Packet_AppendU32(rsp, FwGetCmdAttrsAt(best));
                lastCc = bestCc;
                haveLast = 1;
                emitted++;
            }
            FwPatchU32BE(rsp, countPos, (UINT32)emitted);
            break;
        }

        case TPM_CAP_TPM_PROPERTIES: {
            const struct {
                UINT32 prop;
                UINT32 val;
            } allProps[] = {
                { TPM_PT_FAMILY_INDICATOR,  0x322E3000 },
                { TPM_PT_LEVEL,             0 },
                { TPM_PT_REVISION,          FWTPM_REVISION },
#ifdef WOLFTPM_V185
                /* v1.85 Part 2 renames PT_FIXED+3 to TPM_PT_ERRATA (base value
                 * 0) and no longer reports a build date at PT_FIXED+3/+4. */
                { TPM_PT_DAY_OF_YEAR,       0 },
                { TPM_PT_YEAR,              0 },
#else
                { TPM_PT_DAY_OF_YEAR,       FWTPM_BUILD_DAY_OF_YEAR },
                { TPM_PT_YEAR,              FWTPM_BUILD_YEAR },
#endif
                { TPM_PT_MANUFACTURER,
                  ((UINT32)'W' << 24) | ((UINT32)'O' << 16) |
                  ((UINT32)'L' << 8)  | (UINT32)'F' },
                { TPM_PT_VENDOR_STRING_1,
                  ((UINT32)'w' << 24) | ((UINT32)'o' << 16) |
                  ((UINT32)'l' << 8)  | (UINT32)'f' },
                { TPM_PT_VENDOR_STRING_2,
                  ((UINT32)'T' << 24) | ((UINT32)'P' << 16) |
                  ((UINT32)'M' << 8)  | (UINT32)0 },
                { TPM_PT_VENDOR_STRING_3,   0 },
                { TPM_PT_VENDOR_STRING_4,   0 },
                { TPM_PT_VENDOR_TPM_TYPE,   0 },
                { TPM_PT_FIRMWARE_VERSION_1, FWTPM_VERSION_MAJOR },
                { TPM_PT_FIRMWARE_VERSION_2, FWTPM_VERSION_MINOR },
                { TPM_PT_INPUT_BUFFER,      FWTPM_MAX_INPUT_BUFFER },
                { TPM_PT_HR_TRANSIENT_MIN,  FWTPM_MAX_OBJECTS },
            #ifndef FWTPM_NO_NV
                { TPM_PT_HR_PERSISTENT_MIN, FWTPM_PERSISTENT_MIN },
            #else
                { TPM_PT_HR_PERSISTENT_MIN, 0 },
            #endif
                { TPM_PT_HR_LOADED_MIN,     FWTPM_MAX_SESSIONS },
                { TPM_PT_ACTIVE_SESSIONS_MAX,
            #ifndef FWTPM_NO_CONTEXT
                  FWTPM_MAX_SESSIONS +
                    sizeof(ctx->contextLive) / sizeof(ctx->contextLive[0])
            #else
                  FWTPM_MAX_SESSIONS
            #endif
                },
                { TPM_PT_PCR_COUNT,         IMPLEMENTATION_PCR },
                { TPM_PT_PCR_SELECT_MIN,    PCR_SELECT_MIN },
                { TPM_PT_CONTEXT_GAP_MAX,   0xFFFF },
            #ifndef FWTPM_NO_NV
                { TPM_PT_NV_COUNTERS_MAX,   FWTPM_MAX_NV_INDICES },
                { TPM_PT_NV_INDEX_MAX,      FWTPM_MAX_NV_DATA },
            #else
                { TPM_PT_NV_COUNTERS_MAX,   0 },
                { TPM_PT_NV_INDEX_MAX,      0 },
            #endif
                /* Object, session, persistent and index slots are separate. */
                { TPM_PT_MEMORY,            0 },
            #if !defined(FWTPM_NO_CLOCK) && !defined(FWTPM_NO_NV)
                { TPM_PT_CLOCK_UPDATE,      FWTPM_CLOCK_UPDATE_MS },
            #else
                { TPM_PT_CLOCK_UPDATE,      0 },
            #endif
            #ifndef FWTPM_NO_CONTEXT
                /* FwWrapContextBlob uses SHA-256 HMAC and AES-256-CFB. */
                { TPM_PT_CONTEXT_HASH,      TPM_ALG_SHA256 },
                { TPM_PT_CONTEXT_SYM,       TPM_ALG_AES },
                { TPM_PT_CONTEXT_SYM_SIZE,  AES_256_KEY_SIZE * 8 },
            #else
                { TPM_PT_CONTEXT_HASH,      TPM_ALG_NULL },
                { TPM_PT_CONTEXT_SYM,       TPM_ALG_NULL },
                { TPM_PT_CONTEXT_SYM_SIZE,  0 },
            #endif
                { TPM_PT_ORDERLY_COUNT,     FWTPM_ORDERLY_COUNT },
                { TPM_PT_MAX_COMMAND_SIZE,  FWTPM_MAX_COMMAND_SIZE },
                { TPM_PT_MAX_RESPONSE_SIZE, FWTPM_MAX_COMMAND_SIZE },
            #if defined(WOLFSSL_SHA512) || (defined(WOLFSSL_SHA3) && \
                !defined(WOLFSSL_NOSHA3_512))
                { TPM_PT_MAX_DIGEST,        TPM_SHA512_DIGEST_SIZE },
            #elif defined(WOLFSSL_SHA384) || (defined(WOLFSSL_SHA3) && \
                !defined(WOLFSSL_NOSHA3_384))
                { TPM_PT_MAX_DIGEST,        TPM_SHA384_DIGEST_SIZE },
            #else
                { TPM_PT_MAX_DIGEST,        TPM_SHA256_DIGEST_SIZE },
            #endif
            #ifndef FWTPM_NO_CONTEXT
                /* Include the TPMS_CONTEXT metadata and size field. The
                 * response buffer also bounds any saved sequence context. */
                { TPM_PT_MAX_OBJECT_CONTEXT,
                    MAX_CONTEXT_SIZE + 18 < FWTPM_MAX_COMMAND_SIZE -
                        TPM2_HEADER_SIZE ? MAX_CONTEXT_SIZE + 18 :
                        FWTPM_MAX_COMMAND_SIZE - TPM2_HEADER_SIZE },
                { TPM_PT_MAX_SESSION_CONTEXT,
                    18 + 8 + AES_BLOCK_SIZE + sizeof(FWTPM_Session) +
                        WC_SHA256_DIGEST_SIZE },
            #else
                { TPM_PT_MAX_OBJECT_CONTEXT, 0 },
                { TPM_PT_MAX_SESSION_CONTEXT, 0 },
            #endif
                /* fwTPM does not claim a platform-specific profile. */
                { TPM_PT_PS_FAMILY_INDICATOR, 0 },
                { TPM_PT_PS_LEVEL,          0 },
                { TPM_PT_PS_REVISION,       0 },
                { TPM_PT_PS_DAY_OF_YEAR,    0 },
                { TPM_PT_PS_YEAR,           0 },
            #ifndef FWTPM_NO_ECDAA
                { TPM_PT_SPLIT_MAX,         FWTPM_SPLIT_MAX },
            #else
                { TPM_PT_SPLIT_MAX,         0 },
            #endif
                { TPM_PT_TOTAL_COMMANDS,    0 }, /* patched to FwGetCmdCount() at emission */
                { TPM_PT_LIBRARY_COMMANDS, 0 }, /* patched at emission */
                { TPM_PT_VENDOR_COMMANDS,  0 }, /* patched at emission */
            #ifndef FWTPM_NO_NV
                { TPM_PT_NV_BUFFER_MAX,     MAX_NV_BUFFER_SIZE },
            #else
                { TPM_PT_NV_BUFFER_MAX,     0 },
            #endif
                /* TPMA_MODES (TPM_PT_MODES): bit 0 = FIPS_140_2 (spec
                 * v1.38+), bit 1 = FIPS_140_3 (spec v1.83+). Mirror the
                 * underlying wolfCrypt module's FIPS status so callers
                 * (tpm2-tools, examples/wrap/caps) see the same level
                 * the crypto provider is validated at. wolfCrypt FIPS
                 * v6.x targets 140-3; earlier HAVE_FIPS revisions are
                 * 140-2. Non-FIPS builds leave both bits clear. */
                { TPM_PT_MODES,
            #if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
                (HAVE_FIPS_VERSION >= 6)
                    TPMA_MODES_FIPS_140_3
            #elif defined(HAVE_FIPS)
                    TPMA_MODES_FIPS_140_2
            #else
                    0
            #endif
                },
                { TPM_PT_MAX_CAP_BUFFER,    MAX_CAP_BUFFER },
            #ifdef WOLFTPM_V185
                /* v1.85 Part 2 Sec.8.13 TPMA_ML_PARAMETER_SET: bits 0-5 for
                 * MLKEM-512/768/1024 and MLDSA-44/65/87. Each bit is gated
                 * on the wolfCrypt build symbol that supplies that parameter
                 * set so the capability response reports actual support
                 * (not build intent). The extMu bit (6) is intentionally
                 * omitted: SignDigest / VerifyDigestSignature with
                 * allowExternalMu=YES return TPM_RC_SCHEME (no μ-direct
                 * sign API in wolfCrypt yet), so per Part 2 Sec.12.2.3.6 the
                 * bit MUST NOT advertise capability the implementation
                 * cannot deliver. Re-add once ext-μ sign is implemented. */
                /* The PT_FIXED entries below MUST stay in monotonic
                 * property-tag order. The lookup loop in this handler
                 * scans left-to-right and stops at the first
                 * `prop >= property` — out-of-order entries make
                 * direct queries (e.g. for FIRMWARE_SVN) return the
                 * wrong property. PT_FIXED+47/+48/+49 = 0x12F/0x130/
                 * 0x131. */
                { TPM_PT_FIRMWARE_SVN,      0 }, /* PT_FIXED+47 = 0x12F */
                { TPM_PT_FIRMWARE_MAX_SVN,  0 }, /* PT_FIXED+48 = 0x130 */
                { TPM_PT_ML_PARAMETER_SETS,      /* PT_FIXED+49 = 0x131 */
                  /* Gate each bit on wolfTPM family support and per-set
                   * wolfCrypt availability so subset builds advertise only
                   * what is actually supported. */
            #if defined(WOLFTPM_MLKEM) && \
                (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER512)) && \
                !defined(FWTPM_NO_MLKEM_512)
                  TPMA_ML_PARAMETER_SET_mlKem_512  |
            #endif
            #if defined(WOLFTPM_MLKEM) && \
                (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER768)) && \
                !defined(FWTPM_NO_MLKEM_768)
                  TPMA_ML_PARAMETER_SET_mlKem_768  |
            #endif
            #if defined(WOLFTPM_MLKEM) && \
                (defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_KYBER1024)) && \
                !defined(FWTPM_NO_MLKEM_1024)
                  TPMA_ML_PARAMETER_SET_mlKem_1024 |
            #endif
            #if defined(WOLFTPM_MLDSA) && defined(WOLFSSL_HAVE_MLDSA) && \
                !defined(WOLFSSL_NO_ML_DSA_44)
                  TPMA_ML_PARAMETER_SET_mlDsa_44   |
            #endif
            #if defined(WOLFTPM_MLDSA) && defined(WOLFSSL_HAVE_MLDSA) && \
                !defined(WOLFSSL_NO_ML_DSA_65)
                  TPMA_ML_PARAMETER_SET_mlDsa_65   |
            #endif
            #if defined(WOLFTPM_MLDSA) && defined(WOLFSSL_HAVE_MLDSA) && \
                !defined(WOLFSSL_NO_ML_DSA_87)
                  TPMA_ML_PARAMETER_SET_mlDsa_87   |
            #endif
                  0 },
            #endif
                { TPM_PT_PERMANENT,         0 }, /* patched at emission */
                { TPM_PT_STARTUP_CLEAR,     0 }, /* patched at emission */
                { TPM_PT_HR_NV_INDEX,       0 },
                { TPM_PT_HR_LOADED,         0 },
                { TPM_PT_HR_LOADED_AVAIL,   0 },
                { TPM_PT_HR_ACTIVE,         0 },
                { TPM_PT_HR_ACTIVE_AVAIL,   0 },
                { TPM_PT_HR_TRANSIENT_AVAIL, 0 },
                { TPM_PT_HR_PERSISTENT,     0 },
                { TPM_PT_HR_PERSISTENT_AVAIL, 0 },
                { TPM_PT_NV_COUNTERS,       0 },
                { TPM_PT_NV_COUNTERS_AVAIL,  0 },
            #ifndef FWTPM_NO_DA
                { TPM_PT_LOCKOUT_COUNTER,   0 }, /* patched: daFailedTries */
                { TPM_PT_MAX_AUTH_FAIL,     0 }, /* patched: daMaxTries */
                { TPM_PT_LOCKOUT_INTERVAL,  0 }, /* patched: daRecoveryTime */
                { TPM_PT_LOCKOUT_RECOVERY,  0 }, /* patched: daLockoutRecovery */
            #endif
                { TPM_PT_NV_WRITE_RECOVERY, 0 },
            #ifndef FWTPM_NO_AUDIT
                { TPM_PT_AUDIT_COUNTER_0,   0 }, /* patched: auditCounter high */
                { TPM_PT_AUDIT_COUNTER_1,   0 }, /* patched: auditCounter low */
            #endif
            };
            int totalProps = (int)(sizeof(allProps) / sizeof(allProps[0]));
            int startIdx = 0;
            int avail = 0;
            int numOut;
            UINT32 propertyGroup = property / (UINT32)PT_GROUP;
            UINT32 vendorCmdCount = 0;
            UINT32 loadedSessions = 0, activeSessions;
            UINT32 activeMax = FWTPM_MAX_SESSIONS;
            UINT32 transientCount = 0, persistentCount = 0;
            UINT32 persistentMax = 0, nvIndexCount = 0;
            UINT32 nvIndexMax = 0, nvCounterCount = 0;
            int cmdIdx;

            for (cmdIdx = 0; cmdIdx < FWTPM_MAX_SESSIONS; cmdIdx++) {
                if (ctx->sessions[cmdIdx].used) {
                    loadedSessions++;
                }
            }
            activeSessions = loadedSessions;
        #ifndef FWTPM_NO_CONTEXT
            activeSessions += (UINT32)ctx->contextLiveCount;
            activeMax += sizeof(ctx->contextLive) / sizeof(ctx->contextLive[0]);
        #endif
            for (cmdIdx = 0; cmdIdx < FWTPM_MAX_OBJECTS; cmdIdx++) {
                if (ctx->objects[cmdIdx].used) {
                    transientCount++;
                }
            }
        #ifndef FWTPM_NO_NV
            persistentMax = FWTPM_MAX_PERSISTENT;
            nvIndexMax = FWTPM_MAX_NV_INDICES;
            for (cmdIdx = 0; cmdIdx < FWTPM_MAX_PERSISTENT; cmdIdx++) {
                if (ctx->persistent[cmdIdx].used) {
                    persistentCount++;
                }
            }
            for (cmdIdx = 0; cmdIdx < FWTPM_MAX_NV_INDICES; cmdIdx++) {
                if (ctx->nvIndices[cmdIdx].inUse) {
                    nvIndexCount++;
                    if (((ctx->nvIndices[cmdIdx].nvPublic.attributes &
                            TPMA_NV_TPM_NT) >> 4) == TPM_NT_COUNTER) {
                        nvCounterCount++;
                    }
                }
            }
        #endif
            for (cmdIdx = 0; cmdIdx < FwGetCmdCount(); cmdIdx++) {
                if ((FwGetCmdCcAt(cmdIdx) & (UINT32)CC_VEND) != 0) {
                    vendorCmdCount++;
                }
            }

            for (startIdx = 0; startIdx < totalProps; startIdx++) {
                if (allProps[startIdx].prop >= property &&
                        allProps[startIdx].prop / (UINT32)PT_GROUP ==
                            propertyGroup) {
                    break;
                }
            }
            while (startIdx + avail < totalProps &&
                    allProps[startIdx + avail].prop / (UINT32)PT_GROUP ==
                        propertyGroup) {
                avail++;
            }
            numOut = avail;
            if ((UINT32)numOut > propertyCount)
                numOut = (int)propertyCount;

            if (numOut < avail)
                FwPatchMoreData(rsp, moreDataPos, 1); /* YES */

            TPM2_Packet_AppendU32(rsp, (UINT32)numOut);
            for (i = 0; i < (UINT32)numOut; i++) {
                UINT32 prop = allProps[startIdx + i].prop;
                UINT32 val  = allProps[startIdx + i].val;
                if (prop == TPM_PT_TOTAL_COMMANDS)
                    val = (UINT32)FwGetCmdCount();
                else if (prop == TPM_PT_LIBRARY_COMMANDS)
                    val = (UINT32)FwGetCmdCount() - vendorCmdCount;
                else if (prop == TPM_PT_VENDOR_COMMANDS)
                    val = vendorCmdCount;
                else if (prop == TPM_PT_HR_NV_INDEX)
                    val = nvIndexCount;
                else if (prop == TPM_PT_HR_LOADED)
                    val = loadedSessions;
                else if (prop == TPM_PT_HR_LOADED_AVAIL)
                    val = FWTPM_MAX_SESSIONS - loadedSessions;
                else if (prop == TPM_PT_HR_ACTIVE)
                    val = activeSessions;
                else if (prop == TPM_PT_HR_ACTIVE_AVAIL)
                    val = activeMax - activeSessions;
                else if (prop == TPM_PT_HR_TRANSIENT_AVAIL)
                    val = FWTPM_MAX_OBJECTS - transientCount;
                else if (prop == TPM_PT_HR_PERSISTENT)
                    val = persistentCount;
                else if (prop == TPM_PT_HR_PERSISTENT_AVAIL) {
                    /* Objects of any type that still fit */
                    val = persistentMax - persistentCount;
                    if (val > FwPrivKeyPoolAvail(ctx) / FWTPM_MAX_PRIVKEY_DER)
                        val = FwPrivKeyPoolAvail(ctx) / FWTPM_MAX_PRIVKEY_DER;
                }
                else if (prop == TPM_PT_NV_COUNTERS)
                    val = nvCounterCount;
                else if (prop == TPM_PT_NV_COUNTERS_AVAIL) {
                    val = nvIndexMax - nvIndexCount;
                #ifndef FWTPM_NO_NV
                    if (val > FwNvDataPoolAvail(ctx) / 8)
                        val = FwNvDataPoolAvail(ctx) / 8;
                #endif
                }
                else if (prop == TPM_PT_PERMANENT) {
                    val = 0;
                    if (ctx->ownerAuth.size > 0)
                        val |= TPMA_PERMANENT_ownerAuthSet;
                    if (ctx->endorsementAuth.size > 0)
                        val |= TPMA_PERMANENT_endorsementAuthSet;
                    if (ctx->lockoutAuth.size > 0)
                        val |= TPMA_PERMANENT_lockoutAuthSet;
                    if (ctx->disableClear)
                        val |= TPMA_PERMANENT_disableClear;
                #ifndef FWTPM_NO_DA
                    if (ctx->daFailedTries >= ctx->daMaxTries)
                        val |= TPMA_PERMANENT_inLockout;
                #endif
                }
                else if (prop == TPM_PT_STARTUP_CLEAR) {
                    /* TPMA_STARTUP_CLEAR enable bits are the inverse of the
                     * disabled flags. The orderly bit is left clear: it
                     * requires shutdown/startup provenance the DA orderly
                     * flag does not track. */
                    val = 0;
                    if (!ctx->phDisabled)
                        val |= TPMA_STARTUP_CLEAR_phEnable;
                    if (!ctx->shDisabled)
                        val |= TPMA_STARTUP_CLEAR_shEnable;
                    if (!ctx->ehDisabled)
                        val |= TPMA_STARTUP_CLEAR_ehEnable;
                    if (!ctx->phNvDisabled)
                        val |= TPMA_STARTUP_CLEAR_phEnableNV;
#ifndef FWTPM_NO_READONLY
                    /* readOnly is stored positively, not inverted */
                    if (ctx->readOnly)
                        val |= TPMA_STARTUP_CLEAR_readOnly;
#endif
                }
            #ifndef FWTPM_NO_DA
                else if (prop == TPM_PT_LOCKOUT_COUNTER)
                    val = ctx->daFailedTries;
                else if (prop == TPM_PT_MAX_AUTH_FAIL)
                    val = ctx->daMaxTries;
                else if (prop == TPM_PT_LOCKOUT_INTERVAL)
                    val = ctx->daRecoveryTime;
                else if (prop == TPM_PT_LOCKOUT_RECOVERY)
                    val = ctx->daLockoutRecovery;
            #endif
            #ifndef FWTPM_NO_AUDIT
                else if (prop == TPM_PT_AUDIT_COUNTER_0)
                    val = (UINT32)(ctx->auditCounter >> 32);
                else if (prop == TPM_PT_AUDIT_COUNTER_1)
                    val = (UINT32)ctx->auditCounter;
            #endif
                TPM2_Packet_AppendU32(rsp, prop);
                TPM2_Packet_AppendU32(rsp, val);
            }
            break;
        }

        case TPM_CAP_PCR_PROPERTIES: {
            /* Emit a TPML_TAGGED_PCR_PROPERTY from the per-PCR locality table so
             * this report matches the reset/extend enforcement above (kind =
             * FW_PCR_KIND_*). */
            static const struct { UINT32 tag; byte kind; byte loc; } pcrProps[] = {
                { TPM_PT_PCR_SAVE,       FW_PCR_KIND_SAVE,       0 },
                { TPM_PT_PCR_EXTEND_L0,  FW_PCR_KIND_EXTEND,     0 },
                { TPM_PT_PCR_RESET_L0,   FW_PCR_KIND_RESET,      0 },
                { TPM_PT_PCR_EXTEND_L1,  FW_PCR_KIND_EXTEND,     1 },
                { TPM_PT_PCR_RESET_L1,   FW_PCR_KIND_RESET,      1 },
                { TPM_PT_PCR_EXTEND_L2,  FW_PCR_KIND_EXTEND,     2 },
                { TPM_PT_PCR_RESET_L2,   FW_PCR_KIND_RESET,      2 },
                { TPM_PT_PCR_EXTEND_L3,  FW_PCR_KIND_EXTEND,     3 },
                { TPM_PT_PCR_RESET_L3,   FW_PCR_KIND_RESET,      3 },
                { TPM_PT_PCR_EXTEND_L4,  FW_PCR_KIND_EXTEND,     4 },
                { TPM_PT_PCR_RESET_L4,   FW_PCR_KIND_RESET,      4 },
                { TPM_PT_PCR_DRTM_RESET, FW_PCR_KIND_DRTM_RESET, 4 },
                { TPM_PT_PCR_POLICY,     FW_PCR_KIND_AUTH,       0 },
                { TPM_PT_PCR_AUTH,       FW_PCR_KIND_AUTH,       0 }
            };
            int totalProps = (int)(sizeof(pcrProps) / sizeof(pcrProps[0]));
            int startIdx = 0;
            int numOut, p, set;
            UINT32 ii;
            UINT32 tag;
            byte kind, loc;
            byte sel[PCR_SELECT_MAX];

            for (startIdx = 0; startIdx < totalProps; startIdx++) {
                if (pcrProps[startIdx].tag >= property)
                    break;
            }
            numOut = totalProps - startIdx;
            if (numOut < 0)
                numOut = 0;
            if ((UINT32)numOut > propertyCount)
                numOut = (int)propertyCount;

            /* Truncated (start offset or propertyCount cap): flag moreData=YES. */
            if (startIdx + numOut < totalProps)
                FwPatchMoreData(rsp, moreDataPos, 1); /* YES */

            TPM2_Packet_AppendU32(rsp, (UINT32)numOut);
            for (ii = 0; ii < (UINT32)numOut; ii++) {
                tag  = pcrProps[startIdx + ii].tag;
                kind = pcrProps[startIdx + ii].kind;
                loc  = pcrProps[startIdx + ii].loc;
                XMEMSET(sel, 0, sizeof(sel));
                for (p = 0; p < IMPLEMENTATION_PCR; p++) {
                    if (kind == FW_PCR_KIND_SAVE)
                        set = (p < FWTPM_PCR_SAVE_COUNT);
                    else if (kind == FW_PCR_KIND_DRTM_RESET)
                        set = FwPcrLocalityAllowed(p, WOLFTPM_LOCALITY_MAX, 1);
                    else if (kind == FW_PCR_KIND_AUTH)
                        set = 1;
                    else
                        set = FwPcrLocalityAllowed(p, (int)loc, (int)kind);
                    if (set)
                        sel[p / 8] |= (byte)(1u << (p % 8));
                }
                TPM2_Packet_AppendU32(rsp, tag);
                TPM2_Packet_AppendU8(rsp, PCR_SELECT_MAX);
                for (p = 0; p < PCR_SELECT_MAX; p++)
                    TPM2_Packet_AppendU8(rsp, sel[p]);
            }
            break;
        }

        case TPM_CAP_PCRS: {
            UINT16 pcrBankAlg[FWTPM_PCR_BANKS];
            int b, pIdx;

            pcrBankAlg[FWTPM_PCR_BANK_SHA256] = TPM_ALG_SHA256;
        #ifdef WOLFSSL_SHA384
            pcrBankAlg[FWTPM_PCR_BANK_SHA384] = TPM_ALG_SHA384;
        #endif
        #ifndef NO_SHA
            pcrBankAlg[FWTPM_PCR_BANK_SHA1] = TPM_ALG_SHA1;
        #endif

            TPM2_Packet_AppendU32(rsp, FWTPM_PCR_BANKS);
            for (b = 0; b < FWTPM_PCR_BANKS; b++) {
                TPM2_Packet_AppendU16(rsp, pcrBankAlg[b]);
                TPM2_Packet_AppendU8(rsp, PCR_SELECT_MAX);
                for (pIdx = 0; pIdx < PCR_SELECT_MAX; pIdx++) {
                    TPM2_Packet_AppendU8(rsp,
                        FwPcrAllocatedMask(ctx, b, pIdx));
                }
            }
            break;
        }

        case TPM_CAP_HANDLES: {
            UINT32 handleClass = property & HR_RANGE_MASK;
            UINT32 selected = 0;
            UINT32 previous = 0;
            int countPos = rsp->pos;
            int emitted = 0;
            int havePrevious = 0;

            TPM2_Packet_AppendU32(rsp, 0); /* back-patched below */
            while ((UINT32)emitted < propertyCount &&
                   FwSelectCapabilityHandle(ctx, handleClass, property,
                       previous, havePrevious, &selected)) {
                TPM2_Packet_AppendU32(rsp,
                    (handleClass == HR_POLICY_SESSION) ? (UINT32)(
                        HR_HMAC_SESSION | (selected & HR_HANDLE_MASK)) :
                        selected);
                previous = selected;
                havePrevious = 1;
                emitted++;
            }
            FwPatchU32BE(rsp, countPos, (UINT32)emitted);

            /* If selection exhausted the table before reaching the requested
             * count, it already proved there is no next page. */
            if ((UINT32)emitted == propertyCount &&
                    FwSelectCapabilityHandle(ctx, handleClass, property,
                        previous, havePrevious, &selected)) {
                FwPatchMoreData(rsp, moreDataPos, 1);
            }
            break;
        }
        case TPM_CAP_ECC_CURVES: {
        #ifdef HAVE_ECC
            UINT32 count = 0;
            int countPos = rsp->pos;

            TPM2_Packet_AppendU32(rsp, 0); /* back-patched below */
            for (i = 0; i < (UINT32)(sizeof(gFwEccCurves) /
                    sizeof(gFwEccCurves[0])); i++) {
                if ((UINT32)gFwEccCurves[i].tpmCurve >= property &&
                    FwGetEccCurveParams(gFwEccCurves[i].tpmCurve) != NULL) {
                    if (count < propertyCount) {
                        TPM2_Packet_AppendU16(rsp,
                            gFwEccCurves[i].tpmCurve);
                        count++;
                    }
                    else {
                        FwPatchMoreData(rsp, moreDataPos, 1);
                        break;
                    }
                }
            }
            FwPatchU32BE(rsp, countPos, count);
        #else
            TPM2_Packet_AppendU32(rsp, 0);
        #endif
            break;
        }
        case TPM_CAP_PP_COMMANDS:
            TPM2_Packet_AppendU32(rsp, 0);
            break;
        case TPM_CAP_AUDIT_COMMANDS: {
        #ifndef FWTPM_NO_AUDIT
            UINT32 count = 0;
            int countPos = rsp->pos;
            TPM_CC cc;

            TPM2_Packet_AppendU32(rsp, 0); /* back-patched below */
            for (cc = (property < TPM_CC_FIRST) ?
                    (TPM_CC)TPM_CC_FIRST : property;
                    cc <= TPM_CC_LAST; cc++) {
                if (FwAuditIsSet(ctx, cc) && FwCommandIsImplemented(cc)) {
                    if (count < propertyCount) {
                        TPM2_Packet_AppendU32(rsp, cc);
                        count++;
                    }
                    else {
                        FwPatchMoreData(rsp, moreDataPos, 1);
                        break;
                    }
                }
            }
            FwPatchU32BE(rsp, countPos, count);
        #else
            TPM2_Packet_AppendU32(rsp, 0);
        #endif
            break;
        }

        /* TPML_TAGGED_POLICY: the hierarchy policies in handle order. One
         * that is not set is reported as TPM_ALG_NULL with no digest. */
        case TPM_CAP_AUTH_POLICIES: {
            static const UINT32 policyHandles[] = {
                TPM_RH_OWNER, TPM_RH_LOCKOUT, TPM_RH_ENDORSEMENT,
                TPM_RH_PLATFORM
            };
            TPM2B_DIGEST* pol;
            TPMI_ALG_HASH polAlg;
            int countPos = rsp->pos;
            UINT32 emitted = 0;
            int h;

            TPM2_Packet_AppendU32(rsp, 0); /* back-patched below */
            for (h = 0; h < (int)(sizeof(policyHandles) /
                    sizeof(policyHandles[0])); h++) {
                if (policyHandles[h] < property) {
                    continue;
                }
                if (emitted >= propertyCount) {
                    FwPatchMoreData(rsp, moreDataPos, 1);
                    break;
                }
                if (policyHandles[h] == TPM_RH_OWNER) {
                    pol = &ctx->ownerPolicy;
                    polAlg = ctx->ownerPolicyAlg;
                }
                else if (policyHandles[h] == TPM_RH_LOCKOUT) {
                    pol = &ctx->lockoutPolicy;
                    polAlg = ctx->lockoutPolicyAlg;
                }
                else if (policyHandles[h] == TPM_RH_ENDORSEMENT) {
                    pol = &ctx->endorsementPolicy;
                    polAlg = ctx->endorsementPolicyAlg;
                }
                else {
                    pol = &ctx->platformPolicy;
                    polAlg = ctx->platformPolicyAlg;
                }
                TPM2_Packet_AppendU32(rsp, policyHandles[h]);
                if (pol->size == 0) {
                    TPM2_Packet_AppendU16(rsp, TPM_ALG_NULL);
                }
                else {
                    TPM2_Packet_AppendU16(rsp, polAlg);
                    TPM2_Packet_AppendBytes(rsp, pol->buffer, pol->size);
                }
                emitted++;
            }
            FwPatchU32BE(rsp, countPos, emitted);
            break;
        }

        /* Settable feature configuration written by TPM2_SetCapability.
         * TPML_TAGGED_CONFIG: count then configuration/enable/lock triples,
         * starting at the requested TPM_PT_CONFIG and capped by
         * propertyCount. */
        case TPM_CAP_CONFIGS: {
            UINT32 first = property;
            UINT32 avail = 0;
            UINT32 emit = 0;
            UINT32 ci;

            if (first < (UINT32)FWTPM_CONFIG_COUNT) {
                avail = (UINT32)FWTPM_CONFIG_COUNT - first;
            }
            emit = (propertyCount < avail) ? propertyCount : avail;
            TPM2_Packet_AppendU32(rsp, emit);
            for (ci = 0; ci < emit; ci++) {
                TPM2_Packet_AppendU32(rsp, first + ci);
                TPM2_Packet_AppendU8(rsp, ctx->configEnable[first + ci]);
                TPM2_Packet_AppendU8(rsp, ctx->configLock[first + ci]);
            }
            if (emit < avail) {
                FwPatchMoreData(rsp, moreDataPos, 1);
            }
            break;
        }

    #ifdef WOLFTPM_SPDM
        case TPM_CAP_SPDM_SESSION_INFO: {
            TPM2B_NAME reqKeyName;
            TPM2B_NAME tpmKeyName;
            /* A session entry exists only when this command came over SPDM. */
            int haveSession = FwSpdmSessionNames(ctx, &reqKeyName, &tpmKeyName);
            if (haveSession && propertyCount > 0) {
                TPM2_Packet_AppendU32(rsp, 1);
                TPM2_Packet_AppendU16(rsp, reqKeyName.size);
                TPM2_Packet_AppendBytes(rsp, reqKeyName.name, reqKeyName.size);
                TPM2_Packet_AppendU16(rsp, tpmKeyName.size);
                TPM2_Packet_AppendBytes(rsp, tpmKeyName.name, tpmKeyName.size);
            }
            else {
                TPM2_Packet_AppendU32(rsp, 0);
                /* Entry exists but was not returned (propertyCount 0): the
                 * TPM must report moreData=YES per Part 3 GetCapability. */
                if (haveSession)
                    FwPatchMoreData(rsp, moreDataPos, 1);
            }
            break;
        }
    #endif /* WOLFTPM_SPDM */

        default:
            /* A TPM_CAP with nothing to report here is an empty list; a
             * value outside TPM_CAP does not unmarshal (Part 2 Sec.6.12)
             * and there are no vendor properties. */
            if (capability > TPM_CAP_LAST) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
            }
            TPM2_Packet_AppendU32(rsp, 0);
            break;
    }

    FwRspParamsEnd(rsp, paramSzPos);
    return rc;
}

/* --- TPM2_TestParms (CC 0x018A) --- */
/* Validates that the given algorithm parameters are supported.
 * No auth, no output params. */
/* Validate a hash selector carried inside a scheme's details union. */
static TPM_RC FwTestHashAlg(UINT16 hashAlg)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    if (wc_HashGetDigestSize(FwGetWcHashType(hashAlg)) <= 0) {
        rc = TPM_RC_HASH;
    }
    return rc;
}

/* Validate a TPMT_SYM_DEF(_OBJECT). TPM_ALG_NULL means no symmetric alg. */
static TPM_RC FwTestSymDef(const TPMT_SYM_DEF* sym)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    if (sym->algorithm == TPM_ALG_NULL) {
        rc = TPM_RC_SUCCESS;
    }
#ifndef NO_AES
    else if (sym->algorithm == TPM_ALG_AES) {
        UINT16 mode = sym->mode.sym;
        if (sym->keyBits.aes != 128 && sym->keyBits.aes != 192 &&
                sym->keyBits.aes != 256) {
            rc = TPM_RC_KEY_SIZE;
        }
        else if (mode != TPM_ALG_CFB && mode != TPM_ALG_CBC &&
                mode != TPM_ALG_CTR && mode != TPM_ALG_OFB &&
                mode != TPM_ALG_ECB) {
            rc = TPM_RC_MODE;
        }
    }
#endif
    else {
        rc = TPM_RC_SYMMETRIC;
    }
    return rc;
}

#ifndef NO_RSA
/* Validate a TPMT_RSA_SCHEME selector and its hash, when it carries one. */
static TPM_RC FwTestRsaScheme(const TPMT_RSA_SCHEME* scheme)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 alg = scheme->scheme;

    if (alg == TPM_ALG_NULL || alg == TPM_ALG_RSAES) {
        rc = TPM_RC_SUCCESS;
    }
    else if (alg == TPM_ALG_RSASSA ||
        #ifdef WC_RSA_PSS
            alg == TPM_ALG_RSAPSS ||
        #endif
            alg == TPM_ALG_OAEP) {
        rc = FwTestHashAlg(scheme->details.anySig.hashAlg);
        if (rc == 0 && alg != TPM_ALG_RSASSA &&
                FwGetMgfType(scheme->details.anySig.hashAlg) == WC_MGF1NONE) {
            rc = TPM_RC_SCHEME;
        }
    }
    else {
        rc = TPM_RC_SCHEME;
    }
    return rc;
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
/* Validate a TPMT_ECC_SCHEME selector and its hash. */
static TPM_RC FwTestEccScheme(const TPMT_ECC_SCHEME* scheme)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 alg = scheme->scheme;

    if (alg == TPM_ALG_NULL) {
        rc = TPM_RC_SUCCESS;
    }
    else if (alg == TPM_ALG_ECDSA || alg == TPM_ALG_ECDH ||
            alg == TPM_ALG_ECDAA || alg == TPM_ALG_ECSCHNORR) {
        rc = FwTestHashAlg(scheme->details.any.hashAlg);
    }
    else {
        rc = TPM_RC_SCHEME;
    }
    return rc;
}

/* Validate a TPMT_KDF_SCHEME selector and its hash. */
static TPM_RC FwTestKdfScheme(const TPMT_KDF_SCHEME* kdf)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 alg = kdf->scheme;

    if (alg == TPM_ALG_NULL) {
        rc = TPM_RC_SUCCESS;
    }
    /* HKDF is the KDF an ECC DHKEM object carries, per RFC 9180 Sec.4.1 */
    else if (alg == TPM_ALG_KDF1_SP800_56A || alg == TPM_ALG_KDF2 ||
            alg == TPM_ALG_KDF1_SP800_108 || alg == TPM_ALG_HKDF) {
        rc = FwTestHashAlg(kdf->details.any.hashAlg);
    }
    else {
        rc = TPM_RC_KDF;
    }
    return rc;
}
#endif /* HAVE_ECC */

/* Reject an RSA key size or ECC curve this build cannot generate, and an RSA
 * exponent that is even or below 3. TPMI_RSA_KEY_BITS has no default encoding
 * and must describe a size the public and private buffers can hold. */
static TPM_RC FwTestKeyParms(UINT16 type, const TPMU_PUBLIC_PARMS* params)
{
#ifndef NO_RSA
    if (type == TPM_ALG_RSA) {
        UINT16 keyBits = params->rsaDetail.keyBits;
        UINT32 exponent = params->rsaDetail.exponent;
        if (keyBits > MAX_RSA_KEY_BITS ||
                (keyBits != 1024 && keyBits != 2048 &&
                 keyBits != 3072 && keyBits != 4096)) {
            return TPM_RC_VALUE;
        }
        /* exponent 0 selects the default; anything else must be odd > 2. */
        if (exponent != 0 && (exponent < 3 || (exponent & 1) == 0)) {
            return TPM_RC_VALUE;
        }
    }
#endif
#ifdef HAVE_ECC
    if (type == TPM_ALG_ECC &&
            FwGetWcCurveId(params->eccDetail.curveID) < 0) {
        return TPM_RC_CURVE;
    }
#endif
    (void)type;
    (void)params;
    return TPM_RC_SUCCESS;
}

/* Check an object creation template (inPublic, parameter 2). A decrypt-capable
 * RSA key also needs an MGF1 for its nameAlg, which encrypts seeds for its
 * children, imports and salted sessions with RSA-OAEP. */
static TPM_RC FwTestCreateParms(const TPMT_PUBLIC* pub)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    /* The symmetric definition unmarshals before the key size or curve */
    if (pub->nameAlg == TPM_ALG_NULL) {
        rc = TPM_RC_HASH;
    }
    else if (pub->type == TPM_ALG_RSA) {
        rc = FwTestSymDef(&pub->parameters.rsaDetail.symmetric);
    }
    else if (pub->type == TPM_ALG_ECC) {
        rc = FwTestSymDef(&pub->parameters.eccDetail.symmetric);
    }
    if (rc == 0) {
        rc = FwTestKeyParms(pub->type, &pub->parameters);
    }
#ifndef NO_RSA
    if (rc == 0 && pub->type == TPM_ALG_RSA &&
            (pub->objectAttributes & TPMA_OBJECT_decrypt) != 0 &&
            FwGetMgfType(pub->nameAlg) == WC_MGF1NONE) {
        rc = TPM_RC_HASH;
    }
#endif
    if (rc != 0) {
        rc |= TPM_RC_P | TPM_RC_2;
    }
    return rc;
}

/* Validate the TPMU_PUBLIC_PARMS body of a TPMT_PUBLIC_PARMS. The type
 * selector has already been consumed from the command packet. */
static TPM_RC FwTestPublicParms(TPM2_Packet* cmd, UINT16 algType)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMU_PUBLIC_PARMS params;
    TPMT_SYM_DEF symDef;

    XMEMSET(&params, 0, sizeof(params));
    TPM2_Packet_ParsePublicParms(cmd, algType, &params);

    if (algType == TPM_ALG_SYMCIPHER) {
        /* A SYMCIPHER key must name a real algorithm, not TPM_ALG_NULL. */
        if (params.symDetail.sym.algorithm == TPM_ALG_NULL) {
            rc = TPM_RC_SYMMETRIC;
        }
        else {
            symDef = *(const TPMT_SYM_DEF*)&params.symDetail.sym;
            /* TPMI_ALG_SYM_MODE+: EncryptDecrypt then supplies the mode */
            if (symDef.mode.sym == TPM_ALG_NULL) {
                symDef.mode.sym = TPM_ALG_CFB;
            }
            rc = FwTestSymDef(&symDef);
        }
    }
    else if (algType == TPM_ALG_KEYEDHASH) {
        UINT16 alg = params.keyedHashDetail.scheme.scheme;
        if (alg == TPM_ALG_NULL) {
            rc = TPM_RC_SUCCESS;
        }
        else if (alg == TPM_ALG_HMAC) {
            rc = FwTestHashAlg(params.keyedHashDetail.scheme.details.hmac.hashAlg);
        }
        else if (alg == TPM_ALG_XOR) {
            rc = FwTestHashAlg(params.keyedHashDetail.scheme.details.xorr.hashAlg);
            if (rc == 0 && !cmd->overflow) {
                rc = FwTestXorKdf(
                    params.keyedHashDetail.scheme.details.xorr.kdf);
            }
        }
        else {
            rc = TPM_RC_SCHEME;
        }
    }
#ifndef NO_RSA
    else if (algType == TPM_ALG_RSA) {
        rc = FwTestSymDef(&params.rsaDetail.symmetric);
        if (rc == 0) {
            rc = FwTestRsaScheme(&params.rsaDetail.scheme);
        }
        if (rc == 0) {
            rc = FwTestKeyParms(algType, &params);
        }
    }
#endif
#ifdef HAVE_ECC
    else if (algType == TPM_ALG_ECC) {
        rc = FwTestSymDef(&params.eccDetail.symmetric);
        if (rc == 0) {
            rc = FwTestEccScheme(&params.eccDetail.scheme);
        }
        if (rc == 0) {
            rc = FwTestKeyParms(algType, &params);
        }
        if (rc == 0) {
            rc = FwTestKdfScheme(&params.eccDetail.kdf);
        }
    }
#endif
    else {
        rc = TPM_RC_TYPE;
    }
    return rc == TPM_RC_KEY_SIZE ? TPM_RC_VALUE : rc;
}

#ifdef WOLFTPM_MLDSA
/* Raw ML-DSA public-key size for a parameter set, or -1 if unsupported. */
static int FwMldsaPubKeySize(TPMI_MLDSA_PARAMETER_SET ps)
{
    switch (ps) {
    #if !defined(WOLFSSL_NO_ML_DSA_44)
        case TPM_MLDSA_44: return WC_MLDSA_44_PUB_KEY_SIZE;
    #endif
    #if !defined(WOLFSSL_NO_ML_DSA_65)
        case TPM_MLDSA_65: return WC_MLDSA_65_PUB_KEY_SIZE;
    #endif
    #if !defined(WOLFSSL_NO_ML_DSA_87)
        case TPM_MLDSA_87: return WC_MLDSA_87_PUB_KEY_SIZE;
    #endif
        default: return -1;
    }
}

#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
/* Raw ML-KEM public-key size for a parameter set, or -1 if unsupported. */
static int FwMlkemPubKeySize(TPMI_MLKEM_PARAMETER_SET ps)
{
    switch (ps) {
    #if defined(WOLFSSL_WC_ML_KEM_512)
        case TPM_MLKEM_512:  return WC_ML_KEM_512_PUBLIC_KEY_SIZE;
    #endif
    #if defined(WOLFSSL_WC_ML_KEM_768)
        case TPM_MLKEM_768:  return WC_ML_KEM_768_PUBLIC_KEY_SIZE;
    #endif
    #if defined(WOLFSSL_WC_ML_KEM_1024)
        case TPM_MLKEM_1024: return WC_ML_KEM_1024_PUBLIC_KEY_SIZE;
    #endif
        default: return -1;
    }
}
#endif /* WOLFTPM_MLKEM */

/* Validate constraints shared by TPMT_PUBLIC object templates, followed by
 * ML-DSA / Hash-ML-DSA / ML-KEM-specific parameters. A non-empty authPolicy
 * must match the nameAlg digest size (TPM_RC_SIZE). ML templates reject
 * unsupported parameter sets (TPM_RC_PARMS), an out-of-range allowExternalMu
 * (TPM_RC_VALUE), external-mu requests fwTPM cannot honor (TPM_RC_EXT_MU), an
 * invalid Hash-ML-DSA hash (TPM_RC_HASH), and invalid ML-KEM symmetric
 * parameters (TPM_RC_SYMMETRIC). When checkPubSize is set, the caller-supplied
 * unique public key must match the parameter set (TPM_RC_KEY_SIZE). A type
 * the build does not have is refused (TPM_RC_TYPE), and a SYMCIPHER key needs
 * a supported algorithm and keyBits and a block cipher mode. A CTR or OFB key
 * can be created and loaded, though EncryptDecrypt does not run its mode. */
static TPM_RC FwValidatePublicTemplate(const TPMT_PUBLIC* pub,
    int checkPubSize)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    (void)checkPubSize;

    if (pub->nameAlg != TPM_ALG_NULL &&
            FwGetWcHashType(pub->nameAlg) == WC_HASH_TYPE_NONE) {
        return TPM_RC_HASH;
    }
    if (pub->authPolicy.size > 0 &&
            (int)pub->authPolicy.size !=
                TPM2_GetHashDigestSize(pub->nameAlg)) {
        return TPM_RC_SIZE;
    }

    switch (pub->type) {
        case TPM_ALG_KEYEDHASH:
            if (pub->parameters.keyedHashDetail.scheme.scheme == TPM_ALG_XOR) {
                rc = FwTestXorKdf(
                    pub->parameters.keyedHashDetail.scheme.details.xorr.kdf);
            }
            break;
#ifdef WOLFTPM_MLDSA
        case TPM_ALG_MLDSA: {
            int sz = FwMldsaPubKeySize(
                pub->parameters.mldsaDetail.parameterSet);
            UINT8 extMu = pub->parameters.mldsaDetail.allowExternalMu;
            if (sz < 0) {
                rc = TPM_RC_PARMS;
            }
            else if (extMu != NO && extMu != YES) {
                rc = TPM_RC_VALUE;
            }
            else if (extMu == YES) {
                rc = TPM_RC_EXT_MU;
            }
            else if (checkPubSize &&
                    pub->unique.mldsa.size != (UINT16)sz) {
                rc = TPM_RC_KEY_SIZE;
            }
            break;
        }
#ifdef WOLFTPM_HASH_MLDSA
        case TPM_ALG_HASH_MLDSA: {
            int sz = FwMldsaPubKeySize(
                pub->parameters.hash_mldsaDetail.parameterSet);
            if (sz < 0) {
                rc = TPM_RC_PARMS;
            }
            else if (!FwMldsaPreHashStrong(
                    pub->parameters.hash_mldsaDetail.parameterSet,
                    pub->parameters.hash_mldsaDetail.hashAlg)) {
                rc = TPM_RC_HASH;
            }
            else if (checkPubSize &&
                    pub->unique.mldsa.size != (UINT16)sz) {
                rc = TPM_RC_KEY_SIZE;
            }
            break;
        }
#endif /* WOLFTPM_HASH_MLDSA */
#endif /* WOLFTPM_MLDSA */
#if defined(WOLFTPM_PQC) && !defined(WOLFTPM_HASH_MLDSA)
        case TPM_ALG_HASH_MLDSA:
            rc = TPM_RC_TYPE;
            break;
#endif /* WOLFTPM_PQC && !WOLFTPM_HASH_MLDSA */
#ifndef NO_RSA
        case TPM_ALG_RSA:
#endif
#ifdef HAVE_ECC
        case TPM_ALG_ECC:
#endif
            break;
#ifndef NO_AES
        case TPM_ALG_SYMCIPHER:
            if (pub->parameters.symDetail.sym.algorithm == TPM_ALG_NULL) {
                rc = TPM_RC_SYMMETRIC;
            }
            /* The mode of a SYMCIPHER key is TPMI_ALG_SYM_MODE+ */
            else if (pub->parameters.symDetail.sym.mode.sym ==
                    TPM_ALG_NULL) {
                if (pub->parameters.symDetail.sym.algorithm != TPM_ALG_AES) {
                    rc = TPM_RC_SYMMETRIC;
                }
                else if (pub->parameters.symDetail.sym.keyBits.sym != 128 &&
                        pub->parameters.symDetail.sym.keyBits.sym != 192 &&
                        pub->parameters.symDetail.sym.keyBits.sym != 256) {
                    rc = TPM_RC_KEY_SIZE;
                }
            }
            else {
                rc = FwTestSymDef(
                    (const TPMT_SYM_DEF*)&pub->parameters.symDetail.sym);
            }
            break;
#endif
#ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM: {
            int sz = FwMlkemPubKeySize(
                pub->parameters.mlkemDetail.parameterSet);
            int restrictedDecrypt =
                (pub->objectAttributes & TPMA_OBJECT_restricted) != 0 &&
                (pub->objectAttributes & TPMA_OBJECT_decrypt) != 0;
            if (sz < 0) {
                rc = TPM_RC_PARMS;
            }
            /* symmetric is TPMT_SYM_DEF_OBJECT+: TPM_ALG_NULL (unrestricted)
             * or a supported cipher (restricted decryption key). Propagate
             * the field-specific error (key size / mode / algorithm). */
            else if (pub->parameters.mlkemDetail.symmetric.algorithm !=
                    TPM_ALG_NULL) {
                rc = FwTestSymDef((const TPMT_SYM_DEF*)
                        &pub->parameters.mlkemDetail.symmetric);
                if (rc == TPM_RC_SUCCESS && !restrictedDecrypt) {
                    rc = TPM_RC_SYMMETRIC;
                }
            }
            else if (restrictedDecrypt) {
                rc = TPM_RC_SYMMETRIC;
            }
            if (rc == TPM_RC_SUCCESS && checkPubSize &&
                    pub->unique.mlkem.size != (UINT16)sz) {
                rc = TPM_RC_KEY_SIZE;
            }
            break;
        }
#endif /* WOLFTPM_MLKEM */
        default:
            rc = TPM_RC_TYPE;
            break;
    }
    return rc;
}

/* The scheme and the symmetric algorithm that an RSA or ECC key may carry
 * for its use (Part 2 Sec.12.2.3.4 and 12.2.3.5). */
static TPM_RC FwValidateAsymScheme(const TPMT_PUBLIC* pub)
{
    TPM_RC rc = TPM_RC_TYPE;
    UINT16 alg = pub->parameters.asymDetail.scheme.scheme;
    int restricted = (pub->objectAttributes & TPMA_OBJECT_restricted) != 0;
    int sign = (pub->objectAttributes & TPMA_OBJECT_sign) != 0;
    int decrypt = (pub->objectAttributes & TPMA_OBJECT_decrypt) != 0;
    int signScheme;

#ifndef NO_RSA
    if (pub->type == TPM_ALG_RSA) {
        rc = FwTestRsaScheme(&pub->parameters.rsaDetail.scheme);
    }
#endif
#ifdef HAVE_ECC
    if (pub->type == TPM_ALG_ECC) {
        rc = FwTestEccScheme(&pub->parameters.eccDetail.scheme);
    }
#endif
    if (rc == 0 && alg == TPM_ALG_NULL) {
        /* Only a restricted signing key has to name its scheme */
        if (restricted && sign && !decrypt) {
            rc = TPM_RC_SCHEME;
        }
    }
    else if (rc == 0) {
        signScheme = (alg != TPM_ALG_RSAES && alg != TPM_ALG_OAEP &&
            alg != TPM_ALG_ECDH);
        if (sign == decrypt || (decrypt && restricted) ||
                signScheme != sign) {
            rc = TPM_RC_SCHEME;
        }
    }
    /* Only a parent has a symmetric algorithm */
    if (rc == 0 && (restricted && decrypt) !=
            (pub->parameters.asymDetail.symmetric.algorithm !=
                TPM_ALG_NULL)) {
        rc = TPM_RC_SYMMETRIC;
    }
    return rc;
}

/* Usage checks that hold however the object arrives: created, loaded or
 * imported. */
static TPM_RC FwValidateKeyUsage(const TPMT_PUBLIC* pub)
{
    int sign = (pub->objectAttributes & TPMA_OBJECT_sign) != 0;
    int decrypt = (pub->objectAttributes & TPMA_OBJECT_decrypt) != 0;

#ifdef WOLFTPM_MLDSA
    /* Part 2 Sec.12.2.3.7: an ML-DSA key is a signing key only */
    if ((pub->type == TPM_ALG_MLDSA || pub->type == TPM_ALG_HASH_MLDSA) &&
            decrypt) {
        return TPM_RC_ATTRIBUTES;
    }
#endif
#ifdef WOLFTPM_MLKEM
    /* Part 2 Sec.12.2.3.7: an ML-KEM key is a decryption key only */
    if (pub->type == TPM_ALG_MLKEM && sign) {
        return TPM_RC_ATTRIBUTES;
    }
#endif
    /* Part 3 Sec.12.1.1: a keyedHash object with sign and decrypt both SET
     * or both CLEAR has no scheme */
    if (pub->type == TPM_ALG_KEYEDHASH && sign == decrypt &&
            pub->parameters.keyedHashDetail.scheme.scheme != TPM_ALG_NULL) {
        return TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }
    /* HMAC is the signing scheme and XOR the encryption scheme
     * (Part 2 Sec.12.2.3.3) */
    if (pub->type == TPM_ALG_KEYEDHASH && sign != decrypt &&
            pub->parameters.keyedHashDetail.scheme.scheme ==
                (sign ? TPM_ALG_XOR : TPM_ALG_HMAC)) {
        return TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }
    if (pub->type == TPM_ALG_RSA || pub->type == TPM_ALG_ECC) {
        return FwRcAddIndex(FwValidateAsymScheme(pub),
            TPM_RC_P | TPM_RC_2);
    }
    return TPM_RC_SUCCESS;
}

/* The authValue of a new object, less its trailing zeros, is no larger than
 * the nameAlg digest (Part 3 Sec.12.1). */
static TPM_RC FwCheckCreateAuthSize(const TPM2B_AUTH* auth,
    TPMI_ALG_HASH nameAlg)
{
    int digestSz = TPM2_GetHashDigestSize(nameAlg);
    int authSz = (int)auth->size;

    while (authSz > 0 && auth->buffer[authSz - 1] == 0) {
        authSz--;
    }
    if (digestSz > 0 && authSz > digestSz) {
        return TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    return TPM_RC_SUCCESS;
}

/* A caller-supplied key for a KEYEDHASH signing or decryption object is no
 * larger than the block size of the scheme hash (Part 3 Sec.12.1). */
static TPM_RC FwCheckCreateKeyedHashSize(const TPMT_PUBLIC* pub,
    UINT16 dataSz)
{
    UINT16 scheme = pub->parameters.keyedHashDetail.scheme.scheme;
    TPMI_ALG_HASH hashAlg;
    int blockSz;

    if ((pub->objectAttributes &
            (TPMA_OBJECT_sign | TPMA_OBJECT_decrypt)) == 0) {
        return TPM_RC_SUCCESS;
    }
    if (scheme == TPM_ALG_NULL) {
        hashAlg = pub->nameAlg;
    }
    else if (scheme == TPM_ALG_XOR) {
        hashAlg = pub->parameters.keyedHashDetail.scheme.details.xorr.hashAlg;
    }
    else {
        hashAlg = pub->parameters.keyedHashDetail.scheme.details.hmac.hashAlg;
    }
    blockSz = wc_HashGetBlockSize(FwGetWcHashType(hashAlg));
    if (blockSz <= 0 || (int)dataSz > blockSz) {
        return TPM_RC_SIZE;
    }
    return TPM_RC_SUCCESS;
}

#ifdef WOLFTPM_V185
/* x509sign goes with an asymmetric signing key only (Part 2 Sec.8.3.3) */
static int FwX509SignMisused(const TPMT_PUBLIC* pub)
{
    return (pub->objectAttributes & TPMA_OBJECT_x509sign) != 0 &&
        (pub->type == TPM_ALG_KEYEDHASH || pub->type == TPM_ALG_SYMCIPHER ||
         (pub->objectAttributes & TPMA_OBJECT_sign) == 0);
}
#endif

/* The attribute rules of Part 2 Sec.8.3.3 for an object that is created,
 * loaded or imported. parent is NULL for a Primary Object and for an
 * import. */
static TPM_RC FwValidateObjectAttributes(const TPMT_PUBLIC* pub,
    const FWTPM_Object* parent)
{
    UINT32 attrs = pub->objectAttributes;
    UINT32 parentAttrs = (parent != NULL) ? parent->pub.objectAttributes : 0;
    int fixedTpm = (attrs & TPMA_OBJECT_fixedTPM) != 0;
    int fixedParent = (attrs & TPMA_OBJECT_fixedParent) != 0;
    int restricted = (attrs & TPMA_OBJECT_restricted) != 0;
    int decrypt = (attrs & TPMA_OBJECT_decrypt) != 0;
    int sign = (attrs & TPMA_OBJECT_sign) != 0;

    if ((parent == NULL ||
         (parentAttrs & TPMA_OBJECT_fixedTPM) != 0) &&
            fixedTpm != fixedParent) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (parent != NULL &&
            (parentAttrs & TPMA_OBJECT_fixedTPM) == 0 && fixedTpm) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (restricted && sign == decrypt) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (pub->type != TPM_ALG_KEYEDHASH && !sign && !decrypt) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (fixedTpm && (attrs & TPMA_OBJECT_encryptedDuplication) != 0) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (parent != NULL &&
            (parentAttrs & TPMA_OBJECT_fixedTPM) == 0 &&
            ((attrs ^ parentAttrs) &
             TPMA_OBJECT_encryptedDuplication) != 0) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    /* An ECC signing key has no KDF (Part 2 Sec.12.2.3.6) */
    if (pub->type == TPM_ALG_ECC && sign && !decrypt &&
            pub->parameters.eccDetail.kdf.scheme != TPM_ALG_NULL) {
        return TPM_RC_KDF | TPM_RC_P | TPM_RC_2;
    }
    return FwValidateKeyUsage(pub);
}

static TPM_RC FwValidateCreateAttributes(const TPMT_PUBLIC* pub,
    const FWTPM_Object* parent, UINT16 sensitiveDataSz)
{
    UINT32 attrs = pub->objectAttributes;
    int fixedTpm = (attrs & TPMA_OBJECT_fixedTPM) != 0;
    int fixedParent = (attrs & TPMA_OBJECT_fixedParent) != 0;
    int sensitiveOrigin =
        (attrs & TPMA_OBJECT_sensitiveDataOrigin) != 0;
    int restricted = (attrs & TPMA_OBJECT_restricted) != 0;
    int decrypt = (attrs & TPMA_OBJECT_decrypt) != 0;
    int sign = (attrs & TPMA_OBJECT_sign) != 0;
    int asymmetric = 0;

    switch (pub->type) {
    #ifndef NO_RSA
        case TPM_ALG_RSA:
            asymmetric = 1;
            break;
    #endif
    #ifdef HAVE_ECC
        case TPM_ALG_ECC:
            asymmetric = 1;
            break;
    #endif
    #ifdef WOLFTPM_MLDSA
        case TPM_ALG_MLDSA:
        case TPM_ALG_HASH_MLDSA:
            asymmetric = 1;
            break;
    #endif
    #ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM:
            asymmetric = 1;
            break;
    #endif
        default:
            break;
    }

    /* A primary object that the TPM generates takes sensitive data as one
     * more input of its derivation. */
    if ((sensitiveDataSz == 0) != sensitiveOrigin &&
            (parent != NULL || !sensitiveOrigin)) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (asymmetric && !sensitiveOrigin) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (pub->type == TPM_ALG_KEYEDHASH && !sign && !decrypt &&
            sensitiveOrigin) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if ((pub->type == TPM_ALG_KEYEDHASH ||
         pub->type == TPM_ALG_SYMCIPHER) && restricted &&
            !sensitiveOrigin && (fixedParent || fixedTpm)) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }

#ifdef WOLFTPM_V185
    if (FwX509SignMisused(pub) ||
            ((attrs & TPMA_OBJECT_x509sign) != 0 && !asymmetric)) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
#else
    /* Bits 8 and 9, firmwareLimited and svnLimited, take a firmware or SVN
     * limited hierarchy, which this TPM does not have */
    if ((attrs & 0x00000300) != 0) {
        return TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
#endif
    /* A storage key that stays with its parent has the nameAlg and the
     * symmetric definition of the parent (Part 1 Sec.25.2.3). Each of these
     * types has the symmetric definition as its first parameter. The scheme
     * of a derivation parent is there instead and never matches. */
    if (parent != NULL && fixedParent && restricted && decrypt &&
            (pub->type == TPM_ALG_RSA || pub->type == TPM_ALG_ECC ||
        #ifdef WOLFTPM_MLKEM
             pub->type == TPM_ALG_MLKEM ||
        #endif
             pub->type == TPM_ALG_SYMCIPHER)) {
        if (pub->nameAlg != parent->pub.nameAlg) {
            return TPM_RC_HASH | TPM_RC_P | TPM_RC_2;
        }
        if (pub->parameters.asymDetail.symmetric.algorithm !=
                parent->pub.parameters.asymDetail.symmetric.algorithm ||
            pub->parameters.asymDetail.symmetric.keyBits.sym !=
                parent->pub.parameters.asymDetail.symmetric.keyBits.sym ||
            pub->parameters.asymDetail.symmetric.mode.sym !=
                parent->pub.parameters.asymDetail.symmetric.mode.sym) {
            return TPM_RC_SYMMETRIC | TPM_RC_P | TPM_RC_2;
        }
    }
    return FwValidateObjectAttributes(pub, parent);
}

#ifdef WOLFTPM_V185
/* fwTPM does not implement the firmware/SVN-bound hierarchy seeds and
 * proofs required by limited objects. */
static TPM_RC FwValidateLimitedAttributes(const TPMT_PUBLIC* pub)
{
    if ((pub->objectAttributes &
            (TPMA_OBJECT_firmwareLimited | TPMA_OBJECT_svnLimited)) != 0) {
        return TPM_RC_ATTRIBUTES;
    }
    return TPM_RC_SUCCESS;
}
#endif /* WOLFTPM_V185 */

static TPM_RC FwCmd_TestParms(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 algType = 0;

    (void)ctx;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 2) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        algType = FwGetU16(cmd);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: TestParms(type=0x%x)\n", algType);
    #endif

        /* Check if the algorithm type is supported */
        switch (algType) {
        #ifndef NO_RSA
            case TPM_ALG_RSA:
        #endif
        #ifdef HAVE_ECC
            case TPM_ALG_ECC:
        #endif
            case TPM_ALG_KEYEDHASH:
            case TPM_ALG_SYMCIPHER:
                /* Part 3 Sec.30.3.1: unmarshal the parameters and return the
                 * matching error if any of them is not supported. */
                rc = FwTestPublicParms(cmd, algType);
                break;
        #ifdef WOLFTPM_MLDSA
            /* Part 2 Sec.12.2.3.6: TestParms for ML-DSA / Hash-ML-DSA / ML-KEM
             * MUST validate the parameterSet range, and for ML-DSA MUST
             * return TPM_RC_EXT_MU when allowExternalMu=YES on a TPM that
             * does not implement μ-direct sign (which fwTPM does not yet). */
            case TPM_ALG_MLDSA: {
                UINT16 ps;
                byte allowExtMu;
                int psSupported = 0;
                ps = FwGetU16(cmd);
                allowExtMu = FwGetU8(cmd);
                /* Reject any parameter set not actually compiled in.
                 * Spec mandates TPM_RC_PARMS for unsupported sets per
                 * Part 2 Sec.11.2.7.1 Table 207. */
            #if !defined(WOLFSSL_NO_ML_DSA_44)
                if (ps == TPM_MLDSA_44) psSupported = 1;
            #endif
            #if !defined(WOLFSSL_NO_ML_DSA_65)
                if (ps == TPM_MLDSA_65) psSupported = 1;
            #endif
            #if !defined(WOLFSSL_NO_ML_DSA_87)
                if (ps == TPM_MLDSA_87) psSupported = 1;
            #endif
                if (!psSupported) {
                    rc = TPM_RC_PARMS;
                }
                else if (allowExtMu != NO && allowExtMu != YES) {
                    rc = TPM_RC_VALUE;
                }
                else if (allowExtMu == YES) {
                    rc = TPM_RC_EXT_MU;
                }
                break;
            }
#ifdef WOLFTPM_HASH_MLDSA
            case TPM_ALG_HASH_MLDSA: {
                UINT16 ps, hashAlg;
                int psSupported = 0;
                ps = FwGetU16(cmd);
                hashAlg = FwGetU16(cmd);
            #if !defined(WOLFSSL_NO_ML_DSA_44)
                if (ps == TPM_MLDSA_44) psSupported = 1;
            #endif
            #if !defined(WOLFSSL_NO_ML_DSA_65)
                if (ps == TPM_MLDSA_65) psSupported = 1;
            #endif
            #if !defined(WOLFSSL_NO_ML_DSA_87)
                if (ps == TPM_MLDSA_87) psSupported = 1;
            #endif
                if (!psSupported) {
                    rc = TPM_RC_PARMS;
                }
                /* Part 2 Sec.11.2.7.1 Table 208: TPMS_SIGNATURE_HASH_MLDSA.hash
                 * is a TPMI_ALG_HASH and TPM_ALG_NULL is forbidden. Validate
                 * the selector against the hash algorithms wolfTPM
                 * understands. */
                else if (!FwMldsaPreHashStrong(ps, hashAlg)) {
                    rc = TPM_RC_HASH;
                }
                break;
            }
#endif /* WOLFTPM_HASH_MLDSA */
        #endif /* WOLFTPM_MLDSA */
        #ifdef WOLFTPM_MLKEM
            case TPM_ALG_MLKEM: {
                /* TPMS_MLKEM_PARMS = symmetric (TPMT_SYM_DEF_OBJECT+) +
                 * parameterSet. Use the existing TPMT symmetric parser so
                 * restricted-decryption keys (algorithm != NULL with
                 * keyBits + mode trailing) are consumed correctly — bare
                 * UINT16 read would mis-align parameterSet. */
                TPMT_SYM_DEF_OBJECT symmetric;
                UINT16 ps;
                int psSupported = 0;
                XMEMSET(&symmetric, 0, sizeof(symmetric));
                TPM2_Packet_ParseSymmetric(cmd,
                    (TPMT_SYM_DEF*)&symmetric);
                ps = FwGetU16(cmd);
                /* Part 2 Sec.11.2.6.1 Table 204 — TPMI_MLKEM_PARMS error
                 * for unsupported parameter set is TPM_RC_PARMS. */
            #if !defined(FWTPM_NO_MLKEM_512)
                if (ps == TPM_MLKEM_512)  psSupported = 1;
            #endif
            #if !defined(FWTPM_NO_MLKEM_768)
                if (ps == TPM_MLKEM_768)  psSupported = 1;
            #endif
            #if !defined(FWTPM_NO_MLKEM_1024)
                if (ps == TPM_MLKEM_1024) psSupported = 1;
            #endif
                if (!psSupported) {
                    rc = TPM_RC_PARMS;
                }
                else {
                    rc = FwTestSymDef((const TPMT_SYM_DEF*)&symmetric);
                }
                break;
            }
        #endif /* WOLFTPM_MLKEM */
            default:
                /* Part 2 Table 224: bad TPMI_ALG_PUBLIC is TPM_RC_TYPE */
                rc = TPM_RC_TYPE;
                break;
        }
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    /* TestParms has one compound parameter. Format-one validation errors
     * identify it; format-zero command errors have no parameter index. */
    if ((rc & RC_FMT1) != 0) {
        rc |= TPM_RC_P | TPM_RC_1;
    }

    return rc;
}

/* --- TPM2_PCR_Read (CC 0x017E) --- */
static TPM_RC FwCmd_PCR_Read(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 pcrSelCount = 0;
    UINT32 s;
    UINT32 numSel;
    int totalDigests = 0;
    int digestCountPos = 0;
    int savedPos = 0;
    int paramSzPos;
    struct {
        UINT16 hashAlg;
        UINT8 sizeOfSelect;
        byte pcrSelect[PCR_SELECT_MAX];
    } selections[HASH_COUNT];

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePcrSelection(cmd, cmdSize),
            TPM_RC_P | TPM_RC_1);
    }

    if (rc == 0) {
        pcrSelCount = FwGetU32(cmd);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PCR_Read(selCount=%d)\n", pcrSelCount);
    #endif

        /* Reject more banks than the implementation supports rather than
         * echoing a count that exceeds the emitted selections */
        if (pcrSelCount > HASH_COUNT) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0) {
        numSel = pcrSelCount;

        for (s = 0; s < numSel && rc == 0; s++) {
            int j;
            if (cmd->pos + 4 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
                break;
            }

            selections[s].hashAlg = FwGetU16(cmd);
            selections[s].sizeOfSelect = FwGetU8(cmd);
            if (FwGetWcHashType(selections[s].hashAlg) ==
                    WC_HASH_TYPE_NONE) {
                rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_1;
                break;
            }
            if (selections[s].sizeOfSelect > PCR_SELECT_MAX) {
                rc = TPM_RC_SIZE;
                break;
            }
            for (j = 0; j < selections[s].sizeOfSelect; j++) {
                if (cmd->pos >= cmdSize) {
                    rc = TPM_RC_COMMAND_SIZE;
                    break;
                }
                selections[s].pcrSelect[j] = FwGetU8(cmd);
            }
            if (rc != 0) {
                break;
            }
        }
    }

    if (rc == 0) {
        /* TPML_DIGEST holds at most eight entries. Trim the returned
         * selection first so it describes exactly the emitted digests. */
        for (s = 0; s < numSel; s++) {
            int bank = FwGetPcrBankIndex(selections[s].hashAlg);
            int j, pcr;

            for (j = 0; j < selections[s].sizeOfSelect; j++) {
                for (pcr = 0; pcr < 8; pcr++) {
                    if (selections[s].pcrSelect[j] & (1 << pcr)) {
                        int pcrIndex = j * 8 + pcr;
                        if (!FwPcrAllocated(ctx, bank, pcrIndex) ||
                                totalDigests >= 8) {
                            selections[s].pcrSelect[j] &= (byte)~(1 << pcr);
                        }
                        else {
                            totalDigests++;
                        }
                    }
                }
            }
        }

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU32(rsp, ctx->pcrUpdateCounter);
        TPM2_Packet_AppendU32(rsp, pcrSelCount);
        for (s = 0; s < numSel; s++) {
            int j;
            TPM2_Packet_AppendU16(rsp, selections[s].hashAlg);
            TPM2_Packet_AppendU8(rsp, selections[s].sizeOfSelect);
            for (j = 0; j < selections[s].sizeOfSelect; j++) {
                TPM2_Packet_AppendU8(rsp, selections[s].pcrSelect[j]);
            }
        }

        /* TPML_DIGEST: placeholder for count, then digests */
        totalDigests = 0;
        digestCountPos = rsp->pos;
        TPM2_Packet_AppendU32(rsp, 0);

        for (s = 0; s < numSel; s++) {
            int bank = FwGetPcrBankIndex(selections[s].hashAlg);
            int dSize = TPM2_GetHashDigestSize(selections[s].hashAlg);
            int j, pcr;

            if (bank < 0 || dSize == 0) {
                continue;
            }

            for (j = 0; j < selections[s].sizeOfSelect; j++) {
                for (pcr = 0; pcr < 8; pcr++) {
                    if (selections[s].pcrSelect[j] & (1 << pcr)) {
                        int pcrIndex = j * 8 + pcr;
                        if (pcrIndex < IMPLEMENTATION_PCR) {
                            TPM2_Packet_AppendU16(rsp, (UINT16)dSize);
                            TPM2_Packet_AppendBytes(rsp,
                                FWTPM_PCR_DIGEST(ctx, pcrIndex, bank), dSize);
                            totalDigests++;
                        }
                    }
                }
            }
        }

        /* Patch digest count */
        savedPos = rsp->pos;
        rsp->pos = digestCountPos;
        TPM2_Packet_AppendU32(rsp, (UINT32)totalDigests);
        rsp->pos = savedPos;

        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

/* --- TPM2_PCR_Extend (CC 0x0182) --- */
/* Per-PCR reset/extend locality bitmaps (bit L = locality L is allowed), the
 * single source of truth for enforcement and the TPM_CAP_PCR_PROPERTIES report.
 * Matches ibmswtpm2 PlatformPCR.c s_initAttributes and the ST33 GetCapability
 * dump (loc2 reset of PCR 20-22 hardware-confirmed over SPI).
 *   reset:  0-15 never; 16,23 loc0-3; 17-19 loc4; 20-22 loc2-4.
 *   extend: 0-16,23 any; 17,18 loc2-4; 19 loc2-3; 20 loc1-3; 21,22 loc2. */
/* The TCG PCR locality attributes are defined for the 24 standard PCRs. Size the
 * tables to that fixed count (not IMPLEMENTATION_PCR) so a build implementing
 * fewer PCRs (IMPLEMENTATION_PCR < 24, e.g. a minimal soft-core fTPM) neither
 * drops initializers nor warns; FwPcrLocalityAllowed() only indexes valid PCRs. */
#define FW_PCR_LOCALITY_TABLE   24

static const byte fwPcrResetLocality[FW_PCR_LOCALITY_TABLE] = {
    /*  0- 7 */ 0, 0, 0, 0, 0, 0, 0, 0,
    /*  8-15 */ 0, 0, 0, 0, 0, 0, 0, 0,
    /* 16 */ 0x0F,   /* loc0-3 */
    /* 17 */ 0x10,   /* loc4 */
    /* 18 */ 0x10,   /* loc4 */
    /* 19 */ 0x10,   /* loc4 */
    /* 20 */ 0x1C,   /* loc2-4 */
    /* 21 */ 0x1C,   /* loc2-4 */
    /* 22 */ 0x1C,   /* loc2-4 */
    /* 23 */ 0x0F    /* loc0-3 */
};

static const byte fwPcrExtendLocality[FW_PCR_LOCALITY_TABLE] = {
    /*  0- 7 */ 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, /* any */
    /*  8-15 */ 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, /* any */
    /* 16 */ 0x1F,   /* any */
    /* 17 */ 0x1C,   /* loc2-4 */
    /* 18 */ 0x1C,   /* loc2-4 */
    /* 19 */ 0x0C,   /* loc2-3 */
    /* 20 */ 0x0E,   /* loc1-3 */
    /* 21 */ 0x04,   /* loc2 */
    /* 22 */ 0x04,   /* loc2 */
    /* 23 */ 0x1F    /* any */
};

/* Return 1 if locality may reset (isReset != 0) or extend (isReset == 0) the
 * given PCR, else 0; out-of-range PCR or locality is rejected. */
static int FwPcrLocalityAllowed(int pcrIndex, int locality, int isReset)
{
    byte mask;

    if (pcrIndex < 0 || pcrIndex >= IMPLEMENTATION_PCR ||
            pcrIndex >= FW_PCR_LOCALITY_TABLE) {
        return 0;
    }
    if (locality < 0 || locality > WOLFTPM_LOCALITY_MAX) {
        return 0;
    }
    mask = isReset ? fwPcrResetLocality[pcrIndex]
                   : fwPcrExtendLocality[pcrIndex];
    return (mask & (byte)(1u << locality)) ? 1 : 0;
}

/* Hash algorithms this build implements, the limit of a TPML_DIGEST_VALUES.
 * HASH_COUNT is the list size of the client structures and counts the SHA-3
 * sizes as one. */
static UINT32 FwHashAlgCount(void)
{
    static const UINT16 algs[] = {
        TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_ALG_SHA384, TPM_ALG_SHA512,
        TPM_ALG_SHA3_256, TPM_ALG_SHA3_384, TPM_ALG_SHA3_512, TPM_ALG_SM3_256
    };
    UINT32 count = 0;
    size_t i;

    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        if (wc_HashGetDigestSize(FwGetWcHashType(algs[i])) > 0) {
            count++;
        }
    }
    return count;
}

static TPM_RC FwCmd_PCR_Extend(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 pcrHandle = 0;
    UINT32 digestCount = 0;
    UINT32 d;
    UINT16 hashAlg;
    int bank, dSize, pcrIndex;
    UINT32 extended = 0;
    enum wc_HashType wcHash;
    FWTPM_DECLARE_BUF(pcrDigest, FWTPM_PCR_SIZE);
    byte newDigest[TPM_MAX_DIGEST_SIZE];
    byte concat[TPM_MAX_DIGEST_SIZE * 2];

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        pcrHandle = FwGetU32(cmd);
        if (pcrHandle > PCR_LAST) {
            rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Enforce the per-PCR extend locality (e.g. DRTM PCRs 17-22 cannot be
     * extended from locality 0). Same source-of-truth table as PCR_Reset. */
    if (rc == 0) {
        pcrIndex = pcrHandle - PCR_FIRST;
        if (!FwPcrLocalityAllowed(pcrIndex, ctx->activeLocality, 0)) {
            rc = TPM_RC_LOCALITY;
        }
    }

    /* Skip authorization area if sessions tag */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        if (cmd->pos + 4 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }

    if (rc == 0) {
        digestCount = FwGetU32(cmd);
        if (digestCount > FwHashAlgCount()) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PCR_Extend(pcr=%d, digests=%d)\n",
            pcrHandle - PCR_FIRST, digestCount);
    #endif
    }
    if (rc == 0) {
        FWTPM_ALLOC_BUF(pcrDigest, FWTPM_PCR_SIZE);
    }
    if (rc == 0) {
        XMEMCPY(pcrDigest, ctx->pcrDigest[pcrIndex], FWTPM_PCR_SIZE);
    }

    for (d = 0; d < digestCount && rc == 0; d++) {
        pcrIndex = pcrHandle - PCR_FIRST;

        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
            break;
        }

        hashAlg = FwGetU16(cmd);
        bank = FwGetPcrBankIndex(hashAlg);
        dSize = TPM2_GetHashDigestSize(hashAlg);

        if (dSize == 0) {
            /* Unknown hash algorithm — cannot determine digest size to skip,
             * so reject rather than desync the command buffer parser. */
            rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_1;
            break;
        }
        if (cmd->pos + dSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
            break;
        }
        if (!FwPcrAllocated(ctx, bank, pcrIndex)) {
            /* Known algorithm but unsupported bank — skip the digest bytes */
            cmd->pos += dSize;
            continue;
        }

        /* PCR_new = H(PCR_old || digest_in) */
        wcHash = FwGetWcHashType(hashAlg);
        XMEMCPY(concat, pcrDigest + FWTPM_PCR_BANK_OFFSET(bank), dSize);
        XMEMCPY(concat + dSize, cmd->buf + cmd->pos, dSize);
        rc = wc_Hash(wcHash, concat, dSize * 2, newDigest, dSize);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
            break;
        }
        XMEMCPY(pcrDigest + FWTPM_PCR_BANK_OFFSET(bank), newDigest, dSize);
        cmd->pos += dSize;
        extended++;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0) {
        XMEMCPY(ctx->pcrDigest[pcrIndex], pcrDigest, FWTPM_PCR_SIZE);
        /* The counter advances once per bank extended, as each one changes
         * a PCR */
        ctx->pcrUpdateCounter += extended;
        FwRspNoParams(rsp, cmdTag);
    }

    FWTPM_FREE_BUF(pcrDigest);
    return rc;
}

/* --- TPM2_PCR_Reset (CC 0x013D) --- */
static TPM_RC FwCmd_PCR_Reset(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 pcrHandle = 0;
    int pcrIndex = 0;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        pcrHandle = FwGetU32(cmd);
        if (pcrHandle > PCR_LAST) {
            rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Enforce reset locality from the source-of-truth table (PCR 0-15 never
     * user-resettable, reset only via TPM2_Startup(CLEAR); DRTM PCRs restricted).
     * Without this a caller at locality 0 could wipe DRTM PCRs and defeat
     * attestation policies sealed to them. */
    if (rc == 0) {
        pcrIndex = pcrHandle - PCR_FIRST;
        if (!FwPcrLocalityAllowed(pcrIndex, ctx->activeLocality, 1)) {
            rc = TPM_RC_LOCALITY;
        }
    }

    if (rc == 0) {
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PCR_Reset(pcr=%d)\n", pcrIndex);
    #endif

        XMEMSET(ctx->pcrDigest[pcrIndex], 0, sizeof(ctx->pcrDigest[pcrIndex]));

        ctx->pcrUpdateCounter++;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PCR_Event (CC 0x013C) --- */
/* Hash eventData with each active PCR bank algorithm, then extend.
 * Returns TPML_DIGEST_VALUES with the computed hash digests. */
static TPM_RC FwCmd_PCR_Event(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 pcrHandle = 0;
    UINT16 eventSize = 0;
    FWTPM_DECLARE_BUF(eventData, FWTPM_MAX_DATA_BUF);
    FWTPM_DECLARE_BUF(digestBuf, FWTPM_PCR_BANKS * TPM_MAX_DIGEST_SIZE);
    int pcrIndex;
    int paramSzPos;
    int bankCount = 0;
    UINT32 extended = 0;
    int digestSz[FWTPM_PCR_BANKS];
    UINT16 bankAlgs[FWTPM_PCR_BANKS];
    byte concat[TPM_MAX_DIGEST_SIZE * 2];
    byte newPcr[TPM_MAX_DIGEST_SIZE];
    int b;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        pcrHandle = FwGetU32(cmd);
        if (pcrHandle > PCR_LAST) {
            rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* PCR_Event extends the target PCR, so enforce the extend locality from
     * the source-of-truth table (DRTM PCRs 17-22 are restricted). */
    if (rc == 0) {
        pcrIndex = pcrHandle - PCR_FIRST;
        if (!FwPcrLocalityAllowed(pcrIndex, ctx->activeLocality, 0)) {
            rc = TPM_RC_LOCALITY;
        }
    }

    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse eventData size before allocating scratch buffers */
    if (rc == 0) {
        eventSize = FwGetU16(cmd);
        if (eventSize > FWTPM_MAX_DATA_BUF)
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && cmd->pos + eventSize > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        FWTPM_ALLOC_BUF(eventData, FWTPM_MAX_DATA_BUF);
    }
    if (rc == 0) {
        FWTPM_ALLOC_BUF(digestBuf, FWTPM_PCR_BANKS * TPM_MAX_DIGEST_SIZE);
    }

    if (rc == 0 && eventSize > 0) {
        TPM2_Packet_ParseBytes(cmd, eventData, eventSize);
    }
    if (rc == 0) {
        rc = FwParamLast(cmd, TPM_RC_1);
    }

    for (b = 0; b < FWTPM_PCR_BANKS && rc == 0; b++) {
        UINT16 hashAlg;
        enum wc_HashType wcHash;
        byte* eventDigest;

        if ((ctx->pcrAllocatedBanks & (1u << b)) == 0) {
            continue;
        }
        hashAlg = FwGetPcrBankAlg(b);
        wcHash = FwGetWcHashType(hashAlg);
        bankAlgs[bankCount] = hashAlg;
        digestSz[bankCount] = TPM2_GetHashDigestSize(hashAlg);
        eventDigest = digestBuf + bankCount * TPM_MAX_DIGEST_SIZE;
        if (hashAlg == TPM_ALG_NULL || digestSz[bankCount] <= 0 ||
                wcHash == WC_HASH_TYPE_NONE) {
            rc = TPM_RC_FAILURE;
            break;
        }
        rc = wc_Hash(wcHash, eventData, eventSize, eventDigest,
            digestSz[bankCount]);
        if (rc == 0 && FwPcrAllocated(ctx, b, pcrIndex)) {
            XMEMCPY(concat, FWTPM_PCR_DIGEST(ctx, pcrIndex, b),
                digestSz[bankCount]);
            XMEMCPY(concat + digestSz[bankCount], eventDigest,
                digestSz[bankCount]);
            rc = wc_Hash(wcHash, concat, digestSz[bankCount] * 2,
                newPcr, digestSz[bankCount]);
            if (rc == 0) {
                XMEMCPY(FWTPM_PCR_DIGEST(ctx, pcrIndex, b), newPcr,
                    digestSz[bankCount]);
                extended++;
            }
        }
        if (rc == 0) {
            bankCount++;
        }
        else {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc == 0) {
        ctx->pcrUpdateCounter += extended;

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PCR_Event(pcr=%d, eventSz=%d, banks=%d)\n",
            pcrHandle - PCR_FIRST, eventSize, bankCount);
    #endif

        /* Build response: TPML_DIGEST_VALUES */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU32(rsp, (UINT32)bankCount);
        for (b = 0; b < bankCount; b++) {
            TPM2_Packet_AppendU16(rsp, bankAlgs[b]);
            TPM2_Packet_AppendBytes(rsp,
                digestBuf + b * TPM_MAX_DIGEST_SIZE, digestSz[b]);
        }
        FwRspParamsEnd(rsp, paramSzPos);
    }

    FWTPM_FREE_BUF(digestBuf);
    FWTPM_FREE_BUF(eventData);
    return rc;
}

/* --- TPM2_PCR_Allocate (CC 0x012B) --- */
/* Allocate PCR banks. Per spec Section 22.5 the selection is recorded and takes
 * effect at the next Startup(CLEAR), so it is staged rather than applied. */
static TPM_RC FwCmd_PCR_Allocate(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT32 count = 0;
    UINT32 c;
    UINT8 newBanks = 0;
    byte excluded[FWTPM_PCR_BANKS][PCR_SELECT_MAX];
    byte oldExcludedPending[FWTPM_PCR_BANKS][PCR_SELECT_MAX];
    UINT8 oldAllocPending;
    UINT8 oldBanksPending;
    int paramSzPos;
    int anySelected = 0;
    int b, i;
    UINT8 selByte = 0;
    UINT32 sizeNeeded = 0;
    UINT32 sizeAvailable;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0 && authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* Parse TPML_PCR_SELECTION */
    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePcrSelection(cmd, cmdSize),
            TPM_RC_P | TPM_RC_1);
    }
    if (rc == 0) {
        /* Only the listed banks change; the others keep their current
         * allocation (Part 3 Sec.22.5). */
        newBanks = ctx->pcrAllocatedBanks;
        XMEMCPY(excluded, ctx->pcrExcluded, sizeof(excluded));
        count = FwGetU32(cmd);
        if (count > FWTPM_PCR_BANKS * 4) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        for (c = 0; c < count && rc == 0; c++) {
            UINT16 hashAlg;
            UINT8 sizeOfSelect;
            int bank;

            hashAlg = FwGetU16(cmd);
            sizeOfSelect = FwGetU8(cmd);
            if ((int)sizeOfSelect > cmdSize - cmd->pos) {
                rc = TPM_RC_COMMAND_SIZE;
                break;
            }
            /* An all-zero pcrSelect deallocates the bank, so read it */
            bank = FwGetPcrBankIndex(hashAlg);
            anySelected = 0;
            for (b = 0; b < PCR_SELECT_MAX; b++) {
                selByte = 0;
                if (b < (int)sizeOfSelect) {
                    selByte = (UINT8)(FwGetU8(cmd) & FwPcrImplementedMask(b));
                }
                if (selByte != 0) {
                    anySelected = 1;
                }
                if (bank >= 0) {
                    excluded[bank][b] =
                        (byte)(FwPcrImplementedMask(b) & ~selByte);
                }
            }

            if (bank >= 0) {
                if (anySelected) {
                    newBanks |= (UINT8)(1 << bank);
                }
                else {
                    newBanks &= (UINT8)~(1 << bank);
                    XMEMSET(excluded[bank], 0, sizeof(excluded[bank]));
                }
            }
            /* A known hash with no fwTPM bank is ignored */
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PCR_Allocate(banks=0x%02x)\n", newBanks);
    #endif
        sizeAvailable = (UINT32)(IMPLEMENTATION_PCR * FWTPM_PCR_BANKS *
            TPM_MAX_DIGEST_SIZE);
        for (b = 0; b < FWTPM_PCR_BANKS; b++) {
            if (newBanks & (1u << b)) {
                for (i = 0; i < IMPLEMENTATION_PCR; i++) {
                    if ((excluded[b][i / 8] & (1u << (i % 8))) == 0) {
                        sizeNeeded += (UINT32)TPM2_GetHashDigestSize(
                            FwGetPcrBankAlg(b));
                    }
                }
            }
        }

        /* Storing an empty result would persist "no banks at all" to NV */
        if (newBanks == 0) {
            paramSzPos = FwRspParamsBegin(rsp, cmdTag);
            TPM2_Packet_AppendU8(rsp, 0); /* allocationSuccess = NO */
            TPM2_Packet_AppendU32(rsp, (UINT32)IMPLEMENTATION_PCR);
            TPM2_Packet_AppendU32(rsp, sizeNeeded);
            TPM2_Packet_AppendU32(rsp, sizeAvailable);
            FwRspParamsEnd(rsp, paramSzPos);
            return rc;
        }

        oldAllocPending = ctx->pcrAllocPending;
        oldBanksPending = ctx->pcrAllocatedBanksPending;
        XMEMCPY(oldExcludedPending, ctx->pcrExcludedPending,
            sizeof(oldExcludedPending));
        XMEMCPY(ctx->pcrExcludedPending, excluded, sizeof(excluded));
        ctx->pcrAllocatedBanksPending = newBanks;
        ctx->pcrAllocPending = 1;
        rc = FWTPM_NV_Save(ctx);
        if (rc != TPM_RC_SUCCESS) {
            ctx->pcrAllocPending = oldAllocPending;
            ctx->pcrAllocatedBanksPending = oldBanksPending;
            XMEMCPY(ctx->pcrExcludedPending, oldExcludedPending,
                sizeof(oldExcludedPending));
            return rc;
        }

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU8(rsp, 1); /* allocationSuccess = YES */
        TPM2_Packet_AppendU32(rsp, (UINT32)IMPLEMENTATION_PCR);
        TPM2_Packet_AppendU32(rsp, sizeNeeded);
        TPM2_Packet_AppendU32(rsp, sizeAvailable);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

/* --- TPM2_PCR_SetAuthPolicy (CC 0x012C) --- */
/* Set the authorization policy for a PCR. Platform auth required.
 * Per spec Section 22.6. */
static TPM_RC FwCmd_PCR_SetAuthPolicy(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT16 policySz = 0;
    byte policyBuf[TPM_MAX_DIGEST_SIZE];
    UINT16 hashAlg = TPM_ALG_NULL;
    UINT32 pcrNum = 0;
    int pcrIndex;
    TPM2B_DIGEST oldPcrPolicy;
    TPMI_ALG_HASH oldPcrPolicyAlg;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0 && authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* Parse authPolicy (TPM2B_DIGEST) */
    if (rc == 0) {
        policySz = FwGetU16(cmd);
        if (policySz > sizeof(policyBuf))
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && policySz > 0) {
        TPM2_Packet_ParseBytes(cmd, policyBuf, policySz);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse hashAlg and pcrNum */
    if (rc == 0) {
        hashAlg = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_2);
        if (rc == 0 && hashAlg != TPM_ALG_NULL &&
                TPM2_GetHashDigestSize(hashAlg) <= 0) {
            rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_2;
        }
    }
    if (rc == 0) {
        pcrNum = FwGetU32(cmd);
        rc = FwParamLast(cmd, TPM_RC_3);
        if (rc == 0 && pcrNum > PCR_LAST) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
        }
    }
    /* authPolicy has the digest size of hashAlg, none for TPM_ALG_NULL */
    if (rc == 0 && (int)policySz != ((hashAlg == TPM_ALG_NULL) ? 0 :
            TPM2_GetHashDigestSize(hashAlg))) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

    if (rc == 0) {
        pcrIndex = (int)(pcrNum - PCR_FIRST);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PCR_SetAuthPolicy(pcr=%d, policySz=%d, alg=0x%x)\n",
            pcrIndex, policySz, hashAlg);
    #endif

        oldPcrPolicy = ctx->pcrPolicy[pcrIndex];
        oldPcrPolicyAlg = ctx->pcrPolicyAlg[pcrIndex];
        ctx->pcrPolicy[pcrIndex].size = policySz;
        if (policySz > 0) {
            XMEMCPY(ctx->pcrPolicy[pcrIndex].buffer, policyBuf, policySz);
        }
        ctx->pcrPolicyAlg[pcrIndex] = (policySz > 0) ?
                                      hashAlg : (TPMI_ALG_HASH)TPM_ALG_NULL;
        rc = FWTPM_NV_SavePcrAuth(ctx);
        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            ctx->pcrPolicy[pcrIndex] = oldPcrPolicy;
            ctx->pcrPolicyAlg[pcrIndex] = oldPcrPolicyAlg;
        }
    }

    return rc;
}

/* --- TPM2_PCR_SetAuthValue (CC 0x0183) --- */
/* Set the auth value for a PCR. Per spec Section 22.7. */
static TPM_RC FwCmd_PCR_SetAuthValue(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 pcrHandle = 0;
    UINT16 newAuthSz = 0;
    byte newAuthBuf[TPM_MAX_DIGEST_SIZE];
    int pcrIndex;
    TPM2B_AUTH oldPcrAuth;

    XMEMSET(&oldPcrAuth, 0, sizeof(oldPcrAuth));
    XMEMSET(newAuthBuf, 0, sizeof(newAuthBuf));

    (void)cmdSize;

    pcrHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0 && pcrHandle > PCR_LAST) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* Parse auth (TPM2B_AUTH) */
    if (rc == 0) {
        newAuthSz = FwGetU16(cmd);
        if (newAuthSz > sizeof(newAuthBuf))
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && newAuthSz > 0) {
        TPM2_Packet_ParseBytes(cmd, newAuthBuf, newAuthSz);
    }
    if (rc == 0) {
        rc = FwParamLast(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        newAuthSz = FwAuthTrimSize(newAuthBuf, newAuthSz);
    }

    /* PCR auth must not exceed the SHA-256 bank digest size */
    if (rc == 0 && (int)newAuthSz > TPM2_GetHashDigestSize(TPM_ALG_SHA256)) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

    if (rc == 0) {
        pcrIndex = (int)(pcrHandle - PCR_FIRST);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PCR_SetAuthValue(pcr=%d, authSz=%d)\n",
            pcrIndex, newAuthSz);
    #endif

        oldPcrAuth = ctx->pcrAuth[pcrIndex];
        TPM2_ForceZero(ctx->pcrAuth[pcrIndex].buffer,
            sizeof(ctx->pcrAuth[pcrIndex].buffer));
        ctx->pcrAuth[pcrIndex].size = newAuthSz;
        if (newAuthSz > 0) {
            XMEMCPY(ctx->pcrAuth[pcrIndex].buffer, newAuthBuf, newAuthSz);
        }
        rc = FWTPM_NV_SavePcrAuth(ctx);
        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            TPM2_ForceZero(ctx->pcrAuth[pcrIndex].buffer,
                sizeof(ctx->pcrAuth[pcrIndex].buffer));
            ctx->pcrAuth[pcrIndex] = oldPcrAuth;
        }
    }

    TPM2_ForceZero(newAuthBuf, sizeof(newAuthBuf));
    TPM2_ForceZero(&oldPcrAuth, sizeof(oldPcrAuth));
    return rc;
}

/* Time restarts at each platform power-on (Part 2 Sec.10.10.6). */
static UINT64 FwTimeMs(FWTPM_CTX* ctx)
{
    if (ctx->clockHal.get_ms != NULL) {
        return ctx->clockHal.get_ms(ctx->clockHal.ctx) - ctx->timeBaseMs;
    }
    return 0;
}

/* Changes each time Time restarts (timeEpoch, Part 3 Sec.23.3). A saved
 * session cannot outlive ctxProtectKey, which is new for every FWTPM_Init,
 * so a count of power-ons in this context is enough. */
static UINT32 FwTimeEpoch(const FWTPM_CTX* ctx)
{
    return ctx->timeEpochCount;
}

#if !defined(FWTPM_NO_CLOCK) || !defined(FWTPM_NO_POLICY) || \
    !defined(FWTPM_NO_ATTESTATION)

/* clockInfo.safe is NO with no clock HAL registered: Clock does not advance
 * then, so a value that was reported can be reported again. */
static UINT8 FwClockSafe(const FWTPM_CTX* ctx)
{
    return (UINT8)((ctx->clockSafe && ctx->clockHal.get_ms != NULL) ?
        YES : NO);
}

/* clockInfo.clock is zero with no clock HAL registered (Part 2
 * Sec.10.10.5). What ClockSet stored is reported once there is one. */
static UINT64 FwClockReported(FWTPM_CTX* ctx)
{
    return (ctx->clockHal.get_ms != NULL) ? FWTPM_Clock_GetMs(ctx) : 0;
}
#endif

#ifndef FWTPM_NO_CLOCK
/* --- TPM2_ReadClock (CC 0x0181) --- */
static TPM_RC FwCmd_ReadClock(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc;
    UINT64 clockMs;
    int paramSzPos;

    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    if (rc != 0) {
        return rc;
    }

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: ReadClock\n");
#endif

    /* TPMS_TIME_INFO: time(8) + clock(8) + resetCount(4) +
     *                 restartCount(4) + safe(1)
     * Uses clock HAL (if set) + clockOffset. clockOffset is persisted to NV
     * and can be advanced via ClockSet. */
    clockMs = FwClockReported(ctx);
    paramSzPos = FwRspParamsBegin(rsp, cmdTag);
    TPM2_Packet_AppendU64(rsp, FwTimeMs(ctx)); /* time */
    TPM2_Packet_AppendU64(rsp, clockMs); /* clock */
    TPM2_Packet_AppendU32(rsp, ctx->resetCount);
    TPM2_Packet_AppendU32(rsp, ctx->restartCount);
    TPM2_Packet_AppendU8(rsp, FwClockSafe(ctx));

    FwRspParamsEnd(rsp, paramSzPos);
    return rc;
}

/* --- TPM2_ClockSet (CC 0x0128) --- */
/* Sets the TPM clock to a new value. newTime must be >= current clock. */
static TPM_RC FwCmd_ClockSet(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT64 newTime = 0;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        TPM2_Packet_ParseU64(cmd, &newTime);
        rc = FwParamLast(cmd, TPM_RC_1);
    }

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: ClockSet(auth=0x%x, newTime=%llu)\n",
        authHandle, (unsigned long long)newTime);
#endif

    /* Only owner or platform hierarchy can set clock */
    if (authHandle != TPM_RH_OWNER && authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* New time must be >= current (can only advance) */
    if (rc == 0) {
        UINT64 currentTime = FWTPM_Clock_GetMs(ctx);
        /* The clock may only move forward and may not exceed the TPM's
         * absolute clock limit. */
        if (newTime < currentTime ||
                newTime > 0xFFFF000000000000ULL) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0) {
        UINT64 oldClockOffset = ctx->clockOffset;
        /* Calculate offset: if clock HAL is set, offset = newTime - halTime.
         * If no HAL, offset = newTime directly (original behavior). */
        if (ctx->clockHal.get_ms != NULL) {
            UINT64 halTime = ctx->clockHal.get_ms(ctx->clockHal.ctx);
            ctx->clockOffset = newTime - halTime;
        }
        else {
            ctx->clockOffset = newTime;
        }
        rc = FWTPM_NV_SaveClock(ctx);
        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            ctx->clockOffset = oldClockOffset;
        }
    }

    return rc;
}

/* --- TPM2_ClockRateAdjust (CC 0x0130) --- */
/* Adjusts the rate at which Clock is updated. Software TPM stores the
 * value but does not actually adjust the rate. Per spec Section 29.3. */
static TPM_RC FwCmd_ClockRateAdjust(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT8 rateAdjust = 0;

    (void)cmdSize;
    (void)ctx;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Only owner or platform can adjust clock rate */
    if (rc == 0 && authHandle != TPM_RH_OWNER &&
        authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    if (rc == 0) {
        /* rateAdjust is TPM_CLOCK_ADJUST (INT8 on wire, -3 to +3).
         * Validated only - no-op for software TPM. */
        if (cmd->pos + 1 > cmdSize) {
            rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_1;
        }
        else {
            rateAdjust = FwGetU8(cmd);
            if (rateAdjust > 0x03 && rateAdjust < 0xFD) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
            }
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: ClockRateAdjust(auth=0x%x)\n", authHandle);
    #endif
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}
#endif /* !FWTPM_NO_CLOCK */

/* --- Object management helpers --- */

/** \brief Allocate a free transient object slot and assign a handle.
 *  \return pointer to the object, or NULL if all slots are full. */
static FWTPM_Object* FwAllocObject(FWTPM_CTX* ctx, TPM_HANDLE* outHandle)
{
    int i;
    for (i = 0; i < FWTPM_MAX_OBJECTS; i++) {
        if (!ctx->objects[i].used) {
            XMEMSET(&ctx->objects[i], 0, sizeof(FWTPM_Object));
            ctx->objects[i].privKey = ctx->objectPrivKey[i];
            ctx->objects[i].used = 1;
            ctx->objects[i].clientId = ctx->clientId;
            ctx->objects[i].handle = TRANSIENT_FIRST + (TPM_HANDLE)i;
            if (outHandle != NULL) {
                *outHandle = ctx->objects[i].handle;
            }
            return &ctx->objects[i];
        }
    }
    return NULL;
}

/* stClear is SET in the object or in one of its ancestors */
static int FwObjectStClear(const FWTPM_Object* obj)
{
    return (obj->pub.objectAttributes & TPMA_OBJECT_stClear) != 0 ||
        obj->ancestorStClear;
}

/* An object that can have children: a restricted decryption key that has its
 * sensitive area. A KEYEDHASH one is a derivation parent, which only
 * TPM2_CreateLoaded takes (Part 3 Sec.12.1 and 12.9). */
static int FwObjectIsParent(const FWTPM_Object* obj, int derivation)
{
    return (obj->pub.objectAttributes & TPMA_OBJECT_restricted) != 0 &&
        (obj->pub.objectAttributes & TPMA_OBJECT_decrypt) != 0 &&
        obj->privKeySize > 0 &&
        (derivation || obj->pub.type != TPM_ALG_KEYEDHASH);
}

#ifndef FWTPM_NO_KEY_MIGRATION
/* A storage key in the sense of Part 1 Sec.25.2.3: an asymmetric restricted
 * decryption key. It may be public only, as a Duplicate target. */
static int FwObjectIsStorage(const FWTPM_Object* obj)
{
    return TPM2_GetHashDigestSize(obj->pub.nameAlg) > 0 &&
        (obj->pub.objectAttributes & TPMA_OBJECT_restricted) != 0 &&
        (obj->pub.objectAttributes & TPMA_OBJECT_decrypt) != 0 &&
        (obj->pub.objectAttributes & TPMA_OBJECT_sign) == 0 &&
        (obj->pub.type == TPM_ALG_RSA ||
    #ifdef WOLFTPM_MLKEM
         obj->pub.type == TPM_ALG_MLKEM ||
    #endif
         obj->pub.type == TPM_ALG_ECC);
}
#endif /* !FWTPM_NO_KEY_MIGRATION */

/** \brief Find a loaded object by handle (transient or persistent). */
static FWTPM_Object* FwFindObject(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    int i;
    /* Search transient objects */
    for (i = 0; i < FWTPM_MAX_OBJECTS; i++) {
        if (ctx->objects[i].used && ctx->objects[i].handle == handle) {
            return &ctx->objects[i];
        }
    }
    /* Search persistent objects */
    for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
        if (ctx->persistent[i].used && ctx->persistent[i].handle == handle) {
            return &ctx->persistent[i];
        }
    }
    return NULL;
}

/* Qualified Name of an object whose Name is set (Part 1 Sec.16):
 * nameAlg || H(parent QN || Name). The parent QN of a primary object is the
 * handle of its hierarchy. An external object has no parent and its
 * Qualified Name is its Name. */
static TPM_RC FwComputeQualifiedName(const FWTPM_Object* obj,
    const FWTPM_Object* parent, TPM_HANDLE hierarchy, int external,
    TPM2B_NAME* qualifiedName)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    enum wc_HashType wcHash = FwGetWcHashType(obj->pub.nameAlg);
    int digestSz = TPM2_GetHashDigestSize(obj->pub.nameAlg);
    byte data[2 * sizeof(obj->name.name)];
    word32 dataSz = 0;

    if (external) {
        *qualifiedName = obj->name;
        return TPM_RC_SUCCESS;
    }
    if (wcHash == WC_HASH_TYPE_NONE || digestSz <= 0 ||
            digestSz + 2 > (int)sizeof(qualifiedName->name) ||
            obj->name.size > sizeof(obj->name.name) ||
            (parent != NULL &&
             parent->qualifiedName.size > sizeof(obj->name.name))) {
        return TPM_RC_HASH;
    }
    if (parent != NULL) {
        XMEMCPY(data, parent->qualifiedName.name, parent->qualifiedName.size);
        dataSz = parent->qualifiedName.size;
    }
    else {
        FwStoreU32BE(data, hierarchy);
        dataSz = 4;
    }
    XMEMCPY(data + dataSz, obj->name.name, obj->name.size);
    dataSz += obj->name.size;
    if (wc_Hash(wcHash, data, dataSz, qualifiedName->name + 2,
            (word32)digestSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        FwStoreU16BE(qualifiedName->name, obj->pub.nameAlg);
        qualifiedName->size = (UINT16)(digestSz + 2);
    }
    return rc;
}

/** \brief Free an object slot, securely zeroing all key material. */
static void FwFreeObject(FWTPM_Object* obj)
{
    if (obj != NULL) {
        if ((obj->handle & 0xFF000000UL) == PERSISTENT_FIRST) {
            FwPersistentFree(obj);
            return;
        }
        if (obj->privKey != NULL) {
            TPM2_ForceZero(obj->privKey, FWTPM_MAX_PRIVKEY_DER);
        }
        TPM2_ForceZero(obj, sizeof(FWTPM_Object));
    }
}

static void FwFlushAllObjects(FWTPM_CTX* ctx)
{
    int i;
    for (i = 0; i < FWTPM_MAX_OBJECTS; i++) {
        if (ctx->objects[i].used) {
            FwFreeObject(&ctx->objects[i]);
        }
    }
}

/* Flush the transient objects of one hierarchy. A legacy-provenance
 * transient (hierarchy 0, a child of a pre-upgrade persistent object) goes
 * with owner or endorsement so it cannot outlive its hierarchy. */
static void FwFlushHierarchyObjects(FWTPM_CTX* ctx, UINT32 hierarchy)
{
    int i;
    int flushUnknown = (hierarchy == TPM_RH_OWNER ||
                        hierarchy == TPM_RH_ENDORSEMENT);
    for (i = 0; i < FWTPM_MAX_OBJECTS; i++) {
        if (ctx->objects[i].used &&
            (ctx->objects[i].hierarchy == hierarchy ||
             (flushUnknown && ctx->objects[i].hierarchy == 0))) {
            FwFreeObject(&ctx->objects[i]);
        }
    }
}

/* Hierarchies whose transient objects ctx->pendingClear flushes after the
 * response auth is built */
#define FW_PENDING_FLUSH_OWNER       0x1
#define FW_PENDING_FLUSH_ENDORSEMENT 0x2
#define FW_PENDING_FLUSH_PLATFORM    0x4

/* --- Session management helpers --- */

/* Saved sessions retain their handles even after their RAM slots are free.
 * HMAC and policy sessions share one index space, as TPM_CAP_HANDLES reports
 * saved sessions of both types under the HMAC session range. */
static int FwSessionHandleInUse(const FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    int i;
    for (i = 0; i < FWTPM_MAX_SESSIONS; i++) {
        if (ctx->sessions[i].used && (ctx->sessions[i].handle &
                HR_HANDLE_MASK) == (handle & HR_HANDLE_MASK)) {
            return 1;
        }
    }
#ifndef FWTPM_NO_CONTEXT
    for (i = 0; i < ctx->contextLiveCount; i++) {
        if ((ctx->contextLiveHandle[i] & HR_HANDLE_MASK) ==
                (handle & HR_HANDLE_MASK)) {
            return 1;
        }
    }
#endif
    return 0;
}

/** \brief Allocate a free session slot for HMAC, policy, or trial session. */
static FWTPM_Session* FwAllocSession(FWTPM_CTX* ctx, TPM_SE sessionType,
    TPM_HANDLE* outHandle)
{
    int i;
    for (i = 0; i < FWTPM_MAX_SESSIONS; i++) {
        if (!ctx->sessions[i].used) {
            TPM_HANDLE handle = sessionType == TPM_SE_HMAC ?
                HMAC_SESSION_FIRST : POLICY_SESSION_FIRST;
            while (FwSessionHandleInUse(ctx, handle)) {
                handle++;
            }
            XMEMSET(&ctx->sessions[i], 0, sizeof(FWTPM_Session));
            ctx->sessions[i].used = 1;
            ctx->sessions[i].clientId = ctx->clientId;
            ctx->sessions[i].handle = handle;
            ctx->sessions[i].sessionType = sessionType;
            if (outHandle != NULL) {
                *outHandle = ctx->sessions[i].handle;
            }
            return &ctx->sessions[i];
        }
    }
    return NULL;
}

/** \brief Find an active session by handle. */
static FWTPM_Session* FwFindSession(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    int i;
    for (i = 0; i < FWTPM_MAX_SESSIONS; i++) {
        if (ctx->sessions[i].used && ctx->sessions[i].handle == handle) {
            return &ctx->sessions[i];
        }
    }
    return NULL;
}

/** \brief Free a session slot, securely zeroing session key material. */
static void FwFreeSession(FWTPM_CTX* ctx, FWTPM_Session* sess)
{
    if (sess != NULL) {
    #ifndef FWTPM_NO_AUDIT
        if (ctx->auditExclusive == sess->handle) {
            ctx->auditExclusive = 0;
        }
    #else
        (void)ctx;
    #endif
        TPM2_ForceZero(sess, sizeof(FWTPM_Session));
    }
}

static void FwFlushAllSessions(FWTPM_CTX* ctx)
{
    int i;
    for (i = 0; i < FWTPM_MAX_SESSIONS; i++) {
        if (ctx->sessions[i].used) {
            FwFreeSession(ctx, &ctx->sessions[i]);
        }
    }
}

#ifndef FWTPM_NO_CONTEXT
static void FwRemoveSavedContext(FWTPM_CTX* ctx, int idx)
{
    int i;

    if (idx < 0 || idx >= ctx->contextLiveCount) {
        return;
    }
    for (i = idx; i < ctx->contextLiveCount - 1; i++) {
        ctx->contextLive[i] = ctx->contextLive[i + 1];
        ctx->contextLiveHandle[i] = ctx->contextLiveHandle[i + 1];
        ctx->contextLiveClient[i] = ctx->contextLiveClient[i + 1];
    }
    ctx->contextLiveCount--;
}

static int FwFlushSavedSession(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    int i;

    for (i = 0; i < ctx->contextLiveCount; i++) {
        if (ctx->contextLiveHandle[i] == handle) {
            FwRemoveSavedContext(ctx, i);
        #ifndef FWTPM_NO_AUDIT
            if (ctx->auditExclusive == handle) {
                ctx->auditExclusive = 0;
            }
        #endif
            return 1;
        }
    }
    return 0;
}
#endif

void FWTPM_ResetCommandClient(FWTPM_CTX* ctx)
{
#if !defined(FWTPM_NO_HASH_CMDS) || defined(WOLFTPM_MLDSA)
    int i;
#endif
    if (ctx == NULL) {
        return;
    }
    FwFlushAllObjects(ctx);
    FwFlushAllSessions(ctx);
#ifndef FWTPM_NO_CONTEXT
    /* Saved-context replay set belongs to the prior client */
    ctx->contextLiveCount = 0;
#endif
#ifndef FWTPM_NO_HASH_CMDS
    for (i = 0; i < FWTPM_MAX_HASH_SEQ; i++) {
        if (ctx->hashSeq[i].used) {
            FwFreeHashSeq(&ctx->hashSeq[i]);
        }
    }
#endif
#ifdef WOLFTPM_MLDSA
    for (i = 0; i < FWTPM_MAX_SIGN_SEQ; i++) {
        if (ctx->signSeq[i].used) {
            FwFreeSignSeq(&ctx->signSeq[i]);
        }
    }
#endif
}

void FWTPM_SetCommandClient(FWTPM_CTX* ctx, UINT32 clientId)
{
    if (ctx != NULL) {
        ctx->clientId = clientId;
    }
}

void FWTPM_FlushCommandClient(FWTPM_CTX* ctx, UINT32 clientId)
{
    int i;

    if (ctx == NULL) {
        return;
    }
    for (i = 0; i < FWTPM_MAX_OBJECTS; i++) {
        if (ctx->objects[i].used && ctx->objects[i].clientId == clientId) {
            FwFreeObject(&ctx->objects[i]);
        }
    }
    for (i = 0; i < FWTPM_MAX_SESSIONS; i++) {
        if (ctx->sessions[i].used && ctx->sessions[i].clientId == clientId) {
            FwFreeSession(ctx, &ctx->sessions[i]);
        }
    }
#ifndef FWTPM_NO_CONTEXT
    for (i = ctx->contextLiveCount - 1; i >= 0; i--) {
        if (ctx->contextLiveClient[i] == clientId) {
            FwRemoveSavedContext(ctx, i);
        }
    }
#endif
#ifndef FWTPM_NO_HASH_CMDS
    for (i = 0; i < FWTPM_MAX_HASH_SEQ; i++) {
        if (ctx->hashSeq[i].used && ctx->hashSeq[i].clientId == clientId) {
            FwFreeHashSeq(&ctx->hashSeq[i]);
        }
    }
#endif
#ifdef WOLFTPM_MLDSA
    for (i = 0; i < FWTPM_MAX_SIGN_SEQ; i++) {
        if (ctx->signSeq[i].used && ctx->signSeq[i].clientId == clientId) {
            FwFreeSignSeq(&ctx->signSeq[i]);
        }
    }
#endif
}

/* Append TPMS_CREATION_DATA (Part 2 Sec.15.1). creationPcr points at the
 * TPML_PCR_SELECTION of the command, creationPcrSz is the rest of the command
 * from there, and parent is NULL when parentHandle is a permanent handle. */
static TPM_RC FwAppendCreationData(FWTPM_CTX* ctx, TPM2_Packet* rsp,
    TPM_HANDLE parentHandle, FWTPM_Object* parent, TPMI_ALG_HASH nameAlg,
    const byte* creationPcr, UINT32 creationPcrSz, const byte* outsideInfo,
    UINT16 outsideInfoSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(nameAlg);
    int dSz = TPM2_GetHashDigestSize(nameAlg);
    byte pcrDigest[TPM_MAX_DIGEST_SIZE];
    UINT32 count = 0;
    UINT32 s;
    int hashInit = 0;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0 && (wcHash == WC_HASH_TYPE_NONE || dSz <= 0)) {
        rc = TPM_RC_HASH;
    }
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }

    /* pcrSelect, less the PCR that are not implemented or allocated, and
     * pcrDigest over the PCR that are left */
    if (rc == 0 && creationPcrSz < 4) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        count = FwLoadU32BE(creationPcr);
        if (count > HASH_COUNT) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        creationPcr += 4;
        creationPcrSz -= 4;
        TPM2_Packet_AppendU32(rsp, count);
    }
    for (s = 0; s < count && rc == 0; s++) {
        UINT16 hashAlg;
        UINT8 sizeofSelect;
        int bank, bankDSz;
        int j, bit;

        if (creationPcrSz < 3) {
            rc = TPM_RC_SIZE;
            break;
        }
        hashAlg = FwLoadU16BE(creationPcr);
        sizeofSelect = creationPcr[2];
        if (sizeofSelect > PCR_SELECT_MAX || sizeofSelect > creationPcrSz - 3) {
            rc = TPM_RC_SIZE;
            break;
        }
        bank = FwGetPcrBankIndex(hashAlg);
        bankDSz = TPM2_GetHashDigestSize(hashAlg);
        creationPcr += 3;
        creationPcrSz -= 3 + (UINT32)sizeofSelect;
        TPM2_Packet_AppendU16(rsp, hashAlg);
        TPM2_Packet_AppendU8(rsp, sizeofSelect);
        for (j = 0; j < (int)sizeofSelect && rc == 0; j++) {
            byte sel = (byte)(creationPcr[j] &
                FwPcrAllocatedMask(ctx, bank, j));
            TPM2_Packet_AppendU8(rsp, sel);
            for (bit = 0; bit < 8 && rc == 0; bit++) {
                if ((sel & (1 << bit)) != 0 &&
                        wc_HashUpdate(hashCtx, wcHash,
                            FWTPM_PCR_DIGEST(ctx, j * 8 + bit, bank),
                            (word32)bankDSz) != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
        }
        creationPcr += sizeofSelect;
    }
    if (rc == 0 && wc_HashFinal(hashCtx, wcHash, pcrDigest) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (hashInit) {
        wc_HashFree(hashCtx, wcHash);
    }

    if (rc == 0) {
        TPM2_Packet_AppendU16(rsp, (UINT16)dSz);
        TPM2_Packet_AppendBytes(rsp, pcrDigest, dSz);
        /* TPMA_LOCALITY: one bit for each of localities 0-4 */
        TPM2_Packet_AppendU8(rsp, (ctx->activeLocality < 5) ?
            (UINT8)(1 << ctx->activeLocality) : (UINT8)ctx->activeLocality);
        if (parent == NULL) {
            TPM2_Packet_AppendU16(rsp, TPM_ALG_NULL);
            TPM2_Packet_AppendU16(rsp, 4); /* parentName */
            TPM2_Packet_AppendU32(rsp, parentHandle);
            TPM2_Packet_AppendU16(rsp, 4); /* parentQualifiedName */
            TPM2_Packet_AppendU32(rsp, parentHandle);
        }
        else {
            if (parent->name.size == 0) {
                rc = FwComputeObjectName(parent);
            }
            TPM2_Packet_AppendU16(rsp, parent->pub.nameAlg);
            TPM2_Packet_AppendU16(rsp, parent->name.size);
            TPM2_Packet_AppendBytes(rsp, (byte*)parent->name.name,
                parent->name.size);
            TPM2_Packet_AppendU16(rsp, parent->qualifiedName.size);
            TPM2_Packet_AppendBytes(rsp, (byte*)parent->qualifiedName.name,
                parent->qualifiedName.size);
        }
        TPM2_Packet_AppendU16(rsp, outsideInfoSz);
        TPM2_Packet_AppendBytes(rsp, (byte*)outsideInfo, outsideInfoSz);
    }

    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* Set the seedValue of a primary object, for the object types that have one
 * (see FwCreateSeedValue). It is derived from the hierarchy seed so that the
 * same template gives the same object, and unique of a KEYEDHASH or
 * SYMCIPHER primary is computed from it. A cached KEYEDHASH or SYMCIPHER
 * primary whose unique is not the one it gives was created without a
 * seedValue and stays as it is. */
static TPM_RC FwPrimarySeedValue(const byte* seed, const byte* hashUnique,
    int hashUniqueSz, int cached, FWTPM_Object* obj)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMT_PUBLIC* pub = &obj->pub;
    int digestSz = TPM2_GetHashDigestSize(pub->nameAlg);
    int isSym = (pub->type == TPM_ALG_KEYEDHASH ||
        pub->type == TPM_ALG_SYMCIPHER);
    int uSz;
    byte unique[TPM_MAX_DIGEST_SIZE];

    if (!isSym && ((pub->objectAttributes & TPMA_OBJECT_restricted) == 0 ||
            (pub->objectAttributes & TPMA_OBJECT_sign) != 0)) {
        return TPM_RC_SUCCESS;
    }
    if (digestSz <= 0 || digestSz > (int)sizeof(obj->seedValue.buffer)) {
        rc = TPM_RC_HASH;
    }
    else if (TPM2_KDFa_ex(pub->nameAlg, seed, FWTPM_SEED_SIZE, "SEEDVALUE",
            hashUnique, (UINT32)hashUniqueSz, NULL, 0,
            obj->seedValue.buffer, (UINT32)digestSz) != digestSz) {
        rc = TPM_RC_FAILURE;
    }
    else {
        obj->seedValue.size = (UINT16)digestSz;
    }
    if (rc == 0 && isSym) {
        /* keyedHash and sym share the layout of unique */
        uSz = FwComputeSymUnique(pub, obj->seedValue.buffer,
            obj->seedValue.size, obj->privKey, obj->privKeySize, unique);
        if (uSz == (int)TPM_RC_MEMORY) {
            rc = TPM_RC_MEMORY;
        }
        else if (uSz != digestSz) {
            rc = TPM_RC_FAILURE;
        }
        else if (!cached) {
            pub->unique.keyedHash.size = (UINT16)uSz;
            XMEMCPY(pub->unique.keyedHash.buffer, unique, (size_t)uSz);
        }
        else if ((int)pub->unique.keyedHash.size != uSz ||
                XMEMCMP(pub->unique.keyedHash.buffer, unique,
                    (size_t)uSz) != 0) {
            TPM2_ForceZero(&obj->seedValue, sizeof(obj->seedValue));
        }
    }
    TPM2_ForceZero(unique, sizeof(unique));
    return rc;
}

/* --- TPM2_CreatePrimary (CC 0x0131) --- */
static TPM_RC FwCmd_CreatePrimary(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 primaryHandle = 0;
    TPM2B_AUTH userAuth;
    FWTPM_DECLARE_VAR(inPublic, TPM2B_PUBLIC);
    UINT16 outsideInfoSize = 0;
    UINT32 creationPcrCount = 0;
    FWTPM_Object* obj = NULL;
    TPM_HANDLE objHandle = 0;
    byte* seed;
    int paramSzPos = 0;
    byte templateHash[WC_SHA256_DIGEST_SIZE];
    FWTPM_PrimaryCache* cached = NULL;
    int cacheIdx;
    int cdStart;
    int outsideInfoPos = 0, creationPcrPos = 0;
    FWTPM_DECLARE_BUF(sensData, FWTPM_MAX_DATA_BUF);
    UINT16 sensDataSize = 0;
    byte hashUnique[TPM_MAX_DIGEST_SIZE];
    int hashUniqueSz = 0;

    FWTPM_CALLOC_VAR(inPublic, TPM2B_PUBLIC);
    FWTPM_CALLOC_BUF(sensData, FWTPM_MAX_DATA_BUF);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse primary handle (hierarchy) */
    if (rc == 0) {
        primaryHandle = FwGetU32(cmd);
        seed = FwGetHierarchySeed(ctx, primaryHandle);
        if (seed == NULL) {
            rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Skip auth area if sessions tag */
    if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse inSensitive (TPM2B_SENSITIVE_CREATE) — capture data for
     * symmetric primary key derivation and hashUnique computation */
    if (rc == 0) {
        rc = TPM2_Packet_ParseSensitiveCreate(cmd, cmdSize, &userAuth,
            sensData, (int)FWTPM_SIZEOF_BUF(sensData, FWTPM_MAX_DATA_BUF), &sensDataSize);
    }
    /* A TPM2B_SENSITIVE_DATA holds at most MAX_SYM_DATA octets */
    if (rc == 0 && sensDataSize > MAX_SYM_DATA) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

    /* Parse inPublic (TPM2B_PUBLIC) */
    if (rc == 0) {
        rc = FwParsePublic(cmd, inPublic, TPM_RC_2);
    }

    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePublicTemplate(&inPublic->publicArea,
            0), TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwRcAddIndex(FwTestCreateParms(&inPublic->publicArea),
            TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwValidateCreateAttributes(&inPublic->publicArea, NULL,
            sensDataSize);
    }
#ifdef WOLFTPM_V185
    if (rc == 0) {
        rc = FwValidateLimitedAttributes(&inPublic->publicArea);
    }
#endif /* WOLFTPM_V185 */
    if (rc == 0) {
        rc = FwCheckCreateAuthSize(&userAuth, inPublic->publicArea.nameAlg);
    }
    /* Parse outsideInfo (TPM2B_DATA) */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        outsideInfoSize = FwGetU16(cmd);
        if (cmd->pos + outsideInfoSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (outsideInfoSize > sizeof(((TPM2B_DATA*)0)->buffer)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        outsideInfoPos = cmd->pos;
        cmd->pos += outsideInfoSize;
    }

    /* Parse creationPCR (TPML_PCR_SELECTION) */
    if (rc == 0) {
        if (cmd->pos + 4 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        UINT32 s;
        creationPcrPos = cmd->pos;
        creationPcrCount = FwGetU32(cmd);
        if (creationPcrCount > HASH_COUNT) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_4;
        }
        for (s = 0; s < creationPcrCount && rc == 0; s++) {
            UINT16 pcrHashAlg;
            UINT8 selectSize;
            if (cmd->pos + 3 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
                break;
            }
            pcrHashAlg = FwGetU16(cmd);
            selectSize = FwGetU8(cmd);
            if (FwGetWcHashType(pcrHashAlg) == WC_HASH_TYPE_NONE) {
                rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_4;
                break;
            }
            if (selectSize < PCR_SELECT_MIN || selectSize > PCR_SELECT_MAX) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_4;
                break;
            }
            if (cmd->pos + selectSize > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
                break;
            }
            cmd->pos += selectSize;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Compute hashUnique = H(sensData || unique) for seed-based derivation.
     * Per TPM 2.0 Part 1 Section 26.1. */
    if (rc == 0) {
        const byte* uBuf = NULL;
        int uSz = 0;
#ifdef HAVE_ECC
        byte eccUniqueBuf[MAX_ECC_KEY_BYTES * 2];
#endif
        switch (inPublic->publicArea.type) {
#ifndef NO_RSA
            case TPM_ALG_RSA:
                uBuf = inPublic->publicArea.unique.rsa.buffer;
                uSz = (int)inPublic->publicArea.unique.rsa.size;
                break;
#endif
#ifdef HAVE_ECC
            case TPM_ALG_ECC: {
                /* Concatenate x || y into a temp buffer */
                int xSz = (int)inPublic->publicArea.unique.ecc.x.size;
                int ySz = (int)inPublic->publicArea.unique.ecc.y.size;
                if (xSz + ySz <= (int)sizeof(eccUniqueBuf)) {
                    XMEMCPY(eccUniqueBuf,
                        inPublic->publicArea.unique.ecc.x.buffer, xSz);
                    XMEMCPY(eccUniqueBuf + xSz,
                        inPublic->publicArea.unique.ecc.y.buffer, ySz);
                    uBuf = eccUniqueBuf;
                    uSz = xSz + ySz;
                }
                break;
            }
#endif
            case TPM_ALG_KEYEDHASH:
                uBuf = inPublic->publicArea.unique.keyedHash.buffer;
                uSz = (int)inPublic->publicArea.unique.keyedHash.size;
                break;
            case TPM_ALG_SYMCIPHER:
                uBuf = inPublic->publicArea.unique.sym.buffer;
                uSz = (int)inPublic->publicArea.unique.sym.size;
                break;
#ifdef WOLFTPM_V185
            /* MLDSA / HASH_MLDSA / MLKEM: only feed user-supplied unique
             * bytes into hashUnique, not the raw buffer. A size==0 arm
             * must not read the uninitialized buffer pointer. */
#ifdef WOLFTPM_MLDSA
            case TPM_ALG_MLDSA:
#endif
#ifdef WOLFTPM_HASH_MLDSA
            case TPM_ALG_HASH_MLDSA:
#endif
                if (inPublic->publicArea.unique.mldsa.size > 0) {
                    uBuf = inPublic->publicArea.unique.mldsa.buffer;
                    uSz = (int)inPublic->publicArea.unique.mldsa.size;
                }
                break;
            case TPM_ALG_MLKEM:
                if (inPublic->publicArea.unique.mlkem.size > 0) {
                    uBuf = inPublic->publicArea.unique.mlkem.buffer;
                    uSz = (int)inPublic->publicArea.unique.mlkem.size;
                }
                break;
#endif /* WOLFTPM_V185 */
            default:
                break;
        }
        hashUniqueSz = FwComputeHashUnique(inPublic->publicArea.nameAlg,
            sensData, (int)sensDataSize, uBuf, uSz, hashUnique);
        if (hashUniqueSz == TPM_RC_MEMORY) {
            rc = TPM_RC_MEMORY;
            hashUniqueSz = 0;
        }
        else if (hashUniqueSz !=
                TPM2_GetHashDigestSize(inPublic->publicArea.nameAlg)) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Hash the public template + sensData for cache lookup */
    if (rc == 0) {
        rc = FwHashOneShot(TPM_ALG_SHA256,
            (byte*)&inPublic->publicArea,
            (word32)sizeof(inPublic->publicArea),
            sensData, (word32)sensDataSize,
            templateHash);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Check primary key cache for matching hierarchy + template */
    if (rc == 0) {
        for (cacheIdx = 0; cacheIdx < FWTPM_MAX_PRIMARY_CACHE; cacheIdx++) {
            if (ctx->primaryCache[cacheIdx].used &&
                ctx->primaryCache[cacheIdx].hierarchy == primaryHandle &&
                TPM2_ConstantCompare(ctx->primaryCache[cacheIdx].templateHash,
                    templateHash, WC_SHA256_DIGEST_SIZE) == 0) {
                cached = &ctx->primaryCache[cacheIdx];
                break;
            }
        }
    }

    /* Allocate transient object slot */
    if (rc == 0) {
        obj = FwAllocObject(ctx, &objHandle);
        if (obj == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }

    if (rc == 0) {
        /* Copy template to object's public area */
        XMEMCPY(&obj->pub, &inPublic->publicArea, sizeof(TPMT_PUBLIC));
        XMEMCPY(&obj->authValue, &userAuth, sizeof(TPM2B_AUTH));
        obj->hierarchy = primaryHandle;

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: CreatePrimary(hierarchy=0x%x, type=%d, handle=0x%x%s)\n",
            primaryHandle, inPublic->publicArea.type, objHandle,
            cached ? ", cached" : "");
    #endif
    }

    if (rc == 0 && cached != NULL) {
        /* Use cached key material */
        XMEMCPY(&obj->pub, &cached->pub, sizeof(TPMT_PUBLIC));
        rc = (TPM_RC)FwKeyStoredToDer(ctx, &cached->pub, cached->privKey,
            cached->privKeySize, cached->privKeyPrime, obj->privKey,
            FWTPM_MAX_PRIVKEY_DER, &obj->privKeySize);
    }

    if (rc == 0 && cached == NULL) {
        /* Derive key from hierarchy seed per TPM 2.0 Part 1 Section 26.
         * Same seed + same template = same key (deterministic). */
        switch (inPublic->publicArea.type) {
#ifndef NO_RSA
            case TPM_ALG_RSA: {
            #ifdef WOLFSSL_KEY_GEN
                int derSz = 0;
                rc = FwDeriveRsaPrimaryKey(inPublic->publicArea.nameAlg,
                    seed, hashUnique, hashUniqueSz,
                    inPublic->publicArea.parameters.rsaDetail.keyBits,
                    inPublic->publicArea.parameters.rsaDetail.exponent,
                    &ctx->rng,
                    &obj->pub.unique.rsa,
                    obj->privKey, FWTPM_MAX_PRIVKEY_DER, &derSz);
                if (rc == 0) {
                    obj->privKeySize = derSz;
                }
            #else
                rc = TPM_RC_COMMAND_CODE;
            #endif /* WOLFSSL_KEY_GEN */
                break;
            }
#endif /* !NO_RSA */

#ifdef HAVE_ECC
            case TPM_ALG_ECC: {
                int derSz = 0;
                rc = FwDeriveEccPrimaryKey(inPublic->publicArea.nameAlg,
                    seed, hashUnique, hashUniqueSz,
                    inPublic->publicArea.parameters.eccDetail.curveID,
                    &ctx->rng,
                    &obj->pub.unique.ecc,
                    obj->privKey, FWTPM_MAX_PRIVKEY_DER, &derSz);
                if (rc == 0) {
                    obj->privKeySize = derSz;
                }
                break;
            }
#endif /* HAVE_ECC */

#ifdef WOLFTPM_MLDSA
            /* ML-DSA primary key: derive 32-byte seed xi via KDFa, then run
             * FIPS 204 deterministic keygen. Private material on the wire
             * is the seed itself per TCG Part 2 Table 210. */
            case TPM_ALG_MLDSA:
#ifdef WOLFTPM_HASH_MLDSA
            case TPM_ALG_HASH_MLDSA:
#endif
            {
                const char* label = (inPublic->publicArea.type == TPM_ALG_MLDSA)
                    ? "MLDSA" : "HASH_MLDSA";
                TPMI_MLDSA_PARAMETER_SET ps =
                    (inPublic->publicArea.type == TPM_ALG_MLDSA)
                        ? inPublic->publicArea.parameters.mldsaDetail.parameterSet
                        : inPublic->publicArea.parameters.hash_mldsaDetail
                              .parameterSet;

                /* Part 2 Sec.12.2.3.6: a TPM that does not support external-μ
                 * MUST return TPM_RC_EXT_MU at object creation when
                 * allowExternalMu=YES. fwTPM does not yet implement μ-direct
                 * sign/verify, so reject the unsupported request up front
                 * instead of letting it succeed and fail later at
                 * SignDigest/VerifyDigestSignature time. */
                if (inPublic->publicArea.type == TPM_ALG_MLDSA &&
                    inPublic->publicArea.parameters.mldsaDetail.allowExternalMu
                        == YES) {
                    rc = TPM_RC_EXT_MU;
                    break;
                }

                rc = FwDeriveMldsaPrimaryKeySeed(inPublic->publicArea.nameAlg,
                    seed, hashUnique, hashUniqueSz,
                    label, obj->privKey);
                if (rc == 0) {
                    obj->privKeySize = MAX_MLDSA_PRIV_SEED_SIZE;
                    rc = FwGenerateMldsaKey(ps, obj->privKey,
                        &obj->pub.unique.mldsa);
                }
                break;
            }

#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
            /* ML-KEM primary key: derive 64-byte seed (d||z) via KDFa, then
             * run FIPS 203 deterministic keygen. Private material on the
             * wire is the seed per TCG Part 2 Table 206. */
            case TPM_ALG_MLKEM: {
                TPMI_MLKEM_PARAMETER_SET ps =
                    inPublic->publicArea.parameters.mlkemDetail.parameterSet;

                rc = FwDeriveMlkemPrimaryKeySeed(inPublic->publicArea.nameAlg,
                    seed, hashUnique, hashUniqueSz,
                    obj->privKey);
                if (rc == 0) {
                    obj->privKeySize = MAX_MLKEM_PRIV_SEED_SIZE;
                    rc = FwGenerateMlkemKey(ps, obj->privKey,
                        &obj->pub.unique.mlkem);
                }
                break;
            }
#endif /* WOLFTPM_MLKEM */

            case TPM_ALG_KEYEDHASH: {
                /* HMAC key or sealed data object.
                 * If caller supplied sensitive.data, use it directly;
                 * otherwise derive from seed via KDFa. */
                TPMI_ALG_HASH hashAlg;
                TPMI_ALG_KEYEDHASH_SCHEME scheme;
                int keySz;

                scheme = inPublic->publicArea.parameters.keyedHashDetail
                    .scheme.scheme;
                if (scheme == TPM_ALG_HMAC) {
                    hashAlg = inPublic->publicArea.parameters.keyedHashDetail
                        .scheme.details.hmac.hashAlg;
                    keySz = TPM2_GetHashDigestSize(hashAlg);
                    if (keySz <= 0) {
                        rc = TPM_RC_HASH;
                    }
                }
                else {
                    keySz = TPM2_GetHashDigestSize(
                        inPublic->publicArea.nameAlg);
                    if (keySz <= 0)
                        keySz = TPM_SHA256_DIGEST_SIZE;
                }

                if (rc == 0 && sensDataSize > 0 &&
                        (inPublic->publicArea.objectAttributes &
                         TPMA_OBJECT_sensitiveDataOrigin) == 0) {
                    /* Use caller-supplied key material */
                #if MAX_SYM_DATA > FWTPM_MAX_PRIVKEY_DER
                    if (sensDataSize > (UINT16)FWTPM_MAX_PRIVKEY_DER) {
                        rc = TPM_RC_SIZE;
                    }
                #endif
                    if (rc == 0) {
                        rc = FwCheckCreateKeyedHashSize(
                            &inPublic->publicArea, sensDataSize);
                    }
                    if (rc == 0) {
                        XMEMCPY(obj->privKey, sensData, sensDataSize);
                        obj->privKeySize = (int)sensDataSize;
                    }
                }
                else if (rc == 0) {
                    /* Derive from hierarchy seed per spec Section 26.1 */
                    rc = FwDeriveSymmetricPrimaryKey(
                        inPublic->publicArea.nameAlg, seed,
                        hashUnique, hashUniqueSz,
                        "KEYEDHASH", obj->privKey, keySz);
                    if (rc == 0) {
                        obj->privKeySize = keySz;
                    }
                }
                break;
            }

#ifndef NO_AES
            case TPM_ALG_SYMCIPHER: {
                /* AES symmetric key — derive from hierarchy seed */
                int keyBits = (int)inPublic->publicArea.parameters
                    .symDetail.sym.keyBits.sym;
                int keySz = keyBits / 8;

                if (keySz <= 0 || keySz > 32) {
                    rc = TPM_RC_KEY_SIZE;
                }

                if (rc == 0 && sensDataSize > 0 &&
                        (inPublic->publicArea.objectAttributes &
                         TPMA_OBJECT_sensitiveDataOrigin) == 0) {
                    if ((int)sensDataSize != keySz) {
                        rc = TPM_RC_KEY_SIZE;
                    }
                    else {
                        XMEMCPY(obj->privKey, sensData, sensDataSize);
                    }
                }
                else if (rc == 0) {
                    rc = FwDeriveSymmetricPrimaryKey(
                        inPublic->publicArea.nameAlg, seed,
                        hashUnique, hashUniqueSz,
                        "SYMCIPHER", obj->privKey, keySz);
                }
                if (rc == 0) {
                    obj->privKeySize = keySz;
                }
                break;
            }
#endif /* !NO_AES */

            default:
                rc = TPM_RC_TYPE | TPM_RC_P | TPM_RC_2;
                break;
        }
    }

    if (rc == 0) {
        rc = FwPrimarySeedValue(seed, hashUnique, hashUniqueSz,
            cached != NULL, obj);
    }

    /* Store in primary key cache */
    if (rc == 0 && cached == NULL) {
        for (cacheIdx = 0; cacheIdx < FWTPM_MAX_PRIMARY_CACHE; cacheIdx++) {
            if (!ctx->primaryCache[cacheIdx].used) {
                /* A key the pool has no room for is derived again next
                 * time */
                if (FwKeyStore(ctx, &ctx->primaryCache[cacheIdx].privKey,
                        &ctx->primaryCache[cacheIdx].privKeySize,
                        &ctx->primaryCache[cacheIdx].privKeyPrime, &obj->pub,
                        obj->privKey, obj->privKeySize, 0) != 0) {
                    break;
                }
                ctx->primaryCache[cacheIdx].used = 1;
                ctx->primaryCache[cacheIdx].hierarchy = primaryHandle;
                XMEMCPY(ctx->primaryCache[cacheIdx].templateHash, templateHash,
                    WC_SHA256_DIGEST_SIZE);
                XMEMCPY(&ctx->primaryCache[cacheIdx].pub, &obj->pub,
                    sizeof(TPMT_PUBLIC));
                /* Persist cache entry to NV journal */
                FWTPM_NV_SavePrimaryCache(ctx, cacheIdx);
                break;
            }
        }
    }

    /* Compute object name */
    if (rc == 0) {
        rc = FwComputeObjectName(obj);
    }
    if (rc == 0) {
        rc = FwComputeQualifiedName(obj, NULL, primaryHandle, 0,
            &obj->qualifiedName);
    }

    /* --- Build response --- */
    if (rc == 0) {
        int cdMarkPos;

        /* objectHandle */
        TPM2_Packet_AppendU32(rsp, objHandle);

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* outPublic (TPM2B_PUBLIC) */
        FwAppendPublic(rsp, &obj->pub);

        /* creationData (TPM2B_CREATION_DATA) */
        TPM2_Packet_MarkU16(rsp, &cdMarkPos);
        cdStart = rsp->pos; /* start of TPMS_CREATION_DATA */
        rc = FwAppendCreationData(ctx, rsp, primaryHandle, NULL,
            obj->pub.nameAlg, cmd->buf + creationPcrPos,
            (UINT32)(cmdSize - creationPcrPos),
            cmd->buf + outsideInfoPos, outsideInfoSize);
        TPM2_Packet_PlaceU16(rsp, cdMarkPos);

        if (rc == 0) {
            rc = FwAppendCreationHashAndTicket(ctx, rsp, primaryHandle,
                obj->pub.nameAlg, cdStart, rsp->pos - cdStart,
                (byte*)obj->name.name, obj->name.size);
        }

        /* name (TPM2B_NAME) - inside parameter area per spec */
        TPM2_Packet_AppendU16(rsp, obj->name.size);
        TPM2_Packet_AppendBytes(rsp, obj->name.name, obj->name.size);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    /* Cleanup on error */
    if (rc != 0 && obj != NULL) {
        FwFreeObject(obj);
    }

    TPM2_ForceZero(&userAuth, sizeof(userAuth));
    TPM2_ForceZero(templateHash, sizeof(templateHash));
    TPM2_ForceZero(hashUnique, sizeof(hashUnique));
    TPM2_ForceZero(sensData, FWTPM_SIZEOF_BUF(sensData, FWTPM_MAX_DATA_BUF));
    FWTPM_FREE_BUF(sensData);
    FWTPM_FREE_VAR(inPublic);
    return rc;
}

/* --- TPM2_FlushContext (CC 0x0165) --- */
static TPM_RC FwCmd_FlushContext(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 flushHandle = 0;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* flushHandle lives in the parameter area, not the handle area (Part 3),
     * so for a sessions tag skip the authorization area before reading it. */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }
    if (rc == 0 && cmd->pos + 4 > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        flushHandle = FwGetU32(cmd);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: FlushContext(handle=0x%x)\n", flushHandle);
    #endif

        /* flushHandle is a TPMI_DH_CONTEXT */
        if (!FwHandleKindValid(FW_HK_CONTEXT, flushHandle)) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
        else if (cmd->pos != cmdSize) {
            rc = TPM_RC_SIZE;
        }
        else if ((flushHandle & 0xFF000000) == HMAC_SESSION_FIRST ||
            (flushHandle & 0xFF000000) == POLICY_SESSION_FIRST) {
            FWTPM_Session* sess = FwFindSession(ctx, flushHandle);
            if (sess == NULL) {
            #ifndef FWTPM_NO_CONTEXT
                if (!FwFlushSavedSession(ctx, flushHandle)) {
                    rc = TPM_RC_HANDLE | TPM_RC_P | TPM_RC_1;
                }
            #else
                rc = TPM_RC_HANDLE | TPM_RC_P | TPM_RC_1;
            #endif
            }
            else if (cmdTag != TPM_ST_SESSIONS) {
                FwFreeSession(ctx, sess);
            }
            /* For a sessions-tagged command, the dispatcher keeps the target
             * alive until it has generated the response authorization area. */
        }
        else {
            /* Transient handle: search objects first, then v1.85 sign
             * sequences (which also live in the transient range, above
             * the object + hash-seq slots). Without the signSeq fall-
             * through a client cannot release a sign-sequence slot via
             * FlushContext (CWE-772 DoS with FWTPM_MAX_SIGN_SEQ = 4). */
            FWTPM_Object* obj = FwFindObject(ctx, flushHandle);
            if (obj != NULL) {
                FwFreeObject(obj);
            }
            else {
            #ifndef FWTPM_NO_HASH_CMDS
                FWTPM_HashSeq* hashSeq = FwFindHashSeq(ctx, flushHandle);
                if (hashSeq != NULL) {
                    FwFreeHashSeq(hashSeq);
                }
                else
            #endif
                {
            #ifdef WOLFTPM_MLDSA
                FWTPM_SignSeq* seq = FwFindSignSeq(ctx, flushHandle);
                if (seq != NULL) {
                    FwFreeSignSeq(seq);
                }
                else {
                    rc = TPM_RC_HANDLE | TPM_RC_P | TPM_RC_1;
                }
            #else
                rc = TPM_RC_HANDLE | TPM_RC_P | TPM_RC_1;
            #endif
                }
            }
        }
    }

    /* Match the response tag to the command tag so a sessions-tagged request
     * gets its response auth area from the dispatcher (Part 1 Sec.18). */
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_ContextSave (CC 0x0162) --- */
/* Protects a transient object, sequence, or session context for later reload.
 * Ordinary objects remain referenced by handle. Sequence state is serialized
 * without process-local pointers into an encrypted external blob. */
#if !defined(FWTPM_NO_HASH_CMDS) || \
    (defined(WOLFTPM_MLDSA) && !defined(FWTPM_NO_CONTEXT))
static int FwCopyHashContext(wc_HashAlg* dst, wc_HashAlg* src,
    enum wc_HashType hashType)
{
    int rc;

    XMEMSET(dst, 0, sizeof(*dst));
    switch ((int)hashType) {
    #ifndef NO_SHA
        case WC_HASH_TYPE_SHA:
            rc = wc_ShaCopy(&src->alg.sha, &dst->alg.sha);
            break;
    #endif
    #ifndef NO_SHA256
        case WC_HASH_TYPE_SHA256:
            rc = wc_Sha256Copy(&src->alg.sha256, &dst->alg.sha256);
            break;
    #endif
    #ifdef WOLFSSL_SHA384
        case WC_HASH_TYPE_SHA384:
            rc = wc_Sha384Copy(&src->alg.sha384, &dst->alg.sha384);
            break;
    #endif
    #ifdef WOLFSSL_SHA512
        case WC_HASH_TYPE_SHA512:
            rc = wc_Sha512Copy(&src->alg.sha512, &dst->alg.sha512);
            break;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
        case WC_HASH_TYPE_SHA3_256:
            rc = wc_Sha3_256_Copy(&src->alg.sha3, &dst->alg.sha3);
            break;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
        case WC_HASH_TYPE_SHA3_384:
            rc = wc_Sha3_384_Copy(&src->alg.sha3, &dst->alg.sha3);
            break;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
        case WC_HASH_TYPE_SHA3_512:
            rc = wc_Sha3_512_Copy(&src->alg.sha3, &dst->alg.sha3);
            break;
    #endif
    #ifdef WOLFSSL_SHAKE256
        case WC_HASH_TYPE_SHAKE256:
            rc = wc_Shake256_Copy(&src->alg.sha3, &dst->alg.sha3);
            break;
    #endif
    #ifdef WOLFSSL_SM3
        case WC_HASH_TYPE_SM3:
            rc = wc_Sm3Copy(&src->alg.sm3, &dst->alg.sm3);
            break;
    #endif
        default:
            rc = BAD_FUNC_ARG;
            break;
    }
    if (rc == 0) {
        dst->type = src->type;
    #ifndef WC_NO_CONSTRUCTORS
        dst->heap = src->heap;
    #endif
    }
    else {
        wc_HashFree(dst, hashType);
        TPM2_ForceZero(dst, sizeof(*dst));
    }
    return rc;
}

#ifndef FWTPM_NO_HASH_CMDS
static int FwCopyHmacContext(Hmac* src, Hmac* dst)
{
#if LIBWOLFSSL_VERSION_HEX >= 0x05009000
    return wolfTPM_HmacRc(wc_HmacCopy(src, dst));
#else
    int rc = 0;

    XMEMCPY(dst, src, sizeof(*dst));
    XMEMSET(&dst->hash, 0, sizeof(dst->hash));
    switch (src->macType) {
    #ifndef NO_SHA
        case WC_SHA:
            rc = wc_ShaCopy(&src->hash.sha, &dst->hash.sha);
            break;
    #endif
    #ifndef NO_SHA256
        case WC_SHA256:
            rc = wc_Sha256Copy(&src->hash.sha256, &dst->hash.sha256);
            break;
    #endif
    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            rc = wc_Sha384Copy(&src->hash.sha384, &dst->hash.sha384);
            break;
    #endif
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            rc = wc_Sha512Copy(&src->hash.sha512, &dst->hash.sha512);
            break;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
        case WC_SHA3_256:
            rc = wc_Sha3_256_Copy(&src->hash.sha3, &dst->hash.sha3);
            break;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
        case WC_SHA3_384:
            rc = wc_Sha3_384_Copy(&src->hash.sha3, &dst->hash.sha3);
            break;
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
        case WC_SHA3_512:
            rc = wc_Sha3_512_Copy(&src->hash.sha3, &dst->hash.sha3);
            break;
    #endif
    #ifdef WOLFSSL_SM3
        case WC_SM3:
            rc = wc_Sm3Copy(&src->hash.sm3, &dst->hash.sm3);
            break;
    #endif
        default:
            rc = BAD_FUNC_ARG;
            break;
    }
    if (rc != 0) {
        XMEMSET(dst, 0, sizeof(*dst));
    }
    return rc;
#endif
}
#endif
#endif

static int FwIsSequenceHandle(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    (void)ctx;
    (void)handle;
#ifndef FWTPM_NO_HASH_CMDS
    if (FwFindHashSeq(ctx, handle) != NULL) {
        return 1;
    }
#endif
#ifdef WOLFTPM_MLDSA
    if (FwFindSignSeq(ctx, handle) != NULL) {
        return 1;
    }
#endif
    return 0;
}

#ifndef FWTPM_NO_CONTEXT
#define FWTPM_CTX_MAGIC  0x4657544Du  /* 'FWTM' */
#define FWTPM_CTX_VER    1u
#define FWTPM_CTX_SAVED_STCLEAR (TRANSIENT_FIRST + 2u)
#define FWTPM_SESS_CTX_WRAPPED_SZ \
    (AES_BLOCK_SIZE + sizeof(FWTPM_Session) + WC_SHA256_DIGEST_SIZE)
#define FWTPM_OBJ_CTX_WRAPPED_MAX \
    ((MAX_CONTEXT_SIZE - 8 < FWTPM_MAX_COMMAND_SIZE - TPM2_HEADER_SIZE - 26) ? \
        MAX_CONTEXT_SIZE - 8 : FWTPM_MAX_COMMAND_SIZE - TPM2_HEADER_SIZE - 26)
#define FWTPM_OBJ_CTX_PLAIN_MAX \
    (FWTPM_OBJ_CTX_WRAPPED_MAX - AES_BLOCK_SIZE - WC_SHA256_DIGEST_SIZE)

#define FWTPM_CTX_SAVED_SEQUENCE (TRANSIENT_FIRST + 1u)
#define FWTPM_SEQ_CTX_PLAIN_MAX \
    (MAX_CONTEXT_SIZE - 8 - AES_BLOCK_SIZE - WC_SHA256_DIGEST_SIZE)
#define FWTPM_SEQ_CTX_WRAPPED_MAX (MAX_CONTEXT_SIZE - 8)

#define FWTPM_SEQ_CTX_HASH 1u
#define FWTPM_SEQ_CTX_SIGN 2u
#define FWTPM_SEQ_CTX_HASH_INIT   0x01u
#define FWTPM_SEQ_CTX_HMAC_INIT   0x02u
#define FWTPM_SEQ_CTX_TICKET_INIT 0x04u

#if !defined(FWTPM_NO_HASH_CMDS) || defined(WOLFTPM_MLDSA)
static int FwHashStateSize(enum wc_HashType hashType)
{
    switch ((int)hashType) {
    #ifndef NO_SHA
        case WC_HASH_TYPE_SHA:
            return (int)sizeof(wc_Sha);
    #endif
    #ifndef NO_SHA256
        case WC_HASH_TYPE_SHA256:
            return (int)sizeof(wc_Sha256);
    #endif
    #ifdef WOLFSSL_SHA384
        case WC_HASH_TYPE_SHA384:
            return (int)sizeof(wc_Sha384);
    #endif
    #ifdef WOLFSSL_SHA512
        case WC_HASH_TYPE_SHA512:
            return (int)sizeof(wc_Sha512);
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
        case WC_HASH_TYPE_SHA3_256:
            return (int)sizeof(wc_Sha3);
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
        case WC_HASH_TYPE_SHA3_384:
            return (int)sizeof(wc_Sha3);
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
        case WC_HASH_TYPE_SHA3_512:
            return (int)sizeof(wc_Sha3);
    #endif
    #ifdef WOLFSSL_SHAKE256
        case WC_HASH_TYPE_SHAKE256:
            return (int)sizeof(wc_Shake);
    #endif
    #ifdef WOLFSSL_SM3
        case WC_HASH_TYPE_SM3:
            return (int)sizeof(wc_Sm3);
    #endif
        default:
            return -1;
    }
}

static int FwHashStateCanExport(void)
{
    /* Allow export only for the portable software layouts. Any accelerator,
     * retained-message, or device configuration is excluded because its
     * context may contain state that cannot survive FlushContext. Active
     * crypto-callback state is rejected per context below. */
#if defined(WOLFSSL_NO_HASH_RAW) || defined(WOLFSSL_ASYNC_CRYPT) || \
    defined(WOLFSSL_DEVCRYPTO_HASH) || \
    defined(WOLFSSL_HASH_KEEP) || defined(WOLFSSL_KCAPI_HASH) || \
    defined(WOLFSSL_AFALG_HASH) || \
    defined(WOLFSSL_HAVE_PSA) || defined(WOLFSSL_XILINX_CRYPT) || \
    defined(WOLFSSL_AFALG_XILINX_SHA3) || \
    defined(WOLFSSL_ESP32_CRYPT) || defined(WOLFSSL_IMXRT1170_CAAM) || \
    defined(WOLFSSL_IMXRT_DCP) || defined(WOLFSSL_SILABS_SE_ACCEL) || \
    defined(WOLFSSL_SE050) || defined(FREESCALE_LTC_SHA) || \
    defined(STM32_HASH) || defined(STM32_HASH_SHA2) || \
    defined(STM32_HASH_SHA512) || defined(STM32_HASH_SHA3) || \
    defined(PSOC6_HASH_SHA1) || defined(PSOC6_HASH_SHA2) || \
    defined(PSOC6_HASH_SHA3) || defined(WOLFSSL_MAXQ10XX_CRYPTO) || \
    defined(WOLFSSL_CRYPTOCELL) || defined(WOLFSSL_TI_HASH) || \
    defined(WOLFSSL_IMX6_CAAM) || defined(WOLFSSL_RENESAS_TSIP_TLS) || \
    defined(WOLFSSL_RENESAS_TSIP_CRYPTONLY) || \
    defined(WOLFSSL_RENESAS_SCEPROTECT) || defined(WOLFSSL_RENESAS_RSIP) || \
    defined(WOLFSSL_RENESAS_RX64_HASH) || defined(WOLFSSL_PIC32MZ_HASH) || \
    defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD) || \
    defined(HAVE_ARIA) || defined(USE_INTEL_SPEEDUP)
    return 0;
#else
    return 1;
#endif
}

static void FwSanitizeHashState(wc_HashAlg* hash,
    enum wc_HashType hashType)
{
#if defined(WOLFSSL_SMALL_STACK_CACHE) && !defined(WC_SHA2_NO_SMALL_STACK)
    #ifndef NO_SHA256
    if (hashType == WC_HASH_TYPE_SHA256) {
        hash->alg.sha256.W = NULL;
    }
    #endif
    #if defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512)
    if (hashType == WC_HASH_TYPE_SHA384 ||
             hashType == WC_HASH_TYPE_SHA512) {
        hash->alg.sha512.W = NULL;
    }
    #endif
#endif
#if defined(WOLFSSL_DEVCRYPTO_HASH) || defined(WOLFSSL_HASH_KEEP)
    #ifndef NO_SHA
    if (hashType == WC_HASH_TYPE_SHA) {
        hash->alg.sha.msg = NULL;
    }
    #endif
    #ifndef NO_SHA256
    if (hashType == WC_HASH_TYPE_SHA256) {
        hash->alg.sha256.msg = NULL;
    }
    #endif
#ifdef WOLFSSL_HASH_KEEP
    #if defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512)
    if (hashType == WC_HASH_TYPE_SHA384 ||
             hashType == WC_HASH_TYPE_SHA512) {
        hash->alg.sha512.msg = NULL;
    }
    #endif
#endif
#endif
#ifdef WOLF_CRYPTO_CB
    #ifndef NO_SHA
    if (hashType == WC_HASH_TYPE_SHA) {
        hash->alg.sha.devId = INVALID_DEVID;
        hash->alg.sha.devCtx = NULL;
    }
    #endif
    #ifndef NO_SHA256
    if (hashType == WC_HASH_TYPE_SHA256) {
        hash->alg.sha256.devId = INVALID_DEVID;
        hash->alg.sha256.devCtx = NULL;
    }
    #endif
    #if defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512)
    if (hashType == WC_HASH_TYPE_SHA384 ||
             hashType == WC_HASH_TYPE_SHA512) {
        hash->alg.sha512.devId = INVALID_DEVID;
        hash->alg.sha512.devCtx = NULL;
    }
    #endif
#ifdef WOLFSSL_SHA3
    if (hashType == WC_HASH_TYPE_SHA3_256 ||
             hashType == WC_HASH_TYPE_SHA3_384 ||
             hashType == WC_HASH_TYPE_SHA3_512
    #ifdef WOLFSSL_SHAKE256
             || hashType == WC_HASH_TYPE_SHAKE256
    #endif
             ) {
        hash->alg.sha3.devId = INVALID_DEVID;
    #if LIBWOLFSSL_VERSION_HEX >= 0x05008004
        hash->alg.sha3.devCtx = NULL;
    #endif
    }
#endif
#endif
    hash->type = hashType;
#ifndef WC_NO_CONSTRUCTORS
    hash->heap = NULL;
#endif
}

static int FwHashStateHasExternalData(wc_HashAlg* hash,
    enum wc_HashType hashType)
{
#ifdef WOLF_CRYPTO_CB
    #ifndef NO_SHA
    if (hashType == WC_HASH_TYPE_SHA) {
        return hash->alg.sha.devId != INVALID_DEVID ||
            hash->alg.sha.devCtx != NULL;
    }
    #endif
    #ifndef NO_SHA256
    if (hashType == WC_HASH_TYPE_SHA256) {
        return hash->alg.sha256.devId != INVALID_DEVID ||
            hash->alg.sha256.devCtx != NULL;
    }
    #endif
    #if defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512)
    if (hashType == WC_HASH_TYPE_SHA384 ||
            hashType == WC_HASH_TYPE_SHA512) {
        return hash->alg.sha512.devId != INVALID_DEVID ||
            hash->alg.sha512.devCtx != NULL;
    }
    #endif
    #ifdef WOLFSSL_SHA3
    if (hashType == WC_HASH_TYPE_SHA3_256 ||
            hashType == WC_HASH_TYPE_SHA3_384 ||
            hashType == WC_HASH_TYPE_SHA3_512
        #ifdef WOLFSSL_SHAKE256
            || hashType == WC_HASH_TYPE_SHAKE256
        #endif
            ) {
    #if LIBWOLFSSL_VERSION_HEX >= 0x05008004
        return hash->alg.sha3.devId != INVALID_DEVID ||
            hash->alg.sha3.devCtx != NULL;
    #else
        return hash->alg.sha3.devId != INVALID_DEVID;
    #endif
    }
    #endif
    #ifdef WOLFSSL_SM3
    if (hashType == WC_HASH_TYPE_SM3) {
        return 1;
    }
    #endif
#endif
#if defined(WOLFSSL_DEVCRYPTO_HASH) || defined(WOLFSSL_HASH_KEEP)
    #ifndef NO_SHA
    if (hashType == WC_HASH_TYPE_SHA) {
        return hash->alg.sha.msg != NULL;
    }
    #endif
    #ifndef NO_SHA256
    if (hashType == WC_HASH_TYPE_SHA256) {
        return hash->alg.sha256.msg != NULL;
    }
    #endif
#ifdef WOLFSSL_HASH_KEEP
    #if defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512)
    if (hashType == WC_HASH_TYPE_SHA384 ||
            hashType == WC_HASH_TYPE_SHA512) {
        return hash->alg.sha512.msg != NULL;
    }
    #endif
#endif
#else
    (void)hash;
    (void)hashType;
#endif
    return 0;
}

static int FwAppendHashState(TPM2_Packet* packet, wc_HashAlg* hash,
    enum wc_HashType hashType)
{
    wc_HashAlg raw;
    int stateSz = FwHashStateSize(hashType);

    if (!FwHashStateCanExport()) {
        return NOT_COMPILED_IN;
    }
    if (stateSz <= 0 || FwHashStateHasExternalData(hash, hashType)) {
        return BAD_FUNC_ARG;
    }
    XMEMSET(&raw, 0, sizeof(raw));
    XMEMCPY(&raw.alg, &hash->alg, (size_t)stateSz);
    FwSanitizeHashState(&raw, hashType);
    TPM2_Packet_AppendU16(packet, (UINT16)stateSz);
    TPM2_Packet_AppendBytes(packet, (byte*)&raw.alg, stateSz);
    TPM2_ForceZero(&raw, sizeof(raw));
    return packet->overflow ? BUFFER_E : 0;
}

static int FwAppendHmacState(TPM2_Packet* packet, Hmac* hmac,
    enum wc_HashType hashType, const byte* key, UINT16 keySz)
{
    wc_HashAlg hash;
    int rc;

    /* These HMAC backends keep live state outside hmac->hash. */
#if defined(WOLFSSL_KCAPI_HMAC) || \
    (defined(WOLFSSL_DEVCRYPTO) && defined(WOLFSSL_DEVCRYPTO_HMAC)) || \
    defined(WOLFSSL_MAXQ108X)
    (void)packet;
    (void)hmac;
    (void)hashType;
    (void)key;
    (void)keySz;
    return NOT_COMPILED_IN;
#endif

#ifdef WOLF_CRYPTO_CB
    if (hmac->devId != INVALID_DEVID || hmac->devCtx != NULL) {
        return NOT_COMPILED_IN;
    }
#endif

    /* Hardware HMAC state (innerHashKeyed == 2) is not portable. The caller
     * maps this unsupported export to TPM_RC_FAILURE. */
    if (!FwHashStateCanExport() || hmac->innerHashKeyed > 1u) {
        return NOT_COMPILED_IN;
    }
    if (keySz > MAX_SYM_DATA) {
        return BAD_FUNC_ARG;
    }
    XMEMSET(&hash, 0, sizeof(hash));
    XMEMCPY(&hash.alg, &hmac->hash, sizeof(hmac->hash));
    hash.type = hashType;
    TPM2_Packet_AppendU8(packet, hmac->innerHashKeyed);
    TPM2_Packet_AppendU16(packet, keySz);
    if (keySz > 0) {
        TPM2_Packet_AppendBytes(packet, (byte*)key, keySz);
    }
    rc = FwAppendHashState(packet, &hash, hashType);
    TPM2_ForceZero(&hash, sizeof(hash));
    return rc;
}

static int FwParseRawHashState(TPM2_Packet* packet,
    enum wc_HashType hashType, wc_HashAlg* raw)
{
    UINT16 stateSz = 0;
    int expectedSz = FwHashStateSize(hashType);

    if (!FwHashStateCanExport()) {
        return NOT_COMPILED_IN;
    }
    stateSz = FwGetU16(packet);
    if (expectedSz <= 0 || (int)stateSz != expectedSz ||
            packet->pos + (int)stateSz > packet->size) {
        return BUFFER_E;
    }
    XMEMSET(raw, 0, sizeof(*raw));
    TPM2_Packet_ParseBytes(packet, (byte*)&raw->alg, stateSz);
    FwSanitizeHashState(raw, hashType);
    return packet->overflow ? BUFFER_E : 0;
}

static int FwCopyHashToHmac(Hmac* dst, wc_HashAlg* src,
    enum wc_HashType hashType)
{
    switch ((int)hashType) {
    #ifndef NO_SHA
        case WC_HASH_TYPE_SHA:
            return wc_ShaCopy(&src->alg.sha, &dst->hash.sha);
    #endif
    #ifndef NO_SHA256
        case WC_HASH_TYPE_SHA256:
            return wc_Sha256Copy(&src->alg.sha256, &dst->hash.sha256);
    #endif
    #ifdef WOLFSSL_SHA384
        case WC_HASH_TYPE_SHA384:
            return wc_Sha384Copy(&src->alg.sha384, &dst->hash.sha384);
    #endif
    #ifdef WOLFSSL_SHA512
        case WC_HASH_TYPE_SHA512:
            return wc_Sha512Copy(&src->alg.sha512, &dst->hash.sha512);
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
        case WC_HASH_TYPE_SHA3_256:
            return wc_Sha3_256_Copy(&src->alg.sha3, &dst->hash.sha3);
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
        case WC_HASH_TYPE_SHA3_384:
            return wc_Sha3_384_Copy(&src->alg.sha3, &dst->hash.sha3);
    #endif
    #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
        case WC_HASH_TYPE_SHA3_512:
            return wc_Sha3_512_Copy(&src->alg.sha3, &dst->hash.sha3);
    #endif
    #ifdef WOLFSSL_SM3
        case WC_HASH_TYPE_SM3:
            return wc_Sm3Copy(&src->alg.sm3, &dst->hash.sm3);
    #endif
        default:
            return BAD_FUNC_ARG;
    }
}

static int FwParseHmacState(TPM2_Packet* packet, Hmac* hmac,
    enum wc_HashType hashType, const byte* restoreKey, UINT16 restoreKeySz,
    byte* keyOut, UINT16* keyOutSz)
{
    wc_HashAlg raw;
    byte key[MAX_SYM_DATA];
    const byte* hmacKey = key;
    UINT8 innerHashKeyed = 0;
    UINT16 keySz = 0;
    UINT16 hmacKeySz = 0;
    int rc;

    XMEMSET(&raw, 0, sizeof(raw));
    XMEMSET(key, 0, sizeof(key));
    innerHashKeyed = FwGetU8(packet);
    keySz = FwGetU16(packet);
    if (innerHashKeyed > 1u || keySz > sizeof(key) ||
            packet->pos + keySz > packet->size) {
        rc = BUFFER_E;
    }
    else {
        TPM2_Packet_ParseBytes(packet, key, keySz);
        rc = FwParseRawHashState(packet, hashType, &raw);
    }
    if (rc == 0 && restoreKey != NULL) {
        if (keySz != 0 || restoreKeySz > sizeof(key)) {
            rc = BUFFER_E;
        }
        else {
            hmacKey = restoreKey;
            hmacKeySz = restoreKeySz;
        }
    }
    else {
        hmacKeySz = keySz;
    }
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        rc = WOLFTPM_HMAC_SETKEY(hmac, (int)hashType, hmacKey, hmacKeySz);
    }
    if (rc == 0) {
        rc = FwCopyHashToHmac(hmac, &raw, hashType);
    }
    if (rc == 0) {
        hmac->innerHashKeyed = innerHashKeyed;
        if (keyOut != NULL && keyOutSz != NULL) {
            XMEMCPY(keyOut, hmacKey, hmacKeySz);
            *keyOutSz = hmacKeySz;
        }
    #ifdef WOLF_CRYPTO_CB
        hmac->keyRaw = keyOut;
        hmac->keyLen = (keyOut != NULL) ? hmacKeySz : 0;
    #endif
    }
    else {
        wc_HmacFree(hmac);
    }
    TPM2_ForceZero(&raw, sizeof(raw));
    TPM2_ForceZero(key, sizeof(key));
    return rc;
}
#endif

static TPM_RC FwSerializeSequence(FWTPM_CTX* ctx, TPM_HANDLE handle,
    byte* plain, int plainSz, int* usedSz)
{
    TPM2_Packet packet;
    int rc = TPM_RC_HANDLE;
#ifndef FWTPM_NO_HASH_CMDS
    FWTPM_HashSeq* hashSeq;
    enum wc_HashType hashSeqType;
    int bank;
#endif

    packet.buf = plain;
    packet.pos = 0;
    packet.size = plainSz;
    packet.overflow = 0;
    (void)ctx;
    (void)handle;

#ifndef FWTPM_NO_HASH_CMDS
    hashSeq = FwFindHashSeq(ctx, handle);
    if (hashSeq != NULL) {
        hashSeqType = FwGetWcHashType(hashSeq->hashAlg);
        if (hashSeq->authValue.size > sizeof(hashSeq->authValue.buffer) ||
                hashSeq->hmacKeySz > sizeof(hashSeq->hmacKey)) {
            return TPM_RC_FAILURE;
        }
        TPM2_Packet_AppendU8(&packet, FWTPM_SEQ_CTX_HASH);
        TPM2_Packet_AppendU16(&packet, hashSeq->hashAlg);
        TPM2_Packet_AppendU8(&packet, (UINT8)hashSeq->isHmac);
        TPM2_Packet_AppendU16(&packet, hashSeq->authValue.size);
        TPM2_Packet_AppendBytes(&packet, hashSeq->authValue.buffer,
            hashSeq->authValue.size);
        if (!hashSeq->isHmac && hashSeq->hashAlg == TPM_ALG_NULL) {
            TPM2_Packet_AppendU8(&packet, hashSeq->eventBankMask);
            rc = packet.overflow ? BUFFER_E : 0;
            for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
                if ((hashSeq->eventBankMask & (1u << bank)) != 0u) {
                    rc = FwAppendHashState(&packet,
                        &hashSeq->ctx.eventHash[bank],
                        FwGetWcHashType(FwGetPcrBankAlg(bank)));
                }
            }
        }
        else if (hashSeq->isHmac) {
            rc = FwAppendHmacState(&packet, &hashSeq->ctx.hmac, hashSeqType,
                hashSeq->hmacKey, hashSeq->hmacKeySz);
        }
        else {
            rc = FwAppendHashState(&packet, &hashSeq->ctx.hash, hashSeqType);
        }
        if (rc == 0) {
            TPM2_Packet_AppendU8(&packet, hashSeq->firstBlockDone);
            TPM2_Packet_AppendU8(&packet, hashSeq->ticketSafe);
        }
        rc = (rc == 0 && !packet.overflow) ? TPM_RC_SUCCESS :
            TPM_RC_FAILURE;
    }
#endif
#ifdef WOLFTPM_MLDSA
    if (rc == TPM_RC_HANDLE) {
        FWTPM_SignSeq* seq = FwFindSignSeq(ctx, handle);
        if (seq != NULL) {
            UINT8 flags = (seq->hashCtxInit ? FWTPM_SEQ_CTX_HASH_INIT : 0u) |
                (seq->hmacCtxInit ? FWTPM_SEQ_CTX_HMAC_INIT : 0u) |
                (seq->ticketHmacCtxInit ? FWTPM_SEQ_CTX_TICKET_INIT : 0u);
            enum wc_HashType hashType =
                FwGetSignSeqHashType(seq->hashAlg);
            if (seq->keyName.size > sizeof(seq->keyName.name) ||
                    seq->authValue.size > sizeof(seq->authValue.buffer) ||
                    seq->context.size > sizeof(seq->context.buffer) ||
                    seq->msgBufSz > sizeof(seq->msgBuf) ||
                    seq->firstBytesSz > sizeof(seq->firstBytes) ||
                    seq->hmacKeySz > sizeof(seq->hmacKey)) {
                return TPM_RC_FAILURE;
            }
            TPM2_Packet_AppendU8(&packet, FWTPM_SEQ_CTX_SIGN);
            TPM2_Packet_AppendU8(&packet, (UINT8)seq->isVerifySeq);
            TPM2_Packet_AppendU32(&packet, seq->keyHandle);
            TPM2_Packet_AppendU16(&packet, seq->keyName.size);
            TPM2_Packet_AppendBytes(&packet, seq->keyName.name,
                seq->keyName.size);
            TPM2_Packet_AppendU16(&packet, seq->sigScheme);
            TPM2_Packet_AppendU16(&packet, seq->hashAlg);
            TPM2_Packet_AppendU16(&packet, seq->authValue.size);
            TPM2_Packet_AppendBytes(&packet, seq->authValue.buffer,
                seq->authValue.size);
            TPM2_Packet_AppendU16(&packet, seq->context.size);
            TPM2_Packet_AppendBytes(&packet, seq->context.buffer,
                seq->context.size);
            TPM2_Packet_AppendU8(&packet, (UINT8)seq->oneShot);
            TPM2_Packet_AppendU32(&packet, seq->msgBufSz);
            TPM2_Packet_AppendBytes(&packet, seq->msgBuf,
                (int)seq->msgBufSz);
            TPM2_Packet_AppendU32(&packet, seq->firstBytesSz);
            TPM2_Packet_AppendBytes(&packet, seq->firstBytes,
                (int)seq->firstBytesSz);
            TPM2_Packet_AppendU8(&packet, flags);
            TPM2_Packet_AppendU32(&packet, seq->ticketHierarchy);

            rc = packet.overflow ? BUFFER_E : 0;
            if (rc == 0 && seq->hashCtxInit) {
                rc = FwAppendHashState(&packet, &seq->hashCtx, hashType);
            }
            if (rc == 0 && seq->hmacCtxInit) {
                rc = FwAppendHmacState(&packet, &seq->hmacCtx, hashType,
                    seq->hmacKey, seq->hmacKeySz);
            }
            if (rc == 0 && seq->ticketHmacCtxInit) {
                rc = FwAppendHmacState(&packet, &seq->ticketHmacCtx,
                    FwGetWcHashType(CONTEXT_INTEGRITY_HASH_ALG), NULL, 0);
            }
            rc = (rc == 0 && !packet.overflow) ? TPM_RC_SUCCESS :
                TPM_RC_FAILURE;
        }
    }
#endif
    if (rc == TPM_RC_SUCCESS) {
        *usedSz = packet.pos;
    }
    return rc;
}

static TPM_RC FwRestoreSequence(FWTPM_CTX* ctx, byte* plain, int plainSz,
    TPM_HANDLE* loadedHandle)
{
    TPM2_Packet packet;
    UINT8 kind = 0;
    TPM_RC rc = TPM_RC_SUCCESS;

    packet.buf = plain;
    packet.pos = 0;
    packet.size = plainSz;
    packet.overflow = 0;
    kind = FwGetU8(&packet);
    (void)kind;

#ifndef FWTPM_NO_HASH_CMDS
    if (kind == FWTPM_SEQ_CTX_HASH) {
        FWTPM_HashSeq* seq = FwAllocHashSeq(ctx, loadedHandle);
        UINT8 isHmac = 0;
        UINT8 eventMask = 0;
        UINT16 authSz = 0;
        enum wc_HashType hashType;
        int isEvent;
        int bank;

        if (seq == NULL) {
            return TPM_RC_OBJECT_MEMORY;
        }
        seq->hashAlg = FwGetU16(&packet);
        isHmac = FwGetU8(&packet);
        authSz = FwGetU16(&packet);
        hashType = FwGetWcHashType(seq->hashAlg);
        isEvent = (!isHmac && seq->hashAlg == TPM_ALG_NULL);
        if (isHmac > 1u || authSz > sizeof(seq->authValue.buffer) ||
                packet.pos + authSz > packet.size ||
                (!isEvent && hashType == WC_HASH_TYPE_NONE)) {
            rc = TPM_RC_INTEGRITY;
        }
        if (rc == 0) {
            seq->isHmac = isHmac;
            seq->authValue.size = authSz;
            TPM2_Packet_ParseBytes(&packet, seq->authValue.buffer, authSz);
            if (isEvent) {
                eventMask = FwGetU8(&packet);
                if (eventMask == 0 ||
                        (eventMask & ~((1u << FWTPM_PCR_BANKS) - 1u)) != 0u) {
                    rc = TPM_RC_INTEGRITY;
                }
                for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
                    if ((eventMask & (1u << bank)) != 0u) {
                        wc_HashAlg raw;
                        hashType = FwGetWcHashType(FwGetPcrBankAlg(bank));
                        XMEMSET(&raw, 0, sizeof(raw));
                        rc = FwParseRawHashState(&packet, hashType, &raw);
                        if (rc == 0) {
                            rc = FwCopyHashContext(
                                &seq->ctx.eventHash[bank], &raw, hashType);
                        }
                        TPM2_ForceZero(&raw, sizeof(raw));
                        if (rc == 0) {
                            seq->eventBankMask |= (UINT8)(1u << bank);
                        }
                    }
                }
            }
            else if (seq->isHmac) {
                rc = FwParseHmacState(&packet, &seq->ctx.hmac, hashType,
                    NULL, 0, seq->hmacKey, &seq->hmacKeySz);
            }
            else {
                wc_HashAlg raw;
                XMEMSET(&raw, 0, sizeof(raw));
                rc = FwParseRawHashState(&packet, hashType, &raw);
                if (rc == 0) {
                    rc = FwCopyHashContext(&seq->ctx.hash, &raw, hashType);
                }
                TPM2_ForceZero(&raw, sizeof(raw));
            }
            if (rc != 0) {
                rc = TPM_RC_INTEGRITY;
            }
        }
        if (rc == 0) {
            seq->firstBlockDone = FwGetU8(&packet);
            seq->ticketSafe = FwGetU8(&packet);
            if (seq->firstBlockDone > 1u || seq->ticketSafe > 1u) {
                rc = TPM_RC_INTEGRITY;
            }
        }
        if (rc == 0 && (packet.overflow || packet.pos != packet.size)) {
            rc = TPM_RC_INTEGRITY;
        }
        if (rc != 0) {
            FwFreeHashSeq(seq);
        }
        return rc;
    }
#endif
#ifdef WOLFTPM_MLDSA
    if (kind == FWTPM_SEQ_CTX_SIGN) {
        FWTPM_SignSeq* seq = FwAllocSignSeq(ctx, loadedHandle);
        UINT8 isVerify = 0, oneShot = 0, flags = 0;
        UINT16 nameSz = 0, authSz = 0, contextSz = 0;
        enum wc_HashType hashType;

        if (seq == NULL) {
            return TPM_RC_OBJECT_MEMORY;
        }
        isVerify = FwGetU8(&packet);
        seq->keyHandle = FwGetU32(&packet);
        nameSz = FwGetU16(&packet);
        if (isVerify > 1u || nameSz > sizeof(seq->keyName.name) ||
                packet.pos + nameSz > packet.size) {
            rc = TPM_RC_INTEGRITY;
        }
        if (rc == 0) {
            seq->isVerifySeq = isVerify;
            seq->keyName.size = nameSz;
            TPM2_Packet_ParseBytes(&packet, seq->keyName.name, nameSz);
            seq->sigScheme = FwGetU16(&packet);
            seq->hashAlg = FwGetU16(&packet);
            authSz = FwGetU16(&packet);
            if (authSz > sizeof(seq->authValue.buffer) ||
                    packet.pos + authSz > packet.size) {
                rc = TPM_RC_INTEGRITY;
            }
        }
        if (rc == 0) {
            seq->authValue.size = authSz;
            TPM2_Packet_ParseBytes(&packet, seq->authValue.buffer, authSz);
            contextSz = FwGetU16(&packet);
            if (contextSz > sizeof(seq->context.buffer) ||
                    packet.pos + contextSz > packet.size) {
                rc = TPM_RC_INTEGRITY;
            }
        }
        if (rc == 0) {
            seq->context.size = contextSz;
            TPM2_Packet_ParseBytes(&packet, seq->context.buffer, contextSz);
            oneShot = FwGetU8(&packet);
            seq->msgBufSz = FwGetU32(&packet);
            if (oneShot > 1u || seq->msgBufSz > sizeof(seq->msgBuf) ||
                    packet.pos + (int)seq->msgBufSz > packet.size) {
                rc = TPM_RC_INTEGRITY;
            }
        }
        if (rc == 0) {
            seq->oneShot = oneShot;
            TPM2_Packet_ParseBytes(&packet, seq->msgBuf,
                (int)seq->msgBufSz);
            seq->firstBytesSz = FwGetU32(&packet);
            if (seq->firstBytesSz > sizeof(seq->firstBytes) ||
                    packet.pos + (int)seq->firstBytesSz > packet.size) {
                rc = TPM_RC_INTEGRITY;
            }
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(&packet, seq->firstBytes,
                (int)seq->firstBytesSz);
            flags = FwGetU8(&packet);
            seq->ticketHierarchy = FwGetU32(&packet);
            if ((flags & ~(FWTPM_SEQ_CTX_HASH_INIT |
                           FWTPM_SEQ_CTX_HMAC_INIT |
                           FWTPM_SEQ_CTX_TICKET_INIT)) != 0u) {
                rc = TPM_RC_INTEGRITY;
            }
        }
        hashType = FwGetSignSeqHashType(seq->hashAlg);
        if (rc == 0 && (flags & FWTPM_SEQ_CTX_HASH_INIT) != 0u) {
            wc_HashAlg raw;
            XMEMSET(&raw, 0, sizeof(raw));
            rc = FwParseRawHashState(&packet, hashType, &raw);
            if (rc == 0) {
                rc = FwCopyHashContext(&seq->hashCtx, &raw, hashType);
                if (rc == 0) {
                    seq->hashCtxInit = 1;
                }
            }
            TPM2_ForceZero(&raw, sizeof(raw));
        }
        if (rc == 0 && (flags & FWTPM_SEQ_CTX_HMAC_INIT) != 0u) {
            rc = FwParseHmacState(&packet, &seq->hmacCtx, hashType,
                NULL, 0, seq->hmacKey, &seq->hmacKeySz);
            if (rc == 0) {
                seq->hmacCtxInit = 1;
            }
        }
        if (rc == 0 && (flags & FWTPM_SEQ_CTX_TICKET_INIT) != 0u) {
            byte ticketKey[TPM_MAX_DIGEST_SIZE];
            int ticketKeySz = TPM2_GetHashDigestSize(
                CONTEXT_INTEGRITY_HASH_ALG);

            XMEMSET(ticketKey, 0, sizeof(ticketKey));
            if (ticketKeySz <= 0 ||
                    ticketKeySz > (int)sizeof(ticketKey)) {
                rc = BAD_FUNC_ARG;
            }
            if (rc == 0) {
                rc = FwComputeProofValue(ctx, seq->ticketHierarchy,
                    CONTEXT_INTEGRITY_HASH_ALG, ticketKey, ticketKeySz);
            }
            if (rc == 0) {
                rc = FwParseHmacState(&packet, &seq->ticketHmacCtx,
                    FwGetWcHashType(CONTEXT_INTEGRITY_HASH_ALG), ticketKey,
                    (UINT16)ticketKeySz, NULL, NULL);
            }
            TPM2_ForceZero(ticketKey, sizeof(ticketKey));
            if (rc == 0) {
                seq->ticketHmacCtxInit = 1;
            }
        }
        if (rc == 0 && (packet.overflow || packet.pos != packet.size)) {
            rc = TPM_RC_INTEGRITY;
        }
        if (rc != 0) {
            FwFreeSignSeq(seq);
            rc = TPM_RC_INTEGRITY;
        }
        return rc;
    }
#endif
    (void)ctx;
    (void)loadedHandle;
    (void)rc;
    return TPM_RC_INTEGRITY;
}

static int FwHandleHierarchyDisabled(FWTPM_CTX* ctx, TPM_HANDLE handle);

/* A legacy-provenance object (hierarchy 0) has no single hierarchy seed. Its
 * proof binds both the owner and endorsement seeds, so Clear or ChangeEPS
 * invalidates the saved context. */
static TPM_RC FwObjectContextProof(FWTPM_CTX* ctx, UINT32 hierarchy,
    byte* proof, int proofSz)
{
    if (hierarchy != 0) {
        return FwComputeProofValue(ctx, hierarchy, TPM_ALG_SHA256, proof,
            proofSz);
    }
    if (TPM2_KDFa_ex(TPM_ALG_SHA256, ctx->ownerSeed, FWTPM_SEED_SIZE,
            "LEGACY PROOF", ctx->endorsementSeed, FWTPM_SEED_SIZE,
            NULL, 0, proof, proofSz) != proofSz) {
        return TPM_RC_FAILURE;
    }
    return TPM_RC_SUCCESS;
}

/* Save variable-length fields, never pointers or a reference to a live slot.
 * The hierarchy proof inside the encrypted snapshot invalidates it when the
 * hierarchy seed changes, independently of the per-boot context key. */
static TPM_RC FwSerializeObjectContext(FWTPM_CTX* ctx, FWTPM_Object* obj,
    byte* plain, int plainMax, int* plainSz)
{
    TPM2_Packet packet;
    byte proof[WC_SHA256_DIGEST_SIZE];
    int pubStart;
    TPM_RC rc;

    *plainSz = 0;
    if (obj->authValue.size > sizeof(obj->authValue.buffer) ||
            obj->seedValue.size > sizeof(obj->seedValue.buffer) ||
            obj->privKeySize < 0 ||
            obj->privKeySize > FWTPM_MAX_PRIVKEY_DER) {
        return TPM_RC_FAILURE;
    }
    rc = FwObjectContextProof(ctx, obj->hierarchy, proof, sizeof(proof));
    if (rc != 0) {
        wc_ForceZero(proof, sizeof(proof));
        return rc;
    }
    XMEMSET(&packet, 0, sizeof(packet));
    packet.buf = plain;
    packet.size = plainMax;
    TPM2_Packet_AppendU32(&packet, obj->hierarchy);
    TPM2_Packet_AppendBytes(&packet, proof, sizeof(proof));
    pubStart = packet.pos;
    TPM2_Packet_AppendU16(&packet, 0);
    TPM2_Packet_AppendPublicArea(&packet, &obj->pub);
    if (!packet.overflow) {
        FwStoreU16BE(plain + pubStart, (UINT16)(packet.pos - pubStart - 2));
    }
    TPM2_Packet_AppendU16(&packet, obj->authValue.size);
    TPM2_Packet_AppendBytes(&packet, obj->authValue.buffer, obj->authValue.size);
    TPM2_Packet_AppendU16(&packet, (UINT16)obj->privKeySize);
    TPM2_Packet_AppendBytes(&packet, obj->privKey, obj->privKeySize);
    TPM2_Packet_AppendU16(&packet, obj->qualifiedName.size);
    TPM2_Packet_AppendBytes(&packet, (byte*)obj->qualifiedName.name,
        obj->qualifiedName.size);
    TPM2_Packet_AppendU16(&packet, obj->seedValue.size);
    TPM2_Packet_AppendBytes(&packet, obj->seedValue.buffer,
        obj->seedValue.size);
    TPM2_Packet_AppendU8(&packet, (UINT8)((obj->publicOnly ? 0x01 : 0x00) |
        (obj->ancestorStClear ? 0x02 : 0x00)));
    if (packet.overflow) {
        rc = TPM_RC_SIZE;
    }
    else {
        *plainSz = packet.pos;
    }
    wc_ForceZero(proof, sizeof(proof));
    return rc;
}

static TPM_RC FwRestoreObjectContext(FWTPM_CTX* ctx, byte* plain,
    int plainSz, UINT32 hierarchy, UINT32 savedMarker, UINT32* loadedHandle)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM2_Packet packet;
    FWTPM_DECLARE_VAR(pub, TPM2B_PUBLIC);
    FWTPM_Object* obj = NULL;
    byte proof[WC_SHA256_DIGEST_SIZE];
    UINT16 pubSz, authSz = 0, privateSz = 0, qnSz = 0, seedSz = 0;
    int authPos = 0, privatePos = 0, qnPos = 0, seedPos = 0, publicEnd;
    int flagPos = 0;
    UINT32 expectedMarker;

    /* hierarchy + proof + public/auth/private/qualifiedName size fields */
    if (plainSz < 4 + (int)sizeof(proof) + 8 ||
            FwLoadU32BE(plain) != hierarchy) {
        return TPM_RC_INTEGRITY;
    }
    rc = FwObjectContextProof(ctx, hierarchy, proof, sizeof(proof));
    if (rc == 0 && TPM2_ConstantCompare(proof, plain + 4, sizeof(proof)) != 0) {
        rc = TPM_RC_INTEGRITY;
    }
    wc_ForceZero(proof, sizeof(proof));
    if (rc != 0) return TPM_RC_INTEGRITY;
    if (FwHandleHierarchyDisabled(ctx, hierarchy) ||
            (hierarchy == 0 && (ctx->shDisabled || ctx->ehDisabled))) {
        return TPM_RC_HIERARCHY;
    }

    FWTPM_CALLOC_VAR(pub, TPM2B_PUBLIC);
    if (rc == 0) {
        XMEMSET(&packet, 0, sizeof(packet));
        packet.buf = plain;
        packet.pos = 4 + sizeof(proof);
        pubSz = FwLoadU16BE(plain + packet.pos);
        publicEnd = packet.pos + 2 + pubSz;
        if (publicEnd > plainSz - 6) {
            rc = TPM_RC_INTEGRITY;
        }
        else {
            packet.size = publicEnd;
            TPM2_Packet_ParsePublic(&packet, pub);
            if (packet.overflow || packet.pos != publicEnd) {
                rc = TPM_RC_INTEGRITY;
            }
        }
    }
    if (rc == 0) {
        packet.size = plainSz;
        TPM2_Packet_ParseU16(&packet, &authSz);
        authPos = packet.pos;
        if (authSz > sizeof(((FWTPM_Object*)0)->authValue.buffer) ||
                authPos + authSz > plainSz - 4) {
            rc = TPM_RC_INTEGRITY;
        }
    }
    if (rc == 0) {
        packet.pos += authSz;
        TPM2_Packet_ParseU16(&packet, &privateSz);
        privatePos = packet.pos;
        if (privateSz > FWTPM_MAX_PRIVKEY_DER ||
                privatePos + privateSz > plainSz - 2) {
            rc = TPM_RC_INTEGRITY;
        }
    }
    if (rc == 0) {
        packet.pos += privateSz;
        TPM2_Packet_ParseU16(&packet, &qnSz);
        qnPos = packet.pos;
        if (qnSz > sizeof(((FWTPM_Object*)0)->qualifiedName.name) ||
                qnPos + qnSz > plainSz) {
            rc = TPM_RC_INTEGRITY;
        }
    }
    /* The seedValue trails the Qualified Name; a blob saved without it ends
     * there */
    if (rc == 0 && qnPos + qnSz != plainSz) {
        packet.pos += qnSz;
        if (packet.pos + 2 > plainSz) {
            rc = TPM_RC_INTEGRITY;
        }
        else {
            TPM2_Packet_ParseU16(&packet, &seedSz);
            seedPos = packet.pos;
            if (seedSz > sizeof(((FWTPM_Object*)0)->seedValue.buffer) ||
                    seedPos + seedSz > plainSz) {
                rc = TPM_RC_INTEGRITY;
            }
        }
    }
    /* The public-only flag trails the seedValue; a blob saved without it
     * ends there */
    if (rc == 0 && seedPos != 0 && seedPos + seedSz != plainSz) {
        flagPos = seedPos + seedSz;
        if (flagPos + 1 != plainSz) {
            rc = TPM_RC_INTEGRITY;
        }
    }
    if (rc == 0) {
        expectedMarker = ((pub->publicArea.objectAttributes &
            TPMA_OBJECT_stClear) != 0 ||
            (flagPos != 0 && (plain[flagPos] & 0x02) != 0)) ?
            FWTPM_CTX_SAVED_STCLEAR : (UINT32)TRANSIENT_FIRST;
        if (savedMarker != expectedMarker) {
            rc = TPM_RC_INTEGRITY;
        }
    }
    if (rc == 0) {
        obj = FwAllocObject(ctx, loadedHandle);
        if (obj == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }
    if (rc == 0) {
        obj->hierarchy = hierarchy;
        obj->pub = pub->publicArea;
        obj->authValue.size = authSz;
        XMEMCPY(obj->authValue.buffer, plain + authPos, authSz);
        obj->privKeySize = privateSz;
        XMEMCPY(obj->privKey, plain + privatePos, privateSz);
        obj->qualifiedName.size = qnSz;
        XMEMCPY(obj->qualifiedName.name, plain + qnPos, qnSz);
        obj->seedValue.size = seedSz;
        XMEMCPY(obj->seedValue.buffer, plain + seedPos, seedSz);
        /* Without the flag only an object that has no private data is taken
         * to be public-only */
        obj->publicOnly = (flagPos != 0) ? ((plain[flagPos] & 0x01) != 0) :
            (privateSz == 0);
        obj->ancestorStClear = (flagPos != 0) &&
            ((plain[flagPos] & 0x02) != 0);
        /* An object loaded with nameAlg TPM_ALG_NULL has an empty Name */
        if (obj->pub.nameAlg == TPM_ALG_NULL) {
            obj->name.size = 0;
        }
        else {
            rc = FwComputePublicName(&obj->pub, &obj->name);
        }
        if (rc != 0) {
            FwFreeObject(obj);
        }
    }
    FWTPM_FREE_VAR(pub);
    return rc;
}

static TPM_RC FwCmd_ContextSave(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 saveHandle = 0;
    UINT32 hierarchy = 0;
    UINT32 savedMarker = 0;
    UINT32 tmp32;
    UINT16 blobSz;
    UINT32 seqHi, seqLo;
    int isSession = 0;
    int isSequence = 0;
    FWTPM_Session* sess = NULL;
    FWTPM_Object* saveObj = NULL;

    (void)cmdTag;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        saveHandle = FwGetU32(cmd);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: ContextSave(handle=0x%x)\n", saveHandle);
    #endif

        /* Validate handle */
        if (cmd->pos != cmdSize) {
            rc = TPM_RC_SIZE;
        }
        else if ((saveHandle & 0xFF000000) == TRANSIENT_FIRST) {
            saveObj = FwFindObject(ctx, saveHandle);
            if (saveObj == NULL) {
                if (FwIsSequenceHandle(ctx, saveHandle)) {
                    hierarchy = TPM_RH_NULL;
                    isSequence = 1;
                }
                else {
                    rc = TPM_RC_HANDLE;
                }
            }
            else {
                hierarchy = saveObj->hierarchy;
            }
        }
        else if ((saveHandle & 0xFF000000) == HMAC_SESSION_FIRST ||
                 (saveHandle & 0xFF000000) == POLICY_SESSION_FIRST) {
            sess = FwFindSession(ctx, saveHandle);
            if (sess == NULL) {
                rc = TPM_RC_HANDLE;
            }
            else {
                hierarchy = TPM_RH_NULL;
                isSession = 1;
            }
        }
        else {
            rc = TPM_RC_HANDLE;
        }
    }

    /* Only session contexts carry single-use replay tracking (the policy
     * replay concern); object contexts are freely reloadable, so tracking
     * them would exhaust the small live set under normal multi-load use. */
    if (rc == 0 && isSession &&
            ctx->contextLiveCount >= (int)(sizeof(ctx->contextLive) /
                sizeof(ctx->contextLive[0]))) {
        rc = TPM_RC_OBJECT_MEMORY;
    }

    if (rc == 0) {
        /* TPMS_CONTEXT: sequence(8) | savedHandle(4) | hierarchy(4) | blob */
        ctx->contextSeqCounter++;
        if (isSession) {
            /* Record so this session context loads at most once, any order */
            ctx->contextLive[ctx->contextLiveCount] = ctx->contextSeqCounter;
            ctx->contextLiveHandle[ctx->contextLiveCount] = saveHandle;
            ctx->contextLiveClient[ctx->contextLiveCount] = ctx->clientId;
            ctx->contextLiveCount++;
        }
        seqHi = (UINT32)(ctx->contextSeqCounter >> 32);
        seqLo = (UINT32)(ctx->contextSeqCounter & 0xFFFFFFFFu);
        /* Sessions keep their handle for dispatch; objects emit a fixed saved
         * marker so the live handle is not disclosed and cannot be forged. The
         * trusted handle lives only inside the integrity-protected blob. */
        savedMarker = isSession ? saveHandle :
            (isSequence ? FWTPM_CTX_SAVED_SEQUENCE :
                (FwObjectStClear(saveObj) ?
                    FWTPM_CTX_SAVED_STCLEAR : (UINT32)TRANSIENT_FIRST));
        TPM2_Packet_AppendU32(rsp, seqHi);
        TPM2_Packet_AppendU32(rsp, seqLo);
        TPM2_Packet_AppendU32(rsp, savedMarker);
        TPM2_Packet_AppendU32(rsp, hierarchy);

        if (isSession && sess != NULL) {
            /* Session: HMAC + AES-CFB protected blob per TPM 2.0 Section 30.
             * Format: magic(4) | version(4) | wrappedBlob(iv+cipher+hmac) */
            byte wrappedBuf[AES_BLOCK_SIZE + sizeof(FWTPM_Session) +
                WC_SHA256_DIGEST_SIZE];
            int wrappedSz = 0;
            rc = FwWrapContextBlob(ctx, ctx->contextSeqCounter,
                FWTPM_CTX_TYPE_SESSION,
                (const byte*)sess, (int)sizeof(FWTPM_Session),
                wrappedBuf, (int)sizeof(wrappedBuf), &wrappedSz);
            if (rc == 0) {
                blobSz = 4 + 4 + (UINT16)wrappedSz;
                TPM2_Packet_AppendU16(rsp, blobSz);
                tmp32 = TPM2_Packet_SwapU32(FWTPM_CTX_MAGIC);
                TPM2_Packet_AppendBytes(rsp, (byte*)&tmp32, 4);
                tmp32 = TPM2_Packet_SwapU32(FWTPM_CTX_VER);
                TPM2_Packet_AppendBytes(rsp, (byte*)&tmp32, 4);
                TPM2_Packet_AppendBytes(rsp, wrappedBuf, wrappedSz);
            }
            TPM2_ForceZero(wrappedBuf, sizeof(wrappedBuf));
            /* Free the session slot only on success — preserve session
             * if wrapping failed so client can retry */
            if (rc == 0) {
                TPM2_ForceZero(sess, sizeof(FWTPM_Session));
            }
            else {
                ctx->contextLiveCount--;
            }
        }
        else if (isSequence) {
            FWTPM_DECLARE_BUF(seqPlain, FWTPM_SEQ_CTX_PLAIN_MAX);
            FWTPM_DECLARE_BUF(wrappedBuf, FWTPM_SEQ_CTX_WRAPPED_MAX);
            int plainSz = 0;
            int wrappedSz = 0;

            FWTPM_ALLOC_BUF(seqPlain, FWTPM_SEQ_CTX_PLAIN_MAX);
            FWTPM_ALLOC_BUF(wrappedBuf, FWTPM_SEQ_CTX_WRAPPED_MAX);
            if (rc == 0) {
                rc = FwSerializeSequence(ctx, saveHandle, seqPlain,
                    FWTPM_SEQ_CTX_PLAIN_MAX, &plainSz);
            }
            if (rc == 0) {
                rc = FwWrapContextBlob(ctx, ctx->contextSeqCounter,
                    FWTPM_CTX_TYPE_SEQUENCE, seqPlain, plainSz,
                    wrappedBuf, FWTPM_SEQ_CTX_WRAPPED_MAX, &wrappedSz);
            }
            if (rc == 0 && rsp->pos + 10 + wrappedSz > rsp->size) {
                rc = TPM_RC_SIZE;
            }
            if (rc == 0) {
                blobSz = 4 + 4 + (UINT16)wrappedSz;
                TPM2_Packet_AppendU16(rsp, blobSz);
                tmp32 = TPM2_Packet_SwapU32(FWTPM_CTX_MAGIC);
                TPM2_Packet_AppendBytes(rsp, (byte*)&tmp32, 4);
                tmp32 = TPM2_Packet_SwapU32(FWTPM_CTX_VER);
                TPM2_Packet_AppendBytes(rsp, (byte*)&tmp32, 4);
                TPM2_Packet_AppendBytes(rsp, wrappedBuf, wrappedSz);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (seqPlain != NULL)
        #endif
            {
                TPM2_ForceZero(seqPlain, FWTPM_SEQ_CTX_PLAIN_MAX);
                FWTPM_FREE_BUF(seqPlain);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (wrappedBuf != NULL)
        #endif
            {
                TPM2_ForceZero(wrappedBuf, FWTPM_SEQ_CTX_WRAPPED_MAX);
                FWTPM_FREE_BUF(wrappedBuf);
            }
        }
        else {
            FWTPM_DECLARE_BUF(objPlain, FWTPM_OBJ_CTX_PLAIN_MAX);
            FWTPM_DECLARE_BUF(wrappedBuf, FWTPM_OBJ_CTX_WRAPPED_MAX);
            int plainSz = 0, wrappedSz = 0;

            FWTPM_ALLOC_BUF(objPlain, FWTPM_OBJ_CTX_PLAIN_MAX);
            FWTPM_ALLOC_BUF(wrappedBuf, FWTPM_OBJ_CTX_WRAPPED_MAX);
            if (rc == 0) {
                rc = FwSerializeObjectContext(ctx, saveObj, objPlain,
                    FWTPM_OBJ_CTX_PLAIN_MAX, &plainSz);
            }
            if (rc == 0) {
                rc = FwWrapContextBlob(ctx, ctx->contextSeqCounter,
                    FWTPM_CTX_TYPE_OBJECT, objPlain, plainSz, wrappedBuf,
                    FWTPM_OBJ_CTX_WRAPPED_MAX, &wrappedSz);
            }
            if (rc == 0 && rsp->pos + 10 + wrappedSz > rsp->size) {
                rc = TPM_RC_SIZE;
            }
            if (rc == 0) {
                blobSz = 8 + (UINT16)wrappedSz;
                TPM2_Packet_AppendU16(rsp, blobSz);
                TPM2_Packet_AppendU32(rsp, FWTPM_CTX_MAGIC);
                TPM2_Packet_AppendU32(rsp, FWTPM_CTX_VER);
                TPM2_Packet_AppendBytes(rsp, wrappedBuf, wrappedSz);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (objPlain != NULL)
        #endif
            {
                wc_ForceZero(objPlain, FWTPM_OBJ_CTX_PLAIN_MAX);
                FWTPM_FREE_BUF(objPlain);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (wrappedBuf != NULL)
        #endif
            {
                wc_ForceZero(wrappedBuf, FWTPM_OBJ_CTX_WRAPPED_MAX);
                FWTPM_FREE_BUF(wrappedBuf);
            }
        }

        if (rc == 0) {
            FwRspFinalize(rsp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
        }
    }

    return rc;
}

/* --- TPM2_ContextLoad (CC 0x0161) --- */
static TPM_RC FwCmd_ContextLoad(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    /* Parse TPMS_CONTEXT: sequence(8) | savedHandle(4) | hierarchy(4) | blob */
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 seqHi, seqLo, savedHandle, hierarchy;
    UINT16 blobSz = 0;
    UINT32 magic = 0, version = 0;
    UINT64 loadSeq = 0;
    int liveIdx = -1;
    int liveScan;

    (void)cmdTag;
    (void)hierarchy;

    if (cmdSize < TPM2_HEADER_SIZE + 18) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &seqHi);
        TPM2_Packet_ParseU32(cmd, &seqLo);
        TPM2_Packet_ParseU32(cmd, &savedHandle);
        TPM2_Packet_ParseU32(cmd, &hierarchy);
        TPM2_Packet_ParseU16(cmd, &blobSz);
        /* Bound into the blob MAC by both save paths, so it must be recovered
         * before unwrapping either an object or a session context. */
        loadSeq = ((UINT64)seqHi << 32) | (UINT64)seqLo;
    }

    /* Reject a blobSz that claims more bytes than the command carries, so a
     * short command cannot leave the wrapped-blob buffer partly uninitialized
     * (ParseBytes truncates silently). Guards both the object and session
     * branches, which each consume blobSz. */
    if (rc == 0 && cmd->pos + (int)blobSz > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && cmd->pos + (int)blobSz != cmdSize) {
        rc = TPM_RC_SIZE;
    }

    /* Replay protection applies to session contexts only: a saved session
     * must be a live (not-yet-loaded) sequence and a load consumes it, so a
     * satisfied policy session cannot be replayed. Object contexts are
     * reloadable any number of times and are not tracked. */
    if (rc == 0 &&
            ((savedHandle & 0xFF000000) == HMAC_SESSION_FIRST ||
             (savedHandle & 0xFF000000) == POLICY_SESSION_FIRST)) {
        for (liveScan = 0; liveScan < ctx->contextLiveCount; liveScan++) {
            if (ctx->contextLive[liveScan] == loadSeq) {
                liveIdx = liveScan;
                break;
            }
        }
        if (liveIdx < 0 || hierarchy != TPM_RH_NULL ||
                ctx->contextLiveHandle[liveIdx] != savedHandle) {
            rc = TPM_RC_INTEGRITY;
        }
    }

    /* Validate minimum blob size (magic + version = 8 bytes) */
    if (rc == 0 && blobSz < 8) {
        rc = TPM_RC_SIZE;
    }

    /* Parse magic and version from start of blob.
     * ContextSave writes these via AppendBytes of pre-swapped U32, so
     * ParseU32 (which swaps big-endian → host) gives host-order values. */
    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &magic);
        TPM2_Packet_ParseU32(cmd, &version);
        if (magic != FWTPM_CTX_MAGIC || version != FWTPM_CTX_VER) {
            rc = TPM_RC_VALUE;
        }
    }

    if (rc == 0) {
        UINT16 dataLen = blobSz - 8; /* remaining after magic + version */

        if ((savedHandle & 0xFF000000) == HMAC_SESSION_FIRST ||
            (savedHandle & 0xFF000000) == POLICY_SESSION_FIRST) {
            /* Session context: verify integrity + decrypt, then restore.
             * Wrapped blob: iv(16) + ciphertext(sizeof(FWTPM_Session)) + hmac(32) */
            int expectedWrapSz = (int)FWTPM_SESS_CTX_WRAPPED_SZ;
            FWTPM_DECLARE_VAR(restored, FWTPM_Session);
            FWTPM_DECLARE_BUF(wrappedBuf, FWTPM_SESS_CTX_WRAPPED_SZ);
            int restoredSz = 0;
            int si;
            int found = 0;

            FWTPM_ALLOC_VAR(restored, FWTPM_Session);
            FWTPM_ALLOC_BUF(wrappedBuf, FWTPM_SESS_CTX_WRAPPED_SZ);

            /* Return the same error as an HMAC failure so the expected
             * wrapped blob length is not disclosed to the caller */
            if (rc == 0 && (int)dataLen != expectedWrapSz) {
                rc = TPM_RC_INTEGRITY;
            }
            if (rc == 0) {
                TPM2_Packet_ParseBytes(cmd, wrappedBuf, (int)dataLen);
                rc = FwUnwrapContextBlob(ctx, loadSeq, FWTPM_CTX_TYPE_SESSION,
                    wrappedBuf, (int)dataLen,
                    (byte*)restored, (int)sizeof(*restored), &restoredSz);
                TPM2_ForceZero(wrappedBuf, FWTPM_SESS_CTX_WRAPPED_SZ);
                if (rc != 0) {
                    /* HMAC mismatch or decrypt failure */
                    if (rc != TPM_RC_INTEGRITY)
                        rc = TPM_RC_INTEGRITY;
                }
            }
            /* The returned handle must identify the authenticated session,
             * not caller-supplied outer metadata. */
            if (rc == 0 && restored->handle != savedHandle) {
                rc = TPM_RC_INTEGRITY;
            }
            /* Validate deserialized session fields */
            if (rc == 0) {
                if (restored->sessionType != TPM_SE_HMAC &&
                    restored->sessionType != TPM_SE_POLICY &&
                    restored->sessionType != TPM_SE_TRIAL) {
                    rc = TPM_RC_VALUE;
                }
                if (TPM2_GetHashDigestSize(restored->authHash) <= 0) {
                    rc = TPM_RC_VALUE;
                }
            }
            if (rc == 0 && FwFindSession(ctx, restored->handle) != NULL) {
                rc = TPM_RC_SESSION_HANDLES;
            }
            if (rc == 0) {
                /* Find a free session slot */
                for (si = 0; si < FWTPM_MAX_SESSIONS; si++) {
                    if (!ctx->sessions[si].used) {
                        found = 1;
                        break;
                    }
                }
                if (!found) {
                    rc = TPM_RC_SESSION_MEMORY;
                }
            }
            if (rc == 0) {
                XMEMCPY(&ctx->sessions[si], restored,
                    sizeof(FWTPM_Session));
                ctx->sessions[si].clientId = ctx->clientId;
                /* Keep the original handle — cpHash includes session
                 * handle as entity name, so it must match what ESYS
                 * computed. FwFindSession searches by handle value. */
            }
            TPM2_ForceZero(restored, sizeof(*restored));
            FWTPM_FREE_BUF(wrappedBuf);
            FWTPM_FREE_VAR(restored);
        }
        else if (savedHandle == (UINT32)TRANSIENT_FIRST ||
                 savedHandle == FWTPM_CTX_SAVED_STCLEAR) {
            FWTPM_DECLARE_BUF(objPlain, FWTPM_OBJ_CTX_PLAIN_MAX);
            FWTPM_DECLARE_BUF(wrappedBuf, FWTPM_OBJ_CTX_WRAPPED_MAX);
            int plainSz = 0;

            if (dataLen > FWTPM_OBJ_CTX_WRAPPED_MAX ||
                    dataLen < AES_BLOCK_SIZE + WC_SHA256_DIGEST_SIZE + 1) {
                rc = TPM_RC_INTEGRITY;
            }
            if (rc == 0) {
                FWTPM_ALLOC_BUF(objPlain, FWTPM_OBJ_CTX_PLAIN_MAX);
                FWTPM_ALLOC_BUF(wrappedBuf, FWTPM_OBJ_CTX_WRAPPED_MAX);
            }
            if (rc == 0) {
                TPM2_Packet_ParseBytes(cmd, wrappedBuf, dataLen);
                rc = FwUnwrapContextBlob(ctx, loadSeq, FWTPM_CTX_TYPE_OBJECT,
                    wrappedBuf, dataLen, objPlain, FWTPM_OBJ_CTX_PLAIN_MAX,
                    &plainSz);
                if (rc != 0 && rc != TPM_RC_INTEGRITY) {
                    rc = TPM_RC_INTEGRITY;
                }
            }
            if (rc == 0) {
                rc = FwRestoreObjectContext(ctx, objPlain, plainSz, hierarchy,
                    savedHandle, &savedHandle);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (objPlain != NULL)
        #endif
            {
                wc_ForceZero(objPlain, FWTPM_OBJ_CTX_PLAIN_MAX);
                FWTPM_FREE_BUF(objPlain);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (wrappedBuf != NULL)
        #endif
            {
                wc_ForceZero(wrappedBuf, FWTPM_OBJ_CTX_WRAPPED_MAX);
                FWTPM_FREE_BUF(wrappedBuf);
            }
        }
        else if (savedHandle == FWTPM_CTX_SAVED_SEQUENCE) {
            FWTPM_DECLARE_BUF(wrappedBuf, FWTPM_SEQ_CTX_WRAPPED_MAX);
            FWTPM_DECLARE_BUF(seqPlain, FWTPM_SEQ_CTX_PLAIN_MAX);
            int plainSz = 0;

            FWTPM_ALLOC_BUF(wrappedBuf, FWTPM_SEQ_CTX_WRAPPED_MAX);
            FWTPM_ALLOC_BUF(seqPlain, FWTPM_SEQ_CTX_PLAIN_MAX);
            if (rc == 0 && ((int)dataLen < AES_BLOCK_SIZE +
                    WC_SHA256_DIGEST_SIZE + 1 ||
                    (int)dataLen > FWTPM_SEQ_CTX_WRAPPED_MAX)) {
                rc = TPM_RC_INTEGRITY;
            }
            if (rc == 0) {
                TPM2_Packet_ParseBytes(cmd, wrappedBuf, (int)dataLen);
                rc = FwUnwrapContextBlob(ctx, loadSeq,
                    FWTPM_CTX_TYPE_SEQUENCE, wrappedBuf, (int)dataLen,
                    seqPlain, FWTPM_SEQ_CTX_PLAIN_MAX, &plainSz);
                if (rc != 0) {
                    rc = TPM_RC_INTEGRITY;
                }
            }
            if (rc == 0) {
                rc = FwRestoreSequence(ctx, seqPlain, plainSz, &savedHandle);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (wrappedBuf != NULL)
        #endif
            {
                TPM2_ForceZero(wrappedBuf, FWTPM_SEQ_CTX_WRAPPED_MAX);
                FWTPM_FREE_BUF(wrappedBuf);
            }
        #ifdef WOLFTPM_SMALL_STACK
            if (seqPlain != NULL)
        #endif
            {
                TPM2_ForceZero(seqPlain, FWTPM_SEQ_CTX_PLAIN_MAX);
                FWTPM_FREE_BUF(seqPlain);
            }
        }
        else {
            rc = TPM_RC_HANDLE;
        }
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: ContextLoad(handle=0x%x)\n", savedHandle);
    #endif
        /* Consume a loaded session context so it cannot be replayed. */
        FwRemoveSavedContext(ctx, liveIdx);
        TPM2_Packet_AppendU32(rsp, savedHandle);
        FwRspFinalize(rsp, TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
    }

    return FwRcAddIndex(rc, TPM_RC_P | TPM_RC_1);
}
#endif /* !FWTPM_NO_CONTEXT */

/* --- TPM2_ReadPublic (CC 0x0173) --- */
static TPM_RC FwCmd_ReadPublic(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 objectHandle = 0;
    FWTPM_Object* obj = NULL;
    int paramSzPos;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        objectHandle = FwGetU32(cmd);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: ReadPublic(handle=0x%x)\n", objectHandle);
    #endif

        obj = FwFindObject(ctx, objectHandle);
        if (obj == NULL) {
            /* Part 3 Sec.12.4.1: a sequence object has no public area */
            rc = FwIsSequenceHandle(ctx, objectHandle) ?
                TPM_RC_SEQUENCE : TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        /* outPublic */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        FwAppendPublic(rsp, &obj->pub);

        /* name */
        TPM2_Packet_AppendU16(rsp, obj->name.size);
        TPM2_Packet_AppendBytes(rsp, obj->name.name, obj->name.size);

        /* qualifiedName */
        TPM2_Packet_AppendU16(rsp, obj->qualifiedName.size);
        TPM2_Packet_AppendBytes(rsp, obj->qualifiedName.name,
            obj->qualifiedName.size);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

/* --- TPM2_Clear (CC 0x0126) --- */
static TPM_RC FwCmd_Clear(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    byte newOwnerSeed[FWTPM_SEED_SIZE];
    byte newTimeEpoch[FWTPM_SEED_SIZE];
    int ci;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        authHandle = FwGetU32(cmd);
        /* Only platform and lockout can clear */
        if (authHandle != TPM_RH_PLATFORM && authHandle != TPM_RH_LOCKOUT) {
            rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    }

    /* Check if Clear is disabled by ClearControl (TPM 2.0 spec Section 24.6) */
    if (rc == 0 && ctx->disableClear) {
        rc = TPM_RC_DISABLED;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: Clear(authHandle=0x%x)\n", authHandle);
    #endif

        /* Generate new storage primary seed */
        rc = wc_RNG_GenerateBlock(&ctx->rng, newOwnerSeed,
            sizeof(newOwnerSeed));
        if (rc == 0) {
            rc = wc_RNG_GenerateBlock(&ctx->rng, newTimeEpoch,
                sizeof(newTimeEpoch));
        }
        if (rc != 0) rc = TPM_RC_FAILURE;

        /* Only commit state changes if seed generation succeeded. */
        if (rc == 0) {
            /* Defer object flush until after response auth is computed.
             * Sessions must remain valid for response HMAC generation.
             * Per TPM spec, Clear flushes transient objects but not sessions. */
            ctx->pendingClear = FW_PENDING_FLUSH_OWNER |
                FW_PENDING_FLUSH_ENDORSEMENT;

            XMEMSET(&ctx->ownerAuth, 0, sizeof(ctx->ownerAuth));
            XMEMSET(&ctx->endorsementAuth, 0, sizeof(ctx->endorsementAuth));
            XMEMCPY(ctx->ownerSeed, newOwnerSeed, sizeof(ctx->ownerSeed));
            XMEMCPY(ctx->timeEpoch, newTimeEpoch, sizeof(ctx->timeEpoch));
            ctx->endorsementProofVersion = 1;
            /* Flush owner and endorsement primary cache entries after
             * clearing hierarchy state. */
            for (ci = 0; ci < FWTPM_MAX_PRIMARY_CACHE; ci++) {
                if (ctx->primaryCache[ci].used &&
                    (ctx->primaryCache[ci].hierarchy == TPM_RH_OWNER ||
                     ctx->primaryCache[ci].hierarchy == TPM_RH_ENDORSEMENT)) {
                    FwPrimaryCacheFree(&ctx->primaryCache[ci]);
                }
            }

            /* Delete every storage/endorsement persistent object; platform
             * persistent objects survive (Part 3 Sec.24.6). The compacting
             * FWTPM_NV_Save in the pendingClear path drops the freed slots. */
            for (ci = 0; ci < FWTPM_MAX_PERSISTENT; ci++) {
                if (ctx->persistent[ci].used) {
                    UINT32 h = ctx->persistent[ci].handle;
                    int isPlatform =
                        (ctx->persistent[ci].hierarchy == TPM_RH_PLATFORM) ||
                        (h >= PLATFORM_PERSISTENT);
                    if (!isPlatform) {
                        FwPersistentFree(&ctx->persistent[ci]);
                    }
                }
            }

        #ifndef FWTPM_NO_NV
            /* Delete every owner-created NV index (TPMA_NV_PLATFORMCREATE
             * clear); platform NV indices survive. */
            for (ci = 0; ci < FWTPM_MAX_NV_INDICES; ci++) {
                if (ctx->nvIndices[ci].inUse &&
                    !(ctx->nvIndices[ci].nvPublic.attributes &
                        TPMA_NV_PLATFORMCREATE)) {
                    FwNvIndexFree(&ctx->nvIndices[ci]);
                }
            }
        #endif

            /* Preserve PCR values and invalidate saved PCR policy state. */
            ctx->pcrUpdateCounter++;

            /* Reset owner, endorsement, and lockout hierarchy policies. */
            XMEMSET(&ctx->ownerPolicy, 0, sizeof(ctx->ownerPolicy));
            ctx->ownerPolicyAlg = TPM_ALG_NULL;
            XMEMSET(&ctx->endorsementPolicy, 0, sizeof(ctx->endorsementPolicy));
            ctx->endorsementPolicyAlg = TPM_ALG_NULL;
            XMEMSET(&ctx->lockoutPolicy, 0, sizeof(ctx->lockoutPolicy));
            ctx->lockoutPolicyAlg = TPM_ALG_NULL;

            TPM2_ForceZero(ctx->pcrAuth, sizeof(ctx->pcrAuth));
            if (ctx->clockHal.get_ms != NULL) {
                ctx->clockOffset = 0 -
                    ctx->clockHal.get_ms(ctx->clockHal.ctx);
            }
            else {
                ctx->clockOffset = 0;
            }
            ctx->clockNvValue = 0;
            ctx->clockUnsafeUntil = 0;
            ctx->clockSafe = 1;
            ctx->resetCount = 0;
            ctx->restartCount = 0;

            /* Reset disableClear per spec */
            ctx->disableClear = 0;
            /* Clear re-enables the storage and endorsement hierarchies
             * (Part 3 Sec.24.6); platform state is untouched. */
            ctx->shDisabled = 0;
            ctx->ehDisabled = 0;

            /* Clear resets lockoutAuth (Part 3 Sec.24.6) */
            TPM2_ForceZero(ctx->lockoutAuth.buffer,
                sizeof(ctx->lockoutAuth.buffer));
            ctx->lockoutAuth.size = 0;
        #ifndef FWTPM_NO_AUDIT
            /* Clear resets the audit counter (Part 1 Section 32) */
            ctx->auditCounter = 0;
        #endif
        #ifndef FWTPM_NO_DA
            /* Clear resets the DA state to defaults (Part 3 Sec.24.6) */
            ctx->daFailedTries = 0;
            ctx->daMaxTries = FWTPM_DA_DEFAULT_MAX_TRIES;
            ctx->daRecoveryTime = FWTPM_DA_DEFAULT_RECOVERY;
            ctx->daLockoutRecovery = FWTPM_DA_DEFAULT_LOCKOUT_RECOVERY;
            ctx->daUsed = 0;
            ctx->orderly = 1;
            ctx->lockoutAuthFailed = 0;
            ctx->daSelfHealMs = FwDaNowMs(ctx);
            ctx->daLockoutHealMs = 0;
            /* Persist the cleared lockoutAuth and the DA flags so a Clear
             * survives an unclean reboot. */
            (void)FWTPM_NV_SaveAuth(ctx, TPM_RH_LOCKOUT);
            (void)FWTPM_NV_SaveFlags(ctx);
        #endif
            FwRspNoParams(rsp, cmdTag);
        }
    }

    TPM2_ForceZero(newOwnerSeed, sizeof(newOwnerSeed));
    TPM2_ForceZero(newTimeEpoch, sizeof(newTimeEpoch));
    return rc;
}

/* --- TPM2_ChangeEPS (CC 0x0124) --- */
/* Replace endorsement primary seed. Auth: platform only.
 * Per TPM 2.0 Part 3 Section 24.5. */
static TPM_RC FwCmd_ChangeEPS(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    int i;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        authHandle = FwGetU32(cmd);
        if (authHandle != TPM_RH_PLATFORM) {
            rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
        }
    }

    if (rc == 0) {
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: ChangeEPS\n");
    #endif

        /* Generate new endorsement seed */
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->endorsementSeed,
            FWTPM_SEED_SIZE);
        if (rc != 0) rc = TPM_RC_FAILURE;

        /* Only commit state changes if seed generation succeeded */
        if (rc == 0) {
            ctx->endorsementProofVersion = 1;
            /* Reset endorsement auth and policy */
            XMEMSET(&ctx->endorsementAuth, 0, sizeof(ctx->endorsementAuth));
            XMEMSET(&ctx->endorsementPolicy, 0,
                sizeof(ctx->endorsementPolicy));
            ctx->endorsementPolicyAlg = TPM_ALG_NULL;

            /* Clear endorsement primary cache entries */
            for (i = 0; i < FWTPM_MAX_PRIMARY_CACHE; i++) {
                if (ctx->primaryCache[i].used &&
                    ctx->primaryCache[i].hierarchy == TPM_RH_ENDORSEMENT) {
                    FwPrimaryCacheFree(&ctx->primaryCache[i]);
                }
            }

            /* Persistent endorsement objects are flushed with the seed
             * (Part 3 Sec.24.5). The compacting FWTPM_NV_Save in the
             * pendingClear path drops the freed slots. */
            for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
                if (ctx->persistent[i].used &&
                    ctx->persistent[i].hierarchy == TPM_RH_ENDORSEMENT) {
                    FwPersistentFree(&ctx->persistent[i]);
                }
            }

            /* A new endorsement seed re-enables the hierarchy (Part 3
             * Sec.24.5). */
            ctx->ehDisabled = 0;

            /* Defer object flush until after response auth */
            ctx->pendingClear = FW_PENDING_FLUSH_ENDORSEMENT;

            FwRspNoParams(rsp, cmdTag);
        }
    }

    return rc;
}

/* --- TPM2_ChangePPS (CC 0x0125) --- */
/* Replace platform primary seed. Auth: platform only.
 * Per TPM 2.0 Part 3 Section 24.4. */
static TPM_RC FwCmd_ChangePPS(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    int i;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        authHandle = FwGetU32(cmd);
        if (authHandle != TPM_RH_PLATFORM) {
            rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
        }
    }

    if (rc == 0) {
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: ChangePPS\n");
    #endif

        /* Generate new platform seed */
        rc = wc_RNG_GenerateBlock(&ctx->rng, ctx->platformSeed,
            FWTPM_SEED_SIZE);
        if (rc != 0) rc = TPM_RC_FAILURE;

        /* Only commit state changes if seed generation succeeded */
        if (rc == 0) {
            /* Clear platform primary cache entries */
            for (i = 0; i < FWTPM_MAX_PRIMARY_CACHE; i++) {
                if (ctx->primaryCache[i].used &&
                    ctx->primaryCache[i].hierarchy == TPM_RH_PLATFORM) {
                    FwPrimaryCacheFree(&ctx->primaryCache[i]);
                }
            }

            /* platformPolicy and the PCR policies return to their defaults
             * (Part 3 Sec.24.4) */
            XMEMSET(&ctx->platformPolicy, 0, sizeof(ctx->platformPolicy));
            ctx->platformPolicyAlg = TPM_ALG_NULL;
            XMEMSET(ctx->pcrPolicy, 0, sizeof(ctx->pcrPolicy));
            for (i = 0; i < IMPLEMENTATION_PCR; i++) {
                ctx->pcrPolicyAlg[i] = TPM_ALG_NULL;
            }

            /* Persistent platform objects are flushed with the seed
             * (Part 3 Sec.24.4). The compacting FWTPM_NV_Save in the
             * pendingClear path drops the freed slots. */
            for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
                if (ctx->persistent[i].used &&
                    ctx->persistent[i].hierarchy == TPM_RH_PLATFORM) {
                    FwPersistentFree(&ctx->persistent[i]);
                }
            }

            /* Defer object flush until after response auth */
            ctx->pendingClear = FW_PENDING_FLUSH_PLATFORM;

            FwRspNoParams(rsp, cmdTag);
        }
    }

    return rc;
}

/* --- TPM2_ClearControl (CC 0x0127) --- */
/* Set or clear the disableClear flag. Both platform and lockout can set
 * disable=YES. Only TPM_RH_PLATFORM can set disable=NO. */
static TPM_RC FwCmd_ClearControl(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT8 disable = 0;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        disable = FwGetU8(cmd);
        rc = FwParamLast(cmd, TPM_RC_1);
        if (rc == 0 && disable > 1) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0 && authHandle != TPM_RH_PLATFORM &&
        authHandle != TPM_RH_LOCKOUT) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* Only platform can CLEAR disable (disable=NO=0) */
    if (rc == 0 && disable == 0 && authHandle == TPM_RH_LOCKOUT) {
        rc = TPM_RC_AUTH_FAIL;
    }

    if (rc == 0) {
        int oldDisableClear = ctx->disableClear;

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: ClearControl(auth=0x%x, disable=%d)\n",
            authHandle, disable);
    #endif
        ctx->disableClear = (int)disable;
        rc = FWTPM_NV_SaveFlags(ctx);
        if (rc != 0) {
            ctx->disableClear = oldDisableClear;
        }
        else {
            FwRspNoParams(rsp, cmdTag);
        }
    }

    return rc;
}

/* --- TPM2_HierarchyControl (CC 0x0121) --- */
/* Enable or disable a hierarchy. For fwTPM, validates params and returns
 * success (hierarchies are always enabled in this implementation). */
static TPM_RC FwCmd_HierarchyControl(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT32 enable = 0;
    UINT8 state = 0;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        enable = FwGetU32(cmd);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        state = FwGetU8(cmd);
        rc = FwParamLast(cmd, TPM_RC_2);
    }

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: HierarchyControl(auth=0x%x, enable=0x%x, state=%d)\n",
        authHandle, enable, state);
#endif

    if (rc == 0 && authHandle != TPM_RH_OWNER &&
            authHandle != TPM_RH_ENDORSEMENT &&
            authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* Validate enable handle */
    if (rc == 0 && enable != TPM_RH_OWNER &&
        enable != TPM_RH_ENDORSEMENT &&
        enable != TPM_RH_PLATFORM &&
        enable != TPM_RH_PLATFORM_NV) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }

    if (rc == 0 && state > 1) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
    }

    /* phEnable is restored only by Startup, never cleared-then-set here; the
     * authorization gate already blocks a disabled platform from reaching
     * this handler, so a set request can only be an idempotent no-op. */

    /* Authorization (TPM 2.0 Part 3 Sec.24.3): platformAuth may set or clear
     * any hierarchy; ownerAuth/endorsementAuth may only select their own
     * hierarchy and cannot enable it once it is disabled. Platform enables
     * can only be changed by the platform. */
    if (rc == 0) {
        if (authHandle == TPM_RH_PLATFORM) {
            /* allowed for all combinations */
        }
        else if (authHandle == TPM_RH_OWNER && enable == TPM_RH_OWNER &&
                 (state == 0 || !ctx->shDisabled)) {
            /* owner may disable itself */
        }
        else if (authHandle == TPM_RH_ENDORSEMENT &&
                 enable == TPM_RH_ENDORSEMENT &&
                 (state == 0 || !ctx->ehDisabled)) {
            /* endorsement may disable itself */
        }
        else {
            rc = TPM_RC_AUTH_TYPE;
        }
    }

    if (rc == 0) {
        int disable = (state == 0);
        UINT32 flushHierarchy = 0;
        int oldSh = ctx->shDisabled, oldEh = ctx->ehDisabled;
        int oldPh = ctx->phDisabled, oldPhNv = ctx->phNvDisabled;
    #ifndef FWTPM_NO_DA
        int oldOrderly = ctx->orderly;
    #endif

        switch (enable) {
            case TPM_RH_OWNER:
                ctx->shDisabled = disable;
                if (disable) flushHierarchy = TPM_RH_OWNER;
                break;
            case TPM_RH_ENDORSEMENT:
                ctx->ehDisabled = disable;
                if (disable) flushHierarchy = TPM_RH_ENDORSEMENT;
                break;
            case TPM_RH_PLATFORM:
                ctx->phDisabled = disable;
                if (disable) flushHierarchy = TPM_RH_PLATFORM;
                break;
            case TPM_RH_PLATFORM_NV:
                ctx->phNvDisabled = disable;
                break;
            default:
                break;
        }

        /* Commit the new state to NV first. An NV failure must not alter TPM
         * state (Part 3), so restore the flags and skip the irreversible
         * object flush when the write fails. */
    #ifndef FWTPM_NO_DA
        ctx->orderly = 0;
    #endif
        rc = FWTPM_NV_SaveFlags(ctx);
        if (rc != 0) {
            ctx->shDisabled = oldSh;
            ctx->ehDisabled = oldEh;
            ctx->phDisabled = oldPh;
            ctx->phNvDisabled = oldPhNv;
        #ifndef FWTPM_NO_DA
            ctx->orderly = oldOrderly;
        #endif
        }

        /* Disabling a hierarchy flushes its transient objects (Part 1
         * Sec.14.2); persistent objects and NV stay but become unusable. */
        if (rc == 0 && flushHierarchy != 0) {
            FwFlushHierarchyObjects(ctx, flushHierarchy);
        }
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

#ifndef FWTPM_NO_READONLY
/* --- TPM2_ReadOnlyControl (CC 0x01A0) --- */
/* Enable or disable Read-Only mode (TPM 2.0 Part 3 Sec.24.9). Platform
 * authorization only. The mode is reported as the readOnly bit of
 * TPMA_STARTUP_CLEAR and enforced by the dispatcher. */
static TPM_RC FwCmd_ReadOnlyControl(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT8 state = 0;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    state = FwGetU8(cmd);
    /* A truncated command leaves state at 0, which would otherwise be read
     * as a valid request to leave Read-Only mode and reported as success. */
    if (rc == 0 && cmd->overflow) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: ReadOnlyControl(auth=0x%x, state=%d)\n",
        authHandle, state);
#endif

    if (rc == 0 && state > 1) {
        rc = TPM_RC_VALUE;
    }

    /* TPMI_RH_PLATFORM: only platformAuth may change the mode. */
    if (rc == 0 && authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_AUTH_TYPE;
    }

    /* Volatile: cleared by Startup(CLEAR) and carried across an orderly
     * Shutdown(STATE) by the NV shutdown marker, so there is no flags
     * write here. */
    if (rc == 0) {
        ctx->readOnly = (state != 0);
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}
#endif /* !FWTPM_NO_READONLY */

/* --- TPM2_SetCapability (CC 0x019F) --- */
/* Sets one feature configuration (Part 3 Sec.30.4). TPMU_SET_CAPABILITIES has
 * no normative member list, Part 2 Table 137 deferring it to a registry, so
 * only TPM_CAP_CONFIGS is accepted. A locked configuration also returns
 * TPM_RC_VALUE, there being no TPM_RC_LOCKED.
 * The command is {NV}, and a lifetime lock that cannot be stored would be a
 * lock in name only, so it is not offered without an NV backend. */
#ifndef FWTPM_NO_NV
/* Return 1 if authHandle gives the authorization that bits 27:24 of a
 * settable capability require (Part 2 Section 6.12.1, Tables 26 and 27 in
 * v1.85, Tables 28 and 29 in v1.84). */
WOLFTPM_TEST_VIS int FwSetCapAuthMatches(UINT32 capability,
    TPM_HANDLE authHandle)
{
    int match = 0;

    switch ((capability >> 24) & 0xF) {
        case 0x0:
            match = (authHandle == TPM_RH_NULL);
            break;
        case 0x1:
            match = (authHandle == TPM_RH_PLATFORM);
            break;
        case 0x2:
            match = (authHandle == TPM_RH_OWNER);
            break;
        case 0x3:
            match = (authHandle == TPM_RH_PLATFORM ||
                authHandle == TPM_RH_OWNER);
            break;
        case 0x4:
            match = (authHandle == TPM_RH_ENDORSEMENT);
            break;
        case 0x5:
            match = (authHandle == TPM_RH_LOCKOUT);
            break;
        default:
            break;
    }
    return match;
}

static TPM_RC FwCmd_SetCapability(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT16 dataSz = 0;
    UINT32 capability = 0;
    UINT32 configuration = 0;
    UINT8 enable = 0;
    UINT8 lock = 0;
    byte oldEnable = 0;
    byte oldLock = 0;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* TPM2B_SET_CAPABILITY_DATA: size || capability || TPMS_TAGGED_CONFIG */
    if (rc == 0) {
        dataSz = FwGetU16(cmd);
        capability = FwGetU32(cmd);
        configuration = FwGetU32(cmd);
        enable = FwGetU8(cmd);
        lock = FwGetU8(cmd);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (dataSz != 4 + 4 + 1 + 1) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: SetCapability(auth=0x%x, cap=0x%x, config=%u, "
            "enable=%d, lock=%d)\n", authHandle, capability, configuration,
            enable, lock);
    }
#endif

    /* A settable capability with a defined authorization field, then one
     * this TPM can set, then the authorization that field requires. A
     * physical presence command list is not implemented, so Platform
     * authorization here does not need PP. */
    if (rc == 0 && ((capability & 0x80000000UL) == 0 ||
            (capability & 0x70000000UL) != 0 ||
            ((capability >> 24) & 0xF) > 5)) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && capability != TPM_CAP_CONFIGS) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && !FwSetCapAuthMatches(capability, authHandle)) {
        rc = TPM_RC_AUTH_TYPE;
    }
    if (rc == 0 && (configuration >= (UINT32)FWTPM_CONFIG_COUNT ||
            enable > 1 || lock > 1)) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && ctx->configLock[configuration] != 0) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }

    /* Commit to NV first; on failure restore so no state change is reported
     * as an error (Part 3). */
    if (rc == 0) {
        oldEnable = ctx->configEnable[configuration];
        oldLock = ctx->configLock[configuration];
        ctx->configEnable[configuration] = (byte)enable;
        ctx->configLock[configuration] = (byte)lock;
        rc = (TPM_RC)FWTPM_NV_SaveConfigs(ctx);
        if (rc != 0) {
            ctx->configEnable[configuration] = oldEnable;
            ctx->configLock[configuration] = oldLock;
        }
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}
#endif /* !FWTPM_NO_NV */

/* Returns 1 if the entity named by handle belongs to a currently-disabled
 * hierarchy and must not be used (TPM 2.0 Part 1 Sec.14.2). */
static int FwHandleHierarchyDisabled(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    UINT32 hType = handle & 0xFF000000;

    if (handle == TPM_RH_OWNER) {
        return ctx->shDisabled;
    }
    if (handle == TPM_RH_ENDORSEMENT) {
        return ctx->ehDisabled;
    }
    if (handle == TPM_RH_PLATFORM) {
        return ctx->phDisabled;
    }
    if (handle == TPM_RH_PLATFORM_NV) {
        return ctx->phNvDisabled;
    }
#ifndef FWTPM_NO_NV
    if (FW_IS_NV_HANDLE(handle)) {
        FWTPM_NvIndex* nv = FwFindNvIndex(ctx, handle);
        if (nv != NULL) {
            if (nv->nvPublic.attributes & TPMA_NV_PLATFORMCREATE) {
                return ctx->phNvDisabled;
            }
            return ctx->shDisabled;
        }
        return 0;
    }
#endif
    if (hType == (TRANSIENT_FIRST & 0xFF000000)) {
        FWTPM_Object* obj = FwFindObject(ctx, handle);
        if (obj != NULL) {
            if (obj->hierarchy == TPM_RH_OWNER) return ctx->shDisabled;
            if (obj->hierarchy == TPM_RH_ENDORSEMENT) return ctx->ehDisabled;
            if (obj->hierarchy == TPM_RH_PLATFORM) return ctx->phDisabled;
            /* hierarchy 0 is a legacy-provenance child (a genuine null-
             * hierarchy object stores TPM_RH_NULL): gate it conservatively
             * under both storage and endorsement disables. */
            if (obj->hierarchy == 0) {
                return (ctx->shDisabled || ctx->ehDisabled);
            }
        }
    }
    else if (hType == (PERSISTENT_FIRST & 0xFF000000)) {
        FWTPM_Object* obj = FwFindObject(ctx, handle);
        if (obj != NULL) {
            /* The persistent handle sub-range fixes the owner-vs-platform
             * availability regardless of the stored hierarchy. */
            if (handle >= PLATFORM_PERSISTENT) {
                if (ctx->phDisabled) return 1;
            }
            else {
                if (ctx->shDisabled) return 1;
                /* An endorsement object may live in the owner range, and a
                 * legacy record's hierarchy is unknown (0): honor ehEnable
                 * for both so neither can escape a disabled hierarchy. */
                if ((obj->hierarchy == TPM_RH_ENDORSEMENT ||
                     obj->hierarchy == 0) && ctx->ehDisabled) {
                    return 1;
                }
            }
            if (obj->hierarchy == TPM_RH_PLATFORM) return ctx->phDisabled;
        }
    }
    return 0;
}

/* --- TPM2_HierarchyChangeAuth (CC 0x0129) --- */
/* Change the auth value for a hierarchy. */
static TPM_RC FwCmd_HierarchyChangeAuth(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT16 newAuthSize = 0;
    byte newAuthBuf[TPM_MAX_DIGEST_SIZE];

    (void)cmdSize;

    XMEMSET(newAuthBuf, 0, sizeof(newAuthBuf));

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse newAuth (TPM2B_AUTH) */
    if (rc == 0) {
        newAuthSize = FwGetU16(cmd);
        if (newAuthSize > (UINT16)sizeof(newAuthBuf)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else if (newAuthSize > 0 && cmd->pos + newAuthSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0 && newAuthSize > 0) {
        TPM2_Packet_ParseBytes(cmd, newAuthBuf, newAuthSize);
        newAuthSize = FwAuthTrimSize(newAuthBuf, newAuthSize);
    }
    if (rc == 0) {
        rc = FwParamLast(cmd, TPM_RC_1);
    }

    /* Hierarchy auth must not exceed the SHA-256 digest size */
    if (rc == 0 && (int)newAuthSize > TPM2_GetHashDigestSize(TPM_ALG_SHA256)) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: HierarchyChangeAuth(auth=0x%x, newAuthSz=%d)\n",
        authHandle, newAuthSize);
#endif

    if (rc == 0) {
        TPM2B_AUTH* auth = NULL;
        TPM2B_AUTH oldAuth;

        XMEMSET(&oldAuth, 0, sizeof(oldAuth));
        switch (authHandle) {
            case TPM_RH_OWNER:       auth = &ctx->ownerAuth; break;
            case TPM_RH_ENDORSEMENT: auth = &ctx->endorsementAuth; break;
            case TPM_RH_PLATFORM:    auth = &ctx->platformAuth; break;
            case TPM_RH_LOCKOUT:     auth = &ctx->lockoutAuth; break;
            default:
                rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
                break;
        }

        if (rc == 0) {
            oldAuth = *auth;
            TPM2_ForceZero(auth->buffer, sizeof(auth->buffer));
            auth->size = newAuthSize;
            if (newAuthSize > 0) {
                XMEMCPY(auth->buffer, newAuthBuf, newAuthSize);
            }
            rc = FWTPM_NV_SaveAuth(ctx, authHandle);
            if (rc == 0) {
                FwRspNoParams(rsp, cmdTag);
            }
            else {
                TPM2_ForceZero(auth->buffer, sizeof(auth->buffer));
                *auth = oldAuth;
            }
            TPM2_ForceZero(&oldAuth, sizeof(oldAuth));
        }
    }

    TPM2_ForceZero(newAuthBuf, sizeof(newAuthBuf));
    return rc;
}

/* --- TPM2_SetPrimaryPolicy (CC 0x012E) --- */
/* Set the authorization policy for a hierarchy. */
static TPM_RC FwCmd_SetPrimaryPolicy(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT16 policySz = 0;
    byte policyBuf[TPM_MAX_DIGEST_SIZE];
    UINT16 hashAlg = TPM_ALG_NULL;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse authPolicy (TPM2B_DIGEST) */
    if (rc == 0) {
        policySz = FwGetU16(cmd);
        if (policySz > sizeof(policyBuf))
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && policySz > 0) {
        TPM2_Packet_ParseBytes(cmd, policyBuf, policySz);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse hashAlg */
    if (rc == 0) {
        hashAlg = FwGetU16(cmd);
        rc = FwParamLast(cmd, TPM_RC_2);
        if (rc == 0 && hashAlg != TPM_ALG_NULL &&
                FwGetWcHashType(hashAlg) == WC_HASH_TYPE_NONE) {
            rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_2;
        }
        /* Per TPM 2.0 Part 3 Sec.23.1, authPolicy.size must equal the
         * digest size of hashAlg. A mismatched length installs a policy
         * whose size never matches any legitimate session policyDigest,
         * permanently locking the hierarchy out of policy-based access. */
        if (rc == 0 && policySz > 0 &&
                (int)policySz != TPM2_GetHashDigestSize(hashAlg)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        if (policySz == 0) {
            hashAlg = TPM_ALG_NULL;
        }
    }

    if (rc == 0) {
        TPM2B_DIGEST* policy = NULL;
        TPMI_ALG_HASH* policyAlg = NULL;

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: SetPrimaryPolicy(auth=0x%x, policySz=%d, alg=0x%x)\n",
            authHandle, policySz, hashAlg);
    #endif

        switch (authHandle) {
            case TPM_RH_OWNER:
                policy = &ctx->ownerPolicy;
                policyAlg = &ctx->ownerPolicyAlg;
                break;
            case TPM_RH_ENDORSEMENT:
                policy = &ctx->endorsementPolicy;
                policyAlg = &ctx->endorsementPolicyAlg;
                break;
            case TPM_RH_PLATFORM:
                policy = &ctx->platformPolicy;
                policyAlg = &ctx->platformPolicyAlg;
                break;
            case TPM_RH_LOCKOUT:
                policy = &ctx->lockoutPolicy;
                policyAlg = &ctx->lockoutPolicyAlg;
                break;
            default:
                rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
                break;
        }
        if (rc == 0 && policy != NULL) {
            TPM2B_DIGEST oldPolicy = *policy;
            TPMI_ALG_HASH oldPolicyAlg = *policyAlg;
            policy->size = policySz;
            if (policySz > 0) {
                XMEMCPY(policy->buffer, policyBuf, policySz);
            }
            *policyAlg = hashAlg;
            rc = FWTPM_NV_SaveHierarchyPolicy(ctx, authHandle);
            if (rc == 0) {
                FwRspNoParams(rsp, cmdTag);
            }
            else {
                *policy = oldPolicy;
                *policyAlg = oldPolicyAlg;
            }
        }
    }

    return rc;
}

/* --- TPM2_EvictControl (CC 0x0120) --- */
static TPM_RC FwCmd_EvictControl(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    UINT32 objectHandle = 0;
    UINT32 persistentHandle = 0;
    FWTPM_Object* obj = NULL;
    int i;
    int found = 0;

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse handles */
    if (rc == 0) {
        authHandle = FwGetU32(cmd);
        objectHandle = FwGetU32(cmd);
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Only owner and platform are provisioning authorities. */
    if (rc == 0 && authHandle != TPM_RH_OWNER &&
        authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0 && (objectHandle & HR_RANGE_MASK) != HR_TRANSIENT &&
            (objectHandle & HR_RANGE_MASK) != HR_PERSISTENT) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_2;
    }

    /* Parse persistent handle */
    if (rc == 0) {
        persistentHandle = FwGetU32(cmd);
        rc = FwParamLast(cmd, TPM_RC_1);
    }

    /* Per TPM 2.0 Part 2 Sec.7.4, persistent handles MUST fall in the
     * 0x81000000..0x81FFFFFF range. Storing an out-of-range value would
     * let a later FwFindObject lookup mistakenly resolve to a transient
     * slot and serve attacker-controlled key material. */
    if (rc == 0 &&
            (persistentHandle < PERSISTENT_FIRST ||
             persistentHandle > PERSISTENT_LAST)) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: EvictControl(auth=0x%x, obj=0x%x, persist=0x%x)\n",
            authHandle, objectHandle, persistentHandle);
    }
#endif

    /* If objectHandle is persistent and matches persistentHandle -> evict */
    if (rc == 0 && (objectHandle & 0xFF000000) == 0x81000000 &&
        objectHandle == persistentHandle) {
        /* Locate the persistent object; the slot is cleared only after the
         * journal delete below has committed. */
        found = 0;
        for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
            if (ctx->persistent[i].used &&
                ctx->persistent[i].handle == persistentHandle) {
                found = 1;
                break;
            }
        }
        if (!found) {
            rc = TPM_RC_HANDLE | TPM_RC_H | TPM_RC_2;
        }
        /* platformAuth can evict a persistent object of either range,
         * ownerAuth none of the platform hierarchy. */
        else if (authHandle == TPM_RH_OWNER &&
                ctx->persistent[i].hierarchy == TPM_RH_PLATFORM) {
            rc = TPM_RC_HIERARCHY | TPM_RC_H | TPM_RC_2;
        }
    }
    /* objectHandle is transient -> make persistent */
    else if (rc == 0) {
        /* Per TPM 2.0 Part 3 Sec.28, objectHandle for the make-persistent
         * form MUST be a loaded transient. Accepting a persistent handle
         * here lets a caller clone an existing persistent record into a
         * new slot, exhaust the persistent table, and serve attacker-
         * controlled key material at a fresh handle. */
        if ((objectHandle & 0xFF000000) != 0x80000000) {
            rc = TPM_RC_HANDLE | TPM_RC_H | TPM_RC_2;
        }
        if (rc == 0) {
            obj = FwFindObject(ctx, objectHandle);
            if (obj == NULL) {
                rc = TPM_RC_HANDLE | TPM_RC_H | TPM_RC_2;
            }
        }
        /* Part 3 v185 Sec.28.5 persists an object loaded without its
         * sensitive area; the versions before it do not. */
        if (rc == 0 && (obj->hierarchy == TPM_RH_NULL ||
            #ifndef WOLFTPM_V185
                obj->publicOnly ||
            #endif
                FwObjectStClear(obj))) {
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_2;
        }
        if (rc == 0 &&
                ((authHandle == TPM_RH_PLATFORM) !=
                 (obj->hierarchy == TPM_RH_PLATFORM))) {
            rc = TPM_RC_HIERARCHY | TPM_RC_H | TPM_RC_2;
        }
        /* Per TPM 2.0 Part 3 Sec.28, platformAuth owns the
         * PLATFORM_PERSISTENT sub-range and owner auth owns the range below
         * it. */
        if (rc == 0 && ((authHandle == TPM_RH_PLATFORM) !=
                (persistentHandle >= PLATFORM_PERSISTENT))) {
            rc = TPM_RC_RANGE | TPM_RC_P | TPM_RC_1;
        }

        /* Check if persistent handle already in use */
        if (rc == 0) {
            for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
                if (ctx->persistent[i].used &&
                    ctx->persistent[i].handle == persistentHandle) {
                    rc = TPM_RC_NV_DEFINED;
                    break;
                }
            }
        }

        /* Find free persistent slot */
        if (rc == 0) {
            found = 0;
            for (i = 0; i < FWTPM_MAX_PERSISTENT; i++) {
                if (!ctx->persistent[i].used) {
                    XMEMCPY(&ctx->persistent[i], obj, sizeof(FWTPM_Object));
                    ctx->persistent[i].handle = persistentHandle;
                    rc = (TPM_RC)FwKeyStore(ctx, &ctx->persistent[i].privKey,
                        &ctx->persistent[i].privKeySize,
                        &ctx->persistent[i].privKeyPrime, &obj->pub,
                        obj->privKey, obj->privKeySize, 0);
                    if (rc != 0) {
                        TPM2_ForceZero(&ctx->persistent[i],
                            sizeof(FWTPM_Object));
                    }
                    found = 1;
                    break;
                }
            }
            if (!found || rc == TPM_RC_OBJECT_MEMORY) {
                rc = TPM_RC_NV_SPACE;
            }
        }
    }

    if (rc == 0) {
        if ((objectHandle & 0xFF000000) == 0x81000000 &&
            objectHandle == persistentHandle) {
            /* Was evict: delete from the journal first, then clear the RAM
             * slot only once the delete has committed. */
            rc = FWTPM_NV_DeletePersistent(ctx, persistentHandle);
            if (rc == 0) {
                FwPersistentFree(&ctx->persistent[i]);
            }
        }
        else {
            /* Was make-persistent: save to journal, freeing the new slot if
             * the write fails so RAM does not outlive the NV record. */
            rc = FWTPM_NV_SavePersistent(ctx, i);
            if (rc != 0) {
                FwPersistentFree(&ctx->persistent[i]);
            }
        }
        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
    }

    return rc;
}

/* ================================================================== */
/* Create, Load, Sign, Verify, RSA Encrypt/Decrypt                     */
/* ================================================================== */

/* Generate the seedValue of a new object as the reference implementation
 * does: nameAlg digest sized for a KEYEDHASH or SYMCIPHER object and for an
 * asymmetric storage key, none for any other asymmetric key. unique of a
 * KEYEDHASH or SYMCIPHER object is computed from it. */
static TPM_RC FwCreateSeedValue(FWTPM_CTX* ctx, TPMT_PUBLIC* pub,
    const byte* key, int keySz, TPM2B_DIGEST* seedValue)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int digestSz = TPM2_GetHashDigestSize(pub->nameAlg);
    int isSym = (pub->type == TPM_ALG_KEYEDHASH ||
        pub->type == TPM_ALG_SYMCIPHER);
    int uSz;

    seedValue->size = 0;
    if (!isSym && ((pub->objectAttributes & TPMA_OBJECT_restricted) == 0 ||
            (pub->objectAttributes & TPMA_OBJECT_sign) != 0)) {
        return TPM_RC_SUCCESS;
    }
    if (digestSz <= 0 || digestSz > (int)sizeof(seedValue->buffer)) {
        rc = TPM_RC_HASH;
    }
    else if (wc_RNG_GenerateBlock(&ctx->rng, seedValue->buffer,
            (word32)digestSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    else {
        seedValue->size = (UINT16)digestSz;
    }
    if (rc == 0 && isSym) {
        /* keyedHash and sym share the layout of unique */
        uSz = FwComputeSymUnique(pub, seedValue->buffer, seedValue->size,
            key, keySz, pub->unique.keyedHash.buffer);
        if (uSz == (int)TPM_RC_MEMORY) {
            rc = TPM_RC_MEMORY;
        }
        else if (uSz != digestSz) {
            rc = TPM_RC_FAILURE;
        }
        else {
            pub->unique.keyedHash.size = (UINT16)uSz;
        }
    }
    return rc;
}

/* --- TPM2_Create (CC 0x0153) --- */
static TPM_RC FwCmd_Create(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 parentHandle = 0;
    TPM2B_AUTH userAuth;
    FWTPM_DECLARE_BUF(sensData, FWTPM_MAX_DATA_BUF);
    UINT16 sensDataSize = 0;
    FWTPM_DECLARE_VAR(inPublic, TPM2B_PUBLIC);
    UINT16 outsideInfoSize = 0;
    UINT32 creationPcrCount = 0;
    FWTPM_Object* parent = NULL;
    FWTPM_DECLARE_VAR(outPrivate, TPM2B_PRIVATE);
    FWTPM_DECLARE_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    int privKeyDerSz = 0;
    TPM2B_DIGEST seedValue;
    int paramSzPos = 0;
    FWTPM_DECLARE_VAR(outPub, TPM2B_PUBLIC);
    int cdMarkPos = 0;
    int cdStart2;
    int outsideInfoPos = 0, creationPcrPos = 0;
    UINT32 s;
    UINT8 selectSize = 0;

    FWTPM_CALLOC_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_CALLOC_BUF(sensData, FWTPM_MAX_DATA_BUF);
    FWTPM_CALLOC_VAR(inPublic, TPM2B_PUBLIC);
    FWTPM_CALLOC_VAR(outPrivate, TPM2B_PRIVATE);
    FWTPM_CALLOC_VAR(outPub, TPM2B_PUBLIC);

    /* Zero stack-resident locals (heap-allocated TPM2B vars are pre-zeroed
     * via FWTPM_CALLOC_VAR/BUF above). */
    XMEMSET(&userAuth, 0, sizeof(userAuth));
    XMEMSET(&seedValue, 0, sizeof(seedValue));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse parent handle */
    if (rc == 0) {
        parentHandle = FwGetU32(cmd);

        /* Find parent object */
        parent = FwFindObject(ctx, parentHandle);
        if (parent == NULL) {
            rc = TPM_RC_HANDLE;
        }
        else if (!FwObjectIsParent(parent, 0)) {
            rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse inSensitive (TPM2B_SENSITIVE_CREATE) — capture data */
    if (rc == 0) {
        rc = TPM2_Packet_ParseSensitiveCreate(cmd, cmdSize, &userAuth,
            sensData, (int)FWTPM_SIZEOF_BUF(sensData, FWTPM_MAX_DATA_BUF),
            &sensDataSize);
    }
    /* A TPM2B_SENSITIVE_DATA holds at most MAX_SYM_DATA octets */
    if (rc == 0 && sensDataSize > MAX_SYM_DATA) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

    /* Parse inPublic */
    if (rc == 0) {
        rc = FwParsePublic(cmd, inPublic, TPM_RC_2);
    }

    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePublicTemplate(&inPublic->publicArea,
            0), TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwRcAddIndex(FwTestCreateParms(&inPublic->publicArea),
            TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwValidateCreateAttributes(&inPublic->publicArea, parent,
            sensDataSize);
    }
#ifdef WOLFTPM_V185
    if (rc == 0) {
        rc = FwValidateLimitedAttributes(&inPublic->publicArea);
    }
#endif /* WOLFTPM_V185 */
    if (rc == 0) {
        rc = FwCheckCreateAuthSize(&userAuth, inPublic->publicArea.nameAlg);
    }
    /* Parse outsideInfo (TPM2B_DATA) */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        outsideInfoSize = FwGetU16(cmd);
        if (cmd->pos + outsideInfoSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (outsideInfoSize > sizeof(((TPM2B_DATA*)0)->buffer)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
        else {
            outsideInfoPos = cmd->pos;
            cmd->pos += outsideInfoSize;
        }
    }

    /* Parse creationPCR (TPML_PCR_SELECTION) */
    if (rc == 0) {
        if (cmd->pos + 4 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        creationPcrPos = cmd->pos;
        creationPcrCount = FwGetU32(cmd);
        if (creationPcrCount > HASH_COUNT) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_4;
        }
        for (s = 0; s < creationPcrCount && rc == 0; s++) {
            UINT16 pcrHashAlg;
            if (cmd->pos + 3 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
                break;
            }
            pcrHashAlg = FwGetU16(cmd);
            selectSize = FwGetU8(cmd);
            if (FwGetWcHashType(pcrHashAlg) == WC_HASH_TYPE_NONE) {
                rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_4;
                break;
            }
            if (selectSize < PCR_SELECT_MIN || selectSize > PCR_SELECT_MAX) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_4;
                break;
            }
            if (cmd->pos + selectSize > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
                break;
            }
            cmd->pos += selectSize;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: Create(parent=0x%x, type=%d)\n",
            parentHandle, inPublic->publicArea.type);
    }
#endif

    /* Generate key */
    if (rc == 0) {
        switch (inPublic->publicArea.type) {
#ifndef NO_RSA
            case TPM_ALG_RSA: {
            #ifdef WOLFSSL_KEY_GEN
                rc = FwGenerateRsaKey(&ctx->rng,
                    inPublic->publicArea.parameters.rsaDetail.keyBits,
                    inPublic->publicArea.parameters.rsaDetail.exponent,
                    &inPublic->publicArea.unique.rsa,
                    privKeyDer, FWTPM_MAX_PRIVKEY_DER, &privKeyDerSz);
            #else
                rc = TPM_RC_COMMAND_CODE;
            #endif /* WOLFSSL_KEY_GEN */
                break;
            }
#endif /* !NO_RSA */
#ifdef HAVE_ECC
            case TPM_ALG_ECC: {
                rc = FwGenerateEccKey(&ctx->rng,
                    inPublic->publicArea.parameters.eccDetail.curveID,
                    &inPublic->publicArea.unique.ecc,
                    privKeyDer, FWTPM_MAX_PRIVKEY_DER, &privKeyDerSz);
                break;
            }
#endif /* HAVE_ECC */
#ifdef WOLFTPM_MLDSA
            /* ML-DSA ordinary key: seed is random bytes (Part 1 Sec.24.6.2);
             * FIPS 204 keygen is then deterministic from the seed. */
            case TPM_ALG_MLDSA:
#ifdef WOLFTPM_HASH_MLDSA
            case TPM_ALG_HASH_MLDSA:
#endif
            {
                TPMI_MLDSA_PARAMETER_SET ps =
                    (inPublic->publicArea.type == TPM_ALG_MLDSA)
                        ? inPublic->publicArea.parameters.mldsaDetail.parameterSet
                        : inPublic->publicArea.parameters.hash_mldsaDetail
                              .parameterSet;

                /* Part 2 Sec.12.2.3.6: reject allowExternalMu=YES at create
                 * time when the TPM does not implement μ-direct sign. */
                if (inPublic->publicArea.type == TPM_ALG_MLDSA &&
                    inPublic->publicArea.parameters.mldsaDetail.allowExternalMu
                        == YES) {
                    rc = TPM_RC_EXT_MU;
                    break;
                }

                rc = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                    MAX_MLDSA_PRIV_SEED_SIZE);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    privKeyDerSz = MAX_MLDSA_PRIV_SEED_SIZE;
                    rc = FwGenerateMldsaKey(ps, privKeyDer,
                        &inPublic->publicArea.unique.mldsa);
                }
                break;
            }
#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
            case TPM_ALG_MLKEM: {
                TPMI_MLKEM_PARAMETER_SET ps =
                    inPublic->publicArea.parameters.mlkemDetail.parameterSet;

                rc = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                    MAX_MLKEM_PRIV_SEED_SIZE);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    privKeyDerSz = MAX_MLKEM_PRIV_SEED_SIZE;
                    rc = FwGenerateMlkemKey(ps, privKeyDer,
                        &inPublic->publicArea.unique.mlkem);
                }
                break;
            }
#endif /* WOLFTPM_MLKEM */
            case TPM_ALG_KEYEDHASH: {
                /* HMAC key or data object.
                 * If caller supplied sensitive.data, use it as the key
                 * material; otherwise generate random bytes. */
                TPMI_ALG_HASH hashAlg = TPM_ALG_SHA256;
                TPMI_ALG_KEYEDHASH_SCHEME scheme =
                    inPublic->publicArea.parameters.keyedHashDetail
                        .scheme.scheme;
                int keySz = 0;

                if (scheme == TPM_ALG_HMAC) {
                    hashAlg =
                        inPublic->publicArea.parameters.keyedHashDetail
                            .scheme.details.hmac.hashAlg;
                    keySz = TPM2_GetHashDigestSize(hashAlg);
                    if (keySz <= 0) {
                        rc = TPM_RC_HASH;
                    }
                }
                else {
                    /* XOR or NULL scheme -- use nameAlg digest size */
                    keySz = TPM2_GetHashDigestSize(
                        inPublic->publicArea.nameAlg);
                    if (keySz <= 0)
                        keySz = TPM_SHA256_DIGEST_SIZE;
                }

                if (rc == 0 && sensDataSize > 0) {
                    /* Use caller-supplied key material */
                #if MAX_SYM_DATA > FWTPM_MAX_PRIVKEY_DER
                    if (sensDataSize > (UINT16)FWTPM_MAX_PRIVKEY_DER) {
                        rc = TPM_RC_SIZE;
                    }
                #endif
                    if (rc == 0) {
                        rc = FwCheckCreateKeyedHashSize(
                            &inPublic->publicArea, sensDataSize);
                    }
                    if (rc == 0) {
                        XMEMCPY(privKeyDer, sensData, sensDataSize);
                        privKeyDerSz = (int)sensDataSize;
                    }
                }
                else if (rc == 0) {
                    rc = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                        (word32)keySz);
                    if (rc != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                    if (rc == 0) {
                        privKeyDerSz = keySz;
                    }
                }
                break;
            }
            case TPM_ALG_SYMCIPHER: {
                /* AES symmetric key */
                int keyBits = (int)inPublic->publicArea.parameters
                    .symDetail.sym.keyBits.sym;
                int keySz = keyBits / 8;

                if (keySz <= 0 || keySz > 32) {
                    rc = TPM_RC_KEY_SIZE;
                }

                if (rc == 0 && sensDataSize > 0) {
                    if ((int)sensDataSize != keySz) {
                        rc = TPM_RC_KEY_SIZE;
                    }
                    else {
                        XMEMCPY(privKeyDer, sensData, sensDataSize);
                    }
                }
                else if (rc == 0) {
                    rc = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                        (word32)keySz);
                    if (rc != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
                if (rc == 0) {
                    privKeyDerSz = keySz;
                }
                break;
            }
            default:
                rc = TPM_RC_TYPE;
                break;
        }
    }

    if (rc == 0) {
        rc = FwCreateSeedValue(ctx, &inPublic->publicArea, privKeyDer,
            privKeyDerSz, &seedValue);
    }

    /* Wrap private key into TPM2B_PRIVATE, bound to the child's Name */
    if (rc == 0) {
        TPM2B_NAME childName;
        XMEMSET(outPrivate, 0, sizeof(*outPrivate));
        rc = FwComputePublicName(&inPublic->publicArea, &childName);
        if (rc == 0) {
            rc = FwWrapPrivate(ctx, parent, &ctx->rng, &childName,
                inPublic->publicArea.type, &userAuth,
                privKeyDer, privKeyDerSz, &seedValue, outPrivate);
        }
    }

    /* --- Build response (no handle for Create) --- */
    if (rc == 0) {
        byte objName[2 + TPM_MAX_DIGEST_SIZE];
        int objNameSz = 0;
        int nameDigSz;
        FWTPM_DECLARE_BUF(pubBuf2, FWTPM_MAX_PUB_BUF);
        TPM2_Packet tmpPkt2;

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* outPrivate (TPM2B_PRIVATE) */
        TPM2_Packet_AppendU16(rsp, outPrivate->size);
        TPM2_Packet_AppendBytes(rsp, outPrivate->buffer, outPrivate->size);

        /* outPublic (TPM2B_PUBLIC) */
        outPub->size = 0;
        XMEMCPY(&outPub->publicArea, &inPublic->publicArea,
            sizeof(TPMT_PUBLIC));
        TPM2_Packet_AppendPublic(rsp, outPub);

        /* creationData (TPM2B_CREATION_DATA) */
        TPM2_Packet_MarkU16(rsp, &cdMarkPos);
        cdStart2 = rsp->pos;
        rc = FwAppendCreationData(ctx, rsp, parentHandle, parent,
            inPublic->publicArea.nameAlg, cmd->buf + creationPcrPos,
            (UINT32)(cmdSize - creationPcrPos),
            cmd->buf + outsideInfoPos, outsideInfoSize);
        TPM2_Packet_PlaceU16(rsp, cdMarkPos);

        /* Compute object name from public area for creation ticket */
        nameDigSz = TPM2_GetHashDigestSize(inPublic->publicArea.nameAlg);
        FWTPM_ALLOC_BUF(pubBuf2, FWTPM_MAX_PUB_BUF);
        if (rc == 0) {
            XMEMSET(&tmpPkt2, 0, sizeof(tmpPkt2));
            tmpPkt2.buf = pubBuf2;
            tmpPkt2.pos = 0;
            tmpPkt2.size = (int)FWTPM_MAX_PUB_BUF;
            TPM2_Packet_AppendPublicArea(&tmpPkt2, &inPublic->publicArea);
            FwStoreU16BE(objName, inPublic->publicArea.nameAlg);
            if (nameDigSz > 0 && !tmpPkt2.overflow) {
                int hashRc = wc_Hash(
                    FwGetWcHashType(inPublic->publicArea.nameAlg),
                    pubBuf2, tmpPkt2.pos, objName + 2, nameDigSz);
                if (hashRc == 0)
                    objNameSz = 2 + nameDigSz;
                else
                    rc = TPM_RC_FAILURE;
            }
        }
        FWTPM_FREE_BUF(pubBuf2);

        /* Creation ticket hierarchy = parent's hierarchy per Part 2
         * Sec.10.6.5 Table 112. */
        if (rc == 0) {
            rc = FwAppendCreationHashAndTicket(ctx, rsp, parent->hierarchy,
                inPublic->publicArea.nameAlg, cdStart2, rsp->pos - cdStart2,
                objName, objNameSz);
        }

        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(&userAuth, sizeof(userAuth));
    TPM2_ForceZero(sensData, FWTPM_SIZEOF_BUF(sensData, FWTPM_MAX_DATA_BUF));
    FWTPM_FREE_BUF(sensData);
    /* outPrivate carries an HMAC-protected blob; XFREE alone is sufficient. */
    TPM2_ForceZero(&seedValue, sizeof(seedValue));
    TPM2_ForceZero(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_FREE_BUF(privKeyDer);
    FWTPM_FREE_VAR(inPublic);
    FWTPM_FREE_VAR(outPrivate);
    FWTPM_FREE_VAR(outPub);
    return rc;
}

/* --- TPM2_ObjectChangeAuth (CC 0x0150) ---
 * Changes auth of a loaded object. Re-wraps private and returns new outPrivate.
 * Input:  objectHandle + parentHandle + [auth area] + newAuth(2+N)
 * Output: [paramSz] + outPrivate(2+N) */
static TPM_RC FwCmd_ObjectChangeAuth(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 objectHandle = 0, parentHandle = 0;
    TPM2B_AUTH newAuth;
    FWTPM_Object* obj = NULL;
    FWTPM_Object* parent = NULL;
    FWTPM_DECLARE_VAR(outPrivate, TPM2B_PRIVATE);
    TPM2B_NAME parentCheck;
    int paramSzPos = 0;

    XMEMSET(&newAuth, 0, sizeof(newAuth));
    FWTPM_CALLOC_VAR(outPrivate, TPM2B_PRIVATE);

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        objectHandle = FwGetU32(cmd);
        parentHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, objectHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }

    if (rc == 0) {
        parent = FwFindObject(ctx, parentHandle);
        if (parent == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse newAuth */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        newAuth.size = FwGetU16(cmd);
        if (newAuth.size > sizeof(newAuth.buffer)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0 && newAuth.size > 0) {
        if (cmd->pos + newAuth.size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(cmd, newAuth.buffer, newAuth.size);
            newAuth.size = FwAuthTrimSize(newAuth.buffer, newAuth.size);
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* newAuth must not exceed the object nameAlg digest size */
    if (rc == 0 && obj != NULL) {
        int digestSz = TPM2_GetHashDigestSize(obj->pub.nameAlg);
        if (digestSz > 0 && (int)newAuth.size > digestSz) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }

    /* parentHandle has to be the parent of the object: its Qualified Name
     * gives the Qualified Name of the object */
    if (rc == 0) {
        rc = FwComputeQualifiedName(obj, parent, 0, 0, &parentCheck);
    }
    if (rc == 0 && (parentCheck.size != obj->qualifiedName.size ||
            XMEMCMP(parentCheck.name, obj->qualifiedName.name,
                parentCheck.size) != 0)) {
        rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_2;
    }

    /* Re-wrap the private key; the loaded object keeps its current auth. */
    if (rc == 0) {
        rc = FwWrapPrivate(ctx, parent, &ctx->rng, &obj->name, obj->pub.type,
            &newAuth, obj->privKey, obj->privKeySize, &obj->seedValue,
            outPrivate);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: ObjectChangeAuth(obj=0x%x, parent=0x%x)\n",
            objectHandle, parentHandle);
    }
#endif

    /* Response */
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, outPrivate->size);
        TPM2_Packet_AppendBytes(rsp, outPrivate->buffer, outPrivate->size);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(&newAuth, sizeof(newAuth));
    TPM2_ForceZero(outPrivate, sizeof(*outPrivate));
    FWTPM_FREE_VAR(outPrivate);

    return rc;
}

/* --- TPM2_Load (CC 0x0157) --- */
static TPM_RC FwCmd_Load(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 parentHandle = 0;
    FWTPM_DECLARE_VAR(inPrivate, TPM2B_PRIVATE);
    FWTPM_DECLARE_VAR(inPublic, TPM2B_PUBLIC);
#ifndef NO_RSA
    FWTPM_DECLARE_BUF(prime, MAX_RSA_KEY_BYTES / 2);
#endif
    FWTPM_Object* parent = NULL;
    FWTPM_Object* obj = NULL;
    TPM_HANDLE objHandle = 0;
    UINT16 sensitiveType = 0;
    int paramSzPos = 0;

    FWTPM_ALLOC_VAR(inPrivate, TPM2B_PRIVATE);
    FWTPM_ALLOC_VAR(inPublic, TPM2B_PUBLIC);
    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse parent handle */
    if (rc == 0) {
        parentHandle = FwGetU32(cmd);
        parent = FwFindObject(ctx, parentHandle);
        if (parent == NULL) {
            rc = TPM_RC_HANDLE;
        }
        else if (!FwObjectIsParent(parent, 0)) {
            rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse inPrivate (TPM2B_PRIVATE) */
    if (rc == 0) {
        XMEMSET(inPrivate, 0, sizeof(*inPrivate));
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        inPrivate->size = FwGetU16(cmd);
        if (inPrivate->size > sizeof(inPrivate->buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (cmd->pos + inPrivate->size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, inPrivate->buffer, inPrivate->size);
    }

    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse inPublic (TPM2B_PUBLIC) */
    if (rc == 0) {
        XMEMSET(inPublic, 0, sizeof(*inPublic));
        rc = FwParsePublic(cmd, inPublic, TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePublicTemplate(&inPublic->publicArea, 0),
            TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwValidateObjectAttributes(&inPublic->publicArea, parent);
    }
#ifdef WOLFTPM_V185
    if (rc == 0) {
        rc = FwValidateLimitedAttributes(&inPublic->publicArea);
    }
    if (rc == 0 && FwX509SignMisused(&inPublic->publicArea)) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
#endif /* WOLFTPM_V185 */
#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: Load(parent=0x%x, type=%d, privSz=%d)\n",
            parentHandle, inPublic->publicArea.type, inPrivate->size);
    }
#endif

    /* Allocate object slot */
    if (rc == 0) {
        obj = FwAllocObject(ctx, &objHandle);
        if (obj == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }

    /* Copy public area and compute its Name; the private blob only unwraps
     * under the Name it was wrapped with */
    if (rc == 0) {
        XMEMCPY(&obj->pub, &inPublic->publicArea, sizeof(TPMT_PUBLIC));
        obj->hierarchy = parent->hierarchy;
        obj->ancestorStClear = FwObjectStClear(parent);
        rc = FwComputeObjectName(obj);
    }
    if (rc == 0) {
        rc = FwComputeQualifiedName(obj, parent, 0, 0,
            &obj->qualifiedName);
    }

    /* Unwrap private */
    if (rc == 0) {
        rc = FwUnwrapPrivate(ctx, parent, &obj->name, inPrivate,
            &sensitiveType, &obj->authValue,
            obj->privKey, &obj->privKeySize, &obj->seedValue);
    #ifdef DEBUG_WOLFTPM
        if (rc != TPM_RC_SUCCESS) {
            printf("fwTPM: Load unwrap failed rc=%d (0x%x)\n", rc, rc);
        }
    #endif
    }

    /* Verify type matches */
    if (rc == 0) {
        if (sensitiveType != inPublic->publicArea.type) {
            rc = TPM_RC_TYPE | TPM_RC_P | TPM_RC_1;
        }
    }

#ifndef NO_RSA
    /* An RSA blob keeps the prime p alone, or the whole key when it comes
     * from a build that wrote that */
    if (rc == 0 && sensitiveType == TPM_ALG_RSA && obj->privKeySize <=
            (int)inPublic->publicArea.unique.rsa.size) {
        int primeSz = obj->privKeySize;

        FWTPM_ALLOC_BUF(prime, MAX_RSA_KEY_BYTES / 2);
        if (rc == 0 && primeSz > MAX_RSA_KEY_BYTES / 2) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            XMEMCPY(prime, obj->privKey, (size_t)primeSz);
            rc = FwRsaKeyFromPrime(&inPublic->publicArea, prime,
                (word32)primeSz, 1, obj->privKey, FWTPM_MAX_PRIVKEY_DER,
                &obj->privKeySize, &ctx->rng);
        }
    }
#endif
#ifdef HAVE_ECC
    /* An ECC blob keeps the scalar, or the whole key like the RSA one */
    if (rc == 0 && sensitiveType == TPM_ALG_ECC && obj->privKeySize > 0 &&
            obj->privKeySize <= FwGetEccKeySize(
                inPublic->publicArea.parameters.eccDetail.curveID)) {
        byte scalar[MAX_ECC_BYTES];
        int scalarSz = obj->privKeySize;

        XMEMCPY(scalar, obj->privKey, (size_t)scalarSz);
        rc = FwEccKeyFromScalar(&inPublic->publicArea, scalar,
            (word32)scalarSz, obj->privKey, FWTPM_MAX_PRIVKEY_DER,
            &obj->privKeySize, NULL);
        TPM2_ForceZero(scalar, sizeof(scalar));
    }
#endif

    /* --- Build response --- */
    if (rc == 0) {
        /* objectHandle */
        TPM2_Packet_AppendU32(rsp, objHandle);

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

            /* name (TPM2B_NAME) */
            TPM2_Packet_AppendU16(rsp, obj->name.size);
            TPM2_Packet_AppendBytes(rsp, obj->name.name, obj->name.size);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    /* Cleanup on error */
    if (rc != 0 && obj != NULL) {
        FwFreeObject(obj);
    }
#ifndef NO_RSA
    TPM2_ForceZero(prime, MAX_RSA_KEY_BYTES / 2);
    FWTPM_FREE_BUF(prime);
#endif
    FWTPM_FREE_VAR(inPublic);
    FWTPM_FREE_VAR(inPrivate);
    return rc;
}

/* Part 3 Sec.12.3.1 binding of an external KEYEDHASH or SYMCIPHER sensitive
 * area: the seedValue has the nameAlg digest size and unique is the one the
 * seedValue and key give. */
static TPM_RC FwCheckExternalSymUnique(const TPMT_PUBLIC* pub,
    const byte* seed, UINT16 seedSz, const byte* key, UINT16 keySz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int digestSz = TPM2_GetHashDigestSize(pub->nameAlg);
    int hRc;
    byte unique[TPM_MAX_DIGEST_SIZE];

    if (pub->nameAlg == TPM_ALG_NULL) {
        return TPM_RC_SUCCESS;
    }
    if (digestSz <= 0 || (int)seedSz != digestSz) {
        rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_1;
    }
    else {
        hRc = FwComputeSymUnique(pub, seed, seedSz, key, keySz, unique);
        if (hRc != digestSz) {
            rc = (hRc == (int)TPM_RC_MEMORY) ? TPM_RC_MEMORY : TPM_RC_FAILURE;
        }
        else if ((int)pub->unique.keyedHash.size != digestSz ||
                TPM2_ConstantCompare(pub->unique.keyedHash.buffer, unique,
                    (word32)digestSz) != 0) {
            rc = TPM_RC_BINDING;
        }
    }
    return rc;
}

/* Part 3 Sec.12.3.1 checks on an external KEYEDHASH sensitive area: the key
 * fits its scheme and unique is bound to it. */
static TPM_RC FwCheckExternalKeyedHash(const TPMT_PUBLIC* pub,
    const byte* seed, UINT16 seedSz, const byte* key, UINT16 keySz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 scheme = pub->parameters.keyedHashDetail.scheme.scheme;
    int maxSz = 128;

    if (scheme == TPM_ALG_HMAC) {
        maxSz = wc_HashGetBlockSize(FwGetWcHashType(
            pub->parameters.keyedHashDetail.scheme.details.hmac.hashAlg));
    }
    else if (scheme == TPM_ALG_XOR) {
        maxSz = wc_HashGetBlockSize(FwGetWcHashType(
            pub->parameters.keyedHashDetail.scheme.details.xorr.hashAlg));
    }
    else if (scheme != TPM_ALG_NULL) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }
    if (rc == 0 && (maxSz <= 0 || (int)keySz > maxSz)) {
        rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0) {
        rc = FwCheckExternalSymUnique(pub, seed, seedSz, key, keySz);
    }
    return rc;
}

/* --- TPM2_LoadExternal (CC 0x167) ---
 * Load an external key (public-only or public+private) without a parent.
 * Response: objectHandle | [paramSz] | name */
static TPM_RC FwCmd_LoadExternal(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 inPrivSize = 0;
    int inPrivEnd = 0;
    TPM2B_AUTH authValue;
    UINT16 sensitiveType = 0;
    FWTPM_DECLARE_BUF(qBuf, FWTPM_MAX_DER_SIG_BUF);
    UINT16 qSz = 0;
    UINT16 seedSz = 0;
    int seedPos = 0;
    TPM2B_DIGEST seedValue;
    FWTPM_DECLARE_VAR(inPublic, TPM2B_PUBLIC);
    UINT32 hierarchy = 0;
    FWTPM_Object* obj = NULL;
    TPM_HANDLE objHandle = 0;
    FWTPM_DECLARE_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    int privKeyDerSz = 0;
    int paramSzPos = 0;

    FWTPM_ALLOC_BUF(qBuf, FWTPM_MAX_DER_SIG_BUF);
    FWTPM_CALLOC_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_ALLOC_VAR(inPublic, TPM2B_PUBLIC);

    if (cmdSize < TPM2_HEADER_SIZE) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse inPrivate */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        inPrivSize = FwGetU16(cmd);
        if (inPrivSize > 0 && cmd->pos + inPrivSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        inPrivEnd = cmd->pos + inPrivSize;
    }

    XMEMSET(&authValue, 0, sizeof(authValue));
    XMEMSET(&seedValue, 0, sizeof(seedValue));
    if (rc == 0 && inPrivSize > 0) {
        /* sensitiveType */
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            sensitiveType = FwGetU16(cmd);
        }
        /* authValue */
        if (rc == 0) {
            if (cmd->pos + 2 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
        }
        if (rc == 0) {
            authValue.size = FwGetU16(cmd);
            if (authValue.size > sizeof(authValue.buffer)) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0 && authValue.size > 0) {
            if (cmd->pos + authValue.size > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            if (rc == 0) {
                TPM2_Packet_ParseBytes(cmd, authValue.buffer, authValue.size);
            }
        }
        /* seedValue */
        if (rc == 0) {
            if (cmd->pos + 2 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
        }
        if (rc == 0) {
            seedSz = FwGetU16(cmd);
            if (cmd->pos + seedSz > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
        }
        if (rc == 0) {
            seedPos = cmd->pos;
            cmd->pos += seedSz;
        }
        /* sensitive.any (prime q for RSA) */
        if (rc == 0) {
            if (cmd->pos + 2 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
        }
        if (rc == 0) {
            qSz = FwGetU16(cmd);
            if (qSz > (UINT16)FWTPM_MAX_DER_SIG_BUF) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0 && qSz > 0) {
            if (cmd->pos + qSz > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            if (rc == 0) {
                TPM2_Packet_ParseBytes(cmd, qBuf, qSz);
            }
        }
        /* The sensitive area fills inPrivate exactly */
        if (rc == 0 && cmd->pos != inPrivEnd) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse inPublic */
    if (rc == 0) {
        XMEMSET(inPublic, 0, sizeof(*inPublic));
        rc = FwParsePublic(cmd, inPublic, TPM_RC_2);
    }

#ifdef WOLFTPM_V185
    if (rc == 0) {
        rc = FwValidateLimitedAttributes(&inPublic->publicArea);
    }
    if (rc == 0 && FwX509SignMisused(&inPublic->publicArea)) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
#endif /* WOLFTPM_V185 */

    /* authValue (present only with inPrivate) must not exceed the
     * object nameAlg digest size */
    if (rc == 0 && inPrivSize > 0 && authValue.size > 0) {
        int digestSz = TPM2_GetHashDigestSize(inPublic->publicArea.nameAlg);
        if (digestSz > 0 && (int)authValue.size > digestSz) {
            rc = TPM_RC_SIZE;
        }
    }

    /* seedValue (present only with inPrivate) must not exceed the object
     * nameAlg digest size */
    if (rc == 0 && inPrivSize > 0) {
        int digestSz = TPM2_GetHashDigestSize(inPublic->publicArea.nameAlg);
        if (seedSz > sizeof(seedValue.buffer) ||
                (digestSz > 0 && (int)seedSz > digestSz)) {
            rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else {
            seedValue.size = seedSz;
            XMEMCPY(seedValue.buffer, cmd->buf + seedPos, seedSz);
        }
    }

    /* Parse hierarchy */
    if (rc == 0) {
        if (cmd->pos + 4 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        hierarchy = FwGetU32(cmd);
        /* The hierarchy is a parameter, not a handle, so the dispatcher's
         * gate does not see it: reject a disabled target here. */
        if (FwHandleHierarchyDisabled(ctx, hierarchy)) {
            rc = TPM_RC_HIERARCHY;
        }
        /* Private key material may only be loaded under TPM_RH_NULL
         * (Part 3 Sec.18.4); otherwise the object would claim a real
         * hierarchy and yield a spoofed TPM_ST_VERIFIED ticket. */
        else if (inPrivSize > 0 && hierarchy != TPM_RH_NULL) {
            rc = TPM_RC_HIERARCHY;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    /* An object loaded with its private key must not appear to be one that
     * this TPM created (Part 3 Sec.12.3.1) */
    if (rc == 0 && inPrivSize > 0 &&
            (inPublic->publicArea.objectAttributes & (TPMA_OBJECT_fixedTPM |
            TPMA_OBJECT_fixedParent | TPMA_OBJECT_restricted)) != 0) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }

    if (rc == 0) {
        rc = FwValidateKeyUsage(&inPublic->publicArea);
    }

    /* Validate ML public parameters and the supplied public key size before
     * the object is created (Part 3 Sec.18.4). */
    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePublicTemplate(&inPublic->publicArea, 1),
            TPM_RC_P | TPM_RC_2);
    }
#ifdef HAVE_ECC
    if (rc == 0 && inPublic->publicArea.type == TPM_ALG_ECC) {
        rc = FwRcAddIndex(FwTestKeyParms(TPM_ALG_ECC,
            &inPublic->publicArea.parameters), TPM_RC_P | TPM_RC_2);
    }
    /* The coordinates of a public-only ECC key are curve sized */
    if (rc == 0 && inPrivSize == 0 &&
            inPublic->publicArea.type == TPM_ALG_ECC) {
        int keySz = wc_ecc_get_curve_size_from_id(FwGetWcCurveId(
            inPublic->publicArea.parameters.eccDetail.curveID));
        if (keySz > 0 &&
                ((int)inPublic->publicArea.unique.ecc.x.size != keySz ||
                 (int)inPublic->publicArea.unique.ecc.y.size != keySz)) {
            rc = TPM_RC_KEY | TPM_RC_P | TPM_RC_2;
        }
    }
#endif

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: LoadExternal(type=%d, privSz=%u)\n",
            inPublic->publicArea.type, inPrivSize);
    }
#endif

    /* The sensitive area is of the type of the public area */
    if (rc == 0 && inPrivSize > 0 &&
            sensitiveType != inPublic->publicArea.type) {
        rc = TPM_RC_TYPE | TPM_RC_P | TPM_RC_1;
    }

    /* Reconstruct/store private key if private area was provided */
    if (rc == 0 && inPrivSize > 0 && sensitiveType == TPM_ALG_SYMCIPHER &&
            qSz > 0) {
        /* For SYMCIPHER, qBuf contains the raw AES key bytes. Per Part 2
         * Sec.11.1.9 a TPM2B_SYM_KEY for AES is 16, 24, or 32 bytes.
         * Reject any other length up front - the outer FWTPM_MAX_DER_SIG_BUF
         * gate is larger than the privKeyDer destination on v1.85 builds
         * with ML-DSA enabled, so it cannot be relied on to bound this
         * copy. */
        if (qSz != 16 && qSz != 24 && qSz != 32) {
            rc = TPM_RC_SIZE;
        }
        /* Part 3 Sec.12.3.1: the key is of the size in the public area */
        else if ((int)qSz * 8 != (int)inPublic->publicArea.parameters.
                symDetail.sym.keyBits.sym) {
            rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_1;
        }
        if (rc == 0) {
            rc = FwCheckExternalSymUnique(&inPublic->publicArea,
                cmd->buf + seedPos, seedSz, qBuf, qSz);
        }
        if (rc == 0) {
            XMEMCPY(privKeyDer, qBuf, qSz);
            privKeyDerSz = (int)qSz;
        }
    }
    else if (rc == 0 && inPrivSize > 0 &&
            sensitiveType == TPM_ALG_KEYEDHASH && qSz > 0) {
        /* For KEYEDHASH, qBuf is the HMAC key or the data */
        rc = FwCheckExternalKeyedHash(&inPublic->publicArea,
            cmd->buf + seedPos, seedSz, qBuf, qSz);
        if (rc == 0) {
            XMEMCPY(privKeyDer, qBuf, qSz);
            privKeyDerSz = (int)qSz;
        }
    }
#ifdef HAVE_ECC
    else if (rc == 0 && inPrivSize > 0 && sensitiveType == TPM_ALG_ECC &&
            qSz > 0) {
        /* For ECC LoadExternal: qBuf is the raw private scalar d */
        FWTPM_DECLARE_VAR(eccKey, ecc_key);
        UINT16 curveId = inPublic->publicArea.parameters.eccDetail.curveID;
        int wcCurveExt = FwGetWcCurveId(curveId);

        FWTPM_ALLOC_VAR(eccKey, ecc_key);

        if (wcCurveExt < 0) {
            rc = TPM_RC_CURVE;
        }
        if (rc == 0) {
            rc = wc_ecc_init(eccKey);
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        if (rc == 0) {
            rc = FwEccImportUnsigned(eccKey,
                inPublic->publicArea.unique.ecc.x.buffer,
                inPublic->publicArea.unique.ecc.x.size,
                inPublic->publicArea.unique.ecc.y.buffer,
                inPublic->publicArea.unique.ecc.y.size,
                qBuf, qSz, wcCurveExt);
            if (rc == 0) {
                rc = FwEccCheckBinding(eccKey, &ctx->rng);
            }
            if (rc == 0) {
                PRIVATE_KEY_UNLOCK();
                privKeyDerSz = wc_EccKeyToDer(eccKey, privKeyDer,
                    FWTPM_MAX_PRIVKEY_DER);
                PRIVATE_KEY_LOCK();
                if (privKeyDerSz <= 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
            wc_ecc_free(eccKey);
        }
        FWTPM_FREE_VAR(eccKey);
    }
#endif /* HAVE_ECC */
#ifndef NO_RSA
    else if (rc == 0 && inPrivSize > 0 && sensitiveType == TPM_ALG_RSA &&
            qSz > 0) {
        FWTPM_DECLARE_VAR(rsaKey, RsaKey);
        UINT32 exponent = inPublic->publicArea.parameters.rsaDetail.exponent;
        const byte* modBuf = inPublic->publicArea.unique.rsa.buffer;
        word32 modSz = (word32)inPublic->publicArea.unique.rsa.size;

        FWTPM_ALLOC_VAR(rsaKey, RsaKey);

        if (exponent == 0) {
            exponent = WC_RSA_EXPONENT;
        }

        rc = wc_InitRsaKey(rsaKey, NULL);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = mp_read_unsigned_bin(&rsaKey->n, modBuf, modSz);
        }
        if (rc == 0) {
            rc = mp_set_int(&rsaKey->e, (unsigned long)exponent);
        }
        if (rc == 0) {
            rc = mp_read_unsigned_bin(&rsaKey->q, qBuf, (word32)qSz);
        }
        if (rc != 0 && rc != TPM_RC_FAILURE) {
            rc = TPM_RC_FAILURE;
        }

        /* p = n / q, rejecting a caller-supplied q that does not evenly
         * divide n. Without this check FwRsaComputeCRT would succeed on a
         * mathematically inconsistent key whose CRT components do not match
         * the public modulus. */
        if (rc == 0) {
            rc = FwRsaPrimeFromModulus(rsaKey);
        }

        if (rc == 0) {
            rc = FwRsaComputeCRT(rsaKey, &ctx->rng);
        }

        if (rc == 0) {
            rsaKey->type = RSA_PRIVATE;
            privKeyDerSz = wc_RsaKeyToDer(rsaKey, privKeyDer,
                FWTPM_MAX_PRIVKEY_DER);
            if (privKeyDerSz < 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        wc_FreeRsaKey(rsaKey);
        FWTPM_FREE_VAR(rsaKey);
    }
#endif /* !NO_RSA */

    /* A supplied private area whose sensitiveType matched no branch above (for
     * example PQC types not yet supported by LoadExternal) must be rejected,
     * not silently discarded, mirroring FwImportReconstructKey. */
    if (rc == 0 && inPrivSize > 0 && privKeyDerSz == 0) {
        rc = TPM_RC_TYPE;
    }

    /* Allocate transient object */
    if (rc == 0) {
        obj = FwAllocObject(ctx, &objHandle);
        if (obj == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }

    if (rc == 0) {
        XMEMCPY(&obj->pub, &inPublic->publicArea, sizeof(TPMT_PUBLIC));
        XMEMCPY(&obj->authValue, &authValue, sizeof(TPM2B_AUTH));
        XMEMCPY(&obj->seedValue, &seedValue, sizeof(TPM2B_DIGEST));
        if (privKeyDerSz > 0) {
            XMEMCPY(obj->privKey, privKeyDer, (size_t)privKeyDerSz);
        }
        obj->privKeySize = privKeyDerSz;
        obj->publicOnly = (inPrivSize == 0);
        /* Per Part 3 Sec.12.3.1, the supplied hierarchy field controls which
         * proofValue (if any) signs tickets produced by this key; default
         * to TPM_RH_NULL when caller passed 0 so the resulting object
         * cannot forge tickets in any real hierarchy. */
        obj->hierarchy = (hierarchy != 0) ? hierarchy : (UINT32)TPM_RH_NULL;
    }

    /* With nameAlg TPM_ALG_NULL the Name is the Empty Buffer
     * (Part 3 Sec.12.3.1) */
    if (rc == 0 && inPublic->publicArea.nameAlg == TPM_ALG_NULL) {
        obj->name.size = 0;
    }
    else if (rc == 0) {
        rc = FwComputeObjectName(obj);
    }
    if (rc == 0) {
        rc = FwComputeQualifiedName(obj, NULL, 0, 1, &obj->qualifiedName);
    }

    /* --- Build response --- */
    if (rc == 0) {
        /* objectHandle (before parameterSize) */
        TPM2_Packet_AppendU32(rsp, objHandle);

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

            /* name */
            TPM2_Packet_AppendU16(rsp, obj->name.size);
            TPM2_Packet_AppendBytes(rsp, obj->name.name, obj->name.size);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    /* Cleanup on error */
    if (rc != 0 && obj != NULL) {
        FwFreeObject(obj);
    }
    TPM2_ForceZero(qBuf, FWTPM_MAX_DER_SIG_BUF);
    FWTPM_FREE_BUF(qBuf);
    TPM2_ForceZero(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_FREE_BUF(privKeyDer);
    TPM2_ForceZero(&authValue, sizeof(authValue));
    TPM2_ForceZero(&seedValue, sizeof(seedValue));
    FWTPM_FREE_VAR(inPublic);
    return rc;
}


#ifndef FWTPM_NO_KEY_MIGRATION
/* Marshal the TPM2B_SENSITIVE of an object for duplication: one prime for
 * RSA, the private scalar for ECC and the stored key octets for the other
 * types. The authValue is zero padded to the nameAlg digest size. */
static TPM_RC FwDupMarshalSensitive(const FWTPM_Object* obj, byte* buf,
    int bufSz, int* outSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM2B_AUTH auth;
    const byte* sens = obj->privKey;
    int sensSz = obj->privKeySize;
    int digestSz = TPM2_GetHashDigestSize(obj->pub.nameAlg);
    int sz;
    FWTPM_DECLARE_BUF(comp, FWTPM_MAX_DER_SIG_BUF);

    FWTPM_CALLOC_BUF(comp, FWTPM_MAX_DER_SIG_BUF);

    XMEMSET(&auth, 0, sizeof(auth));
    if (rc == 0 && obj->authValue.size > sizeof(auth.buffer)) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        auth.size = obj->authValue.size;
        XMEMCPY(auth.buffer, obj->authValue.buffer, auth.size);
        if (digestSz > (int)auth.size && digestSz <= (int)sizeof(auth.buffer)) {
            auth.size = (UINT16)digestSz;
        }
    }

#ifndef NO_RSA
    if (rc == 0 && obj->pub.type == TPM_ALG_RSA) {
        FWTPM_DECLARE_VAR(rsaKey, RsaKey);
        FWTPM_ALLOC_VAR(rsaKey, RsaKey);
        if (rc == 0) {
            if (FwImportRsaKeyFromDer(obj, rsaKey) != 0) {
                rc = TPM_RC_KEY;
            }
            else {
                sensSz = mp_unsigned_bin_size(&rsaKey->p);
                if (sensSz <= 0 || sensSz > (int)FWTPM_MAX_DER_SIG_BUF) {
                    rc = TPM_RC_KEY;
                }
                else if (mp_to_unsigned_bin(&rsaKey->p, comp) != 0) {
                    rc = TPM_RC_FAILURE;
                }
                wc_FreeRsaKey(rsaKey);
            }
        }
        FWTPM_FREE_VAR(rsaKey);
        sens = comp;
    }
#endif
#ifdef HAVE_ECC
    if (rc == 0 && obj->pub.type == TPM_ALG_ECC) {
        word32 dSz = (word32)FWTPM_MAX_DER_SIG_BUF;
        FWTPM_DECLARE_VAR(eccKey, ecc_key);
        FWTPM_ALLOC_VAR(eccKey, ecc_key);
        if (rc == 0) {
            if (FwImportEccKeyFromDer(obj, eccKey) != 0) {
                rc = TPM_RC_KEY;
            }
            else {
                PRIVATE_KEY_UNLOCK();
                if (wc_ecc_export_private_only(eccKey, comp, &dSz) != 0) {
                    rc = TPM_RC_FAILURE;
                }
                PRIVATE_KEY_LOCK();
                sensSz = (int)dSz;
                wc_ecc_free(eccKey);
            }
        }
        FWTPM_FREE_VAR(eccKey);
        sens = comp;
    }
#endif

    if (rc == 0) {
        sz = FwMarshalSensitiveStd(buf, bufSz, obj->pub.type, &auth,
            &obj->seedValue, sens, sensSz);
        if (sz < 0) {
            rc = TPM_RC_SIZE;
        }
        else {
            *outSz = sz;
        }
    }

    TPM2_ForceZero(&auth, sizeof(auth));
    TPM2_ForceZero(comp, FWTPM_MAX_DER_SIG_BUF);
    FWTPM_FREE_BUF(comp);
    return rc;
}

/* Inner wrap of a duplication blob (Part 1 Sec.23.3.2.2). buf holds dataSz
 * octets of sensitive after room for a TPM2B_DIGEST of the object nameAlg.
 * The digest of sensitive || Name is stored there and both are encrypted
 * with AES-CFB under a zero IV. */
static TPM_RC FwDupInnerWrap(TPMI_ALG_HASH nameAlg, const byte* name,
    int nameSz, const byte* key, int keySz, byte* buf, int dataSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int digestSz = TPM2_GetHashDigestSize(nameAlg);
    int hRc;

    if (digestSz <= 0) {
        rc = TPM_RC_HASH;
    }
    if (rc == 0) {
        hRc = FwComputeHashUnique(nameAlg, buf + 2 + digestSz, dataSz,
            name, nameSz, buf + 2);
        if (hRc != digestSz) {
            rc = (hRc == (int)TPM_RC_MEMORY) ? TPM_RC_MEMORY : TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        FwStoreU16BE(buf, (UINT16)digestSz);
        if (TPM2_AesCfbEncrypt(key, keySz, NULL, buf,
                (word32)(2 + digestSz + dataSz)) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    return rc;
}

/* Remove the inner wrap of a duplication blob in place: decrypt, then check
 * the leading TPM2B_DIGEST against the digest of sensitive || Name. sensOff
 * receives the offset of the sensitive. */
static TPM_RC FwDupInnerUnwrap(TPMI_ALG_HASH nameAlg, const byte* name,
    int nameSz, const byte* key, int keySz, byte* buf, int bufSz,
    int* sensOff)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int digestSz = TPM2_GetHashDigestSize(nameAlg);
    int integSz = 0;
    int hRc;
    int cmpSz;
    int sizeMismatch;
    int digestDiff;
    byte digest[TPM_MAX_DIGEST_SIZE];

    if (digestSz <= 0) {
        rc = TPM_RC_HASH;
    }
    if (rc == 0 && TPM2_AesCfbDecrypt(key, keySz, NULL, buf,
            (word32)bufSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && bufSz < 2) {
        rc = TPM_RC_INSUFFICIENT;
    }
    if (rc == 0) {
        integSz = (int)FwLoadU16BE(buf);
        if (integSz > (int)sizeof(digest)) {
            rc = TPM_RC_SIZE;
        }
        else if (2 + integSz > bufSz) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }
    if (rc == 0) {
        hRc = FwComputeHashUnique(nameAlg, buf + 2 + integSz,
            bufSz - 2 - integSz, name, nameSz, digest);
        if (hRc != digestSz) {
            rc = (hRc == (int)TPM_RC_MEMORY) ? TPM_RC_MEMORY : TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        cmpSz = (integSz < digestSz) ? integSz : digestSz;
        sizeMismatch = (integSz != digestSz);
        digestDiff = TPM2_ConstantCompare(buf + 2, digest, (word32)cmpSz);
        if (sizeMismatch | digestDiff) {
            rc = TPM_RC_INTEGRITY;
        }
    }
    if (rc == 0) {
        *sensOff = 2 + integSz;
    }
    TPM2_ForceZero(digest, sizeof(digest));
    return rc;
}

/* Outer wrap of a duplication blob (Part 1 Sec.23.3.2.3). buf holds dataSz
 * octets after room for a TPM2B_DIGEST of the new parent nameAlg. The data
 * is encrypted with AES-CFB under a zero IV and the HMAC of the encrypted
 * data || Name is stored in front of it. */
static TPM_RC FwDupOuterWrap(const FWTPM_Object* newParent, const byte* seed,
    int seedSz, const byte* name, int nameSz, byte* buf, int dataSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMI_ALG_HASH parentNameAlg = newParent->pub.nameAlg;
    int digestSz = TPM2_GetHashDigestSize(parentNameAlg);
    int symKeySz = 0;
    byte aesKey[FWTPM_MAX_SYM_KEY_SIZE];
    byte hmacKey[FWTPM_MAX_HMAC_KEY_SIZE];

    if (digestSz <= 0) {
        rc = TPM_RC_HASH;
    }
    if (rc == 0) {
        if (newParent->pub.type == TPM_ALG_RSA) {
            symKeySz = (int)(newParent->pub.parameters.rsaDetail
                .symmetric.keyBits.sym / 8);
        }
        else {
            symKeySz = (int)(newParent->pub.parameters.eccDetail
                .symmetric.keyBits.sym / 8);
        }
        if (symKeySz <= 0) {
            symKeySz = 16; /* default AES-128 */
        }
        if (symKeySz > FWTPM_MAX_SYM_KEY_SIZE) {
            rc = TPM_RC_SYMMETRIC;
        }
    }
    if (rc == 0) {
        if (TPM2_KDFa_ex(parentNameAlg, seed, seedSz, "STORAGE", name,
                (UINT32)nameSz, NULL, 0, aesKey, symKeySz) != symKeySz) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        if (TPM2_KDFa_ex(parentNameAlg, seed, seedSz, "INTEGRITY", NULL, 0,
                NULL, 0, hmacKey, digestSz) != digestSz) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        if (TPM2_AesCfbEncrypt(aesKey, symKeySz, NULL, buf + 2 + digestSz,
                (word32)dataSz) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        FwStoreU16BE(buf, (UINT16)digestSz);
        if (TPM2_HmacCompute(parentNameAlg, hmacKey, (word32)digestSz,
                buf + 2 + digestSz, (word32)dataSz, name, (word32)nameSz,
                buf + 2, NULL) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    TPM2_ForceZero(aesKey, sizeof(aesKey));
    TPM2_ForceZero(hmacKey, sizeof(hmacKey));
    return rc;
}

/* Check an imported KEYEDHASH or SYMCIPHER sensitive area and return its
 * key: the key fits the public parameters and unique is the one its
 * seedValue and key give. An object duplicated before this TPM kept a
 * seedValue arrives with an empty one. */
static TPM_RC FwImportSymSensitive(const TPMT_PUBLIC* pub, UINT16 sensType,
    const byte* seed, UINT16 seedSz, const byte* key, UINT16 keySz,
    byte* privKey, int privKeyBufSz, int* privKeySz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int digestSz = TPM2_GetHashDigestSize(pub->nameAlg);
    int maxSz = 128;
    int hRc;
    UINT16 scheme;
    byte unique[TPM_MAX_DIGEST_SIZE];

    if (sensType != pub->type) {
        rc = TPM_RC_TYPE | TPM_RC_P | TPM_RC_3;
    }
    else if (pub->type == TPM_ALG_SYMCIPHER) {
        if ((int)keySz * 8 != (int)pub->parameters.symDetail.sym.keyBits.sym) {
            rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_3;
        }
    }
    else {
        scheme = pub->parameters.keyedHashDetail.scheme.scheme;
        if (scheme == TPM_ALG_HMAC) {
            maxSz = wc_HashGetBlockSize(FwGetWcHashType(
                pub->parameters.keyedHashDetail.scheme.details.hmac.hashAlg));
        }
        else if (scheme == TPM_ALG_XOR) {
            maxSz = wc_HashGetBlockSize(FwGetWcHashType(
                pub->parameters.keyedHashDetail.scheme.details.xorr.hashAlg));
        }
        else if (scheme != TPM_ALG_NULL) {
            rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
        }
        if (rc == 0 && (maxSz <= 0 || (int)keySz > maxSz)) {
            rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0 && (int)keySz > privKeyBufSz) {
        rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_3;
    }
    if (rc == 0) {
        if (digestSz <= 0 || (seedSz != 0 && (int)seedSz != digestSz)) {
            rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        hRc = FwComputeSymUnique(pub, seed, seedSz, key, keySz, unique);
        if (hRc != digestSz) {
            rc = (hRc == (int)TPM_RC_MEMORY) ? TPM_RC_MEMORY : TPM_RC_FAILURE;
        }
        else if ((int)pub->unique.keyedHash.size != digestSz ||
                TPM2_ConstantCompare(pub->unique.keyedHash.buffer, unique,
                    (word32)digestSz) != 0) {
            rc = TPM_RC_BINDING;
        }
    }
    if (rc == 0) {
        if (keySz > 0) {
            XMEMCPY(privKey, key, keySz);
        }
        *privKeySz = (int)keySz;
    }
    TPM2_ForceZero(unique, sizeof(unique));
    return rc;
}

/* --- TPM2_Import (CC 0x156) ---
 * Import a duplicate, with or without its inner and outer wrap, under a
 * parent key.
 * Response: [paramSz] | outPrivate */
static TPM_RC FwCmd_Import(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    UINT32 parentHandle;
    FWTPM_Object* parent;
    UINT16 encKeySz;
    byte encKeyBuf[64];
    FWTPM_DECLARE_VAR(objectPublic, TPM2B_PUBLIC);
    UINT16 dupSz;
    FWTPM_DECLARE_BUF(dupBuf, FWTPM_MAX_PRIVKEY_DER + 256);
    UINT16 symSeedSz;
    FWTPM_DECLARE_BUF(symSeedBuf, FWTPM_MAX_PUB_BUF);
    UINT16 symAlg, symKeyBits, symMode;
    byte seedBuf[FWTPM_MAX_HMAC_DIGEST_SIZE];
    int seedSz = 0;
    byte aesKey[FWTPM_MAX_SYM_KEY_SIZE];
    byte hmacKeyBuf[FWTPM_MAX_HMAC_KEY_SIZE];
    byte nameBuf[2 + TPM_MAX_DIGEST_SIZE];
    int nameSz = 0;
    FWTPM_DECLARE_VAR(outPrivate, TPM2B_PRIVATE);
    FWTPM_DECLARE_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    int privKeyDerSz = 0;
    int paramSzPos;
    TPMI_ALG_HASH parentNameAlg;
    int symKeySz;
    int digestSz;
    enum wc_HashType wcHash;
    FWTPM_DECLARE_BUF(pubAreaBuf, FWTPM_MAX_PUB_BUF);
    TPM2_Packet tmpPkt;
    int pubAreaSz;
    TPMI_ALG_HASH objNameAlg;
    int objDigestSz;
    enum wc_HashType objWcHash;
    FWTPM_DECLARE_BUF(plainSens, FWTPM_MAX_SENSITIVE_SIZE);
    int plainSensSz = 0;
    UINT16 sensType = 0;
    UINT16 primeSz = 0;
    const byte* sensSeed = NULL;
    UINT16 sensSeedSz = 0;
    int innerOff = 0;
    FWTPM_DECLARE_BUF(primeBuf, FWTPM_MAX_DER_SIG_BUF);
    TPM2B_AUTH importedAuth;
    TPM2B_DIGEST importedSeed;
    TPM_RC rc = TPM_RC_SUCCESS;

    FWTPM_ALLOC_BUF(dupBuf, FWTPM_MAX_PRIVKEY_DER + 256);
    FWTPM_ALLOC_BUF(symSeedBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_CALLOC_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_ALLOC_BUF(pubAreaBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_ALLOC_BUF(plainSens, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_ALLOC_BUF(primeBuf, FWTPM_MAX_DER_SIG_BUF);
    FWTPM_CALLOC_VAR(objectPublic, TPM2B_PUBLIC);
    FWTPM_CALLOC_VAR(outPrivate, TPM2B_PRIVATE);
    XMEMSET(&importedSeed, 0, sizeof(importedSeed));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse parentHandle */
    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &parentHandle);
        parent = FwFindObject(ctx, parentHandle);
        if (parent == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse encryptionKey */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &encKeySz);
        if (encKeySz > (UINT16)sizeof(encKeyBuf)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && encKeySz > 0) {
        if (cmd->pos + encKeySz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(cmd, encKeyBuf, encKeySz);
        }
    }

    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse objectPublic */
    if (rc == 0) {
        XMEMSET(objectPublic, 0, sizeof(*objectPublic));
        rc = FwParsePublic(cmd, objectPublic, TPM_RC_2);
    }

    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePublicTemplate(
            &objectPublic->publicArea, 0), TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwValidateObjectAttributes(&objectPublic->publicArea, NULL);
    }
    if (rc == 0 && (objectPublic->publicArea.objectAttributes &
            (TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent)) != 0) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (rc == 0 && !FwObjectIsParent(parent, 0)) {
        rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
    }
#ifdef WOLFTPM_V185
    if (rc == 0) {
        rc = FwValidateLimitedAttributes(&objectPublic->publicArea);
    }
    if (rc == 0 && FwX509SignMisused(&objectPublic->publicArea)) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
#endif /* WOLFTPM_V185 */
    /* Parse duplicate */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &dupSz);
        if (dupSz > (UINT16)(FWTPM_MAX_PRIVKEY_DER + 256)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && dupSz > 0) {
        if (cmd->pos + dupSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(cmd, dupBuf, dupSz);
        }
    }

    /* Parse inSymSeed */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &symSeedSz);
        if (symSeedSz > (UINT16)FWTPM_MAX_PUB_BUF) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && symSeedSz > 0) {
        if (cmd->pos + symSeedSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(cmd, symSeedBuf, symSeedSz);
        }
    }

    /* Parse symmetricAlg (TPMT_SYM_DEF_OBJECT) */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &symAlg);
        symKeyBits = 0;
        symMode = 0;
        if (symAlg == TPM_ALG_AES ||
            (symAlg != TPM_ALG_NULL && symAlg != TPM_ALG_XOR)) {
            if (cmd->pos + 4 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            if (rc == 0) {
                TPM2_Packet_ParseU16(cmd, &symKeyBits);
                TPM2_Packet_ParseU16(cmd, &symMode);
            }
        }
    }
    (void)symMode;

    /* The inner wrap key matches symmetricAlg, and an encryptedDuplication
     * object arrives under both wraps (Part 3 Sec.13.3). */
    if (rc == 0 && symAlg != TPM_ALG_NULL) {
        if (symAlg != TPM_ALG_AES) {
            rc = TPM_RC_SYMMETRIC | TPM_RC_P | TPM_RC_5;
        }
        else if (symKeyBits != 128 && symKeyBits != 192 &&
                symKeyBits != 256) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_5;
        }
        else if (encKeySz != symKeyBits / 8) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    else if (rc == 0) {
        if (encKeySz != 0) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else if ((objectPublic->publicArea.objectAttributes &
                TPMA_OBJECT_encryptedDuplication) != 0) {
            rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0 && symSeedSz == 0 &&
            (objectPublic->publicArea.objectAttributes &
            TPMA_OBJECT_encryptedDuplication) != 0) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_4;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: Import(parent=0x%x, objectType=%d, symAlg=0x%x, "
            "encKeySz=%d, dupSz=%d, symSeedSz=%d)\n",
            parentHandle, objectPublic->publicArea.type, symAlg,
            encKeySz, dupSz, symSeedSz);
    }
#endif

    /* Determine parent nameAlg and symmetric key size */
    if (rc == 0) {
        parentNameAlg = parent->pub.nameAlg;
        if (parent->pub.type == TPM_ALG_RSA) {
            symKeySz = (int)(parent->pub.parameters.rsaDetail.symmetric.keyBits.sym / 8);
        }
        else {
            symKeySz = (int)(parent->pub.parameters.eccDetail.symmetric.keyBits.sym / 8);
        }
        if (symKeySz <= 0) {
            symKeySz = 16;
        }
        if (symKeySz > FWTPM_MAX_SYM_KEY_SIZE) {
            rc = TPM_RC_SYMMETRIC;
        }
        digestSz = TPM2_GetHashDigestSize(parentNameAlg);
        wcHash = FwGetWcHashType(parentNameAlg);
        if (digestSz <= 0 || wcHash == WC_HASH_TYPE_NONE) {
            rc = TPM_RC_HASH;
        }
    }
    if (rc == 0 && parent->privKeySize == 0) {
        rc = TPM_RC_KEY;
    }

    /* Decrypt inSymSeed with parent key. An empty inSymSeed means the
     * duplicate has no outer wrap. */
    if (rc == 0 && symSeedSz != 0) {
        rc = FwDecryptSeed(ctx, parent,
            symSeedBuf, symSeedSz,
            (const byte*)"DUPLICATE", 10, "DUPLICATE",
            seedBuf, (int)sizeof(seedBuf), &seedSz);
        rc = FwRcAddIndex(rc, TPM_RC_P | TPM_RC_4);
    }

    /* Compute name of objectPublic: nameAlg(2) || Hash(publicArea) */
    if (rc == 0) {
        objNameAlg = objectPublic->publicArea.nameAlg;
        objDigestSz = TPM2_GetHashDigestSize(objNameAlg);
        objWcHash = FwGetWcHashType(objNameAlg);
        if (objDigestSz <= 0 || objWcHash == WC_HASH_TYPE_NONE) {
            rc = TPM_RC_HASH;
        }
    }
    if (rc == 0) {
        XMEMSET(&tmpPkt, 0, sizeof(tmpPkt));
        tmpPkt.buf = pubAreaBuf;
        tmpPkt.pos = 0;
        tmpPkt.size = (int)FWTPM_MAX_PUB_BUF;
        TPM2_Packet_AppendPublicArea(&tmpPkt, &objectPublic->publicArea);
        pubAreaSz = tmpPkt.pos;
        FwStoreU16BE(nameBuf, objNameAlg);
        if (tmpPkt.overflow) {
            rc = TPM_RC_FAILURE;
        }
        else if (wc_Hash(objWcHash, pubAreaBuf, pubAreaSz,
                nameBuf + 2, objDigestSz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            nameSz = 2 + objDigestSz;
        }
    }

    /* KDFa for storage key (AES wrap key) */
    if (rc == 0 && symSeedSz != 0) {
        rc = TPM2_KDFa_ex(parentNameAlg, seedBuf, seedSz,
            "STORAGE", nameBuf, nameSz, NULL, 0, aesKey, symKeySz);
        if (rc != symKeySz) {
            rc = TPM_RC_FAILURE;
        }
        else {
            rc = 0;
        }
    }

    /* KDFa for integrity key (HMAC key) */
    if (rc == 0 && symSeedSz != 0) {
        rc = TPM2_KDFa_ex(parentNameAlg, seedBuf, seedSz,
            "INTEGRITY", NULL, 0, NULL, 0, hmacKeyBuf, digestSz);
        if (rc != digestSz) {
            rc = TPM_RC_FAILURE;
        }
        else {
            rc = 0;
        }
    }


    /* Verify integrity and decrypt duplicate */
    if (rc == 0 && symSeedSz != 0) {
        rc = FwImportVerifyAndDecrypt(parentNameAlg,
            hmacKeyBuf, digestSz, aesKey, symKeySz,
            nameBuf, nameSz, dupBuf, dupSz,
            plainSens, (int)(FWTPM_MAX_SENSITIVE_SIZE), &plainSensSz);
        rc = FwRcAddIndex(rc, TPM_RC_P | TPM_RC_3);
    }
    else if (rc == 0) {
        if (dupSz > (UINT16)FWTPM_MAX_SENSITIVE_SIZE) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
        else {
            XMEMCPY(plainSens, dupBuf, dupSz);
            plainSensSz = dupSz;
        }
    }

    /* Remove the inner wrap: innerIntegrity || sensitive encrypted with
     * encryptionKey, innerIntegrity = H_nameAlg(sensitive || Name)
     * (Part 1 Sec.23.3.2.2) */
    if (rc == 0 && symAlg != TPM_ALG_NULL) {
        rc = FwDupInnerUnwrap(objNameAlg, nameBuf, nameSz, encKeyBuf,
            encKeySz, plainSens, plainSensSz, &innerOff);
        rc = FwRcAddIndex(rc, TPM_RC_P | TPM_RC_3);
    }

    /* Parse decrypted sensitive area */
    if (rc == 0) {
        rc = FwImportParseSensitive(plainSens + innerOff,
            plainSensSz - innerOff, &sensType, &importedAuth,
            &sensSeed, &sensSeedSz,
            &primeSz, primeBuf, (int)FWTPM_MAX_DER_SIG_BUF);
        rc = FwRcAddIndex(rc, TPM_RC_P | TPM_RC_3);
    }

    /* The seedValue is no larger than the nameAlg digest and, when a
     * storage key has one, no smaller than half of it */
    if (rc == 0) {
        if ((int)sensSeedSz > objDigestSz) {
            rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_3;
        }
        else if (sensSeedSz != 0 && (int)sensSeedSz < objDigestSz / 2 &&
                (objectPublic->publicArea.objectAttributes &
                    TPMA_OBJECT_restricted) != 0 &&
                (objectPublic->publicArea.objectAttributes &
                    TPMA_OBJECT_decrypt) != 0) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
        else {
            importedSeed.size = sensSeedSz;
            XMEMCPY(importedSeed.buffer, sensSeed, sensSeedSz);
        }
    }

    /* Reconstruct private key from sensitive data */
    if (rc == 0 && (objectPublic->publicArea.type == TPM_ALG_KEYEDHASH ||
            objectPublic->publicArea.type == TPM_ALG_SYMCIPHER)) {
        rc = FwImportSymSensitive(&objectPublic->publicArea, sensType,
            sensSeed, sensSeedSz, primeBuf, primeSz,
            privKeyDer, (int)FWTPM_MAX_PRIVKEY_DER, &privKeyDerSz);
    }
    else if (rc == 0 && sensType != objectPublic->publicArea.type) {
        rc = TPM_RC_TYPE | TPM_RC_P | TPM_RC_3;
    }
    else if (rc == 0 && primeSz == 0) {
        rc = TPM_RC_KEY_SIZE | TPM_RC_P | TPM_RC_3;
    }
    else if (rc == 0) {
        rc = FwImportReconstructKey(objectPublic, sensType,
            primeBuf, primeSz,
            privKeyDer, (int)FWTPM_MAX_PRIVKEY_DER, &privKeyDerSz, &ctx->rng);
    }

    /* Trailing zeros of an authValue are not significant; a duplicate
     * carries it padded to the nameAlg digest size. */
    while (rc == 0 && importedAuth.size > 0 &&
            importedAuth.buffer[importedAuth.size - 1] == 0) {
        importedAuth.size--;
    }
    if (rc == 0 && (int)importedAuth.size > objDigestSz) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
    }

    /* Wrap private for output, bound to the imported object's Name */
    if (rc == 0) {
        TPM2B_NAME childName;
        const byte* keyOut = privKeyDer;
        int keyOutSz = privKeyDerSz;
        XMEMSET(outPrivate, 0, sizeof(*outPrivate));
        rc = FwComputePublicName(&objectPublic->publicArea, &childName);
    #if !defined(NO_RSA) && !defined(FWTPM_NV_COMPAT_4_2)
        /* The key was built from this prime, so the blob can keep it */
        if (sensType == TPM_ALG_RSA && primeSz > 0 &&
                primeSz <= MAX_RSA_KEY_BYTES / 2) {
            keyOut = primeBuf;
            keyOutSz = primeSz;
        }
    #endif
        if (rc == 0 && sensType == TPM_ALG_ECC) {
            rc = FwWrapPrivate(ctx, parent, &ctx->rng, &childName,
                sensType, &importedAuth, keyOut, keyOutSz, &importedSeed,
                outPrivate);
        }
        else if (rc == 0) {
            rc = FwWrapPrivateStored(ctx, parent, &ctx->rng, &childName,
                sensType, &importedAuth, keyOut, keyOutSz, &importedSeed,
                outPrivate);
        }
    }

    /* Build response */
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, outPrivate->size);
        TPM2_Packet_AppendBytes(rsp, outPrivate->buffer, outPrivate->size);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(seedBuf, sizeof(seedBuf));
    TPM2_ForceZero(aesKey, sizeof(aesKey));
    TPM2_ForceZero(hmacKeyBuf, sizeof(hmacKeyBuf));
    TPM2_ForceZero(encKeyBuf, sizeof(encKeyBuf));
    TPM2_ForceZero(&importedAuth, sizeof(importedAuth));
    TPM2_ForceZero(&importedSeed, sizeof(importedSeed));
    FWTPM_FREE_BUF(dupBuf);
    FWTPM_FREE_BUF(symSeedBuf);
    TPM2_ForceZero(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_FREE_BUF(privKeyDer);
    FWTPM_FREE_BUF(pubAreaBuf);
    TPM2_ForceZero(plainSens, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_FREE_BUF(plainSens);
    TPM2_ForceZero(primeBuf, FWTPM_MAX_DER_SIG_BUF);
    FWTPM_FREE_BUF(primeBuf);
    FWTPM_FREE_VAR(objectPublic);
    FWTPM_FREE_VAR(outPrivate);
    return rc;
}

/* --- TPM2_Duplicate (CC 0x014B) --- */
/* Export (duplicate) a key for transfer to another TPM.
 * Wire: objectHandle (U32) → newParentHandle (U32) → auth area →
 *       encryptionKeyIn (TPM2B) → symmetricAlg (TPMT_SYM_DEF_OBJECT)
 * Response: encryptionKeyOut (TPM2B) + duplicate (TPM2B) + outSymSeed (TPM2B)
 */
static TPM_RC FwCmd_Duplicate(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 objectHandle, newParentHandle;
    UINT16 encKeyInSz = 0;
    byte encKeyIn[32]; /* max AES-256 key */
    UINT16 symAlg = 0;
    UINT16 symKeyBits = 0;
    FWTPM_Object* obj = NULL;
    FWTPM_Object* newParent = NULL;
    FWTPM_DECLARE_VAR(outPrivate, TPM2B_PRIVATE);
    int paramSzPos;
    byte seedBuf[FWTPM_MAX_HMAC_DIGEST_SIZE];
    int seedSz = 0;
    FWTPM_DECLARE_BUF(encSeedBuf, FWTPM_MAX_PUB_BUF);
    int encSeedSz = 0;
    byte innerKey[32];
    int innerKeySz = 0;
    int innerDigestSz = 0;
    int innerOff = 0;
    int sensOff = 0;
    int dataSz = 0;

    FWTPM_ALLOC_BUF(encSeedBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_CALLOC_VAR(outPrivate, TPM2B_PRIVATE);

    objectHandle = FwGetU32(cmd);
    newParentHandle = FwGetU32(cmd);
    if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse encryptionKeyIn (TPM2B) - save for inner wrapping */
    encKeyInSz = FwGetU16(cmd);
    if (encKeyInSz > sizeof(encKeyIn)) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    else if (cmd->pos + encKeyInSz > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && encKeyInSz > 0) {
        TPM2_Packet_ParseBytes(cmd, encKeyIn, encKeyInSz);
    }

    /* Parse symmetricAlg (TPMT_SYM_DEF_OBJECT) - save keyBits */
    if (rc == 0) {
        symAlg = FwGetU16(cmd);
        if (symAlg != TPM_ALG_NULL) {
            if (cmd->pos + 4 > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            else {
                symKeyBits = FwGetU16(cmd);
                cmd->pos += 2; /* skip mode */
            }
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Find the object to duplicate */
    obj = FwFindObject(ctx, objectHandle);
    if (obj == NULL) {
        rc = TPM_RC_HANDLE;
    }

    /* Check object is duplicable: fixedTPM and fixedParent must be clear */
    if (rc == 0 && (obj->pub.objectAttributes &
        TPMA_OBJECT_fixedTPM)) {
        rc = TPM_RC_ATTRIBUTES;
    }
    if (rc == 0 && (obj->pub.objectAttributes &
        TPMA_OBJECT_fixedParent)) {
        rc = TPM_RC_ATTRIBUTES;
    }
    if (rc == 0) {
        innerDigestSz = TPM2_GetHashDigestSize(obj->pub.nameAlg);
        if (innerDigestSz <= 0) {
            rc = TPM_RC_TYPE | TPM_RC_1;
        }
    }
    /* Per TPM 2.0 Part 3 Section 13.1: encryptedDuplication needs both an
     * inner wrap and an outer wrap to a new parent. */
    if (rc == 0 && (obj->pub.objectAttributes &
        TPMA_OBJECT_encryptedDuplication)) {
        if (symAlg == TPM_ALG_NULL) {
            rc = TPM_RC_SYMMETRIC | TPM_RC_P | TPM_RC_2;
        }
        else if (newParentHandle == TPM_RH_NULL) {
            rc = TPM_RC_HIERARCHY | TPM_RC_2;
        }
    }
    /* encryptionKeyIn is empty or the size of the inner wrap key */
    if (rc == 0 && symAlg == TPM_ALG_NULL) {
        if (encKeyInSz != 0) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    else if (rc == 0) {
        innerKeySz = symKeyBits / 8;
        if (symAlg != TPM_ALG_AES) {
            rc = TPM_RC_SYMMETRIC | TPM_RC_P | TPM_RC_2;
        }
        else if (symKeyBits != 128 && symKeyBits != 192 &&
                symKeyBits != 256) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
        else if (encKeyInSz != 0 && (int)encKeyInSz != innerKeySz) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }

    /* Find new parent (if not TPM_RH_NULL) */
    if (rc == 0 && newParentHandle != TPM_RH_NULL) {
        newParent = FwFindObject(ctx, newParentHandle);
        if (newParent == NULL) {
            rc = TPM_RC_HANDLE;
        }
        else if (!FwObjectIsStorage(newParent)) {
            rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_2;
        }
    }

    /* Ensure object name is computed */
    if (rc == 0 && obj->name.size == 0) {
        FwComputeObjectName(obj);
    }

    /* The duplicate is built in place per TPM 2.0 Part 1 Section 23.3:
     * [outer integrity] [inner integrity] TPM2B_SENSITIVE, each integrity
     * a TPM2B_DIGEST present only when that wrap is applied. */
    if (rc == 0) {
        if (newParent != NULL) {
            innerOff = TPM2_GetHashDigestSize(newParent->pub.nameAlg);
            if (innerOff <= 0) {
                rc = TPM_RC_HASH;
            }
            innerOff += 2;
        }
        sensOff = innerOff;
        if (symAlg != TPM_ALG_NULL) {
            sensOff += 2 + innerDigestSz;
        }
    }
    if (rc == 0) {
        rc = FwDupMarshalSensitive(obj, outPrivate->buffer + sensOff,
            (int)sizeof(outPrivate->buffer) - sensOff, &dataSz);
    }

    /* Inner wrap with the caller's key or one generated here */
    if (rc == 0 && symAlg != TPM_ALG_NULL) {
        if (encKeyInSz > 0) {
            XMEMCPY(innerKey, encKeyIn, encKeyInSz);
        }
        else if (wc_RNG_GenerateBlock(&ctx->rng, innerKey,
                (word32)innerKeySz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = FwDupInnerWrap(obj->pub.nameAlg,
                (const byte*)obj->name.name, obj->name.size,
                innerKey, innerKeySz, outPrivate->buffer + innerOff, dataSz);
            dataSz += 2 + innerDigestSz;
        }
    }

    /* Outer wrap: the seed is encrypted to newParent's public key */
    if (rc == 0 && newParent != NULL) {
        rc = FwEncryptSeed(ctx, newParent,
            (const byte*)"DUPLICATE", 10, "DUPLICATE",
            seedBuf, (int)sizeof(seedBuf), &seedSz,
            encSeedBuf, FWTPM_MAX_PUB_BUF, &encSeedSz);
        if (rc == 0) {
            rc = FwDupOuterWrap(newParent, seedBuf, seedSz,
                (const byte*)obj->name.name, obj->name.size,
                outPrivate->buffer, dataSz);
            dataSz += innerOff;
        }
    }
    if (rc == 0) {
        outPrivate->size = (UINT16)dataSz;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: Duplicate(obj=0x%x, newParent=0x%x)\n",
            objectHandle, newParentHandle);
    #endif

        /* Build response */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* encryptionKeyOut (TPM2B) - return generated key if we made one */
        if (symAlg != TPM_ALG_NULL && encKeyInSz == 0) {
            TPM2_Packet_AppendU16(rsp, (UINT16)innerKeySz);
            TPM2_Packet_AppendBytes(rsp, innerKey, innerKeySz);
        }
        else {
            TPM2_Packet_AppendU16(rsp, 0);
        }

        /* duplicate (TPM2B_PRIVATE) */
        TPM2_Packet_AppendU16(rsp, outPrivate->size);
        if (outPrivate->size > 0) {
            TPM2_Packet_AppendBytes(rsp, outPrivate->buffer, outPrivate->size);
        }

        /* outSymSeed (TPM2B_ENCRYPTED_SECRET) */
        if (encSeedSz > 0) {
            TPM2_Packet_AppendU16(rsp, (UINT16)encSeedSz);
            TPM2_Packet_AppendBytes(rsp, encSeedBuf, encSeedSz);
        }
        else {
            TPM2_Packet_AppendU16(rsp, 0);
        }

        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(encKeyIn, sizeof(encKeyIn));
    TPM2_ForceZero(innerKey, sizeof(innerKey));
    TPM2_ForceZero(seedBuf, sizeof(seedBuf));
    FWTPM_FREE_BUF(encSeedBuf);
    TPM2_ForceZero(outPrivate, sizeof(*outPrivate));
    FWTPM_FREE_VAR(outPrivate);
    return rc;
}

/* --- TPM2_Rewrap (CC 0x0152) --- */
/* Decrypt duplicate blob from oldParent's protection, re-encrypt under
 * newParent. Per TPM 2.0 spec Section 13.2. */
static TPM_RC FwCmd_Rewrap(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 oldParentH, newParentH;
    FWTPM_Object* oldParent = NULL;
    FWTPM_Object* newParent = NULL;
    UINT16 dupSz = 0;
    FWTPM_DECLARE_BUF(dupBuf, FWTPM_MAX_PRIVKEY_DER + 256);
    UINT16 nameSz = 0;
    byte nameBuf[2 + TPM_MAX_DIGEST_SIZE];
    UINT16 symSeedSz = 0;
    FWTPM_DECLARE_BUF(symSeedBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_DECLARE_BUF(plainSens, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_DECLARE_BUF(encSeedBuf, FWTPM_MAX_PUB_BUF);
    int plainSensSz = 0;
    byte seedBuf[FWTPM_MAX_HMAC_DIGEST_SIZE];
    int seedSz = 0;
    byte aesKey[FWTPM_MAX_SYM_KEY_SIZE];
    byte hmacKeyBuf[FWTPM_MAX_HMAC_KEY_SIZE];
    int paramSzPos;

    (void)cmdSize;

    FWTPM_ALLOC_BUF(dupBuf, FWTPM_MAX_PRIVKEY_DER + 256);
    FWTPM_ALLOC_BUF(symSeedBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_ALLOC_BUF(plainSens, FWTPM_MAX_SENSITIVE_SIZE);
    FWTPM_ALLOC_BUF(encSeedBuf, FWTPM_MAX_PUB_BUF);

    /* The dispatcher leaves the command packet overflow flag as-is, so clear it
     * before parsing to measure only this command's reads. */
    cmd->overflow = 0;

    /* Parse handles */
    oldParentH = FwGetU32(cmd);
    newParentH = FwGetU32(cmd);
    if (rc == 0)
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse inDuplicate (TPM2B) */
    if (rc == 0) {
        dupSz = FwGetU16(cmd);
        if (dupSz > (UINT16)(FWTPM_MAX_PRIVKEY_DER + 256))
            rc = TPM_RC_SIZE;
    }
    if (rc == 0 && dupSz > 0) {
        TPM2_Packet_ParseBytes(cmd, dupBuf, dupSz);
    }

    /* Parse name (TPM2B_NAME) */
    if (rc == 0) {
        nameSz = FwGetU16(cmd);
        if (nameSz > (UINT16)sizeof(nameBuf))
            rc = TPM_RC_SIZE;
    }
    if (rc == 0 && nameSz > 0) {
        TPM2_Packet_ParseBytes(cmd, nameBuf, nameSz);
    }

    /* Parse inSymSeed (TPM2B) */
    if (rc == 0) {
        symSeedSz = FwGetU16(cmd);
        if (symSeedSz > FWTPM_MAX_PUB_BUF)
            rc = TPM_RC_SIZE;
    }
    if (rc == 0 && symSeedSz > 0) {
        TPM2_Packet_ParseBytes(cmd, symSeedBuf, symSeedSz);
    }

    /* Reject a command that declared more bytes than it carried; the missing
     * duplicate suffix would otherwise be re-wrapped and disclosed. */
    if (rc == 0 && cmd->overflow) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Look up oldParent (TPM_RH_NULL means no outer protection, and so no
     * inSymSeed) */
    if (rc == 0 && (symSeedSz == 0) != (oldParentH == TPM_RH_NULL)) {
        rc = TPM_RC_HANDLE | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0 && oldParentH != TPM_RH_NULL) {
        oldParent = FwFindObject(ctx, oldParentH);
        if (oldParent == NULL)
            rc = (TPM_RC_HANDLE | TPM_RC_1);
        else if (!FwObjectIsStorage(oldParent))
            rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
    }

    /* Look up newParent. Rewrap must re-encrypt under a storage key; a
     * TPM_RH_NULL newParent would emit the sensitive area in the clear. */
    if (rc == 0) {
        if (newParentH == TPM_RH_NULL) {
            rc = (TPM_RC_HANDLE | TPM_RC_2);
        }
        else {
            newParent = FwFindObject(ctx, newParentH);
            if (newParent == NULL) {
                rc = (TPM_RC_HANDLE | TPM_RC_2);
            }
            else if (!FwObjectIsStorage(newParent)) {
                rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_2;
            }
        }
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: Rewrap(old=0x%x, new=0x%x, dupSz=%d, nameSz=%d, "
            "seedSz=%d)\n", oldParentH, newParentH, dupSz, nameSz,
            symSeedSz);
    }
#endif

    /* === Unwrap from oldParent === */
    if (rc == 0 && oldParent != NULL) {
        TPMI_ALG_HASH parentNameAlg = oldParent->pub.nameAlg;
        int symKeySz, digestSz;

        if (oldParent->pub.type == TPM_ALG_RSA) {
            symKeySz = (int)(oldParent->pub.parameters.rsaDetail.symmetric.keyBits.sym / 8);
        }
        else {
            symKeySz = (int)(oldParent->pub.parameters.eccDetail.symmetric.keyBits.sym / 8);
        }
        if (symKeySz <= 0) symKeySz = 16;
        if (symKeySz > FWTPM_MAX_SYM_KEY_SIZE) {
            rc = TPM_RC_SYMMETRIC;
        }
        digestSz = TPM2_GetHashDigestSize(parentNameAlg);
        if (digestSz <= 0) {
            rc = TPM_RC_HASH;
        }

        /* Decrypt seed with oldParent's private key */
        if (rc == 0) {
            rc = FwDecryptSeed(ctx, oldParent,
                symSeedBuf, symSeedSz,
                (const byte*)"DUPLICATE", 10, "DUPLICATE",
                seedBuf, (int)sizeof(seedBuf), &seedSz);
        }
        /* Derive AES + HMAC keys */
        if (rc == 0) {
            rc = TPM2_KDFa_ex(parentNameAlg, seedBuf, seedSz,
                "STORAGE", nameBuf, nameSz, NULL, 0, aesKey, symKeySz);
            rc = (rc == symKeySz) ? 0 : TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = TPM2_KDFa_ex(parentNameAlg, seedBuf, seedSz,
                "INTEGRITY", NULL, 0, NULL, 0, hmacKeyBuf, digestSz);
            rc = (rc == digestSz) ? 0 : TPM_RC_FAILURE;
        }
        /* Verify integrity and decrypt */
        if (rc == 0) {
            rc = FwImportVerifyAndDecrypt(parentNameAlg,
                hmacKeyBuf, digestSz, aesKey, symKeySz,
                nameBuf, nameSz, dupBuf, dupSz,
                plainSens, FWTPM_MAX_SENSITIVE_SIZE, &plainSensSz);
        }
        TPM2_ForceZero(seedBuf, sizeof(seedBuf));
        TPM2_ForceZero(aesKey, sizeof(aesKey));
        TPM2_ForceZero(hmacKeyBuf, sizeof(hmacKeyBuf));
    }
    else if (rc == 0) {
        /* oldParent == NULL: inDuplicate is plaintext */
        if (dupSz > (UINT16)(FWTPM_MAX_SENSITIVE_SIZE))
            rc = TPM_RC_SIZE;
    }
    if (rc == 0 && oldParent == NULL) {
        XMEMCPY(plainSens, dupBuf, dupSz);
        plainSensSz = dupSz;
    }

    /* === Re-wrap under newParent === */
    if (rc == 0 && newParent != NULL) {
        int digestSz;
        int encSeedSz = 0;

        digestSz = TPM2_GetHashDigestSize(newParent->pub.nameAlg);
        if (digestSz <= 0)
            rc = TPM_RC_HASH;

        /* Generate seed and encrypt to newParent */
        if (rc == 0) {
            rc = FwEncryptSeed(ctx, newParent,
                (const byte*)"DUPLICATE", 10, "DUPLICATE",
                seedBuf, (int)sizeof(seedBuf), &seedSz,
                encSeedBuf, (int)FWTPM_MAX_PUB_BUF, &encSeedSz);
        }
        /* outDuplicate: integritySize(2) || integrity || encSens */
        if (rc == 0) {
            if (2 + digestSz + plainSensSz > (int)(FWTPM_MAX_PRIVKEY_DER + 256)) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0) {
            XMEMCPY(dupBuf + 2 + digestSz, plainSens, plainSensSz);
            dupSz = (UINT16)(2 + digestSz + plainSensSz);
            rc = FwDupOuterWrap(newParent, seedBuf, seedSz, nameBuf, nameSz,
                dupBuf, plainSensSz);
        }

        /* Build response: outDuplicate(TPM2B) + outSymSeed(TPM2B) */
        if (rc == 0) {
            paramSzPos = FwRspParamsBegin(rsp, cmdTag);
            TPM2_Packet_AppendU16(rsp, dupSz);
            TPM2_Packet_AppendBytes(rsp, dupBuf, dupSz);
            TPM2_Packet_AppendU16(rsp, (UINT16)encSeedSz);
            TPM2_Packet_AppendBytes(rsp, encSeedBuf, encSeedSz);
            FwRspParamsEnd(rsp, paramSzPos);
        }

        TPM2_ForceZero(seedBuf, sizeof(seedBuf));
    }

    TPM2_ForceZero(plainSens, FWTPM_MAX_SENSITIVE_SIZE);
    TPM2_ForceZero(dupBuf, FWTPM_MAX_PRIVKEY_DER + 256);
    FWTPM_FREE_BUF(dupBuf);
    FWTPM_FREE_BUF(symSeedBuf);
    FWTPM_FREE_BUF(plainSens);
    FWTPM_FREE_BUF(encSeedBuf);
    return rc;
}
#endif /* !FWTPM_NO_KEY_MIGRATION */

/* --- TPM2_CreateLoaded (CC 0x0191) ---
 * Like Create but also loads the key into a transient slot.
 * Response: objectHandle | [paramSz] | outPrivate | outPublic | name */
static TPM_RC FwCmd_CreateLoaded(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int ret;
    UINT32 parentHandle;
    TPM2B_AUTH userAuth;
    FWTPM_DECLARE_BUF(sensData, FWTPM_MAX_DATA_BUF);
    UINT16 sensDataSize = 0;
    FWTPM_DECLARE_VAR(inPublic, TPM2B_PUBLIC);
    FWTPM_Object* parent = NULL;
    FWTPM_Object* obj = NULL;
    TPM_HANDLE objHandle = 0;
    FWTPM_DECLARE_VAR(outPrivate, TPM2B_PRIVATE);
    FWTPM_DECLARE_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    int privKeyDerSz = 0;
    int paramSzPos = 0;
    FWTPM_DECLARE_VAR(outPub, TPM2B_PUBLIC);
    TPM2B_DIGEST seedValue;

    FWTPM_CALLOC_BUF(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_CALLOC_BUF(sensData, FWTPM_MAX_DATA_BUF);
    FWTPM_CALLOC_VAR(inPublic, TPM2B_PUBLIC);
    FWTPM_CALLOC_VAR(outPrivate, TPM2B_PRIVATE);
    FWTPM_CALLOC_VAR(outPub, TPM2B_PUBLIC);
    XMEMSET(&userAuth, 0, sizeof(userAuth));
    XMEMSET(&seedValue, 0, sizeof(seedValue));

    (void)ret;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse parent handle */
    if (rc == 0) {
        parentHandle = FwGetU32(cmd);

        /* Find parent object */
        parent = FwFindObject(ctx, parentHandle);
        if (parent == NULL) {
            rc = TPM_RC_HANDLE;
        }
        else if (!FwObjectIsParent(parent, 1)) {
            rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse inSensitive (TPM2B_SENSITIVE_CREATE) — capture data */
    if (rc == 0) {
        rc = TPM2_Packet_ParseSensitiveCreate(cmd, cmdSize, &userAuth,
            sensData, (int)FWTPM_SIZEOF_BUF(sensData, FWTPM_MAX_DATA_BUF),
            &sensDataSize);
    }
    /* A TPM2B_SENSITIVE_DATA holds at most MAX_SYM_DATA octets */
    if (rc == 0 && sensDataSize > MAX_SYM_DATA) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

    /* Parse inPublic (TPM2B_TEMPLATE = TPM2B_PUBLIC) */
    if (rc == 0) {
        rc = FwParsePublic(cmd, inPublic, TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0) {
        rc = FwValidateCreateAttributes(&inPublic->publicArea, parent,
            sensDataSize);
    }

#ifdef WOLFTPM_V185
    if (rc == 0) {
        rc = FwValidateLimitedAttributes(&inPublic->publicArea);
    }
#endif /* WOLFTPM_V185 */

    if (rc == 0) {
        rc = FwCheckCreateAuthSize(&userAuth, inPublic->publicArea.nameAlg);
    }

    /* Note: CreateLoaded does NOT include outsideInfo or creationPCR
     * (unlike TPM2_Create). The input is: parentHandle + inSensitive + inPublic */

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: CreateLoaded(parent=0x%x, type=%d)\n",
            parentHandle, inPublic->publicArea.type);
    }
#endif

    /* Validate ML template parameters before key generation (Part 2
     * Tables 204/207/208/229-231). The unique public key is produced by
     * key generation, so no size check applies here. */
    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePublicTemplate(&inPublic->publicArea,
            0), TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        rc = FwRcAddIndex(FwTestCreateParms(&inPublic->publicArea),
            TPM_RC_P | TPM_RC_2);
    }

    /* Generate key -- same logic as Create */
    if (rc == 0) {
        switch (inPublic->publicArea.type) {
#ifndef NO_RSA
            case TPM_ALG_RSA: {
            #ifdef WOLFSSL_KEY_GEN
                rc = FwGenerateRsaKey(&ctx->rng,
                    inPublic->publicArea.parameters.rsaDetail.keyBits,
                    inPublic->publicArea.parameters.rsaDetail.exponent,
                    &inPublic->publicArea.unique.rsa,
                    privKeyDer, FWTPM_MAX_PRIVKEY_DER, &privKeyDerSz);
            #else
                rc = TPM_RC_COMMAND_CODE;
            #endif /* WOLFSSL_KEY_GEN */
                break;
            }
#endif /* !NO_RSA */
#ifdef HAVE_ECC
            case TPM_ALG_ECC: {
                rc = FwGenerateEccKey(&ctx->rng,
                    inPublic->publicArea.parameters.eccDetail.curveID,
                    &inPublic->publicArea.unique.ecc,
                    privKeyDer, FWTPM_MAX_PRIVKEY_DER, &privKeyDerSz);
                break;
            }
#endif /* HAVE_ECC */
#ifdef WOLFTPM_MLDSA
            /* ML-DSA ordinary key: seed is random bytes (Part 1 Sec.24.6.2);
             * FIPS 204 keygen is then deterministic from the seed. */
            case TPM_ALG_MLDSA:
#ifdef WOLFTPM_HASH_MLDSA
            case TPM_ALG_HASH_MLDSA:
#endif
            {
                TPMI_MLDSA_PARAMETER_SET ps =
                    (inPublic->publicArea.type == TPM_ALG_MLDSA)
                        ? inPublic->publicArea.parameters.mldsaDetail.parameterSet
                        : inPublic->publicArea.parameters.hash_mldsaDetail
                              .parameterSet;

                /* Part 2 Sec.12.2.3.6: reject allowExternalMu=YES at create
                 * time when the TPM does not implement μ-direct sign. */
                if (inPublic->publicArea.type == TPM_ALG_MLDSA &&
                    inPublic->publicArea.parameters.mldsaDetail.allowExternalMu
                        == YES) {
                    rc = TPM_RC_EXT_MU;
                    break;
                }

                rc = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                    MAX_MLDSA_PRIV_SEED_SIZE);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    privKeyDerSz = MAX_MLDSA_PRIV_SEED_SIZE;
                    rc = FwGenerateMldsaKey(ps, privKeyDer,
                        &inPublic->publicArea.unique.mldsa);
                }
                break;
            }
#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLKEM
            case TPM_ALG_MLKEM: {
                TPMI_MLKEM_PARAMETER_SET ps =
                    inPublic->publicArea.parameters.mlkemDetail.parameterSet;

                rc = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                    MAX_MLKEM_PRIV_SEED_SIZE);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    privKeyDerSz = MAX_MLKEM_PRIV_SEED_SIZE;
                    rc = FwGenerateMlkemKey(ps, privKeyDer,
                        &inPublic->publicArea.unique.mlkem);
                }
                break;
            }
#endif /* WOLFTPM_MLKEM */
            case TPM_ALG_KEYEDHASH: {
                TPMI_ALG_HASH hashAlg;
                TPMI_ALG_KEYEDHASH_SCHEME scheme =
                    inPublic->publicArea.parameters.keyedHashDetail
                        .scheme.scheme;
                int keySz;

                if (scheme == TPM_ALG_HMAC) {
                    hashAlg = inPublic->publicArea.parameters.keyedHashDetail
                                  .scheme.details.hmac.hashAlg;
                    keySz = TPM2_GetHashDigestSize(hashAlg);
                    if (keySz <= 0) {
                        rc = TPM_RC_HASH;
                    }
                }
                else {
                    keySz = TPM2_GetHashDigestSize(
                        inPublic->publicArea.nameAlg);
                    if (keySz <= 0) {
                        keySz = TPM_SHA256_DIGEST_SIZE;
                    }
                }

                if (rc == 0 && sensDataSize > 0) {
                #if MAX_SYM_DATA > FWTPM_MAX_PRIVKEY_DER
                    if (sensDataSize > (UINT16)FWTPM_MAX_PRIVKEY_DER) {
                        rc = TPM_RC_SIZE;
                    }
                #endif
                    if (rc == 0) {
                        rc = FwCheckCreateKeyedHashSize(
                            &inPublic->publicArea, sensDataSize);
                    }
                    if (rc == 0) {
                        XMEMCPY(privKeyDer, sensData, sensDataSize);
                        privKeyDerSz = (int)sensDataSize;
                    }
                }
                else if (rc == 0) {
                    ret = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                        (word32)keySz);
                    if (ret != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                    else {
                        privKeyDerSz = keySz;
                    }
                }
                break;
            }
            case TPM_ALG_SYMCIPHER: {
                int keyBits = (int)inPublic->publicArea.parameters
                    .symDetail.sym.keyBits.sym;
                int keySz = keyBits / 8;

                if (keySz <= 0 || keySz > 32) {
                    rc = TPM_RC_KEY_SIZE;
                }

                if (rc == 0 && sensDataSize > 0) {
                    if ((int)sensDataSize != keySz) {
                        rc = TPM_RC_KEY_SIZE;
                    }
                    if (rc == 0) {
                        XMEMCPY(privKeyDer, sensData, sensDataSize);
                        privKeyDerSz = (int)sensDataSize;
                    }
                }
                else if (rc == 0) {
                    ret = wc_RNG_GenerateBlock(&ctx->rng, privKeyDer,
                        (word32)keySz);
                    if (ret != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                    else {
                        privKeyDerSz = keySz;
                    }
                }
                break;
            }
            default:
                rc = TPM_RC_TYPE;
                break;
        }
    }

    if (rc == 0) {
        rc = FwCreateSeedValue(ctx, &inPublic->publicArea, privKeyDer,
            privKeyDerSz, &seedValue);
    }

    /* Wrap private key, bound to the child's Name */
    if (rc == 0) {
        TPM2B_NAME childName;
        rc = FwComputePublicName(&inPublic->publicArea, &childName);
        if (rc == 0) {
            rc = FwWrapPrivate(ctx, parent, &ctx->rng, &childName,
                inPublic->publicArea.type, &userAuth,
                privKeyDer, privKeyDerSz, &seedValue, outPrivate);
        }
    }

    /* Load into transient slot */
    if (rc == 0) {
        obj = FwAllocObject(ctx, &objHandle);
        if (obj == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }

    if (rc == 0) {
        XMEMCPY(&obj->pub, &inPublic->publicArea, sizeof(TPMT_PUBLIC));
        XMEMCPY(obj->privKey, privKeyDer, (size_t)privKeyDerSz);
        obj->privKeySize = privKeyDerSz;
        XMEMCPY(&obj->authValue, &userAuth, sizeof(TPM2B_AUTH));
        XMEMCPY(&obj->seedValue, &seedValue, sizeof(TPM2B_DIGEST));
        obj->hierarchy = parent->hierarchy;
        obj->ancestorStClear = FwObjectStClear(parent);

        rc = FwComputeObjectName(obj);
    }
    if (rc == 0) {
        rc = FwComputeQualifiedName(obj, parent, 0, 0,
            &obj->qualifiedName);
    }

    /* --- Build response --- */
    if (rc == 0) {
        /* objectHandle (before parameterSize) */
        TPM2_Packet_AppendU32(rsp, objHandle);

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

            /* outPrivate */
            TPM2_Packet_AppendU16(rsp, outPrivate->size);
            TPM2_Packet_AppendBytes(rsp, outPrivate->buffer, outPrivate->size);

            /* outPublic */
            outPub->size = 0;
            XMEMCPY(&outPub->publicArea, &inPublic->publicArea,
                sizeof(TPMT_PUBLIC));
            TPM2_Packet_AppendPublic(rsp, outPub);

            /* name */
            TPM2_Packet_AppendU16(rsp, obj->name.size);
            TPM2_Packet_AppendBytes(rsp, obj->name.name, obj->name.size);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    if (rc != 0 && obj != NULL) {
        FwFreeObject(obj);
    }

    TPM2_ForceZero(&userAuth, sizeof(userAuth));
    TPM2_ForceZero(sensData, FWTPM_SIZEOF_BUF(sensData, FWTPM_MAX_DATA_BUF));
    FWTPM_FREE_BUF(sensData);
    /* outPrivate is the wrapped (HMAC-protected) private blob, not raw key
     * material — XFREE alone is sufficient. */
    TPM2_ForceZero(&seedValue, sizeof(seedValue));
    TPM2_ForceZero(privKeyDer, FWTPM_MAX_PRIVKEY_DER);
    FWTPM_FREE_BUF(privKeyDer);
    FWTPM_FREE_VAR(inPublic);
    FWTPM_FREE_VAR(outPrivate);
    FWTPM_FREE_VAR(outPub);
    return rc;
}


#ifndef FWTPM_NO_ECDAA
/* --- TPM2_Commit (CC 0x018B) ---
 * signHandle | P1 | s2 | y2
 * Response: K | L | E | counter */
static TPM_RC FwCmd_Commit(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Object* obj = NULL;
    const byte* s2 = NULL;
    const byte* y2 = NULL;
    UINT16 s2Sz = 0, y2Sz = 0;
    UINT16 counter = 0;
    int paramSzPos;
    FWTPM_DECLARE_VAR(pts, FwCommitPoints);

    FWTPM_CALLOC_VAR(pts, FwCommitPoints);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        obj = FwFindObject(ctx, FwGetU32(cmd));
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }
    if (rc == 0) {
        TPM2_Packet_ParsePoint(cmd, &pts->P1);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (pts->P1.size !=
                4 + pts->P1.point.x.size + pts->P1.point.y.size) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        s2Sz = FwGetU16(cmd);
        s2 = cmd->buf + cmd->pos;
        if (s2Sz > sizeof(((TPM2B_SENSITIVE_DATA*)0)->buffer)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
        }
        else if (cmd->overflow || s2Sz > cmdSize - cmd->pos) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        cmd->pos += s2Sz;
        y2Sz = FwGetU16(cmd);
        y2 = cmd->buf + cmd->pos;
        if (y2Sz > MAX_ECC_KEY_BYTES) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
        else if (cmd->overflow || y2Sz > cmdSize - cmd->pos) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (y2Sz != cmdSize - cmd->pos) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        cmd->pos += y2Sz;
        if (obj->pub.type != TPM_ALG_ECC || obj->privKeySize == 0) {
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
        }
        else if (obj->pub.parameters.eccDetail.scheme.scheme !=
                TPM_ALG_ECDAA) {
            rc = TPM_RC_SCHEME | TPM_RC_H | TPM_RC_1;
        }
        else if ((s2Sz == 0) != (y2Sz == 0)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        rc = FwEccCommit(ctx, obj, pts, s2, s2Sz, y2, y2Sz, &counter);
    }
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendPoint(rsp, &pts->K);
        TPM2_Packet_AppendPoint(rsp, &pts->L);
        TPM2_Packet_AppendPoint(rsp, &pts->E);
        TPM2_Packet_AppendU16(rsp, counter);
        FwRspParamsEnd(rsp, paramSzPos);
    }
    FWTPM_FREE_VAR(pts);
    return rc;
}
#endif /* !FWTPM_NO_ECDAA */

/* --- TPM2_Sign (CC 0x015D) --- */
static TPM_RC FwCmd_Sign(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle = 0;
    TPM2B_DIGEST digest;
    UINT16 sigScheme = 0;
    UINT16 count = 0;
    UINT16 sigHashAlg = 0;
    UINT16 vdSz = 0;
    UINT16 ticketTag = 0;
    UINT32 ticketHier = 0;
    byte ticketDigest[TPM_MAX_DIGEST_SIZE];
    byte expectedHmac[TPM_MAX_DIGEST_SIZE];
    int expectedSz = 0;
    int ticketSupplied = 0;
    FWTPM_Object* obj = NULL;
    int paramSzPos = 0;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL)
            rc = TPM_RC_HANDLE;
    }
    /* Verify key has sign attribute */
    if (rc == 0) {
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_sign))
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
    }
    /* Part 3 Sec.20.5.1: keyHandle MUST NOT have x509sign SET on
     * TPM2_Sign; that attribute restricts the key to X.509-cert signing
     * via the dedicated commands. Reject with TPM_RC_ATTRIBUTES to match
     * the gate already present in FwCmd_SignDigest and
     * FwCmd_SignSequenceComplete. The attribute itself is v1.85-only. */
#ifdef WOLFTPM_V185
    if (rc == 0 && (obj->pub.objectAttributes & TPMA_OBJECT_x509sign)) {
        rc = TPM_RC_ATTRIBUTES;
    }
#endif

    /* Skip auth area */
    if (rc == 0 && cmdTag == TPM_ST_SESSIONS) {
        if (cmd->pos + 4 > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
        if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse digest */
    if (rc == 0) {
        XMEMSET(&digest, 0, sizeof(digest));
        if (cmd->pos + 2 > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        digest.size = FwGetU16(cmd);
        if (digest.size > sizeof(digest.buffer))
            rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        if (cmd->pos + digest.size > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, digest.buffer, digest.size);
    }

    /* Parse inScheme */
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        sigScheme = FwGetU16(cmd);
        sigHashAlg = TPM_ALG_NULL;
        if (sigScheme != TPM_ALG_NULL) {
            if (cmd->pos + 2 > cmdSize)
                rc = TPM_RC_COMMAND_SIZE;
            if (rc == 0)
                sigHashAlg = FwGetU16(cmd);
        }
        /* TPMS_SCHEME_ECDAA carries an additional UINT16 count after
         * hashAlg per Part 2 Sec. 11.2.1.5. */
        if (rc == 0 && sigScheme == TPM_ALG_ECDAA) {
            if (cmd->pos + 2 > cmdSize)
                rc = TPM_RC_COMMAND_SIZE;
            if (rc == 0)
                count = FwGetU16(cmd);
        }
    }

    /* Part 3 Sec.20.2: an inScheme has to agree with the scheme and hash
     * of a key that has them, and a key that has none needs an inScheme */
    if (rc == 0 && FwCheckSignScheme(obj, sigScheme, sigHashAlg) != 0) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }
    if (rc == 0) {
        /* A NULL inScheme takes the key's scheme */
        FwResolveSignScheme(obj, &sigScheme, &sigHashAlg);
    }
    /* Part 3 Sec.20.2.1: digest size MUST match the scheme hashAlg digest
     * size (matches FwCmd_SignDigest). */
    if (rc == 0 && sigHashAlg != TPM_ALG_NULL &&
            digest.size != (UINT16)TPM2_GetHashDigestSize(sigHashAlg)) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

    /* Parse validation ticket (TPMT_TK_HASHCHECK) */
    if (rc == 0) {
        if (cmd->pos + 8 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &ticketTag);
        TPM2_Packet_ParseU32(cmd, &ticketHier);
        vdSz = FwGetU16(cmd);
        if (ticketTag != TPM_ST_HASHCHECK) {
            rc = TPM_RC_TAG | TPM_RC_P | TPM_RC_3;
        }
        else if (vdSz > sizeof(ticketDigest)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
        else if (vdSz > 0) {
            if (cmd->pos + vdSz > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            else {
                TPM2_Packet_ParseBytes(cmd, ticketDigest, vdSz);
            }
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Validate TK_HASHCHECK ticket per TPM 2.0 Part 3 Section 18.7 / 12.4:
     *   - Restricted signing keys REQUIRE a valid ticket.
     *   - For any key, if a ticket is supplied, it must verify. */
    if (rc == 0) {
        ticketSupplied = (vdSz > 0);
        if ((obj->pub.objectAttributes & TPMA_OBJECT_restricted) &&
                !ticketSupplied) {
            rc = TPM_RC_TICKET | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0 && ticketSupplied) {
        int hmacRc;
        UINT16 sizeMismatch;
        word32 cmpLen;
        int diff;
        hmacRc = FwComputeTicketHmac(ctx, ticketHier, sigHashAlg,
            TPM_ST_HASHCHECK,
            digest.buffer, digest.size,
            NULL, 0,
            expectedHmac, &expectedSz);
        sizeMismatch = (vdSz != (UINT16)expectedSz);
        cmpLen = (vdSz < (UINT16)expectedSz) ?
            (word32)vdSz : (word32)expectedSz;
        diff = TPM2_ConstantCompare(ticketDigest, expectedHmac, cmpLen);
        if (hmacRc != 0 || (sizeMismatch | (UINT16)(diff != 0))) {
            rc = TPM_RC_TICKET | TPM_RC_P | TPM_RC_3;
        }
        TPM2_ForceZero(expectedHmac, sizeof(expectedHmac));
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: Sign(handle=0x%x, scheme=0x%x, hash=0x%x, "
            "digestSz=%d)\n", keyHandle, sigScheme, sigHashAlg, digest.size);
    }
#endif

    if (rc == 0) {
        /* parameterSize */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        rc = FwSignDigestAndAppend(ctx, obj, sigScheme, sigHashAlg, count,
            digest.buffer, digest.size, rsp);
        if (rc == TPM_RC_VALUE && sigScheme != TPM_ALG_ECDAA) {
            rc |= TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0) {
        FwRspParamsEnd(rsp, paramSzPos);
    }
    return rc;
}


static TPM_RC FwCmd_VerifySignature(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle = 0;
    TPM2B_DIGEST digest;
    FWTPM_DECLARE_VAR(sig, TPMT_SIGNATURE);
    FWTPM_Object* obj = NULL;
    int paramSzPos = 0;

    FWTPM_ALLOC_VAR(sig, TPMT_SIGNATURE);
    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL)
            rc = TPM_RC_HANDLE;
    }

    /* Skip auth area */
    if (rc == 0 && cmdTag == TPM_ST_SESSIONS) {
        if (cmd->pos + 4 > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
        if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse digest */
    if (rc == 0) {
        XMEMSET(&digest, 0, sizeof(digest));
        if (cmd->pos + 2 > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        digest.size = FwGetU16(cmd);
        if (digest.size > sizeof(digest.buffer))
            rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, digest.buffer, digest.size);
    }

    /* Parse signature */
    if (rc == 0) {
        XMEMSET(sig, 0, sizeof(*sig));
        TPM2_Packet_ParseSignature(cmd, sig);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: VerifySignature(handle=0x%x, sigAlg=0x%x)\n",
            keyHandle, sig->sigAlg);
    }
#endif

    if (rc == 0) {
        /* parameterSize */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        if ((obj->pub.objectAttributes & TPMA_OBJECT_sign) == 0) {
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
        }
        else if (obj->pub.type == TPM_ALG_KEYEDHASH &&
                sig->sigAlg != TPM_ALG_HMAC) {
            rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
        }
        else {
            rc = FwRcAddIndex(FwVerifySignatureCore(obj, digest.buffer,
                digest.size, sig), TPM_RC_P | TPM_RC_2);
        }
    }

    if (rc == 0) {
        /* TPMT_TK_VERIFIED per Part 2 Sec.10.6.5 — hierarchy is the key's
         * actual hierarchy, captured at object load/create time. */
        UINT32 ticketHier = obj->hierarchy;
        byte ticketData[TPM_MAX_DIGEST_SIZE + sizeof(TPM2B_NAME)];
        int ticketDataSz = 0;

        /* A key without a Name gets a NULL Ticket (Part 3 Sec.20.1.1) */
        if (obj->pub.nameAlg == TPM_ALG_NULL) {
            ticketHier = TPM_RH_NULL;
        }
        if (obj->name.size == 0) {
            FwComputeObjectName(obj);
        }
        XMEMCPY(ticketData, digest.buffer, digest.size);
        ticketDataSz = digest.size;
        XMEMCPY(ticketData + ticketDataSz, obj->name.name, obj->name.size);
        ticketDataSz += obj->name.size;

        rc = FwAppendTicket(ctx, rsp, TPM_ST_VERIFIED,
            ticketHier, CONTEXT_INTEGRITY_HASH_ALG, ticketData, ticketDataSz,
            NULL, 0);

        if (rc == 0) {
            FwRspParamsEnd(rsp, paramSzPos);
        }
    }
    FWTPM_FREE_VAR(sig);
    return rc;
}

#ifndef NO_RSA
/* Read the inScheme and label of TPM2_RSA_Encrypt or TPM2_RSA_Decrypt and pick
 * the padding (Part 3 Table 42). label holds sizeof(TPMT_HA) bytes. */
static TPM_RC FwParseRsaPadding(TPM2_Packet* cmd, const TPMT_PUBLIC* pub,
    UINT16* scheme, UINT16* hashAlg, byte* label, word32* labelSz)
{
    const TPMT_RSA_SCHEME* keyScheme = &pub->parameters.rsaDetail.scheme;
    TPM_RC rc;

    *hashAlg = TPM_ALG_NULL;
    *labelSz = 0;
    *scheme = FwGetU16(cmd);
    if (*scheme == TPM_ALG_OAEP) {
        *hashAlg = FwGetU16(cmd);
    }
    rc = FwParamRead(cmd, TPM_RC_2);
    if (rc == 0 && *scheme == TPM_ALG_OAEP) {
        rc = FwRcAddIndex(FwTestHashAlg(*hashAlg), TPM_RC_P | TPM_RC_2);
    }
    else if (rc == 0 && *scheme != TPM_ALG_NULL && *scheme != TPM_ALG_RSAES) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
    }
    if (rc == 0) {
        *labelSz = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_3);
    }
    if (rc == 0 && *labelSz > sizeof(TPMT_HA)) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, label, (int)*labelSz);
        rc = FwParamLast(cmd, TPM_RC_3);
    }
    if (rc == 0 && *labelSz > 0 && label[*labelSz - 1] != 0) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
    }

    /* A key with a scheme takes no other scheme or hash */
    if (rc == 0 && keyScheme->scheme != TPM_ALG_NULL) {
        if (*scheme == TPM_ALG_NULL) {
            *scheme = keyScheme->scheme;
            if (*scheme == TPM_ALG_OAEP) {
                *hashAlg = keyScheme->details.anySig.hashAlg;
            }
        }
        else if (*scheme != keyScheme->scheme || (*scheme == TPM_ALG_OAEP &&
                *hashAlg != keyScheme->details.anySig.hashAlg)) {
            rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
        }
    }
    if (rc == 0 && ((*scheme != TPM_ALG_NULL && *scheme != TPM_ALG_RSAES &&
            *scheme != TPM_ALG_OAEP) || (*scheme == TPM_ALG_OAEP &&
            FwGetMgfType(*hashAlg) == WC_MGF1NONE))) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }
#ifndef WC_RSA_NO_PADDING
    if (rc == 0 && *scheme == TPM_ALG_NULL) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }
#endif
    return rc;
}

/* TPM_RC_SIZE unless value is as long as the modulus and less than it */
static TPM_RC FwCheckRsaRange(const TPM2B_PUBLIC_KEY_RSA* value,
    const TPM2B_PUBLIC_KEY_RSA* modulus)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    if (value->size != modulus->size ||
            XMEMCMP(value->buffer, modulus->buffer, modulus->size) >= 0) {
        rc = TPM_RC_SIZE;
    }
    return rc;
}

/* The message size limits of Part 3 Table 43. A message without padding is an
 * integer, so it is extended to the size of the modulus. */
static TPM_RC FwPrepareRsaMessage(TPM2B_PUBLIC_KEY_RSA* message,
    const TPM2B_PUBLIC_KEY_RSA* modulus, UINT16 scheme, UINT16 hashAlg)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int maxSz = (int)modulus->size - 11;
    int padSz = (int)modulus->size - (int)message->size;

    if (scheme == TPM_ALG_NULL) {
        if (padSz > 0) {
            XMEMMOVE(message->buffer + padSz, message->buffer, message->size);
            XMEMSET(message->buffer, 0, padSz);
            message->size = modulus->size;
        }
        rc = FwCheckRsaRange(message, modulus);
    }
    else {
        if (scheme == TPM_ALG_OAEP) {
            maxSz = (int)modulus->size -
                2 * TPM2_GetHashDigestSize(hashAlg) - 2;
        }
        /* wolfCrypt has no padding of an empty message */
        if (message->size == 0 || (int)message->size > maxSz) {
            rc = TPM_RC_VALUE;
        }
    }
    return rc;
}

/* The response code for a wolfCrypt RSA result. The padding errors are not
 * told apart. */
static TPM_RC FwRsaResultRc(int ret)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    if (ret == RSA_PAD_E || ret == BAD_PADDING_E || ret == RSA_BUFFER_E ||
            ret == RSA_OUT_OF_RANGE_E) {
        rc = TPM_RC_VALUE;
    }
    else if (ret < 0) {
        rc = TPM_RC_FAILURE;
    }
    return rc;
}

/* --- TPM2_RSA_Encrypt (CC 0x0174) --- */
static TPM_RC FwCmd_RSA_Encrypt(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_DECLARE_VAR(message, TPM2B_PUBLIC_KEY_RSA);
    UINT16 encScheme, encHashAlg;
    byte label[sizeof(TPMT_HA)];
    word32 oaepLabelSz = 0;
    FWTPM_Object* obj = NULL;
    FWTPM_DECLARE_VAR(rsaKey, RsaKey);
    int rsaKeyInit = 0;
    FWTPM_DECLARE_BUF(outBuf, FWTPM_MAX_PUB_BUF);
    int outSz = 0;
    int paramSzPos;

    FWTPM_ALLOC_VAR(rsaKey, RsaKey);
    FWTPM_CALLOC_VAR(message, TPM2B_PUBLIC_KEY_RSA);
    FWTPM_ALLOC_BUF(outBuf, FWTPM_MAX_PUB_BUF);
    XMEMSET(label, 0, sizeof(label));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        if (obj->pub.type != TPM_ALG_RSA) {
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
        }
    }
    /* Verify key has decrypt attribute (encrypt uses public portion) */
    if (rc == 0) {
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_decrypt))
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse message */
    if (rc == 0) {
        message->size = FwGetU16(cmd);
        if (message->size > sizeof(message->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + message->size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, message->buffer, message->size);

        rc = FwParseRsaPadding(cmd, &obj->pub, &encScheme, &encHashAlg,
            label, &oaepLabelSz);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: RSA_Encrypt(handle=0x%x, scheme=0x%x, msgSz=%d)\n",
            keyHandle, encScheme, message->size);
    #endif
    }

    if (rc == 0) {
        rc = FwPrepareRsaMessage(message, &obj->pub.unique.rsa, encScheme,
            encHashAlg);
    }

    /* Import key (can use private or public) */
    if (rc == 0) {
        rc = FwImportRsaKey(obj, rsaKey);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            rsaKeyInit = 1;
        }
    }

    if (rc == 0) {
        if (encScheme == TPM_ALG_OAEP) {
            int wcHashType = FwGetRsaHashOid(encHashAlg);

            outSz = wc_RsaPublicEncrypt_ex(message->buffer, message->size,
                outBuf, (word32)FWTPM_MAX_PUB_BUF, rsaKey, &ctx->rng,
                WC_RSA_OAEP_PAD, (enum wc_HashType)wcHashType,
                FwGetMgfType(encHashAlg), label, oaepLabelSz);
        }
        else if (encScheme == TPM_ALG_NULL) {
            /* Raw RSA (no padding) */
        #ifdef WC_RSA_NO_PADDING
            outSz = wc_RsaPublicEncrypt_ex(message->buffer, message->size,
                outBuf, (word32)FWTPM_MAX_PUB_BUF, rsaKey, &ctx->rng,
                WC_RSA_NO_PAD, WC_HASH_TYPE_NONE, 0, NULL, 0);
        #endif
        }
        else {
            /* RSAES PKCS1 v1.5 */
            outSz = wc_RsaPublicEncrypt(message->buffer, message->size,
                outBuf, (word32)FWTPM_MAX_PUB_BUF, rsaKey, &ctx->rng);
        }
        rc = FwRsaResultRc(outSz);
    }

    if (rc == 0) {
        /* parameterSize */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        TPM2_Packet_AppendU16(rsp, (UINT16)outSz);
        TPM2_Packet_AppendBytes(rsp, outBuf, outSz);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    if (rsaKeyInit) {
        wc_FreeRsaKey(rsaKey);
    }
    FWTPM_FREE_VAR(rsaKey);
    FWTPM_FREE_VAR(message);
    TPM2_ForceZero(outBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_FREE_BUF(outBuf);
    return rc;
}

/* --- TPM2_RSA_Decrypt (CC 0x0159) --- */
static TPM_RC FwCmd_RSA_Decrypt(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_DECLARE_VAR(cipherText, TPM2B_PUBLIC_KEY_RSA);
    UINT16 decScheme, decHashAlg;
    byte label[sizeof(TPMT_HA)];
    word32 oaepLabelSz = 0;
    FWTPM_Object* obj = NULL;
    FWTPM_DECLARE_VAR(rsaKey, RsaKey);
    int rsaKeyInit = 0;
    FWTPM_DECLARE_BUF(outBuf, FWTPM_MAX_PUB_BUF);
    int outSz = 0;
    int paramSzPos;

    FWTPM_ALLOC_VAR(rsaKey, RsaKey);
    FWTPM_CALLOC_VAR(cipherText, TPM2B_PUBLIC_KEY_RSA);
    FWTPM_ALLOC_BUF(outBuf, FWTPM_MAX_PUB_BUF);
    XMEMSET(label, 0, sizeof(label));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        if (obj->pub.type != TPM_ALG_RSA) {
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
        }
    }
    /* Verify key has decrypt attribute */
    if (rc == 0) {
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_decrypt))
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
    }
    /* Storage keys must not act as a raw decryption oracle (Part 3 Sec.14.3) */
    if (rc == 0) {
        if ((obj->pub.objectAttributes & TPMA_OBJECT_restricted) != 0)
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0) {
        if (obj->privKeySize == 0) {
            rc = TPM_RC_KEY; /* need private key */
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse cipherText */
    if (rc == 0) {
        cipherText->size = FwGetU16(cmd);
        if (cipherText->size > sizeof(cipherText->buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, cipherText->buffer, cipherText->size);

        rc = FwParseRsaPadding(cmd, &obj->pub, &decScheme, &decHashAlg,
            label, &oaepLabelSz);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: RSA_Decrypt(handle=0x%x, scheme=0x%x, ctSz=%d)\n",
            keyHandle, decScheme, cipherText->size);
    #endif
    }

    if (rc == 0) {
        rc = FwCheckRsaRange(cipherText, &obj->pub.unique.rsa);
    }
    if (rc == 0) {
        rc = FwImportRsaKeyFromDer(obj, rsaKey);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            rsaKeyInit = 1;
            wc_RsaSetRNG(rsaKey, &ctx->rng);
        }
    }

    if (rc == 0) {
        if (decScheme == TPM_ALG_OAEP) {
            int wcHashType = FwGetRsaHashOid(decHashAlg);

            outSz = wc_RsaPrivateDecrypt_ex(cipherText->buffer,
                cipherText->size, outBuf, (word32)FWTPM_MAX_PUB_BUF, rsaKey,
                WC_RSA_OAEP_PAD, (enum wc_HashType)wcHashType,
                FwGetMgfType(decHashAlg), label, oaepLabelSz);
        }
        else if (decScheme == TPM_ALG_NULL) {
            /* Raw RSA (no padding) */
        #ifdef WC_RSA_NO_PADDING
            outSz = wc_RsaPrivateDecrypt_ex(cipherText->buffer, cipherText->size,
                outBuf, (word32)FWTPM_MAX_PUB_BUF, rsaKey,
                WC_RSA_NO_PAD, WC_HASH_TYPE_NONE, 0, NULL, 0);
        #endif
        }
        else {
            /* RSAES PKCS1 v1.5 */
            outSz = wc_RsaPrivateDecrypt(cipherText->buffer, cipherText->size,
                outBuf, (word32)FWTPM_MAX_PUB_BUF, rsaKey);
        }
        rc = FwRsaResultRc(outSz);
    }

    if (rc == 0) {
        /* parameterSize */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        TPM2_Packet_AppendU16(rsp, (UINT16)outSz);
        TPM2_Packet_AppendBytes(rsp, outBuf, outSz);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    if (rsaKeyInit) {
        wc_FreeRsaKey(rsaKey);
    }
    FWTPM_FREE_VAR(rsaKey);
    FWTPM_FREE_VAR(cipherText);
    TPM2_ForceZero(outBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_FREE_BUF(outBuf);
    return rc;
}
#endif /* !NO_RSA */

/* ================================================================== */
/* Hash, HMAC, HashSequence, ECDH                                     */
/* ================================================================== */

#ifndef FWTPM_NO_HASH_CMDS
/* Data that could be a TPM-generated structure gets only a NULL HASHCHECK
 * ticket, or a restricted key would sign it (Part 3 Sec.15.4, 17.6). */
static int FwTicketIsSafe(const byte* buf, UINT16 bufSz)
{
    return bufSz >= 4 && FwLoadU32BE(buf) != TPM_GENERATED_VALUE;
}

/* --- TPM2_Hash (CC 0x017D) --- */
static TPM_RC FwCmd_Hash(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 dataSize = 0;
    TPMI_ALG_HASH hashAlg;
    UINT32 hierarchy;
    const byte* dataBuf = NULL;
    byte digest[TPM_MAX_DIGEST_SIZE];
    int digestSz = 0;
    enum wc_HashType wcHash;
    int paramSzPos;
    int trc;

    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }
    if (rc == 0 && cmdSize - cmd->pos < 2) {
        rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_1;
    }

    /* Unmarshal data, hashAlg and hierarchy in parameter order so each
     * failure identifies its own field, matching reference TPM diagnostics. */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &dataSize);
        if (dataSize > FWTPM_MAX_INPUT_BUFFER) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else if (cmdSize - cmd->pos < dataSize) {
            rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        dataBuf = cmd->buf + cmd->pos;
        cmd->pos += dataSize;
        if (cmdSize - cmd->pos < 2) {
            rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_2;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, (UINT16*)&hashAlg);
        wcHash = FwGetWcHashType(hashAlg);
        digestSz = wc_HashGetDigestSize(wcHash);
        if (digestSz <= 0) {
            rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_2;
        }
        else if (cmdSize - cmd->pos < 4) {
            rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &hierarchy);
        if (hierarchy != TPM_RH_OWNER && hierarchy != TPM_RH_ENDORSEMENT &&
                hierarchy != TPM_RH_PLATFORM && hierarchy != TPM_RH_NULL) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
        }
    }

    if (rc == 0) {
        rc = wc_Hash(wcHash, dataBuf, dataSize, digest, digestSz);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc == 0 && dataSize >= 4 && !FwTicketIsSafe(dataBuf, dataSize)) {
        hierarchy = TPM_RH_NULL;
    }

    if (rc == 0) {
        /* Build response */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* outHash (TPM2B_DIGEST) */
        TPM2_Packet_AppendU16(rsp, (UINT16)digestSz);
        TPM2_Packet_AppendBytes(rsp, digest, digestSz);

        /* validation (TPMT_TK_HASHCHECK) */
        trc = FwAppendTicket(ctx, rsp, TPM_ST_HASHCHECK,
            hierarchy, hashAlg, digest, digestSz, NULL, 0);
        if (trc != 0) rc = TPM_RC_FAILURE;

        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(digest, sizeof(digest));
    return rc;
}

/* --- TPM2_HMAC (CC 0x0155) --- */
static TPM_RC FwCmd_HMAC(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    UINT16 dataSize = 0;
    TPMI_ALG_HASH hashAlg = TPM_ALG_NULL;
    const byte* dataBuf = NULL;
    byte digest[TPM_MAX_DIGEST_SIZE];
    int digestSz = 0;
    FWTPM_Object* obj;
    FWTPM_DECLARE_VAR(hmac, Hmac);
    int hmacInit = 0;
    int wcHashType = WC_HASH_TYPE_NONE;
    int paramSzPos;
    enum wc_HashType ht;

    FWTPM_CALLOC_VAR(hmac, Hmac);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse handle */
    if (rc == 0) {
        keyHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    /* Verify key has sign attribute for HMAC */
    if (rc == 0) {
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_sign))
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0 && obj->pub.type != TPM_ALG_KEYEDHASH) {
        rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0 &&
            (obj->pub.objectAttributes & TPMA_OBJECT_restricted)) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse data (TPM2B_MAX_BUFFER) */
    if (rc == 0) {
        dataSize = FwGetU16(cmd);
        if (dataSize > FWTPM_MAX_INPUT_BUFFER) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && cmd->pos + dataSize > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        dataBuf = cmd->buf + cmd->pos;
        cmd->pos += dataSize;

        /* Parse hashAlg */
        TPM2_Packet_ParseU16(cmd, (UINT16*)&hashAlg);

        /* If the key binds an HMAC scheme, a NULL wire hash uses it and a
         * non-NULL wire hash must match it (Part 3 Sec.15.5). */
        if (obj->pub.parameters.keyedHashDetail.scheme.scheme != TPM_ALG_NULL &&
                obj->pub.parameters.keyedHashDetail.scheme.scheme !=
                    TPM_ALG_HMAC) {
            rc = TPM_RC_TYPE;
        }
        else if (obj->pub.parameters.keyedHashDetail.scheme.scheme
                == TPM_ALG_HMAC) {
            if (hashAlg == TPM_ALG_NULL) {
                hashAlg = obj->pub.parameters.keyedHashDetail.scheme
                    .details.hmac.hashAlg;
            }
            else if (hashAlg != obj->pub.parameters.keyedHashDetail.scheme
                    .details.hmac.hashAlg) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
            }
        }
        else if (hashAlg == TPM_ALG_NULL) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }

        if (rc == 0) {
            ht = FwGetWcHashType(hashAlg);
            wcHashType = (int)ht;
            if (wcHashType == WC_HASH_TYPE_NONE) {
                rc = TPM_RC_HASH;
            }
        }
    }

    if (rc == 0) {
        digestSz = TPM2_GetHashDigestSize(hashAlg);
        if (digestSz <= 0) {
            rc = TPM_RC_HASH;
        }
    }

    /* For KEYEDHASH objects the HMAC key is in privKey. */
    if (rc == 0) {
        rc = wc_HmacInit(hmac, NULL, INVALID_DEVID);
        if (rc == 0) {
            hmacInit = 1;
        }
    }
    if (rc == 0) {
        rc = WOLFTPM_HMAC_SETKEY(hmac, wcHashType,
            obj->privKey, (word32)obj->privKeySize);
    }
    if (rc == 0) {
        rc = WOLFTPM_HMAC_UPDATE(hmac, dataBuf, dataSize);
    }
    if (rc == 0) {
        rc = WOLFTPM_HMAC_FINAL(hmac, digest);
    }
    /* a wolfCrypt error, which is negative */
    if ((int)rc < 0) {
        rc = TPM_RC_FAILURE;
    }

    if (rc == 0) {
        /* Build response */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* outHMAC (TPM2B_DIGEST) */
        TPM2_Packet_AppendU16(rsp, (UINT16)digestSz);
        TPM2_Packet_AppendBytes(rsp, digest, digestSz);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    if (hmacInit) {
        wc_HmacFree(hmac);
    }
    TPM2_ForceZero(digest, sizeof(digest));
    FWTPM_FREE_VAR(hmac);
    return rc;
}

/* --- Hash Sequence helpers --- */
static FWTPM_HashSeq* FwAllocHashSeq(FWTPM_CTX* ctx, TPM_HANDLE* handle)
{
    int i;
    for (i = 0; i < FWTPM_MAX_HASH_SEQ; i++) {
        if (!ctx->hashSeq[i].used) {
            XMEMSET(&ctx->hashSeq[i], 0, sizeof(ctx->hashSeq[i]));
            ctx->hashSeq[i].used = 1;
            ctx->hashSeq[i].clientId = ctx->clientId;
            ctx->hashSeq[i].handle = TRANSIENT_FIRST +
                FWTPM_MAX_OBJECTS + (TPM_HANDLE)i;
            *handle = ctx->hashSeq[i].handle;
            return &ctx->hashSeq[i];
        }
    }
    return NULL;
}

static FWTPM_HashSeq* FwFindHashSeq(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    int i;
    for (i = 0; i < FWTPM_MAX_HASH_SEQ; i++) {
        if (ctx->hashSeq[i].used && ctx->hashSeq[i].handle == handle) {
            return &ctx->hashSeq[i];
        }
    }
    return NULL;
}

static void FwFreeHashSeq(FWTPM_HashSeq* seq)
{
    int bank;

    if (seq->isHmac) {
        wc_HmacFree(&seq->ctx.hmac);
    }
    else if (seq->hashAlg == TPM_ALG_NULL) {
        for (bank = 0; bank < FWTPM_PCR_BANKS; bank++) {
            if ((seq->eventBankMask & (1u << bank)) != 0u) {
                wc_HashFree(&seq->ctx.eventHash[bank],
                    FwGetWcHashType(FwGetPcrBankAlg(bank)));
            }
        }
    }
    else {
        wc_HashFree(&seq->ctx.hash, FwGetWcHashType(seq->hashAlg));
    }
    TPM2_ForceZero(seq, sizeof(*seq));
}

/* --- TPM2_HMAC_Start (CC 0x015B) --- */
/* Starts an HMAC sequence using a loaded KEYEDHASH key. */
static TPM_RC FwCmd_HMAC_Start(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    TPM2B_AUTH auth;
    TPMI_ALG_HASH hashAlg;
    FWTPM_Object* obj;
    FWTPM_HashSeq* seq = NULL;
    TPM_HANDLE seqHandle = 0;
    enum wc_HashType wcHashType;

    (void)cmdSize;

    /* Parse keyHandle */
    keyHandle = FwGetU32(cmd);

    /* Find loaded KEYEDHASH object */
    obj = FwFindObject(ctx, keyHandle);
    if (obj == NULL) {
        rc = TPM_RC_HANDLE;
    }
    if (rc == 0 && obj->pub.type != TPM_ALG_KEYEDHASH) {
        rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
    }
    /* Verify key has sign attribute for HMAC */
    if (rc == 0) {
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_sign))
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0 &&
            (obj->pub.objectAttributes & TPMA_OBJECT_restricted)) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse auth (TPM2B_AUTH) - auth for the sequence itself */
    if (rc == 0) {
        XMEMSET(&auth, 0, sizeof(auth));
        auth.size = FwGetU16(cmd);
        if (auth.size > sizeof(auth.buffer)) {
            rc = TPM_RC_SIZE;
        }
        if (rc == 0 && auth.size > 0) {
            TPM2_Packet_ParseBytes(cmd, auth.buffer, auth.size);
        }
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* authValue must not exceed the keyedhash object nameAlg digest size */
    if (rc == 0 && obj != NULL) {
        int digestSz = TPM2_GetHashDigestSize(obj->pub.nameAlg);
        if (digestSz > 0 && (int)auth.size > digestSz) {
            rc = TPM_RC_SIZE;
        }
    }

    /* Parse hashAlg */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, (UINT16*)&hashAlg);
        rc = FwParamLast(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        if (obj->pub.parameters.keyedHashDetail.scheme.scheme != TPM_ALG_NULL &&
                obj->pub.parameters.keyedHashDetail.scheme.scheme !=
                    TPM_ALG_HMAC) {
            rc = TPM_RC_TYPE;
        }
        else if (obj->pub.parameters.keyedHashDetail.scheme.scheme
                == TPM_ALG_HMAC) {
            if (hashAlg == TPM_ALG_NULL) {
                hashAlg = obj->pub.parameters.keyedHashDetail.scheme
                    .details.hmac.hashAlg;
            }
            else if (hashAlg != obj->pub.parameters.keyedHashDetail.scheme
                    .details.hmac.hashAlg) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
            }
        }
        else if (hashAlg == TPM_ALG_NULL) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }

        if (rc == 0) {
            wcHashType = FwGetWcHashType(hashAlg);
            if (wcHashType == WC_HASH_TYPE_NONE) {
                rc = TPM_RC_HASH;
            }
        }
    }

    if (rc == 0) {
        seq = FwAllocHashSeq(ctx, &seqHandle);
        if (seq == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }

    if (rc == 0) {
        seq->hashAlg = hashAlg;
        seq->isHmac = 1;
        XMEMCPY(&seq->authValue, &auth, sizeof(TPM2B_AUTH));

        if (obj->privKeySize < 0 || obj->privKeySize > MAX_SYM_DATA) {
            rc = TPM_RC_SIZE;
        }
        else {
            seq->hmacKeySz = (UINT16)obj->privKeySize;
            XMEMCPY(seq->hmacKey, obj->privKey,
                (size_t)obj->privKeySize);
        }

        /* Initialize HMAC with the KEYEDHASH key material */
        if (rc == 0) {
            rc = wc_HmacInit(&seq->ctx.hmac, NULL, INVALID_DEVID);
            if (rc == 0) {
                rc = WOLFTPM_HMAC_SETKEY(&seq->ctx.hmac, wcHashType,
                    seq->hmacKey, seq->hmacKeySz);
            }
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: HMAC_Start(key=0x%x, hashAlg=0x%x) -> seqHandle=0x%x\n",
            keyHandle, hashAlg, seqHandle);
    #endif

        /* Response: sequenceHandle (output handle) */
        TPM2_Packet_AppendU32(rsp, seqHandle);

        FwRspNoParams(rsp, cmdTag);
    }

    if (rc != 0 && seq != NULL) {
        FwFreeHashSeq(seq);
    }

    return rc;
}

/* --- TPM2_HashSequenceStart (CC 0x0186) --- */
static TPM_RC FwCmd_HashSequenceStart(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 authSize;
    TPM2B_AUTH auth;
    TPMI_ALG_HASH hashAlg;
    FWTPM_HashSeq* seq = NULL;
    TPM_HANDLE seqHandle = 0;
    enum wc_HashType wcHash = WC_HASH_TYPE_NONE;
    UINT8 eventBanks = 0;
    int bank;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse auth (TPM2B_AUTH) */
    XMEMSET(&auth, 0, sizeof(auth));
    if (rc == 0) {
        authSize = FwGetU16(cmd);
        if (authSize > sizeof(auth.buffer)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        auth.size = authSize;
        if (authSize > 0) {
            TPM2_Packet_ParseBytes(cmd, auth.buffer, authSize);
        }
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        /* Parse hashAlg */
        TPM2_Packet_ParseU16(cmd, (UINT16*)&hashAlg);
        rc = FwParamLast(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        if (hashAlg == TPM_ALG_NULL) {
            eventBanks = (UINT8)((1u << FWTPM_PCR_BANKS) - 1u);
        }
        else {
            wcHash = FwGetWcHashType(hashAlg);
            if (wcHash == WC_HASH_TYPE_NONE) {
                rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_2;
            }
        }
    }

    if (rc == 0) {
        seq = FwAllocHashSeq(ctx, &seqHandle);
        if (seq == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }

    if (rc == 0) {
        seq->hashAlg = hashAlg;
        seq->isHmac = 0;
        XMEMCPY(&seq->authValue, &auth, sizeof(TPM2B_AUTH));

        if (hashAlg == TPM_ALG_NULL) {
            for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
                if ((eventBanks & (1u << bank)) != 0u) {
                    wcHash = FwGetWcHashType(FwGetPcrBankAlg(bank));
                    rc = wc_HashInit(&seq->ctx.eventHash[bank], wcHash);
                    if (rc == 0) {
                        seq->eventBankMask |= (UINT8)(1u << bank);
                    }
                }
            }
        }
        else {
            rc = wc_HashInit(&seq->ctx.hash, wcHash);
        }
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc == 0) {
        /* Response: sequenceHandle */
        TPM2_Packet_AppendU32(rsp, seqHandle);

        FwRspNoParams(rsp, cmdTag);
    }

    if (rc != 0 && seq != NULL) {
        FwFreeHashSeq(seq);
    }

    return rc;
}
#endif /* !FWTPM_NO_HASH_CMDS */

/* SequenceUpdate is shared with the MLDSA sign/verify sequences - keep it
 * whenever MLDSA is built, even if the hash commands are gated.
 * SequenceComplete is NOT shared: MLDSA sequences finalize through
 * SignSequenceComplete / VerifySequenceComplete, so it stays under
 * FWTPM_NO_HASH_CMDS alone. */
#if !defined(FWTPM_NO_HASH_CMDS) || defined(WOLFTPM_MLDSA)
/* --- TPM2_SequenceUpdate (CC 0x015C) --- */
static TPM_RC FwCmd_SequenceUpdate(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 seqHandle;
    UINT16 dataSize = 0;
    const byte* dataBuf = NULL;
#ifndef FWTPM_NO_HASH_CMDS
    FWTPM_HashSeq* seq;
    FWTPM_DECLARE_VAR(eventCopies, FWTPM_EventHashCopies);
    UINT8 eventCopyMask = 0;
    int bank;
#endif
#ifdef WOLFTPM_MLDSA
    FWTPM_SignSeq* signSeq = NULL;
#endif

#ifndef FWTPM_NO_HASH_CMDS
    FWTPM_CALLOC_VAR(eventCopies, FWTPM_EventHashCopies);
#endif

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        seqHandle = FwGetU32(cmd);

#ifndef FWTPM_NO_HASH_CMDS
        seq = FwFindHashSeq(ctx, seqHandle);
#endif
#ifdef WOLFTPM_MLDSA
        /* Not a hash sequence - check sign/verify sequence slots. Per Part 3
         * Sec.20.6.1, TPM_RC_ONE_SHOT_SIGNATURE is a Sign SequenceComplete-time
         * RC ("sequenceHandle references a non-empty sequence"), not an
         * Update-time RC. We accept the Update bytes here (accumulator below
         * holds them) and let SignSequenceComplete fail with the spec-mandated
         * RC if the key is one-shot and any bytes accumulated. */
    #ifndef FWTPM_NO_HASH_CMDS
        if (seq == NULL)
    #endif
            signSeq = FwFindSignSeq(ctx, seqHandle);
        if (signSeq == NULL
    #ifndef FWTPM_NO_HASH_CMDS
                && seq == NULL
    #endif
                ) {
            rc = TPM_RC_MODE | TPM_RC_H | TPM_RC_1;
        }
#else
        if (seq == NULL) {
            rc = TPM_RC_MODE | TPM_RC_H | TPM_RC_1;
        }
#endif
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse buffer (TPM2B_MAX_BUFFER) */
    if (rc == 0) {
        dataSize = FwGetU16(cmd);
        if (dataSize > FWTPM_MAX_INPUT_BUFFER) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0 && cmd->pos + dataSize > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && cmd->pos + dataSize != cmdSize) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        dataBuf = cmd->buf + cmd->pos;
        cmd->pos += dataSize;

#ifdef WOLFTPM_MLDSA
        if (signSeq != NULL) {
            /* Capture leading bytes for the restricted-key
             * TPM_GENERATED_VALUE check (Part 3 Sec.20.6.1). For Hash-ML-DSA
             * the bytes are otherwise consumed by the hash accumulator. */
            if (rc == 0 && signSeq->firstBytesSz < sizeof(signSeq->firstBytes)
                    && dataSize > 0) {
                UINT32 take = (UINT32)sizeof(signSeq->firstBytes)
                                  - signSeq->firstBytesSz;
                if (take > dataSize) take = dataSize;
                XMEMCPY(signSeq->firstBytes + signSeq->firstBytesSz,
                    dataBuf, take);
                signSeq->firstBytesSz += take;
            }
            /* Pure/Hash-ML-DSA, RSA and ECC stream into a hash accumulator.
             * KEYEDHASH streams into hmacCtx. */
            if (signSeq->sigScheme == TPM_ALG_MLDSA ||
                    signSeq->sigScheme == TPM_ALG_HASH_MLDSA ||
                    signSeq->sigScheme == TPM_ALG_RSA ||
                    signSeq->sigScheme == TPM_ALG_ECC) {
                if (!signSeq->hashCtxInit) {
                    rc = TPM_RC_FAILURE;
                }
                else {
                    rc = wc_HashUpdate(&signSeq->hashCtx,
                        FwGetSignSeqHashType(signSeq->hashAlg),
                        dataBuf, dataSize);
                    if (rc != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
            }
            else if (signSeq->sigScheme == TPM_ALG_KEYEDHASH) {
                if (!signSeq->hmacCtxInit) {
                    rc = TPM_RC_FAILURE;
                }
                else if (dataSize > 0) {
                    if (WOLFTPM_HMAC_UPDATE(&signSeq->hmacCtx,
                            dataBuf, dataSize) != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
            }
            /* MESSAGE_VERIFIED authenticates the raw message, not the
             * scheme's internal digest. Keep its HMAC streaming so verify
             * sequences remain unbounded by FWTPM_MAX_INPUT_BUFFER. */
            if (rc == 0 && signSeq->isVerifySeq &&
                    signSeq->ticketHmacCtxInit && dataSize > 0) {
                if (wc_HmacUpdate(&signSeq->ticketHmacCtx,
                        dataBuf, dataSize) != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
        }
    #ifndef FWTPM_NO_HASH_CMDS
        else
    #endif
#endif
#ifndef FWTPM_NO_HASH_CMDS
        if (seq->isHmac) {
            rc = WOLFTPM_HMAC_UPDATE(&seq->ctx.hmac, dataBuf, dataSize);
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        else if (seq->hashAlg == TPM_ALG_NULL) {
            for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
                if ((seq->eventBankMask & (1u << bank)) != 0u) {
                    rc = FwCopyHashContext(&eventCopies->hash[bank],
                        &seq->ctx.eventHash[bank],
                        FwGetWcHashType(FwGetPcrBankAlg(bank)));
                    if (rc == 0) {
                        eventCopyMask |= (UINT8)(1u << bank);
                    }
                }
            }
            for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
                if ((eventCopyMask & (1u << bank)) != 0u) {
                    rc = wc_HashUpdate(&eventCopies->hash[bank],
                        FwGetWcHashType(FwGetPcrBankAlg(bank)),
                        dataBuf, dataSize);
                }
            }
            if (rc == 0) {
                for (bank = 0; bank < FWTPM_PCR_BANKS; bank++) {
                    if ((eventCopyMask & (1u << bank)) != 0u) {
                        wc_HashFree(&seq->ctx.eventHash[bank],
                            FwGetWcHashType(FwGetPcrBankAlg(bank)));
                        XMEMCPY(&seq->ctx.eventHash[bank],
                            &eventCopies->hash[bank], sizeof(wc_HashAlg));
                        XMEMSET(&eventCopies->hash[bank], 0,
                            sizeof(wc_HashAlg));
                        eventCopyMask &= (UINT8)~(1u << bank);
                    }
                }
            }
            else {
                rc = TPM_RC_FAILURE;
            }
        }
        else {
            rc = wc_HashUpdate(&seq->ctx.hash, FwGetWcHashType(seq->hashAlg),
                dataBuf, dataSize);
            if (rc != 0) {
                rc = TPM_RC_FAILURE;
            }
            else if (!seq->firstBlockDone) {
                seq->firstBlockDone = 1;
                seq->ticketSafe = (UINT8)FwTicketIsSafe(dataBuf, dataSize);
            }
        }
#endif
    }

    if (rc == 0) {
        /* Response: no output params */
        FwRspNoParams(rsp, cmdTag);
    }

#ifndef FWTPM_NO_HASH_CMDS
    for (bank = 0; bank < FWTPM_PCR_BANKS; bank++) {
        if ((eventCopyMask & (1u << bank)) != 0u) {
            wc_HashFree(&eventCopies->hash[bank],
                FwGetWcHashType(FwGetPcrBankAlg(bank)));
        }
    }
    #ifdef WOLFTPM_SMALL_STACK
    if (eventCopies != NULL)
    #endif
    {
        TPM2_ForceZero(eventCopies, sizeof(*eventCopies));
    }
    FWTPM_FREE_VAR(eventCopies);
#endif
    return rc;
}
#endif /* !FWTPM_NO_HASH_CMDS || WOLFTPM_MLDSA */

#ifndef FWTPM_NO_HASH_CMDS
/* --- TPM2_SequenceComplete (CC 0x013E) --- */
static TPM_RC FwCmd_SequenceComplete(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 seqHandle;
    UINT16 dataSize = 0;
    UINT32 hierarchy;
    const byte* dataBuf = NULL;
    FWTPM_DECLARE_VAR(hashCopy, wc_HashAlg);
    FWTPM_DECLARE_VAR(hmacCopy, Hmac);
    byte digest[TPM_MAX_DIGEST_SIZE];
    int digestSz = 0;
    FWTPM_HashSeq* seq = NULL;
    TPMI_ALG_HASH hashAlg = TPM_ALG_NULL;
    int paramSzPos;
    int trc;
    int hashCopyInit = 0;
    int hmacCopyInit = 0;
    int ticketSafe = 0;

    FWTPM_CALLOC_VAR(hashCopy, wc_HashAlg);
    FWTPM_CALLOC_VAR(hmacCopy, Hmac);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        seqHandle = FwGetU32(cmd);

        seq = FwFindHashSeq(ctx, seqHandle);
        if (seq == NULL) {
            /* A sign/verify sequence handle mis-routed here is rejected but
             * NOT freed: this path runs before the auth area is parsed, so
             * freeing would let an unauthenticated caller destroy any sequence
             * by guessing its handle. FlushContext releases those slots. */
            rc = TPM_RC_MODE | TPM_RC_H | TPM_RC_1;
        }
        else if (!seq->isHmac && seq->hashAlg == TPM_ALG_NULL) {
            rc = TPM_RC_MODE | TPM_RC_H | TPM_RC_1;
        }
        else {
            hashAlg = seq->hashAlg;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse final buffer (TPM2B_MAX_BUFFER) */
    if (rc == 0) {
        dataSize = FwGetU16(cmd);
        if (dataSize > FWTPM_MAX_INPUT_BUFFER) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0 && cmd->pos + dataSize > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        dataBuf = cmd->buf + cmd->pos;
        cmd->pos += dataSize;

        /* Parse hierarchy */
        hierarchy = FwGetU32(cmd);

        digestSz = TPM2_GetHashDigestSize(seq->hashAlg);
        if (FwGetHierarchySeed(ctx, hierarchy) == NULL) {
            rc = TPM_RC_VALUE;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Feed final data and finalize */
    if (rc == 0) {
        if (seq->isHmac) {
            rc = FwCopyHmacContext(&seq->ctx.hmac, hmacCopy);
            if (rc == 0) {
                hmacCopyInit = 1;
            }
            else {
                rc = TPM_RC_FAILURE;
            }
            if (rc == 0 && dataSize > 0) {
                rc = WOLFTPM_HMAC_UPDATE(hmacCopy, dataBuf, dataSize);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
            if (rc == 0) {
                rc = WOLFTPM_HMAC_FINAL(hmacCopy, digest);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
        }
        else {
            rc = FwCopyHashContext(hashCopy, &seq->ctx.hash,
                FwGetWcHashType(seq->hashAlg));
            if (rc == 0) {
                hashCopyInit = 1;
            }
            else {
                rc = TPM_RC_FAILURE;
            }
            if (rc == 0 && dataSize > 0) {
                rc = wc_HashUpdate(hashCopy,
                    FwGetWcHashType(seq->hashAlg), dataBuf, dataSize);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
            if (rc == 0) {
                rc = wc_HashFinal(hashCopy,
                    FwGetWcHashType(seq->hashAlg), digest);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
        }
    }

    /* An HMAC sequence never gets a ticket */
    if (rc == 0 && !seq->isHmac) {
        ticketSafe = seq->firstBlockDone ? seq->ticketSafe :
            FwTicketIsSafe(dataBuf, dataSize);
    }
    if (rc == 0 && !ticketSafe) {
        hierarchy = TPM_RH_NULL;
    }

    if (rc == 0) {
        /* Build response */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* result (TPM2B_DIGEST) */
        TPM2_Packet_AppendU16(rsp, (UINT16)digestSz);
        TPM2_Packet_AppendBytes(rsp, digest, digestSz);

        /* validation (TPMT_TK_HASHCHECK) */
        trc = FwAppendTicket(ctx, rsp, TPM_ST_HASHCHECK,
            hierarchy, hashAlg, digest, digestSz, NULL, 0);
        if (trc != 0) rc = TPM_RC_FAILURE;

        FwRspParamsEnd(rsp, paramSzPos);
    }

    if (hmacCopyInit) {
        wc_HmacFree(hmacCopy);
    }
    if (hashCopyInit) {
        wc_HashFree(hashCopy, FwGetWcHashType(seq->hashAlg));
    }
    #ifdef WOLFTPM_SMALL_STACK
    if (hmacCopy != NULL)
    #endif
    {
        TPM2_ForceZero(hmacCopy, sizeof(*hmacCopy));
    }
    #ifdef WOLFTPM_SMALL_STACK
    if (hashCopy != NULL)
    #endif
    {
        TPM2_ForceZero(hashCopy, sizeof(*hashCopy));
    }
    FWTPM_FREE_VAR(hmacCopy);
    FWTPM_FREE_VAR(hashCopy);
    return rc;
}

/* --- TPM2_EventSequenceComplete (CC 0x0185) --- */
/* Like SequenceComplete but also extends the result into a PCR.
 * Wire: pcrHandle (U32) → sequenceHandle (U32) → auth area → buffer
 * Response: TPML_DIGEST_VALUES (count + array of hashAlg + digest) */
static TPM_RC FwCmd_EventSequenceComplete(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 pcrHandle;
    UINT32 seqHandle;
    UINT16 dataSize = 0;
    const byte* dataBuf = NULL;
    FWTPM_DECLARE_BUF(digestBuf,
        FWTPM_PCR_BANKS * TPM_MAX_DIGEST_SIZE);
    FWTPM_DECLARE_BUF(newPcrBuf,
        FWTPM_PCR_BANKS * TPM_MAX_DIGEST_SIZE);
    FWTPM_DECLARE_VAR(eventCopies, FWTPM_EventHashCopies);
    int digestSz[FWTPM_PCR_BANKS];
    FWTPM_HashSeq* seq = NULL;
    int paramSzPos;
    int pcrIndex = 0;
    int bank;
    int bankCount = 0;
    UINT8 extendBanks = 0;
    UINT8 eventCopyMask = 0;
    enum wc_HashType wcHash;
    byte concat[TPM_MAX_DIGEST_SIZE * 2];

    FWTPM_ALLOC_BUF(digestBuf,
        FWTPM_PCR_BANKS * TPM_MAX_DIGEST_SIZE);
    FWTPM_ALLOC_BUF(newPcrBuf,
        FWTPM_PCR_BANKS * TPM_MAX_DIGEST_SIZE);
    FWTPM_CALLOC_VAR(eventCopies, FWTPM_EventHashCopies);
    XMEMSET(digestSz, 0, sizeof(digestSz));

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &pcrHandle);
        TPM2_Packet_ParseU32(cmd, &seqHandle);

        seq = FwFindHashSeq(ctx, seqHandle);
        if (seq == NULL || seq->isHmac || seq->hashAlg != TPM_ALG_NULL) {
            rc = TPM_RC_MODE | TPM_RC_H | TPM_RC_2;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse final buffer (TPM2B_MAX_BUFFER) */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &dataSize);
        if (dataSize > FWTPM_MAX_INPUT_BUFFER) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0 && cmd->pos + dataSize > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && cmd->pos + dataSize != cmdSize) {
        rc = TPM_RC_SIZE;
    }

    if (rc == 0) {
        dataBuf = cmd->buf + cmd->pos;
        cmd->pos += dataSize;
    }

    if (rc == 0 && pcrHandle <= PCR_LAST) {
        pcrIndex = pcrHandle - PCR_FIRST;
        if (!FwPcrLocalityAllowed(pcrIndex, ctx->activeLocality, 0)) {
            rc = TPM_RC_LOCALITY;
        }
        else {
            extendBanks = seq->eventBankMask;
            for (bank = 0; bank < FWTPM_PCR_BANKS; bank++) {
                if (!FwPcrAllocated(ctx, bank, pcrIndex)) {
                    extendBanks &= (UINT8)~(1u << bank);
                }
            }
        }
    }

    for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
        if ((seq->eventBankMask & (1u << bank)) != 0u) {
            rc = FwCopyHashContext(&eventCopies->hash[bank],
                &seq->ctx.eventHash[bank],
                FwGetWcHashType(FwGetPcrBankAlg(bank)));
            if (rc == 0) {
                eventCopyMask |= (UINT8)(1u << bank);
            }
            else {
                rc = TPM_RC_FAILURE;
            }
        }
    }

    /* Feed and finalize copies so errors leave the sequence retryable. */
    for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
        if ((eventCopyMask & (1u << bank)) != 0u) {
            UINT16 hashAlg = FwGetPcrBankAlg(bank);
            byte* digest = digestBuf + bank * TPM_MAX_DIGEST_SIZE;

            wcHash = FwGetWcHashType(hashAlg);
            digestSz[bank] = TPM2_GetHashDigestSize(hashAlg);
            if (dataSize > 0) {
                rc = wc_HashUpdate(&eventCopies->hash[bank], wcHash,
                    dataBuf, dataSize);
            }
            if (rc == 0) {
                rc = wc_HashFinal(&eventCopies->hash[bank], wcHash,
                    digest);
            }
            if (rc != 0 || digestSz[bank] <= 0) {
                rc = TPM_RC_FAILURE;
            }
            else {
                bankCount++;
            }
        }
    }

    /* Compute every new bank value before modifying the PCR. */
    if (rc == 0 && pcrHandle <= PCR_LAST) {
        for (bank = 0; bank < FWTPM_PCR_BANKS && rc == 0; bank++) {
            if ((extendBanks & (1u << bank)) != 0u) {
                byte* digest = digestBuf + bank * TPM_MAX_DIGEST_SIZE;
                byte* newPcr = newPcrBuf + bank * TPM_MAX_DIGEST_SIZE;
                wcHash = FwGetWcHashType(FwGetPcrBankAlg(bank));
                XMEMCPY(concat, FWTPM_PCR_DIGEST(ctx, pcrIndex, bank),
                    digestSz[bank]);
                XMEMCPY(concat + digestSz[bank], digest, digestSz[bank]);
                if (wc_Hash(wcHash, concat, digestSz[bank] * 2,
                        newPcr, digestSz[bank]) != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
        }
        if (rc == 0 && extendBanks != 0) {
            for (bank = 0; bank < FWTPM_PCR_BANKS; bank++) {
                if ((extendBanks & (1u << bank)) != 0u) {
                    XMEMCPY(FWTPM_PCR_DIGEST(ctx, pcrIndex, bank),
                        newPcrBuf + bank * TPM_MAX_DIGEST_SIZE,
                        digestSz[bank]);
                    ctx->pcrUpdateCounter++;
                }
            }
        }
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: EventSequenceComplete(pcr=%d, seq=0x%x)\n",
            pcrHandle - PCR_FIRST, seqHandle);
    #endif

        /* Build response: TPML_DIGEST_VALUES */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        TPM2_Packet_AppendU32(rsp, (UINT32)bankCount);
        for (bank = 0; bank < FWTPM_PCR_BANKS; bank++) {
            if ((seq->eventBankMask & (1u << bank)) != 0u) {
                TPM2_Packet_AppendU16(rsp, FwGetPcrBankAlg(bank));
                TPM2_Packet_AppendBytes(rsp,
                    digestBuf + bank * TPM_MAX_DIGEST_SIZE,
                    digestSz[bank]);
            }
        }

        FwRspParamsEnd(rsp, paramSzPos);
    }

    for (bank = 0; bank < FWTPM_PCR_BANKS; bank++) {
        if ((eventCopyMask & (1u << bank)) != 0u) {
            wc_HashFree(&eventCopies->hash[bank],
                FwGetWcHashType(FwGetPcrBankAlg(bank)));
        }
    }
    #ifdef WOLFTPM_SMALL_STACK
    if (eventCopies != NULL)
    #endif
    {
        TPM2_ForceZero(eventCopies, sizeof(*eventCopies));
    }
    FWTPM_FREE_VAR(eventCopies);
    FWTPM_FREE_BUF(newPcrBuf);
    FWTPM_FREE_BUF(digestBuf);
    return rc;
}
#endif /* !FWTPM_NO_HASH_CMDS */

#ifdef HAVE_ECC
#ifndef FWTPM_NO_ECDH
/* The ECDH point P = d * Q (Part 3 Sec.14.4 and 14.5), with the RNG-blinded
 * multiplication of ZGen_2Phase and ECC_Encrypt. A build without it returns
 * x only, with *ySz 0. */
static int FwEcdhPoint(ecc_key* priv, ecc_key* peer, WC_RNG* rng,
    byte* xBuf, word32* xSz, byte* yBuf, word32* ySz)
{
    int rc;
#if !defined(FWTPM_NO_ZGEN_2PHASE) || !defined(FWTPM_NO_ECC_ENCRYPT)
    rc = FwEccSharedPoint(priv, peer, rng, xBuf, xSz, yBuf, ySz);
#else
    (void)rng;
    (void)yBuf;
    *ySz = 0;
    PRIVATE_KEY_UNLOCK();
    rc = wc_ecc_shared_secret(priv, peer, xBuf, xSz);
    PRIVATE_KEY_LOCK();
#endif
    return rc;
}

/* --- TPM2_ECDH_KeyGen (CC 0x0163) --- */
static TPM_RC FwCmd_ECDH_KeyGen(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    FWTPM_DECLARE_VAR(pubKey, ecc_key);
    FWTPM_DECLARE_VAR(ephKey, ecc_key);
    int pubKeyInit = 0, ephKeyInit = 0;
    int wcCurve, keySz;
    UINT16 curveId;
    byte zBuf[MAX_ECC_BYTES], zyBuf[MAX_ECC_BYTES];
    word32 zSz, zySz;
    byte qxBuf[MAX_ECC_BYTES], qyBuf[MAX_ECC_BYTES];
    word32 qxSz, qySz;
    int paramSzPos;
    int markPos;

    FWTPM_ALLOC_VAR(pubKey, ecc_key);
    FWTPM_ALLOC_VAR(ephKey, ecc_key);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse keyHandle (no auth for ECDH_KeyGen) */
    if (rc == 0) {
        keyHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        if (obj->pub.type != TPM_ALG_ECC) {
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
        }
    }
    /* Key agreement requires a decryption key (Part 3 Sec.14.3.3) */
    if (rc == 0) {
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_decrypt))
            rc = TPM_RC_ATTRIBUTES;
    }
    if (rc == 0) {
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        curveId = obj->pub.parameters.eccDetail.curveID;
        wcCurve = FwGetWcCurveId(curveId);
        keySz = FwGetEccKeySize(curveId);
        if (wcCurve < 0 || keySz == 0) {
            rc = TPM_RC_CURVE;
        }
    }

    /* Import the TPM key's public point */
    if (rc == 0) {
        rc = FwImportEccPubFromPublic(&obj->pub, pubKey);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            pubKeyInit = 1;
        }
    }

    /* Generate ephemeral key */
    if (rc == 0) {
        rc = wc_ecc_init(ephKey);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            ephKeyInit = 1;
            wc_ecc_set_rng(ephKey, &ctx->rng);
        }
    }
    if (rc == 0) {
        rc = wc_ecc_make_key_ex(&ctx->rng, keySz, ephKey, wcCurve);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Compute shared point Z = ephPriv * pubKey */
    if (rc == 0) {
        zSz = (word32)sizeof(zBuf);
        zySz = (word32)sizeof(zyBuf);
        rc = FwEcdhPoint(ephKey, pubKey, &ctx->rng, zBuf, &zSz, zyBuf,
            &zySz);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Export ephemeral public key */
    if (rc == 0) {
        qxSz = (word32)sizeof(qxBuf);
        qySz = (word32)sizeof(qyBuf);
        rc = wc_ecc_export_public_raw(ephKey, qxBuf, &qxSz, qyBuf, &qySz);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc == 0) {
        /* Build response */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* zPoint (TPM2B_ECC_POINT) */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU16(rsp, (UINT16)zSz);
        TPM2_Packet_AppendBytes(rsp, zBuf, zSz);
        TPM2_Packet_AppendU16(rsp, (UINT16)zySz);
        TPM2_Packet_AppendBytes(rsp, zyBuf, zySz);
        TPM2_Packet_PlaceU16(rsp, markPos);

        /* pubPoint (TPM2B_ECC_POINT) */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU16(rsp, (UINT16)qxSz);
        TPM2_Packet_AppendBytes(rsp, qxBuf, qxSz);
        TPM2_Packet_AppendU16(rsp, (UINT16)qySz);
        TPM2_Packet_AppendBytes(rsp, qyBuf, qySz);
        TPM2_Packet_PlaceU16(rsp, markPos);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(zBuf, sizeof(zBuf));
    TPM2_ForceZero(zyBuf, sizeof(zyBuf));
    if (ephKeyInit) {
        wc_ecc_free(ephKey);
    }
    if (pubKeyInit) {
        wc_ecc_free(pubKey);
    }
    FWTPM_FREE_VAR(pubKey);
    FWTPM_FREE_VAR(ephKey);
    return rc;
}

/* --- TPM2_ECDH_ZGen (CC 0x0154) --- */
static TPM_RC FwCmd_ECDH_ZGen(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    FWTPM_DECLARE_VAR(privKey, ecc_key);
    FWTPM_DECLARE_VAR(peerPub, ecc_key);
    int privKeyInit = 0, peerPubInit = 0;
    int wcCurve, keySz;
    UINT16 curveId;
    UINT16 inPointSize;
    FWTPM_DECLARE_VAR(inPoint, TPM2B_ECC_POINT);
    byte zBuf[MAX_ECC_BYTES], zyBuf[MAX_ECC_BYTES];
    word32 zSz, zySz;
    int paramSzPos;
    int markPos;

    FWTPM_ALLOC_VAR(privKey, ecc_key);
    FWTPM_ALLOC_VAR(peerPub, ecc_key);
    FWTPM_CALLOC_VAR(inPoint, TPM2B_ECC_POINT);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);

        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        if (obj->pub.type != TPM_ALG_ECC) {
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
        }
    }
    if (rc == 0) {
        if (obj->privKeySize == 0) {
            rc = TPM_RC_KEY;
        }
    }
    /* Key agreement requires an unrestricted decryption key (Part 3 Sec.14.5) */
    if (rc == 0) {
        if ((obj->pub.objectAttributes & TPMA_OBJECT_restricted) != 0 ||
            (obj->pub.objectAttributes & TPMA_OBJECT_decrypt) == 0) {
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse inPoint (TPM2B_ECC_POINT) */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &inPointSize); /* outer size */
        inPoint->point.x.size = FwGetU16(cmd);
        if (inPoint->point.x.size > sizeof(inPoint->point.x.buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, inPoint->point.x.buffer,
            inPoint->point.x.size);
        inPoint->point.y.size = FwGetU16(cmd);
        if (inPoint->point.y.size > sizeof(inPoint->point.y.buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, inPoint->point.y.buffer,
            inPoint->point.y.size);
        rc = FwParamLast(cmd, TPM_RC_1);
    }
    if (rc == 0 && (inPointSize == 0 || inPointSize !=
            (UINT16)(4 + inPoint->point.x.size + inPoint->point.y.size))) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0) {
        curveId = obj->pub.parameters.eccDetail.curveID;
        wcCurve = FwGetWcCurveId(curveId);
        keySz = FwGetEccKeySize(curveId);
        if (wcCurve < 0 || keySz == 0) {
            rc = TPM_RC_CURVE;
        }
    }

    /* Import our private key */
    if (rc == 0) {
        rc = FwImportEccKeyFromDer(obj, privKey);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            privKeyInit = 1;
            wc_ecc_set_rng(privKey, &ctx->rng);
        }
    }

    /* Import peer's public point */
    if (rc == 0) {
        rc = wc_ecc_init(peerPub);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            peerPubInit = 1;
        }
    }
    if (rc == 0) {
        rc = FwEccImportUnsigned(peerPub,
            inPoint->point.x.buffer, inPoint->point.x.size,
            inPoint->point.y.buffer, inPoint->point.y.size,
            NULL, 0, wcCurve);
    }
    /* Validate peer point is on the expected curve (invalid curve attack) */
    if (rc == 0) {
        rc = wc_ecc_check_key(peerPub);
        if (rc != 0) {
            rc = TPM_RC_ECC_POINT;
        }
    }

    /* Compute shared point */
    if (rc == 0) {
        zSz = (word32)sizeof(zBuf);
        zySz = (word32)sizeof(zyBuf);
        rc = FwEcdhPoint(privKey, peerPub, &ctx->rng, zBuf, &zSz, zyBuf,
            &zySz);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    if (rc == 0) {
        /* Build response */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* outPoint (TPM2B_ECC_POINT) */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU16(rsp, (UINT16)zSz);
        TPM2_Packet_AppendBytes(rsp, zBuf, zSz);
        TPM2_Packet_AppendU16(rsp, (UINT16)zySz);
        TPM2_Packet_AppendBytes(rsp, zyBuf, zySz);
        TPM2_Packet_PlaceU16(rsp, markPos);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(zBuf, sizeof(zBuf));
    TPM2_ForceZero(zyBuf, sizeof(zyBuf));
    if (peerPubInit) {
        wc_ecc_free(peerPub);
    }
    if (privKeyInit) {
        wc_ecc_free(privKey);
    }
    FWTPM_FREE_VAR(privKey);
    FWTPM_FREE_VAR(peerPub);
    FWTPM_FREE_VAR(inPoint);
    return rc;
}
#endif /* !FWTPM_NO_ECDH */

#ifndef FWTPM_NO_ECC_ENCRYPT
/* --- TPM2_ECC_Encrypt / TPM2_ECC_Decrypt (CC 0x0199 / 0x019A) --- */
/* GB/T 32918.4-2016 as given in TPM 2.0 Part 1 Annex C.2.4:
 *
 *   C1 = x1 || y1          where P1 = [k]G
 *   t  = KDF(x2 || y2, len(M))   where P2 = (x2, y2) = [k]P_B
 *   C2 = M XOR t
 *   C3 = H(x2 || M || y2)
 *
 * Annex C defines only TPM_ALG_KDF2, which is X9.63 with an empty SharedInfo,
 * so wc_X963_KDF supplies it. */

/* Resolve the KDF scheme for both commands, which Part 3 Sec.14.8 requires
 * to be checked identically. Returns the hash to use in *hashAlg. */
static TPM_RC FwEccEncScheme(const FWTPM_Object* obj, UINT16 inScheme,
    UINT16 inHash, TPMI_ALG_HASH* hashAlg)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 keyScheme = obj->pub.parameters.eccDetail.kdf.scheme;
    UINT16 keyHash = obj->pub.parameters.eccDetail.kdf.details.any.hashAlg;

    if (keyScheme == TPM_ALG_NULL) {
        /* No default on the key, so the caller must name one */
        if (inScheme == TPM_ALG_NULL) {
            rc = TPM_RC_SCHEME;
        }
        else {
            *hashAlg = inHash;
        }
    }
    else if (inScheme != TPM_ALG_NULL && inScheme != keyScheme) {
        rc = TPM_RC_SCHEME;
    }
    /* A non-NULL key KDF fixes the hash as well as the scheme, so a supplied
     * scheme must name both exactly. TPMS_SCHEME_HASH.hashAlg is not
     * nullable, so TPM_ALG_NULL there is malformed, not a default request. */
    else if (inScheme != TPM_ALG_NULL && inHash != keyHash) {
        rc = TPM_RC_SCHEME;
    }
    else {
        /* The key's scheme and its hash both win */
        *hashAlg = keyHash;
    }

    /* Annex C: only KDF2 is defined for this construction */
    if (rc == 0) {
        UINT16 used = (keyScheme != TPM_ALG_NULL) ? keyScheme : inScheme;
        if (used != TPM_ALG_KDF2) {
            rc = TPM_RC_SCHEME;
        }
    }
    if (rc == 0 && TPM2_GetHashDigestSize(*hashAlg) <= 0) {
        rc = TPM_RC_HASH;
    }
    return rc;
}

/* Parse a TPMT_KDF_SCHEME+ trailing parameter. TPM_ALG_NULL carries no
 * details, every other scheme carries a TPMI_ALG_HASH. */
static TPM_RC FwEccEncParseScheme(TPM2_Packet* cmd, int cmdSize,
    UINT16* scheme, UINT16* hashAlg)
{
    TPM_RC rc = TPM_RC_SUCCESS;

    (void)cmdSize;
    *hashAlg = TPM_ALG_NULL;
    TPM2_Packet_ParseU16(cmd, scheme);
    if (*scheme != TPM_ALG_NULL) {
        TPM2_Packet_ParseU16(cmd, hashAlg);
    }
    if (cmd->overflow) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    return rc;
}

/* t = KDF2(hashAlg, x2 || y2, len), then buf ^= t. Used for both
 * directions, since XOR is its own inverse. */
static TPM_RC FwEccEncXorMask(TPMI_ALG_HASH hashAlg, const byte* x2,
    const byte* y2, word32 coordSz, byte* buf, UINT16 bufSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    FWTPM_DECLARE_BUF(zBuf, 2 * MAX_ECC_BYTES);
    FWTPM_DECLARE_BUF(mask, FWTPM_MAX_DATA_BUF);
    UINT16 i;

    if (bufSz == 0) {
        return TPM_RC_SUCCESS; /* nothing to mask */
    }

    FWTPM_ALLOC_BUF(zBuf, 2 * MAX_ECC_BYTES);
    FWTPM_ALLOC_BUF(mask, FWTPM_MAX_DATA_BUF);
#ifdef WOLFTPM_SMALL_STACK
    if (zBuf == NULL || mask == NULL) {
        FWTPM_FREE_BUF(zBuf);
        FWTPM_FREE_BUF(mask);
        return TPM_RC_MEMORY;
    }
#endif

    if (bufSz > FWTPM_MAX_DATA_BUF) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        XMEMCPY(zBuf, x2, coordSz);
        XMEMCPY(zBuf + coordSz, y2, coordSz);
        /* KDF2 == X9.63 with no SharedInfo. An older wolfCrypt accepts only
         * the SHA family here and returns BAD_FUNC_ARG otherwise. */
        if (wc_X963_KDF(wcHash, zBuf, 2 * coordSz, NULL, 0, mask,
                (word32)bufSz) != 0) {
            rc = TPM_RC_HASH;
        }
    }
    if (rc == 0) {
        for (i = 0; i < bufSz; i++) {
            buf[i] ^= mask[i];
        }
    }

    TPM2_ForceZero(zBuf, 2 * MAX_ECC_BYTES);
    TPM2_ForceZero(mask, FWTPM_MAX_DATA_BUF);
    FWTPM_FREE_BUF(zBuf);
    FWTPM_FREE_BUF(mask);
    return rc;
}

/* C3 = H(x2 || M || y2). Note the plaintext sits between the two
 * coordinates; this is not a MAC over the ciphertext. */
static TPM_RC FwEccEncC3(TPMI_ALG_HASH hashAlg, const byte* x2,
    const byte* y2, word32 coordSz, const byte* m, UINT16 mSz,
    byte* out, int* outSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int dSz = TPM2_GetHashDigestSize(hashAlg);
    FWTPM_DECLARE_VAR(hash, wc_HashAlg);
    int hashInit = 0;

    if (dSz <= 0) {
        return TPM_RC_HASH;
    }
    FWTPM_ALLOC_VAR(hash, wc_HashAlg);

    if (rc == 0) {
        if (wc_HashInit(hash, wcHash) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }
    if (rc == 0 && wc_HashUpdate(hash, wcHash, x2, coordSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && mSz > 0 &&
            wc_HashUpdate(hash, wcHash, m, mSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && wc_HashUpdate(hash, wcHash, y2, coordSz) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && wc_HashFinal(hash, wcHash, out) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (hashInit) {
        wc_HashFree(hash, wcHash);
    }
    if (rc == 0) {
        *outSz = dSz;
    }

    FWTPM_FREE_VAR(hash);
    return rc;
}

static TPM_RC FwCmd_ECC_Encrypt(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle = 0;
    FWTPM_Object* obj = NULL;
    UINT16 inScheme = TPM_ALG_NULL, inHash = TPM_ALG_NULL;
    TPMI_ALG_HASH hashAlg = TPM_ALG_NULL;
    UINT16 mSz = 0;
    int wcCurve, keySz;
    UINT16 curveId;
    word32 x2Sz = 0, y2Sz = 0;
    int c3Sz = 0;
    int paramSzPos, markPos;
    FWTPM_DECLARE_VAR(ephKey, ecc_key);
    FWTPM_DECLARE_VAR(pubKey, ecc_key);
    FWTPM_DECLARE_BUF(mBuf, FWTPM_MAX_DATA_BUF);
    byte x2[MAX_ECC_BYTES], y2[MAX_ECC_BYTES];
    byte x1[MAX_ECC_BYTES], y1[MAX_ECC_BYTES];
    byte c3[TPM_MAX_DIGEST_SIZE];
    word32 x1Sz, y1Sz;
    int ephInit = 0, pubInit = 0;

    FWTPM_ALLOC_VAR(ephKey, ecc_key);
    FWTPM_ALLOC_VAR(pubKey, ecc_key);
    FWTPM_ALLOC_BUF(mBuf, FWTPM_MAX_DATA_BUF);

    keyHandle = FwGetU32(cmd);
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
        /* Part 3 Sec.14.8.1: the TPM does not verify this key's
         * objectAttributes, because only its public area may be loaded. The
         * attribute rules apply to ECC_Decrypt, which uses the private key. */
        else if (obj->pub.type != TPM_ALG_ECC) {
            rc = TPM_RC_KEY;
        }
    }

    /* plainText (TPM2B_MAX_BUFFER) */
    if (rc == 0) {
        mSz = FwGetU16(cmd);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (mSz > FWTPM_MAX_DATA_BUF) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, mBuf, mSz);
        rc = FwEccEncParseScheme(cmd, cmdSize, &inScheme, &inHash);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        rc = FwEccEncScheme(obj, inScheme, inHash, &hashAlg);
    }

    if (rc == 0) {
        curveId = obj->pub.parameters.eccDetail.curveID;
        wcCurve = FwGetWcCurveId(curveId);
        keySz = FwGetEccKeySize(curveId);
        if (wcCurve < 0 || keySz == 0) {
            rc = TPM_RC_CURVE;
        }
    }

    /* Recipient public key */
    if (rc == 0) {
        if (FwImportEccPubFromPublic(&obj->pub, pubKey) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            pubInit = 1;
        }
    }

    /* Step 1-2: ephemeral k, P1 = [k]G, which becomes C1 */
    if (rc == 0) {
        if (wc_ecc_init(ephKey) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            ephInit = 1;
            if (wc_ecc_make_key_ex(&ctx->rng, keySz, ephKey, wcCurve) != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
    }
    if (rc == 0) {
        x1Sz = (word32)keySz;
        y1Sz = (word32)keySz;
        if (wc_ecc_export_public_raw(ephKey, x1, &x1Sz, y1, &y1Sz) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Step 3: P2 = [k]P_B, both coordinates */
    if (rc == 0) {
        if (FwEccSharedPoint(ephKey, pubKey, &ctx->rng,
                x2, &x2Sz, y2, &y2Sz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else if (x2Sz != y2Sz) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Step 8 before step 7: C3 covers the plaintext, so hash it first and
     * then mask mBuf in place. */
    if (rc == 0) {
        rc = FwEccEncC3(hashAlg, x2, y2, x2Sz, mBuf, mSz, c3, &c3Sz);
    }
    /* Steps 6-7: C2 = M XOR KDF2(x2 || y2) */
    if (rc == 0) {
        rc = FwEccEncXorMask(hashAlg, x2, y2, x2Sz, mBuf, mSz);
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* C1 (TPM2B_ECC_POINT), uncompressed */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU16(rsp, (UINT16)x1Sz);
        TPM2_Packet_AppendBytes(rsp, x1, x1Sz);
        TPM2_Packet_AppendU16(rsp, (UINT16)y1Sz);
        TPM2_Packet_AppendBytes(rsp, y1, y1Sz);
        TPM2_Packet_PlaceU16(rsp, markPos);

        /* C2 (TPM2B_MAX_BUFFER) */
        TPM2_Packet_AppendU16(rsp, mSz);
        TPM2_Packet_AppendBytes(rsp, mBuf, mSz);

        /* C3 (TPM2B_DIGEST) */
        TPM2_Packet_AppendU16(rsp, (UINT16)c3Sz);
        TPM2_Packet_AppendBytes(rsp, c3, c3Sz);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(x2, sizeof(x2));
    TPM2_ForceZero(y2, sizeof(y2));
#ifdef WOLFTPM_SMALL_STACK
    if (mBuf != NULL)
#endif
    {
        TPM2_ForceZero(mBuf, FWTPM_MAX_DATA_BUF);
    }
    if (ephInit) wc_ecc_free(ephKey);
    if (pubInit) wc_ecc_free(pubKey);
    FWTPM_FREE_VAR(ephKey);
    FWTPM_FREE_VAR(pubKey);
    FWTPM_FREE_BUF(mBuf);
    return rc;
}

static TPM_RC FwCmd_ECC_Decrypt(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle = 0;
    FWTPM_Object* obj = NULL;
    UINT16 inScheme = TPM_ALG_NULL, inHash = TPM_ALG_NULL;
    TPMI_ALG_HASH hashAlg = TPM_ALG_NULL;
    UINT16 c1Outer = 0, c2Sz = 0, c3Sz = 0;
    int wcCurve, keySz;
    UINT16 curveId;
    word32 x2Sz = 0, y2Sz = 0;
    int calcC3Sz = 0;
    int paramSzPos;
    FWTPM_DECLARE_VAR(privKey, ecc_key);
    FWTPM_DECLARE_VAR(c1Key, ecc_key);
    FWTPM_DECLARE_VAR(c1, TPM2B_ECC_POINT);
    FWTPM_DECLARE_BUF(mBuf, FWTPM_MAX_DATA_BUF);
    byte x2[MAX_ECC_BYTES], y2[MAX_ECC_BYTES];
    byte c1x[MAX_ECC_BYTES], c1y[MAX_ECC_BYTES];
    byte c3[TPM_MAX_DIGEST_SIZE], calcC3[TPM_MAX_DIGEST_SIZE];
    int privInit = 0, c1Init = 0;

    FWTPM_ALLOC_VAR(privKey, ecc_key);
    FWTPM_ALLOC_VAR(c1Key, ecc_key);
    FWTPM_CALLOC_VAR(c1, TPM2B_ECC_POINT);
    FWTPM_ALLOC_BUF(mBuf, FWTPM_MAX_DATA_BUF);

    keyHandle = FwGetU32(cmd);
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
        else if (obj->pub.type != TPM_ALG_ECC) {
            rc = TPM_RC_KEY;
        }
        else if (obj->privKeySize == 0) {
            rc = TPM_RC_KEY;
        }
        /* Part 3 Sec.14.9: restricted CLEAR and decrypt SET */
        else if ((obj->pub.objectAttributes & TPMA_OBJECT_restricted) != 0 ||
                 (obj->pub.objectAttributes & TPMA_OBJECT_decrypt) == 0) {
            rc = TPM_RC_ATTRIBUTES;
        }
    }

    /* C1 (TPM2B_ECC_POINT) */
    if (rc == 0) {
        c1Outer = FwGetU16(cmd);
        c1->point.x.size = FwGetU16(cmd);
        if (c1->point.x.size > sizeof(c1->point.x.buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, c1->point.x.buffer, c1->point.x.size);
        c1->point.y.size = FwGetU16(cmd);
        if (c1->point.y.size > sizeof(c1->point.y.buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, c1->point.y.buffer, c1->point.y.size);
        /* Annex C supports the uncompressed form only */
        if (c1->point.x.size == 0 || c1->point.y.size == 0) {
            rc = TPM_RC_ECC_POINT;
        }
        /* The outer TPM2B must cover exactly the two coordinate TPM2Bs, so a
         * size that does not cannot be describing this point. */
        else if (c1Outer !=
                (UINT16)(4 + c1->point.x.size + c1->point.y.size)) {
            rc = TPM_RC_SIZE;
        }
    }

    /* C2 (TPM2B_MAX_BUFFER) */
    if (rc == 0) {
        c2Sz = FwGetU16(cmd);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (c2Sz > FWTPM_MAX_DATA_BUF) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, mBuf, c2Sz);
        /* C3 (TPM2B_DIGEST) */
        c3Sz = FwGetU16(cmd);
        if (c3Sz > (UINT16)sizeof(c3)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, c3, c3Sz);
        rc = FwEccEncParseScheme(cmd, cmdSize, &inScheme, &inHash);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        rc = FwEccEncScheme(obj, inScheme, inHash, &hashAlg);
    }
    if (rc == 0 && c3Sz != (UINT16)TPM2_GetHashDigestSize(hashAlg)) {
        rc = TPM_RC_SIZE;
    }

    if (rc == 0) {
        curveId = obj->pub.parameters.eccDetail.curveID;
        wcCurve = FwGetWcCurveId(curveId);
        keySz = FwGetEccKeySize(curveId);
        if (wcCurve < 0 || keySz == 0) {
            rc = TPM_RC_CURVE;
        }
    }

    if (rc == 0) {
        if (FwImportEccKeyFromDer(obj, privKey) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            privInit = 1;
            wc_ecc_set_rng(privKey, &ctx->rng);
        }
    }
    /* wc_ecc_import_unsigned reads curve-width coordinates, so a TPM2B that
     * dropped leading zeros has to be right-aligned into the full width, and
     * one wider than the curve is not a coordinate on it. */
    if (rc == 0) {
        if (c1->point.x.size > (UINT16)keySz ||
                c1->point.y.size > (UINT16)keySz) {
            rc = TPM_RC_ECC_POINT;
        }
        else {
            XMEMSET(c1x, 0, (size_t)keySz);
            XMEMSET(c1y, 0, (size_t)keySz);
            XMEMCPY(c1x + keySz - c1->point.x.size, c1->point.x.buffer,
                c1->point.x.size);
            XMEMCPY(c1y + keySz - c1->point.y.size, c1->point.y.buffer,
                c1->point.y.size);
        }
    }
    /* Treat C1 as the peer public point */
    if (rc == 0) {
        if (wc_ecc_init(c1Key) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            c1Init = 1;
            if (wc_ecc_import_unsigned(c1Key, c1x, c1y, NULL, wcCurve) != 0) {
                rc = TPM_RC_ECC_POINT;
            }
        }
    }
    if (rc == 0 && wc_ecc_check_key(c1Key) != 0) {
        rc = TPM_RC_ECC_POINT;
    }

    /* P2 = [d_B]C1, the same point the encryptor derived */
    if (rc == 0) {
        if (FwEccSharedPoint(privKey, c1Key, &ctx->rng,
                x2, &x2Sz, y2, &y2Sz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else if (x2Sz != y2Sz) {
            rc = TPM_RC_FAILURE;
        }
    }
    /* M = C2 XOR t */
    if (rc == 0) {
        rc = FwEccEncXorMask(hashAlg, x2, y2, x2Sz, mBuf, c2Sz);
    }
    /* Verify C3 over the recovered plaintext before returning any of it */
    if (rc == 0) {
        rc = FwEccEncC3(hashAlg, x2, y2, x2Sz, mBuf, c2Sz, calcC3,
            &calcC3Sz);
    }
    if (rc == 0) {
        if (calcC3Sz != (int)c3Sz ||
                TPM2_ConstantCompare(calcC3, c3, c3Sz) != 0) {
            rc = TPM_RC_VALUE;
        }
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, c2Sz);
        TPM2_Packet_AppendBytes(rsp, mBuf, c2Sz);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(x2, sizeof(x2));
    TPM2_ForceZero(y2, sizeof(y2));
#ifdef WOLFTPM_SMALL_STACK
    if (mBuf != NULL)
#endif
    {
        TPM2_ForceZero(mBuf, FWTPM_MAX_DATA_BUF);
    }
    if (privInit) wc_ecc_free(privKey);
    if (c1Init) wc_ecc_free(c1Key);
    FWTPM_FREE_VAR(privKey);
    FWTPM_FREE_VAR(c1Key);
    FWTPM_FREE_VAR(c1);
    FWTPM_FREE_BUF(mBuf);
    return rc;
}
#endif /* !FWTPM_NO_ECC_ENCRYPT */
#endif /* HAVE_ECC */

/* --- TPM2_StartAuthSession (CC 0x0176) --- */
static TPM_RC FwCmd_StartAuthSession(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 tpmKey;
    UINT32 bind;
    UINT16 nonceCallerSize = 0;
    byte nonceCaller[TPM_MAX_DIGEST_SIZE];
    UINT16 encSaltSize = 0;
    FWTPM_DECLARE_BUF(encSalt, FWTPM_MAX_PUB_BUF);
    byte salt[TPM_MAX_DIGEST_SIZE]; /* Decrypted salt */
    int saltSize = 0;
    UINT8 sessionType = 0;
    TPMT_SYM_DEF symmetric;
    UINT16 authHash = 0;
    FWTPM_Session* sess = NULL;
    TPM_HANDLE sessHandle = 0;
    int nonceSize = 0;
    int paramSzPos = 0;

    FWTPM_ALLOC_BUF(encSalt, FWTPM_MAX_PUB_BUF);

    /* Parse: tpmKey(U32), bind(U32) */
    tpmKey = FwGetU32(cmd);
    bind = FwGetU32(cmd);

    /* A session-tagged command with no auth handles still carries an auth
     * area between the handles and parameters; skip it before parsing */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse: nonceCaller (TPM2B) */
    if (rc == 0) {
        nonceCallerSize = FwGetU16(cmd);
        if (nonceCallerSize > sizeof(nonceCaller)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0 && nonceCallerSize > 0) {
        TPM2_Packet_ParseBytes(cmd, nonceCaller, nonceCallerSize);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse: encryptedSalt (TPM2B) */
    if (rc == 0) {
        encSaltSize = FwGetU16(cmd);
        if (encSaltSize > FWTPM_MAX_PUB_BUF) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
        }
        else if (encSaltSize > 0) {
            TPM2_Packet_ParseBytes(cmd, encSalt, encSaltSize);
        }
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_2);
    }

    /* Parse: sessionType(U8), symmetric(TPMT_SYM_DEF), authHash(U16) */
    if (rc == 0) {
        sessionType = FwGetU8(cmd);
        rc = FwParamRead(cmd, TPM_RC_3);
    }
    if (rc == 0) {
        rc = FwParseSymmetric(cmd, &symmetric, TPM_RC_4);
    }
    if (rc == 0) {
        authHash = FwGetU16(cmd);
        rc = FwParamLast(cmd, TPM_RC_5);
    }

    /* Validate session type */
    if (rc == 0) {
        if (sessionType != TPM_SE_HMAC && sessionType != TPM_SE_POLICY &&
            sessionType != TPM_SE_TRIAL) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
        }
    }

    /* Validate the parameter-encryption algorithm. */
    if (rc == 0) {
#ifdef FWTPM_NO_PARAM_ENC
        if (symmetric.algorithm != TPM_ALG_NULL) {
            rc = TPM_RC_SYMMETRIC | TPM_RC_P | TPM_RC_4;
        }
#else
        if (symmetric.algorithm == TPM_ALG_XOR) {
            rc = FwTestHashAlg(symmetric.keyBits.xorr);
        }
        else {
            rc = FwTestSymDef(&symmetric);
            if (rc == 0 && symmetric.algorithm != TPM_ALG_NULL &&
                    symmetric.mode.sym != TPM_ALG_CFB) {
                rc = TPM_RC_MODE;
            }
        }
        rc = FwRcAddIndex(rc, TPM_RC_P | TPM_RC_4);
#endif
    }

    /* Validate hash algorithm */
    if (rc == 0) {
        nonceSize = TPM2_GetHashDigestSize(authHash);
        if (nonceSize == 0) {
            rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_5;
        }
    }

    /* nonceCaller must be 16..digest(authHash) octets (Part 3 Sec.11.1.1). */
    if (rc == 0 && (nonceCallerSize < 16 ||
            nonceCallerSize > (UINT16)nonceSize)) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: StartAuthSession(type=%d, hash=0x%x, tpmKey=0x%x, "
            "bind=0x%x)\n", sessionType, authHash, tpmKey, bind);
    }
#endif

    /* Allocate a session slot */
    if (rc == 0) {
        sess = FwAllocSession(ctx, (TPM_SE)sessionType, &sessHandle);
        if (sess == NULL) {
            rc = TPM_RC_SESSION_HANDLES;
        }
    }

    /* Fill session state */
    if (rc == 0) {
        sess->authHash = authHash;
#ifdef FWTPM_NO_PARAM_ENC
        /* Param encryption disabled - force symmetric to NULL.
         * Sessions still work for HMAC auth. */
        XMEMSET(&symmetric, 0, sizeof(TPMT_SYM_DEF));
        symmetric.algorithm = TPM_ALG_NULL;
#endif
        XMEMCPY(&sess->symmetric, &symmetric, sizeof(TPMT_SYM_DEF));

        /* Store caller nonce */
        sess->nonceCaller.size = nonceCallerSize;
        if (nonceCallerSize > 0) {
            XMEMCPY(sess->nonceCaller.buffer, nonceCaller, nonceCallerSize);
        }

        /* Generate TPM nonce */
        sess->nonceTPM.size = nonceSize;
        if (wc_RNG_GenerateBlock(&ctx->rng, sess->nonceTPM.buffer,
                sess->nonceTPM.size) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* encryptedSalt is an Empty Buffer without a tpmKey (Part 3
     * Sec.11.1.1) */
    if (rc == 0 && tpmKey == TPM_RH_NULL && encSaltSize != 0) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
    }

    /* If tpmKey is specified, decrypt the encrypted salt */
    if (rc == 0 && tpmKey != TPM_RH_NULL) {
        FWTPM_Object* keyObj = FwFindObject(ctx, tpmKey);
        if (keyObj == NULL) {
            rc = TPM_RC_HANDLE;
        }
        else if (keyObj->privKeySize == 0) {
            rc = TPM_RC_HANDLE;
        }
        /* Keep salt recovery bound to a restricted decryption key. */
        else if (!(keyObj->pub.objectAttributes & TPMA_OBJECT_decrypt) ||
                !(keyObj->pub.objectAttributes & TPMA_OBJECT_restricted)) {
            rc = TPM_RC_ATTRIBUTES;
        }
        else if (encSaltSize == 0) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
        if (rc == 0) {
            rc = FwDecryptSeed(ctx, keyObj,
                encSalt, encSaltSize,
                (const byte*)"SECRET", 7, "SECRET",
                salt, (int)sizeof(salt), &saltSize);
            if (rc != 0 && rc != TPM_RC_KEY) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
            }
        }
        /* An RSA salt is no larger than the digest of the tpmKey nameAlg
         * (Part 3 Sec.11.1.1) */
        if (rc == 0 && keyObj->pub.type == TPM_ALG_RSA &&
                saltSize > TPM2_GetHashDigestSize(keyObj->pub.nameAlg)) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
    }

    /* sessionKey = KDFa(authHash, bindAuth || salt, "ATH", ...) per TPM 2.0
     * Part 1 Sec.19.6.8 - bind authValue FIRST, then salt. Unbound + unsalted
     * yields an empty sessionKey. */
    if (rc == 0) {
        byte keyIn[TPM_MAX_DIGEST_SIZE * 2]; /* bindAuth || salt */
        int keyInSz = 0;

        if (bind != TPM_RH_NULL) {
            TPM2B_AUTH bindAuth;
            const byte* bindAuthVal = NULL;
            int bindAuthSz = 0;
            int bindNameSz;

            XMEMSET(&bindAuth, 0, sizeof(bindAuth));
            FwLookupEntityAuth(ctx, bind, &bindAuthVal, &bindAuthSz);
            if (bindAuthVal == NULL) {
                rc = TPM_RC_HANDLE;
            }
            else if (bindAuthSz < 0 ||
                    bindAuthSz > (int)sizeof(bindAuth.buffer)) {
                rc = TPM_RC_FAILURE;
            }
            else {
                /* an authValue is used without its trailing zeros */
                while (bindAuthSz > 0 && bindAuthVal[bindAuthSz - 1] == 0) {
                    bindAuthSz--;
                }
                bindAuth.size = (UINT16)bindAuthSz;
                if (bindAuthSz > 0) {
                    XMEMCPY(bindAuth.buffer, bindAuthVal, bindAuthSz);
                }
                bindNameSz = FwGetEntityName(ctx, bind,
                    sess->bindName.name,
                    (int)sizeof(sess->bindName.name));
                if (bindNameSz < 0) {
                    rc = TPM_RC_HANDLE;
                }
                else {
                    sess->bindName.size = (UINT16)bindNameSz;
                    sess->bindHandle = bind;
                    sess->isBound = 1;
                }
            #ifndef FWTPM_NO_DA
                if (rc == 0) {
                    sess->isLockoutBound = bind == TPM_RH_LOCKOUT;
                    sess->isDaBound = !FwHandleIsNoDA(ctx, bind);
                }
            #endif
            }
            if (rc == 0 && bindAuth.size > 0) {
                if (keyInSz + bindAuth.size <= (int)sizeof(keyIn)) {
                    XMEMCPY(keyIn + keyInSz, bindAuth.buffer, bindAuth.size);
                    keyInSz += bindAuth.size;
                }
            }
            /* Retain the bind authValue: parameter encryption appends it to
             * the key when the session authorizes its own bind entity. */
            if (rc == 0) {
                XMEMCPY(&sess->bindAuth, &bindAuth, sizeof(TPM2B_AUTH));
            }
            TPM2_ForceZero(&bindAuth, sizeof(bindAuth));
        }
        /* Then append salt if present */
        if (rc == 0 && saltSize > 0) {
            if (keyInSz + saltSize <= (int)sizeof(keyIn) &&
                saltSize <= (int)sizeof(salt)) {
                XMEMCPY(keyIn + keyInSz, salt, saltSize);
                keyInSz += saltSize;
            }
        }

        if (rc == 0 && saltSize == 0 && bind == TPM_RH_NULL) {
            /* Unsalted AND unbound: sessionKey is empty per spec */
            sess->sessionKey.size = 0;
        }
        else if (rc == 0) {
            /* Salted and/or bound: compute the sessionKey. For a session
             * bound to an entity with an EmptyAuth, keyInSz is 0 here and
             * KDFa runs over a zero-length key input - the sessionKey is
             * still computed (Part 1 Bound Session Key Generation). */
            int sessKeyRc;
            sess->sessionKey.size = (UINT16)nonceSize;
            sessKeyRc = TPM2_KDFa_ex(authHash,
                keyIn, keyInSz, "ATH",
                sess->nonceTPM.buffer, sess->nonceTPM.size,
                nonceCaller, nonceCallerSize,
                sess->sessionKey.buffer, nonceSize);
            if (sessKeyRc != nonceSize) {
                rc = TPM_RC_FAILURE;
            }
        }
        TPM2_ForceZero(keyIn, sizeof(keyIn));
    }

    /* If bound to an entity, note for future bind exclusion */
    if (rc == 0 && bind != TPM_RH_NULL) {
        /* Bind entity auth is incorporated into session key via KDFa above.
         * Per TPM 2.0 Part 1 Section 19.6.8, when the session is used to
         * authorize the bound entity, authValue should be excluded from the
         * HMAC key (since it's already in the session key). */
    }

    /* Initialize policy digest to zero for policy/trial sessions */
    if (rc == 0) {
        if (sessionType == TPM_SE_POLICY || sessionType == TPM_SE_TRIAL) {
            sess->policyDigest.size = nonceSize;
            XMEMSET(sess->policyDigest.buffer, 0, nonceSize);
            sess->startTime = FwTimeMs(ctx);
            sess->timeEpochCount = FwTimeEpoch(ctx);
        }
    }

    /* Build response */
    if (rc == 0) {
        /* sessionHandle(U32) + nonceTPM(TPM2B) */
        TPM2_Packet_AppendU32(rsp, sessHandle);
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, sess->nonceTPM.size);
        TPM2_Packet_AppendBytes(rsp, sess->nonceTPM.buffer,
            sess->nonceTPM.size);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    /* Cleanup on error: free session if it was allocated */
    if (rc != 0 && sess != NULL) {
        FwFreeSession(ctx, sess);
    }
    TPM2_ForceZero(salt, sizeof(salt));
#ifdef WOLFTPM_SMALL_STACK
    if (encSalt != NULL) {
        TPM2_ForceZero(encSalt, FWTPM_MAX_PUB_BUF);
    }
#else
    TPM2_ForceZero(encSalt, FWTPM_MAX_PUB_BUF);
#endif
    FWTPM_FREE_BUF(encSalt);
    return rc;
}

#ifndef FWTPM_NO_POLICY
/* --- TPM2_PolicyGetDigest (CC 0x0189) --- */
static TPM_RC FwCmd_PolicyGetDigest(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle;
    FWTPM_Session* sess;
    int paramSzPos;

    (void)cmdSize;

    /* Parse handle */
    sessHandle = FwGetU32(cmd);

    /* Skip auth area if present (TPM_ST_SESSIONS) */
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: PolicyGetDigest(session=0x%x)\n", sessHandle);
#endif

    sess = FwFindSession(ctx, sessHandle);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }

    /* Only policy/trial sessions have a policy digest */
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        /* Build response */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* policyDigest (TPM2B_DIGEST) */
        TPM2_Packet_AppendU16(rsp, sess->policyDigest.size);
        TPM2_Packet_AppendBytes(rsp, sess->policyDigest.buffer,
            sess->policyDigest.size);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

static void FwResetPolicyData(FWTPM_Session* sess)
{
    XMEMSET(sess->policyDigest.buffer, 0, sess->policyDigest.size);
    sess->isPasswordPolicy = 0;
    sess->isAuthValuePolicy = 0;
    sess->isPPRequired = 0;
    sess->timeout = 0;
    sess->cpHashA.size = 0;
    sess->nameHash.size = 0;
    sess->requiredLocality = 0;
    sess->hasRequiredLocality = 0;
    sess->commandCode = 0;
    sess->templateHash.size = 0;
    sess->paramHash.size = 0;
    sess->checkNvWritten = 0;
    sess->nvWrittenState = 0;
    sess->pcrUpdateCounter = 0;
    sess->hasPcrUpdateCounter = 0;
    #ifdef WOLFTPM_SPDM
    sess->checkSecureChannel = 0;
    sess->checkReqKey = 0;
    sess->checkTpmKey = 0;
    sess->scKeyNameHash.size = 0;
    #endif
}

/* --- TPM2_PolicyRestart (CC 0x0180) --- */
static TPM_RC FwCmd_PolicyRestart(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle;
    FWTPM_Session* sess;

    /* Parse handle */
    sessHandle = FwGetU32(cmd);

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: PolicyRestart(session=0x%x)\n", sessHandle);
#endif

    sess = FwFindSession(ctx, sessHandle);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0) {
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    }

    /* Only policy/trial sessions can be restarted */
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        FwResetPolicyData(sess);

        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyPCR (CC 0x017F) --- */
static TPM_RC FwCmd_PolicyPCR(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle;
    UINT16 pcrDigestSize;
    byte pcrDigest[TPM_MAX_DIGEST_SIZE];
    byte liveDigest[TPM_MAX_DIGEST_SIZE];
    TPML_PCR_SELECTION pcrs;
    FWTPM_Session* sess = NULL;
    int digestSz = 0;
    byte pcrsBuf[128]; /* Serialized PCR selection */
    TPM2_Packet tmpPkt;
    int pcrsSz = 0;
    UINT32 ccPolicyPCR = TPM_CC_PolicyPCR;
    byte ccBuf[4];
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    int hashInit = 0;
    enum wc_HashType wcHash;
    int i, j;
    int bankIdx, pcrDSz;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    XMEMSET(&pcrs, 0, sizeof(pcrs));

    /* Parse handle */
    sessHandle = FwGetU32(cmd);

    /* Skip auth area if present */
    if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse pcrDigest (TPM2B) */
    if (rc == 0) {
        rc = FwPolicyParseTpm2b(cmd, cmdSize, pcrDigest,
            (UINT16)sizeof(pcrDigest), &pcrDigestSize);
    }

    /* Parse PCR selection */
    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePcrSelection(cmd, cmdSize),
            TPM_RC_P | TPM_RC_2);
    }
    if (rc == 0) {
        TPM2_Packet_ParsePCR(cmd, &pcrs);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: PolicyPCR(session=0x%x, digestSz=%d, pcrCount=%d)\n",
            sessHandle, pcrDigestSize, pcrs.count);
    }
#endif

    if (rc == 0) {
        sess = FwFindSession(ctx, sessHandle);
        if (sess == NULL) {
            rc = TPM_RC_VALUE;
        }
    }

    if (rc == 0) {
        if (sess->sessionType != TPM_SE_POLICY &&
            sess->sessionType != TPM_SE_TRIAL) {
            rc = TPM_RC_AUTH_TYPE;
        }
    }

    if (rc == 0) {
        digestSz = TPM2_GetHashDigestSize(sess->authHash);
        if (digestSz == 0) {
            rc = TPM_RC_HASH;
        }
    }

    /* PCR that are not allocated are CLEAR in the selection the policy
     * covers (Part 3 Sec.23.7) */
    for (i = 0; rc == 0 && i < (int)pcrs.count; i++) {
        bankIdx = FwGetPcrBankIndex(pcrs.pcrSelections[i].hash);
        for (j = 0; j < pcrs.pcrSelections[i].sizeofSelect; j++) {
            pcrs.pcrSelections[i].pcrSelect[j] &=
                FwPcrAllocatedMask(ctx, bankIdx, j);
        }
    }

    /* A PCR change since this session's last PolicyPCR invalidates it */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY &&
        sess->hasPcrUpdateCounter &&
        sess->pcrUpdateCounter != ctx->pcrUpdateCounter) {
        rc = TPM_RC_PCR_CHANGED;
    }

    /* Compute the digest of the selected PCRs when none was supplied, and
     * always for a real policy session so a supplied digest is verified
     * against the live PCR values rather than trusted (Part 3 Sec.23.7). */
    if (rc == 0 && (pcrDigestSize == 0 || sess->sessionType == TPM_SE_POLICY)) {
        /* Hash together all selected PCR values */
        wcHash = FwGetWcHashType(sess->authHash);
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
        if (rc == 0) {
            for (i = 0; i < (int)pcrs.count; i++) {
                bankIdx = FwGetPcrBankIndex(pcrs.pcrSelections[i].hash);
                pcrDSz = TPM2_GetHashDigestSize(
                    pcrs.pcrSelections[i].hash);
                if (bankIdx < 0 || pcrDSz == 0)
                    continue;
                for (j = 0; j < IMPLEMENTATION_PCR && rc == 0; j++) {
                    if (j / 8 < pcrs.pcrSelections[i].sizeofSelect &&
                        (pcrs.pcrSelections[i].pcrSelect[j / 8] &
                            (1 << (j % 8)))) {
                        if (wc_HashUpdate(hashCtx, wcHash,
                                FWTPM_PCR_DIGEST(ctx, j, bankIdx),
                                pcrDSz) != 0) {
                            rc = TPM_RC_FAILURE;
                        }
                    }
                }
            }
            if (rc == 0 && wc_HashFinal(hashCtx, wcHash, liveDigest) != 0) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == 0 && pcrDigestSize != 0 &&
                (pcrDigestSize != digestSz ||
                 TPM2_ConstantCompare(pcrDigest, liveDigest, digestSz) != 0)) {
                rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
            }
            if (rc == 0) {
                pcrDigestSize = (UINT16)digestSz;
                XMEMCPY(pcrDigest, liveDigest, digestSz);
            }
        }
        if (hashInit) {
            wc_HashFree(hashCtx, wcHash);
            hashInit = 0;
        }
    }

    /* Serialize PCR selection for policy digest computation */
    if (rc == 0) {
        tmpPkt.buf = pcrsBuf;
        tmpPkt.pos = 0;
        tmpPkt.size = sizeof(pcrsBuf);
        TPM2_Packet_AppendPCR(&tmpPkt, &pcrs);
        pcrsSz = tmpPkt.pos;
    }

    /* Extend policy digest:
     * policyDigest = H(policyDigest || TPM_CC_PolicyPCR || pcrs || pcrDigest) */
    if (rc == 0) {
        wcHash = FwGetWcHashType(sess->authHash);
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }

    if (rc == 0) {
        /* Old policy digest */
        wc_HashUpdate(hashCtx, wcHash,
            sess->policyDigest.buffer, sess->policyDigest.size);

        /* Command code (big-endian) */
        FwStoreU32BE(ccBuf, ccPolicyPCR);
        wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);

        /* Serialized PCR selection */
        wc_HashUpdate(hashCtx, wcHash, pcrsBuf, pcrsSz);

        /* PCR digest */
        wc_HashUpdate(hashCtx, wcHash, pcrDigest, pcrDigestSize);

        if (wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            sess->policyDigest.size = digestSz;
            if (sess->sessionType == TPM_SE_POLICY) {
                sess->pcrUpdateCounter = ctx->pcrUpdateCounter;
                sess->hasPcrUpdateCounter = 1;
            }
        }
    }
    if (hashInit) {
        wc_HashFree(hashCtx, wcHash);
    }

    /* No response parameters for PolicyPCR */
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    FWTPM_FREE_VAR(hashCtx);
    return rc;
}
#endif /* !FWTPM_NO_POLICY */

/* --- TPM2_Unseal (CC 0x015E) --- */
/* Returns the sealed data from a KEYEDHASH object created with sensitive.data.
 * Authorization is verified by the session matching the object's authPolicy. */
static TPM_RC FwCmd_Unseal(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 itemHandle;
    FWTPM_Object* obj;
    int paramSzPos;
    (void)cmdSize;

    itemHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: Unseal(handle=0x%x)\n", itemHandle);
#endif

    obj = FwFindObject(ctx, itemHandle);
    if (obj == NULL) {
        rc = TPM_RC_HANDLE;
    }

    if (rc == 0 && obj->pub.type != TPM_ALG_KEYEDHASH) {
        rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
    }
    /* Per TPM 2.0 Part 3 Section 12.7.1: Unseal requires that the object
     * has none of restricted, sign and decrypt (sealed data, not a key) */
    if (rc == 0) {
        if (obj->pub.objectAttributes & (TPMA_OBJECT_restricted |
                TPMA_OBJECT_sign | TPMA_OBJECT_decrypt)) {
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
        }
    }

    if (rc == 0) {
        /* Response: outData (TPM2B_SENSITIVE_DATA) = the sealed bytes */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, (UINT16)obj->privKeySize);
        if (obj->privKeySize > 0) {
            TPM2_Packet_AppendBytes(rsp, obj->privKey, obj->privKeySize);
        }
        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

#ifndef FWTPM_NO_POLICY
/* ================================================================== */
/* Policy Engine Commands                                              */
/* ================================================================== */

/* Helper: extend session policyDigest = H(policyDigest || cc32be || extra...) */
/* Stage 1: policyDigest = H(policyDigest || cc || name)
 * Stage 2 (if hasRef): policyDigest = H(policyDigest || policyRef)
 * Per TPM 2.0 spec Part 3, PolicyContextUpdate always does stage 2 when
 * policyRef is passed (even if empty). PolicySecret and PolicySigned pass
 * policyRef; other policy commands do not. */
static int FwPolicyExtend(FWTPM_Session* sess, UINT32 cc,
    const byte* name, int nameSz,
    const byte* policyRef, int policyRefSz, int hasRef)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(sess->authHash);
    int digestSz = TPM2_GetHashDigestSize(sess->authHash);
    byte ccBuf[4];

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0 && digestSz <= 0) {
        rc = TPM_RC_HASH;
    }

    /* Stage 1: H(policyDigest || commandCode || name) */
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        wc_HashUpdate(hashCtx, wcHash,
            sess->policyDigest.buffer, sess->policyDigest.size);
        FwStoreU32BE(ccBuf, cc);
        wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);
        if (name != NULL && nameSz > 0) {
            wc_HashUpdate(hashCtx, wcHash, name, nameSz);
        }
        wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer);
        sess->policyDigest.size = (UINT16)digestSz;
        wc_HashFree(hashCtx, wcHash);
    }

    /* Stage 2: H(policyDigest || policyRef) — always done when hasRef is set,
     * even if policyRef is empty (matches MS reference PolicyContextUpdate) */
    if (rc == 0 && hasRef) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            wc_HashUpdate(hashCtx, wcHash,
                sess->policyDigest.buffer, sess->policyDigest.size);
            if (policyRef != NULL && policyRefSz > 0) {
                wc_HashUpdate(hashCtx, wcHash, policyRef, policyRefSz);
            }
            wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer);
            wc_HashFree(hashCtx, wcHash);
        }
    }

    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* FwRspNoParams is now defined at the top of the file */

#endif /* !FWTPM_NO_POLICY (resume below for policy NV commands) */

/* NV handle error codes (used by policy and NV commands) */
#define FW_NV_HANDLE_ERR_1  (TPM_RC_HANDLE | TPM_RC_1)  /* 1st handle invalid */
#define FW_NV_HANDLE_ERR_2  (TPM_RC_HANDLE | TPM_RC_2)  /* 2nd handle invalid */

#ifndef FWTPM_NO_POLICY
/* Helper: parse session handle + skip auth area, return session */
static FWTPM_Session* FwPolicyParseSession(FWTPM_CTX* ctx,
    TPM2_Packet* cmd, int cmdSize, UINT16 cmdTag)
{
    UINT32 sessHandle;
    sessHandle = FwGetU32(cmd);
    if (cmdTag == TPM_ST_SESSIONS) {
        (void)FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }
    return FwFindSession(ctx, sessHandle);
}

/* --- TPM2_PolicyPassword (CC 0x018C) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyAuthValue), the same digest
 * as PolicyAuthValue (Part 3 Sec.23.18) */
static TPM_RC FwCmd_PolicyPassword(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    (void)cmdSize;

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyPassword(session=0x%x)\n", sess->handle);
    #endif
        if (FwPolicyExtend(sess, TPM_CC_PolicyAuthValue, NULL, 0,
                NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        sess->isPasswordPolicy = 1;
        sess->isAuthValuePolicy = 0;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyAuthValue (CC 0x016B) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyAuthValue) */
static TPM_RC FwCmd_PolicyAuthValue(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    (void)cmdSize;

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyAuthValue(session=0x%x)\n", sess->handle);
    #endif
        if (FwPolicyExtend(sess, TPM_CC_PolicyAuthValue, NULL, 0,
                NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        sess->isAuthValuePolicy = 1;
        sess->isPasswordPolicy = 0;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyCommandCode (CC 0x016C) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyCommandCode || commandCode) */
static TPM_RC FwCmd_PolicyCommandCode(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT32 commandCode;
    byte ccBuf[4];
    (void)cmdSize;

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }

    if (rc == 0) {
        commandCode = FwGetU32(cmd);
        rc = FwParamLast(cmd, TPM_RC_1);

        if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
            sess->sessionType != TPM_SE_TRIAL) {
            rc = TPM_RC_AUTH_TYPE;
        }
    }
    /* A session may only be bound to one command code */
    if (rc == 0 && sess->commandCode != 0 &&
        sess->commandCode != commandCode) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && !FwCommandIsImplemented(commandCode)) {
        rc = TPM_RC_POLICY_CC | TPM_RC_P | TPM_RC_1;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyCommandCode(session=0x%x, cc=0x%x)\n",
            sess->handle, commandCode);
    #endif

        FwStoreU32BE(ccBuf, commandCode);
        if (FwPolicyExtend(sess, TPM_CC_PolicyCommandCode, ccBuf, 4,
                NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        sess->commandCode = commandCode;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyOR (CC 0x0171) --- */
/* Replaces policyDigest with H(0x00...00 || CC_PolicyOR || d0 || d1 || ...).
 * Current policyDigest must match one of the provided branches. */
static TPM_RC FwCmd_PolicyOR(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle, digestCount;
    byte digests[8][TPM_MAX_DIGEST_SIZE];
    UINT16 digestSizes[8];
    FWTPM_Session* sess = NULL;
    int i, found = 0, dSz = 0;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    int hashInit = 0;
    enum wc_HashType wcHash;
    byte ccBuf[4];
    byte zeroBuf[TPM_MAX_DIGEST_SIZE];
    UINT32 ccPolicyOR = TPM_CC_PolicyOR;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    sessHandle = FwGetU32(cmd);
    if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        digestCount = FwGetU32(cmd);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (digestCount < 2 || digestCount > 8) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        sess = FwFindSession(ctx, sessHandle);
        if (sess == NULL) {
            rc = TPM_RC_VALUE;
        }
    }
    if (rc == 0) {
        if (sess->sessionType != TPM_SE_POLICY &&
            sess->sessionType != TPM_SE_TRIAL) {
            rc = TPM_RC_AUTH_TYPE;
        }
    }
    /* Per TPM 2.0 Part 3 Section 23.6: a digest of another size is not an
     * error, it only cannot match policyDigest */
    if (rc == 0) {
        for (i = 0; i < (int)digestCount; i++) {
            rc = FwPolicyParseTpm2b(cmd, cmdSize, digests[i],
                (UINT16)sizeof(digests[i]), &digestSizes[i]);
            if (rc == TPM_RC_SIZE) {
                rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
            }
            if (rc != 0) {
                break;
            }
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0) {
        dSz = TPM2_GetHashDigestSize(sess->authHash);
        if (dSz <= 0) {
            rc = TPM_RC_HASH;
        }
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyOR(session=0x%x, count=%d)\n",
            sessHandle, digestCount);
    #endif

        /* For non-trial sessions: current policyDigest must match one branch */
        if (sess->sessionType == TPM_SE_POLICY) {
            for (i = 0; i < (int)digestCount; i++) {
                if (digestSizes[i] == sess->policyDigest.size &&
                    TPM2_ConstantCompare(digests[i], sess->policyDigest.buffer,
                        sess->policyDigest.size) == 0) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                rc = TPM_RC_VALUE;
            }
        }
    }

    /* New policyDigest = H(0x00...0 || CC_PolicyOR || d0 || d1 || ...) */
    if (rc == 0) {
        wcHash = FwGetWcHashType(sess->authHash);
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }

    if (rc == 0) {
        XMEMSET(zeroBuf, 0, dSz);
        wc_HashUpdate(hashCtx, wcHash, zeroBuf, dSz);

        FwStoreU32BE(ccBuf, ccPolicyOR);
        wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);

        for (i = 0; i < (int)digestCount; i++) {
            if (digestSizes[i] > 0)
                wc_HashUpdate(hashCtx, wcHash, digests[i], digestSizes[i]);
        }

        wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer);
        sess->policyDigest.size = (UINT16)dSz;
    }

    if (hashInit) {
        wc_HashFree(hashCtx, wcHash);
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

#define FWTPM_POLICY_TICKET_RESET_BIT (((UINT64)1) << 63)

/* Build the authenticated data following TPM_ST_AUTH_* for an authorization
 * ticket. */
static int FwBuildPolicyTicketData(FWTPM_CTX* ctx, UINT64 timeout,
    int expiresOnReset, const byte* cpHash, UINT16 cpHashSz,
    const byte* policyRef, UINT16 policyRefSz,
    const byte* authName, UINT16 authNameSz,
    byte* out, int outCap, int* outSz)
{
    int pos = 0;
    int needed = cpHashSz + policyRefSz + authNameSz + 8 + 8 +
        (int)sizeof(ctx->timeEpoch);
    UINT64 epoch = ((UINT64)ctx->resetCount << 32) | ctx->restartCount;

    if (expiresOnReset) {
        needed += 4;
    }
    if (needed > outCap) {
        return BUFFER_E;
    }
    if (cpHashSz > 0) {
        XMEMCPY(out + pos, cpHash, cpHashSz);
        pos += cpHashSz;
    }
    if (policyRefSz > 0) {
        XMEMCPY(out + pos, policyRef, policyRefSz);
        pos += policyRefSz;
    }
    if (authNameSz > 0) {
        XMEMCPY(out + pos, authName, authNameSz);
        pos += authNameSz;
    }
    FwStoreU64BE(out + pos, timeout);
    pos += 8;
    FwStoreU64BE(out + pos, epoch);
    pos += 8;
    XMEMCPY(out + pos, ctx->timeEpoch, sizeof(ctx->timeEpoch));
    pos += (int)sizeof(ctx->timeEpoch);
    if (expiresOnReset) {
        FwStoreU32BE(out + pos, ctx->resetCount);
        pos += 4;
    }
    *outSz = pos;
    return 0;
}

/* cpHash, nameHash, pHash and templateHash share one slot of the session.
 * Returns the digest that is in it, or NULL when it is empty. */
static const TPM2B_DIGEST* FwPolicyHashSlot(const FWTPM_Session* sess)
{
    if (sess->cpHashA.size > 0) {
        return &sess->cpHashA;
    }
    if (sess->nameHash.size > 0) {
        return &sess->nameHash;
    }
    if (sess->paramHash.size > 0) {
        return &sess->paramHash;
    }
    if (sess->templateHash.size > 0) {
        return &sess->templateHash;
    }
    return NULL;
}

/* cpHashA of PolicySigned, PolicySecret and PolicyTicket is held to the
 * digest in the slot, of whatever kind it is. */
static TPM_RC FwPolicyCheckCpHashA(const FWTPM_Session* sess,
    const byte* cpHashA, UINT16 cpHashASz)
{
    const TPM2B_DIGEST* slot = FwPolicyHashSlot(sess);

    if (slot != NULL && (slot->size != cpHashASz ||
            TPM2_ConstantCompare(slot->buffer, cpHashA, cpHashASz) != 0)) {
        return TPM_RC_CPHASH;
    }
    return TPM_RC_SUCCESS;
}

/* cpHashA becomes the cpHash of the session and the value of the slot */
static void FwPolicySetCpHashA(FWTPM_Session* sess, const byte* cpHashA,
    UINT16 cpHashASz)
{
    sess->cpHashA.size = cpHashASz;
    XMEMCPY(sess->cpHashA.buffer, cpHashA, cpHashASz);
    if (sess->nameHash.size > 0) {
        sess->nameHash = sess->cpHashA;
    }
    if (sess->paramHash.size > 0) {
        sess->paramHash = sess->cpHashA;
    }
    if (sess->templateHash.size > 0) {
        sess->templateHash = sess->cpHashA;
    }
}

/* Authorization timeout in ms for a non-zero expiration, which is signed
 * seconds. With nonceTPM it is relative to the session start; without
 * nonceTPM it is an absolute TPM time in seconds. */
static UINT64 FwPolicyAuthTimeout(const FWTPM_Session* sess,
    INT32 expiration, UINT16 nonceTpmSz, UINT64 now)
{
    UINT64 seconds = (expiration < 0) ?
        (UINT64)(0u - (UINT32)expiration) : (UINT64)(UINT32)expiration;

    if (nonceTpmSz > 0) {
        return sess->startTime + (seconds * 1000u);
    }
    /* Part 3 23.2.2 defines this as absolute seconds, not a duration from
     * now. Keep the current millisecond remainder so conversion does not
     * make the authorization expire early. */
    return (seconds * 1000u) + (now % 1000u);
}

/* Hierarchy whose proof authenticates a ticket for an entity. */
static UINT32 FwGetEntityHierarchy(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    UINT32 hType = handle & 0xFF000000;

    if (handle == TPM_RH_PLATFORM || handle == TPM_RH_ENDORSEMENT ||
            handle == TPM_RH_NULL) {
        return handle;
    }
#ifndef FWTPM_NO_NV
    if (FW_IS_NV_HANDLE(handle)) {
        FWTPM_NvIndex* nv = FwFindNvIndex(ctx, handle);
        if (nv != NULL &&
                (nv->nvPublic.attributes & TPMA_NV_PLATFORMCREATE)) {
            return TPM_RH_PLATFORM;
        }
        return TPM_RH_OWNER;
    }
#endif
    if (hType == (TRANSIENT_FIRST & 0xFF000000) ||
            hType == (PERSISTENT_FIRST & 0xFF000000)) {
        FWTPM_Object* obj = FwFindObject(ctx, handle);
        if (obj != NULL) {
            return obj->hierarchy;
        }
        return TPM_RH_NULL;
    }
    return TPM_RH_OWNER;
}

/* --- TPM2_PolicySecret (CC 0x0151) --- */
/* Proves knowledge of authHandle's auth value.
 * policyDigest = H(policyDigest || CC_PolicySecret || entityName || policyRef) */
static TPM_RC FwCmd_PolicySecret(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle, sessHandle;
    UINT16 nonceTpmSz, cpHashASz, policyRefSz = 0;
    INT32 expiration;
    byte policyRef[64];
    byte nonceTpmBuf[TPM_MAX_DIGEST_SIZE];
    byte cpHashBuf[TPM_MAX_DIGEST_SIZE];
    byte entityName[sizeof(TPM2B_NAME)];
    byte ticketData[TPM_MAX_DIGEST_SIZE + 64 + sizeof(TPM2B_NAME) + 20 +
        FWTPM_SEED_SIZE];
    byte ticketHmac[TPM_MAX_DIGEST_SIZE];
    int entityNameSz = 0;
    FWTPM_Session* sess;
    UINT64 authTimeout = 0;
    UINT64 wireTimeout = 0;
    UINT64 now = 0;
    UINT32 ticketHierarchy = TPM_RH_NULL;
    int ticketDataSz = 0;
    int ticketHmacSz = 0;
    int expiresOnReset = 0;
    int paramSzPos;
    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    sessHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* authHandle is a TPMI_DH_ENTITY: of the permanent handles only the
     * hierarchies and lockout, and no session (Part 2 Sec.9.6). */
    if (rc == 0 && authHandle != TPM_RH_OWNER &&
            authHandle != TPM_RH_ENDORSEMENT &&
            authHandle != TPM_RH_PLATFORM && authHandle != TPM_RH_LOCKOUT &&
            (authHandle & HR_RANGE_MASK) != HR_PCR &&
            (authHandle & HR_RANGE_MASK) != HR_NV_INDEX &&
            (authHandle & HR_RANGE_MASK) != HR_TRANSIENT &&
            (authHandle & HR_RANGE_MASK) != HR_PERSISTENT) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    if (rc == 0) {
        nonceTpmSz = FwGetU16(cmd);
        if (nonceTpmSz > (UINT16)sizeof(nonceTpmBuf)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (nonceTpmSz > 0) {
            TPM2_Packet_ParseBytes(cmd, nonceTpmBuf, nonceTpmSz);
        }
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &cpHashASz);
        if (cpHashASz > (UINT16)sizeof(cpHashBuf)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (cpHashASz > 0) {
            TPM2_Packet_ParseBytes(cmd, cpHashBuf, cpHashASz);
        }
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &policyRefSz);
        if (policyRefSz > (UINT16)sizeof(policyRef)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (policyRefSz > 0) {
            TPM2_Packet_ParseBytes(cmd, policyRef, policyRefSz);
        }
        rc = FwParamRead(cmd, TPM_RC_3);
    }
    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, (UINT32*)&expiration);
        rc = FwParamLast(cmd, TPM_RC_4);

    #ifdef DEBUG_WOLFTPM
        if (rc == 0) {
            printf("fwTPM: PolicySecret(authHandle=0x%x, session=0x%x)\n",
                authHandle, sessHandle);
        }
    #endif

        if (rc == 0) {
            sess = FwFindSession(ctx, sessHandle);
            if (sess == NULL) {
                rc = TPM_RC_VALUE;
            }
        }
    }

    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    /* A supplied nonceTPM must match the session nonce (Part 3 Sec.23.4),
     * preventing replay of a PolicySecret authorization to another session. */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && nonceTpmSz > 0) {
        if (nonceTpmSz != sess->nonceTPM.size ||
                TPM2_ConstantCompare(nonceTpmBuf, sess->nonceTPM.buffer,
                    nonceTpmSz) != 0) {
            rc = TPM_RC_NONCE | TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && expiration != 0) {
        now = FwTimeMs(ctx);
        authTimeout = FwPolicyAuthTimeout(sess, expiration, nonceTpmSz, now);
        if (authTimeout < now || sess->timeEpochCount != FwTimeEpoch(ctx)) {
            rc = TPM_RC_EXPIRED | TPM_RC_P | TPM_RC_4;
        }
    }

    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && cpHashASz > 0 &&
            cpHashASz != sess->policyDigest.size) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
    }

    /* Validate the lock-once cpHash constraint before changing the policy. */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && cpHashASz > 0) {
        rc = FwPolicyCheckCpHashA(sess, cpHashBuf, cpHashASz);
    }

    if (rc == 0) {
        /* Auth verification for authHandle is handled by the command dispatch
         * framework (FWTPM_ProcessCommand) via the authorization area, not
         * within this handler. PolicySecret extends the policy digest after
         * the dispatch layer has already validated the caller's auth. */

        /* Build entity name */
        entityNameSz = FwGetEntityName(ctx, authHandle,
            entityName, (int)sizeof(entityName));
        if (entityNameSz < 0) {
            rc = TPM_RC_HANDLE | TPM_RC_1;
        }
    }

    /* A negative expiration returns a reusable authorization ticket, but an
     * object without a Name gets a NULL Ticket (Part 3 Sec.12.3.1). */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && expiration < 0 &&
            entityNameSz > 0) {
        ticketHierarchy = FwGetEntityHierarchy(ctx, authHandle);
        expiresOnReset = (nonceTpmSz == 0);
        if (FwBuildPolicyTicketData(ctx, authTimeout, expiresOnReset,
                cpHashBuf, cpHashASz, policyRef, policyRefSz,
                entityName, (UINT16)entityNameSz,
                ticketData, (int)sizeof(ticketData), &ticketDataSz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = FwComputeTicketHmac(ctx, ticketHierarchy,
                CONTEXT_INTEGRITY_HASH_ALG, TPM_ST_AUTH_SECRET,
                ticketData, ticketDataSz, NULL, 0,
                ticketHmac, &ticketHmacSz);
        }
        wireTimeout = authTimeout;
        if (expiresOnReset) {
            wireTimeout |= FWTPM_POLICY_TICKET_RESET_BIT;
        }
    }

    if (rc == 0 && FwPolicyExtend(sess, TPM_CC_PolicySecret,
            entityName, entityNameSz,
            policyRef, policyRefSz, 1) != 0) {
        rc = TPM_RC_FAILURE;
    }

    /* Bind the command to cpHashA so policy enforcement can verify it. */
    if (rc == 0 && cpHashASz > 0) {
        FwPolicySetCpHashA(sess, cpHashBuf, cpHashASz);
    }
    if (rc == 0 && authTimeout != 0 &&
            (sess->timeout == 0 || authTimeout < sess->timeout)) {
        sess->timeout = authTimeout;
    }

    if (rc == 0) {
        /* Response: timeout(TPM2B) + ticket(TPMT_TK_AUTH) */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        if (expiration < 0 && sess->sessionType == TPM_SE_POLICY &&
                entityNameSz > 0) {
            TPM2_Packet_AppendU16(rsp, 8);
            TPM2_Packet_AppendU64(rsp, wireTimeout);
            TPM2_Packet_AppendU16(rsp, TPM_ST_AUTH_SECRET);
            TPM2_Packet_AppendU32(rsp, ticketHierarchy);
            TPM2_Packet_AppendU16(rsp, (UINT16)ticketHmacSz);
            TPM2_Packet_AppendBytes(rsp, ticketHmac, ticketHmacSz);
        }
        else {
            TPM2_Packet_AppendU16(rsp, 0);
            TPM2_Packet_AppendU16(rsp, TPM_ST_AUTH_SECRET);
            TPM2_Packet_AppendU32(rsp, TPM_RH_NULL);
            TPM2_Packet_AppendU16(rsp, 0);
        }
        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(ticketHmac, sizeof(ticketHmac));

    return rc;
}

/* --- TPM2_PolicyAuthorize (CC 0x016A) --- */
/* Replaces policyDigest with H(approvedPolicy || CC_PolicyAuthorize ||
 * keySignName || policyRef) after verifying a ticket. */
static TPM_RC FwCmd_PolicyAuthorize(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle;
    UINT16 approvedPolicySz, policyRefSz, keySignNameSz;
    byte approvedPolicy[TPM_MAX_DIGEST_SIZE];
    byte policyRef[64];
    byte keySignName[sizeof(TPM2B_NAME)];
    UINT16 ticketTag, ticketDigestSz = 0;
#ifdef WOLFTPM_PQC
    TPMI_ALG_HASH ticketMetaAlg = TPM_ALG_NULL;
#endif
    byte ticketMetadata[2];
    int ticketMetadataSz = 0;
    int validTicketTag;
    UINT32 ticketHier;
    byte ticketDigest[TPM_MAX_DIGEST_SIZE];
    FWTPM_Session* sess = NULL;
    int dSz = 0;
    int match = 0;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    FWTPM_DECLARE_BUF(ticketInput,
        TPM_MAX_DIGEST_SIZE + sizeof(policyRef) + sizeof(TPM2B_NAME));
    int hashInit = 0;
    enum wc_HashType wcHash = WC_HASH_TYPE_NONE;
    byte ccBuf[4];
    UINT32 cc = TPM_CC_PolicyAuthorize;
    TPMI_ALG_HASH keyNameAlg = TPM_ALG_SHA256; /* from keySignName */
    int keyNameDigestSz = 0;
    (void)cmdSize;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);
    FWTPM_ALLOC_BUF(ticketInput,
        TPM_MAX_DIGEST_SIZE + sizeof(policyRef) + sizeof(TPM2B_NAME));

    sessHandle = FwGetU32(cmd);
    if (rc == 0)
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    approvedPolicySz = FwGetU16(cmd);
    if (approvedPolicySz > sizeof(approvedPolicy)) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0) {
        if (approvedPolicySz > 0)
            TPM2_Packet_ParseBytes(cmd, approvedPolicy, approvedPolicySz);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &policyRefSz);
        if (policyRefSz > sizeof(policyRef)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
        }
    }
    if (rc == 0) {
        if (policyRefSz > 0)
            TPM2_Packet_ParseBytes(cmd, policyRef, policyRefSz);
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        keySignNameSz = FwGetU16(cmd);
        if (keySignNameSz > sizeof(keySignName)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        if (keySignNameSz > 0)
            TPM2_Packet_ParseBytes(cmd, keySignName, keySignNameSz);
        rc = FwParamRead(cmd, TPM_RC_3);
    }
    if (rc == 0) {
        /* Extract nameAlg from keySignName (first 2 bytes, big-endian).
         * This determines the hash algorithm for legacy verified tickets. A
         * valid Name is a supported hash selector followed by exactly that
         * algorithm's digest. */
        if (keySignNameSz >= 2) {
            keyNameAlg = (TPMI_ALG_HASH)(
                ((UINT16)keySignName[0] << 8) | keySignName[1]);
            keyNameDigestSz = TPM2_GetHashDigestSize(keyNameAlg);
            if (keyNameDigestSz <= 0) {
                rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_3;
            }
            else if (keySignNameSz != (UINT16)(2 + keyNameDigestSz)) {
                rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
            }
        }
        else {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {

        /* checkTicket: tag(2) + hierarchy(4) + tag-selected metadata +
         * hmac(TPM2B). DIGEST_VERIFIED carries its hash algorithm before
         * the HMAC, while VERIFIED and MESSAGE_VERIFIED carry no metadata. */
        TPM2_Packet_ParseU16(cmd, &ticketTag);
        TPM2_Packet_ParseU32(cmd, &ticketHier);
        rc = FwParamRead(cmd, TPM_RC_4);
        validTicketTag = (ticketTag == TPM_ST_VERIFIED);
    #ifdef WOLFTPM_PQC
        validTicketTag |= (ticketTag == TPM_ST_MESSAGE_VERIFIED ||
                           ticketTag == TPM_ST_DIGEST_VERIFIED);
    #endif
        if (rc == 0 && !validTicketTag) {
            rc = TPM_RC_TAG;
        }
    #ifdef WOLFTPM_PQC
        if (rc == 0 && ticketTag == TPM_ST_DIGEST_VERIFIED &&
            ticketHier != TPM_RH_NULL) {
            ticketMetaAlg = FwGetU16(cmd);
            rc = FwParamRead(cmd, TPM_RC_4);
            if (rc == 0 && TPM2_GetHashDigestSize(ticketMetaAlg) <= 0) {
                rc = TPM_RC_HASH;
            }
            else if (rc == 0) {
                ticketMetadata[0] = (byte)(ticketMetaAlg >> 8);
                ticketMetadata[1] = (byte)ticketMetaAlg;
                ticketMetadataSz = sizeof(ticketMetadata);
            }
        }
    #endif
        if (rc == 0)
            TPM2_Packet_ParseU16(cmd, &ticketDigestSz);
        if (ticketDigestSz > sizeof(ticketDigest)) {
            rc = TPM_RC_SIZE;
        }
        else if (ticketDigestSz > 0) {
            if (cmd->pos + ticketDigestSz > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            else {
                TPM2_Packet_ParseBytes(cmd, ticketDigest, ticketDigestSz);
            }
        }
        if (rc == 0) {
            rc = FwParamLast(cmd, TPM_RC_4);
        }
        /* Look up the session before ticket verification so the ticket
         * policy below can branch on the session type. */
        if (rc == 0) {
            sess = FwFindSession(ctx, sessHandle);
            if (sess == NULL) {
                rc = TPM_RC_VALUE;
            }
        }
        if (rc == 0 &&
            sess->sessionType != TPM_SE_POLICY &&
            sess->sessionType != TPM_SE_TRIAL) {
            rc = TPM_RC_AUTH_TYPE;
        }

        /* Verify ticket HMAC per TPM 2.0 Part 3 Section 23.16:
         * 1. Compute aHash = H(approvedPolicy || policyRef)
         * 2. Ticket from VerifySignature is HMAC(proofValue, aHash || keyName)
         * 3. Recompute and compare ticket HMAC.
         * A real policy session (TPM_SE_POLICY) MUST present a valid ticket:
         * its entire security is the ticket proving VerifySignature accepted
         * a signature over approvedPolicy. Only a trial session
         * (TPM_SE_TRIAL), which authorizes nothing and merely computes a
         * policy digest, may use the NULL Ticket form (digest.size == 0) per
         * Part 2 Sec.10.6.5 — that is what tpm2-tools sends when no -t is
         * given during policy computation. Reject the NULL ticket on a real
         * session rather than skipping verification. */
        if (rc == 0 && sess->sessionType == TPM_SE_POLICY &&
            ticketDigestSz == 0) {
            rc = TPM_RC_TICKET;
        }
        if (rc == 0 && ticketDigestSz > 0) {
            int ticketInputSz = 0;
            byte expectedHmac[TPM_MAX_DIGEST_SIZE];
            int expectedSz = 0;
            wc_HashAlg aCtx;
            enum wc_HashType aWcHash;
            TPMI_ALG_HASH signedHashAlg = keyNameAlg;
            int hmacRc;
            int sizeMismatch;
            int ticketDiff;
            word32 cmpSz;
            int isMessageTicket = 0;

            /* MESSAGE_VERIFIED authenticates the raw toBeSigned value.
             * VERIFIED authenticates its nameAlg digest, and
             * DIGEST_VERIFIED authenticates the metadata-selected digest. */
        #ifdef WOLFTPM_PQC
            isMessageTicket = (ticketTag == TPM_ST_MESSAGE_VERIFIED);
            if (ticketTag == TPM_ST_DIGEST_VERIFIED)
                signedHashAlg = ticketMetaAlg;
        #endif
            if (isMessageTicket) {
                XMEMCPY(ticketInput, approvedPolicy, approvedPolicySz);
                ticketInputSz = approvedPolicySz;
                if (policyRefSz > 0) {
                    XMEMCPY(ticketInput + ticketInputSz,
                        policyRef, policyRefSz);
                    ticketInputSz += policyRefSz;
                }
            }
            else {
                aWcHash = FwGetWcHashType(signedHashAlg);
                ticketInputSz = TPM2_GetHashDigestSize(signedHashAlg);
                if (wc_HashInit(&aCtx, aWcHash) == 0) {
                    wc_HashUpdate(&aCtx, aWcHash,
                        approvedPolicy, approvedPolicySz);
                    if (policyRefSz > 0) {
                        wc_HashUpdate(&aCtx, aWcHash,
                            policyRef, policyRefSz);
                    }
                    wc_HashFinal(&aCtx, aWcHash, ticketInput);
                    wc_HashFree(&aCtx, aWcHash);
                }
                else {
                    rc = TPM_RC_FAILURE;
                }
            }

            /* Append keySignName to digestOrMessage. */
            if (rc == 0) {
                XMEMCPY(ticketInput + ticketInputSz,
                    keySignName, keySignNameSz);
                ticketInputSz += keySignNameSz;
            }

            /* Step 3: verify ticket HMAC — always run TPM2_ConstantCompare
             * so timing doesn't leak size match */
            if (rc == 0) {
                hmacRc = FwComputeTicketHmac(ctx, ticketHier,
                    CONTEXT_INTEGRITY_HASH_ALG,
                    ticketTag,
                    ticketInput, ticketInputSz,
                    ticketMetadata, ticketMetadataSz,
                    expectedHmac, &expectedSz);
                sizeMismatch = (ticketDigestSz != (UINT16)expectedSz);
                cmpSz = (ticketDigestSz < (UINT16)expectedSz) ?
                    ticketDigestSz : (word32)expectedSz;
                ticketDiff = TPM2_ConstantCompare(ticketDigest, expectedHmac,
                    cmpSz);
                if (hmacRc != 0 || (sizeMismatch | ticketDiff)) {
                #ifdef DEBUG_WOLFTPM
                    printf("fwTPM: PolicyAuthorize ticket verify failed "
                        "(tag=0x%x, hier=0x%x, ticketSz=%d, expectedSz=%d)\n",
                        ticketTag, ticketHier, ticketDigestSz, expectedSz);
                #endif
                    rc = TPM_RC_VALUE;
                }
            }
            TPM2_ForceZero(expectedHmac, sizeof(expectedHmac));
        }
    }

    if (rc == 0) {
        dSz = TPM2_GetHashDigestSize(sess->authHash);
        if (dSz <= 0) {
            rc = TPM_RC_HASH;
        }
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyAuthorize(session=0x%x, approvedPolSz=%d)\n",
            sessHandle, approvedPolicySz);
    #endif

        /* Per TPM 2.0 Part 3, Section 23.16:
         * 1. For policy sessions (not trial): verify policyDigest ==
         *    approvedPolicy
         * 2. Reset policyDigest to zero
         * 3. PolicyUpdate(CC_PolicyAuthorize, keySignName, policyRef) */

        /* Step 1: Compare current policyDigest with approvedPolicy */
        if (sess->sessionType == TPM_SE_POLICY) {
            if (approvedPolicySz == (UINT16)dSz &&
                approvedPolicySz == sess->policyDigest.size) {
                match = (TPM2_ConstantCompare(sess->policyDigest.buffer,
                    approvedPolicy, approvedPolicySz) == 0);
            }
            else if (approvedPolicySz == 0 &&
                     sess->policyDigest.size == 0) {
                match = 1;
            }
            if (!match) {
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: PolicyAuthorize: "
                    "approvedPolicy != policyDigest\n");
            #endif
                rc = TPM_RC_VALUE;
            }
        }
    }

    /* Step 2: Reset policyDigest to zero */
    if (rc == 0) {
        XMEMSET(sess->policyDigest.buffer, 0, dSz);
        sess->policyDigest.size = (UINT16)dSz;
    }

    /* Step 3: PolicyUpdate(CC_PolicyAuthorize, keySignName, policyRef)
     * Stage 1: policyDigest = H(policyDigest || CC || keySignName)
     * Stage 2: policyDigest = H(policyDigest || policyRef) */

    /* Stage 1 */
    if (rc == 0) {
        wcHash = FwGetWcHashType(sess->authHash);
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }
    if (rc == 0) {
        wc_HashUpdate(hashCtx, wcHash,
            sess->policyDigest.buffer, sess->policyDigest.size);
        FwStoreU32BE(ccBuf, cc);
        wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);
        if (keySignNameSz > 0)
            wc_HashUpdate(hashCtx, wcHash, keySignName, keySignNameSz);
        wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer);
        sess->policyDigest.size = (UINT16)dSz;
    }
    if (hashInit) {
        wc_HashFree(hashCtx, wcHash);
        hashInit = 0;
    }

    /* Stage 2: H(policyDigest || policyRef) -- always done per spec */
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }
    if (rc == 0) {
        wc_HashUpdate(hashCtx, wcHash,
            sess->policyDigest.buffer, sess->policyDigest.size);
        if (policyRefSz > 0)
            wc_HashUpdate(hashCtx, wcHash, policyRef, policyRefSz);
        wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer);
    }
    if (hashInit) {
        wc_HashFree(hashCtx, wcHash);
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }
    FWTPM_FREE_BUF(ticketInput);
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* --- TPM2_PolicyLocality (CC 0x016F) --- */
/* Extend policyDigest: H(policyDigest || TPM_CC_PolicyLocality || locality)
 * Wire: policySession (U32) → locality (U8). No auth area. */
static TPM_RC FwCmd_PolicyLocality(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle;
    UINT8 locality = 0;
    UINT8 allowedLocality = 0;
    FWTPM_Session* sess;
    byte locBuf[1];
    (void)cmdSize;

    sessHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    locality = FwGetU8(cmd);
    if (rc == 0) {
        rc = FwParamLast(cmd, TPM_RC_1);
    }

    sess = FwFindSession(ctx, sessHandle);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0 && locality == 0) {
        rc = TPM_RC_RANGE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0 && sess->hasRequiredLocality) {
        if ((sess->requiredLocality < 32) != (locality < 32)) {
            rc = TPM_RC_RANGE | TPM_RC_P | TPM_RC_1;
        }
        else if (locality < 32) {
            allowedLocality = sess->requiredLocality & locality;
            if (allowedLocality == 0) {
                rc = TPM_RC_RANGE | TPM_RC_P | TPM_RC_1;
            }
        }
        else if (sess->requiredLocality != locality) {
            rc = TPM_RC_RANGE | TPM_RC_P | TPM_RC_1;
        }
    }
    else {
        allowedLocality = locality;
    }
    if (rc == 0 && locality >= 32) {
        allowedLocality = locality;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyLocality(session=0x%x, locality=%d)\n",
            sessHandle, locality);
    #endif

        locBuf[0] = locality;
        if (FwPolicyExtend(sess, TPM_CC_PolicyLocality, locBuf, 1,
                NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            sess->requiredLocality = allowedLocality;
            sess->hasRequiredLocality = 1;
        }
    }
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

#ifdef WOLFTPM_SPDM
/* A non-empty name is nameAlg || digest and must be exactly that long. */
static TPM_RC FwSpdmCheckName(const TPM2B_NAME* name)
{
    UINT16 alg;
    int digestSz;

    if (name->size == 0) {
        return TPM_RC_SUCCESS;
    }
    if (name->size < 2) {
        return TPM_RC_SIZE;
    }
    alg = (UINT16)(((UINT16)name->name[0] << 8) | name->name[1]);
    digestSz = TPM2_GetHashDigestSize(alg);
    if (digestSz <= 0 || FwGetWcHashType(alg) == WC_HASH_TYPE_NONE) {
        return TPM_RC_HASH;
    }
    if ((int)name->size - 2 != digestSz) {
        return TPM_RC_SIZE;
    }
    return TPM_RC_SUCCESS;
}

static TPM_RC FwSpdmParseName(TPM2_Packet* cmd, int cmdSize, TPM2B_NAME* name)
{
    /* A missing size prefix must be rejected, not read as an empty name. */
    if (cmd->pos + (int)sizeof(UINT16) > cmdSize) {
        return TPM_RC_COMMAND_SIZE;
    }
    name->size = FwGetU16(cmd);
    if (name->size > sizeof(name->name)) {
        return TPM_RC_SIZE;
    }
    if (cmd->pos + (int)name->size > cmdSize) {
        return TPM_RC_COMMAND_SIZE;
    }
    TPM2_Packet_ParseBytes(cmd, name->name, name->size);
    return TPM_RC_SUCCESS;
}

/* --- TPM2_PolicyTransportSPDM (CC 0x01A1) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyTransportSPDM || scKeyNameHash)
 * Wire: policySession (U32) -> reqKeyName (TPM2B_NAME) -> tpmKeyName. */
static TPM_RC FwCmd_PolicyTransportSPDM(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle;
    FWTPM_Session* sess;
    TPM2B_NAME reqKeyName;
    TPM2B_NAME tpmKeyName;
    byte scHash[TPM_MAX_DIGEST_SIZE];
    int scHashSz = 0;

    XMEMSET(&reqKeyName, 0, sizeof(reqKeyName));
    XMEMSET(&tpmKeyName, 0, sizeof(tpmKeyName));

    sessHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0) rc = FwSpdmParseName(cmd, cmdSize, &reqKeyName);
    if (rc == 0) rc = FwSpdmParseName(cmd, cmdSize, &tpmKeyName);
    if (rc == 0) rc = FwCmdEnd(cmd);

    sess = FwFindSession(ctx, sessHandle);
    if (rc == 0 && sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }
    /* Part 3: may only be applied once per session */
    if (rc == 0 && sess->checkSecureChannel) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0) rc = FwSpdmCheckName(&reqKeyName);
    if (rc == 0) rc = FwSpdmCheckName(&tpmKeyName);

    if (rc == 0 && (reqKeyName.size > 0 || tpmKeyName.size > 0)) {
        rc = FwScKeyNameHash(sess->authHash, &reqKeyName, 1, &tpmKeyName, 1,
            scHash, &scHashSz);
    }
    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyTransportSPDM(session=0x%x, req=%d, tpm=%d)\n",
            sessHandle, reqKeyName.size, tpmKeyName.size);
    #endif
        if (FwPolicyExtend(sess, TPM_CC_PolicyTransportSPDM,
                (scHashSz > 0) ? scHash : NULL, scHashSz, NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        sess->checkSecureChannel = 1;
        sess->checkReqKey = (reqKeyName.size > 0);
        sess->checkTpmKey = (tpmKeyName.size > 0);
        sess->scKeyNameHash.size = (UINT16)scHashSz;
        XMEMCPY(sess->scKeyNameHash.buffer, scHash, (size_t)scHashSz);
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}
#endif /* WOLFTPM_SPDM */

/* --- TPM2_PolicySigned (CC 0x0160) --- */
/* Verify the signature and extend policyDigest with
 * H(policyDigest || TPM_CC_PolicySigned || authObject.name).
 * Wire: authObject (U32) → policySession (U32) → [auth area] →
 *       nonceTPM (TPM2B) → cpHashA (TPM2B) → policyRef (TPM2B) →
 *       expiration (S32) → auth (TPMT_SIGNATURE)
 * Response: timeout (TPM2B) + policyTicket (TPMT_TK_AUTH) */
static TPM_RC FwCmd_PolicySigned(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authObjHandle, sessHandle;
    UINT16 nonceTpmSz = 0, cpHashASz = 0, policyRefSz = 0;
    INT32 expiration = 0;
    int sigPos = 0;
    byte nonceBuf[TPM_MAX_DIGEST_SIZE];
    byte cpHashBuf[TPM_MAX_DIGEST_SIZE];
    byte policyRef[64];
    byte entityName[sizeof(TPM2B_NAME)];
    byte ticketData[TPM_MAX_DIGEST_SIZE + 64 + sizeof(TPM2B_NAME) + 20 +
        FWTPM_SEED_SIZE];
    byte ticketHmac[TPM_MAX_DIGEST_SIZE];
    FWTPM_DECLARE_VAR(sig, TPMT_SIGNATURE);
    FWTPM_Session* sess = NULL;
    FWTPM_Object* authObj = NULL;
    UINT64 authTimeout = 0;
    UINT64 wireTimeout = 0;
    UINT64 now = 0;
    UINT32 ticketHierarchy = TPM_RH_NULL;
    UINT16 aHashAlg = TPM_ALG_NULL;
    int entityNameSz = 0;
    int ticketDataSz = 0;
    int ticketHmacSz = 0;
    int expiresOnReset = 0;
    int paramSzPos;

    authObjHandle = FwGetU32(cmd);
    sessHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    FWTPM_ALLOC_VAR(sig, TPMT_SIGNATURE);

    /* Find session early - need nonceTPM for aHash computation */
    if (rc == 0) {
        sess = FwFindSession(ctx, sessHandle);
        if (sess == NULL) {
            rc = TPM_RC_VALUE;
        }
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    /* Parse nonceTPM (save for aHash) */
    if (rc == 0) {
        nonceTpmSz = FwGetU16(cmd);
        if (nonceTpmSz > sizeof(nonceBuf) ||
                cmd->pos + nonceTpmSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0 && nonceTpmSz > 0) {
        TPM2_Packet_ParseBytes(cmd, nonceBuf, nonceTpmSz);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse cpHashA (save for aHash) */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &cpHashASz);
        if (cpHashASz > sizeof(cpHashBuf) ||
                cmd->pos + cpHashASz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0 && cpHashASz > 0) {
        TPM2_Packet_ParseBytes(cmd, cpHashBuf, cpHashASz);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_2);
    }

    /* Parse policyRef */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &policyRefSz);
        if (policyRefSz > (UINT16)sizeof(policyRef)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (policyRefSz > 0) {
            TPM2_Packet_ParseBytes(cmd, policyRef, policyRefSz);
        }
        rc = FwParamRead(cmd, TPM_RC_3);
    }
    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, (UINT32*)&expiration);
        rc = FwParamRead(cmd, TPM_RC_4);
    }

    /* Parse TPMT_SIGNATURE */
    if (rc == 0) {
        XMEMSET(sig, 0, sizeof(*sig));
        sigPos = cmd->pos;
        TPM2_Packet_ParseSignature(cmd, sig);
    }
    if (rc == 0 && sigPos + 2 > cmdSize) {
        rc = FwParamRead(cmd, TPM_RC_5);
    }
    /* auth has a signature scheme in a trial session too */
    if (rc == 0 && sig->sigAlg != TPM_ALG_RSASSA &&
            sig->sigAlg != TPM_ALG_RSAPSS && sig->sigAlg != TPM_ALG_ECDSA &&
            sig->sigAlg != TPM_ALG_ECDAA && sig->sigAlg != TPM_ALG_SM2 &&
            sig->sigAlg != TPM_ALG_ECSCHNORR &&
        #ifdef WOLFTPM_MLDSA
            sig->sigAlg != TPM_ALG_MLDSA &&
            sig->sigAlg != TPM_ALG_HASH_MLDSA &&
        #endif
            sig->sigAlg != TPM_ALG_HMAC) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_5;
    }
    if (rc == 0) {
        rc = FwParamLast(cmd, TPM_RC_5);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: PolicySigned(authObj=0x%x, session=0x%x, sigAlg=0x%x)\n",
            authObjHandle, sessHandle, sig->sigAlg);
    }
#endif

    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && nonceTpmSz > 0) {
        if (nonceTpmSz != sess->nonceTPM.size ||
                TPM2_ConstantCompare(nonceBuf, sess->nonceTPM.buffer,
                    nonceTpmSz) != 0) {
            rc = TPM_RC_NONCE | TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && expiration != 0) {
        now = FwTimeMs(ctx);
        authTimeout = FwPolicyAuthTimeout(sess, expiration, nonceTpmSz, now);
        if (authTimeout < now || sess->timeEpochCount != FwTimeEpoch(ctx)) {
            rc = TPM_RC_EXPIRED | TPM_RC_P | TPM_RC_4;
        }
    }

    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && cpHashASz > 0 &&
            cpHashASz != sess->policyDigest.size) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
    }

    /* Validate the lock-once cpHash constraint before changing the policy. */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && cpHashASz > 0) {
        rc = FwPolicyCheckCpHashA(sess, cpHashBuf, cpHashASz);
    }

    /* aHash uses the hash of the signature, which need not be the session
     * hash (Part 3 Sec.23.3). A signature that carries no hash keeps the
     * session hash. */
    if (rc == 0) {
        aHashAlg = sess->authHash;
        if (sig->sigAlg == TPM_ALG_RSASSA || sig->sigAlg == TPM_ALG_RSAPSS ||
                sig->sigAlg == TPM_ALG_ECDSA || sig->sigAlg == TPM_ALG_SM2 ||
                sig->sigAlg == TPM_ALG_ECSCHNORR ||
                sig->sigAlg == TPM_ALG_HMAC) {
            aHashAlg = sig->signature.any.hashAlg;
        }
        if (FwGetWcHashType(aHashAlg) == WC_HASH_TYPE_NONE ||
                TPM2_GetHashDigestSize(aHashAlg) <= 0) {
            rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_5;
        }
    }

    /* For policy sessions (not trial): verify signature per TPM 2.0 Part 3
     * Section 23.3. Compute aHash = H(nonceTPM || expiration || cpHashA ||
     * policyRef), then verify signature against aHash using authObject's
     * public key. */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
        enum wc_HashType wcHash = FwGetWcHashType(aHashAlg);
        int dSz = TPM2_GetHashDigestSize(aHashAlg);
        byte aHash[TPM_MAX_DIGEST_SIZE];
        byte expBuf[4];
        int hrc;

        FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

        /* Compute aHash */
        hrc = wc_HashInit(hashCtx, wcHash);
        if (hrc == 0 && nonceTpmSz > 0) {
            hrc = wc_HashUpdate(hashCtx, wcHash, nonceBuf, nonceTpmSz);
        }
        if (hrc == 0) {
            FwStoreU32BE(expBuf, (UINT32)expiration);
            hrc = wc_HashUpdate(hashCtx, wcHash, expBuf, 4);
        }
        if (hrc == 0 && cpHashASz > 0) {
            hrc = wc_HashUpdate(hashCtx, wcHash, cpHashBuf, cpHashASz);
        }
        if (hrc == 0 && policyRefSz > 0) {
            hrc = wc_HashUpdate(hashCtx, wcHash, policyRef, policyRefSz);
        }
        if (hrc == 0) {
            hrc = wc_HashFinal(hashCtx, wcHash, aHash);
        }
        wc_HashFree(hashCtx, wcHash);
        FWTPM_FREE_VAR(hashCtx);

        if (hrc != 0) {
            rc = TPM_RC_FAILURE;
        }

        /* Verify signature against aHash using authObject's public key */
        if (rc == 0) {
            authObj = FwFindObject(ctx, authObjHandle);
            if (authObj == NULL) {
                rc = TPM_RC_HANDLE | TPM_RC_1;
            }
        }
        if (rc == 0) {
            rc = FwVerifySignatureCore(authObj, aHash, dSz, sig);
            if ((rc & RC_FMT1) != 0 && (rc & (TPM_RC_P | 0xF00)) == 0) {
                rc |= TPM_RC_P | TPM_RC_5;
            }
        }
        TPM2_ForceZero(aHash, sizeof(aHash));
    }

    if (rc == 0) {
        /* Build entity name for the auth object */
        entityNameSz = FwGetEntityName(ctx, authObjHandle,
            entityName, (int)sizeof(entityName));
        /* A sequence has an empty Name too, but it is not a key. A trial
         * session did not look the key up above. */
        if (entityNameSz < 0 || FwFindObject(ctx, authObjHandle) == NULL) {
            rc = TPM_RC_HANDLE | TPM_RC_1;
        }
    }

    /* A negative expiration returns a reusable authorization ticket, but an
     * object without a Name gets a NULL Ticket. */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY && expiration < 0 &&
            entityNameSz > 0) {
        authObj = FwFindObject(ctx, authObjHandle);
        if (authObj == NULL) {
            rc = TPM_RC_HANDLE | TPM_RC_1;
        }
        else {
            ticketHierarchy = authObj->hierarchy;
        }
        expiresOnReset = (nonceTpmSz == 0);
        if (rc == 0 && FwBuildPolicyTicketData(ctx, authTimeout,
                expiresOnReset, cpHashBuf, cpHashASz,
                policyRef, policyRefSz, entityName, (UINT16)entityNameSz,
                ticketData, (int)sizeof(ticketData), &ticketDataSz) != 0) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            rc = FwComputeTicketHmac(ctx, ticketHierarchy,
                CONTEXT_INTEGRITY_HASH_ALG, TPM_ST_AUTH_SIGNED,
                ticketData, ticketDataSz, NULL, 0,
                ticketHmac, &ticketHmacSz);
        }
        wireTimeout = authTimeout;
        if (expiresOnReset) {
            wireTimeout |= FWTPM_POLICY_TICKET_RESET_BIT;
        }
    }

    if (rc == 0 && FwPolicyExtend(sess, TPM_CC_PolicySigned,
            entityName, entityNameSz,
            policyRef, policyRefSz, 1) != 0) {
        rc = TPM_RC_FAILURE;
    }

    if (rc == 0 && cpHashASz > 0) {
        FwPolicySetCpHashA(sess, cpHashBuf, cpHashASz);
    }
    if (rc == 0 && authTimeout != 0 &&
            (sess->timeout == 0 || authTimeout < sess->timeout)) {
        sess->timeout = authTimeout;
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        if (expiration < 0 && sess->sessionType == TPM_SE_POLICY &&
                entityNameSz > 0) {
            TPM2_Packet_AppendU16(rsp, 8);
            TPM2_Packet_AppendU64(rsp, wireTimeout);
            TPM2_Packet_AppendU16(rsp, TPM_ST_AUTH_SIGNED);
            TPM2_Packet_AppendU32(rsp, ticketHierarchy);
            TPM2_Packet_AppendU16(rsp, (UINT16)ticketHmacSz);
            TPM2_Packet_AppendBytes(rsp, ticketHmac, ticketHmacSz);
        }
        else {
            TPM2_Packet_AppendU16(rsp, 0);
            TPM2_Packet_AppendU16(rsp, TPM_ST_AUTH_SIGNED);
            TPM2_Packet_AppendU32(rsp, TPM_RH_NULL);
            TPM2_Packet_AppendU16(rsp, 0);
        }
        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(ticketHmac, sizeof(ticketHmac));

    FWTPM_FREE_VAR(sig);
    return rc;
}

#ifndef FWTPM_NO_NV
/* --- TPM2_PolicyNV (CC 0x0149) --- */
/* Compares NV index data with operandB using operation, extends policy.
 * Wire format: authHandle(4) | nvIndex(4) | policySession(4) |
 *              authArea | operandB(TPM2B) | offset(2) | operation(2) */
static TPM_RC FwCmd_PolicyNV(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle, nvIndex, sessHandle;
    UINT16 operandBSz = 0;
    UINT16 offset = 0;
    UINT16 operation = 0;
    byte operandB[64];
    FWTPM_NvIndex* nv = NULL;
    FWTPM_Session* sess = NULL;
    int dSz = 0;
    int cmpResult = 0;
    int signedCmpResult = 0;
    int i;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash;
    int hashCtxInit = 0;
    byte argsHash[TPM_MAX_DIGEST_SIZE];
    byte ccBuf[4];
    byte tmpBuf[4]; /* for offset(2) + operation(2) */
    byte nvName[2 + TPM_MAX_DIGEST_SIZE];
    UINT16 nvNameSz = 0;
    UINT32 cc = TPM_CC_PolicyNV;

    (void)cmdSize;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    /* Parse 3 handles */
    TPM2_Packet_ParseU32(cmd, &authHandle);
    TPM2_Packet_ParseU32(cmd, &nvIndex);
    TPM2_Packet_ParseU32(cmd, &sessHandle);

    /* Skip auth area */
    if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse operandB (TPM2B) */
    TPM2_Packet_ParseU16(cmd, &operandBSz);
    if (operandBSz > sizeof(operandB)) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0 && operandBSz > 0) {
        TPM2_Packet_ParseBytes(cmd, operandB, operandBSz);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* Parse offset and operation */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &offset);
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &operation);
        rc = FwParamLast(cmd, TPM_RC_3);
        if (rc == 0 && operation > TPM_EO_BITCLEAR) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
        }
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: PolicyNV(auth=0x%x, nv=0x%x, sess=0x%x, "
            "operandSz=%d, offset=%d, op=%d)\n",
            authHandle, nvIndex, sessHandle, operandBSz, offset, operation);
    }
#endif

    /* Find NV index */
    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvIndex, TPM_RC_1);
    }
    if (rc == 0) {
        nv = FwFindNvIndex(ctx, nvIndex);
        if (nv == NULL) {
            rc = TPM_RC_HANDLE | TPM_RC_2;
        }
    }

    /* Find policy session */
    if (rc == 0) {
        sess = FwFindSession(ctx, sessHandle);
        if (sess == NULL) {
            rc = TPM_RC_VALUE;
        }
    }
    if (rc == 0) {
        if (sess->sessionType != TPM_SE_POLICY &&
            sess->sessionType != TPM_SE_TRIAL) {
            rc = TPM_RC_AUTH_TYPE;
        }
    }

    if (rc == 0) {
        dSz = TPM2_GetHashDigestSize(sess->authHash);
        if (dSz <= 0) {
            rc = TPM_RC_HASH;
        }
    }

    /* A trial session only updates policyDigest, so read access, the index
     * state and the range are not validated for it (Part 3 Sec.23.9) */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        rc = FwNvCheckAccess(authHandle, nvIndex,
            nv->nvPublic.attributes, 0, ctx->activeCmdAuthIsPolicy[0]);
    }
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        if (nv->nvPublic.attributes & TPMA_NV_READLOCKED) {
            rc = TPM_RC_NV_LOCKED;
        }
        else if (!nv->written) {
            rc = TPM_RC_NV_UNINITIALIZED;
        }
        else if (offset > nv->nvPublic.dataSize) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
        else if (operandBSz > nv->nvPublic.dataSize - offset) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }

    /* For policy sessions (not trial), compare NV data with operandB.
     * Trial sessions skip comparison - just compute the digest. */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        /* Compare operandB with NV data at offset */
        byte* nvData = nv->data + offset;
        int pass = 0;
        volatile byte bitDiff = 0;

        /* Constant-time comparison for relational operators */
        cmpResult = FwCtRelCompare(nvData, operandB, (int)operandBSz);

        /* Signed comparison flips the result when the sign bits differ.
         * Selected with masks so the secret MSB is not branched on. */
        signedCmpResult = cmpResult;
        if (operandBSz > 0) {
            int diffSign = (int)(((UINT32)(nvData[0] ^ operandB[0])) >> 7) & 1;
            int nvNeg = (int)(((UINT32)nvData[0]) >> 7) & 1;
            int signRes = 1 - (2 * nvNeg); /* nv negative => -1, else 1 */
            signedCmpResult = (signRes & -diffSign) |
                              (cmpResult & ~(-diffSign));
        }

        switch (operation) {
            case TPM_EO_EQ:
                pass = (cmpResult == 0);
                break;
            case TPM_EO_NEQ:
                pass = (cmpResult != 0);
                break;
            case TPM_EO_SIGNED_GT:
                pass = (signedCmpResult > 0);
                break;
            case TPM_EO_UNSIGNED_GT:
                pass = (cmpResult > 0);
                break;
            case TPM_EO_SIGNED_LT:
                pass = (signedCmpResult < 0);
                break;
            case TPM_EO_UNSIGNED_LT:
                pass = (cmpResult < 0);
                break;
            case TPM_EO_SIGNED_GE:
                pass = (signedCmpResult >= 0);
                break;
            case TPM_EO_UNSIGNED_GE:
                pass = (cmpResult >= 0);
                break;
            case TPM_EO_SIGNED_LE:
                pass = (signedCmpResult <= 0);
                break;
            case TPM_EO_UNSIGNED_LE:
                pass = (cmpResult <= 0);
                break;
            case TPM_EO_BITSET:
                for (i = 0; i < (int)operandBSz; i++) {
                    bitDiff |= (byte)((nvData[i] & operandB[i]) ^ operandB[i]);
                }
                pass = ((int)bitDiff == 0);
                break;
            case TPM_EO_BITCLEAR:
                for (i = 0; i < (int)operandBSz; i++) {
                    bitDiff |= (byte)(nvData[i] & operandB[i]);
                }
                pass = ((int)bitDiff == 0);
                break;
            default:
                rc = TPM_RC_VALUE;
                break;
        }

        if (rc == 0 && !pass) {
            rc = TPM_RC_POLICY;
        }
    }

    /* Extend policy digest:
     * policyDigest = H(policyDigest || TPM_CC_PolicyNV || operandB ||
     *                   offset || operation) */

    /* Get hash type (avoid bad-function-cast) */
    if (rc == 0) {
        enum wc_HashType ht = FwGetWcHashType(sess->authHash);
        wcHash = ht;
    }

    /* Compute args = H(operandB || offset || operation) */
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashCtxInit = 1;
        }
    }
    if (rc == 0 && operandBSz > 0) {
        if (wc_HashUpdate(hashCtx, wcHash, operandB, operandBSz) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        FwStoreU16BE(tmpBuf, offset);
        if (wc_HashUpdate(hashCtx, wcHash, tmpBuf, 2) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        FwStoreU16BE(tmpBuf, operation);
        if (wc_HashUpdate(hashCtx, wcHash, tmpBuf, 2) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        if (wc_HashFinal(hashCtx, wcHash, argsHash) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        wc_HashFree(hashCtx, wcHash);
        hashCtxInit = 0;
    }

    /* policyDigest = H(policyDigest || CC || argsHash || nvIndexName) */
    if (rc == 0) {
        rc = FwNvIndexName(nv, nvName, &nvNameSz);
    }
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashCtxInit = 1;
        }
    }
    if (rc == 0) {
        if (wc_HashUpdate(hashCtx, wcHash,
                sess->policyDigest.buffer, sess->policyDigest.size) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        FwStoreU32BE(ccBuf, cc);
        if (wc_HashUpdate(hashCtx, wcHash, ccBuf, 4) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        if (wc_HashUpdate(hashCtx, wcHash, argsHash, dSz) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && nvNameSz > 0) {
        if (wc_HashUpdate(hashCtx, wcHash, nvName, nvNameSz) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        if (wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer) != 0)
            rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        sess->policyDigest.size = (UINT16)dSz;
        wc_HashFree(hashCtx, wcHash);
        hashCtxInit = 0;
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    /* Cleanup hash context on error */
    if (hashCtxInit) {
        wc_HashFree(hashCtx, wcHash);
    }
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}
#endif /* !FWTPM_NO_NV (PolicyNV) */

#ifndef FWTPM_NO_PP
/* --- TPM2_PolicyPhysicalPresence (CC 0x0187) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyPhysicalPresence) */
static TPM_RC FwCmd_PolicyPhysicalPresence(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    (void)cmdSize;

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyPhysicalPresence(session=0x%x)\n", sess->handle);
    #endif
        if (FwPolicyExtend(sess, TPM_CC_PolicyPhysicalPresence,
                NULL, 0, NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        sess->isPPRequired = 1;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}
#endif /* !FWTPM_NO_PP */

/* --- TPM2_PolicyNvWritten (CC 0x018F) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyNvWritten || writtenSet) */
static TPM_RC FwCmd_PolicyNvWritten(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT8 writtenSet;
    (void)cmdSize;

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        writtenSet = FwGetU8(cmd);
        rc = FwParamLast(cmd, TPM_RC_1);
        if (rc == 0 && writtenSet > 1) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
    }
    /* A session may only assert one written state */
    if (rc == 0 && sess->checkNvWritten &&
        (sess->nvWrittenState != 0) != (writtenSet != 0)) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
    }
    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyNvWritten(session=0x%x, writtenSet=%d)\n",
            sess->handle, writtenSet);
    #endif
        if (FwPolicyExtend(sess, TPM_CC_PolicyNvWritten,
                &writtenSet, 1, NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        sess->checkNvWritten = 1;
        sess->nvWrittenState = writtenSet;
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyTemplate (CC 0x0190) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyTemplate || templateHash) */
static TPM_RC FwCmd_PolicyTemplate(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT16 templateHashSz = 0;
    byte templateHash[TPM_MAX_DIGEST_SIZE];

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        rc = FwPolicyParseTpm2b(cmd, cmdSize, templateHash,
            (UINT16)sizeof(templateHash), &templateHashSz);
        if (rc == TPM_RC_SIZE) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        /* cpHash, nameHash and templateHash share one session slot
         * (Part 3 Sec.23.19), so only a repeat of the same template is
         * accepted */
        if (sess->templateHash.size > 0) {
            /* Always run the compare so a size mismatch cannot short-circuit
             * the constant-time path */
            int sizeMismatch = (sess->templateHash.size != templateHashSz);
            word32 cmpSz = (sess->templateHash.size < templateHashSz) ?
                sess->templateHash.size : templateHashSz;
            if (sizeMismatch |
                (TPM2_ConstantCompare(sess->templateHash.buffer, templateHash,
                    cmpSz) != 0)) {
                rc = TPM_RC_CPHASH;
            }
        }
        else if (FwPolicyHashSlot(sess) != NULL) {
            rc = TPM_RC_CPHASH;
        }
    }
    if (rc == 0) {
        int expectedSz = TPM2_GetHashDigestSize(sess->authHash);
        if (expectedSz <= 0 || templateHashSz != (UINT16)expectedSz) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyTemplate(session=0x%x, hashSz=%d)\n",
            sess->handle, templateHashSz);
    #endif
        if (FwPolicyExtend(sess, TPM_CC_PolicyTemplate,
                templateHash, templateHashSz, NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        sess->templateHash.size = templateHashSz;
        XMEMCPY(sess->templateHash.buffer, templateHash, templateHashSz);
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyCpHash (CC 0x0171) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyCpHash || cpHashA)
 * cpHashA is stored in session; once set, cannot be changed. */
static TPM_RC FwCmd_PolicyCpHash(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT16 cpHashSz = 0;
    byte cpHashBuf[TPM_MAX_DIGEST_SIZE];
    int sizeMismatch;
    int cpDiff;
    word32 cmpSz;

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        int expectedSz = TPM2_GetHashDigestSize(sess->authHash);
        rc = FwPolicyParseTpm2b(cmd, cmdSize, cpHashBuf,
            (UINT16)sizeof(cpHashBuf), &cpHashSz);
        if (rc == TPM_RC_SIZE || (rc == 0 && (expectedSz <= 0 ||
                cpHashSz != (UINT16)expectedSz))) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        /* cpHash, nameHash, templateHash and paramHash share one slot.
         * If cpHashA already set, must be identical - always run
         * TPM2_ConstantCompare so timing doesn't leak size match */
        if (sess->cpHashA.size > 0) {
            sizeMismatch = (sess->cpHashA.size != cpHashSz);
            cmpSz = (sess->cpHashA.size < cpHashSz) ?
                sess->cpHashA.size : cpHashSz;
            cpDiff = TPM2_ConstantCompare(sess->cpHashA.buffer, cpHashBuf,
                cmpSz);
            if (sizeMismatch | cpDiff) {
                rc = TPM_RC_CPHASH;
            }
        }
        else if (FwPolicyHashSlot(sess) != NULL) {
            rc = TPM_RC_CPHASH;
        }
    }
    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyCpHash(session=0x%x, cpHashSz=%d)\n",
            sess->handle, cpHashSz);
    #endif
        sess->cpHashA.size = cpHashSz;
        XMEMCPY(sess->cpHashA.buffer, cpHashBuf, cpHashSz);

        if (FwPolicyExtend(sess, TPM_CC_PolicyCpHash,
                cpHashBuf, cpHashSz, NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyParameters (CC 0x019C) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyParameters || pHash)
 * A deferred assertion. pHash covers commandCode and the command parameters
 * but NOT the handle Names (Part 3 Sec.23.24), which is why it is kept in its
 * own session field rather than sharing cpHashA. */
static TPM_RC FwCmd_PolicyParameters(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT16 pHashSz = 0;
    byte pHashBuf[TPM_MAX_DIGEST_SIZE];

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        int expectedSz = TPM2_GetHashDigestSize(sess->authHash);
        rc = FwPolicyParseTpm2b(cmd, cmdSize, pHashBuf,
            (UINT16)sizeof(pHashBuf), &pHashSz);
        if (rc == 0 && (expectedSz <= 0 ||
                pHashSz != (UINT16)expectedSz)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        /* Shares the single command-binding slot with cpHash, nameHash and
         * templateHash, and fails once any of them or pHash is set (Part 3
         * Sec.23.24). */
        if (sess->cpHashA.size > 0 || sess->nameHash.size > 0 ||
                sess->templateHash.size > 0 || sess->paramHash.size > 0) {
            rc = TPM_RC_CPHASH;
        }
    }
    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyParameters(session=0x%x, pHashSz=%d)\n",
            sess->handle, pHashSz);
    #endif
        if (FwPolicyExtend(sess, TPM_CC_PolicyParameters,
                pHashBuf, pHashSz, NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            sess->paramHash.size = pHashSz;
            XMEMCPY(sess->paramHash.buffer, pHashBuf, pHashSz);
        }
    }
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyNameHash (CC 0x0170) --- */
/* policyDigest = H(policyDigest || TPM_CC_PolicyNameHash || nameHash)
 * nameHash is stored in session; once set, cannot be changed. */
static TPM_RC FwCmd_PolicyNameHash(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT16 nameHashSz = 0;
    byte nameHashBuf[TPM_MAX_DIGEST_SIZE];

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        int expectedSz = TPM2_GetHashDigestSize(sess->authHash);
        rc = FwPolicyParseTpm2b(cmd, cmdSize, nameHashBuf,
            (UINT16)sizeof(nameHashBuf), &nameHashSz);
        if (rc == TPM_RC_SIZE || (rc == 0 && (expectedSz <= 0 ||
                nameHashSz != (UINT16)expectedSz))) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        /* cpHash, nameHash, templateHash and paramHash share one slot.
         * Unlike PolicyCpHash, a repeat of the same nameHash is refused
         * (Part 3 Sec.23.14). */
        if (sess->cpHashA.size > 0 || sess->nameHash.size > 0 ||
                sess->templateHash.size > 0 || sess->paramHash.size > 0) {
            rc = TPM_RC_CPHASH;
        }
    }
    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyNameHash(session=0x%x, nameHashSz=%d)\n",
            sess->handle, nameHashSz);
    #endif
        sess->nameHash.size = nameHashSz;
        XMEMCPY(sess->nameHash.buffer, nameHashBuf, nameHashSz);

        if (FwPolicyExtend(sess, TPM_CC_PolicyNameHash,
                nameHashBuf, nameHashSz, NULL, 0, 0) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyDuplicationSelect (CC 0x0188) --- */
/* If includeObject:
 *   policyDigest = H(policyDigest || CC || objectName || newParentName || 1)
 * Else:
 *   policyDigest = H(policyDigest || CC || newParentName || 0)
 */
static TPM_RC FwCmd_PolicyDuplicationSelect(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT16 objectNameSz = 0, newParentNameSz = 0;
    byte objectName[2 + TPM_MAX_DIGEST_SIZE];
    byte newParentName[2 + TPM_MAX_DIGEST_SIZE];
    UINT8 includeObject = 0;

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    /* Parse TPM2B_NAME objectName */
    if (rc == 0) {
        rc = FwPolicyParseTpm2b(cmd, cmdSize, objectName,
            (UINT16)sizeof(objectName), &objectNameSz);
    }

    /* Parse TPM2B_NAME newParentName */
    if (rc == 0) {
        rc = FwPolicyParseTpm2b(cmd, cmdSize, newParentName,
            (UINT16)sizeof(newParentName),
            &newParentNameSz);
    }

    /* Parse includeObject (TPMI_YES_NO = UINT8) */
    if (rc == 0) {
        includeObject = FwGetU8(cmd);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (includeObject > 1) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Binds both a command code and a name hash, so neither may already
     * be set on the session (Part 3 Sec.23.14) */
    if (rc == 0 && sess->commandCode != 0) {
        rc = TPM_RC_COMMAND_CODE;
    }
    if (rc == 0 && (sess->nameHash.size != 0 || sess->cpHashA.size != 0 ||
            sess->templateHash.size != 0 || sess->paramHash.size != 0)) {
        rc = TPM_RC_CPHASH;
    }

    if (rc == 0) {
        FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
        enum wc_HashType wcHash = FwGetWcHashType(sess->authHash);
        int digestSz = TPM2_GetHashDigestSize(sess->authHash);
        byte nameHash[TPM_MAX_DIGEST_SIZE];
        byte newDigest[TPM_MAX_DIGEST_SIZE];
        byte ccBuf[4];
        UINT32 cc = TPM_CC_PolicyDuplicationSelect;
        int hrc = 0;

        FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyDuplicationSelect(session=0x%x, include=%d)\n",
            sess->handle, includeObject);
    #endif

        if (rc == 0 && digestSz <= 0) {
            rc = TPM_RC_HASH;
        }
        /* nameHash = H(objectName || newParentName), checked against the
         * Duplicate command's handles at authorization time */
        if (rc == 0) {
            hrc = wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID);
            if (hrc == 0) {
                if (objectNameSz > 0) {
                    hrc = wc_HashUpdate(hashCtx, wcHash, objectName,
                        objectNameSz);
                }
                if (hrc == 0 && newParentNameSz > 0) {
                    hrc = wc_HashUpdate(hashCtx, wcHash,
                        newParentName, newParentNameSz);
                }
                if (hrc == 0) {
                    hrc = wc_HashFinal(hashCtx, wcHash, nameHash);
                }
                wc_HashFree(hashCtx, wcHash);
            }
            if (hrc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        if (rc == 0) {
            hrc = wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID);
            if (hrc == 0) {
                hrc = wc_HashUpdate(hashCtx, wcHash,
                    sess->policyDigest.buffer, sess->policyDigest.size);
                FwStoreU32BE(ccBuf, cc);
                if (hrc == 0) {
                    hrc = wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);
                }
                if (hrc == 0 && includeObject && objectNameSz > 0) {
                    hrc = wc_HashUpdate(hashCtx, wcHash, objectName,
                        objectNameSz);
                }
                if (hrc == 0 && newParentNameSz > 0) {
                    hrc = wc_HashUpdate(hashCtx, wcHash,
                        newParentName, newParentNameSz);
                }
                if (hrc == 0) {
                    hrc = wc_HashUpdate(hashCtx, wcHash, &includeObject, 1);
                }
                if (hrc == 0) {
                    hrc = wc_HashFinal(hashCtx, wcHash, newDigest);
                }
                wc_HashFree(hashCtx, wcHash);
            }
            if (hrc != 0) {
                rc = TPM_RC_FAILURE;
            }
        }
        /* Commit only once both digests are complete */
        if (rc == 0) {
            XMEMCPY(sess->nameHash.buffer, nameHash, digestSz);
            sess->nameHash.size = (UINT16)digestSz;
            XMEMCPY(sess->policyDigest.buffer, newDigest, digestSz);
            sess->policyDigest.size = (UINT16)digestSz;
            sess->commandCode = TPM_CC_Duplicate;
        }

        FWTPM_FREE_VAR(hashCtx);
    }
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

/* --- TPM2_PolicyCounterTimer (CC 0x016D) --- */
/* Compare TPMS_TIME_INFO fields against operand with operation enum.
 * policyDigest = H(policyDigest || CC || H(operandB || offset || operation))
 * Per TPM 2.0 spec Section 23.10. */
static TPM_RC FwCmd_PolicyCounterTimer(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT16 operandBSz = 0;
    byte operandB[32];
    UINT16 offset = 0;
    UINT16 operation = 0;
    byte timeInfo[25]; /* time(8)+clock(8)+resetCount(4)+restartCount(4)+safe(1) */
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash;
    int dSz;
    byte argsHash[TPM_MAX_DIGEST_SIZE];
    byte ccBuf[4];
    byte tmpBuf[4];
    UINT32 cc = TPM_CC_PolicyCounterTimer;
    int hashCtxInit = 0;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    /* Parse operandB (TPM2B) */
    if (rc == 0) {
        rc = FwPolicyParseTpm2b(cmd, cmdSize, operandB,
            (UINT16)sizeof(operandB), &operandBSz);
    }
    if (rc == 0) {
        offset = FwGetU16(cmd);
        operation = FwGetU16(cmd);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else if (operation > TPM_EO_BITCLEAR) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Marshal TPMS_TIME_INFO into timeInfo buffer */
    if (rc == 0) {
        int p = 0;
        UINT64 t = FwClockReported(ctx);
        /* time (8 bytes big-endian) */
        FwStoreU64BE(timeInfo + p, FwTimeMs(ctx)); p += 8;
        /* clockInfo.clock (8 bytes) */
        FwStoreU64BE(timeInfo + p, t); p += 8;
        /* resetCount(4) + restartCount(4) + safe(1) */
        FwStoreU32BE(timeInfo + p, ctx->resetCount); p += 4;
        FwStoreU32BE(timeInfo + p, ctx->restartCount); p += 4;
        timeInfo[p++] = FwClockSafe(ctx);

        if ((UINT32)offset > (UINT32)p) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
        else if ((UINT32)offset + operandBSz > (UINT32)p) {
            rc = TPM_RC_RANGE;
        }
    }

    /* For policy sessions (not trial): compare timeInfo with operandB */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        byte* data = timeInfo + offset;
        int pass = 0;

        rc = FwPolicyEoCompare(data, operandB, (int)operandBSz, operation,
            &pass);
        if (rc == 0 && !pass) {
            rc = TPM_RC_POLICY;
        }
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: PolicyCounterTimer(session=0x%x, offset=%d, op=%d)\n",
            sess->handle, offset, operation);
    }
#endif

    /* Extend: policyDigest = H(policyDigest || CC || H(operandB || offset || operation)) */
    if (rc == 0) {
        dSz = TPM2_GetHashDigestSize(sess->authHash);
        wcHash = FwGetWcHashType(sess->authHash);
        if (dSz <= 0)
            rc = TPM_RC_HASH;
    }
    /* Compute argsHash = H(operandB || offset || operation) */
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashCtxInit = 1;
        }
    }
    if (rc == 0 && operandBSz > 0) {
        wc_HashUpdate(hashCtx, wcHash, operandB, operandBSz);
    }
    if (rc == 0) {
        FwStoreU16BE(tmpBuf, offset);
        wc_HashUpdate(hashCtx, wcHash, tmpBuf, 2);
        FwStoreU16BE(tmpBuf, operation);
        wc_HashUpdate(hashCtx, wcHash, tmpBuf, 2);
        wc_HashFinal(hashCtx, wcHash, argsHash);
        wc_HashFree(hashCtx, wcHash);
        hashCtxInit = 0;
    }
    /* policyDigest = H(policyDigest || CC || argsHash) */
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashCtxInit = 1;
        }
    }
    if (rc == 0) {
        wc_HashUpdate(hashCtx, wcHash,
            sess->policyDigest.buffer, sess->policyDigest.size);
        FwStoreU32BE(ccBuf, cc);
        wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);
        wc_HashUpdate(hashCtx, wcHash, argsHash, dSz);
        wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer);
        sess->policyDigest.size = (UINT16)dSz;
    }
    if (hashCtxInit) {
        wc_HashFree(hashCtx, wcHash);
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* Width in bytes of the property identifier at the head of one marshaled
 * capability entry. TPM2_GetCapability returns properties from the requested
 * one onward, so the head is compared against the requested property to tell
 * "this property" from "the next one after it". 0 = no identifier to check. */
static int FwPolicyCapIdWidth(UINT32 capability)
{
    int width;

    switch (capability) {
        case TPM_CAP_ALGS:          /* TPMS_ALG_PROPERTY.alg */
        case TPM_CAP_ECC_CURVES:    /* TPM_ECC_CURVE */
            width = 2;
            break;
        case TPM_CAP_HANDLES:       /* TPM_HANDLE */
        case TPM_CAP_COMMANDS:      /* TPMA_CC.commandIndex */
        case TPM_CAP_PP_COMMANDS:   /* TPM_CC */
        case TPM_CAP_AUDIT_COMMANDS:
        case TPM_CAP_TPM_PROPERTIES:  /* TPMS_TAGGED_PROPERTY.property */
        case TPM_CAP_PCR_PROPERTIES:  /* TPMS_TAGGED_PCR_SELECT.tag */
        case TPM_CAP_AUTH_POLICIES:   /* TPMS_TAGGED_POLICY.handle */
        case TPM_CAP_ACT:             /* TPMS_ACT_DATA.handle */
            width = 4;
            break;
        default:
            width = 0;
            break;
    }
    return width;
}

/* A property that cannot exist is not the same as one that merely does not,
 * and only the latter may satisfy TPM_EO_NEQ. Reject a handle outside every
 * range this implementation answers for, so an unsupported selector cannot
 * pass as an absent property. */
static TPM_RC FwPolicyCapPropertyCheck(UINT32 capability, UINT32 property)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 handleClass = property & HR_RANGE_MASK;

    if (capability == TPM_CAP_HANDLES) {
        if (handleClass != HR_PCR &&
                handleClass != HR_PERMANENT &&
                handleClass != HR_TRANSIENT &&
                handleClass != HR_PERSISTENT &&
                handleClass != HR_HMAC_SESSION &&
                handleClass != HR_POLICY_SESSION
            #ifndef FWTPM_NO_NV
                && handleClass != HR_NV_INDEX
                && handleClass != HR_EXTERNAL_NV
                && handleClass != HR_PERMANENT_NV
            #endif
                ) {
            rc = TPM_RC_HANDLE;
        }
    }
    else if (capability == TPM_CAP_AUTH_POLICIES) {
        /* Table 182 types the property as a TPM_RH, but only a hierarchy
         * carries an authPolicy at all. Any other permanent handle names a
         * property that cannot exist rather than one that is merely unset, so
         * rejecting it keeps an invalid selector from satisfying TPM_EO_NEQ.
         * The four below always report a present property, TPM_ALG_NULL when
         * no policy is set, so absence never arises for this capability. */
        if (property != TPM_RH_OWNER &&
                property != TPM_RH_ENDORSEMENT &&
                property != TPM_RH_PLATFORM &&
                property != TPM_RH_LOCKOUT) {
            rc = TPM_RC_HANDLE;
        }
    }
    return rc;
}

/* Largest marshaled single capability entry plus the GetCapability response
 * framing (header 10 + moreData 1 + capability 4 + count 4). The biggest
 * entry is a TPMS_TAGGED_POLICY (handle + TPMT_HA) or TPMS_TAGGED_PCR_SELECT. */
#ifndef FWTPM_POLICY_CAP_RSP_MAX
#define FWTPM_POLICY_CAP_RSP_MAX 512
#endif

/* Part 3 Table 182 lists TPM_CAP_AUTH_POLICIES with a TPM_RH property and a
 * TPMS_TAGGED_POLICY operand. Marshal the handle, then a TPMT_HA that is
 * TPM_ALG_NULL with no digest when no policy is set, so an unset policy stays
 * distinguishable from an absent property. */
static TPM_RC FwPolicyTaggedPolicy(FWTPM_CTX* ctx, UINT32 property,
    byte* out, int outCap, int* outSz)
{
    const TPM2B_DIGEST* pol = NULL;
    TPMI_ALG_HASH polAlg = TPM_ALG_NULL;
    int pos = 0;
    int dSz = 0;

    *outSz = 0;
    switch (property) {
        case TPM_RH_OWNER:
            pol = &ctx->ownerPolicy;
            polAlg = ctx->ownerPolicyAlg;
            break;
        case TPM_RH_ENDORSEMENT:
            pol = &ctx->endorsementPolicy;
            polAlg = ctx->endorsementPolicyAlg;
            break;
        case TPM_RH_PLATFORM:
            pol = &ctx->platformPolicy;
            polAlg = ctx->platformPolicyAlg;
            break;
        case TPM_RH_LOCKOUT:
            pol = &ctx->lockoutPolicy;
            polAlg = ctx->lockoutPolicyAlg;
            break;
        default:
            return TPM_RC_SUCCESS;
    }
    if (pol->size == 0) {
        polAlg = TPM_ALG_NULL;
    }
    else {
        dSz = (int)pol->size;
    }
    if (outCap < 6 + dSz) {
        return TPM_RC_FAILURE;
    }
    FwStoreU32BE(out + pos, property); pos += 4;
    FwStoreU16BE(out + pos, (UINT16)polAlg); pos += 2;
    if (dSz > 0) {
        XMEMCPY(out + pos, pol->buffer, (size_t)dSz);
        pos += dSz;
    }
    *outSz = pos;
    return TPM_RC_SUCCESS;
}

/* Fetch operandA for TPM2_PolicyCapability by running the TPM2_GetCapability
 * handler against a scratch packet pair, so the two commands cannot disagree
 * about how a capability is marshaled (Part 3 Sec.23.23). On success *outSz
 * is the marshaled property length, or 0 when the property does not exist. */
static TPM_RC FwPolicyFetchCapability(FWTPM_CTX* ctx, UINT32 capability,
    UINT32 property, byte* out, int outCap, int* outSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte capCmd[TPM2_HEADER_SIZE + 12];
    TPM2_Packet cmdPkt;
    TPM2_Packet rspPkt;
    int idWidth;
    int entryPos = TPM2_HEADER_SIZE + 1 + 4 + 4;
    int total = 0;
    int entrySz;
    UINT32 count;
    UINT32 gotId;
    FWTPM_DECLARE_BUF(capRsp, FWTPM_POLICY_CAP_RSP_MAX);

    *outSz = 0;
    if (capability == TPM_CAP_AUTH_POLICIES) {
        return FwPolicyTaggedPolicy(ctx, property, out, outCap, outSz);
    }
    FWTPM_ALLOC_BUF(capRsp, FWTPM_POLICY_CAP_RSP_MAX);
#ifdef WOLFTPM_SMALL_STACK
    if (capRsp == NULL) {
        return TPM_RC_MEMORY;
    }
#endif

    /* Synthesize TPM2_GetCapability(capability, property, propertyCount=1) */
    XMEMSET(capCmd, 0, sizeof(capCmd));
    FwStoreU16BE(capCmd, TPM_ST_NO_SESSIONS);
    FwStoreU32BE(capCmd + 2, (UINT32)sizeof(capCmd));
    FwStoreU32BE(capCmd + 6, TPM_CC_GetCapability);
    FwStoreU32BE(capCmd + TPM2_HEADER_SIZE, capability);
    FwStoreU32BE(capCmd + TPM2_HEADER_SIZE + 4, property);
    FwStoreU32BE(capCmd + TPM2_HEADER_SIZE + 8, 1);

    cmdPkt.buf = capCmd;
    cmdPkt.pos = TPM2_HEADER_SIZE;
    cmdPkt.size = (int)sizeof(capCmd);
    cmdPkt.overflow = 0;
    FwRspInit(&rspPkt, capRsp, FWTPM_POLICY_CAP_RSP_MAX);

    rc = FwCmd_GetCapability(ctx, &cmdPkt, (int)sizeof(capCmd), &rspPkt,
        TPM_ST_NO_SESSIONS);
    if (rc == 0 && rspPkt.overflow) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        total = rspPkt.pos;
        if (total < entryPos) {
            rc = TPM_RC_FAILURE;
        }
    }
    if (rc == 0) {
        count = FwLoadU32BE(capRsp + TPM2_HEADER_SIZE + 1 + 4);
        entrySz = total - entryPos;
        if (count == 0 || entrySz <= 0) {
            /* Property absent: caller maps this to TPM_RC_POLICY, or a pass
             * when the operation is TPM_EO_NEQ. */
            entrySz = 0;
        }
        else if (entrySz > outCap) {
            rc = TPM_RC_FAILURE;
        }
        else {
            /* Confirm this really is the requested property and not the one
             * that follows it in the capability's ordering. */
            idWidth = FwPolicyCapIdWidth(capability);
            if (idWidth == 2) {
                gotId = FwLoadU16BE(capRsp + entryPos);
            }
            else if (idWidth == 4) {
                gotId = FwLoadU32BE(capRsp + entryPos);
                if (capability == TPM_CAP_COMMANDS) {
                    gotId = (gotId & (UINT32)TPMA_CC_commandIndex) |
                        (gotId & (UINT32)CC_VEND);
                }
            }
            else {
                gotId = property; /* nothing to check against */
            }
            /* GetCapability lists a saved session in the HMAC session
             * form; the policy compares the requested handle. */
            if (capability == TPM_CAP_HANDLES &&
                    (property & HR_RANGE_MASK) == HR_POLICY_SESSION &&
                    gotId == (HR_HMAC_SESSION | (property & HR_HANDLE_MASK))) {
                gotId = property;
                FwStoreU32BE(capRsp + entryPos, property);
            }
            if (gotId != property) {
                entrySz = 0;
            }
            else {
                XMEMCPY(out, capRsp + entryPos, (size_t)entrySz);
            }
        }
        if (rc == 0) {
            *outSz = entrySz;
        }
    }

    FWTPM_FREE_BUF(capRsp);
    return rc;
}

/* --- TPM2_PolicyCapability (CC 0x019B) --- */
/* Immediate assertion gating a policy on a TPM capability value.
 * policyDigest = H(policyDigest || CC ||
 *     H(operandB || offset || operation || capability || property))
 * (Part 3 Sec.23.23, Equation 9). */
static TPM_RC FwCmd_PolicyCapability(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    FWTPM_Session* sess;
    UINT16 operandBSz = 0;
    /* TPM2B_OPERAND is a TPM2B_DIGEST, so size for the largest digest: a
     * TPM_CAP_AUTH_POLICIES operand carries a whole policy digest after its
     * 4 byte handle and 2 byte algorithm. */
    byte operandB[TPM_MAX_DIGEST_SIZE];
    UINT16 offset = 0;
    UINT16 operation = 0;
    UINT32 capability = 0;
    UINT32 property = 0;
    byte operandA[TPM_MAX_DIGEST_SIZE + 8];
    int operandASz = 0;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = WC_HASH_TYPE_NONE;
    int dSz;
    byte argsHash[TPM_MAX_DIGEST_SIZE];
    byte newDigest[TPM_MAX_DIGEST_SIZE];
    byte ccBuf[4];
    byte tmpBuf[4];
    UINT32 cc = TPM_CC_PolicyCapability;
    int hashCtxInit = 0;
    int hashRc = 0;
    int pass = 0;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    sess = FwPolicyParseSession(ctx, cmd, cmdSize, cmdTag);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        rc = FwPolicyParseTpm2b(cmd, cmdSize, operandB,
            (UINT16)sizeof(operandB), &operandBSz);
    }
    if (rc == 0) {
        offset = FwGetU16(cmd);
        operation = FwGetU16(cmd);
        capability = FwGetU32(cmd);
        property = FwGetU32(cmd);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* TPM_EO is an enumeration, so a value outside it is a parameter error
     * whatever the session type and whether or not the property exists. A
     * trial session skips the assertion, not the parameter checks. */
    if (rc == 0 && operation > TPM_EO_BITCLEAR) {
        rc = TPM_RC_VALUE;
    }

    /* Part 3 Sec.23.10.1, for the sibling PolicyCounterTimer: a trial session
     * records the digest and evaluates nothing, so the capability check, the
     * property fetch and the range checks apply only to a real session. */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        /* Part 3 Sec.23.23: TPM_CAP_PCRS is explicitly rejected, as is any
         * capability outside Table 182. */
        if (capability == TPM_CAP_PCRS ||
                FwPolicyCapIdWidth(capability) == 0) {
            rc = TPM_RC_VALUE;
        }
        if (rc == 0) {
            rc = FwPolicyCapPropertyCheck(capability, property);
        }
        if (rc == 0) {
            rc = FwPolicyFetchCapability(ctx, capability, property,
                operandA, (int)sizeof(operandA), &operandASz);
        }
        if (rc == 0 && operandASz == 0) {
            /* Property does not exist: TPM_RC_POLICY unless TPM_EO_NEQ */
            if (operation != TPM_EO_NEQ) {
                rc = TPM_RC_POLICY;
            }
        }
        else if (rc == 0) {
            /* An offset past the end of the property is a bad value; an
             * operand that will not fit after a valid offset is a bad size. */
            if (offset > (UINT16)operandASz) {
                rc = TPM_RC_VALUE;
            }
            else if (operandBSz > (UINT16)(operandASz - offset)) {
                rc = TPM_RC_SIZE;
            }
            else {
                rc = FwPolicyEoCompare(operandA + offset, operandB,
                    (int)operandBSz, operation, &pass);
                if (rc == 0 && !pass) {
                    rc = TPM_RC_POLICY;
                }
            }
        }
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: PolicyCapability(session=0x%x, cap=0x%x, prop=0x%x, "
            "offset=%d, op=%d)\n", sess->handle, capability, property,
            offset, operation);
    }
#endif

    if (rc == 0) {
        dSz = TPM2_GetHashDigestSize(sess->authHash);
        wcHash = FwGetWcHashType(sess->authHash);
        if (dSz <= 0)
            rc = TPM_RC_HASH;
    }
    /* argsHash = H(operandB || offset || operation || capability || property) */
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashCtxInit = 1;
        }
    }
    if (rc == 0 && operandBSz > 0) {
        hashRc = wc_HashUpdate(hashCtx, wcHash, operandB, operandBSz);
    }
    if (rc == 0 && hashRc == 0) {
        FwStoreU16BE(tmpBuf, offset);
        hashRc = wc_HashUpdate(hashCtx, wcHash, tmpBuf, 2);
    }
    if (rc == 0 && hashRc == 0) {
        FwStoreU16BE(tmpBuf, operation);
        hashRc = wc_HashUpdate(hashCtx, wcHash, tmpBuf, 2);
    }
    if (rc == 0 && hashRc == 0) {
        FwStoreU32BE(tmpBuf, capability);
        hashRc = wc_HashUpdate(hashCtx, wcHash, tmpBuf, 4);
    }
    if (rc == 0 && hashRc == 0) {
        FwStoreU32BE(tmpBuf, property);
        hashRc = wc_HashUpdate(hashCtx, wcHash, tmpBuf, 4);
    }
    if (rc == 0 && hashRc == 0) {
        hashRc = wc_HashFinal(hashCtx, wcHash, argsHash);
    }
    if (rc == 0) {
        wc_HashFree(hashCtx, wcHash);
        hashCtxInit = 0;
        if (hashRc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }
    /* policyDigest = H(policyDigest || CC || argsHash) */
    if (rc == 0) {
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashCtxInit = 1;
        }
    }
    if (rc == 0) {
        hashRc = wc_HashUpdate(hashCtx, wcHash,
            sess->policyDigest.buffer, sess->policyDigest.size);
    }
    if (rc == 0 && hashRc == 0) {
        FwStoreU32BE(ccBuf, cc);
        hashRc = wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);
    }
    if (rc == 0 && hashRc == 0) {
        hashRc = wc_HashUpdate(hashCtx, wcHash, argsHash, dSz);
    }
    if (rc == 0 && hashRc == 0) {
        /* Finalize into a temporary so a failure cannot leave the session
         * carrying a half-written policy digest. */
        hashRc = wc_HashFinal(hashCtx, wcHash, newDigest);
    }
    if (rc == 0) {
        if (hashRc != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            XMEMCPY(sess->policyDigest.buffer, newDigest, (size_t)dSz);
            sess->policyDigest.size = (UINT16)dSz;
        }
    }
    if (hashCtxInit) {
        wc_HashFree(hashCtx, wcHash);
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* --- TPM2_PolicyTicket (CC 0x0172) --- */
/* Like PolicySigned/PolicySecret but using a ticket from a prior
 * authorization. Per TPM 2.0 spec Section 23.5. */
static TPM_RC FwCmd_PolicyTicket(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sessHandle;
    UINT16 timeoutSz, cpHashASz, policyRefSz, authNameSz;
    byte timeoutBuf[8];
    byte cpHashABuf[TPM_MAX_DIGEST_SIZE];
    byte policyRefBuf[64];
    byte authNameBuf[sizeof(TPM2B_NAME)];
    UINT16 ticketTag, ticketDigestSz;
    UINT32 ticketHier;
    byte ticketDigest[TPM_MAX_DIGEST_SIZE];
    FWTPM_Session* sess;
    UINT64 wireTimeout = 0;
    UINT64 authTimeout = 0;
    int expiresOnReset = 0;
    UINT32 extendCC;

    sessHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    sess = FwFindSession(ctx, sessHandle);
    if (sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    /* A trial session authenticates nothing, so a ticket has no use there
     * (Part 3 Sec.23.5). */
    if (rc == 0 && sess->sessionType == TPM_SE_TRIAL) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY) {
        rc = TPM_RC_AUTH_TYPE;
    }

    /* Parse the implementation-specific timeout returned by PolicySigned. */
    if (rc == 0) {
        timeoutSz = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_1);
        if (rc == 0 && timeoutSz != sizeof(timeoutBuf)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, timeoutBuf, timeoutSz);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        wireTimeout = FwLoadU64BE(timeoutBuf);
        expiresOnReset =
            ((wireTimeout & FWTPM_POLICY_TICKET_RESET_BIT) != 0);
        authTimeout = wireTimeout & ~FWTPM_POLICY_TICKET_RESET_BIT;
    }

    /* Parse cpHashA (TPM2B) */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &cpHashASz);
        if (cpHashASz > sizeof(cpHashABuf))
            rc = TPM_RC_SIZE;
        else if (cmd->pos + cpHashASz > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && cpHashASz > 0) {
        TPM2_Packet_ParseBytes(cmd, cpHashABuf, cpHashASz);
    }

    /* Parse policyRef (TPM2B) */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &policyRefSz);
        if (policyRefSz > sizeof(policyRefBuf))
            rc = TPM_RC_SIZE;
        else if (cmd->pos + policyRefSz > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && policyRefSz > 0) {
        TPM2_Packet_ParseBytes(cmd, policyRefBuf, policyRefSz);
    }

    /* Parse authName (TPM2B_NAME) */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &authNameSz);
        if (authNameSz > sizeof(authNameBuf))
            rc = TPM_RC_SIZE;
        else if (cmd->pos + authNameSz > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && authNameSz > 0) {
        TPM2_Packet_ParseBytes(cmd, authNameBuf, authNameSz);
    }

    /* Parse ticket (TPMT_TK_AUTH): tag(2) + hierarchy(4) + digest(TPM2B) */
    if (rc == 0 && cmd->pos + 8 > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &ticketTag);
        TPM2_Packet_ParseU32(cmd, &ticketHier);
        TPM2_Packet_ParseU16(cmd, &ticketDigestSz);
        if (ticketDigestSz > sizeof(ticketDigest))
            rc = TPM_RC_SIZE;
        else if (cmd->pos + ticketDigestSz > cmdSize)
            rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0 && ticketDigestSz > 0) {
        TPM2_Packet_ParseBytes(cmd, ticketDigest, ticketDigestSz);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Validate ticket tag */
    if (rc == 0 && ticketTag != TPM_ST_AUTH_SIGNED &&
        ticketTag != TPM_ST_AUTH_SECRET) {
        rc = TPM_RC_TAG | TPM_RC_P | TPM_RC_5;
    }
    if (rc == 0 && FwGetHierarchySeed(ctx, ticketHier) == NULL) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_5;
    }

    if (rc == 0 && ticketDigestSz == 0) {
        rc = TPM_RC_TICKET | TPM_RC_P | TPM_RC_5;
    }

    /* A timeout of zero is an authorization that does not expire. */
    if (rc == 0 && authTimeout != 0 && (authTimeout < FwTimeMs(ctx) ||
            sess->timeEpochCount != FwTimeEpoch(ctx))) {
        rc = TPM_RC_EXPIRED | TPM_RC_P | TPM_RC_1;
    }

    if (rc == 0 && cpHashASz > 0 &&
            cpHashASz != sess->policyDigest.size) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
    }

    if (rc == 0 && cpHashASz > 0) {
        rc = FwPolicyCheckCpHashA(sess, cpHashABuf, cpHashASz);
    }

    /* Verify the authorization ticket over its policy qualifiers, timeout,
     * time epoch, and reset count when applicable. */
    if (rc == 0) {
        byte ticketInput[TPM_MAX_DIGEST_SIZE + 64 +
            sizeof(TPM2B_NAME) + 20 + FWTPM_SEED_SIZE];
        int ticketInputSz = 0;
        byte expectedHmac[TPM_MAX_DIGEST_SIZE];
        int expectedSz = 0;
        int hmacRc;
        int sizeMismatch;
        int ticketDiff;
        word32 cmpSz;

        if (FwBuildPolicyTicketData(ctx, authTimeout, expiresOnReset,
                cpHashABuf, cpHashASz, policyRefBuf, policyRefSz,
                authNameBuf, authNameSz, ticketInput,
                (int)sizeof(ticketInput), &ticketInputSz) != 0) {
            rc = TPM_RC_FAILURE;
        }

        /* Verify HMAC — always run TPM2_ConstantCompare so timing doesn't
         * leak whether size matched */
        if (rc == 0) {
            hmacRc = FwComputeTicketHmac(ctx, ticketHier,
                CONTEXT_INTEGRITY_HASH_ALG,
                ticketTag,
                ticketInput, ticketInputSz,
                NULL, 0,
                expectedHmac, &expectedSz);
            sizeMismatch = (ticketDigestSz != (UINT16)expectedSz);
            cmpSz = (ticketDigestSz < (UINT16)expectedSz) ?
                ticketDigestSz : (word32)expectedSz;
            ticketDiff = TPM2_ConstantCompare(ticketDigest, expectedHmac,
                cmpSz);
            if (hmacRc != 0 || (sizeMismatch | ticketDiff)) {
                rc = TPM_RC_TICKET | TPM_RC_P | TPM_RC_5;
            }
        }
        TPM2_ForceZero(expectedHmac, sizeof(expectedHmac));
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyTicket(session=0x%x, tag=0x%x)\n",
            sessHandle, ticketTag);
    #endif
        /* Use the CC that originally produced the ticket:
         * PolicySigned for AUTH_SIGNED, PolicySecret for AUTH_SECRET */
        extendCC = (ticketTag == TPM_ST_AUTH_SIGNED) ?
            TPM_CC_PolicySigned : TPM_CC_PolicySecret;
        /* Extend policyDigest with authName + policyRef */
        if (FwPolicyExtend(sess, extendCC,
                authNameBuf, authNameSz,
                policyRefBuf, policyRefSz, 1) != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Store the already-validated cpHashA constraint if provided. */
    if (rc == 0 && cpHashASz > 0) {
        FwPolicySetCpHashA(sess, cpHashABuf, cpHashASz);
    }

    if (rc == 0 &&
            (sess->timeout == 0 || authTimeout < sess->timeout)) {
        sess->timeout = authTimeout;
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}

#ifndef FWTPM_NO_NV
/* --- TPM2_PolicyAuthorizeNV (CC 0x0192) --- */
/* Read approved policy from NV index and authorize it.
 * Per TPM 2.0 spec Section 23.22. */
static TPM_RC FwCmd_PolicyAuthorizeNV(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle, nvHandle, sessHandle;
    FWTPM_NvIndex* nv;
    FWTPM_Session* sess;
    int dSz;
    byte nvName[2 + TPM_MAX_DIGEST_SIZE];
    UINT16 nvNameSz = 0;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash;
    byte ccBuf[4];
    UINT32 cc = TPM_CC_PolicyAuthorizeNV;
    int hashInit = 0;
    UINT16 nvHashAlg;
    int nvHashSz;

    (void)cmdSize;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    sessHandle = FwGetU32(cmd);
    if (rc == 0)
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }

    sess = FwFindSession(ctx, sessHandle);
    if (rc == 0 && sess == NULL) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && sess->sessionType != TPM_SE_POLICY &&
        sess->sessionType != TPM_SE_TRIAL) {
        rc = TPM_RC_AUTH_TYPE;
    }

    if (rc == 0) {
        dSz = TPM2_GetHashDigestSize(sess->authHash);
        if (dSz <= 0)
            rc = TPM_RC_HASH;
    }

    /* A trial session only updates policyDigest, so read access and the
     * index state are not validated for it (Part 3 Sec.23.22) */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 0, ctx->activeCmdAuthIsPolicy[0]);
    }
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        if (nv->nvPublic.attributes & TPMA_NV_READLOCKED) {
            rc = TPM_RC_NV_LOCKED;
        }
        else if (!nv->written) {
            rc = TPM_RC_NV_UNINITIALIZED;
        }
    }

    /* For policy sessions (not trial): the index holds a TPMT_HA, the
     * session hash algorithm then the approved policyDigest. Octets after
     * it are ignored (Part 3 Sec.23.22). */
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        if (nv->nvPublic.dataSize < sizeof(UINT16)) {
            rc = TPM_RC_INSUFFICIENT;
        }
    }
    if (rc == 0 && sess->sessionType == TPM_SE_POLICY) {
        nvHashAlg = FwLoadU16BE(nv->data);
        nvHashSz = TPM2_GetHashDigestSize(nvHashAlg);
        if (nvHashSz <= 0) {
            rc = TPM_RC_HASH;
        }
        else if ((int)nv->nvPublic.dataSize < (int)sizeof(UINT16) + nvHashSz) {
            rc = TPM_RC_INSUFFICIENT;
        }
        else if (nvHashAlg != sess->authHash) {
            rc = TPM_RC_HASH;
        }
        else if ((int)sess->policyDigest.size != dSz ||
                TPM2_ConstantCompare(sess->policyDigest.buffer,
                    nv->data + sizeof(UINT16), (word32)dSz) != 0) {
            rc = TPM_RC_VALUE;
        }
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: PolicyAuthorizeNV(auth=0x%x, nv=0x%x, sess=0x%x)\n",
            authHandle, nvHandle, sessHandle);
    #endif
        /* Compute nvIndexName */
        rc = FwNvIndexName(nv, nvName, &nvNameSz);
    }
    if (rc == 0) {
        /* Step 2: policyDigest = H(policyDigest || CC || nvIndexName) */
        wcHash = FwGetWcHashType(sess->authHash);
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
        if (rc == 0) {
            /* Step 1: Reset policyDigest to zero */
            XMEMSET(sess->policyDigest.buffer, 0, dSz);
            sess->policyDigest.size = (UINT16)dSz;

            wc_HashUpdate(hashCtx, wcHash,
                sess->policyDigest.buffer, sess->policyDigest.size);
            FwStoreU32BE(ccBuf, cc);
            wc_HashUpdate(hashCtx, wcHash, ccBuf, 4);
            if (nvNameSz > 0)
                wc_HashUpdate(hashCtx, wcHash, nvName, nvNameSz);
            wc_HashFinal(hashCtx, wcHash, sess->policyDigest.buffer);
            sess->policyDigest.size = (UINT16)dSz;
        }
        if (hashInit) {
            wc_HashFree(hashCtx, wcHash);
        }
    }

    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }

    FWTPM_FREE_VAR(hashCtx);
    return rc;
}
#endif /* !FWTPM_NO_NV (PolicyAuthorizeNV) */

#endif /* !FWTPM_NO_POLICY */

/* ================================================================== */
/* NV RAM Helper                                                       */
/* ================================================================== */

#ifndef FWTPM_NO_NV
/* Find NV index slot by handle (returns NULL if not found) */
static FWTPM_NvIndex* FwFindNvIndex(FWTPM_CTX* ctx, TPMI_RH_NV_INDEX nvIndex)
{
    int i;
    for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
        if (ctx->nvIndices[i].inUse &&
            ctx->nvIndices[i].nvPublic.nvIndex == nvIndex) {
            return &ctx->nvIndices[i];
        }
    }
    return NULL;
}

#ifndef FWTPM_NO_READONLY
/* Table 190: while readOnly is SET, NV_Write, NV_Extend, NV_SetBits,
 * NV_WriteLock and NV_ReadLock are permitted only on an index defined with
 * both TPMA_NV_ORDERLY and TPMA_NV_CLEAR_STCLEAR, so the modification cannot
 * outlive the power cycle that clears Read-Only mode. NV_Increment is denied
 * outright instead, because the TPM keeps one global increment counter across
 * all indices. */
static TPM_RC FwNvReadOnlyCheck(FWTPM_CTX* ctx, const FWTPM_NvIndex* nv)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 needed = TPMA_NV_ORDERLY | TPMA_NV_CLEAR_STCLEAR;
    UINT32 attrs = nv->nvPublic.attributes;

    if (ctx->readOnly) {
        /* Table 190 permits these only where the next Startup(CLEAR) undoes
         * them. A counter keeps TPMA_NV_WRITTEN across Startup, so WRITELOCKED
         * on a TPMA_NV_WRITEDEFINE counter would never clear again. Part 2
         * forbids TPMA_NV_CLEAR_STCLEAR on a counter, so the pair cannot be
         * trusted to mean the state is volatile. */
        if ((attrs & needed) != needed ||
                ((attrs & TPMA_NV_TPM_NT) >> 4) == TPM_NT_COUNTER) {
            rc = TPM_RC_READ_ONLY;
        }
    }
    return rc;
}
#endif /* !FWTPM_NO_READONLY */
#endif /* !FWTPM_NO_NV */

/* NV handle error codes (include handle reference bits per TPM 2.0 spec) */
/* (FW_NV_HANDLE_ERR_1/2 defined earlier - before policy section) */


#ifndef FWTPM_NO_NV
/* ================================================================== */
/* NV RAM Commands                                                     */
/* ================================================================== */

/* Check the handle types of an NV access command: authHandle is a
 * TPMI_RH_NV_AUTH at the handle position authPos (TPM_RC_1, ...) and nvHandle
 * the TPMI_RH_NV_INDEX that follows it. An authHandle of the right type that
 * the index does not permit is left to FwNvCheckAccess. */
static TPM_RC FwNvCheckHandleTypes(FWTPM_CTX* ctx, TPM_HANDLE authHandle,
    TPM_HANDLE nvHandle, TPM_RC authPos)
{
    if (authHandle != TPM_RH_OWNER && authHandle != TPM_RH_PLATFORM &&
            (authHandle & HR_RANGE_MASK) != HR_NV_INDEX) {
        return TPM_RC_VALUE | TPM_RC_H | authPos;
    }
    if (!FW_IS_NV_HANDLE(nvHandle) &&
            (nvHandle & HR_RANGE_MASK) != HR_PERMANENT_NV) {
        return TPM_RC_VALUE | TPM_RC_H | (authPos + TPM_RC_1);
    }
    if ((authHandle & HR_RANGE_MASK) == HR_NV_INDEX &&
            FwFindNvIndex(ctx, authHandle) == NULL) {
        return TPM_RC_HANDLE | TPM_RC_H | authPos;
    }
    return TPM_RC_SUCCESS;
}

/* Check NV access authorization per TPM 2.0 Part 3 Section 31.
 * Returns TPM_RC_SUCCESS if authorized, TPM_RC_NV_AUTHORIZATION otherwise.
 * isWrite: 1 = write/extend/increment/setbits/writelock,
 *          0 = read/readlock/certify */
static TPM_RC FwNvCheckAccess(TPM_HANDLE authHandle,
    TPMI_RH_NV_INDEX nvHandle, UINT32 attributes, int isWrite,
    int authIsPolicy)
{
    if (isWrite) {
        if (authHandle == TPM_RH_PLATFORM) {
            if (!(attributes & TPMA_NV_PPWRITE))
                return TPM_RC_NV_AUTHORIZATION;
        }
        else if (authHandle == TPM_RH_OWNER) {
            if (!(attributes & TPMA_NV_OWNERWRITE))
                return TPM_RC_NV_AUTHORIZATION;
        }
        else if (authHandle == (TPM_HANDLE)nvHandle) {
            UINT32 requiredAttr = authIsPolicy ?
                TPMA_NV_POLICYWRITE : TPMA_NV_AUTHWRITE;
            if (!(attributes & requiredAttr))
                return TPM_RC_NV_AUTHORIZATION;
        }
        else {
            return TPM_RC_NV_AUTHORIZATION;
        }
    }
    else {
        if (authHandle == TPM_RH_PLATFORM) {
            if (!(attributes & TPMA_NV_PPREAD))
                return TPM_RC_NV_AUTHORIZATION;
        }
        else if (authHandle == TPM_RH_OWNER) {
            if (!(attributes & TPMA_NV_OWNERREAD))
                return TPM_RC_NV_AUTHORIZATION;
        }
        else if (authHandle == (TPM_HANDLE)nvHandle) {
            UINT32 requiredAttr = authIsPolicy ?
                TPMA_NV_POLICYREAD : TPMA_NV_AUTHREAD;
            if (!(attributes & requiredAttr))
                return TPM_RC_NV_AUTHORIZATION;
        }
        else {
            return TPM_RC_NV_AUTHORIZATION;
        }
    }
    return TPM_RC_SUCCESS;
}

static TPM_RC FwPreserveNvCounterMax(FWTPM_CTX* ctx,
    const FWTPM_NvIndex* nv)
{
    UINT32 nt = (nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4;
    UINT64 counter;
    UINT64 oldMax;
    TPM_RC rc = TPM_RC_SUCCESS;

    if (nt != TPM_NT_COUNTER || !nv->written) {
        return TPM_RC_SUCCESS;
    }
    counter = FwLoadU64BE(nv->data);
    oldMax = ctx->nvCounterMax;
    if (counter > ctx->nvCounterMax) {
        ctx->nvCounterMax = counter;
    }
    rc = FWTPM_NV_SaveFlags(ctx);
    if (rc != 0) {
        ctx->nvCounterMax = oldMax;
    }
    return rc;
}

/* --- TPM2_NV_DefineSpace (CC 0x012A) --- */
/* Shared by TPM2_NV_DefineSpace and TPM2_NV_DefineSpace2. The two differ
 * only in the public area: TPM2B_NV_PUBLIC_2 inserts a TPM_HT handleType
 * selector ahead of the body, a TPMS_NV_PUBLIC for an ordinary index or a
 * TPMS_NV_PUBLIC_EXP_ATTR for an external one (Part 2 Tables 238-240). */
static TPM_RC FwNvDefineSpaceEx(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag, int isV2)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle = 0;
    TPM2B_AUTH auth;
    TPM2B_NV_PUBLIC publicInfo;
    FWTPM_NvIndex* slot = NULL;
    int i;
    int pubStart = 0;
    UINT8 handleType = (UINT8)TPM_HT_NV_INDEX;
    UINT32 attrHigh = 0;

    (void)cmdSize;
    XMEMSET(&auth, 0, sizeof(auth));
    XMEMSET(&publicInfo, 0, sizeof(publicInfo));

    /* Parse handle */
    authHandle = FwGetU32(cmd);

    /* Skip auth area */
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0 && authHandle != TPM_RH_OWNER &&
        authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* 1st param: TPM2B_AUTH (NV auth value) */
    if (rc == 0) {
        auth.size = FwGetU16(cmd);
        if (auth.size > sizeof(auth.buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + auth.size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, auth.buffer, auth.size);
    }

    /* 2nd param: TPM2B_NV_PUBLIC, or TPM2B_NV_PUBLIC_2 for DefineSpace2 */
    if (rc == 0) {
        publicInfo.size = FwGetU16(cmd);
        pubStart = cmd->pos;
        if (isV2) {
            handleType = FwGetU8(cmd);
            if (cmd->overflow) {
                rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_2;
            }
            else if (handleType != (UINT8)TPM_HT_NV_INDEX &&
                    handleType != (UINT8)TPM_HT_EXTERNAL_NV &&
                    handleType != (UINT8)TPM_HT_PERMANENT_NV) {
                rc = TPM_RC_SELECTOR;
            }
        }
    }
    if (rc == 0) {
        publicInfo.nvPublic.nvIndex = FwGetU32(cmd);
        publicInfo.nvPublic.nameAlg = FwGetU16(cmd);
        /* TPMA_NV_EXP of an external index: TPMA_NV in bits 31:0 */
        if (handleType == (UINT8)TPM_HT_EXTERNAL_NV) {
            attrHigh = FwGetU32(cmd);
        }
        publicInfo.nvPublic.attributes = FwGetU32(cmd);
        publicInfo.nvPublic.authPolicy.size = FwGetU16(cmd);
        if (publicInfo.nvPublic.authPolicy.size >
                sizeof(publicInfo.nvPublic.authPolicy.buffer)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
        }
    }

    /* nvIndex and nameAlg are checked as the public area unmarshals, ahead
     * of every check on what was unmarshaled */
    if (rc == 0) {
        UINT32 nvIdx = publicInfo.nvPublic.nvIndex;
        if ((nvIdx & HR_RANGE_MASK) != ((UINT32)handleType << HR_SHIFT)) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
        /* nameAlg is a TPMI_ALG_HASH, so TPM_ALG_NULL is not allowed */
        else if (TPM2_GetHashDigestSize(publicInfo.nvPublic.nameAlg) <= 0) {
            rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_2;
        }
    }

    if (rc == 0 && (publicInfo.nvPublic.attributes &
            FWTPM_NV_RESERVED_ATTR_MASK) != 0) {
        rc = TPM_RC_RESERVED_BITS;
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, publicInfo.nvPublic.authPolicy.buffer,
            publicInfo.nvPublic.authPolicy.size);
        publicInfo.nvPublic.dataSize = FwGetU16(cmd);
        /* A command ending before dataSize leaves it zero with the position
         * unmoved, so the exact-size check below would still agree if the
         * caller shortened the outer TPM2B to match. Reject the short
         * unmarshal here instead of defining a zero-sized index. */
        if (cmd->overflow) {
            rc = TPM_RC_INSUFFICIENT | TPM_RC_P | TPM_RC_2;
        }
    }

    /* The outer TPM2B must account for exactly the structure it wraps, so a
     * declared size that does not cannot be describing this public area. */
    if (rc == 0 && publicInfo.size != (UINT16)(cmd->pos - pubStart)) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Part 3 Sec.31.17: no permanent index can be defined, and the expanded
     * attributes of an external index have no behavior defined, so both are
     * refused as the reference refuses them */
    if (rc == 0 && handleType == (UINT8)TPM_HT_PERMANENT_NV) {
        rc = TPM_RC_HANDLE | TPM_RC_P | TPM_RC_2;
    }
    if (rc == 0 && attrHigh != 0) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
    }
    if (rc == 0 && publicInfo.nvPublic.dataSize > FWTPM_MAX_NV_DATA) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
    }

    /* A platform NV index cannot be created while phEnableNV is clear, even
     * though the new index handle is not yet in the handle area for the
     * generic disabled-hierarchy gate (TPM 2.0 Part 3 Sec.31.3). */
    if (rc == 0 &&
        (publicInfo.nvPublic.attributes & TPMA_NV_PLATFORMCREATE) &&
        ctx->phNvDisabled) {
        rc = TPM_RC_HIERARCHY;
    }

    /* authPolicy, when present, must match the nameAlg digest size */
    if (rc == 0 && publicInfo.nvPublic.authPolicy.size > 0) {
        int digestSz = TPM2_GetHashDigestSize(publicInfo.nvPublic.nameAlg);
        if (digestSz <= 0 ||
                (int)publicInfo.nvPublic.authPolicy.size != digestSz) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
        }
    }

    /* auth, less trailing zeros, must fit the nameAlg digest size */
    if (rc == 0) {
        while (auth.size > 0 && auth.buffer[auth.size - 1] == 0) {
            auth.size--;
        }
        if ((int)auth.size >
                TPM2_GetHashDigestSize(publicInfo.nvPublic.nameAlg)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }

    /* Validate NV type (TPM_NT) — reject reserved values */
    if (rc == 0) {
        UINT32 nt = (publicInfo.nvPublic.attributes & TPMA_NV_TPM_NT) >> 4;
        if (nt != TPM_NT_ORDINARY && nt != TPM_NT_COUNTER &&
                nt != TPM_NT_BITS && nt != TPM_NT_EXTEND) {
            rc = TPM_RC_ATTRIBUTES;
        }
        else if ((nt == TPM_NT_COUNTER || nt == TPM_NT_BITS) &&
                 publicInfo.nvPublic.dataSize != 8) {
            rc = TPM_RC_SIZE;
        }
        else if (nt == TPM_NT_EXTEND &&
                 publicInfo.nvPublic.dataSize !=
                    (UINT16)TPM2_GetHashDigestSize(
                        publicInfo.nvPublic.nameAlg)) {
            rc = TPM_RC_SIZE;
        }
    }

    /* TPM 2.0 Part 3 Sec.31.3: an index is defined unwritten and unlocked,
     * with some way to read it and some way to write it. CLEAR_STCLEAR
     * cannot be combined with a counter or with WRITEDEFINE. */
    if (rc == 0) {
        UINT32 attrs = publicInfo.nvPublic.attributes;
        if ((attrs & (TPMA_NV_WRITTEN | TPMA_NV_WRITELOCKED |
                TPMA_NV_READLOCKED)) != 0 ||
            (attrs & (TPMA_NV_PPREAD | TPMA_NV_OWNERREAD |
                TPMA_NV_AUTHREAD | TPMA_NV_POLICYREAD)) == 0 ||
            (attrs & (TPMA_NV_PPWRITE | TPMA_NV_OWNERWRITE |
                TPMA_NV_AUTHWRITE | TPMA_NV_POLICYWRITE)) == 0 ||
            ((attrs & TPMA_NV_CLEAR_STCLEAR) != 0 &&
                ((attrs & TPMA_NV_WRITEDEFINE) != 0 ||
                 ((attrs & TPMA_NV_TPM_NT) >> 4) == TPM_NT_COUNTER))) {
            rc = TPM_RC_ATTRIBUTES | TPM_RC_P | TPM_RC_2;
        }
    }

    /* TPMA_NV_PLATFORMCREATE must be set under platform auth and clear under
     * any other hierarchy (TPM 2.0 Part 3, NV_DefineSpace). */
    if (rc == 0 && authHandle == TPM_RH_PLATFORM &&
        (publicInfo.nvPublic.attributes & TPMA_NV_PLATFORMCREATE) == 0) {
        rc = TPM_RC_ATTRIBUTES;
    }
    if (rc == 0 && authHandle != TPM_RH_PLATFORM &&
        (publicInfo.nvPublic.attributes & TPMA_NV_PLATFORMCREATE)) {
        rc = TPM_RC_ATTRIBUTES;
    }

    /* Only platform auth may set TPMA_NV_POLICY_DELETE; such an index can be
     * removed only through UndefineSpaceSpecial. */
    if (rc == 0 && authHandle != TPM_RH_PLATFORM &&
        (publicInfo.nvPublic.attributes & TPMA_NV_POLICY_DELETE)) {
        rc = TPM_RC_ATTRIBUTES;
    }

    /* A WRITEALL index has to fit one NV_Write */
    if (rc == 0 &&
        (publicInfo.nvPublic.attributes & TPMA_NV_WRITEALL) != 0 &&
        publicInfo.nvPublic.dataSize > MAX_NV_BUFFER_SIZE) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
    }

    /* Check for duplicate */
    if (rc == 0 && FwFindNvIndex(ctx, publicInfo.nvPublic.nvIndex) != NULL) {
        rc = TPM_RC_NV_DEFINED;
    }

    /* Find free slot */
    if (rc == 0) {
        for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
            if (!ctx->nvIndices[i].inUse) {
                slot = &ctx->nvIndices[i];
                break;
            }
        }
        if (slot == NULL) {
            rc = TPM_RC_NV_SPACE;
        }
    }

    /* Initialize slot */
    if (rc == 0) {
        XMEMSET(slot, 0, sizeof(FWTPM_NvIndex));
        slot->inUse = 1;
        XMEMCPY(&slot->nvPublic, &publicInfo.nvPublic,
            sizeof(TPMS_NV_PUBLIC));
        slot->authValue.size = auth.size;
        if (auth.size > 0) {
            XMEMCPY(slot->authValue.buffer, auth.buffer, auth.size);
        }
        slot->written = 0;

        /* A counter, bits or extend index starts from zero but is not
         * written until its first Increment, SetBits or Extend. */
        rc = FwNvDataAlloc(ctx, slot);
        if (rc == 0) {
            rc = FWTPM_NV_SaveNvIndex(ctx,
                (int)(slot - ctx->nvIndices));
        }
        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            FwNvIndexFree(slot);
        }
    }

    TPM2_ForceZero(&auth, sizeof(auth));
    return rc;
}

static TPM_RC FwCmd_NV_DefineSpace(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    return FwNvDefineSpaceEx(ctx, cmd, cmdSize, rsp, cmdTag, 0);
}

/* --- TPM2_NV_DefineSpace2 (CC 0x019D) --- */
static TPM_RC FwCmd_NV_DefineSpace2(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    return FwNvDefineSpaceEx(ctx, cmd, cmdSize, rsp, cmdTag, 1);
}

/* --- TPM2_NV_UndefineSpace (CC 0x0122) --- */
static TPM_RC FwCmd_NV_UndefineSpace(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle = 0;
    FWTPM_NvIndex* nv = NULL;
    TPMI_RH_NV_INDEX nvHandle = 0;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    if (rc == 0 && authHandle != TPM_RH_OWNER &&
        authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }

    /* Cannot delete POLICY_DELETE without special command */
    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_POLICY_DELETE)) {
        rc = TPM_RC_ATTRIBUTES;
    }

    /* A platform-created index can only be removed by the platform hierarchy */
    if (rc == 0 && authHandle == TPM_RH_OWNER &&
        (nv->nvPublic.attributes & TPMA_NV_PLATFORMCREATE)) {
        rc = TPM_RC_NV_AUTHORIZATION;
    }

    if (rc == 0) {
        rc = FwPreserveNvCounterMax(ctx, nv);
    }
    if (rc == 0) {
        rc = FWTPM_NV_DeleteNvIndex(ctx, nvHandle);
        if (rc == 0) {
            FwNvIndexFree(nv);
            FwRspNoParams(rsp, cmdTag);
        }
    }

    return rc;
}

/* --- TPM2_NV_UndefineSpaceSpecial (CC 0x011F) --- */
/* Delete an NV index that has TPMA_NV_POLICY_DELETE set.
 * Requires platform auth + policy session on the NV index. */
static TPM_RC FwCmd_NV_UndefineSpaceSpecial(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMI_RH_NV_INDEX nvHandle = 0;
    UINT32 platformHandle = 0;
    FWTPM_NvIndex* nv = NULL;

    (void)cmdSize;

    nvHandle = FwGetU32(cmd);
    platformHandle = FwGetU32(cmd);
    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    /* Second handle must be TPM_RH_PLATFORM */
    if (rc == 0 && platformHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_2;
    }

    nv = FwFindNvIndex(ctx, nvHandle);
    if (nv == NULL) {
        rc = FW_NV_HANDLE_ERR_1;
    }

    /* Must have TPMA_NV_POLICY_DELETE attribute */
    if (rc == 0 && !(nv->nvPublic.attributes & TPMA_NV_POLICY_DELETE)) {
        rc = TPM_RC_ATTRIBUTES;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: NV_UndefineSpaceSpecial(nv=0x%x)\n", nvHandle);
    #endif
        rc = FwPreserveNvCounterMax(ctx, nv);
        if (rc == 0) {
            rc = FWTPM_NV_DeleteNvIndex(ctx, nvHandle);
        }
        if (rc == 0) {
            FwNvIndexFree(nv);
            FwRspNoParams(rsp, cmdTag);
        }
    }

    return rc;
}

/* --- TPM2_NV_ReadPublic (CC 0x0169) --- */
static TPM_RC FwCmd_NV_ReadPublic(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv;
    int paramSzPos;
    int markPos;
    byte nameBuf[2 + TPM_MAX_DIGEST_SIZE];
    UINT16 nameSz = 0;

    (void)cmdSize;

    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* TPMS_NV_PUBLIC describes an ordinary index only (Part 3 Section 31.1,
     * Table 244); the other types are read with NV_ReadPublic2 */
    nv = NULL;
    if ((nvHandle & HR_RANGE_MASK) == HR_NV_INDEX) {
        nv = FwFindNvIndex(ctx, nvHandle);
    }
    if (nv == NULL) {
        rc = FW_NV_HANDLE_ERR_1;
    }

    if (rc == 0) {
        rc = FwNvIndexName(nv, nameBuf, &nameSz);
    }
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* TPM2B_NV_PUBLIC: size + marshaled fields */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU32(rsp, nv->nvPublic.nvIndex);
        TPM2_Packet_AppendU16(rsp, nv->nvPublic.nameAlg);
        TPM2_Packet_AppendU32(rsp, nv->nvPublic.attributes);
        TPM2_Packet_AppendU16(rsp, nv->nvPublic.authPolicy.size);
        TPM2_Packet_AppendBytes(rsp, nv->nvPublic.authPolicy.buffer,
            nv->nvPublic.authPolicy.size);
        TPM2_Packet_AppendU16(rsp, nv->nvPublic.dataSize);
        TPM2_Packet_PlaceU16(rsp, markPos);

        /* TPM2B_NAME: nameAlg || Hash(nvPublic) */
        TPM2_Packet_AppendU16(rsp, nameSz);
        TPM2_Packet_AppendBytes(rsp, nameBuf, nameSz);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

/* --- TPM2_NV_ReadPublic2 (CC 0x019E) --- */
/* Identical to TPM2_NV_ReadPublic except the public area is a
 * TPM2B_NV_PUBLIC_2: a TPM_HT handleType tag then the TPMU_NV_PUBLIC_2 arm it
 * selects (Part 2 Tables 238-240). An ordinary index has a TPMS_NV_PUBLIC
 * and an external index a TPMS_NV_PUBLIC_EXP_ATTR, whose 64-bit attributes
 * keep the TPMA_NV bits in 31:0. The tag is not hashed (Part 3 Sec.31.18). */
static TPM_RC FwCmd_NV_ReadPublic2(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv;
    int paramSzPos;
    int markPos;
    byte nameBuf[2 + TPM_MAX_DIGEST_SIZE];
    UINT16 nameSz = 0;

    (void)cmdSize;

    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    nv = FwFindNvIndex(ctx, nvHandle);
    if (nv == NULL) {
        rc = FW_NV_HANDLE_ERR_1;
    }

    if (rc == 0) {
        rc = FwNvIndexName(nv, nameBuf, &nameSz);
    }
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* TPM2B_NV_PUBLIC_2: size + TPMT_NV_PUBLIC_2 */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU8(rsp,
            (UINT8)(nv->nvPublic.nvIndex >> HR_SHIFT));
        TPM2_Packet_AppendU32(rsp, nv->nvPublic.nvIndex);
        TPM2_Packet_AppendU16(rsp, nv->nvPublic.nameAlg);
        if ((nv->nvPublic.nvIndex & HR_RANGE_MASK) == HR_EXTERNAL_NV) {
            TPM2_Packet_AppendU64(rsp, (UINT64)nv->nvPublic.attributes);
        }
        else {
            TPM2_Packet_AppendU32(rsp, nv->nvPublic.attributes);
        }
        TPM2_Packet_AppendU16(rsp, nv->nvPublic.authPolicy.size);
        TPM2_Packet_AppendBytes(rsp, nv->nvPublic.authPolicy.buffer,
            nv->nvPublic.authPolicy.size);
        TPM2_Packet_AppendU16(rsp, nv->nvPublic.dataSize);
        TPM2_Packet_PlaceU16(rsp, markPos);

        /* TPM2B_NAME: nameAlg || Hash(nvPublic) */
        TPM2_Packet_AppendU16(rsp, nameSz);
        TPM2_Packet_AppendBytes(rsp, nameBuf, nameSz);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

/* --- TPM2_NV_Write (CC 0x0137) --- */
static TPM_RC FwCmd_NV_Write(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv = NULL;
    UINT16 dataSize = 0, offset = 0;
    FWTPM_DECLARE_BUF(dataBuf, FWTPM_MAX_NV_DATA);
    FWTPM_DECLARE_BUF(oldData, FWTPM_MAX_NV_DATA);

    (void)cmdSize;

    FWTPM_ALLOC_BUF(dataBuf, FWTPM_MAX_NV_DATA);
    FWTPM_ALLOC_BUF(oldData, FWTPM_MAX_NV_DATA);

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    if (rc == 0) {
        nv = FwFindNvIndex(ctx, nvHandle);
        if (nv == NULL) {
            rc = FW_NV_HANDLE_ERR_2;
        }
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 1, ctx->activeCmdAuthIsPolicy[0]);
    }

#ifndef FWTPM_NO_READONLY
    /* Table 190: conditionally permitted in Read-Only mode */
    if (rc == 0) {
        rc = FwNvReadOnlyCheck(ctx, nv);
    }
#endif

    /* Counter, Bits, and Extend use dedicated commands. PIN indices are not
     * accepted until their counter/limit authorization semantics exist. */
    if (rc == 0) {
        UINT32 nt = (nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4;
        if (nt != TPM_NT_ORDINARY) {
            rc = TPM_RC_ATTRIBUTES;
        }
    }

    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_WRITELOCKED)) {
        rc = TPM_RC_NV_LOCKED;
    }

    /* Parse: TPM2B data + offset */
    if (rc == 0) {
        dataSize = FwGetU16(cmd);
        if (dataSize > MAX_NV_BUFFER_SIZE || dataSize > FWTPM_MAX_NV_DATA) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else if (cmd->pos + dataSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, dataBuf, dataSize);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        offset = FwGetU16(cmd);
        rc = FwParamLast(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        if (offset > nv->nvPublic.dataSize) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
        else if ((UINT32)offset + dataSize > nv->nvPublic.dataSize) {
            rc = TPM_RC_NV_RANGE;
        }
    }

    /* For WRITEALL: entire space must be written at once */
    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_WRITEALL) &&
        (dataSize != nv->nvPublic.dataSize || offset != 0)) {
        rc = TPM_RC_NV_RANGE;
    }

    if (rc == 0) {
        int oldWritten = nv->written;
        UINT32 oldAttrs = nv->nvPublic.attributes;
        /* A partial first write leaves the rest of the index erased */
        if (!nv->written) {
            XMEMSET(nv->data, (oldAttrs & TPMA_NV_ORDERLY) ? 0x00 : 0xFF,
                nv->nvPublic.dataSize);
        }
        XMEMCPY(oldData, nv->data + offset, dataSize);
        XMEMCPY(nv->data + offset, dataBuf, dataSize);
        nv->written = 1;

        /* Set WRITTEN attribute */
        nv->nvPublic.attributes |= 0x20000000UL; /* TPMA_NV_WRITTEN */

        /* WRITE_STCLEAR only enables explicit NV_WriteLock until reset. */

        rc = FWTPM_NV_SaveNvIndex(ctx, (int)(nv - ctx->nvIndices));

        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            XMEMCPY(nv->data + offset, oldData, dataSize);
            nv->written = oldWritten;
            nv->nvPublic.attributes = oldAttrs;
        }
    }

#ifdef WOLFTPM_SMALL_STACK
    if (dataBuf != NULL)
#endif
        TPM2_ForceZero(dataBuf, FWTPM_MAX_NV_DATA);
    FWTPM_FREE_BUF(dataBuf);
#ifdef WOLFTPM_SMALL_STACK
    if (oldData != NULL)
#endif
        TPM2_ForceZero(oldData, FWTPM_MAX_NV_DATA);
    FWTPM_FREE_BUF(oldData);
    return rc;
}

/* --- TPM2_NV_Read (CC 0x014E) --- */
static TPM_RC FwCmd_NV_Read(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv;
    UINT16 readSize = 0, offset = 0;
    int paramSzPos;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 0, ctx->activeCmdAuthIsPolicy[0]);
    }

    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_READLOCKED)) {
        rc = TPM_RC_NV_LOCKED;
    }
    if (rc == 0 && !nv->written) {
        rc = TPM_RC_NV_UNINITIALIZED;
    }

    /* Parse: size + offset */
    if (rc == 0) {
        readSize = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        offset = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        if (readSize > MAX_NV_BUFFER_SIZE) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
        else if (offset > nv->nvPublic.dataSize) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_2;
        }
        else if ((UINT32)offset + readSize > nv->nvPublic.dataSize) {
            rc = TPM_RC_NV_RANGE;
        }
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, readSize);
        TPM2_Packet_AppendBytes(rsp, nv->data + offset, readSize);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

/* --- TPM2_NV_Extend (CC 0x0136) --- */
static TPM_RC FwCmd_NV_Extend(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv;
    UINT16 dataSize = 0;
    const byte* data = NULL;
    int hSz = 0;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash;
    byte newVal[TPM_MAX_DIGEST_SIZE];
    int hashInit = 0;

    (void)cmdSize;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    if (rc == 0) rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 1, ctx->activeCmdAuthIsPolicy[0]);
    }

#ifndef FWTPM_NO_READONLY
    /* Table 190: conditionally permitted in Read-Only mode */
    if (rc == 0) {
        rc = FwNvReadOnlyCheck(ctx, nv);
    }
#endif

    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_WRITELOCKED)) {
        rc = TPM_RC_NV_LOCKED;
    }
    if (rc == 0 && ((nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4)
        != TPM_NT_EXTEND) {
        rc = TPM_RC_ATTRIBUTES;
    }

    if (rc == 0) {
        dataSize = FwGetU16(cmd);
        if (dataSize > MAX_NV_BUFFER_SIZE) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else if (cmd->pos + dataSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0 && cmd->pos + dataSize != cmdSize) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        data = cmd->buf + cmd->pos;
        cmd->pos += dataSize;

        hSz = TPM2_GetHashDigestSize(nv->nvPublic.nameAlg);
        if (hSz <= 0 || hSz > FWTPM_MAX_NV_DATA) {
            rc = TPM_RC_HASH;
        }
    }

    /* Extend: newVal = H(oldVal || data) */
    if (rc == 0) {
        wcHash = FwGetWcHashType(nv->nvPublic.nameAlg);
        if (wc_HashInit_ex(hashCtx, wcHash, NULL, INVALID_DEVID) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }
    if (rc == 0) {
        byte oldData[TPM_MAX_DIGEST_SIZE];
        int oldWritten = nv->written;
        UINT32 oldAttrs = nv->nvPublic.attributes;
        int hashRc;
        XMEMCPY(oldData, nv->data, hSz);
        hashRc = wc_HashUpdate(hashCtx, wcHash, nv->data, hSz);
        if (hashRc == 0) {
            hashRc = wc_HashUpdate(hashCtx, wcHash, data, dataSize);
        }
        if (hashRc == 0) {
            hashRc = wc_HashFinal(hashCtx, wcHash, newVal);
        }
        if (hashRc != 0) {
            rc = TPM_RC_FAILURE;
        }

        if (rc == 0) {
            XMEMCPY(nv->data, newVal, hSz);
            nv->written = 1;
            nv->nvPublic.attributes |= 0x20000000UL; /* TPMA_NV_WRITTEN */

            rc = FWTPM_NV_SaveNvIndex(ctx, (int)(nv - ctx->nvIndices));
        }

        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            XMEMCPY(nv->data, oldData, hSz);
            nv->written = oldWritten;
            nv->nvPublic.attributes = oldAttrs;
        }
        TPM2_ForceZero(oldData, sizeof(oldData));
    }
    if (hashInit) {
        wc_HashFree(hashCtx, wcHash);
    }

    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* --- TPM2_NV_Increment (CC 0x0134) --- */
static TPM_RC FwCmd_NV_Increment(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv;
    UINT64 counter;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 1, ctx->activeCmdAuthIsPolicy[0]);
    }

    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_WRITELOCKED)) {
        rc = TPM_RC_NV_LOCKED;
    }
    if (rc == 0 && ((nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4)
        != TPM_NT_COUNTER) {
        rc = TPM_RC_ATTRIBUTES;
    }

    if (rc == 0) {
        byte oldData[8];
        int oldWritten = nv->written;
        UINT32 oldAttrs = nv->nvPublic.attributes;
        UINT64 oldMax = ctx->nvCounterMax;
        XMEMCPY(oldData, nv->data, 8);
        /* A new counter starts above the TPM-wide high-water mark. */
        counter = nv->written ? FwLoadU64BE(nv->data) : ctx->nvCounterMax;
        if (counter == ~(UINT64)0) {
            rc = TPM_RC_NV_RANGE;
        }
        else {
            counter++;
            FwStoreU64BE(nv->data, counter);
            nv->written = 1;
            nv->nvPublic.attributes |= 0x20000000UL; /* TPMA_NV_WRITTEN */
            if (counter > ctx->nvCounterMax) {
                ctx->nvCounterMax = counter;
            }
        }

        if (rc == 0 && (!oldWritten ||
                (oldAttrs & TPMA_NV_ORDERLY) == 0 ||
                (counter & FWTPM_ORDERLY_COUNT) == 0)) {
            rc = FWTPM_NV_SaveNvIndex(ctx, (int)(nv - ctx->nvIndices));
        }

        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            XMEMCPY(nv->data, oldData, 8);
            nv->written = oldWritten;
            nv->nvPublic.attributes = oldAttrs;
            ctx->nvCounterMax = oldMax;
        }
        TPM2_ForceZero(oldData, sizeof(oldData));
    }

    return rc;
}

/* --- TPM2_NV_WriteLock (CC 0x0138) --- */
static TPM_RC FwCmd_NV_WriteLock(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 1, ctx->activeCmdAuthIsPolicy[0]);
    }

#ifndef FWTPM_NO_READONLY
    /* Table 190: conditionally permitted in Read-Only mode */
    if (rc == 0) {
        rc = FwNvReadOnlyCheck(ctx, nv);
    }
#endif

    /* Per TPM 2.0 Part 3 Section 31.5.2: NV_WriteLock requires
     * TPMA_NV_WRITEDEFINE or TPMA_NV_WRITE_STCLEAR */
    if (rc == 0) {
        if (!(nv->nvPublic.attributes &
                (TPMA_NV_WRITEDEFINE | TPMA_NV_WRITE_STCLEAR))) {
            rc = TPM_RC_ATTRIBUTES;
        }
    }

    if (rc == 0) {
        UINT32 oldAttrs = nv->nvPublic.attributes;
        nv->nvPublic.attributes |= TPMA_NV_WRITELOCKED;
        rc = FWTPM_NV_SaveNvIndex(ctx, (int)(nv - ctx->nvIndices));

        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            nv->nvPublic.attributes = oldAttrs;
        }
    }

    return rc;
}

/* --- TPM2_NV_ReadLock (CC 0x014F) --- */
static TPM_RC FwCmd_NV_ReadLock(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle;
    TPMI_RH_NV_INDEX nvHandle;
    FWTPM_NvIndex* nv;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 0, ctx->activeCmdAuthIsPolicy[0]);
    }

#ifndef FWTPM_NO_READONLY
    /* Table 190: conditionally permitted in Read-Only mode */
    if (rc == 0) {
        rc = FwNvReadOnlyCheck(ctx, nv);
    }
#endif

    /* Per TPM 2.0 Part 3 Section 31.4.2: NV_ReadLock requires
     * TPMA_NV_READ_STCLEAR */
    if (rc == 0) {
        if (!(nv->nvPublic.attributes & TPMA_NV_READ_STCLEAR)) {
            rc = TPM_RC_ATTRIBUTES;
        }
    }

    if (rc == 0) {
        UINT32 oldAttrs = nv->nvPublic.attributes;
        nv->nvPublic.attributes |= TPMA_NV_READLOCKED;
        rc = FWTPM_NV_SaveNvIndex(ctx, (int)(nv - ctx->nvIndices));

        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            nv->nvPublic.attributes = oldAttrs;
        }
    }

    return rc;
}

/* --- TPM2_NV_SetBits (CC 0x0135) --- */
/* OR bits into an NV index that has TPMA_NV_BITS type.
 * Wire: authHandle (U32) → nvIndex (U32) → auth area → bits (U64) */
static TPM_RC FwCmd_NV_SetBits(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM_HANDLE authHandle;
    TPMI_RH_NV_INDEX nvHandle;
    UINT64 bits = 0;
    UINT64 existing = 0;
    FWTPM_NvIndex* nv;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        TPM2_Packet_ParseU64(cmd, &bits);
        if (cmd->overflow) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_1);
    }
    nv = FwFindNvIndex(ctx, nvHandle);
    if (rc == 0 && nv == NULL) {
        rc = FW_NV_HANDLE_ERR_2;
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 1, ctx->activeCmdAuthIsPolicy[0]);
    }

#ifndef FWTPM_NO_READONLY
    /* Table 190: conditionally permitted in Read-Only mode */
    if (rc == 0) {
        rc = FwNvReadOnlyCheck(ctx, nv);
    }
#endif

    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_WRITELOCKED)) {
        rc = TPM_RC_NV_LOCKED;
    }
    if (rc == 0 && ((nv->nvPublic.attributes & TPMA_NV_TPM_NT) >> 4)
        != TPM_NT_BITS) {
        rc = TPM_RC_ATTRIBUTES;
    }

    if (rc == 0) {
        byte oldData[8];
        int oldWritten = nv->written;
        UINT32 oldAttrs = nv->nvPublic.attributes;
        XMEMCPY(oldData, nv->data, 8);
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: NV_SetBits(nv=0x%x, bits=0x%llx)\n",
            nvHandle, (unsigned long long)bits);
    #endif

        /* Read existing big-endian value, OR in bits, write back */
        existing = FwLoadU64BE(nv->data);
        existing |= bits;
        FwStoreU64BE(nv->data, existing);
        nv->written = 1;
        nv->nvPublic.attributes |= 0x20000000UL; /* TPMA_NV_WRITTEN */

        rc = FWTPM_NV_SaveNvIndex(ctx, (int)(nv - ctx->nvIndices));

        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            XMEMCPY(nv->data, oldData, 8);
            nv->written = oldWritten;
            nv->nvPublic.attributes = oldAttrs;
        }
        TPM2_ForceZero(oldData, sizeof(oldData));
    }

    return rc;
}

/* --- TPM2_NV_ChangeAuth (CC 0x013B) --- */
/* Change the auth value of an NV index.
 * Wire: nvIndex (U32) → auth area → newAuth (TPM2B_AUTH) */
static TPM_RC FwCmd_NV_ChangeAuth(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPMI_RH_NV_INDEX nvHandle;
    UINT16 newAuthSize = 0;
    byte newAuthBuf[TPM_MAX_DIGEST_SIZE];
    FWTPM_NvIndex* nv;

    (void)cmdSize;

    XMEMSET(newAuthBuf, 0, sizeof(newAuthBuf));

    nvHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* Parse newAuth (TPM2B_AUTH) */
    if (rc == 0) {
        newAuthSize = FwGetU16(cmd);
        if (newAuthSize > (UINT16)sizeof(newAuthBuf)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
        else if (newAuthSize > 0 && cmd->pos + newAuthSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0 && newAuthSize > 0) {
        TPM2_Packet_ParseBytes(cmd, newAuthBuf, newAuthSize);
        newAuthSize = FwAuthTrimSize(newAuthBuf, newAuthSize);
    }
    if (rc == 0) {
        rc = FwParamLast(cmd, TPM_RC_1);
    }

    nv = FwFindNvIndex(ctx, nvHandle);
    if (nv == NULL) {
        rc = FW_NV_HANDLE_ERR_1;
    }

    /* newAuth must not exceed the NV index nameAlg digest size */
    if (rc == 0 && newAuthSize > 0) {
        int digestSz = TPM2_GetHashDigestSize(nv->nvPublic.nameAlg);
        if (digestSz > 0 && (int)newAuthSize > digestSz) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }

    if (rc == 0) {
        TPM2B_AUTH oldNvAuth = nv->authValue;
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: NV_ChangeAuth(nv=0x%x, newAuthSz=%d)\n",
            nvHandle, newAuthSize);
    #endif

        /* Clear old auth value before overwriting */
        TPM2_ForceZero(nv->authValue.buffer, sizeof(nv->authValue.buffer));
        nv->authValue.size = newAuthSize;
        if (newAuthSize > 0) {
            XMEMCPY(nv->authValue.buffer, newAuthBuf, newAuthSize);
        }

        rc = FWTPM_NV_SaveNvIndex(ctx, (int)(nv - ctx->nvIndices));

        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            TPM2_ForceZero(nv->authValue.buffer, sizeof(nv->authValue.buffer));
            nv->authValue = oldNvAuth;
        }
        TPM2_ForceZero(&oldNvAuth, sizeof(oldNvAuth));
    }

    /* Zero stack copy of new auth value before returning */
    TPM2_ForceZero(newAuthBuf, sizeof(newAuthBuf));

    return rc;
}

/* --- TPM2_NV_GlobalWriteLock (CC 0x0132) --- */
/* Set TPMA_NV_WRITELOCKED on every NV index that has TPMA_NV_GLOBALLOCK.
 * An index defined afterwards is not locked until the command runs again. */
static TPM_RC FwCmd_NV_GlobalWriteLock(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 authHandle = 0;
    int i;

    (void)cmdSize;

    authHandle = FwGetU32(cmd);
    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    if (rc == 0 && authHandle != TPM_RH_OWNER &&
        authHandle != TPM_RH_PLATFORM) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: NV_GlobalWriteLock(auth=0x%x)\n", authHandle);
    #endif
        for (i = 0; i < FWTPM_MAX_NV_INDICES; i++) {
            const FWTPM_NvIndex* nv = &ctx->nvIndices[i];

            if (nv->inUse &&
                    (nv->nvPublic.attributes & TPMA_NV_GLOBALLOCK) != 0 &&
                    (nv->nvPublic.attributes & TPMA_NV_WRITELOCKED) == 0) {
                /* One journal record locks every index, or none of them
                 * when it cannot be saved */
                rc = FWTPM_NV_GlobalWriteLock(ctx);
                break;
            }
        }
        if (rc == 0)
            FwRspNoParams(rsp, cmdTag);
    }

    return rc;
}
#endif /* !FWTPM_NO_NV */

#ifndef FWTPM_NO_DA
/* --- TPM2_DictionaryAttackLockReset (CC 0x0139) --- */
/* Reset the DA lockout counter. Per TPM 2.0 spec Section 25.2. */
static TPM_RC FwCmd_DictionaryAttackLockReset(FWTPM_CTX* ctx,
    TPM2_Packet* cmd, int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 lockHandle = 0;

    (void)cmdSize;

    lockHandle = FwGetU32(cmd);
    rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);

    if (rc == 0 && lockHandle != TPM_RH_LOCKOUT) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    if (rc == 0) {
        UINT32 oldFailedTries = ctx->daFailedTries;
        int oldLockoutFailed = ctx->lockoutAuthFailed;
        UINT64 oldLockoutHealMs = ctx->daLockoutHealMs;
        UINT64 oldSelfHealMs = ctx->daSelfHealMs;
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: DictionaryAttackLockReset\n");
    #endif
        ctx->daFailedTries = 0;
        ctx->lockoutAuthFailed = 0;
        ctx->daLockoutHealMs = 0;
        ctx->daSelfHealMs = FwDaNowMs(ctx);
        rc = FWTPM_NV_SaveFlags(ctx);
        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            ctx->daFailedTries = oldFailedTries;
            ctx->lockoutAuthFailed = oldLockoutFailed;
            ctx->daLockoutHealMs = oldLockoutHealMs;
            ctx->daSelfHealMs = oldSelfHealMs;
        }
    }

    return rc;
}

/* --- TPM2_DictionaryAttackParameters (CC 0x013A) --- */
/* Set DA protection parameters. Per TPM 2.0 spec Section 25.3. */
static TPM_RC FwCmd_DictionaryAttackParameters(FWTPM_CTX* ctx,
    TPM2_Packet* cmd, int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 lockHandle = 0;
    UINT32 newMaxTries = 0;
    UINT32 newRecoveryTime = 0;
    UINT32 lockoutRecovery = 0;

    (void)cmdSize;

    lockHandle = FwGetU32(cmd);
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    if (rc == 0) {
        newMaxTries = FwGetU32(cmd);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        newRecoveryTime = FwGetU32(cmd);
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        lockoutRecovery = FwGetU32(cmd);
        rc = FwParamLast(cmd, TPM_RC_3);
    }

    if (rc == 0 && lockHandle != TPM_RH_LOCKOUT) {
        rc = TPM_RC_VALUE | TPM_RC_H | TPM_RC_1;
    }

    /* Reject values the NV loader cannot preserve across restart. A
     * newMaxTries of zero is kept: it puts the TPM in lockout (Part 3
     * Sec.25.3). */
#if FWTPM_DA_MAX_TRIES_LIMIT < 0xFFFFFFFFUL
    if (rc == 0 && newMaxTries > FWTPM_DA_MAX_TRIES_LIMIT) {
        rc = TPM_RC_VALUE;
    }
#endif

    if (rc == 0) {
        UINT32 oldMaxTries = ctx->daMaxTries;
        UINT32 oldRecoveryTime = ctx->daRecoveryTime;
        UINT32 oldLockoutRecovery = ctx->daLockoutRecovery;
        int oldLockoutFailed = ctx->lockoutAuthFailed;
        UINT64 oldLockoutHealMs = ctx->daLockoutHealMs;
        UINT64 oldSelfHealMs = ctx->daSelfHealMs;
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: DictionaryAttackParameters(max=%u, recovery=%u, "
            "lockout=%u)\n", newMaxTries, newRecoveryTime, lockoutRecovery);
    #endif
        ctx->daMaxTries = newMaxTries;
        ctx->daRecoveryTime = newRecoveryTime;
        ctx->daLockoutRecovery = lockoutRecovery;
        ctx->lockoutAuthFailed = 0;
        ctx->daLockoutHealMs = 0;
        ctx->daSelfHealMs = FwDaNowMs(ctx);
        rc = FWTPM_NV_SaveFlags(ctx);
        if (rc == 0) {
            FwRspNoParams(rsp, cmdTag);
        }
        else {
            ctx->daMaxTries = oldMaxTries;
            ctx->daRecoveryTime = oldRecoveryTime;
            ctx->daLockoutRecovery = oldLockoutRecovery;
            ctx->lockoutAuthFailed = oldLockoutFailed;
            ctx->daLockoutHealMs = oldLockoutHealMs;
            ctx->daSelfHealMs = oldSelfHealMs;
        }
    }

    return rc;
}
#endif /* !FWTPM_NO_DA */

#ifndef NO_AES
#ifndef FWTPM_NO_SYM_ENCRYPT
/* --- TPM2_EncryptDecrypt (CC 0x0164) and EncryptDecrypt2 (CC 0x0187) ---
 * Symmetric encrypt/decrypt using a loaded SYMCIPHER key.
 * EncryptDecrypt:  keyHandle, decrypt, mode, ivIn, inData
 * EncryptDecrypt2: keyHandle, decrypt, mode, inData, ivIn  (inData/ivIn swapped) */
static TPM_RC FwEncryptDecryptCore(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag, int isVariant2)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int ret;
    UINT32 keyHandle = 0;
    UINT8  decrypt = 0;
    UINT16 mode = TPM_ALG_NULL;
    byte   ivBuf[AES_BLOCK_SIZE];
    UINT16 ivSize = 0;
    FWTPM_DECLARE_BUF(inData, FWTPM_MAX_COMMAND_SIZE / 2);
    UINT16 inDataSize = 0;
    FWTPM_Object* obj = NULL;
    FWTPM_DECLARE_VAR(aes, Aes);
    int aesInit = 0;
    int paramSzPos = 0;
    word32 blk = 0;

    (void)ctx;
    (void)ret;

    FWTPM_ALLOC_BUF(inData, FWTPM_MAX_COMMAND_SIZE / 2);
    FWTPM_ALLOC_VAR(aes, Aes);

    XMEMSET(ivBuf, 0, sizeof(ivBuf));
#ifdef WOLFTPM_SMALL_STACK
    if (inData != NULL) {
        XMEMSET(inData, 0, FWTPM_MAX_COMMAND_SIZE / 2);
    }
#else
    XMEMSET(inData, 0, FWTPM_MAX_COMMAND_SIZE / 2);
#endif

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Parse keyHandle */
    if (rc == 0) {
        keyHandle = FwGetU32(cmd);
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }

    /* Only SYMCIPHER keys supported */
    if (rc == 0) {
        if (obj->pub.type != TPM_ALG_SYMCIPHER) {
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
        }
    }
    if (rc == 0 &&
            (obj->pub.objectAttributes & TPMA_OBJECT_restricted)) {
        rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0) {
        if (obj->privKeySize <= 0 || obj->privKeySize > 32) {
            rc = TPM_RC_KEY;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Wire format:
     * EncryptDecrypt:  decrypt(1) | mode(2) | ivIn(2+N) | inData(2+M)
     * EncryptDecrypt2: inData(2+M) | decrypt(1) | mode(2) | ivIn(2+N) */
    if (rc == 0 && isVariant2) {
        /* EncryptDecrypt2: inData | decrypt | mode | ivIn */
        inDataSize = FwGetU16(cmd);
        if (inDataSize > (UINT16)(FWTPM_MAX_COMMAND_SIZE / 2)) {
            rc = TPM_RC_SIZE;
        }
        if (rc == 0 && cmd->pos + inDataSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(cmd, inData, inDataSize);
            decrypt = FwGetU8(cmd);
            mode = FwGetU16(cmd);
            ivSize = FwGetU16(cmd);
            if (ivSize > (UINT16)sizeof(ivBuf)) {
                rc = TPM_RC_SIZE;
            }
            if (rc == 0 && ivSize > 0) {
                if (cmd->pos + ivSize > cmdSize) {
                    rc = TPM_RC_COMMAND_SIZE;
                }
                else {
                    TPM2_Packet_ParseBytes(cmd, ivBuf, ivSize);
                }
            }
        }
    }
    if (rc == 0 && !isVariant2) {
        /* EncryptDecrypt: decrypt | mode | ivIn | inData */
        decrypt = FwGetU8(cmd);
        mode = FwGetU16(cmd);
        ivSize = FwGetU16(cmd);
        if (ivSize > (UINT16)sizeof(ivBuf)) {
            rc = TPM_RC_SIZE;
        }
        if (rc == 0) {
            if (ivSize > 0) {
                if (cmd->pos + ivSize > cmdSize) {
                    rc = TPM_RC_COMMAND_SIZE;
                }
                else {
                    TPM2_Packet_ParseBytes(cmd, ivBuf, ivSize);
                }
            }
            /* then inData */
            inDataSize = FwGetU16(cmd);
            if (inDataSize > (UINT16)(FWTPM_MAX_COMMAND_SIZE / 2)) {
                rc = TPM_RC_SIZE;
            }
        }
        if (rc == 0 && cmd->pos + inDataSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(cmd, inData, inDataSize);
        }
    }

    if (rc == 0 && decrypt != YES && decrypt != NO) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 &&
            ((decrypt && !(obj->pub.objectAttributes & TPMA_OBJECT_decrypt)) ||
             (!decrypt && !(obj->pub.objectAttributes & TPMA_OBJECT_sign)))) {
        rc = TPM_RC_ATTRIBUTES;
    }

    /* Use a fixed key mode when present. A key without one requires the
     * caller to select an explicit supported mode. */
    if (rc == 0) {
        UINT16 keyMode = obj->pub.parameters.symDetail.sym.mode.sym;
        if (keyMode == TPM_ALG_NULL) {
            if (mode == TPM_ALG_NULL) {
                rc = TPM_RC_MODE;
            }
        }
        else if (mode == TPM_ALG_NULL) {
            mode = keyMode;
        }
        else if (mode != keyMode) {
            rc = TPM_RC_MODE;
        }
    }

    if (rc == 0) {
        if (mode == TPM_ALG_ECB) {
            if (ivSize != 0) {
                rc = TPM_RC_SIZE;
            }
        }
        else if ((mode == TPM_ALG_CFB || mode == TPM_ALG_CBC) &&
                ivSize != AES_BLOCK_SIZE) {
            rc = TPM_RC_SIZE;
        }
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: EncryptDecrypt%s(key=0x%x, decrypt=%d, mode=0x%x, "
            "sz=%d)\n",
            isVariant2 ? "2" : "", keyHandle, decrypt, mode, inDataSize);
    }
#endif

    /* Perform AES operation */
    if (rc == 0) {
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
        if (ret != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            aesInit = 1;
        }
    }

    if (rc == 0) {
        switch (mode) {
            case TPM_ALG_CFB:
                /* CFB always uses the forward AES cipher (AES_ENCRYPTION key
                 * schedule) for both encrypt and decrypt operations */
                ret = wc_AesSetKey(aes, obj->privKey,
                    (word32)obj->privKeySize, ivBuf, AES_ENCRYPTION);
                if (ret != 0) {
                    rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    if (decrypt) {
                        ret = wc_AesCfbDecrypt(aes, inData, inData,
                            inDataSize);
                    }
                    else {
                        ret = wc_AesCfbEncrypt(aes, inData, inData,
                            inDataSize);
                    }
                    if (ret != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
                break;
            case TPM_ALG_CBC:
                /* CBC requires 16-byte aligned blocks */
                if (inDataSize % AES_BLOCK_SIZE != 0) {
                    rc = TPM_RC_SIZE;
                    break;
                }
                ret = wc_AesSetKey(aes, obj->privKey,
                    (word32)obj->privKeySize, ivBuf,
                    decrypt ? AES_DECRYPTION : AES_ENCRYPTION);
                if (ret != 0) {
                    rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    if (decrypt) {
                        ret = wc_AesCbcDecrypt(aes, inData, inData,
                            inDataSize);
                    }
                    else {
                        ret = wc_AesCbcEncrypt(aes, inData, inData,
                            inDataSize);
                    }
                    if (ret != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
                break;
            case TPM_ALG_ECB:
                if (inDataSize % AES_BLOCK_SIZE != 0) {
                    rc = TPM_RC_SIZE;
                    break;
                }
                ret = wc_AesSetKey(aes, obj->privKey,
                    (word32)obj->privKeySize, NULL,
                    decrypt ? AES_DECRYPTION : AES_ENCRYPTION);
                if (ret != 0) {
                    rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    for (blk = 0; blk < inDataSize;
                            blk += AES_BLOCK_SIZE) {
                        if (decrypt) {
                            ret = wc_AesDecryptDirect(aes,
                                inData + blk, inData + blk);
                        }
                        else {
                            ret = wc_AesEncryptDirect(aes,
                                inData + blk, inData + blk);
                        }
                        if (ret != 0) {
                            rc = TPM_RC_FAILURE;
                            break;
                        }
                    }
                }
                break;
            default:
                rc = TPM_RC_MODE;
                break;
        }
    }

    /* Extract updated IV before freeing AES context.
     * Per TPM 2.0 Part 3 Section 12.6.1, ivOut is the chaining value for
     * a subsequent operation. */
    if (rc == 0 && aesInit) {
        if (mode == TPM_ALG_CBC && inDataSize >= AES_BLOCK_SIZE) {
            /* For both encrypt and decrypt, the AES struct reg field
             * holds the updated IV state after the operation */
            XMEMCPY(ivBuf, (byte*)aes->reg, AES_BLOCK_SIZE);
        }
        else if (mode == TPM_ALG_CFB) {
            /* CFB: wolfCrypt updates aes->reg with the IV state */
            XMEMCPY(ivBuf, (byte*)aes->reg, AES_BLOCK_SIZE);
        }
    }

    /* Cleanup AES */
    if (aesInit) {
        wc_AesFree(aes);
    }

    /* --- Build response --- */
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* outData (TPM2B_MAX_BUFFER) */
        TPM2_Packet_AppendU16(rsp, inDataSize);
        TPM2_Packet_AppendBytes(rsp, inData, inDataSize);

        /* ivOut (TPM2B_IV) */
        if (mode == TPM_ALG_ECB) {
            TPM2_Packet_AppendU16(rsp, 0);
        }
        else {
            TPM2_Packet_AppendU16(rsp, (UINT16)sizeof(ivBuf));
            TPM2_Packet_AppendBytes(rsp, ivBuf, sizeof(ivBuf));
        }

        FwRspParamsEnd(rsp, paramSzPos);
    }

#ifdef WOLFTPM_SMALL_STACK
    if (inData != NULL) {
        TPM2_ForceZero(inData, FWTPM_MAX_COMMAND_SIZE / 2);
    }
#else
    TPM2_ForceZero(inData, FWTPM_MAX_COMMAND_SIZE / 2);
#endif
    FWTPM_FREE_BUF(inData);
    FWTPM_FREE_VAR(aes);
    return rc;
}

static TPM_RC FwCmd_EncryptDecrypt(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    return FwEncryptDecryptCore(ctx, cmd, cmdSize, rsp, cmdTag, 0);
}

static TPM_RC FwCmd_EncryptDecrypt2(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    return FwEncryptDecryptCore(ctx, cmd, cmdSize, rsp, cmdTag, 1);
}
#endif /* !FWTPM_NO_SYM_ENCRYPT */
#endif /* !NO_AES */

/* ================================================================== */
/* Attestation Commands                                                */
/* ================================================================== */

/* Helper: Serialize TPMS_ATTEST common header into pkt.
 * Returns: number of bytes written (up to serialized position in pkt). */
#ifndef FWTPM_NO_ATTESTATION
/* Append a TPMS_CLOCK_INFO from live TPM state (clock + reset/restart). */
static void FwAppendClockInfo(FWTPM_CTX* ctx, TPM2_Packet* pkt,
    UINT32 resetObfuscation, UINT32 restartObfuscation)
{
    TPM2_Packet_AppendU64(pkt, FwClockReported(ctx));
    TPM2_Packet_AppendU32(pkt, ctx->resetCount + resetObfuscation);
    TPM2_Packet_AppendU32(pkt, ctx->restartCount + restartObfuscation);
    TPM2_Packet_AppendU8(pkt, FwClockSafe(ctx)); /* safe */
}

/* signer is NULL when signHandle is TPM_RH_NULL: the handle is then the
 * qualifiedSigner. An anonymous scheme leaves out qualifiedSigner and
 * extraData (Part 1 Sec.44.3.3.3). */
static TPM_RC FwAppendAttestCommonHeader(FWTPM_CTX* ctx, TPM2_Packet* pkt,
    UINT16 type, const FWTPM_Object* signer, UINT16 sigScheme,
    const TPM2B_DATA* extraData)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT64 firmwareObfuscation = 0;
    UINT32 resetObfuscation = 0;
    UINT32 restartObfuscation = 0;
    byte proof[TPM_MAX_DIGEST_SIZE];
    byte obfuscation[16];
    TPM2B_NAME nullSigner;
    const TPM2B_NAME* qualifiedSigner = &nullSigner;

    if (signer != NULL) {
        qualifiedSigner = &signer->qualifiedName;
    }
    else {
        nullSigner.size = 4;
        FwStoreU32BE(nullSigner.name, TPM_RH_NULL);
    }

    if (signer == NULL || (signer->hierarchy != TPM_RH_ENDORSEMENT &&
            signer->hierarchy != TPM_RH_PLATFORM)) {
        int proofSz = TPM2_GetHashDigestSize(CONTEXT_INTEGRITY_HASH_ALG);

        if (proofSz <= 0) {
            rc = TPM_RC_HASH;
        }
        if (rc == 0) {
            rc = FwComputeProofValue(ctx, TPM_RH_OWNER,
                CONTEXT_INTEGRITY_HASH_ALG, proof, proofSz);
        }
        if (rc == 0 && TPM2_KDFa_ex(CONTEXT_INTEGRITY_HASH_ALG,
                proof, (UINT32)proofSz, "OBFUSCATE",
                qualifiedSigner->name, qualifiedSigner->size,
                NULL, 0, obfuscation, sizeof(obfuscation)) !=
                (int)sizeof(obfuscation)) {
            rc = TPM_RC_FAILURE;
        }
        if (rc == 0) {
            firmwareObfuscation = FwLoadU64BE(obfuscation);
            resetObfuscation = FwLoadU32BE(obfuscation + 8);
            restartObfuscation = FwLoadU32BE(obfuscation + 12);
        }
    }
    if (rc != 0) {
        TPM2_ForceZero(proof, sizeof(proof));
        TPM2_ForceZero(obfuscation, sizeof(obfuscation));
        return rc;
    }

    /* magic */
    TPM2_Packet_AppendU32(pkt, TPM_GENERATED_VALUE);
    /* type */
    TPM2_Packet_AppendU16(pkt, type);
    if (sigScheme == TPM_ALG_ECDAA) {
        TPM2_Packet_AppendU16(pkt, 0);
        TPM2_Packet_AppendU16(pkt, 0);
    }
    else {
        /* qualifiedSigner (TPM2B_NAME) */
        TPM2_Packet_AppendU16(pkt, qualifiedSigner->size);
        TPM2_Packet_AppendBytes(pkt, (byte*)qualifiedSigner->name,
            qualifiedSigner->size);
        /* extraData (TPM2B_DATA) */
        TPM2_Packet_AppendU16(pkt, extraData->size);
        TPM2_Packet_AppendBytes(pkt, (byte*)extraData->buffer,
            extraData->size);
    }
    /* clockInfo: clock(8) + resetCount(4) + restartCount(4) + safe(1) */
    FwAppendClockInfo(ctx, pkt, resetObfuscation, restartObfuscation);
    /* firmwareVersion */
    TPM2_Packet_AppendU64(pkt,
        (((UINT64)FWTPM_VERSION_MAJOR << 32) | FWTPM_VERSION_MINOR) +
        firmwareObfuscation);

    TPM2_ForceZero(proof, sizeof(proof));
    TPM2_ForceZero(obfuscation, sizeof(obfuscation));
    return TPM_RC_SUCCESS;
}
#endif /* !FWTPM_NO_ATTESTATION */

#ifndef FWTPM_NO_ATTESTATION
/* Helper: TPM_RC_KEY when sigObj cannot sign an attestation, for the caller
 * to add the number of signHandle to. sigObj is NULL for TPM_RH_NULL. */
static TPM_RC FwCheckAttestKey(const FWTPM_Object* sigObj)
{
    if (sigObj == NULL) {
        return TPM_RC_SUCCESS;
    }
    if (!(sigObj->pub.objectAttributes & TPMA_OBJECT_sign)) {
        return TPM_RC_KEY;
    }
#if defined(WOLFTPM_MLDSA) && !defined(WOLFTPM_MLDSA_SIGN)
    if (sigObj->pub.type == TPM_ALG_MLDSA ||
            sigObj->pub.type == TPM_ALG_HASH_MLDSA) {
        return TPM_RC_KEY;
    }
#endif
    return TPM_RC_SUCCESS;
}

static int FwSigSchemeParsed(UINT16 scheme)
{
    switch (scheme) {
        case TPM_ALG_NULL:
        case TPM_ALG_RSASSA:
        case TPM_ALG_RSAPSS:
        case TPM_ALG_ECDSA:
        case TPM_ALG_ECDAA:
        case TPM_ALG_ECSCHNORR:
        case TPM_ALG_SM2:
        case TPM_ALG_HMAC:
    #ifdef WOLFTPM_PQC
        case TPM_ALG_MLDSA:
        case TPM_ALG_HASH_MLDSA:
    #endif
            return 1;
        default:
            return 0;
    }
}

/* Helper: parse common attestation command parameters.
 * Skips auth area, parses qualifyingData (TPM2B_DATA), and inScheme
 * (sigScheme + sigHashAlg), which has to suit the signing key sigObj. With
 * no signing key (signHandle TPM_RH_NULL) the scheme is TPM_ALG_NULL
 * whatever inScheme asks for.
 * Called after handle parsing is complete. */
static TPM_RC FwParseAttestParams(TPM2_Packet* cmd, int cmdSize,
    UINT16 cmdTag, const FWTPM_Object* sigObj, TPM2B_DATA* qualifyingData,
    UINT16* sigScheme, UINT16* sigHashAlg, UINT16* count)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    int schemePos = 0;

    *count = 0;

    /* Skip auth area */
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    /* qualifyingData */
    if (rc == 0) {
        XMEMSET(qualifyingData, 0, sizeof(*qualifyingData));
        qualifyingData->size = FwGetU16(cmd);
        if (qualifyingData->size > sizeof(qualifyingData->buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, qualifyingData->buffer,
            qualifyingData->size);
        rc = FwParamRead(cmd, TPM_RC_1);
    }

    /* inScheme */
    if (rc == 0) {
        schemePos = cmd->pos;
        TPM2_Packet_ParseU16(cmd, sigScheme);
        *sigHashAlg = TPM_ALG_NULL;
        /* ML-DSA scheme arms are TPMS_EMPTY (TCG v185 errata): no trailing
         * hash to consume. */
        if (*sigScheme != TPM_ALG_NULL
#ifdef WOLFTPM_PQC
            && *sigScheme != TPM_ALG_MLDSA
            && *sigScheme != TPM_ALG_HASH_MLDSA
#endif
            )
            TPM2_Packet_ParseU16(cmd, sigHashAlg);
        /* TPMS_SCHEME_ECDAA carries an additional UINT16 count after
         * hashAlg per Part 2 Sec. 11.2.1.5. */
        if (*sigScheme == TPM_ALG_ECDAA) {
            if (cmd->pos + 2 > cmdSize)
                rc = TPM_RC_COMMAND_SIZE;
            if (rc == 0)
                *count = FwGetU16(cmd);
        }
    }
    if (rc == 0) {
        rc = FwSelectorRead(cmd, schemePos, FwSigSchemeParsed(*sigScheme) ?
            0 : TPM_RC_SCHEME, TPM_RC_2);
    }
    if (rc == 0 && sigObj == NULL) {
        *sigScheme = TPM_ALG_NULL;
        *sigHashAlg = TPM_ALG_NULL;
    }
    /* A key that cannot sign is left for FwSignAttest to reject */
    else if (rc == 0 && (sigObj->pub.objectAttributes & TPMA_OBJECT_sign) &&
            FwCheckSignScheme(sigObj, *sigScheme, *sigHashAlg) != 0) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }

    return rc;
}
#endif /* !FWTPM_NO_ATTESTATION */

#ifndef FWTPM_NO_ATTESTATION
/* Inner measurement digest (Quote pcrDigest, NV_Certify nvDigest) uses the
 * signing key's nameAlg for ML-DSA keys (TCG v185 errata: both scheme arms are
 * TPMS_EMPTY). Returns TPM_ALG_NULL for classical keys. */
static UINT16 FwAttestMldsaHashAlg(const FWTPM_Object* obj)
{
#ifdef WOLFTPM_PQC
    /* Hash-ML-DSA's hashAlg is the message pre-hash for the signature, not this
     * inner digest, so both ML-DSA arms resolve to nameAlg here. */
    if (obj->pub.type == TPM_ALG_MLDSA ||
            obj->pub.type == TPM_ALG_HASH_MLDSA) {
        return obj->pub.nameAlg;
    }
#endif
    (void)obj;
    return TPM_ALG_NULL;
}

/* --- TPM2_Quote (CC 0x0158) ---
 * signHandle authHandle | qualifyingData | inScheme | PCRselect
 * Response: TPM2B_ATTEST + TPMT_SIGNATURE */
static TPM_RC FwCmd_Quote(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 signHandle;
    TPM2B_DATA qualifyingData;
    UINT16 sigScheme, sigHashAlg, count;
    UINT32 pcrSelCount;
    struct {
        UINT16 hashAlg;
        UINT8 sizeOfSelect;
        byte pcrSelect[PCR_SELECT_MAX];
    } selections[HASH_COUNT];
    UINT32 numSel;
    FWTPM_Object* sigObj;
    FWTPM_DECLARE_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);
    TPM2_Packet attestPkt;
    UINT32 s;
    byte pcrDigestBuf[TPM_MAX_DIGEST_SIZE];
    int pcrDigestSz = 0;
    UINT16 pcrHashAlg;
    enum wc_HashType wcH;
    int dSz;
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);

    FWTPM_ALLOC_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);
    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &signHandle);
        sigObj = FwFindObject(ctx, signHandle);
        if (sigObj == NULL && signHandle != TPM_RH_NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    /* Quote requires a signing key (Part 3 Sec.18.4) */
    if (rc == 0 && FwCheckAttestKey(sigObj) != 0) {
        rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
    }

    if (rc == 0) {
        rc = FwParseAttestParams(cmd, cmdSize, cmdTag, sigObj,
            &qualifyingData, &sigScheme, &sigHashAlg, &count);
    }

    /* PCRselect */
    if (rc == 0) {
        rc = FwRcAddIndex(FwValidatePcrSelection(cmd, cmdSize),
            TPM_RC_P | TPM_RC_3);
        if (rc == TPM_RC_SIZE) {
            rc |= TPM_RC_P | TPM_RC_3;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &pcrSelCount);
        numSel = pcrSelCount;
        if (numSel > HASH_COUNT)
            numSel = HASH_COUNT;
        for (s = 0; s < numSel; s++) {
            UINT32 j;
            TPM2_Packet_ParseU16(cmd, &selections[s].hashAlg);
            TPM2_Packet_ParseU8(cmd, &selections[s].sizeOfSelect);
            if (selections[s].sizeOfSelect > PCR_SELECT_MAX)
                selections[s].sizeOfSelect = PCR_SELECT_MAX;
            for (j = 0; j < selections[s].sizeOfSelect; j++) {
                TPM2_Packet_ParseU8(cmd, &selections[s].pcrSelect[j]);
                selections[s].pcrSelect[j] &= FwPcrAllocatedMask(ctx,
                    FwGetPcrBankIndex(selections[s].hashAlg), (int)j);
            }
        }
    }

    /* Without a signing key there is no scheme hash for pcrDigest */
    if (rc == 0 && sigObj == NULL) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_2;
    }

    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Build TPMS_ATTEST for QUOTE */
    if (rc == 0) {
        XMEMSET(attestBuf, 0, FWTPM_MAX_ATTEST_BUF);
        attestPkt.buf = attestBuf;
        attestPkt.pos = 0;
        attestPkt.size = (int)FWTPM_MAX_ATTEST_BUF;

        rc = FwAppendAttestCommonHeader(ctx, &attestPkt,
            TPM_ST_ATTEST_QUOTE, sigObj, sigScheme, &qualifyingData);

        /* attested.quote: pcrSelect (TPML_PCR_SELECTION) +
         * pcrDigest (TPM2B_DIGEST) */
        TPM2_Packet_AppendU32(&attestPkt, pcrSelCount);
        for (s = 0; s < numSel; s++) {
            UINT32 j;
            TPM2_Packet_AppendU16(&attestPkt, selections[s].hashAlg);
            TPM2_Packet_AppendU8(&attestPkt, selections[s].sizeOfSelect);
            for (j = 0; j < selections[s].sizeOfSelect; j++)
                TPM2_Packet_AppendU8(&attestPkt,
                    selections[s].pcrSelect[j]);
        }

        /* pcrDigest = hash of the selected PCR values under the signature's
         * hash so a verifier agrees. ML-DSA keys resolve to nameAlg (no scheme
         * hash on the wire); classical keys use the hash of the selected
         * signing scheme (Part 3 Sec.18.4). */
        pcrHashAlg = FwAttestMldsaHashAlg(sigObj);
        if (pcrHashAlg == TPM_ALG_NULL) {
            UINT16 keyScheme = sigScheme;
            pcrHashAlg = sigHashAlg;
            FwResolveSignScheme(sigObj, &keyScheme, &pcrHashAlg);
        }
        wcH = FwGetWcHashType(pcrHashAlg);
        dSz = TPM2_GetHashDigestSize(pcrHashAlg);
        if (wcH != WC_HASH_TYPE_NONE && dSz > 0) {
            if (wc_HashInit(hashCtx, wcH) != 0) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == 0) {
                for (s = 0; s < numSel && rc == 0; s++) {
                    int bank = FwGetPcrBankIndex(selections[s].hashAlg);
                    int bankDSz = TPM2_GetHashDigestSize(
                        selections[s].hashAlg);
                    UINT32 j;
                    if (bank < 0 || bankDSz == 0)
                        continue;
                    for (j = 0; j < selections[s].sizeOfSelect &&
                            rc == 0; j++) {
                        int pcr;
                        for (pcr = 0; pcr < 8; pcr++) {
                            if (selections[s].pcrSelect[j] & (1 << pcr)) {
                                int pcrIdx = j * 8 + pcr;
                                if (pcrIdx < IMPLEMENTATION_PCR) {
                                    if (wc_HashUpdate(hashCtx, wcH,
                                            FWTPM_PCR_DIGEST(ctx, pcrIdx, bank),
                                            bankDSz) != 0) {
                                        rc = TPM_RC_FAILURE;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                if (rc == 0) {
                    if (wc_HashFinal(hashCtx, wcH,
                            pcrDigestBuf) != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                    else {
                        pcrDigestSz = dSz;
                    }
                }
                wc_HashFree(hashCtx, wcH);
            }
        }
        TPM2_Packet_AppendU16(&attestPkt, (UINT16)pcrDigestSz);
        TPM2_Packet_AppendBytes(&attestPkt, pcrDigestBuf, pcrDigestSz);
    }

    /* Build response */
    if (rc == 0) {
        rc = FwBuildAttestResponse(ctx, rsp, cmdTag, sigObj,
            sigScheme, sigHashAlg, count, &qualifyingData,
                attestBuf, attestPkt.pos);
    }
    FWTPM_FREE_BUF(attestBuf);
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* --- TPM2_Certify (CC 0x0148) ---
 * objectHandle, signHandle | qualifyingData | inScheme
 * Response: TPM2B_ATTEST + TPMT_SIGNATURE */
static TPM_RC FwCmd_Certify(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 objectHandle, signHandle;
    TPM2B_DATA qualifyingData;
    UINT16 sigScheme, sigHashAlg, count;
    FWTPM_Object* objToSign;
    FWTPM_Object* sigObj;
    FWTPM_DECLARE_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);
    TPM2_Packet attestPkt;

    FWTPM_ALLOC_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        objectHandle = FwGetU32(cmd);
        signHandle = FwGetU32(cmd);

        objToSign = FwFindObject(ctx, objectHandle);
        if (objToSign == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        sigObj = FwFindObject(ctx, signHandle);
        if (sigObj == NULL && signHandle != TPM_RH_NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0 && FwCheckAttestKey(sigObj) != 0) {
        rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_2;
    }

    if (rc == 0) {
        rc = FwParseAttestParams(cmd, cmdSize, cmdTag, sigObj,
            &qualifyingData, &sigScheme, &sigHashAlg, &count);
    }

    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Make sure certified object has a name */
    if (rc == 0) {
        if (objToSign->name.size == 0)
            FwComputeObjectName(objToSign);

        /* Build TPMS_ATTEST for CERTIFY */
        XMEMSET(attestBuf, 0, FWTPM_MAX_ATTEST_BUF);
        attestPkt.buf = attestBuf;
        attestPkt.pos = 0;
        attestPkt.size = (int)FWTPM_MAX_ATTEST_BUF;

        rc = FwAppendAttestCommonHeader(ctx, &attestPkt,
            TPM_ST_ATTEST_CERTIFY, sigObj, sigScheme, &qualifyingData);

        /* attested.certify: name + qualifiedName */
        TPM2_Packet_AppendU16(&attestPkt, objToSign->name.size);
        TPM2_Packet_AppendBytes(&attestPkt, (byte*)objToSign->name.name,
            objToSign->name.size);
        if (sigScheme == TPM_ALG_ECDAA) {
            TPM2_Packet_AppendU16(&attestPkt, 0);
        }
        else {
            TPM2_Packet_AppendU16(&attestPkt, objToSign->qualifiedName.size);
            TPM2_Packet_AppendBytes(&attestPkt,
                (byte*)objToSign->qualifiedName.name,
                objToSign->qualifiedName.size);
        }

        /* Build response */
        if (rc == 0) {
            rc = FwBuildAttestResponse(ctx, rsp, cmdTag, sigObj,
                sigScheme, sigHashAlg, count, &qualifyingData,
                attestBuf, attestPkt.pos);
        }
    }
    FWTPM_FREE_BUF(attestBuf);
    return rc;
}

/* --- TPM2_CertifyCreation (CC 0x014A) ---
 * signHandle, objectHandle | qualifyingData | creationHash | inScheme |
 *   creationTicket
 * Response: TPM2B_ATTEST (CREATION) + TPMT_SIGNATURE */
static TPM_RC FwCmd_CertifyCreation(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 signHandle, objectHandle;
    TPM2B_DATA qualifyingData;
    TPM2B_DIGEST creationHash;
    UINT16 sigScheme, sigHashAlg, count = 0;
    FWTPM_Object* sigObj;
    FWTPM_Object* objToSign;
    FWTPM_DECLARE_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);
    TPM2_Packet attestPkt;
    UINT16 tag, tickDSz;
    UINT32 hier;

    FWTPM_ALLOC_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        TPM2_Packet_ParseU32(cmd, &signHandle);
        TPM2_Packet_ParseU32(cmd, &objectHandle);

        sigObj = FwFindObject(ctx, signHandle);
        if (sigObj == NULL && signHandle != TPM_RH_NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        objToSign = FwFindObject(ctx, objectHandle);
        if (objToSign == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0 && FwCheckAttestKey(sigObj) != 0) {
        rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* qualifyingData */
    if (rc == 0) {
        XMEMSET(&qualifyingData, 0, sizeof(qualifyingData));
        TPM2_Packet_ParseU16(cmd, &qualifyingData.size);
        if (qualifyingData.size > sizeof(qualifyingData.buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, qualifyingData.buffer,
            qualifyingData.size);
    }

    /* creationHash (between qualifyingData and inScheme) */
    if (rc == 0) {
        XMEMSET(&creationHash, 0, sizeof(creationHash));
        TPM2_Packet_ParseU16(cmd, &creationHash.size);
        if (creationHash.size > sizeof(creationHash.buffer)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, creationHash.buffer, creationHash.size);
    }

    /* inScheme */
    if (rc == 0) {
        TPM2_Packet_ParseU16(cmd, &sigScheme);
        sigHashAlg = TPM_ALG_NULL;
        /* ML-DSA scheme arms are TPMS_EMPTY (TCG v185 errata): no trailing
         * hash to consume. */
        if (sigScheme != TPM_ALG_NULL
#ifdef WOLFTPM_PQC
            && sigScheme != TPM_ALG_MLDSA
            && sigScheme != TPM_ALG_HASH_MLDSA
#endif
            )
            TPM2_Packet_ParseU16(cmd, &sigHashAlg);
        /* TPMS_SCHEME_ECDAA carries an additional UINT16 count after
         * hashAlg per Part 2 Sec. 11.2.1.5. */
        if (sigScheme == TPM_ALG_ECDAA) {
            if (cmd->pos + 2 > cmdSize)
                rc = TPM_RC_COMMAND_SIZE;
            if (rc == 0)
                TPM2_Packet_ParseU16(cmd, &count);
        }
    }
    if (rc == 0 && sigObj == NULL) {
        sigScheme = TPM_ALG_NULL;
        sigHashAlg = TPM_ALG_NULL;
    }
    /* A key that cannot sign is left for FwSignAttest to reject */
    else if (rc == 0 && (sigObj->pub.objectAttributes & TPMA_OBJECT_sign) &&
            FwCheckSignScheme(sigObj, sigScheme, sigHashAlg) != 0) {
        rc = TPM_RC_SCHEME | TPM_RC_P | TPM_RC_3;
    }

    /* creationTicket verification per TPM 2.0 Part 3 Section 18.3 */
    if (rc == 0 && cmd->pos + 8 > cmdSize) {
        rc = TPM_RC_COMMAND_SIZE;
    }
    if (rc == 0) {
        byte ticketDigest[TPM_MAX_DIGEST_SIZE];

        TPM2_Packet_ParseU16(cmd, &tag);
        TPM2_Packet_ParseU32(cmd, &hier);
        TPM2_Packet_ParseU16(cmd, &tickDSz);

        if (tickDSz > sizeof(ticketDigest)) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_4;
        }
        else if (tickDSz > 0 && cmd->pos + tickDSz <= cmdSize) {
            TPM2_Packet_ParseBytes(cmd, ticketDigest, tickDSz);
        }
        else if (tickDSz > 0) {
            rc = TPM_RC_COMMAND_SIZE;
        }

        /* Verify ticket: tag must be TPM_ST_CREATION and HMAC must match */
        if (rc == 0 && tag != TPM_ST_CREATION) {
            rc = TPM_RC_TAG | TPM_RC_P | TPM_RC_4;
        }
        /* A zero-length ticket digest cannot bind the creationHash to the
         * object name. Without this guard, the attestation embeds the
         * caller-supplied creationHash verbatim with no cryptographic
         * proof of provenance. */
        if (rc == 0 && tickDSz == 0) {
            rc = TPM_RC_TICKET | TPM_RC_P | TPM_RC_4;
        }
        if (rc == 0) {
            byte ticketData[TPM_MAX_DIGEST_SIZE + sizeof(TPM2B_NAME)];
            int ticketDataSz = 0;
            byte expectedHmac[TPM_MAX_DIGEST_SIZE];
            int expectedSz = 0;

            /* Ensure object name is computed for ticket verification */
            if (objToSign->name.size == 0) {
                FwComputeObjectName(objToSign);
            }

            /* ticketData = objectName || creationHash per Part 2 Sec.10.6.3 */
            XMEMCPY(ticketData, objToSign->name.name, objToSign->name.size);
            ticketDataSz = objToSign->name.size;
            XMEMCPY(ticketData + ticketDataSz, creationHash.buffer,
                creationHash.size);
            ticketDataSz += creationHash.size;

            int hmacRc;
            UINT16 sizeMismatch;
            word32 cmpLen;
            int diff;
            hmacRc = FwComputeTicketHmac(ctx, hier,
                objToSign->pub.nameAlg,
                TPM_ST_CREATION,
                ticketData, ticketDataSz,
                NULL, 0,
                expectedHmac, &expectedSz);
            sizeMismatch = (tickDSz != (UINT16)expectedSz);
            cmpLen = (tickDSz < (UINT16)expectedSz) ?
                (word32)tickDSz : (word32)expectedSz;
            diff = TPM2_ConstantCompare(ticketDigest, expectedHmac,
                cmpLen);
            if (hmacRc != 0 || (sizeMismatch | (UINT16)(diff != 0))) {
                rc = TPM_RC_TICKET | TPM_RC_P | TPM_RC_4;
            }
            TPM2_ForceZero(expectedHmac, sizeof(expectedHmac));
        }
    }

    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Make sure certified object has a name */
    if (rc == 0) {
        if (objToSign->name.size == 0)
            FwComputeObjectName(objToSign);

        /* Build TPMS_ATTEST for CREATION */
        XMEMSET(attestBuf, 0, FWTPM_MAX_ATTEST_BUF);
        attestPkt.buf = attestBuf;
        attestPkt.pos = 0;
        attestPkt.size = (int)FWTPM_MAX_ATTEST_BUF;

        rc = FwAppendAttestCommonHeader(ctx, &attestPkt,
            TPM_ST_ATTEST_CREATION, sigObj, sigScheme, &qualifyingData);

        /* attested.creation: objectName (TPM2B_NAME) +
         * creationHash (TPM2B_DIGEST) */
        TPM2_Packet_AppendU16(&attestPkt, objToSign->name.size);
        TPM2_Packet_AppendBytes(&attestPkt, (byte*)objToSign->name.name,
            objToSign->name.size);
        TPM2_Packet_AppendU16(&attestPkt, creationHash.size);
        TPM2_Packet_AppendBytes(&attestPkt, creationHash.buffer,
            creationHash.size);

        /* Build response */
        if (rc == 0) {
            rc = FwBuildAttestResponse(ctx, rsp, cmdTag, sigObj,
                sigScheme, sigHashAlg, count, &qualifyingData,
                attestBuf, attestPkt.pos);
        }
    }
    FWTPM_FREE_BUF(attestBuf);
    return rc;
}

/* --- TPM2_GetTime (CC 0x014C) ---
 * privacyAdminHandle, signHandle | qualifyingData | inScheme
 * Response: TPM2B_ATTEST (TIME) + TPMT_SIGNATURE */
static TPM_RC FwCmd_GetTime(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 privHandle, signHandle;
    TPM2B_DATA qualifyingData;
    UINT16 sigScheme, sigHashAlg, count;
    FWTPM_Object* sigObj;
    FWTPM_DECLARE_BUF(attestBuf, FWTPM_MAX_PUB_BUF);
    TPM2_Packet attestPkt;

    FWTPM_ALLOC_BUF(attestBuf, FWTPM_MAX_PUB_BUF);

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        privHandle = FwGetU32(cmd);
        signHandle = FwGetU32(cmd);
        /* privacyAdminHandle is a TPMI_RH_ENDORSEMENT (Part 3 Sec.18.7) */
        if (privHandle != TPM_RH_ENDORSEMENT) {
            rc = TPM_RC_VALUE | TPM_RC_1;
        }
    }
    if (rc == 0) {
        sigObj = FwFindObject(ctx, signHandle);
        if (sigObj == NULL && signHandle != TPM_RH_NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0 && FwCheckAttestKey(sigObj) != 0) {
        rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_2;
    }

    if (rc == 0) {
        rc = FwParseAttestParams(cmd, cmdSize, cmdTag, sigObj,
            &qualifyingData, &sigScheme, &sigHashAlg, &count);
    }

    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Build TPMS_ATTEST for TIME */
    if (rc == 0) {
        XMEMSET(attestBuf, 0, FWTPM_MAX_PUB_BUF);
        attestPkt.buf = attestBuf;
        attestPkt.pos = 0;
        attestPkt.size = (int)FWTPM_MAX_PUB_BUF;

        rc = FwAppendAttestCommonHeader(ctx, &attestPkt,
            TPM_ST_ATTEST_TIME, sigObj, sigScheme, &qualifyingData);

        /* attested.time: TPMS_TIME_INFO (time + clockInfo) +
         * firmwareVersion */
        TPM2_Packet_AppendU64(&attestPkt, FwTimeMs(ctx)); /* time */
        FwAppendClockInfo(ctx, &attestPkt, 0, 0);
        TPM2_Packet_AppendU64(&attestPkt,
            ((UINT64)FWTPM_VERSION_MAJOR << 32) |
            FWTPM_VERSION_MINOR); /* firmwareVersion */

        /* Build response */
        if (rc == 0) {
            rc = FwBuildAttestResponse(ctx, rsp, cmdTag, sigObj,
                sigScheme, sigHashAlg, count, &qualifyingData,
                attestBuf, attestPkt.pos);
        }
    }
    FWTPM_FREE_BUF(attestBuf);
    return rc;
}

#ifndef FWTPM_NO_NV
/* --- TPM2_NV_Certify (CC 0x0184) ---
 * signHandle, authHandle, nvIndex | qualifyingData | inScheme | size | offset
 * Response: TPM2B_ATTEST + TPMT_SIGNATURE */
static TPM_RC FwCmd_NV_Certify(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 signHandle, authHandle, nvHandle;
    TPM2B_DATA qualifyingData;
    UINT16 sigScheme, sigHashAlg, count;
    UINT16 readSize, readOffset;
    int digestMode = 0;
    FWTPM_Object* sigObj;
    FWTPM_NvIndex* nv;
    FWTPM_DECLARE_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);
    TPM2_Packet attestPkt;
    TPM2B_NAME nvName;

    FWTPM_ALLOC_BUF(attestBuf, FWTPM_MAX_ATTEST_BUF);

    if (cmdSize < TPM2_HEADER_SIZE + 12) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        signHandle = FwGetU32(cmd);
        authHandle = FwGetU32(cmd);
        nvHandle = FwGetU32(cmd);

        sigObj = FwFindObject(ctx, signHandle);
        if (sigObj == NULL && signHandle != TPM_RH_NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        rc = FwNvCheckHandleTypes(ctx, authHandle, nvHandle, TPM_RC_2);
    }
    if (rc == 0) {
        nv = FwFindNvIndex(ctx, nvHandle);
        if (nv == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0 && FwCheckAttestKey(sigObj) != 0) {
        rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
    }
    if (rc == 0) {
        rc = FwNvCheckAccess(authHandle, nvHandle,
            nv->nvPublic.attributes, 0, ctx->activeCmdAuthIsPolicy[1]);
    }
    if (rc == 0 && (nv->nvPublic.attributes & TPMA_NV_READLOCKED)) {
        rc = TPM_RC_NV_LOCKED;
    }
    if (rc == 0 && !nv->written) {
        rc = TPM_RC_NV_UNINITIALIZED;
    }

    if (rc == 0) {
        rc = FwParseAttestParams(cmd, cmdSize, cmdTag, sigObj,
            &qualifyingData, &sigScheme, &sigHashAlg, &count);
    }

    /* size, offset */
    if (rc == 0) {
        readSize = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_3);
    }
    if (rc == 0) {
        readOffset = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_4);
    }
    if (rc == 0) {
        if (readOffset > nv->nvPublic.dataSize) {
            rc = TPM_RC_NV_RANGE;
        }
    }
    if (rc == 0) {
        /* Per Part 3 Sec. 31.16.1: when both size and offset are zero, the
         * response must contain a TPMS_NV_DIGEST_CERTIFY_INFO with the
         * digest of the entire NV index, instead of TPMS_NV_CERTIFY_INFO. */
        if (readSize == 0 && readOffset == 0) {
            digestMode = 1;
            readSize = nv->nvPublic.dataSize;
        }
        if ((UINT32)(readOffset + readSize) > nv->nvPublic.dataSize) {
            rc = TPM_RC_NV_RANGE;
        }
        if (rc == 0 && !digestMode && readSize > MAX_NV_BUFFER_SIZE) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_3;
        }
    }

    /* Build NV index name: nameAlg(2) || Hash(nvPublic) */
    if (rc == 0) {
        XMEMSET(&nvName, 0, sizeof(nvName));
        rc = FwNvIndexName(nv, nvName.name, &nvName.size);
    }

    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Build TPMS_ATTEST for NV */
    if (rc == 0) {
        UINT16 attestType = digestMode ?
            TPM_ST_ATTEST_NV_DIGEST : TPM_ST_ATTEST_NV;
        XMEMSET(attestBuf, 0, FWTPM_MAX_ATTEST_BUF);
        attestPkt.buf = attestBuf;
        attestPkt.pos = 0;
        attestPkt.size = (int)FWTPM_MAX_ATTEST_BUF;

        rc = FwAppendAttestCommonHeader(ctx, &attestPkt, attestType,
            sigObj, sigScheme, &qualifyingData);

        if (digestMode) {
            /* attested.nvDigest: indexName + nvDigest
             * nvDigest is hash of entire NV index using signing scheme hash */
            UINT16 hashAlg = sigHashAlg;
            byte nvDigest[TPM_MAX_DIGEST_SIZE];
            int hashSz;
            enum wc_HashType wcDigH;

            /* ML-DSA keys have no scheme hash, so resolve nvDigest's hash from
             * nameAlg (TCG v185 errata) before the classical
             * FwResolveSignScheme fallback. */
            if (hashAlg == TPM_ALG_NULL && sigObj != NULL) {
                hashAlg = FwAttestMldsaHashAlg(sigObj);
            }
            if (hashAlg == TPM_ALG_NULL && sigObj != NULL) {
                UINT16 keyScheme = TPM_ALG_NULL;
                FwResolveSignScheme(sigObj, &keyScheme, &hashAlg);
                (void)keyScheme;
            }
            wcDigH = FwGetWcHashType(hashAlg);
            hashSz = TPM2_GetHashDigestSize(hashAlg);
            if (sigObj == NULL) {
                /* no scheme hash: nvDigest is the Empty Buffer */
                hashSz = 0;
            }
            else if (wcDigH == WC_HASH_TYPE_NONE || hashSz <= 0) {
                rc = TPM_RC_HASH;
            }
            if (rc == 0 && sigObj != NULL) {
                if (wc_Hash(wcDigH, nv->data, nv->nvPublic.dataSize,
                        nvDigest, hashSz) != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
            if (rc == 0) {
                TPM2_Packet_AppendU16(&attestPkt, nvName.size);
                TPM2_Packet_AppendBytes(&attestPkt, (byte*)nvName.name,
                    nvName.size);
                TPM2_Packet_AppendU16(&attestPkt, (UINT16)hashSz);
                TPM2_Packet_AppendBytes(&attestPkt, nvDigest, hashSz);
            }
        }
        else {
            /* attested.nv: indexName + offset + nvContents */
            TPM2_Packet_AppendU16(&attestPkt, nvName.size);
            TPM2_Packet_AppendBytes(&attestPkt, (byte*)nvName.name,
                nvName.size);
            TPM2_Packet_AppendU16(&attestPkt, readOffset);
            TPM2_Packet_AppendU16(&attestPkt, readSize);
            TPM2_Packet_AppendBytes(&attestPkt, nv->data + readOffset,
                readSize);
        }

        /* Build response */
        if (rc == 0) {
            rc = FwBuildAttestResponse(ctx, rsp, cmdTag, sigObj,
                sigScheme, sigHashAlg, count, &qualifyingData,
                attestBuf, attestPkt.pos);
        }
    }
    FWTPM_FREE_BUF(attestBuf);
    return rc;
}
#endif /* !FWTPM_NO_NV */
#endif /* !FWTPM_NO_ATTESTATION */

#ifndef FWTPM_NO_AUDIT
/* --- TPM2_SetCommandCodeAuditStatus (CC 0x0140) ---
 * auth | auditAlg | setList | clearList
 * Changes the audit algorithm, which clears the audit digest, or the list of
 * audited commands, but not both (Part 3 Sec.21.2). */
static TPM_RC FwCmd_SetCommandCodeAuditStatus(FWTPM_CTX* ctx,
    TPM2_Packet* cmd, int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc;
    UINT16 auditAlg = TPM_ALG_NULL;
    UINT32 setCnt = 0, clearCnt = 0, i;
    int setPos = 0, clearPos = 0;
    int changed = 0;
    TPMI_ALG_HASH oldAlg = ctx->auditHashAlg;
    byte oldCmds[FWTPM_AUDIT_CMD_BYTES];

    (void)FwGetU32(cmd); /* auth: owner or platform, checked at dispatch */
    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0) {
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else {
            auditAlg = FwGetU16(cmd);
            if (auditAlg != TPM_ALG_NULL &&
                    FwTestHashAlg(auditAlg) != TPM_RC_SUCCESS) {
                rc = TPM_RC_HASH | TPM_RC_P | TPM_RC_1;
            }
        }
    }
    /* TPML_CC setList, then clearList */
    if (rc == 0) {
        if (cmd->pos + 4 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else {
            setCnt = FwGetU32(cmd);
            setPos = cmd->pos;
            if (setCnt > MAX_CAP_CC) {
                rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
            }
            else if (setCnt * 4 + 4 > (UINT32)(cmdSize - cmd->pos)) {
                rc = TPM_RC_COMMAND_SIZE;
            }
        }
    }
    if (rc == 0) {
        cmd->pos += (int)(setCnt * 4);
        clearCnt = FwGetU32(cmd);
        clearPos = cmd->pos;
        if (clearCnt > MAX_CAP_CC) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_3;
        }
        else if (clearCnt * 4 > (UINT32)(cmdSize - cmd->pos)) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        cmd->pos += (int)(clearCnt * 4);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    XMEMCPY(oldCmds, ctx->auditCmds, sizeof(oldCmds));
    if (rc == 0 && auditAlg != TPM_ALG_NULL && auditAlg != ctx->auditHashAlg) {
        if (setCnt != 0 || clearCnt != 0) {
            rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_1;
        }
        else {
            ctx->auditHashAlg = auditAlg;
            changed = 1;
        }
    }
    else if (rc == 0) {
        for (i = 0; i < setCnt; i++) {
            changed |= FwAuditSetCmd(ctx,
                FwLoadU32BE(cmd->buf + setPos + i * 4), 1);
        }
        for (i = 0; i < clearCnt; i++) {
            changed |= FwAuditSetCmd(ctx,
                FwLoadU32BE(cmd->buf + clearPos + i * 4), 0);
        }
    }

    if (rc == 0 && changed) {
        rc = (TPM_RC)FWTPM_NV_SaveAudit(ctx);
        if (rc != TPM_RC_SUCCESS) {
            ctx->auditHashAlg = oldAlg;
            XMEMCPY(ctx->auditCmds, oldCmds, sizeof(oldCmds));
        }
        else if (ctx->auditHashAlg != oldAlg) {
            ctx->auditDigest.size = 0;
        }
    }
    if (rc == 0) {
        FwRspNoParams(rsp, cmdTag);
    }
    return rc;
}

/* Sign a TPMS_ATTEST of type with the attested audit info, for
 * GetCommandAuditDigest and GetSessionAuditDigest. */
static TPM_RC FwAuditAttest(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag, UINT32 signHandle, UINT16 type,
    const byte* info, int infoSz)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    TPM2B_DATA qualifyingData;
    UINT16 sigScheme, sigHashAlg, count;
    FWTPM_Object* sigObj;
    FWTPM_DECLARE_BUF(attestBuf, FWTPM_MAX_PUB_BUF);
    TPM2_Packet attestPkt;

    FWTPM_ALLOC_BUF(attestBuf, FWTPM_MAX_PUB_BUF);

    sigObj = FwFindObject(ctx, signHandle);
    if (rc == 0 && sigObj == NULL && signHandle != TPM_RH_NULL) {
        rc = TPM_RC_HANDLE;
    }
    if (rc == 0 && FwCheckAttestKey(sigObj) != 0) {
        rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_2;
    }
    if (rc == 0) {
        rc = FwParseAttestParams(cmd, cmdSize, cmdTag, sigObj,
            &qualifyingData, &sigScheme, &sigHashAlg, &count);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        XMEMSET(attestBuf, 0, FWTPM_MAX_PUB_BUF);
        attestPkt.buf = attestBuf;
        attestPkt.pos = 0;
        attestPkt.size = (int)FWTPM_MAX_PUB_BUF;

        rc = FwAppendAttestCommonHeader(ctx, &attestPkt, type, sigObj,
            sigScheme, &qualifyingData);
    }
    if (rc == 0) {
        TPM2_Packet_AppendBytes(&attestPkt, (byte*)info, infoSz);
        rc = FwBuildAttestResponse(ctx, rsp, cmdTag, sigObj,
            sigScheme, sigHashAlg, count, &qualifyingData,
                attestBuf, attestPkt.pos);
    }
    FWTPM_FREE_BUF(attestBuf);
    return rc;
}

/* --- TPM2_GetCommandAuditDigest (CC 0x0133) ---
 * privacyHandle, signHandle | qualifyingData | inScheme
 * Response: TPM2B_ATTEST + TPMT_SIGNATURE. A signed digest is reset. */
static TPM_RC FwCmd_GetCommandAuditDigest(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc;
    UINT32 signHandle;
    TPM2B_DIGEST commandDigest;
    byte info[8 + 2 + 2 * (2 + TPM_MAX_DIGEST_SIZE)];
    TPM2_Packet infoPkt;

    (void)FwGetU32(cmd); /* privacyHandle: the endorsement hierarchy */
    signHandle = FwGetU32(cmd);

    /* TPMS_COMMAND_AUDIT_INFO */
    rc = FwAuditCommandDigest(ctx, &commandDigest);
    if (rc == 0) {
        infoPkt.buf = info;
        infoPkt.pos = 0;
        infoPkt.size = (int)sizeof(info);
        TPM2_Packet_AppendU64(&infoPkt, ctx->auditCounter);
        TPM2_Packet_AppendU16(&infoPkt, ctx->auditHashAlg);
        TPM2_Packet_AppendU16(&infoPkt, ctx->auditDigest.size);
        TPM2_Packet_AppendBytes(&infoPkt, ctx->auditDigest.buffer,
            ctx->auditDigest.size);
        TPM2_Packet_AppendU16(&infoPkt, commandDigest.size);
        TPM2_Packet_AppendBytes(&infoPkt, commandDigest.buffer,
            commandDigest.size);
        rc = FwAuditAttest(ctx, cmd, cmdSize, rsp, cmdTag, signHandle,
            TPM_ST_ATTEST_COMMAND_AUDIT, info, infoPkt.pos);
    }
    if (rc == 0 && signHandle != TPM_RH_NULL) {
        ctx->auditDigest.size = 0;
    }
    return rc;
}

/* --- TPM2_GetSessionAuditDigest (CC 0x014D) ---
 * privacyAdminHandle, signHandle, sessionHandle | qualifyingData | inScheme
 * Response: TPM2B_ATTEST + TPMT_SIGNATURE */
static TPM_RC FwCmd_GetSessionAuditDigest(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 signHandle, sessHandle;
    FWTPM_Session* sess;
    byte info[1 + 2 + TPM_MAX_DIGEST_SIZE];
    TPM2_Packet infoPkt;

    (void)FwGetU32(cmd); /* privacyAdminHandle: the endorsement hierarchy */
    signHandle = FwGetU32(cmd);
    sessHandle = FwGetU32(cmd);

    sess = FwFindSession(ctx, sessHandle);
    if (sess == NULL || !sess->isAudit) {
        rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_3;
    }

    /* TPMS_SESSION_AUDIT_INFO */
    if (rc == 0) {
        infoPkt.buf = info;
        infoPkt.pos = 0;
        infoPkt.size = (int)sizeof(info);
        TPM2_Packet_AppendU8(&infoPkt,
            (byte)(ctx->auditExclusive == sessHandle));
        TPM2_Packet_AppendU16(&infoPkt, sess->auditDigest.size);
        TPM2_Packet_AppendBytes(&infoPkt, sess->auditDigest.buffer,
            sess->auditDigest.size);
        rc = FwAuditAttest(ctx, cmd, cmdSize, rsp, cmdTag, signHandle,
            TPM_ST_ATTEST_SESSION_AUDIT, info, infoPkt.pos);
    }
    return rc;
}
#endif /* !FWTPM_NO_AUDIT */

#ifndef FWTPM_NO_CREDENTIAL

/* AES key size (bytes) for credential wrap from a Storage key's symmetric def.
 * Requires AES-CFB (Part 1 Sec.24); returns 0 for any other cipher/mode. */
static int FwCredentialAesKeyBytes(const FWTPM_Object* keyObj)
{
    const TPMT_SYM_DEF_OBJECT* sym;

    switch (keyObj->pub.type) {
#ifndef NO_RSA
        case TPM_ALG_RSA:
            sym = &keyObj->pub.parameters.rsaDetail.symmetric;
            break;
#endif
#ifdef HAVE_ECC
        case TPM_ALG_ECC:
            sym = &keyObj->pub.parameters.eccDetail.symmetric;
            break;
#endif
#ifdef WOLFTPM_MLKEM
        case TPM_ALG_MLKEM:
            sym = &keyObj->pub.parameters.mlkemDetail.symmetric;
            break;
#endif
        default:
            return 0;
    }
    if (sym->algorithm != TPM_ALG_AES || sym->mode.aes != TPM_ALG_CFB) {
        return 0;
    }
    return (int)sym->keyBits.aes / 8;
}

/* --- TPM2_MakeCredential (CC 0x0168) ---
 * handle (AIK public key used to wrap seed) | credential | objectName
 * Response: TPM2B_ID_OBJECT + TPM2B_ENCRYPTED_SECRET
 *
 * Per TPM2 spec Part 1 Section 24:
 *   seed = FwEncryptSeed(pubKey, "IDENTITY")
 *   symKey = KDFa(SHA256, seed, "STORAGE", objectName, "", 128)
 *   HMACkey = KDFa(SHA256, seed, "INTEGRITY", "", "", 256)
 *   credentialBlob = FwCredentialWrap(symKey, HMACkey, credential, objectName)
 *   secret = TPM2B_ENCRYPTED_SECRET(encSeed) */
static TPM_RC FwCmd_MakeCredential(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 handle;
    TPM2B_DIGEST credential;
    TPM2B_NAME objectName;
    FWTPM_Object* keyObj = NULL;
    int paramSzPos = 0;
    byte seed[64];
    int seedSz = 0;
    FWTPM_DECLARE_BUF(encSeed, FWTPM_MAX_PUB_BUF);
    int encSeedSz = 0;
    byte symKey[32];  /* up to AES-256 */
    byte hmacKey[TPM_MAX_DIGEST_SIZE];
    int symKeySz = 0;
    int hmacKeySz = 0;
    FWTPM_DECLARE_BUF(encCred, FWTPM_MAX_NV_DATA + 2);
    word32 encCredSz = 0;
    byte outerHmac[TPM_MAX_DIGEST_SIZE];

    FWTPM_ALLOC_BUF(encSeed, FWTPM_MAX_PUB_BUF);
    FWTPM_ALLOC_BUF(encCred, FWTPM_MAX_NV_DATA + 2);

    /* Zero stack TPM2B structs up front so partial-parse error paths cannot
     * read or echo uninitialized stack bytes. */
    XMEMSET(&credential, 0, sizeof(credential));
    XMEMSET(&objectName, 0, sizeof(objectName));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        handle = FwGetU32(cmd);
        keyObj = FwFindObject(ctx, handle);
        if (keyObj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    /* Part 3 Sec.24: the credential key must be a restricted decryption
     * (Storage) key, so a blob is never produced for a key that could leak the
     * seed via Decapsulate. */
    if (rc == 0 &&
        (((keyObj->pub.objectAttributes & TPMA_OBJECT_restricted) == 0) ||
         ((keyObj->pub.objectAttributes & TPMA_OBJECT_decrypt) == 0))) {
        rc = TPM_RC_TYPE | TPM_RC_H | TPM_RC_1;
    }
    /* Credential protection derives the HMAC under the key's nameAlg and the
     * symmetric key at its declared AES-CFB size (Part 1 Sec.24). Reject a key
     * whose nameAlg or symmetric is unsupported. */
    if (rc == 0) {
        hmacKeySz = TPM2_GetHashDigestSize(keyObj->pub.nameAlg);
        symKeySz = FwCredentialAesKeyBytes(keyObj);
        if (FwGetWcHashType(keyObj->pub.nameAlg) == WC_HASH_TYPE_NONE ||
                hmacKeySz <= 0 || hmacKeySz > (int)sizeof(hmacKey) ||
                symKeySz <= 0 || symKeySz > (int)sizeof(symKey)) {
            rc = TPM_RC_KEY;
        }
    }

    /* A session-tagged command with no auth handles still carries an auth
     * area between the handle and parameters; skip it before parsing */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* credential (TPM2B_DIGEST) */
    if (rc == 0) {
        credential.size = FwGetU16(cmd);
        if (credential.size > sizeof(credential.buffer)) {
            rc = TPM_RC_SIZE;
        }
        /* no larger than the nameAlg digest of the key */
        else if (credential.size > (UINT16)hmacKeySz) {
            rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
        }
    }
    if (rc == 0) {
        if (cmd->pos + credential.size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, credential.buffer, credential.size);
    }

    /* objectName (TPM2B_NAME) */
    if (rc == 0) {
        XMEMSET(&objectName, 0, sizeof(objectName));
        TPM2_Packet_ParseU16(cmd, (UINT16*)&objectName.size);
        if (objectName.size > sizeof(objectName.name)) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (cmd->pos + objectName.size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, objectName.name, objectName.size);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: MakeCredential(handle=0x%x, credSz=%d, nameSz=%d)\n",
            handle, credential.size, objectName.size);
    }
#endif

    /* Generate seed and encrypt to key's public key */
    if (rc == 0) {
        rc = FwEncryptSeed(ctx, keyObj,
            (const byte*)"IDENTITY", 9, "IDENTITY",
            seed, (int)sizeof(seed), &seedSz,
            encSeed, FWTPM_MAX_PUB_BUF, &encSeedSz);
    }

    /* Derive symmetric and HMAC keys from seed */
    if (rc == 0) {
        rc = FwCredentialDeriveKeys(keyObj->pub.nameAlg, seed, seedSz,
            objectName.name, objectName.size,
            symKey, symKeySz,
            hmacKey, hmacKeySz);
    }

    /* Encrypt credential and compute outer HMAC */
    if (rc == 0) {
        rc = FwCredentialWrap(
            symKey, symKeySz,
            hmacKey, hmacKeySz, keyObj->pub.nameAlg,
            credential.buffer, credential.size,
            objectName.name, objectName.size,
            encCred, (int)FWTPM_SIZEOF_BUF(encCred, FWTPM_MAX_NV_DATA + 2),
            &encCredSz, outerHmac);
    }

    /* Build response */
    if (rc == 0) {
        int blobSzPos;
        int blobStart;
        int blobSz;
        int savedPos;
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        /* credentialBlob = TPM2B_ID_OBJECT:
         *   size(2) | integrity(TPM2B) | encIdentity(raw) */
        blobSzPos = rsp->pos;
        TPM2_Packet_AppendU16(rsp, 0); /* placeholder */
        blobStart = rsp->pos;
        /* integrity HMAC as TPM2B (sized by the key's nameAlg) */
        TPM2_Packet_AppendU16(rsp, (UINT16)hmacKeySz);
        TPM2_Packet_AppendBytes(rsp, outerHmac, hmacKeySz);
        /* encIdentity as raw bytes (encCredential) */
        TPM2_Packet_AppendBytes(rsp, encCred, (int)encCredSz);
        /* patch blob size */
        blobSz = rsp->pos - blobStart;
        if (blobSz < 0 || blobSz > 0xFFFF ||
            encSeedSz < 0 || encSeedSz > (int)FWTPM_MAX_PUB_BUF) {
            rc = TPM_RC_SIZE;
        }
        if (rc == 0) {
            savedPos = rsp->pos;
            rsp->pos = blobSzPos;
            TPM2_Packet_AppendU16(rsp, (UINT16)blobSz);
            rsp->pos = savedPos;
            /* secret = TPM2B_ENCRYPTED_SECRET */
            TPM2_Packet_AppendU16(rsp, (UINT16)encSeedSz);
            TPM2_Packet_AppendBytes(rsp, encSeed, encSeedSz);
            FwRspParamsEnd(rsp, paramSzPos);
        }
    }

    TPM2_ForceZero(seed, sizeof(seed));
    TPM2_ForceZero(symKey, sizeof(symKey));
    TPM2_ForceZero(hmacKey, sizeof(hmacKey));
    TPM2_ForceZero(encSeed, FWTPM_MAX_PUB_BUF);
    FWTPM_FREE_BUF(encSeed);
    TPM2_ForceZero(encCred, FWTPM_MAX_NV_DATA + 2);
    FWTPM_FREE_BUF(encCred);
    return rc;
}

/* --- TPM2_ActivateCredential (CC 0x0147) ---
 * activateHandle, keyHandle | credentialBlob | secret
 * Response: TPM2B_DIGEST (the decrypted credential)
 *
 * Reverse of MakeCredential: decrypt seed with keyHandle private key,
 * derive keys via FwCredentialDeriveKeys, then FwCredentialUnwrap. */
static TPM_RC FwCmd_ActivateCredential(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 activateHandle, keyHandle;
    FWTPM_Object* keyObj = NULL;
    FWTPM_Object* activateObj = NULL;
    UINT16 blobSz = 0;
    FWTPM_DECLARE_BUF(blobBuf, FWTPM_MAX_DATA_BUF);
    UINT16 secretSz = 0;
    FWTPM_DECLARE_BUF(secretBuf, FWTPM_MAX_PUB_BUF);
    int paramSzPos;
    byte seed[64];
    int seedSzInt = 0;
    byte symKey[32];  /* up to AES-256 */
    byte hmacKey[TPM_MAX_DIGEST_SIZE];
    int symKeySz = 0;
    int hmacKeySz = 0;
    byte credOut[sizeof(TPMU_HA)];
    UINT16 credSz = 0;
    TPM2B_NAME* objName;

    FWTPM_ALLOC_BUF(blobBuf, FWTPM_MAX_DATA_BUF);
    FWTPM_ALLOC_BUF(secretBuf, FWTPM_MAX_PUB_BUF);

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        activateHandle = FwGetU32(cmd);
        keyHandle = FwGetU32(cmd);

        activateObj = FwFindObject(ctx, activateHandle);
        if (activateObj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        keyObj = FwFindObject(ctx, keyHandle);
        if (keyObj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* credentialBlob (TPM2B_ID_OBJECT) */
    if (rc == 0) {
        blobSz = FwGetU16(cmd);
        if (blobSz > FWTPM_MAX_DATA_BUF) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (cmd->pos + blobSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, blobBuf, blobSz);
    }

    /* secret (TPM2B_ENCRYPTED_SECRET) */
    if (rc == 0) {
        secretSz = FwGetU16(cmd);
        if (secretSz > FWTPM_MAX_PUB_BUF) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        if (cmd->pos + secretSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, secretBuf, secretSz);
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* keyHandle decrypts the credential seed, so any key type FwDecryptSeed
     * can unwrap is valid, including an ML-KEM EK. */
    if (rc == 0) {
        if (keyObj->pub.type != TPM_ALG_RSA &&
#ifdef WOLFTPM_MLKEM
            keyObj->pub.type != TPM_ALG_MLKEM &&
#endif
            keyObj->pub.type != TPM_ALG_ECC) {
            rc = TPM_RC_TYPE | TPM_RC_2;
        }
    }
    /* Part 3 Sec.24: keyHandle MUST be restricted decryption (Storage). An
     * unrestricted decrypt key can be driven through TPM2_Decapsulate to
     * recover the seed outside the TPM, bypassing activateHandle's auth. */
    if (rc == 0 &&
        (((keyObj->pub.objectAttributes & TPMA_OBJECT_restricted) == 0) ||
         ((keyObj->pub.objectAttributes & TPMA_OBJECT_decrypt) == 0))) {
        rc = TPM_RC_TYPE | TPM_RC_2;
    }
    /* Credential protection derives the HMAC under the key's nameAlg and the
     * symmetric key at its declared AES-CFB size (Part 1 Sec.24). Reject a key
     * whose nameAlg or symmetric is unsupported. */
    if (rc == 0) {
        hmacKeySz = TPM2_GetHashDigestSize(keyObj->pub.nameAlg);
        symKeySz = FwCredentialAesKeyBytes(keyObj);
        if (FwGetWcHashType(keyObj->pub.nameAlg) == WC_HASH_TYPE_NONE ||
                hmacKeySz <= 0 || hmacKeySz > (int)sizeof(hmacKey) ||
                symKeySz <= 0 || symKeySz > (int)sizeof(symKey)) {
            rc = TPM_RC_KEY;
        }
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: ActivateCredential(activate=0x%x, key=0x%x type=%d)\n",
            activateHandle, keyHandle, keyObj->pub.type);
    }
#endif

    /* Compute activateObj name if not already done */
    if (rc == 0) {
        if (activateObj->name.size == 0) {
            FwComputeObjectName(activateObj);
        }
    }

    /* Decrypt seed using keyHandle's private key */
    if (rc == 0) {
        rc = FwDecryptSeed(ctx, keyObj,
            secretBuf, secretSz,
            (const byte*)"IDENTITY", 9, "IDENTITY",
            seed, (int)sizeof(seed), &seedSzInt);
    }

    /* Derive symmetric and HMAC keys from seed */
    if (rc == 0) {
        objName = &activateObj->name;
        rc = FwCredentialDeriveKeys(keyObj->pub.nameAlg, seed, seedSzInt,
            objName->name, objName->size,
            symKey, symKeySz,
            hmacKey, hmacKeySz);
    }

    /* Verify HMAC and decrypt credential */
    if (rc == 0) {
        objName = &activateObj->name;
        rc = FwCredentialUnwrap(
            symKey, symKeySz,
            hmacKey, hmacKeySz, keyObj->pub.nameAlg,
            blobBuf, blobSz,
            objName->name, objName->size,
            credOut, (int)sizeof(credOut), &credSz);
    }
    if (rc == 0 && credSz > (UINT16)sizeof(credOut)) {
        rc = TPM_RC_SIZE;
    }

    /* Build response: TPM2B_DIGEST */
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, credSz);
        TPM2_Packet_AppendBytes(rsp, credOut, credSz);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(seed, sizeof(seed));
    TPM2_ForceZero(symKey, sizeof(symKey));
    TPM2_ForceZero(hmacKey, sizeof(hmacKey));
    TPM2_ForceZero(credOut, sizeof(credOut));
    TPM2_ForceZero(blobBuf, FWTPM_MAX_DATA_BUF);
    FWTPM_FREE_BUF(blobBuf);
    TPM2_ForceZero(secretBuf, FWTPM_MAX_PUB_BUF);
    FWTPM_FREE_BUF(secretBuf);
    return rc;
}
#endif /* !FWTPM_NO_CREDENTIAL */

#ifdef HAVE_ECC
/* ================================================================== */
/* ECC Parameters                                                      */
/* ================================================================== */

#ifndef FWTPM_NO_ECDH
static int FwHexNibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/* Convert a big-endian hex value to binary. An odd leading digit is the low
 * nibble of the first output byte. Returns byte count, or -1 on error. */
WOLFTPM_TEST_VIS int FwHexToBin(const char* hex, byte* out, int outSz)
{
    int i, len, decodedLen, outPos = 0;
    int hi, lo;
    size_t hexLen;

    if (hex == NULL || out == NULL || outSz < 0) return -1;
    hexLen = XSTRLEN(hex);
    if (hexLen > (size_t)INT_MAX) return -1;
    len = (int)hexLen;
    decodedLen = len / 2 + (len & 1);
    if (decodedLen > outSz) {
        return -1;
    }

    i = 0;
    if ((len & 1) != 0) {
        lo = FwHexNibble(hex[i++]);
        if (lo < 0) return -1;
        out[outPos++] = (byte)lo;
    }
    while (i < len) {
        hi = FwHexNibble(hex[i++]);
        lo = FwHexNibble(hex[i++]);
        if (hi < 0 || lo < 0) return -1;
        out[outPos++] = (byte)((hi << 4) | lo);
    }
    return outPos;
}

/* --- TPM2_ECC_Parameters (CC 0x0178) ---
 * Returns curve parameters from wolfCrypt's ecc_set_type via
 * wc_ecc_get_curve_params(). Automatically supports P-256, P-384,
 * and P-521 when wolfCrypt and the TPM ECC buffers support it. */
static TPM_RC FwCmd_ECC_Parameters(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 curveID = 0;
    UINT16 keyBits;
    int f;
    const FWTPM_ECC_CURVE_INFO* curveInfo = NULL;
    const ecc_set_type* params = NULL;
    byte paramBuf[MAX_ECC_BYTES];
    int paramSz;
    int padSz;
    const char* fields[6];
    int paramSzPos = -1;

    (void)ctx;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0) {
        curveID = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        curveInfo = FwGetEccCurveInfo(curveID);
        params = FwGetEccCurveParams(curveID);
        if (curveInfo == NULL || params == NULL) {
            rc = TPM_RC_CURVE | TPM_RC_P | TPM_RC_1;
        }
    }
    keyBits = (curveInfo != NULL) ? curveInfo->keyBits : 0;

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: ECC_Parameters(curveID=0x%x, size=%d)\n",
            curveID, params->size);
    }
#endif

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, curveID);
        TPM2_Packet_AppendU16(rsp, keyBits);
        TPM2_Packet_AppendU16(rsp, TPM_ALG_NULL); /* kdf */
        TPM2_Packet_AppendU16(rsp, TPM_ALG_NULL); /* sign */

        /* p, a, b, Gx, Gy, n from ecc_set_type (hex strings → binary) */
        fields[0] = params->prime;
        fields[1] = params->Af;
        fields[2] = params->Bf;
        fields[3] = params->Gx;
        fields[4] = params->Gy;
        fields[5] = params->order;

        for (f = 0; f < 6 && rc == 0; f++) {
            paramSz = FwHexToBin(fields[f], paramBuf,
                (int)sizeof(paramBuf));
            if (paramSz < 0) {
                rc = TPM_RC_FAILURE;
                break;
            }
            if (paramSz > params->size) {
                rc = TPM_RC_FAILURE;
                break;
            }
            padSz = params->size - paramSz;
            TPM2_Packet_AppendU16(rsp, (UINT16)(padSz + paramSz));
            while (padSz-- > 0) {
                TPM2_Packet_AppendU8(rsp, 0);
            }
            TPM2_Packet_AppendBytes(rsp, paramBuf, paramSz);
        }

        /* cofactor h */
        if (rc == 0) {
            byte h = (byte)params->cofactor;
            TPM2_Packet_AppendU16(rsp, 1);
            TPM2_Packet_AppendU8(rsp, h);
        }
    }

    if (rc == 0) {
        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}

#ifndef FWTPM_NO_ZGEN_2PHASE
/* --- TPM2_EC_Ephemeral (CC 0x018E) --- */
/* Generate an ephemeral ECC key pair Q = [r]G and return Q + counter.
 * The private key r is stored for the subsequent ZGen_2Phase call.
 * Per TPM 2.0 spec Section 19.3. */
static TPM_RC FwCmd_EC_Ephemeral(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 curveID;
    int wcCurve, keySz;
    FWTPM_DECLARE_VAR(ephKey, ecc_key);
    byte qxBuf[66], qyBuf[66]; /* max P-521 */
    word32 qxSz = 0, qySz = 0;
    int markPos;
    int paramSzPos;
    word32 derSz;
    int keyInit = 0;

    FWTPM_ALLOC_VAR(ephKey, ecc_key);

    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }
    if (rc == 0 && cmdSize - cmd->pos < 2) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        curveID = FwGetU16(cmd);

        wcCurve = FwGetWcCurveId(curveID);
        keySz = FwGetEccKeySize(curveID);
        if (wcCurve < 0 || keySz <= 0) {
            rc = TPM_RC_CURVE;
        }
    }
    if (rc == 0) {
        rc = FwCmdEnd(cmd);
    }

    /* Generate ephemeral key pair */
    if (rc == 0) {
        rc = wc_ecc_init(ephKey);
        if (rc == 0) {
            keyInit = 1;
        }
    }
    if (rc == 0) {
        rc = wc_ecc_make_key_ex(&ctx->rng, keySz, ephKey, wcCurve);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Export public point */
    if (rc == 0) {
        qxSz = (word32)sizeof(qxBuf);
        qySz = (word32)sizeof(qyBuf);
        rc = wc_ecc_export_public_raw(ephKey, qxBuf, &qxSz, qyBuf, &qySz);
        if (rc != 0) {
            rc = TPM_RC_FAILURE;
        }
    }

    /* Store private key DER for ZGen_2Phase */
    if (rc == 0) {
        derSz = (word32)sizeof(ctx->ecEphemeralKey);
        PRIVATE_KEY_UNLOCK();
        rc = wc_EccKeyToDer(ephKey, ctx->ecEphemeralKey, derSz);
        PRIVATE_KEY_LOCK();
        if (rc > 0) {
            ctx->ecEphemeralKeySz = rc;
            ctx->ecEphemeralCurve = curveID;
            rc = 0;
        }
        else {
            rc = TPM_RC_FAILURE;
        }
    }

    if (keyInit) {
        wc_ecc_free(ephKey);
    }

    if (rc == 0) {
        ctx->ecEphemeralCounter++;

    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: EC_Ephemeral(curve=0x%x, counter=%d)\n",
            curveID, ctx->ecEphemeralCounter);
    #endif

        /* Response: TPM2B_ECC_POINT Q + UINT16 counter */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* TPM2B_ECC_POINT: size(2) + {x(TPM2B) + y(TPM2B)} */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU16(rsp, (UINT16)qxSz);
        TPM2_Packet_AppendBytes(rsp, qxBuf, qxSz);
        TPM2_Packet_AppendU16(rsp, (UINT16)qySz);
        TPM2_Packet_AppendBytes(rsp, qyBuf, qySz);
        TPM2_Packet_PlaceU16(rsp, markPos);

        TPM2_Packet_AppendU16(rsp, ctx->ecEphemeralCounter);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    FWTPM_FREE_VAR(ephKey);
    return rc;
}

/* --- TPM2_ZGen_2Phase (CC 0x018D) --- */
/* Two-phase key exchange. Uses keyA (static) + ephemeral from EC_Ephemeral.
 * Computes outZ1 = ECDH(keyA.priv, inQsB) and
 *          outZ2 = ECDH(ephemeral.priv, inQeB).
 * Per TPM 2.0 spec Section 14.7. Only TPM_ALG_ECDH scheme supported. */
static TPM_RC FwCmd_ZGen_2Phase(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyAHandle;
    FWTPM_Object* keyA;
    TPM2B_ECC_POINT inQsB, inQeB;
    UINT16 inScheme, counter;
    UINT16 qsSz = 0, qeSz = 0;
    FWTPM_DECLARE_VAR(privKeyA, ecc_key);
    FWTPM_DECLARE_VAR(privEph, ecc_key);
    FWTPM_DECLARE_VAR(peerPub, ecc_key);
    byte z1xBuf[66], z1yBuf[66]; /* shared point coordinates (outZ1) */
    byte z2xBuf[66], z2yBuf[66]; /* shared point coordinates (outZ2) */
    word32 z1xSz, z1ySz, z2xSz, z2ySz;
    int wcCurve;
    int markPos;
    int paramSzPos;
    int ephInit = 0, privAInit = 0, peerInit = 0;

    (void)cmdSize;

    FWTPM_ALLOC_VAR(privKeyA, ecc_key);
    FWTPM_ALLOC_VAR(privEph, ecc_key);
    FWTPM_ALLOC_VAR(peerPub, ecc_key);

    /* Parse keyA handle */
    keyAHandle = FwGetU32(cmd);
    if (rc == 0)
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);

    keyA = FwFindObject(ctx, keyAHandle);
    if (keyA == NULL) {
        rc = TPM_RC_HANDLE;
    }
    if (rc == 0 && keyA->pub.type != TPM_ALG_ECC) {
        rc = TPM_RC_KEY;
    }
    /* Key agreement requires an unrestricted decryption key (Part 3 Sec.14.7) */
    if (rc == 0 &&
        ((keyA->pub.objectAttributes & TPMA_OBJECT_restricted) != 0 ||
         (keyA->pub.objectAttributes & TPMA_OBJECT_decrypt) == 0)) {
        rc = TPM_RC_ATTRIBUTES;
    }

    /* Parse inQsB (TPM2B_ECC_POINT) */
    if (rc == 0) {
        qsSz = FwGetU16(cmd); /* point size */
        inQsB.point.x.size = FwGetU16(cmd);
        if (inQsB.point.x.size > sizeof(inQsB.point.x.buffer))
            rc = TPM_RC_SIZE;
        if (rc == 0 && inQsB.point.x.size > 0)
            TPM2_Packet_ParseBytes(cmd, inQsB.point.x.buffer,
                inQsB.point.x.size);
        if (rc == 0) {
            inQsB.point.y.size = FwGetU16(cmd);
            if (inQsB.point.y.size > sizeof(inQsB.point.y.buffer))
                rc = TPM_RC_SIZE;
        }
        if (rc == 0 && inQsB.point.y.size > 0)
            TPM2_Packet_ParseBytes(cmd, inQsB.point.y.buffer,
                inQsB.point.y.size);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0 && (qsSz == 0 ||
            qsSz != (UINT16)(4 + inQsB.point.x.size + inQsB.point.y.size))) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_1;
    }

    /* Parse inQeB (TPM2B_ECC_POINT) */
    if (rc == 0) {
        qeSz = FwGetU16(cmd);
        inQeB.point.x.size = FwGetU16(cmd);
        if (inQeB.point.x.size > sizeof(inQeB.point.x.buffer))
            rc = TPM_RC_SIZE;
        if (rc == 0 && inQeB.point.x.size > 0)
            TPM2_Packet_ParseBytes(cmd, inQeB.point.x.buffer,
                inQeB.point.x.size);
        if (rc == 0) {
            inQeB.point.y.size = FwGetU16(cmd);
            if (inQeB.point.y.size > sizeof(inQeB.point.y.buffer))
                rc = TPM_RC_SIZE;
        }
        if (rc == 0 && inQeB.point.y.size > 0)
            TPM2_Packet_ParseBytes(cmd, inQeB.point.y.buffer,
                inQeB.point.y.size);
    }
    if (rc == 0) {
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0 && (qeSz == 0 ||
            qeSz != (UINT16)(4 + inQeB.point.x.size + inQeB.point.y.size))) {
        rc = TPM_RC_SIZE | TPM_RC_P | TPM_RC_2;
    }

    /* Parse scheme and counter */
    if (rc == 0) {
        inScheme = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_3);
    }
    if (rc == 0) {
        counter = FwGetU16(cmd);
        rc = FwParamLast(cmd, TPM_RC_4);
    }

    /* Only ECDH scheme supported */
    if (rc == 0 && inScheme != TPM_ALG_ECDH) {
        rc = TPM_RC_SCHEME;
    }

    /* Verify counter matches */
    if (rc == 0 && counter != ctx->ecEphemeralCounter) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && ctx->ecEphemeralKeySz == 0) {
        rc = TPM_RC_VALUE; /* no ephemeral key available */
    }
    /* an ephemeral key of another curve is not one for this counter */
    if (rc == 0 && ctx->ecEphemeralCurve !=
            keyA->pub.parameters.eccDetail.curveID) {
        rc = TPM_RC_VALUE | TPM_RC_P | TPM_RC_4;
    }

    wcCurve = (rc == 0) ?
        FwGetWcCurveId(keyA->pub.parameters.eccDetail.curveID) : -1;
    if (rc == 0 && wcCurve < 0) {
        rc = TPM_RC_CURVE;
    }

#ifdef DEBUG_WOLFTPM
    if (rc == 0) {
        printf("fwTPM: ZGen_2Phase(keyA=0x%x, scheme=0x%x, counter=%d)\n",
            keyAHandle, inScheme, counter);
    }
#endif

    /* Compute outZ1 = ECDH(keyA.priv, inQsB) */
    if (rc == 0) {
        rc = FwImportEccKeyFromDer(keyA, privKeyA);
        if (rc == 0) {
            privAInit = 1;
            wc_ecc_set_rng(privKeyA, &ctx->rng);
        }
    }
    if (rc == 0) {
        rc = wc_ecc_init(peerPub);
        if (rc == 0) peerInit = 1;
    }
    if (rc == 0) {
        rc = FwEccImportUnsigned(peerPub,
            inQsB.point.x.buffer, inQsB.point.x.size,
            inQsB.point.y.buffer, inQsB.point.y.size, NULL, 0, wcCurve);
    }
    if (rc == 0) {
        rc = wc_ecc_check_key(peerPub);
        if (rc != 0) rc = TPM_RC_ECC_POINT;
    }
    if (rc == 0) {
        rc = FwEccSharedPoint(privKeyA, peerPub, &ctx->rng,
            z1xBuf, &z1xSz, z1yBuf, &z1ySz);
        if (rc != 0) rc = TPM_RC_FAILURE;
    }

    /* Compute outZ2 = ECDH(ephemeral.priv, inQeB) */
    if (rc == 0) {
        word32 idx = 0;
        rc = wc_ecc_init(privEph);
        if (rc == 0) {
            ephInit = 1;
            rc = wc_EccPrivateKeyDecode(ctx->ecEphemeralKey, &idx,
                privEph, (word32)ctx->ecEphemeralKeySz);
            if (rc == 0) {
                wc_ecc_set_rng(privEph, &ctx->rng);
            }
        }
        if (rc != 0) rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && peerInit) {
        wc_ecc_free(peerPub);
        peerInit = 0;
    }
    if (rc == 0) {
        rc = wc_ecc_init(peerPub);
        if (rc == 0) peerInit = 1;
    }
    if (rc == 0) {
        rc = FwEccImportUnsigned(peerPub,
            inQeB.point.x.buffer, inQeB.point.x.size,
            inQeB.point.y.buffer, inQeB.point.y.size, NULL, 0, wcCurve);
    }
    if (rc == 0) {
        rc = wc_ecc_check_key(peerPub);
        if (rc != 0) rc = TPM_RC_ECC_POINT;
    }
    if (rc == 0) {
        rc = FwEccSharedPoint(privEph, peerPub, &ctx->rng,
            z2xBuf, &z2xSz, z2yBuf, &z2ySz);
        if (rc != 0) rc = TPM_RC_FAILURE;
    }

    /* Build response: outZ1 + outZ2 as TPM2B_ECC_POINT with full (x,y).
     * TPM 2.0 Part 3 Sec.14.7: Z value is the x-coordinate; y is populated
     * for spec-strictness and TPM_ALG_ECMQV compatibility. */
    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* outZ1 */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU16(rsp, (UINT16)z1xSz);
        TPM2_Packet_AppendBytes(rsp, z1xBuf, z1xSz);
        TPM2_Packet_AppendU16(rsp, (UINT16)z1ySz);
        TPM2_Packet_AppendBytes(rsp, z1yBuf, z1ySz);
        TPM2_Packet_PlaceU16(rsp, markPos);

        /* outZ2 */
        TPM2_Packet_MarkU16(rsp, &markPos);
        TPM2_Packet_AppendU16(rsp, (UINT16)z2xSz);
        TPM2_Packet_AppendBytes(rsp, z2xBuf, z2xSz);
        TPM2_Packet_AppendU16(rsp, (UINT16)z2ySz);
        TPM2_Packet_AppendBytes(rsp, z2yBuf, z2ySz);
        TPM2_Packet_PlaceU16(rsp, markPos);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    /* Cleanup */
    TPM2_ForceZero(z1xBuf, sizeof(z1xBuf));
    TPM2_ForceZero(z1yBuf, sizeof(z1yBuf));
    TPM2_ForceZero(z2xBuf, sizeof(z2xBuf));
    TPM2_ForceZero(z2yBuf, sizeof(z2yBuf));
    /* Only consume the ephemeral on success; an error path must not let an
     * unauthenticated caller destroy a victim's pending ephemeral. */
    if (rc == 0) {
        TPM2_ForceZero(ctx->ecEphemeralKey, sizeof(ctx->ecEphemeralKey));
        ctx->ecEphemeralKeySz = 0;
    }
    if (privAInit) wc_ecc_free(privKeyA);
    if (ephInit) wc_ecc_free(privEph);
    if (peerInit) wc_ecc_free(peerPub);
    FWTPM_FREE_VAR(privKeyA);
    FWTPM_FREE_VAR(privEph);
    FWTPM_FREE_VAR(peerPub);
    return rc;
}
#endif /* !FWTPM_NO_ZGEN_2PHASE */
#endif /* !FWTPM_NO_ECDH */
#endif /* HAVE_ECC */

#ifdef WOLFTPM_FWTPM_TCG_TEST
/* --- TPM2_Vendor_TCG_Test (CC 0x20000000) --- */
/* Optional vendor test command (echoes input); off by default. */
static TPM_RC FwCmd_Vendor_TCG_Test(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT16 dataSize = 0;
    byte dataBuf[128];
    int paramSzPos;

    (void)ctx;

    rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    if (rc == 0 && cmdSize - cmd->pos < 2) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        dataSize = FwGetU16(cmd);
        if (dataSize > sizeof(dataBuf))
            rc = TPM_RC_SIZE;
    }
    if (rc == 0 && dataSize > 0) {
        if (cmd->pos + dataSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0 && dataSize > 0) {
        TPM2_Packet_ParseBytes(cmd, dataBuf, dataSize);
    }

    if (rc == 0) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: Vendor_TCG_Test(dataSz=%d)\n", dataSize);
    #endif
        /* Echo back the input data */
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, dataSize);
        if (dataSize > 0) {
            TPM2_Packet_AppendBytes(rsp, dataBuf, dataSize);
        }
        FwRspParamsEnd(rsp, paramSzPos);
    }

    return rc;
}
#endif /* WOLFTPM_FWTPM_TCG_TEST */

/* ================================================================== */
/* v1.85 PQC Commands                                                  */
/* ================================================================== */

#ifdef WOLFTPM_MLKEM_ENCAP
/* --- TPM2_Encapsulate (CC 0x01A7) --- */
static TPM_RC FwCmd_Encapsulate(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    TPMI_MLKEM_PARAMETER_SET ps = TPM_MLKEM_NONE;
    TPM2B_SHARED_SECRET sharedSecret;
    FWTPM_DECLARE_VAR(ciphertext, TPM2B_KEM_CIPHERTEXT);
    int paramSzPos;

    FWTPM_CALLOC_VAR(ciphertext, TPM2B_KEM_CIPHERTEXT);
    XMEMSET(&sharedSecret, 0, sizeof(sharedSecret));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    /* Skip authorization area if sessions tag (Encapsulate has Auth Index:
     * None per spec, but the dispatch table allows ST_SESSIONS so consume
     * the bytes for forward compatibility with future input parameters). */
    if (rc == 0) {
        rc = FwSkipAuthLast(cmd, cmdSize, cmdTag);
    }
    /* KEM types per Part 2 Sec.10.3.13 Table 100: ML-KEM (FIPS 203) and ECC
     * DHKEM (RFC 9180 Sec.4.1, ECC kdf MUST be HKDF). Part 3 Sec.14.10.1
     * explicitly says the TPM does NOT verify objectAttributes here (only
     * the public portion may be loaded), so no decrypt/restricted check. */
    if (rc == 0) {
        if (obj->pub.type == TPM_ALG_MLKEM) {
            ps = obj->pub.parameters.mlkemDetail.parameterSet;
            rc = FwEncapsulateMlkem(&ctx->rng, ps, &obj->pub.unique.mlkem,
                &sharedSecret, ciphertext);
        }
#ifdef FWTPM_HAVE_DHKEM
        else if (obj->pub.type == TPM_ALG_ECC &&
                obj->pub.parameters.eccDetail.kdf.scheme == TPM_ALG_HKDF) {
            rc = FwEncapsulateEcdhDhkem(&ctx->rng, &obj->pub,
                obj->pub.parameters.eccDetail.kdf.details.any.hashAlg,
                &sharedSecret, ciphertext);
        }
#endif
        else {
            rc = TPM_RC_KEY;
        }
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* sharedSecret (TPM2B_SHARED_SECRET) */
        TPM2_Packet_AppendU16(rsp, sharedSecret.size);
        TPM2_Packet_AppendBytes(rsp, sharedSecret.buffer, sharedSecret.size);

        /* ciphertext (TPM2B_KEM_CIPHERTEXT) */
        TPM2_Packet_AppendU16(rsp, ciphertext->size);
        TPM2_Packet_AppendBytes(rsp, ciphertext->buffer, ciphertext->size);

        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(&sharedSecret, sizeof(sharedSecret));
    FWTPM_FREE_VAR(ciphertext);
    return rc;
}
#endif /* WOLFTPM_MLKEM_ENCAP */

#ifdef WOLFTPM_MLKEM_DECAP
/* --- TPM2_Decapsulate (CC 0x01A8) --- */
static TPM_RC FwCmd_Decapsulate(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    TPMI_MLKEM_PARAMETER_SET ps = TPM_MLKEM_NONE;
    TPM2B_SHARED_SECRET sharedSecret;
    FWTPM_DECLARE_VAR(ciphertext, TPM2B_KEM_CIPHERTEXT);
    int paramSzPos;

    FWTPM_CALLOC_VAR(ciphertext, TPM2B_KEM_CIPHERTEXT);
    XMEMSET(&sharedSecret, 0, sizeof(sharedSecret));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Part 3 Sec.14.11.2 Table 62: Auth Index 1, Auth Role USER — the
     * command tag MUST be TPM_ST_SESSIONS. NO_SESSIONS bypasses the
     * mandatory keyHandle authorization. */
    if (rc == 0 && cmdTag != TPM_ST_SESSIONS) {
        rc = TPM_RC_AUTH_MISSING;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    /* Two KEM types per Part 2 Sec.10.3.13 Table 100. Both require an
     * unrestricted decrypt key; ECC additionally needs HKDF kdf set. */
    if (rc == 0) {
        if (obj->pub.type != TPM_ALG_MLKEM &&
                obj->pub.type != TPM_ALG_ECC) {
            rc = TPM_RC_KEY;
        }
        else if (obj->pub.type == TPM_ALG_ECC &&
                obj->pub.parameters.eccDetail.kdf.scheme != TPM_ALG_HKDF) {
            rc = TPM_RC_KEY;
        }
    }
    if (rc == 0) {
        if ((obj->pub.objectAttributes & TPMA_OBJECT_restricted) != 0 ||
            (obj->pub.objectAttributes & TPMA_OBJECT_decrypt) == 0) {
            rc = TPM_RC_ATTRIBUTES;
        }
    }
    if (rc == 0 && obj->pub.type == TPM_ALG_MLKEM) {
        if (obj->privKeySize != MAX_MLKEM_PRIV_SEED_SIZE) {
            rc = TPM_RC_KEY;
        }
    }
    if (rc == 0 && obj->pub.type == TPM_ALG_ECC) {
        if (obj->privKeySize == 0) {
            rc = TPM_RC_KEY;
        }
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse ciphertext (TPM2B_KEM_CIPHERTEXT) */
    if (rc == 0) {
        ciphertext->size = FwGetU16(cmd);
        if (ciphertext->size > sizeof(ciphertext->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + ciphertext->size > cmdSize) {
            /* Wire size exceeds remaining cmd bytes — would copy
             * stale residue from previous command. */
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, ciphertext->buffer, ciphertext->size);
        rc = FwCmdEnd(cmd);
    }
    if (rc == 0) {
        if (obj->pub.type == TPM_ALG_MLKEM) {
            ps = obj->pub.parameters.mlkemDetail.parameterSet;
            rc = FwDecapsulateMlkem(ps, obj->privKey,
                ciphertext->buffer, ciphertext->size, &sharedSecret);
        }
#ifdef FWTPM_HAVE_DHKEM
        else {
            rc = FwDecapsulateEcdhDhkem(&ctx->rng, obj,
                obj->pub.parameters.eccDetail.kdf.details.any.hashAlg,
                ciphertext->buffer, ciphertext->size, &sharedSecret);
        }
#else
        else {
            rc = TPM_RC_KEY;
        }
#endif
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        TPM2_Packet_AppendU16(rsp, sharedSecret.size);
        TPM2_Packet_AppendBytes(rsp, sharedSecret.buffer, sharedSecret.size);
        FwRspParamsEnd(rsp, paramSzPos);
    }

    TPM2_ForceZero(&sharedSecret, sizeof(sharedSecret));
    FWTPM_FREE_VAR(ciphertext);
    return rc;
}
#endif /* WOLFTPM_MLKEM_DECAP */

#ifdef WOLFTPM_MLDSA
/* --- Sign/Verify sequence slot helpers --- */
static FWTPM_SignSeq* FwAllocSignSeq(FWTPM_CTX* ctx, TPM_HANDLE* handle)
{
    int i;
    /* Catch any future increase to slot counts that would push handles
     * outside the transient range. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
    _Static_assert(FWTPM_MAX_OBJECTS + FWTPM_MAX_HASH_SEQ +
                   FWTPM_MAX_SIGN_SEQ < 0x00FFFFFF,
                   "transient slot range overflow");
#endif
    for (i = 0; i < FWTPM_MAX_SIGN_SEQ; i++) {
        if (!ctx->signSeq[i].used) {
            XMEMSET(&ctx->signSeq[i], 0, sizeof(ctx->signSeq[i]));
            ctx->signSeq[i].used = 1;
            ctx->signSeq[i].clientId = ctx->clientId;
            /* Use a separate handle range above hash sequences to avoid
             * collisions in FwCmd_SequenceUpdate dispatch. */
            ctx->signSeq[i].handle = TRANSIENT_FIRST +
                FWTPM_MAX_OBJECTS + FWTPM_MAX_HASH_SEQ + (TPM_HANDLE)i;
            *handle = ctx->signSeq[i].handle;
            return &ctx->signSeq[i];
        }
    }
    return NULL;
}

static FWTPM_SignSeq* FwFindSignSeq(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    int i;
    for (i = 0; i < FWTPM_MAX_SIGN_SEQ; i++) {
        if (ctx->signSeq[i].used && ctx->signSeq[i].handle == handle) {
            return &ctx->signSeq[i];
        }
    }
    return NULL;
}

static void FwFreeSignSeq(FWTPM_SignSeq* seq)
{
#ifndef WOLFTPM2_NO_WOLFCRYPT
    if (seq->hashCtxInit) {
        wc_HashFree(&seq->hashCtx, FwGetSignSeqHashType(seq->hashAlg));
    }
    if (seq->hmacCtxInit) {
        wc_HmacFree(&seq->hmacCtx);
    }
    if (seq->ticketHmacCtxInit) {
        wc_HmacFree(&seq->ticketHmacCtx);
    }
#endif
    TPM2_ForceZero(seq, sizeof(*seq));
}

/* Identity that binds a sequence to its key: the Name, or a digest of the
 * public area for a key without one (nameAlg TPM_ALG_NULL). Without a nameAlg
 * the public area of an HMAC key does not depend on the key, so the digest
 * covers the private area as well. */
static TPM_RC FwSignSeqKeyId(FWTPM_Object* obj, TPM2B_NAME* id)
{
    int rc = TPM_RC_SUCCESS;
    int hashInit = 0;
    TPM2_Packet pkt;
    enum wc_HashType wcHash = FwGetWcHashType(CONTEXT_INTEGRITY_HASH_ALG);
    FWTPM_DECLARE_VAR(hash, wc_HashAlg);
    FWTPM_DECLARE_BUF(pubBuf, FWTPM_MAX_PUB_BUF);

    if (obj->pub.nameAlg != TPM_ALG_NULL) {
        if (obj->name.size == 0) {
            rc = FwComputeObjectName(obj);
        }
        if (rc == 0) {
            XMEMCPY(id, &obj->name, sizeof(*id));
        }
        return (TPM_RC)rc;
    }

    FWTPM_ALLOC_VAR(hash, wc_HashAlg);
    FWTPM_ALLOC_BUF(pubBuf, FWTPM_MAX_PUB_BUF);
    if (rc == 0) {
        XMEMSET(&pkt, 0, sizeof(pkt));
        pkt.buf = pubBuf;
        pkt.size = (int)FWTPM_MAX_PUB_BUF;
        TPM2_Packet_AppendPublicArea(&pkt, &obj->pub);
        if (pkt.overflow || wc_HashInit(hash, wcHash) != 0) {
            rc = TPM_RC_FAILURE;
        }
        else {
            hashInit = 1;
        }
    }
    if (rc == 0 && wc_HashUpdate(hash, wcHash, pubBuf,
            (word32)pkt.pos) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && obj->pub.type == TPM_ALG_KEYEDHASH &&
            obj->privKeySize > 0 && wc_HashUpdate(hash, wcHash,
            obj->privKey, (word32)obj->privKeySize) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && wc_HashFinal(hash, wcHash, id->name) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        id->size = (UINT16)TPM2_GetHashDigestSize(CONTEXT_INTEGRITY_HASH_ALG);
    }
    if (hashInit) {
        wc_HashFree(hash, wcHash);
    }
    FWTPM_FREE_VAR(hash);
    FWTPM_FREE_BUF(pubBuf);
    return (TPM_RC)rc;
}

/* Initialize the hash accumulator for a Hash-ML-DSA sequence. Used by both
 * sign and verify sequence-start paths. */
static TPM_RC FwSignSeqInitHashCtx(FWTPM_SignSeq* seq, TPMI_ALG_HASH hashAlg)
{
    enum wc_HashType wcHash = FwGetSignSeqHashType(hashAlg);
    int wcRet;

    if (wcHash == WC_HASH_TYPE_NONE) {
        return TPM_RC_HASH;
    }
    /* Defensive Free-before-Init: today the helper is only called on a
     * freshly XMEMSET-zeroed slot, but a future caller that re-inits an
     * existing sequence would otherwise leak any heap state wolfCrypt
     * allocated under WOLFSSL_SMALL_STACK. */
    if (seq->hashCtxInit) {
        wc_HashFree(&seq->hashCtx, FwGetSignSeqHashType(seq->hashAlg));
        seq->hashCtxInit = 0;
    }
    wcRet = wc_HashInit(&seq->hashCtx, wcHash);
    if (wcRet != 0) {
        return TPM_RC_FAILURE;
    }
    seq->hashAlg = hashAlg;
    seq->hashCtxInit = 1;
    return TPM_RC_SUCCESS;
}

/* Initialize the incremental Pure ML-DSA mu calculation:
 * SHAKE256(H(pk, 64) || 0 || ctxLen || ctx || message, 64). */
static TPM_RC FwSignSeqInitMldsaMuCtx(FWTPM_SignSeq* seq,
    const TPM2B_PUBLIC_KEY_MLDSA* pubKey)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte tr[MLDSA_TR_SZ];
    byte prefix[2];
    enum wc_HashType wcHash = WC_HASH_TYPE_SHAKE256;

    XMEMSET(tr, 0, sizeof(tr));
    if (seq->context.size > 255 || pubKey->size == 0 ||
            pubKey->size > sizeof(pubKey->buffer)) {
        rc = TPM_RC_VALUE;
    }
    if (rc == 0 && wc_Shake256Hash(pubKey->buffer, pubKey->size,
            tr, sizeof(tr)) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0) {
        rc = FwSignSeqInitHashCtx(seq, TPM_ALG_SHAKE256);
    }
    if (rc == 0 && wc_HashUpdate(&seq->hashCtx, wcHash,
            tr, sizeof(tr)) != 0) {
        rc = TPM_RC_FAILURE;
    }
    prefix[0] = 0;
    prefix[1] = (byte)seq->context.size;
    if (rc == 0 && wc_HashUpdate(&seq->hashCtx, wcHash,
            prefix, sizeof(prefix)) != 0) {
        rc = TPM_RC_FAILURE;
    }
    if (rc == 0 && seq->context.size > 0 &&
            wc_HashUpdate(&seq->hashCtx, wcHash,
                seq->context.buffer, seq->context.size) != 0) {
        rc = TPM_RC_FAILURE;
    }
    TPM2_ForceZero(tr, sizeof(tr));
    return rc;
}

#ifdef WOLFTPM_MLDSA_VERIFY
/* Start the HMAC for a MESSAGE_VERIFIED ticket. SequenceUpdate streams the
 * raw message into this context and VerifySequenceComplete appends keyName. */
static TPM_RC FwSignSeqInitTicketHmac(FWTPM_CTX* ctx, FWTPM_SignSeq* seq,
    UINT32 hierarchy)
{
    byte proof[TPM_MAX_DIGEST_SIZE];
    byte tagBytes[2];
    int proofSz = TPM2_GetHashDigestSize(CONTEXT_INTEGRITY_HASH_ALG);
    int rc = TPM_RC_SUCCESS;
    enum wc_HashType wcHash =
        FwGetWcHashType(CONTEXT_INTEGRITY_HASH_ALG);

    seq->ticketHierarchy = hierarchy;
    if (hierarchy == TPM_RH_NULL) {
        return TPM_RC_SUCCESS;
    }
    if (proofSz <= 0) {
        return TPM_RC_HASH;
    }

    rc = FwComputeProofValue(ctx, hierarchy, CONTEXT_INTEGRITY_HASH_ALG,
        proof, proofSz);
    if (rc == 0) {
        rc = wc_HmacInit(&seq->ticketHmacCtx, NULL, INVALID_DEVID);
        if (rc == 0) {
            seq->ticketHmacCtxInit = 1;
        }
    }
    if (rc == 0) {
        rc = wc_HmacSetKey(&seq->ticketHmacCtx, (int)wcHash,
            proof, (word32)proofSz);
    }
    if (rc == 0) {
        tagBytes[0] = (byte)(TPM_ST_MESSAGE_VERIFIED >> 8);
        tagBytes[1] = (byte)TPM_ST_MESSAGE_VERIFIED;
        rc = wc_HmacUpdate(&seq->ticketHmacCtx,
            tagBytes, sizeof(tagBytes));
    }

    TPM2_ForceZero(proof, sizeof(proof));
    return (rc == 0) ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_MLDSA_VERIFY
/* ECC signature schemes the TPM verifies */
static int FwIsEccSigAlg(UINT16 alg)
{
#ifndef FWTPM_NO_ECSCHNORR
    if (alg == TPM_ALG_ECSCHNORR) {
        return 1;
    }
#endif
    return alg == TPM_ALG_ECDSA;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

static TPM_RC FwValidateSignatureContext(const FWTPM_Object* obj,
    UINT16 contextSz)
{
    UINT16 scheme = obj->pub.type;

    if (obj->pub.type == TPM_ALG_RSA) {
        scheme = obj->pub.parameters.rsaDetail.scheme.scheme;
    }
    else if (obj->pub.type == TPM_ALG_ECC) {
        scheme = obj->pub.parameters.eccDetail.scheme.scheme;
    }
    else if (obj->pub.type == TPM_ALG_KEYEDHASH) {
        scheme = obj->pub.parameters.keyedHashDetail.scheme.scheme;
    }

    if (scheme == TPM_ALG_MLDSA || scheme == TPM_ALG_HASH_MLDSA) {
        return TPM_RC_SUCCESS;
    }
    if (scheme == TPM_ALG_ECDAA) {
        return (contextSz == sizeof(UINT16)) ?
            TPM_RC_SUCCESS : TPM_RC_SIZE;
    }
    return (contextSz == 0) ? TPM_RC_SUCCESS : TPM_RC_SIZE;
}
#endif /* WOLFTPM_MLDSA */

#ifdef WOLFTPM_MLDSA_SIGN
/* --- TPM2_SignSequenceStart (CC 0x01AA) --- */
static TPM_RC FwCmd_SignSequenceStart(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    FWTPM_SignSeq* seq = NULL;
    TPM_HANDLE seqHandle = 0;
    UINT16 authSz = 0, ctxSz = 0;
    int paramSzPos;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        /* Part 3 Sec.17.5.1: TPM_RC_KEY when keyHandle isn't a signing key,
         * TPM_RC_SCHEME when it is a signing key but its scheme isn't
         * supported. TPMA_OBJECT_sign separates the two — MLKEM and other
         * decrypt-only key types have it cleared. */
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_sign)) {
            rc = TPM_RC_KEY;
        }
        /* Accept ML-DSA, Hash-ML-DSA, classical RSA/ECC, and KEYEDHASH
         * (HMAC) signing keys. Other types (SYMCIPHER) map to
         * TPM_RC_KEY ("not a signing key" - Part 3 Sec.17.5.1 reserves
         * TPM_RC_SCHEME for the NULL-scheme case below). */
        else if (obj->pub.type != TPM_ALG_MLDSA &&
                 obj->pub.type != TPM_ALG_HASH_MLDSA &&
                 obj->pub.type != TPM_ALG_RSA &&
                 obj->pub.type != TPM_ALG_ECC &&
                 obj->pub.type != TPM_ALG_KEYEDHASH) {
            rc = TPM_RC_KEY;
        }
        /* SignSequenceComplete takes no ticket, so a restricted HMAC key
         * cannot be supported (Part 3 Sec.17.5.1) */
        else if (obj->pub.type == TPM_ALG_KEYEDHASH &&
                 (obj->pub.objectAttributes & TPMA_OBJECT_restricted)) {
            rc = TPM_RC_KEY | TPM_RC_H | TPM_RC_1;
        }
        /* SignSequenceComplete refuses an x509sign key, so do not start a
         * sequence that could never complete */
        else if (obj->pub.objectAttributes & TPMA_OBJECT_x509sign) {
            rc = TPM_RC_ATTRIBUTES | TPM_RC_H | TPM_RC_1;
        }
    }

    /* Skip auth area when the client used ST_SESSIONS. SignSequenceStart
     * has no mandatory auth (Table 89 Auth Index: None) but clients may
     * still emit a password session. Without skipping, the 4-byte
     * authAreaSize prefix gets mis-parsed as the TPM2B_AUTH and
     * TPM2B_SIGNATURE_CTX size fields. */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse auth (TPM2B_AUTH) */
    if (rc == 0) {
        authSz = FwGetU16(cmd);
        if (authSz > sizeof(((TPM2B_AUTH*)0)->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + authSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    /* authValue must not exceed the signing key nameAlg digest size */
    if (rc == 0 && obj != NULL) {
        int digestSz = TPM2_GetHashDigestSize(obj->pub.nameAlg);
        if (digestSz > 0 && (int)authSz > digestSz) {
            rc = TPM_RC_SIZE;
        }
    }
    /* Parse context (TPM2B_SIGNATURE_CTX) */
    if (rc == 0) {
        seq = FwAllocSignSeq(ctx, &seqHandle);
        if (seq == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }
    if (rc == 0) {
        seq->authValue.size = authSz;
        TPM2_Packet_ParseBytes(cmd, seq->authValue.buffer, authSz);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        ctxSz = FwGetU16(cmd);
        if (ctxSz > sizeof(seq->context.buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + ctxSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else {
            rc = FwValidateSignatureContext(obj, ctxSz);
        }
    }
    if (rc == 0) {
        seq->context.size = ctxSz;
        TPM2_Packet_ParseBytes(cmd, seq->context.buffer, ctxSz);
        rc = FwParamLast(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        seq->isVerifySeq = 0;
        seq->keyHandle = keyHandle;
        rc = FwSignSeqKeyId(obj, &seq->keyName);
    }
    if (rc == 0) {
        seq->sigScheme = obj->pub.type;
        /* Per Part 3 Sec.17.5.1 + Sec.20.6.1 TPM_RC_ONE_SHOT_SIGNATURE only
         * applies to schemes that genuinely require single-pass signing
         * (example: TPM_ALG_EDDSA). FIPS 204 Algorithm 2 computes
         * μ = H(tr || M', 64) using SHAKE256 absorbing, which supports
         * incremental updates — Pure ML-DSA streams via SequenceUpdate
         * just like Hash-ML-DSA. The oneShot flag is left in place for
         * any future EDDSA path. */
        seq->oneShot = 0;
        if (obj->pub.type == TPM_ALG_MLDSA) {
            rc = FwSignSeqInitMldsaMuCtx(seq, &obj->pub.unique.mldsa);
        }
        else if (obj->pub.type == TPM_ALG_HASH_MLDSA) {
            rc = FwSignSeqInitHashCtx(seq,
                obj->pub.parameters.hash_mldsaDetail.hashAlg);
        }
        else if (obj->pub.type == TPM_ALG_RSA ||
                 obj->pub.type == TPM_ALG_ECC) {
            /* Classical: hash-then-sign. Per Part 3 Sec.17.5.1, the key's
             * configured scheme MUST be set (TPM_RC_SCHEME if NULL). Read
             * it directly from publicArea — no scheme synthesis on a
             * sequence-start path. */
            UINT16 schemeAlg = (obj->pub.type == TPM_ALG_RSA)
                ? obj->pub.parameters.rsaDetail.scheme.scheme
                : obj->pub.parameters.eccDetail.scheme.scheme;
            UINT16 hashAlg = (obj->pub.type == TPM_ALG_RSA)
                ? obj->pub.parameters.rsaDetail.scheme.details.anySig.hashAlg
                : obj->pub.parameters.eccDetail.scheme.details.any.hashAlg;
            if (schemeAlg == TPM_ALG_NULL || hashAlg == TPM_ALG_NULL) {
                rc = TPM_RC_SCHEME;
            }
            else {
                rc = FwSignSeqInitHashCtx(seq, hashAlg);
            }
        }
        else if (obj->pub.type == TPM_ALG_KEYEDHASH) {
            /* HMAC sequence per Part 3 Sec.17.5.1. Key's keyedHash scheme
             * MUST be TPM_ALG_HMAC with a non-NULL hashAlg; reject
             * TPM_ALG_NULL or non-HMAC keyedHash schemes (TPM_ALG_XOR
             * isn't a signing scheme). */
            UINT16 khScheme = obj->pub.parameters.keyedHashDetail.scheme.scheme;
            UINT16 hashAlg =
                obj->pub.parameters.keyedHashDetail.scheme.details.hmac.hashAlg;
            enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
            int wcRet;
            if (khScheme != TPM_ALG_HMAC || hashAlg == TPM_ALG_NULL ||
                    wcHash == WC_HASH_TYPE_NONE) {
                rc = TPM_RC_SCHEME;
            }
            else if (obj->privKeySize <= 0 ||
                    obj->privKeySize > MAX_SYM_DATA) {
                rc = TPM_RC_KEY;
            }
            else {
                seq->hmacKeySz = (UINT16)obj->privKeySize;
                XMEMCPY(seq->hmacKey, obj->privKey,
                    (size_t)obj->privKeySize);
                wcRet = wc_HmacInit(&seq->hmacCtx, NULL, INVALID_DEVID);
                if (wcRet == 0) {
                    seq->hmacCtxInit = 1;
                    wcRet = WOLFTPM_HMAC_SETKEY(&seq->hmacCtx, (int)wcHash,
                        seq->hmacKey, seq->hmacKeySz);
                }
                if (wcRet != 0) {
                    rc = TPM_RC_FAILURE;
                }
                else {
                    seq->hashAlg = hashAlg;
                }
            }
        }
    }

    if (rc == 0) {
        /* sequenceHandle is an output handle per Table 89 — must be
         * emitted BEFORE the parameterSize field, not inside the
         * parameter area. */
        TPM2_Packet_AppendU32(rsp, seqHandle);
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        FwRspParamsEnd(rsp, paramSzPos);
    }
    else if (seq != NULL) {
        FwFreeSignSeq(seq);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
/* --- TPM2_VerifySequenceStart (CC 0x01A9) --- */
static TPM_RC FwCmd_VerifySequenceStart(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    FWTPM_SignSeq* seq = NULL;
    TPM_HANDLE seqHandle = 0;
    UINT16 authSz = 0, hintSz = 0, ctxSz = 0;
    int paramSzPos;

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0) {
        /* Part 3 Sec.17.6.1: TPM_RC_KEY when keyHandle isn't a signing key,
         * TPM_RC_SCHEME when it is a signing key but its scheme isn't
         * supported. Verify-side public keys still carry sign=YES — the
         * attribute describes the key's purpose, not the current op. */
        if (!(obj->pub.objectAttributes & TPMA_OBJECT_sign)) {
            rc = TPM_RC_KEY;
        }
        /* Accept ML-DSA, Hash-ML-DSA, classical RSA/ECC, and KEYEDHASH
         * (HMAC) signing keys. Other types map to TPM_RC_KEY per
         * Part 3 Sec.17.6.1 (TPM_RC_SCHEME is reserved for the
         * NULL-scheme case below). */
        else if (obj->pub.type != TPM_ALG_MLDSA &&
                 obj->pub.type != TPM_ALG_HASH_MLDSA &&
                 obj->pub.type != TPM_ALG_RSA &&
                 obj->pub.type != TPM_ALG_ECC &&
                 obj->pub.type != TPM_ALG_KEYEDHASH) {
            rc = TPM_RC_KEY;
        }
    }

    /* Skip auth area when tag is ST_SESSIONS — Table 87 Auth Index: None,
     * but clients may still emit a password session that otherwise
     * desynchronises the auth / hint / context TPM2B parse. */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        authSz = FwGetU16(cmd);
        if (authSz > sizeof(((TPM2B_AUTH*)0)->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + authSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    /* authValue must not exceed the key nameAlg digest size */
    if (rc == 0 && obj != NULL) {
        int digestSz = TPM2_GetHashDigestSize(obj->pub.nameAlg);
        if (digestSz > 0 && (int)authSz > digestSz) {
            rc = TPM_RC_SIZE;
        }
    }
    if (rc == 0) {
        seq = FwAllocSignSeq(ctx, &seqHandle);
        if (seq == NULL) {
            rc = TPM_RC_OBJECT_MEMORY;
        }
    }
    if (rc == 0) {
        seq->authValue.size = authSz;
        TPM2_Packet_ParseBytes(cmd, seq->authValue.buffer, authSz);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        hintSz = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        /* Part 3 Sec.17.6.1: hint carries the EdDSA R for EDDSA verify;
         * MUST be zero-length for all other schemes. wolfTPM does not yet
         * implement EDDSA verify-sequences (no TPM_ALG_EDDSA dispatch in
         * VerifySequenceComplete), so reject any non-zero hint with
         * TPM_RC_VALUE. Re-gate this on obj->pub.type when EDDSA is added. */
        if (hintSz > 0) {
            rc = TPM_RC_VALUE;
        }
    }
    if (rc == 0) {
        ctxSz = FwGetU16(cmd);
        if (ctxSz > sizeof(seq->context.buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + ctxSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else {
            rc = FwValidateSignatureContext(obj, ctxSz);
        }
    }
    if (rc == 0) {
        seq->context.size = ctxSz;
        TPM2_Packet_ParseBytes(cmd, seq->context.buffer, ctxSz);
        rc = FwParamLast(cmd, TPM_RC_3);
    }
    if (rc == 0) {
        seq->isVerifySeq = 1;
        seq->keyHandle = keyHandle;
        rc = FwSignSeqKeyId(obj, &seq->keyName);
    }
    if (rc == 0) {
        seq->sigScheme = obj->pub.type;
        /* Verify sequences always accept SequenceUpdate. Signature checking
         * uses hashCtx or hmacCtx according to the scheme; the raw message
         * also streams into ticketHmacCtx for the verified ticket. */
        seq->oneShot = 0;
        if (obj->pub.type == TPM_ALG_MLDSA) {
            rc = FwSignSeqInitMldsaMuCtx(seq, &obj->pub.unique.mldsa);
        }
        else if (obj->pub.type == TPM_ALG_HASH_MLDSA) {
            rc = FwSignSeqInitHashCtx(seq,
                obj->pub.parameters.hash_mldsaDetail.hashAlg);
        }
        else if (obj->pub.type == TPM_ALG_RSA ||
                 obj->pub.type == TPM_ALG_ECC) {
            /* Per Part 3 Sec.17.6.1, NULL scheme on the key MUST yield
             * TPM_RC_SCHEME. Read directly; no synthesis on this path. */
            UINT16 schemeAlg = (obj->pub.type == TPM_ALG_RSA)
                ? obj->pub.parameters.rsaDetail.scheme.scheme
                : obj->pub.parameters.eccDetail.scheme.scheme;
            UINT16 hashAlg = (obj->pub.type == TPM_ALG_RSA)
                ? obj->pub.parameters.rsaDetail.scheme.details.anySig.hashAlg
                : obj->pub.parameters.eccDetail.scheme.details.any.hashAlg;
            if (schemeAlg == TPM_ALG_NULL || hashAlg == TPM_ALG_NULL) {
                rc = TPM_RC_SCHEME;
            }
            else {
                rc = FwSignSeqInitHashCtx(seq, hashAlg);
            }
        }
        else if (obj->pub.type == TPM_ALG_KEYEDHASH) {
            /* HMAC verify sequence: same setup as sign side. */
            UINT16 khScheme = obj->pub.parameters.keyedHashDetail.scheme.scheme;
            UINT16 hashAlg =
                obj->pub.parameters.keyedHashDetail.scheme.details.hmac.hashAlg;
            enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
            int wcRet;
            if (khScheme != TPM_ALG_HMAC || hashAlg == TPM_ALG_NULL ||
                    wcHash == WC_HASH_TYPE_NONE) {
                rc = TPM_RC_SCHEME;
            }
            else if (obj->privKeySize <= 0 ||
                    obj->privKeySize > MAX_SYM_DATA) {
                rc = TPM_RC_KEY;
            }
            else {
                seq->hmacKeySz = (UINT16)obj->privKeySize;
                XMEMCPY(seq->hmacKey, obj->privKey,
                    (size_t)obj->privKeySize);
                wcRet = wc_HmacInit(&seq->hmacCtx, NULL, INVALID_DEVID);
                if (wcRet == 0) {
                    seq->hmacCtxInit = 1;
                    wcRet = WOLFTPM_HMAC_SETKEY(&seq->hmacCtx, (int)wcHash,
                        seq->hmacKey, seq->hmacKeySz);
                }
                if (wcRet != 0) {
                    rc = TPM_RC_FAILURE;
                }
                else {
                    seq->hashAlg = hashAlg;
                }
            }
        }
    }
    if (rc == 0) {
        rc = FwSignSeqInitTicketHmac(ctx, seq, obj->hierarchy);
    }

    if (rc == 0) {
        /* sequenceHandle is an output handle per Table 87 — emitted
         * before parameterSize. */
        TPM2_Packet_AppendU32(rsp, seqHandle);
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
        FwRspParamsEnd(rsp, paramSzPos);
    }
    else if (seq != NULL) {
        FwFreeSignSeq(seq);
    }
    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_MLDSA_SIGN
/* --- TPM2_SignSequenceComplete (CC 0x01A4) --- */
static TPM_RC FwCmd_SignSequenceComplete(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sequenceHandle, keyHandle;
    FWTPM_SignSeq* seq = NULL;
    FWTPM_Object* keyObj = NULL;
    TPM2B_NAME keyId;
    UINT16 bufSize = 0;
    const byte* msgBuf = NULL;
    FWTPM_DECLARE_VAR(sigOut, TPM2B_MLDSA_SIGNATURE);
    int paramSzPos;

    FWTPM_CALLOC_VAR(sigOut, TPM2B_MLDSA_SIGNATURE);

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Part 3 Sec.20.6 Table 124: Auth Index 1+2, Auth Role USER on both
     * sequenceHandle and keyHandle — the command tag MUST be
     * TPM_ST_SESSIONS. NO_SESSIONS bypasses both auth checks. */
    if (rc == 0 && cmdTag != TPM_ST_SESSIONS) {
        rc = TPM_RC_AUTH_MISSING;
    }

    if (rc == 0) {
        sequenceHandle = FwGetU32(cmd);
        keyHandle = FwGetU32(cmd);
        seq = FwFindSignSeq(ctx, sequenceHandle);
        /* NULL out seq for a peer's verify-sequence so cleanup
         * doesn't free their slot. */
        if (seq != NULL && seq->isVerifySeq) {
            seq = NULL;
            rc = TPM_RC_HANDLE;
        }
        else if (seq == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0 && keyHandle != seq->keyHandle) {
        rc = TPM_RC_SIGN_CONTEXT_KEY;
    }
    if (rc == 0) {
        /* TPM_RC_HANDLE here means a bad keyHandle (seq itself was
         * resolved above). Distinguish from the seq-not-found path so
         * the cleanup at function exit can still free the seq slot.
         * Leaving the slot allocated would let a buggy / hostile client
         * exhaust FWTPM_MAX_SIGN_SEQ via Start + Complete-with-bad-key. */
        keyObj = FwFindObject(ctx, keyHandle);
        if (keyObj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    /* Defend against transient-slot recycling (CWE-367): another caller
     * could Flush the original key and reload a different key into the
     * same numeric slot between Start and Complete. Comparing computed
     * names binds the sequence to the immutable key identity. */
    if (rc == 0) {
        rc = FwSignSeqKeyId(keyObj, &keyId);
    }
    if (rc == 0 && (keyId.size != seq->keyName.size ||
            XMEMCMP(keyId.name, seq->keyName.name, keyId.size) != 0)) {
        rc = TPM_RC_SIGN_CONTEXT_KEY;
    }
    /* Part 3 Sec.20.6.1: SignSequenceComplete requires a signing key
     * (TPM_RC_KEY otherwise). Defensive re-check after SequenceStart;
     * mirrors the gate in FwCmd_SignSequenceStart / SignDigest. */
    if (rc == 0 && !(keyObj->pub.objectAttributes & TPMA_OBJECT_sign)) {
        rc = TPM_RC_KEY;
    }
    /* Reject a public-only ML-DSA object: its all-zero seed derives a
     * universally reproducible key. Checked here rather than at
     * SequenceStart because a public-only twin shares the key's Name. */
    if (rc == 0 && (keyObj->pub.type == TPM_ALG_MLDSA ||
            keyObj->pub.type == TPM_ALG_HASH_MLDSA) &&
            keyObj->privKeySize != MAX_MLDSA_PRIV_SEED_SIZE) {
        rc = TPM_RC_KEY;
    }
    /* Part 3 Sec.20.6.1: the x509sign attribute of keyHandle MUST NOT be SET
     * (TPM_RC_ATTRIBUTES). Keys with x509sign restrict what digests can be
     * signed for X.509 cert use; SignSequenceComplete is not the right
     * channel for them. */
    if (rc == 0 && (keyObj->pub.objectAttributes & TPMA_OBJECT_x509sign)) {
        rc = TPM_RC_ATTRIBUTES;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse buffer (TPM2B_MAX_BUFFER) */
    if (rc == 0) {
        if (cmd->pos > cmdSize ||
                (int)sizeof(UINT16) > cmdSize - cmd->pos) {
            rc = TPM_RC_INSUFFICIENT;
        }
        else {
            bufSize = FwGetU16(cmd);
            if (bufSize > FWTPM_MAX_INPUT_BUFFER) {
                rc = TPM_RC_SIZE;
            }
            else if ((int)bufSize > cmdSize - cmd->pos) {
                rc = TPM_RC_INSUFFICIENT;
            }
            else if ((int)bufSize != cmdSize - cmd->pos) {
                rc = TPM_RC_SIZE;
            }
        }
    }
    if (rc == 0) {
        msgBuf = cmd->buf + cmd->pos;
        cmd->pos += bufSize;

        /* If SequenceUpdate did not fill firstBytes, capture the remaining
         * prefix from the trailing buffer. */
        if (seq->firstBytesSz < sizeof(seq->firstBytes) && bufSize > 0) {
            UINT32 take = (UINT32)sizeof(seq->firstBytes)
                              - seq->firstBytesSz;
            if (take > bufSize) take = bufSize;
            XMEMCPY(seq->firstBytes + seq->firstBytesSz, msgBuf, take);
            seq->firstBytesSz += take;
        }

        /* Part 3 Sec.20.6.1: a restricted signing key MUST NOT sign a
         * message whose first 4 bytes equal TPM_GENERATED_VALUE
         * (0xFF544347). seq->firstBytes is populated incrementally by
         * SequenceUpdate and topped-up here from the trailing buffer,
         * so the check works regardless of whether the prefix arrived
         * via Update or Complete. */
        if (rc == 0 &&
            (keyObj->pub.objectAttributes & TPMA_OBJECT_restricted)) {
            static const byte gGeneratedValue[4] = {
                0xFF, 0x54, 0x43, 0x47
            };
            if (seq->firstBytesSz >= 4 &&
                XMEMCMP(seq->firstBytes, gGeneratedValue, 4) == 0) {
                rc = TPM_RC_VALUE;
            }
        }

        /* Part 3 Sec.20.6.1: TPM_RC_ONE_SHOT_SIGNATURE if the key's signing
         * scheme requires single-pass signing AND prior SequenceUpdate
         * calls accumulated bytes. ML-DSA does NOT require single-pass
         * (FIPS 204 Algorithm 2 uses SHAKE256 absorbing — streamable),
         * so the flag is left clear for Pure ML-DSA today. Reserved for a
         * future EDDSA / similar truly-one-shot scheme. */
        if (rc == 0 && seq->oneShot && seq->msgBufSz > 0) {
            rc = TPM_RC_ONE_SHOT_SIGNATURE;
        }

        if (rc == 0 && keyObj->pub.type == TPM_ALG_MLDSA) {
            byte mu[MLDSA_MU_SZ];
            enum wc_HashType wcHash = WC_HASH_TYPE_SHAKE256;

            XMEMSET(mu, 0, sizeof(mu));
            if (!seq->hashCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else {
                if (bufSize > 0) {
                    if (wc_HashUpdate(&seq->hashCtx, wcHash,
                            msgBuf, bufSize) != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
                if (rc == 0 && wc_HashFinal(&seq->hashCtx, wcHash, mu) != 0) {
                    rc = TPM_RC_FAILURE;
                }
                wc_HashFree(&seq->hashCtx, wcHash);
                seq->hashCtxInit = 0;
                if (rc == 0) {
                    rc = FwSignMldsaMu(&ctx->rng,
                        keyObj->pub.parameters.mldsaDetail.parameterSet,
                        keyObj->privKey, mu, sizeof(mu), sigOut);
                }
            }
            TPM2_ForceZero(mu, sizeof(mu));
        }
        else if (rc == 0 && keyObj->pub.type == TPM_ALG_HASH_MLDSA) {
            /* Feed the trailing buffer bytes into the hash accumulator,
             * then finalize and sign the digest per FIPS 204 Algorithm 4. */
            byte digestOut[TPM_MAX_DIGEST_SIZE];
            int digestSz;
            enum wc_HashType wcHash;

            if (!seq->hashCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else {
                wcHash = FwGetWcHashType(seq->hashAlg);
                if (bufSize > 0) {
                    rc = wc_HashUpdate(&seq->hashCtx, wcHash,
                        msgBuf, bufSize);
                    if (rc != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
                if (rc == 0) {
                    rc = wc_HashFinal(&seq->hashCtx, wcHash, digestOut);
                    if (rc != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                    /* hashCtx is finalized -- free + clear flag so the
                     * later FwFreeSignSeq doesn't double-free a consumed
                     * context. */
                    wc_HashFree(&seq->hashCtx, wcHash);
                    seq->hashCtxInit = 0;
                }
                if (rc == 0) {
                    digestSz = TPM2_GetHashDigestSize(seq->hashAlg);
                    rc = FwSignMldsaHash(&ctx->rng,
                        keyObj->pub.parameters.hash_mldsaDetail.parameterSet,
                        keyObj->privKey,
                        seq->context.buffer, seq->context.size,
                        seq->hashAlg, digestOut, digestSz, sigOut);
                }
            }
            TPM2_ForceZero(digestOut, sizeof(digestOut));
        }
        else if (rc == 0 && keyObj->pub.type == TPM_ALG_KEYEDHASH) {
            /* HMAC sequence: feed trailing buffer, finalize HMAC, emit
             * TPMU_SIGNATURE.hmac = TPMT_HA (sigAlg | hashAlg | digest)
             * per Part 2 Sec.10.2.2 Table 88 - no UINT16 size prefix,
             * digest length is implied by hashAlg. */
            byte hmacOut[TPM_MAX_DIGEST_SIZE];
            int digestSz;

            if (!seq->hmacCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else {
                if (bufSize > 0) {
                    if (WOLFTPM_HMAC_UPDATE(&seq->hmacCtx, msgBuf,
                            bufSize) != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
                if (rc == 0) {
                    if (WOLFTPM_HMAC_FINAL(&seq->hmacCtx, hmacOut) != 0) {
                        rc = TPM_RC_FAILURE;
                    }
                }
                if (rc == 0) {
                    digestSz = TPM2_GetHashDigestSize(seq->hashAlg);
                    paramSzPos = FwRspParamsBegin(rsp, cmdTag);
                    TPM2_Packet_AppendU16(rsp, TPM_ALG_HMAC);
                    TPM2_Packet_AppendU16(rsp, seq->hashAlg);
                    TPM2_Packet_AppendBytes(rsp, hmacOut, digestSz);
                    FwRspParamsEnd(rsp, paramSzPos);
                    TPM2_ForceZero(hmacOut, sizeof(hmacOut));
                    FwFreeSignSeq(seq);
                    FWTPM_FREE_VAR(sigOut);
                    return rc;
                }
            }
            TPM2_ForceZero(hmacOut, sizeof(hmacOut));
        }
        else if (rc == 0 && (keyObj->pub.type == TPM_ALG_RSA ||
                              keyObj->pub.type == TPM_ALG_ECC)) {
            /* Classical: feed trailing buffer in, finalize the hash, then
             * delegate signing+wire emission to FwSignDigestAndAppend.
             * Mark sigOut->size = 0 so the wire-emit block below skips
             * the PQC append paths. */
            byte digestOut[TPM_MAX_DIGEST_SIZE];
            int digestSz;
            enum wc_HashType wcHash;

            if (!seq->hashCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else {
                wcHash = FwGetWcHashType(seq->hashAlg);
                if (bufSize > 0) {
                    rc = wc_HashUpdate(&seq->hashCtx, wcHash, msgBuf, bufSize);
                    if (rc != 0) rc = TPM_RC_FAILURE;
                }
                if (rc == 0) {
                    rc = wc_HashFinal(&seq->hashCtx, wcHash, digestOut);
                    if (rc != 0) rc = TPM_RC_FAILURE;
                    wc_HashFree(&seq->hashCtx, wcHash);
                    seq->hashCtxInit = 0;
                }
                if (rc == 0) {
                    /* Read scheme directly; SignSequenceStart already
                     * rejected NULL-scheme keys, but re-validate here as
                     * defense-in-depth. */
                    UINT16 schemeAlg = (keyObj->pub.type == TPM_ALG_RSA)
                        ? keyObj->pub.parameters.rsaDetail.scheme.scheme
                        : keyObj->pub.parameters.eccDetail.scheme.scheme;
                    UINT16 hashAlg = (keyObj->pub.type == TPM_ALG_RSA)
                        ? keyObj->pub.parameters.rsaDetail.scheme.details
                              .anySig.hashAlg
                        : keyObj->pub.parameters.eccDetail.scheme.details
                              .any.hashAlg;
                    digestSz = TPM2_GetHashDigestSize(seq->hashAlg);
                    if (schemeAlg == TPM_ALG_NULL ||
                            hashAlg == TPM_ALG_NULL) {
                        rc = TPM_RC_SCHEME;
                    }
                    else {
                        paramSzPos = FwRspParamsBegin(rsp, cmdTag);
                        rc = FwSignDigestAndAppend(ctx, keyObj,
                            schemeAlg, hashAlg,
                            (schemeAlg == TPM_ALG_ECDAA) ?
                                FwLoadU16BE(seq->context.buffer) : 0,
                            digestOut, digestSz, rsp);
                        /* Always pair Begin with End so the param-size
                         * back-patch fires even on failure. */
                        FwRspParamsEnd(rsp, paramSzPos);
                        if (rc == 0) {
                            FwFreeSignSeq(seq);
                            FWTPM_FREE_VAR(sigOut);
                            return rc;
                        }
                    }
                }
            }
            TPM2_ForceZero(digestOut, sizeof(digestOut));
        }
        else if (rc == 0) {
            /* Part 3 Sec.20.6.1: TPM_RC_SCHEME for unsupported scheme on a
             * valid signing key. Guarded by rc == 0 so the GENERATED_VALUE
             * rejection above is not overwritten. */
            rc = TPM_RC_SCHEME;
        }
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* signature (TPMT_SIGNATURE) alg-specific wire format:
         * Pure ML-DSA: sigAlg + TPM2B. Hash-ML-DSA: sigAlg + hash + TPM2B. */
        if (keyObj->pub.type == TPM_ALG_MLDSA) {
            TPM2_Packet_AppendU16(rsp, TPM_ALG_MLDSA);
            TPM2_Packet_AppendU16(rsp, sigOut->size);
            TPM2_Packet_AppendBytes(rsp, sigOut->buffer, sigOut->size);
        }
        else {
            TPM2_Packet_AppendU16(rsp, TPM_ALG_HASH_MLDSA);
            TPM2_Packet_AppendU16(rsp, seq->hashAlg);
            TPM2_Packet_AppendU16(rsp, sigOut->size);
            TPM2_Packet_AppendBytes(rsp, sigOut->buffer, sigOut->size);
        }

        FwRspParamsEnd(rsp, paramSzPos);

        FwFreeSignSeq(seq);
    }
    else if (seq != NULL) {
        /* Free slot on every Complete failure once seq has been resolved.
         * The pointer-NULL guard above already covers the case where
         * FwFindSignSeq returned NULL (seq not found). With FWTPM_MAX_SIGN_SEQ
         * small a buggy or
         * hostile client could exhaust slots by repeatedly issuing
         * Start + wrong-key Complete. The sequence is invalidated either
         * way; force the caller to issue a fresh Start. */
        FwFreeSignSeq(seq);
    }

    FWTPM_FREE_VAR(sigOut);
    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
/* --- TPM2_VerifySequenceComplete (CC 0x01A3) --- */
static TPM_RC FwCmd_VerifySequenceComplete(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 sequenceHandle, keyHandle;
    FWTPM_SignSeq* seq = NULL;
    FWTPM_Object* keyObj = NULL;
    TPM2B_NAME keyId;
    UINT16 sigAlg = 0, sigHashAlg = 0, wireSize = 0;
    FWTPM_DECLARE_BUF(sigBuf, MAX_MLDSA_SIG_SIZE);
    byte ticketHmac[TPM_MAX_DIGEST_SIZE];
    int sigSz = 0;
    int paramSzPos;
    UINT32 ticketHier = 0;
    int ticketHmacSz = 0;
    int sigStartPos = 0;
    TPMT_SIGNATURE classicalSig;
    FWTPM_ALLOC_BUF(sigBuf, MAX_MLDSA_SIG_SIZE);
    XMEMSET(&classicalSig, 0, sizeof(classicalSig));
    XMEMSET(ticketHmac, 0, sizeof(ticketHmac));

    if (cmdSize < TPM2_HEADER_SIZE + 8) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Part 3 Sec.20.3.2 Table 118: Auth Index 1, Auth Role USER on
     * @sequenceHandle — the command tag MUST be TPM_ST_SESSIONS.
     * NO_SESSIONS bypasses the mandatory sequence-handle auth. */
    if (rc == 0 && cmdTag != TPM_ST_SESSIONS) {
        rc = TPM_RC_AUTH_MISSING;
    }

    if (rc == 0) {
        sequenceHandle = FwGetU32(cmd);
        keyHandle = FwGetU32(cmd);
        seq = FwFindSignSeq(ctx, sequenceHandle);
        /* NULL out seq for a peer's sign-sequence so cleanup
         * doesn't free their slot. */
        if (seq != NULL && !seq->isVerifySeq) {
            seq = NULL;
            rc = TPM_RC_HANDLE;
        }
        else if (seq == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    if (rc == 0 && keyHandle != seq->keyHandle) {
        rc = TPM_RC_SIGN_CONTEXT_KEY;
    }
    if (rc == 0) {
        keyObj = FwFindObject(ctx, keyHandle);
        if (keyObj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }
    /* CWE-367: detect Flush + reload of a different key into the same
     * transient slot between Start and Complete by binding to keyName. */
    if (rc == 0) {
        rc = FwSignSeqKeyId(keyObj, &keyId);
    }
    if (rc == 0 && (keyObj->hierarchy != seq->ticketHierarchy ||
            keyId.size != seq->keyName.size ||
            XMEMCMP(keyId.name, seq->keyName.name, keyId.size) != 0)) {
        rc = TPM_RC_SIGN_CONTEXT_KEY;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse signature (TPMT_SIGNATURE). Save position so the classical
     * arm can reparse via TPM2_Packet_ParseSignature for FwVerifySignatureCore.
     * Pure ML-DSA: sigAlg + TPM2B. Hash-ML-DSA: sigAlg + hashAlg + TPM2B. */
    if (rc == 0) {
        sigStartPos = cmd->pos;
        sigAlg = FwGetU16(cmd);
        if (sigAlg == TPM_ALG_MLDSA) {
            if (keyObj->pub.type != TPM_ALG_MLDSA) {
                rc = TPM_RC_SCHEME;
            }
        }
        else if (sigAlg == TPM_ALG_HASH_MLDSA) {
            if (keyObj->pub.type != TPM_ALG_HASH_MLDSA) {
                rc = TPM_RC_SCHEME;
            }
        }
        else if (sigAlg == TPM_ALG_RSASSA || sigAlg == TPM_ALG_RSAPSS) {
            if (keyObj->pub.type != TPM_ALG_RSA) {
                rc = TPM_RC_SCHEME;
            }
        }
        else if (FwIsEccSigAlg(sigAlg)) {
            if (keyObj->pub.type != TPM_ALG_ECC) {
                rc = TPM_RC_SCHEME;
            }
        }
        else if (sigAlg == TPM_ALG_HMAC) {
            if (keyObj->pub.type != TPM_ALG_KEYEDHASH) {
                rc = TPM_RC_SCHEME;
            }
        }
        else {
            rc = TPM_RC_SCHEME;
        }
    }
    if (rc == 0 && sigAlg == TPM_ALG_HASH_MLDSA) {
        sigHashAlg = FwGetU16(cmd);
        if (sigHashAlg != seq->hashAlg) {
            rc = TPM_RC_SCHEME;
        }
    }
    if (rc == 0 && sigAlg == TPM_ALG_HMAC) {
        /* TPMU_SIGNATURE.hmac is TPMT_HA per Part 2 Sec.10.2.2 Table 88:
         * hashAlg | digest with digest length implied by hashAlg. There
         * is no UINT16 size prefix on the wire. */
        UINT16 hmacHash = 0;
        int hmacDigestSz;
        if (cmd->pos + 2 > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            hmacHash = FwGetU16(cmd);
            if (hmacHash != seq->hashAlg) {
                rc = TPM_RC_SCHEME;
            }
        }
        if (rc == 0) {
            hmacDigestSz = TPM2_GetHashDigestSize(seq->hashAlg);
            if (hmacDigestSz <= 0 ||
                    hmacDigestSz > (int)TPM_MAX_DIGEST_SIZE) {
                rc = TPM_RC_HASH;
            }
            else if (cmd->pos + hmacDigestSz > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            else {
                wireSize = (UINT16)hmacDigestSz;
            }
        }
    }
    if (rc == 0 && (sigAlg == TPM_ALG_MLDSA || sigAlg == TPM_ALG_HASH_MLDSA)) {
        wireSize = FwGetU16(cmd);
        if (wireSize > (UINT16)MAX_MLDSA_SIG_SIZE) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + wireSize > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0 && (sigAlg == TPM_ALG_MLDSA ||
            sigAlg == TPM_ALG_HASH_MLDSA || sigAlg == TPM_ALG_HMAC) &&
            cmd->pos + wireSize != cmdSize) {
        rc = TPM_RC_SIZE;
    }
    if (rc == 0) {
        if (sigAlg == TPM_ALG_MLDSA) {
            byte mu[MLDSA_MU_SZ];
            enum wc_HashType wcHash = WC_HASH_TYPE_SHAKE256;

            XMEMSET(mu, 0, sizeof(mu));
            sigSz = wireSize;
            TPM2_Packet_ParseBytes(cmd, sigBuf, sigSz);
            if (!seq->hashCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else {
                if (wc_HashFinal(&seq->hashCtx, wcHash, mu) != 0) {
                    rc = TPM_RC_FAILURE;
                }
                wc_HashFree(&seq->hashCtx, wcHash);
                seq->hashCtxInit = 0;
            }
            if (rc == 0) {
                rc = FwVerifyMldsaMu(
                    keyObj->pub.parameters.mldsaDetail.parameterSet,
                    &keyObj->pub.unique.mldsa, mu, sizeof(mu),
                    sigBuf, sigSz);
            }
            TPM2_ForceZero(mu, sizeof(mu));
        }
        else if (sigAlg == TPM_ALG_HASH_MLDSA) {
            /* Finalize the accumulated hash, then verify. */
            byte digestOut[TPM_MAX_DIGEST_SIZE];
            int digestSz;
            enum wc_HashType wcHash = FwGetWcHashType(seq->hashAlg);

            sigSz = wireSize;
            TPM2_Packet_ParseBytes(cmd, sigBuf, sigSz);

            if (!seq->hashCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else {
                rc = wc_HashFinal(&seq->hashCtx, wcHash, digestOut);
                if (rc != 0) {
                    rc = TPM_RC_FAILURE;
                }
                wc_HashFree(&seq->hashCtx, wcHash);
                seq->hashCtxInit = 0;
            }
            if (rc == 0) {
                digestSz = TPM2_GetHashDigestSize(seq->hashAlg);
                rc = FwVerifyMldsaHash(
                    keyObj->pub.parameters.hash_mldsaDetail.parameterSet,
                    &keyObj->pub.unique.mldsa,
                    seq->context.buffer, seq->context.size,
                    seq->hashAlg, digestOut, digestSz, sigBuf, sigSz);
            }
            TPM2_ForceZero(digestOut, sizeof(digestOut));
        }
        else if (sigAlg == TPM_ALG_HMAC) {
            /* HMAC verify: finalize accumulated HMAC, constant-time
             * compare with wire digest. */
            byte hmacOut[TPM_MAX_DIGEST_SIZE];
            int digestSz = TPM2_GetHashDigestSize(seq->hashAlg);

            sigSz = wireSize;
            TPM2_Packet_ParseBytes(cmd, sigBuf, sigSz);

            if (!seq->hmacCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else {
                if (WOLFTPM_HMAC_FINAL(&seq->hmacCtx, hmacOut) != 0) {
                    rc = TPM_RC_FAILURE;
                }
            }
            if (rc == 0) {
                if (digestSz <= 0 || sigSz != digestSz ||
                        TPM2_ConstantCompare(hmacOut, sigBuf,
                            (word32)digestSz) != 0) {
                    rc = TPM_RC_SIGNATURE;
                }
            }
            TPM2_ForceZero(hmacOut, sizeof(hmacOut));
        }
        else {
            /* Classical RSA/ECC: rewind, reparse full TPMT_SIGNATURE,
             * enforce wire scheme/hash matches the key's configured scheme
             * (Part 3 Sec.20.3.1), finalize hash, verify. */
            byte digestOut[TPM_MAX_DIGEST_SIZE];
            int digestSz;
            enum wc_HashType wcHash = FwGetWcHashType(seq->hashAlg);
            UINT16 keyScheme = (keyObj->pub.type == TPM_ALG_RSA)
                ? keyObj->pub.parameters.rsaDetail.scheme.scheme
                : keyObj->pub.parameters.eccDetail.scheme.scheme;
            UINT16 keyHashAlg = (keyObj->pub.type == TPM_ALG_RSA)
                ? keyObj->pub.parameters.rsaDetail.scheme.details
                      .anySig.hashAlg
                : keyObj->pub.parameters.eccDetail.scheme.details
                      .any.hashAlg;

            cmd->pos = sigStartPos;
            TPM2_Packet_ParseSignature(cmd, &classicalSig);
            rc = FwCmdEnd(cmd);

            if (rc == 0 && (keyScheme == TPM_ALG_NULL ||
                    keyHashAlg == TPM_ALG_NULL ||
                    keyScheme != classicalSig.sigAlg ||
                    keyHashAlg != classicalSig.signature.any.hashAlg)) {
                rc = TPM_RC_SCHEME;
            }

            if (rc == 0 && !seq->hashCtxInit) {
                rc = TPM_RC_FAILURE;
            }
            else if (rc == 0) {
                rc = wc_HashFinal(&seq->hashCtx, wcHash, digestOut);
                if (rc != 0) rc = TPM_RC_FAILURE;
                wc_HashFree(&seq->hashCtx, wcHash);
                seq->hashCtxInit = 0;
            }
            if (rc == 0) {
                digestSz = TPM2_GetHashDigestSize(seq->hashAlg);
                rc = FwVerifySignatureCore(keyObj, digestOut, digestSz,
                    &classicalSig);
            }
            TPM2_ForceZero(digestOut, sizeof(digestOut));
        }
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* TPMT_TK_VERIFIED with tag = TPM_ST_MESSAGE_VERIFIED. Per Part 2
         * Sec.10.6.5 Table 112 the ticket hierarchy is the hierarchy of
         * keyName, and Eq (5) requires the HMAC use that hierarchy's
         * proofValue. Pull the value captured at object load/create time. */
        ticketHier = seq->ticketHierarchy;
        if (keyObj->pub.nameAlg == TPM_ALG_NULL) {
            ticketHier = TPM_RH_NULL;
        }

        if (keyObj->name.size == 0) {
            FwComputeObjectName(keyObj);
        }

        /* Per Part 3 Sec.20.3.1 + Part 2 Sec.10.6.5 Table 111: every
         * successful TPM2_VerifySequenceComplete response SHALL carry
         * tag = TPM_ST_MESSAGE_VERIFIED regardless of signing scheme,
         * with TPMU_TK_VERIFIED_META = TPMS_EMPTY (no wire bytes).
         * Digest-verification tickets live on TPM2_VerifyDigestSignature,
         * not here. SequenceUpdate has already streamed the raw message into
         * ticketHmacCtx; append keyName to complete Eq (5). */
        if (ticketHier == TPM_RH_NULL) {
            TPM2_Packet_AppendU16(rsp, TPM_ST_MESSAGE_VERIFIED);
            TPM2_Packet_AppendU32(rsp, TPM_RH_NULL);
            TPM2_Packet_AppendU16(rsp, 0);
        }
        else if (!seq->ticketHmacCtxInit) {
            rc = TPM_RC_FAILURE;
        }
        else {
            if (wc_HmacUpdate(&seq->ticketHmacCtx,
                    keyObj->name.name, keyObj->name.size) != 0 ||
                    wc_HmacFinal(&seq->ticketHmacCtx, ticketHmac) != 0) {
                rc = TPM_RC_FAILURE;
            }
            if (rc == 0) {
                ticketHmacSz = TPM2_GetHashDigestSize(
                    CONTEXT_INTEGRITY_HASH_ALG);
                TPM2_Packet_AppendU16(rsp, TPM_ST_MESSAGE_VERIFIED);
                TPM2_Packet_AppendU32(rsp, ticketHier);
                TPM2_Packet_AppendU16(rsp, (UINT16)ticketHmacSz);
                TPM2_Packet_AppendBytes(rsp, ticketHmac, ticketHmacSz);
            }
        }

        FwRspParamsEnd(rsp, paramSzPos);
    }

    /* Free slot on every Complete failure once seq has been resolved
     * (the pointer-NULL guard alone is sufficient -- TPM_RC_HANDLE for a
     * bad keyHandle also needs to release the slot). Mirrors
     * FwCmd_SignSequenceComplete. */
    if (seq != NULL) {
        FwFreeSignSeq(seq);
    }

    TPM2_ForceZero(ticketHmac, sizeof(ticketHmac));
    FWTPM_FREE_BUF(sigBuf);
    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

#ifdef WOLFTPM_MLDSA_SIGN
/* --- TPM2_SignDigest (CC 0x01A6) --- */
static TPM_RC FwCmd_SignDigest(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    FWTPM_DECLARE_VAR(sigCtx, TPM2B_SIGNATURE_CTX);
    FWTPM_DECLARE_VAR(digest, TPM2B_DIGEST);
    FWTPM_DECLARE_VAR(sigOut, TPM2B_MLDSA_SIGNATURE);
    UINT16 validationTag;
    UINT32 validationHier;
    UINT16 validationDigestSz;
    byte validationDigest[TPM_MAX_DIGEST_SIZE];
    int paramSzPos;

    FWTPM_CALLOC_VAR(sigCtx, TPM2B_SIGNATURE_CTX);
    FWTPM_CALLOC_VAR(digest, TPM2B_DIGEST);
    FWTPM_CALLOC_VAR(sigOut, TPM2B_MLDSA_SIGNATURE);

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    /* Part 3 Sec.20.7 Table 126: Auth Index 1, Auth Role USER — the command
     * tag MUST be TPM_ST_SESSIONS. NO_SESSIONS bypasses keyHandle auth. */
    if (rc == 0 && cmdTag != TPM_ST_SESSIONS) {
        rc = TPM_RC_AUTH_MISSING;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }

    /* Part 3 Sec.20.7.1: SignDigest requires a signing key (TPM_RC_KEY
     * otherwise). Mirrors FwCmd_VerifyDigestSignature / SignSequenceStart. */
    if (rc == 0 && !(obj->pub.objectAttributes & TPMA_OBJECT_sign)) {
        rc = TPM_RC_KEY;
    }
    /* Reject a public-only ML-DSA object: its all-zero seed derives a
     * universally reproducible key. */
    if (rc == 0 && (obj->pub.type == TPM_ALG_MLDSA ||
            obj->pub.type == TPM_ALG_HASH_MLDSA) &&
            obj->privKeySize != MAX_MLDSA_PRIV_SEED_SIZE) {
        rc = TPM_RC_KEY;
    }

    /* Part 3 Sec.20.7.1: x509sign restricts the key to X.509-cert signing
     * and is rejected outright here with TPM_RC_ATTRIBUTES. Restricted
     * keys are handled below after the ticket is parsed — they require
     * a valid TPMT_TK_HASHCHECK, not blanket rejection. */
    if (rc == 0 && (obj->pub.objectAttributes & TPMA_OBJECT_x509sign)) {
        rc = TPM_RC_ATTRIBUTES;
    }

    /* Skip auth area */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    /* Parse context (TPM2B_SIGNATURE_CTX) */
    if (rc == 0) {
        sigCtx->size = FwGetU16(cmd);
        if (sigCtx->size > sizeof(sigCtx->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + sigCtx->size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else {
            rc = FwParamRead(cmd, TPM_RC_1);
        }
        if (rc == 0) {
            rc = FwValidateSignatureContext(obj, sigCtx->size);
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, sigCtx->buffer, sigCtx->size);
        rc = FwParamRead(cmd, TPM_RC_1);
    }
    if (rc == 0) {
        /* Parse digest (TPM2B_DIGEST) */
        digest->size = FwGetU16(cmd);
        if (digest->size > sizeof(digest->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + digest->size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else {
            rc = FwParamRead(cmd, TPM_RC_2);
        }
        /* Part 3 Sec.20.7.1: digest size MUST match the key's hashAlg digest
         * size for Hash-ML-DSA. Reject mismatches with TPM_RC_SIZE before
         * any crypto. */
        if (rc == 0 && obj->pub.type == TPM_ALG_HASH_MLDSA) {
            UINT16 expectedDigestSz = (UINT16)TPM2_GetHashDigestSize(
                obj->pub.parameters.hash_mldsaDetail.hashAlg);
            if (digest->size != expectedDigestSz) {
                rc = TPM_RC_SIZE;
            }
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, digest->buffer, digest->size);
        rc = FwParamRead(cmd, TPM_RC_2);
    }
    if (rc == 0) {
        /* Parse validation (TPMT_TK_HASHCHECK). A restricted key needs a
         * ticket, and any non-empty ticket is verified below per Part 3
         * Sec.20.7.1. */
        validationTag = FwGetU16(cmd);
        validationHier = FwGetU32(cmd);
        validationDigestSz = FwGetU16(cmd);
        rc = FwParamRead(cmd, TPM_RC_3);
        if (rc == 0 && validationDigestSz > (UINT16)sizeof(validationDigest)) {
            rc = TPM_RC_SIZE;
        }
        else if (rc == 0 && cmd->pos + validationDigestSz > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        if (rc == 0) {
            TPM2_Packet_ParseBytes(cmd, validationDigest, validationDigestSz);
        }
    }
    if (rc == 0) {
        rc = FwParamLast(cmd, TPM_RC_3);
    }

    /* Part 2 Sec.10.6.4: TPMT_TK_HASHCHECK MUST carry tag = TPM_ST_HASHCHECK
     * regardless of restricted/unrestricted key status. Reject malformed
     * tags universally with TPM_RC_TAG so the wire format is enforced even
     * when the ticket is empty. */
    if (rc == 0 && validationTag != TPM_ST_HASHCHECK) {
        rc = TPM_RC_TAG;
    }

    /* Part 3 Sec.20.7.1: a restricted signing key requires a valid
     * TPMT_TK_HASHCHECK proving the digest was produced by a TPM-internal
     * hash op over a message that did not begin with TPM_GENERATED_VALUE.
     * Verify the ticket HMAC = HMAC(proof(ticket.hierarchy),
     * TPM_ST_HASHCHECK || digest) per Part 2 Sec.10.6.5 Eq (5). NULL ticket
     * (hierarchy=RH_NULL or empty hmac) is insufficient. A ticket given for
     * any other key is verified as well. */
    if (rc == 0 && ((obj->pub.objectAttributes & TPMA_OBJECT_restricted) ||
            validationDigestSz != 0)) {
        if (validationHier == TPM_RH_NULL || validationDigestSz == 0) {
            rc = TPM_RC_TICKET;
        }
        else {
            byte expectedHmac[TPM_MAX_DIGEST_SIZE];
            int expectedHmacSz = 0;
            /* the ticket is computed with the hash of the signing scheme */
            TPMI_ALG_HASH ticketHashAlg = obj->pub.nameAlg;
            if (obj->pub.type == TPM_ALG_HASH_MLDSA) {
                ticketHashAlg = obj->pub.parameters.hash_mldsaDetail.hashAlg;
            }
            else if (obj->pub.type == TPM_ALG_RSA) {
                ticketHashAlg =
                    obj->pub.parameters.rsaDetail.scheme.details.anySig.hashAlg;
            }
            else if (obj->pub.type == TPM_ALG_ECC) {
                ticketHashAlg =
                    obj->pub.parameters.eccDetail.scheme.details.any.hashAlg;
            }

            /* No ticket is valid for an unknown hierarchy, or for a key whose
             * scheme has no hash */
            if (FwGetHierarchySeed(ctx, validationHier) == NULL ||
                    TPM2_GetHashDigestSize(ticketHashAlg) <= 0) {
                rc = TPM_RC_TICKET;
            }
            if (rc == 0) {
                rc = FwComputeTicketHmac(ctx, validationHier, ticketHashAlg,
                    TPM_ST_HASHCHECK,
                    digest->buffer, digest->size,
                    NULL, 0,
                    expectedHmac, &expectedHmacSz);
            }
            /* Constant-time compare to avoid the timing channel that
             * XMEMCMP introduces. Match FwCmd_PolicyAuthorize/Sign/etc. */
            if (rc == 0) {
                int diff = (validationDigestSz != (UINT16)expectedHmacSz);
                diff |= TPM2_ConstantCompare(expectedHmac, validationDigest,
                            expectedHmacSz);
                if (diff != 0) {
                    rc = TPM_RC_TICKET;
                }
            }
            TPM2_ForceZero(expectedHmac, sizeof(expectedHmac));
        }
    }

    if (rc == 0) {
        if (obj->pub.type == TPM_ALG_MLDSA) {
            /* Pure ML-DSA + allowExternalMu: treat digest as 64-byte mu.
             * wolfCrypt does not currently expose a mu-direct sign API;
             * defer with TPM_RC_SCHEME. If the key's allowExternalMu is NO,
             * return TPM_RC_ATTRIBUTES (the key attribute prohibits this
             * use). TPM_RC_EXT_MU per Part 2 Sec.12.2.3.6 is reserved for the
             * TPM-wide capability case (object creation / TestParms). */
            if (obj->pub.parameters.mldsaDetail.allowExternalMu != YES) {
                rc = TPM_RC_ATTRIBUTES;
            }
            else {
                rc = TPM_RC_SCHEME;
            }
        }
        else if (obj->pub.type == TPM_ALG_HASH_MLDSA) {
            rc = FwSignMldsaHash(&ctx->rng,
                obj->pub.parameters.hash_mldsaDetail.parameterSet,
                obj->privKey,
                sigCtx->buffer, sigCtx->size,
                obj->pub.parameters.hash_mldsaDetail.hashAlg,
                digest->buffer, digest->size,
                sigOut);
        }
        /* Classical schemes (RSASSA/RSAPSS/ECDSA) are handled below by
         * delegating to FwSignDigestAndAppend, which both signs and writes
         * the alg-specific TPMT_SIGNATURE wire format. */
        else if (obj->pub.type != TPM_ALG_RSA &&
                 obj->pub.type != TPM_ALG_ECC) {
            rc = TPM_RC_SCHEME;
        }
    }

    if (rc == 0) {
        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        if (obj->pub.type == TPM_ALG_HASH_MLDSA) {
            /* signature: sigAlg + hash + TPM2B (Hash-ML-DSA shape) */
            TPM2_Packet_AppendU16(rsp, TPM_ALG_HASH_MLDSA);
            TPM2_Packet_AppendU16(rsp,
                obj->pub.parameters.hash_mldsaDetail.hashAlg);
            TPM2_Packet_AppendU16(rsp, sigOut->size);
            TPM2_Packet_AppendBytes(rsp, sigOut->buffer, sigOut->size);
        }
        else {
            /* Classical RSA/ECC: per Part 3 Sec.20.7.1, the key's
             * configured scheme MUST be set (TPM_RC_SCHEME if NULL). Read
             * directly from publicArea — no synthesis here. */
            UINT16 sigScheme = (obj->pub.type == TPM_ALG_RSA)
                ? obj->pub.parameters.rsaDetail.scheme.scheme
                : obj->pub.parameters.eccDetail.scheme.scheme;
            UINT16 sigHashAlg = (obj->pub.type == TPM_ALG_RSA)
                ? obj->pub.parameters.rsaDetail.scheme.details.anySig.hashAlg
                : obj->pub.parameters.eccDetail.scheme.details.any.hashAlg;
            if (sigScheme == TPM_ALG_NULL || sigHashAlg == TPM_ALG_NULL) {
                rc = TPM_RC_SCHEME;
            }
            else if (digest->size !=
                    (UINT16)TPM2_GetHashDigestSize(sigHashAlg)) {
                /* Part 3 Sec.20.7.1: digest size MUST match the hashAlg
                 * digest size for ALL signing schemes. */
                rc = TPM_RC_SIZE;
            }
            else {
                rc = FwSignDigestAndAppend(ctx, obj, sigScheme, sigHashAlg,
                    (sigScheme == TPM_ALG_ECDAA) ?
                        FwLoadU16BE(sigCtx->buffer) : 0,
                    digest->buffer, digest->size, rsp);
            }
        }

        if (rc == 0) {
            FwRspParamsEnd(rsp, paramSzPos);
        }
    }

    FWTPM_FREE_VAR(sigCtx);
    FWTPM_FREE_VAR(digest);
    FWTPM_FREE_VAR(sigOut);
    return rc;
}
#endif /* WOLFTPM_MLDSA_SIGN */

#ifdef WOLFTPM_MLDSA_VERIFY
/* --- TPM2_VerifyDigestSignature (CC 0x01A5) --- */
static TPM_RC FwCmd_VerifyDigestSignature(FWTPM_CTX* ctx, TPM2_Packet* cmd,
    int cmdSize, TPM2_Packet* rsp, UINT16 cmdTag)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    UINT32 keyHandle;
    FWTPM_Object* obj = NULL;
    FWTPM_DECLARE_VAR(sigCtx, TPM2B_SIGNATURE_CTX);
    FWTPM_DECLARE_VAR(digest, TPM2B_DIGEST);
    FWTPM_DECLARE_BUF(sigBuf, MAX_MLDSA_SIG_SIZE);
    UINT16 sigAlg = 0, sigHashAlg = 0, wireSize = 0;
    int sigSz = 0;
    int paramSzPos;
    int sigStartPos = 0;
    TPMT_SIGNATURE classicalSig;

    FWTPM_CALLOC_VAR(sigCtx, TPM2B_SIGNATURE_CTX);
    FWTPM_CALLOC_VAR(digest, TPM2B_DIGEST);
    FWTPM_ALLOC_BUF(sigBuf, MAX_MLDSA_SIG_SIZE);
    XMEMSET(&classicalSig, 0, sizeof(classicalSig));

    if (cmdSize < TPM2_HEADER_SIZE + 4) {
        rc = TPM_RC_COMMAND_SIZE;
    }

    if (rc == 0) {
        keyHandle = FwGetU32(cmd);
        obj = FwFindObject(ctx, keyHandle);
        if (obj == NULL) {
            rc = TPM_RC_HANDLE;
        }
    }

    /* Part 3 Sec.20.4.1: keyHandle must reference a signing key. Reject keys
     * with TPMA_OBJECT_sign CLEAR (TPM_RC_KEY) before any scheme check —
     * scheme errors are TPM_RC_SCHEME, "not a signing key" is TPM_RC_KEY. */
    if (rc == 0 && !(obj->pub.objectAttributes & TPMA_OBJECT_sign)) {
        rc = TPM_RC_KEY;
    }

    /* Skip auth area (no mandatory auth — Part 3 Sec.20.4 Auth Index: None) */
    if (rc == 0) {
        rc = FwSkipAuthArea(cmd, cmdSize, cmdTag);
    }

    if (rc == 0) {
        sigCtx->size = FwGetU16(cmd);
        if (sigCtx->size > sizeof(sigCtx->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + sigCtx->size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
        else {
            rc = FwValidateSignatureContext(obj, sigCtx->size);
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, sigCtx->buffer, sigCtx->size);
        digest->size = FwGetU16(cmd);
        if (digest->size > sizeof(digest->buffer)) {
            rc = TPM_RC_SIZE;
        }
        else if (cmd->pos + digest->size > cmdSize) {
            rc = TPM_RC_COMMAND_SIZE;
        }
    }
    if (rc == 0) {
        TPM2_Packet_ParseBytes(cmd, digest->buffer, digest->size);

        /* Save position so the classical arm can reparse the full
         * TPMT_SIGNATURE via TPM2_Packet_ParseSignature for
         * FwVerifySignatureCore. */
        sigStartPos = cmd->pos;
        sigAlg = FwGetU16(cmd);
        if (sigAlg == TPM_ALG_MLDSA) {
            /* Pure ML-DSA with ext-mu — deferred until wolfCrypt exposes a
             * mu-direct verify API. If the key's allowExternalMu is NO,
             * return TPM_RC_ATTRIBUTES (the key attribute prohibits this
             * use); TPM_RC_EXT_MU per Part 2 Sec.12.2.3.6 is reserved for the
             * TPM-wide capability case (object creation / TestParms). */
            if (obj->pub.type != TPM_ALG_MLDSA) {
                rc = TPM_RC_SCHEME;
            }
            else if (obj->pub.parameters.mldsaDetail.allowExternalMu != YES) {
                rc = TPM_RC_ATTRIBUTES;
            }
            else {
                rc = TPM_RC_SCHEME; /* wolfCrypt ext-mu pending */
            }
        }
        else if (sigAlg == TPM_ALG_HASH_MLDSA) {
            sigHashAlg = FwGetU16(cmd);
            wireSize = FwGetU16(cmd);
            if (wireSize > (UINT16)MAX_MLDSA_SIG_SIZE) {
                rc = TPM_RC_SIZE;
            }
            else if (cmd->pos + wireSize > cmdSize) {
                rc = TPM_RC_COMMAND_SIZE;
            }
            else {
                sigSz = wireSize;
                TPM2_Packet_ParseBytes(cmd, sigBuf, sigSz);
            }
            /* Part 3 Sec.20.4.1: signature scheme (including hash/XOF
             * algorithm) MUST match the key's configured scheme. */
            if (rc == 0 && obj->pub.type == TPM_ALG_HASH_MLDSA &&
                sigHashAlg != obj->pub.parameters.hash_mldsaDetail.hashAlg) {
                rc = TPM_RC_SCHEME;
            }
            /* Part 3 Sec.20.4.1: digest size MUST match the key's hashAlg
             * digest size. */
            if (rc == 0 && obj->pub.type == TPM_ALG_HASH_MLDSA) {
                UINT16 expectedDigestSz = (UINT16)TPM2_GetHashDigestSize(
                    obj->pub.parameters.hash_mldsaDetail.hashAlg);
                if (digest->size != expectedDigestSz) {
                    rc = TPM_RC_SIZE;
                }
            }
        }
        else if (sigAlg == TPM_ALG_RSASSA || sigAlg == TPM_ALG_RSAPSS ||
                 FwIsEccSigAlg(sigAlg)) {
            /* Classical schemes: rewind to sigStartPos and reparse the
             * full TPMT_SIGNATURE via the standard helper. */
            cmd->pos = sigStartPos;
            TPM2_Packet_ParseSignature(cmd, &classicalSig);
            sigHashAlg = classicalSig.signature.any.hashAlg;
        }
        else {
            rc = TPM_RC_SCHEME;
        }
    }

    if (rc == 0 && sigAlg == TPM_ALG_HASH_MLDSA) {
        if (obj->pub.type != TPM_ALG_HASH_MLDSA) {
            rc = TPM_RC_SCHEME;
        }
        else {
            /* Pass the key's authoritative hashAlg (not the wire sigHashAlg
             * which we've already validated matches above) into the verify
             * primitive — defense in depth against a future change that
             * removes the equality check. */
            rc = FwVerifyMldsaHash(
                obj->pub.parameters.hash_mldsaDetail.parameterSet,
                &obj->pub.unique.mldsa,
                sigCtx->buffer, sigCtx->size,
                obj->pub.parameters.hash_mldsaDetail.hashAlg,
                digest->buffer, digest->size,
                sigBuf, sigSz);
        }
    }
    if (rc == 0 && (sigAlg == TPM_ALG_RSASSA || sigAlg == TPM_ALG_RSAPSS ||
                    FwIsEccSigAlg(sigAlg))) {
        /* Part 3 Sec.20.4.1: classical signature scheme AND hash MUST
         * match the key's configured scheme. Reject mismatches with
         * TPM_RC_SCHEME. */
        UINT16 keyScheme = (obj->pub.type == TPM_ALG_RSA)
            ? obj->pub.parameters.rsaDetail.scheme.scheme
            : obj->pub.parameters.eccDetail.scheme.scheme;
        UINT16 keyHashAlg = (obj->pub.type == TPM_ALG_RSA)
            ? obj->pub.parameters.rsaDetail.scheme.details.anySig.hashAlg
            : obj->pub.parameters.eccDetail.scheme.details.any.hashAlg;
        if (keyScheme == TPM_ALG_NULL || keyHashAlg == TPM_ALG_NULL ||
                keyScheme != classicalSig.sigAlg ||
                keyHashAlg != classicalSig.signature.any.hashAlg) {
            rc = TPM_RC_SCHEME;
        }
        else if (digest->size !=
                (UINT16)TPM2_GetHashDigestSize(keyHashAlg)) {
            /* Part 3 Sec.20.4.1: digest size MUST match the hashAlg
             * digest size for ALL signing schemes. */
            rc = TPM_RC_SIZE;
        }
        else {
            rc = FwVerifySignatureCore(obj, digest->buffer, digest->size,
                &classicalSig);
        }
    }

    if (rc == 0) {
        UINT32 ticketHier = obj->hierarchy;
        byte ticketData[TPM_MAX_DIGEST_SIZE + sizeof(TPM2B_NAME)];
        int ticketDataSz = 0;
        byte metaBytes[2];
        /* Bind the wire signature's hashAlg into ticket metadata. For
         * Hash-ML-DSA this equals the key's hash_mldsaDetail.hashAlg
         * (validated above). For classical schemes it's the parsed
         * sig.signature.any.hashAlg. */
        TPMI_ALG_HASH keyHashAlg = sigHashAlg;

        paramSzPos = FwRspParamsBegin(rsp, cmdTag);

        /* TPMT_TK_VERIFIED with tag = TPM_ST_DIGEST_VERIFIED. Per Part 2
         * Sec.10.6.5 Table 112 the ticket hierarchy is the hierarchy of
         * keyName; Eq (5) HMAC binds (tag || digest || keyName ||
         * metadata) under that hierarchy's proofValue, where metadata
         * for DIGEST_VERIFIED is the 2-byte sigHashAlg
         * (TPMU_TK_VERIFIED_META). */
        if (obj->pub.nameAlg == TPM_ALG_NULL) {
            ticketHier = TPM_RH_NULL;
        }
        if (obj->name.size == 0) {
            FwComputeObjectName(obj);
        }
        XMEMCPY(ticketData, digest->buffer, digest->size);
        ticketDataSz = digest->size;
        if (ticketDataSz + obj->name.size <= (int)sizeof(ticketData)) {
            XMEMCPY(ticketData + ticketDataSz,
                obj->name.name, obj->name.size);
            ticketDataSz += obj->name.size;
        }
        else {
            /* Hard-fail rather than silently emit a ticket missing the
             * keyName binding (matches FwCmd_VerifySequenceComplete). */
            rc = TPM_RC_FAILURE;
        }
        /* Bind the key's authoritative hashAlg into the ticket metadata
         * (already enforced equal to wire sigHashAlg above; using the key
         * field is defense-in-depth against any future reordering that
         * drops the equality check). */
        metaBytes[0] = (byte)(keyHashAlg >> 8);
        metaBytes[1] = (byte)(keyHashAlg);

        if (rc == 0) {
            rc = FwAppendTicket(ctx, rsp,
                TPM_ST_DIGEST_VERIFIED,
                ticketHier,
                CONTEXT_INTEGRITY_HASH_ALG,
                ticketData, ticketDataSz,
                metaBytes, 2);
        }

        FwRspParamsEnd(rsp, paramSzPos);
    }

    FWTPM_FREE_VAR(sigCtx);
    FWTPM_FREE_VAR(digest);
    FWTPM_FREE_BUF(sigBuf);
    return rc;
}
#endif /* WOLFTPM_MLDSA_VERIFY */

/* ================================================================== */
/* Command Dispatch Table                                              */
/* ================================================================== */

typedef TPM_RC (*FwCmdHandler)(FWTPM_CTX* ctx, TPM2_Packet* cmd, int cmdSize,
    TPM2_Packet* rsp, UINT16 cmdTag);

/* Command dispatch table entry with metadata for auth area parsing */
typedef struct {
    FwCmdHandler handler;
    unsigned int cc : 16;           /* Command index, see FwCmdEntryCc */
    unsigned int vendor : 1;        /* Command code has CC_VEND */
    unsigned int inHandleCnt : 2;   /* Input handles after header */
    unsigned int authHandleCnt : 2; /* Handles requiring authorization */
    unsigned int outHandleCnt : 1;  /* Output handles in response */
    unsigned int encDecFlags : 10;
                            /* Bit 0: first cmd param is TPM2B (can decrypt) */
                            /* Bit 1: first rsp param is TPM2B (can encrypt) */
                            /* Bit 2: first auth handle has DUP role */
                            /* Bit 3: command flushes its handle (TPMA_CC.F) */
                            /* Bit 4: first auth handle has ADMIN role */
                            /* Bit 5: command may update NV (TPMA_CC.nv) */
                            /* Bit 6: command is extensive (TPMA_CC.extensive) */
                            /* Bit 7: command requires TPM_ST_NO_SESSIONS */
                            /* Bit 8: not permitted in Read-Only mode */
} FWTPM_CMD_ENTRY;

#ifndef FWTPM_NO_PARAM_ENC
#define FW_CMD_FLAG_ENC  0x01   /* First command param can be encrypted */
#define FW_CMD_FLAG_DEC  0x02   /* First response param can be encrypted */
#else
#define FW_CMD_FLAG_ENC  0      /* Param encryption disabled */
#define FW_CMD_FLAG_DEC  0      /* Param encryption disabled */
#endif
/* DUP role (TPM 2.0 Part 3): the first auth handle may only be authorized by
 * a policy session, never a password or HMAC session. */
#define FW_CMD_FLAG_AUTH_DUP  0x04

/* Part 3 command-description modifier reported through TPMA_CC. {F}: the
 * object or sequence named by the command's handle is flushed on success. */
#define FW_CMD_MOD_FLUSHED  0x08

/* ADMIN role (TPM 2.0 Part 3): when an object has adminWithPolicy set, or
 * an NV index is authorized in its ADMIN role, policy authorization with a
 * matching PolicyCommandCode is required. */
#define FW_CMD_FLAG_AUTH_ADMIN  0x10

#define FW_CMD_MOD_NV           0x20
#define FW_CMD_MOD_EXTENSIVE    0x40
#define FW_CMD_FLAG_NO_SESSIONS 0x80

/* Not permitted while readOnly is SET (TPM 2.0 Part 3 Table 190). This is
 * deliberately not derived from FW_CMD_MOD_NV: Table 190 permits several
 * NV-updating commands (PCR_Extend, NV_Write on an orderly index) and denies
 * several that do not update NV (Create, CreateLoaded, PCR_SetAuthValue). */
#ifndef FWTPM_NO_READONLY
#define FW_CMD_RO_DENY          0x0100
/* Permitted only on an index with both TPMA_NV_ORDERLY and
 * TPMA_NV_CLEAR_STCLEAR, so the index must be inspected before dispatch. */
#define FW_CMD_RO_NV_COND       0x0200
#else
#define FW_CMD_RO_DENY          0  /* Read-Only mode compiled out */
#define FW_CMD_RO_NV_COND       0
#endif

#define FW_CMD(cc, handler, inH, authH, outH, flags) \
    { handler, (cc) & 0xFFFFu, ((cc) & CC_VEND) != 0, inH, authH, outH, flags }

/*                                                    inH aH oH flags */
static const FWTPM_CMD_ENTRY fwCmdTable[] = {
    /* --- Basic (always enabled) --- */
    FW_CMD(TPM_CC_Startup,            FwCmd_Startup,            0, 0, 0, FW_CMD_MOD_NV | FW_CMD_FLAG_NO_SESSIONS),
    FW_CMD(TPM_CC_Shutdown,           FwCmd_Shutdown,            0, 0, 0, FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_SelfTest,           FwCmd_SelfTest,            0, 0, 0, FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_IncrementalSelfTest, FwCmd_IncrementalSelfTest, 0, 0, 0, FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_GetTestResult,      FwCmd_GetTestResult,       0, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_GetRandom,          FwCmd_GetRandom,           0, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_StirRandom,         FwCmd_StirRandom,          0, 0, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_GetCapability,      FwCmd_GetCapability,       0, 0, 0, 0),
    FW_CMD(TPM_CC_TestParms,          FwCmd_TestParms,            0, 0, 0, 0),
    FW_CMD(TPM_CC_PCR_Read,           FwCmd_PCR_Read,            0, 0, 0, 0),
    FW_CMD(TPM_CC_PCR_Extend,         FwCmd_PCR_Extend,          1, 1, 0, FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_PCR_Reset,          FwCmd_PCR_Reset,           1, 1, 0, FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_PCR_Event,          FwCmd_PCR_Event,            1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_PCR_Allocate,       FwCmd_PCR_Allocate,         1, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_PCR_SetAuthPolicy,  FwCmd_PCR_SetAuthPolicy,    1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_PCR_SetAuthValue,   FwCmd_PCR_SetAuthValue,     1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_RO_DENY),
#ifndef FWTPM_NO_CLOCK
    FW_CMD(TPM_CC_ReadClock,          FwCmd_ReadClock,            0, 0, 0, 0),
    FW_CMD(TPM_CC_ClockSet,           FwCmd_ClockSet,             1, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_ClockRateAdjust,    FwCmd_ClockRateAdjust,      1, 1, 0, FW_CMD_RO_DENY),
#endif /* !FWTPM_NO_CLOCK */
    /* --- Key management (always enabled, algorithm checks inside) --- */
    FW_CMD(TPM_CC_CreatePrimary,      FwCmd_CreatePrimary,       1, 1, 1, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_RO_DENY),
    /* flushHandle is a parameter, not a handle-area handle (Part 3): zero
     * command handles so the dispatcher locates the auth area correctly. */
    FW_CMD(TPM_CC_FlushContext,       FwCmd_FlushContext,         0, 0, 0, FW_CMD_FLAG_NO_SESSIONS),
#ifndef FWTPM_NO_CONTEXT
    FW_CMD(TPM_CC_ContextSave,        FwCmd_ContextSave,          1, 0, 0, FW_CMD_FLAG_NO_SESSIONS),
    FW_CMD(TPM_CC_ContextLoad,        FwCmd_ContextLoad,          0, 0, 1, FW_CMD_FLAG_NO_SESSIONS),
#endif /* !FWTPM_NO_CONTEXT */
    FW_CMD(TPM_CC_ReadPublic,         FwCmd_ReadPublic,           1, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_Clear,              FwCmd_Clear,                1, 1, 0, FW_CMD_MOD_NV | FW_CMD_MOD_EXTENSIVE | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_ClearControl,       FwCmd_ClearControl,         1, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_ChangeEPS,          FwCmd_ChangeEPS,            1, 1, 0, FW_CMD_MOD_NV | FW_CMD_MOD_EXTENSIVE | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_ChangePPS,          FwCmd_ChangePPS,            1, 1, 0, FW_CMD_MOD_NV | FW_CMD_MOD_EXTENSIVE | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_HierarchyControl,   FwCmd_HierarchyControl,     1, 1, 0, FW_CMD_MOD_NV | FW_CMD_MOD_EXTENSIVE | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_HierarchyChangeAuth, FwCmd_HierarchyChangeAuth, 1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_SetPrimaryPolicy,   FwCmd_SetPrimaryPolicy,     1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_EvictControl,       FwCmd_EvictControl,         2, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
#ifndef FWTPM_NO_READONLY
    /* Permitted in Read-Only mode, so no FW_CMD_RO_DENY: it is the only way
     * back out of the mode (Part 3 Table 190). */
    FW_CMD(TPM_CC_ReadOnlyControl,    FwCmd_ReadOnlyControl,      1, 1, 0, 0),
#endif
#ifndef FWTPM_NO_NV
    FW_CMD(TPM_CC_SetCapability,      FwCmd_SetCapability,        1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
#endif
    FW_CMD(TPM_CC_Create,             FwCmd_Create,               1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_ObjectChangeAuth,   FwCmd_ObjectChangeAuth,     2, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_FLAG_AUTH_ADMIN | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_Load,               FwCmd_Load,                 1, 1, 1, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_Sign,               FwCmd_Sign,                 1, 1, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_VerifySignature,    FwCmd_VerifySignature,      1, 0, 0, FW_CMD_FLAG_ENC),
#ifndef NO_RSA
    FW_CMD(TPM_CC_RSA_Encrypt,        FwCmd_RSA_Encrypt,          1, 0, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_RSA_Decrypt,        FwCmd_RSA_Decrypt,          1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif
    /* --- Hash/HMAC --- */
#ifndef FWTPM_NO_HASH_CMDS
    FW_CMD(TPM_CC_Hash,               FwCmd_Hash,                 0, 0, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_HMAC,               FwCmd_HMAC,                 1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_HMAC_Start,         FwCmd_HMAC_Start,           1, 1, 1, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_HashSequenceStart,  FwCmd_HashSequenceStart,    0, 0, 1, FW_CMD_FLAG_ENC),
#endif /* !FWTPM_NO_HASH_CMDS */
    /* SequenceUpdate is shared with the MLDSA sign/verify sequences - keep it
     * whenever MLDSA is built, even if the hash commands are gated. */
#if !defined(FWTPM_NO_HASH_CMDS) || defined(WOLFTPM_MLDSA)
    FW_CMD(TPM_CC_SequenceUpdate,     FwCmd_SequenceUpdate,       1, 1, 0, FW_CMD_FLAG_ENC),
#endif
    /* SequenceComplete only finalizes hash/HMAC sequences; MLDSA sequences use
     * SignSequenceComplete / VerifySequenceComplete, so it is never advertised
     * once the hash commands (and their sequence producers) are gated out. */
#ifndef FWTPM_NO_HASH_CMDS
    FW_CMD(TPM_CC_SequenceComplete,   FwCmd_SequenceComplete,     1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_MOD_FLUSHED),
    FW_CMD(TPM_CC_EventSequenceComplete, FwCmd_EventSequenceComplete, 2, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_FLUSHED | FW_CMD_MOD_NV),
#endif /* !FWTPM_NO_HASH_CMDS */
    /* --- ECC --- */
#ifdef HAVE_ECC
#ifndef FWTPM_NO_ECDH
    FW_CMD(TPM_CC_ECDH_KeyGen,        FwCmd_ECDH_KeyGen,          1, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_ECDH_ZGen,          FwCmd_ECDH_ZGen,            1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#ifndef FWTPM_NO_ZGEN_2PHASE
    FW_CMD(TPM_CC_EC_Ephemeral,       FwCmd_EC_Ephemeral,         0, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_ZGen_2Phase,        FwCmd_ZGen_2Phase,          1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif /* !FWTPM_NO_ZGEN_2PHASE */
#endif /* !FWTPM_NO_ECDH */
#ifndef FWTPM_NO_ECDAA
    FW_CMD(TPM_CC_Commit,             FwCmd_Commit,               1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif
    /* GB/T 32918.4 encryption is not an ECDH command, so it stays available
     * when ECDH is gated out. */
#ifndef FWTPM_NO_ECC_ENCRYPT
    FW_CMD(TPM_CC_ECC_Encrypt,        FwCmd_ECC_Encrypt,          1, 0, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_ECC_Decrypt,        FwCmd_ECC_Decrypt,          1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif
#endif
    /* --- Sessions --- */
    FW_CMD(TPM_CC_StartAuthSession,   FwCmd_StartAuthSession,     2, 0, 1, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_Unseal,             FwCmd_Unseal,               1, 1, 0, FW_CMD_FLAG_DEC),
    /* --- Policy --- */
#ifndef FWTPM_NO_POLICY
    FW_CMD(TPM_CC_PolicyGetDigest,    FwCmd_PolicyGetDigest,      1, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_PolicyRestart,      FwCmd_PolicyRestart,        1, 0, 0, 0),
    FW_CMD(TPM_CC_PolicyPCR,          FwCmd_PolicyPCR,            1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyPassword,     FwCmd_PolicyPassword,       1, 0, 0, 0),
    FW_CMD(TPM_CC_PolicyAuthValue,    FwCmd_PolicyAuthValue,      1, 0, 0, 0),
    FW_CMD(TPM_CC_PolicyCommandCode,  FwCmd_PolicyCommandCode,    1, 0, 0, 0),
    FW_CMD(TPM_CC_PolicyOR,           FwCmd_PolicyOR,             1, 0, 0, 0),
    FW_CMD(TPM_CC_PolicySecret,       FwCmd_PolicySecret,         2, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_PolicyAuthorize,    FwCmd_PolicyAuthorize,      1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyLocality,     FwCmd_PolicyLocality,       1, 0, 0, 0),
#ifdef WOLFTPM_SPDM
    FW_CMD(TPM_CC_PolicyTransportSPDM, FwCmd_PolicyTransportSPDM, 1, 0, 0, FW_CMD_FLAG_ENC),
#endif
    FW_CMD(TPM_CC_PolicySigned,       FwCmd_PolicySigned,         2, 0, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#ifndef FWTPM_NO_NV
    FW_CMD(TPM_CC_PolicyNV,           FwCmd_PolicyNV,             3, 1, 0, FW_CMD_FLAG_ENC),
#endif
#ifndef FWTPM_NO_PP
    FW_CMD(TPM_CC_PolicyPhysicalPresence, FwCmd_PolicyPhysicalPresence, 1, 0, 0, 0),
#endif
    FW_CMD(TPM_CC_PolicyCpHash,       FwCmd_PolicyCpHash,         1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyParameters,   FwCmd_PolicyParameters,     1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyCapability,   FwCmd_PolicyCapability,     1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyNameHash,     FwCmd_PolicyNameHash,       1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyDuplicationSelect, FwCmd_PolicyDuplicationSelect, 1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyNvWritten,    FwCmd_PolicyNvWritten,      1, 0, 0, 0),
    FW_CMD(TPM_CC_PolicyTemplate,     FwCmd_PolicyTemplate,       1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyCounterTimer, FwCmd_PolicyCounterTimer,   1, 0, 0, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_PolicyTicket,       FwCmd_PolicyTicket,         1, 0, 0, FW_CMD_FLAG_ENC),
#ifndef FWTPM_NO_NV
    FW_CMD(TPM_CC_PolicyAuthorizeNV,  FwCmd_PolicyAuthorizeNV,    3, 1, 0, 0),
#endif
#endif /* !FWTPM_NO_POLICY */
    /* --- Key import/export --- */
    FW_CMD(TPM_CC_LoadExternal,       FwCmd_LoadExternal,         0, 0, 1, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#ifndef FWTPM_NO_KEY_MIGRATION
    FW_CMD(TPM_CC_Import,             FwCmd_Import,               1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_Duplicate,          FwCmd_Duplicate,            2, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_FLAG_AUTH_DUP),
    FW_CMD(TPM_CC_Rewrap,             FwCmd_Rewrap,               2, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif /* !FWTPM_NO_KEY_MIGRATION */
    FW_CMD(TPM_CC_CreateLoaded,       FwCmd_CreateLoaded,         1, 1, 1, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_RO_DENY),
    /* --- Symmetric --- */
#ifndef NO_AES
#ifndef FWTPM_NO_SYM_ENCRYPT
    FW_CMD(TPM_CC_EncryptDecrypt,     FwCmd_EncryptDecrypt,        1, 1, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_EncryptDecrypt2,    FwCmd_EncryptDecrypt2,       1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif /* !FWTPM_NO_SYM_ENCRYPT */
#endif
    /* --- NV RAM --- */
#ifndef FWTPM_NO_NV
    FW_CMD(TPM_CC_NV_DefineSpace,     FwCmd_NV_DefineSpace,       1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_NV_DefineSpace2,    FwCmd_NV_DefineSpace2,      1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_NV_UndefineSpace,   FwCmd_NV_UndefineSpace,     2, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_NV_UndefineSpaceSpecial, FwCmd_NV_UndefineSpaceSpecial, 2, 2, 0, FW_CMD_FLAG_AUTH_ADMIN | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_NV_ReadPublic,      FwCmd_NV_ReadPublic,        1, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_NV_ReadPublic2,     FwCmd_NV_ReadPublic2,       1, 0, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_NV_Write,           FwCmd_NV_Write,             2, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_NV_COND),
    FW_CMD(TPM_CC_NV_Read,            FwCmd_NV_Read,              2, 1, 0, FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_NV_Extend,          FwCmd_NV_Extend,            2, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_NV | FW_CMD_RO_NV_COND),
    FW_CMD(TPM_CC_NV_Increment,       FwCmd_NV_Increment,         2, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_NV_WriteLock,       FwCmd_NV_WriteLock,         2, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_NV_COND),
    FW_CMD(TPM_CC_NV_ReadLock,        FwCmd_NV_ReadLock,          2, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_NV_COND),
    FW_CMD(TPM_CC_NV_SetBits,         FwCmd_NV_SetBits,           2, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_NV_COND),
    FW_CMD(TPM_CC_NV_ChangeAuth,      FwCmd_NV_ChangeAuth,        1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_AUTH_ADMIN | FW_CMD_MOD_NV | FW_CMD_RO_DENY),
    FW_CMD(TPM_CC_NV_GlobalWriteLock, FwCmd_NV_GlobalWriteLock,   1, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
#endif /* !FWTPM_NO_NV */
    /* --- ECC Parameters --- */
#ifdef HAVE_ECC
#ifndef FWTPM_NO_ECDH
    FW_CMD(TPM_CC_ECC_Parameters,     FwCmd_ECC_Parameters,       0, 0, 0, 0),
#endif /* !FWTPM_NO_ECDH */
#endif
    /* --- Attestation --- */
#ifndef FWTPM_NO_ATTESTATION
    FW_CMD(TPM_CC_Quote,              FwCmd_Quote,                1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_Certify,            FwCmd_Certify,              2, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_FLAG_AUTH_ADMIN),
    FW_CMD(TPM_CC_CertifyCreation,   FwCmd_CertifyCreation,      2, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_GetTime,            FwCmd_GetTime,              2, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#ifndef FWTPM_NO_NV
    FW_CMD(TPM_CC_NV_Certify,         FwCmd_NV_Certify,           3, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif
#endif /* !FWTPM_NO_ATTESTATION */
    /* --- Audit --- */
#ifndef FWTPM_NO_AUDIT
    FW_CMD(TPM_CC_GetCommandAuditDigest, FwCmd_GetCommandAuditDigest, 2, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_GetSessionAuditDigest, FwCmd_GetSessionAuditDigest, 3, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_SetCommandCodeAuditStatus, FwCmd_SetCommandCodeAuditStatus, 1, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
#endif /* !FWTPM_NO_AUDIT */
    /* --- Credentials --- */
#ifndef FWTPM_NO_CREDENTIAL
    FW_CMD(TPM_CC_MakeCredential,     FwCmd_MakeCredential,       1, 0, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
    FW_CMD(TPM_CC_ActivateCredential, FwCmd_ActivateCredential,   2, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC | FW_CMD_FLAG_AUTH_ADMIN),
#endif /* !FWTPM_NO_CREDENTIAL */
    /* --- Dictionary Attack --- */
#ifndef FWTPM_NO_DA
    FW_CMD(TPM_CC_DictionaryAttackLockReset, FwCmd_DictionaryAttackLockReset, 1, 1, 0, FW_CMD_MOD_NV),
    FW_CMD(TPM_CC_DictionaryAttackParameters, FwCmd_DictionaryAttackParameters, 1, 1, 0, FW_CMD_MOD_NV | FW_CMD_RO_DENY),
#endif
    /* --- Vendor (optional; off by default, see WOLFTPM_FWTPM_TCG_TEST) --- */
#ifdef WOLFTPM_FWTPM_TCG_TEST
    FW_CMD(TPM_CC_Vendor_TCG_Test,    FwCmd_Vendor_TCG_Test,      0, 0, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif
    /* --- v1.85 PQC handlers --- */
#ifdef WOLFTPM_MLKEM_ENCAP
    FW_CMD(TPM_CC_Encapsulate,            FwCmd_Encapsulate,            1, 0, 0, FW_CMD_FLAG_DEC),
#endif
#ifdef WOLFTPM_MLKEM_DECAP
    FW_CMD(TPM_CC_Decapsulate,            FwCmd_Decapsulate,            1, 1, 0, FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC),
#endif
#ifdef WOLFTPM_MLDSA_SIGN
    FW_CMD(TPM_CC_SignSequenceStart,      FwCmd_SignSequenceStart,      1, 0, 1, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_SignSequenceComplete,   FwCmd_SignSequenceComplete,   2, 2, 0, FW_CMD_FLAG_ENC | FW_CMD_MOD_FLUSHED),
    FW_CMD(TPM_CC_SignDigest,             FwCmd_SignDigest,             1, 1, 0, FW_CMD_FLAG_ENC),
#endif
#ifdef WOLFTPM_MLDSA_VERIFY
    FW_CMD(TPM_CC_VerifySequenceStart,    FwCmd_VerifySequenceStart,    1, 0, 1, FW_CMD_FLAG_ENC),
    FW_CMD(TPM_CC_VerifySequenceComplete, FwCmd_VerifySequenceComplete, 2, 1, 0, FW_CMD_MOD_FLUSHED),
    FW_CMD(TPM_CC_VerifyDigestSignature,  FwCmd_VerifyDigestSignature,  1, 0, 0, FW_CMD_FLAG_ENC),
#endif
};

#define FWTPM_CMD_TABLE_SIZE \
    (int)(sizeof(fwCmdTable) / sizeof(fwCmdTable[0]))

static int FwGetCmdCount(void)
{
    return FWTPM_CMD_TABLE_SIZE;
}

static TPM_CC FwCmdEntryCc(const FWTPM_CMD_ENTRY* e)
{
    return (TPM_CC)(e->cc | (e->vendor ? (UINT32)CC_VEND : 0u));
}

static TPM_CC FwGetCmdCcAt(int idx)
{
    if (idx < 0 || idx >= FWTPM_CMD_TABLE_SIZE)
        return 0;
    return FwCmdEntryCc(&fwCmdTable[idx]);
}

/* TPMA_CC for the command at table index idx. Used for TPM_CAP_COMMANDS. */
static UINT32 FwGetCmdAttrsAt(int idx)
{
    const FWTPM_CMD_ENTRY* e;
    UINT32 attrs;

    if (idx < 0 || idx >= FWTPM_CMD_TABLE_SIZE)
        return 0;
    e = &fwCmdTable[idx];
    attrs = (UINT32)e->cc;                          /* commandIndex */
    attrs |= ((UINT32)(e->inHandleCnt) & 0x7u) << 25; /* cHandles */
    if (e->outHandleCnt > 0)
        attrs |= ((UINT32)1 << 28);                 /* rHandle */
    if (e->encDecFlags & FW_CMD_MOD_FLUSHED)
        attrs |= ((UINT32)1 << 24);                 /* flushed */
    if (e->encDecFlags & FW_CMD_MOD_NV)
        attrs |= TPMA_CC_nv;
    if (e->encDecFlags & FW_CMD_MOD_EXTENSIVE)
        attrs |= TPMA_CC_extensive;
    if (e->vendor)
        attrs |= (UINT32)CC_VEND;                   /* V */
    return attrs;
}

static const FWTPM_CMD_ENTRY* FwFindCmdEntry(TPM_CC cc)
{
    int i;
    for (i = 0; i < FWTPM_CMD_TABLE_SIZE; i++) {
        if (FwCmdEntryCc(&fwCmdTable[i]) == cc) {
            return &fwCmdTable[i];
        }
    }
    return NULL;
}

#if !defined(FWTPM_NO_POLICY) || !defined(FWTPM_NO_AUDIT)
static int FwCommandIsImplemented(TPM_CC cc)
{
    return FwFindCmdEntry(cc) != NULL;
}
#endif

static int FwTransientHandleLoaded(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    if (FwFindObject(ctx, handle) != NULL) {
        return 1;
    }
#ifndef FWTPM_NO_HASH_CMDS
    if (FwFindHashSeq(ctx, handle) != NULL) {
        return 1;
    }
#endif
#ifdef WOLFTPM_MLDSA
    if (FwFindSignSeq(ctx, handle) != NULL) {
        return 1;
    }
#endif
    return 0;
}

WOLFTPM_TEST_VIS int FwCmdHandleKind(TPM_CC cc, int idx)
{
    switch (cc) {
        case TPM_CC_ReadPublic:
        case TPM_CC_Sign:
        case TPM_CC_VerifySignature:
        case TPM_CC_Create:
        case TPM_CC_Load:
        case TPM_CC_Unseal:
        case TPM_CC_ObjectChangeAuth:
        case TPM_CC_ECDH_KeyGen:
        case TPM_CC_ECDH_ZGen:
        case TPM_CC_Commit:
        case TPM_CC_MakeCredential:
        case TPM_CC_ActivateCredential:
        case TPM_CC_RSA_Encrypt:
        case TPM_CC_RSA_Decrypt:
        case TPM_CC_HMAC:
        case TPM_CC_HMAC_Start:
        case TPM_CC_EncryptDecrypt:
        case TPM_CC_EncryptDecrypt2:
        case TPM_CC_Import:
        case TPM_CC_SequenceUpdate:
        case TPM_CC_SequenceComplete:
            return FW_HK_OBJECT;
        case TPM_CC_Certify:
        case TPM_CC_Duplicate:
            return (idx == 0) ? FW_HK_OBJECT : FW_HK_OBJECT_NULL;
        case TPM_CC_CertifyCreation:
            return (idx == 0) ? FW_HK_OBJECT_NULL : FW_HK_OBJECT;
        case TPM_CC_Quote:
        case TPM_CC_Rewrap:
            return FW_HK_OBJECT_NULL;
        case TPM_CC_GetTime:
        case TPM_CC_GetCommandAuditDigest:
            return (idx == 1) ? FW_HK_OBJECT_NULL : FW_HK_ENDORSEMENT;
        case TPM_CC_GetSessionAuditDigest:
            if (idx == 2) {
                return FW_HK_HMAC_SESSION;
            }
            return (idx == 1) ? FW_HK_OBJECT_NULL : FW_HK_ENDORSEMENT;
        case TPM_CC_SetCommandCodeAuditStatus:
            return FW_HK_PROVISION;
        case TPM_CC_SetCapability:
            return FW_HK_HIERARCHY_AUTH_NULL;
        case TPM_CC_EvictControl:
            return (idx == 1) ? FW_HK_OBJECT : FW_HK_PROVISION;
        case TPM_CC_EventSequenceComplete:
            return (idx == 1) ? FW_HK_OBJECT : FW_HK_PCR_NULL;
        case TPM_CC_StartAuthSession:
            return (idx == 0) ? FW_HK_OBJECT_NULL : FW_HK_ENTITY_NULL;
        case TPM_CC_ContextSave:
            return FW_HK_CONTEXT;
        case TPM_CC_PolicySigned:
            return (idx == 0) ? FW_HK_OBJECT : FW_HK_POLICY;
        case TPM_CC_PolicySecret:
            return (idx == 0) ? FW_HK_ENTITY : FW_HK_POLICY;
        case TPM_CC_PolicyNV:
        case TPM_CC_PolicyAuthorizeNV:
            if (idx == 2) {
                return FW_HK_POLICY;
            }
            return (idx == 0) ? FW_HK_NV_AUTH : FW_HK_NV_INDEX;
        case TPM_CC_PolicyTicket:
        case TPM_CC_PolicyOR:
        case TPM_CC_PolicyPCR:
        case TPM_CC_PolicyLocality:
        case TPM_CC_PolicyCounterTimer:
        case TPM_CC_PolicyCommandCode:
        case TPM_CC_PolicyPhysicalPresence:
        case TPM_CC_PolicyCpHash:
        case TPM_CC_PolicyNameHash:
        case TPM_CC_PolicyDuplicationSelect:
        case TPM_CC_PolicyAuthorize:
        case TPM_CC_PolicyAuthValue:
        case TPM_CC_PolicyPassword:
        case TPM_CC_PolicyGetDigest:
        case TPM_CC_PolicyNvWritten:
        case TPM_CC_PolicyTemplate:
        case TPM_CC_PolicyRestart:
            return FW_HK_POLICY;
        case TPM_CC_NV_ReadPublic:
        case TPM_CC_NV_ReadPublic2:
        case TPM_CC_NV_ChangeAuth:
            return FW_HK_NV_INDEX;
        case TPM_CC_NV_UndefineSpace:
            return (idx == 1) ? FW_HK_NV_DEFINED : FW_HK_PROVISION;
        case TPM_CC_NV_UndefineSpaceSpecial:
            return (idx == 0) ? FW_HK_NV_DEFINED : FW_HK_ANY;
        case TPM_CC_NV_Certify:
            if (idx == 0) {
                return FW_HK_OBJECT_NULL;
            }
            return (idx == 1) ? FW_HK_NV_AUTH : FW_HK_NV_INDEX;
        case TPM_CC_NV_Write:
        case TPM_CC_NV_Read:
        case TPM_CC_NV_Increment:
        case TPM_CC_NV_Extend:
        case TPM_CC_NV_SetBits:
        case TPM_CC_NV_WriteLock:
        case TPM_CC_NV_ReadLock:
            return (idx == 0) ? FW_HK_NV_AUTH : FW_HK_NV_INDEX;
        default:
            break;
    }
    return FW_HK_ANY;
}

/* Return 1 if the handle is of a type the kind takes. A transient handle is
 * one of the object and sequence slots. */
static int FwHandleKindValid(int kind, TPM_HANDLE handle)
{
    UINT32 range = handle & HR_RANGE_MASK;
    UINT32 slotCount = FWTPM_MAX_OBJECTS + FWTPM_MAX_HASH_SEQ;
    int isTransient, isObject, isNv, isNvDefined;

#ifdef WOLFTPM_MLDSA
    slotCount += FWTPM_MAX_SIGN_SEQ;
#endif
    isTransient = (range == HR_TRANSIENT &&
        handle - TRANSIENT_FIRST < slotCount);
    isObject = isTransient || range == HR_PERSISTENT;
    isNv = (range == HR_NV_INDEX);
    isNvDefined = isNv || range == HR_EXTERNAL_NV;

    switch (kind) {
        case FW_HK_OBJECT:
            return isObject;
        case FW_HK_OBJECT_NULL:
            return isObject || handle == TPM_RH_NULL;
        case FW_HK_ENTITY:
        case FW_HK_ENTITY_NULL:
            return isObject || isNv || handle <= PCR_LAST ||
                handle == TPM_RH_OWNER || handle == TPM_RH_ENDORSEMENT ||
                handle == TPM_RH_PLATFORM || handle == TPM_RH_LOCKOUT ||
                (kind == FW_HK_ENTITY_NULL && handle == TPM_RH_NULL);
        case FW_HK_CONTEXT:
            return isTransient || range == HR_HMAC_SESSION ||
                range == HR_POLICY_SESSION;
        case FW_HK_POLICY:
            return range == HR_POLICY_SESSION;
        case FW_HK_NV_AUTH:
            return isNv || handle == TPM_RH_OWNER ||
                handle == TPM_RH_PLATFORM;
        case FW_HK_NV_INDEX:
            return isNvDefined || range == HR_PERMANENT_NV;
        case FW_HK_NV_DEFINED:
            return isNvDefined;
        case FW_HK_PROVISION:
            return handle == TPM_RH_OWNER || handle == TPM_RH_PLATFORM;
        case FW_HK_ENDORSEMENT:
            return handle == TPM_RH_ENDORSEMENT;
        case FW_HK_HIERARCHY_AUTH_NULL:
            return handle == TPM_RH_OWNER || handle == TPM_RH_PLATFORM ||
                handle == TPM_RH_ENDORSEMENT || handle == TPM_RH_LOCKOUT ||
                handle == TPM_RH_NULL;
        case FW_HK_PCR_NULL:
            return handle <= PCR_LAST || handle == TPM_RH_NULL;
        case FW_HK_HMAC_SESSION:
            return range == HR_HMAC_SESSION;
        default:
            break;
    }
    return 1;
}

/* A handle of the right type that names nothing: TPM_RC_HANDLE for a
 * persistent object or an NV index, TPM_RC_REFERENCE_H0 for a session. An
 * unloaded transient object is found by the caller. */
static TPM_RC FwHandleKindMissing(FWTPM_CTX* ctx, int kind, TPM_HANDLE handle)
{
    UINT32 range = handle & HR_RANGE_MASK;

    if (kind == FW_HK_ANY) {
        return TPM_RC_SUCCESS;
    }
    if (range == HR_HMAC_SESSION || range == HR_POLICY_SESSION) {
        return (FwFindSession(ctx, handle) == NULL) ?
            TPM_RC_REFERENCE_H0 : TPM_RC_SUCCESS;
    }
    if (range == HR_PERSISTENT && FwFindObject(ctx, handle) == NULL) {
        return TPM_RC_HANDLE;
    }
#ifndef FWTPM_NO_NV
    if ((FW_IS_NV_HANDLE(handle) && FwFindNvIndex(ctx, handle) == NULL) ||
            range == HR_PERMANENT_NV) {
        return TPM_RC_HANDLE;
    }
#endif
    return TPM_RC_SUCCESS;
}

#ifndef FWTPM_NO_DA
/* Return 1 if the handle names an entity exempt from dictionary-attack
 * lockout: a permanent hierarchy other than lockout, a sequence, an NV index
 * with TPMA_NV_NO_DA, or an object with TPMA_OBJECT_noDA (Part 1 Sec.19.8.4).
 * Such entities never feed the failed-tries counter and remain usable during
 * lockout. */
static int FwHandleIsNoDA(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    FWTPM_Object* obj;

    if (handle <= PCR_LAST) {
        return 1;
    }
    if ((handle & HR_RANGE_MASK) == HR_PERMANENT &&
            handle != TPM_RH_LOCKOUT) {
        return 1;
    }
#ifndef FWTPM_NO_HASH_CMDS
    if (FwFindHashSeq(ctx, handle) != NULL) {
        return 1;
    }
#endif
#ifdef WOLFTPM_MLDSA
    if (FwFindSignSeq(ctx, handle) != NULL) {
        return 1;
    }
#endif
    if ((handle & 0xFF000000) == (TRANSIENT_FIRST & 0xFF000000) ||
        (handle & 0xFF000000) == (PERSISTENT_FIRST & 0xFF000000)) {
        obj = FwFindObject(ctx, handle);
        if (obj != NULL && (obj->pub.objectAttributes & TPMA_OBJECT_noDA)) {
            return 1;
        }
    }
#ifndef FWTPM_NO_NV
    if (FW_IS_NV_HANDLE(handle)) {
        FWTPM_NvIndex* nv = FwFindNvIndex(ctx, handle);
        if (nv != NULL && (nv->nvPublic.attributes & TPMA_NV_NO_DA)) {
            return 1;
        }
    }
#endif
    return 0;
}

enum {
    FW_AUTH_USES_LOCKOUT = 0x01,
    FW_AUTH_USES_ENTITY_DA = 0x02,
    FW_AUTH_USES_BIND_DA = 0x04
};

/* Classify the authValues used by one authorization slot. A pure policy
 * session does not use the target authValue, but a bound session always depends
 * on the bind authValue. failHandle preserves lockout precedence when
 * attributing an authorization failure. */
static int FwAuthSlotDAUse(FWTPM_CTX* ctx, TPM_HANDLE entityH,
    int isPassword, const FWTPM_Session* sess, TPM_HANDLE* failHandle)
{
    int daUse = 0;
    int usesEntityAuth = isPassword;

    if (sess != NULL &&
            (sess->sessionType == TPM_SE_HMAC ||
             (sess->sessionType == TPM_SE_POLICY &&
              (sess->isPasswordPolicy || sess->isAuthValuePolicy)))) {
        usesEntityAuth = 1;
    }
    if (usesEntityAuth) {
        if (entityH == TPM_RH_LOCKOUT) {
            daUse |= FW_AUTH_USES_LOCKOUT;
        }
        else if (!FwHandleIsNoDA(ctx, entityH)) {
            daUse |= FW_AUTH_USES_ENTITY_DA;
        }
    }
    if (sess != NULL && sess->isBound) {
        if (sess->isLockoutBound) {
            daUse |= FW_AUTH_USES_LOCKOUT;
        }
        else if (sess->isDaBound) {
            daUse |= FW_AUTH_USES_BIND_DA;
        }
    }

    if (failHandle != NULL) {
        if (daUse & FW_AUTH_USES_LOCKOUT) {
            *failHandle = TPM_RH_LOCKOUT;
        }
        else if (daUse & FW_AUTH_USES_ENTITY_DA) {
            *failHandle = entityH;
        }
        else if (daUse & FW_AUTH_USES_BIND_DA) {
            *failHandle = sess->bindHandle;
        }
        else {
            *failHandle = 0;
        }
    }
    return daUse;
}

/* DA timing uses the volatile, reset-on-boot millisecond source (the raw clock
 * HAL), NOT FWTPM_Clock_GetMs: the latter adds the persisted clockOffset, which
 * TPM2_ClockSet can advance arbitrarily and which survives reboot — either
 * would let time-based self-heal wipe the persisted lockout (Part 1 Sec.19.8.3
 * drives DA from Time, not Clock). Returns 0 when no clock HAL is registered. */
static UINT64 FwDaNowMs(FWTPM_CTX* ctx)
{
    if (ctx->clockHal.get_ms != NULL) {
        return ctx->clockHal.get_ms(ctx->clockHal.ctx);
    }
    return 0;
}

/* Self-heal the DA state as time passes (Part 1 Sec.19.8.3). One failed try
 * is forgiven every daRecoveryTime seconds; the lockoutAuth lock clears after
 * daLockoutRecovery seconds. Requires a clock HAL (FWTPM_Clock_SetHAL); with
 * no time source recovery is reboot-only. Reductions are intentionally not
 * persisted: a non-orderly reload re-derives them conservatively from the
 * last durable counter (fail-safe). */
static void FwDaSelfHeal(FWTPM_CTX* ctx)
{
    UINT64 now;
    UINT64 elapsedSec, heals;

    /* A daRecoveryTime of zero disables DA protection (Part 3 Sec.25.3):
     * failures are not counted and those already counted are forgotten. */
    if (ctx->daRecoveryTime == 0) {
        ctx->daFailedTries = 0;
    }

    /* Only after Startup, which seeds the baselines: running before then would
     * measure elapsed time from an unseeded (zero) baseline and wrongly heal.
     * No clock HAL means reboot/LockReset-only recovery. */
    if (!ctx->wasStarted || ctx->clockHal.get_ms == NULL) {
        return;
    }
    now = FwDaNowMs(ctx);

    if (ctx->daFailedTries == 0 || ctx->daRecoveryTime == 0) {
        ctx->daSelfHealMs = now;
    }
    else if (now > ctx->daSelfHealMs) {
        elapsedSec = (now - ctx->daSelfHealMs) / 1000;
        heals = elapsedSec / ctx->daRecoveryTime;
        if (heals >= (UINT64)ctx->daFailedTries) {
            ctx->daFailedTries = 0;
            ctx->daSelfHealMs = now;
        }
        else if (heals > 0) {
            ctx->daFailedTries -= (UINT32)heals;
            ctx->daSelfHealMs += heals * (UINT64)ctx->daRecoveryTime * 1000;
        }
    }

    if (ctx->lockoutAuthFailed && ctx->daLockoutRecovery != 0 &&
            now > ctx->daLockoutHealMs &&
            (now - ctx->daLockoutHealMs) / 1000 >=
                (UINT64)ctx->daLockoutRecovery) {
        ctx->lockoutAuthFailed = 0;
        ctx->daLockoutHealMs = 0;
    }
}

/* Record an authorization failure for DA accounting. Returns 1 only when the
 * failing command must itself be answered with TPM_RC_LOCKOUT (the failedTries
 * threshold was just reached); otherwise returns 0 (the caller reports
 * TPM_RC_AUTH_FAIL). Permanent hierarchies other than lockout are exempt
 * (Part 1 Sec.19.8); a failed lockoutAuth arms the lockout-hierarchy lock once
 * but still reports AUTH_FAIL — subsequent attempts are rejected by the gate. */
static int FwDaRegisterFailure(FWTPM_CTX* ctx, TPM_HANDLE entityH)
{
    /* Platform authorization is not DA-protected. The other exempt permanent
     * hierarchies are left out by FwAuthSlotDAUse. */
    if (entityH == TPM_RH_PLATFORM) {
        return 0;
    }
    if (entityH == TPM_RH_LOCKOUT) {
        /* Record the lock once per episode. Repeated failures must not reset
         * the recovery timer or append a journal entry each time, which would
         * be a flash-wear / lock-extension DoS via wrong-auth Clear/LockReset. */
        if (!ctx->lockoutAuthFailed) {
            ctx->lockoutAuthFailed = 1;
            ctx->daLockoutHealMs = FwDaNowMs(ctx);
            ctx->orderly = 0;
            (void)FWTPM_NV_SaveFlags(ctx);
        }
        return 0;
    }
    /* The caller found the authValue DA protected (FwAuthSlotDAUse). For a
     * bound session that was settled when the session started, so whatever
     * holds the bind handle now is not looked at again.
     * Cap at maxTries so a command that bypasses the lockout gate (e.g. a
     * noDA primary handle with a DA-protected secondary auth) cannot grow
     * the counter or append NV entries without bound while already
     * locked. */
    if (ctx->daRecoveryTime != 0 &&
            ctx->daFailedTries < ctx->daMaxTries) {
        ctx->daFailedTries++;
        ctx->orderly = 0;
        (void)FWTPM_NV_SaveFlags(ctx);
    }
    if (ctx->daFailedTries >= ctx->daMaxTries) {
        return 1;
    }
    return 0;
}
#endif /* !FWTPM_NO_DA */

#ifndef FWTPM_NO_PP
/* Physical presence is asserted when a PP HAL is registered and reports it, or
 * otherwise via the platform-channel latch. It is never settable from the
 * command channel, so PP-requiring authorization fails closed by default
 * (TPM 2.0 Part 1 Sec.23.2). */
static int FwPhysicalPresenceAsserted(FWTPM_CTX* ctx)
{
    if (ctx->ppHal.get_pp != NULL) {
        return ctx->ppHal.get_pp(ctx->ppHal.ctx) != 0;
    }
#ifdef FWTPM_ALLOW_PLATFORM_PP
    /* Trust the unauthenticated platform-channel latch only when the
     * integrator has explicitly opted in (simulator/bring-up use). */
    return ctx->physicalPresence != 0;
#else
    return 0;
#endif
}
#endif /* !FWTPM_NO_PP */

/* nameHash = H(name1 || ... || nameN) over the command's handles
 * (TPM 2.0 Part 1 Sec.19.7.11) */
static int FwComputeNameHash(FWTPM_CTX* ctx, TPMI_ALG_HASH hashAlg,
    const TPM_HANDLE* handles, int handleCnt, byte* hashOut, int* hashOutSz)
{
    FWTPM_DECLARE_VAR(hashCtx, wc_HashAlg);
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int dSize = TPM2_GetHashDigestSize(hashAlg);
    int rc = TPM_RC_SUCCESS;
    int inited = 0;
    int i;

    if (dSize <= 0)
        return TPM_RC_FAILURE;

    FWTPM_ALLOC_VAR(hashCtx, wc_HashAlg);

    if (rc == 0) {
        rc = wc_HashInit(hashCtx, wcHash);
        inited = (rc == 0);
    }
    for (i = 0; i < handleCnt && rc == 0; i++) {
        byte hName[2 + TPM_MAX_DIGEST_SIZE];
        int hNameSz = FwGetEntityName(ctx, handles[i],
            hName, (int)sizeof(hName));
        if (hNameSz > 0)
            rc = wc_HashUpdate(hashCtx, wcHash, hName, hNameSz);
    }
    if (rc == 0)
        rc = wc_HashFinal(hashCtx, wcHash, hashOut);
    if (rc == 0)
        *hashOutSz = dSize;

    if (inited)
        wc_HashFree(hashCtx, wcHash);
    FWTPM_FREE_VAR(hashCtx);
    return rc;
}

/* templateHash = H(inPublic contents) for Create/CreatePrimary/CreateLoaded,
 * whose parameters are inSensitive (TPM2B) then inPublic (TPM2B) */
static int FwComputeTemplateHash(TPMI_ALG_HASH hashAlg,
    const byte* cmdBuf, int cmdSize, int cpStart,
    byte* hashOut, int* hashOutSz)
{
    enum wc_HashType wcHash = FwGetWcHashType(hashAlg);
    int dSize = TPM2_GetHashDigestSize(hashAlg);
    int pos = cpStart;
    int tmplSz;
    int rc;

    if (dSize <= 0 || pos <= 0 || pos + 2 > cmdSize)
        return TPM_RC_FAILURE;
    pos += 2 + (int)((cmdBuf[pos] << 8) | cmdBuf[pos + 1]);
    if (pos + 2 > cmdSize)
        return TPM_RC_FAILURE;
    tmplSz = (int)((cmdBuf[pos] << 8) | cmdBuf[pos + 1]);
    pos += 2;
    if (tmplSz <= 0 || pos + tmplSz > cmdSize)
        return TPM_RC_FAILURE;

    rc = wc_Hash(wcHash, cmdBuf + pos, (word32)tmplSz, hashOut,
        (word32)dSize);
    if (rc == 0)
        *hashOutSz = dSize;
    return rc;
}

/* Enforce the deferred assertions a policy session carries: command code,
 * name hash, creation template and NV written state (Part 1 Sec.19.7). */
static TPM_RC FwCheckPolicyAssertions(FWTPM_CTX* ctx,
    const FWTPM_Session* sess, TPM_CC cmdCode,
    const byte* cmdBuf, int cmdSize, int cpStart,
    const TPM_HANDLE* handles, int handleCnt, TPM_HANDLE entityH)
{
    TPM_RC rc = TPM_RC_SUCCESS;
    byte digest[TPM_MAX_DIGEST_SIZE];
    int digestSz = 0;
    int sizeMismatch;
    word32 cmpSz;

    if (sess->commandCode != 0 && sess->commandCode != cmdCode) {
        rc = TPM_RC_POLICY_CC;
    }
    if (rc == 0 && sess->nameHash.size > 0) {
        if (FwComputeNameHash(ctx, sess->authHash, handles, handleCnt,
                digest, &digestSz) != 0) {
            rc = TPM_RC_POLICY_FAIL;
        }
        else {
            /* Always run the compare so a size mismatch cannot short-circuit
             * the constant-time path */
            sizeMismatch = ((int)sess->nameHash.size != digestSz);
            cmpSz = (sess->nameHash.size < (word32)digestSz) ?
                sess->nameHash.size : (word32)digestSz;
            if (sizeMismatch |
                (TPM2_ConstantCompare(sess->nameHash.buffer, digest,
                    cmpSz) != 0)) {
                rc = TPM_RC_POLICY_FAIL;
            }
        }
    }
    /* A template hash can only match Create, CreatePrimary or CreateLoaded,
     * so any other command fails the policy, as in the reference
     * CompareTemplateHash. */
    if (rc == 0 && sess->templateHash.size > 0) {
        if ((cmdCode != TPM_CC_Create && cmdCode != TPM_CC_CreatePrimary &&
                cmdCode != TPM_CC_CreateLoaded) ||
            FwComputeTemplateHash(sess->authHash, cmdBuf, cmdSize, cpStart,
                digest, &digestSz) != 0) {
            rc = TPM_RC_POLICY_FAIL;
        }
        else {
            sizeMismatch = ((int)sess->templateHash.size != digestSz);
            cmpSz = (sess->templateHash.size < (word32)digestSz) ?
                sess->templateHash.size : (word32)digestSz;
            if (sizeMismatch |
                (TPM2_ConstantCompare(sess->templateHash.buffer, digest,
                    cmpSz) != 0)) {
                rc = TPM_RC_POLICY_FAIL;
            }
        }
    }
    if (rc == 0 && sess->checkNvWritten) {
    #ifndef FWTPM_NO_NV
        FWTPM_NvIndex* nv = NULL;
        if (FW_IS_NV_HANDLE(entityH)) {
            nv = FwFindNvIndex(ctx, entityH);
        }
        if (nv == NULL ||
            (nv->written != 0) != (sess->nvWrittenState != 0)) {
            rc = TPM_RC_POLICY_FAIL;
        }
    #else
        (void)entityH;
        rc = TPM_RC_POLICY_FAIL;
    #endif
    }
    /* Enforce any PolicyCpHash command binding: the command's cpHash must
     * equal the value the policy committed to. This belongs here rather than
     * beside the authPolicy digest comparison, because an entity with an empty
     * authPolicy is authorized through PolicyPassword or PolicyAuthValue and
     * never reaches that comparison, which would leave the binding unchecked. */
    if (rc == 0 && sess->cpHashA.size > 0) {
        if (FwComputeCpHash(sess->authHash, cmdCode, cmdBuf, cmdSize,
                handles, handleCnt, ctx, cpStart, digest, &digestSz) != 0 ||
            (int)sess->cpHashA.size != digestSz ||
            TPM2_ConstantCompare(sess->cpHashA.buffer, digest,
                (word32)digestSz) != 0) {
            rc = TPM_RC_POLICY_FAIL;
        }
    }
    /* Enforce PolicyParameters: the same binding, but the digest is computed
     * with the handle Names skipped, so pass a handle count of zero
     * (Part 3 Sec.23.24). */
    if (rc == 0 && sess->paramHash.size > 0) {
        if (FwComputeCpHash(sess->authHash, cmdCode, cmdBuf, cmdSize,
                NULL, 0, ctx, cpStart, digest, &digestSz) != 0 ||
            (int)sess->paramHash.size != digestSz ||
            TPM2_ConstantCompare(sess->paramHash.buffer, digest,
                (word32)digestSz) != 0) {
            rc = TPM_RC_POLICY_FAIL;
        }
    }
    return rc;
}

/* ================================================================== */
/* Public API: FWTPM_ProcessCommand                                    */
/* ================================================================== */

/* Standard TPM command processing permits only Startup before Startup has
 * completed. The locked SPDM plaintext capability probe is a vendor transport
 * exception used to discover SPDM support before establishing a session. */
static int FwAllowPreStartupSpdmProbe(FWTPM_CTX* ctx, TPM_CC cmdCode)
{
#ifdef FWTPM_SPDM_USE_RESPONDER
    return cmdCode == TPM_CC_GetCapability &&
        ctx->spdmMode != FWTPM_SPDM_MODE_OFF &&
        !ctx->activeCmdOverSpdm && ctx->spdmRespCtx != NULL &&
        wolfSPDM_RespIsLocked(ctx->spdmRespCtx);
#else
    (void)ctx;
    (void)cmdCode;
    return 0;
#endif
}

/* TPMA_SESSION consistency rules for one session (Part 3 Sec.5.5): a
 * password session carries no use attribute, auditExclusive and auditReset
 * need audit, only one session audits, decrypt and encrypt need a sized
 * first command or response parameter, and a session that authorizes no
 * handle must be there to decrypt, encrypt or audit. A password session
 * always authorizes a handle (Part 1 Sec.19.4). */
static TPM_RC FwCheckSessionAttributes(const FWTPM_CMD_ENTRY* entry,
    UINT32 sessHandle, UINT8 attribs, int sessIdx, int* auditCnt)
{
    UINT8 use = attribs & (TPMA_SESSION_decrypt | TPMA_SESSION_encrypt |
        TPMA_SESSION_audit);
    UINT16 flags = entry->encDecFlags;

#ifdef FWTPM_NO_PARAM_ENC
    flags &= (UINT16)~(FW_CMD_FLAG_ENC | FW_CMD_FLAG_DEC);
#endif
    /* Part 2 Sec.8.4: bits 4:3 are reserved */
    if ((attribs & 0x18) != 0) {
        return TPM_RC_RESERVED_BITS;
    }
    if (sessHandle == TPM_RS_PW) {
        if (sessIdx >= (int)entry->authHandleCnt) {
            return TPM_RC_HANDLE;
        }
        if (use != 0 || (attribs & (TPMA_SESSION_auditExclusive |
                TPMA_SESSION_auditReset)) != 0) {
            return TPM_RC_ATTRIBUTES;
        }
    }
    else {
        if ((attribs & (TPMA_SESSION_auditExclusive |
                TPMA_SESSION_auditReset)) != 0 &&
                (attribs & TPMA_SESSION_audit) == 0) {
            return TPM_RC_ATTRIBUTES;
        }
        if ((attribs & TPMA_SESSION_decrypt) != 0 &&
                (flags & FW_CMD_FLAG_ENC) == 0) {
            return TPM_RC_ATTRIBUTES;
        }
        if ((attribs & TPMA_SESSION_encrypt) != 0 &&
                (flags & FW_CMD_FLAG_DEC) == 0) {
            return TPM_RC_ATTRIBUTES;
        }
        if ((attribs & TPMA_SESSION_audit) != 0 && ++(*auditCnt) > 1) {
            return TPM_RC_ATTRIBUTES;
        }
    #ifndef FWTPM_NO_AUDIT
        /* A policy session cannot be an audit session */
        if ((attribs & TPMA_SESSION_audit) != 0 &&
                (sessHandle & HR_RANGE_MASK) == HR_POLICY_SESSION) {
            return TPM_RC_ATTRIBUTES;
        }
    #endif
    }
    if (sessIdx >= (int)entry->authHandleCnt && use == 0) {
        return TPM_RC_ATTRIBUTES;
    }
    return TPM_RC_SUCCESS;
}

/* Release the session, object or sequence a command created, when its
 * response cannot be delivered and the caller never learns the handle. */
static void FwFreeCreatedHandle(FWTPM_CTX* ctx, TPM_HANDLE handle)
{
    if ((handle & 0xFF000000) == HMAC_SESSION_FIRST ||
            (handle & 0xFF000000) == POLICY_SESSION_FIRST) {
        FwFreeSession(ctx, FwFindSession(ctx, handle));
    }
    else {
    #ifndef FWTPM_NO_HASH_CMDS
        FWTPM_HashSeq* hashSeq = FwFindHashSeq(ctx, handle);
    #endif
    #ifdef WOLFTPM_MLDSA
        FWTPM_SignSeq* signSeq = FwFindSignSeq(ctx, handle);
    #endif

        FwFreeObject(FwFindObject(ctx, handle));
    #ifndef FWTPM_NO_HASH_CMDS
        if (hashSeq != NULL) {
            FwFreeHashSeq(hashSeq);
        }
    #endif
    #ifdef WOLFTPM_MLDSA
        if (signSeq != NULL) {
            FwFreeSignSeq(signSeq);
        }
    #endif
    }
}

static int FwProcessCommand(FWTPM_CTX* ctx,
    const byte* cmdBuf, int cmdSize,
    byte* rspBuf, int* rspSize, int locality)
{
    TPM2_Packet cmdPkt, rspPkt;
    UINT16 cmdTag;
    UINT32 cmdSizeHdr;
    UINT32 cmdCode;
    const FWTPM_CMD_ENTRY* entry;
    TPM_RC rc = TPM_RC_SUCCESS;
#ifndef FWTPM_NO_PARAM_ENC
    FWTPM_Session* decSess = NULL;  /* Session with the decrypt attribute */
    TPM_HANDLE decAuthHandle = TPM_RH_NULL; /* Entity decrypt session authorizes */
    FWTPM_Session* encSess = NULL;  /* Session with the encrypt attribute */
    TPM_HANDLE encAuthHandle = TPM_RH_NULL; /* Entity encrypt session authorizes */
    int doEncCmd = 0;               /* Decrypt incoming encrypted param */
    int doEncRsp = 0;               /* Encrypt outgoing response param */
#endif
    int auditCnt = 0;
#ifndef FWTPM_NO_AUDIT
    int cmdAudited = 0;
    TPMI_ALG_HASH cmdAuditAlg = TPM_ALG_NULL;
    byte cmdAuditCpHash[TPM_MAX_DIGEST_SIZE];
    int auditSessIdx = -1;          /* Session with the audit attribute */
    byte sessAuditCpHash[TPM_MAX_DIGEST_SIZE];
    TPM_RC auditRc;
    int auditRpStart;
#endif
    int pj, hj;                     /* Loop indices for auth validation */
    int transientIdx;
    TPM_HANDLE transientHandle;
    int authFail;                   /* Password comparison result */
    int rspCap;                     /* Caller's response buffer capacity */
    int rspTruncated = 0;           /* Response did not fit the buffer */
    int rspCryptoFailure = 0;       /* No valid session response was built */
    FWTPM_Session* pendingFlushSess = NULL;
#ifndef FWTPM_NO_HASH_CMDS
    FWTPM_HashSeq* pendingFlushHashSeq = NULL;
#endif
#ifdef WOLFTPM_MLDSA
    FWTPM_SignSeq* signSeq;
    TPM2B_AUTH signSeqAuth;         /* Auth of a sequence the handler frees */
#endif

    if (ctx == NULL || cmdBuf == NULL || rspBuf == NULL || rspSize == NULL) {
        return BAD_FUNC_ARG;
    }

#ifndef FWTPM_NO_NV
    XMEMSET(ctx->activeCmdAuthIsPolicy, 0,
        sizeof(ctx->activeCmdAuthIsPolicy));
#endif

    /* Handlers commit state before marshalling and some write outside the
     * packet API, so they are only ever run with a full-size buffer. A
     * caller with a smaller transport buffer must stage through one.
     * rspSize is output-only, so its incoming value is never read. */
    rspCap = FWTPM_MAX_COMMAND_SIZE;

    if (cmdSize < TPM2_HEADER_SIZE) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_COMMAND_SIZE);
        return TPM_RC_SUCCESS;
    }

    /* Set up command packet for parsing (cast away const - we only read) */
    cmdPkt.buf = (byte*)(size_t)cmdBuf;
    cmdPkt.pos = 0;
    cmdPkt.size = cmdSize;
    cmdPkt.overflow = 0;

    /* Parse header */
    cmdTag = FwGetU16(&cmdPkt);
    cmdSizeHdr = FwGetU32(&cmdPkt);
    cmdCode = FwGetU32(&cmdPkt);

    if (cmdTag != TPM_ST_NO_SESSIONS && cmdTag != TPM_ST_SESSIONS) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_BAD_TAG);
        return TPM_RC_SUCCESS;
    }

    if ((int)cmdSizeHdr != cmdSize) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_COMMAND_SIZE);
        return TPM_RC_SUCCESS;
    }

    /* A valid command code has only the 16-bit index plus the vendor V bit
     * (CC_VEND); reject any other reserved bit so it cannot alias a command. */
    if ((cmdCode & ~((UINT32)CC_VEND | 0xFFFFu)) != 0) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_COMMAND_CODE);
        return TPM_RC_SUCCESS;
    }

    if (!ctx->wasStarted && cmdCode != TPM_CC_Startup &&
            !FwAllowPreStartupSpdmProbe(ctx, cmdCode)) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_INITIALIZE);
        return TPM_RC_SUCCESS;
    }

    ctx->activeLocality = locality;

#ifdef DEBUG_WOLFTPM
    printf("fwTPM: Dispatch CC=0x%08X tag=0x%04X size=%d locality=%d\n",
        cmdCode, cmdTag, cmdSize, locality);
#endif

    entry = FwFindCmdEntry(cmdCode);
    if (entry == NULL) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_COMMAND_CODE);
        return TPM_RC_SUCCESS;
    }

    /* Validate minimum command size: header + 4 bytes per input handle */
    if (cmdSize < TPM2_HEADER_SIZE + (entry->inHandleCnt * 4)) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_COMMAND_SIZE);
        return TPM_RC_SUCCESS;
    }

    if (cmdTag == TPM_ST_SESSIONS &&
            (entry->encDecFlags & FW_CMD_FLAG_NO_SESSIONS)) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_AUTH_CONTEXT);
        return TPM_RC_SUCCESS;
    }

    /* A handle of the wrong type for its position (Part 2 Sec.9) */
    for (transientIdx = 0;
            transientIdx < (int)entry->inHandleCnt && transientIdx < 4;
            transientIdx++) {
        transientHandle = FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE +
            transientIdx * 4);
        if (!FwHandleKindValid(FwCmdHandleKind(cmdCode, transientIdx),
                transientHandle)) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_VALUE | TPM_RC_H |
                ((TPM_RC)(transientIdx + 1) << 8));
            return TPM_RC_SUCCESS;
        }
    }

    /* The pool keeps one prime of a persistent RSA key: the handlers get the
     * key. ReadPublic does not use it. */
    for (transientIdx = 0; cmdCode != TPM_CC_ReadPublic &&
            transientIdx < (int)entry->inHandleCnt && transientIdx < 4;
            transientIdx++) {
        transientHandle = FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE +
            transientIdx * 4);
        for (pj = 0; pj < FWTPM_MAX_PERSISTENT; pj++) {
            if (ctx->persistent[pj].used &&
                    ctx->persistent[pj].handle == transientHandle) {
                rc = FwPersistentExpand(ctx, &ctx->persistent[pj]);
            }
        }
        if (rc != TPM_RC_SUCCESS) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, rc);
            return TPM_RC_SUCCESS;
        }
    }

    /* Per TPM 2.0 Part 3, any command with an @auth role on a handle must
     * carry tag = TPM_ST_SESSIONS. NO_SESSIONS leaves the auth area unparsed
     * and bypasses every downstream auth/HMAC/policy enforcement loop, so
     * reject up front for any handler that declares authHandleCnt > 0. */
    if (cmdTag != TPM_ST_SESSIONS && entry->authHandleCnt > 0) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_AUTH_MISSING);
        return TPM_RC_SUCCESS;
    }

#ifndef FWTPM_NO_READONLY
    /* Read-Only mode (Part 3 Sec.24.9, Table 190). Refused ahead of auth
     * processing so a denied command cannot consume DA tries or sessions.
     * The commands Table 190 permits conditionally on NV index attributes
     * need the index resolved first and are checked below. */
    if (ctx->readOnly && (entry->encDecFlags & FW_CMD_RO_DENY)) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_READ_ONLY);
        return TPM_RC_SUCCESS;
    }
#endif

    /* Handle-area transient references are unmarshaled before dispatch. */
    for (transientIdx = 0;
            transientIdx < (int)entry->inHandleCnt && transientIdx < 4;
            transientIdx++) {
        transientHandle = FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE +
            transientIdx * 4);
        if ((transientHandle & HR_RANGE_MASK) == TRANSIENT_FIRST &&
                !FwTransientHandleLoaded(ctx, transientHandle)) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_REFERENCE_H0 + transientIdx);
            return TPM_RC_SUCCESS;
        }
    }
    for (transientIdx = 0;
            transientIdx < (int)entry->inHandleCnt && transientIdx < 4;
            transientIdx++) {
        transientHandle = FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE +
            transientIdx * 4);
        rc = FwHandleKindMissing(ctx,
            FwCmdHandleKind(cmdCode, transientIdx), transientHandle);
        if (rc != TPM_RC_SUCCESS) {
            rc = (rc == TPM_RC_REFERENCE_H0) ? rc + (TPM_RC)transientIdx :
                (rc | TPM_RC_H | ((TPM_RC)(transientIdx + 1) << 8));
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, rc);
            return TPM_RC_SUCCESS;
        }
    }

    /* A disabled hierarchy makes its objects, NV indices and hierarchy handle
     * unusable (TPM 2.0 Part 1 Sec.14.2). Reject any command whose input
     * handles reference a disabled hierarchy. FlushContext is exempt so stale
     * handles can still be cleaned up. A permanent hierarchy handle returns
     * TPM_RC_HIERARCHY; an object or NV handle returns TPM_RC_HANDLE so a
     * disabled index's existence is not disclosed (Part 2). */
    if (cmdCode != TPM_CC_FlushContext) {
        int hi;
        for (hi = 0; hi < (int)entry->inHandleCnt && hi < 4; hi++) {
            TPM_HANDLE h = FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE + hi * 4);
            if (FwHandleHierarchyDisabled(ctx, h)) {
                TPM_RC hrc = (h == TPM_RH_OWNER || h == TPM_RH_ENDORSEMENT ||
                    h == TPM_RH_PLATFORM || h == TPM_RH_PLATFORM_NV) ?
                    TPM_RC_HIERARCHY : TPM_RC_HANDLE;
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS,
                    hrc | TPM_RC_H | (TPM_RC)(TPM_RC_1 * (hi + 1)));
                return TPM_RC_SUCCESS;
            }
        }
    }

#if !defined(FWTPM_NO_READONLY) && !defined(FWTPM_NO_NV)
    /* Table 190's conditionally-permitted NV commands. Resolved and refused
     * here rather than in the handler so a denied index cannot consume a
     * dictionary-attack try on its way to a certain refusal. An index that
     * does not resolve falls through to the handler's own TPM_RC_HANDLE, so
     * this does not disclose which indices exist. */
    if (ctx->readOnly && (entry->encDecFlags & FW_CMD_RO_NV_COND) &&
            entry->inHandleCnt >= 2) {
        FWTPM_NvIndex* roNv = FwFindNvIndex(ctx,
            FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE + 4));
        if (roNv != NULL && FwNvReadOnlyCheck(ctx, roNv) != TPM_RC_SUCCESS) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_READ_ONLY);
            return TPM_RC_SUCCESS;
        }
    }
#endif /* !FWTPM_NO_READONLY && !FWTPM_NO_NV */

    /* Track all auth sessions from command for response auth generation */
    struct {
        TPM_HANDLE handle;
        FWTPM_Session* sess;   /* NULL for TPM_RS_PW */
        UINT8 attributes;
        byte password[TPM_MAX_DIGEST_SIZE]; /* password for TPM_RS_PW */
        UINT16 passwordSize;
        byte cmdHmac[TPM_MAX_DIGEST_SIZE];  /* HMAC from command */
        UINT16 cmdHmacSize;
        int omitAuthValue;      /* Request HMAC used the bound-session key */
    } cmdAuths[FWTPM_MAX_CMD_AUTHS];
    int cmdAuthCnt = 0;
    int cpStart = 0; /* Start of command parameters (after auth area) */
    TPM_HANDLE cmdHandles[4]; /* Input handles for authValue lookup */
    int cmdHandleCnt = 0;
    XMEMSET(cmdAuths, 0, sizeof(cmdAuths));
    XMEMSET(cmdHandles, 0, sizeof(cmdHandles));

    /* Any structurally valid command after Shutdown(STATE), except a
     * pre-startup capability query, invalidates the saved state before
     * session parsing or authorization can mutate TPM state. */
    if ((ctx->shutdownStateSaved || ctx->nvOrderly) &&
            cmdCode != TPM_CC_Startup &&
            cmdCode != TPM_CC_GetCapability) {
        int oldSavedState = ctx->shutdownStateSaved;
        ctx->shutdownStateSaved = 0;
        rc = FWTPM_NV_SaveFlags(ctx);
        if (rc != TPM_RC_SUCCESS) {
            ctx->shutdownStateSaved = oldSavedState;
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, rc);
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return TPM_RC_SUCCESS;
        }
    }

    rc = FWTPM_Clock_Update(ctx);
    if (rc != TPM_RC_SUCCESS) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS, rc);
        return TPM_RC_SUCCESS;
    }

    /* For TPM_ST_SESSIONS commands, parse auth area to detect param encryption
     * and track all auth sessions for response auth generation.
     * We peek without advancing cmdPkt.pos so handler re-parses normally. */
    if (cmdTag == TPM_ST_SESSIONS) {
        int savedPos = cmdPkt.pos;
        int i;
        UINT32 authAreaSz;

        /* Save input handles for authValue lookup in response HMAC */
        for (i = 0; i < entry->inHandleCnt && i < 4; i++) {
            cmdHandles[i] = FwGetU32(&cmdPkt);
            cmdHandleCnt++;
        }

        /* Parse auth area */
        if (cmdPkt.pos + 4 <= cmdSize) {
            authAreaSz = FwGetU32(&cmdPkt);

            /* cpBuffer starts after authorizationSize and the auth area,
             * which holds at least one session (Part 3 Sec.5.5). */
            if (authAreaSz < 9 ||
                    authAreaSz > (UINT32)(cmdSize - cmdPkt.pos)) {
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, TPM_RC_AUTHSIZE);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }
            cpStart = cmdPkt.pos + (int)authAreaSz;

            if (authAreaSz > 0) {
                int authEnd;
                authEnd = cpStart;

                while (cmdPkt.pos + 7 <= authEnd && cmdPkt.pos < cmdSize &&
                       cmdAuthCnt < FWTPM_MAX_CMD_AUTHS) {
                    UINT32 sessHandle;
                    UINT16 nonceSize, hmacSize;
                    UINT8 attribs;
                    byte nonceBuf[TPM_MAX_DIGEST_SIZE];
                    int k;
                    /* Session number of a format-one response code */
                    TPM_RC rcSession = TPM_RC_S |
                        (TPM_RC)(TPM_RC_1 * (cmdAuthCnt + 1));

                    sessHandle = FwGetU32(&cmdPkt);
                    nonceSize = FwGetU16(&cmdPkt);
                    /* the nonce, attributes and hmac size fit in the area */
                    if (nonceSize > sizeof(nonceBuf) ||
                        cmdPkt.pos + nonceSize + 3 > authEnd) {
                        rc = TPM_RC_AUTHSIZE;
                        break;
                    }
                    if (nonceSize > 0) {
                        TPM2_Packet_ParseBytes(&cmdPkt, nonceBuf, nonceSize);
                    }
                    attribs = FwGetU8(&cmdPkt);
                    hmacSize = FwGetU16(&cmdPkt);
                    if (cmdPkt.pos + hmacSize > authEnd) {
                        rc = TPM_RC_AUTHSIZE;
                        break;
                    }
                    /* An HMAC or policy session handle may appear only once
                     * (Part 1 Sec.16.6.3) */
                    for (k = 0; sessHandle != TPM_RS_PW && k < cmdAuthCnt;
                            k++) {
                        if (cmdAuths[k].handle == sessHandle) {
                            rc = TPM_RC_HANDLE | rcSession;
                        }
                    }
                    if (rc != 0) {
                        break;
                    }

                    /* Save auth session info */
                    cmdAuths[cmdAuthCnt].handle = sessHandle;
                    cmdAuths[cmdAuthCnt].attributes = attribs;
                    cmdAuths[cmdAuthCnt].sess = NULL;
                    cmdAuths[cmdAuthCnt].passwordSize = 0;
                    cmdAuths[cmdAuthCnt].cmdHmacSize = 0;

                    /* For password sessions, save the password (HMAC field) */
                    if (sessHandle == TPM_RS_PW && hmacSize > 0 &&
                        hmacSize <= TPM_MAX_DIGEST_SIZE) {
                        TPM2_Packet_ParseBytes(&cmdPkt, cmdAuths[cmdAuthCnt].password,
                            hmacSize);
                        cmdAuths[cmdAuthCnt].passwordSize = hmacSize;
                    }
                    else if (hmacSize > 0 &&
                             hmacSize <= TPM_MAX_DIGEST_SIZE) {
                        /* Save HMAC for command verification */
                        TPM2_Packet_ParseBytes(&cmdPkt,
                            cmdAuths[cmdAuthCnt].cmdHmac, hmacSize);
                        cmdAuths[cmdAuthCnt].cmdHmacSize = hmacSize;
                    }
                    else if (hmacSize > 0) {
                        /* Reject oversized HMAC — do not silently skip,
                         * as that would leave cmdHmacSize=0 and bypass
                         * session HMAC verification */
                        rc = TPM_RC_AUTHSIZE;
                        break;
                    }

                    rc = FwCheckSessionAttributes(entry, sessHandle, attribs,
                        cmdAuthCnt, &auditCnt);
                    if (rc != 0) {
                        rc |= rcSession;
                        break;
                    }
                    /* nonceCaller of a password session is an Empty Buffer
                     * (Part 1 Sec.17.4, Table 17) */
                    if (sessHandle == TPM_RS_PW && nonceSize != 0) {
                        rc = TPM_RC_NONCE | rcSession;
                        break;
                    }

                    if (sessHandle != TPM_RS_PW) {
                        FWTPM_Session* sess = FwFindSession(ctx, sessHandle);
                        /* A trial session cannot authorize, audit, encrypt
                         * or decrypt, so it is refused in any slot */
                        if (sess != NULL &&
                                sess->sessionType == TPM_SE_TRIAL) {
                            rc = TPM_RC_ATTRIBUTES | rcSession;
                            break;
                        }
                        if (sess != NULL) {
                            cmdAuths[cmdAuthCnt].sess = sess;

#ifndef FWTPM_NO_AUDIT
                            /* An auditExclusive session must already be the
                             * exclusive audit session, even to start or
                             * reset its audit (Part 1 Sec.17.3) */
                            if ((attribs & TPMA_SESSION_auditExclusive) != 0 &&
                                    ctx->auditExclusive != sessHandle) {
                                rc = TPM_RC_EXCLUSIVE;
                                break;
                            }
#endif

                            /* Update session's caller nonce */
                            sess->nonceCaller.size = nonceSize;
                            if (nonceSize > 0) {
                                XMEMCPY(sess->nonceCaller.buffer, nonceBuf,
                                    nonceSize);
                            }

#ifndef FWTPM_NO_PARAM_ENC
                            /* decrypt/encrypt each pick the one session with
                             * that attribute and a cipher. Unsalted sessions
                             * stay accepted for client compatibility. */
                            if (((attribs & TPMA_SESSION_decrypt) != 0 &&
                                    decSess != NULL) ||
                                ((attribs & TPMA_SESSION_encrypt) != 0 &&
                                    encSess != NULL)) {
                                rc = TPM_RC_ATTRIBUTES | rcSession;
                                break;
                            }
                            if ((attribs & (TPMA_SESSION_decrypt |
                                    TPMA_SESSION_encrypt)) != 0 &&
                                    sess->symmetric.algorithm == TPM_ALG_NULL) {
                                rc = TPM_RC_SYMMETRIC | rcSession;
                                break;
                            }
                            /* The first authHandleCnt handles are the ones
                             * that require authorization, in order, so auth
                             * session i authorizes handle i for
                             * i < authHandleCnt. Beyond that the session is
                             * a secondary encrypt-only session and
                             * authorizes no handle. */
                            /* decrypt attr = client encrypted cmd param */
                            if ((attribs & TPMA_SESSION_decrypt) != 0) {
                                decSess = sess;
                                if (cmdAuthCnt < (int)entry->authHandleCnt &&
                                        cmdAuthCnt < cmdHandleCnt) {
                                    decAuthHandle = cmdHandles[cmdAuthCnt];
                                }
                                if (entry->encDecFlags & FW_CMD_FLAG_ENC) {
                                    doEncCmd = 1;
                                }
                            }
                            /* encrypt attr = TPM encrypts rsp param */
                            if ((attribs & TPMA_SESSION_encrypt) != 0) {
                                encSess = sess;
                                if (cmdAuthCnt < (int)entry->authHandleCnt &&
                                        cmdAuthCnt < cmdHandleCnt) {
                                    encAuthHandle = cmdHandles[cmdAuthCnt];
                                }
                                if (entry->encDecFlags & FW_CMD_FLAG_DEC) {
                                    doEncRsp = 1;
                                }
                            }
#endif /* !FWTPM_NO_PARAM_ENC */
                        }
                        else {
                            /* Non-existent session handle — reject.
                             * Without this, sess remains NULL and all
                             * downstream HMAC/auth checks are skipped. */
                            rc = TPM_RC_REFERENCE_S0 + cmdAuthCnt;
                            break;
                        }
                    }

                    cmdAuthCnt++;
                }
                /* Octets left after the last session, or a fourth session */
                if (rc == 0 && cmdPkt.pos != authEnd) {
                    rc = TPM_RC_AUTHSIZE;
                }
            }
        }
        else if (entry->authHandleCnt > 0) {
            /* SESSIONS command missing its authorizationSize field. */
            rc = TPM_RC_COMMAND_SIZE;
        }

        /* Restore position for handler (before decryption, after HMAC check) */
        cmdPkt.pos = savedPos;
    }

    /* Check if auth area parsing encountered an error */
    if (rc != TPM_RC_SUCCESS) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
            TPM_ST_NO_SESSIONS, rc);
        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
        return TPM_RC_SUCCESS;
    }

    /* A SESSIONS command must supply an auth entry for each @auth handle
     * (TPM 2.0 Part 1 Sec.19). */
    if (entry->authHandleCnt > 0 && cmdAuthCnt < (int)entry->authHandleCnt) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
            TPM_ST_NO_SESSIONS, TPM_RC_AUTH_MISSING);
        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
        return TPM_RC_SUCCESS;
    }

    /* Policy digest validation: for policy sessions authorizing access to
     * entities with an authPolicy, verify session policyDigest matches.
     * Per TPM 2.0 spec Part 1, Section 19.7.1: "A policy session can only
     * authorize access if the session's policyDigest matches the entity's
     * authPolicy at the time the command is executed." */
    for (pj = 0; pj < cmdAuthCnt && pj < (int)entry->authHandleCnt; pj++) {
        if (cmdAuths[pj].sess != NULL &&
            cmdAuths[pj].sess->sessionType == TPM_SE_POLICY) {
            FWTPM_Session* pSess = cmdAuths[pj].sess;
            TPM_HANDLE entityH = cmdHandles[pj];
            TPM2B_DIGEST* authPolicy = NULL;
            TPMI_ALG_HASH authPolicyAlg = TPM_ALG_NULL;
            int sizeMismatch;
            int policyDiff;
            word32 cmpSz;

            /* An object loaded without its sensitive area has no authPolicy
             * to authorize with (Part 3 Sec.18.2). */
            if ((entityH & 0xFF000000) == (TRANSIENT_FIRST & 0xFF000000) ||
                (entityH & 0xFF000000) == (PERSISTENT_FIRST & 0xFF000000)) {
                FWTPM_Object* pubObj = FwFindObject(ctx, entityH);
                if (pubObj != NULL && pubObj->publicOnly) {
                    *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                        TPM_ST_NO_SESSIONS, TPM_RC_AUTH_UNAVAILABLE);
                    TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                    return TPM_RC_SUCCESS;
                }
            }

            /* Find entity's authPolicy by handle type */
#ifndef FWTPM_NO_NV
            if (FW_IS_NV_HANDLE(entityH)) {
                FWTPM_NvIndex* nvEnt = FwFindNvIndex(ctx, entityH);
                if (nvEnt != NULL) {
                    authPolicy = &nvEnt->nvPublic.authPolicy;
                }
            }
            else
#endif /* !FWTPM_NO_NV */
            if ((entityH & 0xFF000000) ==
                (TRANSIENT_FIRST & 0xFF000000)) {
                FWTPM_Object* objEnt = FwFindObject(ctx, entityH);
                if (objEnt != NULL) {
                    authPolicy = &objEnt->pub.authPolicy;
                }
            }
            else if ((entityH & 0xFF000000) ==
                (PERSISTENT_FIRST & 0xFF000000)) {
                FWTPM_Object* objEnt = FwFindObject(ctx, entityH);
                if (objEnt != NULL) {
                    authPolicy = &objEnt->pub.authPolicy;
                }
            }
            /* Hierarchy handles: check SetPrimaryPolicy-assigned policy */
            else if (entityH == TPM_RH_OWNER) {
                authPolicy = &ctx->ownerPolicy;
            }
            else if (entityH == TPM_RH_ENDORSEMENT) {
                authPolicy = &ctx->endorsementPolicy;
            }
            else if (entityH == TPM_RH_PLATFORM) {
                authPolicy = &ctx->platformPolicy;
            }
            else if (entityH == TPM_RH_LOCKOUT) {
                authPolicy = &ctx->lockoutPolicy;
            }
            /* PCR handles: check PCR_SetAuthPolicy-assigned policy */
            else if (entityH <= PCR_LAST) {
                authPolicy = &ctx->pcrPolicy[entityH - PCR_FIRST];
                authPolicyAlg = ctx->pcrPolicyAlg[entityH - PCR_FIRST];
            }

            if (authPolicy != NULL && authPolicy->size == 0) {
                /* A policy session cannot authorize an entity that has no
                 * authPolicy (Part 1 Sec.19.7.1). The empty authPolicy of an
                 * object or a PCR never equals a policyDigest; any other
                 * entity has no policy authorization available, which is
                 * reported ahead of the session checks. */
                TPM_RC noPolicyRc = TPM_RC_AUTH_UNAVAILABLE;
                if ((entityH & 0xFF000000) ==
                        (TRANSIENT_FIRST & 0xFF000000) ||
                    (entityH & 0xFF000000) ==
                        (PERSISTENT_FIRST & 0xFF000000) ||
                    entityH <= PCR_LAST) {
                    noPolicyRc = TPM_RC_POLICY_FAIL;
                    if (pSess->hasPcrUpdateCounter &&
                        pSess->pcrUpdateCounter != ctx->pcrUpdateCounter) {
                        noPolicyRc = TPM_RC_PCR_CHANGED;
                    }
                }
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: Policy session rejected for "
                    "handle 0x%x without authPolicy (CC=0x%x)\n",
                    entityH, cmdCode);
            #endif
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, FwRcAddIndex(noPolicyRc,
                        TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            /* TPM2_PolicySecret proves knowledge of the authValue, so the
             * policy has to ask for it (Part 3 Sec.23.4.1). */
            if (cmdCode == TPM_CC_PolicySecret &&
                !pSess->isPasswordPolicy && !pSess->isAuthValuePolicy) {
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, FwRcAddIndex(TPM_RC_MODE,
                        TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            /* PCR values changed since PolicyPCR: the session no longer
             * reflects the PCR state it was evaluated against. */
            if (pSess->hasPcrUpdateCounter &&
                pSess->pcrUpdateCounter != ctx->pcrUpdateCounter) {
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, TPM_RC_PCR_CHANGED);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            if (pSess->timeout != 0 && (pSess->timeout < FwTimeMs(ctx) ||
                    pSess->timeEpochCount != FwTimeEpoch(ctx))) {
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, FwRcAddIndex(TPM_RC_EXPIRED,
                        TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            /* If entity has a non-empty authPolicy, it must match */
            if (authPolicy != NULL && authPolicy->size > 0) {
                /* Always run TPM2_ConstantCompare so timing doesn't leak size */
                sizeMismatch = (pSess->policyDigest.size != authPolicy->size);
                cmpSz = (pSess->policyDigest.size < authPolicy->size) ?
                    pSess->policyDigest.size : authPolicy->size;
                policyDiff = TPM2_ConstantCompare(pSess->policyDigest.buffer,
                    authPolicy->buffer, cmpSz);
                if ((authPolicyAlg != TPM_ALG_NULL &&
                     pSess->authHash != authPolicyAlg) |
                    sizeMismatch | policyDiff) {
                #ifdef DEBUG_WOLFTPM
                    printf("fwTPM: Policy digest mismatch for handle "
                        "0x%x (CC=0x%x)\n", entityH, cmdCode);
                #endif
                    *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                        TPM_ST_NO_SESSIONS, FwRcAddIndex(TPM_RC_POLICY_FAIL,
                            TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                    TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                    return TPM_RC_SUCCESS;
                }
                /* Enforce any PolicyLocality constraint bound to the session */
                if (pSess->hasRequiredLocality &&
                    ((pSess->requiredLocality < 32 &&
                      (ctx->activeLocality > WOLFTPM_LOCALITY_MAX ||
                       !((1u << ctx->activeLocality) &
                         pSess->requiredLocality))) ||
                     (pSess->requiredLocality >= 32 &&
                      ctx->activeLocality != pSess->requiredLocality))) {
                    *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                        TPM_ST_NO_SESSIONS, TPM_RC_LOCALITY);
                    TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                    return TPM_RC_SUCCESS;
                }
#if defined(WOLFTPM_SPDM) && !defined(FWTPM_NO_POLICY)
                /* Enforce PolicyTransportSPDM: the command must have arrived
                 * over an SPDM session, optionally under specific keys. */
                if (pSess->checkSecureChannel) {
                    TPM2B_NAME scReq;
                    TPM2B_NAME scTpm;
                    byte scHash[TPM_MAX_DIGEST_SIZE];
                    int scHashSz = 0;
                    if (!FwSpdmSessionNames(ctx, &scReq, &scTpm)) {
                        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                            TPM_ST_NO_SESSIONS, FwRcAddIndex(TPM_RC_CHANNEL,
                                TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                        return TPM_RC_SUCCESS;
                    }
                    if ((pSess->checkReqKey || pSess->checkTpmKey) &&
                        (FwScKeyNameHash(pSess->authHash,
                            &scReq, pSess->checkReqKey,
                            &scTpm, pSess->checkTpmKey,
                            scHash, &scHashSz) != 0 ||
                         scHashSz != (int)pSess->scKeyNameHash.size ||
                         TPM2_ConstantCompare(pSess->scKeyNameHash.buffer,
                            scHash, (word32)scHashSz) != 0)) {
                        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                            TPM_ST_NO_SESSIONS, FwRcAddIndex(TPM_RC_CHANNEL_KEY,
                                TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                        return TPM_RC_SUCCESS;
                    }
                }
#endif /* WOLFTPM_SPDM && !FWTPM_NO_POLICY */
#ifndef FWTPM_NO_PP
                /* Enforce PolicyPhysicalPresence: the platform PP signal must
                 * be asserted now (Part 1 Sec.23.2). */
                if (pSess->isPPRequired &&
                        !FwPhysicalPresenceAsserted(ctx)) {
                    *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                        TPM_ST_NO_SESSIONS, FwRcAddIndex(TPM_RC_PP,
                            TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                    TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                    return TPM_RC_SUCCESS;
                }
#endif /* !FWTPM_NO_PP */
            }
            else if (authPolicy == NULL) {
                /* A policy session cannot authorize a handle whose authPolicy
                 * cannot be resolved (for example hash/sign sequence handles);
                 * fail closed per TPM 2.0 Part 1 Sec. 19.7. */
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: Policy session rejected for handle 0x%x with "
                    "unresolved authPolicy (CC=0x%x)\n", entityH, cmdCode);
            #endif
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, FwRcAddIndex(TPM_RC_POLICY_FAIL,
                        TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            /* Deferred assertions bind the session to a command, handles,
             * template or NV state and must hold for this command. */
            rc = FwCheckPolicyAssertions(ctx, pSess, cmdCode, cmdBuf,
                cmdSize, cpStart, cmdHandles, cmdHandleCnt, entityH);
            if (rc != TPM_RC_SUCCESS) {
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: Policy assertion failed for handle 0x%x "
                    "(CC=0x%x, rc=0x%x)\n", entityH, cmdCode, rc);
            #endif
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, FwRcAddIndex(rc,
                        TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1))));
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }
        }
    }

    /* DA lockout check: reject auth attempts if lockout threshold exceeded.
     * Per TPM 2.0 spec, certain commands must still be allowed during lockout
     * (e.g., GetCapability, DictionaryAttackLockReset for recovery). */
#ifndef FWTPM_NO_DA
    /* Self-heal first so elapsed time can clear lockout before the gate. */
    FwDaSelfHeal(ctx);

    /* A failed lockoutAuth locks the lockout hierarchy itself for
     * daLockoutRecovery seconds, so lockoutAuth cannot be brute-forced
     * (Part 1 Sec.19.8.2). Reject any authorization slot that uses
     * lockoutAuth, directly or through a bound session, but not Clear via
     * platformAuth, which is the recovery path. A session that authorizes
     * no handle still uses the authValue it is bound to. */
    if (ctx->lockoutAuthFailed) {
        for (pj = 0; pj < cmdAuthCnt; pj++) {
            if ((FwAuthSlotDAUse(ctx,
                    pj < (int)entry->authHandleCnt ?
                        cmdHandles[pj] : (TPM_HANDLE)TPM_RH_NULL,
                    cmdAuths[pj].handle == TPM_RS_PW,
                    cmdAuths[pj].sess, NULL) & FW_AUTH_USES_LOCKOUT) != 0) {
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, TPM_RC_LOCKOUT);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }
        }
    }

    if (ctx->daFailedTries >= ctx->daMaxTries) {
        int hasDaAuth = 0;
        int hasDaSess = 0;

        for (pj = 0; pj < cmdAuthCnt; pj++) {
            int authSlot = pj < (int)entry->authHandleCnt;
            int daUse = FwAuthSlotDAUse(ctx,
                    authSlot ? cmdHandles[pj] : (TPM_HANDLE)TPM_RH_NULL,
                    cmdAuths[pj].handle == TPM_RS_PW,
                    cmdAuths[pj].sess, NULL);
            if ((daUse & FW_AUTH_USES_BIND_DA) != 0) {
                hasDaSess = 1;
            }
            else if ((daUse & FW_AUTH_USES_ENTITY_DA) != 0) {
                hasDaAuth = 1;
            }
        }
        /* A session bound to a DA protected entity is refused for every
         * command and in every slot, or its HMAC would keep testing guesses
         * of the bind authValue. */
        if (hasDaSess) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_LOCKOUT);
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return TPM_RC_SUCCESS;
        }
        /* Startup/Shutdown are lifecycle commands and must never be DA-gated:
         * with failedTries persisted, gating Startup would brick a TPM that
         * power-cycled while in lockout (Startup blocked, so LockReset can
         * never run). Clear is the platform/lockout-authorized recovery escape
         * hatch and is likewise exempt (DA protects entity auth, not the
         * platform hierarchy). */
        if (cmdCode != TPM_CC_Startup &&
            cmdCode != TPM_CC_Shutdown &&
            cmdCode != TPM_CC_Clear &&
            cmdCode != TPM_CC_GetCapability &&
            cmdCode != TPM_CC_SelfTest &&
            cmdCode != TPM_CC_GetRandom &&
            cmdCode != TPM_CC_DictionaryAttackLockReset &&
            cmdCode != TPM_CC_DictionaryAttackParameters &&
            cmdCode != TPM_CC_StartAuthSession &&
            cmdCode != TPM_CC_FlushContext &&
            hasDaAuth) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_LOCKOUT);
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return TPM_RC_SUCCESS;
        }
    }

    /* daUsed: the first use of a DA-protected object/NV authValue, directly or
     * through a bound session, must persist that DA tracking is armed so a
     * later power loss is penalized (Part 1 Sec.19.8.5). A real TPM returns
     * TPM_RC_RETRY while it writes NV; emulate that under FWTPM_DA_USED_RETRY
     * so callers exercise resubmit. The flag/orderly-state is persisted
     * regardless of the macro. */
    if (!ctx->daUsed) {
        int armDa = 0;
        for (pj = 0; pj < cmdAuthCnt; pj++) {
            int daUse;
            TPM_HANDLE entityH = pj < (int)entry->authHandleCnt ?
                cmdHandles[pj] : (TPM_HANDLE)TPM_RH_NULL;
            TPM_HANDLE bindH = cmdAuths[pj].sess != NULL ?
                cmdAuths[pj].sess->bindHandle : 0;
            int entityIsObj =
                (entityH & 0xFF000000) ==
                    (TRANSIENT_FIRST & 0xFF000000) ||
                (entityH & 0xFF000000) ==
                    (PERSISTENT_FIRST & 0xFF000000) ||
                FW_IS_NV_HANDLE(entityH);
            int bindIsObj =
                (bindH & 0xFF000000) ==
                    (TRANSIENT_FIRST & 0xFF000000) ||
                (bindH & 0xFF000000) ==
                    (PERSISTENT_FIRST & 0xFF000000) ||
                FW_IS_NV_HANDLE(bindH);

            daUse = FwAuthSlotDAUse(ctx, entityH,
                    cmdAuths[pj].handle == TPM_RS_PW,
                    cmdAuths[pj].sess, NULL);
            if (((daUse & FW_AUTH_USES_ENTITY_DA) && entityIsObj) ||
                    ((daUse & FW_AUTH_USES_BIND_DA) && bindIsObj)) {
                armDa = 1;
                break;
            }
        }
        if (armDa) {
            ctx->daUsed = 1;
            ctx->orderly = 0;
            (void)FWTPM_NV_SaveFlags(ctx);
        #ifdef FWTPM_DA_USED_RETRY
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_RETRY);
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return TPM_RC_SUCCESS;
        #endif
        }
    }
#endif

    /* DUP-role enforcement: per TPM 2.0 Part 3, the first handle of
     * TPM2_Duplicate has role DUP and may only be authorized by a policy
     * session. Reject password/HMAC auth so key material cannot be exported
     * with ordinary user authorization. */
    if ((entry->encDecFlags & FW_CMD_FLAG_AUTH_DUP) && cmdAuthCnt > 0 &&
            (cmdAuths[0].handle == TPM_RS_PW ||
             (cmdAuths[0].sess != NULL &&
              cmdAuths[0].sess->sessionType != TPM_SE_POLICY))) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: DUP role requires a policy session (CC=0x%x)\n",
            cmdCode);
    #endif
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
            TPM_ST_NO_SESSIONS, TPM_RC_AUTH_TYPE);
        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
        return TPM_RC_SUCCESS;
    }
    if ((entry->encDecFlags & FW_CMD_FLAG_AUTH_DUP) && cmdAuthCnt > 0 &&
            cmdAuths[0].sess != NULL &&
            cmdAuths[0].sess->commandCode != cmdCode) {
    #ifdef DEBUG_WOLFTPM
        printf("fwTPM: DUP role requires PolicyCommandCode (CC=0x%x)\n",
            cmdCode);
    #endif
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            ((cmdAuths[0].sess->commandCode == 0) ?
                TPM_RC_POLICY_FAIL : TPM_RC_POLICY_CC) | TPM_RC_S | TPM_RC_1);
        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
        return TPM_RC_SUCCESS;
    }

    /* ADMIN-role authorization requires a policy session when the object
     * sets adminWithPolicy, and always for an NV index. A policy used for
     * an ADMIN role must also be bound to this command with
     * PolicyCommandCode. */
    if ((entry->encDecFlags & FW_CMD_FLAG_AUTH_ADMIN) && cmdAuthCnt > 0) {
        TPM_HANDLE entityH = cmdHandles[0];
        FWTPM_Session* adminSess = cmdAuths[0].sess;
        FWTPM_Object* adminObj = NULL;
        int requirePolicy = 0;

        if ((entityH & 0xFF000000) == (TRANSIENT_FIRST & 0xFF000000) ||
            (entityH & 0xFF000000) == (PERSISTENT_FIRST & 0xFF000000)) {
            adminObj = FwFindObject(ctx, entityH);
            if (adminObj != NULL &&
                (adminObj->pub.objectAttributes &
                 TPMA_OBJECT_adminWithPolicy)) {
                requirePolicy = 1;
            }
        }
#ifndef FWTPM_NO_NV
        else if (FW_IS_NV_HANDLE(entityH)) {
            requirePolicy = 1;
        }
#endif
        else if (entityH == TPM_RH_OWNER ||
                 entityH == TPM_RH_ENDORSEMENT ||
                 entityH == TPM_RH_PLATFORM ||
                 entityH == TPM_RH_PLATFORM_NV ||
                 entityH == TPM_RH_LOCKOUT) {
            requirePolicy = 1;
        }

        if (requirePolicy &&
            (adminSess == NULL || adminSess->sessionType != TPM_SE_POLICY)) {
        #ifdef DEBUG_WOLFTPM
            printf("fwTPM: ADMIN role requires a policy session (CC=0x%x)\n",
                cmdCode);
        #endif
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_AUTH_TYPE);
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return TPM_RC_SUCCESS;
        }
        if (adminSess != NULL && adminSess->sessionType == TPM_SE_POLICY &&
            adminSess->commandCode != cmdCode) {
        #ifdef DEBUG_WOLFTPM
            printf("fwTPM: ADMIN role requires PolicyCommandCode (CC=0x%x)\n",
                cmdCode);
        #endif
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
                ((adminSess->commandCode == 0) ?
                    TPM_RC_POLICY_FAIL : TPM_RC_POLICY_CC) |
                TPM_RC_S | TPM_RC_1);
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return TPM_RC_SUCCESS;
        }
    }

    /* userWithAuth enforcement: per TPM 2.0 spec Part 1, Section 19.7.1,
     * if an object has authPolicy set and userWithAuth is CLEAR, only a
     * policy session can authorize the object. Reject password and HMAC
     * sessions for such objects. An object loaded without its sensitive area
     * has no authValue to authorize with either (Part 3 Sec.18.2). */
    for (pj = 0; pj < cmdAuthCnt && pj < (int)entry->authHandleCnt; pj++) {
        if (cmdAuths[pj].handle == TPM_RS_PW ||
            (cmdAuths[pj].sess != NULL &&
             cmdAuths[pj].sess->sessionType == TPM_SE_HMAC)) {
            TPM_HANDLE entityH = cmdHandles[pj];
            FWTPM_Object* uwObj = NULL;
            if ((entityH & 0xFF000000) == (TRANSIENT_FIRST & 0xFF000000) ||
                (entityH & 0xFF000000) == (PERSISTENT_FIRST & 0xFF000000)) {
                uwObj = FwFindObject(ctx, entityH);
            }
            if (uwObj != NULL && (uwObj->publicOnly ||
                (uwObj->pub.authPolicy.size > 0 &&
                 !(uwObj->pub.objectAttributes & TPMA_OBJECT_userWithAuth)))) {
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: Password/HMAC auth rejected for handle "
                    "0x%x — policy required (userWithAuth clear)\n", entityH);
            #endif
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, TPM_RC_AUTH_UNAVAILABLE);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }
        }
    }

#ifndef FWTPM_NO_NV
    /* The authValue of an NV index is not for TPM2_PolicySecret without
     * TPMA_NV_AUTHREAD, whatever the session type (Part 3 Sec.23.4.1). */
    if (cmdCode == TPM_CC_PolicySecret && FW_IS_NV_HANDLE(cmdHandles[0])) {
        FWTPM_NvIndex* secretNv = FwFindNvIndex(ctx, cmdHandles[0]);

        if (secretNv != NULL &&
                !(secretNv->nvPublic.attributes & TPMA_NV_AUTHREAD)) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, TPM_RC_AUTH_UNAVAILABLE);
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return TPM_RC_SUCCESS;
        }
    }
#endif

    /* Password auth validation: for password sessions (TPM_RS_PW),
     * verify the password matches the entity's authValue.
     * Per TPM 2.0 spec Part 1, Section 19.8.4: password authorization
     * requires the authValue to be provided in cleartext in the HMAC
     * field of the authorization area. */
    for (pj = 0; pj < cmdAuthCnt && pj < (int)entry->authHandleCnt; pj++) {
        if (cmdAuths[pj].handle == TPM_RS_PW) {
            TPM_HANDLE entityH = cmdHandles[pj];
            const byte* authVal = NULL;
            int authValSz = 0;

            FwLookupEntityAuth(ctx, entityH, &authVal, &authValSz);

            authFail = FwCtAuthCompare(cmdAuths[pj].password,
                (int)cmdAuths[pj].passwordSize, authVal, authValSz);
            if (authFail) {
                TPM_RC authRc = TPM_RC_BAD_AUTH;
            #ifndef FWTPM_NO_DA
                TPM_HANDLE daHandle;
            #endif
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: Password auth failed for handle "
                    "0x%x (CC=0x%x)\n", entityH, cmdCode);
            #endif
            #ifndef FWTPM_NO_DA
                if (FwAuthSlotDAUse(ctx, entityH, 1, NULL,
                        &daHandle) != 0) {
                    authRc = TPM_RC_AUTH_FAIL;
                    if (FwDaRegisterFailure(ctx, daHandle)) {
                        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                            TPM_ST_NO_SESSIONS, TPM_RC_LOCKOUT);
                        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                        return TPM_RC_SUCCESS;
                    }
                }
            #endif
                authRc |= TPM_RC_S | (TPM_RC)(TPM_RC_1 * (pj + 1));
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, authRc);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }
        }
    }

    /* HMAC session command verification per TPM 2.0 Part 1 Section 19.6.
     * Compute cpHash and verify the command HMAC for each HMAC session,
     * including audit/encrypt/decrypt sessions that authorize no handle. */
    for (hj = 0; hj < cmdAuthCnt; hj++) {
        int isAuthSess = (hj < (int)entry->authHandleCnt);
        if (cmdAuths[hj].sess != NULL && (cmdAuths[hj].cmdHmacSize > 0 ||
                cmdAuths[hj].sess->sessionType == TPM_SE_HMAC ||
                cmdAuths[hj].sess->sessionKey.size > 0 ||
                (cmdAuths[hj].sess->sessionType == TPM_SE_POLICY &&
                 (cmdAuths[hj].sess->isPasswordPolicy ||
                  cmdAuths[hj].sess->isAuthValuePolicy)))) {
            FWTPM_Session* hSess = cmdAuths[hj].sess;
            byte cpHash[TPM_MAX_DIGEST_SIZE];
            int cpHashSz = 0;
            byte expectedHmac[TPM_MAX_DIGEST_SIZE];
            int expectedSz = 0;
            const byte* authVal = NULL;
            int authValSz = 0;
            const TPM2B_NONCE* nonceDecrypt = NULL;
            const TPM2B_NONCE* nonceEncrypt = NULL;
            TPM_HANDLE entityH;
            int sizeMismatch;
            int hmacDiff;
            word32 cmpSz;

#ifndef FWTPM_NO_PARAM_ENC
            /* Part 1 Sec.19.6.5: the first session's HMAC also covers the
             * nonceTPM of a different decrypt and encrypt session */
            if (hj == 0) {
                if (decSess != NULL && decSess != hSess) {
                    nonceDecrypt = &decSess->nonceTPM;
                }
                if (encSess != NULL && encSess != hSess &&
                        encSess != decSess) {
                    nonceEncrypt = &encSess->nonceTPM;
                }
            }
#endif

            /* Compute cpHash = H(commandCode || handleNames || cpBuffer) */
            if (FwComputeCpHash(hSess->authHash, cmdCode,
                    cmdBuf, cmdSize, cmdHandles, cmdHandleCnt,
                    ctx, cpStart, cpHash, &cpHashSz) != 0) {
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, TPM_RC_FAILURE);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            /* Look up entity authValue for HMAC key. A session that
             * authorizes no handle uses only its session key. */
            entityH = TPM_RH_NULL;
            if (isAuthSess) {
                entityH = cmdHandles[hj];
                FwLookupEntityAuth(ctx, entityH, &authVal, &authValSz);
            }

            /* PolicyPassword, with or without a sessionKey:
             * HMAC field contains plaintext authValue per spec Section 19.6.13.
             * Use fixed-length FwCtAuthCompare so the compare trip count can't
             * leak the auth value length (matches the TPM_RS_PW path). */
            if (isAuthSess && hSess->sessionType == TPM_SE_POLICY &&
                hSess->isPasswordPolicy) {
                if (FwCtAuthCompare(cmdAuths[hj].cmdHmac,
                        (int)cmdAuths[hj].cmdHmacSize, authVal, authValSz)) {
                    TPM_RC authRc = TPM_RC_BAD_AUTH;
                #ifndef FWTPM_NO_DA
                    TPM_HANDLE daHandle;
                #endif
                #ifdef DEBUG_WOLFTPM
                    printf("fwTPM: PolicyPassword auth failed for handle "
                        "0x%x (CC=0x%x)\n", entityH, cmdCode);
                #endif
                #ifndef FWTPM_NO_DA
                    if (FwAuthSlotDAUse(ctx, entityH, 0, hSess,
                            &daHandle) != 0) {
                        authRc = TPM_RC_AUTH_FAIL;
                        if (FwDaRegisterFailure(ctx, daHandle)) {
                            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                                TPM_ST_NO_SESSIONS, TPM_RC_LOCKOUT);
                            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                            return TPM_RC_SUCCESS;
                        }
                    }
                #endif
                    authRc |= TPM_RC_S | (TPM_RC)(TPM_RC_1 * (hj + 1));
                    *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                        TPM_ST_NO_SESSIONS, authRc);
                    TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                    return TPM_RC_SUCCESS;
                }
                TPM2_ForceZero(cpHash, sizeof(cpHash));
                continue;
            }

            /* Policy sessions: include authValue in HMAC key only for
             * PolicyPassword (with sessionKey) or PolicyAuthValue */
            if (hSess->sessionType == TPM_SE_POLICY &&
                !hSess->isPasswordPolicy && !hSess->isAuthValuePolicy) {
                authVal = NULL;
                authValSz = 0;
            }
            cmdAuths[hj].omitAuthValue = isAuthSess &&
                hSess->sessionType == TPM_SE_HMAC &&
                FwSessionIsBoundToEntity(ctx, hSess, entityH);
            if (cmdAuths[hj].omitAuthValue) {
                authVal = NULL;
                authValSz = 0;
            }

            /* An empty HMAC is valid only for an empty HMAC key, or an empty
             * authValue under PolicyPassword (a password, not an HMAC) */
            if (cmdAuths[hj].cmdHmacSize == 0 && authValSz == 0 &&
                    (hSess->sessionKey.size == 0 ||
                     (isAuthSess && hSess->isPasswordPolicy))) {
                TPM2_ForceZero(cpHash, sizeof(cpHash));
                continue;
            }

            /* Compute expected command HMAC (nonceCaller first, then nonceTPM) */
            rc = (TPM_RC)FwComputeSessionHmac(hSess, cpHash, cpHashSz,
                cmdAuths[hj].attributes, authVal, authValSz,
                nonceDecrypt, nonceEncrypt,
                0, /* isResponse=0 for command HMAC */
                expectedHmac, &expectedSz);
            if (rc != TPM_RC_SUCCESS) {
                wc_ForceZero(cpHash, sizeof(cpHash));
                wc_ForceZero(expectedHmac, sizeof(expectedHmac));
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, TPM_RC_FAILURE);
                wc_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            /* Always run TPM2_ConstantCompare so timing doesn't leak size */
            sizeMismatch = (cmdAuths[hj].cmdHmacSize != (UINT16)expectedSz);
            cmpSz = (cmdAuths[hj].cmdHmacSize < (UINT16)expectedSz) ?
                cmdAuths[hj].cmdHmacSize : (word32)expectedSz;
            hmacDiff = TPM2_ConstantCompare(cmdAuths[hj].cmdHmac,
                expectedHmac, cmpSz);
            if (sizeMismatch | hmacDiff) {
                TPM_RC authRc = TPM_RC_BAD_AUTH;
            #ifndef FWTPM_NO_DA
                TPM_HANDLE daHandle;
            #endif
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: HMAC session auth failed for handle "
                    "0x%x (CC=0x%x)\n", entityH, cmdCode);
            #endif
            #ifndef FWTPM_NO_DA
                if (FwAuthSlotDAUse(ctx, entityH, 0, hSess,
                        &daHandle) != 0) {
                    authRc = TPM_RC_AUTH_FAIL;
                    if (FwDaRegisterFailure(ctx, daHandle)) {
                        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                            TPM_ST_NO_SESSIONS, TPM_RC_LOCKOUT);
                        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                        return TPM_RC_SUCCESS;
                    }
                }
            #endif
                authRc |= TPM_RC_S | (TPM_RC)(TPM_RC_1 * (hj + 1));
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, authRc);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }

            TPM2_ForceZero(cpHash, sizeof(cpHash));
            TPM2_ForceZero(expectedHmac, sizeof(expectedHmac));
        }
    }

#ifndef FWTPM_NO_AUDIT
    /* The audit digests take cpHash over the parameters as received */
    if (FwAuditIsSet(ctx, cmdCode)) {
        cmdAudited = 1;
        cmdAuditAlg = ctx->auditHashAlg;
        rc = FwAuditCpHash(ctx, cmdAuditAlg, cmdCode, cmdBuf, cmdSize,
            entry->inHandleCnt, (cmdTag == TPM_ST_SESSIONS) ? cpStart :
                TPM2_HEADER_SIZE + entry->inHandleCnt * 4,
            cmdAuditCpHash);
    }
    for (pj = 0; pj < cmdAuthCnt && rc == TPM_RC_SUCCESS; pj++) {
        if (cmdAuths[pj].sess != NULL &&
                (cmdAuths[pj].attributes & TPMA_SESSION_audit) != 0) {
            auditSessIdx = pj;
            rc = FwAuditCpHash(ctx, cmdAuths[pj].sess->authHash, cmdCode,
                cmdBuf, cmdSize, entry->inHandleCnt, cpStart,
                sessAuditCpHash);
        }
    }
    if (rc != TPM_RC_SUCCESS) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
            TPM_ST_NO_SESSIONS, rc);
        TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
        return TPM_RC_SUCCESS;
    }
#endif /* !FWTPM_NO_AUDIT */

#ifndef FWTPM_NO_PARAM_ENC
    /* Command parameter decryption (after HMAC verification, before handler).
     * Per TPM 2.0 spec Part 1 Section 19.6.5: cpHash is computed over the encrypted
     * command parameters. Decryption happens after HMAC verification. */
    if (doEncCmd && decSess != NULL && cpStart > 0 && cpStart + 2 <= cmdSize) {
        UINT16 paramSz;
        paramSz = FwLoadU16BE(cmdBuf + cpStart);
        if (paramSz > 0 && cpStart + 2 + paramSz <= cmdSize) {
            rc = (TPM_RC)FwParamDecryptCmd(ctx, decSess, decAuthHandle,
                (byte*)cmdBuf + cpStart + 2, paramSz);
            if (rc != 0) {
            #ifdef DEBUG_WOLFTPM
                printf("fwTPM: ParamDecrypt failed %d\n", (int)rc);
            #endif
                *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                    TPM_ST_NO_SESSIONS, TPM_RC_FAILURE);
                TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
                return TPM_RC_SUCCESS;
            }
        }
    }
#endif /* !FWTPM_NO_PARAM_ENC */

    /* Set up response packet */
    FwRspInit(&rspPkt, rspBuf, rspCap);

#ifndef FWTPM_NO_NV
    for (pj = 0; pj < cmdAuthCnt && pj < (int)entry->authHandleCnt; pj++) {
        ctx->activeCmdAuthIsPolicy[pj] =
            (byte)(cmdAuths[pj].sess != NULL &&
            cmdAuths[pj].sess->sessionType == TPM_SE_POLICY);
    }
#endif
#ifdef WOLFTPM_MLDSA
    /* Sign/VerifySequenceComplete free the sequence, but the response HMAC
     * still uses its authValue (Part 1 Sec.17.6.15) */
    signSeqAuth.size = 0;
    if (cmdHandleCnt > 0 && (cmdCode == TPM_CC_SignSequenceComplete ||
            cmdCode == TPM_CC_VerifySequenceComplete)) {
        signSeq = FwFindSignSeq(ctx, cmdHandles[0]);
        if (signSeq != NULL && signSeq->authValue.size <=
                sizeof(signSeqAuth.buffer)) {
            signSeqAuth.size = FwAuthTrimSize(signSeq->authValue.buffer,
                signSeq->authValue.size);
            XMEMCPY(signSeqAuth.buffer, signSeq->authValue.buffer,
                signSeqAuth.size);
        }
    }
#endif
    rc = entry->handler(ctx, &cmdPkt, cmdSize, &rspPkt, cmdTag);
    /* A handler that read past the end of the command parsed the missing
     * parameters as zero. Handlers that change state check this themselves
     * before they commit. */
    if (rc == TPM_RC_SUCCESS && cmdPkt.overflow) {
        rc = TPM_RC_INSUFFICIENT;
    }
    if (rc == TPM_RC_SUCCESS) {
        rc = FwCmdEnd(&cmdPkt);
    }
#ifndef FWTPM_NO_NV
    XMEMSET(ctx->activeCmdAuthIsPolicy, 0,
        sizeof(ctx->activeCmdAuthIsPolicy));
#endif
#ifndef FWTPM_NO_HASH_CMDS
    if (rc == TPM_RC_SUCCESS && cmdCode == TPM_CC_SequenceComplete) {
        pendingFlushHashSeq = FwFindHashSeq(ctx,
            FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE));
    }
    else if (rc == TPM_RC_SUCCESS &&
            cmdCode == TPM_CC_EventSequenceComplete) {
        pendingFlushHashSeq = FwFindHashSeq(ctx,
            FwLoadU32BE(cmdBuf + TPM2_HEADER_SIZE + 4));
    }
#endif
    /* A sessions-tagged FlushContext leaves its target session alive so the
     * dispatcher can use it to generate the response authorization area. */
    if (rc == TPM_RC_SUCCESS && cmdCode == TPM_CC_FlushContext &&
        cmdTag == TPM_ST_SESSIONS && cpStart > 0 &&
        cpStart + 4 <= cmdSize) {
        pendingFlushSess = FwFindSession(ctx,
            FwLoadU32BE(cmdBuf + cpStart));
    }
    /* The packet layer drops appends that would overrun the buffer, so
     * report the truncation instead of returning a malformed packet. The
     * session flush and deferred clear below must still run. */
    if (rc == TPM_RC_SUCCESS && rspPkt.overflow) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS,
            TPM_RC_SIZE);
        rspTruncated = 1;
    }
    if (rspTruncated) {
        /* response already built above */
    }
    else if (rc != TPM_RC_SUCCESS) {
        *rspSize = FwBuildErrorResponse(rspBuf, rspCap, TPM_ST_NO_SESSIONS, rc);
    }
    else if (cmdTag != TPM_ST_SESSIONS) {
        /* Non-session: handler already finalized the response */
        *rspSize = rspPkt.pos;
    #ifndef FWTPM_NO_AUDIT
        auditRpStart = TPM2_HEADER_SIZE + entry->outHandleCnt * 4;
        auditRc = FwAuditRecord(ctx, cmdCode,
            (entry->encDecFlags & FW_CMD_FLAG_NO_SESSIONS) == 0, NULL, NULL,
            NULL, cmdAudited, cmdAuditAlg, cmdAuditCpHash,
            rspBuf + auditRpStart, rspPkt.pos > auditRpStart ?
                rspPkt.pos - auditRpStart : 0);
        if (auditRc != TPM_RC_SUCCESS) {
            *rspSize = FwBuildErrorResponse(rspBuf, rspCap,
                TPM_ST_NO_SESSIONS, auditRc);
        }
    #endif
    }
    else {
        /* Session response: handler wrote handles + parameterSize + params.
         * We now add response parameter encryption, auth area, and finalize. */
        int rspHandleEnd = TPM2_HEADER_SIZE + (entry->outHandleCnt * 4);
        UINT32 rspParamSzVal = 0;
        int rspParamStart;
#ifndef FWTPM_NO_PARAM_ENC
        int rspParamEnd;
#endif
        int j;
        int rngRc;
        byte rpHash[TPM_MAX_DIGEST_SIZE];
        int rpHashSz = 0;
        const byte* rpBytes = NULL;
        int rpBytesSz = 0;
        /* Read parameterSize from response buffer */
        if (rspHandleEnd + 4 <= rspPkt.pos) {
            rspParamSzVal = (UINT32)(
                (rspBuf[rspHandleEnd] << 24) |
                (rspBuf[rspHandleEnd + 1] << 16) |
                (rspBuf[rspHandleEnd + 2] << 8) |
                rspBuf[rspHandleEnd + 3]);
        }
        rspParamStart = rspHandleEnd + 4;
        /* Never trust paramSize past what the handler wrote */
        if (rspParamStart > rspPkt.pos) {
            rspParamSzVal = 0;
        }
        else if (rspParamSzVal > (UINT32)(rspPkt.pos - rspParamStart)) {
            rspParamSzVal = (UINT32)(rspPkt.pos - rspParamStart);
        }
#ifndef FWTPM_NO_PARAM_ENC
        rspParamEnd = rspParamStart + (int)rspParamSzVal;
#endif

        /* Generate the new nonceTPM values before response encryption. */
        for (j = 0; j < cmdAuthCnt && !rspCryptoFailure; j++) {
            if (cmdAuths[j].sess != NULL) {
                FWTPM_Session* sess = cmdAuths[j].sess;
                int digestSz = TPM2_GetHashDigestSize(sess->authHash);
                if (digestSz > 0) {
                    rngRc = wc_RNG_GenerateBlock(&ctx->rng,
                        sess->nonceTPM.buffer, digestSz);
                    if (rngRc == 0) {
                        sess->nonceTPM.size = digestSz;
                    }
                    else {
                        rspCryptoFailure = 1;
                    }
                }
                else {
                    rspCryptoFailure = 1;
                }
            }
        }

#ifndef FWTPM_NO_PARAM_ENC
        /* Response parameter encryption (encrypt first TPM2B param) */
        if (!rspCryptoFailure && doEncRsp && encSess != NULL &&
                rspParamSzVal > 2) {
            UINT16 firstParamSz;
            firstParamSz = FwLoadU16BE(rspBuf + rspParamStart);
            if (firstParamSz > 0 &&
                rspParamStart + 2 + firstParamSz <= rspParamEnd) {
                int encRc = FwParamEncryptRsp(ctx, encSess, encAuthHandle,
                    rspBuf + rspParamStart + 2, firstParamSz);
                if (encRc != 0) {
                #ifdef DEBUG_WOLFTPM
                    printf("fwTPM: ParamEncrypt failed %d\n", encRc);
                #endif
                    rspCryptoFailure = 1;
                }
            }
        }
#endif /* !FWTPM_NO_PARAM_ENC */

        /* Compute rpHash on (possibly encrypted) response parameters */
        if (rspParamSzVal > 0) {
            rpBytes = rspBuf + rspParamStart;
            rpBytesSz = (int)rspParamSzVal;
        }
#ifndef FWTPM_NO_AUDIT
        /* The audit digests are extended before the response HMACs, which
         * cover the auditExclusive attribute this updates */
        if (!rspCryptoFailure) {
            auditRc = FwAuditRecord(ctx, cmdCode, 1,
                (auditSessIdx >= 0) ? cmdAuths[auditSessIdx].sess : NULL,
                (auditSessIdx >= 0) ? &cmdAuths[auditSessIdx].attributes :
                    NULL,
                sessAuditCpHash, cmdAudited, cmdAuditAlg, cmdAuditCpHash,
                rpBytes, rpBytesSz);
            if (auditRc != TPM_RC_SUCCESS) {
                rspCryptoFailure = 1;
            }
        }
#endif
        /* Append auth area: one entry per command auth session.
         * rpHash is computed per-session using each session's authHash,
         * per TPM 2.0 Part 1 Section 19.6.5. */
        for (j = 0; j < cmdAuthCnt && !rspCryptoFailure; j++) {
            /* decrypt is copied from the command (Part 2 Sec.8.4) */
            UINT8 rspAttribs = cmdAuths[j].attributes &
                (TPMA_SESSION_continueSession | TPMA_SESSION_decrypt);
#ifndef FWTPM_NO_AUDIT
            rspAttribs |= cmdAuths[j].attributes & (TPMA_SESSION_audit |
                TPMA_SESSION_auditExclusive);
#endif
#ifndef FWTPM_NO_PARAM_ENC
            /* Echo encrypt bit if response encryption was applied */
            if (doEncRsp && cmdAuths[j].sess == encSess) {
                rspAttribs |= TPMA_SESSION_encrypt;
            }
#endif /* !FWTPM_NO_PARAM_ENC */

            if (cmdAuths[j].sess == NULL) {
                /* Password session: continueSession is always SET in the
                 * response per TPM 2.0 Part 1 Section 16.4. Empty nonce +
                 * attributes + empty hmac. */
                rspAttribs |= TPMA_SESSION_continueSession;
                TPM2_Packet_AppendU16(&rspPkt, 0); /* nonce size = 0 */
                TPM2_Packet_AppendU8(&rspPkt, rspAttribs);
                TPM2_Packet_AppendU16(&rspPkt, 0); /* hmac size = 0 */
            }
            else {
                /* HMAC/Policy session: nonce + attributes + computed HMAC */
                FWTPM_Session* sess = cmdAuths[j].sess;
                int digestSz = TPM2_GetHashDigestSize(sess->authHash);
                byte hmacBuf[TPM_MAX_DIGEST_SIZE];
                int hmacSz = 0;
                int cryptoRc;

                XMEMSET(hmacBuf, 0, sizeof(hmacBuf));

                /* Append nonceTPM */
                TPM2_Packet_AppendU16(&rspPkt, sess->nonceTPM.size);
                TPM2_Packet_AppendBytes(&rspPkt, sess->nonceTPM.buffer,
                    sess->nonceTPM.size);

                /* Append session attributes */
                TPM2_Packet_AppendU8(&rspPkt, rspAttribs);

                /* PolicyPassword, with or without a sessionKey:
                 * response HMAC is zero-length per spec Section 19.6.13 */
                if (sess->sessionType == TPM_SE_POLICY &&
                    sess->isPasswordPolicy) {
                    TPM2_Packet_AppendU16(&rspPkt, 0);
                    continue;
                }

                /* Compute rpHash for this session's hash algorithm */
                rpHashSz = 0;
                cryptoRc = FwComputeRpHash(sess->authHash,
                    (TPM_CC)cmdCode,
                    rpBytes, rpBytesSz, rpHash, &rpHashSz);
                if (cryptoRc != 0) {
                    rspCryptoFailure = 1;
                    wc_ForceZero(hmacBuf, sizeof(hmacBuf));
                    break;
                }

                /* Compute and append response HMAC.
                 * authValue is the auth of the j-th command entity handle,
                 * but only for authorization sessions (j < authHandleCnt).
                 * Extra sessions (param enc only) use empty authValue. */
                if (rpHashSz > 0 && digestSz > 0) {
                    const byte* authVal = NULL;
                    int authValSz = 0;
                    /* Look up entity authValue from j-th command handle,
                     * only for authorization sessions */
                    if (j < entry->authHandleCnt && j < cmdHandleCnt) {
                        FwLookupEntityAuth(ctx, cmdHandles[j],
                            &authVal, &authValSz);
                    }
                #ifdef WOLFTPM_MLDSA
                    if (j == 0 && signSeqAuth.size > 0) {
                        authVal = signSeqAuth.buffer;
                        authValSz = signSeqAuth.size;
                    }
                #endif
                    /* Policy sessions: include authValue in HMAC key only for
                     * PolicyPassword (with sessionKey) or PolicyAuthValue */
                    if (sess->sessionType == TPM_SE_POLICY &&
                        !sess->isPasswordPolicy && !sess->isAuthValuePolicy) {
                        authVal = NULL;
                        authValSz = 0;
                    }
                    if (cmdAuths[j].omitAuthValue) {
                        authVal = NULL;
                        authValSz = 0;
                    }
                    /* An Empty Buffer command HMAC with an empty key gets
                     * an Empty Buffer response HMAC (Part 1 Sec.17.6.15) */
                    if (cmdAuths[j].cmdHmacSize == 0 &&
                            sess->sessionKey.size == 0 && authValSz == 0) {
                        cryptoRc = 0;
                    }
                    else {
                        cryptoRc = FwComputeSessionHmac(sess, rpHash,
                            rpHashSz, rspAttribs, authVal, authValSz, NULL,
                            NULL, 1 /* isResponse */, hmacBuf, &hmacSz);
                    }
                    if (cryptoRc != 0) {
                        rspCryptoFailure = 1;
                        wc_ForceZero(hmacBuf, sizeof(hmacBuf));
                        break;
                    }
                }
                TPM2_Packet_AppendU16(&rspPkt, (UINT16)hmacSz);
                if (hmacSz > 0) {
                    TPM2_Packet_AppendBytes(&rspPkt, hmacBuf, hmacSz);
                }
                wc_ForceZero(hmacBuf, sizeof(hmacBuf));
            }
        }
        wc_ForceZero(rpHash, sizeof(rpHash));

        /* The handler has already committed its state. If the authenticated
         * response cannot be delivered, invalidate its sessions so the
         * command cannot be replayed with an old nonce. */
        if (rspCryptoFailure || rspPkt.overflow) {
            rspCryptoFailure = 1;
            for (j = 0; j < cmdAuthCnt; j++) {
                if (cmdAuths[j].sess != NULL) {
                    if (cmdAuths[j].sess == pendingFlushSess) {
                        pendingFlushSess = NULL;
                    }
                    FwFreeSession(ctx, cmdAuths[j].sess);
                    cmdAuths[j].sess = NULL;
                }
            }
            if (entry->outHandleCnt > 0 && rspHandleEnd <= rspPkt.pos) {
                FwFreeCreatedHandle(ctx,
                    FwLoadU32BE(rspBuf + TPM2_HEADER_SIZE));
            }
            if (rspPkt.pos > 0 && rspPkt.pos <= rspCap) {
                wc_ForceZero(rspBuf, (word32)rspPkt.pos);
            }
            *rspSize = 0;
        }
        else {
            /* Finalize response header */
            FwRspFinalize(&rspPkt, TPM_ST_SESSIONS, TPM_RC_SUCCESS);
            *rspSize = rspPkt.pos;

            /* TCG Part 4 UpdateInternalSession records a new startTime when
             * nonceTPM rolls and resets policy data after authorizing use. */
            for (j = 0; j < cmdAuthCnt; j++) {
                FWTPM_Session* sess = cmdAuths[j].sess;
                if (sess != NULL &&
                        (cmdAuths[j].attributes &
                            TPMA_SESSION_continueSession) &&
                        sess->sessionType == TPM_SE_POLICY) {
                #ifndef FWTPM_NO_POLICY
                    if (j < entry->authHandleCnt) {
                        FwResetPolicyData(sess);
                    }
                #endif
                    sess->startTime = FwTimeMs(ctx);
                    /* A pending timeout stays in the epoch it was set in */
                    if (sess->timeout == 0) {
                        sess->timeEpochCount = FwTimeEpoch(ctx);
                    }
                }
            }
        }
    }

    /* Per TPM 2.0 spec Part 1 Section 19.6.4: flush sessions where the caller
     * did NOT set the continueSession bit in the command attributes.
     * This must happen AFTER the response auth area is built, and only when
     * the command succeeded (Part 2 Sec.8.4, Table 38). */
    for (pj = 0; rc == TPM_RC_SUCCESS && pj < cmdAuthCnt; pj++) {
        if (cmdAuths[pj].sess != NULL &&
            !(cmdAuths[pj].attributes & TPMA_SESSION_continueSession)) {
            if (cmdAuths[pj].sess == pendingFlushSess) {
                pendingFlushSess = NULL;
            }
            FwFreeSession(ctx, cmdAuths[pj].sess);
        }
    }

    /* FlushContext succeeds before response authorization is generated, but
     * its session target must not be released until that work is complete. */
    FwFreeSession(ctx, pendingFlushSess);

#ifndef FWTPM_NO_HASH_CMDS
    if (pendingFlushHashSeq != NULL) {
        FwFreeHashSeq(pendingFlushHashSeq);
    }
#endif

#ifdef WOLFTPM_MLDSA
    TPM2_ForceZero(&signSeqAuth, sizeof(signSeqAuth));
#endif

    /* Deferred clear: flush transient objects after response auth is built. */
    if (ctx->pendingClear) {
        int nvRc;
        int flush = ctx->pendingClear;
        ctx->pendingClear = 0;
        if (flush & FW_PENDING_FLUSH_OWNER) {
            FwFlushHierarchyObjects(ctx, TPM_RH_OWNER);
        }
        if (flush & FW_PENDING_FLUSH_ENDORSEMENT) {
            FwFlushHierarchyObjects(ctx, TPM_RH_ENDORSEMENT);
        }
        if (flush & FW_PENDING_FLUSH_PLATFORM) {
            FwFlushHierarchyObjects(ctx, TPM_RH_PLATFORM);
        }
        nvRc = FWTPM_NV_Save(ctx);
        if (nvRc != TPM_RC_SUCCESS) {
            TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
            return nvRc;
        }
    }

    TPM2_ForceZero(cmdAuths, sizeof(cmdAuths));
    return rspCryptoFailure ? TPM_RC_FAILURE : TPM_RC_SUCCESS;
}

int FWTPM_ProcessCommand(FWTPM_CTX* ctx,
    const byte* cmdBuf, int cmdSize,
    byte* rspBuf, int* rspSize, int locality)
{
    int rc;

    rc = FwProcessCommand(ctx, cmdBuf, cmdSize, rspBuf, rspSize, locality);
    if (ctx != NULL) {
        FwPersistentCollapse(ctx);
    }
    return rc;
}

#endif /* WOLFTPM_FWTPM */
