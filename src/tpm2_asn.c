/* tpm2_asn.c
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

#include <wolftpm/tpm2_asn.h>
#include <wolftpm/tpm2_wrap.h>

#ifndef WOLFTPM2_NO_ASN

/* Helper to trim leading zeros when not required  */
byte* TPM2_ASN_TrimZeros(byte* in, word32* len)
{
    word32 idx = 0;
    while (idx+1U < *len && in[idx] == 0U && (in[idx+1U] & 0x80U) == 0U) {
        idx++;
    }
    *len -= idx;
    return in + idx;
}

int TPM2_ASN_GetLength_ex(const uint8_t* input, word32* inOutIdx, int* len,
                           word32 maxIdx, int check)
{
    word32  length = 0;
    word32  idx = *inOutIdx;
    byte    b;

    *len = 0;    /* default length */

    if ((idx + 1U) > maxIdx) {
        return TPM_RC_ASN_INSUFFICIENT;
    }

    b = input[idx];
    idx++;
    if (b >= TPM2_ASN_LONG_LENGTH) {
        word32 bytes = (word32)b & 0x7FU;
        /* DER does not allow BER indefinite-length (0x80 => bytes == 0) */
        if (bytes == 0U || bytes > 3U || (idx + bytes) > maxIdx) {
            return TPM_RC_ASN_INSUFFICIENT;
        }
        while (bytes-- != 0U) {
            b = input[idx];
            idx++;
            length = (length << 8) | b;
        }
    }
    else {
        length = b;
    }

    if (check != 0 && (idx + length) > maxIdx) {
        return TPM_RC_ASN_INSUFFICIENT;
    }

    *inOutIdx = idx;
    if (length > 0U) {
        *len = (int)length;
    }

    return (int)length;
}

int TPM2_ASN_GetLength(const uint8_t* input, word32* inOutIdx, int* len,
                           word32 maxIdx)
{
    return TPM2_ASN_GetLength_ex(input, inOutIdx, len, maxIdx, 1);
}

/*!
    \ingroup ASN
    \brief Decodes ASN.1 tag and length
    \param input Buffer containing ASN.1 data
    \param tag Expected ASN.1 tag value
    \param inOutIdx Current position in buffer, updated to new position
    \param len Decoded length value
    \param maxIdx Maximum allowed index in buffer
    \return Length on success, TPM_RC_ASN_VALUE on tag mismatch, TPM_RC_ASN_INSUFFICIENT on buffer error
*/
static int TPM2_ASN_GetHeader(const uint8_t* input, byte tag, word32* inOutIdx, int* len,
                        word32 maxIdx)
{
    word32 idx = *inOutIdx;
    byte   b;
    int    length;
    int    rc;

    if ((idx + 1U) > maxIdx) {
        return TPM_RC_ASN_INSUFFICIENT;
    }

    b = input[idx];
    idx++;
    if (b != tag) {
        return TPM_RC_ASN_VALUE;
    }

    rc = TPM2_ASN_GetLength(input, &idx, &length, maxIdx);
    if (rc < 0) {
        return rc;
    }

    *len      = length;
    *inOutIdx = idx;
    return length;
}

int TPM2_ASN_DecodeTag(const uint8_t* input, int inputSz,
    int* inOutIdx, int* tag_len, uint8_t tag)
{
    word32 idx;
    int rc;

    if (inputSz < 0 || *inOutIdx < 0) {
        return TPM_RC_ASN_INSUFFICIENT;
    }
    idx = (word32)*inOutIdx;
    rc = TPM2_ASN_GetHeader(input, tag, &idx, tag_len, (word32)inputSz);
    if (rc >= 0) {
        *inOutIdx = (int)idx;
        rc = 0;
    }
    return rc;
}

int TPM2_ASN_RsaDecodeSignature(uint8_t** pInput, int inputSz)
{
    int rc;
    uint8_t* input;
    int idx = 0;
    int tot_len, algo_len = 0, digest_len = 0;
    int sequenceEnd = 0;

    if (pInput == NULL || *pInput == NULL || inputSz <= 0) {
        return TPM_RC_ASN_VALUE;
    }

    input = *pInput;

    rc = TPM2_ASN_DecodeTag(input, inputSz, &idx, &tot_len,
        (TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED));
    if (rc == 0) {
        sequenceEnd = idx + tot_len;
        if (sequenceEnd != inputSz) {
            rc = TPM_RC_ASN_VALUE;
        }
    }
    if (rc == 0) {
        rc = TPM2_ASN_DecodeTag(input, sequenceEnd, &idx, &algo_len,
            (TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED));
    }
    if (rc == 0) {
        if (idx + algo_len > sequenceEnd) {
            rc = TPM_RC_ASN_VALUE;
        }
        else {
            idx += algo_len;
        }
    }
    if (rc == 0) {
        rc = TPM2_ASN_DecodeTag(input, sequenceEnd, &idx, &digest_len,
            TPM2_ASN_OCTET_STRING);
    }
    if (rc == 0) {
        if (idx + digest_len != sequenceEnd) {
            rc = TPM_RC_ASN_VALUE;
        }
        else {
            *pInput = &input[idx];
            rc = digest_len;
        }
    }
    return rc;
}

int TPM2_ASN_DecodeX509Cert(uint8_t* input, int inputSz,
    DecodedX509* x509)
{
    int rc = 0;
    word32 idx = 0, sigAlgEnd = 0, nameBegin = 0;
    word32 tbsSigAlgBegin = 0, tbsSigAlgSz = 0;
    word32 outerSigAlgBegin = 0, outerSigAlgSz = 0;
    int tot_len, cert_len = 0, len = 0, pubkey_len = 0, sig_len = 0;
    byte sigParamTag = 0;

    if (input == NULL || x509 == NULL || inputSz < 0) {
        rc = TPM_RC_ASN_VALUE;
    }

    /* Decode outer SEQUENCE */
    if (rc == 0) {
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &tot_len, (word32)inputSz);
    }

    /* Store certificate location */
    if (rc >= 0) {
        x509->certBegin = idx;
        x509->cert = &input[idx];

        /* Decode certificate SEQUENCE */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &cert_len, (word32)inputSz);
    }

    if (rc >= 0) {
        x509->certSz = (word32)cert_len + (idx - x509->certBegin);

        /* Decode version */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_CONTEXT_SPECIFIC | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
    }

    if (rc >= 0) {
        if (len <= 0 || idx >= (word32)inputSz) {
            rc = TPM_RC_ASN_VALUE;
        }
    }

    if (rc >= 0) {
        /* check version tag is INTEGER */
        if (input[idx] != TPM2_ASN_INTEGER) {
            rc = TPM_RC_ASN_VALUE;
        }
    }

    if (rc >= 0) {
        idx += (word32)len; /* skip version */

        /* Skip serial number */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_INTEGER, &idx, &len,
            (word32)inputSz);
    }

    if (rc >= 0) {
        idx += (word32)len; /* skip serial */

        /* Skip algorithm identifier */
        tbsSigAlgBegin = idx;
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
    }

    if (rc >= 0) {
        tbsSigAlgSz = idx - tbsSigAlgBegin + (word32)len;
        idx += (word32)len; /* skip signature oid */

        /* Issuer */
        x509->issuer = &input[idx];
        nameBegin = idx;
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
    }

    if (rc >= 0) {
        idx += (word32)len; /* skip issuer */
        x509->issuerSz = idx - nameBegin;

        /* Skip validity */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
    }

    if (rc >= 0) {
        idx += (word32)len; /* skip validity */

        /* Subject */
        x509->subject = &input[idx];
        nameBegin = idx;
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
    }

    if (rc >= 0) {
        idx += (word32)len; /* skip subject */
        x509->subjectSz = idx - nameBegin;
        /* subject public key info */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
    }
    if (rc >= 0) {
        /* cert - subject public key alg oid */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
    }
    if (rc >= 0) {
        idx += (word32)len; /* skip alg oid */
        /* Get public key */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_BIT_STRING, &idx, &pubkey_len,
            (word32)inputSz);
    }

    if (rc >= 0) {
        /* skip leading zero for bit string */
        if (pubkey_len > 0 && input[idx] == 0x00U) {
            idx++;
            pubkey_len--;
        }
        x509->publicKey = &input[idx];
        x509->pubKeySz = (word32)pubkey_len;

        /* Get signature algorithm */
        idx = x509->certBegin + x509->certSz;
        outerSigAlgBegin = idx;
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                               &idx, &len, (word32)inputSz);
        if (rc >= 0) {
            sigAlgEnd = idx + (word32)len;
            outerSigAlgSz = sigAlgEnd - outerSigAlgBegin;
            if (outerSigAlgSz != tbsSigAlgSz ||
                    XMEMCMP(input + outerSigAlgBegin,
                        input + tbsSigAlgBegin, outerSigAlgSz) != 0) {
                rc = TPM_RC_ASN_VALUE;
            }
        }
    }

    if (rc >= 0) {
        /* signature oid */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_OBJECT_ID, &idx, &len,
            (word32)inputSz);
    }

    if (rc >= 0) {
        idx += (word32)len; /* skip oid */
        if (idx < sigAlgEnd) {
            sigParamTag = input[idx];
            if (sigParamTag != TPM2_ASN_TAG_NULL &&
                    sigParamTag !=
                        (TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED)) {
                rc = TPM_RC_ASN_VALUE;
            }
            else {
                rc = TPM2_ASN_GetHeader(input, sigParamTag, &idx, &len,
                    sigAlgEnd);
                if (rc >= 0 && sigParamTag == TPM2_ASN_TAG_NULL && len != 0) {
                    rc = TPM_RC_ASN_VALUE;
                }
                if (rc >= 0) {
                    idx += (word32)len;
                }
            }
        }
        if (rc >= 0 && idx != sigAlgEnd) {
            rc = TPM_RC_ASN_VALUE;
        }
    }

    if (rc >= 0) {
        /* Get signature */
        rc = TPM2_ASN_GetHeader(input, TPM2_ASN_BIT_STRING, &idx, &sig_len,
            (word32)inputSz);
    }

    if (rc >= 0) {
        /* skip leading zero for bit string */
        if (sig_len > 0 && input[idx] == 0x00U) {
            idx++;
            sig_len--;
        }
        /* signature */
        x509->sigSz = (word32)sig_len;
        x509->signature = &input[idx];
        rc = TPM_RC_SUCCESS;
    }

    if (rc != TPM_RC_SUCCESS && x509 != NULL) {
        (void)XMEMSET(x509, 0, sizeof(*x509));
    }
    return rc;
}

int TPM2_ASN_GetNameAttr(const uint8_t* name, word32 nameSz,
    const uint8_t* oid, word32 oidSz, const uint8_t** value, word32* valueSz)
{
    int rc;
    int len, setLen, attrLen, oidLen;
    int match;
    word32 idx = 0, nameEnd, setEnd, attrEnd;

    if (name == NULL || oid == NULL || oidSz == 0U || value == NULL ||
            valueSz == NULL) {
        return TPM_RC_ASN_VALUE;
    }

    /* Name ::= SEQUENCE OF RelativeDistinguishedName */
    rc = TPM2_ASN_GetHeader(name, TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED,
                           &idx, &len, nameSz);
    if (rc < 0) {
        return rc;
    }
    nameEnd = idx + (word32)len;

    while (idx < nameEnd) {
        /* RelativeDistinguishedName ::= SET OF AttributeTypeAndValue */
        rc = TPM2_ASN_GetHeader(name, TPM2_ASN_SET | TPM2_ASN_CONSTRUCTED,
                               &idx, &setLen, nameEnd);
        if (rc < 0) {
            return rc;
        }
        setEnd = idx + (word32)setLen;

        while (idx < setEnd) {
            /* AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY } */
            rc = TPM2_ASN_GetHeader(name,
                    TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED, &idx, &attrLen,
                    setEnd);
            if (rc < 0) {
                return rc;
            }
            attrEnd = idx + (word32)attrLen;

            rc = TPM2_ASN_GetHeader(name, TPM2_ASN_OBJECT_ID, &idx, &oidLen,
                                   attrEnd);
            if (rc < 0) {
                return rc;
            }
            match = 0;
            if ((word32)oidLen == oidSz &&
                    XMEMCMP(&name[idx], oid, oidSz) == 0) {
                match = 1;
            }
            idx += (word32)oidLen;

            /* value must be exactly one TLV filling the rest of the SEQUENCE */
            if (idx >= attrEnd) {
                return TPM_RC_ASN_VALUE;
            }
            idx++; /* any string tag */
            rc = TPM2_ASN_GetLength(name, &idx, &len, attrEnd);
            if (rc < 0) {
                return rc;
            }
            if (idx + (word32)len != attrEnd) {
                return TPM_RC_ASN_VALUE;
            }
            if (match != 0) {
                *value = &name[idx];
                *valueSz = (word32)len;
                return 0;
            }
            idx = attrEnd;
        }
    }

    return TPM_RC_ASN_VALUE;
}

int TPM2_ASN_DecodeRsaPubKey(uint8_t* input, int inputSz,
    TPM2B_PUBLIC* pub)
{
    int rc;
    int idx = 0;
    int tot_len, mod_len = 0, exp_len = 0;

    rc = TPM2_ASN_DecodeTag(input, inputSz, &idx, &tot_len,
        (TPM2_ASN_SEQUENCE | TPM2_ASN_CONSTRUCTED));
    if (rc == 0) {
        rc = TPM2_ASN_DecodeTag(input, inputSz, &idx, &mod_len, TPM2_ASN_INTEGER);
    }
    if (rc == 0) {
        /* Validate mod_len and idx before accessing input buffer. Without
         * this guard a length-0 INTEGER followed by no bytes would let
         * mod_len underflow from 0 to -1 below, bypassing the size check
         * via signed comparison and passing SIZE_MAX to XMEMCPY. */
        if (mod_len <= 0 || idx >= inputSz) {
            rc = -1;
        }
    }
    if (rc == 0) {
        if (input[idx] == 0x00U) {
            idx++;
            mod_len--;
        }
        if (mod_len > (int)sizeof(pub->publicArea.unique.rsa.buffer)) {
            rc = -1;
        }
    }
    if (rc == 0) {
        pub->publicArea.parameters.rsaDetail.keyBits =
            (UINT16)((word32)mod_len * 8U);
        pub->publicArea.unique.rsa.size = (UINT16)mod_len;
        (void)XMEMCPY(pub->publicArea.unique.rsa.buffer, &input[idx],
            (size_t)mod_len);
    }
    if (rc == 0) {
        idx += mod_len;
        rc = TPM2_ASN_DecodeTag(input, inputSz, &idx, &exp_len, TPM2_ASN_INTEGER);
    }
    if (rc == 0) {
        /* Validate exp_len and idx before accessing input buffer */
        if (exp_len <= 0 || idx >= inputSz) {
            rc = -1;
        }
    }
    if (rc == 0) {
        if (input[idx] == 0x00U) {
            idx++;
            exp_len--;
        }
        if (exp_len > (int)sizeof(pub->publicArea.parameters.rsaDetail.exponent)) {
            rc = -1;
        }
    }
    if (rc == 0) {
        pub->publicArea.parameters.rsaDetail.exponent =
            wolfTPM2_RsaKey_Exponent(&input[idx], (word32)exp_len);
    }
    return rc;
}

int TPM2_ASN_RsaUnpadPkcsv15(uint8_t** pSig, int* sigSz)
{
    int rc = -1;
    uint8_t* sig = *pSig;
    int idx = 0;

    if (*sigSz < 3) {
        return rc;
    }

    if (sig[0] == 0x00U && sig[1] == 0x01U) {
        idx = 2;
        while (idx < *sigSz) {
            if (sig[idx] != 0xFFU) {
                break;
            }
            idx++;
        }
        /* Require the null separator to be in bounds (avoids a 1-byte
         * over-read) and at least 8 padding bytes per PKCS#1 v1.5 Sec.9.2
         * (also rejects the all-0xFF Bleichenbacher variant). */
        if (idx < *sigSz && (idx - 2) >= 8 && sig[idx] == 0x00U) {
            rc = 0;
            idx++;
            *pSig = &sig[idx];
            *sigSz -= idx;
        }
    }
    return rc;
}

#endif /* !WOLFTPM2_NO_ASN */
