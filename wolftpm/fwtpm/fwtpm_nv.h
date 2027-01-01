/* fwtpm_nv.h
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

#ifndef _FWTPM_NV_H_
#define _FWTPM_NV_H_

#ifdef WOLFTPM_FWTPM

#include <wolftpm/fwtpm/fwtpm.h>

#ifdef __cplusplus
    extern "C" {
#endif

#if defined(WOLFTPM_FWTPM_UNIT_TEST) && defined(FWTPM_TEST_NV_FILE) && \
    defined(FWTPM_TEST_NV_KEY_FILE)
/* The unit tests remove these files, and user_settings.h can name the ones of
 * a product */
#undef FWTPM_NV_FILE
#define FWTPM_NV_FILE FWTPM_TEST_NV_FILE
#undef FWTPM_NV_KEY_FILE
#define FWTPM_NV_KEY_FILE FWTPM_TEST_NV_KEY_FILE
#endif
/* NV storage file path */
#ifndef FWTPM_NV_FILE
#define FWTPM_NV_FILE "fwtpm_nv.bin"
#endif
/* Integrity key file of the FWTPM_NV_FILE journal */
#ifdef FWTPM_NV_KEY_FILE
#define FWTPM_NV_KEY_FILE_SET
#else
#define FWTPM_NV_KEY_FILE FWTPM_NV_FILE ".key"
#endif

/* NV file header magic and version */
#define FWTPM_NV_MAGIC     0x66775450  /* "fwTP" */
#define FWTPM_NV_VERSION   4           /* TLV journal format */
/* Format 5 journal, written through every NV HAL but the file backend unless
 * FWTPM_NV_FORMAT4 is defined: the MAC is a chained commit record, so a
 * commit never overwrites one before it. */
#define FWTPM_NV5_MAGIC    0x35545766  /* "fWT5" */
#define FWTPM_NV5_VERSION  5
#define FWTPM_NV5_HDR_SIZE 32
#define FWTPM_NV5_FLAG_TWO_REGIONS  0x0001
#define FWTPM_NV5_FLAG_APPEND_ONLY  0x0002
#define FWTPM_NV5_FLAG_STAGED       0x0004 /* behind a format 4 journal */
/* Reserved TPMA_NV bits [9:8] and [24:20]. */
#define FWTPM_NV_RESERVED_ATTR_MASK  0x01F00300UL

/* Hierarchy seed size (SHA-384 digest length) */
#define FWTPM_SEED_SIZE    TPM_SHA384_DIGEST_SIZE

/* Maximum NV region size (default 128 KB) */
#ifndef FWTPM_NV_MAX_SIZE
#define FWTPM_NV_MAX_SIZE  (128 * 1024)
#endif

/* PUBAREA_EST: largest enabled PQC pub key + 128 B TPMT_PUBLIC header
 * slack, or the 600 classical floor, or RSA's own 604 at 4096 bits. The
 * chip macros raise MAX_RSA_KEY_BITS whether or not RSA is built. */
#ifdef WOLFTPM_V185
    #if FWTPM_MAX_MLDSA_PUB_SIZE >= FWTPM_MAX_MLKEM_PUB_SIZE
        #define FWTPM_NV_PUBAREA_UNIQUE  FWTPM_MAX_MLDSA_PUB_SIZE
    #else
        #define FWTPM_NV_PUBAREA_UNIQUE  FWTPM_MAX_MLKEM_PUB_SIZE
    #endif
    #if FWTPM_NV_PUBAREA_UNIQUE > 472   /* 600 - 128 = classical floor */
        #define FWTPM_NV_PUBAREA_EST  (FWTPM_NV_PUBAREA_UNIQUE + 128)
    #elif !defined(NO_RSA) && ((MAX_RSA_KEY_BITS / 8) + 128) > 600
        #define FWTPM_NV_PUBAREA_EST  ((MAX_RSA_KEY_BITS / 8) + 128)
    #else
        #define FWTPM_NV_PUBAREA_EST  600
    #endif
#elif !defined(NO_RSA) && ((MAX_RSA_KEY_BITS / 8) + 128) > 600
#define FWTPM_NV_PUBAREA_EST   ((MAX_RSA_KEY_BITS / 8) + 128)
#else
#define FWTPM_NV_PUBAREA_EST   600
#endif
#define FWTPM_NV_NAME_EST       66   /* 2 (alg) + 64 (SHA-512 digest) */
#define FWTPM_NV_AUTH_EST       68   /* 2 (size) + 2 (alg) + 64 (digest) */

/* Initial size of the TLV entry value buffer, sized for the PCR state. The
 * saver and the loader grow it for a larger record (PCR auth, NV index,
 * persistent object). */
#define FWTPM_NV_MAX_ENTRY (IMPLEMENTATION_PCR * FWTPM_PCR_BANKS * \
                            TPM_MAX_DIGEST_SIZE + 4)

/* NV HAL type alias - struct defined in fwtpm.h as part of FWTPM_CTX */
typedef struct FWTPM_NV_HAL_S FWTPM_NV_HAL;

/* NV file header (stored at start of NV image) */
typedef struct FWTPM_NV_HEADER {
    UINT32 magic;
    UINT32 version;
    UINT32 writePos;    /* Current write position (next append offset) */
    UINT32 maxSize;     /* Total NV region size */
} FWTPM_NV_HEADER;

/* --- TLV Tag definitions ---
 * Each NV entry is: [UINT16 tag][UINT16 length][byte value[length]]
 * Tags 0x0000 = invalid/deleted, 0xFFFF = free space (erased flash).
 * For multi-instance tags (NV index, persistent, cache), the value
 * starts with a UINT32 handle for identification. */

#define FWTPM_NV_TAG_FREE              0xFFFF  /* Erased flash */
#define FWTPM_NV_TAG_INVALID           0x0000  /* Sentinel/deleted */

/* Append-only MAC checkpoint: HMAC over the body before it + 0xFF pad in the
 * value; skipped on replay. */
#define FWTPM_NV_TAG_MAC               0x00F0

/* Format 5 commit record: the chained HMAC over everything since the record
 * before it, the UINT32 generation, then 0xFF pad up to the write granule. */
#define FWTPM_NV_TAG_COMMIT            0x00F1
/* Format 5 void record (value: UINT32 from, UINT32 to, HMAC, pad), written
 * at to on write-once media: the bytes from..to are the tail of a commit
 * that was cut and are not part of the journal. */
#define FWTPM_NV_TAG_VOID              0x00F2

/* Hierarchy seeds (48 bytes each) */
#define FWTPM_NV_TAG_OWNER_SEED        0x0001
#define FWTPM_NV_TAG_ENDORSEMENT_SEED  0x0002
#define FWTPM_NV_TAG_PLATFORM_SEED     0x0003

/* Hierarchy auth values (variable: 0-48 bytes) */
#define FWTPM_NV_TAG_OWNER_AUTH        0x0010
#define FWTPM_NV_TAG_ENDORSEMENT_AUTH  0x0011
#define FWTPM_NV_TAG_PLATFORM_AUTH     0x0012
#define FWTPM_NV_TAG_LOCKOUT_AUTH      0x0013

/* PCR state (all banks + counter) */
#define FWTPM_NV_TAG_PCR_STATE         0x0020
#define FWTPM_NV_TAG_PCR_AUTH          0x0025  /* Per-PCR auth/policy state */

/* Flags (disableClear, DA params, etc.) */
#define FWTPM_NV_TAG_FLAGS             0x0030
#define FWTPM_NV_TAG_SHUTDOWN_STATE    0x0031

/* Hierarchy policies (value: UINT32 hierarchy + UINT16 alg + digest) */
#define FWTPM_NV_TAG_HIERARCHY_POLICY  0x0035

/* Clock checkpoint (value: UINT64 Clock in ms, HAL time plus clockOffset,
 * survives reboot) */
#define FWTPM_NV_TAG_CLOCK             0x0038

/* NV indices (value starts with UINT32 nvHandle) */
#define FWTPM_NV_TAG_NV_INDEX          0x0040
#define FWTPM_NV_TAG_NV_INDEX_DEL      0x0041
/* TPM2_NV_GlobalWriteLock (no value): sets TPMA_NV_WRITELOCKED on every
 * TPMA_NV_GLOBALLOCK index replayed before it. One record, so the lock is
 * committed for all of them or for none. */
#define FWTPM_NV_TAG_NV_GLOBAL_LOCK    0x0042
/* An external NV index (TPM_HT_EXTERNAL_NV), same value as NV_INDEX. A
 * separate tag so a build without external index support skips the record
 * rather than failing the load on an out-of-range handle. */
#define FWTPM_NV_TAG_NV_INDEX_EXT      0x0043

/* Persistent objects (value starts with UINT32 handle) */
#define FWTPM_NV_TAG_PERSISTENT        0x0050
#define FWTPM_NV_TAG_PERSISTENT_DEL    0x0051

/* Settable feature configuration (value: per-config enable/lock byte pairs,
 * in TPM_PT_CONFIG_* order). Its own tag rather than extra fields on
 * FWTPM_NV_TAG_FLAGS, whose length is validated exactly; an older reader
 * skips an unknown tag, so the journal stays readable both ways. */
#define FWTPM_NV_TAG_CONFIGS           0x0039

/* Command audit (value: UINT16 auditHashAlg + UINT32 auditCounter low and
 * high words + the audited command bitmap, bit (commandCode - TPM_CC_FIRST)).
 * A bitmap of another length is read for the bytes both sides share. */
#define FWTPM_NV_TAG_AUDIT             0x003A

/* Command audit digest (value: the digest, in the hash of the preceding
 * FWTPM_NV_TAG_AUDIT). Written by Shutdown(STATE) when not empty. */
#define FWTPM_NV_TAG_AUDIT_DIGEST      0x003B

/* Primary cache (value: UINT32 hierarchy + byte[32] templateHash + ...) */
#define FWTPM_NV_TAG_PRIMARY_CACHE     0x0060
#define FWTPM_NV_TAG_PRIMARY_CACHE_DEL 0x0061

/** @defgroup wolfTPM_fwTPM_NV wolfTPM fwTPM NV Storage
 *
 * NV (non-volatile) storage API for the fwTPM. The default backend is
 * a single file (fwtpm_nv.bin) that holds a TLV journal of all state
 * that must survive reboot: hierarchy seeds, auth values, PCR state,
 * NV indices, persistent objects, and the primary-key cache.
 *
 * Embedded platforms register a raw read/write/erase HAL via
 * FWTPM_NV_SetHAL; the same journal format is used on flash / EEPROM.
 */

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Initialize the NV subsystem. Loads an existing journal (via
    the file backend or the registered HAL) or creates a new empty one.
    Unless it writes in place (Windows, FWTPM_NV_FILE_NO_ATOMIC), the file
    backend replaces its journal file atomically on every commit, so a
    journal file that is there but does not load is damaged: it is left as
    it is and an error is returned. Blank media (no file, an empty file, or
    one that reads as erased) start with new seeds.

    \return 0 on success
    \return a nonzero error code on I/O or format error, or on a damaged
        journal file

    \param ctx pointer to an initialized FWTPM_CTX

    \sa FWTPM_NV_Save
    \sa FWTPM_NV_SetHAL
*/
WOLFTPM_API int FWTPM_NV_Init(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Compact the NV journal and write the full state. Called
    explicitly during shutdown or when the journal free space drops
    below the compaction threshold.

    \return 0 on success
    \return a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
*/
WOLFTPM_API int FWTPM_NV_Save(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Register a custom NV HAL after zeroing the context and before
    FWTPM_Init. FWTPM_Init preserves the registered HAL and initializes NV
    storage through it. Typical use is a flash / EEPROM driver on embedded
    targets.

    \return 0 on success
    \return BAD_FUNC_ARG if ctx or hal is NULL

    \param ctx pointer to an initialized FWTPM_CTX
    \param hal pointer to a caller-populated FWTPM_NV_HAL. The struct is
        copied, so it need not outlive this call, but anything hal.ctx points
        at must remain valid for the lifetime of the context. The caller MUST
        zero-initialize the struct (e.g. XMEMSET(&hal, 0, sizeof(hal)))
        before populating fields: the appendOnly bit-field and reserved bits
        must be 0 unless append-only mode is intentionally enabled, otherwise
        an indeterminate appendOnly bit can select write-once behavior.

    \sa FWTPM_NV_Init
*/
WOLFTPM_API int FWTPM_NV_SetHAL(FWTPM_CTX* ctx, FWTPM_NV_HAL* hal);

/* --- Targeted saves — append single entry to journal --- */

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append the three persistent hierarchy seeds (owner, endorsement,
    platform) to the NV journal. The null hierarchy seed is intentionally
    excluded because it is re-randomized and never persisted.

    \return 0 on success
    \return a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
*/
WOLFTPM_API int FWTPM_NV_SaveSeeds(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append a single hierarchy auth value to the NV journal.

    \return 0 on success
    \return a nonzero error code on I/O error
    \return BAD_FUNC_ARG if ctx is NULL
    \return TPM_RC_HIERARCHY for unknown hierarchy

    \param ctx pointer to an initialized FWTPM_CTX
    \param hierarchy one of TPM_RH_OWNER, TPM_RH_ENDORSEMENT,
        TPM_RH_PLATFORM, TPM_RH_LOCKOUT
*/
WOLFTPM_API int FWTPM_NV_SaveAuth(FWTPM_CTX* ctx, UINT32 hierarchy);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append the current PCR bank state and update counter.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
*/
WOLFTPM_API int FWTPM_NV_SavePcrState(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append per-PCR auth values and policies to the NV journal.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
*/
WOLFTPM_API int FWTPM_NV_SavePcrAuth(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append the flags blob (disableClear, DA parameters, etc.).

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
*/
WOLFTPM_API int FWTPM_NV_SaveFlags(FWTPM_CTX* ctx);
WOLFTPM_API int FWTPM_NV_SaveConfigs(FWTPM_CTX* ctx);
WOLFTPM_API int FWTPM_NV_SaveAudit(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append a checkpoint of the TPM Clock (HAL time plus the clock
    offset, in ms) to the NV journal so that time survives a reboot.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
*/
WOLFTPM_API int FWTPM_NV_SaveClock(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Record an orderly TPM2_Shutdown. An append-only journal appends
    the flags, the Clock checkpoint, the PCR state and audit digest of a
    Shutdown(STATE), and the orderly-state marker last, instead of the full
    save that erases and rewrites the journal. Other backends do a full save.
    The caller sets nvOrderly and shutdownStateSaved first. The DA orderly
    flag is set here, once the state is committed.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX

    \sa FWTPM_NV_Save
*/
WOLFTPM_API int FWTPM_NV_SaveShutdown(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append a single hierarchy policy (digest + alg) to the NV
    journal.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
    \param hierarchy one of TPM_RH_OWNER, TPM_RH_ENDORSEMENT,
        TPM_RH_PLATFORM, TPM_RH_LOCKOUT
*/
WOLFTPM_API int FWTPM_NV_SaveHierarchyPolicy(FWTPM_CTX* ctx,
    UINT32 hierarchy);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append the contents of one NV index slot to the NV journal.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
    \param slot index into ctx->nvIndices
*/
WOLFTPM_API int FWTPM_NV_SaveNvIndex(FWTPM_CTX* ctx, int slot);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Mark an NV index as deleted in the NV journal. Space is
    reclaimed on the next compaction.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
    \param nvHandle NV index handle (0x01xxxxxx)
*/
WOLFTPM_API int FWTPM_NV_DeleteNvIndex(FWTPM_CTX* ctx, UINT32 nvHandle);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Set TPMA_NV_WRITELOCKED on every NV index that has
    TPMA_NV_GLOBALLOCK. The change is appended to the NV journal as one
    record and applied to ctx->nvIndices only once that record is committed,
    so on error no index is locked.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
*/
WOLFTPM_API int FWTPM_NV_GlobalWriteLock(FWTPM_CTX* ctx);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append a persistent object slot to the NV journal.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
    \param slot index into ctx->persistent
*/
WOLFTPM_API int FWTPM_NV_SavePersistent(FWTPM_CTX* ctx, int slot);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Mark a persistent object as deleted in the NV journal.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
    \param handle persistent object handle (0x81xxxxxx)
*/
WOLFTPM_API int FWTPM_NV_DeletePersistent(FWTPM_CTX* ctx, UINT32 handle);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Append a primary-key cache entry to the NV journal. The
    primary-key cache ensures CreatePrimary is deterministic per seed.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
    \param slot index into ctx->primaryCache
*/
WOLFTPM_API int FWTPM_NV_SavePrimaryCache(FWTPM_CTX* ctx, int slot);

/*!
    \ingroup wolfTPM_fwTPM_NV
    \brief Record in the NV journal that a primary-key cache entry is gone,
    so a later journal replay does not restore it.

    \return 0 on success; a nonzero error code on I/O error

    \param ctx pointer to an initialized FWTPM_CTX
    \param slot index into ctx->primaryCache of an entry still in use
*/
WOLFTPM_API int FWTPM_NV_DeletePrimaryCache(FWTPM_CTX* ctx, int slot);

#ifdef FWTPM_STATE_RESUME_REQUIRES_COUNTER
/* Whether a journal that was put back is found at the start: it is format 5,
 * with an integrity key and a rollback counter. */
WOLFTPM_LOCAL int FWTPM_NV_HasRollbackCheck(const FWTPM_CTX* ctx);
/* Whether the rollback counter has moved to the last commit. Until then the
 * journal before that commit still loads. */
WOLFTPM_LOCAL int FWTPM_NV_IsCounted(const FWTPM_CTX* ctx);
#endif

#ifdef WOLFTPM_FWTPM_UNIT_TEST
/* A non-zero on keeps every NV HAL on the format 4 journal, for the tests
 * that need one written. */
void FWTPM_NV_TestFormat4(int on);
#ifdef FWTPM_STATE_RESUME_REQUIRES_COUNTER
/* A non-zero on lets every journal resume, for the tests of the resume
 * itself. */
void FWTPM_NV_TestAnyResume(int on);
#endif
#endif

#if defined(WOLFTPM_FWTPM_UNIT_TEST) && !defined(NO_FILESYSTEM)
/* Steps of the file backend reported to the unit-test fault hook. A step on
 * the key file has FWTPM_NV_TEST_KEY set. */
#define FWTPM_NV_TEST_CREATE    1
#define FWTPM_NV_TEST_WRITE     2
#define FWTPM_NV_TEST_TRUNCATE  3
#define FWTPM_NV_TEST_FSYNC     4
#define FWTPM_NV_TEST_RENAME    5
#define FWTPM_NV_TEST_UNLINK    6
#define FWTPM_NV_TEST_DIRSYNC   7
#define FWTPM_NV_TEST_KEY       0x10

typedef int (*FWTPM_NV_TestFileCb)(int step);

/* Whether a start refuses keyPath as the FWTPM_NV_KEY_FILE of nvPath because
 * one file would replace or remove the other */
int FWTPM_NV_TestKeyFileOverlaps(const char* nvPath, const char* keyPath);

/* Returned by the hook to fail one step as an I/O error would */
#define FWTPM_NV_TEST_IO_ERROR  2

/* The hook is called before each step. A non-zero return stops the backend
 * there, as a power cut would: that step and every later file operation fail
 * without reaching the files. FWTPM_NV_TEST_IO_ERROR fails that step only.
 * A non-zero dead starts it stopped. */
void FWTPM_NV_TestFileHook(FWTPM_NV_TestFileCb cb, int dead);
#endif

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFTPM_FWTPM */

#endif /* _FWTPM_NV_H_ */
