/* fwtpm_hvc_core.h
 *
 * Monitor-call logic of the fwTPM HVC driver (tpm_fwtpm_hvc.c), with no
 * kernel interfaces so tests/hvc/fwtpm_hvc_drv_tests.c can run it against a
 * simulated monitor. The includer provides u8, u64, size_t, ssize_t, the E*
 * error codes, memcpy, memzero_explicit, min, WRITE_ONCE,
 * get_unaligned_be32, struct arm_smccc_res and:
 *   FWTPM_HVC_SMC(fn, a1, a2, res)  issue a monitor call
 *   FWTPM_HVC_SMC_RESUME(res)       resume a preempted call
 *   FWTPM_HVC_YIELD()               let the kernel run between resumes
 *   FWTPM_HVC_BUSY_WAIT()           wait before retrying a busy monitor
 *   fwtpm_hvc_nv_changed()          the NV generation changed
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

#ifndef FWTPM_HVC_CORE_H
#define FWTPM_HVC_CORE_H

/* Must match wolftpm/fwtpm/fwtpm_hvc.h */
#define FWTPM_HVC_INFO		0xC6005400U
#define FWTPM_HVC_COMMAND	0xC6005401U
#define FWTPM_HVC_RESUME	0xC6005402U
#define FWTPM_HVC_NV_EXPORT	0xC6005403U
#define FWTPM_HVC_NV_INFO	0xC6005404U
#define FWTPM_HVC_MAGIC		0x4D505457U
#define FWTPM_HVC_BUF_SIZE	8192
#define FWTPM_HVC_PREEMPTED	1
#define FWTPM_HVC_E_BUSY	(-3)
#define FWTPM_HVC_NV_PERSISTENT	0x1U
#define FWTPM_HVC_NV_DEVICE_KEY	0x2U
#define FWTPM_NV_MAX		(1024 * 1024)

#define FWTPM_BUSY_RETRIES	1000

/* The buffers shared with the monitor and the NV state it reports */
struct fwtpm_hvc_core {
	u8 *buf;		/* command and response */
	unsigned long phys;
	unsigned long nv_flags;
	u8 *nv_buf;		/* sealed NV image */
	unsigned long nv_phys;
	size_t nv_max;
	u64 nv_gen;		/* generation reported by the last call */
};

/* A response held for read(), which may take it in several parts */
struct fwtpm_hvc_rsp {
	size_t len;
	size_t off;		/* bytes already read */
	u8 buf[FWTPM_HVC_BUF_SIZE];
};

static void fwtpm_hvc_nv_changed(struct fwtpm_hvc_core *core);

/* Issue fn and resume it until it completes. The caller serializes calls and
 * has filled the shared buffer when needed. */
static void fwtpm_hvc_call(struct fwtpm_hvc_core *core, unsigned long fn,
			   unsigned long a1, unsigned long a2,
			   struct arm_smccc_res *res)
{
	FWTPM_HVC_SMC(fn, a1, a2, res);
	while (res->a0 == FWTPM_HVC_PREEMPTED) {
		FWTPM_HVC_YIELD();
		FWTPM_HVC_SMC_RESUME(res);
	}
	if ((long)res->a0 != FWTPM_HVC_E_BUSY &&
	    (core->nv_flags & FWTPM_HVC_NV_PERSISTENT) &&
	    res->a2 != core->nv_gen) {
		WRITE_ONCE(core->nv_gen, res->a2);
		fwtpm_hvc_nv_changed(core);
	}
}

/* Run one command. cmd and rsp may be the same buffer. */
static int fwtpm_hvc_xfer_locked(struct fwtpm_hvc_core *core, const u8 *cmd,
				 size_t len, u8 *rsp, size_t rsp_max,
				 size_t *rsp_len)
{
	struct arm_smccc_res res;
	int tries = 0;
	int rc = 0;

	if (len > FWTPM_HVC_BUF_SIZE)
		return -E2BIG;

	do {
		memcpy(core->buf, cmd, len);
		fwtpm_hvc_call(core, FWTPM_HVC_COMMAND, core->phys, len, &res);
		if ((long)res.a0 != FWTPM_HVC_E_BUSY)
			break;
		FWTPM_HVC_BUSY_WAIT();
	} while (++tries < FWTPM_BUSY_RETRIES);

	if ((long)res.a0 == FWTPM_HVC_E_BUSY)
		rc = -EBUSY;
	else if (res.a0 != 0 || res.a1 > FWTPM_HVC_BUF_SIZE)
		rc = -EIO;
	else if (res.a1 > rsp_max)
		rc = -EMSGSIZE;
	else {
		memcpy(rsp, core->buf, res.a1);
		*rsp_len = res.a1;
	}
	memzero_explicit(core->buf, FWTPM_HVC_BUF_SIZE);
	return rc;
}

/* Seal the current NV state into core->nv_buf; returns its length. */
static ssize_t fwtpm_nv_export(struct fwtpm_hvc_core *core, u64 *gen)
{
	struct arm_smccc_res res;
	int tries = 0;

	do {
		fwtpm_hvc_call(core, FWTPM_HVC_NV_EXPORT, core->nv_phys,
			       core->nv_max, &res);
		if ((long)res.a0 != FWTPM_HVC_E_BUSY)
			break;
		FWTPM_HVC_BUSY_WAIT();
	} while (++tries < FWTPM_BUSY_RETRIES);

	if ((long)res.a0 == FWTPM_HVC_E_BUSY)
		return -EBUSY;
	if (res.a0 != 0 || res.a1 == 0 || res.a1 > core->nv_max)
		return -EIO;
	*gen = res.a2;
	return res.a1;
}

/* Send TPM2_Shutdown(CLEAR) and seal the NV with no other command in
 * between, so the image records an orderly shutdown. */
static ssize_t fwtpm_nv_shutdown_export(struct fwtpm_hvc_core *core,
					u64 *gen)
{
	static const u8 shutdown_clear[] = {
		0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x45,
		0x00, 0x00
	};
	u8 rsp[16];
	size_t rsp_len = 0;
	int rc;

	rc = fwtpm_hvc_xfer_locked(core, shutdown_clear,
				   sizeof(shutdown_clear), rsp, sizeof(rsp),
				   &rsp_len);
	if (rc != 0)
		return rc;
	if (rsp_len < 10 || get_unaligned_be32(rsp + 6) != 0)
		return -EIO;
	return fwtpm_nv_export(core, gen);
}

/* Hand the response kept for the TPM core to its recv(); it is taken once. */
static int fwtpm_hvc_rsp_take(u8 *rsp, size_t *rsp_len, u8 *buf, size_t count)
{
	size_t len = *rsp_len;

	*rsp_len = 0;
	if (len == 0)
		return -EIO;
	if (len > count) {
		memzero_explicit(rsp, len);
		return -EMSGSIZE;
	}
	memcpy(buf, rsp, len);
	memzero_explicit(rsp, len);
	return (int)len;
}

/* A new command replaces any response not read yet. */
static void fwtpm_rsp_reset(struct fwtpm_hvc_rsp *r)
{
	memzero_explicit(r->buf, r->len);
	r->len = 0;
	r->off = 0;
}

/* The command of len bytes in r->buf finished with rc. It may hold
 * authorization values: keep only the response. */
static void fwtpm_rsp_done(struct fwtpm_hvc_rsp *r, int rc, size_t len)
{
	if (rc != 0) {
		r->len = 0;
		memzero_explicit(r->buf, len);
	} else if (r->len < len) {
		memzero_explicit(r->buf + r->len, len - r->len);
	}
}

/* Bytes a read of len returns: a short read gets the start of the response
 * and leaves the rest for the next read, as /dev/tpm0 does. */
static size_t fwtpm_rsp_avail(const struct fwtpm_hvc_rsp *r, size_t len)
{
	return min(len, r->len - r->off);
}

/* n bytes were read; the response is cleared once all of it was. */
static void fwtpm_rsp_consume(struct fwtpm_hvc_rsp *r, size_t n)
{
	r->off += n;
	if (r->off == r->len)
		fwtpm_rsp_reset(r);
}

#endif /* FWTPM_HVC_CORE_H */
