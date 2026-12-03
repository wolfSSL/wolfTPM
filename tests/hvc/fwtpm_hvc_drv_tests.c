/* fwtpm_hvc_drv_tests.c
 *
 * Host test of the fwTPM HVC Linux driver's monitor-call logic
 * (src/fwtpm/ports/hvc/linux/fwtpm_hvc_core.h) against a simulated monitor:
 * preempt and resume, busy retries, response checks, the NV generation, the
 * shutdown export and the raw device's response buffer.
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

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

typedef unsigned char u8;
typedef unsigned long long u64;

struct arm_smccc_res {
    unsigned long a0, a1, a2, a3;
};

#define memzero_explicit(p, n)  memset((p), 0, (n))
#define min(a, b)               ((a) < (b) ? (a) : (b))
#define WRITE_ONCE(x, v)        ((x) = (v))

static unsigned int get_unaligned_be32(const u8* p)
{
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
        ((unsigned int)p[2] << 8) | p[3];
}

static void mon_call(unsigned long fn, unsigned long a1, unsigned long a2,
    struct arm_smccc_res* res);
static void mon_resume(struct arm_smccc_res* res);

#define FWTPM_HVC_SMC(fn, a1, a2, res)  mon_call(fn, a1, a2, res)
#define FWTPM_HVC_SMC_RESUME(res)       mon_resume(res)
#define FWTPM_HVC_YIELD()               (mon.yields++)
#define FWTPM_HVC_BUSY_WAIT()           (mon.waits++)

/* The simulated monitor. Each call answers busy `busy` times (-1: always),
 * then comes back preempted `preempt` times before it completes with status
 * a0, the command response or NV image, and generation gen. */
static struct {
    int busy;
    int preempt;
    long a0;
    unsigned long a1;           /* reported length; 0: the real length */
    unsigned long gen;
    u8 rsp[32];
    size_t rspLen;
    u8 img[64];
    size_t imgLen;
    /* what the driver did */
    int calls, resumes, yields, waits, changed, exports;
    u8 cmd[32];
    size_t cmdLen;
    int pending;
    unsigned long pendingFn;
} mon;

#include "fwtpm_hvc_core.h"

static int failures;
static u8 shared[FWTPM_HVC_BUF_SIZE];
static u8 nvShared[64];
static struct fwtpm_hvc_core core;

static void fwtpm_hvc_nv_changed(struct fwtpm_hvc_core* c)
{
    (void)c;
    mon.changed++;
}

static void mon_finish(unsigned long fn, struct arm_smccc_res* res)
{
    size_t len;

    if (fn == FWTPM_HVC_NV_EXPORT) {
        mon.exports++;
        memcpy(core.nv_buf, mon.img, mon.imgLen);
        len = mon.imgLen;
    }
    else {
        memcpy(core.buf, mon.rsp, mon.rspLen);
        len = mon.rspLen;
    }
    res->a0 = (unsigned long)mon.a0;
    res->a1 = mon.a1 ? mon.a1 : len;
    res->a2 = mon.gen;
}

static void mon_call(unsigned long fn, unsigned long a1, unsigned long a2,
    struct arm_smccc_res* res)
{
    (void)a1;
    mon.calls++;
    if (fn == FWTPM_HVC_COMMAND && a2 <= sizeof(mon.cmd)) {
        memcpy(mon.cmd, core.buf, a2);
        mon.cmdLen = a2;
    }
    if (mon.busy != 0) {
        if (mon.busy > 0)
            mon.busy--;
        res->a0 = (unsigned long)(long)FWTPM_HVC_E_BUSY;
        res->a2 = mon.gen + 100;    /* not a generation: ignored */
        return;
    }
    if (mon.preempt > 0) {
        mon.pending = mon.preempt;
        mon.pendingFn = fn;
        res->a0 = FWTPM_HVC_PREEMPTED;
        return;
    }
    mon_finish(fn, res);
}

static void mon_resume(struct arm_smccc_res* res)
{
    mon.resumes++;
    if (--mon.pending > 0) {
        res->a0 = FWTPM_HVC_PREEMPTED;
        return;
    }
    mon_finish(mon.pendingFn, res);
}

static void expect(const char* name, int ok)
{
    if (!ok) {
        printf("FAIL %s\n", name);
        failures++;
    }
}

/* A monitor that answers with a successful 10-byte response. */
static void mon_reset(void)
{
    static const u8 ok[10] = { 0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0 };

    memset(&mon, 0, sizeof(mon));
    memcpy(mon.rsp, ok, sizeof(ok));
    mon.rspLen = sizeof(ok);
    memset(mon.img, 0x5A, sizeof(mon.img));
    mon.imgLen = 48;
    memset(shared, 0, sizeof(shared));
}

static int all_zero(const u8* p, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (p[i] != 0)
            return 0;
    }
    return 1;
}

static void test_xfer(void)
{
    u8 cmd[12], rsp[16];
    size_t rspLen = 0;
    int rc;

    memset(cmd, 0xC5, sizeof(cmd));

    mon_reset();
    rc = fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("command: response returned", rc == 0 && rspLen == 10 &&
        memcmp(rsp, mon.rsp, 10) == 0);
    expect("command: sent as given", mon.calls == 1 &&
        mon.cmdLen == sizeof(cmd) && memcmp(mon.cmd, cmd, sizeof(cmd)) == 0);
    expect("command: shared buffer cleared", all_zero(shared,
        sizeof(shared)));

    mon_reset();
    mon.preempt = 3;
    rc = fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("preempted: resumed until done", rc == 0 && mon.calls == 1 &&
        mon.resumes == 3 && mon.yields == 3 && rspLen == 10);

    mon_reset();
    mon.busy = 2;
    rc = fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("busy: retried", rc == 0 && mon.calls == 3 && mon.waits == 2);

    mon_reset();
    mon.busy = -1;
    rc = fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("always busy: gives up", rc == -EBUSY &&
        mon.calls == FWTPM_BUSY_RETRIES && all_zero(shared, sizeof(shared)));

    mon_reset();
    mon.a0 = -1;
    rspLen = 99;
    rc = fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("monitor error", rc == -EIO && rspLen == 99 &&
        all_zero(shared, sizeof(shared)));

    mon_reset();
    mon.a1 = FWTPM_HVC_BUF_SIZE + 1;
    rc = fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("response larger than the buffer", rc == -EIO);

    mon_reset();
    memset(rsp, 0xEE, sizeof(rsp));
    rc = fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, 8, &rspLen);
    expect("response larger than the caller's", rc == -EMSGSIZE &&
        rsp[0] == 0xEE && all_zero(shared, sizeof(shared)));

    mon_reset();
    rc = fwtpm_hvc_xfer_locked(&core, shared, FWTPM_HVC_BUF_SIZE + 1, rsp,
        sizeof(rsp), &rspLen);
    expect("command too large: not sent", rc == -E2BIG && mon.calls == 0);
}

static void test_generation(void)
{
    u8 cmd[10] = { 0 }, rsp[16];
    size_t rspLen;

    core.nv_flags = FWTPM_HVC_NV_PERSISTENT;
    core.nv_gen = 0;

    mon_reset();
    mon.gen = 5;
    (void)fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("generation change reported", core.nv_gen == 5 &&
        mon.changed == 1);

    mon_reset();
    mon.gen = 5;
    (void)fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("same generation: not reported", mon.changed == 0);

    mon_reset();
    mon.gen = 5;
    mon.busy = 1;
    (void)fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("busy answer: generation ignored", core.nv_gen == 5 &&
        mon.changed == 0);

    core.nv_flags = 0;
    mon_reset();
    mon.gen = 9;
    (void)fwtpm_hvc_xfer_locked(&core, cmd, sizeof(cmd), rsp, sizeof(rsp),
        &rspLen);
    expect("volatile NV: generation ignored", core.nv_gen == 5 &&
        mon.changed == 0);
    core.nv_flags = FWTPM_HVC_NV_PERSISTENT;
}

static void test_export(void)
{
    static const u8 shutdownClear[12] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x45, 0x00, 0x00
    };
    u64 gen = 0;
    ssize_t n;

    mon_reset();
    mon.gen = 7;
    n = fwtpm_nv_export(&core, &gen);
    expect("export", n == 48 && gen == 7 &&
        memcmp(nvShared, mon.img, 48) == 0);

    mon_reset();
    mon.imgLen = 0;
    expect("empty image refused", fwtpm_nv_export(&core, &gen) == -EIO);

    mon_reset();
    mon.a1 = sizeof(nvShared) + 1;
    expect("image larger than the buffer refused",
        fwtpm_nv_export(&core, &gen) == -EIO);

    mon_reset();
    mon.busy = -1;
    expect("always busy export gives up",
        fwtpm_nv_export(&core, &gen) == -EBUSY);

    mon_reset();
    gen = 0;
    mon.gen = 8;
    n = fwtpm_nv_shutdown_export(&core, &gen);
    expect("shutdown: TPM2_Shutdown(CLEAR) sent, then sealed", n == 48 &&
        gen == 8 && mon.cmdLen == sizeof(shutdownClear) &&
        memcmp(mon.cmd, shutdownClear, sizeof(shutdownClear)) == 0 &&
        mon.exports == 1);

    mon_reset();
    mon.rsp[9] = 0x01;          /* TPM_RC 0x00000001 */
    expect("shutdown refused by the TPM: nothing sealed",
        fwtpm_nv_shutdown_export(&core, &gen) == -EIO && mon.exports == 0);

    mon_reset();
    mon.rspLen = 6;
    expect("shutdown: short response, nothing sealed",
        fwtpm_nv_shutdown_export(&core, &gen) == -EIO && mon.exports == 0);

    mon_reset();
    mon.a0 = -1;
    expect("shutdown: monitor error, nothing sealed",
        fwtpm_nv_shutdown_export(&core, &gen) == -EIO && mon.exports == 0);
}

static void test_rsp(void)
{
    static struct fwtpm_hvc_rsp r;
    u8 kept[16], out[16];
    size_t keptLen;

    memset(&r, 0, sizeof(r));
    memset(r.buf, 0xAA, 40);    /* a 40-byte command */
    r.len = 0;
    fwtpm_rsp_done(&r, -EIO, 40);
    expect("failed command cleared", r.len == 0 && all_zero(r.buf, 40));

    memset(r.buf, 0xAA, 40);
    memset(r.buf, 0x11, 12);    /* 12-byte response over it */
    r.len = 12;
    fwtpm_rsp_done(&r, 0, 40);
    expect("command bytes past the response cleared", r.len == 12 &&
        r.buf[11] == 0x11 && all_zero(r.buf + 12, 28));

    expect("short read: the header", fwtpm_rsp_avail(&r, 10) == 10);
    fwtpm_rsp_consume(&r, 10);
    expect("short read: the rest kept", r.len == 12 && r.off == 10 &&
        fwtpm_rsp_avail(&r, 100) == 2);
    fwtpm_rsp_consume(&r, 2);
    expect("fully read: cleared", r.len == 0 && r.off == 0 &&
        all_zero(r.buf, 12) && fwtpm_rsp_avail(&r, 100) == 0);

    memset(r.buf, 0x22, 20);
    r.len = 20;
    r.off = 4;
    fwtpm_rsp_reset(&r);
    expect("new command drops an unread response", r.len == 0 &&
        r.off == 0 && all_zero(r.buf, 20));

    keptLen = 0;
    expect("chip recv: nothing kept", fwtpm_hvc_rsp_take(kept, &keptLen, out,
        sizeof(out)) == -EIO);
    memset(kept, 0x33, sizeof(kept));
    keptLen = sizeof(kept);
    expect("chip recv: too small, response dropped", fwtpm_hvc_rsp_take(kept,
        &keptLen, out, 8) == -EMSGSIZE && keptLen == 0 &&
        all_zero(kept, sizeof(kept)));
    memset(kept, 0x33, sizeof(kept));
    keptLen = 10;
    expect("chip recv: taken once", fwtpm_hvc_rsp_take(kept, &keptLen, out,
        sizeof(out)) == 10 && out[9] == 0x33 && keptLen == 0 &&
        all_zero(kept, 10));
}

int main(void)
{
    core.buf = shared;
    core.phys = 0x1000;
    core.nv_buf = nvShared;
    core.nv_phys = 0x2000;
    core.nv_max = sizeof(nvShared);

    test_xfer();
    test_generation();
    test_export();
    test_rsp();

    printf("fwtpm_hvc_drv: %s, %d failure%s\n", failures ? "FAIL" : "PASS",
        failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
