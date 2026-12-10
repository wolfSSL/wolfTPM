/* fwtpm_hvc_client_tests.c
 *
 * Host test of the bare-metal HVC client (src/fwtpm/ports/hvc/
 * fwtpm_hvc_client.c) against a simulated monitor: preempt and resume, busy
 * retries, response checks and clearing of the shared buffer.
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <stdio.h>
#include <string.h>

/* options.h may define WOLFTPM_ADV_IO or WOLFTPM_I2C (which implies it);
 * include it first so both are undone */
#include <wolftpm/options.h>
#undef  WOLFTPM_ADV_IO
#undef  WOLFTPM_I2C
#undef  WOLFTPM_USER_TRANSPORT
#define WOLFTPM_USER_TRANSPORT
#define WOLFTPM_FWTPM_HVC_CLIENT
#include <wolftpm/tpm2.h>

static void mon_call(word64* x);
/* library-internal, not exported by the shared library */
static void test_force_zero(void* mem, word32 len);
#define TPM2_ForceZero test_force_zero
#define FWTPM_HVC_CALL mon_call
#include "../../src/fwtpm/ports/hvc/fwtpm_hvc_client.c"

/* The simulated monitor. Each command answers busy `busy` times (-1: always),
 * then is preempted `preempt` times before it completes with status a0 and
 * response size a1. */
static struct {
    int busy;
    int preempt;
    long long a0;
    word64 a1;
    int calls;
    int resumes;
    int bad;
} mon;

static byte sharedMem[FWTPM_HVC_BUF_SIZE + FWTPM_HVC_BUF_ALIGN];
static byte* shared;
static int failures;

static void mon_call(word64* x)
{
    if (x[0] == FWTPM_HVC_COMMAND) {
        mon.calls++;
        if (x[1] != (word64)(size_t)shared || x[2] != 4 ||
                memcmp(shared, "\x80\x01\x22\x33", 4) != 0)
            mon.bad = 1;
    }
    else if (x[0] == FWTPM_HVC_RESUME)
        mon.resumes++;
    else
        mon.bad = 1;

    if (mon.busy != 0) {
        if (mon.busy > 0)
            mon.busy--;
        memset(shared, 0xee, 4); /* a retry must put the command back */
        x[0] = (word64)(long long)FWTPM_HVC_E_BUSY;
        x[1] = 0;
        return;
    }
    if (mon.preempt > 0) {
        mon.preempt--;
        x[0] = FWTPM_HVC_PREEMPTED;
        x[1] = 0;
        return;
    }
    memset(shared, 0x5a, 16);
    x[0] = (word64)mon.a0;
    x[1] = mon.a1;
}

static void test_force_zero(void* mem, word32 len)
{
    memset(mem, 0, len);
}

static void check(int ok, const char* what)
{
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static int shared_clear(void)
{
    int i;

    for (i = 0; i < FWTPM_HVC_BUF_SIZE; i++) {
        if (shared[i] != 0)
            return 0;
    }
    return 1;
}

static int run(int busy, int preempt, long long a0, word64 a1, UINT32 rspMax,
    UINT32* rspSz, byte* buf)
{
    memset(&mon, 0, sizeof(mon));
    mon.busy = busy;
    mon.preempt = preempt;
    mon.a0 = a0;
    mon.a1 = a1;
    *rspSz = 0;
    memcpy(buf, "\x80\x01\x22\x33", 4);
    return FWTPM_HVC_ClientIoCb(NULL, buf, 4, buf, rspMax, rspSz, shared);
}

int main(void)
{
    byte buf[32];
    UINT32 sz;
    int rc;

    shared = (byte*)(((size_t)sharedMem + FWTPM_HVC_BUF_ALIGN - 1) &
        ~(size_t)(FWTPM_HVC_BUF_ALIGN - 1));

    rc = run(0, 0, 0, 10, sizeof(buf), &sz, buf);
    check(rc == 0 && sz == 10 && buf[0] == 0x5a && buf[9] == 0x5a &&
        mon.calls == 1 && !mon.bad, "command");
    check(shared_clear(), "buffer cleared after a command");

    rc = run(0, 3, 0, 10, sizeof(buf), &sz, buf);
    check(rc == 0 && sz == 10 && mon.calls == 1 && mon.resumes == 3 &&
        !mon.bad, "preempted command is resumed");

    rc = run(2, 1, 0, 10, sizeof(buf), &sz, buf);
    check(rc == 0 && mon.calls == 3 && mon.resumes == 1 && !mon.bad,
        "busy is retried with the command in place");

    rc = run(-1, 0, 0, 10, sizeof(buf), &sz, buf);
    check(rc == TPM_RC_FAILURE && mon.calls == FWTPM_HVC_BUSY_RETRIES &&
        sz == 0, "busy forever fails");

    rc = run(0, 0, FWTPM_HVC_E_FAILURE, 10, sizeof(buf), &sz, buf);
    check(rc == TPM_RC_FAILURE && sz == 0, "monitor error");
    rc = run(0, 0, FWTPM_HVC_E_NOT_SUPPORTED, 0, sizeof(buf), &sz, buf);
    check(rc == TPM_RC_FAILURE, "no monitor service");

    rc = run(0, 0, 0, sizeof(buf) + 1, sizeof(buf), &sz, buf);
    check(rc == TPM_RC_FAILURE && sz == 0, "response larger than the buffer");
    rc = run(0, 0, 0, (word64)1 << 32, sizeof(buf), &sz, buf);
    check(rc == TPM_RC_FAILURE && sz == 0, "64-bit response size");
    check(shared_clear(), "buffer cleared after an error");

    memset(&mon, 0, sizeof(mon));
    check(FWTPM_HVC_ClientIoCb(NULL, buf, 4, buf, sizeof(buf), &sz, NULL) ==
        BAD_FUNC_ARG, "no shared buffer");
    check(FWTPM_HVC_ClientIoCb(NULL, buf, 4, buf, sizeof(buf), &sz,
        shared + 8) == BAD_FUNC_ARG, "unaligned shared buffer");
    check(FWTPM_HVC_ClientIoCb(NULL, buf, FWTPM_HVC_BUF_SIZE + 1, buf,
        sizeof(buf), &sz, shared) == BAD_FUNC_ARG, "command too large");
    check(FWTPM_HVC_ClientIoCb(NULL, NULL, 4, buf, sizeof(buf), &sz,
        shared) == BAD_FUNC_ARG, "no command");
    check(mon.calls == 0, "bad arguments make no call");

    printf("fwtpm_hvc_client: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}
