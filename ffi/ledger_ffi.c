#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

// Hardened C11 FFI boundary wrapping Aion's generated `ledger_gen.c`.
//
// Defense-in-depth invariants enforced here:
//   1. Compile-time check forbidding `AION_SINGLE_THREADED` (must build with `--atomic-rc`).
//   2. Copy-in / copy-out boundary: no Perceus RC pointer ever crosses to Go.
//   3. Entrypoint boundary validation of all host pointers and counts before allocation.
//   4. Thread-local C-only `setjmp`/`longjmp` trap fence (never crosses Go stack frames)
//      so an unexpected `aion_fail()` returns AION_LEDGER_ERR_TRAPPED (-99) instead of exit().

#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ledger_ffi.h"

static _Thread_local int aion_ffi_jmp_active = 0;
static _Thread_local jmp_buf aion_ffi_jmp_buf;

static _Noreturn void aion_ffi_trap_exit(int code) {
    if (aion_ffi_jmp_active) {
        aion_ffi_jmp_active = 0;
        longjmp(aion_ffi_jmp_buf, code != 0 ? code : 1);
    }
    _Exit(code);
}

// Intercept exit() and main() strictly inside the included Aion C unit.
#define exit(c) aion_ffi_trap_exit(c)
#define main static aion_ledger_unused_main
#include "ledger_gen.c"
#undef main
#undef exit

#ifdef AION_SINGLE_THREADED
#error "ledger_ffi.c requires ledger_gen.c to be built with --atomic-rc (AION_SINGLE_THREADED is unsafe for multi-goroutine Go hosts)"
#endif

int64_t aion_ledger_apply_batch(
    int64_t* balances, int64_t n_accounts,
    const int64_t* srcs, const int64_t* dsts, const int64_t* amounts,
    int64_t* statuses, int64_t n_txs)
{
    // 1. Boundary validation on untrusted host arguments before any allocation.
    if (n_accounts < 0 || n_accounts > AION_LEDGER_MAX_ACCOUNTS) {
        return AION_LEDGER_ERR_INVALID_INPUT;
    }
    if (n_txs < 0 || n_txs > AION_LEDGER_MAX_TXS) {
        return AION_LEDGER_ERR_INVALID_INPUT;
    }
    if (n_accounts > 0 && balances == NULL) {
        return AION_LEDGER_ERR_INVALID_INPUT;
    }
    if (n_txs > 0 && (srcs == NULL || dsts == NULL || amounts == NULL || statuses == NULL)) {
        return AION_LEDGER_ERR_INVALID_INPUT;
    }

    // 2. Copy-in into fresh Perceus-owned slices (volatile so cleanup survives longjmp).
    volatile AionSliceI64 v_bals = NULL;
    volatile AionSliceI64 v_srcs = NULL;
    volatile AionSliceI64 v_dsts = NULL;
    volatile AionSliceI64 v_amts = NULL;
    volatile AionSliceI64 v_stats = NULL;

    int64_t ret = AION_LEDGER_ERR_TRAPPED;
    aion_trace_depth = 0;
    aion_ffi_jmp_active = 1;
    if (setjmp(aion_ffi_jmp_buf) == 0) {
        AionSliceI64 s_bals = AionSliceI64_new(n_accounts);
        v_bals = s_bals;
        if (n_accounts > 0) {
            memcpy(s_bals->data, balances, (size_t)n_accounts * sizeof(int64_t));
        }

        AionSliceI64 s_srcs = AionSliceI64_new(n_txs);
        v_srcs = s_srcs;
        AionSliceI64 s_dsts = AionSliceI64_new(n_txs);
        v_dsts = s_dsts;
        AionSliceI64 s_amts = AionSliceI64_new(n_txs);
        v_amts = s_amts;
        AionSliceI64 s_stats = AionSliceI64_new(n_txs);
        v_stats = s_stats;

        if (n_txs > 0) {
            memcpy(s_srcs->data, srcs, (size_t)n_txs * sizeof(int64_t));
            memcpy(s_dsts->data, dsts, (size_t)n_txs * sizeof(int64_t));
            memcpy(s_amts->data, amounts, (size_t)n_txs * sizeof(int64_t));
            memset(s_stats->data, 0, (size_t)n_txs * sizeof(int64_t));
        }

        // Invoke the zero-`requires` verified Aion entrypoint.
        ret = aion_fn_apply_batch_entry(&s_bals, s_srcs, s_dsts, s_amts, &s_stats);
        v_bals = s_bals;
        v_stats = s_stats;

        // Copy-out mutated balances and statuses only on non-error return.
        if (ret >= 0) {
            if (n_accounts > 0 && s_bals != NULL && s_bals->len == n_accounts) {
                memcpy(balances, s_bals->data, (size_t)n_accounts * sizeof(int64_t));
            }
            if (n_txs > 0 && s_stats != NULL && s_stats->len == n_txs) {
                memcpy(statuses, s_stats->data, (size_t)n_txs * sizeof(int64_t));
            }
        }
        aion_ffi_jmp_active = 0;
    } else {
        // Caught an unexpected trap cleanly inside C.
        aion_ffi_jmp_active = 0;
        aion_trace_depth = 0;
        ret = AION_LEDGER_ERR_TRAPPED;
    }

    // 3. Release all FFI-owned Perceus slices (enforces 0 live allocs).
    if (v_bals != NULL)  AionSliceI64_dec((AionSliceI64)v_bals);
    if (v_srcs != NULL)  AionSliceI64_dec((AionSliceI64)v_srcs);
    if (v_dsts != NULL)  AionSliceI64_dec((AionSliceI64)v_dsts);
    if (v_amts != NULL)  AionSliceI64_dec((AionSliceI64)v_amts);
    if (v_stats != NULL) AionSliceI64_dec((AionSliceI64)v_stats);

    return ret;
}

static inline int64_t read_le_i64(const uint8_t* p) {
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return (int64_t)v;
}

static inline void write_le_i64(uint8_t* p, int64_t val) {
    uint64_t v = (uint64_t)val;
    memcpy(p, &v, sizeof(v));
}

int64_t aion_ledger_apply_batch_wire(uint8_t* buf, int64_t buf_len) {
    if (buf == NULL || buf_len < 16) {
        return AION_LEDGER_ERR_MALFORMED_WIRE;
    }
    int64_t n_accounts = read_le_i64(buf);
    int64_t n_txs = read_le_i64(buf + 8);
    if (n_accounts < 0 || n_accounts > AION_LEDGER_MAX_ACCOUNTS ||
        n_txs < 0 || n_txs > AION_LEDGER_MAX_TXS) {
        return AION_LEDGER_ERR_MALFORMED_WIRE;
    }
    int64_t needed_i64s = 2 + n_accounts + 4 * n_txs;
    if (buf_len != needed_i64s * 8) {
        return AION_LEDGER_ERR_MALFORMED_WIRE;
    }
    // Allocate aligned scratch arrays so arbitrary unaligned byte buffers are 100% UB-free.
    int64_t* bals = n_accounts > 0 ? (int64_t*)malloc((size_t)n_accounts * sizeof(int64_t)) : NULL;
    int64_t* srcs = n_txs > 0 ? (int64_t*)malloc((size_t)n_txs * sizeof(int64_t)) : NULL;
    int64_t* dsts = n_txs > 0 ? (int64_t*)malloc((size_t)n_txs * sizeof(int64_t)) : NULL;
    int64_t* amts = n_txs > 0 ? (int64_t*)malloc((size_t)n_txs * sizeof(int64_t)) : NULL;
    int64_t* stats = n_txs > 0 ? (int64_t*)calloc((size_t)n_txs, sizeof(int64_t)) : NULL;
    if ((n_accounts > 0 && !bals) || (n_txs > 0 && (!srcs || !dsts || !amts || !stats))) {
        free(bals); free(srcs); free(dsts); free(amts); free(stats);
        return AION_LEDGER_ERR_TRAPPED;
    }

    int64_t off = 16;
    for (int64_t i = 0; i < n_accounts; i++, off += 8) bals[i] = read_le_i64(buf + off);
    for (int64_t i = 0; i < n_txs; i++, off += 8)      srcs[i] = read_le_i64(buf + off);
    for (int64_t i = 0; i < n_txs; i++, off += 8)      dsts[i] = read_le_i64(buf + off);
    for (int64_t i = 0; i < n_txs; i++, off += 8)      amts[i] = read_le_i64(buf + off);

    int64_t ret = aion_ledger_apply_batch(bals, n_accounts, srcs, dsts, amts, stats, n_txs);
    if (ret >= 0) {
        int64_t bal_off = 16;
        for (int64_t i = 0; i < n_accounts; i++, bal_off += 8) write_le_i64(buf + bal_off, bals[i]);
        int64_t st_off = 16 + (n_accounts + 3 * n_txs) * 8;
        for (int64_t i = 0; i < n_txs; i++, st_off += 8) write_le_i64(buf + st_off, stats[i]);
    }
    free(bals); free(srcs); free(dsts); free(amts); free(stats);
    return ret;
}

int64_t aion_ledger_live_allocs(void) {
    return __atomic_load_n(&aion_live_allocs, __ATOMIC_ACQUIRE);
}

int64_t aion_ledger_test_forced_trap(void) {
    aion_trace_depth = 0;
    aion_ffi_jmp_active = 1;
    if (setjmp(aion_ffi_jmp_buf) == 0) {
        aion_fail("deliberate test trap inside Aion FFI boundary");
    }
    aion_ffi_jmp_active = 0;
    aion_trace_depth = 0;
    return AION_LEDGER_ERR_TRAPPED;
}
