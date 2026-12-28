#ifndef AION_LEDGER_FFI_H
#define AION_LEDGER_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Per-transfer deterministic status codes written to statuses[i].
#define AION_LEDGER_STATUS_OK                 0
#define AION_LEDGER_STATUS_INVALID_AMOUNT     1
#define AION_LEDGER_STATUS_INVALID_ACCOUNT    2
#define AION_LEDGER_STATUS_SELF_TRANSFER      3
#define AION_LEDGER_STATUS_INSUFFICIENT_FUNDS 4
#define AION_LEDGER_STATUS_BALANCE_OVERFLOW   5

// Batch-level error codes returned by aion_ledger_*.
#define AION_LEDGER_ERR_INVALID_BALANCE  (-1)
#define AION_LEDGER_ERR_INVALID_INPUT    (-2)
#define AION_LEDGER_ERR_MALFORMED_WIRE   (-3)
#define AION_LEDGER_ERR_TRAPPED          (-99)
#define AION_LEDGER_ERR_POISONED         (-100)

#define AION_LEDGER_MAX_ACCOUNTS 65536
#define AION_LEDGER_MAX_TXS      65536
#define AION_LEDGER_MAX_BALANCE  1000000000000LL

// --- Stateless batch API (copy-in / copy-out per call, lock-free across goroutines) ---

int64_t aion_ledger_apply_batch(
    int64_t* balances, int64_t n_accounts,
    const int64_t* srcs, const int64_t* dsts, const int64_t* amounts,
    int64_t* statuses, int64_t n_txs);

int64_t aion_ledger_apply_batch_wire(uint8_t* buf, int64_t buf_len);

// --- Stateful opaque handle API (balances stay resident in Aion; reusable scratch buffers) ---
// Each handle serializes its own mutations via an internal mutex, enforces poison-on-trap,
// never exposes internal Perceus RC pointers, and frees cleanly via aion_ledger_free().

typedef struct AionLedgerHandle AionLedgerHandle;

AionLedgerHandle* aion_ledger_new(
    const int64_t* init_balances, int64_t n_accounts, int64_t* err_out);

int64_t aion_ledger_handle_apply(
    AionLedgerHandle* h,
    const int64_t* srcs, const int64_t* dsts, const int64_t* amounts,
    int64_t* statuses, int64_t n_txs);

int64_t aion_ledger_handle_balances(
    AionLedgerHandle* h, int64_t* out_balances, int64_t n_accounts);

int64_t aion_ledger_handle_reset(
    AionLedgerHandle* h, const int64_t* init_balances, int64_t n_accounts);

int64_t aion_ledger_handle_test_forced_trap(AionLedgerHandle* h);

void aion_ledger_free(AionLedgerHandle* h);

// --- Diagnostics & test hooks ---

int64_t aion_ledger_live_allocs(void);
int64_t aion_ledger_test_forced_trap(void);

#ifdef __cplusplus
}
#endif

#endif // AION_LEDGER_FFI_H
