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

// Batch-level error codes returned by aion_ledger_apply_batch*.
#define AION_LEDGER_ERR_INVALID_BALANCE  (-1)
#define AION_LEDGER_ERR_INVALID_INPUT    (-2)
#define AION_LEDGER_ERR_MALFORMED_WIRE   (-3)
#define AION_LEDGER_ERR_TRAPPED          (-99)

#define AION_LEDGER_MAX_ACCOUNTS 65536
#define AION_LEDGER_MAX_TXS      65536
#define AION_LEDGER_MAX_BALANCE  1000000000000LL

// Applies a batch of transfers using the Viper-verified Aion core.
// Thread-safe (compiled with --atomic-rc). Copy-in / copy-out: no Aion RC pointers
// escape to the caller.
int64_t aion_ledger_apply_batch(
    int64_t* balances, int64_t n_accounts,
    const int64_t* srcs, const int64_t* dsts, const int64_t* amounts,
    int64_t* statuses, int64_t n_txs);

// Applies a batch encoded in a single contiguous little-endian wire buffer:
//   header: [n_accounts: i64][n_txs: i64]
//   body:   [balances: n_accounts*i64][srcs: n_txs*i64][dsts: n_txs*i64][amounts: n_txs*i64][statuses: n_txs*i64]
// Updates balances and statuses in-place inside `buf` on success (>= 0).
int64_t aion_ledger_apply_batch_wire(uint8_t* buf, int64_t buf_len);

// Returns the current global Perceus RC live allocation count.
// Must return 0 when no calls are in flight.
int64_t aion_ledger_live_allocs(void);

// Test helper: deliberately triggers an Aion runtime trap inside the FFI guard
// to verify the Go host process survives and receives AION_LEDGER_ERR_TRAPPED (-99).
int64_t aion_ledger_test_forced_trap(void);

#ifdef __cplusplus
}
#endif

#endif // AION_LEDGER_FFI_H
