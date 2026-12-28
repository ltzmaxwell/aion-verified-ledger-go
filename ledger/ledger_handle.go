package ledger

/*
#include "ledger_ffi.h"
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

var (
	ErrHandleClosed   = errors.New("ledger: handle is closed")
	ErrHandlePoisoned = errors.New("ledger: handle is poisoned after an internal trap and cannot be reused")
)

// Handle is an opaque, thread-safe stateful Aion ledger instance.
// Account balances stay resident inside Aion memory across batches (zero balance copy
// and zero per-batch slice malloc/free in steady state), and any unexpected trap
// permanently poisons the handle rather than crashing the Go process.
type Handle struct {
	mu       sync.RWMutex
	ptr      *C.AionLedgerHandle
	accounts int
}

// NewHandle creates a new stateful verified Aion ledger initialized with initBalances.
func NewHandle(initBalances []int64) (*Handle, error) {
	if len(initBalances) > MaxAccounts {
		return nil, ErrInvalidInput
	}
	var pInit *C.int64_t
	if len(initBalances) > 0 {
		pInit = (*C.int64_t)(unsafe.Pointer(&initBalances[0]))
	}
	var errCode C.int64_t
	ptr := C.aion_ledger_new(pInit, C.int64_t(len(initBalances)), &errCode)
	if ptr == nil {
		_, err := decodeRet(errCode)
		if err == nil {
			return nil, ErrCoreTrapped
		}
		return nil, err
	}
	return &Handle{ptr: ptr, accounts: len(initBalances)}, nil
}

// ApplyBatch executes a batch of transfers against the resident Aion balances.
func (h *Handle) ApplyBatch(srcs, dsts, amounts []int64, statuses []Status) (int, error) {
	if len(srcs) != len(dsts) || len(srcs) != len(amounts) || len(srcs) != len(statuses) {
		return 0, ErrInvalidInput
	}
	if len(srcs) > MaxTxs {
		return 0, ErrInvalidInput
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.ptr == nil {
		return 0, ErrHandleClosed
	}

	var pSrcs, pDsts, pAmts, pStats *C.int64_t
	if len(srcs) > 0 {
		pSrcs = (*C.int64_t)(unsafe.Pointer(&srcs[0]))
		pDsts = (*C.int64_t)(unsafe.Pointer(&dsts[0]))
		pAmts = (*C.int64_t)(unsafe.Pointer(&amounts[0]))
		pStats = (*C.int64_t)(unsafe.Pointer(&statuses[0]))
	}
	rc := C.aion_ledger_handle_apply(h.ptr, pSrcs, pDsts, pAmts, pStats, C.int64_t(len(srcs)))
	if int64(rc) == -100 {
		return 0, ErrHandlePoisoned
	}
	return decodeRet(rc)
}

// Balances copies the current resident balances out into a fresh Go slice.
func (h *Handle) Balances() ([]int64, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.ptr == nil {
		return nil, ErrHandleClosed
	}
	out := make([]int64, h.accounts)
	var pOut *C.int64_t
	if len(out) > 0 {
		pOut = (*C.int64_t)(unsafe.Pointer(&out[0]))
	}
	rc := C.aion_ledger_handle_balances(h.ptr, pOut, C.int64_t(len(out)))
	if int64(rc) == -100 {
		return nil, ErrHandlePoisoned
	}
	if _, err := decodeRet(rc); err != nil {
		return nil, err
	}
	return out, nil
}

// Reset overwrites resident balances with initBalances (must match account count).
func (h *Handle) Reset(initBalances []int64) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.ptr == nil {
		return ErrHandleClosed
	}
	var pInit *C.int64_t
	if len(initBalances) > 0 {
		pInit = (*C.int64_t)(unsafe.Pointer(&initBalances[0]))
	}
	rc := C.aion_ledger_handle_reset(h.ptr, pInit, C.int64_t(len(initBalances)))
	if int64(rc) == -100 {
		return ErrHandlePoisoned
	}
	_, err := decodeRet(rc)
	return err
}

// Close releases all Aion Perceus RC slices owned by the handle. Safe to call multiple times.
func (h *Handle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ptr != nil {
		C.aion_ledger_free(h.ptr)
		h.ptr = nil
	}
}

func (h *Handle) triggerForcedTrapForTest() error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.ptr == nil {
		return ErrHandleClosed
	}
	rc := C.aion_ledger_handle_test_forced_trap(h.ptr)
	if int64(rc) == -100 {
		return ErrHandlePoisoned
	}
	_, err := decodeRet(rc)
	return err
}
