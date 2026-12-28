package ledger

/*
#cgo CFLAGS: -O2 -std=c11 -Wno-parentheses-equality -Wno-unused-function -I${SRCDIR}/../ffi
#cgo linux LDFLAGS: -lm -lpthread
#include "ledger_ffi.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"
)

const (
	MaxAccounts = 65536
	MaxTxs      = 65536
	MaxBalance  = int64(1_000_000_000_000)
)

// Status is the per-transfer deterministic outcome produced by the verified Aion core.
type Status int64

const (
	StatusOK                Status = 0
	StatusInvalidAmount     Status = 1
	StatusInvalidAccount    Status = 2
	StatusSelfTransfer      Status = 3
	StatusInsufficientFunds Status = 4
	StatusBalanceOverflow   Status = 5
)

var (
	ErrInvalidInitialBalance = errors.New("ledger: initial account balance out of [0, 1_000_000_000_000]")
	ErrInvalidInput          = errors.New("ledger: invalid batch dimensions or slice mismatch")
	ErrMalformedWire         = errors.New("ledger: malformed wire batch payload")
	ErrCoreTrapped           = errors.New("ledger: Aion core trapped cleanly (host process preserved)")
)

func decodeRet(rc C.int64_t) (int, error) {
	switch int64(rc) {
	case -1:
		return 0, ErrInvalidInitialBalance
	case -2:
		return 0, ErrInvalidInput
	case -3:
		return 0, ErrMalformedWire
	case -99:
		return 0, ErrCoreTrapped
	default:
		if rc < 0 {
			return 0, fmt.Errorf("ledger: unexpected error code %d", int64(rc))
		}
		return int(rc), nil
	}
}

// ApplyBatchAion applies a batch of transfers through the Viper-verified Aion C11 core.
// Copy-in / copy-out: no Aion Perceus RC pointers ever cross the boundary.
// Thread-safe across concurrent goroutines (built with --atomic-rc).
func ApplyBatchAion(balances []int64, srcs, dsts, amounts []int64, statuses []Status) (int, error) {
	if len(srcs) != len(dsts) || len(srcs) != len(amounts) || len(srcs) != len(statuses) {
		return 0, ErrInvalidInput
	}
	if len(balances) > MaxAccounts || len(srcs) > MaxTxs {
		return 0, ErrInvalidInput
	}

	var pBals, pSrcs, pDsts, pAmts, pStats *C.int64_t
	if len(balances) > 0 {
		pBals = (*C.int64_t)(unsafe.Pointer(&balances[0]))
	}
	if len(srcs) > 0 {
		pSrcs = (*C.int64_t)(unsafe.Pointer(&srcs[0]))
		pDsts = (*C.int64_t)(unsafe.Pointer(&dsts[0]))
		pAmts = (*C.int64_t)(unsafe.Pointer(&amounts[0]))
		pStats = (*C.int64_t)(unsafe.Pointer(&statuses[0]))
	}

	rc := C.aion_ledger_apply_batch(
		pBals, C.int64_t(len(balances)),
		pSrcs, pDsts, pAmts, pStats, C.int64_t(len(srcs)),
	)
	return decodeRet(rc)
}

// EncodeWire encodes a batch into the contiguous little-endian wire format used by ApplyBatchWireAion.
func EncodeWire(balances []int64, srcs, dsts, amounts []int64) ([]byte, error) {
	if len(srcs) != len(dsts) || len(srcs) != len(amounts) {
		return nil, ErrInvalidInput
	}
	nAcc := len(balances)
	nTx := len(srcs)
	buf := make([]byte, (2+nAcc+4*nTx)*8)
	binary.LittleEndian.PutUint64(buf[0:8], uint64(nAcc))
	binary.LittleEndian.PutUint64(buf[8:16], uint64(nTx))
	off := 16
	for _, b := range balances {
		binary.LittleEndian.PutUint64(buf[off:off+8], uint64(b))
		off += 8
	}
	for _, s := range srcs {
		binary.LittleEndian.PutUint64(buf[off:off+8], uint64(s))
		off += 8
	}
	for _, d := range dsts {
		binary.LittleEndian.PutUint64(buf[off:off+8], uint64(d))
		off += 8
	}
	for _, a := range amounts {
		binary.LittleEndian.PutUint64(buf[off:off+8], uint64(a))
		off += 8
	}
	return buf, nil
}

// ApplyBatchWireAion applies a single contiguous byte buffer in-place via the verified Aion core.
func ApplyBatchWireAion(wire []byte) (int, error) {
	var p *C.uint8_t
	if len(wire) > 0 {
		p = (*C.uint8_t)(unsafe.Pointer(&wire[0]))
	}
	rc := C.aion_ledger_apply_batch_wire(p, C.int64_t(len(wire)))
	return decodeRet(rc)
}

// LiveAllocs returns the Aion Perceus RC live allocation counter (must be 0 when idle).
func LiveAllocs() int64 {
	return int64(C.aion_ledger_live_allocs())
}

// triggerForcedTrapForTest calls the FFI trap fence test hook.
func triggerForcedTrapForTest() error {
	_, err := decodeRet(C.aion_ledger_test_forced_trap())
	return err
}
