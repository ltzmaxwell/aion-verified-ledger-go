package ledger

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
)

func sumInt64(xs []int64) int64 {
	var s int64
	for _, x := range xs {
		s += x
	}
	return s
}

func TestApplyBatchAllStatusCodesAndConservation(t *testing.T) {
	bals := []int64{1000, 500, MaxBalance - 10}
	srcs := []int64{0, 0, 0, 1, 0, 1}
	dsts := []int64{1, 1, 9, 1, 1, 2}
	amts := []int64{250, 0, 10, 10, 800, 20}
	stats := make([]Status, len(srcs))

	before := sumInt64(bals)
	n, err := ApplyBatchAion(bals, srcs, dsts, amts, stats)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 accepted, got %d", n)
	}
	wantStats := []Status{
		StatusOK,
		StatusInvalidAmount,
		StatusInvalidAccount,
		StatusSelfTransfer,
		StatusInsufficientFunds,
		StatusBalanceOverflow,
	}
	if !slices.Equal(stats, wantStats) {
		t.Fatalf("statuses=%v want=%v", stats, wantStats)
	}
	wantBals := []int64{750, 750, MaxBalance - 10}
	if !slices.Equal(bals, wantBals) {
		t.Fatalf("bals=%v want=%v", bals, wantBals)
	}
	if sumInt64(bals) != before {
		t.Fatalf("conservation violated: before=%d after=%d", before, sumInt64(bals))
	}
	if live := LiveAllocs(); live != 0 {
		t.Fatalf("Perceus leak detected: live=%d", live)
	}
}

func TestBoundaryRejectionAndMalformedWire(t *testing.T) {
	// 1. Negative initial balance rejected without mutating balances.
	neg := []int64{-1, 100}
	if _, err := ApplyBatchAion(neg, nil, nil, nil, nil); err != ErrInvalidInitialBalance {
		t.Fatalf("expected ErrInvalidInitialBalance for negative balance, got %v", err)
	}

	// 2. Above-ceiling initial balance rejected.
	over := []int64{MaxBalance + 1, 0}
	if _, err := ApplyBatchAion(over, nil, nil, nil, nil); err != ErrInvalidInitialBalance {
		t.Fatalf("expected ErrInvalidInitialBalance for overflow balance, got %v", err)
	}

	// 3. Mismatched lengths rejected.
	if _, err := ApplyBatchAion([]int64{10, 20}, []int64{0}, []int64{}, []int64{}, []Status{}); err != ErrInvalidInput {
		t.Fatalf("expected ErrInvalidInput for mismatched lengths, got %v", err)
	}

	// 4. Malformed wire payloads rejected cleanly (no crash, 0 leaks).
	badWires := [][]byte{
		nil,
		{},
		make([]byte, 8),
		make([]byte, 15),
		make([]byte, 24), // header 0,0 expects 16 bytes
	}
	// Craft huge n_accounts / negative n_txs headers
	huge := make([]byte, 16)
	binary.LittleEndian.PutUint64(huge[0:8], uint64(MaxAccounts+1))
	binary.LittleEndian.PutUint64(huge[8:16], 0)
	badWires = append(badWires, huge)

	negHdr := make([]byte, 16)
	negOne := int64(-1)
	binary.LittleEndian.PutUint64(negHdr[0:8], uint64(negOne))
	binary.LittleEndian.PutUint64(negHdr[8:16], 0)
	badWires = append(badWires, negHdr)

	for i, w := range badWires {
		if _, err := ApplyBatchWireAion(w); err != ErrMalformedWire {
			t.Fatalf("badWire[%d]: expected ErrMalformedWire, got %v", i, err)
		}
	}
	if live := LiveAllocs(); live != 0 {
		t.Fatalf("Perceus leak after malformed wire tests: live=%d", live)
	}
}

func TestDifferentialRandomizedAgainstPureGo(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261228, 42))
	edgeAmounts := []int64{math.MinInt64, -1, 0, 1, 50, MaxBalance - 1, MaxBalance, MaxBalance + 1, math.MaxInt64}

	for round := range 2500 {
		nAcc := rng.IntN(64)
		nTx := rng.IntN(96)
		balsAion := make([]int64, nAcc)
		for i := range balsAion {
			switch rng.IntN(20) {
			case 0:
				balsAion[i] = 0
			case 1:
				balsAion[i] = MaxBalance
			case 2:
				if round%50 == 0 {
					balsAion[i] = -1 // exercise invalid initial state parity
				} else {
					balsAion[i] = MaxBalance - rng.Int64N(100)
				}
			default:
				balsAion[i] = rng.Int64N(10_000)
			}
		}
		balsGo := slices.Clone(balsAion)

		srcs := make([]int64, nTx)
		dsts := make([]int64, nTx)
		amts := make([]int64, nTx)
		for i := range nTx {
			if nAcc > 0 && rng.IntN(10) < 8 {
				srcs[i] = int64(rng.IntN(nAcc))
				dsts[i] = int64(rng.IntN(nAcc))
			} else {
				srcs[i] = int64(rng.IntN(nAcc+5)) - 2
				dsts[i] = int64(rng.IntN(nAcc+5)) - 2
			}
			if rng.IntN(6) == 0 {
				amts[i] = edgeAmounts[rng.IntN(len(edgeAmounts))]
			} else {
				amts[i] = rng.Int64N(2_000)
			}
		}

		stAion := make([]Status, nTx)
		stGo := make([]Status, nTx)

		wire, err := EncodeWire(balsAion, srcs, dsts, amts)
		if err != nil {
			t.Fatalf("EncodeWire: %v", err)
		}

		sumBefore := sumInt64(balsAion)
		nAion, errAion := ApplyBatchAion(balsAion, srcs, dsts, amts, stAion)
		nGo, errGo := ApplyBatchGo(balsGo, srcs, dsts, amts, stGo)
		nWire, errWire := ApplyBatchWireAion(wire)

		if errAion != errGo || errWire != errGo {
			t.Fatalf("round %d error mismatch: aion=%v wire=%v go=%v", round, errAion, errWire, errGo)
		}
		if nAion != nGo || nWire != nGo {
			t.Fatalf("round %d accepted mismatch: aion=%d wire=%d go=%d", round, nAion, nWire, nGo)
		}
		if errAion == nil {
			if !slices.Equal(balsAion, balsGo) {
				t.Fatalf("round %d balances diverged:\naion=%v\ngo  =%v", round, balsAion, balsGo)
			}
			if !slices.Equal(stAion, stGo) {
				t.Fatalf("round %d statuses diverged:\naion=%v\ngo  =%v", round, stAion, stGo)
			}
			if sumInt64(balsAion) != sumBefore {
				t.Fatalf("round %d conservation violated: before=%d after=%d", round, sumBefore, sumInt64(balsAion))
			}
			// Verify wire output balances match byte-for-byte.
			for i := range nAcc {
				got := int64(binary.LittleEndian.Uint64(wire[16+i*8 : 24+i*8]))
				if got != balsGo[i] {
					t.Fatalf("round %d wire balance[%d]=%d want=%d", round, i, got, balsGo[i])
				}
			}
		}
	}
	if live := LiveAllocs(); live != 0 {
		t.Fatalf("Perceus leak after 2500 differential rounds: live=%d", live)
	}
}

func TestConcurrentGoroutinesAtomicRCSafety(t *testing.T) {
	const workers = 16
	const iters = 200

	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := range workers {
		wg.Add(1)
		go func(seed uint64) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(seed+1, 999))
			for range iters {
				bals := []int64{10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000}
				srcs := make([]int64, 64)
				dsts := make([]int64, 64)
				amts := make([]int64, 64)
				stats := make([]Status, 64)
				for i := range srcs {
					srcs[i] = int64(rng.IntN(len(bals)))
					dsts[i] = int64(rng.IntN(len(bals)))
					amts[i] = rng.Int64N(500) + 1
				}
				before := sumInt64(bals)
				if _, err := ApplyBatchAion(bals, srcs, dsts, amts, stats); err != nil {
					errCh <- err
					return
				}
				if sumInt64(bals) != before {
					errCh <- ErrInvalidInitialBalance
					return
				}
			}
		}(uint64(w))
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent worker failed: %v", err)
	}
	if live := LiveAllocs(); live != 0 {
		t.Fatalf("Perceus leak after %d concurrent calls: live=%d", workers*iters, live)
	}
}

func TestForcedTrapDoesNotCrashGoHost(t *testing.T) {
	if err := triggerForcedTrapForTest(); err != ErrCoreTrapped {
		t.Fatalf("expected ErrCoreTrapped, got %v", err)
	}
	// Verify normal calls still work cleanly after a caught trap.
	bals := []int64{100, 200}
	stats := make([]Status, 1)
	n, err := ApplyBatchAion(bals, []int64{0}, []int64{1}, []int64{40}, stats)
	if err != nil || n != 1 || bals[0] != 60 || bals[1] != 240 {
		t.Fatalf("post-trap call failed: n=%d err=%v bals=%v", n, err, bals)
	}
	if live := LiveAllocs(); live != 0 {
		t.Fatalf("Perceus leak after trap recovery: live=%d", live)
	}
}

func TestStatefulHandleMultiBatchConcurrencyAndPoison(t *testing.T) {
	// 1. Multi-batch differential parity vs pure Go.
	initBals := []int64{5000, 3000, 2000, MaxBalance - 50}
	h, err := NewHandle(initBals)
	if err != nil {
		t.Fatalf("NewHandle: %v", err)
	}
	goBals := slices.Clone(initBals)
	rng := rand.New(rand.NewPCG(99, 101))

	for round := range 200 {
		nTx := rng.IntN(40) + 1
		srcs := make([]int64, nTx)
		dsts := make([]int64, nTx)
		amts := make([]int64, nTx)
		for i := range nTx {
			srcs[i] = int64(rng.IntN(len(initBals)+1)) - 1
			dsts[i] = int64(rng.IntN(len(initBals)+1)) - 1
			amts[i] = rng.Int64N(200) - 5
		}
		stH := make([]Status, nTx)
		stGo := make([]Status, nTx)
		nH, errH := h.ApplyBatch(srcs, dsts, amts, stH)
		nGo, errGo := ApplyBatchGo(goBals, srcs, dsts, amts, stGo)
		if errH != errGo || nH != nGo || !slices.Equal(stH, stGo) {
			t.Fatalf("round %d mismatch: handle=(%d,%v,%v) go=(%d,%v,%v)", round, nH, errH, stH, nGo, errGo, stGo)
		}
	}
	gotBals, err := h.Balances()
	if err != nil {
		t.Fatalf("Balances: %v", err)
	}
	if !slices.Equal(gotBals, goBals) {
		t.Fatalf("final balances mismatch: handle=%v go=%v", gotBals, goBals)
	}
	if sumInt64(gotBals) != sumInt64(initBals) {
		t.Fatalf("conservation violated: got=%d want=%d", sumInt64(gotBals), sumInt64(initBals))
	}

	// 2. Concurrent goroutines sharing one Handle (must preserve exact supply, 0 races).
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func(seed uint64) {
			defer wg.Done()
			r := rand.New(rand.NewPCG(seed+7, 333))
			st := make([]Status, 16)
			for range 100 {
				srcs := make([]int64, 16)
				dsts := make([]int64, 16)
				amts := make([]int64, 16)
				for i := range 16 {
					srcs[i] = int64(r.IntN(4))
					dsts[i] = int64(r.IntN(4))
					amts[i] = r.Int64N(100) + 1
				}
				if _, err := h.ApplyBatch(srcs, dsts, amts, st); err != nil {
					t.Errorf("concurrent handle apply failed: %v", err)
					return
				}
			}
		}(uint64(w))
	}
	wg.Wait()
	afterConc, err := h.Balances()
	if err != nil {
		t.Fatalf("Balances after concurrency: %v", err)
	}
	if sumInt64(afterConc) != sumInt64(initBals) {
		t.Fatalf("conservation violated after concurrency: got=%d want=%d", sumInt64(afterConc), sumInt64(initBals))
	}

	// 3. Poison-on-trap: deliberate trap returns ErrCoreTrapped, subsequent calls return ErrHandlePoisoned!
	if err := h.triggerForcedTrapForTest(); err != ErrCoreTrapped {
		t.Fatalf("expected ErrCoreTrapped on handle trap, got %v", err)
	}
	if _, err := h.ApplyBatch([]int64{0}, []int64{1}, []int64{10}, make([]Status, 1)); err != ErrHandlePoisoned {
		t.Fatalf("expected ErrHandlePoisoned after trap, got %v", err)
	}
	if _, err := h.Balances(); err != ErrHandlePoisoned {
		t.Fatalf("expected ErrHandlePoisoned on Balances after trap, got %v", err)
	}

	h.Close()
	h.Close() // idempotent close
	if _, err := h.Balances(); err != ErrHandleClosed {
		t.Fatalf("expected ErrHandleClosed after Close, got %v", err)
	}
	if live := LiveAllocs(); live != 0 {
		t.Fatalf("Perceus leak after Handle.Close: live=%d", live)
	}
}

func makeBenchBatch(nAcc, nTx int) ([]int64, []int64, []int64, []int64) {
	rng := rand.New(rand.NewPCG(77, 88))
	bals := make([]int64, nAcc)
	for i := range bals {
		bals[i] = 500_000_000_000 // large enough that repeated stateful batches stay funded
	}
	srcs := make([]int64, nTx)
	dsts := make([]int64, nTx)
	amts := make([]int64, nTx)
	for i := range nTx {
		srcs[i] = int64(rng.IntN(nAcc))
		dsts[i] = int64(rng.IntN(nAcc))
		if dsts[i] == srcs[i] {
			dsts[i] = (srcs[i] + 1) % int64(nAcc)
		}
		amts[i] = rng.Int64N(1000) + 1
	}
	return bals, srcs, dsts, amts
}

func BenchmarkBatchSizes(b *testing.B) {
	for _, nTx := range []int{1, 10, 100, 1000, 10000} {
		initBals, srcs, dsts, amts := makeBenchBatch(256, nTx)
		stats := make([]Status, nTx)
		bals := make([]int64, len(initBals))

		b.Run("Go/tx="+itoa(nTx), func(b *testing.B) {
			for b.Loop() {
				copy(bals, initBals)
				_, _ = ApplyBatchGo(bals, srcs, dsts, amts, stats)
			}
		})
		b.Run("AionCGO/tx="+itoa(nTx), func(b *testing.B) {
			for b.Loop() {
				copy(bals, initBals)
				_, _ = ApplyBatchAion(bals, srcs, dsts, amts, stats)
			}
		})
		wireInit, _ := EncodeWire(initBals, srcs, dsts, amts)
		wire := make([]byte, len(wireInit))
		b.Run("AionWireCGO/tx="+itoa(nTx), func(b *testing.B) {
			for b.Loop() {
				copy(wire, wireInit)
				_, _ = ApplyBatchWireAion(wire)
			}
		})
		h, err := NewHandle(initBals)
		if err != nil {
			b.Fatal(err)
		}
		// Warm scratch buffers once (steady-state persistent ledger).
		_, _ = h.ApplyBatch(srcs, dsts, amts, stats)
		b.Run("AionHandleCGO/tx="+itoa(nTx), func(b *testing.B) {
			for b.Loop() {
				_, _ = h.ApplyBatch(srcs, dsts, amts, stats)
			}
		})
		h.Close()
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
