// Standalone C11 ASan + UBSan + pthreads + trap-fence harness for ffi/ledger_ffi.c.
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ledger_ffi.h"

static void* worker_fn(void* arg) {
    uint64_t seed = (uint64_t)(uintptr_t)arg + 1;
    for (int iter = 0; iter < 150; iter++) {
        int64_t bals[8] = {10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000};
        int64_t srcs[32], dsts[32], amts[32], stats[32];
        for (int i = 0; i < 32; i++) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            srcs[i] = (int64_t)((seed >> 33) % 8);
            dsts[i] = (int64_t)((seed >> 17) % 8);
            amts[i] = (int64_t)((seed >> 8) % 500) + 1;
        }
        int64_t rc = aion_ledger_apply_batch(bals, 8, srcs, dsts, amts, stats, 32);
        assert(rc >= 0 && rc <= 32);
        int64_t sum = 0;
        for (int i = 0; i < 8; i++) {
            assert(bals[i] >= 0 && bals[i] <= AION_LEDGER_MAX_BALANCE);
            sum += bals[i];
        }
        assert(sum == 80000);
    }
    return NULL;
}

int main(void) {
    // 1. Concurrent pthreads under ASan + UBSan (--atomic-rc verification).
    pthread_t th[8];
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], NULL, worker_fn, (void*)(uintptr_t)i) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(aion_ledger_live_allocs() == 0);

    // 2. Malformed wire & boundary rejections.
    uint8_t tiny[4] = {1, 2, 3, 4};
    assert(aion_ledger_apply_batch_wire(NULL, 0) == AION_LEDGER_ERR_MALFORMED_WIRE);
    assert(aion_ledger_apply_batch_wire(tiny, 4) == AION_LEDGER_ERR_MALFORMED_WIRE);
    int64_t bad_bal[2] = {-10, 50};
    assert(aion_ledger_apply_batch(bad_bal, 2, NULL, NULL, NULL, NULL, 0) == AION_LEDGER_ERR_INVALID_BALANCE);
    assert(aion_ledger_apply_batch(NULL, 1, NULL, NULL, NULL, NULL, 0) == AION_LEDGER_ERR_INVALID_INPUT);

    // 3. Forced trap recovery without crashing process.
    assert(aion_ledger_test_forced_trap() == AION_LEDGER_ERR_TRAPPED);
    assert(aion_ledger_live_allocs() == 0);

    // 4. Stateful handle lifecycle + poison-on-trap + 0 leaks under ASan/UBSan.
    int64_t init_b[4] = {1000, 1000, 1000, 1000};
    int64_t err_code = 0;
    AionLedgerHandle* h = aion_ledger_new(init_b, 4, &err_code);
    assert(h != NULL && err_code == 0);
    int64_t hs[2] = {0, 1}, hd[2] = {1, 2}, ha[2] = {100, 50}, hst[2] = {0, 0};
    assert(aion_ledger_handle_apply(h, hs, hd, ha, hst, 2) == 2);
    int64_t out_b[4] = {0};
    assert(aion_ledger_handle_balances(h, out_b, 4) == 4);
    assert(out_b[0] == 900 && out_b[1] == 1050 && out_b[2] == 1050 && out_b[3] == 1000);
    assert(aion_ledger_handle_test_forced_trap(h) == AION_LEDGER_ERR_TRAPPED);
    assert(aion_ledger_handle_apply(h, hs, hd, ha, hst, 2) == AION_LEDGER_ERR_POISONED);
    aion_ledger_free(h);
    assert(aion_ledger_live_allocs() == 0);

    printf("ASAN_UBSAN_ALL_PASS (8 threads x 150 batches + stateful handle, 0 leaks)\n");
    return 0;
}
