// Freestanding WebAssembly (wasm32) FFI boundary over Aion's `emit-c --freestanding --no-main`.
// Zero POSIX, zero libc, zero WASI — compiles directly with:
//   clang --target=wasm32 -O2 -std=c11 -ffreestanding -c ffi/ledger_wasm.c -o ffi/ledger_wasm.o
// Link with wasm-ld (`--no-entry --export-all`) for direct execution in pure-Go `wazero`.

#include "ledger_wasm_gen.c"

#ifdef __wasm__
#define AION_WASM_EXPORT(name) __attribute__((export_name(name)))
#else
#define AION_WASM_EXPORT(name)
#endif

AION_WASM_EXPORT("alloc_buf")
void* wasm_alloc_buf(int32_t bytes) {
    if (bytes < 0) return NULL;
    return aion_xmalloc((size_t)bytes);
}

AION_WASM_EXPORT("free_buf")
void wasm_free_buf(void* ptr) {
    aion_xfree(ptr);
}

AION_WASM_EXPORT("live_allocs")
int64_t wasm_live_allocs(void) {
    return aion_live_allocs;
}

static inline int64_t wasm_read_le_i64(const uint8_t* p) {
    uint64_t v = 0;
    aion_fs_memcpy(&v, p, sizeof(v));
    return (int64_t)v;
}

static inline void wasm_write_le_i64(uint8_t* p, int64_t val) {
    uint64_t v = (uint64_t)val;
    aion_fs_memcpy(p, &v, sizeof(v));
}

// Same contiguous little-endian wire layout as aion_ledger_apply_batch_wire:
//   [n_accounts: i64][n_txs: i64][balances: n_accounts*i64][srcs][dsts][amounts][statuses]
AION_WASM_EXPORT("apply_batch_wire")
int64_t wasm_apply_batch_wire(uint8_t* buf, int64_t buf_len) {
    if (buf == NULL || buf_len < 16) return -3;
    int64_t n_acc = wasm_read_le_i64(buf);
    int64_t n_txs = wasm_read_le_i64(buf + 8);
    if (n_acc < 0 || n_acc > 65536 || n_txs < 0 || n_txs > 65536) return -3;
    int64_t needed = (2 + n_acc + 4 * n_txs) * 8;
    if (buf_len != needed) return -3;

    AionSliceI64 bals  = AionSliceI64_new(n_acc);
    AionSliceI64 srcs  = AionSliceI64_new(n_txs);
    AionSliceI64 dsts  = AionSliceI64_new(n_txs);
    AionSliceI64 amts  = AionSliceI64_new(n_txs);
    AionSliceI64 stats = AionSliceI64_new(n_txs);

    int64_t off = 16;
    for (int64_t i = 0; i < n_acc; i++, off += 8) bals->data[i] = wasm_read_le_i64(buf + off);
    for (int64_t i = 0; i < n_txs; i++, off += 8) srcs->data[i] = wasm_read_le_i64(buf + off);
    for (int64_t i = 0; i < n_txs; i++, off += 8) dsts->data[i] = wasm_read_le_i64(buf + off);
    for (int64_t i = 0; i < n_txs; i++, off += 8) amts->data[i] = wasm_read_le_i64(buf + off);

    int64_t ret = aion_fn_apply_batch_entry(&bals, srcs, dsts, amts, &stats);
    if (ret >= 0) {
        int64_t bal_off = 16;
        for (int64_t i = 0; i < n_acc; i++, bal_off += 8) wasm_write_le_i64(buf + bal_off, bals->data[i]);
        int64_t st_off = 16 + (n_acc + 3 * n_txs) * 8;
        for (int64_t i = 0; i < n_txs; i++, st_off += 8) wasm_write_le_i64(buf + st_off, stats->data[i]);
    }

    AionSliceI64_dec(bals);
    AionSliceI64_dec(srcs);
    AionSliceI64_dec(dsts);
    AionSliceI64_dec(amts);
    AionSliceI64_dec(stats);
    return ret;
}
