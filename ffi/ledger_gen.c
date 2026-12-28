#define AION_MSG_INT_OVERFLOW "integer overflow"
#define AION_MSG_DIV_ZERO "division by zero"
#define AION_MSG_SHIFT_RANGE "shift count out of range"
#define AION_MSG_SLICE_BOUNDS "slice index %lld out of bounds (len %lld)"
#define AION_MSG_STR_BOUNDS "str index %lld out of bounds (len %lld)"
#define AION_MSG_MAKE_SLICE_LEN "slice length must be >= 0"
#define AION_MSG_NIL_REF "nil Ref[T] dereference"
#define AION_MSG_BORROW_DOUBLE "exclusivity violation: Ref[T] is already borrowed"
#define AION_MSG_BORROW_READ "exclusivity violation: cannot read Ref[T] while mutably borrowed"
#define AION_MSG_BORROW_MUTATE "exclusivity violation: cannot mutate borrowed Ref[T]"
#define AION_MSG_RECURSION_LIMIT "stack overflow: recursion depth limit exceeded"
#define AION_MSG_THREAD_STACK "stack overflow: thread stack exhausted"
#define AION_MSG_NIL_INTERFACE "nil interface method call"
#define AION_MSG_NIL_FUNC "nil function value call"
#define AION_MSG_NIL_MUTEX "nil Mutex[T] dereference"
#define AION_MSG_PUSH_NIL_SLICE "push on nil slice"
#define AION_MSG_MAP_SET_NIL_MAP "map_set on nil map"
#define AION_MSG_IDMAP_NIL_MAP "idmap_put on nil IdMap"
#define AION_MSG_IDMAP_NIL_KEY "idmap_put: nil Ref key"
#define AION_MSG_CHAN_CAPACITY "negative channel capacity"
#define AION_MSG_SEND_CLOSED "send on closed channel"
#define AION_MSG_CLOSE_CLOSED "close of closed channel"
#define AION_MSG_DEADLOCK "deadlock: a channel waits and no other thread runs"
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include <stdint.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <poll.h>

// Zero-GC Perceus-style static RC + escape-safe thread-local bump Arena runtime
typedef struct AionArenaChunk {
    int64_t live_refs; // 1 for the owning region scope + 1 per live RC object in this slab
    size_t used;
    size_t cap;
    struct AionArenaChunk* prev;
} AionArenaChunk;

typedef struct {
    int64_t rc;
    int64_t size;
    int64_t borrow_state; // 0 = unlocked, -1 = mut exclusive, >0 = active read borrows
    AionArenaChunk* arena; // NULL for malloc'd objects; non-NULL for bump-arena slab objects
} AionRcHeader;

static _Thread_local AionArenaChunk* aion_cur_arena = NULL;

static int64_t aion_live_allocs = 0;
static int64_t aion_live_bytes = 0;
#ifdef AION_RC_STATS
static int64_t aion_stat_rc_allocs = 0;
static int64_t aion_stat_rc_frees = 0;
static int64_t aion_stat_rc_incs = 0;
static int64_t aion_stat_rc_decs = 0;
#ifdef AION_SINGLE_THREADED
#define AION_STAT_INC(v) ((v)++)
#else
#define AION_STAT_INC(v) __atomic_add_fetch(&(v), 1, __ATOMIC_RELAXED)
#endif
#else
#define AION_STAT_INC(v) ((void)0)
#endif
// Spawned threads that have not released everything they own yet.
static int64_t aion_threads_running = 0;

#if defined(__GNUC__) || defined(__clang__)
#define AION_NORETURN_COLD __attribute__((noreturn, cold, noinline))
#define AION_NOINLINE_COLD __attribute__((noinline, cold))
#define AION_LIKELY(x) __builtin_expect(!!(x), 1)
#define AION_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define AION_NORETURN_COLD
#define AION_NOINLINE_COLD
#define AION_LIKELY(x) (x)
#define AION_UNLIKELY(x) (x)
#endif

static AION_NORETURN_COLD void aion_fail(const char* msg);

#ifdef AION_MAX_MEM_BYTES
static _Noreturn void aion_mem_over(int64_t cur) {
    fprintf(stderr, "sandbox violation: memory limit exceeded (%lld > %lld bytes)\n", (long long)cur, (long long)AION_MAX_MEM_BYTES);
    exit(98);
}
#endif
static inline void aion_mem_track_add(int64_t bytes) {
    if (AION_UNLIKELY(bytes < 0)) aion_fail("negative allocation size");
    if (bytes == 0) return;
#ifdef AION_SINGLE_THREADED
    int64_t cur = (aion_live_bytes += bytes);
#else
    int64_t cur = __atomic_add_fetch(&aion_live_bytes, bytes, __ATOMIC_RELAXED);
#endif
#ifdef AION_MAX_MEM_BYTES
    if (cur > AION_MAX_MEM_BYTES) {
        aion_mem_over(cur);
    }
#else
    (void)cur;
#endif
}

static inline void aion_mem_track_sub(int64_t bytes) {
    if (bytes <= 0) return;
#ifdef AION_SINGLE_THREADED
    aion_live_bytes -= bytes;
#else
    __atomic_sub_fetch(&aion_live_bytes, bytes, __ATOMIC_RELAXED);
#endif
}

// Scratch buffers outside the RC heap, counted against AION_MAX_MEM_BYTES. Always atomic:
// GPU kernels call these from worker threads even in single-threaded programs.
static inline void* aion_scratch_alloc(int64_t count, int64_t elem, int zero) {
    if (count < 0 || elem <= 0 || count > INT64_MAX / elem) aion_fail("allocation size overflow");
    int64_t bytes = count * elem;
    int64_t cur = __atomic_add_fetch(&aion_live_bytes, bytes, __ATOMIC_RELAXED);
#ifdef AION_MAX_MEM_BYTES
    if (cur > AION_MAX_MEM_BYTES) {
        aion_mem_over(cur);
    }
#else
    (void)cur;
#endif
    void* p = zero ? calloc(count ? (size_t)count : 1U, (size_t)elem) : malloc(bytes ? (size_t)bytes : 1U);
    if (!p) aion_fail("out of memory");
    return p;
}

static inline void aion_scratch_free(void* p, int64_t count, int64_t elem) {
    if (!p) return;
    free(p);
    __atomic_sub_fetch(&aion_live_bytes, count * elem, __ATOMIC_RELAXED);
}

static inline void aion_arena_chunk_release(AionArenaChunk* c) {
    if (!c) return;
#ifdef AION_SINGLE_THREADED
    if (--c->live_refs == 0) {
        aion_mem_track_sub((int64_t)(sizeof(AionArenaChunk) + c->cap));
        free(c);
    }
#else
    if (__atomic_sub_fetch(&c->live_refs, 1, __ATOMIC_ACQ_REL) == 0) {
        aion_mem_track_sub((int64_t)(sizeof(AionArenaChunk) + c->cap));
        free(c);
    }
#endif
}

static inline size_t aion_checked_mul_size(int64_t count, size_t elem_size, const char* what) {
    if (count < 0) aion_fail(what);
    size_t out = 0;
    if (__builtin_mul_overflow((size_t)count, elem_size, &out) || out > (size_t)INT64_MAX) {
        aion_fail(what);
    }
    return out;
}

static inline void* aion_xmalloc(size_t bytes) {
    void* p = malloc(bytes ? bytes : 1);
    if (!p) aion_fail("out of memory");
    return p;
}

static inline void* aion_xrealloc(void* ptr, size_t bytes) {
    void* p = realloc(ptr, bytes ? bytes : 1);
    if (!p) aion_fail("out of memory");
    return p;
}

// Defers registered by a function that has a defer inside a loop, one entry per pass.
typedef struct { int64_t n, cap; int32_t* ids; } AionDefers;

static inline void aion_defers_push(AionDefers* d, int32_t id) {
    if (d->n == d->cap) {
        int64_t nc = d->cap ? d->cap * 2 : 16;
        aion_mem_track_add((nc - d->cap) * (int64_t)sizeof(int32_t));
        d->ids = (int32_t*)aion_xrealloc(d->ids, aion_checked_mul_size(nc, sizeof(int32_t), "defer list size overflow"));
        d->cap = nc;
    }
    d->ids[d->n++] = id;
}

static inline void aion_defers_free(AionDefers* d) {
    aion_mem_track_sub(d->cap * (int64_t)sizeof(int32_t));
    free(d->ids);
    *d = (AionDefers){0};
}

static AION_NOINLINE_COLD AionArenaChunk* aion_arena_grow(AionArenaChunk* cur, size_t need) {
    size_t cap = cur->cap < 262144U ? cur->cap * 2U : 262144U;
    if (cap < need) cap = need;
    aion_mem_track_add((int64_t)(sizeof(AionArenaChunk) + cap));
    AionArenaChunk* nc = (AionArenaChunk*)aion_xmalloc(sizeof(AionArenaChunk) + cap);
    nc->live_refs = 1;
    nc->used = 0;
    nc->cap = cap;
    nc->prev = cur;
    aion_cur_arena = nc;
    return nc;
}

static inline void* aion_rc_alloc(int64_t bytes) {
    if (AION_UNLIKELY(bytes < 0 || (uint64_t)bytes > (uint64_t)INT64_MAX - (uint64_t)sizeof(AionRcHeader))) {
        aion_fail("allocation size overflow");
    }
    aion_mem_track_add(bytes + (int64_t)sizeof(AionRcHeader));
    AionRcHeader* h = NULL;
    AionArenaChunk* ac = aion_cur_arena;
    size_t need = (sizeof(AionRcHeader) + (size_t)bytes + 15U) & ~(size_t)15U;
    if (ac != NULL && need <= 4096U) {
        if (AION_UNLIKELY(ac->used + need > ac->cap)) {
            ac = aion_arena_grow(ac, need);
        }
        h = (AionRcHeader*)((uint8_t*)(ac + 1) + ac->used);
        ac->used += need;
        h->arena = ac;
#ifdef AION_SINGLE_THREADED
        ac->live_refs++;
#else
        __atomic_add_fetch(&ac->live_refs, 1, __ATOMIC_RELAXED);
#endif
    } else {
        h = (AionRcHeader*)malloc(sizeof(AionRcHeader) + (size_t)bytes);
        if (!h) aion_fail("out of memory");
        h->arena = NULL;
    }
    h->rc = 1;
    h->size = bytes;
    h->borrow_state = 0;
#ifdef AION_SINGLE_THREADED
    aion_live_allocs++;
#else
    __atomic_add_fetch(&aion_live_allocs, 1, __ATOMIC_RELAXED);
#endif
    AION_STAT_INC(aion_stat_rc_allocs);
    return (void*)(h + 1);
}

static inline int aion_rc_is_unique(void* ptr) {
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    return h->rc == 1;
#else
    return __atomic_load_n(&h->rc, __ATOMIC_ACQUIRE) == 1;
#endif
}

static inline void aion_rc_inc(void* ptr) {
    AION_STAT_INC(aion_stat_rc_incs);
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    h->rc++;
#else
    __atomic_add_fetch(&h->rc, 1, __ATOMIC_RELAXED);
#endif
}

static inline void aion_rc_dec(void* ptr) {
    AION_STAT_INC(aion_stat_rc_decs);
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (--h->rc == 0) {
        aion_live_allocs--;
        AION_STAT_INC(aion_stat_rc_frees);
        aion_mem_track_sub(h->size + (int64_t)sizeof(AionRcHeader));
        if (h->arena != NULL) aion_arena_chunk_release(h->arena);
        else free(h);
    }
#else
    if (__atomic_sub_fetch(&h->rc, 1, __ATOMIC_ACQ_REL) == 0) {
        __atomic_sub_fetch(&aion_live_allocs, 1, __ATOMIC_RELAXED);
        AION_STAT_INC(aion_stat_rc_frees);
        aion_mem_track_sub(h->size + (int64_t)sizeof(AionRcHeader));
        if (h->arena != NULL) aion_arena_chunk_release(h->arena);
        else free(h);
    }
#endif
}

// Runtime Law of Exclusivity for heap-shared Ref[T] objects:
// prevents simultaneous mutable+mutable or mutable+read aliasing across variables and closures.
static inline void aion_ref_borrow_mut(void* ptr) {
    if (ptr == NULL) return;
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->borrow_state != 0) aion_fail(AION_MSG_BORROW_DOUBLE);
    h->borrow_state = -1;
#else
    int64_t expected = 0;
    if (!__atomic_compare_exchange_n(&h->borrow_state, &expected, -1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        aion_fail(AION_MSG_BORROW_DOUBLE);
    }
#endif
}

static inline void aion_ref_release_mut(void* ptr) {
    if (ptr == NULL) return;
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    h->borrow_state = 0;
#else
    __atomic_store_n(&h->borrow_state, 0, __ATOMIC_RELEASE);
#endif
}

static inline void aion_ref_borrow_read(void* ptr) {
    if (ptr == NULL) return;
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->borrow_state < 0) aion_fail(AION_MSG_BORROW_READ);
    h->borrow_state++;
#else
    int64_t cur = __atomic_load_n(&h->borrow_state, __ATOMIC_ACQUIRE);
    for (;;) {
        if (cur < 0) aion_fail(AION_MSG_BORROW_READ);
        if (__atomic_compare_exchange_n(&h->borrow_state, &cur, cur + 1, 1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
    }
#endif
}

static inline void aion_ref_release_read(void* ptr) {
    if (ptr == NULL) return;
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    h->borrow_state--;
#else
    __atomic_sub_fetch(&h->borrow_state, 1, __ATOMIC_RELEASE);
#endif
}

static inline int aion_ref_downgrade_or_read(void* ptr) {
    if (ptr == NULL) return 0;
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->borrow_state == -1) { h->borrow_state = 1; return 1; }
    h->borrow_state++;
    return 0;
#else
    int64_t cur = __atomic_load_n(&h->borrow_state, __ATOMIC_ACQUIRE);
    if (cur == -1) {
        if (__atomic_compare_exchange_n(&h->borrow_state, &cur, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 1;
    }
    aion_ref_borrow_read(ptr);
    return 0;
#endif
}

static inline void aion_ref_undowngrade_or_release(void* ptr, int was_mut) {
    if (ptr == NULL) return;
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (was_mut) h->borrow_state = -1;
    else h->borrow_state--;
#else
    if (was_mut) __atomic_store_n(&h->borrow_state, -1, __ATOMIC_RELEASE);
    else __atomic_sub_fetch(&h->borrow_state, 1, __ATOMIC_RELEASE);
#endif
}

static inline void aion_ref_check_writable(void* ptr) {
    if (ptr == NULL) aion_fail(AION_MSG_NIL_REF);
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->borrow_state != 0) aion_fail(AION_MSG_BORROW_MUTATE);
#else
    if (__atomic_load_n(&h->borrow_state, __ATOMIC_ACQUIRE) != 0) aion_fail(AION_MSG_BORROW_MUTATE);
#endif
}

static inline void* aion_ref_rd(void* ptr) {
    if (ptr == NULL) aion_fail(AION_MSG_NIL_REF);
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->borrow_state < 0) aion_fail(AION_MSG_BORROW_READ);
#else
    if (__atomic_load_n(&h->borrow_state, __ATOMIC_ACQUIRE) < 0) aion_fail(AION_MSG_BORROW_READ);
#endif
    return ptr;
}

static inline void* aion_ref_wr(void* ptr) {
    aion_ref_check_writable(ptr);
    return ptr;
}

static inline void* aion_ref_nonnull(void* ptr) {
    if (ptr == NULL) aion_fail(AION_MSG_NIL_REF);
    return ptr;
}

static inline void aion_ref_check_reborrow_mut(void* ptr) {
    if (ptr == NULL) aion_fail(AION_MSG_NIL_REF);
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->borrow_state != -1) aion_fail(AION_MSG_BORROW_DOUBLE);
#else
    if (__atomic_load_n(&h->borrow_state, __ATOMIC_ACQUIRE) != -1) aion_fail(AION_MSG_BORROW_DOUBLE);
#endif
}

// Iterative thread-local drop worklist: prevents C stack overflow when freeing
// arbitrarily deep recursive Ref[T] graphs (e.g. 2M-node linked lists).
typedef struct {
    void* ptr;
    void (*fn)(void*);
} AionDropItem;

static _Thread_local int aion_drop_active = 0;
static _Thread_local AionDropItem aion_drop_fast[256];
static _Thread_local AionDropItem* aion_drop_q = NULL;
static _Thread_local size_t aion_drop_len = 0;
static _Thread_local size_t aion_drop_cap = 0;

static void aion_drop_run(void* ptr, void (*fn)(void*)) {
    if (aion_drop_active) {
        if (AION_LIKELY(aion_drop_len < 256U)) {
            aion_drop_fast[aion_drop_len].ptr = ptr;
            aion_drop_fast[aion_drop_len].fn = fn;
            aion_drop_len++;
            return;
        }
        size_t spill_idx = aion_drop_len - 256U;
        if (spill_idx >= aion_drop_cap) {
            size_t nc = aion_drop_cap ? aion_drop_cap * 2U : 256U;
            aion_mem_track_add((int64_t)((nc - aion_drop_cap) * sizeof(AionDropItem)));
            aion_drop_q = (AionDropItem*)aion_xrealloc(aion_drop_q, nc * sizeof(AionDropItem));
            aion_drop_cap = nc;
        }
        aion_drop_q[spill_idx].ptr = ptr;
        aion_drop_q[spill_idx].fn = fn;
        aion_drop_len++;
        return;
    }
    aion_drop_active = 1;
    fn(ptr);
    while (aion_drop_len > 0) {
        aion_drop_len--;
        AionDropItem it = AION_LIKELY(aion_drop_len < 256U)
            ? aion_drop_fast[aion_drop_len]
            : aion_drop_q[aion_drop_len - 256U];
        it.fn(it.ptr);
    }
    if (AION_UNLIKELY(aion_drop_q != NULL)) {
        aion_mem_track_sub((int64_t)(aion_drop_cap * sizeof(AionDropItem)));
        free(aion_drop_q);
        aion_drop_q = NULL;
        aion_drop_cap = 0;
    }
    aion_drop_active = 0;
}

// Thread-local recursion depth guard: traps cleanly before OS stack overflow.
#ifndef AION_MAX_CALL_DEPTH
#define AION_MAX_CALL_DEPTH 2048
#endif
// One thread-local object, so the two reads below share a single address lookup.
typedef struct { int64_t depth; uintptr_t low; } AionStackGuard;
static _Thread_local AionStackGuard aion_stack_guard = { 0, UINTPTR_MAX };
#define aion_call_depth aion_stack_guard.depth

// Lowest address this thread's frames may reach, leaving room for one large frame and the
// runtime's own calls. 0 means the limit is unknown and only the depth is checked.
static AION_NOINLINE_COLD void aion_stack_check_slow(uintptr_t at) {
    if (aion_stack_guard.low == UINTPTR_MAX) {
        uintptr_t low = 0;
        size_t size = 0;
#if defined(__APPLE__)
        size = pthread_get_stacksize_np(pthread_self());
        low = (uintptr_t)pthread_get_stackaddr_np(pthread_self()) - size;
#elif defined(__linux__)
        pthread_attr_t attr;
        void* base = NULL;
        if (pthread_getattr_np(pthread_self(), &attr) == 0) {
            if (pthread_attr_getstack(&attr, &base, &size) == 0) low = (uintptr_t)base;
            pthread_attr_destroy(&attr);
        }
#endif
        size_t margin = size / 8 < 262144 ? size / 8 : 262144;
        aion_stack_guard.low = low == 0 ? 0 : low + margin;
    }
    if (at < aion_stack_guard.low) aion_fail(AION_MSG_THREAD_STACK);
}

static inline int aion_call_guard_enter(void) {
    if (++aion_stack_guard.depth > AION_MAX_CALL_DEPTH) {
        aion_fail(AION_MSG_RECURSION_LIMIT);
    }
    uintptr_t at = (uintptr_t)__builtin_frame_address(0);
    if (AION_UNLIKELY(at < aion_stack_guard.low)) aion_stack_check_slow(at);
    return 0;
}
static inline void aion_call_guard_exit(int* _unused) {
    (void)_unused;
    aion_call_depth--;
}

// Checked trapping integer arithmetic (prevents C signed overflow UB, silent wraparound
// violating Z-integer proofs, and silent ARM64 hardware sdiv-by-zero == 0).
#define AION_DEFINE_CHECKED_SINT(SUF, CT, MINV) \
static inline CT aion_add_##SUF(CT a, CT b) { CT r; if (__builtin_add_overflow(a, b, &r)) aion_fail(AION_MSG_INT_OVERFLOW); return r; } \
static inline CT aion_sub_##SUF(CT a, CT b) { CT r; if (__builtin_sub_overflow(a, b, &r)) aion_fail(AION_MSG_INT_OVERFLOW); return r; } \
static inline CT aion_mul_##SUF(CT a, CT b) { CT r; if (__builtin_mul_overflow(a, b, &r)) aion_fail(AION_MSG_INT_OVERFLOW); return r; } \
static inline CT aion_neg_##SUF(CT a) { if (a == (MINV)) aion_fail(AION_MSG_INT_OVERFLOW); return (CT)(-a); } \
static inline CT aion_div_##SUF(CT a, CT b) { if (b == 0) aion_fail(AION_MSG_DIV_ZERO); if (a == (MINV) && b == -1) aion_fail(AION_MSG_INT_OVERFLOW); return (CT)(a / b); } \
static inline CT aion_mod_##SUF(CT a, CT b) { if (b == 0) aion_fail(AION_MSG_DIV_ZERO); if (a == (MINV) && b == -1) return 0; return (CT)(a % b); }

#define AION_DEFINE_CHECKED_UINT(SUF, CT) \
static inline CT aion_add_##SUF(CT a, CT b) { CT r; if (__builtin_add_overflow(a, b, &r)) aion_fail(AION_MSG_INT_OVERFLOW); return r; } \
static inline CT aion_sub_##SUF(CT a, CT b) { CT r; if (__builtin_sub_overflow(a, b, &r)) aion_fail(AION_MSG_INT_OVERFLOW); return r; } \
static inline CT aion_mul_##SUF(CT a, CT b) { CT r; if (__builtin_mul_overflow(a, b, &r)) aion_fail(AION_MSG_INT_OVERFLOW); return r; } \
static inline CT aion_neg_##SUF(CT a) { if (a != 0) aion_fail(AION_MSG_INT_OVERFLOW); return 0; } \
static inline CT aion_div_##SUF(CT a, CT b) { if (b == 0) aion_fail(AION_MSG_DIV_ZERO); return (CT)(a / b); } \
static inline CT aion_mod_##SUF(CT a, CT b) { if (b == 0) aion_fail(AION_MSG_DIV_ZERO); return (CT)(a % b); }

AION_DEFINE_CHECKED_SINT(i8,  int8_t,  INT8_MIN)
AION_DEFINE_CHECKED_SINT(i16, int16_t, INT16_MIN)
AION_DEFINE_CHECKED_SINT(i32, int32_t, INT32_MIN)
AION_DEFINE_CHECKED_SINT(i64, int64_t, INT64_MIN)
AION_DEFINE_CHECKED_UINT(u8,  uint8_t)
AION_DEFINE_CHECKED_UINT(u16, uint16_t)
AION_DEFINE_CHECKED_UINT(u32, uint32_t)
AION_DEFINE_CHECKED_UINT(u64, uint64_t)

// Checked, UB-free bit shifts: shift count must be in [0, width).
static inline int64_t aion_shl_i64(int64_t a, int64_t b) {
    if (b < 0 || b >= 64) aion_fail(AION_MSG_SHIFT_RANGE);
    return (int64_t)((uint64_t)a << (unsigned)b);
}
static inline int64_t aion_shr_i64(int64_t a, int64_t b) {
    if (b < 0 || b >= 64) aion_fail(AION_MSG_SHIFT_RANGE);
    if (a >= 0) return (int64_t)((uint64_t)a >> (unsigned)b);
    return ~(int64_t)((~(uint64_t)a) >> (unsigned)b);
}
static inline uint64_t aion_shl_u64(uint64_t a, uint64_t b) {
    if (b >= 64) aion_fail(AION_MSG_SHIFT_RANGE);
    return a << (unsigned)b;
}
static inline uint64_t aion_shr_u64(uint64_t a, uint64_t b) {
    if (b >= 64) aion_fail(AION_MSG_SHIFT_RANGE);
    return a >> (unsigned)b;
}
static inline uint64_t aion_shl_u64_s(uint64_t a, int64_t b) {
    if (b < 0 || b >= 64) aion_fail(AION_MSG_SHIFT_RANGE);
    return a << (unsigned)b;
}
static inline uint64_t aion_shr_u64_s(uint64_t a, int64_t b) {
    if (b < 0 || b >= 64) aion_fail(AION_MSG_SHIFT_RANGE);
    return a >> (unsigned)b;
}

static inline int64_t aion_wrap_add_i64(int64_t a, int64_t b) { return (int64_t)((uint64_t)a + (uint64_t)b); }
static inline int64_t aion_wrap_sub_i64(int64_t a, int64_t b) { return (int64_t)((uint64_t)a - (uint64_t)b); }
static inline int64_t aion_wrap_mul_i64(int64_t a, int64_t b) { return (int64_t)((uint64_t)a * (uint64_t)b); }

// Deterministic, UB-free IEEE 754 float-to-integer conversions matching SPEC §3.4
// (bit-identical across ARM64, x86_64, RISC-V; zero C11 float-cast-overflow UB;
// NaN, +/-Inf, and out-of-range values deterministically yield 0).
static inline int64_t aion_f64_to_i64(double x) {
    uint64_t f = 0;
    memcpy(&f, &x, sizeof(f));
    uint64_t fs = f >> 63;
    uint64_t fm = f & ((1ULL << 52) - 1ULL);
    int fe = (int)((f >> 52) & 0x7ffULL);
    if (fe == 0x7ff) return 0;
    if (fe == 0) return 0;
    fm |= (1ULL << 52);
    fe -= 1023;
    if (fe < 0 || fe > 63) return 0;
    if (fe == 63) {
        // Only -2^63 (fs==1, fm==(1ULL<<52)) fits in int64_t; +2^63 and beyond yield 0.
        if (fs == 1 && fm == (1ULL << 52)) {
            uint64_t umin = (1ULL << 63);
            int64_t vmin = 0;
            memcpy(&vmin, &umin, sizeof(vmin));
            return vmin;
        }
        return 0;
    }
    if (fe > 52) {
        fm <<= (fe - 52);
    } else {
        fm >>= (52 - fe);
    }
    uint64_t uval = fs ? (0ULL - fm) : fm;
    int64_t val = 0;
    memcpy(&val, &uval, sizeof(val));
    return val;
}
static inline uint64_t aion_f64_to_u64(double x) {
    uint64_t f = 0;
    memcpy(&f, &x, sizeof(f));
    uint64_t fs = f >> 63;
    uint64_t fm = f & ((1ULL << 52) - 1ULL);
    int fe = (int)((f >> 52) & 0x7ffULL);
    if (fe == 0x7ff || fe == 0) return 0;
    fm |= (1ULL << 52);
    fe -= 1023;
    if (fe < 0 || fe > 63) return 0;
    if (fs != 0) return 0;
    if (fe > 52) {
        fm <<= (fe - 52);
    } else {
        fm >>= (52 - fe);
    }
    return fm;
}
static inline int8_t aion_f64_to_i8(double x) {
    int64_t v = aion_f64_to_i64(x);
    if (v < -128 || v > 127) return 0;
    return (int8_t)v;
}
static inline int16_t aion_f64_to_i16(double x) {
    int64_t v = aion_f64_to_i64(x);
    if (v < -32768 || v > 32767) return 0;
    return (int16_t)v;
}
static inline int32_t aion_f64_to_i32(double x) {
    int64_t v = aion_f64_to_i64(x);
    if (v < -2147483648LL || v > 2147483647LL) return 0;
    return (int32_t)v;
}
static inline uint8_t aion_f64_to_u8(double x) {
    uint64_t v = aion_f64_to_u64(x);
    if (v > 255ULL) return 0;
    return (uint8_t)v;
}
static inline uint16_t aion_f64_to_u16(double x) {
    uint64_t v = aion_f64_to_u64(x);
    if (v > 65535ULL) return 0;
    return (uint16_t)v;
}
static inline uint32_t aion_f64_to_u32(double x) {
    uint64_t v = aion_f64_to_u64(x);
    if (v > 4294967295ULL) return 0;
    return (uint32_t)v;
}
// The sign of a - b without rounding; NaN when b is NaN, so every comparison but != is false.
static inline __attribute__((unused)) double aion_cmp_i64_f64(int64_t a, double b) {
    if (b != b) return b;
    if (b >= 9223372036854775808.0) return -1;
    if (b < -9223372036854775808.0) return 1;
    int64_t t = (int64_t)b;
    if (a != t) return a < t ? -1 : 1;
    return (double)t - b;
}
static inline __attribute__((unused)) double aion_cmp_u64_f64(uint64_t a, double b) {
    if (b != b) return b;
    if (b >= 18446744073709551616.0) return -1;
    if (b < 0) return 1;
    uint64_t t = (uint64_t)b;
    if (a != t) return a < t ? -1 : 1;
    return (double)t - b;
}
static inline int64_t aion_f32_to_i64(float x) { return aion_f64_to_i64((double)x); }
static inline uint64_t aion_f32_to_u64(float x) { return aion_f64_to_u64((double)x); }
static inline int8_t aion_f32_to_i8(float x) { return aion_f64_to_i8((double)x); }
static inline int16_t aion_f32_to_i16(float x) { return aion_f64_to_i16((double)x); }
static inline int32_t aion_f32_to_i32(float x) { return aion_f64_to_i32((double)x); }
static inline uint8_t aion_f32_to_u8(float x) { return aion_f64_to_u8((double)x); }
static inline uint16_t aion_f32_to_u16(float x) { return aion_f64_to_u16((double)x); }
static inline uint32_t aion_f32_to_u32(float x) { return aion_f64_to_u32((double)x); }

typedef struct {
    AionArenaChunk* saved_prev;
    int active;
} AionArena;

static inline AionArena aion_arena_enter(void) {
    const size_t cap = 4096U;
    AionArenaChunk* prev = aion_cur_arena;
    aion_mem_track_add((int64_t)(sizeof(AionArenaChunk) + cap));
    AionArenaChunk* c = (AionArenaChunk*)aion_xmalloc(sizeof(AionArenaChunk) + cap);
    c->live_refs = 1;
    c->used = 0;
    c->cap = cap;
    c->prev = prev;
    aion_cur_arena = c;
    AionArena a;
    a.saved_prev = prev;
    a.active = 1;
    return a;
}

static inline void aion_arena_exit(AionArena* a) {
    if (a->active) {
        a->active = 0;
        AionArenaChunk* stop = a->saved_prev;
        while (aion_cur_arena != stop && aion_cur_arena != NULL) {
            AionArenaChunk* c = aion_cur_arena;
            aion_cur_arena = c->prev;
            aion_arena_chunk_release(c);
        }
    }
}

typedef struct {
    const char* fn;
    const char* file;
    int64_t line;
} AionTraceFrame;

static _Thread_local AionTraceFrame aion_trace_stack[256];
static _Thread_local int64_t aion_trace_depth = 0;

static inline void aion_trace_push(const char* fn, const char* file, int64_t line) {
    if (aion_trace_depth < 256) {
        aion_trace_stack[aion_trace_depth].fn = fn;
        aion_trace_stack[aion_trace_depth].file = file;
        aion_trace_stack[aion_trace_depth].line = line;
    }
    aion_trace_depth++;
}

static inline void aion_trace_set_line(int64_t line) {
    if (aion_trace_depth > 0 && aion_trace_depth <= 256) {
        aion_trace_stack[aion_trace_depth - 1].line = line;
    }
}

static inline void aion_trace_pop(void) {
    if (aion_trace_depth > 0) aion_trace_depth--;
}

static void aion_fail(const char* msg) {
    fprintf(stderr, "%s\n", msg);
    if (aion_trace_depth > 0) {
        int64_t top = aion_trace_depth < 256 ? aion_trace_depth : 256;
        for (int64_t i = top - 1; i >= 0; i--) {
            fprintf(stderr, "  at %s:%lld (%s)\n",
                aion_trace_stack[i].file ? aion_trace_stack[i].file : "<unknown>",
                (long long)aion_trace_stack[i].line,
                aion_trace_stack[i].fn ? aion_trace_stack[i].fn : "<fn>");
        }
        if (aion_trace_depth > 256) {
            fprintf(stderr, "  ... (%lld more frames)\n", (long long)(aion_trace_depth - 256));
        }
    }
    exit(1);
}

static AION_NORETURN_COLD void aion_fail_oob(const char* kind, int64_t idx, int64_t len) {
    char buf[128];
    snprintf(buf, sizeof(buf), "%s index out of bounds: index %lld, len %lld", kind, (long long)idx, (long long)len);
    aion_fail(buf);
}

// CLI args, string compare, byte file IO, and clean stdout printing.
static int aion_argc = 0;
static char** aion_argv = NULL;

static int64_t aion_args_len(void) { return (int64_t)aion_argc; }
static const char* aion_args_get(int64_t i) {
    if (i < 0 || i >= (int64_t)aion_argc) aion_fail("args_get: index out of bounds");
    return aion_argv[i];
}
static int64_t aion_str_eq(const char* a, const char* b) { return strcmp(a, b) == 0 ? 1 : 0; }
static int64_t aion_print_str(const char* s) { fputs(s, stdout); return 0; }
static int64_t aion_print_i64(int64_t x) { printf("%lld", (long long)x); return 0; }
static int64_t aion_print_f32(float x) { printf("%.6f", (double)x); return 0; }
static int64_t aion_print_byte(int64_t b) { putchar((int)(b & 0xFF)); return 0; }

static int64_t aion_file_len(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f || fseek(f, 0, SEEK_END) != 0) aion_fail("file_len: open failed");
    int64_t n = (int64_t)ftell(f);
    fclose(f);
    return n;
}


static inline int aion_rc_dec_check(void* ptr) {
    AION_STAT_INC(aion_stat_rc_decs);
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
#ifdef AION_SINGLE_THREADED
    if (--h->rc == 0) {
        aion_live_allocs--;
        return 1;
    }
    return 0;
#else
    if (__atomic_sub_fetch(&h->rc, 1, __ATOMIC_ACQ_REL) == 0) {
        __atomic_sub_fetch(&aion_live_allocs, 1, __ATOMIC_RELAXED);
        return 1;
    }
    return 0;
#endif
}

static inline void aion_rc_free_header(void* ptr) {
    AION_STAT_INC(aion_stat_rc_frees);
    AionRcHeader* h = ((AionRcHeader*)ptr) - 1;
    aion_mem_track_sub(h->size + (int64_t)sizeof(AionRcHeader));
    if (h->arena != NULL) {
        aion_arena_chunk_release(h->arena);
    } else {
        free(h);
    }
}

// AionStr: zero-GC string (owned=0 for literals/argv, owned=1 for Perceus RC buffers).
typedef struct {
    const char* data;
    int64_t len;
    int32_t owned;
} AionStr;

static inline AionStr aion_str_lit(const char* s) {
    return (AionStr){ s, (int64_t)strlen(s), 0 };
}

static inline AionStr aion_str_litn(const char* s, int64_t n) {
    return (AionStr){ s, n, 0 };
}

static int64_t aion_print_s(AionStr s) {
    if (s.len > 0) fwrite(s.data, 1, (size_t)s.len, stdout);
    return 0;
}

static inline AionStr aion_str_alloc(int64_t n) {
    if (n < 0) n = 0;
    char* p = (char*)aion_rc_alloc(n + 1);
    p[n] = '\0';
    return (AionStr){ p, n, 1 };
}

static inline void aion_str_inc(AionStr s) {
    if (s.owned && s.data != NULL) aion_rc_inc((void*)s.data);
}

static inline void aion_str_dec(AionStr s) {
    if (s.owned && s.data != NULL) aion_rc_dec((void*)s.data);
}

static int64_t aion_str_eq_s(AionStr a, AionStr b) {
    if (a.len != b.len) return 0;
    if (a.len == 0 || a.data == b.data) return 1;
    return memcmp(a.data, b.data, (size_t)a.len) == 0 ? 1 : 0;
}

static AionStr aion_str_concat(AionStr a, AionStr b) {
    if (a.len == 0) {
        aion_str_inc(b);
        return b;
    }
    if (b.len == 0) {
        aion_str_inc(a);
        return a;
    }
    AionStr r = aion_str_alloc(a.len + b.len);
    char* p = (char*)r.data;
    memcpy(p, a.data, (size_t)a.len);
    memcpy(p + a.len, b.data, (size_t)b.len);
    p[a.len + b.len] = '\0';
    return r;
}

static AionStr aion_str_slice(AionStr s, int64_t lo, int64_t hi) {
    if (lo < 0) lo = 0;
    if (hi > s.len) hi = s.len;
    if (lo >= hi) return aion_str_lit("");
    if (lo == 0 && hi == s.len) {
        aion_str_inc(s);
        return s;
    }
    int64_t n = hi - lo;
    AionStr r = aion_str_alloc(n);
    memcpy((char*)r.data, s.data + lo, (size_t)n);
    ((char*)r.data)[n] = '\0';
    return r;
}

static int64_t aion_str_find(AionStr s, AionStr sub) {
    if (sub.len == 0) return 0;
    if (sub.len > s.len) return -1;
    unsigned char first = (unsigned char)sub.data[0];
    if (sub.len == 1) {
        const void* p = memchr(s.data, (int)first, (size_t)s.len);
        return p != NULL ? (int64_t)((const char*)p - s.data) : -1;
    }
    const char* cur = s.data;
    int64_t rem = s.len - sub.len + 1;
    size_t tail = (size_t)(sub.len - 1);
    while (rem > 0) {
        const char* p = (const char*)memchr(cur, (int)first, (size_t)rem);
        if (p == NULL) return -1;
        if (memcmp(p + 1, sub.data + 1, tail) == 0) {
            return (int64_t)(p - s.data);
        }
        rem -= (int64_t)(p - cur) + 1;
        cur = p + 1;
    }
    return -1;
}

static int64_t aion_str_byte(AionStr s, int64_t i) {
    if (i < 0 || i >= s.len) aion_fail_oob("str", i, s.len);
    return (int64_t)(uint8_t)s.data[i];
}

static inline int64_t aion_str_byte_unchecked(AionStr s, int64_t i) {
    return (int64_t)(uint8_t)s.data[i];
}

static AionStr aion_i64_to_str(int64_t v) {
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%lld", (long long)v);
    AionStr r = aion_str_alloc((int64_t)n);
    memcpy((char*)r.data, buf, (size_t)n);
    return r;
}

static int64_t aion_str_to_i64(AionStr s) {
    if (s.len == 0) return 0;
    return (int64_t)strtoll(s.data, NULL, 10);
}

// Dynamic RC-owned slices: header is aion_rc_alloc'd, backing array is freed on rc==0.
// DROP frees a container that reached count zero. AION_DROP_LATER queues it, for element
// types that can nest to any depth: a direct call would recurse once per level.
#define AION_DROP_NOW(p, fn) fn((void*)(p))
#define AION_DROP_LATER(p, fn) aion_drop_run((void*)(p), fn)

#define AION_DEFINE_SLICE(NAME, T, ZERO_EXPR, INC_ELEM, DEC_ELEM) \
    AION_DEFINE_SLICE_X(NAME, T, ZERO_EXPR, INC_ELEM, DEC_ELEM, AION_DROP_NOW)
#define AION_DEFINE_SLICE_DEEP(NAME, T, ZERO_EXPR, INC_ELEM, DEC_ELEM) \
    AION_DEFINE_SLICE_X(NAME, T, ZERO_EXPR, INC_ELEM, DEC_ELEM, AION_DROP_LATER)

#define AION_DEFINE_SLICE_X(NAME, T, ZERO_EXPR, INC_ELEM, DEC_ELEM, DROP) \
typedef struct NAME##Body { int64_t len; int64_t cap; T* data; } NAME##Body; \
typedef struct NAME##Body* NAME; \
static NAME NAME##_new(int64_t n) { \
    if (n < 0) aion_fail(AION_MSG_MAKE_SLICE_LEN); \
    int64_t cap = n > 0 ? n : 4; \
    size_t bytes = aion_checked_mul_size(cap, sizeof(T), "slice allocation size overflow"); \
    aion_mem_track_add((int64_t)bytes); \
    T* data = (T*)aion_xmalloc(bytes); \
    NAME s = (NAME)aion_rc_alloc((int64_t)sizeof(NAME##Body)); \
    s->len = n; s->cap = cap; \
    s->data = data; \
    for (int64_t i = 0; i < n; i++) s->data[i] = (ZERO_EXPR); \
    return s; \
} \
static inline void NAME##_inc(NAME s) { if (s != NULL) aion_rc_inc(s); } \
static inline void NAME##_destroy(void* _raw) { \
    NAME s = (NAME)_raw; \
    for (int64_t i = 0; i < s->len; i++) { T _e = s->data[i]; (void)_e; DEC_ELEM; } \
    if (s->cap < 0) { \
        aion_mem_track_sub(-s->cap); \
        munmap((void*)s->data, (size_t)(-s->cap)); \
    } else { \
        aion_mem_track_sub((int64_t)((size_t)s->cap * sizeof(T))); \
        free(s->data); \
    } \
    aion_rc_free_header(s); \
} \
static inline void NAME##_dec(NAME s) { \
    if (s != NULL && aion_rc_dec_check(s)) DROP(s, NAME##_destroy); \
} \
static AION_NOINLINE_COLD NAME NAME##_cow_slow(NAME s) { \
    NAME r = NAME##_new(s->len); \
    for (int64_t i = 0; i < s->len; i++) { \
        T _e = s->data[i]; (void)_e; INC_ELEM; \
        r->data[i] = _e; \
    } \
    NAME##_dec(s); \
    return r; \
} \
static inline NAME NAME##_cow(NAME* sp) { \
    NAME s = *sp; \
    if (AION_UNLIKELY(s == NULL)) { \
        NAME r = NAME##_new(0); \
        *sp = r; \
        return r; \
    } \
    if (AION_LIKELY(s->cap >= 0 && aion_rc_is_unique(s))) return s; \
    NAME r = NAME##_cow_slow(s); \
    *sp = r; \
    return r; \
} \
static AION_NOINLINE_COLD void NAME##_grow(NAME s) { \
    if (s->cap < 0) { \
        if (s->len > INT64_MAX / 2) aion_fail("slice growth overflow"); \
        int64_t new_cap = s->len > 0 ? s->len * 2 : 4; \
        size_t new_bytes = aion_checked_mul_size(new_cap, sizeof(T), "slice growth overflow"); \
        aion_mem_track_add((int64_t)new_bytes); \
        T* nd = (T*)aion_xmalloc(new_bytes); \
        if (s->len > 0) memcpy(nd, s->data, (size_t)s->len * sizeof(T)); \
        munmap((void*)s->data, (size_t)(-s->cap)); \
        aion_mem_track_sub(-s->cap); \
        s->data = nd; \
        s->cap = new_cap; \
    } else { \
        int64_t old_cap = s->cap; \
        if (old_cap > INT64_MAX / 2) aion_fail("slice growth overflow"); \
        int64_t new_cap = old_cap > 0 ? old_cap * 2 : 4; \
        size_t new_bytes = aion_checked_mul_size(new_cap, sizeof(T), "slice growth overflow"); \
        size_t old_bytes = (size_t)old_cap * sizeof(T); \
        aion_mem_track_add((int64_t)(new_bytes - old_bytes)); \
        s->data = (T*)aion_xrealloc(s->data, new_bytes); \
        s->cap = new_cap; \
    } \
} \
static inline int64_t NAME##_push(NAME s, T val) { \
    if (AION_UNLIKELY(s == NULL)) aion_fail(AION_MSG_PUSH_NIL_SLICE); \
    if (AION_UNLIKELY(s->cap < 0 || s->len >= s->cap)) NAME##_grow(s); \
    { T _e = val; (void)_e; INC_ELEM; } \
    s->data[s->len++] = val; \
    return s->len; \
} \
static NAME NAME##_append(NAME s, T val) { \
    int64_t _len = s != NULL ? s->len : 0; \
    NAME r = NAME##_new(_len); \
    for (int64_t i = 0; i < _len; i++) { \
        T _e = s->data[i]; (void)_e; INC_ELEM; \
        r->data[i] = _e; \
    } \
    NAME##_push(r, val); \
    return r; \
} \
static NAME NAME##_subslice(NAME s, int64_t lo, int64_t hi) { \
    int64_t _len = s != NULL ? s->len : 0; \
    if (lo < 0) lo = 0; \
    if (hi > _len) hi = _len; \
    if (lo > hi) lo = hi; \
    int64_t n = hi - lo; \
    NAME r = NAME##_new(n); \
    for (int64_t i = 0; i < n; i++) { \
        T _e = s->data[lo + i]; (void)_e; INC_ELEM; \
        r->data[i] = _e; \
    } \
    return r; \
} \
static inline T NAME##_get(NAME s, int64_t i) { \
    int64_t _len = s != NULL ? s->len : 0; \
    if (AION_UNLIKELY(i < 0 || i >= _len)) aion_fail_oob("slice", i, _len); \
    return s->data[i]; \
} \
static inline T NAME##_get_unchecked(NAME s, int64_t i) { \
    return s->data[i]; \
} \
static inline void NAME##_set(NAME s, int64_t i, T val) { \
    int64_t _len = s != NULL ? s->len : 0; \
    if (AION_UNLIKELY(i < 0 || i >= _len)) aion_fail_oob("slice", i, _len); \
    { T _e = val; (void)_e; INC_ELEM; } \
    { T _e = s->data[i]; (void)_e; DEC_ELEM; } \
    s->data[i] = val; \
} \
static inline void NAME##_set_unchecked(NAME s, int64_t i, T val) { \
    { T _e = val; (void)_e; INC_ELEM; } \
    { T _e = s->data[i]; (void)_e; DEC_ELEM; } \
    s->data[i] = val; \
}

AION_DEFINE_SLICE(AionSliceU8,  uint8_t, 0,                 (void)0,         (void)0)
AION_DEFINE_SLICE(AionSliceI64, int64_t, 0,                 (void)0,         (void)0)
AION_DEFINE_SLICE(AionSliceF32, float,   0.0f,              (void)0,         (void)0)
AION_DEFINE_SLICE(AionSliceStr, AionStr, aion_str_lit(""),  aion_str_inc(_e), aion_str_dec(_e))

static AionSliceU8 aion_str_to_bytes(AionStr s) {
    AionSliceU8 b = AionSliceU8_new(s.len);
    if (s.len > 0) memcpy(b->data, s.data, (size_t)s.len);
    return b;
}

static AionStr aion_bytes_to_str(AionSliceU8 b) {
    if (b == NULL || b->len <= 0) return aion_str_lit("");
    AionStr s = aion_str_alloc(b->len);
    if (b->len > 0) memcpy((char*)s.data, b->data, (size_t)b->len);
    ((char*)s.data)[b->len] = '\0';
    return s;
}

static AionSliceI64 aion_file_read_bytes(const char* path, int64_t off, int64_t count) {
    FILE* f = fopen(path, "rb");
    if (!f || fseek(f, (long)off, SEEK_SET) != 0) aion_fail("file_read_bytes: open/seek failed");
    AionSliceI64 s = AionSliceI64_new(count);
    uint8_t* raw = (uint8_t*)aion_scratch_alloc(count, 1, 0);
    if (fread(raw, 1, (size_t)count, f) != (size_t)count) aion_fail("file_read_bytes: short read");
    for (int64_t i = 0; i < count; i++) s->data[i] = (int64_t)raw[i];
    aion_scratch_free(raw, count, 1);
    fclose(f);
    return s;
}

// Deterministic lexicographically sorted maps (zero GC via Perceus RC).
static int aion_str_cmp(AionStr a, AionStr b) {
    int64_t m = a.len < b.len ? a.len : b.len;
    if (m > 0) {
        int c = memcmp(a.data, b.data, (size_t)m);
        if (c != 0) return c < 0 ? -1 : 1; // memcmp gives any number, by machine
    }
    return a.len < b.len ? -1 : (a.len > b.len ? 1 : 0);
}

#define AION_DEFINE_MAP(NAME, VT, ZERO_V, INC_V, DEC_V) \
    AION_DEFINE_MAP_X(NAME, VT, ZERO_V, INC_V, DEC_V, AION_DROP_NOW)

#define AION_INT_CMP(a, b) (((a) > (b)) - ((a) < (b)))
#define AION_DEFINE_MAP_X(NAME, VT, ZERO_V, INC_V, DEC_V, DROP) \
    AION_DEFINE_MAP_K(NAME, AionStr, AionSliceStr, aion_str_cmp, aion_str_inc(_k), aion_str_dec(_k), VT, ZERO_V, INC_V, DEC_V, DROP)

// Keys in ascending order by KCMP. KSLICE is the slice type of K.
#define AION_DEFINE_MAP_K(NAME, K, KSLICE, KCMP, INC_K, DEC_K, VT, ZERO_V, INC_V, DEC_V, DROP) \
typedef struct { K k; VT v; } NAME##Entry; \
typedef struct NAME##Body { int64_t len; int64_t cap; NAME##Entry* data; } NAME##Body; \
typedef struct NAME##Body* NAME; \
static NAME NAME##_new(void) { \
    NAME m = (NAME)aion_rc_alloc((int64_t)sizeof(NAME##Body)); \
    m->len = 0; m->cap = 8; \
    aion_mem_track_add((int64_t)((size_t)m->cap * sizeof(NAME##Entry))); \
    m->data = (NAME##Entry*)aion_xmalloc(aion_checked_mul_size(m->cap, sizeof(NAME##Entry), "map allocation size overflow")); \
    return m; \
} \
static inline void NAME##_inc(NAME m) { if (m != NULL) aion_rc_inc(m); } \
static inline void NAME##_destroy(void* _raw) { \
    NAME m = (NAME)_raw; \
    for (int64_t i = 0; i < m->len; i++) { \
        { K _k = m->data[i].k; (void)_k; DEC_K; } \
        { VT _v = m->data[i].v; (void)_v; DEC_V; } \
    } \
    aion_mem_track_sub((int64_t)((size_t)m->cap * sizeof(NAME##Entry))); \
    free(m->data); \
    aion_rc_free_header(m); \
} \
static inline void NAME##_dec(NAME m) { \
    if (m != NULL && aion_rc_dec_check(m)) DROP(m, NAME##_destroy); \
} \
static inline NAME NAME##_cow(NAME* mp) { \
    NAME m = *mp; \
    if (AION_UNLIKELY(m == NULL)) { \
        NAME r = NAME##_new(); \
        *mp = r; \
        return r; \
    } \
    if (aion_rc_is_unique(m)) return m; \
    NAME r = (NAME)aion_rc_alloc((int64_t)sizeof(NAME##Body)); \
    r->len = m->len; \
    r->cap = m->cap > 8 ? m->cap : 8; \
    aion_mem_track_add((int64_t)((size_t)r->cap * sizeof(NAME##Entry))); \
    r->data = (NAME##Entry*)aion_xmalloc(aion_checked_mul_size(r->cap, sizeof(NAME##Entry), "map allocation size overflow")); \
    for (int64_t i = 0; i < m->len; i++) { \
        { K _k = m->data[i].k; (void)_k; INC_K; } \
        { VT _v = m->data[i].v; (void)_v; INC_V; } \
        r->data[i] = m->data[i]; \
    } \
    NAME##_dec(m); \
    *mp = r; \
    return r; \
} \
static int64_t NAME##_find(NAME m, K k, int* found) { \
    if (m == NULL) { *found = 0; return 0; } \
    int64_t lo = 0, hi = m->len; \
    while (lo < hi) { \
        int64_t mid = lo + (hi - lo) / 2; \
        int c = KCMP(m->data[mid].k, k); \
        if (c == 0) { *found = 1; return mid; } \
        if (c < 0) lo = mid + 1; else hi = mid; \
    } \
    *found = 0; \
    return lo; \
} \
static int64_t NAME##_set(NAME m, K k, VT v) { \
    if (m == NULL) aion_fail(AION_MSG_MAP_SET_NIL_MAP); \
    int found = 0; \
    int64_t idx = NAME##_find(m, k, &found); \
    if (found) { \
        { VT _v = v; (void)_v; INC_V; } \
        { VT _v = m->data[idx].v; (void)_v; DEC_V; } \
        m->data[idx].v = v; \
        return m->len; \
    } \
    if (m->len >= m->cap) { \
        int64_t old_cap = m->cap; \
        if (old_cap > INT64_MAX / 2) aion_fail("map growth overflow"); \
        int64_t new_cap = old_cap > 0 ? old_cap * 2 : 8; \
        size_t new_bytes = aion_checked_mul_size(new_cap, sizeof(NAME##Entry), "map growth overflow"); \
        size_t old_bytes = (size_t)old_cap * sizeof(NAME##Entry); \
        aion_mem_track_add((int64_t)(new_bytes - old_bytes)); \
        m->data = (NAME##Entry*)aion_xrealloc(m->data, new_bytes); \
        m->cap = new_cap; \
    } \
    if (idx < m->len) memmove(&m->data[idx + 1], &m->data[idx], (size_t)(m->len - idx) * sizeof(NAME##Entry)); \
    { K _k = k; (void)_k; INC_K; } \
    { VT _v = v; (void)_v; INC_V; } \
    m->data[idx].k = k; \
    m->data[idx].v = v; \
    m->len++; \
    return m->len; \
} \
static int64_t NAME##_has(NAME m, K k) { \
    int found = 0; \
    NAME##_find(m, k, &found); \
    return found ? 1 : 0; \
} \
static VT NAME##_get(NAME m, K k) { \
    int found = 0; \
    int64_t idx = NAME##_find(m, k, &found); \
    if (!found) return (ZERO_V); \
    return m->data[idx].v; \
} \
static int64_t NAME##_del(NAME m, K k) { \
    if (m == NULL) return 0; \
    int found = 0; \
    int64_t idx = NAME##_find(m, k, &found); \
    if (!found) return 0; \
    { K _k = m->data[idx].k; (void)_k; DEC_K; } \
    { VT _v = m->data[idx].v; (void)_v; DEC_V; } \
    if (idx + 1 < m->len) memmove(&m->data[idx], &m->data[idx + 1], (size_t)(m->len - idx - 1) * sizeof(NAME##Entry)); \
    m->len--; \
    return 1; \
} \
static KSLICE NAME##_keys(NAME m) { \
    if (m == NULL) return KSLICE##_new(0); \
    KSLICE ks = KSLICE##_new(m->len); \
    for (int64_t i = 0; i < m->len; i++) { \
        { K _k = m->data[i].k; (void)_k; INC_K; } \
        ks->data[i] = m->data[i].k; \
    } \
    return ks; \
}

AION_DEFINE_MAP(AionMapStrI64, int64_t, 0,                (void)0,          (void)0)
AION_DEFINE_MAP(AionMapStrStr, AionStr, aion_str_lit(""), aion_str_inc(_v), aion_str_dec(_v))

// Weak references: the high half of a Ref object's size counts the AionWeak values that point to
// it, plus one while the object lives, so the header is freed once, by whoever leaves last.
typedef void* AionWeak;
#define AION_WEAK_ONE ((int64_t)1 << 32)
#ifdef AION_SINGLE_THREADED
#define AION_WEAK_ADD(h, n) ((h)->size += (n))
#define AION_WEAK_LOAD(p) (*(p))
#else
#define AION_WEAK_LOAD(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define AION_WEAK_ADD(h, n) __atomic_add_fetch(&(h)->size, (n), __ATOMIC_ACQ_REL)
#endif
static inline void aion_weak_inc(AionWeak w) {
    if (w == NULL) return;
    AionRcHeader* h = ((AionRcHeader*)w) - 1;
    if (AION_UNLIKELY(AION_WEAK_LOAD(&h->size) > INT64_MAX - 2 * AION_WEAK_ONE)) aion_fail("too many weak references to one object");
    AION_WEAK_ADD(h, AION_WEAK_ONE);
}
static inline void aion_weak_dec(AionWeak w) {
    if (w == NULL) return;
    AionRcHeader* h = ((AionRcHeader*)w) - 1;
    if (AION_WEAK_ADD(h, -AION_WEAK_ONE) < AION_WEAK_ONE) aion_rc_free_header(w);
}
static AionWeak aion_weak_new(void* p) {
    if (p == NULL) return NULL;
    AionRcHeader* h = ((AionRcHeader*)p) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->size < AION_WEAK_ONE) h->size += AION_WEAK_ONE;
#else
    int64_t cur = __atomic_load_n(&h->size, __ATOMIC_ACQUIRE);
    while (cur < AION_WEAK_ONE &&
           !__atomic_compare_exchange_n(&h->size, &cur, cur + AION_WEAK_ONE, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
#endif
    aion_weak_inc(p);
    return p;
}
// Returns the object with one more reference to it, or NULL once its last reference is gone.
static void* aion_weak_get(AionWeak w) {
    if (w == NULL) return NULL;
    AionRcHeader* h = ((AionRcHeader*)w) - 1;
#ifdef AION_SINGLE_THREADED
    if (h->rc == 0) return NULL;
    h->rc++;
#else
    int64_t cur = __atomic_load_n(&h->rc, __ATOMIC_ACQUIRE);
    do {
        if (cur == 0) return NULL;
    } while (!__atomic_compare_exchange_n(&h->rc, &cur, cur + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
#endif
    AION_STAT_INC(aion_stat_rc_incs);
    return w;
}
// Frees the memory of a Ref object whose fields are dropped, unless a weak reference is left.
static inline void aion_ref_free_header(void* p) {
    AionRcHeader* h = ((AionRcHeader*)p) - 1;
    if (AION_UNLIKELY(AION_WEAK_LOAD(&h->size) >= AION_WEAK_ONE)) aion_weak_dec(p);
    else aion_rc_free_header(p);
}

// Identity map: Ref keys -> i64 by object identity (SPEC.md §2.2). Each key holds one RC
// reference; entries stay in insertion order so drops never depend on addresses.
typedef struct { void* k; void (*dec)(void*); int64_t v; } AionIdMapEntry;
typedef struct AionIdMapBody { int64_t len; int64_t cap; AionIdMapEntry* data; int64_t icap; int64_t* idx; } AionIdMapBody;
typedef struct AionIdMapBody* AionIdMap;
typedef struct { int64_t r0; int r1; } AionIdMap_GetRes;
static AionIdMap AionIdMap_new(void) {
    AionIdMap m = (AionIdMap)aion_rc_alloc((int64_t)sizeof(AionIdMapBody));
    m->len = 0; m->cap = 0; m->data = NULL; m->icap = 0; m->idx = NULL;
    return m;
}
static inline void AionIdMap_inc(AionIdMap m) { if (m != NULL) aion_rc_inc(m); }
static inline void AionIdMap_dec(AionIdMap m) {
    if (m != NULL && aion_rc_dec_check(m)) {
        for (int64_t i = 0; i < m->len; i++) m->data[i].dec(m->data[i].k);
        aion_mem_track_sub((int64_t)((size_t)m->cap * sizeof(AionIdMapEntry) + (size_t)m->icap * sizeof(int64_t)));
        free(m->data);
        free(m->idx);
        aion_rc_free_header(m);
    }
}
static inline uint64_t aion_idmap_hash(void* k) {
    uint64_t h = (uint64_t)(uintptr_t)k;
    h ^= h >> 33; h *= 0xff51afd7ed558ccdULL; h ^= h >> 33;
    return h;
}
// Slot in m->idx holding k, or the empty slot where k belongs (idx stores entry index + 1).
static int64_t aion_idmap_slot(AionIdMap m, void* k) {
    uint64_t mask = (uint64_t)m->icap - 1;
    uint64_t s = aion_idmap_hash(k) & mask;
    while (m->idx[s] != 0 && m->data[m->idx[s] - 1].k != k) s = (s + 1) & mask;
    return (int64_t)s;
}
static void aion_idmap_reindex(AionIdMap m, int64_t icap) {
    size_t bytes = aion_checked_mul_size(icap, sizeof(int64_t), "idmap growth overflow");
    aion_mem_track_add((int64_t)bytes - (int64_t)((size_t)m->icap * sizeof(int64_t)));
    free(m->idx);
    m->idx = (int64_t*)aion_xmalloc(bytes);
    memset(m->idx, 0, bytes);
    m->icap = icap;
    for (int64_t i = 0; i < m->len; i++) m->idx[aion_idmap_slot(m, m->data[i].k)] = i + 1;
}
static inline AionIdMap AionIdMap_cow(AionIdMap* mp) {
    AionIdMap m = *mp;
    if (AION_UNLIKELY(m == NULL)) { *mp = AionIdMap_new(); return *mp; }
    if (aion_rc_is_unique(m)) return m;
    AionIdMap r = AionIdMap_new();
    if (m->len > 0) {
        size_t bytes = aion_checked_mul_size(m->len, sizeof(AionIdMapEntry), "idmap allocation size overflow");
        aion_mem_track_add((int64_t)bytes);
        r->data = (AionIdMapEntry*)aion_xmalloc(bytes);
        r->cap = m->len;
        for (int64_t i = 0; i < m->len; i++) { aion_rc_inc(m->data[i].k); r->data[i] = m->data[i]; }
        r->len = m->len;
        aion_idmap_reindex(r, m->icap);
    }
    AionIdMap_dec(m);
    *mp = r;
    return r;
}
static int64_t AionIdMap_put(AionIdMap m, void* k, void (*dec)(void*), int64_t v) {
    if (m == NULL) aion_fail(AION_MSG_IDMAP_NIL_MAP);
    if (k == NULL) aion_fail(AION_MSG_IDMAP_NIL_KEY);
    if (m->icap > 0) {
        int64_t s = aion_idmap_slot(m, k);
        if (m->idx[s] != 0) { m->data[m->idx[s] - 1].v = v; return m->len; }
    }
    if (m->len >= m->cap) {
        int64_t old_cap = m->cap;
        if (old_cap > INT64_MAX / 4) aion_fail("idmap growth overflow");
        int64_t new_cap = old_cap > 0 ? old_cap * 2 : 8;
        size_t new_bytes = aion_checked_mul_size(new_cap, sizeof(AionIdMapEntry), "idmap growth overflow");
        aion_mem_track_add((int64_t)(new_bytes - (size_t)old_cap * sizeof(AionIdMapEntry)));
        m->data = (AionIdMapEntry*)aion_xrealloc(m->data, new_bytes);
        m->cap = new_cap;
    }
    if ((m->len + 1) * 2 > m->icap) aion_idmap_reindex(m, m->icap > 0 ? m->icap * 2 : 16);
    aion_rc_inc(k);
    m->data[m->len].k = k; m->data[m->len].dec = dec; m->data[m->len].v = v;
    m->len++;
    m->idx[aion_idmap_slot(m, k)] = m->len;
    return m->len;
}
static AionIdMap_GetRes AionIdMap_get(AionIdMap m, void* k) {
    AionIdMap_GetRes r = {0, 0};
    if (m == NULL || k == NULL || m->icap == 0) return r;
    int64_t s = aion_idmap_slot(m, k);
    if (m->idx[s] != 0) { r.r0 = m->data[m->idx[s] - 1].v; r.r1 = 1; }
    return r;
}
static inline int64_t AionIdMap_len(AionIdMap m) { return m == NULL ? 0 : m->len; }

// Self-contained FIPS 180-4 SHA-256 (zero external deps, RC-owned 64-char hex AionStr).
static uint32_t aion_rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static AionStr aion_sha256_hex(AionStr s) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t H[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint64_t len = (uint64_t)(s.len > 0 ? s.len : 0);
    uint64_t padded = ((len + 9 + 63) / 64) * 64;
    aion_mem_track_add((int64_t)padded);
    uint8_t* msg = (uint8_t*)aion_xmalloc((size_t)padded);
    memset(msg, 0, (size_t)padded);
    if (len > 0) memcpy(msg, s.data, (size_t)len);
    msg[len] = 0x80u;
    uint64_t bitlen = len * 8u;
    for (int i = 0; i < 8; i++) msg[padded - 1 - i] = (uint8_t)((bitlen >> (8 * i)) & 0xFFu);
    for (uint64_t off = 0; off < padded; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            const uint8_t* p = msg + off + 4 * i;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = aion_rotr32(w[i-15], 7) ^ aion_rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = aion_rotr32(w[i-2], 17) ^ aion_rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=H[0], b=H[1], c=H[2], d=H[3], e=H[4], f=H[5], g=H[6], h=H[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = aion_rotr32(e, 6) ^ aion_rotr32(e, 11) ^ aion_rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = aion_rotr32(a, 2) ^ aion_rotr32(a, 13) ^ aion_rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
    }
    aion_mem_track_sub((int64_t)padded);
    free(msg);
    static const char hex[] = "0123456789abcdef";
    AionStr out = aion_str_alloc(64);
    char* o = (char*)out.data;
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            o[i * 8 + j] = hex[(H[i] >> (28 - 4 * j)) & 0xFu];
        }
    }
    return out;
}

// Text file helpers for append-only tx logs & persistence (zero GC, 0 leaks).
static int64_t aion_file_exists(AionStr path) {
    FILE* f = fopen(path.data, "rb");
    if (!f) return 0;
    fclose(f);
    return 1;
}

static AionStr aion_file_read_text(AionStr path) {
    FILE* f = fopen(path.data, "rb");
    if (!f) return aion_str_lit("");
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); return aion_str_lit(""); }
    fseek(f, 0, SEEK_SET);
    AionStr out = aion_str_alloc((int64_t)sz);
    size_t got = fread((char*)out.data, 1, (size_t)sz, f);
    ((char*)out.data)[got] = '\0';
    out.len = (int64_t)got;
    fclose(f);
    return out;
}

static int64_t aion_file_append_line(AionStr path, AionStr line) {
    FILE* f = fopen(path.data, "ab");
    if (!f) aion_fail("file_append_line: open failed");
    if (line.len > 0) fwrite(line.data, 1, (size_t)line.len, f);
    fputc('\n', f);
    fclose(f);
    return 0;
}

#include <dirent.h>
static AionSliceStr aion_dir_list(AionStr path) {
    AionSliceStr out = AionSliceStr_new(0);
    DIR* d = opendir(path.data);
    if (!d) return out;
    struct dirent* ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        int64_t n = (int64_t)strlen(ent->d_name);
        AionStr s = aion_str_alloc(n);
        memcpy((char*)s.data, ent->d_name, (size_t)n);
        AionSliceStr_push(out, s);
        aion_str_dec(s);
    }
    closedir(d);
    for (int64_t i = 0; i < out->len; i++) {
        for (int64_t j = i + 1; j < out->len; j++) {
            if (aion_str_cmp(out->data[j], out->data[i]) < 0) {
                AionStr tmp = out->data[i];
                out->data[i] = out->data[j];
                out->data[j] = tmp;
            }
        }
    }
    return out;
}

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t aion_sig_shutdown_flag = 0;
static void aion_sig_shutdown_handler(int sig) {
    (void)sig;
    aion_sig_shutdown_flag = 1;
}
static int64_t aion_sig_trap_shutdown(void) {
#ifdef AION_SANDBOX_MODE
    aion_fail("sandbox violation: signal trapping denied");
#endif
    aion_sig_shutdown_flag = 0;
    signal(SIGINT, aion_sig_shutdown_handler);
    signal(SIGTERM, aion_sig_shutdown_handler);
    return 0;
}
static int64_t aion_sig_shutdown_requested(void) {
    return aion_sig_shutdown_flag ? 1LL : 0LL;
}

static AionStr aion_env_get(AionStr key) {
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_ALLOW_ENV)
    (void)key;
    aion_fail("sandbox violation: env capability denied");
#endif
    if (!key.data || key.len <= 0) return aion_str_lit("");
    const char* v = getenv(key.data);
    if (!v) return aion_str_lit("");
    int64_t n = (int64_t)strlen(v);
    AionStr out = aion_str_alloc(n);
    if (n > 0) memcpy((char*)out.data, v, (size_t)n);
    return out;
}

static int aion_env_has(AionStr key) {
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_ALLOW_ENV)
    (void)key;
    aion_fail("sandbox violation: env capability denied");
#endif
    if (!key.data || key.len <= 0) return 0;
    return getenv(key.data) != NULL ? 1 : 0;
}

static int64_t aion_file_rename(AionStr oldp, AionStr newp) {
    if (!oldp.data || !newp.data) return -1;
    return rename(oldp.data, newp.data) == 0 ? 0LL : -1LL;
}

static int64_t aion_file_remove(AionStr p) {
    if (!p.data) return -1;
    return remove(p.data) == 0 ? 0LL : -1LL;
}

static int64_t aion_dir_mkdir_all(AionStr p) {
    if (!p.data || p.len <= 0) return -1;
    char* tmp = (char*)aion_scratch_alloc(p.len + 1, 1, 0);
    memcpy(tmp, p.data, (size_t)p.len);
    tmp[p.len] = '\0';
    for (int64_t i = 1; i < p.len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    int rc = mkdir(tmp, 0755);
    struct stat st;
    int ok = (rc == 0 || (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)));
    aion_scratch_free(tmp, p.len + 1, 1);
    return ok ? 0LL : -1LL;
}

static int64_t aion_file_open(AionStr path, int64_t mode) {
    int flags = O_RDONLY;
    if (mode == 1) flags = O_RDWR | O_CREAT;
    else if (mode == 2) flags = O_RDWR | O_CREAT | O_TRUNC;
    int fd = open(path.data, flags, 0644);
    return (int64_t)fd;
}

static AionSliceU8 aion_file_pread(int64_t fd, int64_t off, int64_t n) {
    if (fd < 0 || n <= 0) return AionSliceU8_new(0);
    AionSliceU8 out = AionSliceU8_new(n);
    ssize_t got = pread((int)fd, out->data, (size_t)n, (off_t)off);
    if (got < 0) got = 0;
    out->len = (int64_t)got;
    return out;
}

static int64_t aion_file_pwrite(int64_t fd, int64_t off, AionSliceU8 data) {
    if (fd < 0 || data == NULL || data->len <= 0) return 0;
    ssize_t w = pwrite((int)fd, data->data, (size_t)data->len, (off_t)off);
    return (int64_t)w;
}

static int64_t aion_file_fsync(int64_t fd) {
    if (fd < 0) return -1;
    return (int64_t)fsync((int)fd);
}

static int64_t aion_file_size(int64_t fd) {
    if (fd < 0) return -1;
    struct stat st;
    if (fstat((int)fd, &st) != 0) return -1;
    return (int64_t)st.st_size;
}

static int64_t aion_file_close(int64_t fd) {
    if (fd >= 0) close((int)fd);
    return 0;
}

// IEEE-754 f64 runtime helpers (M48).
static int64_t aion_f32_to_bits(float x) {
    uint32_t b = 0;
    memcpy(&b, &x, sizeof(float));
    return (int64_t)b;
}

static float aion_f32_from_bits(int64_t b) {
    uint32_t u = (uint32_t)b;
    float x = 0.0f;
    memcpy(&x, &u, sizeof(float));
    return x;
}

static int64_t aion_f64_to_bits(double x) {
    int64_t b = 0;
    memcpy(&b, &x, sizeof(double));
    return b;
}

static double aion_f64_from_bits(int64_t b) {
    double x = 0.0;
    memcpy(&x, &b, sizeof(double));
    return x;
}

static int aion_f64_is_nan(double x) { return isnan(x) ? 1 : 0; }
static int aion_f64_is_inf(double x) { return isinf(x) ? 1 : 0; }
static double aion_f64_nan(void) { return NAN; }
static double aion_f64_inf(int64_t sign) { return sign < 0 ? -INFINITY : INFINITY; }

static AionStr aion_f64_to_str(double x) {
    char buf[64];
    if (isnan(x)) {
        snprintf(buf, sizeof(buf), "NaN");
    } else if (isinf(x)) {
        snprintf(buf, sizeof(buf), "%s", signbit(x) ? "-Inf" : "+Inf");
    } else {
        snprintf(buf, sizeof(buf), "%.15g", x);
        if (strtod(buf, NULL) != x) {
            snprintf(buf, sizeof(buf), "%.16g", x);
            if (strtod(buf, NULL) != x) {
                snprintf(buf, sizeof(buf), "%.17g", x);
            }
        }
    }
    int64_t n = (int64_t)strlen(buf);
    AionStr out = aion_str_alloc(n);
    if (n > 0) memcpy((char*)out.data, buf, (size_t)n);
    return out;
}

static double aion_str_to_f64(AionStr s) {
    if (!s.data || s.len <= 0) return 0.0;
    return strtod(s.data, NULL);
}

#ifndef AION_SIM_MODE
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include <pthread.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#ifdef __APPLE__
#include <libproc.h>
#endif

/* IPv4 in host byte order: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
   192.168/16, 224/4 multicast and 240/4 reserved (incl. 255.255.255.255). */
static inline int aion_net_ip4_internal(uint32_t a) {
    uint32_t o = a >> 24;
    return o == 0U || o == 10U || o == 127U || o >= 224U ||
           (a & 0xFFC00000U) == 0x64400000U ||
           (a & 0xFFFF0000U) == 0xA9FE0000U ||
           (a & 0xFFF00000U) == 0xAC100000U ||
           (a & 0xFFFF0000U) == 0xC0A80000U;
}

/* IPv6: fc00::/7, fe80::/10, fec0::/10, ff00::/8, and IPv4 embedded in
   ::/96 (covers :: and ::1), ::ffff:0:0/96 or 64:ff9b::/96 is judged as IPv4. */
static inline int aion_net_ip6_internal(const unsigned char* b) {
    static const unsigned char nat64[12] = {0x00, 0x64, 0xFF, 0x9B};
    static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    static const unsigned char zero[12] = {0};
    if ((b[0] & 0xFEU) == 0xFCU || b[0] == 0xFFU) return 1;
    if (b[0] == 0xFEU && (b[1] & 0x80U) == 0x80U) return 1;
    if (memcmp(b, zero, 12) == 0 || memcmp(b, mapped, 12) == 0 || memcmp(b, nat64, 12) == 0) {
        return aion_net_ip4_internal(((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) | ((uint32_t)b[14] << 8) | (uint32_t)b[15]);
    }
    return 0;
}


// Close-on-exec from creation: atomic on Linux; elsewhere set at once, and an Exec child
// also closes every descriptor above stderr (aion_exec_child_close_fds), closing the gap.
static int aion_socket_cloexec(int domain, int type) {
#ifdef __linux__
    return socket(domain, type | SOCK_CLOEXEC, 0);
#else
    int fd = socket(domain, type, 0);
    if (fd >= 0) fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
#endif
}

static int aion_accept_cloexec(int fd) {
#ifdef __linux__
    return accept4(fd, NULL, NULL, SOCK_CLOEXEC);
#else
    int cfd = accept(fd, NULL, NULL);
    if (cfd >= 0) fcntl(cfd, F_SETFD, FD_CLOEXEC);
    return cfd;
#endif
}

static int aion_pipe_cloexec(int fds[2]) {
#ifdef __linux__
    return pipe2(fds, O_CLOEXEC);
#else
    if (pipe(fds) != 0) return -1;
    fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    return 0;
#endif
}

#ifdef __APPLE__
static struct proc_fdinfo aion_exec_child_fds[4096];
#endif
// In a forked child before exec: close every fd >= 3 but keep (async-signal-safe calls only).
static void aion_exec_child_close_fds(int keep) {
#if defined(__linux__) && defined(SYS_close_range)
    int ok = 1;
    if (keep > 3 && syscall(SYS_close_range, 3U, (unsigned)(keep - 1), 0U) != 0) ok = 0;
    if (ok && syscall(SYS_close_range, (unsigned)(keep < 3 ? 3 : keep + 1), ~0U, 0U) == 0) return;
#elif defined(__APPLE__)
    int nb = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, aion_exec_child_fds, (int)sizeof(aion_exec_child_fds));
    if (nb > 0 && (size_t)nb < sizeof(aion_exec_child_fds)) {
        for (int i = 0; i < nb / (int)sizeof(struct proc_fdinfo); i++) {
            int fd = aion_exec_child_fds[i].proc_fd;
            if (fd > 2 && fd != keep) close(fd);
        }
        return;
    }
#endif
    struct rlimit rl;
    long maxfd = 65536;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) maxfd = (long)rl.rlim_cur;
    for (long fd = 3; fd < maxfd; fd++) {
        if (fd != keep) close((int)fd);
    }
}

// Writes to a socket; a peer that hung up yields -1 (EPIPE), never a SIGPIPE that kills the process.
static ssize_t aion_sock_write(int fd, const void* buf, size_t len) {
#if defined(MSG_NOSIGNAL)
    ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
#else
#if defined(SO_NOSIGPIPE)
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    ssize_t n = send(fd, buf, len, 0);
#endif
    if (n < 0 && errno == ENOTSOCK) n = write(fd, buf, len);
    return n;
}

static int64_t aion_flush_stdout(void) {
    fflush(stdout);
    return 0;
}

typedef struct {
    int os_fd;
    uint32_t gen;
    int32_t in_use;
    int32_t closing; // closed by the program; the OS fd stays open until refs drops to 0
    uint32_t refs;   // calls currently using os_fd
} AionNetFdSlot;

#define AION_MAX_NET_FDS 1024
// One read buffer is at most 1 GiB (it is allocated up front), so max_bytes + 1 cannot overflow.
#define AION_NET_READ_MAX (1LL << 30)
static AionNetFdSlot aion_net_fd_tab[AION_MAX_NET_FDS];
static pthread_mutex_t aion_net_fd_mu = PTHREAD_MUTEX_INITIALIZER;

static int64_t aion_net_fd_alloc(int os_fd) {
    if (os_fd < 0) return -1;
    fcntl(os_fd, F_SETFD, FD_CLOEXEC);
    pthread_mutex_lock(&aion_net_fd_mu);
    for (int i = 0; i < AION_MAX_NET_FDS; i++) {
        if (!aion_net_fd_tab[i].in_use) {
            uint32_t g = (aion_net_fd_tab[i].gen + 1U) & 0x7FFFFFFFU;
            if (g == 0U) g = 1U;
            aion_net_fd_tab[i].gen = g;
            aion_net_fd_tab[i].os_fd = os_fd;
            aion_net_fd_tab[i].in_use = 1;
            aion_net_fd_tab[i].closing = 0;
            aion_net_fd_tab[i].refs = 0;
            pthread_mutex_unlock(&aion_net_fd_mu);
            return ((int64_t)g << 20) | (int64_t)(i + 1);
        }
    }
    pthread_mutex_unlock(&aion_net_fd_mu);
    close(os_fd);
    return -1;
}

// Locks the table and returns the live slot named by handle, or traps.
static AionNetFdSlot* aion_net_fd_slot_locked(int64_t handle) {
    int64_t slot_num = (handle & 0xFFFFFLL) - 1;
    uint32_t gen = (uint32_t)((uint64_t)handle >> 20);
    if (handle <= 0 || slot_num < 0 || slot_num >= AION_MAX_NET_FDS || gen == 0U) {
        aion_fail("capability violation: invalid or closed network socket handle");
    }
    pthread_mutex_lock(&aion_net_fd_mu);
    AionNetFdSlot* s = &aion_net_fd_tab[slot_num];
    if (!s->in_use || s->closing || s->gen != gen) {
        pthread_mutex_unlock(&aion_net_fd_mu);
        aion_fail("capability violation: invalid or closed network socket handle");
    }
    return s;
}

// Pins the handle's OS fd for one call; every aion_net_fd_get needs one aion_net_fd_put.
static int aion_net_fd_get(int64_t handle, AionNetFdSlot** slot_out) {
    AionNetFdSlot* s = aion_net_fd_slot_locked(handle);
    s->refs++;
    int os_fd = s->os_fd;
    pthread_mutex_unlock(&aion_net_fd_mu);
    *slot_out = s;
    return os_fd;
}

static void aion_net_fd_put(AionNetFdSlot* s) {
    pthread_mutex_lock(&aion_net_fd_mu);
    int os_fd = -1;
    if (s->refs > 0 && --s->refs == 0 && s->closing) {
        os_fd = s->os_fd;
        s->os_fd = -1;
        s->closing = 0;
        s->in_use = 0;
    }
    pthread_mutex_unlock(&aion_net_fd_mu);
    if (os_fd >= 0) close(os_fd);
}

// Waits up to timeout_ms (< 0: no limit) for input on a pinned fd. It polls in short steps
// because shutdown() does not wake a poll/accept on every socket kind on every OS.
static int aion_net_poll_in(AionNetFdSlot* s, int os_fd, int64_t timeout_ms) {
    int64_t waited = 0;
    for (;;) {
        if (__atomic_load_n(&s->closing, __ATOMIC_ACQUIRE)) return 0;
        int64_t step = 100;
        if (timeout_ms >= 0 && timeout_ms - waited < step) step = timeout_ms - waited;
        struct pollfd pfd;
        pfd.fd = os_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int r = poll(&pfd, 1, (int)step);
        if (r > 0) return __atomic_load_n(&s->closing, __ATOMIC_ACQUIRE) ? 0 : 1;
        if (r < 0 && errno != EINTR) return -1;
        waited += step;
        if (timeout_ms >= 0 && waited >= timeout_ms) return 0;
    }
}

// Closing a handle in use wakes the users (shutdown) and leaves the close to the last one,
// so the OS fd number cannot be reused while a call still holds it.
static int64_t aion_net_fd_close(int64_t handle) {
    AionNetFdSlot* s = aion_net_fd_slot_locked(handle);
    int os_fd = s->os_fd;
    if (s->refs > 0) {
        s->closing = 1;
        shutdown(os_fd, SHUT_RDWR);
        pthread_mutex_unlock(&aion_net_fd_mu);
        return 0;
    }
    s->in_use = 0;
    s->os_fd = -1;
    pthread_mutex_unlock(&aion_net_fd_mu);
    close(os_fd);
    return 0;
}

#ifdef AION_SANDBOX_NET_ALLOW
static int aion_net_allow_has(const char* target, size_t n) {
    const char* p = AION_SANDBOX_NET_ALLOW;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == n && memcmp(p, target, len) == 0) return 1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}
#endif

static void aion_sandbox_check_net_dest(AionStr host, int64_t port) {
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_ALLOW_NET)
    (void)host; (void)port;
    aion_fail("sandbox violation: net capability denied");
#endif
#ifdef AION_SANDBOX_NET_ALLOW
    if (!host.data || host.len <= 0 || port < 1 || port > 65535) {
        aion_fail("sandbox violation: net destination denied");
    }
    if (memchr(host.data, '\0', (size_t)host.len) != NULL) {
        aion_fail("sandbox violation: NUL byte in net host");
    }
    char target[512];
    int n;
    if (memchr(host.data, ':', (size_t)host.len) != NULL && host.data[0] != '[') {
        // IPv6 entries are written [addr]:port in the allowlist.
        n = snprintf(target, sizeof(target), "[%.*s]:%lld", (int)host.len, host.data, (long long)port);
    } else {
        n = snprintf(target, sizeof(target), "%.*s:%lld", (int)host.len, host.data, (long long)port);
    }
    if (n <= 0 || (size_t)n >= sizeof(target)) {
        aion_fail("sandbox violation: net destination denied");
    }
    if (!aion_net_allow_has(target, (size_t)n)) aion_fail("sandbox violation: net destination denied");
#else
    (void)host; (void)port;
#endif
}

static void aion_sandbox_check_net_host(AionStr host) {
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_ALLOW_NET)
    (void)host;
    aion_fail("sandbox violation: net capability denied");
#endif
#ifdef AION_SANDBOX_NET_ALLOW
    if (!host.data || host.len <= 0) {
        aion_fail("sandbox violation: net host lookup denied");
    }
    if (memchr(host.data, '\0', (size_t)host.len) != NULL) {
        aion_fail("sandbox violation: NUL byte in net host");
    }
    const char* allow = AION_SANDBOX_NET_ALLOW;
    int matched = 0;
    const char* p = allow;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t elen = comma ? (size_t)(comma - p) : strlen(p);
        const char* colon = NULL;
        for (size_t i = elen; i > 0; i--) {
            if (p[i - 1] == ':') { colon = p + (i - 1); break; }
        }
        const char* hstart = p;
        size_t hlen = colon ? (size_t)(colon - p) : elen;
        if (hlen >= 2 && hstart[0] == '[' && hstart[hlen - 1] == ']') {
            hstart++;
            hlen -= 2;
        }
        if (hlen == (size_t)host.len && memcmp(hstart, host.data, hlen) == 0) {
            matched = 1;
            break;
        }
        if (!comma) break;
        p = comma + 1;
    }
    if (!matched) aion_fail("sandbox violation: net host lookup denied");
#else
    (void)host;
#endif
}

// An internal address is used only if "<ip>:<port>" (or "localhost:<port>" for loopback)
// is itself allowlisted, so an allowed name cannot be pointed at internal services.
static int aion_net_ip4_permitted(struct in_addr a, int64_t port) {
#ifdef AION_SANDBOX_NET_ALLOW
    uint32_t h = ntohl(a.s_addr);
    if (!aion_net_ip4_internal(h)) return 1;
    char ip[INET_ADDRSTRLEN];
    char t[64];
    if (inet_ntop(AF_INET, &a, ip, sizeof(ip)) == NULL) return 0;
    int n = snprintf(t, sizeof(t), "%s:%lld", ip, (long long)port);
    if (n > 0 && (size_t)n < sizeof(t) && aion_net_allow_has(t, (size_t)n)) return 1;
    if ((h >> 24) == 127U) {
        n = snprintf(t, sizeof(t), "localhost:%lld", (long long)port);
        if (n > 0 && (size_t)n < sizeof(t) && aion_net_allow_has(t, (size_t)n)) return 1;
    }
    return 0;
#else
    (void)a; (void)port;
    return 1;
#endif
}

// Thread-safe IPv4 resolution (getaddrinfo) of an already allowlisted host; the
// address that passes the check is the one connected to, so nothing is re-resolved.
static int aion_net_resolve4(AionStr host, int64_t port, struct sockaddr_in* out) {
    char name[256];
    if (!host.data || host.len <= 0 || (size_t)host.len >= sizeof(name) || port < 1 || port > 65535) return -1;
    if (memchr(host.data, '\0', (size_t)host.len) != NULL) return -1;
    memcpy(name, host.data, (size_t)host.len);
    name[host.len] = '\0';
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    struct in_addr cand[16];
    int nc = 0;
    if (strcmp(name, "localhost") == 0) {
        cand[nc++].s_addr = htonl(INADDR_LOOPBACK);
    } else {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(name, NULL, &hints, &res) != 0 || res == NULL) return -1;
        for (struct addrinfo* p = res; p != NULL && nc < 16; p = p->ai_next) {
            if (p->ai_family == AF_INET) cand[nc++] = ((struct sockaddr_in*)p->ai_addr)->sin_addr;
        }
        freeaddrinfo(res);
    }
    for (int i = 0; i < nc; i++) {
        if (aion_net_ip4_permitted(cand[i], port)) {
            out->sin_addr = cand[i];
            return 0;
        }
    }
    if (nc > 0) aion_fail("sandbox violation: net host resolves to an internal (loopback/private/link-local) address that is not allowlisted");
    return -1;
}

static int64_t aion_tcp_listen_opt(int64_t port, int shared) {
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_NET_LISTEN)
    (void)port; (void)shared;
    aion_fail("sandbox violation: net listen denied");
#endif
    if (port < 0 || port > 65535) return -1; // htons would wrap it onto another port
    int fd = aion_socket_cloexec(AF_INET, SOCK_STREAM);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (shared && setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes)) != 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 64) < 0) {
        close(fd);
        return -1;
    }
    return aion_net_fd_alloc(fd);
}

static int64_t aion_tcp_listen(int64_t port) { return aion_tcp_listen_opt(port, 0); }
// Each program that shares the port must ask for it; the system refuses other users.
static int64_t aion_tcp_listen_shared(int64_t port) { return aion_tcp_listen_opt(port, 1); }

static int64_t aion_tcp_port(int64_t fd) {
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    int rc = getsockname(os_fd, (struct sockaddr*)&addr, &alen);
    aion_net_fd_put(slot);
    if (rc < 0) return -1;
    return (int64_t)ntohs(addr.sin_port);
}

static int64_t aion_tcp_accept(int64_t fd) {
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    int cfd = aion_net_poll_in(slot, os_fd, -1) > 0 ? aion_accept_cloexec(os_fd) : -1;
    aion_net_fd_put(slot);
    return aion_net_fd_alloc(cfd);
}

static int64_t aion_tcp_accept_timeout(int64_t fd, int64_t ms) {
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    int cfd = aion_net_poll_in(slot, os_fd, ms < 0 ? 0 : ms) > 0 ? aion_accept_cloexec(os_fd) : -1;
    aion_net_fd_put(slot);
    return aion_net_fd_alloc(cfd);
}

static int64_t aion_tcp_connect(AionStr host, int64_t port) {
    aion_sandbox_check_net_dest(host, port);
    if (!host.data || host.len <= 0 || port < 1 || port > 65535) return -1;
    int fd = aion_socket_cloexec(AF_INET, SOCK_STREAM);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    if (aion_net_resolve4(host, port, &addr) != 0) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return aion_net_fd_alloc(fd);
}

static int64_t aion_tcp_set_timeout(int64_t fd, int64_t ms) {
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    struct timeval tv;
    tv.tv_sec = (time_t)(ms / 1000LL);
    tv.tv_usec = (suseconds_t)((ms % 1000LL) * 1000LL);
    setsockopt(os_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(os_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    aion_net_fd_put(slot);
    return 0;
}

// Reads a complete HTTP/1.1 request (headers + Content-Length body) or raw TCP frame up to max_bytes.
static AionStr aion_tcp_read(int64_t fd, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 65536;
    if (max_bytes > AION_NET_READ_MAX) max_bytes = AION_NET_READ_MAX;
    aion_mem_track_add(max_bytes + 1);
    char* buf = (char*)aion_xmalloc((size_t)max_bytes + 1);
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    int64_t total = 0;
    int64_t want_total = -1;
    int is_http = -1;
    while (total < max_bytes) {
        ssize_t n = read(os_fd, buf + total, (size_t)(max_bytes - total));
        if (n <= 0) break;
        total += (int64_t)n;
        buf[total] = '\0';
        if (is_http < 0) {
            if ((total >= 4 && (memcmp(buf, "GET ", 4) == 0 || memcmp(buf, "PUT ", 4) == 0)) ||
                (total >= 5 && (memcmp(buf, "POST ", 5) == 0 || memcmp(buf, "HEAD ", 5) == 0 || memcmp(buf, "HTTP/", 5) == 0)) ||
                (total >= 7 && memcmp(buf, "DELETE ", 7) == 0)) {
                is_http = 1;
            } else {
                is_http = 0;
            }
        }
        if (is_http == 0) break;
        if (want_total < 0) {
            char* sep = strstr(buf, "\r\n\r\n");
            if (sep != NULL) {
                int64_t hdr_end = (int64_t)(sep - buf) + 4;
                int64_t cl = 0;
                for (char* p = buf; p < sep; ) {
                    char* nl = strstr(p, "\r\n");
                    if (!nl) nl = sep;
                    if (nl - p > 15 &&
                        (p[0]=='C'||p[0]=='c') && (p[1]=='o'||p[1]=='O') &&
                        (p[7]=='-') && (p[8]=='L'||p[8]=='l')) {
                        char* colon = strchr(p, ':');
                        if (colon && colon < nl) cl = (int64_t)strtoll(colon + 1, NULL, 10);
                    }
                    p = (nl == sep) ? sep : nl + 2;
                }
                want_total = hdr_end + cl;
            }
        }
        if (want_total >= 0 && total >= want_total) break;
    }
    aion_net_fd_put(slot);
    AionStr out = aion_str_alloc(total);
    if (total > 0) memcpy((char*)out.data, buf, (size_t)total);
    free(buf);
    aion_mem_track_sub(max_bytes + 1);
    return out;
}

static int64_t aion_tcp_write(int64_t fd, AionStr data) {
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    int64_t sent = 0;
    while (sent < data.len) {
        ssize_t n = aion_sock_write(os_fd, data.data + sent, (size_t)(data.len - sent));
        if (n <= 0) break;
        sent += (int64_t)n;
    }
    aion_net_fd_put(slot);
    return sent > 0 || data.len == 0 ? sent : -1;
}

static int64_t aion_tcp_close(int64_t fd) {
    return aion_net_fd_close(fd);
}

static AionSliceU8 aion_tcp_read_bytes(int64_t fd, int64_t max_bytes) {
    if (max_bytes < 0) max_bytes = 0;
    if (max_bytes > AION_NET_READ_MAX) max_bytes = AION_NET_READ_MAX;
    AionSliceU8 out = AionSliceU8_new(max_bytes);
    out->len = 0;
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    ssize_t n = max_bytes > 0 ? read(os_fd, out->data, (size_t)max_bytes) : 0;
    aion_net_fd_put(slot);
    if (n > 0) out->len = (int64_t)n;
    return out;
}

static int64_t aion_tcp_write_bytes(int64_t fd, AionSliceU8 data) {
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    int64_t sent = 0;
    while (data != NULL && sent < data->len) {
        ssize_t n = aion_sock_write(os_fd, data->data + sent, (size_t)(data->len - sent));
        if (n <= 0) break;
        sent += (int64_t)n;
    }
    aion_net_fd_put(slot);
    if (data == NULL) return -1;
    return sent > 0 || data->len == 0 ? sent : -1;
}

static AionSliceStr aion_net_lookup_host(AionStr host) {
    aion_sandbox_check_net_host(host);
    AionSliceStr out = AionSliceStr_new(0);
    if (!host.data || host.len <= 0) return out;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.data, NULL, &hints, &res) != 0 || res == NULL) {
        return out;
    }
    for (struct addrinfo* p = res; p != NULL; p = p->ai_next) {
        char ipbuf[INET6_ADDRSTRLEN];
        const char* r = NULL;
        if (p->ai_family == AF_INET) {
            struct sockaddr_in* sin = (struct sockaddr_in*)p->ai_addr;
            r = inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
        } else if (p->ai_family == AF_INET6) {
            struct sockaddr_in6* sin6 = (struct sockaddr_in6*)p->ai_addr;
            r = inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf));
        }
        if (r != NULL) {
            int64_t n = (int64_t)strlen(ipbuf);
            int dup = 0;
            for (int64_t j = 0; j < out->len; j++) {
                if (out->data[j].len == n && memcmp(out->data[j].data, ipbuf, (size_t)n) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                AionStr s = aion_str_alloc(n);
                memcpy((char*)s.data, ipbuf, (size_t)n);
                AionSliceStr_push(out, s);
                aion_str_dec(s);
            }
        }
    }
    freeaddrinfo(res);
    return out;
}

static int64_t aion_udp_bind(int64_t port) {
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_NET_LISTEN)
    (void)port;
    aion_fail("sandbox violation: net listen denied");
#endif
    if (port < 0 || port > 65535) return -1; // htons would wrap it onto another port
    int fd = aion_socket_cloexec(AF_INET, SOCK_DGRAM);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return aion_net_fd_alloc(fd);
}

static int64_t aion_udp_send_to(int64_t fd, AionStr host, int64_t port, AionSliceU8 data) {
    aion_sandbox_check_net_dest(host, port);
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    struct sockaddr_in addr;
    ssize_t n = -1;
    if (host.data && host.len > 0 && port >= 1 && port <= 65535 && data != NULL &&
        aion_net_resolve4(host, port, &addr) == 0) {
        n = sendto(os_fd, data->data, (size_t)data->len, 0, (struct sockaddr*)&addr, sizeof(addr));
    }
    aion_net_fd_put(slot);
    return n < 0 ? -1 : (int64_t)n;
}

static AionSliceStr aion_udp_recv_from(int64_t fd, int64_t max_bytes, int64_t timeout_ms) {
    AionSliceStr out = AionSliceStr_new(0);
    if (max_bytes <= 0) max_bytes = 65536;
    if (max_bytes > AION_NET_READ_MAX) max_bytes = AION_NET_READ_MAX;
    aion_mem_track_add(max_bytes + 1);
    char* buf = (char*)aion_xmalloc((size_t)max_bytes + 1);
    AionNetFdSlot* slot;
    int os_fd = aion_net_fd_get(fd, &slot);
    int ready = aion_net_poll_in(slot, os_fd, timeout_ms) > 0;
    struct sockaddr_in from;
    memset(&from, 0, sizeof(from));
    socklen_t flen = sizeof(from);
    ssize_t n = ready ? recvfrom(os_fd, buf, (size_t)max_bytes, 0, (struct sockaddr*)&from, &flen) : -1;
    aion_net_fd_put(slot);
    if (n < 0) {
        free(buf);
        aion_mem_track_sub(max_bytes + 1);
        return out;
    }
    char ipbuf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &from.sin_addr, ipbuf, sizeof(ipbuf));
    AionStr hs = aion_str_alloc((int64_t)strlen(ipbuf));
    memcpy((char*)hs.data, ipbuf, strlen(ipbuf));
    AionStr ps = aion_i64_to_str((int64_t)ntohs(from.sin_port));
    AionStr ds = aion_str_alloc((int64_t)n);
    if (n > 0) memcpy((char*)ds.data, buf, (size_t)n);
    free(buf);
    aion_mem_track_sub(max_bytes + 1);
    AionSliceStr_push(out, hs); aion_str_dec(hs);
    AionSliceStr_push(out, ps); aion_str_dec(ps);
    AionSliceStr_push(out, ds); aion_str_dec(ds);
    return out;
}

#endif // !AION_SIM_MODE

#include <pthread.h>
#include <time.h>
#include <errno.h>

typedef struct AionSelectWaiter {
    pthread_mutex_t* sel_mu;
    pthread_cond_t* sel_cv;
    int* signaled;
    struct AionSelectWaiter* next;
} AionSelectWaiter;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    int64_t cap;
    int64_t head;
    int64_t tail;
    int64_t count;
    int closed;
    int sync;        // made without room: a send waits until its value is taken
    int promised;    // the value there was sent to a receiver that waits, so closing does not drop it
    int64_t sent;    // values put in and taken out, counted only when sync
    int64_t taken;
    int64_t receivers; // how many wait for a value
    AionSelectWaiter* waiters;
} AionChanHeader;

static inline void aion_chan_hdr_init(AionChanHeader* h, int64_t cap) {
    pthread_mutex_init(&h->mu, NULL);
    pthread_cond_init(&h->not_empty, NULL);
    pthread_cond_init(&h->not_full, NULL);
    h->cap = cap > 0 ? cap : 1;
    h->sync = cap == 0;
    h->promised = 0;
    h->sent = 0;
    h->taken = 0;
    h->receivers = 0;
    h->head = 0;
    h->tail = 0;
    h->count = 0;
    h->closed = 0;
    h->waiters = NULL;
}

static inline void aion_chan_hdr_destroy(AionChanHeader* h) {
    pthread_cond_destroy(&h->not_empty);
    pthread_cond_destroy(&h->not_full);
    pthread_mutex_destroy(&h->mu);
}

static inline void aion_chan_notify_waiters_locked(AionChanHeader* h) {
    for (AionSelectWaiter* w = h->waiters; w != NULL; w = w->next) {
        pthread_mutex_lock(w->sel_mu);
        *(w->signaled) = 1;
        pthread_cond_signal(w->sel_cv);
        pthread_mutex_unlock(w->sel_mu);
    }
}

static inline struct timespec aion_deadline_from_ms(int64_t timeout_ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(timeout_ms / 1000LL);
    long nsec = ts.tv_nsec + (long)((timeout_ms % 1000LL) * 1000000LL);
    if (nsec >= 1000000000L) {
        ts.tv_sec += 1;
        nsec -= 1000000000L;
    }
    ts.tv_nsec = nsec;
    return ts;
}

// aion_wait_wake waits for another thread to signal cv. When every other thread has ended nobody can,
// so it looks again every 200 ms. The caller holds mu and tests its condition after each return.
static inline void aion_wait_wake(pthread_cond_t* cv, pthread_mutex_t* mu) {
#ifdef AION_SIM_MODE
    pthread_cond_wait(cv, mu);
#else
    if (__atomic_load_n(&aion_threads_running, __ATOMIC_ACQUIRE) == 0) aion_fail(AION_MSG_DEADLOCK);
    struct timespec again = aion_deadline_from_ms(200);
    pthread_cond_timedwait(cv, mu, &again);
#endif
}

static void aion_chan_misuse(pthread_mutex_t* mu, const char* msg) {
    pthread_mutex_unlock(mu);
    aion_fail(msg);
}

static inline void aion_chan_wait(AionChanHeader* h, pthread_cond_t* cv) { aion_wait_wake(cv, &h->mu); }

static inline int aion_chan_has_value(AionChanHeader* h) {
    return h->count > 0 && !(h->sync && h->closed && !h->promised);
}

static inline void aion_chan_took_locked(AionChanHeader* h) {
    h->head = (h->head + 1) % h->cap;
    h->count--;
    if (h->sync) {
        h->taken++;
        h->promised = 0;
        pthread_cond_broadcast(&h->not_full);
    } else {
        pthread_cond_signal(&h->not_full);
    }
}

// aion_chan_handover waits until the value just put in is taken; 0 when the channel closed first.
static inline int aion_chan_handover(AionChanHeader* h) {
    if (!h->sync) return 1;
    int64_t mine = ++h->sent;
    while (h->taken < mine) {
        if (h->closed && !h->promised) {
            h->sent--;
            h->count = 0;
            h->tail = h->head;
            return 0;
        }
        aion_chan_wait(h, &h->not_full);
    }
    return 1;
}

static int64_t aion_chan_select_hdrs(int64_t timeout_ms, int64_t n, AionChanHeader** chs) {
    if (n <= 0) return -1;
    static _Thread_local int64_t rr_cursor = 0;
    int64_t start = (rr_cursor++) % n;
    if (start < 0) start += n;

    // 1. Fast non-blocking fair round-robin probe.
    for (int64_t i = 0; i < n; i++) {
        int64_t idx = (start + i) % n;
        AionChanHeader* h = chs[idx];
        if (!h) continue;
        pthread_mutex_lock(&h->mu);
        int ready = (aion_chan_has_value(h) || h->closed);
        pthread_mutex_unlock(&h->mu);
        if (ready) return idx;
    }
    if (timeout_ms == 0) return -1;

    struct timespec deadline;
    if (timeout_ms > 0) {
        deadline = aion_deadline_from_ms(timeout_ms);
    }

    AionSelectWaiter stack_nodes[64];
    AionSelectWaiter* nodes = (n <= 64) ? stack_nodes : (AionSelectWaiter*)aion_scratch_alloc(n, (int64_t)sizeof(AionSelectWaiter), 0);

    for (;;) {
        pthread_mutex_t sel_mu;
        pthread_cond_t sel_cv;
        int signaled = 0;
        pthread_mutex_init(&sel_mu, NULL);
        pthread_cond_init(&sel_cv, NULL);

        int64_t ready_idx = -1;
        int64_t registered = 0;
        for (int64_t i = 0; i < n; i++) {
            int64_t idx = (start + i) % n;
            AionChanHeader* h = chs[idx];
            if (!h) continue;
            pthread_mutex_lock(&h->mu);
            if (aion_chan_has_value(h) || h->closed) {
                ready_idx = idx;
                pthread_mutex_unlock(&h->mu);
                break;
            }
            nodes[registered].sel_mu = &sel_mu;
            nodes[registered].sel_cv = &sel_cv;
            nodes[registered].signaled = &signaled;
            nodes[registered].next = h->waiters;
            h->waiters = &nodes[registered];
            registered++;
            pthread_mutex_unlock(&h->mu);
        }

        int timed_out = 0;
        if (ready_idx < 0) {
            pthread_mutex_lock(&sel_mu);
            while (!signaled) {
                if (timeout_ms > 0) {
                    int rc = pthread_cond_timedwait(&sel_cv, &sel_mu, &deadline);
                    if (rc == ETIMEDOUT) {
                        timed_out = 1;
                        break;
                    }
                } else {
                    aion_wait_wake(&sel_cv, &sel_mu);
                }
            }
            pthread_mutex_unlock(&sel_mu);
        }

        // Unregister all waiters cleanly (strict lock order: ch->mu only).
        int64_t reg_pos = 0;
        for (int64_t i = 0; i < n && reg_pos < registered; i++) {
            int64_t idx = (start + i) % n;
            AionChanHeader* h = chs[idx];
            if (!h) continue;
            AionSelectWaiter* target = &nodes[reg_pos++];
            pthread_mutex_lock(&h->mu);
            AionSelectWaiter** pp = &h->waiters;
            while (*pp != NULL) {
                if (*pp == target) {
                    *pp = target->next;
                    break;
                }
                pp = &((*pp)->next);
            }
            pthread_mutex_unlock(&h->mu);
        }

        pthread_cond_destroy(&sel_cv);
        pthread_mutex_destroy(&sel_mu);

        if (ready_idx >= 0) {
            if (nodes != stack_nodes) aion_scratch_free(nodes, n, (int64_t)sizeof(AionSelectWaiter));
            return ready_idx;
        }

        // Re-probe fairly after wakeup or timeout.
        for (int64_t i = 0; i < n; i++) {
            int64_t idx = (start + i) % n;
            AionChanHeader* h = chs[idx];
            if (!h) continue;
            pthread_mutex_lock(&h->mu);
            int ready = (aion_chan_has_value(h) || h->closed);
            pthread_mutex_unlock(&h->mu);
            if (ready) {
                if (nodes != stack_nodes) aion_scratch_free(nodes, n, (int64_t)sizeof(AionSelectWaiter));
                return idx;
            }
        }
        if (timed_out) {
            if (nodes != stack_nodes) aion_scratch_free(nodes, n, (int64_t)sizeof(AionSelectWaiter));
            return -1;
        }
    }
}

#ifndef AION_SIM_MODE
static int64_t aion_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

// Unix time in ms (CLOCK_REALTIME): for calendar dates such as certificate validity.
static int64_t aion_wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static int64_t aion_sleep_ms(int64_t ms) {
    if (ms <= 0) return 0;
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000LL);
    ts.tv_nsec = (long)((ms % 1000LL) * 1000000LL);
    nanosleep(&ts, NULL);
    return 0;
}
#endif // !AION_SIM_MODE

#define AION_HTAG_MUTEX  0x21ULL
#define AION_HTAG_CHAN   0x31ULL
#define AION_HTAG_THREAD 0x41ULL

typedef struct {
    void* ptr;
    uint32_t gen;
    uint32_t refcnt;
    int closing;
} AionHandleSlot;

typedef struct {
    pthread_mutex_t mu;
    AionHandleSlot* slots;
    size_t len;
    size_t cap;
} AionHandleTable;

static AionHandleTable aion_ht_mutex  = { PTHREAD_MUTEX_INITIALIZER, NULL, 0, 0 };
static AionHandleTable aion_ht_chan   = { PTHREAD_MUTEX_INITIALIZER, NULL, 0, 0 };
static AionHandleTable aion_ht_thread = { PTHREAD_MUTEX_INITIALIZER, NULL, 0, 0 };

static inline int64_t aion_ht_pack(uint64_t tag, uint32_t gen, size_t idx) {
    return (int64_t)((tag << 56) | (((uint64_t)(gen & 0xFFFFFFU)) << 32) | ((uint64_t)(idx + 1) & 0xFFFFFFFFULL));
}

static inline int aion_ht_unpack(int64_t handle, uint64_t want_tag, uint32_t* out_gen, size_t* out_idx) {
    uint64_t u = (uint64_t)handle;
    uint64_t tag = u >> 56;
    uint32_t gen = (uint32_t)((u >> 32) & 0xFFFFFFU);
    uint64_t idx1 = u & 0xFFFFFFFFULL;
    if (tag != want_tag || gen == 0 || idx1 == 0) return 0;
    *out_gen = gen;
    *out_idx = (size_t)(idx1 - 1);
    return 1;
}

static inline uint32_t aion_ht_next_gen(uint32_t g) {
    g = (g + 1U) & 0xFFFFFFU;
    return g == 0 ? 1U : g;
}

static int64_t aion_ht_insert(AionHandleTable* t, uint64_t tag, void* ptr) {
    pthread_mutex_lock(&t->mu);
    size_t idx = t->len;
    for (size_t i = 0; i < t->len; i++) {
        if (t->slots[i].ptr == NULL && t->slots[i].refcnt == 0) {
            idx = i;
            break;
        }
    }
    if (idx == t->len) {
        if (t->len >= t->cap) {
            size_t new_cap = t->cap ? t->cap * 2 : 16;
            t->slots = (AionHandleSlot*)aion_xrealloc(t->slots, new_cap * sizeof(AionHandleSlot));
            t->cap = new_cap;
        }
        t->slots[idx].gen = 1U;
        t->len++;
    }
    t->slots[idx].ptr = ptr;
    t->slots[idx].refcnt = 0;
    t->slots[idx].closing = 0;
    uint32_t gen = t->slots[idx].gen;
    pthread_mutex_unlock(&t->mu);
    return aion_ht_pack(tag, gen, idx);
}

static void* aion_ht_acquire(AionHandleTable* t, uint64_t tag, int64_t handle, const char* kind) {
    uint32_t gen = 0;
    size_t idx = 0;
    if (!aion_ht_unpack(handle, tag, &gen, &idx)) {
        aion_fail(kind);
    }
    pthread_mutex_lock(&t->mu);
    if (idx >= t->len || t->slots[idx].gen != gen || t->slots[idx].ptr == NULL || t->slots[idx].closing) {
        pthread_mutex_unlock(&t->mu);
        aion_fail(kind);
    }
    t->slots[idx].refcnt++;
    void* p = t->slots[idx].ptr;
    pthread_mutex_unlock(&t->mu);
    return p;
}

static void aion_ht_release(AionHandleTable* t, int64_t handle, void (*destroy_fn)(void*)) {
    size_t idx = (size_t)(((uint64_t)handle & 0xFFFFFFFFULL) - 1);
    void* to_destroy = NULL;
    pthread_mutex_lock(&t->mu);
    if (idx < t->len && t->slots[idx].refcnt > 0) {
        t->slots[idx].refcnt--;
        if (t->slots[idx].closing && t->slots[idx].refcnt == 0 && t->slots[idx].ptr != NULL) {
            to_destroy = t->slots[idx].ptr;
            t->slots[idx].ptr = NULL;
        }
    }
    pthread_mutex_unlock(&t->mu);
    if (to_destroy && destroy_fn) destroy_fn(to_destroy);
}

static void* aion_ht_remove(AionHandleTable* t, uint64_t tag, int64_t handle, const char* kind, int* deferred) {
    uint32_t gen = 0;
    size_t idx = 0;
    if (!aion_ht_unpack(handle, tag, &gen, &idx)) {
        aion_fail(kind);
    }
    pthread_mutex_lock(&t->mu);
    if (idx >= t->len || t->slots[idx].gen != gen || t->slots[idx].ptr == NULL || t->slots[idx].closing) {
        pthread_mutex_unlock(&t->mu);
        aion_fail(kind);
    }
    t->slots[idx].closing = 1;
    t->slots[idx].gen = aion_ht_next_gen(t->slots[idx].gen);
    void* p = NULL;
    if (t->slots[idx].refcnt == 0) {
        p = t->slots[idx].ptr;
        t->slots[idx].ptr = NULL;
        if (deferred) *deferred = 0;
    } else {
        if (deferred) *deferred = 1;
    }
    pthread_mutex_unlock(&t->mu);
    return p;
}

static void aion_mutex_destroy_ptr(void* raw) {
    pthread_mutex_t* m = (pthread_mutex_t*)raw;
    pthread_mutex_destroy(m);
    free(m);
}

static int64_t aion_mutex_new(void) {
    pthread_mutex_t* m = (pthread_mutex_t*)aion_xmalloc(sizeof(pthread_mutex_t));
    pthread_mutex_init(m, NULL);
    return aion_ht_insert(&aion_ht_mutex, AION_HTAG_MUTEX, m);
}

static int64_t aion_mutex_lock(int64_t id) {
    pthread_mutex_t* m = (pthread_mutex_t*)aion_ht_acquire(&aion_ht_mutex, AION_HTAG_MUTEX, id, "invalid or freed mutex handle");
    pthread_mutex_lock(m);
    aion_ht_release(&aion_ht_mutex, id, aion_mutex_destroy_ptr);
    return 0;
}

static int64_t aion_mutex_unlock(int64_t id) {
    pthread_mutex_t* m = (pthread_mutex_t*)aion_ht_acquire(&aion_ht_mutex, AION_HTAG_MUTEX, id, "invalid or freed mutex handle");
    pthread_mutex_unlock(m);
    aion_ht_release(&aion_ht_mutex, id, aion_mutex_destroy_ptr);
    return 0;
}

static int64_t aion_mutex_free(int64_t id) {
    int deferred = 0;
    void* raw = aion_ht_remove(&aion_ht_mutex, AION_HTAG_MUTEX, id, "invalid or already-freed mutex handle", &deferred);
    if (!deferred && raw) aion_mutex_destroy_ptr(raw);
    return 0;
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    AionStr* buf;
    int64_t cap;
    int64_t head;
    int64_t tail;
    int64_t count;
    int closed;
} AionChanStr;

static void aion_chan_destroy_ptr(void* raw) {
    AionChanStr* ch = (AionChanStr*)raw;
    pthread_mutex_lock(&ch->mu);
    while (ch->count > 0) {
        aion_str_dec(ch->buf[ch->head]);
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
    }
    pthread_mutex_unlock(&ch->mu);
    free(ch->buf);
    pthread_cond_destroy(&ch->not_empty);
    pthread_cond_destroy(&ch->not_full);
    pthread_mutex_destroy(&ch->mu);
    free(ch);
}

static int64_t aion_chan_new(int64_t cap) {
    if (cap <= 0) cap = 1;
    AionChanStr* ch = (AionChanStr*)aion_xmalloc(sizeof(AionChanStr));
    pthread_mutex_init(&ch->mu, NULL);
    pthread_cond_init(&ch->not_empty, NULL);
    pthread_cond_init(&ch->not_full, NULL);
    size_t buf_bytes = aion_checked_mul_size(cap, sizeof(AionStr), "channel allocation size overflow");
    ch->buf = (AionStr*)aion_xmalloc(buf_bytes);
    ch->cap = cap;
    ch->head = 0;
    ch->tail = 0;
    ch->count = 0;
    ch->closed = 0;
    return aion_ht_insert(&aion_ht_chan, AION_HTAG_CHAN, ch);
}

static int64_t aion_chan_send_str(int64_t id, AionStr msg) {
    AionChanStr* ch = (AionChanStr*)aion_ht_acquire(&aion_ht_chan, AION_HTAG_CHAN, id, "invalid or freed channel handle");
    pthread_mutex_lock(&ch->mu);
    while (ch->count == ch->cap && !ch->closed) {
        aion_wait_wake(&ch->not_full, &ch->mu);
    }
    if (ch->closed) aion_chan_misuse(&ch->mu, AION_MSG_SEND_CLOSED);
    aion_str_inc(msg);
    ch->buf[ch->tail] = msg;
    ch->tail = (ch->tail + 1) % ch->cap;
    ch->count++;
    pthread_cond_signal(&ch->not_empty);
    pthread_mutex_unlock(&ch->mu);
    aion_ht_release(&aion_ht_chan, id, aion_chan_destroy_ptr);
    return 0;
}

static AionStr aion_chan_recv_str(int64_t id) {
    AionChanStr* ch = (AionChanStr*)aion_ht_acquire(&aion_ht_chan, AION_HTAG_CHAN, id, "invalid or freed channel handle");
    pthread_mutex_lock(&ch->mu);
    while (ch->count == 0 && !ch->closed) {
        aion_wait_wake(&ch->not_empty, &ch->mu);
    }
    if (ch->count == 0) {
        pthread_mutex_unlock(&ch->mu);
        aion_ht_release(&aion_ht_chan, id, aion_chan_destroy_ptr);
        return aion_str_lit("");
    }
    AionStr msg = ch->buf[ch->head];
    ch->head = (ch->head + 1) % ch->cap;
    ch->count--;
    pthread_cond_signal(&ch->not_full);
    pthread_mutex_unlock(&ch->mu);
    aion_ht_release(&aion_ht_chan, id, aion_chan_destroy_ptr);
    return msg;
}

static int64_t aion_chan_close(int64_t id) {
    AionChanStr* ch = (AionChanStr*)aion_ht_acquire(&aion_ht_chan, AION_HTAG_CHAN, id, "invalid or freed channel handle");
    pthread_mutex_lock(&ch->mu);
    if (ch->closed) aion_chan_misuse(&ch->mu, AION_MSG_CLOSE_CLOSED);
    ch->closed = 1;
    pthread_cond_broadcast(&ch->not_empty);
    pthread_cond_broadcast(&ch->not_full);
    pthread_mutex_unlock(&ch->mu);
    aion_ht_release(&aion_ht_chan, id, aion_chan_destroy_ptr);
    return 0;
}

static int64_t aion_chan_free(int64_t id) {
    int deferred = 0;
    void* raw = aion_ht_remove(&aion_ht_chan, AION_HTAG_CHAN, id, "invalid or already-freed channel handle", &deferred);
    if (!deferred && raw) aion_chan_destroy_ptr(raw);
    return 0;
}

#ifndef AION_SIM_MODE
typedef struct {
    int64_t (*fn)(void*);
    void* env;
    void (*dec)(void*);
    int64_t result;
    pthread_t tid;
} AionThreadArg;

// The recursion limit times a 32 KB frame. The default is 512 KB on macOS, far too little.
// A sandboxed program gets smaller stacks, counted against its memory limit, and few threads.
#ifdef AION_SANDBOX_MODE
#define AION_THREAD_STACK ((size_t)4 * 1024 * 1024)
#define AION_SANDBOX_MAX_THREADS 64
#else
#define AION_THREAD_STACK ((size_t)64 * 1024 * 1024)
#endif

static void* aion_thread_trampoline(void* raw) {
    AionThreadArg* a = (AionThreadArg*)raw;
    a->result = a->fn(a->env);
    if (a->env != NULL && a->dec != NULL) {
        a->dec(a->env);
    }
#ifdef AION_SANDBOX_MODE
    aion_mem_track_sub((int64_t)AION_THREAD_STACK);
#endif
    __atomic_fetch_sub(&aion_threads_running, 1, __ATOMIC_RELEASE);
    return NULL;
}


static int aion_thread_create(pthread_t* tid, void* (*fn)(void*), void* arg) {
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc != 0) return rc;
    // Fall back to smaller stacks when address space is short; the guard knows the real size.
    for (size_t size = AION_THREAD_STACK; size >= 4194304U; size /= 4) {
        rc = pthread_attr_setstacksize(&attr, size);
        if (rc == 0) rc = pthread_create(tid, &attr, fn, arg);
        if (rc == 0) break;
    }
    pthread_attr_destroy(&attr);
    return rc;
}

static int64_t aion_thread_spawn(int64_t (*fn)(void*), void* env, void (*inc)(void*), void (*dec)(void*)) {
    AionThreadArg* a = (AionThreadArg*)aion_xmalloc(sizeof(AionThreadArg));
    a->fn = fn;
    a->env = env;
    a->dec = dec;
    a->result = 0;
    if (env != NULL && inc != NULL) {
        inc(env);
    }
#ifdef AION_SANDBOX_MODE
    if (__atomic_add_fetch(&aion_threads_running, 1, __ATOMIC_RELAXED) > AION_SANDBOX_MAX_THREADS) {
        fprintf(stderr, "sandbox violation: more than %d threads at once\n", AION_SANDBOX_MAX_THREADS);
        exit(98);
    }
    aion_mem_track_add((int64_t)AION_THREAD_STACK);
#else
    __atomic_fetch_add(&aion_threads_running, 1, __ATOMIC_RELAXED);
#endif
    if (aion_thread_create(&a->tid, aion_thread_trampoline, a) != 0) {
        if (env != NULL && dec != NULL) dec(env);
        free(a);
        aion_fail("thread_spawn failed");
    }
    return aion_ht_insert(&aion_ht_thread, AION_HTAG_THREAD, a);
}

static int64_t aion_thread_join(int64_t handle) {
    int deferred = 0;
    AionThreadArg* a = (AionThreadArg*)aion_ht_remove(&aion_ht_thread, AION_HTAG_THREAD, handle, "invalid or already-joined thread handle", &deferred);
    if (!a) aion_fail("invalid or already-joined thread handle");
    pthread_join(a->tid, NULL);
    int64_t r = a->result;
    free(a);
    return r;
}
#endif // !AION_SIM_MODE

// First-class non-forgeable capability tickets (DESIGN.md Pillars 1 & 3)
typedef struct { int64_t _token; } AionCapOS;
typedef struct AionCapDirBody {
    AionStr root;
    int32_t readonly;
    int32_t root_fd; // pinned O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC (-1 when unpinned outside sandbox or in sim mode)
    uint64_t dir_id; // unique capability instance identity for Dir-bound fd handles
    // d.sub() of a folder that did not exist yet: resolved from anchor by sub_rel on each use,
    // walking every component with O_NOFOLLOW, never by the root path.
    struct AionCapDirBody* anchor;
    AionStr sub_rel;
} AionCapDirBody;
typedef AionCapDirBody* AionCapDir;
typedef struct { int64_t _token; } AionCapNet;
typedef struct { int64_t _token; } AionCapClock;
typedef struct { uint64_t state; } AionCapRandBody;
typedef AionCapRandBody* AionCapRand;
typedef struct { int64_t _token; } AionCapSpawn;
typedef struct { int64_t _token; } AionCapIO;
typedef struct { int64_t _token; } AionCapExec;

static uint64_t aion_dir_id_seq = 0;

static inline void aion_cap_check_token(int64_t tok, const char* name) {
    if (tok != 1) aion_fail(name);
}

static inline void aion_cap_check_os(AionCapOS o) {
    aion_cap_check_token(o._token, "capability violation: uninitialized OS ticket");
}
static inline void aion_cap_check_net(AionCapNet n) {
    aion_cap_check_token(n._token, "capability violation: uninitialized Net ticket");
}
static inline void aion_cap_check_clock(AionCapClock c) {
    aion_cap_check_token(c._token, "capability violation: uninitialized Clock ticket");
}
static inline void aion_cap_check_spawn(AionCapSpawn s) {
    aion_cap_check_token(s._token, "capability violation: uninitialized Spawn ticket");
}
static inline void aion_cap_check_io(AionCapIO io) {
    aion_cap_check_token(io._token, "capability violation: uninitialized IO ticket");
}

static inline void aion_cap_dir_check(AionCapDir d) {
    if (d == NULL || d->dir_id == 0) {
        aion_fail("capability violation: uninitialized Dir ticket");
    }
}

static inline AionCapDir aion_cap_dir_alloc(AionStr root_owned, int32_t readonly, int root_fd) {
    AionCapDir d = (AionCapDir)aion_rc_alloc((int64_t)sizeof(AionCapDirBody));
    d->root = root_owned;
    d->readonly = readonly;
    d->root_fd = root_fd;
    d->dir_id = __atomic_add_fetch(&aion_dir_id_seq, 1ULL, __ATOMIC_RELAXED);
    d->anchor = NULL;
    d->sub_rel = aion_str_lit("");
    return d;
}

static inline void aion_cap_dir_inc(AionCapDir d) {
    if (d != NULL) aion_rc_inc(d);
}
#ifndef AION_SIM_MODE
static void aion_dir_fd_drop_all(uint64_t dir_id);
#endif
static inline void aion_cap_dir_dec(AionCapDir d) {
    if (d != NULL && aion_rc_dec_check(d)) {
        aion_str_dec(d->root);
#ifndef AION_SIM_MODE
        aion_dir_fd_drop_all(d->dir_id);
        if (d->root_fd >= 0) close(d->root_fd);
#endif
        if (d->anchor != NULL) {
            aion_str_dec(d->sub_rel);
            aion_cap_dir_dec(d->anchor);
        }
        aion_rc_free_header(d);
    }
}

static inline void aion_cap_rand_inc(AionCapRand r) { if (r != NULL) aion_rc_inc(r); }
static inline void aion_cap_rand_dec(AionCapRand r) {
    if (r != NULL && aion_rc_dec_check(r)) {
        aion_rc_free_header(r);
    }
}

static AionCapDir aion_cap_dir_sub(AionCapDir d, AionStr rel);

static inline AionCapDir aion_cap_os_dir(AionCapOS os, AionStr root) {
    aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket");
#ifdef AION_SANDBOX_DIR_ROOT
#ifndef AION_SIM_MODE
    int rfd = open(AION_SANDBOX_DIR_ROOT, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rfd < 0) {
        aion_fail("capability violation: sandbox Dir root inaccessible");
    }
#else
    int rfd = -1;
#endif
    AionCapDir base = aion_cap_dir_alloc(aion_str_lit(AION_SANDBOX_DIR_ROOT), AION_SANDBOX_DIR_RO, rfd);
    if (root.len == 0 || (root.len == 1 && root.data[0] == '.')) {
        return base;
    }
    AionCapDir sub = aion_cap_dir_sub(base, root);
    aion_cap_dir_dec(base);
    return sub;
#elif defined(AION_SANDBOX_MODE)
    (void)root;
    aion_fail("sandbox violation: Dir capability not granted");
    return NULL;
#else
#ifndef AION_SIM_MODE
    int rfd = -1;
    if (root.data != NULL && root.len > 0) {
        rfd = open(root.data, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (rfd < 0 && (errno == ELOOP || errno == ENOTDIR)) {
            aion_fail("capability violation: symlink escapes Dir root");
        }
    }
#else
    int rfd = -1;
#endif
    aion_str_inc(root);
    return aion_cap_dir_alloc(root, 0, rfd);
#endif
}
static inline AionCapNet   aion_cap_os_net(AionCapOS os)   { aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket"); return (AionCapNet){1}; }
static inline AionCapClock aion_cap_os_clock(AionCapOS os) { aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket"); return (AionCapClock){1}; }
static inline AionCapSpawn aion_cap_os_spawn(AionCapOS os) { aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket"); return (AionCapSpawn){1}; }
static inline AionCapIO    aion_cap_os_io(AionCapOS os)    { aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket"); return (AionCapIO){1}; }
static inline AionCapExec  aion_cap_os_exec(AionCapOS os)  { aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket"); return (AionCapExec){1}; }

static AionSliceStr aion_cap_os_args(AionCapOS os) {
    aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket");
    int64_t n = aion_args_len();
    AionSliceStr out = AionSliceStr_new(0);
    for (int64_t i = 0; i < n; i++) {
        AionStr s = aion_str_lit(aion_args_get(i));
        AionSliceStr_push(out, s);
    }
    return out;
}

static AionStr aion_cap_os_temp_dir(AionCapOS os) {
    aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket");
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_ALLOW_ENV)
    aion_fail("sandbox violation: env capability denied");
#endif
    const char* td = getenv("TMPDIR");
    if (td == NULL || td[0] == '\0') td = "/tmp";
    int64_t n = (int64_t)strlen(td);
    while (n > 1 && td[n - 1] == '/') n--;
    AionStr out = aion_str_alloc(n);
    memcpy((char*)out.data, td, (size_t)n);
    return out;
}

static inline AionCapRand aion_cap_os_rand_seeded(AionCapOS os, int64_t seed) {
    aion_cap_check_token(os._token, "capability violation: uninitialized OS ticket");
    AionCapRand r = (AionCapRand)aion_rc_alloc((int64_t)sizeof(AionCapRandBody));
    uint64_t s = (uint64_t)seed;
    if (s == 0) s = 0x9e3779b97f4a7c15ULL;
    r->state = s;
    return r;
}

#ifndef AION_SIM_MODE
static inline AionCapRand aion_cap_os_rand(AionCapOS os) {
    return aion_cap_os_rand_seeded(os, aion_time_ms() ^ 0x517cc1b727220a95LL);
}
#endif // !AION_SIM_MODE

static inline int64_t aion_cap_rand_next(AionCapRand r) {
    if (r == NULL) aion_fail("nil Rand capability");
    // Deterministic SplitMix64 step
    uint64_t z = (r->state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z = z ^ (z >> 31);
    return (int64_t)(z & 0x7fffffffffffffffULL);
}

static inline int64_t aion_cap_rand_range(AionCapRand r, int64_t lo, int64_t hi) {
    if (hi <= lo) aion_fail("Rand.range requires hi > lo");
    // Unsigned throughout: hi - lo may exceed INT64_MAX, and then 63 random bits are too few.
    uint64_t span = (uint64_t)hi - (uint64_t)lo;
    uint64_t v = (uint64_t)aion_cap_rand_next(r);
    if (span > (uint64_t)INT64_MAX) v = (v << 1) | ((uint64_t)aion_cap_rand_next(r) & 1);
    return (int64_t)((uint64_t)lo + v % span);
}

#include <errno.h>

static void aion_cap_dir_validate_rel(AionStr rel) {
    if (rel.len <= 0) aion_fail("capability violation: empty relative path");
    if (rel.data[0] == '/' || rel.data[0] == '\\') {
        aion_fail("capability violation: absolute path escapes Dir root");
    }
    for (int64_t i = 0; i < rel.len; i++) {
        if (rel.data[i] == '\0') aion_fail("capability violation: NUL byte in path");
        if (rel.data[i] == '\\') aion_fail("capability violation: backslash in relative path");
        if (rel.data[i] == '.' && i + 1 < rel.len && rel.data[i + 1] == '.') {
            int left_ok = (i == 0 || rel.data[i - 1] == '/');
            int right_ok = (i + 2 == rel.len || rel.data[i + 2] == '/');
            if (left_ok && right_ok) {
                aion_fail("capability violation: '..' path escapes Dir root");
            }
        }
    }
}

static AionStr aion_cap_dir_join_safe(AionCapDir d, AionStr rel) {
    aion_cap_dir_check(d);
    aion_cap_dir_validate_rel(rel);
    AionStr slash = aion_str_lit("/");
    AionStr p1 = aion_str_concat(d->root, slash);
    AionStr full = aion_str_concat(p1, rel);
    aion_str_dec(p1);
    return full;
}

#ifndef AION_SIM_MODE
// Open each component of rel below dir fd cur as a directory, never following a symlink.
// Consumes cur; returns the last directory's fd, or -1 if one is missing.
static int aion_cap_dir_walk_dirs(int cur, AionStr rel) {
    int64_t pos = 0;
    while (pos < rel.len) {
        while (pos < rel.len && rel.data[pos] == '/') pos++;
        int64_t start = pos;
        while (pos < rel.len && rel.data[pos] != '/') pos++;
        int64_t clen = pos - start;
        if (clen == 0 || (clen == 1 && rel.data[start] == '.')) continue;
        char comp[1024];
        if ((size_t)clen + 1 > sizeof(comp)) { close(cur); aion_fail("capability violation: path component too long"); }
        memcpy(comp, rel.data + start, (size_t)clen);
        comp[clen] = '\0';
        int next_fd = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        close(cur);
        if (next_fd < 0) {
            if (saved == ELOOP || saved == ENOTDIR) aion_fail("capability violation: symlink escapes Dir root");
            return -1;
        }
        cur = next_fd;
    }
    return cur;
}

static int aion_cap_dir_open_root(AionCapDir d) {
    aion_cap_dir_check(d);
    if (d->root_fd >= 0) {
        return fcntl(d->root_fd, F_DUPFD_CLOEXEC, 0);
    }
    if (d->anchor != NULL) {
        int cur = aion_cap_dir_open_root(d->anchor);
        return cur < 0 ? -1 : aion_cap_dir_walk_dirs(cur, d->sub_rel);
    }
#ifdef AION_SANDBOX_MODE
    return -1;
#else
    // Only an os.dir() root reaches here: its path is the grant itself.
    int fd = open(d->root.data, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && (errno == ELOOP || errno == ENOTDIR)) {
        aion_fail("capability violation: symlink escapes Dir root");
    }
    return fd;
#endif
}

// Generational Dir-bound file descriptor handle table (prevents raw OS fd forgery,
// cross-Dir fd theft, use-after-close, and writes on read-only handles).
typedef struct {
    int os_fd;
    uint32_t gen;
    uint64_t dir_id;
    int32_t writable;
    int32_t in_use;
    int32_t closing; // closed by the program; the OS fd stays open until refs drops to 0
    uint32_t refs;   // calls currently using os_fd
} AionDirFdSlot;

#define AION_MAX_DIR_FDS 1024
static AionDirFdSlot aion_dir_fd_tab[AION_MAX_DIR_FDS];
static pthread_mutex_t aion_dir_fd_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t aion_dir_fd_live = 0; // slots in use, so dropping a Dir can skip the scan

static int64_t aion_dir_fd_alloc(uint64_t dir_id, int os_fd, int32_t writable) {
    pthread_mutex_lock(&aion_dir_fd_mu);
    for (int i = 0; i < AION_MAX_DIR_FDS; i++) {
        if (!aion_dir_fd_tab[i].in_use) {
            uint32_t g = (aion_dir_fd_tab[i].gen + 1U) & 0x7FFFFFFFU;
            if (g == 0U) g = 1U;
            aion_dir_fd_tab[i].gen = g;
            aion_dir_fd_tab[i].os_fd = os_fd;
            aion_dir_fd_tab[i].dir_id = dir_id;
            aion_dir_fd_tab[i].writable = writable;
            aion_dir_fd_tab[i].in_use = 1;
            aion_dir_fd_tab[i].closing = 0;
            aion_dir_fd_tab[i].refs = 0;
            aion_dir_fd_live++;
            pthread_mutex_unlock(&aion_dir_fd_mu);
            return ((int64_t)g << 20) | (int64_t)(i + 1);
        }
    }
    pthread_mutex_unlock(&aion_dir_fd_mu);
    return -1;
}

// Frees a slot whose last user is gone; the caller holds the lock and closes the fd it returns.
static int aion_dir_fd_free_locked(AionDirFdSlot* s) {
    int os_fd = s->os_fd;
    s->in_use = 0;
    s->closing = 0;
    s->os_fd = -1;
    s->dir_id = 0;
    s->writable = 0;
    aion_dir_fd_live--;
    return os_fd;
}

// Locks the table and returns the live slot of d named by handle, or traps.
static AionDirFdSlot* aion_dir_fd_slot_locked(AionCapDir d, int64_t handle) {
    aion_cap_dir_check(d);
    int64_t slot_num = (handle & 0xFFFFFLL) - 1;
    uint32_t gen = (uint32_t)((uint64_t)handle >> 20);
    if (handle <= 0 || slot_num < 0 || slot_num >= AION_MAX_DIR_FDS || gen == 0U) {
        aion_fail("capability violation: invalid, closed, or foreign Dir file handle");
    }
    pthread_mutex_lock(&aion_dir_fd_mu);
    AionDirFdSlot* s = &aion_dir_fd_tab[slot_num];
    if (!s->in_use || s->closing || s->gen != gen || s->dir_id != d->dir_id) {
        pthread_mutex_unlock(&aion_dir_fd_mu);
        aion_fail("capability violation: invalid, closed, or foreign Dir file handle");
    }
    return s;
}

// Pins the handle's OS fd for one call; every aion_dir_fd_get needs one aion_dir_fd_put.
static int aion_dir_fd_get(AionCapDir d, int64_t handle, int need_write, AionDirFdSlot** slot_out) {
    AionDirFdSlot* s = aion_dir_fd_slot_locked(d, handle);
    if (need_write && (d->readonly || !s->writable)) {
        pthread_mutex_unlock(&aion_dir_fd_mu);
        aion_fail("sandbox violation: write on read-only Dir handle");
    }
    s->refs++;
    int os_fd = s->os_fd;
    pthread_mutex_unlock(&aion_dir_fd_mu);
    *slot_out = s;
    return os_fd;
}

static void aion_dir_fd_put(AionDirFdSlot* s) {
    pthread_mutex_lock(&aion_dir_fd_mu);
    int os_fd = -1;
    if (s->refs > 0 && --s->refs == 0 && s->closing) os_fd = aion_dir_fd_free_locked(s);
    pthread_mutex_unlock(&aion_dir_fd_mu);
    if (os_fd >= 0) close(os_fd);
}

// A handle closed while in use is closed by its last user, so its fd number is not reused early.
static int64_t aion_dir_fd_release(AionCapDir d, int64_t handle) {
    AionDirFdSlot* s = aion_dir_fd_slot_locked(d, handle);
    if (s->refs > 0) {
        s->closing = 1;
        pthread_mutex_unlock(&aion_dir_fd_mu);
        return 0;
    }
    int os_fd = aion_dir_fd_free_locked(s);
    pthread_mutex_unlock(&aion_dir_fd_mu);
    return close(os_fd) == 0 ? 0 : -1;
}

// Closes every handle still open on a Dir that is being dropped.
static void aion_dir_fd_drop_all(uint64_t dir_id) {
    pthread_mutex_lock(&aion_dir_fd_mu);
    for (int i = 0; i < AION_MAX_DIR_FDS && aion_dir_fd_live > 0; i++) {
        AionDirFdSlot* s = &aion_dir_fd_tab[i];
        if (!s->in_use || s->closing || s->dir_id != dir_id) continue;
        if (s->refs > 0) {
            s->closing = 1;
        } else {
            close(aion_dir_fd_free_locked(s));
        }
    }
    pthread_mutex_unlock(&aion_dir_fd_mu);
}

// Walk all intermediate components under d.root using openat(..., O_DIRECTORY | O_NOFOLLOW)
// and return an open fd to the parent directory plus the final leaf component name.
// Returns -1 if an intermediate directory does not exist (and never follows symlinks).
static int aion_cap_dir_open_parent(AionCapDir d, AionStr rel, char* leaf_out, size_t leaf_cap) {
    aion_cap_dir_validate_rel(rel);
    int cur = aion_cap_dir_open_root(d);
    if (cur < 0) return -1;
    int64_t pos = 0;
    while (pos < rel.len && rel.data[pos] == '/') pos++;
    while (pos < rel.len) {
        int64_t start = pos;
        while (pos < rel.len && rel.data[pos] != '/') pos++;
        int64_t clen = pos - start;
        int64_t next_pos = pos;
        while (next_pos < rel.len && rel.data[next_pos] == '/') next_pos++;
        int is_last = (next_pos >= rel.len);
        if (clen == 1 && rel.data[start] == '.') {
            if (is_last) {
                if (leaf_cap < 2) { close(cur); aion_fail("capability violation: path too long"); }
                leaf_out[0] = '.';
                leaf_out[1] = '\0';
                return cur;
            }
            pos = next_pos;
            continue;
        }
        if ((size_t)clen + 1 > leaf_cap) {
            close(cur);
            aion_fail("capability violation: path component too long");
        }
        char comp[1024];
        if ((size_t)clen + 1 > sizeof(comp)) {
            close(cur);
            aion_fail("capability violation: path component too long");
        }
        memcpy(comp, rel.data + start, (size_t)clen);
        comp[clen] = '\0';
        if (is_last) {
            memcpy(leaf_out, comp, (size_t)clen + 1);
            return cur;
        }
        int next_fd = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        close(cur);
        if (next_fd < 0) {
            if (saved == ELOOP || saved == ENOTDIR) {
                aion_fail("capability violation: symlink escapes Dir root");
            }
            return -1;
        }
        cur = next_fd;
        pos = next_pos;
    }
    close(cur);
    aion_fail("capability violation: empty relative path");
    return -1;
}

static AionStr aion_cap_dir_read_str(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return aion_str_lit("");
    int fd = openat(pfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(pfd);
    if (fd < 0) {
        if (saved == ELOOP) aion_fail("capability violation: symlink escapes Dir root");
        return aion_str_lit("");
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return aion_str_lit("");
    }
    int64_t sz = (int64_t)st.st_size;
    AionStr out = aion_str_alloc(sz);
    int64_t off = 0;
    while (off < sz) {
        ssize_t n = read(fd, (char*)out.data + off, (size_t)(sz - off));
        if (n <= 0) break;
        off += (int64_t)n;
    }
    ((char*)out.data)[off] = '\0';
    out.len = off;
    close(fd);
    return out;
}

static int64_t aion_cap_dir_write_str(AionCapDir d, AionStr rel, AionStr data) {
    aion_cap_dir_check(d);
    if (d->readonly) aion_fail("sandbox violation: read-only Dir");
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    int fd = openat(pfd, leaf, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    int saved = errno;
    close(pfd);
    if (fd < 0) {
        if (saved == ELOOP) aion_fail("capability violation: symlink escapes Dir root");
        return -1;
    }
    int64_t off = 0;
    while (off < data.len) {
        ssize_t n = write(fd, data.data + off, (size_t)(data.len - off));
        if (n <= 0) { close(fd); return -1; }
        off += (int64_t)n;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

static int64_t aion_cap_dir_exists(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return 0;
    struct stat st;
    int rc = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
    close(pfd);
    if (rc != 0) return 0;
    if (S_ISLNK(st.st_mode)) aion_fail("capability violation: symlink escapes Dir root");
    return 1;
}

static AionCapDir aion_cap_dir_sub(AionCapDir d, AionStr rel) {
    aion_cap_dir_check(d);
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    int sfd = -1;
    if (pfd >= 0) {
        sfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        close(pfd);
        if (sfd < 0 && (saved == ELOOP || saved == ENOTDIR)) {
            aion_fail("capability violation: symlink escapes Dir root");
        }
    }
    AionStr full = aion_cap_dir_join_safe(d, rel);
    AionCapDir sub = aion_cap_dir_alloc(full, d->readonly, sfd);
    if (sfd < 0) {
        // Missing folder: remember (pinned ancestor, relative path), never the path string.
        AionCapDir anchor = d->anchor != NULL ? d->anchor : d;
        AionStr srel = rel;
        aion_str_inc(srel);
        if (d->anchor != NULL) {
            AionStr p1 = aion_str_concat(d->sub_rel, aion_str_lit("/"));
            aion_str_dec(srel);
            srel = aion_str_concat(p1, rel);
            aion_str_dec(p1);
        }
        aion_cap_dir_inc(anchor);
        sub->anchor = anchor;
        sub->sub_rel = srel;
    }
    return sub;
}

static AionSliceStr aion_cap_dir_list_fd(int dirfd) {
    AionSliceStr out = AionSliceStr_new(0);
    if (dirfd < 0) return out;
    DIR* dp = fdopendir(dirfd);
    if (!dp) { close(dirfd); return out; }
    struct dirent* ent;
    while ((ent = readdir(dp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        int64_t n = (int64_t)strlen(ent->d_name);
        AionStr s = aion_str_alloc(n);
        memcpy((char*)s.data, ent->d_name, (size_t)n);
        AionSliceStr_push(out, s);
        aion_str_dec(s);
    }
    closedir(dp);
    for (int64_t i = 0; i < out->len; i++) {
        for (int64_t j = i + 1; j < out->len; j++) {
            if (aion_str_cmp(out->data[j], out->data[i]) < 0) {
                AionStr tmp = out->data[i];
                out->data[i] = out->data[j];
                out->data[j] = tmp;
            }
        }
    }
    return out;
}

static AionSliceStr aion_cap_dir_list(AionCapDir d) {
    int fd = aion_cap_dir_open_root(d);
    return aion_cap_dir_list_fd(fd);
}

static AionSliceStr aion_cap_dir_list_dir(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return AionSliceStr_new(0);
    int sfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(pfd);
    if (sfd < 0) {
        if (saved == ELOOP || saved == ENOTDIR) {
            aion_fail("capability violation: symlink escapes Dir root");
        }
        return AionSliceStr_new(0);
    }
    return aion_cap_dir_list_fd(sfd);
}

static AionSliceU8 aion_cap_dir_read_bytes(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return AionSliceU8_new(0);
    int fd = openat(pfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(pfd);
    if (fd < 0) {
        if (saved == ELOOP) aion_fail("capability violation: symlink escapes Dir root");
        return AionSliceU8_new(0);
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return AionSliceU8_new(0);
    }
    int64_t sz = (int64_t)st.st_size;
    AionSliceU8 out = AionSliceU8_new(sz);
    int64_t off = 0;
    while (off < sz) {
        ssize_t n = read(fd, out->data + off, (size_t)(sz - off));
        if (n <= 0) break;
        off += (int64_t)n;
    }
    out->len = off;
    close(fd);
    return out;
}

// Zero-copy POSIX mmap read-only slice backed by OS virtual memory (auto-munmap on RC==0, CoW-safe).
static AionSliceU8 aion_cap_dir_mmap_bytes(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return AionSliceU8_new(0);
    int fd = openat(pfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(pfd);
    if (fd < 0) {
        if (saved == ELOOP) aion_fail("capability violation: symlink escapes Dir root");
        return AionSliceU8_new(0);
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return AionSliceU8_new(0);
    }
    int64_t sz = (int64_t)st.st_size;
    aion_mem_track_add(sz);
    void* ptr = mmap(NULL, (size_t)sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (ptr == MAP_FAILED) {
        aion_mem_track_sub(sz);
        return aion_cap_dir_read_bytes(d, rel);
    }
    AionSliceU8 out = (AionSliceU8)aion_rc_alloc((int64_t)sizeof(AionSliceU8Body));
    out->len = sz;
    out->cap = -sz; // Negative cap marks read-only mmap backing (munmap on dec, CoW on mut)
    out->data = (uint8_t*)ptr;
    return out;
}

static AionSliceU8 aion_cap_dir_read_range(AionCapDir d, AionStr rel, int64_t offset, int64_t count) {
    if (offset < 0 || count <= 0) return AionSliceU8_new(0);
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return AionSliceU8_new(0);
    int fd = openat(pfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(pfd);
    if (fd < 0) {
        if (saved == ELOOP) aion_fail("capability violation: symlink escapes Dir root");
        return AionSliceU8_new(0);
    }
    AionSliceU8 out = AionSliceU8_new(count);
    int64_t got = 0;
    while (got < count) {
        ssize_t n = pread(fd, out->data + got, (size_t)(count - got), (off_t)(offset + got));
        if (n <= 0) break;
        got += (int64_t)n;
    }
    out->len = got;
    close(fd);
    return out;
}

static int64_t aion_cap_dir_write_bytes(AionCapDir d, AionStr rel, AionSliceU8 data) {
    aion_cap_dir_check(d);
    if (d->readonly) aion_fail("sandbox violation: read-only Dir");
    if (data == NULL) return -1;
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    int fd = openat(pfd, leaf, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    int saved = errno;
    close(pfd);
    if (fd < 0) {
        if (saved == ELOOP) aion_fail("capability violation: symlink escapes Dir root");
        return -1;
    }
    int64_t off = 0;
    while (off < data->len) {
        ssize_t n = write(fd, data->data + off, (size_t)(data->len - off));
        if (n <= 0) { close(fd); return -1; }
        off += (int64_t)n;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

static int64_t aion_cap_dir_file_size(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    struct stat st;
    int rc = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
    close(pfd);
    if (rc != 0) return -1;
    if (S_ISLNK(st.st_mode)) aion_fail("capability violation: symlink escapes Dir root");
    return (int64_t)st.st_size;
}

static int64_t aion_cap_dir_stat_is_dir(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    struct stat st;
    int rc = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
    close(pfd);
    if (rc != 0) return -1;
    if (S_ISLNK(st.st_mode)) aion_fail("capability violation: symlink escapes Dir root");
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

static int64_t aion_cap_dir_stat_mtime_ms(AionCapDir d, AionStr rel) {
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    struct stat st;
    int rc = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
    close(pfd);
    if (rc != 0) return -1;
    if (S_ISLNK(st.st_mode)) aion_fail("capability violation: symlink escapes Dir root");
#ifdef __APPLE__
    return (int64_t)st.st_mtimespec.tv_sec * 1000LL + (int64_t)(st.st_mtimespec.tv_nsec / 1000000LL);
#else
    return (int64_t)st.st_mtim.tv_sec * 1000LL + (int64_t)(st.st_mtim.tv_nsec / 1000000LL);
#endif
}

static int64_t aion_cap_dir_mkdir_all(AionCapDir d, AionStr rel) {
    aion_cap_dir_check(d);
    if (d->readonly) aion_fail("sandbox violation: read-only Dir");
    aion_cap_dir_validate_rel(rel);
    int cur = aion_cap_dir_open_root(d);
    if (cur < 0 && d->anchor != NULL) {
        AionStr p1 = aion_str_concat(d->sub_rel, aion_str_lit("/"));
        AionStr full = aion_str_concat(p1, rel);
        aion_str_dec(p1);
        int64_t rc = aion_cap_dir_mkdir_all(d->anchor, full);
        aion_str_dec(full);
        return rc;
    }
    if (cur < 0) {
#ifdef AION_SANDBOX_MODE
        return -1;
#else
        // Ensure root itself exists if not yet created (non-sandboxed os.dir("/tmp/..."))
        if (mkdir(d->root.data, 0755) != 0 && errno != EEXIST) return -1;
        cur = aion_cap_dir_open_root(d);
        if (cur < 0) return -1;
#endif
    }
    int64_t pos = 0;
    while (pos < rel.len && rel.data[pos] == '/') pos++;
    while (pos < rel.len) {
        int64_t start = pos;
        while (pos < rel.len && rel.data[pos] != '/') pos++;
        int64_t clen = pos - start;
        while (pos < rel.len && rel.data[pos] == '/') pos++;
        if (clen == 1 && rel.data[start] == '.') continue;
        char comp[1024];
        if ((size_t)clen + 1 > sizeof(comp)) { close(cur); aion_fail("capability violation: path component too long"); }
        memcpy(comp, rel.data + start, (size_t)clen);
        comp[clen] = '\0';
        if (mkdirat(cur, comp, 0755) != 0 && errno != EEXIST) {
            close(cur);
            return -1;
        }
        int next_fd = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        close(cur);
        if (next_fd < 0) {
            if (saved == ELOOP || saved == ENOTDIR) aion_fail("capability violation: symlink escapes Dir root");
            return -1;
        }
        cur = next_fd;
    }
    close(cur);
    return 0;
}

static int64_t aion_cap_dir_remove(AionCapDir d, AionStr rel) {
    aion_cap_dir_check(d);
    if (d->readonly) aion_fail("sandbox violation: read-only Dir");
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    struct stat st;
    if (fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) { close(pfd); return -1; }
    if (S_ISLNK(st.st_mode)) { close(pfd); aion_fail("capability violation: symlink escapes Dir root"); }
    int rc = unlinkat(pfd, leaf, S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0);
    close(pfd);
    return rc == 0 ? 0 : -1;
}

static int64_t aion_cap_dir_rename(AionCapDir d, AionStr old_rel, AionStr new_rel) {
    aion_cap_dir_check(d);
    if (d->readonly) aion_fail("sandbox violation: read-only Dir");
    char old_leaf[1024];
    char new_leaf[1024];
    int opfd = aion_cap_dir_open_parent(d, old_rel, old_leaf, sizeof(old_leaf));
    if (opfd < 0) return -1;
    int npfd = aion_cap_dir_open_parent(d, new_rel, new_leaf, sizeof(new_leaf));
    if (npfd < 0) { close(opfd); return -1; }
    struct stat st;
    if (fstatat(opfd, old_leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
        close(opfd); close(npfd);
        aion_fail("capability violation: symlink escapes Dir root");
    }
    int rc = renameat(opfd, old_leaf, npfd, new_leaf);
    close(opfd);
    close(npfd);
    return rc == 0 ? 0 : -1;
}

static int64_t aion_cap_dir_write_atomic(AionCapDir d, AionStr rel, AionSliceU8 data) {
    aion_cap_dir_check(d);
    if (d->readonly) aion_fail("sandbox violation: read-only Dir");
    if (data == NULL) return -1;
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    // A fresh name per call and O_EXCL: concurrent calls never share a temp file
    // and an existing file is never truncated.
    static uint64_t aion_write_atomic_seq = 0;
    char tmp_leaf[1100];
    int fd = -1;
    for (int attempt = 0; attempt < 16 && fd < 0; attempt++) {
        uint64_t seq = __atomic_add_fetch(&aion_write_atomic_seq, 1ULL, __ATOMIC_RELAXED);
        int n = snprintf(tmp_leaf, sizeof(tmp_leaf), ".%s.aion.tmp.%d.%llu", leaf, (int)getpid(), (unsigned long long)seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp_leaf)) break;
        fd = openat(pfd, tmp_leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd < 0 && errno != EEXIST) break;
    }
    if (fd < 0) { close(pfd); return -1; }
    int64_t off = 0;
    while (off < data->len) {
        ssize_t n = write(fd, data->data + off, (size_t)(data->len - off));
        if (n <= 0) { close(fd); unlinkat(pfd, tmp_leaf, 0); close(pfd); return -1; }
        off += (int64_t)n;
    }
    if (fsync(fd) != 0) { close(fd); unlinkat(pfd, tmp_leaf, 0); close(pfd); return -1; }
    if (close(fd) != 0) { unlinkat(pfd, tmp_leaf, 0); close(pfd); return -1; }
    int rc = renameat(pfd, tmp_leaf, pfd, leaf);
    if (rc != 0) unlinkat(pfd, tmp_leaf, 0);
    close(pfd);
    return rc == 0 ? 0 : -1;
}

static int64_t aion_cap_dir_open(AionCapDir d, AionStr rel, int64_t mode) {
    aion_cap_dir_check(d);
    if (mode < 0 || mode > 3) aion_fail("capability violation: invalid Dir.open mode");
    if (mode > 0 && d->readonly) aion_fail("sandbox violation: read-only Dir");
    char leaf[1024];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
    if (mode == 1) flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC;
    else if (mode == 2) flags = O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC;
    else if (mode == 3) flags = O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC;
    int fd = openat(pfd, leaf, flags, 0644);
    int saved = errno;
    close(pfd);
    if (fd < 0) {
        if (saved == ELOOP) aion_fail("capability violation: symlink escapes Dir root");
        return -1;
    }
    int64_t handle = aion_dir_fd_alloc(d->dir_id, fd, mode > 0 ? 1 : 0);
    if (handle < 0) {
        close(fd);
        return -1;
    }
    return handle;
}

static AionSliceU8 aion_cap_dir_fd_read(AionCapDir d, int64_t fd, int64_t max_bytes) {
    if (max_bytes < 0) max_bytes = 0;
    AionSliceU8 out = AionSliceU8_new(max_bytes);
    out->len = 0;
    AionDirFdSlot* slot;
    int os_fd = aion_dir_fd_get(d, fd, 0, &slot);
    ssize_t n = max_bytes > 0 ? read(os_fd, out->data, (size_t)max_bytes) : 0;
    aion_dir_fd_put(slot);
    if (n > 0) out->len = (int64_t)n;
    return out;
}

static int64_t aion_cap_dir_fd_write(AionCapDir d, int64_t fd, AionSliceU8 data) {
    AionDirFdSlot* slot;
    int os_fd = aion_dir_fd_get(d, fd, 1, &slot);
    int64_t total = 0;
    while (data != NULL && total < data->len) {
        ssize_t n = write(os_fd, data->data + total, (size_t)(data->len - total));
        if (n <= 0) break;
        total += (int64_t)n;
    }
    aion_dir_fd_put(slot);
    if (data == NULL) return -1;
    return total > 0 || data->len == 0 ? total : -1;
}

static int64_t aion_cap_dir_fd_seek(AionCapDir d, int64_t fd, int64_t offset, int64_t whence) {
    AionDirFdSlot* slot;
    int os_fd = aion_dir_fd_get(d, fd, 0, &slot);
    int w = SEEK_SET;
    if (whence == 1) w = SEEK_CUR;
    else if (whence == 2) w = SEEK_END;
    off_t pos = lseek(os_fd, (off_t)offset, w);
    aion_dir_fd_put(slot);
    return pos < 0 ? -1 : (int64_t)pos;
}

static int64_t aion_cap_dir_fd_fsync(AionCapDir d, int64_t fd) {
    AionDirFdSlot* slot;
    int os_fd = aion_dir_fd_get(d, fd, 1, &slot);
    int rc = fsync(os_fd);
    aion_dir_fd_put(slot);
    return rc == 0 ? 0 : -1;
}

static int64_t aion_cap_dir_fd_close(AionCapDir d, int64_t fd) {
    return aion_dir_fd_release(d, fd);
}

#include <signal.h>
#include <fcntl.h>
#include <pthread.h>

static AionSliceStr aion_cap_exec_fail(const char* msg) {
    AionSliceStr res = AionSliceStr_new(0);
    AionSliceStr_push(res, aion_str_lit("-1")); AionSliceStr_push(res, aion_str_lit("")); AionSliceStr_push(res, aion_str_lit(msg));
    return res;
}

typedef struct { char* data; size_t len, cap; } AionExecBuf;

// Ends the child and collects it. One we may not end (it runs as another user) is left alone.
static void aion_exec_end(pid_t pid) {
    if (kill(pid, SIGKILL) != 0 && errno == EPERM) return;
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}

// Room for want bytes; over the memory cap the child is ended before we exit.
static void aion_exec_buf_grow(AionExecBuf* b, size_t want, pid_t pid) {
    size_t cap = b->cap ? b->cap : 1024;
    while (cap < want) {
        if (cap > SIZE_MAX / 2) aion_fail("exec output buffer overflow");
        cap *= 2;
    }
    if (cap == b->cap) return;
#ifdef AION_MAX_MEM_BYTES
    int64_t need = aion_live_bytes + (int64_t)(cap - b->cap);
    if (pid > 0 && need > AION_MAX_MEM_BYTES) {
        aion_exec_end(pid);
        aion_mem_over(need);
    }
#else
    (void)pid;
#endif
    aion_mem_track_add((int64_t)(cap - b->cap));
    b->data = (char*)aion_xrealloc(b->data, cap);
    b->cap = cap;
}

static void aion_exec_buf_push(AionSliceStr res, AionExecBuf* b) {
    AionStr s = aion_str_alloc((int64_t)b->len);
    if (b->len > 0) memcpy((char*)s.data, b->data, b->len);
    AionSliceStr_push(res, s); aion_str_dec(s);
    aion_mem_track_sub((int64_t)b->cap);
    free(b->data);
}

// Milliseconds until the deadline, for poll: -1 without one, 0 when it has passed.
static int aion_exec_left_ms(int64_t deadline) {
    if (deadline < 0) return -1;
    int64_t left = deadline - aion_time_ms();
    return left <= 0 ? 0 : left > INT32_MAX ? INT32_MAX : (int)left;
}

// chdir_fd >= 0: the child runs in that folder (fchdir); the call closes it. show: the child
// writes to our own output. limit_ms > 0: the child is ended then, and a 4th entry says so.
static AionSliceStr aion_cap_exec_impl(AionCapExec ex, AionStr prog, AionSliceStr args, int chdir_fd, const char* stdin_data, int64_t stdin_len, int show, int64_t limit_ms) {
    aion_cap_check_token(ex._token, "capability violation: uninitialized Exec ticket");
#if defined(AION_SANDBOX_MODE) && !defined(AION_SANDBOX_ALLOW_EXEC)
    (void)prog; (void)args; (void)stdin_data; (void)stdin_len; (void)show; (void)limit_ms;
    if (chdir_fd >= 0) close(chdir_fd);
    aion_fail("sandbox violation: exec capability denied");
#endif
    int has_nul = prog.len > 0 && memchr(prog.data, 0, (size_t)prog.len) != NULL;
    for (int64_t i = 0; args != NULL && i < args->len && !has_nul; i++) {
        if (args->data[i].len > 0 && memchr(args->data[i].data, 0, (size_t)args->data[i].len) != NULL) has_nul = 1;
    }
    if (prog.len <= 0 || has_nul) {
        if (chdir_fd >= 0) close(chdir_fd);
        return aion_cap_exec_fail(prog.len <= 0 ? "empty program" : "NUL byte in program or argument");
    }
    int out_pipe[2], err_pipe[2], in_pipe[2], exec_err_pipe[2];
    int has_in = (stdin_data != NULL);
    if (aion_pipe_cloexec(out_pipe) != 0) { if (chdir_fd >= 0) close(chdir_fd); return aion_cap_exec_fail("pipe failed"); }
    if (aion_pipe_cloexec(err_pipe) != 0) { close(out_pipe[0]); close(out_pipe[1]); if (chdir_fd >= 0) close(chdir_fd); return aion_cap_exec_fail("pipe failed"); }
    if (aion_pipe_cloexec(exec_err_pipe) != 0) { close(out_pipe[0]); close(out_pipe[1]); close(err_pipe[0]); close(err_pipe[1]); if (chdir_fd >= 0) close(chdir_fd); return aion_cap_exec_fail("pipe failed"); }
    if (has_in && aion_pipe_cloexec(in_pipe) != 0) {
        close(out_pipe[0]); close(out_pipe[1]); close(err_pipe[0]); close(err_pipe[1]); close(exec_err_pipe[0]); close(exec_err_pipe[1]);
        if (chdir_fd >= 0) close(chdir_fd);
        return aion_cap_exec_fail("pipe failed");
    }
    AionSliceStr res = AionSliceStr_new(0);

    int64_t argc = args ? args->len : 0;
    char** argv = (char**)aion_scratch_alloc(argc + 2, (int64_t)sizeof(char*), 0);
    char* prog_c = (char*)aion_scratch_alloc(prog.len + 1, 1, 0);
    memcpy(prog_c, prog.data, (size_t)prog.len);
    prog_c[prog.len] = '\0';
    argv[0] = prog_c;
    for (int64_t i = 0; i < argc; i++) {
        AionStr a = args->data[i];
        char* ac = (char*)aion_scratch_alloc(a.len + 1, 1, 0);
        if (a.len > 0) memcpy(ac, a.data, (size_t)a.len);
        ac[a.len] = '\0';
        argv[i + 1] = ac;
    }
    argv[argc + 1] = NULL;

    int64_t deadline = -1;
    if (limit_ms > 0) {
        int64_t now = aion_time_ms();
        if (limit_ms <= INT64_MAX - now) deadline = now + limit_ms;
    }
    if (show) fflush(stdout);
    // Started with SIGCHLD ignored, Linux would throw the exit codes of our children away.
    struct sigaction chld;
    if (sigaction(SIGCHLD, NULL, &chld) == 0 && chld.sa_handler == SIG_IGN) signal(SIGCHLD, SIG_DFL);
    pid_t pid = fork();
    if (pid == 0) {
        if (has_in) dup2(in_pipe[0], STDIN_FILENO);
        if (!show) {
            dup2(out_pipe[1], STDOUT_FILENO);
            dup2(err_pipe[1], STDERR_FILENO);
        }
        if (chdir_fd >= 0 && fchdir(chdir_fd) != 0) {
            int err = errno;
            ssize_t _w = write(exec_err_pipe[1], &err, sizeof(err)); (void)_w;
            _exit(127);
        }
        aion_exec_child_close_fds(exec_err_pipe[1]);
        execvp(argv[0], argv);
        int err = errno;
        ssize_t _w = write(exec_err_pipe[1], &err, sizeof(err)); (void)_w;
        _exit(127);
    }

    aion_scratch_free(argv[0], prog.len + 1, 1);
    for (int64_t i = 0; i < argc; i++) aion_scratch_free(argv[i + 1], args->data[i].len + 1, 1);
    aion_scratch_free(argv, argc + 2, (int64_t)sizeof(char*));
    if (chdir_fd >= 0) close(chdir_fd);

    close(out_pipe[1]);
    close(err_pipe[1]);
    close(exec_err_pipe[1]);
    if (has_in) close(in_pipe[0]);
    if (pid < 0) {
        close(out_pipe[0]); close(err_pipe[0]); close(exec_err_pipe[0]);
        if (has_in) close(in_pipe[1]);
        AionSliceStr_push(res, aion_str_lit("-1")); AionSliceStr_push(res, aion_str_lit("")); AionSliceStr_push(res, aion_str_lit("fork failed"));
        return res;
    }

    // A child that exits without reading its input must not kill us: block SIGPIPE
    // in this thread only, and consume one raised by our own write before unblocking.
    sigset_t pipe_set, old_mask;
    int in_open = has_in && stdin_len > 0;
    if (has_in) {
        sigemptyset(&pipe_set);
        sigaddset(&pipe_set, SIGPIPE);
        pthread_sigmask(SIG_BLOCK, &pipe_set, &old_mask);
#ifdef F_SETNOSIGPIPE
        fcntl(in_pipe[1], F_SETNOSIGPIPE, 1);  // macOS may deliver SIGPIPE to another thread
#endif
        fcntl(in_pipe[1], F_SETFL, O_NONBLOCK);
        if (!in_open) close(in_pipe[1]);
    }

    // Input and output move together: a child may answer before it has read everything.
    AionExecBuf bufs[2] = {{NULL, 0, 0}, {NULL, 0, 0}};
    int out_fds[2] = {out_pipe[0], err_pipe[0]};
    int live[2] = {!show, !show};
    int64_t in_off = 0;
    int timed_out = 0;
    while (live[0] || live[1] || in_open) {
        struct pollfd pfds[3];
        for (int i = 0; i < 2; i++) { pfds[i].fd = live[i] ? out_fds[i] : -1; pfds[i].events = POLLIN; pfds[i].revents = 0; }
        pfds[2].fd = in_open ? in_pipe[1] : -1; pfds[2].events = POLLOUT; pfds[2].revents = 0;
        int left = aion_exec_left_ms(deadline);
        if (left == 0) { timed_out = 1; break; }
        if (poll(pfds, 3, left) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < 2; i++) {
            if (!live[i] || pfds[i].revents == 0) continue;
            aion_exec_buf_grow(&bufs[i], bufs[i].len + 4096, pid);
            ssize_t n = read(out_fds[i], bufs[i].data + bufs[i].len, bufs[i].cap - bufs[i].len);
            if (n > 0) bufs[i].len += (size_t)n;
            else if (n == 0 || errno != EINTR) live[i] = 0;
        }
        if (in_open && pfds[2].revents != 0) {
            ssize_t n = write(in_pipe[1], stdin_data + in_off, (size_t)(stdin_len - in_off));
            if (n > 0) in_off += (int64_t)n;
            if (in_off == stdin_len || (n <= 0 && errno != EAGAIN && errno != EINTR)) {
                close(in_pipe[1]);
                in_open = 0;
            }
        }
    }
    if (timed_out) aion_exec_end(pid);  // before its pipes close, so that it ends by this
    if (in_open) close(in_pipe[1]);
    if (has_in) {
        sigset_t pend;
        sigpending(&pend);
        if (sigismember(&pend, SIGPIPE) && !sigismember(&old_mask, SIGPIPE)) {
            int got;
            sigwait(&pipe_set, &got);
        }
        pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
    }
    close(out_pipe[0]);
    close(err_pipe[0]);

    // The output is over, the child may not be: wait for it, to the deadline at most.
    int status = -1;  // no exit code
    pid_t gone = timed_out ? pid : 0;
    for (int nap = 1; deadline >= 0 && !timed_out; nap = nap < 20 ? nap * 2 : 20) {
        gone = waitpid(pid, &status, WNOHANG);
        if (gone == pid || (gone < 0 && errno != EINTR)) break;
        int left = aion_exec_left_ms(deadline);
        if (left == 0) { timed_out = 1; aion_exec_end(pid); }
        else poll(NULL, 0, nap < left ? nap : left);
    }
    if (!timed_out && gone != pid) while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}

    int exec_errno = 0;
    ssize_t en = read(exec_err_pipe[0], &exec_errno, sizeof(exec_errno));
    close(exec_err_pipe[0]);

    int64_t code = -1;
    if (en == (ssize_t)sizeof(exec_errno)) {
        const char* em = strerror(exec_errno);
        bufs[1].len = strlen(em);
        aion_exec_buf_grow(&bufs[1], bufs[1].len, 0);
        memcpy(bufs[1].data, em, bufs[1].len);
    } else if (timed_out) {
        code = 128 + SIGKILL;
    } else if (WIFEXITED(status)) {
        code = (int64_t)WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        code = 128 + (int64_t)WTERMSIG(status);
    }

    AionStr code_s = aion_i64_to_str(code);
    AionSliceStr_push(res, code_s); aion_str_dec(code_s);
    aion_exec_buf_push(res, &bufs[0]);
    aion_exec_buf_push(res, &bufs[1]);
    if (timed_out) AionSliceStr_push(res, aion_str_lit("timeout"));
    return res;
}

static AionSliceStr aion_cap_exec_run_capture(AionCapExec ex, AionStr prog, AionSliceStr args) {
    return aion_cap_exec_impl(ex, prog, args, -1, NULL, 0, 0, 0);
}

static AionSliceStr aion_cap_exec_run_capture_dir(AionCapExec ex, AionStr prog, AionSliceStr args, AionCapDir dir) {
    aion_cap_dir_check(dir);
    int dfd = aion_cap_dir_open_root(dir);
    if (dfd < 0) return aion_cap_exec_fail("Dir folder not available");
    return aion_cap_exec_impl(ex, prog, args, dfd, NULL, 0, 0, 0);
}

static AionSliceStr aion_cap_exec_run_capture_in(AionCapExec ex, AionStr prog, AionSliceStr args, AionStr stdin_data) {
    return aion_cap_exec_impl(ex, prog, args, -1, stdin_data.data, stdin_data.len, 0, 0);
}

static AionSliceStr aion_cap_exec_run_opts(AionCapExec ex, AionStr prog, AionSliceStr args, int64_t has_in, AionStr in_data, int64_t show, int64_t limit_ms) {
    return aion_cap_exec_impl(ex, prog, args, -1, !has_in ? NULL : in_data.data ? in_data.data : "", in_data.len, show != 0, limit_ms);
}

static AionSliceStr aion_cap_exec_run_dir_opts(AionCapExec ex, AionStr prog, AionSliceStr args, AionCapDir dir, int64_t has_in, AionStr in_data, int64_t show, int64_t limit_ms) {
    aion_cap_dir_check(dir);
    int dfd = aion_cap_dir_open_root(dir);
    if (dfd < 0) return aion_cap_exec_fail("Dir folder not available");
    return aion_cap_exec_impl(ex, prog, args, dfd, !has_in ? NULL : in_data.data ? in_data.data : "", in_data.len, show != 0, limit_ms);
}
#endif // !AION_SIM_MODE

static inline int64_t aion_cap_io_println(AionStr s) {
    aion_print_s(s);
    aion_print_str("\n");
    fflush(stdout);
    return 0;
}

#ifndef AION_SIM_MODE
#if defined(__APPLE__)
extern int pthread_fchdir_np(int fd); // per-thread working directory (libSystem, macOS 10.12+)
#endif

static int64_t aion_unix_open(AionCapDir d, AionStr rel, int listening) {
#ifdef AION_SANDBOX_MODE
    (void)d; (void)rel; (void)listening;
    aion_fail("sandbox violation: unix domain sockets are denied in sandbox");
#endif
    aion_cap_dir_check(d);
    if (d->readonly) aion_fail("sandbox violation: unix socket on read-only Dir");
    char leaf[256];
    int pfd = aion_cap_dir_open_parent(d, rel, leaf, sizeof(leaf));
    if (pfd < 0) return -1;
    struct stat st;
    int exists = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0;
    if (strcmp(leaf, ".") == 0 || (exists && !S_ISSOCK(st.st_mode)) || (!exists && !listening) ||
        (exists && listening && unlinkat(pfd, leaf, 0) != 0)) {
        close(pfd);
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int fd = aion_socket_cloexec(AF_UNIX, SOCK_STREAM);
    int rc = -1;
    if (fd >= 0) {
#if defined(__linux__)
        // /proc/self/fd/N resolves to the inode N names, so no path is walked again.
        int tfd = listening ? -1 : openat(pfd, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        int n = listening ? snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/self/fd/%d/%s", pfd, leaf)
                          : snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/self/fd/%d", tfd);
        if ((listening || (tfd >= 0 && fstat(tfd, &st) == 0 && S_ISSOCK(st.st_mode))) &&
            n > 0 && (size_t)n < sizeof(addr.sun_path)) {
            rc = listening ? bind(fd, (struct sockaddr*)&addr, sizeof(addr)) : connect(fd, (struct sockaddr*)&addr, sizeof(addr));
        }
        if (tfd >= 0) close(tfd);
#elif defined(__APPLE__)
        size_t n = strlen(leaf);
        if (n < sizeof(addr.sun_path) && pthread_fchdir_np(pfd) == 0) {
            memcpy(addr.sun_path, leaf, n + 1);
            rc = listening ? bind(fd, (struct sockaddr*)&addr, sizeof(addr)) : connect(fd, (struct sockaddr*)&addr, sizeof(addr));
            if (pthread_fchdir_np(-1) != 0) aion_fail("runtime: cannot restore the thread working directory");
        }
#endif
        if (rc == 0 && listening) rc = listen(fd, 32);
        if (rc != 0) { close(fd); fd = -1; }
    }
    close(pfd);
    return fd < 0 ? -1 : aion_net_fd_alloc(fd);
}

static int64_t aion_unix_listen(AionCapDir d, AionStr rel) { return aion_unix_open(d, rel, 1); }
static int64_t aion_unix_connect(AionCapDir d, AionStr rel) { return aion_unix_open(d, rel, 0); }
#endif // !AION_SIM_MODE
typedef struct AionStruct_Unit AionStruct_Unit;
typedef struct AionSlice_UnitBody* AionSlice_Unit;
static inline void aion_struct_Unit_inc(AionStruct_Unit x);
static inline void aion_struct_Unit_dec(AionStruct_Unit x);
static inline void AionSlice_Unit_inc(AionSlice_Unit s);
static inline void AionSlice_Unit_dec(AionSlice_Unit s);
static inline void aion_ref_Unit_inc(AionStruct_Unit* p);
static inline void aion_ref_Unit_dec(AionStruct_Unit* p);
AION_DEFINE_SLICE(AionSlice_Ref_Unit, AionStruct_Unit*, NULL, aion_ref_Unit_inc(_e), aion_ref_Unit_dec(_e))
struct AionStruct_Unit {
    uint8_t _empty;
};

static inline void aion_struct_Unit_inc(AionStruct_Unit x) {
    (void)x;
}
static inline void aion_struct_Unit_dec(AionStruct_Unit x) {
    (void)x;
}
static inline AionStruct_Unit* aion_ref_Unit_new(AionStruct_Unit init) {
    AionStruct_Unit* p = (AionStruct_Unit*)aion_rc_alloc((int64_t)sizeof(AionStruct_Unit));
    aion_struct_Unit_inc(init);
    *p = init;
    return p;
}
static inline void aion_ref_Unit_inc(AionStruct_Unit* p) {
    if (p != NULL) aion_rc_inc(p);
}
static void aion_ref_Unit_destroy(void* _raw) {
    AionStruct_Unit* p = (AionStruct_Unit*)_raw;
    aion_struct_Unit_dec(*p);
    aion_ref_free_header(p);
}
static inline void aion_ref_Unit_dec(AionStruct_Unit* p) {
    if (p != NULL && aion_rc_dec_check(p)) {
        aion_drop_run((void*)p, aion_ref_Unit_destroy);
    }
}
static inline void aion_ref_Unit_dec_void(void* p) { aion_ref_Unit_dec((AionStruct_Unit*)p); }
AION_DEFINE_SLICE(AionSlice_Unit, AionStruct_Unit, ((AionStruct_Unit){0}), aion_struct_Unit_inc(_e), aion_struct_Unit_dec(_e))

static int64_t aion_fn_validate_balances(AionSliceI64 v_balances);
static int64_t aion_fn_apply_batch(AionSliceI64* restrict v_balances, AionSliceI64 v_srcs, AionSliceI64 v_dsts, AionSliceI64 v_amounts, AionSliceI64* restrict v_statuses);
static int64_t aion_fn_apply_batch_entry(AionSliceI64* restrict v_balances, AionSliceI64 v_srcs, AionSliceI64 v_dsts, AionSliceI64 v_amounts, AionSliceI64* restrict v_statuses);
static int64_t aion_main(void);

static int64_t aion_fn_validate_balances(AionSliceI64 v_balances) {
    aion_trace_push("validate_balances", "aion/ledger.ao", 53LL);
    if (AION_UNLIKELY(!((({ AionSliceI64 _lv = (v_balances); _lv != NULL ? _lv->len : 0LL; }) <= 65536LL)))) aion_fail("precondition failed in validate_balances (line 54)");
    int64_t v_i = 0LL;
    while ((v_i < ({ AionSliceI64 _lv = (v_balances); _lv != NULL ? _lv->len : 0LL; }))) {
        int64_t v_b = AionSliceI64_get_unchecked(v_balances, v_i);
        if ((((v_b < 0LL)) || ((v_b > 1000000000000LL)))) {
            {
                int64_t _ret = 6LL;
                aion_trace_pop();
                return _ret;
            }
        }
        v_i = ((int64_t)((v_i) + (1LL)));
    }
    {
        int64_t _ret = 0LL;
        aion_trace_pop();
        return _ret;
    }
    aion_trace_pop();
    return 0;
}

static int64_t aion_fn_apply_batch(AionSliceI64* restrict v_balances, AionSliceI64 v_srcs, AionSliceI64 v_dsts, AionSliceI64 v_amounts, AionSliceI64* restrict v_statuses) {
    aion_trace_push("apply_batch", "aion/ledger.ao", 99LL);
    int _aion_cg __attribute__((cleanup(aion_call_guard_exit))) = aion_call_guard_enter(); (void)_aion_cg;
    if (AION_UNLIKELY(!((({ AionSliceI64 _lv = ((*v_balances)); _lv != NULL ? _lv->len : 0LL; }) <= 65536LL)))) aion_fail("precondition failed in apply_batch (line 100)");
    if (AION_UNLIKELY(!((({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }) <= 65536LL)))) aion_fail("precondition failed in apply_batch (line 101)");
    if (AION_UNLIKELY(!((({ AionSliceI64 _lv = (v_dsts); _lv != NULL ? _lv->len : 0LL; }) == ({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }))))) aion_fail("precondition failed in apply_batch (line 102)");
    if (AION_UNLIKELY(!((({ AionSliceI64 _lv = (v_amounts); _lv != NULL ? _lv->len : 0LL; }) == ({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }))))) aion_fail("precondition failed in apply_batch (line 103)");
    if (AION_UNLIKELY(!((({ AionSliceI64 _lv = ((*v_statuses)); _lv != NULL ? _lv->len : 0LL; }) == ({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }))))) aion_fail("precondition failed in apply_batch (line 104)");
    aion_trace_set_line(109LL);
    if ((({ AionSliceI64 _ka_1 = (*v_balances); AionSliceI64_inc(_ka_1); int64_t _rr2 = aion_fn_validate_balances(_ka_1); AionSliceI64_dec(_ka_1); _rr2; }) != 0LL)) {
        {
            int64_t _ret = -1LL;
            aion_trace_pop();
            return _ret;
        }
    }
    int64_t v_n_acc = ({ AionSliceI64 _lv = ((*v_balances)); _lv != NULL ? _lv->len : 0LL; });
    int64_t v_n_tx = ({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; });
    int64_t v_accepted = 0LL;
    int64_t v_i = 0LL;
    while ((v_i < v_n_tx)) {
        int64_t v_s = AionSliceI64_get_unchecked(v_srcs, v_i);
        int64_t v_d = AionSliceI64_get_unchecked(v_dsts, v_i);
        int64_t v_amt = AionSliceI64_get_unchecked(v_amounts, v_i);
        if ((((((((v_s < 0LL)) || ((v_s >= v_n_acc)))) || ((v_d < 0LL)))) || ((v_d >= v_n_acc)))) {
            aion_trace_set_line(127LL);
            { int64_t _ix = v_i; int64_t _iv = 2LL; AionSliceI64_set_unchecked(AionSliceI64_cow(v_statuses), _ix, _iv); }
        } else {
            if ((v_s == v_d)) {
                aion_trace_set_line(129LL);
                { int64_t _ix = v_i; int64_t _iv = 3LL; AionSliceI64_set_unchecked(AionSliceI64_cow(v_statuses), _ix, _iv); }
            } else {
                if ((((v_amt <= 0LL)) || ((v_amt > 1000000000000LL)))) {
                    aion_trace_set_line(131LL);
                    { int64_t _ix = v_i; int64_t _iv = 1LL; AionSliceI64_set_unchecked(AionSliceI64_cow(v_statuses), _ix, _iv); }
                } else {
                    int64_t v_sb = AionSliceI64_get_unchecked((*v_balances), v_s);
                    int64_t v_db = AionSliceI64_get_unchecked((*v_balances), v_d);
                    if ((((((((v_sb < 0LL)) || ((v_sb > 1000000000000LL)))) || ((v_db < 0LL)))) || ((v_db > 1000000000000LL)))) {
                        {
                            int64_t _ret = -1LL;
                            aion_trace_pop();
                            return _ret;
                        }
                    }
                    if ((v_sb < v_amt)) {
                        aion_trace_set_line(139LL);
                        { int64_t _ix = v_i; int64_t _iv = 4LL; AionSliceI64_set_unchecked(AionSliceI64_cow(v_statuses), _ix, _iv); }
                    } else {
                        if ((((int64_t)((1000000000000LL) - (v_db))) < v_amt)) {
                            aion_trace_set_line(141LL);
                            { int64_t _ix = v_i; int64_t _iv = 5LL; AionSliceI64_set_unchecked(AionSliceI64_cow(v_statuses), _ix, _iv); }
                        } else {
                            aion_trace_set_line(144LL);
                            { int64_t _ix = v_s; int64_t _iv = ((int64_t)((v_sb) - (v_amt))); AionSliceI64_set_unchecked(AionSliceI64_cow(v_balances), _ix, _iv); }
                            aion_trace_set_line(149LL);
                            { int64_t _ix = v_d; int64_t _iv = ((int64_t)((v_db) + (v_amt))); AionSliceI64_set_unchecked(AionSliceI64_cow(v_balances), _ix, _iv); }
                            aion_trace_set_line(154LL);
                            { int64_t _ix = v_i; int64_t _iv = 0LL; AionSliceI64_set_unchecked(AionSliceI64_cow(v_statuses), _ix, _iv); }
                            v_accepted = ((int64_t)((v_accepted) + (1LL)));
                        }
                    }
                }
            }
        }
        v_i = ((int64_t)((v_i) + (1LL)));
    }
    {
        int64_t _ret = v_accepted;
        aion_trace_pop();
        return _ret;
    }
    aion_trace_pop();
    return 0;
}

static int64_t aion_fn_apply_batch_entry(AionSliceI64* restrict v_balances, AionSliceI64 v_srcs, AionSliceI64 v_dsts, AionSliceI64 v_amounts, AionSliceI64* restrict v_statuses) {
    aion_trace_push("apply_batch_entry", "aion/ledger.ao", 165LL);
    int _aion_cg __attribute__((cleanup(aion_call_guard_exit))) = aion_call_guard_enter(); (void)_aion_cg;
    if ((((({ AionSliceI64 _lv = ((*v_balances)); _lv != NULL ? _lv->len : 0LL; }) > 65536LL)) || ((({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }) > 65536LL)))) {
        {
            int64_t _ret = -2LL;
            aion_trace_pop();
            return _ret;
        }
    }
    if ((((((({ AionSliceI64 _lv = (v_dsts); _lv != NULL ? _lv->len : 0LL; }) != ({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }))) || ((({ AionSliceI64 _lv = (v_amounts); _lv != NULL ? _lv->len : 0LL; }) != ({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }))))) || ((({ AionSliceI64 _lv = ((*v_statuses)); _lv != NULL ? _lv->len : 0LL; }) != ({ AionSliceI64 _lv = (v_srcs); _lv != NULL ? _lv->len : 0LL; }))))) {
        {
            int64_t _ret = -2LL;
            aion_trace_pop();
            return _ret;
        }
    }
    aion_trace_set_line(176LL);
    {
        int64_t _ret = ({ AionSliceI64* _mp_4 = v_balances; AionSliceI64 _ka_5 = v_srcs; AionSliceI64_inc(_ka_5); AionSliceI64 _ka_6 = v_dsts; AionSliceI64_inc(_ka_6); AionSliceI64 _ka_7 = v_amounts; AionSliceI64_inc(_ka_7); AionSliceI64* _mp_8 = v_statuses; if (_mp_4 != NULL && (void*)_mp_4 == (void*)_mp_8) aion_fail("exclusivity violation: aliased mut arguments in call to apply_batch"); int64_t _rr9 = aion_fn_apply_batch(_mp_4, _ka_5, _ka_6, _ka_7, _mp_8); AionSliceI64_dec(_ka_7); AionSliceI64_dec(_ka_6); AionSliceI64_dec(_ka_5); _rr9; });
        aion_trace_pop();
        return _ret;
    }
    aion_trace_pop();
    return 0;
}

static int64_t aion_main(void) {
    aion_trace_push("main", "aion/ledger.ao", 179LL);
    int _aion_cg __attribute__((cleanup(aion_call_guard_exit))) = aion_call_guard_enter(); (void)_aion_cg;
    aion_trace_set_line(180LL);
    AionSliceI64 _t_11 = AionSliceI64_new(2LL);
    AionSliceI64 v_bals = _t_11;
    aion_trace_set_line(181LL);
    { int64_t _ix = 0LL; int64_t _iv = 100LL; AionSliceI64_set_unchecked(AionSliceI64_cow(&v_bals), _ix, _iv); }
    aion_trace_set_line(182LL);
    { int64_t _ix = 1LL; int64_t _iv = 50LL; AionSliceI64_set_unchecked(AionSliceI64_cow(&v_bals), _ix, _iv); }
    aion_trace_set_line(183LL);
    AionSliceI64 _t_12 = AionSliceI64_new(1LL);
    AionSliceI64 v_srcs = _t_12;
    aion_trace_set_line(184LL);
    AionSliceI64 _t_13 = AionSliceI64_new(1LL);
    AionSliceI64 v_dsts = _t_13;
    aion_trace_set_line(185LL);
    AionSliceI64 _t_14 = AionSliceI64_new(1LL);
    AionSliceI64 v_amts = _t_14;
    aion_trace_set_line(186LL);
    AionSliceI64 _t_15 = AionSliceI64_new(1LL);
    AionSliceI64 v_stats = _t_15;
    aion_trace_set_line(187LL);
    { int64_t _ix = 0LL; int64_t _iv = 0LL; AionSliceI64_set_unchecked(AionSliceI64_cow(&v_srcs), _ix, _iv); }
    aion_trace_set_line(188LL);
    { int64_t _ix = 0LL; int64_t _iv = 1LL; AionSliceI64_set_unchecked(AionSliceI64_cow(&v_dsts), _ix, _iv); }
    aion_trace_set_line(189LL);
    { int64_t _ix = 0LL; int64_t _iv = 25LL; AionSliceI64_set_unchecked(AionSliceI64_cow(&v_amts), _ix, _iv); }
    aion_trace_set_line(190LL);
    int64_t v_n = ({ AionSliceI64* _mp_15 = &v_bals; AionSliceI64 _ka_16 = v_srcs; AionSliceI64_inc(_ka_16); AionSliceI64 _ka_17 = v_dsts; AionSliceI64_inc(_ka_17); AionSliceI64 _ka_18 = v_amts; AionSliceI64_inc(_ka_18); AionSliceI64* _mp_19 = &v_stats; if (_mp_15 != NULL && (void*)_mp_15 == (void*)_mp_19) aion_fail("exclusivity violation: aliased mut arguments in call to apply_batch_entry"); int64_t _rr20 = aion_fn_apply_batch_entry(_mp_15, _ka_16, _ka_17, _ka_18, _mp_19); AionSliceI64_dec(_ka_18); AionSliceI64_dec(_ka_17); AionSliceI64_dec(_ka_16); _rr20; });
    aion_trace_set_line(191LL);
    if ((((((((v_n != 1LL)) || ((AionSliceI64_get(v_bals, 0LL) != 75LL)))) || ((AionSliceI64_get(v_bals, 1LL) != 75LL)))) || ((AionSliceI64_get(v_stats, 0LL) != 0LL)))) {
        {
            int64_t _ret = 1LL;
            AionSliceI64_dec(v_stats);
            AionSliceI64_dec(v_amts);
            AionSliceI64_dec(v_dsts);
            AionSliceI64_dec(v_srcs);
            AionSliceI64_dec(v_bals);
            aion_trace_pop();
            return _ret;
        }
    }
    {
        int64_t _ret = 0LL;
        AionSliceI64_dec(v_stats);
        AionSliceI64_dec(v_amts);
        AionSliceI64_dec(v_dsts);
        AionSliceI64_dec(v_srcs);
        AionSliceI64_dec(v_bals);
        aion_trace_pop();
        return _ret;
    }
    AionSliceI64_dec(v_stats);
    AionSliceI64_dec(v_amts);
    AionSliceI64_dec(v_dsts);
    AionSliceI64_dec(v_srcs);
    AionSliceI64_dec(v_bals);
    aion_trace_pop();
    return 0;
}

int main(int argc, char** argv) {
    aion_argc = argc;
    aion_argv = argv;
    int64_t code = aion_main();
    // A thread that still runs owns memory legitimately, so there is no leak verdict then.
    if (__atomic_load_n(&aion_threads_running, __ATOMIC_ACQUIRE) == 0 && aion_live_allocs != 0) {
        fprintf(stderr, "aion leak detected: %lld live allocs\n", (long long)aion_live_allocs);
        return 99;
    }
#ifdef AION_RC_STATS
    fprintf(stderr, "[aion rc-stats] allocs=%lld frees=%lld incs=%lld decs=%lld live=%lld\n",
        (long long)aion_stat_rc_allocs, (long long)aion_stat_rc_frees,
        (long long)aion_stat_rc_incs, (long long)aion_stat_rc_decs,
        (long long)aion_live_allocs);
#endif
    return (int)code;
}
