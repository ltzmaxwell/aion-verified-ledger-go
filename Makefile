.PHONY: all prove codegen codegen-wasm test test-aion test-go test-asan test-auditdiff demo-tampered bench

AIONC ?= ./.tools/aionc
GO    ?= go

all: prove codegen test

prove:
	$(AIONC) check --strict-caps --viper --no-viper-daemon --emit-cert aion/ledger.cert.json --report aion/ledger.ao

codegen:
	AION_CAPTURE_C=$(PWD)/ffi/ledger_gen.c CC=$(PWD)/scripts/capture_c.sh \
		$(AIONC) build --no-cache --atomic-rc --viper --no-viper-daemon --viper-opt -o /tmp/ledger_capture_dummy aion/ledger.ao

# Requires aionc >= PR #87 (aionc emit-c --freestanding --no-main).
codegen-wasm:
	$(AIONC) emit-c --freestanding --no-main --viper --no-viper-daemon --viper-opt -o ffi/ledger_wasm_gen.c aion/ledger.ao

test-aion:
	$(AIONC) test aion

test-go:
	$(GO) test -a -race -v -count=1 ./ledger

test-auditdiff:
	$(GO) test -v -count=1 ./tools/auditdiff

test-asan:
	clang -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wno-parentheses-equality -Wno-unused-function -Iffi \
		ffi/ledger_ffi.c ffi/test_asan.c -lm -lpthread -o /tmp/ledger_asan_test
	ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 /tmp/ledger_asan_test

test: test-aion test-go test-asan test-auditdiff

demo-tampered:
	@echo "=== Running auditdiff against demos/tampered_weak_conservation.ao (expected: BLOCKED, exit 1) ==="
	@! $(GO) run ./tools/auditdiff \
		--aionc $(AIONC) \
		--base aion/ledger.ao \
		--head demos/tampered_weak_conservation.ao \
		--policy aion/audit_policy.json
	@echo "=== Confirmed: tampered PR was BLOCKED cleanly ==="

bench:
	$(GO) test -a -bench=BenchmarkBatchSizes -benchtime=500ms -benchmem ./ledger
