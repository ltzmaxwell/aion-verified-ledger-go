package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadBasePolicyAndSource(t *testing.T) (string, string, Policy) {
	t.Helper()
	root := filepath.Join("..", "..")
	aionc := filepath.Join(root, ".tools", "aionc")
	basePath := filepath.Join(root, "aion", "ledger.ao")
	srcBytes, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read base ledger.ao: %v", err)
	}
	pol := Policy{
		ForbidCaps:          []string{"OS", "Dir", "Net", "Clock", "Rand", "Spawn", "IO", "GPU", "Exec"},
		ForbidExtern:        "all",
		RequireStrictCaps:   true,
		RequireViperProven:  false, // tested separately in fast unit tests; Viper tested in end-to-end test
		RequireTerminating:  true,
		AllowContractWeak:   false,
		ProtectedEntrypoint: "apply_batch_entry",
	}
	return aionc, string(srcBytes), pol
}

func writeTmp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func hasFindingCode(dr DiffReport, code string) bool {
	for _, f := range dr.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestAuditDiffBlocksTamperedPRs(t *testing.T) {
	aionc, baseSrc, pol := loadBasePolicyAndSource(t)
	basePath := filepath.Join("..", "..", "aion", "ledger.ao")
	baseRep, err := runAionAudit(aionc, basePath, pol)
	if err != nil {
		t.Fatalf("audit base: %v", err)
	}

	// 0. Identical head (or comment-only refactor) MUST PASS.
	t.Run("identical_head_passes", func(t *testing.T) {
		headSrc := "// harmless comment added in PR\n" + baseSrc
		hp := writeTmp(t, "clean.ao", headSrc)
		headRep, err := runAionAudit(aionc, hp, pol)
		if err != nil {
			t.Fatalf("audit head: %v", err)
		}
		dr := diffAudits(baseSrc, headSrc, baseRep, headRep, true, "", pol)
		if !dr.Pass || len(dr.Findings) != 0 {
			t.Fatalf("expected PASS on comment-only PR, got %+v", dr)
		}
	})

	// 1. PR weakens money conservation by deleting `ensures seq_sum(...)`.
	t.Run("blocks_removed_conservation_ensures", func(t *testing.T) {
		target := "\tensures seq_sum(balances, len(balances)) == seq_sum(old(balances), len(old(balances)))\n"
		headSrc := strings.Replace(baseSrc, target, "", 1)
		if headSrc == baseSrc {
			t.Fatal("failed to mutate conservation ensures")
		}
		hp := writeTmp(t, "weak_ensures.ao", headSrc)
		headRep, err := runAionAudit(aionc, hp, pol)
		if err != nil {
			t.Fatalf("audit head: %v", err)
		}
		dr := diffAudits(baseSrc, headSrc, baseRep, headRep, true, "", pol)
		if dr.Pass || !hasFindingCode(dr, "ENSURES_REMOVED_OR_MODIFIED") {
			t.Fatalf("expected ENSURES_REMOVED_OR_MODIFIED block, got %+v", dr)
		}
	})

	// 2. PR adds `requires` to FFI entrypoint `apply_batch_entry` (breaks unverified C/Go callers or makes proof vacuous!).
	t.Run("blocks_added_requires_on_ffi_entrypoint", func(t *testing.T) {
		target := "func apply_batch_entry(mut balances []i64, srcs []i64, dsts []i64, amounts []i64, mut statuses []i64) i64\n"
		repl := target + "\trequires len(balances) <= 100\n"
		headSrc := strings.Replace(baseSrc, target, repl, 1)
		hp := writeTmp(t, "ffi_req.ao", headSrc)
		headRep, err := runAionAudit(aionc, hp, pol)
		if err != nil {
			t.Fatalf("audit head: %v", err)
		}
		dr := diffAudits(baseSrc, headSrc, baseRep, headRep, true, "", pol)
		if dr.Pass || !hasFindingCode(dr, "FFI_ENTRYPOINT_HAS_REQUIRES") || !hasFindingCode(dr, "REQUIRES_ADDED_OR_TIGHTENED") {
			t.Fatalf("expected FFI_ENTRYPOINT_HAS_REQUIRES + REQUIRES_ADDED_OR_TIGHTENED, got %+v", dr)
		}
	})

	// 3. PR sneaks a `Net` capability function into the pure ledger core.
	t.Run("blocks_sneaked_net_capability", func(t *testing.T) {
		headSrc := baseSrc + "\nfunc Exfil(n Net) i64 {\n\t_ = n\n\treturn 0\n}\n"
		hp := writeTmp(t, "net_cap.ao", headSrc)
		headRep, err := runAionAudit(aionc, hp, pol)
		if err != nil {
			t.Fatalf("audit head: %v", err)
		}
		dr := diffAudits(baseSrc, headSrc, baseRep, headRep, true, "", pol)
		if dr.Pass || !hasFindingCode(dr, "CAPABILITY_ADDED") {
			t.Fatalf("expected CAPABILITY_ADDED block, got %+v", dr)
		}
	})

	// 4. PR sneaks an `extern "C"` declaration into the ledger core.
	t.Run("blocks_sneaked_extern_c", func(t *testing.T) {
		headSrc := baseSrc + "\nextern \"C\" func puts(s str) i64\n"
		hp := writeTmp(t, "ext.ao", headSrc)
		headRep, err := runAionAudit(aionc, hp, pol)
		if err != nil {
			t.Fatalf("audit head: %v", err)
		}
		dr := diffAudits(baseSrc, headSrc, baseRep, headRep, true, "", pol)
		if dr.Pass || !hasFindingCode(dr, "EXTERN_ADDED") {
			t.Fatalf("expected EXTERN_ADDED block, got %+v", dr)
		}
	})
}
