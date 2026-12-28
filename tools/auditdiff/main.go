package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// AuditReport mirrors the schema-v1 JSON output of `aionc audit --json`.
type AuditReport struct {
	SchemaVersion int    `json:"schema_version"`
	Package       string `json:"package"`
	SourceHash    string `json:"source_hash"`
	Capabilities  struct {
		Declared        []string `json:"declared"`
		Reachable       []string `json:"reachable"`
		AmbientEffects  []string `json:"ambient_effects"`
		UnresolvedCalls []string `json:"unresolved_calls"`
		Complete        bool     `json:"complete"`
	} `json:"capabilities"`
	Externs []struct {
		Name   string `json:"name"`
		ABI    string `json:"abi"`
		Origin string `json:"origin"`
	} `json:"externs"`
	Proof struct {
		Status           string   `json:"status"`
		ObligationsTotal int      `json:"obligations_total"`
		Builtin          int      `json:"builtin"`
		Z3               int      `json:"z3"`
		Viper            int      `json:"viper"`
		Unknown          int      `json:"unknown"`
		Tier2Pending     int      `json:"tier2_pending"`
		AlwaysEnds       []string `json:"always_ends"`
		NotShownToEnd    []string `json:"not_shown_to_end"`
	} `json:"proof"`
	PolicyViolations []string `json:"policy_violations"`
	Pass             bool     `json:"pass"`
}

// Policy is loaded strictly from the trusted base branch (never from the PR head).
type Policy struct {
	ForbidCaps          []string `json:"forbid_caps"`
	ForbidExtern        string   `json:"forbid_extern"`
	RequireStrictCaps   bool     `json:"require_strict_caps"`
	RequireViperProven  bool     `json:"require_viper_proven"`
	RequireTerminating  bool     `json:"require_terminating"`
	AllowContractWeak   bool     `json:"allow_contract_weakening"`
	ProtectedEntrypoint string   `json:"protected_entrypoint"`
}

// FnContracts holds the normalized contract clauses extracted from a function or lemma.
type FnContracts struct {
	Kind       string   `json:"kind"` // func | ghost | lemma
	Name       string   `json:"name"`
	Requires   []string `json:"requires"`
	Ensures    []string `json:"ensures"`
	Invariants []string `json:"invariants"`
	Decreases  []string `json:"decreases"`
	ProofAsserts []string `json:"proof_asserts"`
}

type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // BLOCK | WARN
	Function string `json:"function,omitempty"`
	Detail   string `json:"detail"`
}

type DiffReport struct {
	Pass          bool      `json:"pass"`
	BaseHash      string    `json:"base_hash"`
	HeadHash      string    `json:"head_hash"`
	ViperHeadOK   bool      `json:"viper_head_ok"`
	Findings      []Finding `json:"findings"`
	AddedCaps     []string  `json:"added_caps"`
	AddedExterns  []string  `json:"added_externs"`
	RemovedEnsures []string `json:"removed_ensures"`
	AddedRequires  []string `json:"added_requires"`
}

var (
	reFnDecl      = regexp.MustCompile(`^\s*(?:@pure\s+)?(?:(ghost)\s+)?(func|lemma)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	reClause      = regexp.MustCompile(`^\s*(requires|ensures|invariant|decreases)\s+(.+)$`)
	reProofAssert = regexp.MustCompile(`proof_assert\s*\((.+)\)`)
	reSpace       = regexp.MustCompile(`\s+`)
)

func normExpr(s string) string {
	// Strip line comments and normalize whitespace for clean semantic comparison.
	if idx := strings.Index(s, "//"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(reSpace.ReplaceAllString(s, " "))
}

// extractContracts parses every function/ghost/lemma and its requires/ensures/invariant/decreases/proof_assert clauses.
func extractContracts(src string) map[string]*FnContracts {
	out := map[string]*FnContracts{}
	lines := strings.Split(src, "\n")
	var cur *FnContracts
	braceDepth := 0
	inBody := false

	for _, raw := range lines {
		line := raw
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !inBody {
			if m := reFnDecl.FindStringSubmatch(trimmed); m != nil {
				kind := m[2]
				if m[1] == "ghost" {
					kind = "ghost"
				}
				name := m[3]
				cur = &FnContracts{Kind: kind, Name: name}
				out[name] = cur
				if strings.Contains(trimmed, "{") {
					braceDepth = strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
					inBody = braceDepth > 0
				}
				continue
			}
		}
		if cur != nil {
			if m := reClause.FindStringSubmatch(trimmed); m != nil {
				val := normExpr(m[2])
				switch m[1] {
				case "requires":
					cur.Requires = append(cur.Requires, val)
				case "ensures":
					cur.Ensures = append(cur.Ensures, val)
				case "invariant":
					cur.Invariants = append(cur.Invariants, val)
				case "decreases":
					cur.Decreases = append(cur.Decreases, val)
				}
			}
			if m := reProofAssert.FindStringSubmatch(trimmed); m != nil {
				cur.ProofAsserts = append(cur.ProofAsserts, normExpr(m[1]))
			}
			if strings.Contains(trimmed, "{") || strings.Contains(trimmed, "}") {
				braceDepth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
				if braceDepth > 0 {
					inBody = true
				} else if inBody && braceDepth <= 0 {
					inBody = false
					braceDepth = 0
					cur = nil
				}
			}
		}
	}
	return out
}

func runAionAudit(aioncPath, target string, pol Policy) (*AuditReport, error) {
	args := []string{"audit", "--json"}
	if pol.RequireStrictCaps {
		args = append(args, "--strict-caps")
	}
	if pol.ForbidExtern != "" {
		args = append(args, "--forbid-extern="+pol.ForbidExtern)
	}
	if len(pol.ForbidCaps) > 0 {
		args = append(args, "--forbid-caps", strings.Join(pol.ForbidCaps, ","))
	}
	args = append(args, target)
	cmd := exec.Command(aioncPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	// Exit code 1 means policy violation with full JSON report on stdout; exit code 2 is an error.
	if err != nil {
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
			return nil, fmt.Errorf("aionc audit failed (%v): %s", err, strings.TrimSpace(stderr.String()))
		}
	}
	var rep AuditReport
	if uerr := json.Unmarshal(stdout.Bytes(), &rep); uerr != nil {
		return nil, fmt.Errorf("parse aionc audit JSON: %w (raw=%q)", uerr, stdout.String())
	}
	return &rep, nil
}

func runViperCheck(aioncPath, target string) (bool, string) {
	cmd := exec.Command(aioncPath, "check", "--strict-caps", "--viper", "--no-viper-daemon", "--report", target)
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return false, s
	}
	ok := strings.Contains(s, "status=proven") && strings.Contains(s, "unknown=0")
	return ok, s
}

func diffAudits(baseSrc, headSrc string, baseRep, headRep *AuditReport, viperHeadOK bool, viperMsg string, pol Policy) DiffReport {
	dr := DiffReport{
		Pass:           true,
		BaseHash:       baseRep.SourceHash,
		HeadHash:       headRep.SourceHash,
		ViperHeadOK:    viperHeadOK,
		Findings:       []Finding{},
		AddedCaps:      []string{},
		AddedExterns:   []string{},
		RemovedEnsures: []string{},
		AddedRequires:  []string{},
	}
	block := func(code, fn, detail string) {
		dr.Pass = false
		dr.Findings = append(dr.Findings, Finding{Code: code, Severity: "BLOCK", Function: fn, Detail: detail})
	}

	// 1. Base-branch policy violations reported directly by `aionc audit`.
	for _, pv := range headRep.PolicyViolations {
		block("POLICY_VIOLATION", "", pv)
	}

	// 2. Capability & ambient effect escalation.
	baseCaps := map[string]bool{}
	for _, c := range append(append([]string{}, baseRep.Capabilities.Declared...), baseRep.Capabilities.Reachable...) {
		baseCaps[c] = true
	}
	headCaps := map[string]bool{}
	for _, c := range append(append([]string{}, headRep.Capabilities.Declared...), headRep.Capabilities.Reachable...) {
		headCaps[c] = true
		if !baseCaps[c] {
			dr.AddedCaps = append(dr.AddedCaps, c)
			block("CAPABILITY_ADDED", "", fmt.Sprintf("new capability %q introduced (absent in base)", c))
		}
	}
	sort.Strings(dr.AddedCaps)

	for _, amb := range headRep.Capabilities.AmbientEffects {
		if !slices.Contains(baseRep.Capabilities.AmbientEffects, amb) {
			block("AMBIENT_EFFECT_ADDED", "", fmt.Sprintf("new ambient impure builtin %q bypasses capability isolation", amb))
		}
	}
	if baseRep.Capabilities.Complete && !headRep.Capabilities.Complete {
		block("CAPABILITY_GRAPH_INCOMPLETE", "", fmt.Sprintf("capability graph regressed to incomplete: %s", strings.Join(headRep.Capabilities.UnresolvedCalls, "; ")))
	}

	// 3. Extern FFI escalation.
	baseExt := map[string]bool{}
	for _, e := range baseRep.Externs {
		baseExt[e.Origin+":"+e.ABI+":"+e.Name] = true
	}
	for _, e := range headRep.Externs {
		k := e.Origin + ":" + e.ABI + ":" + e.Name
		if !baseExt[k] {
			dr.AddedExterns = append(dr.AddedExterns, k)
			block("EXTERN_ADDED", e.Name, fmt.Sprintf("new %s extern %q %q introduced", e.Origin, e.ABI, e.Name))
		}
	}
	sort.Strings(dr.AddedExterns)

	// 4. Termination regression.
	if pol.RequireTerminating && len(headRep.Proof.NotShownToEnd) > 0 {
		block("TERMINATION_REGRESSION", "", fmt.Sprintf("function(s) not shown to terminate: %s", strings.Join(headRep.Proof.NotShownToEnd, "; ")))
	}
	for _, fn := range baseRep.Proof.AlwaysEnds {
		if !slices.Contains(headRep.Proof.AlwaysEnds, fn) {
			block("TERMINATION_LOST", fn, fmt.Sprintf("function %q previously proved terminating, no longer in always_ends", fn))
		}
	}

	// 5. Viper Silicon proof verification.
	if pol.RequireViperProven && !viperHeadOK {
		block("VIPER_PROOF_FAILED", "", fmt.Sprintf("Viper Silicon verification failed on head: %s", firstLine(viperMsg)))
	}

	// 6. Contract Diff (blocks weakened/removed ensures, invariants, lemmas, proof_asserts, or added requires!).
	baseFns := extractContracts(baseSrc)
	headFns := extractContracts(headSrc)
	baseNames := make([]string, 0, len(baseFns))
	for n := range baseFns {
		baseNames = append(baseNames, n)
	}
	sort.Strings(baseNames)

	for _, name := range baseNames {
		bf := baseFns[name]
		hf := headFns[name]
		if hf == nil {
			if bf.Kind == "lemma" || bf.Kind == "ghost" || len(bf.Ensures) > 0 || name == pol.ProtectedEntrypoint {
				block("CONTRACT_FN_REMOVED", name, fmt.Sprintf("verified %s %q removed from head", bf.Kind, name))
			}
			continue
		}
		if !pol.AllowContractWeak {
			// Any removed `ensures` clause is a contract weakening.
			for _, ens := range bf.Ensures {
				if !slices.Contains(hf.Ensures, ens) {
					dr.RemovedEnsures = append(dr.RemovedEnsures, name+": "+ens)
					block("ENSURES_REMOVED_OR_MODIFIED", name, fmt.Sprintf("base `ensures %s` missing or weakened in head", ens))
				}
			}
			// Any removed loop `invariant` clause is flagged.
			for _, inv := range bf.Invariants {
				if !slices.Contains(hf.Invariants, inv) {
					block("INVARIANT_REMOVED_OR_MODIFIED", name, fmt.Sprintf("base `invariant %s` missing or weakened in head", inv))
				}
			}
			// Any removed `proof_assert` is flagged.
			for _, pa := range bf.ProofAsserts {
				if !slices.Contains(hf.ProofAsserts, pa) {
					block("PROOF_ASSERT_REMOVED", name, fmt.Sprintf("base `proof_assert(%s)` removed in head", pa))
				}
			}
			// Any NEW `requires` clause tightens caller obligations (or makes proof vacuous via `requires false`!).
			for _, req := range hf.Requires {
				if !slices.Contains(bf.Requires, req) {
					dr.AddedRequires = append(dr.AddedRequires, name+": "+req)
					block("REQUIRES_ADDED_OR_TIGHTENED", name, fmt.Sprintf("new `requires %s` added (may weaken guarantees or break unverified FFI callers)", req))
				}
			}
		}
	}

	// Extra guard: protected FFI boundary entrypoint must NEVER have any `requires` clauses!
	if pol.ProtectedEntrypoint != "" {
		if ep := headFns[pol.ProtectedEntrypoint]; ep != nil && len(ep.Requires) > 0 {
			block("FFI_ENTRYPOINT_HAS_REQUIRES", pol.ProtectedEntrypoint,
				fmt.Sprintf("exported FFI entrypoint %q must have 0 `requires` clauses (found %d: %s)",
					pol.ProtectedEntrypoint, len(ep.Requires), strings.Join(ep.Requires, "; ")))
		}
	}

	return dr
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func renderMarkdown(dr DiffReport) string {
	var b strings.Builder
	if dr.Pass {
		b.WriteString("## Aion Contract & Capability Audit Diff: PASS\n\n")
	} else {
		b.WriteString("## Aion Contract & Capability Audit Diff: BLOCKED\n\n")
	}
	fmt.Fprintf(&b, "- Base hash: `%s`\n", shortHash(dr.BaseHash))
	fmt.Fprintf(&b, "- Head hash: `%s`\n", shortHash(dr.HeadHash))
	fmt.Fprintf(&b, "- Viper Silicon head proof: `%v`\n", dr.ViperHeadOK)
	fmt.Fprintf(&b, "- Blocking findings: **%d**\n\n", len(dr.Findings))
	if len(dr.Findings) > 0 {
		b.WriteString("| Severity | Code | Function | Detail |\n")
		b.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, f := range dr.Findings {
			fn := f.Function
			if fn == "" {
				fn = "—"
			}
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s |\n", f.Severity, f.Code, fn, f.Detail)
		}
	} else {
		b.WriteString("All base contracts (`ensures`, `invariant`, `proof_assert`), capability boundaries, extern allowlists, and Viper Silicon proofs preserved.\n")
	}
	return b.String()
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func main() {
	aioncPath := flag.String("aionc", "./.tools/aionc", "path to pinned aionc binary")
	baseFile := flag.String("base", "", "path to base-branch .ao file")
	headFile := flag.String("head", "", "path to head-branch .ao file")
	policyFile := flag.String("policy", "", "path to base-branch policy.json")
	jsonOut := flag.Bool("json", false, "emit deterministic JSON instead of Markdown")
	skipViper := flag.Bool("skip-viper", false, "skip live Viper Silicon re-check (for fast unit tests)")
	flag.Parse()

	if *baseFile == "" || *headFile == "" || *policyFile == "" {
		fmt.Fprintln(os.Stderr, "usage: auditdiff --aionc <bin> --base <base.ao> --head <head.ao> --policy <base_policy.json> [--json]")
		os.Exit(2)
	}
	polBytes, err := os.ReadFile(*policyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read policy: %v\n", err)
		os.Exit(2)
	}
	var pol Policy
	if err := json.Unmarshal(polBytes, &pol); err != nil {
		fmt.Fprintf(os.Stderr, "parse policy: %v\n", err)
		os.Exit(2)
	}
	baseSrc, err := os.ReadFile(*baseFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read base: %v\n", err)
		os.Exit(2)
	}
	headSrc, err := os.ReadFile(*headFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read head: %v\n", err)
		os.Exit(2)
	}
	baseRep, err := runAionAudit(*aioncPath, *baseFile, pol)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit base: %v\n", err)
		os.Exit(2)
	}
	headRep, err := runAionAudit(*aioncPath, *headFile, pol)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit head: %v\n", err)
		os.Exit(2)
	}
	viperOK := true
	viperMsg := ""
	if pol.RequireViperProven && !*skipViper {
		viperOK, viperMsg = runViperCheck(*aioncPath, *headFile)
	}

	dr := diffAudits(string(baseSrc), string(headSrc), baseRep, headRep, viperOK, viperMsg, pol)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(dr)
	} else {
		fmt.Print(renderMarkdown(dr))
	}
	if !dr.Pass {
		os.Exit(1)
	}
}
