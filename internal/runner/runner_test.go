package runner

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanonicalReportHashDeterministic(t *testing.T) {
	h1 := ComputeCanonicalReportHash("gno.land/r/demo/safe_vault", 42, 1000, 3, 2, true, "")
	h2 := ComputeCanonicalReportHash("gno.land/r/demo/safe_vault", 42, 1000, 3, 2, true, "")
	h3 := ComputeCanonicalReportHash("gno.land/r/demo/safe_vault", 43, 1000, 3, 2, true, "")
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("expected stable 64-char sha256, got %q vs %q", h1, h2)
	}
	if h1 == h3 {
		t.Fatalf("expected different seed to produce different digest")
	}
}

func TestRunLocalDirAndAutoSynthOnRealGnoVM(t *testing.T) {
	if _, err := ResolveGnoBinary(""); err != nil {
		t.Skip("gno binary not available")
	}
	if ResolveGnoRoot("") == "" {
		t.Skip("GNOROOT stdlibs not available")
	}

	safeDir := filepath.Join("..", "..", "gno", "demo", "safe_vault")

	// 1. Run existing GnoVM tests directly.
	rep, err := RunLocalDir(context.Background(), safeDir, Options{Seed: 42, Runs: 64})
	if err != nil {
		t.Fatalf("RunLocalDir failed: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("expected safe_vault tests to pass on GnoVM:\n%s", rep.RawOutput)
	}
	if rep.TotalGas <= 0 || len(rep.Tests) == 0 {
		t.Fatalf("expected gas and test results parsed, got tests=%d gas=%d", len(rep.Tests), rep.TotalGas)
	}

	// 2. Run auto-synthesized fuzz harness on REAL GnoVM!
	autoRep, err := RunLocalDir(context.Background(), safeDir, Options{Seed: 2026, Runs: 48, AutoSynth: true})
	if err != nil {
		t.Fatalf("RunLocalDir(AutoSynth) failed: %v", err)
	}
	if !autoRep.Passed {
		t.Fatalf("expected auto-synthesized fuzz harness to pass on real GnoVM:\n%s", autoRep.RawOutput)
	}
	if !strings.Contains(autoRep.RawOutput, "TestCrucibleAutoFuzz") {
		t.Fatalf("expected TestCrucibleAutoFuzz in output:\n%s", autoRep.RawOutput)
	}
	if !strings.Contains(autoRep.AttestCommand, "gnokey maketx call") {
		t.Fatalf("expected gnokey attestation command, got %q", autoRep.AttestCommand)
	}
}
