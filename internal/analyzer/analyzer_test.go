package analyzer

import (
	"path/filepath"
	"testing"
)

func TestAnalyzeVulnVaultCatchesAllSeededBugs(t *testing.T) {
	dir := filepath.Join("..", "..", "gno", "demo", "vuln_vault")
	rep, err := AnalyzeDir(dir)
	if err != nil {
		t.Fatalf("AnalyzeDir failed: %v", err)
	}

	gotRules := make(map[string]bool)
	for _, f := range rep.Findings {
		gotRules[f.RuleID] = true
	}

	required := []string{"CRU-002", "CRU-004", "CRU-005", "CRU-008", "CRU-009", "CRU-011"}
	for _, rule := range required {
		if !gotRules[rule] {
			t.Errorf("expected rule %s to fire on vuln_vault; got rules=%v", rule, gotRules)
		}
	}
	if rep.SecurityScore >= 50 {
		t.Fatalf("expected low security score for vuln_vault, got %d (%s)", rep.SecurityScore, rep.Grade)
	}
}

func TestAnalyzeSafeVaultAndCrucibleArenaScorePerfect(t *testing.T) {
	dirs := []string{
		filepath.Join("..", "..", "gno", "demo", "safe_vault"),
		filepath.Join("..", "..", "gno", "r", "crucible"),
		filepath.Join("..", "..", "gno", "p", "crucible"),
	}
	for _, dir := range dirs {
		rep, err := AnalyzeDir(dir)
		if err != nil {
			t.Fatalf("AnalyzeDir(%s) failed: %v", dir, err)
		}
		if len(rep.Findings) != 0 {
			t.Errorf("expected 0 findings on %s, got %d: %+v", dir, len(rep.Findings), rep.Findings)
		}
		if rep.SecurityScore != 100 || rep.Grade != "A+" {
			t.Errorf("expected 100/A+ on %s, got %d/%s", dir, rep.SecurityScore, rep.Grade)
		}
	}
}

func TestAnalyzeAdditionalThreatClasses(t *testing.T) {
	src := `package evil

import "math"

type Hooker interface {
	Hook(note string, rlm realm)
}

type Voter interface {
	Cast(id int64) bool
}

var leakedRealm realm

func LeakCur(cur realm, h Hooker) {
	h.Hook("hi", cur)
}

func UncheckedHelper(_ int, rlm realm) address {
	return rlm.Previous().Address()
}

func OpenIfaceVote(cur realm, v Voter, id int64) bool {
	return v.Cast(id)
}

func NonDet(s []int) int {
	if cap(s) > math.MaxInt {
		return 1
	}
	return 0
}
`
	rep, err := AnalyzeFiles("gno.land/r/test/evil", map[string]string{"evil.gno": src})
	if err != nil {
		t.Fatalf("AnalyzeFiles failed: %v", err)
	}
	got := make(map[string]bool)
	for _, f := range rep.Findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"CRU-001", "CRU-003", "CRU-006", "CRU-007", "CRU-010"} {
		if !got[want] {
			t.Errorf("expected %s to fire on synthetic threat fixture; got=%v", want, got)
		}
	}
}
