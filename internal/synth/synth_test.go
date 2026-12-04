package synth

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

func TestSynthesizeDirProducesValidGnoAST(t *testing.T) {
	for _, rel := range []string{
		filepath.Join("..", "..", "gno", "demo", "safe_vault"),
		filepath.Join("..", "..", "gno", "r", "crucible"),
	} {
		res, err := SynthesizeDir(rel, Options{Seed: 99, Runs: 32, Standalone: true})
		if err != nil {
			t.Fatalf("SynthesizeDir(%s) failed: %v", rel, err)
		}
		if len(res.Functions) == 0 {
			t.Fatalf("expected crossing functions discovered in %s", rel)
		}
		if !strings.Contains(res.Source, "revive(func()") {
			t.Fatalf("expected generated harness for %s to use revive()", rel)
		}
		if !strings.Contains(res.Source, "NewCodeRealm") {
			t.Fatalf("expected generated harness for %s to probe cross-realm boundaries", rel)
		}
		fset := token.NewFileSet()
		if _, err := parser.ParseFile(fset, res.TestFile, res.Source, 0); err != nil {
			t.Fatalf("synthesized Gno source for %s failed AST parse: %v\n%s", rel, err, res.Source)
		}
	}
}
