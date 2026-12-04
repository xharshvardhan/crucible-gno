package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPStdioLifecycleAndTools(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	vulnDir := filepath.Join(root, "gno", "demo", "vuln_vault")

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crucible_analyze_realm","arguments":{"target":` + jsonQuote(vulnDir) + `}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"crucible_attest_command","arguments":{"pkg_path":"gno.land/r/demo/safe_vault","source_hash":"abcdef1234567890","seed":42,"runs":500,"properties":3,"invariants":2,"passed":true}}}`,
	}

	var out bytes.Buffer
	srv := &Server{Version: "0.1.0-test"}
	if err := srv.ServeStdio(context.Background(), strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	if !strings.Contains(lines[0], `"crucible-mcp"`) {
		t.Fatalf("expected initialize serverInfo, got: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"crucible_run_fuzz"`) {
		t.Fatalf("expected tools/list to include crucible_run_fuzz, got: %s", lines[1])
	}
	if !strings.Contains(lines[2], "CRU-004") {
		t.Fatalf("expected crucible_analyze_realm to detect CRU-004, got: %s", lines[2])
	}
	if !strings.Contains(lines[3], "gnokey maketx call") {
		t.Fatalf("expected crucible_attest_command to emit gnokey command, got: %s", lines[3])
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
