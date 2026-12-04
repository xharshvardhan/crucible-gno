package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestStudioHTTPFlow(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	h := (&Studio{WorkspaceRoot: root}).Handler()

	// 1. Index serves embedded HTML.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CRUCIBLE") {
		t.Fatalf("unexpected index response: code=%d", rec.Code)
	}

	// 2. Presets returns 5 entries.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/presets", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vuln_vault") {
		t.Fatalf("unexpected presets response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Analyze vuln_vault via POST /api/analyze.
	body, _ := json.Marshal(map[string]any{
		"target": filepath.Join(root, "gno", "demo", "vuln_vault"),
		"rpc":    "local",
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("analyze failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "CRU-002") || !strings.Contains(rec.Body.String(), "CRU-004") {
		t.Fatalf("expected CRU-002 and CRU-004 in analyze response: %s", rec.Body.String())
	}

	// 4. Synth harness via POST /api/synth.
	body, _ = json.Marshal(map[string]any{
		"target": filepath.Join(root, "gno", "demo", "safe_vault"),
		"seed":   7,
		"runs":   24,
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/synth", bytes.NewReader(body)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "TestCrucibleAutoFuzz") {
		t.Fatalf("synth failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
}
