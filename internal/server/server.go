package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/xharshvardhan/crucible-gno/internal/analyzer"
	"github.com/xharshvardhan/crucible-gno/internal/rpc"
	"github.com/xharshvardhan/crucible-gno/internal/runner"
	"github.com/xharshvardhan/crucible-gno/internal/synth"
)

//go:embed ui.html
var studioHTML []byte

// Studio serves the Crucible interactive Web Studio and JSON APIs.
type Studio struct {
	WorkspaceRoot string
}

// Handler returns the configured HTTP handler (also directly testable with httptest).
func (s *Studio) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/presets", s.handlePresets)
	mux.HandleFunc("/api/analyze", s.handleAnalyze)
	mux.HandleFunc("/api/synth", s.handleSynth)
	mux.HandleFunc("/api/fuzz", s.handleFuzz)
	return mux
}

func (s *Studio) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(studioHTML)
}

func (s *Studio) handleHealth(w http.ResponseWriter, r *http.Request) {
	gnoBin, _ := runner.ResolveGnoBinary("")
	gnoRoot := runner.ResolveGnoRoot("")
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"service":        "crucible-studio",
		"gno_bin":        gnoBin,
		"gnoroot_ready":  gnoRoot != "",
		"workspace_root": s.WorkspaceRoot,
	})
}

func (s *Studio) handlePresets(w http.ResponseWriter, r *http.Request) {
	root := s.WorkspaceRoot
	presets := []map[string]string{
		{
			"label":       "Demo: Vulnerable DeFi Vault (4 bugs)",
			"target":      filepath.Join(root, "gno", "demo", "vuln_vault"),
			"rpc":         "local",
			"description": "Triggers CRU-002 (Class 2), CRU-004 (MsgRun bypass), CRU-005 (Persisted Banker), CRU-008 (Class 4), CRU-009 (Pointer Leak), CRU-011 (Negative Withdraw)",
		},
		{
			"label":       "Demo: Hardened Safe Vault (Score 100/100)",
			"target":      filepath.Join(root, "gno", "demo", "safe_vault"),
			"rpc":         "local",
			"description": "Zero findings + passes 80-step GnoVM stateful invariant fuzzing",
		},
		{
			"label":       "Crucible On-Chain Arena Realm (r/crucible)",
			"target":      filepath.Join(root, "gno", "r", "crucible"),
			"rpc":         "local",
			"description": "Dogfooding our own escrowed ugnot Invariant Bounty Realm",
		},
		{
			"label":       "Crucible Pure Gno Fuzz Library (p/crucible)",
			"target":      filepath.Join(root, "gno", "p", "crucible"),
			"rpc":         "local",
			"description": "Pure Gno SplitMix64 RNG, delta-shrinker, and stateful invariant runner",
		},
		{
			"label":       "Live Onyx Testnet: Crucible Arena (Score 100/100)",
			"target":      "gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible",
			"rpc":         "onyx",
			"description": "Live deployed Crucible Arena realm on onyx-1 — dogfooding all 11 threat-class rules",
		},
		{
			"label":       "Live Onyx Testnet: gno.land/r/sys/users",
			"target":      "gno.land/r/sys/users",
			"rpc":         "onyx",
			"description": "Fetches live source directly from rpc.onyx.testnets.gno.land:443 via ABCI vm/qfile",
		},
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": presets})
}

type targetReq struct {
	Target     string `json:"target"`
	RPC        string `json:"rpc"`
	Seed       uint64 `json:"seed"`
	Runs       int    `json:"runs"`
	AutoSynth  bool   `json:"auto_synth"`
	Standalone bool   `json:"standalone"`
}

func (s *Studio) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req targetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required"})
		return
	}

	if strings.HasPrefix(target, "gno.land/") {
		pkg, err := rpc.NewClient(req.RPC).FetchPackage(r.Context(), target)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		rep, err := analyzer.AnalyzeFiles(pkg.PkgPath, pkg.Files)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"report":  rep,
			"network": pkg.Network,
			"height":  pkg.Height,
			"files":   pkg.Files,
		})
		return
	}

	rep, err := analyzer.AnalyzeDir(target)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep, "network": "local"})
}

func (s *Studio) handleSynth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req targetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	opts := synth.Options{Seed: req.Seed, Runs: req.Runs, Standalone: true}
	target := strings.TrimSpace(req.Target)
	var (
		res *synth.Result
		err error
	)
	if strings.HasPrefix(target, "gno.land/") {
		pkg, ferr := rpc.NewClient(req.RPC).FetchPackage(r.Context(), target)
		if ferr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": ferr.Error()})
			return
		}
		res, err = synth.SynthesizeFiles(pkg.Files, opts)
	} else {
		res, err = synth.SynthesizeDir(target, opts)
	}
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Studio) handleFuzz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req targetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	opts := runner.Options{
		Seed:      req.Seed,
		Runs:      req.Runs,
		AutoSynth: req.AutoSynth,
	}
	target := strings.TrimSpace(req.Target)
	var (
		rep *runner.FuzzReport
		err error
	)
	if strings.HasPrefix(target, "gno.land/") {
		pkg, ferr := rpc.NewClient(req.RPC).FetchPackage(r.Context(), target)
		if ferr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": ferr.Error()})
			return
		}
		opts.AutoSynth = true
		rep, err = runner.RunOnFiles(context.Background(), pkg.PkgPath, pkg.Files, opts)
	} else {
		rep, err = runner.RunLocalDir(r.Context(), target, opts)
	}
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
