package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/xharshvardhan/crucible-gno/internal/analyzer"
	"github.com/xharshvardhan/crucible-gno/internal/rpc"
	"github.com/xharshvardhan/crucible-gno/internal/runner"
	"github.com/xharshvardhan/crucible-gno/internal/synth"
)

// Server implements a Model Context Protocol (JSON-RPC 2.0 over stdio) server
// exposing Crucible's live-chain fetching, Gno v1.8 Threat-Class analysis,
// fuzz harness synthesis, GnoVM fuzz execution, and on-chain attestation tools.
type Server struct {
	Version string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp := s.Handle(ctx, req)
		if resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// Handle dispatches a single MCP JSON-RPC request.
func (s *Server) Handle(ctx context.Context, req rpcRequest) *rpcResponse {
	switch req.Method {
	case "initialize":
		ver := s.Version
		if ver == "" {
			ver = "0.1.0"
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "crucible-mcp",
					"version": ver,
				},
			},
		}
	case "notifications/initialized":
		return nil
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.tools(),
			},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}
		}
		out, err := s.callTool(ctx, params.Name, params.Arguments)
		if err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
				},
			}
		}
		payload, _ := json.MarshalIndent(out, "", "  ")
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(payload)}},
			},
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) tools() []toolSpec {
	return []toolSpec{
		{
			Name:        "crucible_fetch_realm",
			Description: "Fetch live on-chain Gno realm source files, exported signatures, Render output, and SHA-256 sourceHash from Onyx testnet or Gno.land mainnet via ABCI RPC.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pkg_path": map[string]any{"type": "string", "description": "Realm path, e.g. gno.land/r/sys/users"},
					"rpc":      map[string]any{"type": "string", "description": "Network profile (onyx, mainnet, local) or full RPC URL"},
				},
				"required": []string{"pkg_path"},
			},
		},
		{
			Name:        "crucible_analyze_realm",
			Description: "Run Crucible's 11 Gno v1.8 Threat-Class AST security rules (Classes 1a/2/3/4, OriginSend MsgRun bypass, persisted banker, ephemeral realm, aliased pointers, determinism) on a local directory or live on-chain realm.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target": map[string]any{"type": "string", "description": "Local directory path OR on-chain gno.land/... package path"},
					"rpc":    map[string]any{"type": "string", "description": "Network profile when target starts with gno.land/"},
				},
				"required": []string{"target"},
			},
		},
		{
			Name:        "crucible_synth_harness",
			Description: "Automatically synthesize a runnable GnoVM property & multi-actor stateful fuzz test harness (*_fuzz_test.gno) using revive() for any local or on-chain realm.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target":     map[string]any{"type": "string"},
					"rpc":        map[string]any{"type": "string"},
					"seed":       map[string]any{"type": "integer"},
					"runs":       map[string]any{"type": "integer"},
					"standalone": map[string]any{"type": "boolean"},
				},
				"required": []string{"target"},
			},
		},
		{
			Name:        "crucible_run_fuzz",
			Description: "Execute real GnoVM `gno test` fuzzing against a local directory or live on-chain realm, returning per-test gas consumption, pass/fail status, canonical SHA-256 Proof-of-Fuzzing digest, and gnokey attestation command.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target":     map[string]any{"type": "string"},
					"rpc":        map[string]any{"type": "string"},
					"seed":       map[string]any{"type": "integer"},
					"runs":       map[string]any{"type": "integer"},
					"auto_synth": map[string]any{"type": "boolean"},
				},
				"required": []string{"target"},
			},
		},
		{
			Name:        "crucible_attest_command",
			Description: "Generate a canonical SHA-256 Proof-of-Fuzzing digest and ready-to-broadcast `gnokey maketx call` command for submitting an attestation to Crucible Arena on Onyx.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pkg_path":    map[string]any{"type": "string"},
					"source_hash": map[string]any{"type": "string"},
					"seed":        map[string]any{"type": "integer"},
					"runs":        map[string]any{"type": "integer"},
					"properties":  map[string]any{"type": "integer"},
					"invariants":  map[string]any{"type": "integer"},
					"passed":      map[string]any{"type": "boolean"},
					"trace":       map[string]any{"type": "string"},
					"arena_realm": map[string]any{"type": "string"},
				},
				"required": []string{"pkg_path", "source_hash", "runs", "passed"},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, error) {
	switch name {
	case "crucible_fetch_realm":
		var a struct {
			PkgPath string `json:"pkg_path"`
			RPC     string `json:"rpc"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return rpc.NewClient(a.RPC).FetchPackage(ctx, a.PkgPath)

	case "crucible_analyze_realm":
		var a struct {
			Target string `json:"target"`
			RPC    string `json:"rpc"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if strings.HasPrefix(a.Target, "gno.land/") {
			pkg, err := rpc.NewClient(a.RPC).FetchPackage(ctx, a.Target)
			if err != nil {
				return nil, err
			}
			return analyzer.AnalyzeFiles(pkg.PkgPath, pkg.Files)
		}
		return analyzer.AnalyzeDir(a.Target)

	case "crucible_synth_harness":
		var a struct {
			Target     string `json:"target"`
			RPC        string `json:"rpc"`
			Seed       uint64 `json:"seed"`
			Runs       int    `json:"runs"`
			Standalone bool   `json:"standalone"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		opts := synth.Options{Seed: a.Seed, Runs: a.Runs, Standalone: a.Standalone}
		if strings.HasPrefix(a.Target, "gno.land/") {
			pkg, err := rpc.NewClient(a.RPC).FetchPackage(ctx, a.Target)
			if err != nil {
				return nil, err
			}
			return synth.SynthesizeFiles(pkg.Files, opts)
		}
		return synth.SynthesizeDir(a.Target, opts)

	case "crucible_run_fuzz":
		var a struct {
			Target    string `json:"target"`
			RPC       string `json:"rpc"`
			Seed      uint64 `json:"seed"`
			Runs      int    `json:"runs"`
			AutoSynth bool   `json:"auto_synth"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		opts := runner.Options{Seed: a.Seed, Runs: a.Runs, AutoSynth: a.AutoSynth}
		if strings.HasPrefix(a.Target, "gno.land/") {
			pkg, err := rpc.NewClient(a.RPC).FetchPackage(ctx, a.Target)
			if err != nil {
				return nil, err
			}
			opts.AutoSynth = true
			return runner.RunOnFiles(ctx, pkg.PkgPath, pkg.Files, opts)
		}
		return runner.RunLocalDir(ctx, a.Target, opts)

	case "crucible_attest_command":
		var a struct {
			PkgPath    string `json:"pkg_path"`
			SourceHash string `json:"source_hash"`
			Seed       uint64 `json:"seed"`
			Runs       int    `json:"runs"`
			Properties int    `json:"properties"`
			Invariants int    `json:"invariants"`
			Passed     bool   `json:"passed"`
			Trace      string `json:"trace"`
			ArenaRealm string `json:"arena_realm"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Properties == 0 && a.Invariants == 0 {
			a.Properties = 1
		}
		digest := runner.ComputeCanonicalReportHash(a.PkgPath, a.Seed, a.Runs, a.Properties, a.Invariants, a.Passed, a.Trace)
		cmd := runner.BuildAttestCommand(a.ArenaRealm, a.PkgPath, a.SourceHash, a.Seed, a.Runs, a.Properties, a.Invariants, a.Passed, a.Trace, digest)
		return map[string]any{
			"report_hash": digest,
			"command":     cmd,
		}, nil

	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}
