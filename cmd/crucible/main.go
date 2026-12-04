package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xharshvardhan/crucible-gno/internal/analyzer"
	"github.com/xharshvardhan/crucible-gno/internal/mcp"
	"github.com/xharshvardhan/crucible-gno/internal/rpc"
	"github.com/xharshvardhan/crucible-gno/internal/runner"
	"github.com/xharshvardhan/crucible-gno/internal/server"
	"github.com/xharshvardhan/crucible-gno/internal/synth"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "fetch":
		err = cmdFetch(os.Args[2:])
	case "analyze":
		err = cmdAnalyze(os.Args[2:])
	case "synth":
		err = cmdSynth(os.Args[2:])
	case "fuzz":
		err = cmdFuzz(os.Args[2:])
	case "attest":
		err = cmdAttest(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "mcp":
		err = cmdMCP()
	case "version", "-v", "--version":
		fmt.Printf("crucible v%s (Gno.land Property Fuzzer, Threat-Class Auditor & Arena CLI)\n", version)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`CRUCIBLE — Deterministic Property Fuzzer, Gno v1.8 Threat-Class Auditor & Arena CLI

USAGE:
  crucible <command> [flags]

COMMANDS:
  fetch    <pkgPath>      Fetch live on-chain source & signatures from Onyx/Mainnet via ABCI
  analyze  <dir|pkgPath>  Run 11 Gno v1.8 Threat-Class AST security rules
  synth    <dir|pkgPath>  Auto-synthesize a revive()-aware GnoVM fuzz harness (*_fuzz_test.gno)
  fuzz     <dir|pkgPath>  Execute real GnoVM tests, compute Proof-of-Fuzzing SHA-256 & gnokey cmd
  attest   [flags]        Generate canonical Proof-of-Fuzzing hash & gnokey SubmitReport command
  serve    [--addr ...]   Launch interactive Crucible Web Studio (default http://127.0.0.1:8787)
  mcp                     Run JSON-RPC 2.0 MCP server over stdio for AI coding agents
  version                 Print version
`)
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	rpcProfile := fs.String("rpc", "onyx", "network profile (onyx, mainnet, local) or RPC URL")
	outDir := fs.String("out", "", "optional directory to write fetched files")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: crucible fetch [--rpc onyx|mainnet] [--out dir] <gno.land/r/...>")
	}
	pkgPath := fs.Arg(0)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pkg, err := rpc.NewClient(*rpcProfile).FetchPackage(ctx, pkgPath)
	if err != nil {
		return err
	}

	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return err
		}
		for name, content := range pkg.Files {
			if strings.Contains(name, "/") || strings.Contains(name, "..") {
				continue
			}
			if err := os.WriteFile(filepath.Join(*outDir, name), []byte(content), 0o644); err != nil {
				return err
			}
		}
	}

	if *asJSON {
		return printJSON(pkg)
	}
	fmt.Printf("Fetched %s from %s (network=%s height=%s)\n", pkg.PkgPath, pkg.Endpoint, pkg.Network, pkg.Height)
	fmt.Printf("Source SHA-256: %s\n", pkg.SourceHash)
	fmt.Printf("Files (%d): ", len(pkg.Files))
	i := 0
	for k := range pkg.Files {
		if i > 0 {
			fmt.Print(", ")
		}
		fmt.Print(k)
		i++
	}
	fmt.Printf("\nExported Functions: %d\n", len(pkg.Functions))
	if *outDir != "" {
		fmt.Printf("Saved to: %s\n", *outDir)
	}
	return nil
}

func cmdAnalyze(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	rpcProfile := fs.String("rpc", "onyx", "network profile when target starts with gno.land/")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: crucible analyze [--rpc onyx|mainnet] [--json] <dir|gno.land/...>")
	}
	target := fs.Arg(0)

	var (
		rep *analyzer.Report
		err error
	)
	if strings.HasPrefix(target, "gno.land/") {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pkg, ferr := rpc.NewClient(*rpcProfile).FetchPackage(ctx, target)
		if ferr != nil {
			return ferr
		}
		rep, err = analyzer.AnalyzeFiles(pkg.PkgPath, pkg.Files)
	} else {
		rep, err = analyzer.AnalyzeDir(target)
	}
	if err != nil {
		return err
	}

	if *asJSON {
		return printJSON(rep)
	}
	fmt.Printf("Crucible Gno v1.8 Security Audit — %s\n", rep.Target)
	fmt.Printf("Package: %s | Files: %d | Source SHA-256: %s\n", rep.PackageName, rep.FilesScanned, rep.SourceHash[:16])
	fmt.Printf("Security Score: %d/100 (Grade %s) | Critical: %d | High: %d | Medium: %d | Low: %d\n",
		rep.SecurityScore, rep.Grade, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low)
	fmt.Printf("Exported Entrypoints: %d\n\n", len(rep.Entrypoints))
	if len(rep.Findings) == 0 {
		fmt.Println("PASS — Zero findings across all 11 Gno v1.8 Threat-Class rules.")
		return nil
	}
	for _, f := range rep.Findings {
		fmt.Printf("[%s] %s (%s) — %s:%d\n", f.Severity, f.RuleID, f.ThreatClass, f.File, f.Line)
		fmt.Printf("  Title: %s\n", f.Title)
		if f.Snippet != "" {
			fmt.Printf("  Code:  %s\n", f.Snippet)
		}
		fmt.Printf("  Fix:   %s\n\n", f.Remediation)
	}
	return nil
}

func cmdSynth(args []string) error {
	fs := flag.NewFlagSet("synth", flag.ExitOnError)
	rpcProfile := fs.String("rpc", "onyx", "network profile when target starts with gno.land/")
	seed := fs.Uint64("seed", 20261218, "deterministic PRNG seed")
	runs := fs.Int("runs", 64, "fuzz iterations")
	standalone := fs.Bool("standalone", true, "embed standalone RNG (zero external gnowork deps)")
	outFile := fs.String("out", "", "optional output file path")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: crucible synth [--seed N] [--runs N] [--out file] <dir|gno.land/...>")
	}
	target := fs.Arg(0)
	opts := synth.Options{Seed: *seed, Runs: *runs, Standalone: *standalone}

	var (
		res *synth.Result
		err error
	)
	if strings.HasPrefix(target, "gno.land/") {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pkg, ferr := rpc.NewClient(*rpcProfile).FetchPackage(ctx, target)
		if ferr != nil {
			return ferr
		}
		res, err = synth.SynthesizeFiles(pkg.Files, opts)
	} else {
		res, err = synth.SynthesizeDir(target, opts)
	}
	if err != nil {
		return err
	}

	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(res.Source), 0o644); err != nil {
			return err
		}
		fmt.Printf("Wrote synthesized fuzz harness (%d crossing entrypoints) to %s\n", len(res.Functions), *outFile)
		return nil
	}
	fmt.Print(res.Source)
	return nil
}

func cmdFuzz(args []string) error {
	fs := flag.NewFlagSet("fuzz", flag.ExitOnError)
	rpcProfile := fs.String("rpc", "onyx", "network profile when target starts with gno.land/")
	seed := fs.Uint64("seed", 20261218, "deterministic seed")
	runs := fs.Int("runs", 64, "fuzz iterations")
	autoSynth := fs.Bool("auto-synth", false, "synthesize & run standalone harness in scratch workspace")
	arenaRealm := fs.String("realm", "gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible", "Crucible Arena realm path for attestation command")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: crucible fuzz [--seed N] [--runs N] [--auto-synth] <dir|gno.land/...>")
	}
	target := fs.Arg(0)
	opts := runner.Options{
		Seed:       *seed,
		Runs:       *runs,
		AutoSynth:  *autoSynth,
		ArenaRealm: *arenaRealm,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var (
		rep *runner.FuzzReport
		err error
	)
	if strings.HasPrefix(target, "gno.land/") {
		pkg, ferr := rpc.NewClient(*rpcProfile).FetchPackage(ctx, target)
		if ferr != nil {
			return ferr
		}
		opts.AutoSynth = true
		rep, err = runner.RunOnFiles(ctx, pkg.PkgPath, pkg.Files, opts)
	} else {
		rep, err = runner.RunLocalDir(ctx, target, opts)
	}
	if err != nil {
		return err
	}

	if *asJSON {
		return printJSON(rep)
	}
	status := "PASS"
	if !rep.Passed {
		status = "FAIL"
	}
	fmt.Printf("Crucible GnoVM Fuzz Run — %s [%s]\n", rep.PkgPath, status)
	fmt.Printf("GnoVM: %s | Elapsed: %dms | Total Gas: %d\n", rep.GnoVersion, rep.ElapsedMs, rep.TotalGas)
	for _, tc := range rep.Tests {
		mark := "PASS"
		if !tc.Passed {
			mark = "FAIL"
		}
		fmt.Printf("  [%s] %s (%s, gas=%d)\n", mark, tc.Name, tc.Duration, tc.GasUsed)
	}
	fmt.Printf("\nCanonical Proof-of-Fuzzing SHA-256: %s\n", rep.ReportHash)
	fmt.Printf("On-Chain Attest Command:\n  %s\n", rep.AttestCommand)
	return nil
}

func cmdAttest(args []string) error {
	fs := flag.NewFlagSet("attest", flag.ExitOnError)
	pkgPath := fs.String("pkg", "", "target realm pkgpath (gno.land/r/...)")
	sourceHash := fs.String("source-hash", "", "source SHA-256")
	seed := fs.Uint64("seed", 20261218, "fuzz seed")
	runs := fs.Int("runs", 1000, "fuzz runs")
	props := fs.Int("props", 3, "properties tested")
	invariants := fs.Int("invariants", 2, "stateful invariants tested")
	passed := fs.Bool("passed", true, "whether campaign passed")
	trace := fs.String("trace", "", "shrunk counterexample trace (required when passed=false)")
	realmPath := fs.String("realm", "gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible", "Crucible Arena realm path")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if *pkgPath == "" || *sourceHash == "" {
		return fmt.Errorf("--pkg and --source-hash are required")
	}
	digest := runner.ComputeCanonicalReportHash(*pkgPath, *seed, *runs, *props, *invariants, *passed, *trace)
	cmd := runner.BuildAttestCommand(*realmPath, *pkgPath, *sourceHash, *seed, *runs, *props, *invariants, *passed, *trace, digest)
	fmt.Printf("Report Digest: %s\n\n%s\n", digest, cmd)
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8787", "listen address")
	root := fs.String("root", ".", "workspace root containing gno/ demo packages")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	studio := &server.Studio{WorkspaceRoot: absRoot}
	fmt.Printf("Crucible Studio listening on http://%s (workspace=%s)\n", *addr, absRoot)
	return http.ListenAndServe(*addr, studio.Handler())
}

func cmdMCP() error {
	srv := &mcp.Server{Version: version}
	return srv.ServeStdio(context.Background(), os.Stdin, os.Stdout)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// reorderFlags moves --flag / -flag arguments before positional arguments so
// stdlib flag.FlagSet accepts both `crucible fuzz --seed 42 ./dir` and
// `crucible fuzz ./dir --seed 42`.
func reorderFlags(args []string) []string {
	var flags, pos []string
	boolFlags := map[string]bool{
		"-json": true, "--json": true,
		"-standalone": true, "--standalone": true,
		"-auto-synth": true, "--auto-synth": true,
		"-passed": true, "--passed": true,
		"-h": true, "-help": true, "--help": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}
