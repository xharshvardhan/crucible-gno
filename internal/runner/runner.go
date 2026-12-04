package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xharshvardhan/crucible-gno/internal/rpc"
	"github.com/xharshvardhan/crucible-gno/internal/synth"
)

// TestCaseResult holds parsed execution metrics for a single GnoVM test function.
type TestCaseResult struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Duration string `json:"duration"`
	GasUsed  int64  `json:"gas_used"`
}

// FuzzReport bundles real GnoVM test execution results and cryptographic attestation data.
type FuzzReport struct {
	Target          string           `json:"target"`
	PkgPath         string           `json:"pkg_path"`
	SourceHash      string           `json:"source_hash"`
	Seed            uint64           `json:"seed"`
	Runs            int              `json:"runs"`
	Passed          bool             `json:"passed"`
	TotalGas        int64            `json:"total_gas"`
	ElapsedMs       int64            `json:"elapsed_ms"`
	GnoVersion      string           `json:"gno_version"`
	Tests           []TestCaseResult `json:"tests"`
	ReportHash      string           `json:"report_hash"`
	AttestCommand   string           `json:"attest_command"`
	RawOutput       string           `json:"raw_output"`
	SynthesizedCode string           `json:"synthesized_code,omitempty"`
}

// Options controls a GnoVM fuzz run.
type Options struct {
	PkgPath      string
	Seed         uint64
	Runs         int
	AutoSynth    bool
	ArenaRealm   string
	GnoBin       string
	GnoRoot      string
	Timeout      time.Duration
}

// ComputeCanonicalReportHash matches gno/p/crucible/digest.gno and gno/r/crucible/arena.gno byte-for-byte.
func ComputeCanonicalReportHash(
	pkgOrSuite string,
	seed uint64,
	runs int,
	propertiesCount int,
	invariantsCount int,
	passed bool,
	shrunkTrace string,
) string {
	passStr := "0"
	if passed {
		passStr = "1"
	}
	payload := "crucible:v1|" +
		pkgOrSuite + "|" +
		strconv.FormatUint(seed, 10) + "|" +
		strconv.Itoa(runs) + "|" +
		strconv.Itoa(propertiesCount) + "|" +
		strconv.Itoa(invariantsCount) + "|" +
		passStr + "|" +
		shrunkTrace
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// BuildAttestCommand builds the exact gnokey command to submit a Proof-of-Fuzzing
// attestation to the on-chain Crucible Arena realm on Onyx Testnet.
func BuildAttestCommand(arenaRealm, pkgPath, sourceHash string, seed uint64, runs, props, invariants int, passed bool, shrunkTrace, reportHash string) string {
	if arenaRealm == "" {
		arenaRealm = "gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible"
	}
	passLit := "false"
	if passed {
		passLit = "true"
	}
	return fmt.Sprintf(
		`gnokey maketx call -pkgpath %q -func SubmitReport -args %q -args %q -args %d -args %d -args %d -args %d -args %s -args %q -args %q -gas-fee 1000000ugnot -gas-wanted 10000000 -broadcast -chainid onyx-1 -remote https://rpc.onyx.testnets.gno.land:443 <keyname>`,
		arenaRealm, pkgPath, sourceHash, seed, runs, props, invariants, passLit, shrunkTrace, reportHash,
	)
}

// ResolveGnoBinary finds the `gno` binary via explicit override, PATH, or ~/.local/bin/gno.
func ResolveGnoBinary(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if p, err := exec.LookPath("gno"); err == nil {
		return p, nil
	}
	home, _ := os.UserHomeDir()
	cand := filepath.Join(home, ".local", "bin", "gno")
	if info, err := os.Stat(cand); err == nil && !info.IsDir() {
		return cand, nil
	}
	return "", fmt.Errorf("gno binary not found in PATH or ~/.local/bin/gno")
}

// ResolveGnoRoot locates GNOROOT containing gnovm/stdlibs.
func ResolveGnoRoot(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv("GNOROOT"); env != "" {
		if _, err := os.Stat(filepath.Join(env, "gnovm", "stdlibs")); err == nil {
			return env
		}
	}
	home, _ := os.UserHomeDir()
	cand := filepath.Join(home, ".local", "share", "gnoroot")
	if _, err := os.Stat(filepath.Join(cand, "gnovm", "stdlibs")); err == nil {
		return cand
	}
	return ""
}

// RunLocalDir executes real `gno test -v .` against a local Gno package directory.
// If opts.AutoSynth is true, it copies the package into a scratch workspace, adds a
// synthesized standalone fuzz harness, and runs GnoVM without polluting the user's directory.
func RunLocalDir(ctx context.Context, dir string, opts Options) (*FuzzReport, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if opts.Seed == 0 {
		opts.Seed = 20261218
	}
	if opts.Runs <= 0 {
		opts.Runs = 64
	}
	if opts.Timeout == 0 {
		opts.Timeout = 45 * time.Second
	}

	files, pkgPath, err := readDirGnoFiles(absDir)
	if err != nil {
		return nil, err
	}
	if opts.PkgPath != "" {
		pkgPath = opts.PkgPath
	}
	if pkgPath == "" {
		pkgPath = "gno.land/r/local/" + filepath.Base(absDir)
	}

	if opts.AutoSynth {
		return RunOnFiles(ctx, pkgPath, files, opts)
	}

	return execGnoTest(ctx, absDir, absDir, pkgPath, rpc.HashFiles(files), "", opts)
}

// RunOnFiles materializes an in-memory map of Gno source files (e.g., fetched live from
// Onyx/Mainnet via ABCI) into a clean temp workspace, optionally synthesizes a standalone
// fuzz harness, and runs real `gno test -v .` on GnoVM.
func RunOnFiles(ctx context.Context, pkgPath string, files map[string]string, opts Options) (*FuzzReport, error) {
	if opts.Seed == 0 {
		opts.Seed = 20261218
	}
	if opts.Runs <= 0 {
		opts.Runs = 64
	}
	if opts.Timeout == 0 {
		opts.Timeout = 45 * time.Second
	}

	tmpDir, err := os.MkdirTemp("", "crucible-gno-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	hasGnomod := false
	for name, content := range files {
		if strings.Contains(name, "/") || strings.Contains(name, "..") {
			continue
		}
		if name == "gnomod.toml" {
			hasGnomod = true
		}
		if err := os.WriteFile(filepath.Join(tmpDir, name), []byte(content), 0o644); err != nil {
			return nil, err
		}
	}
	if !hasGnomod {
		mod := fmt.Sprintf("module = %q\ngno = \"0.9\"\n", pkgPath)
		if err := os.WriteFile(filepath.Join(tmpDir, "gnomod.toml"), []byte(mod), 0o644); err != nil {
			return nil, err
		}
	}

	var synthCode string
	if opts.AutoSynth {
		res, err := synth.SynthesizeFiles(files, synth.Options{
			Seed:       opts.Seed,
			Runs:       opts.Runs,
			Standalone: true,
		})
		if err != nil {
			return nil, fmt.Errorf("synthesize fuzz harness: %w", err)
		}
		synthCode = res.Source
		if err := os.WriteFile(filepath.Join(tmpDir, res.TestFile), []byte(res.Source), 0o644); err != nil {
			return nil, err
		}
	}

	return execGnoTest(ctx, pkgPath, tmpDir, pkgPath, rpc.HashFiles(files), synthCode, opts)
}

func execGnoTest(ctx context.Context, target, workDir, pkgPath, sourceHash, synthCode string, opts Options) (*FuzzReport, error) {
	gnoBin, err := ResolveGnoBinary(opts.GnoBin)
	if err != nil {
		return nil, err
	}
	gnoRoot := ResolveGnoRoot(opts.GnoRoot)

	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	// Capture gno version.
	verOut, _ := exec.CommandContext(runCtx, gnoBin, "version").CombinedOutput()
	gnoVer := strings.TrimSpace(string(verOut))

	cmd := exec.CommandContext(runCtx, gnoBin, "test", "-v", ".")
	cmd.Dir = workDir
	env := os.Environ()
	if gnoRoot != "" {
		env = append(env, "GNOROOT="+gnoRoot)
	}
	cmd.Env = env

	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined

	start := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(start)

	rawOut := combined.String()
	tests, totalGas := parseGnoTestOutput(rawOut)
	passed := runErr == nil

	propsCount := len(tests)
	if propsCount == 0 {
		propsCount = 1
	}
	invariantsCount := 1
	shrunkTrace := ""
	if !passed {
		shrunkTrace = extractFailureLine(rawOut)
	}

	reportHash := ComputeCanonicalReportHash(
		pkgPath,
		opts.Seed,
		opts.Runs,
		propsCount,
		invariantsCount,
		passed,
		shrunkTrace,
	)

	return &FuzzReport{
		Target:          target,
		PkgPath:         pkgPath,
		SourceHash:      sourceHash,
		Seed:            opts.Seed,
		Runs:            opts.Runs,
		Passed:          passed,
		TotalGas:        totalGas,
		ElapsedMs:       elapsed.Milliseconds(),
		GnoVersion:      gnoVer,
		Tests:           tests,
		ReportHash:      reportHash,
		AttestCommand:   BuildAttestCommand(opts.ArenaRealm, pkgPath, sourceHash, opts.Seed, opts.Runs, propsCount, invariantsCount, passed, shrunkTrace, reportHash),
		RawOutput:       rawOut,
		SynthesizedCode: synthCode,
	}, nil
}

var (
	reResult = regexp.MustCompile(`^---\s+(PASS|FAIL):\s+(\S+)\s+\(([^)]+)\)`)
	reGas    = regexp.MustCompile(`^---\s+GAS:\s+(\d+)`)
)

func parseGnoTestOutput(out string) ([]TestCaseResult, int64) {
	var results []TestCaseResult
	var totalGas int64

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if m := reResult.FindStringSubmatch(line); m != nil {
			results = append(results, TestCaseResult{
				Name:     m[2],
				Passed:   m[1] == "PASS",
				Duration: m[3],
			})
			continue
		}
		if m := reGas.FindStringSubmatch(line); m != nil && len(results) > 0 {
			gas, err := strconv.ParseInt(m[1], 10, 64)
			if err == nil {
				results[len(results)-1].GasUsed = gas
				totalGas += gas
			}
		}
	}
	return results, totalGas
}

func extractFailureLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "panic:") || strings.HasPrefix(trim, "FAIL") || strings.Contains(trim, "_test.gno:") {
			if len(trim) > 180 {
				return trim[:180]
			}
			return trim
		}
	}
	return "gno test failure"
}

func readDirGnoFiles(dir string) (map[string]string, string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", err
	}
	files := make(map[string]string)
	var pkgPath string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "gnomod.toml" || strings.HasSuffix(name, ".gno") {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return nil, "", err
			}
			files[name] = string(raw)
			if name == "gnomod.toml" {
				for _, line := range strings.Split(string(raw), "\n") {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(line, "module") {
						parts := strings.SplitN(line, "=", 2)
						if len(parts) == 2 {
							pkgPath = strings.Trim(strings.TrimSpace(parts[1]), `"'`)
						}
					}
				}
			}
		}
	}
	if len(files) == 0 {
		return nil, "", fmt.Errorf("no .gno files found in %s", dir)
	}
	return files, pkgPath, nil
}
