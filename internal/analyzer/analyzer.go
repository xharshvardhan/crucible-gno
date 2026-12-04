package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xharshvardhan/crucible-gno/internal/rpc"
)

// Severity levels calibrated to Gno.land's official security audit spec.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// Finding describes one AST-verified Gno v1.8 security or determinism issue.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	ThreatClass string   `json:"threat_class"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Function    string   `json:"function,omitempty"`
	Snippet     string   `json:"snippet"`
	Explanation string   `json:"explanation"`
	Remediation string   `json:"remediation"`
}

// Entrypoint summarizes an exported function in a Gno realm/package.
type Entrypoint struct {
	Name       string   `json:"name"`
	File       string   `json:"file"`
	Line       int      `json:"line"`
	IsCrossing bool     `json:"is_crossing"`
	Params     []string `json:"params"`
	Returns    []string `json:"returns"`
	UsesBanker bool     `json:"uses_banker"`
	UsesOrigin bool     `json:"uses_origin_send"`
	ChecksAuth bool     `json:"checks_auth"`
}

// Report is the complete static analysis output for a Gno package/realm.
type Report struct {
	Target        string       `json:"target"`
	PackageName   string       `json:"package_name"`
	PackageKind   string       `json:"package_kind"` // "realm" or "pure_package"
	SourceHash    string       `json:"source_hash"`
	FilesScanned  int          `json:"files_scanned"`
	SecurityScore int          `json:"security_score"`
	Grade         string       `json:"grade"`
	Entrypoints   []Entrypoint `json:"entrypoints"`
	Findings      []Finding    `json:"findings"`
	Summary       struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Low      int `json:"low"`
	} `json:"summary"`
}

// AnalyzeDir parses all non-test .gno files in dir and runs all 11 Gno v1.8 rules.
func AnalyzeDir(dir string) (*Report, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", dir, err)
	}
	files := make(map[string]string)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "gnomod.toml" || (strings.HasSuffix(name, ".gno") && !strings.HasSuffix(name, "_test.gno") && !strings.HasSuffix(name, "_filetest.gno")) {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			files[name] = string(raw)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no non-test .gno files found in %s", dir)
	}
	return AnalyzeFiles(dir, files)
}

// AnalyzeFiles parses an in-memory map of filename->source (such as live on-chain
// source retrieved via rpc.FetchPackage) and runs all 11 Gno v1.8 AST rules.
func AnalyzeFiles(target string, files map[string]string) (*Report, error) {
	rep := &Report{
		Target:     target,
		SourceHash: rpc.HashFiles(files),
	}

	names := make([]string, 0, len(files))
	for name := range files {
		if strings.HasSuffix(name, ".gno") && !strings.HasSuffix(name, "_test.gno") && !strings.HasSuffix(name, "_filetest.gno") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("no non-test .gno source files provided for %s", target)
	}

	fset := token.NewFileSet()
	parsed := make(map[string]*ast.File, len(names))
	linesByFile := make(map[string][]string, len(names))

	for _, name := range names {
		src := files[name]
		af, err := parser.ParseFile(fset, name, src, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		if rep.PackageName == "" {
			rep.PackageName = af.Name.Name
		}
		parsed[name] = af
		linesByFile[name] = strings.Split(src, "\n")
	}
	rep.FilesScanned = len(names)
	isPurePkg := detectPurePackage(target, files, parsed)
	if isPurePkg {
		rep.PackageKind = "pure_package"
	} else {
		rep.PackageKind = "realm"
	}

	// Package-wide signals (e.g., whether OriginSend exists with zero SendCoins path).
	var (
		hasOriginSendFile string
		hasOriginSendLine int
		hasSendCoins      bool
		pkgMutVars        = make(map[string]bool)
		interfaceTypes    = make(map[string]bool)
	)

	// Pass 1: collect package-level declarations, mutable globals, interfaces, and SendCoins usage.
	for _, name := range names {
		af := parsed[name]
		lines := linesByFile[name]

		for _, decl := range af.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if _, isIface := s.Type.(*ast.InterfaceType); isIface {
						interfaceTypes[s.Name.Name] = true
					}
					if st, isStruct := s.Type.(*ast.StructType); isStruct && st.Fields != nil {
						for _, field := range st.Fields.List {
							tStr := exprToString(field.Type)
							line := fset.Position(field.Pos()).Line
							// CRU-005: Persisted banker.Banker in struct field.
							if tStr == "banker.Banker" || tStr == "Banker" {
								rep.Findings = append(rep.Findings, Finding{
									RuleID:      "CRU-005",
									ThreatClass: "Banker Capability Persistence",
									Severity:    SeverityHigh,
									Title:       "banker.Banker persisted in struct field",
									File:        name,
									Line:        line,
									Snippet:     snippetAt(lines, line),
									Explanation: "In Gno v1.8, banker.NewBanker(BankerTypeRealmSend, cur) returns a persistable capability with no expiry or revocation. Storing it in state permanently grants spending authority and bypasses future pause/allowlist checks.",
									Remediation: "Mint banker.NewBanker(banker.BankerTypeRealmSend, cur) locally inside the crossing function right before SendCoins and never store it in package state or structs.",
								})
							}
							// CRU-006: Stored ephemeral realm value in struct field.
							if tStr == "realm" {
								rep.Findings = append(rep.Findings, Finding{
									RuleID:      "CRU-006",
									ThreatClass: "Ephemeral Realm Persistence",
									Severity:    SeverityCritical,
									Title:       "Ephemeral `realm` value stored in struct field",
									File:        name,
									Line:        line,
									Snippet:     snippetAt(lines, line),
									Explanation: "GnoVM refuses to persist `realm` values (`refusePersistRealmHIV`) and aborts the transaction on finalize.",
									Remediation: "Persist `cur.Previous().Address()` or `cur.Previous().PkgPath()` instead of the `realm` token.",
								})
							}
							// CRU-008: Function-typed callback field in realm struct (applies to /r/ realms with state;
							// stateless /p/ libraries may accept higher-order functions like property predicates).
							if !isPurePkg {
								if _, isFn := field.Type.(*ast.FuncType); isFn {
									rep.Findings = append(rep.Findings, Finding{
										RuleID:      "CRU-008",
										ThreatClass: "Class 4 — closed-over-authority",
										Severity:    SeverityHigh,
										Title:       "Function callback stored in realm struct state",
										File:        name,
										Line:        line,
										Snippet:     snippetAt(lines, line),
										Explanation: "Storing a caller-controllable `func(...)` in realm state creates a Class 4 (active or latent) authority-laundering surface.",
										Remediation: "Replace stored callbacks with explicit command structs or allowlisted concrete types.",
									})
								}
							}
						}
					}
					// Check interface methods for Class 1a (non-first realm param).
					if iface, isIface := s.Type.(*ast.InterfaceType); isIface && iface.Methods != nil {
						for _, m := range iface.Methods.List {
							ft, ok := m.Type.(*ast.FuncType)
							if !ok {
								continue
							}
							if hasNonFirstRealmParam(ft) {
								line := fset.Position(m.Pos()).Line
								rep.Findings = append(rep.Findings, Finding{
									RuleID:      "CRU-001",
									ThreatClass: "Class 1a — cur-disclosure",
									Severity:    SeverityCritical,
									Title:       "Interface method declares `realm` after parameter position 0",
									File:        name,
									Line:        line,
									Snippet:     snippetAt(lines, line),
									Explanation: "Passing `cur` as a non-first argument forwards live realm capability to untrusted implementations, letting them cross or mint a banker as your realm.",
									Remediation: "Either make `realm` the first parameter (crossing method called with `cross(cur)`) or pass `caller address` instead.",
								})
							}
						}
					}
				case *ast.ValueSpec:
					if gd.Tok != token.VAR {
						continue
					}
					tStr := ""
					if s.Type != nil {
						tStr = exprToString(s.Type)
					}
					line := fset.Position(s.Pos()).Line
					for _, id := range s.Names {
						pkgMutVars[id.Name] = true
					}
					if tStr == "banker.Banker" || tStr == "Banker" {
						rep.Findings = append(rep.Findings, Finding{
							RuleID:      "CRU-005",
							ThreatClass: "Banker Capability Persistence",
							Severity:    SeverityHigh,
							Title:       "banker.Banker stored in package-level variable",
							File:        name,
							Line:        line,
							Snippet:     snippetAt(lines, line),
							Explanation: "Persisting a banker in package state grants irrevocable spending authority across future transactions.",
							Remediation: "Create an ephemeral banker inside each crossing function where coins are transferred.",
						})
					}
					if tStr == "realm" {
						rep.Findings = append(rep.Findings, Finding{
							RuleID:      "CRU-006",
							ThreatClass: "Ephemeral Realm Persistence",
							Severity:    SeverityCritical,
							Title:       "Ephemeral `realm` value stored in package variable",
							File:        name,
							Line:        line,
							Snippet:     snippetAt(lines, line),
							Explanation: "Realm values are tied to a single call frame and panic on persistence.",
							Remediation: "Store `address` or `string` package paths instead.",
						})
					}
					if _, isFn := s.Type.(*ast.FuncType); isFn {
						rep.Findings = append(rep.Findings, Finding{
							RuleID:      "CRU-008",
							ThreatClass: "Class 4 — closed-over-authority",
							Severity:    SeverityHigh,
							Title:       "Function-valued package variable in realm state",
							File:        name,
							Line:        line,
							Snippet:     snippetAt(lines, line),
							Explanation: "Writable function-valued realm state creates a Class 4 closed-over-authority hazard.",
							Remediation: "Remove stored callback variables or document and lock down constructor trust boundaries.",
						})
					}
				}
			}
		}

		ast.Inspect(af, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee := exprToString(call.Fun)
			if strings.HasSuffix(callee, ".SendCoins") {
				hasSendCoins = true
			}
			if strings.HasSuffix(callee, ".OriginSend") && hasOriginSendFile == "" {
				hasOriginSendFile = name
				hasOriginSendLine = fset.Position(call.Pos()).Line
			}
			return true
		})
	}

	// Pass 2: deep per-function inspection across all 11 rules.
	for _, name := range names {
		af := parsed[name]
		lines := linesByFile[name]

		for _, decl := range af.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fnName := fd.Name.Name
			fnLine := fset.Position(fd.Pos()).Line
			isExported := ast.IsExported(fnName)
			params := flattenParams(fd.Type.Params)
			returns := flattenReturns(fd.Type.Results)
			isCrossing := len(params) > 0 && params[0].typeStr == "realm"
			curIdent := ""
			if isCrossing {
				curIdent = params[0].name
			}

			bodyInfo := inspectFuncBody(fset, fd.Body, curIdent, pkgMutVars)

			if isExported && fd.Recv == nil {
				paramStrs := make([]string, 0, len(params))
				for _, p := range params {
					if p.name != "" {
						paramStrs = append(paramStrs, p.name+" "+p.typeStr)
					} else {
						paramStrs = append(paramStrs, p.typeStr)
					}
				}
				rep.Entrypoints = append(rep.Entrypoints, Entrypoint{
					Name:       fnName,
					File:       name,
					Line:       fnLine,
					IsCrossing: isCrossing,
					Params:     paramStrs,
					Returns:    returns,
					UsesBanker: bodyInfo.usesBanker,
					UsesOrigin: bodyInfo.usesOriginSend,
					ChecksAuth: bodyInfo.checksPrevAddr || bodyInfo.checksIsUserCall || bodyInfo.checksIsCurrent,
				})
			}

			// CRU-001: Class 1a — non-first realm param or forwarding `cur` as non-first arg to external call.
			if isExported && hasNonFirstRealmParam(fd.Type) {
				// Non-crossing helpers with secondary `rlm realm` are allowed ONLY if they check `rlm.IsCurrent()`.
				rlmName := secondaryRealmParamName(params)
				if !bodyInfo.checksIsCurrent {
					rep.Findings = append(rep.Findings, Finding{
						RuleID:      "CRU-003",
						ThreatClass: "Class 2 — unchecked-secondary-realm",
						Severity:    SeverityCritical,
						Title:       fmt.Sprintf("Secondary `realm` parameter %q used without IsCurrent() check", rlmName),
						File:        name,
						Line:        fnLine,
						Function:    fnName,
						Snippet:     snippetAt(lines, fnLine),
						Explanation: "A non-crossing helper accepting a secondary `realm` value must verify `rlm.IsCurrent()` before trusting `.Previous()` or `.Address()`; otherwise a caller can supply a stale or previous realm token.",
						Remediation: fmt.Sprintf("Add `if !%s.IsCurrent() { panic(\"spoofed realm\") }` at the top of %s.", rlmName, fnName),
					})
				}
			}
			for _, leakLine := range bodyInfo.curDisclosures {
				rep.Findings = append(rep.Findings, Finding{
					RuleID:      "CRU-001",
					ThreatClass: "Class 1a — cur-disclosure",
					Severity:    SeverityCritical,
					Title:       "Live `cur` realm capability forwarded to external call",
					File:        name,
					Line:        leakLine,
					Function:    fnName,
					Snippet:     snippetAt(lines, leakLine),
					Explanation: "Passing raw `cur` (instead of `cross(cur)`) to another package/realm lets untrusted code impersonate your realm and mint a banker over your balance.",
					Remediation: "Call external crossing functions using `cross(cur)`, or pass `cur.Previous().Address()` as a plain address value.",
				})
			}

			// CRU-002: Class 2 — designation-forgery (exported mutating func taking caller/user/owner/from address or pkgPath).
			if isExported && isCrossing && fd.Recv == nil && fnName != "Render" {
				for _, p := range params[1:] {
					lower := strings.ToLower(p.name)
					if p.typeStr == "address" && isIdentityParamName(lower) && !bodyInfo.checksPrevAddr {
						rep.Findings = append(rep.Findings, Finding{
							RuleID:      "CRU-002",
							ThreatClass: "Class 2 — designation-forgery",
							Severity:    SeverityCritical,
							Title:       fmt.Sprintf("Crossing function %s trusts caller-supplied identity parameter `%s address`", fnName, p.name),
							File:        name,
							Line:        fnLine,
							Function:    fnName,
							Snippet:     snippetAt(lines, fnLine),
							Explanation: "Any attacker can invoke this crossing entrypoint passing a victim's address. Caller identity must be derived from `cur.Previous().Address()`, never from user-supplied parameters.",
							Remediation: fmt.Sprintf("Remove `%s address` from %s and derive the authenticated caller via `caller := cur.Previous().Address()`.", p.name, fnName),
						})
					}
				}
			}

			// CRU-004: Payment bypass — unsafe.OriginSend() used with IsUser() or without IsUserCall().
			if bodyInfo.usesOriginSend {
				if bodyInfo.usesIsUser {
					rep.Findings = append(rep.Findings, Finding{
						RuleID:      "CRU-004",
						ThreatClass: "Payment Guard — MsgRun Bypass",
						Severity:    SeverityCritical,
						Title:       fmt.Sprintf("%s guards OriginSend() with IsUser() instead of IsUserCall()", fnName),
						File:        name,
						Line:        bodyInfo.originSendLine,
						Function:    fnName,
						Snippet:     snippetAt(lines, bodyInfo.originSendLine),
						Explanation: "`IsUser()` admits ephemeral `MsgRun` scripts (`gno.land/e/...`), which can consume the `OriginSend()` envelope before forwarding control, draining pre-existing realm balance.",
						Remediation: "Replace `cur.Previous().IsUser()` with `if !cur.Previous().IsUserCall() { panic(\"only EOA MsgCall\") }`.",
					})
				} else if !bodyInfo.checksIsUserCall {
					rep.Findings = append(rep.Findings, Finding{
						RuleID:      "CRU-004",
						ThreatClass: "Payment Guard — Missing IsUserCall()",
						Severity:    SeverityCritical,
						Title:       fmt.Sprintf("%s reads OriginSend() without cur.Previous().IsUserCall() guard", fnName),
						File:        name,
						Line:        bodyInfo.originSendLine,
						Function:    fnName,
						Snippet:     snippetAt(lines, bodyInfo.originSendLine),
						Explanation: "Without `cur.Previous().IsUserCall()`, an intermediate realm or `MsgRun` script can forward a call while reading the original sender's `OriginSend()` envelope.",
						Remediation: "Guard payment entrypoints at the top with `if !cur.Previous().IsUserCall() { panic(\"EOA MsgCall required\") }`.",
					})
				}
			}

			// CRU-007: Class 3 — open interface parameter on exported crossing entrypoint without concrete type assertion.
			if isExported && isCrossing {
				for _, p := range params[1:] {
					if interfaceTypes[p.typeStr] && !bodyInfo.hasTypeAssert {
						rep.Findings = append(rep.Findings, Finding{
							RuleID:      "CRU-007",
							ThreatClass: "Class 3 — impl-substitution",
							Severity:    SeverityHigh,
							Title:       fmt.Sprintf("%s accepts open interface `%s` without canonical concrete type assertion", fnName, p.typeStr),
							File:        name,
							Line:        fnLine,
							Function:    fnName,
							Snippet:     snippetAt(lines, fnLine),
							Explanation: "An attacker can pass a hostile implementation of the interface that lies on reads or re-enters state mutations.",
							Remediation: "Gate external interface parameters with a concrete type assertion `_, ok := v.(*CanonicalImpl)` or `IsCanonical*(v)` and follow Checks-Effects-Interactions.",
						})
					}
				}
			}

			// CRU-008: Class 4 — exported realm function accepting func(...) callback parameter.
			if isExported && !isPurePkg {
				for _, p := range params {
					if p.isFuncType {
						rep.Findings = append(rep.Findings, Finding{
							RuleID:      "CRU-008",
							ThreatClass: "Class 4 — closed-over-authority",
							Severity:    SeverityHigh,
							Title:       fmt.Sprintf("Exported function %s accepts arbitrary callback `%s`", fnName, p.typeStr),
							File:        name,
							Line:        fnLine,
							Function:    fnName,
							Snippet:     snippetAt(lines, fnLine),
							Explanation: "Invoking or storing caller-supplied `func(...)` callbacks inside a realm can trigger no-anchor authority laundering (Class 4 / Safety Hypothesis C).",
							Remediation: "Avoid accepting `func(...)` parameters in public realm entrypoints; use typed command enums or domain-specific structs.",
						})
					}
				}
			}

			// CRU-009: Aliased mutable pointer leak — exported read getter returning pointer/slice to package state.
			if isExported && !isCrossing && fd.Recv == nil && len(returns) > 0 {
				if bodyInfo.returnsPkgMutRef && (strings.HasPrefix(returns[0], "*") || strings.HasPrefix(returns[0], "[]") || strings.HasPrefix(returns[0], "map[")) {
					rep.Findings = append(rep.Findings, Finding{
						RuleID:      "CRU-009",
						ThreatClass: "Aliased Mutable Pointer Leak (D2 Borrow-Back)",
						Severity:    SeverityMedium,
						Title:       fmt.Sprintf("Exported getter %s returns aliased reference `%s` to internal mutable state", fnName, returns[0]),
						File:        name,
						Line:        fnLine,
						Function:    fnName,
						Snippet:     snippetAt(lines, fnLine),
						Explanation: "Returning a pointer/slice to internal realm state lets foreign callers invoke mutating methods on it under Borrow Rule D2.",
						Remediation: "Return a by-value copy (e.g., `return *state`), primitive fields, or an immutable read-only wrapper.",
					})
				}
			}

			// CRU-010: Non-deterministic / platform-dependent math (`math.MaxInt`, `math.MinInt`, float64 in crossing fn, cap() check).
			for _, det := range bodyInfo.determinismHazards {
				rep.Findings = append(rep.Findings, Finding{
					RuleID:      "CRU-010",
					ThreatClass: "Determinism & Portability Hazard",
					Severity:    SeverityMedium,
					Title:       det.title,
					File:        name,
					Line:        det.line,
					Function:    fnName,
					Snippet:     snippetAt(lines, det.line),
					Explanation: det.explanation,
					Remediation: "Use explicit fixed-width integers (`int64`, `uint64`) and deterministic integer arithmetic.",
				})
			}

			// CRU-011: Unchecked negative amount in coin-moving crossing function.
			if isExported && isCrossing && bodyInfo.usesSendCoins {
				for _, p := range params[1:] {
					if (p.typeStr == "int64" || p.typeStr == "int") && isAmountParamName(strings.ToLower(p.name)) {
						if !bodyInfo.checksNonNegative(p.name) {
							rep.Findings = append(rep.Findings, Finding{
								RuleID:      "CRU-011",
								ThreatClass: "Missing Amount Bound Guard",
								Severity:    SeverityHigh,
								Title:       fmt.Sprintf("%s subtracts/transfers `%s` without rejecting negative/zero values", fnName, p.name),
								File:        name,
								Line:        fnLine,
								Function:    fnName,
								Snippet:     snippetAt(lines, fnLine),
								Explanation: "If a negative `amount` passes `amount <= balance`, subtracting a negative value inflates the caller's balance indefinitely.",
								Remediation: fmt.Sprintf("Guard at function entry: `if %s <= 0 { panic(\"amount must be positive\") }`.", p.name),
							})
						}
					}
				}
			}
		}
	}

	// Package-wide CRU-011b: OriginSend consumed with zero SendCoins withdrawal path anywhere.
	if hasOriginSendFile != "" && !hasSendCoins {
		rep.Findings = append(rep.Findings, Finding{
			RuleID:      "CRU-011",
			ThreatClass: "Operational — Locked Funds Risk",
			Severity:    SeverityMedium,
			Title:       "Realm accepts OriginSend() coins with no SendCoins withdrawal path",
			File:        hasOriginSendFile,
			Line:        hasOriginSendLine,
			Snippet:     snippetAt(linesByFile[hasOriginSendFile], hasOriginSendLine),
			Explanation: "Coins sent to this realm can become permanently locked if there is no banker.SendCoins payout, refund, or forwarding path.",
			Remediation: "Implement an authenticated withdrawal/refund path via `banker.NewBanker(banker.BankerTypeRealmSend, cur)` or document burn-on-receipt intent.",
		})
	}

	sort.Slice(rep.Findings, func(i, j int) bool {
		if severityRank(rep.Findings[i].Severity) != severityRank(rep.Findings[j].Severity) {
			return severityRank(rep.Findings[i].Severity) < severityRank(rep.Findings[j].Severity)
		}
		if rep.Findings[i].File != rep.Findings[j].File {
			return rep.Findings[i].File < rep.Findings[j].File
		}
		return rep.Findings[i].Line < rep.Findings[j].Line
	})

	score := 100
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityCritical:
			rep.Summary.Critical++
			score -= 25
		case SeverityHigh:
			rep.Summary.High++
			score -= 15
		case SeverityMedium:
			rep.Summary.Medium++
			score -= 7
		case SeverityLow:
			rep.Summary.Low++
			score -= 3
		}
	}
	if score < 0 {
		score = 0
	}
	rep.SecurityScore = score
	rep.Grade = scoreToGrade(score)

	return rep, nil
}

type paramInfo struct {
	name       string
	typeStr    string
	isFuncType bool
}

func flattenParams(fl *ast.FieldList) []paramInfo {
	if fl == nil {
		return nil
	}
	var out []paramInfo
	for _, f := range fl.List {
		tStr := exprToString(f.Type)
		_, isFn := f.Type.(*ast.FuncType)
		if len(f.Names) == 0 {
			out = append(out, paramInfo{typeStr: tStr, isFuncType: isFn})
			continue
		}
		for _, id := range f.Names {
			out = append(out, paramInfo{name: id.Name, typeStr: tStr, isFuncType: isFn})
		}
	}
	return out
}

func flattenReturns(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		tStr := exprToString(f.Type)
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			out = append(out, tStr)
		}
	}
	return out
}

func hasNonFirstRealmParam(ft *ast.FuncType) bool {
	params := flattenParams(ft.Params)
	for i := 1; i < len(params); i++ {
		if params[i].typeStr == "realm" {
			return true
		}
	}
	return false
}

func secondaryRealmParamName(params []paramInfo) string {
	for i := 1; i < len(params); i++ {
		if params[i].typeStr == "realm" {
			if params[i].name != "" {
				return params[i].name
			}
			return "rlm"
		}
	}
	return "rlm"
}

type detHazard struct {
	line        int
	title       string
	explanation string
}

type funcBodyInfo struct {
	usesBanker         bool
	usesSendCoins      bool
	usesOriginSend     bool
	originSendLine     int
	usesIsUser         bool
	checksIsUserCall   bool
	checksIsCurrent    bool
	checksPrevAddr     bool
	hasTypeAssert      bool
	returnsPkgMutRef   bool
	curDisclosures     []int
	determinismHazards []detHazard
	guardedPositive    map[string]bool
}

func (fi *funcBodyInfo) checksNonNegative(param string) bool {
	return fi.guardedPositive[param]
}

func inspectFuncBody(fset *token.FileSet, body *ast.BlockStmt, curIdent string, pkgMutVars map[string]bool) funcBodyInfo {
	info := funcBodyInfo{
		guardedPositive: make(map[string]bool),
	}

	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			callee := exprToString(x.Fun)
			line := fset.Position(x.Pos()).Line
			if strings.Contains(callee, "NewBanker") || strings.Contains(callee, "NewReadonlyBanker") {
				info.usesBanker = true
			}
			if strings.HasSuffix(callee, ".SendCoins") {
				info.usesSendCoins = true
			}
			if strings.HasSuffix(callee, ".OriginSend") {
				info.usesOriginSend = true
				if info.originSendLine == 0 {
					info.originSendLine = line
				}
			}
			if strings.HasSuffix(callee, ".IsUser") {
				info.usesIsUser = true
			}
			if strings.HasSuffix(callee, ".IsUserCall") {
				info.checksIsUserCall = true
			}
			if strings.HasSuffix(callee, ".IsCurrent") {
				info.checksIsCurrent = true
			}
			if strings.Contains(callee, ".Previous().Address") || strings.HasSuffix(callee, ".Previous") {
				info.checksPrevAddr = true
			}
			if callee == "cap" {
				info.determinismHazards = append(info.determinismHazards, detHazard{
					line:        line,
					title:       "Observing slice capacity via cap()",
					explanation: "Go/Gno append capacity growth can diverge across VM versions; never branch consensus logic on cap().",
				})
			}
			// Check Class 1a: raw `cur` passed to selector call (external package/method) as non-first arg
			// (excluding banker.NewBanker(..., cur), which is a trusted stdlib call).
			if curIdent != "" && curIdent != "_" && len(x.Args) > 1 {
				if sel, isSel := x.Fun.(*ast.SelectorExpr); isSel {
					pkgOrRecv := exprToString(sel.X)
					if pkgOrRecv != "banker" {
						for _, arg := range x.Args[1:] {
							if id, ok := arg.(*ast.Ident); ok && id.Name == curIdent {
								info.curDisclosures = append(info.curDisclosures, line)
							}
						}
					}
				}
			}
		case *ast.SelectorExpr:
			full := exprToString(x)
			line := fset.Position(x.Pos()).Line
			if full == "math.MaxInt" || full == "math.MinInt" || full == "math.MaxUint" {
				info.determinismHazards = append(info.determinismHazards, detHazard{
					line:        line,
					title:       "Architecture-dependent integer bound: " + full,
					explanation: "Platform word-size bounds can diverge between 32-bit and 64-bit runtimes. Use math.MaxInt64 / math.MinInt64.",
				})
			}
		case *ast.TypeAssertExpr:
			info.hasTypeAssert = true
		case *ast.TypeSwitchStmt:
			info.hasTypeAssert = true
		case *ast.ReturnStmt:
			for _, res := range x.Results {
				if id, ok := res.(*ast.Ident); ok && pkgMutVars[id.Name] {
					info.returnsPkgMutRef = true
				}
				if ue, ok := res.(*ast.UnaryExpr); ok && ue.Op == token.AND {
					if id, ok := ue.X.(*ast.Ident); ok && pkgMutVars[id.Name] {
						info.returnsPkgMutRef = true
					}
				}
			}
		case *ast.IfStmt:
			// Detect `if amount <= 0 { panic(...) }` or `if amount < 0 { panic(...) }` guards.
			if bin, ok := x.Cond.(*ast.BinaryExpr); ok {
				if (bin.Op == token.LEQ || bin.Op == token.LSS) && exprToString(bin.Y) == "0" {
					if id, ok := bin.X.(*ast.Ident); ok && blockTerminates(x.Body) {
						info.guardedPositive[id.Name] = true
					}
				}
				if (bin.Op == token.GEQ || bin.Op == token.GTR) && exprToString(bin.X) == "0" {
					if id, ok := bin.Y.(*ast.Ident); ok && blockTerminates(x.Body) {
						info.guardedPositive[id.Name] = true
					}
				}
			}
		}
		return true
	})

	return info
}

func blockTerminates(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ReturnStmt:
			found = true
			return false
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "panic" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isIdentityParamName(lower string) bool {
	switch lower {
	case "user", "caller", "sender", "owner", "from", "account", "actor", "member":
		return true
	}
	return strings.HasPrefix(lower, "caller") || strings.HasPrefix(lower, "sender")
}

func isAmountParamName(lower string) bool {
	switch lower {
	case "amount", "amt", "qty", "quantity", "value", "val", "ugnot", "coins":
		return true
	}
	return strings.Contains(lower, "amount") || strings.Contains(lower, "amt")
}

func exprToString(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return exprToString(t.X) + "." + t.Sel.Name
	case *ast.StarExpr:
		return "*" + exprToString(t.X)
	case *ast.ArrayType:
		return "[]" + exprToString(t.Elt)
	case *ast.MapType:
		return "map[" + exprToString(t.Key) + "]" + exprToString(t.Value)
	case *ast.FuncType:
		return "func(...)"
	case *ast.InterfaceType:
		return "interface{}"
	case *ast.Ellipsis:
		return "..." + exprToString(t.Elt)
	case *ast.BasicLit:
		return t.Value
	case *ast.CallExpr:
		return exprToString(t.Fun) + "()"
	default:
		return fmt.Sprintf("%T", e)
	}
}

func snippetAt(lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	default:
		return 3
	}
}

func scoreToGrade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 85:
		return "A"
	case score >= 70:
		return "B"
	case score >= 50:
		return "C"
	case score >= 30:
		return "D"
	default:
		return "F"
	}
}

// detectPurePackage distinguishes stateless /p/ libraries from stateful /r/ realms
// per Gno's official `/p/` vs `/r/` audit lens (gnolang/gno security.md).
func detectPurePackage(target string, files map[string]string, parsed map[string]*ast.File) bool {
	if strings.Contains(target, "/p/") || strings.HasPrefix(target, "gno.land/p/") {
		return true
	}
	if strings.Contains(target, "/r/") || strings.HasPrefix(target, "gno.land/r/") {
		return false
	}
	if mod, ok := files["gnomod.toml"]; ok {
		if strings.Contains(mod, "gno.land/p/") {
			return true
		}
		if strings.Contains(mod, "gno.land/r/") {
			return false
		}
	}
	// Fallback: if any function declares a `realm` parameter or package has `var` state, treat as realm.
	for _, af := range parsed {
		for _, decl := range af.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok {
				for _, p := range flattenParams(fd.Type.Params) {
					if p.typeStr == "realm" {
						return false
					}
				}
			}
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				return false
			}
		}
	}
	return true
}
