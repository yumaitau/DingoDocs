package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	insertAuditEventsRE = regexp.MustCompile(`(?is)\binsert\s+into\s+(?:"?public"?\s*\.\s*)?"?audit_events"?\b`)
	auditEventsIdentRE  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])audit_events(?:$|[^a-z0-9_])`)
)

// nonRequestAuditInserts lists the only functions permitted to execute a
// direct INSERT INTO audit_events without calling ApplyImpersonation or
// ApplyImpersonationAny. Every entry must be an offline CLI, background system
// job with no user session, or dev/test seeder.
var nonRequestAuditInserts = map[string]string{
	"internal/app/findings/evidence.go:ScanJobForOrg":                       "background malware-scan job has no user session",
	"internal/app/engagements/erasure.go:recordErasure":                     "offline client erasure CLI has no user session",
	"internal/app/tooling/fix_restricted_evidence.go:fixRestrictedEvidence": "offline evidence reclassification CLI writes actor_id=null",
	"internal/app/tooling/seed/seed.go:Run":                                 "development database seeder",
	"internal/app/tooling/seed/homelab.go:Homelab":                          "development homelab seeder",
}

// TestAllRequestAuditInsertsApplyImpersonation walks every non-test Go file in
// cmd/ and internal/ and fails if any function that inserts into audit_events
// forgets to call ApplyImpersonation or ApplyImpersonationAny (unless listed
// in nonRequestAuditInserts as a non-session CLI/system/seed path).
//
// Coverage:
//   - Direct SQL string literals and compile-time `+` string concatenations
//     targeting `audit_events`, `"audit_events"`, `public.audit_events`, or
//     `"public"."audit_events"`.
//   - `CopyFrom` calls referencing `audit_events` in their arguments.
//   - Multiple inserts within the same function/closure: each insert must be
//     preceded by its own ApplyImpersonation or ApplyImpersonationAny call.
//   - Package-level const/var SQL strings containing INSERT INTO audit_events.
//
// Known static-analysis limits:
//   - Runtime-constructed SQL (e.g. fmt.Sprintf with a table name passed from a
//     variable or helper function) and SQL loaded from non-Go files are not
//     evaluated statically.
//   - The guard verifies the helper is called before each insert in the same
//     function/closure, not data-flow propagation into the SQL arguments
//     (which runtime integration tests cover per domain).
func TestAllRequestAuditInsertsApplyImpersonation(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seenAllow := map[string]bool{}
	checked := 0

	for _, dir := range []string{"cmd", "internal"} {
		root := filepath.Join(repoRoot, dir)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", rel, err)
			}

			violations := checkFileAuditInserts(fset, rel, file, seenAllow, &checked)
			for _, v := range violations {
				t.Error(v)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	if checked == 0 {
		t.Fatal("expected to find audit_events inserts in codebase")
	}
	for key := range nonRequestAuditInserts {
		if !seenAllow[key] {
			t.Errorf("stale nonRequestAuditInserts allowlist entry %q (no matching INSERT INTO audit_events found)", key)
		}
	}
}

func checkFileAuditInserts(fset *token.FileSet, rel string, file *ast.File, seenAllow map[string]bool, checked *int) []string {
	var violations []string
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				violations = append(violations, inspectAuditInserts(fset, rel, d.Name.Name, d.Body, seenAllow, checked)...)
			}
		case *ast.GenDecl:
			ast.Inspect(d, func(n ast.Node) bool {
				if expr, ok := n.(ast.Expr); ok {
					if s, ok := evalStringExpr(expr); ok && insertAuditEventsRE.MatchString(s) {
						violations = append(violations, fmt.Sprintf("%s:%d defines INSERT INTO audit_events at package level; keep audit inserts inside a helper that calls audit.ApplyImpersonation", rel, fset.Position(expr.Pos()).Line))
						return false
					}
				}
				return true
			})
		}
	}
	return violations
}

type auditOp struct {
	pos      token.Pos
	line     int
	isHelper bool
	closure  *ast.BlockStmt
	detail   string
}

// inspectAuditInserts inspects a function body and any nested closures in
// source order so each INSERT INTO audit_events (or CopyFrom into audit_events)
// is matched against a preceding ApplyImpersonation / ApplyImpersonationAny
// call, consuming helper budget across sibling closures as well.
func inspectAuditInserts(fset *token.FileSet, rel, funcName string, body *ast.BlockStmt, seenAllow map[string]bool, checked *int) []string {
	var violations []string
	key := rel + ":" + funcName
	_, allowed := nonRequestAuditInserts[key]
	var walk func(block *ast.BlockStmt, inheritedBudget int) int
	walk = func(block *ast.BlockStmt, inheritedBudget int) int {
		var ops []auditOp

		ast.Inspect(block, func(n ast.Node) bool {
			if n == nil || n == block {
				return true
			}
			if lit, ok := n.(*ast.FuncLit); ok {
				if lit.Body != nil {
					ops = append(ops, auditOp{pos: lit.Pos(), line: fset.Position(lit.Pos()).Line, closure: lit.Body})
				}
				return false
			}
			switch x := n.(type) {
			case *ast.CallExpr:
				if callsImpersonationHelper(x.Fun) {
					ops = append(ops, auditOp{pos: x.Pos(), line: fset.Position(x.Pos()).Line, isHelper: true})
					return true
				}
				if isCopyFromAuditEvents(x) {
					ops = append(ops, auditOp{pos: x.Pos(), line: fset.Position(x.Pos()).Line, detail: "CopyFrom into audit_events"})
					return false
				}
			case *ast.BinaryExpr:
				if x.Op == token.ADD {
					if s, ok := evalStringExpr(x); ok && insertAuditEventsRE.MatchString(s) {
						ops = append(ops, auditOp{pos: x.Pos(), line: fset.Position(x.Pos()).Line, detail: "inserts into audit_events"})
						return false
					}
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					if s, err := strconv.Unquote(x.Value); err == nil && insertAuditEventsRE.MatchString(s) {
						ops = append(ops, auditOp{pos: x.Pos(), line: fset.Position(x.Pos()).Line, detail: "inserts into audit_events"})
					}
				}
			}
			return true
		})

		budget := inheritedBudget
		for _, op := range ops {
			if op.closure != nil {
				budget = walk(op.closure, budget)
				continue
			}
			if op.isHelper {
				budget++
				continue
			}
			*checked++
			if allowed {
				seenAllow[key] = true
				continue
			}
			if budget <= 0 {
				violations = append(violations, fmt.Sprintf("%s:%d (%s) %s without a preceding audit.ApplyImpersonation or audit.ApplyImpersonationAny call", rel, op.line, funcName, op.detail))
			} else {
				budget--
			}
		}
		return budget
	}
	walk(body, 0)
	return violations
}

// evalStringExpr folds string literals and compile-time `+` string
// concatenations (including expressions containing non-literal segments so
// `"insert into " + "public.audit_events (" + cols` is still matched).
func evalStringExpr(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, err := strconv.Unquote(x.Value)
			return s, err == nil
		}
	case *ast.ParenExpr:
		return evalStringExpr(x.X)
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			ls, lok := evalStringExpr(x.X)
			rs, rok := evalStringExpr(x.Y)
			if lok && rok {
				return ls + rs, true
			}
			if lok {
				return ls + " ", true
			}
			if rok {
				return " " + rs, true
			}
		}
	}
	return "", false
}

func isCopyFromAuditEvents(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "CopyFrom" {
		return false
	}
	found := false
	for _, arg := range call.Args {
		ast.Inspect(arg, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && auditEventsIdentRE.MatchString(s) {
					found = true
					return false
				}
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func callsImpersonationHelper(fun ast.Expr) bool {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name == "ApplyImpersonation" || f.Name == "ApplyImpersonationAny"
	case *ast.SelectorExpr:
		return f.Sel.Name == "ApplyImpersonation" || f.Sel.Name == "ApplyImpersonationAny"
	}
	return false
}

func TestInspectAuditInsertsCatchesBypasses(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantFail bool
	}{
		{
			name: "schema-qualified public.audit_events without helper",
			src: `package p
func bad(ctx any, q any) {
	q.Exec(ctx, "INSERT INTO public.audit_events (action) VALUES ($1)", "x")
}`,
			wantFail: true,
		},
		{
			name: "quoted public.audit_events without helper",
			src: `package p
func bad(ctx any, q any) {
	q.Exec(ctx, ` + "`insert into \"public\".\"audit_events\" (action) values ($1)`" + `, "x")
}`,
			wantFail: true,
		},
		{
			name: "concatenated SQL parts without helper",
			src: `package p
func bad(ctx any, q any) {
	q.Exec(ctx, "insert into " + "audit_events (action) values ($1)", "x")
}`,
			wantFail: true,
		},
		{
			name: "CopyFrom targeting audit_events without helper",
			src: `package p
func bad(ctx any, tx any) {
	tx.CopyFrom(ctx, pgx.Identifier{"public", "audit_events"}, []string{"action"}, nil)
}`,
			wantFail: true,
		},
		{
			name: "second insert beside a guarded insert fails",
			src: `package p
func bad(ctx any, q any, actor string) {
	audit.ApplyImpersonation(ctx, &actor, nil)
	q.Exec(ctx, "insert into audit_events (action) values ($1)", "first")
	q.Exec(ctx, "insert into audit_events (action) values ($1)", "second")
}`,
			wantFail: true,
		},
		{
			name: "insert before helper fails",
			src: `package p
func bad(ctx any, q any, actor string) {
	q.Exec(ctx, "insert into audit_events (action) values ($1)", "first")
	audit.ApplyImpersonation(ctx, &actor, nil)
}`,
			wantFail: true,
		},
		{
			name: "closure insert before later helper fails",
			src: `package p
func bad(ctx any, q any, actor string) {
	func() {
		q.Exec(ctx, "insert into audit_events (action) values ($1)", "x")
	}()
	audit.ApplyImpersonation(ctx, &actor, nil)
}`,
			wantFail: true,
		},
		{
			name: "two sibling closures with one parent helper fails",
			src: `package p
func bad(ctx any, q any, actor string) {
	audit.ApplyImpersonation(ctx, &actor, nil)
	func() {
		q.Exec(ctx, "insert into audit_events (action) values ($1)", "first")
	}()
	func() {
		q.Exec(ctx, "insert into audit_events (action) values ($1)", "second")
	}()
}`,
			wantFail: true,
		},
		{
			name: "helper before single transaction closure passes",
			src: `package p
func good(ctx any, q any, actor string) {
	audit.ApplyImpersonation(ctx, &actor, nil)
	func() {
		q.Exec(ctx, "insert into audit_events (action) values ($1)", "ok")
	}()
}`,
			wantFail: false,
		},
		{
			name: "guarded insert passes",
			src: `package p
func good(ctx any, q any, actor string) {
	audit.ApplyImpersonation(ctx, &actor, nil)
	q.Exec(ctx, "insert into public.audit_events (action) values ($1)", "ok")
}`,
			wantFail: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "synthetic.go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			checked := 0
			violations := checkFileAuditInserts(fset, "internal/synthetic/synthetic.go", file, map[string]bool{}, &checked)
			if tc.wantFail && len(violations) == 0 {
				t.Fatalf("expected violation for %s, got none (checked=%d)", tc.name, checked)
			}
			if !tc.wantFail && len(violations) > 0 {
				t.Fatalf("unexpected violations for %s: %v", tc.name, violations)
			}
		})
	}
}
