package authz

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// errorWriters answer an error with its own status, so the refusal middleware
// records a 403 or 404 itself. Functions that only hand their error to one of
// these are recognised without being listed.
var errorWriters = map[string]bool{
	"WriteError":       true, // httpx
	"WriteActionError": true, // httpx
	"internalError":    true, // authcore, authfederation: always 500
	"writeBAError":     true, // authfederation: the error's own status
	"scimFailure":      true, // authfederation: the SCIM error's own status, never below 400
	"redirectError":    true, // authfederation: the identity provider's sign-in error, as a redirect
}

const refusalRecorder = "RecordInBandRefusal"

var errorIdent = regexp.MustCompile(`^err$|Err$`)

// TestHandlersRecordRefusalsAnsweredInTheBody fails when a handler in
// internal/app builds its own response from an error without first calling
// RecordInBandRefusal: a permission refusal answered with 200 or 422 would
// then leave no access.refused entry.
//
// It checks every call that passes both the http.ResponseWriter and an error
// (an identifier err or ending in Err). Known limits: an error turned into
// text or a state struct first and written later, and an error under another
// name, are not followed. internal/server tests cover the known endpoints.
func TestHandlersRecordRefusalsAnsweredInTheBody(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "app"))
	if err != nil {
		t.Fatal(err)
	}
	packages := map[string][]*ast.File{}
	fset := token.NewFileSet()
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], file)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, files := range packages {
		violations, n := unrecordedErrorResponses(fset, files)
		checked += n
		for _, v := range violations {
			t.Error(v)
		}
	}
	if checked < 100 {
		t.Fatalf("only %d error responses found, the guard no longer sees the handlers", checked)
	}
}

// unrecordedErrorResponses checks the files of one package.
func unrecordedErrorResponses(fset *token.FileSet, files []*ast.File) (violations []string, checked int) {
	known := map[string]bool{}
	for name := range errorWriters {
		known[name] = true
	}
	// A wrapper counts as an error writer once everything it writes an error
	// with does; repeat until no further wrapper is found.
	for again := true; again; {
		again = false
		for _, file := range files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || known[fn.Name.Name] || !hasErrorParam(fn) {
					continue
				}
				if bad, n := inspectErrorResponses(fn, known); n > 0 && len(bad) == 0 {
					known[fn.Name.Name] = true
					again = true
				}
			}
		}
	}
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			bad, n := inspectErrorResponses(fn, known)
			checked += n
			for _, call := range bad {
				pos := fset.Position(call.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d (%s) %s answers an error in the response body; call authz.%s with the error first",
					pos.Filename, pos.Line, fn.Name.Name, calledName(call), refusalRecorder))
			}
		}
	}
	return violations, checked
}

// inspectErrorResponses returns the calls in fn that write an error with
// something other than a known error writer and without an earlier
// RecordInBandRefusal in the same block, and how many error writes it saw.
func inspectErrorResponses(fn *ast.FuncDecl, known map[string]bool) (bad []*ast.CallExpr, seen int) {
	writers := map[string]bool{}
	addWriters := func(ft *ast.FuncType) {
		for _, p := range ft.Params.List {
			if sel, ok := p.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "ResponseWriter" {
				for _, n := range p.Names {
					writers[n.Name] = true
				}
			}
		}
	}
	addWriters(fn.Type)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if lit, ok := n.(*ast.FuncLit); ok {
			addWriters(lit.Type)
		}
		return true
	})
	if len(writers) == 0 {
		return nil, 0
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		var list []ast.Stmt
		switch b := n.(type) {
		case *ast.BlockStmt:
			list = b.List
		case *ast.CaseClause:
			list = b.Body
		default:
			return true
		}
		recorded := false
		for _, stmt := range list {
			x, ok := stmt.(*ast.ExprStmt)
			if !ok {
				continue
			}
			call, ok := x.X.(*ast.CallExpr)
			if !ok {
				continue
			}
			name := calledName(call)
			if name == refusalRecorder {
				recorded = true
				continue
			}
			writes, hasError := false, false
			for _, arg := range call.Args {
				if id, ok := arg.(*ast.Ident); ok && writers[id.Name] {
					writes = true
					continue
				}
				ast.Inspect(arg, func(a ast.Node) bool {
					if _, ok := a.(*ast.FuncLit); ok {
						return false // a callback's own error, not this response's
					}
					if id, ok := a.(*ast.Ident); ok && errorIdent.MatchString(id.Name) {
						hasError = true
					}
					return true
				})
			}
			if !writes || !hasError {
				continue
			}
			seen++
			if !known[name] && !recorded {
				bad = append(bad, call)
			}
		}
		return true
	})
	return bad, seen
}

func hasErrorParam(fn *ast.FuncDecl) bool {
	for _, p := range fn.Type.Params.List {
		if id, ok := p.Type.(*ast.Ident); ok && id.Name == "error" {
			return true
		}
	}
	return false
}

func calledName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func TestUnrecordedErrorResponsesGuard(t *testing.T) {
	const wrapper = `
func (h *handlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteActionError(w, r, err, "")
}
`
	cases := []struct {
		name, src string
		want      int
	}{
		{"error text in a 200", `
func bad(w http.ResponseWriter, r *http.Request) {
	if _, _, err := auth.RequirePermission(w, r, p, ""); err != nil {
		if expired(err) {
			httpx.WriteError(w, r, err)
			return
		}
		ok(w, state{Error: userFacing(err, "failed")})
		return
	}
}`, 1},
		{"recorded first", `
func good(w http.ResponseWriter, r *http.Request) {
	if _, _, err := auth.RequirePermission(w, r, p, ""); err != nil {
		authz.RecordInBandRefusal(l, r, a, err)
		ok(w, state{Error: userFacing(err, "failed")})
	}
}`, 0},
		{"recorded in another branch only", `
func bad(w http.ResponseWriter, r *http.Request) {
	if err != nil {
		if x {
			authz.RecordInBandRefusal(l, r, a, err)
		}
		ok(w, state{Error: userFacing(err, "failed")})
	}
}`, 1},
		{"own status through a wrapper", wrapper + `
func good(w http.ResponseWriter, r *http.Request) {
	if err != nil {
		h.fail(w, r, err)
	}
}`, 0},
		{"wrapper that answers 200", `
func writeState(w http.ResponseWriter, err error) {
	httpx.WriteJSON(w, 200, state{Error: err.Error()})
}
func bad(w http.ResponseWriter, r *http.Request) {
	if err != nil {
		writeState(w, err)
	}
}`, 2},
		{"inside a returned handler", `
func action() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := run(); err != nil {
			writeState(w, state{Error: userFacing(err, "failed")})
		}
	}
}`, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "synthetic.go", "package p\n"+c.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := unrecordedErrorResponses(fset, []*ast.File{file}); len(got) != c.want {
				t.Fatalf("violations = %v, want %d", got, c.want)
			}
		})
	}
}
