package project

import (
	"context"
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
)

// TypeName identifies a package-level Go type declaration across load sessions.
// Package is the declaration's symbol namespace.
type TypeName struct{ Package, Name string }

// FieldTypeLink identifies the RHS declaration and distinguishes a struct
// literal declared by an alias from one declared by a defined type.
type FieldTypeLink struct {
	Target       TypeName
	LiteralAlias bool
}

// FieldTypeName preserves aliases while finding the type used for field access.
// A nil qualifier uses the import path of the declaring package.
func FieldTypeName(t types.Type, qualify func(*types.Package) string) TypeName {
	var name *types.TypeName

	switch t := t.(type) {
	case *types.Named:
		name = t.Origin().Obj()
	case *types.Alias:
		name = t.Origin().Obj()
	case *types.Pointer:
		return FieldTypeName(t.Elem(), qualify)
	default:
		return TypeName{}
	}

	pkg := name.Pkg()
	if pkg == nil || pkg.Scope().Lookup(name.Name()) != name {
		return TypeName{}
	}

	namespace := pkg.Path()
	if qualify != nil {
		namespace = qualify(pkg)
	}

	return TypeName{namespace, name.Name()}
}

// fieldContextRoots selects the local production dependencies whose syntax
// can be loaded with the original targets in a single-module recursive scan.
func (s *scope) fieldContextRoots(cfg packages.Config, roots []*packages.Package, known map[string]*packages.Package, goroot string) []*packages.Package {
	if cfg.Tests || s.options.Workspace || s.options.LayoutContext || len(s.patterns) != 1 || len(roots) == 0 || len(roots) == len(known) {
		return nil
	}

	prefix, recursive := strings.CutSuffix(s.patterns[0], "/...")
	if !recursive || prefix == "." || !strings.HasPrefix(prefix, "./") || strings.Contains(prefix, "...") {
		return nil
	}

	selectedDir := filepath.Join(s.root, prefix)

	resolved, err := filepath.EvalSymlinks(selectedDir)
	if err != nil || resolved != selectedDir {
		return nil
	}

	importPrefix := strings.ToLower(s.modules[0].path + "/" + strings.TrimPrefix(prefix, "./"))

	initial := make(map[string]struct{}, len(roots))
	for _, pkg := range roots {
		initial[pkg.ID] = struct{}{}
	}

	// Avoid merging requests large enough to be split across driver calls.
	const maxPatternBytes = 8 << 10

	var contextPackages []*packages.Package

	patternBytes := len(s.patterns[0]) + 1

	for _, raw := range known {
		if len(raw.Errors) != 0 {
			return nil
		}

		if _, exists := initial[raw.ID]; exists || len(raw.CompiledGoFiles) == 0 {
			continue
		}

		pkg := s.classify(raw, false, goroot)
		if pkg.Ownership != Local || pkg.Variant != Production || pkg.ID == "" {
			continue
		}

		// Adding a root that can match the original pattern could mask a
		// change to the original selection between metadata and syntax loading.
		path := strings.ToLower(raw.PkgPath)
		if _, inside := relative(selectedDir, raw.Dir); inside || path == importPrefix || strings.HasPrefix(path, importPrefix+"/") {
			return nil
		}

		// Only add exact import paths that identify the original dependency.
		if raw.ID != raw.PkgPath || pkg.ImportPath != raw.PkgPath || !exactContextImport(raw.PkgPath) {
			return nil
		}

		patternBytes += len(raw.PkgPath) + 1
		if patternBytes > maxPatternBytes {
			return nil
		}

		contextPackages = append(contextPackages, raw)
	}

	slices.SortFunc(contextPackages, func(a, b *packages.Package) int { return strings.Compare(a.ID, b.ID) })

	return contextPackages
}

func exactContextImport(path string) bool {
	switch path {
	case "all", "std", "cmd":
		return false
	default:
		return !strings.Contains(path, "...") && !strings.HasSuffix(path, SourceExtension)
	}
}

// loadSharedFieldContext matches every semantic root against the checked
// inventory. Only a complete result is reused. Original roots remain first.
func loadSharedFieldContext(cfg packages.Config, pattern string, roots, contextPackages []*packages.Package, source *sourceParser) ([]*packages.Package, bool) {
	patterns := make([]string, 1, 1+len(contextPackages))
	patterns[0] = pattern

	for _, pkg := range contextPackages {
		patterns = append(patterns, pkg.PkgPath)
	}

	parser := sourceParser{ctx: source.ctx, root: source.root, files: make(map[string]File)}
	cfg.ParseFile = parser.parseFile

	loaded, err := packages.Load(&cfg, patterns...)
	if err != nil || parser.limitExceeded || len(parser.parseIssues) != 0 || cfg.Context.Err() != nil {
		return nil, false
	}

	expected := slices.Concat(roots, contextPackages)
	if len(loaded) != len(expected) {
		return nil, false
	}

	byID := make(map[string]*packages.Package, len(loaded))
	for _, pkg := range loaded {
		if len(pkg.Errors) != 0 || pkg.IllTyped || pkg.TypesInfo == nil || pkg.Types == nil {
			return nil, false
		}

		byID[pkg.ID] = pkg
	}

	for i, pkg := range expected {
		got := byID[pkg.ID]
		if got == nil || got.Dir != pkg.Dir {
			return nil, false
		}

		loaded[i] = got
	}

	if !sameScope(expected, loaded) {
		return nil, false
	}

	source.bytes, source.files = parser.bytes, parser.files

	return loaded, true
}

// collectFieldTypes keeps declaration links for the selected packages and
// their admitted local dependencies. Go export data omits the RHS of a defined
// type, so type-check dependencies that need syntax. They are already in the
// verified compilation inventory and remain outside targets.
func (p *Project) collectFieldTypes(ctx context.Context, cfg packages.Config, source *sourceParser, loadedContext []*packages.Package) error {
	var (
		contextPackages []*packages.Package
		patterns        []string
	)

	links := make(map[TypeName]FieldTypeLink)
	covered := make(map[string]struct{})

	for i := range p.Packages {
		if err := ctx.Err(); err != nil {
			return err
		}

		pkg := &p.Packages[i]
		if pkg.Target {
			recordFieldTypes(ctx, pkg.Raw, pkg.SymbolNamespace(), links)
			covered[pkg.SymbolNamespace()] = struct{}{}
		} else if pkg.Ownership == Local && pkg.Variant == Production && len(pkg.Raw.CompiledGoFiles) > 0 {
			contextPackages = append(contextPackages, pkg.Raw)
			// Use the checked directory. Go can interpret an import path
			// ending in .go as a file argument when it also names a file.
			patterns = append(patterns, p.patternForDirectory(pkg.Raw.Dir, pkg.ImportPath))
			covered[pkg.ImportPath] = struct{}{}
		}
	}

	if len(patterns) != 0 {
		if loadedContext == nil {
			production := cfg
			production.Tests = false
			production.Mode = packages.LoadSyntax | packageLoadMetadata

			var loadErr error

			loadedContext, loadErr = packages.Load(&production, patterns...)
			if loadErr != nil {
				loadedContext = nil
			}
		}

		if err := p.recordFieldContext(ctx, contextPackages, loadedContext, source, links); err != nil {
			return err
		}
	}

	if cfg.Tests {
		if err := p.collectTestContextFields(ctx, cfg, source, covered, links); err != nil {
			return err
		}
	}

	slices.SortFunc(p.Issues, compareIssue)
	p.FieldTypes = links

	return ctx.Err()
}

// An external test can import a package that Go rebuilds against the tested
// package. Loading that dependency in production can lose declarations the
// test added to its imports. Load syntax from the original test graph only
// when no selected or production dependency provides the declaration context.
func (p *Project) collectTestContextFields(ctx context.Context, cfg packages.Config, source *sourceParser, covered map[string]struct{}, links map[TypeName]FieldTypeLink) error {
	var (
		expected []*packages.Package
		patterns []string
	)

	for _, pkg := range p.Packages {
		if _, exists := covered[pkg.ImportPath]; pkg.Ownership == Local && pkg.Variant == TestContext && !exists && len(pkg.Raw.CompiledGoFiles) != 0 {
			expected = append(expected, pkg.Raw)
			patterns = append(patterns, pkg.Raw.ForTest)
		}
	}

	if len(expected) == 0 {
		return nil
	}

	hosts := p.testHostPatterns()
	for i, pattern := range patterns {
		if hostPattern := hosts[pattern]; hostPattern != "" {
			patterns[i] = hostPattern
		}
	}

	slices.Sort(patterns)
	patterns = slices.Compact(patterns)
	cfg.Mode = packages.LoadAllSyntax | packageLoadMetadata

	roots, loadErr := packages.Load(&cfg, patterns...)
	if loadErr != nil {
		return p.recordFieldContext(ctx, expected, nil, source, links)
	}

	loaded, err := packagesByID(ctx, roots)
	if err != nil {
		return err
	}

	matching := make([]*packages.Package, 0, len(expected))
	for _, pkg := range expected {
		if match := loaded[pkg.ID]; match != nil {
			matching = append(matching, match)
		}
	}

	return p.recordFieldContext(ctx, expected, matching, source, links)
}

func (p *Project) recordFieldContext(ctx context.Context, expected, loaded []*packages.Package, source *sourceParser, links map[TypeName]FieldTypeLink) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if source.limitExceeded {
		return errors.New("source limit exceeded during Go field declaration load")
	}

	if !sameScope(expected, loaded) {
		p.Complete = false
		p.Issues = append(p.Issues, Issue{Kind: issueLoad, Message: "local Go field declarations could not be loaded in the same build profile"})

		return nil
	}

	for _, pkg := range loaded {
		if pkg.IllTyped || len(pkg.Errors) != 0 {
			p.Complete = false
			p.Issues = append(p.Issues, Issue{Package: pkg.PkgPath, Kind: issueType, Message: "local Go field declarations are incomplete"})

			continue
		}

		recordFieldTypes(ctx, pkg, pkg.PkgPath, links)
	}

	return ctx.Err()
}

func recordFieldTypes(ctx context.Context, pkg *packages.Package, namespace string, links map[TypeName]FieldTypeLink) {
	if pkg.TypesInfo == nil || pkg.Types == nil {
		return
	}

	qualify := func(owner *types.Package) string {
		if owner == pkg.Types {
			return namespace
		}

		return owner.Path()
	}

	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			if ctx.Err() != nil {
				return
			}

			group, ok := decl.(*ast.GenDecl)
			if !ok || group.Tok != token.TYPE {
				continue
			}

			recordFieldTypeGroup(ctx, pkg, group, qualify, links)
		}
	}
}

func recordFieldTypeGroup(ctx context.Context, pkg *packages.Package, group *ast.GenDecl, qualify func(*types.Package) string, links map[TypeName]FieldTypeLink) {
	for n, spec := range group.Specs {
		if n%256 == 0 && ctx.Err() != nil {
			return
		}

		spec, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}

		name := TypeName{qualify(pkg.Types), spec.Name.Name}
		if _, known := links[name]; known {
			continue
		}

		if _, literal := ast.Unparen(spec.Type).(*ast.StructType); literal {
			links[name] = FieldTypeLink{Target: name, LiteralAlias: spec.Assign.IsValid()}
		} else if rhs := fieldTypeRHS(pkg.TypesInfo.TypeOf(spec.Type), qualify); rhs != (TypeName{}) && rhs != name {
			links[name] = FieldTypeLink{Target: rhs}
		}
	}
}

func fieldTypeRHS(t types.Type, qualify func(*types.Package) string) TypeName {
	if t == nil {
		return TypeName{}
	}

	shape := t.Underlying()
	if ptr, ok := shape.(*types.Pointer); ok {
		shape = ptr.Elem().Underlying()
	}

	if _, ok := shape.(*types.Struct); !ok {
		return TypeName{}
	}

	return FieldTypeName(t, qualify)
}
