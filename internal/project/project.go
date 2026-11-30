// Package project loads and classifies the packages that belong to one Go build
// context.
package project

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/module"
	"golang.org/x/tools/go/packages"
)

const maxPackages = 50_000

const packageLoadMetadata = packages.NeedForTest | packages.NeedModule | packages.NeedEmbedFiles | packages.NeedEmbedPatterns

// Options selects the root, package patterns, and build settings for a load.
type Options struct {
	Root          string
	Patterns      []string
	Tags          []string
	GOOS          string
	GOARCH        string
	Tests         bool
	Workspace     bool
	Offline       bool
	Vendor        bool
	LayoutContext bool

	// ReportSkippedPackages requests metadata about packages outside the cgo-disabled profile.
	ReportSkippedPackages bool

	// includedProduction contains previously selected production packages that
	// must remain targets when broadening to the admitted modules.
	includedProduction []productionTarget
}

// Profile records the effective build settings and toolchain for a load. ID is
// derived from those settings and excludes the root and selected packages.
type Profile struct {
	ID        string   `json:"id"`
	GOOS      string   `json:"goos"`
	GOARCH    string   `json:"goarch"`
	Tags      []string `json:"tags"`
	Tests     bool     `json:"tests"`
	Workspace bool     `json:"workspace"`
	Offline   bool     `json:"offline"`
	Vendor    bool     `json:"vendor"`
	CGO       bool     `json:"cgo"`
	GoVersion string   `json:"goVersion"`
}

// Project holds the targets and dependencies from one build profile. Raw Go
// type objects in a Project belong to the same load session. Complete is true
// when the loader recorded no issues.
type Project struct {
	Root     string    `json:"-"`
	Profile  Profile   `json:"profile"`
	Patterns []string  `json:"patterns"`
	Packages []Package `json:"packages"`
	Issues   []Issue   `json:"issues"`
	Complete bool      `json:"complete"`
	// FieldTypes links each checked type declaration to its RHS type. A
	// self-link identifies a declaration with a struct literal on the RHS.
	FieldTypes map[TypeName]FieldTypeLink `json:"-"`
	// LayoutFiles contains active files from the full admitted scope when requested.
	// A nil value means the layout inventory is unavailable.
	LayoutFiles []File `json:"-"`
	LayoutError error  `json:"-"`
	// CGOSkippedPackages lists production packages eligible only with cgo enabled.
	CGOSkippedPackages []string `json:"cgoSkippedPackages,omitempty"`

	modules              []moduleScope
	unresolvedTestEmbeds bool
}

// PackageCount returns the number of package variants in the full snapshot.
func (p *Project) PackageCount() int { return len(p.Packages) }

// TargetPackages yields the selected package variants in snapshot order.
func (p *Project) TargetPackages() iter.Seq[Package] {
	return func(yield func(Package) bool) {
		for i := range p.Packages {
			pkg := &p.Packages[i]
			if pkg.Target && !yield(*pkg) {
				return
			}
		}
	}
}

// TargetProductionPackages yields the selected ordinary build packages in snapshot order.
func (p *Project) TargetProductionPackages() iter.Seq[Package] {
	return func(yield func(Package) bool) {
		for pkg := range p.TargetPackages() {
			if pkg.Variant == Production && !yield(pkg) {
				return
			}
		}
	}
}

// Package describes one package variant. Raw includes import metadata for
// dependencies and retains type information where available. Syntax is kept
// for targets only.
type Package struct {
	ID             string            `json:"id"`
	ImportPath     string            `json:"importPath"`
	Name           string            `json:"name"`
	ModulePath     string            `json:"modulePath,omitempty"`
	ModuleVersion  string            `json:"moduleVersion,omitempty"`
	ModuleDir      string            `json:"-"`
	ModuleRoot     string            `json:"moduleRoot,omitempty"`
	Directory      string            `json:"directory,omitempty"`
	Variant        string            `json:"variant"`
	Ownership      string            `json:"ownership"`
	Target         bool              `json:"target"`
	Files          []File            `json:"files"`
	IgnoredFiles   []string          `json:"ignoredFiles"`
	SourceFiles    []string          `json:"sourceFiles"`
	Subdirectories int               `json:"subdirectories"`
	Raw            *packages.Package `json:"-"`
}

// SymbolNamespace identifies declarations in a package. External tests have a
// distinct namespace because their synthetic import path can also name a real
// production package.
func (p Package) SymbolNamespace() string {
	if p.Variant == ExternalTest {
		return p.ID
	}

	return p.ImportPath
}

const (
	// Production identifies the ordinary build without test files.
	Production = "production"
	// InternalTest identifies a package rebuilt with in-package tests.
	InternalTest = "internal-test"
	// ExternalTest identifies a separate package containing external tests.
	ExternalTest = "external-test"
	// TestMain identifies the synthetic test executable package.
	TestMain = "test-main"
	// TestContext identifies a dependency rebuilt for a test variant.
	TestContext = "test-context"

	Local    = "local"    // A package in a module admitted to the project scope.
	External = "external" // A dependency outside the admitted modules.
	Standard = "standard" // A Go standard library package.
)

// File records the physical Go source file and its project-relative report path.
type File struct {
	Path          string `json:"path"`
	Physical      string `json:"-"`
	Digest        string `json:"-"`
	continuations []uint32
	Generated     bool `json:"generated"`
	Test          bool `json:"test"`
	hasUTF8BOM    bool
	Lines         int `json:"lines"`
}

// Column converts a physical one-based Go byte column to a Unicode code point
// column, excluding the leading UTF-8 BOM. The offset is the zero-based
// physical byte offset from [token.Position].
func (f File) Column(offset, byteColumn int) int {
	if byteColumn < 1 || offset < byteColumn-1 {
		return byteColumn
	}

	lineStart := offset - byteColumn + 1
	compareOffset := func(stored uint32, target int) int { return cmp.Compare(int64(stored), int64(target)) }
	start, _ := slices.BinarySearchFunc(f.continuations, lineStart, compareOffset)
	end, _ := slices.BinarySearchFunc(f.continuations, offset, compareOffset)

	column := byteColumn - (end - start)
	if f.hasUTF8BOM && lineStart == 0 && column > 1 {
		column--
	}

	return column
}

// Issue reports a safe summary of a load, parse, or type error. When present,
// the position identifies a physical file under the project root.
type Issue struct {
	Package string `json:"package,omitempty"`
	Kind    string `json:"kind"`
	Path    string `json:"path,omitempty"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message"`
}

const (
	issueLoad  = "load"
	issueParse = "parse"
	issueType  = "type"
)

const (
	sourceParseMessage = "Go source could not be parsed"
	typeErrorMessage   = "Go type error"
)

var errNoLocalPackages = errors.New("no local packages matched")

// Load prepares packages for analysis in a single build profile. Package
// errors yield an incomplete project with safe issue summaries. Invalid scope,
// a failed tool invocation, and cancellation return an error. When coverage
// reporting identifies cgo skips, an empty target set can yield a partial report.
func Load(ctx context.Context, options Options) (*Project, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	profile, err := buildProfile(options)
	if err != nil {
		return nil, err
	}

	s, work, cleanup, err := discoverScope(ctx, options)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	tool, err := goEnvironment(ctx, s.root, work, profile)
	if err != nil {
		return nil, err
	}
	defer tool.cleanup()

	profile.GoVersion = tool.version
	if err := s.includeSelectedProduction(ctx, tool, profile); err != nil {
		return nil, err
	}

	canonical, err := json.Marshal(profile)
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(canonical)
	profile.ID = hex.EncodeToString(digest[:])

	source := sourceParser{ctx: ctx, root: s.root, files: make(map[string]File)}
	cfg := packages.Config{
		Context:    ctx,
		Dir:        s.root,
		Env:        tool.env,
		BuildFlags: buildFlags(profile),
		Tests:      profile.Tests,
		ParseFile:  source.parseFile,
		// Suppress go/packages logs enabled by the host environment. They
		// can include package metadata and Go command stderr.
		Logf: func(string, ...any) {},
	}

	loaded, fieldContext, err := s.loadPackages(ctx, cfg, &source)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if source.limitExceeded {
		return nil, errors.New("source limit exceeded during Go package load")
	}

	if err != nil {
		return nil, err
	}

	patterns := make([]string, 0, len(s.patterns))
	for _, pattern := range s.patterns {
		if filepath.IsAbs(pattern) {
			rel, _ := relative(s.root, pattern)
			pattern = "./" + rel
		}

		patterns = append(patterns, pattern)
	}

	result := &Project{Root: s.root, Profile: profile, Patterns: patterns, Packages: []Package{}, Issues: []Issue{}, modules: s.modules}

	collectErr := result.collect(ctx, s, loaded, &source, tool.goroot)
	if collectErr != nil && (!options.ReportSkippedPackages || !errors.Is(collectErr, errNoLocalPackages)) {
		return nil, collectErr
	}

	if options.ReportSkippedPackages {
		if err := s.collectCGOSkippedPackages(ctx, tool, result); err != nil {
			return nil, err
		}
	}

	if collectErr != nil {
		if len(result.CGOSkippedPackages) == 0 {
			return nil, collectErr
		}

		if len(result.Issues) == 0 {
			result.Issues = append(result.Issues, Issue{Kind: issueLoad, Message: "no local packages matched the build profile with cgo disabled"})
		}

		return result, nil
	}

	if err := s.collectRequestedMetadata(ctx, tool, result, &source); err != nil {
		return nil, err
	}

	if err := result.collectFieldTypes(ctx, cfg, &source, fieldContext); err != nil {
		return nil, err
	}

	result.Complete = len(result.Issues) == 0
	if err := result.checkTestEmbedInventory(ctx, tool); err != nil {
		return nil, err
	}

	return result, nil
}

// loadPackages checks the compilation inventory before requesting export data.
func (s *scope) loadPackages(ctx context.Context, cfg packages.Config, source *sourceParser) ([]*packages.Package, []*packages.Package, error) {
	metadata, known, err := compilationInventory(ctx, cfg, s.patterns)
	if err != nil {
		return nil, nil, err
	}

	cfg.Mode = packages.LoadSyntax | packageLoadMetadata
	if contextPackages := s.fieldContextRoots(cfg, metadata, known); len(contextPackages) != 0 {
		if loaded, ok := loadSharedFieldContext(cfg, s.patterns[0], metadata, contextPackages, source); ok {
			if err := bindSemanticPackages(ctx, known, loaded); err != nil {
				return nil, nil, err
			}

			return metadata, loaded[len(metadata):], nil
		}

		// A failed combined load must not change diagnostics or consume the
		// source budget of the separate loads. Recheck their inputs first.
		metadata, known, err = compilationInventory(ctx, cfg, s.patterns)
		if err != nil {
			return nil, nil, err
		}
	}

	semantic, err := packages.Load(&cfg, s.patterns...)
	if err != nil {
		return nil, nil, loadError(ctx, err)
	}

	if !sameScope(metadata, semantic) {
		return nil, nil, errors.New("package scope changed during Go load")
	}

	if err := bindSemanticPackages(ctx, known, semantic); err != nil {
		return nil, nil, err
	}

	return metadata, nil, nil
}

func compilationInventory(ctx context.Context, cfg packages.Config, patterns []string) ([]*packages.Package, map[string]*packages.Package, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	cfg.Mode = packages.LoadImports | packages.NeedDeps | packageLoadMetadata
	cfg.ParseFile = nil

	metadata, err := packages.Load(&cfg, patterns...)
	if err != nil {
		return nil, nil, loadError(ctx, err)
	}

	known, err := packagesByID(ctx, metadata)
	if err != nil {
		return nil, nil, err
	}

	if err := boundCompilation(ctx, cfg.Dir, known); err != nil {
		return nil, nil, err
	}

	return metadata, known, nil
}

func bindSemanticPackages(ctx context.Context, known map[string]*packages.Package, semantic []*packages.Package) error {
	typed, err := packagesByID(ctx, semantic)
	if err != nil {
		return err
	}

	for id, pkg := range known {
		if err := ctx.Err(); err != nil {
			return err
		}

		if loaded := typed[id]; loaded != nil {
			pkg.Errors = append(pkg.Errors, loaded.Errors...)
			pkg.TypeErrors = loaded.TypeErrors
			pkg.Types, pkg.TypesInfo, pkg.TypesSizes = loaded.Types, loaded.TypesInfo, loaded.TypesSizes
			pkg.Fset, pkg.Syntax, pkg.IllTyped = loaded.Fset, loaded.Syntax, loaded.IllTyped
		}
	}

	return nil
}

func loadError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	return errors.New(issueText(err.Error(), "cannot query Go packages"))
}

func sameScope(metadata, semantic []*packages.Package) bool {
	if len(metadata) != len(semantic) {
		return false
	}

	byID := make(map[string]*packages.Package, len(metadata))
	for _, pkg := range metadata {
		byID[pkg.ID] = pkg
	}

	for _, pkg := range semantic {
		meta := byID[pkg.ID]
		if meta == nil || meta.ForTest != pkg.ForTest || meta.Name != pkg.Name || meta.PkgPath != pkg.PkgPath {
			return false
		}
		// The generated file for a synthetic test executable can be stored
		// in different build-cache entries. For ordinary targets, the
		// second load must describe the same inputs as the preflight.
		if variantOf(meta) == TestMain {
			continue
		}

		if !slices.Equal(meta.CompiledGoFiles, pkg.CompiledGoFiles) || !slices.Equal(meta.GoFiles, pkg.GoFiles) ||
			!slices.Equal(meta.OtherFiles, pkg.OtherFiles) || !slices.Equal(meta.EmbedFiles, pkg.EmbedFiles) ||
			!slices.Equal(meta.EmbedPatterns, pkg.EmbedPatterns) {
			return false
		}
		// Without NeedDeps the semantic load guarantees only the import IDs.
		if !maps.EqualFunc(meta.Imports, pkg.Imports, func(a, b *packages.Package) bool {
			if a == nil || b == nil {
				return a == b
			}

			return a.ID == b.ID
		}) {
			return false
		}
	}

	return true
}

func packagesByID(ctx context.Context, roots []*packages.Package) (map[string]*packages.Package, error) {
	seen := make(map[string]*packages.Package)

	pending := append([]*packages.Package(nil), roots...)
	for len(pending) != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		pkg := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		if pkg == nil || seen[pkg.ID] != nil {
			continue
		}

		seen[pkg.ID] = pkg
		if len(seen) > maxPackages {
			return nil, errors.New("package analysis limit exceeded")
		}

		for _, imported := range pkg.Imports {
			pending = append(pending, imported)
		}
	}

	return seen, nil
}

// ValidateBuildProfile checks the build profile syntax without loading packages
// or consulting the Go toolchain for supported platform pairs.
func ValidateBuildProfile(options Options) error {
	_, err := buildProfile(options)
	return err
}

func buildProfile(options Options) (Profile, error) {
	const (
		maxTargetNameBytes = 32
		maxBuildTags       = 128
		maxBuildTagBytes   = 128
	)

	goos, goarch := options.GOOS, options.GOARCH
	if goos == "" {
		goos = runtime.GOOS
	}

	if goarch == "" {
		goarch = runtime.GOARCH
	}

	for _, value := range []string{goos, goarch} {
		if len(value) > maxTargetNameBytes || strings.ContainsFunc(value, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9')
		}) {
			return Profile{}, errors.New("invalid Go operating system or architecture")
		}
	}

	if len(options.Tags) > maxBuildTags {
		return Profile{}, errors.New("too many Go build tags")
	}

	tags := append([]string{}, options.Tags...)
	for _, tag := range tags {
		if tag == "" || len(tag) > maxBuildTagBytes || !utf8.ValidString(tag) || strings.ContainsFunc(tag, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '.'
		}) {
			return Profile{}, errors.New("invalid Go build tag")
		}

		if tag == "cgo" {
			return Profile{}, errors.New("cgo is unavailable in supported build profiles")
		}
	}

	slices.Sort(tags)

	return Profile{
		GOOS: goos, GOARCH: goarch, Tags: slices.Compact(tags), Tests: options.Tests,
		Workspace: options.Workspace, Offline: options.Offline, Vendor: options.Vendor,
	}, nil
}

func buildFlags(profile Profile) []string {
	mode := "readonly"
	if profile.Vendor {
		mode = "vendor"
	}

	flags := []string{"-mod=" + mode}
	if len(profile.Tags) != 0 {
		flags = append(flags, "-tags="+strings.Join(profile.Tags, ","))
	}

	return flags
}

type sourceParser struct {
	ctx           context.Context
	root          string
	mu            sync.Mutex
	bytes         int
	limitExceeded bool
	files         map[string]File
	parseIssues   map[string][]Issue
}

func (s *sourceParser) parseFile(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	if len(src) > maxSourceBytes || maxInputBytes-s.bytes < len(src) {
		s.limitExceeded = true
		s.mu.Unlock()

		return nil, errors.New("source exceeds the analysis size limit")
	}

	s.bytes += len(src)
	s.mu.Unlock()

	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments|parser.SkipObjectResolution)
	if rel, inside := relative(s.root, filename); file != nil && inside {
		lines := bytes.Count(src, []byte{'\n'})
		if len(src) != 0 && src[len(src)-1] != '\n' {
			lines++
		}

		digest := sha256.Sum256(src)
		record := File{
			Path: rel, Physical: filename, Lines: lines, Digest: hex.EncodeToString(digest[:]),
			Test: strings.HasSuffix(filename, "_test.go"), Generated: ast.IsGenerated(file),
			continuations: continuationOffsets(src),
			hasUTF8BOM:    bytes.HasPrefix(src, []byte("\ufeff")),
		}
		reported := physicalParseIssues(fset, record, err)

		s.mu.Lock()

		s.files[filename] = record
		if len(reported) != 0 {
			if s.parseIssues == nil {
				s.parseIssues = make(map[string][]Issue)
			}

			s.parseIssues[filename] = reported
		}
		s.mu.Unlock()
	}

	return file, err
}

func physicalParseIssues(fset *token.FileSet, record File, err error) []Issue {
	var parseErrors scanner.ErrorList

	ok := errors.As(err, &parseErrors)
	if !ok {
		return nil
	}

	var issues []Issue

	fset.Iterate(func(file *token.File) bool {
		if file.Name() != record.Physical {
			return true
		}

		for _, parseError := range parseErrors {
			pos := file.PositionFor(file.Pos(parseError.Pos.Offset), false)
			issues = append(issues, Issue{
				Kind: issueParse, Message: sourceParseMessage, Path: record.Path,
				Line: pos.Line, Column: record.Column(pos.Offset, pos.Column),
			})
		}

		return false
	})

	return issues
}

func continuationOffsets(src []byte) []uint32 {
	var offsets []uint32

	for i := 0; i < len(src); {
		if src[i] < utf8.RuneSelf {
			i++
			continue
		}

		_, width := utf8.DecodeRune(src[i:])
		for j := 1; j < width; j++ {
			offsets = append(offsets, uint32(i+j))
		}

		i += width
	}

	return offsets
}

func (p *Project) collect(ctx context.Context, s *scope, roots []*packages.Package, source *sourceParser, goroot string) error {
	initial := make(map[string]struct{})
	for _, pkg := range roots {
		initial[pkg.ID] = struct{}{}
	}

	pkgs, err := packagesByID(ctx, roots)
	if err != nil {
		return err
	}

	matches := 0

	var illTyped bool

	for _, raw := range pkgs {
		if err := ctx.Err(); err != nil {
			return err
		}

		_, selected := initial[raw.ID]

		pkg := s.classify(raw, selected, goroot)
		if pkg.Target {
			if err := s.collectPackageFiles(ctx, &pkg, raw, source); err != nil {
				return err
			}

			matches++
			illTyped = illTyped || raw.IllTyped || raw.Types == nil || raw.TypesInfo == nil
		}

		p.Issues = append(p.Issues, packageIssues(pkg, s.root, source)...)
		if !pkg.Target {
			// The target types retain resolved dependencies. Following the
			// raw package graph still exposes import and module metadata.
			raw.Syntax = nil
			raw.TypesInfo = nil
			raw.Fset = nil
			raw.TypeErrors = nil
		}

		if pkg.ID != "" {
			p.Packages = append(p.Packages, pkg)
		}
	}

	if illTyped && len(p.Issues) == 0 {
		p.Issues = append(p.Issues, Issue{Kind: issueType, Message: "Go type information is incomplete"})
	}

	slices.SortFunc(p.Packages, func(a, b Package) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(p.Issues, compareIssue)
	p.Issues = slices.Compact(p.Issues)

	if matches == 0 {
		// Preserve a safe explanation even when an erroneous package lacks
		// enough metadata to be treated as a local target.
		if len(p.Issues) != 0 {
			return fmt.Errorf("%w: %s", errNoLocalPackages, p.Issues[0].Message)
		}

		return fmt.Errorf("%w the requested patterns in this build profile", errNoLocalPackages)
	}

	return nil
}

func (s *scope) classify(raw *packages.Package, initial bool, goroot string) Package {
	pkg := s.describePackage(raw)
	classifyStandard(&pkg, raw, goroot)

	hasSource := len(raw.CompiledGoFiles) != 0 || len(raw.GoFiles) != 0
	pkg.Target = initial && pkg.ID != "" && pkg.Ownership == Local && pkg.Variant != TestMain && pkg.Variant != TestContext && hasSource

	return pkg
}

// describePackage identifies package metadata and membership in the selected modules.
func (s *scope) describePackage(raw *packages.Package) Package {
	pkg := Package{
		ID:         stablePackageID(raw.ID),
		ImportPath: stablePackageID(raw.PkgPath),
		Name:       raw.Name,
		Variant:    variantOf(raw),
		Ownership:  External,
		Files:      []File{}, IgnoredFiles: []string{}, SourceFiles: []string{}, Raw: raw,
	}
	// A failed import can be returned as a package whose path is the raw
	// string literal. Keep its issue without reporting an invalid identity.
	if module.CheckImportPath(pkg.ImportPath) != nil {
		pkg.ID, pkg.ImportPath = "", ""
	}

	if raw.Module != nil {
		pkg.ModulePath = stablePackageID(raw.Module.Path)
		pkg.ModuleVersion = raw.Module.Version

		pkg.ModuleDir = raw.Module.Dir
		if raw.Module.Replace != nil {
			pkg.ModuleDir = raw.Module.Replace.Dir
		}
	}

	// Go normally includes Module for local packages. The fallback is only
	// for erroneous packages in scope.
	if raw.Dir == "" || pkg.ModulePath == "" && raw.Name != "" {
		return pkg
	}

	for _, mod := range s.modules {
		if pkg.ModulePath != "" && pkg.ModulePath != mod.path {
			continue
		}

		if _, ok := relative(mod.dir, raw.Dir); !ok {
			continue
		}

		pkg.Ownership = Local
		pkg.ModuleDir = mod.dir
		pkg.ModuleRoot, _ = relative(s.root, mod.dir)

		break
	}

	return pkg
}

func classifyStandard(pkg *Package, raw *packages.Package, goroot string) {
	if pkg.Ownership == Local || raw.Dir == "" || raw.Module != nil {
		return
	}

	if _, inside := relative(filepath.Join(goroot, "src"), raw.Dir); inside {
		pkg.Ownership = Standard
	}
}

func (s *scope) collectPackageFiles(ctx context.Context, pkg *Package, raw *packages.Package, source *sourceParser) error {
	pkg.Directory, _ = relative(s.root, raw.Dir)

	inventory, err := s.packageInventory(ctx, raw.Dir)
	if err != nil {
		return err
	}

	pkg.Subdirectories = inventory.directories
	for _, name := range inventory.goNames {
		pkg.SourceFiles = append(pkg.SourceFiles, filepath.ToSlash(filepath.Join(pkg.Directory, name)))
	}

	slices.Sort(pkg.SourceFiles)

	for _, filename := range raw.CompiledGoFiles {
		if record, ok := source.files[filename]; ok {
			if pkg.Variant != Production && !record.Test {
				// Production source is represented by the production
				// package even when compiled again in a test variant.
				continue
			}

			pkg.Files = append(pkg.Files, record)
		}
	}

	for _, filename := range raw.IgnoredFiles {
		if rel, ok := relative(s.root, filename); ok {
			pkg.IgnoredFiles = append(pkg.IgnoredFiles, rel)
		}
	}

	slices.SortFunc(pkg.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	slices.Sort(pkg.IgnoredFiles)

	return nil
}

func variantOf(raw *packages.Package) string {
	if raw.ForTest != "" {
		switch raw.PkgPath {
		case raw.ForTest:
			return InternalTest
		case raw.ForTest + "_test":
			return ExternalTest
		default:
			return TestContext
		}
	}

	if raw.Name == "main" && strings.HasSuffix(raw.PkgPath, ".test") {
		for _, imported := range raw.Imports {
			if imported != nil && imported.ForTest+".test" == raw.PkgPath {
				return TestMain
			}
		}
	}

	return Production
}

func stablePackageID(id string) string {
	if id == "" || !utf8.ValidString(id) || filepath.IsAbs(id) || strings.HasPrefix(id, ".") ||
		strings.ContainsAny(id, "\\=:") || strings.ContainsFunc(id, unicode.IsControl) {
		return ""
	}

	return id
}

func packageIssues(pkg Package, root string, source *sourceParser) []Issue {
	var issues []Issue

	for _, name := range pkg.Raw.CompiledGoFiles {
		for _, issue := range source.parseIssues[name] {
			issue.Package = pkg.ID
			issues = append(issues, issue)
		}
	}

	haveParsePositions := len(issues) != 0

	for _, raw := range pkg.Raw.TypeErrors {
		issue := Issue{Package: pkg.ID, Kind: issueType, Message: typeErrorMessage}

		if raw.Fset != nil {
			pos := raw.Fset.PositionFor(raw.Pos, false)
			if file, ok := source.files[pos.Filename]; ok {
				issue.Path, issue.Line, issue.Column = file.Path, pos.Line, file.Column(pos.Offset, pos.Column)
			}
		}

		issues = append(issues, issue)
	}

	for _, raw := range pkg.Raw.Errors {
		if raw.Kind == packages.TypeError && len(pkg.Raw.TypeErrors) != 0 {
			continue
		}

		kind, text := issueLoad, "Go package could not be loaded"

		switch raw.Kind {
		case packages.TypeError:
			kind, text = issueType, typeErrorMessage
		case packages.ParseError:
			if haveParsePositions {
				continue
			}

			kind, text = issueParse, sourceParseMessage
		}

		issue := Issue{Package: pkg.ID, Kind: kind, Message: issueText(raw.Msg, text)}
		if kind == issueLoad {
			issue.Path, issue.Line, issue.Column = safeErrorPosition(root, pkg.Raw, source.files, raw.Pos)
		}

		issues = append(issues, issue)
	}

	return issues
}

func issueText(raw, fallback string) string {
	switch {
	case strings.Contains(raw, "outside main module"), strings.Contains(raw, "outside modules listed"):
		return "package pattern is outside the selected Go module scope"
	case strings.Contains(raw, "unsupported GOOS/GOARCH"):
		return "the Go toolchain does not support the selected GOOS/GOARCH pair"
	case strings.Contains(raw, "requires go >="):
		return "the project requires a newer Go toolchain"
	case strings.Contains(raw, "no Go files"), strings.Contains(raw, "no such file or directory"):
		return "no Go package found at the requested location"
	case strings.Contains(raw, "build constraints exclude"), strings.Contains(raw, "build tags exclude"):
		return "no Go source files match the selected build profile (cgo is disabled)"
	case strings.Contains(raw, "import cycle not allowed"):
		return "Go import cycle prevents a complete package load"
	case strings.Contains(raw, "missing go.sum entry"), strings.Contains(raw, "updates to go.sum needed"):
		return "dependency checksums are missing for a read-only Go load"
	case strings.Contains(raw, "updates to go.mod needed"):
		return "module metadata needs updating for a read-only Go load"
	case strings.Contains(raw, "module lookup disabled"), strings.Contains(raw, "no required module provides package"),
		strings.Contains(raw, "cannot find module providing package"):
		return "a dependency is unavailable in the selected module mode"
	case strings.Contains(raw, "inconsistent vendoring"):
		return "vendor metadata conflicts with the active Go modules"
	case strings.Contains(raw, "analysis size limit"):
		return "source limit exceeded during Go package load"
	default:
		return fallback
	}
}

func safeErrorPosition(root string, pkg *packages.Package, files map[string]File, raw string) (string, int, int) {
	// Parse numeric suffixes from the right to preserve Windows drive
	// prefixes. Use column one when Go reports only a line number.
	// Report positions only for known physical files.
	path, n, ok := splitPosition(raw)
	if !ok {
		return "", 0, 0
	}

	line, column := n, 1
	if file, lineNumber, ok := splitPosition(path); ok {
		path, line, column = file, lineNumber, n
	}

	path, ok = knownIssueFile(root, pkg, path)
	if !ok {
		return "", 0, 0
	}

	rel, ok := relative(root, path)
	if !ok {
		return "", 0, 0
	}

	if file, parsed := files[path]; parsed && pkg.Fset != nil && column > 1 && len(file.continuations) != 0 {
		for _, syntax := range pkg.Syntax {
			tokens := pkg.Fset.File(syntax.FileStart)
			if tokens == nil || tokens.Name() != path {
				continue
			}

			lines := tokens.Lines()
			if line <= len(lines) {
				start, end := lines[line-1], tokens.Size()
				if line < len(lines) {
					end = lines[line] - 1
				}

				if column-1 <= end-start {
					column = file.Column(start+column-1, column)
				}
			}

			break
		}
	}

	return rel, line, column
}

// The Go command can emit positions relative to its working directory or the
// package. Accept a relative path only if it resolves to one known input.
func knownIssueFile(root string, pkg *packages.Package, path string) (string, bool) {
	known := func(path string) bool {
		return slices.Contains(pkg.CompiledGoFiles, path) || slices.Contains(pkg.GoFiles, path)
	}
	if filepath.IsAbs(path) {
		return path, known(path)
	}

	path = filepath.FromSlash(path)
	match := ""

	for _, dir := range []string{root, pkg.Dir} {
		candidate := filepath.Join(dir, path)
		if !known(candidate) {
			continue
		}

		if match != "" && candidate != match {
			return "", false
		}

		match = candidate
	}

	return match, match != ""
}

func splitPosition(pos string) (string, int, bool) {
	i := strings.LastIndexByte(pos, ':')
	if i < 0 {
		return "", 0, false
	}

	n, err := strconv.Atoi(pos[i+1:])

	return pos[:i], n, err == nil && n > 0
}

func compareIssue(a, b Issue) int {
	if n := strings.Compare(a.Package, b.Package); n != 0 {
		return n
	}

	if n := strings.Compare(a.Path, b.Path); n != 0 {
		return n
	}

	if a.Line != b.Line {
		return cmp.Compare(a.Line, b.Line)
	}

	if a.Column != b.Column {
		return cmp.Compare(a.Column, b.Column)
	}

	if n := strings.Compare(a.Kind, b.Kind); n != 0 {
		return n
	}

	return strings.Compare(a.Message, b.Message)
}

// ResolveDir returns the canonical filesystem location for the project root.
func ResolveDir(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}

	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}

	info, err := os.Stat(canonical)
	if err != nil {
		return "", err
	}

	if !info.IsDir() {
		return "", errors.New("project root must be a directory")
	}

	return canonical, nil
}
