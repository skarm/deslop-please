package project

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/module"

	"github.com/skarm/deslop-please/internal/inputfile"
)

// go list exposes the original pattern matches and active test files, which
// go/packages does not retain in its public package metadata.
type packageMetadata struct {
	ImportPath         string
	Match              []string
	Dir                string
	Module             *struct{ Main bool }
	Error              *struct{ Err string }
	GoFiles            []string
	CgoFiles           []string
	TestGoFiles        []string
	XTestGoFiles       []string
	TestEmbedPatterns  []string
	TestEmbedFiles     []string
	XTestEmbedPatterns []string
	XTestEmbedFiles    []string
}

func (s *scope) collectCGOSkippedPackages(ctx context.Context, tool *goTool, p *Project) error {
	const fields = "-json=ImportPath,Module,Error,GoFiles,CgoFiles"
	// This separate query checks file eligibility only. Without -compiled or
	// -export, go list -find does not build the packages or invoke cgo.
	metadataTool := *tool
	metadataTool.env = append(slices.Clone(tool.env), "CGO_ENABLED=1")

	metadata, err := metadataTool.listMetadata(ctx, s.root, p.Profile, s.patterns, "-find", fields)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if err != nil {
		return err
	}

	analyzed := make(map[string]struct{})
	for pkg := range p.TargetProductionPackages() {
		analyzed[pkg.ImportPath] = struct{}{}
	}

	for _, pkg := range metadata {
		if pkg.Module == nil || !pkg.Module.Main || pkg.Error != nil || len(pkg.GoFiles)+len(pkg.CgoFiles) == 0 {
			continue
		}

		if _, present := analyzed[pkg.ImportPath]; !present && module.CheckImportPath(pkg.ImportPath) == nil {
			p.CGOSkippedPackages = append(p.CGOSkippedPackages, pkg.ImportPath)
		}
	}

	slices.Sort(p.CGOSkippedPackages)
	p.CGOSkippedPackages = slices.Compact(p.CGOSkippedPackages)

	return ctx.Err()
}

func (s *scope) collectRequestedMetadata(ctx context.Context, tool *goTool, p *Project, source *sourceParser) error {
	checkPatterns := len(s.patterns) > 1 && !s.usesDefaultPatterns(s.options.Patterns)

	if !checkPatterns && !s.options.LayoutContext {
		return nil
	}

	patterns := s.patterns

	if s.options.LayoutContext {
		fullPatterns, _ := s.packagePatterns(nil)
		patterns = append(slices.Clone(patterns), fullPatterns...)
		slices.Sort(patterns)
		patterns = slices.Compact(patterns)
	}

	metadata, err := tool.listPackageMetadata(ctx, s.root, p.Profile, patterns)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if s.options.LayoutContext {
		p.LayoutError = err
		if err == nil {
			p.LayoutFiles, p.LayoutError = s.layoutFiles(ctx, metadata, source)
		}
	}

	if checkPatterns {
		if err != nil && s.options.LayoutContext && !slices.Equal(patterns, s.patterns) {
			metadata, err = tool.listPackageMetadata(ctx, s.root, p.Profile, s.patterns)
		}

		p.checkPatternMatches(metadata, err)
	}

	return ctx.Err()
}

func (t *goTool) listPackageMetadata(ctx context.Context, root string, profile Profile, patterns []string) ([]packageMetadata, error) {
	const fields = "-json=ImportPath,Match,Dir,Module,Error,GoFiles,TestGoFiles,XTestGoFiles"
	return t.listMetadata(ctx, root, profile, patterns, "-find", fields)
}

func (t *goTool) listMetadata(ctx context.Context, root string, profile Profile, patterns []string, detailFlags ...string) ([]packageMetadata, error) {
	const (
		unavailable = "cannot query Go package selection metadata"
		maxListSize = 64 << 20
	)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	args := slices.Concat(
		[]string{"list", "-e", "-buildvcs=false", "-pgo=off"},
		detailFlags, buildFlags(profile), []string{"--"}, patterns,
	)

	// #nosec G204 -- goEnvironment validates the absolute Go executable; flags are controlled and validated patterns follow --.
	cmd := exec.CommandContext(ctx, t.path, args...)
	cmd.Dir, cmd.Env = root, t.env

	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errors.New(unavailable)
	}

	limited := &io.LimitedReader{R: stdout, N: maxListSize}
	decoder := json.NewDecoder(limited)

	var result []packageMetadata

	for {
		var pkg packageMetadata

		err = decoder.Decode(&pkg)
		if errors.Is(err, io.EOF) && limited.N != 0 {
			break
		}

		if err != nil || len(result) >= maxPackages {
			cancel()

			_ = cmd.Wait()

			return nil, errors.New(unavailable)
		}

		result = append(result, pkg)
	}

	if err := cmd.Wait(); err != nil {
		return nil, errors.New(unavailable)
	}

	return result, nil
}

func (p *Project) checkPatternMatches(metadata []packageMetadata, listErr error) {
	if listErr != nil {
		p.Issues = append(p.Issues, Issue{Kind: issueLoad, Message: listErr.Error()})
	} else {
		targets := make(map[string]struct{})

		for pkg := range p.TargetPackages() {
			path := pkg.ImportPath
			if pkg.Raw.ForTest != "" {
				path = pkg.Raw.ForTest
			}

			targets[path] = struct{}{}
		}

		matched := make(map[string]struct{})

		for _, pkg := range metadata {
			if _, exists := targets[pkg.ImportPath]; exists {
				for _, pattern := range pkg.Match {
					matched[pattern] = struct{}{}
				}
			}
		}

		for _, pattern := range p.Patterns {
			if _, exists := matched[goPackagePatternKey(pattern)]; !exists {
				p.Issues = append(p.Issues, Issue{Kind: issueLoad, Message: "Go package pattern " + strconv.Quote(pattern) + " matched no local packages in this build profile"})
			}
		}
	}

	slices.SortFunc(p.Issues, compareIssue)
}

func (s *scope) layoutFiles(ctx context.Context, metadata []packageMetadata, source *sourceParser) ([]File, error) {
	const unavailable = "cannot inspect the full Go source layout"

	tree, err := os.OpenRoot(s.root)
	if err != nil {
		return nil, errors.New(unavailable)
	}
	defer func() { _ = tree.Close() }()

	seen := make(map[string]struct{})
	files := []File{}
	remaining := int64(maxInputBytes)

	for _, pkg := range metadata {
		if pkg.Module == nil || !pkg.Module.Main {
			continue
		}

		if !pkg.hasLayoutMembership() {
			return nil, errors.New("cannot determine active files for a package in the full Go source layout")
		}

		names := pkg.GoFiles
		if s.options.Tests {
			names = slices.Concat(names, pkg.TestGoFiles, pkg.XTestGoFiles)
		}

		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			filename := filepath.Join(pkg.Dir, name)
			if _, exists := seen[filename]; exists {
				continue
			}

			seen[filename] = struct{}{}
			if len(seen) > maxFiles {
				return nil, errors.New("source layout file limit exceeded")
			}

			file, present := source.files[filename]
			if !present {
				file, err = layoutFile(tree, filename, &remaining)
				if err != nil {
					return nil, err
				}
			}

			files = append(files, file)
		}
	}

	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })

	return files, nil
}

// go list -e can return an error entry instead of failing the query. Only
// ordinary empty-package statuses still establish the active file membership.
func (p packageMetadata) hasLayoutMembership() bool {
	if p.Error == nil {
		return true
	}

	switch p.Error.Err {
	case "build constraints exclude all Go files in " + p.Dir, "no non-test Go files in " + p.Dir, "no Go files in " + p.Dir:
		return true
	default:
		return false
	}
}

func layoutFile(tree *os.Root, filename string, remaining *int64) (File, error) {
	const unavailable = "cannot inspect a file in the full Go source layout"

	logical, inside := relative(tree.Name(), filename)
	if !inside {
		return File{}, errors.New(unavailable)
	}

	resolved, err := filepath.EvalSymlinks(filename)
	if err != nil {
		return File{}, errors.New(unavailable)
	}

	physical, inside := relative(tree.Name(), resolved)
	if !inside {
		return File{}, errors.New(unavailable)
	}

	name := filepath.FromSlash(physical)

	info, err := tree.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return File{}, errors.New(unavailable)
	}

	limit := min(int64(maxSourceBytes), *remaining)
	if info.Size() > limit {
		return File{}, errors.New("source layout size limit exceeded")
	}

	f, err := inputfile.OpenInRoot(tree, name, info)
	if err != nil {
		return File{}, errors.New(unavailable)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return File{}, errors.New(unavailable)
	}

	if int64(len(data)) > limit {
		return File{}, errors.New("source layout size limit exceeded")
	}

	*remaining -= int64(len(data))

	file, err := parser.ParseFile(token.NewFileSet(), filename, data, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return File{}, errors.New(unavailable)
	}

	return File{Path: logical, Generated: ast.IsGenerated(file), Test: strings.HasSuffix(logical, "_test.go")}, nil
}
