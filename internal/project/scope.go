package project

import (
	"context"
	"errors"
	"fmt"
	"go/build"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/modfile"
	gomodule "golang.org/x/mod/module"

	"github.com/skarm/deslop-please/internal/inputfile"
)

const (
	maxMetadataBytes = 16 << 20
	maxSourceBytes   = 16 << 20
	maxFiles         = 200_000
)

// Go project files have these names or extensions.
const (
	ModuleFile       = "go.mod"
	ModuleSumFile    = "go.sum"
	WorkspaceFile    = "go.work"
	WorkspaceSumFile = "go.work.sum"
	SourceExtension  = ".go"
)

const (
	fullPackagePattern  = "./..."
	vendorDirectoryName = "vendor"
)

type moduleScope struct {
	path string
	dir  string
}

type directoryInventory struct {
	goNames     []string
	directories int
}

type scope struct {
	root         string
	modules      []moduleScope
	replacements []string
	patterns     []string
	options      Options
	inventory    map[string]directoryInventory
	discovered   int
}

// discoverScope checks module paths and source inputs before invoking the Go
// toolchain. A separate operating-system policy is needed to confine the tool.
func discoverScope(ctx context.Context, options Options) (*scope, string, func(), error) {
	root, err := ResolveDir(options.Root)
	if err != nil {
		return nil, "", nil, errors.New("cannot resolve project root")
	}

	tree, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", nil, errors.New("cannot open project root")
	}
	defer func() { _ = tree.Close() }()

	s := &scope{root: root, options: options, inventory: make(map[string]directoryInventory)}

	var workspace *modfile.WorkFile

	workOverrides := make(map[gomodule.Version]struct{})
	moduleDirs := []string{root}

	if options.Workspace {
		workspace, moduleDirs, err = s.readWorkspace(tree)
		if err != nil {
			return nil, "", nil, err
		}

		if err := s.checkReplacements(root, workspace.Replace, true, nil); err != nil {
			return nil, "", nil, fmt.Errorf("go.work replace: %w", err)
		}

		for _, replace := range workspace.Replace {
			workOverrides[replace.Old] = struct{}{}
		}
	}

	slices.Sort(moduleDirs)

	for _, dir := range moduleDirs {
		if err := ctx.Err(); err != nil {
			return nil, "", nil, err
		}

		rel, _ := relative(root, filepath.Join(dir, ModuleFile))

		data, err := readMetadata(tree, rel)
		if err != nil {
			return nil, "", nil, fmt.Errorf("module go.mod: %w", err)
		}

		module, err := modfile.Parse(ModuleFile, data, nil)
		if err != nil || module.Module == nil {
			return nil, "", nil, errors.New("invalid go.mod syntax, directive, or module declaration")
		}

		if err := s.checkReplacements(dir, module.Replace, false, workOverrides); err != nil {
			return nil, "", nil, fmt.Errorf("go.mod replace: %w", err)
		}

		s.modules = append(s.modules, moduleScope{path: module.Module.Mod.Path, dir: dir})
	}

	s.patterns, err = s.packagePatterns(options.Patterns)
	if err != nil {
		return nil, "", nil, err
	}

	if err := s.checkSourcePaths(ctx); err != nil {
		return nil, "", nil, err
	}

	if workspace == nil {
		return s, workspaceOff, func() {}, nil
	}

	if options.Vendor {
		// The workspace vendor directory is relative to the actual workspace
		// file. Vendor mode resolves no module checksums.
		return s, filepath.Join(root, WorkspaceFile), func() {}, nil
	}

	workfile, cleanup, err := copyWorkspace(root, tree, workspace)
	if err != nil {
		return nil, "", nil, err
	}

	return s, workfile, cleanup, nil
}

func (s *scope) readWorkspace(tree *os.Root) (*modfile.WorkFile, []string, error) {
	const maxWorkspaceModules = 1_024

	data, err := readMetadata(tree, WorkspaceFile)
	if err != nil {
		return nil, nil, fmt.Errorf("go.work: %w", err)
	}

	workspace, err := modfile.ParseWork(WorkspaceFile, data, nil)
	if err != nil {
		return nil, nil, errors.New("invalid go.work syntax or directive")
	}

	if len(workspace.Use) == 0 || len(workspace.Use) > maxWorkspaceModules {
		return nil, nil, errors.New("workspace module count is outside the supported range")
	}

	moduleDirs := make([]string, 0, len(workspace.Use))
	seenDirs := make(map[string]struct{})

	for _, use := range workspace.Use {
		dir := absoluteFrom(s.root, filepath.FromSlash(use.Path))
		if _, inside := relative(s.root, dir); !inside {
			return nil, nil, errors.New("go.work use is outside the project root")
		}

		resolved, err := ResolveDir(dir)
		if err != nil {
			return nil, nil, errors.New("cannot resolve go.work use directory")
		}

		if _, inside := relative(s.root, resolved); !inside {
			return nil, nil, errors.New("go.work use resolves outside the project root")
		}

		if _, exists := seenDirs[resolved]; exists {
			return nil, nil, errors.New("go.work lists the same module directory more than once")
		}

		seenDirs[resolved] = struct{}{}

		moduleDirs = append(moduleDirs, dir)
		// Rebase relative paths in the scratch workspace but preserve
		// their logical spelling. Go doesn't canonicalize use symlinks.
		use.Syntax.Token[len(use.Syntax.Token)-1] = modfile.AutoQuote(filepath.ToSlash(dir))
	}

	return workspace, moduleDirs, nil
}

func readMetadata(tree *os.Root, rel string) ([]byte, error) {
	const cannotOpen = "cannot open project metadata within root"

	resolved, err := filepath.EvalSymlinks(filepath.Join(tree.Name(), filepath.FromSlash(rel)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}

	if err != nil {
		return nil, errors.New(cannotOpen)
	}

	canonical, inside := relative(tree.Name(), resolved)
	if !inside {
		return nil, errors.New(cannotOpen)
	}

	rel = filepath.FromSlash(canonical)

	info, err := tree.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fs.ErrNotExist
		}

		return nil, errors.New(cannotOpen)
	}

	if !info.Mode().IsRegular() {
		return nil, errors.New("project metadata must be a regular file")
	}

	if info.Size() > maxMetadataBytes {
		return nil, errors.New("project metadata exceeds the size limit")
	}

	file, err := inputfile.OpenInRoot(tree, rel, info)
	if err != nil {
		return nil, errors.New(cannotOpen)
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxMetadataBytes+1))
	if err != nil {
		return nil, errors.New("cannot read project metadata")
	}

	if len(data) > maxMetadataBytes {
		return nil, errors.New("project metadata exceeds the size limit")
	}

	return data, nil
}

func copyWorkspace(root string, tree *os.Root, workspace *modfile.WorkFile) (string, func(), error) {
	sum, err := readMetadata(tree, WorkspaceSumFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", nil, fmt.Errorf("go.work.sum: %w", err)
	}

	dir, err := tempOutside(root, "deslop-work-")
	if err != nil {
		return "", nil, err
	}

	cleanup := func() { _ = os.RemoveAll(dir) }

	p := filepath.Join(dir, WorkspaceFile)
	if err := os.WriteFile(p, modfile.Format(workspace.Syntax), 0o600); err != nil {
		cleanup()
		return "", nil, errors.New("cannot prepare temporary workspace")
	}

	if sum != nil {
		if err := os.WriteFile(filepath.Join(dir, WorkspaceSumFile), sum, 0o600); err != nil {
			cleanup()
			return "", nil, errors.New("cannot copy workspace checksums")
		}
	}

	return p, cleanup, nil
}

func (s *scope) checkReplacements(base string, replacements []*modfile.Replace, rewrite bool, overridden map[gomodule.Version]struct{}) error {
	for _, replace := range replacements {
		_, exactOverride := overridden[replace.Old]

		_, pathOverride := overridden[gomodule.Version{Path: replace.Old.Path}]
		if replace.New.Version != "" || exactOverride || pathOverride {
			continue
		}

		declaration := absoluteFrom(base, filepath.FromSlash(replace.New.Path))
		if rewrite {
			// Retain the original spelling of the absolute path. A symlink in
			// a replacement path must behave as it would in the original file.
			line := replace.Syntax
			line.Token[len(line.Token)-1] = modfile.AutoQuote(filepath.ToSlash(declaration))
		}

		if _, inside := relative(s.root, declaration); !inside {
			if s.options.Offline {
				return errors.New("local replacement is outside the project root")
			}

			continue
		}

		resolved, err := existingAncestor(filepath.Join(declaration, ModuleFile))
		if err != nil {
			return errors.New("cannot resolve local replacement")
		}

		if _, inside := relative(s.root, resolved); !inside {
			if s.options.Offline {
				return errors.New("local replacement resolves outside the project root")
			}

			continue
		}

		if dir, err := ResolveDir(declaration); err == nil {
			s.replacements = append(s.replacements, dir)
		}
	}

	return nil
}

func absoluteFrom(base, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}

	return filepath.Join(base, path)
}

func relative(root, path string) (string, bool) {
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", false
	}

	return filepath.ToSlash(rel), true
}

func directoryPattern(dir string) string {
	if dir == "." {
		return dir
	}

	return "./" + dir
}

func (p *Project) patternForDirectory(dir, importPath string) string {
	if rel, inside := relative(p.Root, dir); inside {
		// Keep the checkout path out of the argument. Go interprets any
		// occurrence of ... in a package argument as a wildcard.
		return directoryPattern(rel)
	}

	return importPath
}

func (s *scope) packagePatterns(input []string) ([]string, error) {
	const maxPatterns = 1_024
	if len(input) > maxPatterns {
		return nil, errors.New("too many package patterns")
	}

	if s.usesDefaultPatterns(input) {
		patterns := make([]string, 0, len(s.modules))
		for _, mod := range s.modules {
			rel, _ := relative(s.root, mod.dir)
			if rel == "." {
				patterns = append(patterns, fullPackagePattern)
			} else {
				patterns = append(patterns, "./"+rel+"/...")
			}
		}

		return patterns, nil
	}

	patterns := make([]string, 0, len(input))
	for i, pattern := range input {
		pattern, err := s.checkPackagePattern(filepath.ToSlash(pattern), i+1)
		if err != nil {
			return nil, err
		}

		patterns = append(patterns, pattern)
	}

	slices.Sort(patterns)

	return slices.Compact(patterns), nil
}

func (s *scope) checkPackagePattern(pattern string, position int) (string, error) {
	if !safePattern(pattern) {
		return "", fmt.Errorf("invalid Go package pattern at position %d", position)
	}

	key := goPackagePatternKey(pattern)
	if isLocalPackagePattern(key) {
		// An import-looking argument can become a filesystem path after Go
		// cleans it. Validate that effective path before either Go load.
		validated, err := s.localPackagePattern(key, position)
		if err != nil {
			return "", err
		}

		if isLocalPackagePattern(pattern) {
			pattern = validated
		}
	}

	if strings.HasSuffix(pattern, SourceExtension) && s.isFileArgument(pattern) {
		return "", fmt.Errorf("invalid Go package pattern at position %d", position)
	}

	return pattern, nil
}

// Go treats a .go argument as a source file only when it names an existing
// non-directory. Its stat uses the spelling passed to the command.
func (s *scope) isFileArgument(pattern string) bool {
	info, err := os.Stat(filepath.FromSlash(s.root + "/" + pattern))
	return err == nil && !info.IsDir()
}

func isLocalPackagePattern(pattern string) bool {
	return filepath.IsAbs(pattern) || build.IsLocalImport(pattern)
}

// goPackagePatternKey follows cmd/go's canonicalization for import patterns.
// Filesystem patterns are already checked and normalized by localPackagePattern.
func goPackagePatternKey(pattern string) string {
	if isLocalPackagePattern(pattern) {
		return pattern
	}

	if name, version, versioned := strings.Cut(pattern, "@"); versioned {
		return path.Clean(name) + "@" + version
	}

	return path.Clean(pattern)
}

func (s *scope) usesDefaultPatterns(input []string) bool {
	return len(input) == 0 || s.options.Workspace && len(input) == 1 && filepath.ToSlash(input[0]) == fullPackagePattern
}

func (s *scope) localPackagePattern(pattern string, position int) (string, error) {
	// Validate the directory prefix before the first wildcard. It
	// may be nonexistent, which the Go tool reports as an empty match.
	prefix, _, wildcard := strings.Cut(pattern, "...")
	if wildcard && !strings.HasSuffix(prefix, "/") {
		prefix = filepath.Dir(prefix)
	}

	p := absoluteFrom(s.root, filepath.FromSlash(prefix))
	if _, inside := relative(s.root, p); !inside {
		return "", fmt.Errorf("package pattern %d leaves the project root", position)
	}

	resolved, err := existingAncestor(p)
	if err != nil {
		return "", fmt.Errorf("cannot resolve package pattern %d", position)
	}

	if _, inside := relative(s.root, resolved); !inside {
		return "", fmt.Errorf("package pattern %d resolves outside the project root", position)
	}

	rel, inside := relative(s.root, absoluteFrom(s.root, filepath.FromSlash(pattern)))
	if !inside {
		return "", fmt.Errorf("package pattern %d leaves the project root", position)
	}

	return directoryPattern(rel), nil
}

func safePattern(pattern string) bool {
	const maxPatternBytes = 4_096

	return pattern != "" && len(pattern) <= maxPatternBytes && utf8.ValidString(pattern) &&
		!strings.HasPrefix(pattern, "-") && !strings.ContainsAny(pattern, "=\\") &&
		!strings.ContainsFunc(pattern, unicode.IsControl)
}

type sourceWalk struct {
	roots   []string
	visited map[string]struct{}
}

func (s *scope) checkSourcePaths(ctx context.Context) error {
	vendor := filepath.Join(s.root, vendorDirectoryName)

	roots := append([]string{}, s.replacements...)
	for _, mod := range s.modules {
		dir, err := filepath.EvalSymlinks(mod.dir)
		if err != nil {
			return errors.New("cannot inspect project module directory")
		}

		roots = append(roots, dir)
	}

	if s.options.Vendor {
		if _, err := os.Lstat(vendor); err == nil {
			roots = append(roots, vendor)
		}
	}

	slices.Sort(roots)

	walk := sourceWalk{visited: make(map[string]struct{}), roots: roots}

	for len(walk.roots) != 0 {
		dir := walk.roots[0]
		walk.roots = walk.roots[1:]

		if _, exists := walk.visited[dir]; exists {
			continue
		}

		err := s.walkSourceRoot(ctx, dir, vendor, &walk)
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *scope) walkSourceRoot(ctx context.Context, dir, vendor string, walk *sourceWalk) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		if walkErr != nil {
			return errors.New("cannot inspect project source paths")
		}

		name := entry.Name()

		if path != dir {
			parent := filepath.Dir(path)

			inventory := s.inventory[parent]
			if inventory.add(entry) {
				s.inventory[parent] = inventory
			}
		}

		if entry.IsDir() {
			if _, exists := walk.visited[path]; exists || path != dir && s.skipSourceDir(vendor, path, name) {
				return filepath.SkipDir
			}

			walk.visited[path] = struct{}{}
		}

		s.discovered++
		if s.discovered > maxFiles {
			return errors.New("project source discovery limit exceeded")
		}

		source := isBuildFile(name)
		if entry.Type()&os.ModeSymlink != 0 {
			resolved, err := s.checkSymlink(path, source)
			if resolved != "" {
				walk.roots = append(walk.roots, resolved)
			}

			return err
		}

		if source && !entry.IsDir() {
			info, err := entry.Info()
			return checkRegularSource(info, err)
		}

		return nil
	})
}

func (inventory *directoryInventory) add(entry fs.DirEntry) bool {
	name := entry.Name()

	if entry.IsDir() && !strings.HasPrefix(name, ".") &&
		!strings.HasPrefix(name, "_") && name != vendorDirectoryName && name != "testdata" {
		inventory.directories++
		return true
	}

	if !entry.IsDir() && strings.HasSuffix(name, SourceExtension) {
		inventory.goNames = append(inventory.goNames, name)
		return true
	}

	return false
}

// Explicit Go patterns can select directories the recursive walk intentionally
// skips. Read those inventories one level deep within the project root.
func (s *scope) packageInventory(ctx context.Context, dir string) (directoryInventory, error) {
	const unavailable = "cannot inspect the selected package directory"

	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return directoryInventory{}, errors.New(unavailable)
	}

	if inventory, known := s.inventory[canonical]; known {
		return inventory, nil
	}

	rel, inside := relative(s.root, canonical)
	if !inside {
		return directoryInventory{}, errors.New(unavailable)
	}

	tree, err := os.OpenRoot(s.root)
	if err != nil {
		return directoryInventory{}, errors.New(unavailable)
	}
	defer func() { _ = tree.Close() }()

	selected, err := tree.OpenRoot(filepath.FromSlash(rel))
	if err != nil {
		return directoryInventory{}, errors.New(unavailable)
	}
	defer func() { _ = selected.Close() }()

	directory, err := selected.Open(".")
	if err != nil {
		return directoryInventory{}, errors.New(unavailable)
	}
	defer func() { _ = directory.Close() }()

	var inventory directoryInventory

	for {
		if err := ctx.Err(); err != nil {
			return directoryInventory{}, err
		}

		entries, err := directory.ReadDir(256)

		s.discovered += len(entries)
		if s.discovered > maxFiles {
			return directoryInventory{}, errors.New("project source discovery limit exceeded")
		}

		for _, entry := range entries {
			inventory.add(entry)
		}

		if errors.Is(err, io.EOF) {
			s.inventory[canonical] = inventory
			return inventory, nil
		}

		if err != nil {
			return directoryInventory{}, errors.New(unavailable)
		}
	}
}

func (s *scope) skipSourceDir(vendor, path, name string) bool {
	if name == ".git" || name == ".cache" || (name == vendorDirectoryName && !s.options.Vendor) {
		return true
	}

	// Vendored packages stay active even if their copy carries go.mod.
	// Other nested modules are checked at their own roots.
	if _, err := os.Lstat(filepath.Join(path, ModuleFile)); err == nil {
		_, inVendor := relative(vendor, path)
		return !s.options.Vendor || !inVendor
	}

	return false
}

func isBuildFile(name string) bool {
	return strings.HasSuffix(name, SourceExtension) || name == ModuleFile || name == ModuleSumFile ||
		name == WorkspaceFile || name == WorkspaceSumFile || name == vendorModulesFile
}

// checkSymlink applies the source path boundary to directory symlinks too.
// Explicit package imports can follow directory symlinks even when recursive
// Go patterns skip them.
func (s *scope) checkSymlink(path string, buildFile bool) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		if buildFile {
			return "", errors.New("cannot resolve project source or metadata symlink")
		}

		return "", nil
	}

	info, err := os.Stat(resolved)
	if err != nil {
		if buildFile {
			return "", errors.New("cannot inspect project source or metadata symlink")
		}

		return "", nil
	}

	if !buildFile && !info.IsDir() {
		return "", nil
	}

	if _, inside := relative(s.root, resolved); !inside {
		return "", errors.New("project source or directory symlink resolves outside the project root")
	}

	if info.IsDir() && !buildFile {
		return resolved, nil
	}

	return "", checkRegularSource(info, nil)
}

func checkRegularSource(info fs.FileInfo, err error) error {
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("project source and metadata must be regular files")
	}

	if info.Size() > maxSourceBytes {
		return errors.New("project source or metadata exceeds the size limit")
	}

	return nil
}
