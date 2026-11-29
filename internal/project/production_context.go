package project

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

type productionTarget struct {
	importPath string
	directory  string
}

// LoadProductionContext expands a narrower package selection to all production
// packages in the admitted modules. It accepts the original request patterns,
// since the reported patterns have already been expanded and deduplicated.
// A nil project and nil error means the current project supplies the needed
// context or the selection has no production targets. If the second load
// returns a project, its input inventory and issues remain available even
// when it fails the consistency checks.
func LoadProductionContext(ctx context.Context, current *Project, requestedPatterns []string) (*Project, error) {
	if len(requestedPatterns) == 0 || slices.Equal(requestedPatterns, []string{fullPackagePattern}) {
		return nil, nil
	}

	profile := current.Profile

	var selectedProduction []productionTarget

	for _, pkg := range current.Packages {
		if pkg.Target && pkg.Variant == Production {
			selectedProduction = append(selectedProduction, productionTarget{pkg.ImportPath, pkg.Directory})
		}
	}

	if len(selectedProduction) == 0 {
		return nil, ctx.Err()
	}

	whole, err := Load(ctx, Options{
		Root: current.Root, GOOS: profile.GOOS, GOARCH: profile.GOARCH, Tags: profile.Tags,
		Workspace: profile.Workspace, Offline: profile.Offline, Vendor: profile.Vendor,
		includedProduction: selectedProduction,
	})
	if err != nil {
		return nil, fmt.Errorf("upstream module-cycle context: %w", err)
	}

	if whole.Profile.GoVersion != profile.GoVersion {
		return whole, errors.New("upstream module-cycle context was loaded with a different Go toolchain")
	}

	if !whole.Complete {
		return whole, errors.New("upstream module-cycle context has incomplete Go packages")
	}

	if !sameSelectedProduction(current.Packages, whole.Packages) {
		return whole, errors.New("selected Go packages changed while preparing upstream module-cycle context")
	}

	return whole, nil
}

// Preserve exact targets skipped by Go's recursive walk. Ask the same
// toolchain which targets the broad patterns already cover so large selections
// do not turn into a command line containing every selected package.
func (s *scope) includeSelectedProduction(ctx context.Context, tool *goTool, profile Profile) error {
	if len(s.options.includedProduction) == 0 {
		return nil
	}

	metadata, err := tool.listPackageMetadata(ctx, s.root, profile, s.patterns)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if err != nil {
		return err
	}

	included := make(map[string]struct{}, len(metadata))
	for _, pkg := range metadata {
		if pkg.Module != nil && pkg.Module.Main && len(pkg.GoFiles) != 0 {
			included[pkg.ImportPath] = struct{}{}
		}
	}

	for _, target := range s.options.includedProduction {
		if _, exists := included[target.importPath]; !exists {
			s.patterns = append(s.patterns, directoryPattern(target.directory))
		}
	}

	slices.Sort(s.patterns)
	s.patterns = slices.Compact(s.patterns)

	return nil
}

func sameSelectedProduction(selected, whole []Package) bool {
	available := make(map[string]Package)

	for _, pkg := range whole {
		if pkg.Target && pkg.Variant == Production {
			available[pkg.ImportPath] = pkg
		}
	}

	for _, pkg := range selected {
		if !pkg.Target || pkg.Variant != Production {
			continue
		}

		expanded, exists := available[pkg.ImportPath]
		if !exists || pkg.ModulePath != expanded.ModulePath ||
			!slices.EqualFunc(pkg.Files, expanded.Files, func(a, b File) bool {
				return a.Path == b.Path && a.Digest == b.Digest
			}) {
			return false
		}
	}

	return true
}
