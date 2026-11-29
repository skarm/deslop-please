package project_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/project"
)

func TestLoadProductionContextUsesOriginalPatterns(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{
		"go.mod":           "module example.test/context\n\ngo 1.27.4\n",
		"chosen/chosen.go": "package chosen\n",
		"other/other.go":   "//go:build linux && custom\n\npackage other\n",
	})
	options := project.Options{
		Root: root, GOOS: "linux", GOARCH: "arm64", Tags: []string{"custom"}, Tests: true,
		Offline: true, Patterns: []string{"./...", "./..."},
	}
	p, err := project.Load(t.Context(), options)
	if err != nil || !p.Complete || !slices.Equal(p.Patterns, []string{"./..."}) {
		t.Fatalf("initial load = %+v, error %v", p, err)
	}
	production, err := project.LoadProductionContext(t.Context(), p, options.Patterns)
	if err != nil || production == nil || !production.Complete {
		t.Fatalf("production context = %+v, error %v", production, err)
	}
	if production.Profile.Tests || production.Profile.GOOS != "linux" || production.Profile.GOARCH != "arm64" ||
		!slices.Equal(production.Profile.Tags, []string{"custom"}) || !production.Profile.Offline || len(production.Packages) != 2 {
		t.Errorf("production context did not retain the build profile: %+v", production)
	}
	for _, patterns := range [][]string{nil, {"./..."}} {
		if expanded, err := project.LoadProductionContext(t.Context(), p, patterns); expanded != nil || err != nil {
			t.Errorf("whole-module request %q expanded to %+v, error %v", patterns, expanded, err)
		}
	}
}

func TestLoadProductionContextRetainsInventoryOnSelectedSourceChange(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{
		"go.mod":           "module example.test/context\n\ngo 1.27.4\n",
		"chosen/chosen.go": "package chosen\n",
		"other/other.go":   "package other\n",
	})
	options := project.Options{Root: root, Offline: true, Patterns: []string{"./chosen"}}
	p, err := project.Load(t.Context(), options)
	if err != nil || !p.Complete {
		t.Fatalf("initial load = %+v, error %v", p, err)
	}
	if err := os.WriteFile(filepath.Join(root, "chosen", "chosen.go"), []byte("package chosen\n\nconst Revised = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expanded, err := project.LoadProductionContext(t.Context(), p, options.Patterns)
	if err == nil || !strings.Contains(err.Error(), "selected Go packages changed") || expanded == nil || len(expanded.Packages) != 2 {
		t.Fatalf("expanded inventory = %+v, error %v", expanded, err)
	}
}

func TestLoadProductionContextPreservesExactTargetsOutsideRecursivePatterns(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{
		"go.mod":                               "module example.test/context\n\ngo 1.27.4\n",
		".cache/ordinary/chosen.go":            "package chosen\n",
		".cache/model.go/model.go":             "package model\n",
		"example.test/context/.cache/model.go": "package unrelated\n",
		"other/other.go":                       "package other\n",
	})
	patterns := []string{"./.cache/ordinary", "./.cache/model.go"}
	selected, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Patterns: patterns})
	if err != nil || !selected.Complete {
		t.Fatalf("selected load = %+v, %v", selected, err)
	}
	expanded, err := project.LoadProductionContext(t.Context(), selected, patterns)
	if err != nil || expanded == nil || !expanded.Complete {
		t.Fatalf("expanded load = %+v, %v", expanded, err)
	}
	for _, path := range []string{"example.test/context/.cache/ordinary", "example.test/context/.cache/model.go", "example.test/context/other"} {
		if !slices.ContainsFunc(expanded.Packages, func(pkg project.Package) bool {
			return pkg.ImportPath == path && pkg.Target && pkg.Variant == project.Production
		}) {
			t.Errorf("expanded load lost production package %q", path)
		}
	}
}

func TestLoadProductionContextDoesNotWidenTestOnlySelection(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{
		"go.mod":            "module example.test/testonly\n\ngo 1.27.4\n",
		"only/only_test.go": "package only_test\nfunc Only() {}\n",
	})
	patterns := []string{"./only"}
	selected, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Tests: true, Patterns: patterns})
	if err != nil || !selected.Complete {
		t.Fatalf("test-only selection = %+v, %v", selected, err)
	}
	if expanded, err := project.LoadProductionContext(t.Context(), selected, patterns); err != nil || expanded != nil {
		t.Fatalf("test-only selection requested unrelated production context: %+v, %v", expanded, err)
	}
}
