package project_test

import (
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/skarm/deslop-please/internal/project"
)

func TestScopedProductionFieldContext(t *testing.T) {
	t.Parallel()
	const module = "example.test/fieldcontext"
	for _, broken := range []bool{false, true} {
		name := "complete"
		dependency := "package dep\ntype Base struct{ Value int }\ntype Derived Base\n"
		if broken {
			name = "type error in context"
			dependency += "var invalid int = \"string\"\n"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				"go.mod":         "module " + module + "\n\ngo 1.27.4\n",
				"app/use/use.go": "package use\nimport \"" + module + "/dep\"\nvar _ = dep.Derived{}.Value\n",
				"dep/dep.go":     dependency,
			})
			load := func(pattern string) *project.Project {
				t.Helper()
				result, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Patterns: []string{pattern}})
				if err != nil {
					t.Fatal(err)
				}

				return result
			}
			scoped, exact := load("./app/..."), load("./app/use")
			if scoped.Complete != !broken || scoped.Complete != exact.Complete || !slices.Equal(scoped.Issues, exact.Issues) ||
				!maps.Equal(scoped.FieldTypes, exact.FieldTypes) {
				t.Fatalf("recursive selection differs from exact selection: issues %v and %v", scoped.Issues, exact.Issues)
			}
			for _, pkg := range scoped.Packages {
				if pkg.Target != (pkg.ImportPath == module+"/app/use") {
					t.Errorf("unexpected target flag for %s: %v", pkg.ImportPath, pkg.Target)
				}
			}
			derived := project.TypeName{Package: module + "/dep", Name: "Derived"}
			if !broken && scoped.FieldTypes[derived].Target != (project.TypeName{Package: module + "/dep", Name: "Base"}) {
				t.Fatal("missing field declaration link from the context-only dependency")
			}
		})
	}
}

func TestScopedFieldContextLoadsDirectoryMatchingAGoFilename(t *testing.T) {
	t.Parallel()
	const checkout = "checkout...copy"
	root := fixture(t, map[string]string{
		checkout + "/go.mod":                       "module example.test/fields\n\ngo 1.27.4\n",
		checkout + "/model.go/model.go":            "package model\ntype Base struct{ Value int }\ntype View Base\n",
		checkout + "/chosen/chosen.go":             "package chosen\nimport \"example.test/fields/model.go\"\nfunc Value(v model.View) int { return v.Value }\n",
		checkout + "/example.test/fields/model.go": "package fields\n",
	})
	p, err := project.Load(t.Context(), project.Options{Root: filepath.Join(root, checkout), Offline: true, Patterns: []string{"./chosen"}})
	if err != nil || !p.Complete {
		t.Fatalf("scoped load: %+v, %v", p, err)
	}
	const model = "example.test/fields/model.go"
	if link := p.FieldTypes[project.TypeName{Package: model, Name: "View"}]; link.Target != (project.TypeName{Package: model, Name: "Base"}) {
		t.Errorf("View field types = %+v, want Base in %s", link, model)
	}
}

func TestFieldTypeLinksIncludeTestContextDependencies(t *testing.T) {
	t.Parallel()
	const module = "example.test/fieldcontext"
	root := fixture(t, map[string]string{
		"go.mod":                "module " + module + "\n\ngo 1.27.4\n",
		"a.go/a.go":             "package a\n",
		"a.go/internal_test.go": "package a\ntype Base struct{ Value int }\n",
		"a.go/external_test.go": "package a_test\nimport \"" + module + "/b\"\nvar _ = b.Derived{}.Value\n",
		"b/b.go":                "package b\nimport \"" + module + "/a.go\"\ntype Derived a.Base\n",
		module + "/a.go":        "package unrelated\n",
	})
	result, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Tests: true, Patterns: []string{"./a.go"}})
	if err != nil || !result.Complete {
		t.Fatalf("test-context load = %+v, %v, want complete", result, err)
	}
	if !slices.ContainsFunc(result.Packages, func(pkg project.Package) bool {
		return pkg.ImportPath == module+"/b" && pkg.Variant == project.TestContext && !pkg.Target
	}) {
		t.Fatal("fixture does not contain a test-context-only dependency")
	}
	derived := project.TypeName{Package: module + "/b", Name: "Derived"}
	base := project.TypeName{Package: module + "/a.go", Name: "Base"}
	if got := result.FieldTypes[derived].Target; got != base {
		t.Fatalf("test-context declaration link for %+v = %+v, want %+v", derived, got, base)
	}
}

func TestExternalTestFieldTypeLinksKeepSamePathProductionTypesSeparate(t *testing.T) {
	t.Parallel()
	const module = "example.test/fieldnamespace"
	const production = module + "/a_test"
	const external = production + " [" + module + "/a.test]"
	root := fixture(t, map[string]string{
		"go.mod":               "module " + module + "\n\ngo 1.27.4\n",
		"a/a.go":               "package a\n",
		"a/a_test.go":          "package a_test\ntype Base struct{ Test int }\ntype Derived Base\n",
		"a_test/production.go": "package atest\ntype Base struct{ Production int }\ntype Derived Base\n",
		"consumer/consumer.go": "package consumer\nimport \"" + production + "\"\ntype FromProduction atest.Base\n",
	})
	result, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Tests: true})
	if err != nil || !result.Complete {
		t.Fatalf("test and production package load = %+v, %v, want complete", result, err)
	}
	for _, want := range []struct {
		from project.TypeName
		to   project.TypeName
	}{
		{project.TypeName{Package: production, Name: "Derived"}, project.TypeName{Package: production, Name: "Base"}},
		{project.TypeName{Package: external, Name: "Derived"}, project.TypeName{Package: external, Name: "Base"}},
		{project.TypeName{Package: module + "/consumer", Name: "FromProduction"}, project.TypeName{Package: production, Name: "Base"}},
	} {
		if got := result.FieldTypes[want.from].Target; got != want.to {
			t.Errorf("declaration link for %+v = %+v, want %+v", want.from, got, want.to)
		}
	}
}
