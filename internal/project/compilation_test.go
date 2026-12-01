package project_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/skarm/deslop-please/internal/project"
)

func TestContainsCompilationInputRecognizesSourceAndOtherFiles(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{
		"source.go": "package fixture\n", "compiled.go": "package fixture\n",
		"native.s": "", "report.json": "",
	})
	source := filepath.Join(root, "source.go")
	compiled := filepath.Join(root, "compiled.go")
	assembly := filepath.Join(root, "native.s")
	p := project.Project{Packages: []project.Package{{Raw: &packages.Package{
		GoFiles: []string{source}, CompiledGoFiles: []string{compiled}, OtherFiles: []string{assembly},
	}}}}
	for _, tc := range []struct {
		path string
		want bool
	}{{source, true}, {compiled, true}, {assembly, true}, {filepath.Join(root, "report.json"), false}} {
		info, err := os.Stat(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.ContainsCompilationInput(t.Context(), info)
		if got != tc.want || err != nil {
			t.Errorf("ContainsCompilationInput(%s) = %t, %v, want %t, nil", filepath.Base(tc.path), got, err, tc.want)
		}
	}
	info, err := os.Stat(assembly)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.ContainsCompilationInput(ctx, info); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled ContainsCompilationInput error = %v", err)
	}
}

func TestContainsCompilationInputRecognizesWorkspaceModuleMetadata(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{
		"go.work":          "go 1.27.4\nuse (\n ./active\n ./inactive\n)\n",
		"go.work.sum":      "",
		"active/go.mod":    "module example.test/active\n\ngo 1.27.4\n\nrequire example.test/replaced v0.0.0\nreplace example.test/replaced => ../replaced\n",
		"active/go.sum":    "",
		"active/active.go": "package active\nimport _ \"example.test/replaced\"\n",
		"inactive/go.mod":  "module example.test/inactive\n\ngo 1.27.4\n",
		"inactive/go.sum":  "",
		"replaced/go.mod":  "module example.test/replaced\n\ngo 1.27.4\n",
		"replaced/go.sum":  "",
		"replaced/lib.go":  "package replaced\n",
		"existing.json":    "",
	})
	p, err := project.Load(t.Context(), project.Options{Root: root, Workspace: true, Offline: true, Patterns: []string{"./active"}})
	if err != nil || !p.Complete {
		t.Fatalf("load workspace: %+v, %v", p, err)
	}

	for _, name := range []string{
		"go.work", "go.work.sum", "active/go.mod", "active/go.sum", "inactive/go.mod", "inactive/go.sum", "replaced/go.mod", "replaced/go.sum", "existing.json",
	} {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		want := name != "existing.json"
		if got, err := p.ContainsCompilationInput(t.Context(), info); err != nil || got != want {
			t.Errorf("ContainsCompilationInput(%s) = %t, %v, want %t, nil", name, got, err, want)
		}
	}
}

func TestContainsCompilationInputRecognizesVendorManifest(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{"vendor/modules.txt": "", "modules.txt": "report"})
	for _, tc := range []struct {
		file   string
		vendor bool
		want   bool
	}{
		{"vendor/modules.txt", true, true},
		{"vendor/modules.txt", false, false},
		{"modules.txt", true, false},
	} {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(tc.file)))
		if err != nil {
			t.Fatal(err)
		}
		p := project.Project{Root: root, Profile: project.Profile{Vendor: tc.vendor}}
		if got, err := p.ContainsCompilationInput(t.Context(), info); err != nil || got != tc.want {
			t.Errorf("ContainsCompilationInput(%s) in vendor=%t = %t, %v, want %t", tc.file, tc.vendor, got, err, tc.want)
		}
	}
}

func TestContainsCompilationInputPrefersKnownFileOverUnresolvedEmbed(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{"input.s": "", "report.json": ""})
	assembly := filepath.Join(root, "input.s")
	p := project.Project{Packages: []project.Package{
		{Raw: &packages.Package{EmbedPatterns: []string{"absent.txt"}}},
		{Raw: &packages.Package{OtherFiles: []string{assembly}}},
	}}
	input, err := os.Stat(assembly)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ContainsCompilationInput(t.Context(), input); !got || err != nil {
		t.Fatalf("known assembly input = %t, %v, want recognized input", got, err)
	}

	report, err := os.Stat(filepath.Join(root, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ContainsCompilationInput(t.Context(), report); got || err == nil {
		t.Fatalf("unrecognized destination = %t, %v, want incomplete inventory error", got, err)
	}
}

func TestActiveTestEmbedInventoryDistinguishesTypeErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, packageName, testSource string
		unresolved                    bool
	}{
		{"internal test", "fixture", "//go:embed payload.txt absent.txt\nvar Files embed.FS\n", true},
		{"external test", "fixture_test", "//go:embed payload.txt absent.txt\nvar Files embed.FS\n", true},
		{"test type error", "fixture", "//go:embed payload.txt\nvar Files embed.FS\nvar _ = missing\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				"go.mod":                 "module example.test/testembeds\n\ngo 1.27.4\n",
				"fixture.go":             "package fixture\nimport (\n_ \"embed\"\n_ \"example.test/testembeds/dependency\"\n)\n//go:embed prod.txt\nvar Data string\n",
				"fixture_test.go":        "package " + tc.packageName + "\nimport \"embed\"\n" + tc.testSource,
				"payload.txt":            "test input\n",
				"prod.txt":               "production input\n",
				"report.json":            "existing report\n",
				"dependency/dep.go":      "package dependency\n",
				"dependency/dep_test.go": "package dependency\nimport _ \"embed\"\n//go:embed absent.txt\nvar Ignored string\n",
			})
			destination, err := os.Stat(filepath.Join(root, "report.json"))
			if err != nil {
				t.Fatal(err)
			}
			for _, includeTests := range []bool{false, true} {
				p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Tests: includeTests, Patterns: []string{"."}})
				if err != nil || p.Complete == includeTests {
					t.Fatalf("test profile enabled=%t: complete status or load error unexpected: %+v, %v", includeTests, p, err)
				}
				matched, err := p.ContainsCompilationInput(t.Context(), destination)
				if matched || (err != nil) != (includeTests && tc.unresolved) {
					t.Errorf("test profile enabled=%t: existing report is input=%t, error=%v, unresolved=%t", includeTests, matched, err, tc.unresolved)
				}
			}
		})
	}
}

func TestPartialTestEmbedInventoryUsesHostDirectory(t *testing.T) {
	t.Parallel()
	root := fixture(t, map[string]string{
		"go.mod":                          "module example.test/testembeds\n\ngo 1.27.4\n",
		"host.go/host.go":                 "package host\n",
		"host.go/host_test.go":            "package host\nimport _ \"embed\"\n//go:embed payload.txt\nvar Payload string\nvar _ = missing\n",
		"host.go/payload.txt":             "test input\n",
		"example.test/testembeds/host.go": "package unrelated\n",
		"report.json":                     "existing report\n",
	})
	p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Tests: true, Patterns: []string{"./host.go"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Complete {
		t.Fatal("expected a partial load due to the test source type error")
	}
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"host.go/payload.txt", true},
		{"report.json", false},
	} {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(tc.name)))
		if err != nil {
			t.Fatalf("stat %s: %v", tc.name, err)
		}
		if got, err := p.ContainsCompilationInput(t.Context(), info); got != tc.want || err != nil {
			t.Errorf("ContainsCompilationInput(%s) = %t, %v, want %t, nil", tc.name, got, err, tc.want)
		}
	}
}
