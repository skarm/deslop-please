package rules_test

import (
	"context"
	"encoding/json/jsontext"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
)

func TestStructureOptions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rule, options string
		valid         bool
	}{
		{"long-file", "{}", true},
		{"long-file", `{"advisory":true,"maxLines":2,"maxStatements":8}`, true},
		{"long-file", `{"profile":"upstream"}`, true},
		{"wide-directory", `{"profile":"upstream"}`, true},
		{"wide-directory", `{"profile":"upstream","maxFiles":42}`, false},
		{"wide-directory", `{"maxFiles":0}`, false},
		{"wide-directory", `{"maxLines":99}`, false},
		{"deep-nesting", `{"profile":"go","maxDepth":3}`, true},
		{"deep-nesting", `{"profile":"upstream"}`, false},
		{"deep-nesting", `{"maxDepth":513}`, false},
		{"dependency-hub", `{"advisory":true}`, false},
		{"dependency-hub", "{}", true},
		{"long-file", `{"advisory":true,"advisory":false}`, false},
		{"long-file", `{"notAnOption":true}`, false},
		{"long-file", "null", false},
		{"long-file", `{"maxLines":null}`, false},
		{"empty", "{}", false},
	} {
		t.Run(tc.rule+"/"+tc.options, func(t *testing.T) {
			t.Parallel()
			if got := rules.ValidateOptions(tc.rule, jsontext.Value(tc.options)); (got == nil) != tc.valid {
				t.Errorf("invalid validity result: %v", got)
			}
		})
	}
}

func TestLayoutMetricsStayAdvisory(t *testing.T) {
	t.Parallel()
	const (
		pkg                = "example.test/app"
		lineThreshold      = 800
		statementThreshold = 400
	)
	p := &project.Project{
		Profile: project.Profile{ID: "fixture"},
		Packages: []project.Package{{
			ImportPath: pkg, Target: true, Variant: project.Production,
			Directory: "app", Subdirectories: 3, SourceFiles: []string{"app/one.go", "app/ignored.go"},
		}},
	}
	i := &index.Index{Files: []index.File{
		{Path: "app/one.go", Lines: lineThreshold, Package: pkg, ModuleRoot: "app", Statements: statementThreshold},
		{Path: "app/two.go", Lines: lineThreshold + 1, Package: pkg, ModuleRoot: "app", Statements: statementThreshold + 1},
		{Path: "app/generated.go", Lines: 3_000, Generated: true, Package: pkg, ModuleRoot: "app"},
		{Path: "app/test_test.go", Lines: 3_000, Test: true, Package: pkg, ModuleRoot: "app"},
		{Path: "app/internal/a/b/c/d/e/file.go", Lines: 5, Package: pkg + "/internal/a/b/c/d/e", ModuleRoot: "app"},
	}}
	for _, tc := range []struct {
		id, options, subject, kind, key string
		want                            float64
	}{
		{"wide-directory", "{}", "app", "metric", "compiledGoFiles", 2},
		{"wide-directory", "{}", "app", "metric", "sourceSubdirectories", 1},
		{"wide-directory", "{}", "app", "metric", "filesystemSubdirectories", 3},
		{"wide-directory", `{"advisory":true,"maxFiles":1}`, "app", "navigation", "compiledGoFilesThreshold", 1},
		{"long-file", "{}", "app/two.go", "metric", "physicalLines", lineThreshold + 1},
		{"long-file", `{"advisory":true}`, "app/one.go", "metric", "physicalLines", lineThreshold},
		{"long-file", `{"advisory":true}`, "app/two.go", "navigation", "physicalLinesThreshold", lineThreshold},
		{"long-file", `{"advisory":true}`, "app/two.go", "navigation", "executableStatementsThreshold", statementThreshold},
		{"deep-nesting", `{"advisory":true}`, "app", "metric", "moduleDepth", 0},
		{"deep-nesting", `{"advisory":true}`, "app/internal/a/b/c/d/e", "navigation", "moduleDepth", 6},
	} {
		t.Run(tc.id+"/"+tc.key, func(t *testing.T) {
			t.Parallel()
			findings, items, err := inventoryForRule(t.Context(), tc.id, p, i, nil, nil, jsontext.Value(tc.options))
			if err != nil || len(findings) != 0 {
				t.Fatalf("navigation affected findings: %+v, %v", findings, err)
			}
			item := structureItem(t, items, tc.subject)
			got, present := item.Values[tc.key]
			if item.Kind != tc.kind || !present || got != tc.want {
				t.Errorf("wanted %s %s=%g, got %+v", tc.kind, tc.key, tc.want, item)
			}
			for _, excluded := range []string{"app/generated.go", "app/test_test.go"} {
				for _, item := range items {
					if item.Subject == excluded {
						t.Errorf("unwanted source in layout metrics: %s", excluded)
					}
				}
			}
		})
	}
}

func TestUpstreamLayoutThresholdsAndScope(t *testing.T) {
	t.Parallel()
	const (
		memberThreshold = 15
		lineThreshold   = 2_000
	)
	p := &project.Project{Profile: project.Profile{ID: "fixture"}}
	i := &index.Index{}
	for j := range memberThreshold - 1 {
		i.Files = append(i.Files, index.File{Path: "main/f" + strconv.Itoa(j) + ".go", Lines: lineThreshold})
	}
	// The nested subtree contributes exactly one child member to main.
	i.Files = append(i.Files, index.File{Path: "main/one/two/leaf.go", Lines: lineThreshold + 1, Test: true})
	i.Files = append(i.Files, index.File{Path: "main/generated.go", Lines: 9_000, Generated: true})
	for _, file := range i.Files {
		p.LayoutFiles = append(p.LayoutFiles, file.File)
	}
	const options = `{"profile":"upstream"}`
	findings, items, err := inventoryForRule(t.Context(), "wide-directory", p, i, nil, nil, jsontext.Value(options))
	if err != nil || len(findings) != 0 {
		t.Fatalf("upstream layout metrics: %+v, %v", findings, err)
	}
	if item := structureItem(t, items, "main"); item.Values["sourceDirectoryMembers"] != memberThreshold || item.Kind != "metric" {
		t.Fatalf("strict upstream width threshold: %+v", item)
	}
	i.Files = append(i.Files, index.File{Path: "main/another/leaf.go"})
	p.LayoutFiles = append(p.LayoutFiles, i.Files[len(i.Files)-1].File)
	findings, items, err = inventoryForRule(t.Context(), "wide-directory", p, i, nil, nil, jsontext.Value(options))
	if err != nil || len(findings) != 0 {
		t.Fatalf("upstream layout metrics: %+v, %v", findings, err)
	}
	if item := structureItem(t, items, "main"); item.Values["sourceDirectoryMembers"] != memberThreshold+1 || item.Kind != "navigation" {
		t.Fatalf("strict upstream width threshold: %+v", item)
	}
	findings, items, err = inventoryForRule(t.Context(), "long-file", p, i, nil, nil, jsontext.Value(options))
	if err != nil || len(findings) != 0 {
		t.Fatalf("upstream file metrics: %+v, %v", findings, err)
	}
	for _, tc := range []struct{ file, kind string }{
		{"main/one/two/leaf.go", "navigation"}, {"main/f0.go", "metric"},
	} {
		if item := structureItem(t, items, tc.file); item.Kind != tc.kind {
			t.Errorf("strict upstream file threshold: %+v", item)
		}
	}
}

func TestLongFileTypeEvidenceUsesLayoutProfile(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"model.go": "package p\ntype Model struct { Value int }\n",
		"generated.go": "// Code generated by fixture. DO NOT EDIT.\n" +
			"package p\nfunc (Model) GeneratedMethod() {}\n",
		"model_test.go": "package p\nfunc (Model) TestHelper() {}\n",
	})
	for _, tc := range []struct {
		profile string
		reason  string
	}{
		{"go", "observed size 1"},
		{"upstream", "observed size 2"},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			t.Parallel()
			items, err := rules.FileMetrics(t.Context(), "fixture", i, rules.StructureOptions{Profile: tc.profile})
			if err != nil {
				t.Fatal(err)
			}
			item := structureItem(t, items, "model.go")
			if len(item.Evidence) != 1 || item.Evidence[0].Kind != "largest-type" ||
				item.Evidence[0].Target != "example.test/p#type:Model" || item.Evidence[0].Reason != tc.reason {
				t.Fatalf("model.go uses declarations outside its layout profile: %+v", item.Evidence)
			}
		})
	}
}

func TestStructuralGraphMetrics(t *testing.T) {
	t.Parallel()
	const module = "example.test/metrics"
	root := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":       "module " + module + "\n\ngo 1.27.4\n",
		"lib/lib.go":   "package lib\n",
		"zero/zero.go": "package zero\n",
		"main.go": `package main
import (
	_ "errors"
	_ "example.test/metrics/lib"
)

type Counter struct { value int; spare int }
func (c *Counter) Increment() { c.value++ }
func (c *Counter) Read() int { return c.value }
func (c *Counter) Independent() int { return c.spare }
func F() int { return G() }
func G() int { return H() }
func H() int { return 42 }
func Solo() {}
func R() int { return S() }
func S() int { return R() }
func main() { _, _ = F(), R(); Solo() }
`,
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := project.Load(t.Context(), project.Options{Root: root, Offline: true})
	if err != nil || !loaded.Complete {
		t.Fatalf("fixture load: %v, %+v", err, loaded)
	}
	idx, err := index.Build(t.Context(), loaded)
	if err != nil {
		t.Fatal(err)
	}
	graphs, err := index.BuildGraphs(t.Context(), loaded, idx)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("file declaration evidence", func(t *testing.T) {
		t.Parallel()
		findings, items, err := inventoryForRule(t.Context(), "long-file", loaded, idx, graphs.Packages, graphs.Owners, nil)
		if err != nil || len(findings) != 0 {
			t.Fatalf("file inventory: %v, %+v", err, findings)
		}
		item := structureItem(t, items, "main.go")
		for key, want := range map[string]float64{"funcDeclarations": 7, "methodDeclarations": 3, "typeDeclarations": 1} {
			if got := item.Values[key]; got != want {
				t.Errorf("%s: got %g, want %g", key, got, want)
			}
		}
		if len(item.Evidence) != 4 || item.Evidence[0].Kind != "largest-function" ||
			item.Evidence[0].Target != module+"#func:main" || item.Evidence[3].Kind != "largest-type" ||
			item.Evidence[3].Target != module+"#type:Counter" || item.Evidence[3].Location == nil {
			t.Fatalf("largest declarations don't explain the measurements: %+v", item.Evidence)
		}
	})
	for _, tc := range []struct {
		rule, subject string
		values        map[string]float64
		absent        string
	}{
		{"dependency-hub", module, map[string]float64{"ca": 0, "ce": 1, "externalOutgoing": 1, "instability": 1}, ""},
		{"dependency-hub", module + "/lib", map[string]float64{"ca": 1, "ce": 0, "instability": 0}, ""},
		{"dependency-hub", module + "/zero", map[string]float64{"ca": 0, "ce": 0}, "instability"},
		{"low-cohesion", module, map[string]float64{"owners": 7, "components": 4, "isolatedOwners": 2, "largestComponent": 3, "isolatedRatio": 2.0 / 7.0}, ""},
		{"low-cohesion", module + "/zero", map[string]float64{"components": 0, "owners": 0}, "isolatedRatio"},
		{"god-package", module, map[string]float64{"exportedAPISymbols": 10, "declaredExportedMethods": 3, "fanOut": 2, "components": 4}, ""},
		{"god-type", module + "#type:Counter", map[string]float64{"fields": 2, "declaredMethods": 3, "sharedFields": 1, "methodComponentsBySharedFieldUse": 2}, ""},
		{"fragmented-package", module, map[string]float64{"forwardingFunctions": 4, "maxCondensedForwardDepth": 2, "compiledGoFiles": 1}, ""},
		{"over-abstraction", module + "#func:F", map[string]float64{"condensedForwardDepth": 2, "componentMembers": 1}, ""},
		{"over-abstraction", module + "#func:R", map[string]float64{"condensedForwardDepth": 0, "componentMembers": 2}, ""},
	} {
		t.Run(tc.rule+"/"+tc.subject, func(t *testing.T) {
			t.Parallel()
			findings, items, err := inventoryForRule(t.Context(), tc.rule, loaded, idx, graphs.Packages, graphs.Owners, nil)
			if err != nil || len(findings) != 0 {
				t.Fatalf("structural metric emitted diagnostics: %+v, %v", findings, err)
			}
			item := structureItem(t, items, tc.subject)
			for key, want := range tc.values {
				got, present := item.Values[key]
				if !present || got != want {
					t.Errorf("%s: got %g (%t), want %g, all values: %v", key, got, present, want, item.Values)
				}
			}
			if _, present := item.Values[tc.absent]; present {
				t.Errorf("metric %s should be undefined in %+v", tc.absent, item)
			}
		})
	}
}

func structureItem(t *testing.T, items []analysis.Item, subject string) analysis.Item {
	t.Helper()
	for _, item := range items {
		if item.Subject == subject {
			return item
		}
	}
	t.Fatalf("subject %q not found in %+v", subject, items)
	return analysis.Item{}
}

func inventoryForRule(ctx context.Context, id string, p *project.Project, i *index.Index, packages, owners *graph.Graph, opts jsontext.Value) ([]analysis.Finding, []analysis.Item, error) {
	findings, items, _, err := rules.RunStructure(ctx, rules.Selection{ID: id, Options: opts}, rules.Snapshot{Project: p, Index: i, Graphs: index.Graphs{Packages: packages, Owners: owners}}, config.Config{})
	return findings, items, err
}
