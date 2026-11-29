package rules_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
)

func TestEngineKeepsAvailableInventoryOnIncompleteSnapshot(t *testing.T) {
	t.Parallel()
	cfg := config.Config{}
	selected, err := rules.Select(cfg, []string{"package-inventory", "contract"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &project.Project{
		Profile: project.Profile{ID: "test-profile"},
		Packages: []project.Package{
			{ID: "example.test/target", ImportPath: "example.test/target", Target: true},
			{ID: "example.test/context", ImportPath: "example.test/context"},
		},
	}
	for _, jobs := range []int{1, 4} {
		result := analysis.NewReport("test")
		if err := rules.Evaluate(t.Context(), &result, rules.Snapshot{Project: p}, cfg, selected, jobs); err != nil {
			t.Fatal(err)
		}
		if result.Status != analysis.Partial || len(result.Findings) != 0 || len(result.Inventory) != 1 ||
			result.Inventory[0].Subject != "example.test/target" {
			t.Fatalf("jobs=%d: incorrect available evidence: %+v", jobs, result)
		}
		if result.Rules[0].ID != "contract" || result.Rules[0].Status != "skipped-incomplete" ||
			!strings.Contains(result.Rules[0].Reason, "semantic-index") || result.Rules[1].Status != "ran" {
			t.Fatalf("jobs=%d: incorrect rule statuses: %+v", jobs, result.Rules)
		}
	}
}

func TestEngineSkipsMissingOwnerGraph(t *testing.T) {
	t.Parallel()
	cfg := config.Config{}
	selected, err := rules.Select(cfg, []string{"god-package", "dependency-hub"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := graph.NewBuilder("test-profile", graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	packages, err := b.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot := rules.Snapshot{
		Project: &project.Project{Profile: project.Profile{ID: "test-profile"}, Complete: true},
		Index:   &index.Index{Complete: true},
		Graphs:  index.Graphs{Packages: packages},
	}
	result := analysis.NewReport("test")
	if err := rules.Evaluate(t.Context(), &result, snapshot, cfg, selected, 2); err != nil {
		t.Fatal(err)
	}
	if result.Status != analysis.Partial || result.Rules[0].Status != "ran" ||
		result.Rules[1].Status != "skipped-incomplete" || !strings.Contains(result.Rules[1].Reason, "owner-graph") {
		t.Fatalf("incorrect status for missing owner graph: %+v", result.Rules)
	}
}

func TestCatalogRunsEveryExecutableRuleWithDefaultOptions(t *testing.T) {
	t.Parallel()
	const profile = "test-profile"
	builder, err := graph.NewBuilder(profile, graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := builder.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot := rules.Snapshot{
		Project: &project.Project{Profile: project.Profile{ID: profile}, Complete: true},
		Index:   &index.Index{Complete: true},
		Graphs:  index.Graphs{Packages: empty, Owners: empty},
	}
	cfg := config.Config{}
	var ids []string
	for _, d := range rules.List() {
		err := rules.ValidateOptions(d.ID, nil)
		if d.Mode == "review-only" || !d.Available {
			if d.Mode == "review-only" && err == nil {
				t.Fatalf("review topic can be configured as a rule: %s", d.ID)
			}
			continue
		}
		if err != nil {
			t.Fatalf("rule %s rejects empty options: %v", d.ID, err)
		}
		ids = append(ids, d.ID)
	}
	if len(ids) == 0 {
		t.Fatal("catalog has no executable rules")
	}
	selected, err := rules.Select(cfg, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := analysis.NewReport("test")
	if err := rules.Evaluate(t.Context(), &result, snapshot, cfg, selected, 1); err != nil {
		t.Fatal(err)
	}
	if result.Status != analysis.Complete {
		t.Fatalf("incomplete evaluation of registered rules: %+v", result.Rules)
	}
	gotIDs := make([]string, 0, len(result.Rules))
	for _, status := range result.Rules {
		if status.Status != analysis.RuleRan && status.Status != analysis.RuleSkippedNotConfigured {
			t.Errorf("unexpected outcome for %s: %s (%s)", status.ID, status.Status, status.Reason)
		}
		gotIDs = append(gotIDs, status.ID)
	}
	slices.Sort(gotIDs)
	slices.Sort(ids)
	if !slices.Equal(gotIDs, ids) {
		t.Errorf("evaluated rule IDs = %v, want %v", gotIDs, ids)
	}
}
