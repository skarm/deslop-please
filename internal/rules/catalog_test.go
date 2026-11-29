package rules_test

import (
	"slices"
	"testing"

	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/rules"
)

func TestRuleDescriptorsExposeModeCategoryAndRequiredInputs(t *testing.T) {
	t.Parallel()
	seen := make(map[string]struct{})
	for _, d := range rules.List() {
		if d.ID == "" || d.Version == "" || d.Summary == "" || len(d.Categories) == 0 {
			t.Fatalf("incomplete descriptor: %+v", d)
		}
		if _, exists := seen[d.ID]; exists || rules.Explain(d.ID) == "" {
			t.Fatalf("duplicate or unexplained rule: %s", d.ID)
		}
		seen[d.ID] = struct{}{}
		if d.Mode == "review-only" && (d.Default || len(d.Requires) != 0) {
			t.Fatalf("review topic has runtime inputs: %+v", d)
		}
		if d.Mode != "review-only" && len(d.Requires) == 0 {
			t.Fatalf("runnable rule has no declared inputs: %+v", d)
		}
	}
	cfg := config.Config{Rules: map[string]config.Rule{"module-cycle": {Options: []byte(`{"profile":"upstream"}`)}}}
	selected, err := rules.Select(cfg, []string{"module-cycle"}, nil)
	if err != nil || len(selected) != 1 || !slices.Equal(selected[0].Requires, []string{"semantic-module-context"}) {
		t.Fatalf("compatibility profile descriptor %v, %v", selected, err)
	}
}

func TestRuleDescriptorSlicesBelongToCaller(t *testing.T) {
	t.Parallel()
	const id = "module-cycle"
	first, ok := rules.Lookup(id)
	if !ok || !slices.Equal(first.Categories, []string{"fact"}) || !slices.Equal(first.Requires, []string{"observed-imports"}) {
		t.Fatalf("unexpected catalog entry for %s: %+v, found %v", id, first, ok)
	}
	first.Categories[0], first.Requires[0] = "caller category", "caller capability"
	second, ok := rules.Lookup(id)
	if !ok || !slices.Equal(second.Categories, []string{"fact"}) || !slices.Equal(second.Requires, []string{"observed-imports"}) {
		t.Fatalf("caller mutated the catalog entry: %+v", second)
	}
}
