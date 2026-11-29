package rules_test

import (
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
)

const diagnosticTestModuleCycle = "module-cycle"

func TestDiagnosticScopeTracksEffectivePolicy(t *testing.T) {
	t.Parallel()
	p := &project.Project{Profile: project.Profile{ID: "same-project-profile"}}
	evaluate := func(cfg config.Config, only ...string) analysis.Coverage {
		t.Helper()
		selected, err := rules.Select(cfg, only, nil)
		if err != nil {
			t.Fatal(err)
		}
		var coverage analysis.Coverage
		if err := rules.SetDiagnosticScope(&coverage, p, cfg, selected); err != nil {
			t.Fatal(err)
		}
		return coverage
	}
	legacy := evaluate(config.Config{}, "layer-cycle")
	projectScope := analysis.Fingerprint("same-project-profile", `{"Groups":null,"Unmatched":"","Boundaries":null}`, "0")
	if expected := analysis.Fingerprint(projectScope, "layer-cycle", "1", "{}"); legacy.LegacyScope != expected {
		t.Fatalf("legacy scope = %q, want %q", legacy.LegacyScope, expected)
	}
	withInventory := evaluate(config.Config{}, "layer-cycle", "contract")
	if withInventory.Fingerprint != legacy.Fingerprint || withInventory.LegacyScope == legacy.LegacyScope {
		t.Fatalf("diagnostic and legacy scopes not separated: %v, %v", legacy, withInventory)
	}
	const fieldRule = "field-leak"
	field := evaluate(config.Config{}, fieldRule)
	previousFieldScope := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", fieldRule, "1", "{}")
	embeddedFieldScope := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", fieldRule, "1", "{}", "embedded-field-ids-v2")
	previousReferences := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", fieldRule, "1", "{}", "semantic-references-v3")
	previousNestedReferences := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", fieldRule, "2", "{}", "semantic-references-v5")
	previousAccessReferences := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", fieldRule, "2", "{}", "semantic-references-v6")
	if field.Fingerprint == previousFieldScope || field.Fingerprint == embeddedFieldScope || field.Fingerprint == previousReferences ||
		field.Fingerprint == previousNestedReferences || field.Fingerprint == previousAccessReferences || field.LegacyScope != "" {
		t.Fatalf("old semantic references remained comparable: %+v", field)
	}
	goCycle := evaluate(config.Config{}, diagnosticTestModuleCycle)
	if expected := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", diagnosticTestModuleCycle, "1", "{}"); goCycle.Fingerprint != expected {
		t.Fatalf("Go import cycle scope changed: %v", goCycle)
	}
	const upstreamOptions = `{"profile":"upstream"}`
	upstreamCycle := evaluate(config.Config{Rules: map[string]config.Rule{
		diagnosticTestModuleCycle: {Options: []byte(upstreamOptions)},
	}}, diagnosticTestModuleCycle)
	previousUpstreamScope := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", diagnosticTestModuleCycle, "2", upstreamOptions)
	previousUpstreamReferences := analysis.Fingerprint("diagnostic-scope-v2", projectScope, "diagnostic-rules", diagnosticTestModuleCycle, "2", upstreamOptions, "semantic-references-v3")
	if upstreamCycle.Fingerprint == previousUpstreamScope || upstreamCycle.Fingerprint == previousUpstreamReferences || upstreamCycle.LegacyScope != "" {
		t.Fatalf("upstream cycles still compare legacy reference data: %v", upstreamCycle)
	}

	policy := config.Config{Boundaries: []config.Boundary{{From: "ui", Deny: []string{"storage"}}}}
	denyOnly := evaluate(policy, "cross-layer-access")
	policy.Boundaries[0].Allow = []string{}
	allowNone := evaluate(policy, "cross-layer-access")
	if denyOnly.Fingerprint == allowNone.Fingerprint || denyOnly.LegacyScope != "" || allowNone.LegacyScope != "" {
		t.Fatalf("ambiguous policy scopes compared: %v, %v", denyOnly, allowNone)
	}

	a := evaluate(config.Config{}, "temporal-decomposition")
	b := evaluate(config.Config{Rules: map[string]config.Rule{
		"decision-leakage": {Options: []byte(`{"decisions":[]}`)},
	}}, "temporal-decomposition")
	if a.Fingerprint == b.Fingerprint || a.LegacyScope != "" || b.LegacyScope != "" {
		t.Fatalf("shared decision policy missing from scope: %v, %v", a, b)
	}
}

func TestDiagnosticScopePreservesHistoricalBoundaryHashes(t *testing.T) {
	t.Parallel()

	cfg := config.Config{
		Groups: []config.Group{
			{ID: "ui", Packages: []string{"example.test/ui"}},
			{ID: "storage", Packages: []string{"example.test/storage"}},
		},
		Boundaries: []config.Boundary{
			{From: "ui", Allow: []string{}},
			{From: "storage", Allow: []string{"ui"}},
		},
	}
	const ruleID = "cross-layer-access"
	selected, err := rules.Select(cfg, []string{ruleID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &project.Project{Profile: project.Profile{ID: "profile"}}
	var coverage analysis.Coverage
	if err := rules.SetDiagnosticScope(&coverage, p, cfg, selected); err != nil {
		t.Fatal(err)
	}

	const historicalPolicy = `{"Groups":[{"id":"ui","packages":["example.test/ui"]},{"id":"storage","packages":["example.test/storage"]}],"Unmatched":"","Boundaries":[{"from":"ui"},{"from":"storage","allow":["ui"]}]}`
	scope := analysis.Fingerprint("profile", historicalPolicy, "0")
	wantCurrent := analysis.Fingerprint("diagnostic-scope-v2", scope, "ui", "true", "diagnostic-rules", ruleID, "1", "{}")
	wantLegacy := analysis.Fingerprint(scope, ruleID, "1", "{}")
	if coverage.Fingerprint != wantCurrent || coverage.LegacyScope != wantLegacy {
		t.Fatalf("scope hashes = %q, %q, want %q, %q", coverage.Fingerprint, coverage.LegacyScope, wantCurrent, wantLegacy)
	}
	if cfg.Boundaries[0].Allow == nil {
		t.Fatal("scope hashing removed the explicit empty allow list")
	}
}

func TestDiagnosticScopeUsesCanonicalPatternsAndTargetModules(t *testing.T) {
	t.Parallel()
	cfg := config.Config{}
	p := &project.Project{
		Profile:  project.Profile{ID: "profile"},
		Patterns: []string{"./b", "./a", "./b"},
		Packages: []project.Package{
			{ModulePath: "example.test/b", Target: true},
			{ModulePath: "example.test/a", Target: true},
			{ModulePath: "example.test/dependency"},
		},
	}
	fingerprint := func() string {
		t.Helper()
		var coverage analysis.Coverage
		if err := rules.SetDiagnosticScope(&coverage, p, cfg, nil); err != nil {
			t.Fatal(err)
		}
		return coverage.Fingerprint
	}
	before := fingerprint()
	p.Patterns = []string{"./a", "./b"}
	p.Packages = []project.Package{
		{ModulePath: "example.test/a", Target: true},
		{ModulePath: "example.test/b", Target: true},
		{ModulePath: "example.test/b", Target: true},
	}
	if after := fingerprint(); after != before {
		t.Fatalf("equivalent analysis scopes differ: %s and %s", before, after)
	}
	p.Packages[0].ModulePath = "example.test/other"
	if after := fingerprint(); after == before {
		t.Fatalf("a changed target module retained scope %s", after)
	}
}
