package rules_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
)

func TestGroupProjectionAndLayerCycle(t *testing.T) {
	t.Parallel()
	cfg := relationshipConfig(t,
		config.Group{ID: "domain", Packages: []string{"example.com/project/domain/**"}},
		config.Group{ID: "storage", Packages: []string{"example.com/project/storage/**"}},
		config.Group{ID: "unused", Packages: []string{"example.com/project/unused/**"}},
	)
	cfg.Boundaries = []config.Boundary{{From: "domain", Deny: []string{"storage"}}}
	const root = "example.com/project/"
	domainUse, domainModel := root+"domain/use", root+"domain/model"
	storageUse, storageSQL := root+"storage/use", root+"storage/sql"
	unmatched, external := root+"domainized", "database/sql"
	nodes := []graph.Node{
		{ID: domainUse},
		{ID: domainModel},
		{ID: storageUse},
		{ID: storageSQL},
		{ID: unmatched},
		{ID: external, External: true},
	}
	edges := make([]graph.Edge, 0, 6)
	edges = append(edges,
		directRelationship(domainUse, storageSQL, "import", "domain/use/use.go"),
		directRelationship(storageUse, domainModel, "import", "storage/use/use.go"),
		directRelationship(domainUse, domainModel, "import", "domain/use/use.go"),
		directRelationship(domainUse, external, "import", "domain/use/use.go"),
		directRelationship(unmatched, storageSQL, "import", "domainized/use.go"),
	)
	packages := syntheticRelationships(t, nodes, edges)
	grouping, err := rules.BuildGroups(t.Context(), packages, cfg)
	if err != nil {
		t.Fatal(err)
	}
	groups := grouping.Graph()
	if len(groups.Nodes()) != 3 || len(groups.Edges()) != 2 || len(groups.Outgoing("unused")) != 0 {
		t.Fatalf("unexpected group topology: %v, %+v", groups.Nodes(), groups.Edges())
	}
	facts, _, skipped, err := rules.GraphRules(t.Context(), "layer-cycle", packages, nil, grouping, cfg, nil)
	if skipped || err != nil {
		t.Fatalf("layer cycle using prepared groups: skipped %t, error %v", skipped, err)
	}
	if len(facts) != 1 || facts[0].Subject != "domain" || facts[0].Category != analysis.Fact ||
		facts[0].Metrics["packageRelationships"] != 2 {
		t.Fatalf("layer cycle findings = %+v", facts)
	}
	if got := relationshipEvidence(facts[0], "cycle-step"); !maps.Equal(got, map[string]string{domainUse: storageSQL, storageUse: domainModel}) {
		t.Fatalf("group cycle witness lost contributing imports: %+v", got)
	}
	violations, _, skipped, err := rules.GraphRules(t.Context(), "cross-layer-access", packages, nil, grouping, cfg, nil)
	if err != nil || skipped || len(violations) != 1 || violations[0].Subject != domainUse ||
		!maps.Equal(relationshipEvidence(violations[0], "policy-import"), map[string]string{domainUse: storageSQL}) {
		t.Fatalf("boundary using prepared groups: findings %+v, skipped %t, error %v", violations, skipped, err)
	}
	var projected []string
	for _, evidence := range facts[0].Evidence {
		if evidence.Kind == "cycle-step" {
			projected = append(projected, evidence.PathFrom+" → "+evidence.PathTo)
		}
	}
	if !slices.Equal(projected, []string{"domain → storage", "storage → domain"}) {
		t.Fatalf("group cycle witness lost projected path: %v", projected)
	}
	if got := evaluateRelationships(t, "module-cycle", packages, nil, config.Config{}, ""); len(got) != 0 {
		t.Fatalf("valid package DAG got cycle findings: %+v", got)
	}

	edges = append(edges, directRelationship(domainUse, storageUse, "import", "domain/use/second.go"))
	updated := syntheticRelationships(t, nodes, edges)
	if _, _, _, err := rules.GraphRules(t.Context(), "layer-cycle", updated, nil, grouping, cfg, nil); err == nil {
		t.Fatal("accepted grouping built from a different package graph")
	}
	newFacts := evaluateRelationships(t, "layer-cycle", updated, nil, cfg, "")
	current := newFacts[0]
	if current.Subject != facts[0].Subject || current.Identity != facts[0].Identity ||
		len(current.Comparison.Keys) != len(facts[0].Comparison.Keys)+1 || current.Metrics["packageRelationships"] != 3 {
		t.Fatalf("addition bypassed comparable evidence: previous %+v, current %+v", facts[0], current)
	}
	for _, previous := range facts[0].Comparison.Keys {
		if !slices.Contains(current.Comparison.Keys, previous) {
			t.Errorf("a known package dependency disappeared: %q", previous)
		}
	}
}

func TestGroupingPolicies(t *testing.T) {
	t.Parallel()
	group := config.Group{ID: "domain", Packages: []string{"p/domain/**", "p/domain/*"}}
	cfg := relationshipConfig(t, group)
	g := syntheticRelationships(t, []graph.Node{{ID: "p/domain"}, {ID: "p/domain/model"}, {ID: "p/domainized"}, {ID: "io", External: true}}, nil)
	groups, err := rules.BuildGroups(t.Context(), g, cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"p/domain": "domain", "p/domain/model": "domain"}
	if !maps.Equal(rules.GroupMembership(groups), want) {
		t.Fatalf("matched = %+v, want %+v", rules.GroupMembership(groups), want)
	}

	cfg.Unmatched = "warn"
	findings := evaluateRelationships(t, "cross-layer-access", g, nil, cfg, "")
	if len(findings) != 1 || findings[0].Subject != "p/domainized" || findings[0].Severity != analysis.Warning {
		t.Fatalf("unmatched warnings = %+v", findings)
	}
	cfg.Unmatched = "error"
	if _, err := rules.BuildGroups(t.Context(), g, cfg); err == nil || !strings.Contains(err.Error(), "p/domainized") {
		t.Fatalf("unmatched policy error = %v", err)
	}
	cfg = relationshipConfig(t, group, config.Group{ID: "other", Packages: []string{"p/domain/model"}})
	if _, err := rules.BuildGroups(t.Context(), g, cfg); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("group overlap error = %v", err)
	}
	for _, id := range []string{"layer-cycle", "cross-layer-access"} {
		_, _, skipped, err := rules.GraphRules(t.Context(), id, g, nil, nil, config.Config{}, nil)
		if err != nil || !skipped {
			t.Errorf("%s without configured groups: skipped=%t, error=%v", id, skipped, err)
		}
	}
}

func TestBoundaryDenyPrecedenceAndTransitiveWitness(t *testing.T) {
	t.Parallel()
	cfg := relationshipConfig(t,
		config.Group{ID: "delivery", Packages: []string{"p/http/**"}},
		config.Group{ID: "core", Packages: []string{"p/core/**"}},
		config.Group{ID: "database", Packages: []string{"p/db/**"}},
		config.Group{ID: "metrics", Packages: []string{"p/metrics/**"}},
	)
	cfg.Boundaries = []config.Boundary{{
		From:  "delivery",
		Allow: []string{"core", "metrics"},
		Deny:  []string{"metrics"},
	}}
	if err := cfg.Validate(rules.ValidateOptions); err != nil {
		t.Fatal(err)
	}
	nodes := []graph.Node{
		{ID: "p/http"},
		{ID: "p/http/route"},
		{ID: "p/core"},
		{ID: "p/core/a"},
		{ID: "p/core/b"},
		{ID: "p/db"},
		{ID: "p/db/secondary"},
		{ID: "p/metrics"},
		{ID: "io", External: true},
	}
	edges := []graph.Edge{
		directRelationship("p/http", "p/core/b", "import", "http/main.go"),
		directRelationship("p/http", "p/core/a", "import", "http/main.go"),
		directRelationship("p/http", "p/http/route", "import", "http/main.go"),
		directRelationship("p/http", "io", "import", "http/main.go"),
		directRelationship("p/http", "p/metrics", "import", "http/metrics.go"),
		directRelationship("p/core/a", "p/db", "import", "core/a/use.go"),
		directRelationship("p/core/b", "p/db", "import", "core/b/use.go"),
		directRelationship("p/db", "p/db/secondary", "import", "db/sql.go"),
	}
	packages := syntheticRelationships(t, nodes, edges)
	direct := evaluateRelationships(t, "cross-layer-access", packages, nil, cfg, "")
	if len(direct) != 1 || direct[0].Identity != "target-group:metrics" || direct[0].Location.Path != "http/metrics.go" {
		t.Fatalf("direct deny precedence or exclusions failed: %+v", direct)
	}
	transitive := evaluateRelationships(t, "cross-layer-access", packages, nil, cfg, `{"transitive":true,"maxDepth":2}`)
	if len(transitive) != 2 || transitive[1].Identity != "target-group:database" || transitive[1].Metrics["prohibitedPackages"] != 1 {
		t.Fatalf("depth-bounded crossing = %+v", transitive)
	}
	witness := transitive[1].Evidence
	if len(witness) != 2 || witness[0].Target != "p/core/a" || witness[1].Subject != "p/core/a" ||
		witness[1].Target != "p/db" || witness[1].Location.Path != "core/a/use.go" {
		t.Fatalf("shortest tie path = %+v", witness)
	}
	transitive = evaluateRelationships(t, "cross-layer-access", packages, nil, cfg, `{"transitive":true,"maxDepth":3}`)
	if len(transitive) != 2 || transitive[1].Metrics["prohibitedPackages"] != 2 || len(transitive[1].Comparison.Keys) != 2 {
		t.Fatalf("deeper reachable package was omitted: %+v", transitive)
	}
}

func TestBoundaryPolicyTruthTable(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		allow  []string
		deny   []string
		target string
		want   bool
	}{
		{name: "same group", allow: []string{}, target: "from"},
		{name: "unmatched dependency", allow: []string{}, target: ""},
		{name: "deny listed", deny: []string{"second"}, target: "second", want: true},
		{name: "deny only defaults to allow", deny: []string{"secondary"}, target: "second"},
		{name: "explicit empty allow defaults to deny", allow: []string{}, target: "second", want: true},
		{name: "allow listed", allow: []string{"second"}, target: "second"},
		{name: "deny wins", allow: []string{"second"}, deny: []string{"second"}, target: "second", want: true},
	} {
		boundary := config.Boundary{From: "from", Allow: test.allow, Deny: test.deny}
		if got := rules.DeniedGroup(boundary, test.target); got != test.want {
			t.Errorf("%s: deniedGroup = %t, want %t", test.name, got, test.want)
		}
	}
}

func TestCrossLayerEvidenceBudget(t *testing.T) {
	t.Parallel()
	const sourceCount = 325
	nodes := make([]graph.Node, 0, 2*sourceCount+1)
	edges := make([]graph.Edge, 0, 2*sourceCount)
	hub := "p/hub"
	nodes = append(nodes, graph.Node{ID: hub})
	for i := range sourceCount {
		suffix := paddedIndex(i, 3)
		from, to := "p/delivery/p"+suffix, "p/data/p"+suffix
		nodes = append(nodes, graph.Node{ID: from}, graph.Node{ID: to})
		edges = append(edges, directRelationship(from, hub, "import", ""), directRelationship(hub, to, "import", ""))
	}
	cfg := relationshipConfig(t,
		config.Group{ID: "delivery", Packages: []string{"p/delivery/**"}},
		config.Group{ID: "data", Packages: []string{"p/data/**"}},
	)
	cfg.Boundaries = []config.Boundary{{From: "delivery", Deny: []string{"data"}}}
	packages := syntheticRelationships(t, nodes, edges)
	groups, err := rules.BuildGroups(t.Context(), packages, cfg)
	if err != nil {
		t.Fatal(err)
	}
	maxDepth := 2
	findings, err := rules.CheckBoundaries(t.Context(), groups, cfg, rules.BoundaryOptions{Transitive: true, MaxDepth: &maxDepth})
	if err == nil || !strings.Contains(err.Error(), "graph size limit") || len(findings) == 0 || len(findings) >= sourceCount {
		t.Fatalf("bounded traversal produced %d findings, error %v", len(findings), err)
	}
	for _, finding := range findings {
		if finding.Comparison.Complete {
			t.Fatalf("budget-limited finding appeared comparable: %+v", finding)
		}
	}
}

func relationshipConfig(t testing.TB, groups ...config.Group) config.Config {
	t.Helper()
	cfg := config.Config{SchemaVersion: 1, Groups: groups}
	if err := cfg.Validate(rules.ValidateOptions); err != nil {
		t.Fatal(err)
	}
	return cfg
}
