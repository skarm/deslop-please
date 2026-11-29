package rules_test

import (
	"context"
	"encoding/json/jsontext"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
)

func paddedIndex(i, width int) string {
	digits := strconv.Itoa(i)
	return strings.Repeat("0", max(0, width-len(digits))) + digits
}

func TestRelationshipOptions(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		rule, value string
		valid       bool
	}{
		{"module-cycle", "", true},
		{"module-cycle", `{"profile":"upstream"}`, true},
		{"module-cycle", `{"profile":""}`, false},
		{"module-cycle", `{"profile":"unsupported"}`, false},
		{"module-cycle", `{"minNodes":2}`, false},
		{"layer-cycle", `{}`, true},
		{"layer-cycle", `{"unexpected":true}`, false},
		{"tangle", `{"minNodes":2,"minEdges":1,"minDensity":0}`, true},
		{"tangle", `{"profile":""}`, false},
		{"tangle", `{"minNodes":1}`, false},
		{"tangle", `{"minEdges":0}`, false},
		{"tangle", `{"minDensity":1.1}`, false},
		{"tangle", `{"minDensity":0.1,"minDensity":0.2}`, false},
		{"tangle", `{"profile":"upstream","minNodes":3}`, false},
		{"cross-layer-access", `{"transitive":true,"maxDepth":2}`, true},
		{"cross-layer-access", `{"transitive":false,"maxDepth":2}`, false},
		{"cross-layer-access", `{"transitive":true,"maxDepth":33}`, false},
	} {
		err := rules.ValidateOptions(test.rule, jsontext.Value(test.value))
		if (err == nil) != test.valid {
			t.Errorf("%s options %s validity = %t, want %t", test.rule, test.value, err == nil, test.valid)
		}
	}
}

func TestGoPackageCycleUsesDirectImports(t *testing.T) {
	t.Parallel()
	nodes := []graph.Node{{ID: "p/a"}, {ID: "p/b"}, {ID: "p/c"}, {ID: "p/d", External: true}}
	edges := []graph.Edge{
		directRelationship("p/a", "p/b", "import", "a.go"),
		directRelationship("p/b", "p/a", "import", "b.go"),
		directRelationship("p/c", "p/b", "type-use", "c.go"),
		directRelationship("p/b", "p/c", "import", "b.go"),
		directRelationship("p/a", "p/d", "import", "a.go"),
		directRelationship("p/d", "p/a", "import", "d.go"),
	}
	g := syntheticRelationships(t, nodes, edges)
	findings := evaluateRelationships(t, "module-cycle", g, nil, config.Config{}, "")
	if len(findings) != 1 || findings[0].Category != analysis.Fact || findings[0].Subject != "p/a" ||
		findings[0].Metrics["members"] != 2 || findings[0].Metrics["witnessLength"] != 2 {
		t.Fatalf("package cycle findings = %#v", findings)
	}
	for _, evidence := range findings[0].Evidence {
		if evidence.Subject == "p/c" || evidence.Subject == "p/d" || evidence.Target == "p/c" || evidence.Target == "p/d" {
			t.Errorf("nonimport or external edge polluted the cycle: %+v", evidence)
		}
	}
	requireCycleSteps(t, findings[0], []string{"p/a", "p/b", "p/a"})

	self := syntheticRelationships(t, []graph.Node{{ID: "p/a"}}, []graph.Edge{directRelationship("p/a", "p/a", "import", "a.go")})
	if got := evaluateRelationships(t, "module-cycle", self, nil, config.Config{}, ""); len(got) != 1 || got[0].Metrics["witnessLength"] != 1 {
		t.Fatalf("self import cycle = %+v", got)
	}
}

func TestSiblingProjection(t *testing.T) {
	t.Parallel()
	const m = "example.com/project"
	nodes := []graph.Node{
		{ID: m + "/longname/leaf", Module: m},
		{ID: m + "/longname/a", Module: m},
		{ID: m + "/b/x/source", Module: m},
		{ID: m + "/b/x/y/leaf", Module: m},
		{ID: m + "/other", Module: m + "/other"},
		{ID: m, Module: m},
	}
	edges := []graph.Edge{
		directRelationship(m+"/longname/a", m+"/b/x/y/leaf", "import", "longname/a/a.go"),
		directRelationship(m+"/b/x/source", m+"/longname/leaf", "import", "b/x/source.go"),
		directRelationship(m, m+"/longname/a", "import", "root.go"),
		directRelationship(m+"/other", m+"/b/x/source", "import", "other/root.go"),
		directRelationship(m+"/longname/a", m+"/other", "import", ""),
	}
	packages := syntheticRelationships(t, nodes, edges)
	if got := evaluateRelationships(t, "module-cycle", packages, nil, config.Config{}, ""); len(got) != 0 {
		t.Fatalf("valid package DAG diagnosed as import cycles: %+v", got)
	}
	for i := range edges {
		edges[i].Kind = "symbol-use"
	}
	uses := syntheticRelationships(t, nodes, edges)
	findings := evaluateRelationships(t, "module-cycle", uses, nil, config.Config{}, `{"profile":"upstream"}`)
	if len(findings) != 1 || findings[0].Subject != m+"/b" || findings[0].Identity != "module-subtree" {
		t.Fatalf("sibling projection = %+v", findings)
	}
	evidence := relationshipEvidence(findings[0], "cycle-step")
	want := map[string]string{
		m + "/longname/a": m + "/b/x/y/leaf",
		m + "/b/x/source": m + "/longname/leaf",
	}
	if !maps.Equal(evidence, want) {
		t.Fatalf("projected cycle did not preserve original imports: %v", evidence)
	}
}

func TestTangleThresholdAndCertainty(t *testing.T) {
	t.Parallel()
	nodes := []graph.Node{{ID: "p.A", Package: "p"}, {ID: "p.B", Package: "p"}, {ID: "p.C", Package: "p"}}
	edges := []graph.Edge{
		directRelationship("p.A", "p.B", "call", "a.go"),
		directRelationship("p.B", "p.C", "call", "b.go"),
		directRelationship("p.C", "p.A", "read", "c.go"),
		directRelationship("p.A", "p.B", "type-use", "a.go"),
		directRelationship("p.A", "p.A", "call", "a.go"),
		directRelationship("p.B", "p.A", "call", "b.go"),
	}
	edges[5].Certainty = graph.Inferred
	g := syntheticRelationships(t, nodes, edges)
	if got := evaluateRelationships(t, "tangle", nil, g, config.Config{}, ""); len(got) != 0 {
		t.Fatalf("inferred/duplicate/self edges crossed default threshold: %+v", got)
	}
	inferred := edges[5]
	edges[5].Certainty = graph.Direct
	g = syntheticRelationships(t, nodes, edges)
	findings := evaluateRelationships(t, "tangle", nil, g, config.Config{}, `{"minNodes":3,"minEdges":4,"minDensity":0.6666666666666666}`)
	if len(findings) != 1 || findings[0].Category != analysis.Candidate || findings[0].Metrics["density"] != 4.0/6 ||
		findings[0].Metrics["reciprocity"] != 0.5 || findings[0].Hypothesis == "" {
		t.Fatalf("threshold finding = %+v", findings)
	}
	requireCycleSteps(t, findings[0], []string{"p.A", "p.B", "p.A"})

	slices.Reverse(edges)
	reordered := evaluateRelationships(t, "tangle", nil, syntheticRelationships(t, nodes, edges), config.Config{}, "")
	if got, want := fingerprintOf(t, reordered[0]), fingerprintOf(t, findings[0]); got != want {
		t.Fatalf("relationship permutation changed fingerprint: %q != %q", got, want)
	}
	pair := syntheticRelationships(t, nodes[:2], []graph.Edge{edges[5], inferred})
	if got := evaluateRelationships(t, "tangle", nil, pair, config.Config{}, `{"minNodes":2}`); len(got) != 0 {
		t.Fatalf("unknown return path produced pair tangle: %+v", got)
	}
	pair = syntheticRelationships(t, nodes[:2], []graph.Edge{edges[5], edges[0]})
	if got := evaluateRelationships(t, "tangle", nil, pair, config.Config{}, `{"minNodes":2}`); len(got) != 1 {
		t.Fatalf("opt-in mutual pair findings = %+v", got)
	}
}

func TestTangleUpstreamThreshold(t *testing.T) {
	t.Parallel()
	for _, count := range []int{7, 8} {
		nodes := make([]graph.Node, count)
		edges := make([]graph.Edge, count)
		for i := range nodes {
			from, to := "p.F"+strconv.Itoa(i), "p.F"+strconv.Itoa((i+1)%count)
			nodes[i] = graph.Node{ID: from, Package: "p"}
			edges[i] = directRelationship(from, to, "call", "p.go")
		}
		g := syntheticRelationships(t, nodes, edges)
		got := evaluateRelationships(t, "tangle", nil, g, config.Config{}, `{"profile":"upstream"}`)
		if (len(got) == 1) != (count == 8) {
			t.Fatalf("ring of size %d produced %+v", count, got)
		}
	}
	nodes := []graph.Node{{ID: "p.F", Package: "p"}, {ID: "q.G", Package: "q"}}
	g := syntheticRelationships(t, nodes, []graph.Edge{
		directRelationship("p.F", "q.G", "call", "p.go"),
		directRelationship("q.G", "p.F", "call", "q.go"),
	})
	if got := evaluateRelationships(t, "tangle", nil, g, config.Config{}, `{"profile":"upstream"}`); len(got) != 1 ||
		got[0].Metrics["ownerPackages"] != 2 {
		t.Fatalf("sibling owner homes = %+v", got)
	}
}

func TestCycleEvidenceBounds(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name         string
		size         int
		width        int
		maxSteps     int
		wantComplete bool
	}{
		{name: "long witness", size: 20, width: 1, maxSteps: rules.MaxRelationshipEvidence, wantComplete: true},
		{name: "many relationships", size: 50, width: 49, maxSteps: 2, wantComplete: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			nodes := make([]graph.Node, test.size)
			for i := range nodes {
				nodes[i] = graph.Node{ID: "p.F" + paddedIndex(i, 2), Package: "p"}
			}
			var edges []graph.Edge
			for i, from := range nodes {
				for offset := 1; offset <= test.width; offset++ {
					to := nodes[(i+offset)%len(nodes)]
					edges = append(edges, directRelationship(from.ID, to.ID, "call", "p.go"))
				}
			}
			g := syntheticRelationships(t, nodes, edges)
			findings := evaluateRelationships(t, "tangle", nil, g, config.Config{}, `{"profile":"upstream"}`)
			if len(findings) != 1 {
				t.Fatalf("found %d components with witnesses", len(findings))
			}
			finding := findings[0]
			var members, steps, relationships, limit int
			for _, evidence := range finding.Evidence {
				switch evidence.Kind {
				case "cycle-member":
					members++
				case "cycle-step":
					steps++
				case "cycle-relationship":
					relationships++
				case "cycle-witness-limit":
					limit++
				}
			}
			if members != rules.MaxRelationshipEvidence || relationships != rules.MaxRelationshipEvidence || steps != test.maxSteps ||
				(limit > 0) != (float64(steps) < finding.Metrics["witnessLength"]) {
				t.Fatalf("wrong evidence bounds: members %d, relationships %d, steps %d, truncation notice %d", members, relationships, steps, limit)
			}
			if len(finding.Comparison.Keys) != min(test.size+len(edges), rules.MaxComparisonKeys) ||
				finding.Comparison.Complete != test.wantComplete || finding.Metrics["edges"] != float64(len(edges)) {
				t.Fatalf("incorrect relationship totals or baseline completeness: %+v", finding)
			}
		})
	}
}

func evaluateRelationships(t *testing.T, id string, packages, owners *graph.Graph, cfg config.Config, data string) []analysis.Finding {
	t.Helper()
	groups, err := rules.BuildGroups(t.Context(), packages, cfg)
	if err != nil {
		t.Fatal(err)
	}
	findings, items, skipped, err := rules.GraphRules(t.Context(), id, packages, owners, groups, cfg, jsontext.Value(data))
	if err != nil || skipped || len(items) != 0 {
		t.Fatalf("%s findings = %+v, items = %+v, skipped %t, error %v", id, findings, items, skipped, err)
	}
	return findings
}

func syntheticRelationships(t testing.TB, nodes []graph.Node, edges []graph.Edge) *graph.Graph {
	t.Helper()
	builder, err := graph.NewBuilder("tested-profile", graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes {
		if err := builder.AddNode(node); err != nil {
			t.Fatal(err)
		}
	}
	for _, edge := range edges {
		if err := builder.MergeEdge(edge); err != nil {
			t.Fatal(err)
		}
	}
	g, err := builder.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func directRelationship(from, to, kind, file string) graph.Edge {
	edge := graph.Edge{From: from, To: to, Kind: kind, Certainty: graph.Direct, Count: 1}
	if file != "" {
		edge.Sites = []graph.Site{{Path: file, Line: 1, Column: 2}}
	}
	return edge
}

func requireCycleSteps(t *testing.T, finding analysis.Finding, path []string) {
	t.Helper()
	steps := 0
	for _, evidence := range finding.Evidence {
		if evidence.Kind != "cycle-step" {
			continue
		}
		if steps+1 >= len(path) || evidence.Subject != path[steps] || evidence.Target != path[steps+1] || evidence.Location == nil {
			t.Fatalf("invalid witness step %d (%+v) for %v", steps+1, evidence, path)
		}
		steps++
	}
	if steps != len(path)-1 {
		t.Fatalf("witness has %d steps, want %d", steps, len(path)-1)
	}
}

func relationshipEvidence(finding analysis.Finding, kind string) map[string]string {
	result := make(map[string]string)
	for _, evidence := range finding.Evidence {
		if evidence.Kind == kind && strings.TrimSpace(evidence.Subject) != "" {
			result[evidence.Subject] = evidence.Target
		}
	}
	return result
}

func fingerprintOf(t *testing.T, finding analysis.Finding) string {
	t.Helper()
	report := analysis.NewReport("test")
	finding.RuleID, finding.RuleVersion, finding.Severity = "tangle", "1", analysis.Info
	report.Findings = append(report.Findings, finding)
	if err := report.Normalize(); err != nil {
		t.Fatal(err)
	}
	return report.Findings[0].Fingerprint
}
