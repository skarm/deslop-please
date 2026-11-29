package graph_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/skarm/deslop-please/internal/graph"
)

func TestBuilder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	b := makeBuilder(t, graph.Limits{SitesPerEdge: 2}, graph.Node{ID: "b", External: true}, graph.Node{ID: "a"}, graph.Node{ID: "c"})
	observations := []struct {
		key  graph.EdgeKey
		site graph.Site
	}{
		{testKey("a", "b"), graph.Site{Path: "b.go", Line: 1, Column: 1}},
		{testKey("a", "b"), graph.Site{Path: "a.go", Line: 5, Column: 2}},
		{testKey("a", "b"), graph.Site{Path: "a.go", Line: 5, Column: 2}},
		{testKey("a", "b"), graph.Site{Path: "a.go", Line: 5, Column: 1}},
		{testKey("a", "b"), graph.Site{Path: "a.go", Line: 1, Column: 1}},
		{graph.EdgeKey{From: "a", To: "b", Kind: "call", Certainty: graph.Inferred}, graph.Site{}},
		{graph.EdgeKey{From: "b", To: "b", Kind: "use", Certainty: graph.Direct}, graph.Site{}},
		{testKey("c", "b"), graph.Site{}},
	}
	for _, observation := range observations {
		addEdge(t, b, observation.key, observation.site)
	}
	g := buildGraph(t, ctx, b)
	wantNodes := []graph.Node{{ID: "a"}, {ID: "b", External: true}, {ID: "c"}}
	if g.Profile() != "go-test" || !slices.Equal(g.Nodes(), wantNodes) {
		t.Fatalf("profile %q, nodes %v", g.Profile(), g.Nodes())
	}
	edges := g.Edges()
	wantFirst := graph.Edge{
		EdgeKey:        testKey("a", "b"),
		Count:          5,
		Sites:          []graph.Site{{Path: "a.go", Line: 1, Column: 1}, {Path: "a.go", Line: 5, Column: 1}},
		SitesTruncated: true,
	}
	if len(edges) != 4 || !reflect.DeepEqual(edges[0], wantFirst) {
		t.Fatalf("edges = %+v, want four edges starting with %+v", edges, wantFirst)
	}
	if !reflect.DeepEqual(g.Outgoing("a"), edges[:2]) || !reflect.DeepEqual(g.Incoming("b"), edges) {
		t.Fatal("incident typed relationships are missing or out of order")
	}
	if !slices.Equal(g.Successors("a"), []string{"b"}) || !slices.Equal(g.Predecessors("b"), []string{"a", "b", "c"}) {
		t.Fatal("immediate neighbors are missing, duplicated or out of order")
	}

	reverse := makeBuilder(t, graph.Limits{SitesPerEdge: 2}, wantNodes[2], wantNodes[1], wantNodes[0])
	for _, observation := range slices.Backward(observations) {
		addEdge(t, reverse, observation.key, observation.site)
	}
	canonical := graphJSON(t, buildGraph(t, ctx, reverse))
	if canonical != graphJSON(t, g) {
		t.Fatal("permuting observations changed JSON")
	}

	edges[0].Sites[0].Path = "modified"
	g.Incoming("b")[0].Sites[0].Path = "modified"
	g.Outgoing("a")[0].Sites[0].Path = "modified"
	g.Nodes()[0].ID = "modified"
	addEdge(t, b, testKey("a", "b"), graph.Site{Path: "0.go", Line: 1, Column: 1})
	if got := graphJSON(t, g); got != canonical {
		t.Fatalf("published snapshot changed: %s", got)
	}

	degrees, ok := g.Degrees("b")
	wantDegrees := graph.Degrees{In: 3, Out: 1, InternalIn: 2, ExternalIn: 1, ExternalOut: 1}
	if !ok || degrees != wantDegrees {
		t.Fatalf("degrees = %+v, %t, want %+v", degrees, ok, wantDegrees)
	}
	_, ok = g.Degrees("unknown")
	if ok || g.Successors("unknown") != nil || g.Incoming("unknown") != nil {
		t.Fatal("unknown IDs have materialized graph rows")
	}
}

func TestBuilderValidation(t *testing.T) {
	t.Parallel()
	if _, err := graph.NewBuilder("", graph.Limits{}); err == nil {
		t.Fatal("accepted empty profile")
	}
	if _, err := graph.NewBuilder("p", graph.Limits{SitesPerEdge: -1}); err == nil {
		t.Fatal("accepted a negative evidence limit")
	}
	b := makeBuilder(t, graph.Limits{Nodes: 2, Edges: 1}, graph.Node{ID: "a"}, graph.Node{ID: "b"})
	if err := b.AddNode(graph.Node{}); err == nil {
		t.Fatal("accepted empty node ID")
	}
	if err := b.AddNode(graph.Node{ID: "a", External: true}); err == nil {
		t.Fatal("accepted conflicting ownership")
	}
	if err := b.AddNode(graph.Node{ID: "a"}); err != nil {
		t.Fatalf("repeated node consumed topology budget: %v", err)
	}
	if err := b.AddNode(graph.Node{ID: "c"}); !errors.Is(err, graph.ErrLimit) {
		t.Fatalf("node limit error = %v", err)
	}
	for _, key := range []graph.EdgeKey{
		{From: "a", To: "b", Certainty: graph.Direct},
		{From: "a", To: "b", Kind: "call", Certainty: "not-a-certainty"},
		testKey("c", "b"),
		testKey("a", "c"),
	} {
		if err := b.AddEdge(key, graph.Site{}); err == nil {
			t.Fatalf("accepted invalid edge %+v", key)
		}
	}
	if err := b.AddEdge(testKey("a", "b"), graph.Site{Path: "src.go", Line: 1}); err == nil {
		t.Fatal("accepted incomplete site")
	}
	addEdge(t, b, testKey("a", "b"), graph.Site{Path: "src.go", Line: 1, Column: 1})
	addEdge(t, b, testKey("a", "b"), graph.Site{Path: "src.go", Line: 1, Column: 1})
	if err := b.AddEdge(testKey("b", "a"), graph.Site{}); !errors.Is(err, graph.ErrLimit) {
		t.Fatalf("edge limit error = %v", err)
	}
	if got := buildGraph(t, t.Context(), b).Edges(); len(got) != 1 || got[0].Count != 2 || got[0].SitesTruncated {
		t.Fatalf("repeated observations should keep count and one site: %+v", got)
	}
}

func TestConcurrentGraphReaders(t *testing.T) {
	t.Parallel()
	builder := makeBuilder(t, graph.Limits{}, graph.Node{ID: "a"}, graph.Node{ID: "b"})
	addEdge(t, builder, testKey("a", "b"), graph.Site{Path: "source.go", Line: 1, Column: 1})
	addEdge(t, builder, testKey("b", "a"), graph.Site{Path: "source.go", Line: 2, Column: 1})
	g := buildGraph(t, t.Context(), builder)
	for i := range 8 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			edges := g.Edges()
			if got := edges[0].Sites[0].Path; got != "source.go" {
				t.Fatalf("source path changed to %q", got)
			}
			edges[0].Sites[0].Path = "changed"
			components, err := g.StronglyConnected(t.Context())
			if err != nil || !reflect.DeepEqual(components, [][]string{{"a", "b"}}) {
				t.Fatalf("components = %v, error %v", components, err)
			}
		})
	}
}

func TestMergeEdge(t *testing.T) {
	t.Parallel()
	b := makeBuilder(t, graph.Limits{SitesPerEdge: 2}, graph.Node{ID: "left"}, graph.Node{ID: "right"})
	key := testKey("left", "right")
	first := graph.Edge{
		EdgeKey: key, Count: 3, SitesTruncated: true,
		Sites: []graph.Site{{Origin: "p/a", Target: "p/b"}},
	}
	second := graph.Edge{
		EdgeKey: key, Count: 2,
		Sites: []graph.Site{{Path: "source.go", Line: 4, Column: 1, Origin: "p/c", Target: "p/d"}},
	}
	for _, summary := range []graph.Edge{first, second} {
		if err := b.MergeEdge(summary); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.MergeEdge(graph.Edge{EdgeKey: key, Count: 1, Sites: []graph.Site{{Origin: "p/a"}}}); err == nil {
		t.Fatal("accepted a projected site without its original target")
	}
	if err := b.MergeEdge(graph.Edge{EdgeKey: key, Count: math.MaxInt}); !errors.Is(err, graph.ErrLimit) {
		t.Fatalf("observation overflow returned %v", err)
	}
	edges := buildGraph(t, t.Context(), b).Edges()
	want := graph.Edge{EdgeKey: key, Count: 5, SitesTruncated: true, Sites: []graph.Site{second.Sites[0], first.Sites[0]}}
	if len(edges) != 1 || !reflect.DeepEqual(edges[0], want) {
		t.Fatalf("merged observations = %+v, want %+v", edges, want)
	}
}

func makeBuilder(t testing.TB, limits graph.Limits, nodes ...graph.Node) *graph.Builder {
	t.Helper()
	b, err := graph.NewBuilder("go-test", limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes {
		if err := b.AddNode(node); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func testKey(from, to string) graph.EdgeKey {
	return graph.EdgeKey{From: from, To: to, Kind: "call", Certainty: graph.Direct}
}

func addEdge(t testing.TB, builder *graph.Builder, key graph.EdgeKey, site graph.Site) {
	t.Helper()
	if err := builder.AddEdge(key, site); err != nil {
		t.Fatal(err)
	}
}

func buildGraph(t testing.TB, ctx context.Context, b *graph.Builder) *graph.Graph {
	t.Helper()
	g, err := b.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func graphJSON(t *testing.T, g *graph.Graph) string {
	t.Helper()
	data, err := json.Marshal(struct {
		Nodes []graph.Node
		Edges []graph.Edge
	}{g.Nodes(), g.Edges()})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// BenchmarkBuildSnapshot measures graph freezing with observed source sites.
func BenchmarkBuildSnapshot(b *testing.B) {
	for _, fixture := range []struct {
		name          string
		nodes, degree int
		withSites     bool
	}{
		{"sparse/100", 100, 2, true},
		{"sparse/10000", 10_000, 2, true},
		{"imports/10000", 10_000, 2, false},
		{"dense/1000", 1_000, 125, true},
	} {
		b.Run(fixture.name, func(b *testing.B) {
			nodes := make([]graph.Node, fixture.nodes)
			for i := range nodes {
				nodes[i].ID = "pkg#func:" + paddedIndex(i, 6)
			}
			builder := makeBuilder(b, graph.Limits{}, nodes...)
			for from := range nodes {
				for hop := 1; hop <= fixture.degree; hop++ {
					to := (from + hop) % len(nodes)
					var site graph.Site
					if fixture.withSites {
						site = graph.Site{Path: "pkg/source.go", Line: from + 1, Column: hop}
					}
					addEdge(b, builder, testKey(nodes[from].ID, nodes[to].ID), site)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				g := buildGraph(b, b.Context(), builder)
				if graph.EdgeCountForTest(g) != fixture.nodes*fixture.degree {
					b.Fatal("unexpected edge count")
				}
			}
		})
	}
}
