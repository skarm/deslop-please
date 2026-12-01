package graph_test

import (
	"context"
	"errors"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/graph"
)

func TestTraversal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	b := makeBuilder(t, graph.Limits{SitesPerEdge: 1},
		graph.Node{ID: "e"}, graph.Node{ID: "d", External: true}, graph.Node{ID: "c", External: true},
		graph.Node{ID: "b", External: true}, graph.Node{ID: "a"},
	)
	for _, edge := range [][2]string{{"a", "a"}, {"a", "b"}, {"b", "a"}, {"d", "c"}, {"c", "d"}} {
		addEdge(t, b, testKey(edge[0], edge[1]), graph.Site{})
	}
	addEdge(t, b, testKey("a", "d"), graph.Site{Path: "b.go", Line: 1, Column: 1})
	addEdge(t, b, testKey("a", "d"), graph.Site{Path: "a.go", Line: 2, Column: 1})
	addEdge(t, b, testKey("b", "d"), graph.Site{Path: "a.go", Line: 1, Column: 1})
	g := buildGraph(t, ctx, b)

	strong, err := g.StronglyConnected(ctx)
	wantStrong := [][]string{{"a", "b"}, {"c", "d"}, {"e"}}
	if err != nil || !reflect.DeepEqual(strong, wantStrong) {
		t.Fatalf("SCCs = %v (%v), want %v", strong, err, wantStrong)
	}
	weak, err := g.WeakComponents(ctx)
	wantWeak := [][]string{{"a", "b", "c", "d"}, {"e"}}
	if err != nil || !reflect.DeepEqual(weak, wantWeak) {
		t.Fatalf("weak components = %v (%v), want %v", weak, err, wantWeak)
	}
	dag, err := g.Condensation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantNodes := []graph.Node{{ID: "a"}, {ID: "c", External: true}, {ID: "e"}}
	wantEdges := []graph.Edge{{
		EdgeKey:        testKey("a", "c"),
		Count:          3,
		Sites:          []graph.Site{{Path: "a.go", Line: 1, Column: 1}},
		SitesTruncated: true,
	}}
	if !slices.Equal(dag.Nodes(), wantNodes) || !reflect.DeepEqual(dag.Edges(), wantEdges) {
		t.Fatalf("condensation nodes %v, edges %+v", dag.Nodes(), dag.Edges())
	}

	for _, test := range []struct {
		from, to string
		depth    int
		want     []string
	}{
		{from: "a", to: "d", depth: 1, want: []string{"a", "d"}},
		{from: "a", to: "c", depth: 2, want: []string{"a", "d", "c"}},
		{from: "a", to: "c", depth: 1},
		{from: "c", to: "a"},
		{from: "e", to: "e", want: []string{"e"}},
	} {
		got, err := g.ShortestPath(ctx, test.from, test.to, test.depth)
		if err != nil || !slices.Equal(got, test.want) {
			t.Errorf("path %s → %s at depth %d = %v (%v), want %v", test.from, test.to, test.depth, got, err, test.want)
		}
	}
	for _, test := range []struct{ members, want []string }{
		{[]string{"b", "a"}, []string{"a", "b", "a"}},
		{[]string{"c", "d"}, []string{"c", "d", "c"}},
		{[]string{"a"}, []string{"a", "a"}},
		{[]string{"e"}, nil},
		{nil, nil},
	} {
		got, err := g.Cycle(ctx, test.members)
		if err != nil || !slices.Equal(got, test.want) {
			t.Errorf("cycle for %v = %v (%v), want %v", test.members, got, err, test.want)
		}
	}
	if _, err := g.ShortestPath(ctx, "a", "b", -1); err == nil {
		t.Error("negative depth allowed")
	}
	if _, err := g.ShortestPath(ctx, "unknown", "b", 0); err == nil {
		t.Error("unknown path endpoint allowed")
	}
	if _, err := g.Cycle(ctx, []string{"unknown"}); err == nil {
		t.Error("unknown cycle member allowed")
	}
	if _, err := g.Metrics(ctx, []string{"unknown"}); err == nil {
		t.Error("unknown metrics member allowed")
	}
}

func TestShortestPathTies(t *testing.T) {
	t.Parallel()
	b := makeBuilder(t, graph.Limits{}, graph.Node{ID: "a"}, graph.Node{ID: "b"}, graph.Node{ID: "c"}, graph.Node{ID: "d"})
	for _, edge := range [][2]string{{"a", "c"}, {"c", "d"}, {"a", "b"}, {"b", "d"}} {
		addEdge(t, b, testKey(edge[0], edge[1]), graph.Site{})
	}
	g := buildGraph(t, t.Context(), b)
	got, err := g.ShortestPath(t.Context(), "a", "d", 2)
	if want := []string{"a", "b", "d"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("shortest path = %v (%v), want %v", got, err, want)
	}
}

func TestCycleThrough(t *testing.T) {
	t.Parallel()
	b := makeBuilder(t, graph.Limits{}, graph.Node{ID: "a"}, graph.Node{ID: "b"}, graph.Node{ID: "c"},
		graph.Node{ID: "d"}, graph.Node{ID: "e"}, graph.Node{ID: "outside"})
	for _, edge := range [][2]string{{"a", "b"}, {"b", "outside"}, {"outside", "a"}, {"b", "c"}, {"c", "d"}, {"d", "a"}, {"b", "e"}, {"e", "d"}} {
		addEdge(t, b, testKey(edge[0], edge[1]), graph.Site{})
	}
	g := buildGraph(t, t.Context(), b)
	members := []string{"a", "b", "c", "d", "e"}

	t.Run("shortest_return_stays_in_component", func(t *testing.T) {
		t.Parallel()
		want := []string{"a", "b", "c", "d", "a"}
		if got, err := g.CycleThrough(t.Context(), members, "a", "b"); err != nil || !slices.Equal(got, want) {
			t.Errorf("CycleThrough(a, b) = %v, %v, want %v, nil", got, err, want)
		}
	})
	for _, tc := range []struct{ name, from, to string }{
		{"missing_edge", "a", "c"},
		{"edge_leaves_component", "b", "outside"},
		{"edge_enters_component", "outside", "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := g.CycleThrough(t.Context(), members, tc.from, tc.to); got != nil || err == nil {
				t.Errorf("CycleThrough(%s, %s) = %v, %v, want nil and an error", tc.from, tc.to, got, err)
			}
		})
	}
}

func TestCancelledGraphOperations(t *testing.T) {
	t.Parallel()
	b := makeBuilder(t, graph.Limits{}, graph.Node{ID: "a"})
	g := buildGraph(t, t.Context(), b)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, buildErr := b.Build(ctx)
	_, strongErr := g.StronglyConnected(ctx)
	_, weakErr := g.WeakComponents(ctx)
	_, dagErr := g.Condensation(ctx)
	_, pathErr := g.ShortestPath(ctx, "a", "a", 0)
	_, cycleErr := g.Cycle(ctx, nil)
	_, cycleThroughErr := g.CycleThrough(ctx, []string{"a"}, "a", "a")
	_, metricsErr := g.Metrics(ctx, nil)
	for _, tc := range []struct {
		operation string
		err       error
	}{
		{"Build", buildErr},
		{"StronglyConnected", strongErr},
		{"WeakComponents", weakErr},
		{"Condensation", dagErr},
		{"ShortestPath", pathErr},
		{"Cycle", cycleErr},
		{"CycleThrough", cycleThroughErr},
		{"Metrics", metricsErr},
	} {
		if !errors.Is(tc.err, context.Canceled) {
			t.Errorf("%s returned %v after cancellation, want context.Canceled", tc.operation, tc.err)
		}
	}
}

// maxReferenceGraphNodes lets the reference encode one bit per ordered node pair in a uint64.
const maxReferenceGraphNodes = 8

func TestGraphAgainstReference(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(178, 984))
	for range 256 {
		checkSmallGraph(t, random.IntN(maxReferenceGraphNodes+1), random.Uint64(), random.Uint64())
	}
}

func FuzzSmallGraph(f *testing.F) {
	f.Add(uint8(0), uint64(0), uint64(0))
	f.Add(uint8(4), uint64(0b0001_1010_0100_0011), uint64(0b0101))
	f.Add(uint8(maxReferenceGraphNodes), ^uint64(0), ^uint64(0))
	f.Fuzz(func(t *testing.T, count uint8, edgeMask, memberMask uint64) {
		checkSmallGraph(t, int(count%(maxReferenceGraphNodes+1)), edgeMask, memberMask)
	})
}

func checkSmallGraph(t *testing.T, count int, edgeMask, memberMask uint64) {
	t.Helper()
	b := makeBuilder(t, graph.Limits{})
	nodes := make([]string, count)
	for i := count - 1; i >= 0; i-- {
		nodes[i] = strconv.Itoa(i)
		if err := b.AddNode(graph.Node{ID: nodes[i]}); err != nil {
			t.Fatal(err)
		}
	}
	direct := make([][]bool, count)
	reach := make([][]bool, count)
	weakReach := make([][]bool, count)
	members := make([]string, 0, count)
	for i := range count {
		direct[i] = make([]bool, count)
		reach[i] = make([]bool, count)
		weakReach[i] = make([]bool, count)
		if memberMask&(1<<i) != 0 {
			members = append(members, nodes[i])
		}
	}
	for i := count - 1; i >= 0; i-- {
		reach[i][i], weakReach[i][i] = true, true
		for k := count - 1; k >= 0; k-- {
			bit := uint(i*count + k)
			if edgeMask&(1<<bit) == 0 {
				continue
			}
			addEdge(t, b, testKey(nodes[i], nodes[k]), graph.Site{})
			addEdge(t, b, graph.EdgeKey{From: nodes[i], To: nodes[k], Kind: "other", Certainty: graph.Direct}, graph.Site{})
			direct[i][k], reach[i][k] = true, true
			weakReach[i][k], weakReach[k][i] = true, true
		}
	}
	// Floyd–Warshall is an independent reachability oracle for small inputs.
	for k := range count {
		for i := range count {
			for j := range count {
				reach[i][j] = reach[i][j] || reach[i][k] && reach[k][j]
				weakReach[i][j] = weakReach[i][j] || weakReach[i][k] && weakReach[k][j]
			}
		}
	}
	g := buildGraph(t, t.Context(), b)
	components, err := g.StronglyConnected(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	weak, err := g.WeakComponents(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	componentID, weakID := checkComponents(t, components, nodes), checkComponents(t, weak, nodes)
	for i := range count {
		for j := range count {
			if want := reach[i][j] && reach[j][i]; (componentID[nodes[i]] == componentID[nodes[j]]) != want {
				t.Fatalf("strong connectivity for %d and %d = %t, want %t", i, j, !want, want)
			}
			if want := weakReach[i][j]; (weakID[nodes[i]] == weakID[nodes[j]]) != want {
				t.Fatalf("weak connectivity for %d and %d disagrees with reference", i, j)
			}
		}
	}
	for _, component := range components {
		witness, err := g.Cycle(t.Context(), component)
		if err != nil {
			t.Fatal(err)
		}
		first := int(component[0][0] - '0')
		if len(component) == 1 && !direct[first][first] {
			if len(witness) != 0 {
				t.Fatalf("isolated singleton has witness %v", witness)
			}
			continue
		}
		if len(witness) < 2 || witness[0] != component[0] || witness[len(witness)-1] != witness[0] {
			t.Fatalf("open witness or wrong representative for %v: %v", component, witness)
		}
		for i := 1; i < len(witness); i++ {
			a, b := int(witness[i-1][0]-'0'), int(witness[i][0]-'0')
			if !direct[a][b] || componentID[witness[i]] != componentID[component[0]] {
				t.Fatalf("cycle witness leaves component or uses a missing arc: %v", witness)
			}
		}
	}
	wantMetrics := graph.Metrics{Nodes: len(members)}
	mutual := 0
	for i := range count {
		for j := range count {
			if i != j && direct[i][j] && memberMask&(1<<i) != 0 && memberMask&(1<<j) != 0 {
				wantMetrics.Edges++
				if direct[j][i] {
					mutual++
				}
			}
		}
	}
	if len(members) > 1 {
		wantMetrics.Density = float64(wantMetrics.Edges) / float64(len(members)*(len(members)-1))
	}
	if wantMetrics.Edges > 0 {
		wantMetrics.Reciprocity = float64(mutual) / float64(wantMetrics.Edges)
	}
	if got, err := g.Metrics(t.Context(), members); err != nil || got != wantMetrics {
		t.Fatalf("metrics = %+v (%v), want %+v", got, err, wantMetrics)
	}
}

func checkComponents(t *testing.T, components [][]string, nodes []string) map[string]int {
	t.Helper()
	membership := make(map[string]int, len(nodes))
	for i, component := range components {
		if len(component) == 0 || !slices.IsSorted(component) || i > 0 && components[i-1][0] >= component[0] {
			t.Fatalf("noncanonical components: %v", components)
		}
		for _, node := range component {
			if _, exists := membership[node]; exists || !slices.Contains(nodes, node) {
				t.Fatalf("duplicated or unknown member %s", node)
			}
			membership[node] = i
		}
	}
	if len(membership) != len(nodes) {
		t.Fatalf("components omit nodes: %v", components)
	}
	return membership
}

func TestDeepChain(t *testing.T) {
	t.Parallel()
	const size = 32_768
	g := syntheticGraph(t, t.Context(), size, 1, false)
	strong, err := g.StronglyConnected(t.Context())
	if err != nil || len(strong) != size {
		t.Fatalf("deep chain has %d SCCs with error %v, want %d", len(strong), err, size)
	}
	path, err := g.ShortestPath(t.Context(), syntheticID(0), syntheticID(size-1), size-1)
	if err != nil || len(path) != size {
		t.Fatalf("deep chain path has %d nodes with error %v, want %d", len(path), err, size)
	}
}

func BenchmarkStronglyConnected(b *testing.B) {
	for _, shape := range []struct {
		name  string
		size  int
		width int
	}{
		{"sparse", 100, 2},
		{"sparse", 1000, 2},
		{"sparse", 10_000, 2},
		{"dense", 100, 25},
		{"dense", 500, 125},
		{"dense", 1000, 250},
	} {
		b.Run(shape.name+"/"+strconv.Itoa(shape.size), func(b *testing.B) {
			ctx := b.Context()
			g := syntheticGraph(b, ctx, shape.size, shape.width, true)
			b.ReportAllocs()
			for b.Loop() {
				components, err := g.StronglyConnected(ctx)
				if err != nil || len(components) != 1 {
					b.Fatalf("got %d components, error %v", len(components), err)
				}
			}
			b.ReportMetric(float64(graph.EdgeCountForTest(g)), "edges")
		})
	}
}

func syntheticGraph(t testing.TB, ctx context.Context, size, width int, wrap bool) *graph.Graph {
	t.Helper()
	b := makeBuilder(t, graph.Limits{})
	ids := make([]string, size)
	for i := range ids {
		ids[i] = syntheticID(i)
		if err := b.AddNode(graph.Node{ID: ids[i]}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range ids {
		for offset := 1; offset <= width; offset++ {
			target := i + offset
			if target >= size && !wrap {
				break
			}
			addEdge(t, b, testKey(ids[i], ids[target%size]), graph.Site{})
		}
	}
	return buildGraph(t, ctx, b)
}

func syntheticID(i int) string { return "n" + paddedIndex(i, 5) }

func paddedIndex(i, width int) string {
	digits := strconv.Itoa(i)
	return strings.Repeat("0", max(0, width-len(digits))) + digits
}
