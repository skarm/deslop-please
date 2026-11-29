package index_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/index"

	"github.com/skarm/deslop-please/internal/graph"
)

func TestPackageCallViewCountsPairs(t *testing.T) {
	t.Parallel()
	const (
		a   = "example.test/calls"
		b   = a + "/store"
		c   = a + "/tree"
		d   = a + "/leaf"
		e   = a + "/isolated"
		one = "#func:One"
		two = "#func:Two"
	)
	fixture := newCallViewFixture(t, a+one, a+two, b+one, c+one, d+one, e+one)
	fixture.add(a+one, a+two, "call", graph.Direct, 3)
	fixture.add(a+one, b+one, "call", graph.Direct, 8)
	fixture.add(a+two, b+one, "call", graph.Direct, 4)
	fixture.add(b+one, a+one, "call", graph.Direct, 1)
	fixture.add(b+one, c+one, "call", graph.Direct, 1)
	fixture.add(c+one, d+one, "call", graph.Direct, 1)
	fixture.add(a+one, d+one, "call", graph.Direct, 1)
	fixture.add(e+one, a+one, "call", graph.Inferred, 1)
	fixture.add(e+one, a+one, "method-value", graph.Direct, 1)

	symbols := fixture.build()
	view, err := fixture.index.PackageCallView(t.Context(), symbols, index.CallViewLimits{Nodes: 5, Edges: 5})
	if err != nil {
		t.Fatal(err)
	}
	wantNodes := []index.CallNode{
		{ID: a, InternalPairs: 1},
		{ID: e},
		{ID: d},
		{ID: b},
		{ID: c},
	}
	if view.Profile != symbols.Profile() || !reflect.DeepEqual(view.Nodes, wantNodes) {
		t.Fatalf("view = %+v, want profile %q and nodes %+v", view, symbols.Profile(), wantNodes)
	}
	wantPairs := map[[2]string]int{{a, b}: 2, {b, a}: 1, {b, c}: 1, {c, d}: 1, {a, d}: 1}
	gotPairs := make(map[[2]string]int)
	for _, edge := range view.Edges {
		gotPairs[[2]string{edge.From, edge.To}] = edge.Count
		if len(edge.Sites) != 0 {
			t.Errorf("package edge retained call positions: %+v", edge)
		}
	}
	if !reflect.DeepEqual(gotPairs, wantPairs) {
		t.Fatalf("pair counts = %v, want %v", gotPairs, wantPairs)
	}
	again, err := fixture.index.PackageCallView(t.Context(), symbols, index.CallViewLimits{})
	if err != nil || !reflect.DeepEqual(view, again) {
		t.Fatalf("package view differs across runs: %+v, %v", again, err)
	}
}

func TestFunctionCallViewLimitsCallerHopsAndRetainsRecursion(t *testing.T) {
	t.Parallel()
	const (
		pkg     = "example.test/calls"
		root    = pkg + "#func:Start"
		method  = pkg + "/store#method:Store.Get"
		closure = method + "#closure:1"
		leaf    = pkg + "#func:Leaf"
		distant = pkg + "#func:Distant"
		outside = "example.test/outside#func:External"
	)
	fixture := newCallViewFixture(t, root, method, closure, leaf, distant, outside)
	external := fixture.index.Symbols[outside]
	external.External = true
	fixture.index.Symbols[outside] = external
	fixture.add(root, root, "call", graph.Direct, 1)
	fixture.add(root, method, "call", graph.Direct, 4)
	fixture.add(root, leaf, "call", graph.Direct, 1)
	fixture.add(root, outside, "call", graph.Direct, 1)
	fixture.add(root, distant, "call", graph.Inferred, 1)
	fixture.add(method, root, "call", graph.Direct, 1)
	fixture.add(method, leaf, "call", graph.Direct, 1)
	fixture.add(method, closure, "call", graph.Direct, 1)
	fixture.add(closure, distant, "call", graph.Direct, 1)
	symbols := fixture.build()

	view, err := fixture.index.FunctionCallView(t.Context(), symbols, root, 2, index.CallViewLimits{})
	if err != nil {
		t.Fatal(err)
	}
	wantNodes := map[string]index.CallNode{
		root:    {ID: root, Package: pkg, Name: "Start", Kind: "func"},
		method:  {ID: method, Package: pkg + "/store", Name: "Store.Get", Kind: "method", Depth: 1},
		leaf:    {ID: leaf, Package: pkg, Name: "Leaf", Kind: "func", Depth: 1},
		closure: {ID: closure, Package: pkg + "/store", Name: "Store.Get#closure:1", Kind: "closure", Depth: 2},
	}
	gotNodes := make(map[string]index.CallNode)
	for _, node := range view.Nodes {
		gotNodes[node.ID] = node
	}
	if view.Root != root || view.Depth != 2 || view.Profile != symbols.Profile() || !reflect.DeepEqual(gotNodes, wantNodes) {
		t.Fatalf("function view = %+v, want nodes %+v", view, wantNodes)
	}
	wantEdges := map[[2]string]int{
		{root, root}: 1, {root, method}: 4, {root, leaf}: 1,
		{method, root}: 1, {method, leaf}: 1, {method, closure}: 1,
	}
	gotEdges := make(map[[2]string]int)
	for _, edge := range view.Edges {
		gotEdges[[2]string{edge.From, edge.To}] = edge.Count
		if len(edge.Sites) != 1 || edge.Sites[0].Path != "calls.go" {
			t.Errorf("call evidence missing: %+v", edge)
		}
	}
	if !reflect.DeepEqual(gotEdges, wantEdges) {
		t.Fatalf("edges = %v, want %v", gotEdges, wantEdges)
	}
	view, err = fixture.index.FunctionCallView(t.Context(), symbols, distant, 1, index.CallViewLimits{Nodes: 1})
	if err != nil || len(view.Nodes) != 1 || len(view.Edges) != 0 {
		t.Fatalf("leaf function view = %+v, %v", view, err)
	}
	view, err = fixture.index.FunctionCallView(t.Context(), symbols, closure, 1, index.CallViewLimits{Nodes: 2, Edges: 1})
	if err != nil || view.Root != closure || len(view.Edges) != 1 || view.Edges[0].To != distant {
		t.Fatalf("closure function view = %+v, %v", view, err)
	}
	if _, err := fixture.index.FunctionCallView(t.Context(), symbols, outside, 1, index.CallViewLimits{}); err == nil {
		t.Fatal("accepted a root outside the selected declarations")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fixture.index.PackageCallView(ctx, symbols, index.CallViewLimits{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("package view cancellation = %v", err)
	}
	if _, err := fixture.index.FunctionCallView(ctx, symbols, root, 1, index.CallViewLimits{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("function view cancellation = %v", err)
	}
}

func TestCallRootNameUsesOnlyLocalNamedCallables(t *testing.T) {
	t.Parallel()
	const local = "example.test/calls#func:Décoder"
	const external = "example.test/other#func:Décoder"
	fixture := newCallViewFixture(t, local, external)
	outside := fixture.index.Symbols[external]
	outside.External = true
	fixture.index.Symbols[external] = outside
	view, err := fixture.index.FunctionCallView(t.Context(), fixture.build(), "Décoder", 1, index.CallViewLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if view.Root != local {
		t.Fatalf("local root = %q, want %q", view.Root, local)
	}
	if _, err := fixture.index.FunctionCallView(t.Context(), fixture.build(), "décoder", 1, index.CallViewLimits{}); err == nil {
		t.Fatal("accepted a short name with different case")
	}
}

func TestAmbiguousCallRootQuotesSymbolIDs(t *testing.T) {
	t.Parallel()
	const normal = "example.test/calls#file:setup.go#init:1"
	const controls = "example.test/calls#file:fake\nline.go#init:1"
	fixture := newCallViewFixture(t, normal, controls)
	for _, id := range []string{normal, controls} {
		symbol := fixture.index.Symbols[id]
		symbol.Kind, symbol.Name = "func", "init"
		fixture.index.Symbols[id] = symbol
	}
	view, err := fixture.index.FunctionCallView(t.Context(), fixture.build(), "init", 1, index.CallViewLimits{})
	if view.Root != "" || err == nil {
		t.Fatalf("ambiguous init = %q, %v", view.Root, err)
	}
	lines := strings.Split(err.Error(), "\n")
	if len(lines) != 3 || lines[1] != "  "+strconv.Quote(controls) || lines[2] != "  "+strconv.Quote(normal) {
		t.Fatalf("unquoted or unsorted IDs: %q", err)
	}
}

func TestCallViewNodeLimit(t *testing.T) {
	t.Parallel()
	const root = "example.test/calls#func:Root"
	const diagramNodes = 200
	ids := make([]string, 1, 1+diagramNodes)
	ids[0] = root
	for i := range diagramNodes {
		ids = append(ids, "example.test/calls/p"+strconv.Itoa(i)+"#func:F")
	}
	fixture := newCallViewFixture(t, ids...)
	for _, id := range ids[1:] {
		fixture.add(root, id, "call", graph.Direct, 1)
	}
	symbols := fixture.build()
	limits := index.CallViewLimits{Nodes: diagramNodes}
	if _, err := fixture.index.PackageCallView(t.Context(), symbols, limits); !errors.Is(err, index.ErrCallViewLimit) {
		t.Fatalf("oversized package map error = %v", err)
	}
	if _, err := fixture.index.FunctionCallView(t.Context(), symbols, root, 1, limits); !errors.Is(err, index.ErrCallViewLimit) {
		t.Fatalf("oversized function view error = %v", err)
	}
	view, err := fixture.index.PackageCallView(t.Context(), symbols, index.CallViewLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Nodes) != len(ids) || len(view.Edges) != diagramNodes {
		t.Fatalf("uncapped package map: %d nodes, %d edges", len(view.Nodes), len(view.Edges))
	}
	view, err = fixture.index.FunctionCallView(t.Context(), symbols, root, 1, index.CallViewLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Nodes) != len(ids) || len(view.Edges) != diagramNodes {
		t.Fatalf("uncapped function view: %d nodes, %d edges", len(view.Nodes), len(view.Edges))
	}
}

func TestCallViewEdgeLimit(t *testing.T) {
	t.Parallel()
	ids := make([]string, 33)
	for n := range ids {
		ids[n] = "example.test/calls/p" + strconv.Itoa(n) + "#func:F"
	}
	fixture := newCallViewFixture(t, ids...)
	for _, from := range ids {
		for _, to := range ids {
			if from != to {
				fixture.add(from, to, "call", graph.Direct, 1)
			}
		}
	}
	symbols := fixture.build()
	limits := index.CallViewLimits{Edges: 1000}
	if _, err := fixture.index.PackageCallView(t.Context(), symbols, limits); !errors.Is(err, index.ErrCallViewLimit) {
		t.Fatalf("dense package map error = %v", err)
	}
	if _, err := fixture.index.FunctionCallView(t.Context(), symbols, ids[0], 2, limits); !errors.Is(err, index.ErrCallViewLimit) {
		t.Fatalf("dense function view error = %v", err)
	}
	wantEdges := len(ids) * (len(ids) - 1)
	view, err := fixture.index.PackageCallView(t.Context(), symbols, index.CallViewLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Nodes) != len(ids) || len(view.Edges) != wantEdges {
		t.Fatalf("uncapped package map: %d nodes, %d edges", len(view.Nodes), len(view.Edges))
	}
	view, err = fixture.index.FunctionCallView(t.Context(), symbols, ids[0], 2, index.CallViewLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Nodes) != len(ids) || len(view.Edges) != wantEdges {
		t.Fatalf("uncapped function view: %d nodes, %d edges", len(view.Nodes), len(view.Edges))
	}
}

type callViewFixture struct {
	t       *testing.T
	index   *index.Index
	builder *graph.Builder
}

func newCallViewFixture(t *testing.T, ids ...string) callViewFixture {
	t.Helper()
	builder, err := graph.NewBuilder("test", graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	semantic := &index.Index{Symbols: make(map[string]index.Symbol), Functions: make(map[string]index.Function)}
	for _, id := range ids {
		pkg, local, _ := strings.Cut(id, "#")
		kind, name, _ := strings.Cut(local, ":")
		if strings.Contains(local, "#closure:") {
			kind = "closure"
		}
		semantic.Symbols[id] = index.Symbol{ID: id, Package: pkg, Kind: kind, Name: name}
		semantic.Functions[id] = index.Function{ID: id}
		if err := builder.AddNode(graph.Node{ID: id, Package: pkg}); err != nil {
			t.Fatal(err)
		}
	}
	return callViewFixture{t, semantic, builder}
}

func (f callViewFixture) add(from, to, kind string, certainty graph.Certainty, count int) {
	f.t.Helper()
	edge := graph.Edge{
		From: from, To: to, Kind: kind, Certainty: certainty,
		Count: count, Sites: []graph.Site{{Path: "calls.go", Line: 8, Column: 4}},
	}
	if err := f.builder.MergeEdge(edge); err != nil {
		f.t.Fatal(err)
	}
}

func (f callViewFixture) build() *graph.Graph {
	f.t.Helper()
	symbols, err := f.builder.Build(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	return symbols
}
