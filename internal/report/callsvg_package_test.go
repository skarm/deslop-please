package report_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/report"
)

func TestPackageCallRoutesUseDistinctInteriorChannels(t *testing.T) {
	t.Parallel()
	layers := [][]string{{"root"}, {"middle-left", "middle-right"}, {"left", "right"}}
	edges := []graph.Edge{
		{From: "root", To: "middle-left", Count: 2},
		{From: "root", To: "left", Count: 4},
		{From: "root", To: "right", Count: 5},
	}
	layout := report.PlaceCallNodes(layers, edges)
	routes, err := report.RoutePackageCalls(t.Context(), &layout)
	if err != nil {
		t.Fatal(err)
	}
	assertRoutesClearOfPackageCards(t, &layout, routes)
	var shafts []report.CallBox
	for i, edge := range layout.Edges() {
		if layout.Nodes()[edge.TargetIndex()].Level() != 2 {
			continue
		}
		if n := strings.Count(routes[i].Path(), " C"); n != 2 {
			t.Errorf("skip edge has %d bends, want one curve on each side of the intervening layer", n)
		}
		for _, s := range routes[i].Segments() {
			left, top, right, bottom := s.Bounds()
			if bottom-top <= float64(layout.FlowSize()) {
				continue
			}
			if left < 0 || right > float64(layout.CrossExtent()) {
				t.Errorf("skip edge uses the perimeter despite available interior space: %+v", s)
			}
			if slices.ContainsFunc(shafts, s.Overlaps) {
				t.Errorf("two skip edges share a shaft: %+v", s)
			}
			shafts = append(shafts, s)
		}
	}
	if len(shafts) != 2 {
		t.Errorf("found %d interior shafts, want 2", len(shafts))
	}
}

func TestPackageCallRoutesKeepPeerArcsWithinLayerGaps(t *testing.T) {
	t.Parallel()
	const peers = 7
	peersInLayer := make([]string, 0, peers)
	var edges []graph.Edge
	for i := range peers {
		node := "peer" + strconv.Itoa(i)
		peersInLayer = append(peersInLayer, node)
		for j := range peers {
			if i != j {
				edges = append(edges, graph.Edge{From: node, To: "peer" + strconv.Itoa(j), Count: i + j + 1})
			}
		}
	}
	edges = append(edges,
		graph.Edge{From: "root", To: "peer3", Count: 2},
		graph.Edge{From: "peer3", To: "sink", Count: 2},
		graph.Edge{From: "root", To: "sink", Count: 3},
	)
	layout := report.PlaceCallNodes([][]string{{"root"}, peersInLayer, {"sink"}}, edges)
	originalHeight := layout.FlowExtent()
	routes, err := report.RoutePackageCalls(t.Context(), &layout)
	if err != nil {
		t.Fatal(err)
	}
	if layout.FlowExtent() <= originalHeight {
		t.Fatal("dense peer arcs did not reserve enough gap space")
	}
	assertRoutesClearOfPackageCards(t, &layout, routes)
	badges, _, err := layout.Badges(t.Context(), routes, true)
	if err != nil || len(badges) == 0 {
		t.Fatalf("peer graph badges = %d, err = %v", len(badges), err)
	}
	used := make(map[string]struct{})
	for _, route := range routes {
		if _, exists := used[route.Path()]; exists {
			t.Errorf("repeated package route %s", route.Path())
		}
		used[route.Path()] = struct{}{}
	}
}

func TestPackageCallLayoutUsesLongestPathBetweenComponents(t *testing.T) {
	t.Parallel()
	const a = "example.test/calls"
	const b = a + "/store"
	const c = a + "/tree"
	const d = a + "/leaf"
	const e = a + "/isolated"
	view := index.CallView{
		Profile: "test",
		Nodes:   []index.CallNode{{ID: a}, {ID: b}, {ID: c}, {ID: d}, {ID: e}},
	}
	for _, pair := range [][2]string{{a, b}, {b, a}, {b, c}, {c, d}, {a, d}} {
		view.Edges = append(view.Edges, graph.Edge{
			From: pair[0], To: pair[1], Kind: "call", Certainty: graph.Direct,
			Count: 1,
		})
	}
	layout, err := report.PlacePackageCalls(t.Context(), view)
	if err != nil {
		t.Fatal(err)
	}
	wantLevels := map[string]int{a: 0, b: 0, c: 1, d: 2, e: 0}
	wantLabels := map[string]string{a: a, b: "store", c: "tree", d: "leaf", e: "isolated"}
	for _, node := range layout.Nodes() {
		if node.Level() != wantLevels[node.ID] || node.Label() != wantLabels[node.ID] {
			t.Errorf("node %q = level %d, label %q, want level %d, label %q",
				node.ID, node.Level(), node.Label(), wantLevels[node.ID], wantLabels[node.ID])
		}
	}
}

func assertRoutesClearOfPackageCards(t *testing.T, layout *report.CallSVGLayout, routes []report.CallRoute) {
	t.Helper()
	for i, route := range routes {
		edge := layout.Edges()[i]
		for _, node := range layout.Nodes() {
			// Paths legitimately meet card boundaries at ports.
			x, y := node.LayerPosition()
			card := report.NewCallBox(float64(x+4), float64(y+4), float64(x+layout.CrossSize()-4), float64(y+layout.FlowSize()-4))
			if slices.ContainsFunc(route.Segments(), card.Overlaps) {
				t.Errorf("package route %s → %s enters card %s", edge.From, edge.To, node.ID)
			}
		}
	}
}
