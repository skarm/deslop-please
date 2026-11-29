package report_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/report"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

func TestCallSVGPackageMap(t *testing.T) {
	t.Parallel()
	view := index.CallView{
		Profile: "test",
		Nodes: []index.CallNode{
			{ID: "a", InternalPairs: 2},
			{ID: "b", InternalPairs: 3},
			{ID: "c"},
		},
		Edges: []graph.Edge{
			{From: "a", To: "b", Kind: "call", Certainty: graph.Direct, Count: 13},
			{From: "a", To: "c", Kind: "call", Certainty: graph.Direct, Count: 7},
			{From: "b", To: "c", Kind: "call", Certainty: graph.Direct, Count: 1},
		},
	}
	var out bytes.Buffer
	if err := report.WriteCallSVG(t.Context(), &out, view, analysis.Complete); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Package call map", "3 packages · 21 cross-package pairs · 5 within-package pairs",
		"a → b&#10;13 caller–callee pair(s)", "b → c&#10;1 caller–callee pair(s)",
		"marker-end=\"url(#strong-arrow)\"", "marker-end=\"url(#arrow)\"",
		"3 within-package pairs",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("package map missing %q", want)
		}
	}
	slices.Reverse(view.Nodes)
	slices.Reverse(view.Edges)
	out.Reset()
	if err := report.WriteCallSVG(t.Context(), &out, view, analysis.Complete); err != nil {
		t.Fatal(err)
	}
	if text != out.String() {
		t.Error("ordering input changed the package map")
	}
}

func TestCallSVGRootedMarkup(t *testing.T) {
	t.Parallel()
	view := index.CallView{
		Root:  "repo#func:Root",
		Depth: 3,
		Nodes: []index.CallNode{
			{ID: "repo#func:Root", Package: "repo", Name: "Root", Kind: "func"},
			{ID: "repo#method:T.F", Package: "repo", Name: "F", Kind: "method", Depth: 1},
			{ID: "repo#func:Leaf", Package: "repo", Name: "Leaf", Kind: "func", Depth: 2},
		},
		Edges: []graph.Edge{
			{
				From: "repo#func:Root", To: "repo#method:T.F",
				Count:          12,
				Sites:          []graph.Site{{Path: "pkg/<script>&\n.go", Line: 12, Column: 5}},
				SitesTruncated: true,
			},
			{From: "repo#func:Root", To: "repo#func:Leaf", Count: 1},
			{From: "repo#method:T.F", To: "repo#func:Root", Count: 1},
			{From: "repo#method:T.F", To: "repo#method:T.F", Count: 1},
		},
	}
	var out bytes.Buffer
	if err := report.WriteCallSVG(t.Context(), &out, view, analysis.Partial); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Function call graph", "Direct calls within 3 hops of the root", "Partial analysis", "Root · repo",
		"repo#func:Root → repo#method:T.F&#10;12 call site(s)&#10;pkg/&lt;script&gt;&amp;�.go:12:5",
		"repo#method:T.F → repo#func:Root", "repo#method:T.F → repo#method:T.F",
		"Additional positions omitted.", "×12",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rooted SVG missing %q", want)
		}
	}
	if got := strings.Count(text, `marker-end="url(#arrow)"`); got != len(view.Edges) {
		t.Errorf("arrow count = %d, want %d", got, len(view.Edges))
	}
	decoder := xml.NewDecoder(&out)
	elements := 0
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if element, ok := token.(xml.StartElement); ok {
			elements++
			if element.Name.Space != "http://www.w3.org/2000/svg" || element.Name.Local == "script" ||
				elements == 1 && element.Name.Local != "svg" {
				t.Fatalf("unexpected element %v", element.Name)
			}
		}
	}
}

func TestCallSVGWideRootUsesHorizontalLayout(t *testing.T) {
	t.Parallel()
	view := index.CallView{Root: "root", Depth: 1, Nodes: []index.CallNode{{ID: "root"}}}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		view.Nodes = append(view.Nodes, index.CallNode{ID: name, Depth: 1})
		view.Edges = append(view.Edges, graph.Edge{From: "root", To: name, Count: 1})
	}
	l := report.LayoutCalls(view)
	if !l.Horizontal() {
		t.Fatal("wide rooted graph did not turn current depth into a column")
	}
	xRoot, _ := l.NodeOrigin(l.Nodes()[0])
	xLeaf, yLeaf := l.NodeOrigin(l.Nodes()[1])
	xLast, yLast := l.NodeOrigin(l.Nodes()[6])
	if xLeaf < xRoot+report.CallCardWidth || xLast != xLeaf || yLast <= yLeaf {
		t.Errorf("root and callees are not laid out as separate, aligned columns")
	}
}

func TestCallSVGWideFanoutHasDistinctPorts(t *testing.T) {
	t.Parallel()
	view := index.CallView{Root: "root", Nodes: []index.CallNode{{ID: "root"}}}
	for i := range 36 {
		id := "callee-" + paddedIndex(i, 2)
		view.Nodes = append(view.Nodes, index.CallNode{ID: id, Depth: 1})
		view.Edges = append(view.Edges, graph.Edge{From: "root", To: id, Count: 2})
	}

	layout := report.LayoutCalls(view)
	if !layout.Horizontal() {
		t.Fatal("wide fanout should flow across the page")
	}
	starts := make(map[string]struct{}, len(layout.Edges()))
	for _, edge := range layout.Edges() {
		start, _, _ := strings.Cut(layout.Route(edge).Path(), " C")
		if _, exists := starts[start]; exists {
			t.Errorf("two edges open at the same port %s", start)
		}
		starts[start] = struct{}{}
	}
}

func TestCallSVGDenseGeometry(t *testing.T) {
	t.Parallel()
	view := index.CallView{Root: "root", Depth: 3, Nodes: []index.CallNode{{ID: "root"}, {ID: "tail", Depth: 3}}}
	add := func(from, to string) {
		view.Edges = append(view.Edges, graph.Edge{From: from, To: to, Count: 3})
	}
	const width = 8
	for n := range width {
		a, b := "a"+strconv.Itoa(n), "b"+strconv.Itoa(n)
		view.Nodes = append(view.Nodes, index.CallNode{ID: a, Depth: 1}, index.CallNode{ID: b, Depth: 2})
		add("root", a)
		add(a, a)
		add(a, "a"+strconv.Itoa((n+1)%width))
		add(a, "tail")
		add(b, "root")
		add(b, "a"+strconv.Itoa((n+1)%width))
		for m := range width {
			add(a, "b"+strconv.Itoa(m))
		}
	}
	layout := report.LayoutCalls(view)
	routes := make([]report.CallRoute, len(layout.Edges()))
	for i, edge := range layout.Edges() {
		routes[i] = layout.Route(edge)
	}
	badges, hidden, err := layout.Badges(t.Context(), routes, false)
	if err != nil || !hidden || len(badges) == 0 {
		t.Fatalf("dense labels: visible=%d hidden=%v err=%v", len(badges), hidden, err)
	}

	cards := make([]report.CallBox, 0, len(layout.Nodes()))
	for _, node := range layout.Nodes() {
		x, y := layout.NodeOrigin(node)
		box := report.NewCallBox(float64(x), float64(y), float64(x+report.CallCardWidth), float64(y+report.CallCardHeight))
		if slices.ContainsFunc(cards, box.Overlaps) {
			t.Errorf("card overlaps previous card at %+v", box)
		}
		cards = append(cards, box)
	}
	occupied := make([]report.CallBox, 0, len(badges))
	for _, badge := range badges {
		if slices.ContainsFunc(occupied, badge.Box().Overlaps) || slices.ContainsFunc(cards, badge.Box().Overlaps) {
			t.Errorf("badge overlaps previous badge or card at %+v", badge.Box())
		}
		occupied = append(occupied, badge.Box())
	}
	assertDistinctCallRuns(t, layout.Edges(), routes)

	var out bytes.Buffer
	if err := report.WriteCallSVG(t.Context(), &out, view, analysis.Complete); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out.String(), `marker-end="url(#arrow)"`); got != len(view.Edges) {
		t.Errorf("drawing lost arrows: got %d, want %d", got, len(view.Edges))
	}
	if !strings.Contains(out.String(), "Additional counts are available in edge tooltips.") ||
		strings.Count(out.String(), "3 call site(s)") != len(view.Edges) {
		t.Error("dense drawing lost exact call counts or their explanation")
	}
}

func assertDistinctCallRuns(t *testing.T, edges []report.CallSVGEdge, routes []report.CallRoute) {
	t.Helper()
	type run struct {
		vertical         bool
		line, start, end float64
	}
	var runs []run
	for i, edge := range edges {
		if !edge.UsesLane() {
			continue
		}
		var p [6]struct{ x, y float64 }
		path := routes[i].Path()
		_, err := fmt.Sscanf(path, "M%f %f L%f %f L%f %f L%f %f L%f %f L%f %f",
			&p[0].x, &p[0].y, &p[1].x, &p[1].y, &p[2].x, &p[2].y,
			&p[3].x, &p[3].y, &p[4].x, &p[4].y, &p[5].x, &p[5].y)
		if err != nil {
			t.Fatalf("parse route %q: %v", path, err)
		}
		for j, from := range p[:len(p)-1] {
			to := p[j+1]
			segment := run{line: from.y, start: min(from.x, to.x), end: max(from.x, to.x)}
			if from.x == to.x {
				segment = run{vertical: true, line: from.x, start: min(from.y, to.y), end: max(from.y, to.y)}
			} else if from.y != to.y {
				t.Errorf("non-orthogonal straight route %q", path)
			}
			for _, other := range runs {
				if segment.vertical == other.vertical && segment.line == other.line &&
					max(segment.start, other.start) < min(segment.end, other.end) {
					t.Errorf("collinear routes overdraw at %+v and %+v", segment, other)
				}
			}
			runs = append(runs, segment)
		}
	}
}

func TestCallSVGErrorsAndEmptyGraph(t *testing.T) {
	t.Parallel()
	view := index.CallView{Profile: "test"}
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := report.WriteCallSVG(ctx, &out, view, analysis.Complete); !errors.Is(err, context.Canceled) || out.Len() != 0 {
		t.Fatalf("canceled render returned %v and wrote %d bytes", err, out.Len())
	}
	if err := report.WriteCallSVG(t.Context(), &out, view, analysis.Complete); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No local functions in this scope") {
		t.Error("empty package map lacks an explanation")
	}
	want := errors.New("write failed")
	if err := report.WriteCallSVG(t.Context(), failingCallSVGWriter{want}, view, analysis.Complete); !errors.Is(err, want) {
		t.Errorf("render write error = %v, want %v", err, want)
	}
	duringWrite, stop := context.WithCancel(t.Context())
	defer stop()
	if err := report.WriteCallSVG(duringWrite, cancelCallDataWriter{stop}, view, analysis.Complete); !errors.Is(err, context.Canceled) {
		t.Errorf("render canceled during final flush returned %v", err)
	}
}

func TestCallSVGLabelsDistinguishDeclarations(t *testing.T) {
	t.Parallel()
	const pkg = "example.test/calls"
	for _, test := range []struct {
		node index.CallNode
		want string
	}{
		{index.CallNode{
			ID: pkg + "#file:internal/test/setup.go#init:2", Package: pkg,
			Name: "init", Kind: "func", SourcePath: "internal/test/setup.go",
		}, "init 2 (setup.go)"},
		{index.CallNode{
			ID: pkg + "#method:Store.Get#closure:1", Package: pkg, Kind: "closure",
		}, "Store.Get / closure 1"},
	} {
		if got := report.CallFunctionLabel(test.node); got != test.want {
			t.Errorf("label for %s = %q, want %q", test.node.ID, got, test.want)
		}
	}
}

type failingCallSVGWriter struct{ err error }

func (w failingCallSVGWriter) Write([]byte) (int, error) { return 0, w.err }
