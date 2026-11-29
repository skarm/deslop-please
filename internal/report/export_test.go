package report

import (
	"context"

	"github.com/skarm/deslop-please/internal/analysis"

	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

const (
	CallCardWidth  = callCardWidth
	CallCardHeight = callCardHeight
)

// These entry points exercise geometry and escaping outside serialization.
func LayoutCalls(view index.CallView) callSVGLayout { return layoutCalls(view) }

func PlacePackageCalls(ctx context.Context, view index.CallView) (callSVGLayout, error) {
	return placePackageCalls(ctx, view)
}

func RoutePackageCalls(ctx context.Context, layout *callSVGLayout) ([]callRoute, error) {
	return routePackageCalls(ctx, layout)
}
func CallFunctionLabel(node index.CallNode) string { return callFunctionLabel(node) }
func DotQuote(value string) string                 { return dotQuote(value) }
func ToSARIFLocation(loc analysis.Location, id int) sarifLocation {
	return toSARIFLocation(loc, id)
}
func FindingPicture(f analysis.Finding) string { return findingPicture(f) }

type (
	CallSVGLayout = callSVGLayout
	CallSVGEdge   = callSVGEdge
	CallBox       = callBox
	CallRoute     = callRoute
)

// PlaceCallNodes takes the IDs in each layer and positions their cards.
func PlaceCallNodes(layers [][]string, edges []graph.Edge) callSVGLayout {
	var nodes []callSVGNode

	for level, ids := range layers {
		for _, id := range ids {
			nodes = append(nodes, callSVGNode{ID: id, level: level})
		}
	}

	return placeCallNodes(nodes, edges, true)
}

func (l *callSVGLayout) Nodes() []callSVGNode { return l.nodes }
func (l *callSVGLayout) Edges() []callSVGEdge { return l.edges }
func (l *callSVGLayout) FlowSize() int        { return l.flowSize }
func (l *callSVGLayout) CrossSize() int       { return l.crossSize }
func (l *callSVGLayout) FlowExtent() int      { return l.flowExtent }
func (l *callSVGLayout) CrossExtent() int     { return l.crossExtent }
func (l *callSVGLayout) Horizontal() bool     { return l.horizontal }
func (l *callSVGLayout) Route(e callSVGEdge) callRoute {
	return l.route(e)
}

func (l *callSVGLayout) Badges(ctx context.Context, routes []callRoute, byPackage bool) ([]callBadge, bool, error) {
	return l.badges(ctx, routes, byPackage)
}
func (l *callSVGLayout) NodeOrigin(n callSVGNode) (int, int) { return l.point(n.x, n.y) }

func (n callSVGNode) LayerPosition() (int, int) { return n.x, n.y }
func (n callSVGNode) Level() int                { return n.level }
func (n callSVGNode) Label() string             { return n.label }

func (e callSVGEdge) TargetIndex() int { return e.to }
func (e callSVGEdge) UsesLane() bool   { return e.laneX != 0 }

func (r callRoute) Path() string        { return r.path }
func (r callRoute) Segments() []callBox { return r.segments }
func (b callBadge) Box() callBox        { return b.box }

func NewCallBox(left, top, right, bottom float64) callBox {
	return callBox{left, top, right, bottom}
}

func (b callBox) Bounds() (left, top, right, bottom float64) {
	return b.left, b.top, b.right, b.bottom
}
func (b callBox) Overlaps(other callBox) bool { return b.overlaps(other) }
