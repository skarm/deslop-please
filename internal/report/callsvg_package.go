package report

import (
	"cmp"
	"context"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

const (
	packageChannelStep   = 9
	packagePeerBendStart = 30
	packagePeerBendStep  = 12
)

type packageRoutePlan struct {
	channels  []int
	bend      int
	direction int
}

func placePackageCalls(ctx context.Context, view index.CallView) (callSVGLayout, error) {
	builder, err := graph.NewBuilder(view.Profile, graph.Limits{Nodes: len(view.Nodes), Edges: len(view.Edges)})
	if err != nil {
		return callSVGLayout{}, err
	}

	for _, node := range view.Nodes {
		if err := ctx.Err(); err != nil {
			return callSVGLayout{}, err
		}

		if err := builder.AddNode(graph.Node{ID: node.ID}); err != nil {
			return callSVGLayout{}, err
		}
	}

	for _, edge := range view.Edges {
		if err := ctx.Err(); err != nil {
			return callSVGLayout{}, err
		}

		if err := builder.MergeEdge(edge); err != nil {
			return callSVGLayout{}, err
		}
	}

	topology, err := builder.Build(ctx)
	if err != nil {
		return callSVGLayout{}, err
	}

	components, err := topology.StronglyConnected(ctx)
	if err != nil {
		return callSVGLayout{}, err
	}

	levels, err := callPackageLevels(ctx, components, view.Edges)
	if err != nil {
		return callSVGLayout{}, err
	}

	var common string
	if len(view.Nodes) > 1 {
		common = view.Nodes[0].ID
		for _, node := range view.Nodes[1:] {
			common = sharedCallPackagePath(common, node.ID)
		}
	}

	nodes := make([]callSVGNode, len(view.Nodes))
	for i, node := range view.Nodes {
		if err := ctx.Err(); err != nil {
			return callSVGLayout{}, err
		}

		nodes[i] = callSVGNode{
			ID: node.ID, label: strings.TrimPrefix(node.ID, common+"/"),
			detail: strconv.Itoa(node.InternalPairs) + " within-package pairs", level: levels[node.ID],
		}
	}

	return placeCallNodes(nodes, view.Edges, true), ctx.Err()
}

// callPackageLevels assigns layers by longest path in the component DAG. A
// component's packages share a layer so calls stay visible even in a cycle.
func callPackageLevels(ctx context.Context, components [][]string, edges []graph.Edge) (map[string]int, error) {
	membership := make(map[string]int)

	for componentID, component := range components {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		for _, id := range component {
			membership[id] = componentID
		}
	}

	incoming := make([]int, len(components))
	outgoing := make([][]int, len(components))

	for _, edge := range edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		from, to := membership[edge.From], membership[edge.To]
		if from != to {
			outgoing[from] = append(outgoing[from], to)
			incoming[to]++
		}
	}

	queue := make([]int, 0, len(components))
	depth := make([]int, len(components))

	for componentID, count := range incoming {
		if count == 0 {
			queue = append(queue, componentID)
		}
	}

	for n := 0; n < len(queue); n++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		from := queue[n]
		for _, to := range outgoing[from] {
			depth[to] = max(depth[to], depth[from]+1)

			incoming[to]--
			if incoming[to] == 0 {
				queue = append(queue, to)
			}
		}
	}

	for id, component := range membership {
		membership[id] = depth[component]
	}

	return membership, ctx.Err()
}

// routePackageCalls keeps skip edges near their endpoints. A curve crosses
// the gap between layers, and a separate shaft carries each edge past the
// cards of any intermediate layer.
func routePackageCalls(ctx context.Context, layout *callSVGLayout) ([]callRoute, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	routes := make([]callRoute, len(layout.edges))
	if len(routes) == 0 {
		return routes, nil
	}

	rowCount := (layout.flowExtent-layout.flowSize)/layout.pitch + 1
	rows := make([][]callSVGNode, rowCount)

	for _, node := range layout.nodes {
		row := node.y / layout.pitch
		rows[row] = append(rows[row], node)
	}

	channels := make([]packageChannels, rowCount)
	for i, row := range rows {
		channels[i] = newPackageChannels(row, layout.crossSize, layout.crossExtent)
	}

	plans, arcs, err := planPackageRoutes(ctx, layout, channels)
	if err != nil {
		return nil, err
	}

	rowY := spacePackageLayers(layout, arcs)
	for i, edge := range layout.edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		routes[i] = packageCallRoute(layout, rowY, edge, plans[i])
	}

	for i := range layout.nodes {
		layout.nodes[i].y = rowY[layout.nodes[i].y/layout.pitch]
	}

	layout.flowExtent = rowY[len(rowY)-1] + layout.flowSize

	return routes, nil
}

func planPackageRoutes(ctx context.Context, layout *callSVGLayout, channels []packageChannels) ([]packageRoutePlan, [][][]callSpan, error) {
	const channelSidePadding = 16

	plans := make([]packageRoutePlan, len(layout.edges))
	arcs := make([][][]callSpan, 2*len(channels))

	ports := make([][]callEndpoint, 2*len(layout.nodes))
	for i, edge := range layout.edges {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		if edge.from == edge.to {
			continue
		}

		a, b := layout.nodes[edge.from], layout.nodes[edge.to]
		fromRow, toRow := a.y/layout.pitch, b.y/layout.pitch
		sx, tx := a.x+layout.crossSize/2, b.x+layout.crossSize/2
		sourcePeer, targetPeer := tx, sx
		plan := &plans[i]
		fromFace, toFace := 2*edge.from+1, 2*edge.to

		switch fromRow {
		case toRow:
			// Opposing calls between peers use opposite sides of the layer.
			side := 0

			plan.direction = -1
			if sx > tx {
				side, plan.direction = 1, 1
			}

			fromFace, toFace = 2*edge.from+side, 2*edge.to+side
			span := callSpan{min(sx, tx) - layout.crossSize/2, max(sx, tx) + layout.crossSize/2}
			plan.bend = packagePeerBendStart + packagePeerBendStep*assignCallLane(&arcs[2*fromRow+side], span)
		default:
			plan.direction = 1
			if toRow < fromRow {
				plan.direction = -1
				fromFace, toFace = 2*edge.from, 2*edge.to+1
			}

			previous := sx
			for row := fromRow + plan.direction; row != toRow; row += plan.direction {
				ideal := sx + (tx-sx)*(row-fromRow)/(toRow-fromRow)
				x := channels[row].take(ideal, previous)
				plan.channels = append(plan.channels, x)
				previous = x
				layout.before = max(layout.before, -x+channelSidePadding)
				layout.after = max(layout.after, x-layout.crossExtent+channelSidePadding)
			}

			if len(plan.channels) != 0 {
				sourcePeer, targetPeer = plan.channels[0], plan.channels[len(plan.channels)-1]
			}
		}

		ports[fromFace] = append(ports[fromFace], callEndpoint{i, true, sourcePeer})
		ports[toFace] = append(ports[toFace], callEndpoint{i, false, targetPeer})
	}

	for face, ends := range ports {
		slices.SortStableFunc(ends, func(a, b callEndpoint) int { return cmp.Compare(a.x, b.x) })

		for n, end := range ends {
			x := float64(layout.nodes[face/2].x+callPortInset) + float64((layout.crossSize-2*callPortInset)*(n+1))/float64(len(ends)+1)

			edge := &layout.edges[end.edge]
			if end.from {
				edge.xFrom = x
			} else {
				edge.xTo = x
			}
		}
	}

	return plans, arcs, nil
}

type packageChannels struct {
	available     []int
	before, after int
}

func newPackageChannels(row []callSVGNode, width, extent int) packageChannels {
	const (
		cardClearance  = 12
		innerPerimeter = 14
		outerPerimeter = innerPerimeter + packageChannelStep
	)

	channels := packageChannels{before: -outerPerimeter, after: extent + outerPerimeter}

	left := -innerPerimeter
	for _, node := range row {
		channels.addInterval(left, node.x-cardClearance)
		left = node.x + width + cardClearance
	}

	channels.addInterval(left, extent+innerPerimeter)

	return channels
}

func (c *packageChannels) addInterval(from, to int) {
	if from > to {
		return
	}

	length := (to-from)/packageChannelStep + 1

	first := (from + to - (length-1)*packageChannelStep) / 2
	for i := range length {
		c.available = append(c.available, first+i*packageChannelStep)
	}
}

func (c *packageChannels) take(ideal, previous int) int {
	const continuityWeight = 0.2

	cost := func(x int) float64 {
		return math.Abs(float64(x-ideal)) + math.Abs(float64(x-previous))*continuityWeight
	}
	if len(c.available) == 0 {
		if cost(c.before) <= cost(c.after) {
			x := c.before
			c.before -= packageChannelStep

			return x
		}

		x := c.after
		c.after += packageChannelStep

		return x
	}
	// Moving away from ideal adds more cost than it can remove from
	// the smaller previous-channel term, so only the two neighbors compete.
	next, _ := slices.BinarySearch(c.available, ideal)

	best := min(next, len(c.available)-1)
	if next > 0 && cost(c.available[next-1]) <= cost(c.available[best]) {
		best = next - 1
	}

	x := c.available[best]
	c.available = slices.Delete(c.available, best, best+1)

	return x
}

func spacePackageLayers(layout *callSVGLayout, arcs [][][]callSpan) []int {
	const gapClearance = 16

	rowY := make([]int, len(arcs)/2)

	depth := func(face int) int {
		if n := len(arcs[face]); n > 0 {
			// With equal control point depths, the cubic reaches its peak halfway.
			return (packagePeerBendStart + packagePeerBendStep*(n-1)) * 3 / 4
		}

		return 0
	}
	for row := 1; row < len(rowY); row++ {
		gap := max(layout.pitch-layout.flowSize, depth(2*row-1)+depth(2*row)+gapClearance)
		rowY[row] = rowY[row-1] + layout.flowSize + gap
	}

	layout.flowBefore = max(layout.flowBefore, depth(0)+gapClearance)
	layout.flowAfter = max(layout.flowAfter, depth(len(arcs)-1)+gapClearance)

	return rowY
}

func packageCallRoute(layout *callSVGLayout, rowY []int, edge callSVGEdge, plan packageRoutePlan) callRoute {
	a, b := layout.nodes[edge.from], layout.nodes[edge.to]
	fromRow, toRow := a.y/layout.pitch, b.y/layout.pitch

	start, end := rowY[fromRow]+layout.flowSize, rowY[toRow]
	if plan.direction < 0 {
		start, end = rowY[fromRow], rowY[toRow]+layout.flowSize
	}

	if edge.from == edge.to {
		const selfLoopPadding = 25

		right := float64(a.x + layout.crossSize)
		top := float64(rowY[fromRow] + layout.flowSize/3)
		bottom := float64(rowY[fromRow] + layout.flowSize*2/3)
		layout.after = max(layout.after, selfLoopPadding)

		return callCurve(callPoint{right, bottom}, callPoint{right + callSelfLoopReach, bottom},
			callPoint{right + callSelfLoopReach, top}, callPoint{right, top})
	}

	if plan.bend != 0 {
		end = start
		control := float64(start + plan.direction*plan.bend)

		return callCurve(callPoint{edge.xFrom, float64(start)}, callPoint{edge.xFrom, control},
			callPoint{edge.xTo, control}, callPoint{edge.xTo, float64(end)})
	}

	route := packageRouteBuilder{points: []callPoint{{edge.xFrom, float64(start)}}}
	route.path = route.points[0].appendSVG(route.path, "M")

	const channelBendClearance = 4

	for i, channel := range plan.channels {
		row := fromRow + (i+1)*plan.direction

		entry, exit := rowY[row]-channelBendClearance, rowY[row]+layout.flowSize+channelBendClearance
		if plan.direction < 0 {
			entry, exit = exit, entry
		}

		route.curveTo(callPoint{float64(channel), float64(entry)})
		route.lineTo(callPoint{float64(channel), float64(exit)})
	}

	route.curveTo(callPoint{edge.xTo, float64(end)})

	return route.finish()
}

type packageRouteBuilder struct {
	path       []byte
	points     []callPoint
	candidates []callPoint
}

func (r *packageRouteBuilder) curveTo(end callPoint) {
	start := r.points[len(r.points)-1]
	mid := (start.y + end.y) / 2
	a, b := callPoint{start.x, mid}, callPoint{end.x, mid}
	r.path = appendCallCurve(r.path, a, b, end)
	points := sampleCallCurve(start, a, b, end)
	r.points = append(r.points, points[1:]...)
	positions := callLabelPositions(points)
	r.candidates = append(r.candidates, positions[:]...)
}

func (r *packageRouteBuilder) lineTo(end callPoint) {
	start := r.points[len(r.points)-1]
	r.path = end.appendSVG(r.path, " L")
	r.points = append(r.points, end)
	r.candidates = append(r.candidates, callLinePositions(start, end)...)
}

func (r *packageRouteBuilder) finish() callRoute {
	const maxLabelPositions = 24

	mid := (r.points[0].y + r.points[len(r.points)-1].y) / 2
	slices.SortStableFunc(r.candidates, func(a, b callPoint) int {
		return cmp.Compare(math.Abs(a.y-mid), math.Abs(b.y-mid))
	})

	return newCallRoute(string(r.path), r.points, r.candidates[:min(maxLabelPositions, len(r.candidates))])
}
