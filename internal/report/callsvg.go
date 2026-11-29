package report

import (
	"bufio"
	"cmp"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

const (
	callCardWidth      = 234
	callCardHeight     = 57
	callPortInset      = 22
	callSelfLoopReach  = 27
	callSamplesPerHalf = 4
	callRouteSegments  = 2 * callSamplesPerHalf
)

const (
	callAccentColor   = "#087e83"
	callEdgeColor     = "#617d93"
	callArrowID       = "arrow"
	callStrongArrowID = "strong-arrow"
)

// WriteCallSVG renders a call view as a standalone SVG.
func WriteCallSVG(ctx context.Context, w io.Writer, view index.CallView, status analysis.Status) error {
	const (
		minWidth, minHeight               = 920, 327
		extraWidth, extraHeight           = 80, 175
		contentTop, packageVerticalOffset = 124, 20
		rootedFrameInset                  = 24
	)

	if err := ctx.Err(); err != nil {
		return err
	}

	byPackage := view.Root == ""

	var (
		layout callSVGLayout
		routes []callRoute
	)

	if byPackage {
		var err error

		layout, err = placePackageCalls(ctx, view)
		if err != nil {
			return err
		}

		routes, err = routePackageCalls(ctx, &layout)
		if err != nil {
			return err
		}
	} else {
		layout = layoutCalls(view)

		routes = make([]callRoute, len(layout.edges))
		for i, edge := range layout.edges {
			routes[i] = layout.route(edge)
		}
	}

	badges, hidden, err := layout.badges(ctx, routes, byPackage)
	if err != nil {
		return err
	}

	contentWidth, contentHeight := layout.point(layout.crossExtent+layout.before+layout.after, layout.flowExtent+layout.flowBefore+layout.flowAfter)
	x, y := layout.point(layout.before, layout.flowBefore)
	width := max(minWidth, contentWidth+extraWidth)
	height := max(minHeight, contentHeight+extraHeight)
	x += (width - contentWidth) / 2

	y += contentTop
	if byPackage {
		y -= packageVerticalOffset
		height -= packageVerticalOffset
	}

	title, subtitle, legend := callHeadings(view)
	if hidden {
		legend += " Additional counts are available in edge tooltips."
	}

	out := svgWriter{w: bufio.NewWriter(w)}
	out.printf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-labelledby="title description">
  <title id="title">`, width, height, width, height)
	out.text(title)
	out.printf("</title>\n  <desc id=\"description\">")
	out.text(subtitle + ". " + legend)
	out.printf(`</desc>
  <style>
    text { font-family: system-ui, sans-serif; fill: #142e44; }
    .node-name { font-family: ui-monospace, monospace; font-size: 14px; font-weight: 650; }
    .secondary { font-size: 12px; fill: #405c72; }
    .edge-label { font-size: 12px; font-weight: 650; fill: #245a6d; }
    .edge:hover > .edge-path { stroke: ` + callAccentColor + `; stroke-width: 3px; }
    .node:focus > rect { stroke: ` + callAccentColor + `; stroke-width: 2.5px; }
  </style>
  <defs>
    <marker id="` + callArrowID + `" markerUnits="userSpaceOnUse" markerWidth="7" markerHeight="7" refX="7" refY="3.5" orient="auto"><path d="M0 0L7 3.5L0 7Z" fill="` + callEdgeColor + `"/></marker>
    <marker id="` + callStrongArrowID + `" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" refX="9" refY="4.5" orient="auto"><path d="M0 0L9 4.5L0 9Z" fill="` + callAccentColor + `"/></marker>
  </defs>
`)

	titleX := 58
	if byPackage {
		titleX = 40
		out.printf(`  <rect width="100%%" height="100%%" fill="#fff"/>
  <path d="M%d 100H%d" stroke="#dbe5ed"/>
`, titleX, width-titleX)
	} else {
		out.printf(`  <rect width="100%%" height="100%%" rx="24" fill="#f0f5f8"/>
  <rect x="%d" y="107" width="%d" height="%d" rx="16" fill="#fff" stroke="#dbe5ed"/>
  <rect x="39" y="27" width="5" height="54" rx="2.5" fill="`+callAccentColor+`"/>
`, rootedFrameInset, width-2*rootedFrameInset, height-164)
	}

	out.printf("  <text x=\"%d\" y=\"54\" font-size=\"31\" font-weight=\"700\">", titleX)
	out.text(title)
	out.printf("</text>\n  <text x=\"%d\" y=\"80\" font-size=\"15\" fill=\"#405c72\">", titleX)
	out.text(subtitle)
	out.printf("</text>\n")

	if status != analysis.Complete {
		out.printf(`  <rect x="%d" y="30" width="150" height="31" rx="8" fill="#fff0ce" stroke="#d6b472"/>
  <text x="%d" y="50" font-size="13" font-weight="650">Partial analysis</text>
`, width-190, width-177)
	}

	if len(layout.nodes) == 0 {
		out.printf("  <text x=\"%d\" y=\"192\" text-anchor=\"middle\">No local functions in this scope</text>\n", width/2)
	}

	out.printf("  <g transform=\"translate(%d %d)\">\n", x, y)

	for i, edge := range layout.edges {
		if err := ctx.Err(); err != nil {
			return err
		}

		out.edge(routes[i].path, edge, byPackage)
	}

	for _, badge := range badges {
		out.badge(badge)
	}

	for _, node := range layout.nodes {
		if err := ctx.Err(); err != nil {
			return err
		}

		out.node(&layout, node, view.Root)
	}

	out.printf("  </g>\n  <text x=\"39\" y=\"%d\" font-size=\"14\" fill=\"#405c72\">", height-26)
	out.text(legend)
	out.printf("</text>\n</svg>\n")

	if err := ctx.Err(); err != nil {
		return err
	}

	if out.err != nil {
		return out.err
	}

	if err := out.w.Flush(); err != nil {
		return err
	}

	return ctx.Err()
}

func callHeadings(view index.CallView) (title, subtitle, legend string) {
	if view.Root != "" {
		title = "Function call graph"
		subtitle = "Direct calls within " + strconv.Itoa(view.Depth) + " hops of the root · " +
			strconv.Itoa(len(view.Nodes)) + " nodes · " + strconv.Itoa(len(view.Edges)) + " relationships"

		legend = "Arrows point from caller to callee. Edge tooltips show call sites."
		if len(view.Edges) == 0 {
			legend = "No direct local calls from the root in this scope."
		}
	} else {
		title = "Package call map"

		var between, within int
		for _, edge := range view.Edges {
			between += edge.Count
		}

		for _, node := range view.Nodes {
			within += node.InternalPairs
		}

		subtitle = strconv.Itoa(len(view.Nodes)) + " packages · " + strconv.Itoa(between) + " cross-package pairs · " +
			strconv.Itoa(within) + " within-package pairs"
		legend = "Arrows point from caller to callee. Number and line width show distinct caller–callee pairs."
	}

	return title, subtitle, legend
}

type callSVGNode struct {
	ID            string
	label, detail string
	level, x, y   int
}

type callSVGEdge struct {
	graph.Edge
	from, to         int
	xFrom, xTo       float64
	laneX            int
	exitBend, inBend int
}

type callSVGLayout struct {
	nodes                                  []callSVGNode
	edges                                  []callSVGEdge
	crossExtent, flowExtent, before, after int
	flowBefore, flowAfter                  int
	crossSize, flowSize, crossGap, pitch   int
	horizontal                             bool
}

func layoutCalls(view index.CallView) callSVGLayout {
	nodes := make([]callSVGNode, 0, len(view.Nodes))
	if len(view.Nodes) > 0 {
		common := view.Nodes[0].Package
		for _, node := range view.Nodes[1:] {
			common = sharedCallPackagePath(common, node.Package)
		}

		for _, node := range view.Nodes {
			detail := strings.TrimPrefix(node.Package, common+"/")
			if node.Package == common {
				detail = path.Base(common)
			}

			nodes = append(nodes, callSVGNode{ID: node.ID, label: callFunctionLabel(node), detail: detail, level: node.Depth})
		}
	}

	layout := placeCallNodes(nodes, view.Edges, false)
	if len(layout.nodes) != 0 {
		layout.routeEdges()
	}

	return layout
}

func callFunctionLabel(node index.CallNode) string {
	switch node.Kind {
	case index.SymbolFunc:
		const initIDMarker = "#init:"
		if position := strings.LastIndex(node.ID, initIDMarker); node.Name == "init" && position >= 0 {
			return "init " + node.ID[position+len(initIDMarker):] + " (" + path.Base(node.SourcePath) + ")"
		}
	case index.SymbolMethod:
		return strings.TrimPrefix(node.ID, node.Package+"#method:")
	case index.SymbolClosure:
		label := strings.TrimPrefix(node.ID, node.Package+"#")
		label = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(label, "func:"), "method:"), "file:")

		return strings.ReplaceAll(label, "#closure:", " / closure ")
	}

	return node.Name
}

func sharedCallPackagePath(common, name string) string {
	for common != "" && name != common && !strings.HasPrefix(name, common+"/") {
		end := strings.LastIndexByte(common, '/')
		if end < 0 {
			return ""
		}

		common = common[:end]
	}

	return common
}

func placeCallNodes(nodes []callSVGNode, edges []graph.Edge, byPackage bool) callSVGLayout {
	const (
		callColumnGap, callRowPitch           = 48, 133
		packageCardWidth, packageCardHeight   = 192, 49
		packageColumnGap, packageRowPitch     = 75, 116
		callFlowPadding, packageFlowPadding   = 32, 24
		horizontalCrossGap, horizontalFlowGap = 24, 60
		minHorizontalColumns                  = 5
	)

	layout := callSVGLayout{flowBefore: callFlowPadding, flowAfter: callFlowPadding}

	slices.SortFunc(nodes, func(a, b callSVGNode) int {
		return cmp.Or(cmp.Compare(a.level, b.level), cmp.Compare(a.ID, b.ID))
	})

	rows := make([][]callSVGNode, 0)
	columns := 0

	for _, node := range nodes {
		if len(rows) == 0 || rows[len(rows)-1][0].level != node.level {
			rows = append(rows, nil)
		}

		row := len(rows) - 1
		rows[row] = append(rows[row], node)
		columns = max(columns, len(rows[row]))
	}

	if len(rows) == 0 {
		return layout
	}

	layout.crossSize, layout.flowSize, layout.crossGap, layout.pitch = callCardWidth, callCardHeight, callColumnGap, callRowPitch
	if byPackage {
		layout.crossSize, layout.flowSize, layout.crossGap, layout.pitch = packageCardWidth, packageCardHeight, packageColumnGap, packageRowPitch
		layout.flowBefore, layout.flowAfter = packageFlowPadding, packageFlowPadding
	}
	// Wide rooted graphs read better as columns of callers and callees.
	if !byPackage && columns >= minHorizontalColumns && columns*callCardWidth > len(rows)*callRowPitch*3/2 {
		layout.horizontal = true
		layout.crossSize, layout.flowSize, layout.crossGap, layout.pitch = callCardHeight, callCardWidth, horizontalCrossGap, callCardWidth+horizontalFlowGap
	}

	layout.crossExtent = columns*(layout.crossSize+layout.crossGap) - layout.crossGap
	layout.flowExtent = (len(rows)-1)*layout.pitch + layout.flowSize
	positions := make(map[string]int, len(nodes))

	parents := make(map[string][]string)
	for _, edge := range edges {
		parents[edge.To] = append(parents[edge.To], edge.From)
	}

	for level, row := range rows {
		// Prefer the horizontal position of already placed callers as an
		// ordering hint. Stable IDs break ties and anchor the first layer.
		slices.SortFunc(row, func(a, b callSVGNode) int {
			return cmp.Or(cmp.Compare(layout.callerCenter(parents[a.ID], positions), layout.callerCenter(parents[b.ID], positions)), cmp.Compare(a.ID, b.ID))
		})

		rowWidth := len(row)*(layout.crossSize+layout.crossGap) - layout.crossGap
		for col, node := range row {
			positions[node.ID] = len(layout.nodes)
			node.x = (layout.crossExtent-rowWidth)/2 + col*(layout.crossSize+layout.crossGap)
			node.y = level * layout.pitch
			layout.nodes = append(layout.nodes, node)
		}
	}

	for _, edge := range edges {
		layout.edges = append(layout.edges, callSVGEdge{Edge: edge, from: positions[edge.From], to: positions[edge.To]})
	}

	slices.SortFunc(layout.edges, func(a, b callSVGEdge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})

	return layout
}

// point converts cross/flow coordinates to the SVG's horizontal/vertical axes.
func (l *callSVGLayout) point(cross, flow int) (x, y int) {
	if l.horizontal {
		return flow, cross
	}

	return cross, flow
}

func (l *callSVGLayout) callerCenter(callers []string, positions map[string]int) int {
	var total, count int

	for _, caller := range callers {
		if i, ok := positions[caller]; ok {
			total += l.nodes[i].x
			count++
		}
	}

	if count == 0 {
		return (l.crossExtent - l.crossSize) / 2
	}

	return total / count
}

type callEndpoint struct {
	edge int
	from bool
	x    int
}

type callSpan struct{ start, end int }

func (l *callSVGLayout) routeEdges() {
	const lanePitch, firstLaneInset, sidePadding = 27, 26, 20
	// Every long edge takes a side lane to stay clear of intervening cards.
	// Disjoint layer spans may share the same lane.
	var left, right [][]callSpan

	ports := make([][]callEndpoint, len(l.nodes)*2)
	for i := range l.edges {
		edge := &l.edges[i]

		a, b := l.nodes[edge.from], l.nodes[edge.to]
		if edge.from == edge.to {
			continue
		}

		fromPort, toPort := 2*edge.from+1, 2*edge.to
		if b.y < a.y {
			fromPort, toPort = 2*edge.from, 2*edge.to+1
		}

		ports[fromPort] = append(ports[fromPort], callEndpoint{i, true, b.x})

		ports[toPort] = append(ports[toPort], callEndpoint{i, false, a.x})
		if b.y-a.y == l.pitch {
			continue
		}

		span := callSpan{min(a.y, b.y) / l.pitch, max(a.y, b.y) / l.pitch}

		var lane int
		if a.x+b.x+l.crossSize < l.crossExtent || a.x+b.x+l.crossSize == l.crossExtent && len(left) < len(right) {
			lane = assignCallLane(&left, span)
			edge.laneX = -(lane*lanePitch + firstLaneInset)
		} else {
			lane = assignCallLane(&right, span)
			edge.laneX = l.crossExtent + lane*lanePitch + firstLaneInset
		}
	}

	padding := min(callPortInset, l.crossSize/4)

	for port, ends := range ports {
		slices.SortStableFunc(ends, func(a, b callEndpoint) int { return cmp.Compare(a.x, b.x) })

		for i, end := range ends {
			x := float64(l.nodes[port/2].x+padding) + float64((l.crossSize-2*padding)*(i+1))/float64(len(ends)+1)
			if end.from {
				l.edges[end.edge].xFrom = x
			} else {
				l.edges[end.edge].xTo = x
			}
		}
	}

	l.before, l.after = lanePitch*len(left)+sidePadding, lanePitch*len(right)+sidePadding
	l.spaceLayers()
}

func (l *callSVGLayout) spaceLayers() {
	const bendStart, bendStep, trackClearance, gapClearance, endClearance = 12, 7, 4, 16, 14

	rows := (l.flowExtent-l.flowSize)/l.pitch + 1
	faces := make([][][]callSpan, 2*rows)
	track := func(face, port, lane int) int {
		span := callSpan{min(port, lane) - trackClearance, max(port, lane) + trackClearance}
		return bendStart + bendStep*assignCallLane(&faces[face], span)
	}

	for i := range l.edges {
		edge := &l.edges[i]
		if edge.laneX == 0 {
			continue
		}

		from, to := l.nodes[edge.from].y/l.pitch, l.nodes[edge.to].y/l.pitch

		exit, entry := 2*from+1, 2*to
		if from > to {
			exit, entry = 2*from, 2*to+1
		}

		edge.exitBend = track(exit, int(edge.xFrom), edge.laneX)
		edge.inBend = track(entry, int(edge.xTo), edge.laneX)
	}
	// Reserve room in each gap for the independently assigned tracks on both
	// faces. A busy layer cannot force distant layers to grow.
	depth := func(face int) int {
		if size := len(faces[face]); size != 0 {
			return bendStart + bendStep*(size-1)
		}

		return 0
	}

	y := make([]int, rows)
	for i := 1; i < rows; i++ {
		y[i] = y[i-1] + l.flowSize + max(l.pitch-l.flowSize, depth(2*i-1)+depth(2*i)+gapClearance)
	}

	for i := range l.nodes {
		l.nodes[i].y = y[l.nodes[i].y/l.pitch]
	}

	l.flowExtent = y[rows-1] + l.flowSize
	l.flowBefore = max(l.flowBefore, depth(0)+endClearance)
	l.flowAfter = max(l.flowAfter, depth(2*rows-1)+endClearance)
}

func assignCallLane(lanes *[][]callSpan, span callSpan) int {
	for i, spans := range *lanes {
		if !slices.ContainsFunc(spans, func(other callSpan) bool {
			return span.start <= other.end && other.start <= span.end
		}) {
			(*lanes)[i] = append(spans, span)
			return i
		}
	}

	*lanes = append(*lanes, []callSpan{span})

	return len(*lanes) - 1
}

type svgWriter struct {
	w   *bufio.Writer
	err error
}

func (w *svgWriter) printf(format string, args ...any) {
	if w.err == nil {
		_, w.err = fmt.Fprintf(w.w, format, args...)
	}
}

func (w *svgWriter) text(value string) {
	if w.err == nil {
		w.err = xml.EscapeText(w.w, []byte(SafeText(value)))
	}
}

func (w *svgWriter) node(layout *callSVGLayout, node callSVGNode, root string) {
	const textInset, detailWidth = 12, 29

	x, y := layout.point(node.x, node.y)
	width, height := layout.point(layout.crossSize, layout.flowSize)
	fill, stroke := "#edf4f8", "#a0b8ca"
	titleY, detailY, nameWidth := 23, 43, 23

	if node.ID == root {
		fill, stroke = "#ddf3f2", callAccentColor
	}

	detail := node.detail

	if root == "" {
		fill, stroke = "#f2f6fa", "#b9cada"
		titleY, detailY, nameWidth = 20, 37, 20

		if node.level == 0 {
			fill, stroke = "#e8f5f4", "#8dbfbf"
		}
	}

	if node.ID == root {
		detail = "Root · " + detail
	}

	w.printf("    <g class=\"node\" tabindex=\"0\"><title>")
	w.text(node.ID + " — " + detail)
	w.printf(`</title>
      <rect x="%d" y="%d" width="%d" height="%d" rx="10" fill="%s" stroke="%s" stroke-width="1.2"/>
      <text class="node-name" x="%d" y="%d">`, x, y, width, height, fill, stroke, x+textInset, y+titleY)
	w.text(shortSVGText(node.label, nameWidth))
	w.printf("</text>\n      <text class=\"secondary\" x=\"%d\" y=\"%d\">", x+textInset, y+detailY)
	w.text(shortSVGText(detail, detailWidth))
	w.printf("</text>\n    </g>\n")
}

func shortSVGText(value string, width int) string {
	// Pessimistically count wide non-ASCII letters as two monospace cells.
	tail := width
	for offset, r := range value {
		tail--
		if r >= utf8.RuneSelf {
			tail--
		}

		if tail < 1 {
			return value[:offset] + "…"
		}
	}

	return value
}

func (w *svgWriter) edge(path string, edge callSVGEdge, byPackage bool) {
	const (
		strongEdgeMinPairs = 10
		packageStrokeScale = 0.29
		packageMaxStroke   = 3.2
	)

	color, marker, width := callEdgeColor, callArrowID, 1.4
	if byPackage {
		width = min(packageMaxStroke, 1.0+math.Sqrt(float64(edge.Count))*packageStrokeScale)
		if edge.Count >= strongEdgeMinPairs {
			color, marker = callAccentColor, callStrongArrowID
		}
	}

	kind := "call site(s)"
	if byPackage {
		kind = "caller–callee pair(s)"
	}

	w.printf("    <g class=\"edge\"><title>")
	// Use XML character references for the tooltip's line breaks. The text
	// writer replaces control characters in source-derived values.
	w.text(edge.From + " → " + edge.To)
	w.printf("&#10;%d %s", edge.Count, kind)

	for _, site := range edge.Sites {
		w.printf("&#10;")
		w.text(site.Path + ":" + strconv.Itoa(site.Line) + ":" + strconv.Itoa(site.Column))
	}

	if edge.SitesTruncated {
		w.printf("&#10;Additional positions omitted.")
	}

	w.printf(`</title>
      <path d="%s" fill="none" stroke="transparent" stroke-width="9" pointer-events="stroke"/>
`, path)
	// Make crossings on orthogonal routes visible. Curved fan-out edges
	// can share close ports, where a white stroke would erase neighbors.
	if edge.laneX != 0 {
		w.printf(`      <path d="%s" fill="none" stroke="#fff" stroke-width="%.2f" pointer-events="none"/>
`, path, width+2.4)
	}

	w.printf(`      <path class="edge-path" d="%s" fill="none" stroke="%s" stroke-width="%.2f" marker-end="url(#%s)"/>
`, path, color, width, marker)
	w.printf("    </g>\n")
}

type callPoint struct{ x, y float64 }

// appendSVG appends an SVG path command and its coordinate pair.
func (p callPoint) appendSVG(dst []byte, command string) []byte {
	dst = append(dst, command...)
	dst = strconv.AppendFloat(dst, p.x, 'f', 2, 64)
	dst = append(dst, ' ')

	return strconv.AppendFloat(dst, p.y, 'f', 2, 64)
}

func appendCallCurve(dst []byte, first, second, end callPoint) []byte {
	dst = first.appendSVG(dst, " C")
	dst = second.appendSVG(dst, " ")

	return end.appendSVG(dst, " ")
}

type callBox struct{ left, top, right, bottom float64 }

func (b callBox) overlaps(other callBox) bool {
	return b.left <= other.right && b.right >= other.left && b.top <= other.bottom && b.bottom >= other.top
}

func (b callBox) overlapsAny(candidates []callBox) bool {
	return slices.ContainsFunc(candidates, b.overlaps)
}

type callRoute struct {
	path           string
	labelPositions []callPoint
	bounds         callBox
	segments       []callBox
}

func newCallRoute(path string, points, labelPositions []callPoint) callRoute {
	// Allow for the visible edge stroke and rounding in curve samples.
	const edgeClearance = 3

	route := callRoute{path: path, labelPositions: labelPositions, segments: make([]callBox, 0, len(points)-1)}
	for i, p := range points[1:] {
		q := points[i]

		box := callBox{
			min(p.x, q.x) - edgeClearance, min(p.y, q.y) - edgeClearance,
			max(p.x, q.x) + edgeClearance, max(p.y, q.y) + edgeClearance,
		}
		if i == 0 {
			route.bounds = box
		} else {
			b := route.bounds
			route.bounds = callBox{min(b.left, box.left), min(b.top, box.top), max(b.right, box.right), max(b.bottom, box.bottom)}
		}

		route.segments = append(route.segments, box)
	}

	return route
}

func callLinePositions(a, b callPoint) []callPoint {
	var points [callRouteSegments + 1]callPoint
	for i := 1; i < callRouteSegments; i++ {
		step := float64(i)
		points[i] = callPoint{a.x + (b.x-a.x)*step/callRouteSegments, a.y + (b.y-a.y)*step/callRouteSegments}
	}

	positions := callLabelPositions(points[:])

	return positions[:]
}

func sampleCallCurve(a, b, c, d callPoint) []callPoint {
	points := make([]callPoint, callRouteSegments+1)
	for i := range points {
		t := float64(i) / callRouteSegments
		s := 1 - t
		aa, bb, cc, dd := s*s*s, 3*s*s*t, 3*s*t*t, t*t*t
		points[i] = callPoint{
			aa*a.x + bb*b.x + cc*c.x + dd*d.x,
			aa*a.y + bb*b.y + cc*c.y + dd*d.y,
		}
	}

	return points
}

// callLabelPositions tries the center first and alternates sides toward the endpoints.
func callLabelPositions(points []callPoint) [callRouteSegments - 1]callPoint {
	positions := [callRouteSegments - 1]callPoint{points[callSamplesPerHalf]}
	for offset := 1; offset < callSamplesPerHalf; offset++ {
		positions[2*offset-1] = points[callSamplesPerHalf-offset]
		positions[2*offset] = points[callSamplesPerHalf+offset]
	}

	return positions
}

func (l *callSVGLayout) route(edge callSVGEdge) callRoute {
	a, b := l.nodes[edge.from], l.nodes[edge.to]
	point := func(cross float64, flow int) callPoint {
		if l.horizontal {
			return callPoint{float64(flow), cross}
		}

		return callPoint{cross, float64(flow)}
	}

	if edge.from == edge.to {
		far := float64(a.x + l.crossSize)
		start, end := a.y+l.flowSize*2/3, a.y+l.flowSize/3

		return callCurve(point(far, start), point(far+callSelfLoopReach, start), point(far+callSelfLoopReach, end), point(far, end))
	}

	start, end := a.y+l.flowSize, b.y
	if edge.laneX == 0 {
		middle := (start + end) / 2
		p0, p1, p2, p3 := point(edge.xFrom, start), point(edge.xFrom, middle), point(edge.xTo, middle), point(edge.xTo, end)

		return callCurve(p0, p1, p2, p3)
	}

	exit, entry := start+edge.exitBend, end-edge.inBend
	if b.y < a.y {
		start, end = a.y, b.y+l.flowSize
		exit, entry = start-edge.exitBend, end+edge.inBend
	}

	p0, p1 := point(edge.xFrom, start), point(edge.xFrom, exit)
	p2, p3 := point(float64(edge.laneX), exit), point(float64(edge.laneX), entry)
	p4, p5 := point(edge.xTo, entry), point(edge.xTo, end)
	points := []callPoint{p0, p1, p2, p3, p4, p5}

	var pathBuffer [128]byte

	path := p0.appendSVG(pathBuffer[:0], "M")
	for _, point := range points[1:] {
		path = point.appendSVG(path, " L")
	}

	return newCallRoute(string(path), points, callLinePositions(p2, p3))
}

func callCurve(a, b, c, d callPoint) callRoute {
	var pathBuffer [96]byte

	path := appendCallCurve(a.appendSVG(pathBuffer[:0], "M"), b, c, d)
	points := sampleCallCurve(a, b, c, d)
	positions := callLabelPositions(points)

	return newCallRoute(string(path), points, positions[:])
}

type callBadge struct {
	box    callBox
	center callPoint
	label  string
}

func (l *callSVGLayout) badges(ctx context.Context, routes []callRoute, byPackage bool) ([]callBadge, bool, error) {
	const (
		cardClearance      = 3
		badgeSidePadding   = 4
		badgeCharHalfWidth = 4
		badgeHalfHeight    = 9
	)

	occupied := make([]callBox, 0, len(l.nodes)+len(l.edges))

	width, height := l.point(l.crossSize, l.flowSize)
	for _, node := range l.nodes {
		x, y := l.point(node.x, node.y)
		occupied = append(occupied, callBox{
			float64(x - cardClearance), float64(y - cardClearance),
			float64(x + width + cardClearance), float64(y + height + cardClearance),
		})
	}

	var badges []callBadge

	hidden := false

	for i, edge := range l.edges {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		if !byPackage && edge.Count <= 1 {
			continue
		}

		label := strconv.Itoa(edge.Count)
		if !byPackage {
			label = "×" + label
		}

		halfWidth := float64(badgeSidePadding + badgeCharHalfWidth*len(label))
		placed := false

		for _, p := range routes[i].labelPositions {
			box := callBox{p.x - halfWidth, p.y - badgeHalfHeight, p.x + halfWidth, p.y + badgeHalfHeight}
			if box.overlapsAny(occupied) || callBadgeCrossesEdge(box, routes, i) {
				continue
			}

			badges = append(badges, callBadge{box, p, label})
			occupied = append(occupied, box)
			placed = true

			break
		}

		hidden = hidden || !placed
	}

	return badges, hidden, ctx.Err()
}

func callBadgeCrossesEdge(box callBox, routes []callRoute, owner int) bool {
	for i, route := range routes {
		if i != owner && box.overlaps(route.bounds) && box.overlapsAny(route.segments) {
			return true
		}
	}

	return false
}

func (w *svgWriter) badge(badge callBadge) {
	box := badge.box
	w.printf(`    <g pointer-events="none">
      <rect x="%.2f" y="%.2f" width="%.0f" height="%.0f" rx="5" fill="#fff" stroke="#dbe5ed"/>
      <text class="edge-label" text-anchor="middle" x="%.2f" y="%.2f">`, box.left, box.top, box.right-box.left, box.bottom-box.top, badge.center.x, badge.center.y+4)
	w.text(badge.label)
	w.printf("</text>\n    </g>\n")
}
