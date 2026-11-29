// Package graph represents directed dependencies in one build profile.
package graph

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
)

// ErrLimit indicates that a graph size or observation count exceeded its limit.
// Callers must treat the affected analysis as incomplete.
var ErrLimit = errors.New("graph size limit exceeded")

// Limits caps graph size and the number of retained source sites per edge.
type Limits struct {
	Nodes        int
	Edges        int
	SitesPerEdge int
}

// Node represents an endpoint. Context-only nodes can support reachable-path
// evidence without being an independent subject of a scoped analysis.
type Node struct {
	ID          string `json:"id"`
	Package     string `json:"package,omitempty"`
	Module      string `json:"module,omitempty"`
	External    bool   `json:"external,omitempty"`
	ContextOnly bool   `json:"contextOnly,omitempty"`
}

// Certainty describes how directly the analysis established a relationship.
type Certainty string

// Direct, Inferred, and Unknown are the supported edge certainty values.
const (
	Direct   Certainty = "direct"
	Inferred Certainty = "inferred"
	Unknown  Certainty = "unknown"
)

// EdgeKey identifies a directed relationship. A kind and certainty remain
// distinct even when multiple relationships have the same endpoints.
type EdgeKey struct {
	From      string    `json:"from" yaml:"from"`
	To        string    `json:"to" yaml:"to"`
	Kind      string    `json:"kind" yaml:"kind"`
	Certainty Certainty `json:"certainty" yaml:"certainty"`
}

// Site identifies where an edge was observed. Source positions are physical
// and repository-relative, with one-based lines and columns. A projected site
// may identify the original endpoints even when no position is available.
// The zero value represents an observation without a site.
type Site struct {
	Path   string `json:"path,omitempty" yaml:"path,omitempty"`
	Line   int    `json:"line,omitempty" yaml:"line,omitempty"`
	Column int    `json:"column,omitempty" yaml:"column,omitempty"`
	Origin string `json:"origin,omitempty" yaml:"origin,omitempty"`
	Target string `json:"target,omitempty" yaml:"target,omitempty"`
}

// Edge aggregates observations of a relationship. Count includes observations
// without a retained source site.
type Edge struct {
	EdgeKey        `yaml:",inline"`
	Count          int    `json:"count" yaml:"count"`
	Sites          []Site `json:"sites,omitempty" yaml:"sites,omitempty"`
	SitesTruncated bool   `json:"sitesTruncated,omitempty" yaml:"sitesTruncated,omitempty"`
}

// Builder collects nodes and observed relationships. It can be reused after
// Build. An already built Graph is unaffected by subsequent changes.
type Builder struct {
	observationRules
	profile string
	edges   map[EdgeKey]*Edge
}

type observationRules struct {
	limits Limits
	nodes  map[string]Node
}

// NewBuilder accepts one build profile. Zero limits select 200,000 nodes,
// 500,000 distinct typed edges and eight retained sites per edge.
func NewBuilder(profile string, limits Limits) (*Builder, error) {
	rules, err := newObservationRules(profile, limits)
	if err != nil {
		return nil, err
	}

	return &Builder{observationRules: rules, profile: profile, edges: make(map[EdgeKey]*Edge)}, nil
}

func newObservationRules(profile string, limits Limits) (observationRules, error) {
	const (
		defaultNodeLimit    = 200_000
		defaultEdgeLimit    = 500_000
		defaultSitesPerEdge = 8
	)

	if profile == "" {
		return observationRules{}, errors.New("graph requires a build profile")
	}

	if limits.Nodes < 0 || limits.Edges < 0 || limits.SitesPerEdge < 0 {
		return observationRules{}, errors.New("graph limits must be nonnegative")
	}

	if limits.Nodes == 0 {
		limits.Nodes = defaultNodeLimit
	}

	if limits.Edges == 0 {
		limits.Edges = defaultEdgeLimit
	}

	if limits.SitesPerEdge == 0 {
		limits.SitesPerEdge = defaultSitesPerEdge
	}

	return observationRules{limits: limits, nodes: make(map[string]Node)}, nil
}

// AddNode registers an endpoint. Repeated nodes must agree on metadata.
func (b *observationRules) AddNode(node Node) error {
	if node.ID == "" {
		return errors.New("graph node requires an ID")
	}

	if existing, ok := b.nodes[node.ID]; ok {
		if existing != node {
			return errors.New("graph node has conflicting metadata")
		}

		return nil
	}

	if len(b.nodes) >= b.limits.Nodes {
		return fmt.Errorf("%w: nodes", ErrLimit)
	}

	b.nodes[node.ID] = node

	return nil
}

// AddEdge records one observation. Both endpoints must have been registered.
// The graph keeps an exact observation count and the earliest distinct sites
// in canonical order. Site truncation leaves the topology and count intact.
func (b *Builder) AddEdge(key EdgeKey, site Site) error {
	if site == (Site{}) {
		return b.mergeEdge(key, 1, nil, false)
	}

	return b.mergeEdge(key, 1, []Site{site}, false)
}

// MergeEdge folds observed relationships into the edge identified by data.
// It preserves the observation count when only bounded source sites are
// available. A projected site may name the original endpoints.
func (b *Builder) MergeEdge(data Edge) error {
	return b.mergeEdge(data.EdgeKey, data.Count, data.Sites, data.SitesTruncated)
}

// Pass the key separately so AddEdge's temporary site slice can stay on the stack.
func (b *Builder) mergeEdge(key EdgeKey, count int, sites []Site, sitesTruncated bool) error {
	if err := b.validateEdge(key, count, sites); err != nil {
		return err
	}

	edge, err := b.edge(key)
	if err != nil {
		return err
	}

	if edge.Count > math.MaxInt-count {
		return fmt.Errorf("%w: edge observations", ErrLimit)
	}

	edge.Count += count

	edge.SitesTruncated = edge.SitesTruncated || sitesTruncated
	for _, site := range sites {
		b.addSite(edge, site)
	}

	return nil
}

func (b *observationRules) validateEdge(key EdgeKey, count int, sites []Site) error {
	if key.Kind == "" {
		return errors.New("graph edge requires a kind")
	}

	switch key.Certainty {
	case Direct, Inferred, Unknown:
	default:
		return errors.New("graph edge requires a valid certainty")
	}

	if _, ok := b.nodes[key.From]; !ok {
		return errors.New("graph edge has an unknown source")
	}

	if _, ok := b.nodes[key.To]; !ok {
		return errors.New("graph edge has an unknown target")
	}

	if count <= 0 || count < len(sites) {
		return errors.New("graph edge has an invalid observation count")
	}

	for _, site := range sites {
		hasLocation := site.Path != "" && site.Line > 0 && site.Column > 0
		noLocation := site.Path == "" && site.Line == 0 && site.Column == 0
		hasEndpoints := site.Origin != "" && site.Target != ""

		noEndpoints := site.Origin == "" && site.Target == ""
		if !(hasLocation && (hasEndpoints || noEndpoints) || noLocation && hasEndpoints) {
			return errors.New("graph site requires a valid source position or original endpoints")
		}
	}

	return nil
}

func (b *Builder) edge(key EdgeKey) (*Edge, error) {
	if edge := b.edges[key]; edge != nil {
		return edge, nil
	}

	if len(b.edges) >= b.limits.Edges {
		return nil, fmt.Errorf("%w: edges", ErrLimit)
	}

	edge := &Edge{EdgeKey: key}
	b.edges[key] = edge

	return edge, nil
}

func (b *Builder) addSite(edge *Edge, site Site) {
	i, exists := slices.BinarySearchFunc(edge.Sites, site, compareSites)
	if exists {
		return
	}

	if len(edge.Sites) < b.limits.SitesPerEdge {
		edge.Sites = slices.Insert(edge.Sites, i, site)
		return
	}

	edge.SitesTruncated = true
	if i < len(edge.Sites) {
		copy(edge.Sites[i+1:], edge.Sites[i:])
		edge.Sites[i] = site
	}
}

func compareSites(a, b Site) int {
	if a.Path == "" && b.Path != "" {
		return 1
	}

	if a.Path != "" && b.Path == "" {
		return -1
	}

	return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column),
		cmp.Compare(a.Origin, b.Origin), cmp.Compare(a.Target, b.Target))
}

func compareEdges(a, b Edge) int {
	if c := cmp.Compare(a.From, b.From); c != 0 {
		return c
	}

	if c := cmp.Compare(a.To, b.To); c != 0 {
		return c
	}

	if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
		return c
	}

	return cmp.Compare(a.Certainty, b.Certainty)
}

// Graph owns an immutable, canonically ordered snapshot. Its methods may be
// called concurrently. Returned slices do not alias the snapshot.
type Graph struct {
	profile string
	limits  Limits
	nodes   []Node
	edges   []Edge
	ids     map[string]int
	out     [][]arc
	in      [][]arc
}

type arc struct {
	node int
	edge int
}

func cloneEdge(edge Edge) Edge {
	edge.Sites = slices.Clone(edge.Sites)
	return edge
}

// Build normalizes the snapshot and indexes both traversal directions.
func (b *Builder) Build(ctx context.Context) (*Graph, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	g := &Graph{
		profile: b.profile,
		limits:  b.limits,
		nodes:   make([]Node, 0, len(b.nodes)),
		edges:   make([]Edge, 0, len(b.edges)),
		ids:     make(map[string]int, len(b.nodes)),
		out:     make([][]arc, len(b.nodes)),
		in:      make([][]arc, len(b.nodes)),
	}
	for _, node := range b.nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		g.nodes = append(g.nodes, node)
	}

	slices.SortFunc(g.nodes, func(a, b Node) int { return cmp.Compare(a.ID, b.ID) })

	for i, node := range g.nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		g.ids[node.ID] = i
	}

	siteCount := 0

	for _, edge := range b.edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		siteCount += len(edge.Sites)
		g.edges = append(g.edges, *edge)
	}
	// Keep the snapshot independent of the builder with one backing array
	// for its retained sites.
	if siteCount > 0 {
		sites := make([]Site, siteCount)

		for i := range g.edges {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			edge := &g.edges[i]
			if n := len(edge.Sites); n != 0 {
				copy(sites[:n], edge.Sites)
				edge.Sites, sites = sites[:n:n], sites[n:]
			}
		}
	}

	slices.SortFunc(g.edges, compareEdges)

	if err := g.indexArcs(ctx); err != nil {
		return nil, err
	}

	return g, nil
}

func (g *Graph) indexArcs(ctx context.Context) error {
	if len(g.edges) == 0 {
		return ctx.Err()
	}

	outgoing := make([]arc, len(g.edges))
	incoming := make([]arc, len(g.edges))
	incomingCount := make([]int, len(g.nodes))
	// Edges of the same source are consecutive in canonical order.
	start, source := 0, -1

	for i, edge := range g.edges {
		if err := ctx.Err(); err != nil {
			return err
		}

		from, to := g.ids[edge.From], g.ids[edge.To]
		if from != source {
			if source >= 0 {
				g.out[source] = outgoing[start:i:i]
			}

			start, source = i, from
		}

		outgoing[i] = arc{node: to, edge: i}
		incomingCount[to]++
	}

	g.out[source] = outgoing[start:]

	for to, count := range incomingCount {
		if count != 0 {
			g.in[to], incoming = incoming[:0:count], incoming[count:]
		}
	}

	for from, links := range g.out {
		if err := ctx.Err(); err != nil {
			return err
		}

		for i, link := range links {
			if i%edgesPerCancellationCheck == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}

			g.in[link.node] = append(g.in[link.node], arc{node: from, edge: link.edge})
		}
	}

	return ctx.Err()
}

// Profile returns the build profile used to construct the graph.
func (g *Graph) Profile() string { return g.profile }

// Node looks up an endpoint by ID.
func (g *Graph) Node(id string) (Node, bool) {
	i, ok := g.ids[id]
	if !ok {
		return Node{}, false
	}

	return g.nodes[i], true
}

// Nodes returns all nodes in ID order.
func (g *Graph) Nodes() []Node { return slices.Clone(g.nodes) }

// Edges returns all typed relationships in canonical key order.
func (g *Graph) Edges() []Edge {
	edges := make([]Edge, len(g.edges))
	for i, edge := range g.edges {
		edges[i] = cloneEdge(edge)
	}

	return edges
}

// Outgoing returns typed edges from id, ordered by target ID, kind, and certainty.
func (g *Graph) Outgoing(id string) []Edge { return g.incidentEdges(id, g.out) }

// Incoming returns typed edges to id, ordered by source ID, kind, and certainty.
func (g *Graph) Incoming(id string) []Edge { return g.incidentEdges(id, g.in) }

func (g *Graph) incidentEdges(id string, direction [][]arc) []Edge {
	i, ok := g.ids[id]
	if !ok {
		return nil
	}

	edges := make([]Edge, 0, len(direction[i]))
	for _, link := range direction[i] {
		edges = append(edges, cloneEdge(g.edges[link.edge]))
	}

	return edges
}

// Successors returns distinct immediate targets in ID order.
func (g *Graph) Successors(id string) []string { return g.neighborIDs(id, g.out) }

// Predecessors returns distinct immediate sources in ID order.
func (g *Graph) Predecessors(id string) []string { return g.neighborIDs(id, g.in) }

func (g *Graph) neighborIDs(id string, direction [][]arc) []string {
	i, ok := g.ids[id]
	if !ok {
		return nil
	}

	nodes := make([]string, 0, len(direction[i]))

	last := -1
	for _, link := range direction[i] {
		if link.node != last {
			nodes = append(nodes, g.nodes[link.node].ID)
			last = link.node
		}
	}

	return nodes
}
