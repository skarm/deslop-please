package graph

import (
	"cmp"
	"context"
	"errors"
	"slices"
)

const edgesPerCancellationCheck = 1_024

// StronglyConnected returns strongly connected components ordered by their
// smallest member ID, with members ordered by ID within each component.
// It uses iterative Kosaraju traversal in O(V+E) time.
func (g *Graph) StronglyConnected(ctx context.Context) ([][]string, error) {
	labels, count, err := g.strongLabels(ctx)
	if err != nil {
		return nil, err
	}

	return g.components(ctx, labels, count)
}

type frame struct {
	node int
	next int
}

func (g *Graph) strongLabels(ctx context.Context) ([]int, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}

	finish, err := g.finishingOrder(ctx)
	if err != nil {
		return nil, 0, err
	}

	labels := make([]int, len(g.nodes))
	count := 0

	var stack []int

	for _, node := range slices.Backward(finish) {
		if labels[node] != 0 {
			continue
		}

		count++

		stack, err = g.labelReachable(ctx, node, count, labels, stack, false)
		if err != nil {
			return nil, 0, err
		}
	}

	return labels, count, ctx.Err()
}

func (g *Graph) finishingOrder(ctx context.Context) ([]int, error) {
	seen := make([]bool, len(g.nodes))
	finish := make([]int, 0, len(g.nodes))

	var frames []frame

	for i := range g.nodes {
		if seen[i] {
			continue
		}

		seen[i] = true

		frames = append(frames, frame{node: i})
		for len(frames) > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			last := len(frames) - 1

			current := &frames[last]
			if current.next == len(g.out[current.node]) {
				finish = append(finish, current.node)
				frames = frames[:last]

				continue
			}

			next := g.out[current.node][current.next].node

			current.next++
			if !seen[next] {
				seen[next] = true
				frames = append(frames, frame{node: next})
			}
		}
	}

	return finish, nil
}

// labelReachable follows incoming edges, and outgoing edges for a weak component.
func (g *Graph) labelReachable(ctx context.Context, root, label int, labels, stack []int, bothDirections bool) ([]int, error) {
	stack = append(stack, root)
	labels[root] = label

	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		last := len(stack) - 1
		node := stack[last]
		stack = stack[:last]

		adjacency := [2][]arc{g.in[node]}
		if bothDirections {
			adjacency = [2][]arc{g.out[node], g.in[node]}
		}

		for _, links := range adjacency {
			next, err := labelNeighbors(ctx, links, label, labels, stack)
			if err != nil {
				return nil, err
			}

			stack = next
		}
	}

	return stack, nil
}

func labelNeighbors(ctx context.Context, links []arc, label int, labels, stack []int) ([]int, error) {
	for i, link := range links {
		if i%edgesPerCancellationCheck == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}

		if labels[link.node] == 0 {
			labels[link.node] = label
			stack = append(stack, link.node)
		}
	}

	return stack, nil
}

// WeakComponents returns connected components after ignoring edge direction.
func (g *Graph) WeakComponents(ctx context.Context) ([][]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	labels := make([]int, len(g.nodes))
	count := 0

	var stack []int

	for i := range g.nodes {
		if labels[i] != 0 {
			continue
		}

		count++

		next, err := g.labelReachable(ctx, i, count, labels, stack, true)
		if err != nil {
			return nil, err
		}

		stack = next
	}

	return g.components(ctx, labels, count)
}

// components emits members in the graph's existing ID order. The first
// occurrence of each label sets the component's position in the result.
func (g *Graph) components(ctx context.Context, labels []int, count int) ([][]string, error) {
	result := make([][]string, 0, count)
	index := make([]int, count+1)

	for i, label := range labels {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if index[label] == 0 {
			result = append(result, nil)
			index[label] = len(result)
		}

		position := index[label] - 1
		result[position] = append(result[position], g.nodes[i].ID)
	}

	return result, ctx.Err()
}

// Condensation collapses strongly connected components into a DAG. For each
// component the smallest member ID represents the component. A condensed node
// is external when all its members are external. Cross-component relationship
// counts and bounded sites are carried forward under their original edge kinds.
func (g *Graph) Condensation(ctx context.Context) (*Graph, error) {
	labels, count, err := g.strongLabels(ctx)
	if err != nil {
		return nil, err
	}

	summaries := make([]Node, count+1)

	for i, label := range labels {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if summaries[label].ID == "" {
			summaries[label] = g.nodes[i]
		} else {
			summaries[label].External = summaries[label].External && g.nodes[i].External

			summaries[label].ContextOnly = summaries[label].ContextOnly && g.nodes[i].ContextOnly
			if summaries[label].Package != g.nodes[i].Package {
				summaries[label].Package = ""
			}

			if summaries[label].Module != g.nodes[i].Module {
				summaries[label].Module = ""
			}
		}
	}

	builder, err := NewBuilder(g.profile, g.limits)
	if err != nil {
		return nil, err
	}

	for _, summary := range summaries[1:] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := builder.AddNode(summary); err != nil {
			return nil, err
		}
	}

	for _, original := range g.edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		from := labels[g.ids[original.From]]

		to := labels[g.ids[original.To]]
		if from == to {
			continue
		}

		original.From, original.To = summaries[from].ID, summaries[to].ID
		if err := builder.MergeEdge(original); err != nil {
			return nil, err
		}
	}

	return builder.Build(ctx)
}

// ShortestPath returns endpoints and intervening nodes, breaking ties by node
// ID. A nil path indicates an unreachable destination within maxDepth edges.
// Zero maxDepth searches without a depth limit.
func (g *Graph) ShortestPath(ctx context.Context, from, to string, maxDepth int) ([]string, error) {
	if maxDepth < 0 {
		return nil, errors.New("graph depth limit must be nonnegative")
	}

	source, gotSource := g.ids[from]

	target, gotTarget := g.ids[to]
	if !gotSource || !gotTarget {
		return nil, errors.New("graph path endpoint is unknown")
	}

	return g.shortestPath(ctx, source, target, maxDepth, nil)
}

type visit struct {
	node  int
	depth int
}

func (g *Graph) shortestPath(ctx context.Context, from, to, maxDepth int, allowed map[int]struct{}) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if from == to {
		return []string{g.nodes[from].ID}, nil
	}

	queue := []visit{{node: from}}
	parents := map[int]int{from: from}

	for head := 0; head < len(queue); head++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		current := queue[head]
		if maxDepth > 0 && current.depth == maxDepth {
			continue
		}

		for i, link := range g.out[current.node] {
			if i%edgesPerCancellationCheck == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}

			if _, seen := parents[link.node]; seen {
				continue
			}

			if allowed != nil {
				if _, ok := allowed[link.node]; !ok {
					continue
				}
			}

			parents[link.node] = current.node
			if link.node == to {
				path := g.pathToRoot(to, from, parents)
				slices.Reverse(path)

				return path, ctx.Err()
			}

			queue = append(queue, visit{node: link.node, depth: current.depth + 1})
		}
	}

	return nil, ctx.Err()
}

// pathToRoot follows an already recorded BFS parent chain.
func (g *Graph) pathToRoot(node, root int, parents map[int]int) []string {
	path := []string{g.nodes[node].ID}
	for node != root {
		node = parents[node]
		path = append(path, g.nodes[node].ID)
	}

	return path
}

// Cycle returns one actual closed walk within a component from
// StronglyConnected. Its first and last IDs are the same. A singleton without
// a self-edge has no cycle. For a larger component it tries the first
// non-self edge and finds a shortest return path restricted to that component.
func (g *Graph) Cycle(ctx context.Context, members []string) ([]string, error) {
	allowed, err := g.memberIndices(ctx, members)
	if err != nil {
		return nil, err
	}

	first := len(g.nodes)
	for i := range allowed {
		first = min(first, i)
	}

	if first == len(g.nodes) {
		return nil, nil
	}

	for _, link := range g.out[first] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if _, ok := allowed[link.node]; !ok || (link.node == first && len(allowed) > 1) {
			continue
		}

		return g.closeCycle(ctx, first, link.node, allowed)
	}

	return nil, ctx.Err()
}

// CycleThrough starts with the given edge and takes the shortest return path
// within members. Each endpoint must be in the component.
func (g *Graph) CycleThrough(ctx context.Context, members []string, from, to string) ([]string, error) {
	allowed, err := g.memberIndices(ctx, members)
	if err != nil {
		return nil, err
	}

	source, foundSource := g.ids[from]
	target, foundTarget := g.ids[to]
	_, sourceInside := allowed[source]
	_, targetInside := allowed[target]

	if !foundSource || !foundTarget || !sourceInside || !targetInside {
		return nil, errors.New("graph cycle edge is outside the component")
	}

	_, hasEdge := slices.BinarySearchFunc(g.out[source], target, func(link arc, node int) int {
		return cmp.Compare(link.node, node)
	})
	if !hasEdge {
		return nil, errors.New("graph cycle edge is missing")
	}

	return g.closeCycle(ctx, source, target, allowed)
}

func (g *Graph) closeCycle(ctx context.Context, source, target int, allowed map[int]struct{}) ([]string, error) {
	path, err := g.shortestPath(ctx, target, source, 0, allowed)
	if err != nil || path == nil {
		return nil, err
	}

	return append([]string{g.nodes[source].ID}, path...), nil
}

func (g *Graph) memberIndices(ctx context.Context, members []string) (map[int]struct{}, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	indices := make(map[int]struct{}, min(len(members), len(g.nodes)))
	for _, member := range members {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		i, ok := g.ids[member]
		if !ok {
			return nil, errors.New("graph component contains an unknown node")
		}

		indices[i] = struct{}{}
	}

	return indices, ctx.Err()
}
