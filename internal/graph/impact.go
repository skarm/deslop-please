package graph

import (
	"context"
	"errors"
)

// DependentPaths describes the observed reverse reachability of a node.
// Paths run from the dependent to the queried node, in discovery order.
type DependentPaths struct {
	Paths [][]string
	// LimitReached reports whether the search found more dependents than it could return.
	LimitReached bool
	// Unresolved reports whether the search encountered an inferred or unknown edge.
	Unresolved bool
	// WorkExhausted reports whether the search ran out of its edge budget.
	WorkExhausted bool
}

// Dependents searches direct incoming edges in breadth-first order with
// stable ties. Each retained dependent has a shortest path within maxDepth.
// An extra dependent signals a result limit. Every examined typed edge,
// including an uncertain or duplicate relationship, counts toward maxEdges.
func (g *Graph) Dependents(ctx context.Context, target string, maxDepth, maxResults, maxEdges int) (DependentPaths, error) {
	var result DependentPaths

	root, ok := g.ids[target]
	if !ok {
		return result, errors.New("dependent search target is unknown")
	}

	if maxDepth < 1 || maxResults < 1 || maxEdges < 1 {
		return result, errors.New("dependent search limits must be positive")
	}

	queue := []visit{{node: root}}
	parents := map[int]int{root: root}
	work := 0

	for head := 0; head < len(queue); head++ {
		if err := ctx.Err(); err != nil {
			return result, err
		}

		current := queue[head]
		if current.depth == maxDepth {
			continue
		}

		for i, link := range g.in[current.node] {
			if i%edgesPerCancellationCheck == 0 {
				if err := ctx.Err(); err != nil {
					return result, err
				}
			}

			work++
			if work > maxEdges {
				result.WorkExhausted = true
				return result, ctx.Err()
			}

			if g.edges[link.edge].Certainty != Direct {
				result.Unresolved = true
				continue
			}

			if _, seen := parents[link.node]; seen {
				continue
			}

			if len(result.Paths) == maxResults {
				result.LimitReached = true
				return result, ctx.Err()
			}

			parents[link.node] = current.node
			queue = append(queue, visit{node: link.node, depth: current.depth + 1})

			result.Paths = append(result.Paths, g.pathToRoot(link.node, root, parents))
		}
	}

	return result, ctx.Err()
}
