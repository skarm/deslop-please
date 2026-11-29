package graph

import "context"

// Degrees holds counts of incoming and outgoing neighbors by ownership.
type Degrees struct {
	In          int `json:"in"`
	Out         int `json:"out"`
	InternalIn  int `json:"internalIn"`
	InternalOut int `json:"internalOut"`
	ExternalIn  int `json:"externalIn"`
	ExternalOut int `json:"externalOut"`
}

// Degrees counts distinct neighbors and classifies each by its ownership.
// A self-edge contributes one to each direction.
func (g *Graph) Degrees(id string) (Degrees, bool) {
	i, ok := g.ids[id]
	if !ok {
		return Degrees{}, false
	}

	internalIn, externalIn := g.degree(g.in[i])
	internalOut, externalOut := g.degree(g.out[i])

	return Degrees{
		In:          internalIn + externalIn,
		Out:         internalOut + externalOut,
		InternalIn:  internalIn,
		InternalOut: internalOut,
		ExternalIn:  externalIn,
		ExternalOut: externalOut,
	}, true
}

func (g *Graph) degree(links []arc) (internal, external int) {
	last := -1
	for _, link := range links {
		if link.node == last {
			continue
		}

		if g.nodes[link.node].External {
			external++
		} else {
			internal++
		}

		last = link.node
	}

	return
}

// Metrics describes the size and connectivity of an induced subgraph.
type Metrics struct {
	Nodes       int     `json:"nodes"`
	Edges       int     `json:"edges"`
	Density     float64 `json:"density"`
	Reciprocity float64 `json:"reciprocity"`
}

// Metrics measures the subgraph induced by members. Relations with the same
// endpoints count once and self-edges are excluded. Density is E/(N*(N-1)).
// Reciprocity is the fraction of directed edges with a reverse edge. A zero
// denominator gives zero in either metric.
func (g *Graph) Metrics(ctx context.Context, members []string) (Metrics, error) {
	allowed, err := g.memberIndices(ctx, members)
	if err != nil {
		return Metrics{}, err
	}

	result := Metrics{Nodes: len(allowed)}
	reciprocal := 0

	for from := range allowed {
		if err := ctx.Err(); err != nil {
			return Metrics{}, err
		}

		incoming := g.in[from]
		reverse := 0
		last := -1

		for i, link := range g.out[from] {
			if i%edgesPerCancellationCheck == 0 {
				if err := ctx.Err(); err != nil {
					return Metrics{}, err
				}
			}

			to := link.node
			if to == last {
				continue
			}

			last = to
			if _, ok := allowed[to]; !ok || to == from {
				continue
			}

			result.Edges++

			for reverse < len(incoming) && incoming[reverse].node < to {
				reverse++
			}

			if reverse < len(incoming) && incoming[reverse].node == to {
				reciprocal++
			}
		}
	}

	if result.Nodes > 1 {
		n := float64(result.Nodes)
		result.Density = float64(result.Edges) / (n * (n - 1))
	}

	if result.Edges > 0 {
		result.Reciprocity = float64(reciprocal) / float64(result.Edges)
	}

	return result, ctx.Err()
}
