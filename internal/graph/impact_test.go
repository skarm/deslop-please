package graph_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/skarm/deslop-please/internal/graph"
)

func TestDependents(t *testing.T) {
	t.Parallel()
	builder, err := graph.NewBuilder("test", graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"D", "Z", "A", "C", "B"} {
		if err := builder.AddNode(graph.Node{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	for _, edge := range []graph.EdgeKey{
		{From: "D", To: "B", Kind: "call", Certainty: graph.Direct},
		{From: "D", To: "C", Kind: "call", Certainty: graph.Direct},
		{From: "C", To: "Z", Kind: "call", Certainty: graph.Direct},
		{From: "B", To: "Z", Kind: "call", Certainty: graph.Direct},
		{From: "B", To: "Z", Kind: "read", Certainty: graph.Direct},
		{From: "A", To: "Z", Kind: "call", Certainty: graph.Inferred},
		{From: "Z", To: "D", Kind: "call", Certainty: graph.Direct},
	} {
		if err := builder.AddEdge(edge, graph.Site{}); err != nil {
			t.Fatal(err)
		}
	}
	g, err := builder.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	direct := [][]string{{"B", "Z"}, {"C", "Z"}}
	for _, tc := range []struct {
		name                 string
		depth, results, work int
		want                 graph.DependentPaths
	}{
		{"shortest stable witness and cycle", 3, 3, 7, graph.DependentPaths{
			Paths: [][]string{{"B", "Z"}, {"C", "Z"}, {"D", "B", "Z"}}, Unresolved: true,
		}},
		{"exact result limit within depth", 1, 2, 7, graph.DependentPaths{Paths: direct, Unresolved: true}},
		{"extra dependent", 2, 2, 7, graph.DependentPaths{Paths: direct, Unresolved: true, LimitReached: true}},
		{"uncertain and duplicate edges consume budget", 2, 3, 4, graph.DependentPaths{
			Paths: direct, Unresolved: true, WorkExhausted: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := g.Dependents(t.Context(), "Z", tc.depth, tc.results, tc.work)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Dependents = %+v, %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func TestDependentsObservesCancellationWithOnlyUncertainEdges(t *testing.T) {
	t.Parallel()
	b := makeBuilder(t, graph.Limits{}, graph.Node{ID: "root"}, graph.Node{ID: "caller"})
	addEdge(t, b, graph.EdgeKey{From: "caller", To: "root", Kind: "call", Certainty: graph.Inferred}, graph.Site{})
	g := buildGraph(t, t.Context(), b)
	ctx, cancel := context.WithCancel(t.Context())
	// The first check observes a live context. Cancel before the search can
	// return after examining the only incoming edge.
	_, err := g.Dependents(cancelOnCheck{Context: ctx, cancel: cancel}, "root", 1, 1, 1)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Dependents error = %v, want canceled", err)
	}
}

type cancelOnCheck struct {
	context.Context
	cancel context.CancelFunc
}

func (c cancelOnCheck) Err() error {
	err := c.Context.Err()
	c.cancel()
	return err
}
