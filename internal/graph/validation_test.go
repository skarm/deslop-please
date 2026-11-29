package graph_test

import (
	"errors"
	"testing"

	"github.com/skarm/deslop-please/internal/graph"
)

func TestValidatorEdgeBudget(t *testing.T) {
	t.Parallel()
	v, err := graph.NewValidator("p", graph.Limits{Edges: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.AddNode(graph.Node{ID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := v.AddNode(graph.Node{ID: "b"}); err != nil {
		t.Fatal(err)
	}
	if err := v.AddEdge(testKey("b", "a"), graph.Site{Path: "src.go", Line: 1}); err == nil {
		t.Fatal("accepted an incomplete site")
	}
	for column := 1; column <= 16; column++ {
		if err := v.AddEdge(testKey("a", "b"), graph.Site{Path: "src.go", Line: 1, Column: column}); err != nil {
			t.Fatalf("same edge with a different site consumed budget: %v", err)
		}
	}
	if err := v.AddEdge(testKey("b", "a"), graph.Site{}); !errors.Is(err, graph.ErrLimit) {
		t.Fatalf("edge limit error = %v", err)
	}
}
