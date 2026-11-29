package report

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
)

// WriteDOT renders the directed graph as Graphviz DOT with labeled relationships.
func WriteDOT(w io.Writer, kind string, g *graph.Graph, status analysis.Status) error {
	if _, err := fmt.Fprintf(w, "digraph %s {\n  graph [label=%s];\n", dotQuote(kind), dotQuote(string(status))); err != nil {
		return err
	}

	nodes := g.Nodes()

	ids := make(map[string]int, len(nodes))
	for i, node := range nodes {
		ids[node.ID] = i
		if _, err := fmt.Fprintf(w, "  n%d [label=%s];\n", i, dotQuote(node.ID)); err != nil {
			return err
		}
	}

	for _, edge := range g.Edges() {
		label := edge.Kind + " (" + string(edge.Certainty) + ") ×" + strconv.Itoa(edge.Count)
		if _, err := fmt.Fprintf(w, "  n%d -> n%d [label=%s];\n", ids[edge.From], ids[edge.To], dotQuote(label)); err != nil {
			return err
		}
	}

	_, err := io.WriteString(w, "}\n")

	return err
}

func dotQuote(s string) string {
	s = SafeText(s)
	s = strings.ReplaceAll(s, `\`, `\\`)

	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}
