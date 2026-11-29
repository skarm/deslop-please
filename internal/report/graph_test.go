package report_test

import (
	"bytes"
	"strconv"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/report"
)

func TestDOT(t *testing.T) {
	t.Parallel()
	b, err := graph.NewBuilder("p", graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"a\n\"<raw>", `b\c`}
	for _, id := range ids {
		if err := b.AddNode(graph.Node{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	key := graph.EdgeKey{From: ids[0], To: ids[1], Kind: "call", Certainty: graph.Direct}
	if err := b.AddEdge(key, graph.Site{}); err != nil {
		t.Fatal(err)
	}
	g, err := b.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := report.WriteDOT(&out, "symbols", g, analysis.Complete); err != nil {
		t.Fatal(err)
	}
	golden(t, "graph.dot", out.Bytes())
}

func FuzzQuotedDOTLabel(f *testing.F) {
	f.Add("tab\tquote\"C:\\path <B>&</B>")
	f.Add("leading \n closing] trial\x1b[31m")
	f.Add("имя/π")
	f.Fuzz(func(t *testing.T, s string) {
		label := report.DotQuote(s)
		text, err := strconv.Unquote(label)
		if err != nil || text != report.SafeText(s) {
			t.Fatalf("label escaped incorrectly: %q (%v)", label, err)
		}
	})
}
