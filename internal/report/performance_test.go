package report_test

import (
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/report"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

func BenchmarkCallReportFormats(b *testing.B) {
	for _, size := range []struct {
		name                 string
		layers, width, links int
	}{
		{"small", 8, 4, 2},
		{"large", 16, 8, 6},
	} {
		view := benchmarkPackageCallView(size.layers, size.width, size.links)
		for _, format := range []string{report.FormatJSON, report.FormatYAML, report.FormatSVG} {
			b.Run(format+"/"+size.name, func(b *testing.B) {
				b.ReportAllocs()
				ctx := b.Context()
				for b.Loop() {
					var err error
					if format == report.FormatSVG {
						err = report.WriteCallSVG(ctx, io.Discard, view, analysis.Complete)
					} else {
						err = report.WriteCallData(ctx, io.Discard, format, view, analysis.Complete, nil)
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(view.Edges)), "edges")
			})
		}
	}
}

func benchmarkPackageCallView(layers, width, links int) index.CallView {
	view := index.CallView{Profile: "benchmark-profile"}
	for row := range layers {
		for col := range width {
			view.Nodes = append(view.Nodes, index.CallNode{
				ID:            "example.test/tree/pkg" + paddedIndex(row, 2) + "/sub" + paddedIndex(col, 2),
				InternalPairs: (row + col) % 5,
			})
		}
	}
	for row := range layers - 1 {
		for col := range width {
			from := view.Nodes[row*width+col].ID
			add := func(to int, count int) {
				view.Edges = append(view.Edges, graph.Edge{
					From: from, To: view.Nodes[to].ID, Kind: "call", Certainty: graph.Direct,
					Count: count,
				})
			}
			for link := range links {
				add((row+1)*width+(col+link)%width, 1+(row+col+link)%13)
			}
			if row+3 < layers {
				add((row+3)*width+col, 3)
			}
			if row+6 < layers {
				add((row+6)*width+(col+2)%width, 2)
			}
		}
	}
	return view
}

func paddedIndex(i, width int) string {
	digits := strconv.Itoa(i)
	return strings.Repeat("0", max(0, width-len(digits))) + digits
}

func BenchmarkAnalysisReportFormats(b *testing.B) {
	r := analysis.NewReport("test")
	r.Findings = make([]analysis.Finding, 1024)
	for i := range r.Findings {
		loc := &analysis.Location{Path: "internal/p" + paddedIndex(i/8, 3) + "/service.go", Line: i%8 + 1, Column: 2}
		r.Findings[i] = analysis.Finding{
			RuleID: "field-leak", RuleVersion: "1", Severity: analysis.Warning, Confidence: analysis.Direct, Category: analysis.Candidate,
			Message: "Multiple owners access a field.", Subject: "example.test/p" + paddedIndex(i, 3) + "#type:Service.value", Location: loc,
			Evidence: []analysis.Evidence{{Kind: "field-read", Subject: "caller", Target: "value", Location: loc, Profile: "benchmark", Certainty: analysis.Direct}},
			Metrics:  map[string]float64{"accesses": 2, "owners": 1},
		}
	}
	if err := r.Normalize(); err != nil {
		b.Fatal(err)
	}
	for _, format := range []string{report.FormatText, report.FormatJSON, report.FormatSARIF} {
		b.Run(format, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := report.Write(io.Discard, format, r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}

	b.Run("json-file", func(b *testing.B) {
		file, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = file.Close() })

		b.ReportAllocs()
		for b.Loop() {
			if err := report.WriteJSON(report.StagedFile{File: file}, r); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkDependencyDOT(b *testing.B) {
	const nodes = 1024
	builder, err := graph.NewBuilder("benchmark", graph.Limits{})
	if err != nil {
		b.Fatal(err)
	}
	id := func(i int) string {
		return "example.test/module/internal/component#func:Function" + strconv.Itoa(i)
	}
	for i := range nodes {
		if err := builder.AddNode(graph.Node{ID: id(i)}); err != nil {
			b.Fatal(err)
		}
	}
	for i := range nodes {
		for delta := 1; delta <= 4; delta++ {
			key := graph.EdgeKey{From: id(i), To: id((i + delta) % nodes), Kind: "call", Certainty: graph.Direct}
			if err := builder.AddEdge(key, graph.Site{}); err != nil {
				b.Fatal(err)
			}
		}
	}
	g, err := builder.Build(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := report.WriteDOT(io.Discard, "symbols", g, analysis.Complete); err != nil {
			b.Fatal(err)
		}
	}
}
