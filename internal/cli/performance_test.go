package cli_test

import (
	"io"
	"path/filepath"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/cli"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/rules"
)

func BenchmarkAnalysisPipeline(b *testing.B) {
	root, err := filepath.Abs("../..")
	if err != nil {
		b.Fatal(err)
	}
	p, err := project.Load(b.Context(), project.Options{Root: root, Offline: true})
	if err != nil {
		b.Fatal(err)
	}
	if !p.Complete {
		b.Fatalf("project load incomplete: %v", p.Issues)
	}
	cfg := config.Config{SchemaVersion: config.SchemaVersion}
	idx, err := index.Build(b.Context(), p)
	if err != nil {
		b.Fatal(err)
	}
	graphs, err := index.BuildGraphs(b.Context(), p, idx)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Graphs", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := index.BuildGraphs(b.Context(), p, idx); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("RuleGraphs", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := index.BuildRuleGraphs(b.Context(), p, idx); err != nil {
				b.Fatal(err)
			}
		}
	})
	snapshot := rules.Snapshot{Project: p, Index: idx, Graphs: graphs}
	for _, rule := range []string{"field-leak", "api-leak"} {
		b.Run(rule, func(b *testing.B) {
			selected, err := rules.Select(cfg, []string{rule}, nil)
			if err != nil {
				b.Fatal(err)
			}

			b.ReportAllocs()
			for b.Loop() {
				r := analysis.NewReport("test")
				if err := rules.Evaluate(b.Context(), &r, snapshot, cfg, selected, 1); err != nil {
					b.Fatal(err)
				}
			}
		})
	}

	b.Run("Index", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := index.Build(b.Context(), p); err != nil {
				b.Fatal(err)
			}
		}
	})
	for _, command := range []struct {
		name string
		args []string
	}{
		{"ScanJSON", []string{"scan", "--fail-on=none", "--jobs=4"}},
		{"SymbolJSON", []string{"graph", "--kind=symbols"}},
	} {
		b.Run(command.name, func(b *testing.B) {
			args := command.args
			args = append(args, "--root", p.Root, "--offline", "--format=json")
			b.ReportAllocs()
			for b.Loop() {
				if code := cli.Run(b.Context(), args, io.Discard, b.Output()); code != 0 {
					b.Fatalf("exit %d", code)
				}
			}
		})
	}
}
