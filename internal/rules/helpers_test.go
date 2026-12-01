package rules_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/rules"
)

func repetitionReport(t *testing.T, id, source, options string) analysis.Report {
	t.Helper()
	cfg := config.Config{Rules: map[string]config.Rule{id: {Options: []byte(options)}}}
	selected, err := rules.Select(cfg, []string{id}, nil)
	if err != nil || len(selected) != 1 {
		t.Fatalf("select %s: %v, %v", id, selected, err)
	}

	loaded := &project.Project{Complete: true, Profile: project.Profile{ID: "test"}}
	got := analysis.NewReport("test")
	if err := rules.SetDiagnosticScope(&got.Coverage, loaded, cfg, selected); err != nil {
		t.Fatal(err)
	}
	snapshot := rules.Snapshot{Project: loaded, Index: advancedIndex(t, source)}
	if err := rules.Evaluate(t.Context(), &got, snapshot, cfg, selected, 1); err != nil {
		t.Fatal(err)
	}
	if err := got.Normalize(); err != nil {
		t.Fatal(err)
	}

	return got
}

func advancedIndex(t testing.TB, source string) *index.Index {
	t.Helper()
	root := t.TempDir()
	for k, v := range map[string]string{"go.mod": "module example.test/advanced\n\ngo 1.27.4\n", "fixture.go": source} {
		if err := os.WriteFile(filepath.Join(root, k), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true})
	if err != nil || !p.Complete {
		t.Fatalf("load %+v %v", p, err)
	}
	i, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	return i
}
