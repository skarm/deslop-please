//go:build performanceprobe

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
)

func TestProbeSamplesPipeline(t *testing.T) {
	t.Parallel()
	const sourceFile = "app.go"
	project := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":   "module example.test/performance\n\ngo 1.27.4\n",
		sourceFile: "package app\nfunc Sample() int { return 3 }\n",
	} {
		if err := os.WriteFile(filepath.Join(project, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), []string{"--root", project, "--jobs", "2", "--", "./..."}, &stdout, &stderr); err != nil {
		t.Fatalf("probe failed: %v, stderr: %s", err, &stderr)
	}
	var got result
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != analysis.Complete || got.Targets != 1 || got.Jobs != 2 || got.ProbeGo == "" || got.Go == "" {
		t.Fatalf("unexpected measurement: %+v", got)
	}
	names := make([]string, 0, len(got.Stages))
	for _, phase := range got.Stages {
		names = append(names, phase.Name)
		// A short phase can start and finish on the same clock tick.
		if phase.WallMilliseconds < 0 || phase.HeapBytes == 0 ||
			phase.Name == "load" && phase.AllocatedBytes == 0 {
			t.Errorf("missing measurements for %s: %+v", phase.Name, phase)
		}
	}
	if !slices.Equal(names, []string{"load", "index", "graphs", "rules", "report"}) {
		t.Fatalf("unexpected phases: %v", names)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := run(ctx, []string{"--root", project}, cancelOnResult{cancel}, &stderr); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation while writing probe result = %v", err)
	}

	if err := os.WriteFile(filepath.Join(project, sourceFile), []byte("package app\nvar broken int = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run(t.Context(), []string{"--root", project}, &stdout, &stderr); err == nil {
		t.Fatal("probe accepted an incomplete load")
	}
	got = result{}
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != analysis.Partial || len(got.Stages) != 1 || got.Stages[0].Name != "load" {
		t.Fatalf("incomplete load produced an unexpected measurement: %+v", got)
	}
}

type cancelOnResult struct{ cancel context.CancelFunc }

func (w cancelOnResult) Write(data []byte) (int, error) {
	w.cancel()
	return len(data), nil
}
