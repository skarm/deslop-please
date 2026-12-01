package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/cli"
	"github.com/skarm/deslop-please/internal/report"
)

func TestSamePathTreatsDashAsFilename(t *testing.T) {
	t.Parallel()
	absolute, err := filepath.Abs("-")
	if err != nil {
		t.Fatal(err)
	}
	if !cli.SamePathForTest(absolute, "-") {
		t.Fatal("relative file named with a dash does not match its absolute path")
	}
}

func TestAtomicOutputKeepsPreviousReportOnFailure(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	out := filepath.Join(root, "report.json")
	if err := os.WriteFile(out, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeErr := errors.New("simulated report failure")
	rendered := false
	if err := cli.WriteFileForTest(t.Context(), out, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial"); err != nil {
			return err
		}
		rendered = true
		return writeErr
	}); !rendered || err == nil {
		t.Fatalf("commit after render failure = %v, render wrote partial content: %t, want a render failure", err, rendered)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "previous" {
		t.Fatalf("previous report was lost: %q %v", got, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatalf("temporary outputs remain: %v %v", entries, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := cli.WriteFileForTest(ctx, out, func(w io.Writer) error {
		_, err := io.WriteString(w, "canceled")
		cancel()
		return err
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled file output: %v", err)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != "previous" {
		t.Fatalf("cancellation lost the previous report: %q %v", got, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatalf("temporary outputs remain after cancellation: %v %v", entries, err)
	}
	if err := cli.WriteFileForTest(t.Context(), out, func(w io.Writer) error { _, err := io.WriteString(w, "complete"); return err }); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(out)
	if err != nil || string(got) != "complete" {
		t.Fatalf("new report was not committed: %q %v", got, err)
	}
}

func TestAtomicJSONOutputKeepsPreviousReportOnEncodingError(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	out := filepath.Join(root, "report.json")
	if err := os.WriteFile(out, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}

	input := []any{strings.Repeat("valid JSON string", 8192), math.NaN()}
	if err := cli.WriteFileForTest(t.Context(), out, func(w io.Writer) error {
		err := report.WriteJSON(w, input)

		file, ok := w.(report.StagedFile)
		if !ok {
			t.Error("expected a staged file")

			return err
		}

		if stat, statErr := file.Stat(); statErr != nil || stat.Size() == 0 {
			t.Errorf("expected partial JSON in the private file: %v", statErr)
		}

		return err
	}); err == nil {
		t.Fatal("accepted invalid JSON output")
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != "previous" {
		t.Fatalf("previous report was lost: %q %v", got, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatalf("temporary outputs remain: %v %v", entries, err)
	}
}

func TestAtomicOutputKeepsPreviousReportOnCloseError(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	out := filepath.Join(root, "report.json")
	const original = "previous report"
	if err := os.WriteFile(out, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	closed := false
	err := cli.WriteFileForTest(t.Context(), out, func(w io.Writer) error {
		file, ok := w.(report.StagedFile)
		if !ok {
			t.Errorf("render received %T, want report.StagedFile", w)
			return errors.New("missing staged file")
		}
		if _, err := io.WriteString(file, "new report"); err != nil {
			t.Errorf("write staged report: %v", err)
			return err
		}
		if err := file.Close(); err != nil {
			t.Errorf("close staged report before commit: %v", err)
			return err
		}
		closed = true
		return nil
	})
	if !closed || err == nil {
		t.Errorf("commit of the staged file returned %v, render closed the file: %t, want a close failure", err, closed)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != original {
		t.Errorf("close failure left destination with %q, %v, want %q", got, err, original)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 || entries[0].Name() != "report.json" {
		t.Errorf("close failure left unexpected directory entries: %v, %v", entries, err)
	}
}

func TestAtomicOutputCleansUpWhenReplacementFails(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	destination := filepath.Join(root, "existing-directory")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	const original = "previous report"
	previous := filepath.Join(destination, "previous.json")
	if err := os.WriteFile(previous, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	err := cli.WriteFileForTest(t.Context(), destination, func(w io.Writer) error {
		_, err := io.WriteString(w, "new report")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "cannot replace output file") {
		t.Errorf("atomic output returned %v, want a replacement error", err)
	}
	if got, err := os.ReadFile(previous); err != nil || string(got) != original {
		t.Errorf("replacement failure changed the previous contents: %q, %v", got, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != "existing-directory" || !entries[0].IsDir() {
		t.Errorf("replacement failure left unexpected output entries: %v, %v", entries, err)
	}
}

func TestOutputDoesNotReplaceEmbeddedInput(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	const original = "original input\n"
	for name, contents := range map[string]string{
		"go.mod":        "module example.test/embedded\n\ngo 1.27.4\n",
		"source.go":     "package embedded\nimport _ \"embed\"\n//go:embed payload.txt\nvar Payload string\n",
		"payload.txt":   original,
		"previous.json": "previous",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	input := filepath.Join(root, "payload.txt")
	check := func(t *testing.T, output string, want int, args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		args = append(args, "--root="+root, "--output="+output)
		if code := cli.Run(t.Context(), args, &stdout, &stderr); code != want ||
			want == 2 && !strings.Contains(stderr.String(), "cannot replace a Go compilation input") {
			t.Fatalf("%v: exit %d, want %d. %s", args, code, want, stderr.String())
		}
		if data, err := os.ReadFile(input); err != nil || string(data) != original {
			t.Fatalf("embedded input changed: %q, %v", data, err)
		}
	}
	reportPath := filepath.Join(root, "previous.json")
	check(t, reportPath, 0, "scan", "--fail-on=none", "--format=json")
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read replacement report: %v", err)
	}
	var got analysis.Report
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("expected a JSON report at the replacement destination: %q, %v", data, err)
	}
	if got.Status != analysis.Complete || len(got.Coverage.Packages) != 1 || got.Coverage.Packages[0] != "example.test/embedded" {
		t.Fatalf("unexpected replacement report: status=%q packages=%v", got.Status, got.Coverage.Packages)
	}
	check(t, input, 2, "scan")
	check(t, input, 2, "graph")
	check(t, input, 2, "graph", "--kind=calls")
	check(t, input, 2, "baseline", "create")
	t.Run("rejects_hard_link_to_input", func(t *testing.T) {
		t.Parallel()
		alias := filepath.Join(root, "alias.json")
		if err := os.Link(input, alias); err != nil {
			if errors.Is(err, errors.ErrUnsupported) {
				t.Skipf("fixture filesystem does not support hard links: %v", err)
			}
			t.Fatalf("create hard link to input: %v", err)
		}
		want, err := os.Stat(input)
		if err != nil {
			t.Fatalf("stat embedded input: %v", err)
		}
		check(t, alias, 2, "scan")
		if got, err := os.Stat(alias); err != nil || !os.SameFile(got, want) {
			t.Fatalf("failed scan replaced its output hard link: %v, %v", got, err)
		}
	})
}
