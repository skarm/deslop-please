package cli_test

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if err := cli.WriteFileForTest(t.Context(), out, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial"); err != nil {
			return err
		}
		return writeErr
	}); err == nil {
		t.Fatal("accepted failed output")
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
