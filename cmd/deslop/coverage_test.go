package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
)

func testCGOSkippedPackages(t *testing.T, exe string) {
	t.Helper()
	root := t.TempDir()
	const module = "example.test/coverage"
	for name, source := range map[string]string{
		"go.mod":                    "module " + module + "\n\ngo 1.27.4\n",
		"plain/plain.go":            "package plain\n",
		"plain/native.go":           "package plain\nimport \"C\"\n",
		"native/native.go":          "package native\n/*\n#error coverage discovery must not compile C\n*/\nimport \"C\"\n",
		"tagged/tagged.go":          "//go:build cgo\n\npackage tagged\n",
		"optional/optional.go":      "//go:build feature\n\npackage optional\nimport \"C\"\n",
		"platform/native_darwin.go": "package platform\nimport \"C\"\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	run := func(code int, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"scan", "--offline", "--goos=linux", "--goarch=amd64"}, args...)...)
		cmd.Dir = root
		out, err := cmd.Output()
		if err == nil && code == 0 {
			return out
		}
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			if exit.ExitCode() == code {
				return out
			}
			t.Fatalf("scan %v: exit %d, want %d\nstdout: %s\nstderr: %s", args, exit.ExitCode(), code, out, exit.Stderr)
		}
		t.Fatalf("scan %v: expected exit %d, got %v\nstdout: %s", args, code, err, out)
		return nil
	}
	checkJSON := func(data []byte, status analysis.Status, packages []string, skipped ...string) {
		t.Helper()
		var report analysis.Report
		if err := json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		if report.Status != status || report.Coverage.Build == nil || report.Coverage.Build.CGO ||
			!slices.Equal(report.Coverage.Packages, packages) || len(report.Coverage.SkippedPackages) != len(skipped) {
			t.Fatalf("unexpected status or package coverage: %s", data)
		}
		for i, pkg := range report.Coverage.SkippedPackages {
			if pkg.Package != skipped[i] || !strings.Contains(pkg.Reason, "CGO_ENABLED=0") {
				t.Fatalf("unexpected package exclusion: %+v", pkg)
			}
		}
	}

	plain := []string{module + "/plain"}
	native, tagged := module+"/native", module+"/tagged"
	checkJSON(run(0, "--format=json"), analysis.Complete, plain, native, tagged)
	checkJSON(run(0, "--format=json", "./plain"), analysis.Complete, plain)
	checkJSON(run(0, "--format=json", "--tags=feature"), analysis.Complete, plain, native, module+"/optional", tagged)
	checkJSON(run(2, "--format=json", "--partial", "./native"), analysis.Partial, nil, native)

	if text := string(run(0)); !strings.Contains(text, "Skipped package "+native+": cgo is disabled (CGO_ENABLED=0)") {
		t.Fatalf("missing text coverage: %s", text)
	}

	var sarif struct {
		Runs []struct {
			Properties struct{ Coverage analysis.Coverage }
		}
	}
	if err := json.Unmarshal(run(0, "--format=sarif"), &sarif); err != nil {
		t.Fatal(err)
	}
	if len(sarif.Runs) != 1 || len(sarif.Runs[0].Properties.Coverage.SkippedPackages) != 2 ||
		sarif.Runs[0].Properties.Coverage.SkippedPackages[0].Package != native {
		t.Fatalf("unexpected SARIF coverage: %+v", sarif)
	}
}
