package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/cli"
)

func TestUpstreamModuleCycleUsesProductionSelection(t *testing.T) {
	t.Parallel()
	const module = "example.test/modulefocus"
	root := t.TempDir()
	writeModuleFocusFiles(t, root, map[string]string{
		"go.mod":               "module " + module + "\n\ngo 1.27.4\n",
		"a/a.go":               "package a\n",
		"a/external_test.go":   "package a_test\n",
		"a_test/production.go": "package atest\nimport \"" + module + "/side/old\"\nconst X = old.Value\n",
		"a_test/leaf/leaf.go":  "package leaf\nconst Value = 1\n",
		"side/side.go":         "package side\nimport \"" + module + "/a_test/leaf\"\nconst X = leaf.Value\n",
		"side/old/old.go":      "package old\nconst Value = 2\n",
	})

	tests := scanUpstreamModuleFocus(t, root, "./a")
	if !slices.Contains(tests.Coverage.Packages, module+"/a_test ["+module+"/a.test]") || len(tests.Findings) != 0 {
		t.Fatalf("external tests selected a different production package: coverage=%+v, findings=%+v", tests.Coverage.Packages, tests.Findings)
	}
	production := scanUpstreamModuleFocus(t, root, "./a_test")
	if len(production.Findings) != 1 || production.Findings[0].Subject != module+"/a_test" {
		t.Fatalf("production selection lost its projected cycle: %+v", production.Findings)
	}
}

func TestUpstreamModuleCycleCompletesForTestOnlyProject(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeModuleFocusFiles(t, root, map[string]string{
		"go.mod":            "module example.test/testonly\n\ngo 1.27.4\n",
		"only/only_test.go": "package only_test\nfunc Only() {}\n",
	})

	report := scanUpstreamModuleFocus(t, root, "./only")
	if len(report.Findings) != 0 {
		t.Fatalf("test-only scope produced a production cycle: %+v", report.Findings)
	}
}

func writeModuleFocusFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	files[".deslop.json"] = `{"schemaVersion":1,"rules":{"module-cycle":{"options":{"profile":"upstream"}}}}`
	for file, source := range files {
		name := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func scanUpstreamModuleFocus(t *testing.T, root, pattern string) analysis.Report {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := []string{"scan", "--root=" + root, "--tests", "--rules=module-cycle", "--fail-on=none", "--format=json", pattern}
	if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("scan %s: got code %d, stderr %s", pattern, code, &stderr)
	}
	var report analysis.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != analysis.Complete || len(report.Rules) != 1 || report.Rules[0].Status != analysis.RuleRan {
		t.Fatalf("scan %s: expected complete analysis with upstream module-cycle, got status=%s rules=%+v issues=%+v", pattern, report.Status, report.Rules, report.Issues)
	}
	return report
}
