package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/cli"
)

func TestSARIFColumnsIgnoreLeadingUTF8BOM(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"go.mod":    "module example.test/bom\n\ngo 1.27.4\n",
		"plain.go":  "package bom; var α = absent\nvar β = missing\n",
		"marked.go": "\ufeffpackage bom; var γ = absent\nvar δ = missing\n",
	})

	var stdout, stderr bytes.Buffer
	args := []string{"scan", "--root=" + root, "--offline", "--partial", "--format=sarif"}
	if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 2 || stderr.Len() != 0 {
		t.Fatalf("partial SARIF scan: code=%d stderr=%s", code, &stderr)
	}

	var log struct {
		Runs []struct {
			ColumnKind  string
			Invocations []struct {
				ToolExecutionNotifications []struct {
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct{ URI string }
							Region           struct{ StartLine, StartColumn int }
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(stdout.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || log.Runs[0].ColumnKind != "unicodeCodePoints" || len(log.Runs[0].Invocations) != 1 {
		t.Fatalf("unexpected SARIF run: %+v", log)
	}
	want := map[string]map[int]int{
		"plain.go":  {1: 22, 2: 9},
		"marked.go": {1: 22, 2: 9},
	}
	for _, notification := range log.Runs[0].Invocations[0].ToolExecutionNotifications {
		for _, location := range notification.Locations {
			physical := location.PhysicalLocation
			path, line, column := physical.ArtifactLocation.URI, physical.Region.StartLine, physical.Region.StartColumn
			if expected := want[path][line]; column != expected || expected == 0 {
				t.Errorf("SARIF location %s:%d:%d, want column %d", path, line, column, expected)
			}
			delete(want[path], line)
		}
	}
	for path, lines := range want {
		if len(lines) != 0 {
			t.Errorf("missing SARIF locations in %s: %v", path, lines)
		}
	}
}

func TestPartialReportsPreserveFilesWhenEmbedInputsAreUnresolved(t *testing.T) {
	t.Parallel()
	const payload = "embedded fixture data\n"
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"go.mod":      "module example.test/partialoutput\n\ngo 1.27.4\n",
		"a/source.go": "package a\nimport \"embed\"\n//go:embed é.txt absent.txt\nvar Files embed.FS\n",
		"a/é.txt":     payload,
	})
	asset := filepath.Join(root, "a", "é.txt")
	for _, command := range []string{"scan", "graph"} {
		var stdout, stderr bytes.Buffer
		args := []string{command, "--root=" + root, "--partial", "--format=json", "--output=" + asset}
		code := cli.Run(t.Context(), args, &stdout, &stderr)
		got, err := os.ReadFile(asset)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "compilation input") || err != nil || string(got) != payload {
			t.Fatalf("%s did not preserve the input: code=%d stdout=%s stderr=%s payload changed=%t read error=%v", command, code, &stdout, &stderr, string(got) != payload, err)
		}
	}
	for _, output := range []string{"-", filepath.Join(root, "new-report.json")} {
		var stdout, stderr bytes.Buffer
		args := []string{"scan", "--root=" + root, "--partial", "--format=json", "--output=" + output}
		if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 2 || stderr.Len() != 0 {
			t.Fatalf("partial scan output: code=%d stderr=%s", code, &stderr)
		}
		data := stdout.Bytes()
		if output != "-" {
			var err error
			data, err = os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
		}
		var report analysis.Report
		if err := json.Unmarshal(data, &report); err != nil || report.Status != analysis.Partial {
			t.Fatalf("partial result unavailable: status=%s err=%v", report.Status, err)
		}
		want := analysis.Location{Path: "a/source.go", Line: 3, Column: 18}
		if !slices.ContainsFunc(report.Issues, func(issue analysis.Issue) bool {
			return issue.Location != nil && *issue.Location == want
		}) {
			t.Fatalf("partial report lost nested source location: %+v", report.Issues)
		}
	}
}

func TestPartialReportCanReplaceExistingFileAfterTypeError(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"go.mod":        "module example.test/partialoutput\n\ngo 1.27.4\n",
		"a/source.go":   "package a\nimport _ \"embed\"\n//go:embed payload.txt\nvar Payload string\nvar _ = missing\n",
		"a/payload.txt": "embedded fixture data\n",
		"report.json":   "prior report\n",
	})
	var stdout, stderr bytes.Buffer
	output := filepath.Join(root, "report.json")
	args := []string{"scan", "--root=" + root, "--rules=package-inventory", "--partial", "--format=json", "--output=" + output}
	if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 2 || stdout.Len()+stderr.Len() != 0 {
		t.Fatalf("partial scan: code=%d stdout=%s stderr=%s", code, &stdout, &stderr)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var report analysis.Report
	if err := json.Unmarshal(data, &report); err != nil || report.Status != analysis.Partial {
		t.Fatalf("partial output after type error: status=%s err=%v", report.Status, err)
	}
}

func TestPartialOutputUsesActiveTestEmbedInventory(t *testing.T) {
	t.Parallel()
	for _, testPackage := range []string{"a", "a_test"} {
		t.Run(testPackage, func(t *testing.T) {
			t.Parallel()
			const previous = "existing report\n"
			root := t.TempDir()
			prefix := "package " + testPackage + "\nimport _ \"embed\"\n//go:embed "
			writePartialOutputFiles(t, root, map[string]string{
				"go.mod":          "module example.test/testoutput\n\ngo 1.27.4\n",
				"a/source.go":     "package a\n",
				"a/embed_test.go": prefix + "present.txt missing.txt\nvar Asset string\n",
				"a/present.txt":   "test fixture data\n",
				"report.json":     previous,
			})
			output := filepath.Join(root, "report.json")
			scan := func(tests, destination string) (int, string, string) {
				var stdout, stderr bytes.Buffer
				args := []string{"scan", "--root=" + root, "--tests=" + tests, "--partial", "--format=json", "--output=" + destination}
				code := cli.Run(t.Context(), args, &stdout, &stderr)
				return code, stdout.String(), stderr.String()
			}
			if code, stdout, stderr := scan("true", output); code != 2 || stdout != "" || !strings.Contains(stderr, "compilation input inventory") {
				t.Fatalf("unresolved active test embed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			data, err := os.ReadFile(output)
			if err != nil || string(data) != previous {
				t.Fatalf("existing report changed despite unresolved inputs: %q, %v", data, err)
			}
			if code, stdout, stderr := scan("true", "-"); code != 2 || !strings.Contains(stdout, `"status": "partial"`) || stderr != "" {
				t.Fatalf("active test partial stdout: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if code, stdout, stderr := scan("false", output); code != 0 || stdout+stderr != "" {
				t.Fatalf("inactive tests affected production output: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}

			writePartialOutputFiles(t, root, map[string]string{
				"a/embed_test.go": prefix + "present.txt\nvar Asset string\nvar _ = missing\n",
			})
			if code, stdout, stderr := scan("true", output); code != 2 || stdout+stderr != "" {
				t.Fatalf("test type error prevented report replacement: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			data, err = os.ReadFile(output)
			if err != nil || !bytes.Contains(data, []byte(`"status": "partial"`)) {
				t.Fatalf("partial test report missing: %s, %v", data, err)
			}
		})
	}
}

func writePartialOutputFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
