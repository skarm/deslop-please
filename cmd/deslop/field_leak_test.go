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
)

func testFieldLeakNeighborsCLI(t *testing.T, exe string) {
	t.Helper()
	root := t.TempDir()

	put := func(name, content string) {
		t.Helper()
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(t *testing.T, profile string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append(args, "--rules=field-leak", "--config="+profile+".json")...)
		cmd.Dir = root
		out, err := cmd.Output()
		if status, ok := errors.AsType[*exec.ExitError](err); ok {
			t.Fatalf("%v: %v\nstdout: %s\nstderr: %s", args, err, out, status.Stderr)
		}
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	decode := func(t *testing.T, data []byte, target any) {
		t.Helper()
		if err := json.Unmarshal(data, target); err != nil {
			t.Fatalf("decode CLI output: %v\n%s", err, data)
		}
	}

	const module = "example.test/fieldneighbors"
	const owner = module + "/queue#type:Queue."
	put("go.mod", "module "+module+"\n\ngo 1.27.4\n")
	put("queue/queue.go", `package queue

type Queue struct {
	Head        int
	Items       []int
	PackageRead int
	State       int
	kept        int
}

type Other struct{ Flag int }

func (q *Queue) Work() {
	q.Head++
	q.Items[0]++
	q.kept++
}

func Inspect(q *Queue) int { return q.PackageRead }
`)
	put("worker/worker.go", `package worker

import "example.test/fieldneighbors/queue"

func Mutate(q *queue.Queue) {
	q.Head++
	q.Items[0]++
	_ = q.State
}
`)

	var historical map[string]map[string]json.RawMessage
	archived, err := os.ReadFile("testdata/field-leak-baselines.json")
	if err != nil {
		t.Fatal(err)
	}
	decode(t, archived, &historical)

	type field struct{ ID, Name string }
	type neighbors struct {
		ExternallyAccessed, NoExternalAccessObserved []field
	}
	checkFields := func(t *testing.T, got []field, names []string) {
		t.Helper()
		want := make([]field, 0, len(names))
		for _, name := range names {
			want = append(want, field{owner + name, name})
		}
		if got == nil || !slices.Equal(got, want) {
			t.Errorf("neighbor fields = %+v, want %+v", got, want)
		}
	}

	for _, profile := range []struct {
		id         string
		otherReads []string
		unobserved []string
	}{
		{"go", []string{"State"}, []string{"PackageRead", "kept"}},
		{"upstream", []string{"PackageRead", "State"}, []string{"kept"}},
	} {
		t.Run(profile.id, func(t *testing.T) {
			put(profile.id+".json", `{"schemaVersion":1,"rules":{"field-leak":{"options":{"profile":"`+profile.id+`"}}}}`)

			// The archived entries come from before neighbor summaries existed.
			// Only the scope is supplied by the local build profile.
			var snapshot map[string]json.RawMessage
			decode(t, run(t, profile.id, "baseline", "create", "--output=-"), &snapshot)
			before := historical[profile.id]
			before["scope"] = snapshot["scope"]
			baseline, err := json.Marshal(before)
			if err != nil {
				t.Fatal(err)
			}
			put("baseline.json", string(baseline))

			var checked struct {
				BaselineSummary map[string]int
				Findings        []struct {
					Subject, Baseline string
					FieldNeighbors    *neighbors
				}
			}
			decode(t, run(t, profile.id, "baseline", "check", "--baseline=baseline.json", "--format=json"), &checked)
			if len(checked.Findings) != 2 || checked.BaselineSummary["existing"] != 2 || checked.BaselineSummary["resolved"] != 0 {
				t.Fatalf("expected two separate findings recognized by the old baseline, got %+v", checked)
			}
			remaining := map[string]string{owner + "Head": "Items", owner + "Items": "Head"}
			for _, finding := range checked.Findings {
				other := remaining[finding.Subject]
				if other == "" || finding.Baseline != "existing" || finding.FieldNeighbors == nil {
					t.Fatalf("unexpected finding %+v", finding)
				}
				delete(remaining, finding.Subject)
				checkFields(t, finding.FieldNeighbors.ExternallyAccessed, append([]string{other}, profile.otherReads...))
				checkFields(t, finding.FieldNeighbors.NoExternalAccessObserved, profile.unobserved)
			}

			text := string(run(t, profile.id, "scan", "--fail-on=none"))
			for _, line := range []string{
				"Other fields used outside · Items, " + strings.Join(profile.otherReads, ", "),
				"Other fields with no observed external access · " + strings.Join(profile.unobserved, ", "),
			} {
				if !strings.Contains(text, line+"\n") {
					t.Errorf("text report missing %q in:\n%s", line, text)
				}
			}

			var sarif struct {
				Runs []struct {
					Results []struct {
						Properties struct {
							Subject        string
							FieldNeighbors *neighbors
						}
					}
				}
			}
			decode(t, run(t, profile.id, "scan", "--fail-on=none", "--format=sarif"), &sarif)
			if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 2 {
				t.Fatalf("expected two SARIF results, got %+v", sarif)
			}
			for _, result := range sarif.Runs[0].Results {
				got := result.Properties
				if got.FieldNeighbors == nil {
					t.Errorf("SARIF missing neighbor context for %s", got.Subject)
				} else {
					checkFields(t, got.FieldNeighbors.NoExternalAccessObserved, profile.unobserved)
				}
			}
		})
	}
}
