package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testLayerCycleWitnessCLI(t *testing.T, exe string) {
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
	run := func(wantCode int, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append(args, "--rules=layer-cycle")...)
		cmd.Dir = root
		out, err := cmd.Output()
		if status, ok := errors.AsType[*exec.ExitError](err); ok {
			if status.ExitCode() != wantCode || len(status.Stderr) != 0 {
				t.Fatalf("%v: %v, want exit %d\nstdout: %s\nstderr: %s", args, err, wantCode, out, status.Stderr)
			}
		} else if err != nil {
			t.Fatal(err)
		} else if wantCode != 0 {
			t.Fatalf("%v: exit 0, want %d\nstdout: %s", args, wantCode, out)
		}
		return out
	}
	decode := func(data []byte, target any) {
		t.Helper()
		if err := json.Unmarshal(data, target); err != nil {
			t.Fatalf("decode CLI output: %v\n%s", err, data)
		}
	}

	const module = "example.test/layercycle"
	put("go.mod", "module "+module+"\n\ngo 1.27.4\n")
	const groupConfig = `{"schemaVersion":1,"groups":[
		{"id":"adapter","packages":["example.test/layercycle/adapter/**"]},
		{"id":"alpha","packages":["example.test/layercycle/alpha/**"]},
		{"id":"beta","packages":["example.test/layercycle/beta/**"]},
		{"id":"gamma","packages":["example.test/layercycle/gamma/**"]}
	]}`
	put(".deslop.json", groupConfig)
	for _, layer := range []string{"adapter", "alpha", "beta", "gamma"} {
		put(layer+"/target/target.go", "package fixture\n")
	}
	for _, link := range []struct {
		from, to string
		files    int
	}{
		{"adapter/first", "alpha", 1},
		{"adapter/second", "alpha", 1},
		{"alpha/first", "beta", 9},
		{"alpha/second", "beta", 1},
		{"beta/first", "gamma", 12},
		{"gamma/long1", "adapter", 1},
		{"gamma/long2", "adapter", 1},
		{"gamma/short1", "alpha", 1},
		{"gamma/short2", "alpha", 1},
	} {
		for i := range link.files {
			put(fmt.Sprintf("%s/import%02d.go", link.from, i), "package fixture\nimport _ \""+module+"/"+link.to+"/target\"\n")
		}
	}

	// Scope contains the current build profile. Keep the archived finding and
	// its comparable evidence from the CLI before the witness change.
	var current, legacy map[string]json.RawMessage
	archived, err := os.ReadFile("testdata/layer-cycle-baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	decode(archived, &legacy)
	decode(run(0, "baseline", "create", "--output=-"), &current)
	legacy["scope"] = current["scope"]
	baseline, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	put("legacy.json", string(baseline))

	type location struct {
		Path         string
		Line, Column int
	}
	type step struct {
		Kind, PathFrom, PathTo, Subject, Target string
		Order                                   int
		Location                                location
	}
	var checked struct {
		BaselineSummary map[string]int
		Findings        []struct {
			RuleID, Subject, Baseline string
			Location                  location
			Metrics                   map[string]float64
			Evidence                  []step
		}
	}
	decode(run(0, "baseline", "check", "--baseline=legacy.json", "--format=json"), &checked)
	if len(checked.Findings) != 1 || checked.BaselineSummary["existing"] != 1 || checked.BaselineSummary["resolved"] != 0 {
		t.Fatalf("legacy baseline did not recognize the original finding: %+v", checked)
	}
	finding := checked.Findings[0]
	anchor := location{"beta/first/import00.go", 2, 8}
	if finding.RuleID != "layer-cycle" || finding.Subject != "adapter" || finding.Baseline != "existing" ||
		finding.Location != anchor || finding.Metrics["witnessAnchorPackagePairs"] != 1 || finding.Metrics["members"] != 4 ||
		finding.Metrics["witnessLength"] != 3 {
		t.Fatalf("unexpected layer cycle finding: %+v", finding)
	}
	var path []step
	for _, e := range finding.Evidence {
		if e.Kind == "cycle-step" {
			path = append(path, e)
		}
	}
	slices.SortFunc(path, func(a, b step) int { return a.Order - b.Order })
	want := []step{
		{"cycle-step", "beta", "gamma", module + "/beta/first", module + "/gamma/target", 1, anchor},
		{"cycle-step", "gamma", "alpha", module + "/gamma/short1", module + "/alpha/target", 2, location{"gamma/short1/import00.go", 2, 8}},
		{"cycle-step", "alpha", "beta", module + "/alpha/first", module + "/beta/target", 3, location{"alpha/first/import00.go", 2, 8}},
	}
	if !slices.Equal(path, want) {
		t.Fatalf("witness = %+v, want the shortest return path %+v", path, want)
	}
	text := string(run(0, "scan", "--fail-on=none"))
	if !strings.Contains(text, "beta/first/import00.go:2:8: ") ||
		!strings.Contains(text, "beta → gamma · 1 package pair(s) · beta/first/import00.go:2:8") {
		t.Errorf("text report lacks the anchor and import location:\n%s", text)
	}

	put(".deslop.json", strings.TrimSuffix(groupConfig, "}")+`,"suppressions":[
		{"rule":"layer-cycle","path":"adapter/first/import00.go","reason":"Temporary adapter","expires":"2030-01-01"}
	]}`)
	active := run(0, "baseline", "check", "--baseline=legacy.json", "--as-of=2029-12-31", "--fail-on=info")
	if !strings.Contains(string(active), "(existing, suppressed)") {
		t.Errorf("previous path did not suppress the existing finding:\n%s", active)
	}
	expired := run(1, "baseline", "check", "--baseline=legacy.json", "--as-of=2030-01-01", "--fail-on=info")
	if !strings.Contains(string(expired), "(existing, expired)") || !strings.Contains(string(expired), "beta/first/import00.go:2:8: ") {
		t.Errorf("expired suppression should gate the existing finding with the new import location:\n%s", expired)
	}
}
