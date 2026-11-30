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

func testGroupGraphDiffCLI(t *testing.T, exe string) {
	t.Helper()
	root := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	run := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"graph"}, args...)...)
		cmd.Dir = root
		out, err := cmd.Output()
		if status, ok := errors.AsType[*exec.ExitError](err); ok {
			t.Fatalf("graph %v: %v\n%s", args, err, status.Stderr)
		}
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const module = "example.test/layers"
	const moduleFile = "module " + module + "\n\ngo 1.27.4\n"
	const groupConfig = `{
		"schemaVersion": 1,
		"groups": [
			{"id":"api", "packages":["example.test/layers/api"]},
			{"id":"domain", "packages":["example.test/layers/domain"]},
			{"id":"legacy", "packages":["example.test/layers/legacy"]},
			{"id":"storage", "packages":["example.test/layers/storage"]}
		]
	}`
	put("go.mod", moduleFile)
	put(".deslop.json", groupConfig)
	put("api/api.go", "package api\nimport _ \""+module+"/domain\"\n")
	put("domain/domain.go", "package domain\nimport _ \""+module+"/legacy\"\n")
	put("legacy/legacy.go", "package legacy\n")
	put("storage/storage.go", "package storage\n")
	run("--kind=groups", "--strict-groups", "--output=before.json")

	put("api/api.go", "package api\n\nimport _ \""+module+"/domain\"\n")
	put("domain/domain.go", "package domain\n\nimport _ \""+module+"/storage\"\n")
	run("--kind=groups", "--strict-groups", "--output=after.json")
	run("--kind=groups", "--strict-groups", "--tags=alternate", "--output=other-profile.json")
	run("--kind=groups", "--output=narrow.json", "./legacy")
	put("other-groups.json", strings.Replace(groupConfig, module+"/storage", module+"/absent", 1))
	run("--kind=groups", "--config=other-groups.json", "--output=other-selectors.json")
	run("--kind=packages", "--output=packages.json")
	after := string(read("after.json"))
	put("bad-position.json", strings.Replace(after, `"line": 3`, `"line": 0`, 1))
	put("partial.json", strings.Replace(after, `"status": "complete"`, `"status": "partial"`, 1))

	type site struct {
		Origin, Target, Path string
		Line, Column         int
	}
	type edge struct {
		From, To string
		Count    int
		Sites    []site
	}
	var result struct {
		SchemaVersion  int
		Kind, Profile  string
		Added, Removed []edge
	}
	diffArgs := []string{"diff", "--before=before.json", "--after=after.json"}
	jsonArgs := slices.Concat(diffArgs, []string{"--format=json"})
	changed := run(jsonArgs...)
	if err := json.Unmarshal(changed, &result); err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != 1 || result.Kind != "group-diff" || result.Profile == "" {
		t.Fatalf("invalid result header: %+v", result)
	}
	for _, change := range []struct {
		edges  []edge
		target string
		line   int
	}{{result.Added, "storage", 3}, {result.Removed, "legacy", 2}} {
		wantSite := site{module + "/domain", module + "/" + change.target, "domain/domain.go", change.line, 8}
		if len(change.edges) != 1 || change.edges[0].From != "domain" || change.edges[0].To != change.target ||
			change.edges[0].Count != 1 || len(change.edges[0].Sites) != 1 || change.edges[0].Sites[0] != wantSite {
			t.Errorf("want only domain -> %s with import %+v, got %+v", change.target, wantSite, change.edges)
		}
	}
	if out := string(run(diffArgs...)); !strings.Contains(out, "+ domain -> storage") ||
		!strings.Contains(out, "- domain -> legacy") || !strings.Contains(out, "domain/domain.go:2:8") ||
		!strings.Contains(out, "domain/domain.go:3:8") || strings.Contains(out, "api -> domain") {
		t.Errorf("unexpected group diff text:\n%s", out)
	}
	unchanged := run("diff", "--before=before.json", "--after=before.json", "--format=json")
	if err := json.Unmarshal(unchanged, &result); err != nil {
		t.Fatal(err)
	}
	if result.Added == nil || result.Removed == nil || len(result.Added)+len(result.Removed) != 0 {
		t.Errorf("identical snapshots should produce empty change lists: %s", unchanged)
	}

	var historical map[string]json.RawMessage
	original := read("before.json")
	if err := json.Unmarshal(original, &historical); err != nil {
		t.Fatal(err)
	}
	if len(historical["scope"]) == 0 {
		t.Fatal("group snapshot is missing its scope fingerprint")
	}
	delete(historical, "scope")
	old, err := json.Marshal(historical)
	if err != nil {
		t.Fatal(err)
	}
	put("before-without-scope.json", string(old))
	if got := run("diff", "--before=before-without-scope.json", "--after=after.json", "--format=json"); string(got) != string(changed) {
		t.Errorf("historical snapshot changed the result: %s, want %s", got, changed)
	}

	for _, failure := range []struct {
		args    []string
		message string
	}{
		{[]string{"--after=other-profile.json"}, "different build profiles"},
		{[]string{"--after=narrow.json"}, "different package patterns or group selectors"},
		{[]string{"--after=other-selectors.json"}, "different package patterns or group selectors"},
		{[]string{"--after=bad-position.json"}, "invalid source position"},
		{[]string{"--after=partial.json"}, "snapshot must be complete"},
		{[]string{"--after=packages.json"}, "expected a schema version 1 graph --kind=groups JSON snapshot"},
		{[]string{"--after=after.json", "--output=before.json"}, "cannot replace an input snapshot"},
		{[]string{"--after=after.json", "--output=go.mod"}, "cannot replace Go project or configuration files"},
	} {
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"graph", "diff", "--before=before.json"}, failure.args...)...)
		cmd.Dir = root
		out, err := cmd.Output()
		status, ok := errors.AsType[*exec.ExitError](err)
		if !ok || status.ExitCode() != 2 || !strings.Contains(string(status.Stderr), failure.message) || len(out) != 0 {
			t.Errorf("graph diff %v: stdout=%q error=%v, want exit 2 with %q", failure.args, out, err, failure.message)
		}
	}
	if string(read("go.mod")) != moduleFile || string(read("before.json")) != string(original) {
		t.Error("failed comparison replaced an input or Go metadata")
	}
}
