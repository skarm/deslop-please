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

func testGroupCoverageCLI(t *testing.T, exe string) {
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

	type coverage struct {
		GroupedPackages   int
		UngroupedPackages []string
	}
	checkCoverage := func(label string, got *coverage, wantCount int, wantPaths ...string) {
		t.Helper()
		if got == nil || got.GroupedPackages != wantCount || got.UngroupedPackages == nil ||
			!slices.Equal(got.UngroupedPackages, wantPaths) {
			t.Fatalf("%s coverage = %+v, want %d grouped and ungrouped %v", label, got, wantCount, wantPaths)
		}
	}
	snapshot := func(name string, scope ...string) []byte {
		t.Helper()
		data := run(append([]string{"--kind=groups", "--strict-groups"}, scope...)...)
		put(name, string(data))
		return data
	}
	decode := func(data []byte, target any) {
		t.Helper()
		if err := json.Unmarshal(data, target); err != nil {
			t.Fatalf("decode graph JSON: %v\n%s", err, data)
		}
	}

	const module = "example.test/groupcoverage"
	const kept = module + "/shared"
	const added = module + "/added"
	const removed = module + "/removed"
	put("go.mod", "module "+module+"\n\ngo 1.27.4\n")
	put(".deslop.json", `{"schemaVersion":1,"groups":[{"id":"domain","packages":["example.test/groupcoverage/domain/**"]}]}`)
	put("domain/domain.go", `package domain
import (
	_ "fmt"
	_ "example.test/groupcoverage/shared"
)
`)
	put("shared/shared.go", "package shared\n")
	put("removed/removed.go", "package removed\n")
	before := snapshot("before.json")

	if err := os.Remove(filepath.Join(root, "removed", "removed.go")); err != nil {
		t.Fatal(err)
	}
	put("domain/sub/sub.go", "package sub\n")
	put("added/added.go", "package added\n")
	after := snapshot("after.json")

	var graph struct{ Coverage *coverage }
	decode(before, &graph)
	checkCoverage("before", graph.Coverage, 1, removed, kept)
	decode(after, &graph)
	checkCoverage("after", graph.Coverage, 2, added, kept)
	decode(snapshot("narrow.json", "./domain"), &graph)
	checkCoverage("narrow", graph.Coverage, 1)

	if dot := string(run("--kind=groups", "--format=dot")); !strings.Contains(dot, "// Group coverage · 2 of 4 packages grouped") ||
		!strings.Contains(dot, "// Ungrouped package "+added) || !strings.Contains(dot, "// Ungrouped package "+kept) ||
		strings.Contains(dot, removed) {
		t.Errorf("unexpected DOT coverage:\n%s", dot)
	}

	type coverageDiff struct {
		Before, After    *coverage
		UngroupedChanges *struct{ Added, Removed []string }
	}
	var diff struct {
		Coverage       *coverageDiff
		Added, Removed []json.RawMessage
	}
	decode(run("diff", "--before=before.json", "--after=after.json", "--format=json"), &diff)
	if diff.Coverage == nil || len(diff.Added)+len(diff.Removed) != 0 {
		t.Fatalf("want coverage with no changed group edges, got %+v", diff)
	}
	checkCoverage("diff before", diff.Coverage.Before, 1, removed, kept)
	checkCoverage("diff after", diff.Coverage.After, 2, added, kept)
	changes := diff.Coverage.UngroupedChanges
	if changes == nil || !slices.Equal(changes.Added, []string{added}) || !slices.Equal(changes.Removed, []string{removed}) {
		t.Fatalf("ungrouped changes = %+v, want added %s and removed %s", changes, added, removed)
	}
	text := string(run("diff", "--before=before.json", "--after=after.json"))
	for _, line := range []string{
		"Group coverage before · 1 of 3 packages grouped",
		"Group coverage after · 2 of 4 packages grouped",
		"    + " + added,
		"      " + kept,
		"    - " + removed,
	} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("text diff missing %q in:\n%s", line, text)
		}
	}

	var old map[string]json.RawMessage
	decode(before, &old)
	delete(old, "coverage")
	legacy, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	put("legacy.json", string(legacy))
	diff.Coverage = nil
	decode(run("diff", "--before=legacy.json", "--after=after.json", "--format=json"), &diff)
	if diff.Coverage == nil || diff.Coverage.Before != nil || diff.Coverage.UngroupedChanges != nil {
		t.Fatalf("a legacy snapshot should leave before coverage and changes unavailable, got %+v", diff.Coverage)
	}
	checkCoverage("diff with legacy before", diff.Coverage.After, 2, added, kept)
}
