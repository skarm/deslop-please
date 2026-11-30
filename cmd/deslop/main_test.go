package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "deslop")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n\ngo 1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "fixture.go"), []byte("package fixture\nfunc Exported() int { return 3 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "invalid.json"), []byte(`{"schemaVersion":1,"schemaVersion":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		args           []string
		code           int
		stdout, stderr string
	}{
		{[]string{"--help"}, 0, "graph --kind calls [--format json|yaml|svg] [--symbol NAME|ID [--depth N]]", ""},
		{[]string{"version", "--format=json"}, 0, `"version"`, ""},
		{[]string{"rules", "list"}, 0, "tangle", ""},
		{[]string{"rules", "explain", "--help"}, 0, "Usage: deslop rules explain RULE_ID", ""},
		{[]string{"config", "validate"}, 0, "Configuration valid", ""},
		{[]string{"config", "validate", "--config", "invalid.json"}, 2, "", "duplicate"},
		{[]string{"unexpected"}, 2, "", "unknown command"},
		{[]string{"scan", "--jobs=0"}, 2, "", "jobs"},
		{[]string{"scan", "--timeout=-2s"}, 2, "", "timeout"},
		{[]string{"scan", "--fail-on=other"}, 2, "", "fail-on"},
		{[]string{"scan", "./...", "--goos=linux"}, 2, "", "before"},
		{[]string{"scan", "--rules=repetition"}, 0, "Analysis complete", ""},
		{[]string{"scan"}, 0, "Analysis complete", ""},
		{[]string{"scan", "--format=json"}, 0, `"kind": "package"`, ""},
		{[]string{"baseline", "create", "--output=-", "--format=json"}, 0, `"entries": []`, ""},
		{[]string{"baseline", "create", "--output=-", "--format=sarif"}, 2, "", "format must be json"},
		{[]string{"baseline", "prune", "--output=-", "--baseline=missing.json", "--format=sarif"}, 2, "", "format must be json"},
		{[]string{"baseline", "create", "--output=-", "--fail-on=warning"}, 2, "", "flag provided but not defined"},
		{[]string{"baseline", "prune", "--output=-", "--baseline=missing.json", "--partial"}, 2, "", "flag provided but not defined"},
		{[]string{"graph", "--kind=symbols"}, 0, "example.test/fixture#func:Exported", ""},
		{[]string{"graph", "--format=dot"}, 0, `digraph "packages"`, ""},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), exe, tt.args...)
			cmd.Dir = root
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			code := 0
			if err := cmd.Run(); err != nil {
				status := &exec.ExitError{}
				ok := errors.As(err, &status)
				if !ok {
					t.Fatal(err)
				}
				code = status.ExitCode()
			}
			if code != tt.code || !matches(stdout.String(), tt.stdout) || !matches(stderr.String(), tt.stderr) {
				t.Fatalf("code=%d, stdout=%q, stderr=%q; want %d and %q/%q", code, stdout.String(), stderr.String(), tt.code, tt.stdout, tt.stderr)
			}
		})
	}
	t.Run("call graph SVG and JSON", func(t *testing.T) { testCallGraphCLI(t, exe) })
	t.Run("group graph diff", func(t *testing.T) { testGroupGraphDiffCLI(t, exe) })
	t.Run("group coverage in graph and diff", func(t *testing.T) { testGroupCoverageCLI(t, exe) })
	t.Run("layer cycle import witness and baseline", func(t *testing.T) { testLayerCycleWitnessCLI(t, exe) })
	t.Run("cgo exclusions in coverage", func(t *testing.T) { testCGOSkippedPackages(t, exe) })
	t.Run("impact from Git patch", func(t *testing.T) { testImpactGitPatch(t, exe) })
	t.Run("architecture contract review", func(t *testing.T) { testContractReview(t, exe) })
	t.Run("field IDs across package scopes", func(t *testing.T) { testFieldIDsAcrossScopes(t, exe) })
	t.Run("field leak neighbors and baseline", func(t *testing.T) { testFieldLeakNeighborsCLI(t, exe) })
	t.Run("policy baseline and partial", func(t *testing.T) {
		testPolicyAndBaseline(t, exe)
	})
}

func testFieldIDsAcrossScopes(t *testing.T, exe string) {
	t.Helper()
	root := t.TempDir()
	const module = "example.test/fields"
	for name, source := range map[string]string{
		"go.mod": "module " + module + "\n\ngo 1.27.4\n",
		"model/model.go": `package model
import "example.test/fields/origin"
type Derived Base
type Base struct{ Value int }
type NamedAlias = Derived
type Alias = struct{ Label string }
type AliasCopy = Alias
type FromAlias AliasCopy
type Independent = struct{ Label string }
type GenericDerived[T any] origin.GenericBase[T]
`,
		"origin/base.go": `package origin
type GenericBase[T any] privateBase[T]; type privateBase[T any] struct{ Item T }
`,
		".deslop.json": `{
	"schemaVersion": 1,
	"groups": [
		{"id": "model", "packages": ["example.test/fields/model"]},
		{"id": "origin", "packages": ["example.test/fields/origin"]}
	],
	"boundaries": [{"from": "model", "deny": ["origin"]}]
}`,
		"app.go": `package fields
import (
	"example.test/fields/model"
	"example.test/fields/origin"
)
func ReadDerived(value *model.NamedAlias) int { return value.Value }
func ReadBase(value model.Base) int { return value.Value }
func ReadAlias(value model.Alias) string { return value.Label }
func ReadAliasCopy(value model.AliasCopy) string { return value.Label }
func ReadFromAlias(value model.FromAlias) string { return value.Label }
func ReadIndependent(value model.Independent) string { return value.Label }
func ReadGenericDerived(value model.GenericDerived[int]) int { return value.Item }
func ReadGenericBase(value origin.GenericBase[string]) string { return value.Item }
func MakeDerived() model.NamedAlias { return model.NamedAlias{Value: 1} }
`,
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runJSON := func(result any, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Dir = root
		output, err := cmd.Output()
		if err != nil {
			exit := &exec.ExitError{}
			if errors.As(err, &exit) {
				t.Fatalf("%v: %v\n%s", args, err, exit.Stderr)
			}
			t.Fatal(err)
		}
		if err := json.Unmarshal(output, result); err != nil {
			t.Fatal(err)
		}
	}
	readIDs := func(pattern string) map[string]string {
		t.Helper()
		var result struct {
			Edges []struct{ From, To, Kind string }
		}
		runJSON(&result, "graph", "--kind=symbols", "--format=json", pattern)
		ids := make(map[string]string)
		for _, edge := range result.Edges {
			function, appFunction := strings.CutPrefix(edge.From, module+"#func:")
			if !appFunction || !strings.HasPrefix(edge.To, module+"/") || (edge.Kind != "read" && edge.Kind != "composite-init") {
				continue
			}
			if _, exists := ids[function]; exists {
				t.Fatalf("graph %s: more than one dependency field accessed by %s", pattern, edge.From)
			}
			ids[function] = edge.To
		}
		return ids
	}
	narrow, wide := readIDs("."), readIDs("./...")
	const base = module + "/model#type:Base.Value"
	const alias = module + "/model#type:Alias.Label"
	for _, use := range []struct{ function, want string }{
		{"ReadDerived", base},
		{"ReadBase", base},
		{"ReadAlias", alias},
		{"ReadAliasCopy", alias},
		{"ReadFromAlias", alias},
		{"ReadIndependent", module + "/model#type:Independent.Label"},
		{"ReadGenericDerived", module + "/origin#type:privateBase.Item"},
		{"ReadGenericBase", module + "/origin#type:privateBase.Item"},
		{"MakeDerived", base},
	} {
		if a, b := narrow[use.function], wide[use.function]; a != use.want || b != use.want {
			t.Errorf("%s field ID: narrow %q, wide %q, want %q", use.function, a, b, use.want)
		}
	}
	for _, pattern := range []string{".", "./..."} {
		for _, field := range []struct{ legacy, canonical string }{
			{module + "/model#type:Derived.Value", base},
			{module + "/model#object:Alias.aF0", alias},
		} {
			var impact struct{ Target string }
			runJSON(&impact, "impact", "--kind=symbols", "--format=json", "--symbol="+field.legacy, pattern)
			if impact.Target != field.canonical {
				t.Errorf("impact %s on %s resolved %q, want %q", pattern, field.legacy, impact.Target, field.canonical)
			}
		}
	}
	var narrowScan, wideScan struct {
		Coverage struct{ Packages []string }
		Findings []struct{ RuleID string }
	}
	runJSON(&narrowScan, "scan", "--rules=cross-layer-access", "--fail-on=none", "--format=json", ".")
	if packages := narrowScan.Coverage.Packages; len(packages) != 1 || packages[0] != module || len(narrowScan.Findings) != 0 {
		t.Errorf("narrow scan includes dependency diagnostics: %+v", narrowScan)
	}
	runJSON(&wideScan, "scan", "--rules=cross-layer-access", "--fail-on=none", "--format=json", "./...")
	if len(wideScan.Findings) != 1 || wideScan.Findings[0].RuleID != "cross-layer-access" {
		t.Errorf("wide scan should diagnose model's import of origin: %+v", wideScan.Findings)
	}
}

func matches(s, want string) bool {
	if want == "" {
		return s == ""
	}
	return strings.Contains(s, want)
}

func testPolicyAndBaseline(t *testing.T, exe string) {
	t.Helper()
	root := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		target := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(code int, want string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Dir = root
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		status := 0
		if err := cmd.Run(); err != nil {
			exit := &exec.ExitError{}
			ok := errors.As(err, &exit)
			if !ok {
				t.Fatal(err)
			}
			status = exit.ExitCode()
		}
		if status != code || !strings.Contains(out.String()+stderr.String(), want) {
			t.Fatalf("%v: code %d stdout %q stderr %q, want %d and %q", args, status, out.String(), stderr.String(), code, want)
		}
		return out.String()
	}
	put("go.mod", "module example.test/policy\n\ngo 1.27.4\n")
	put("domain/domain.go", `package domain
import _ "example.test/policy/storage"
`)
	put("storage/storage.go", "package storage\n")
	const policy = `{"schemaVersion":1,"groups":[{"id":"domain","packages":["example.test/policy/domain"]},{"id":"store","packages":["example.test/policy/storage/**"]}],"boundaries":[{"from":"domain","deny":["store"]}]}`
	missingGroupPolicy := strings.Replace(policy, `"example.test/policy/storage/**"`, `"example.test/policy/storag/**"`, 1)
	put(".deslop.json", missingGroupPolicy)
	run(0, "Analysis complete", "scan")
	run(2, `architecture group "store" selector "example.test/policy/storag/**" matches no package`, "scan", "--strict-groups")
	put(".deslop.json", strings.Replace(policy, `"example.test/policy/domain"]`, `"example.test/policy/domain","example.test/policy/domai"]`, 1))
	data := run(2, `"status": "partial"`, "scan", "--strict-groups", "--partial", "--format=json")
	var strictReport struct {
		Issues []struct{ Kind, Message string }
	}
	if err := json.Unmarshal([]byte(data), &strictReport); err != nil {
		t.Fatal(err)
	}
	if len(strictReport.Issues) != 1 || strictReport.Issues[0].Kind != "group-selector" ||
		!strings.Contains(strictReport.Issues[0].Message, `"example.test/policy/domai"`) {
		t.Fatalf("expected one issue for the unused selector: %s", data)
	}
	put(".deslop.json", strings.Replace(policy, `"schemaVersion":1`, `"schemaVersion":1,"scan":{"strictGroups":true}`, 1))
	run(1, "warning[cross-layer-access]", "scan", "./domain")
	run(2, `architecture group "domain" selector`, "scan", "./storage")
	run(0, "Analysis complete", "scan", "--strict-groups=false", "./storage")
	put(".deslop.json", policy)
	run(1, "warning[cross-layer-access]", "scan")
	run(0, "", "baseline", "create", "--strict-groups", "--output=base.json")
	put(".deslop.json", missingGroupPolicy)
	run(2, `architecture group "store" selector`, "baseline", "check", "--baseline=base.json", "--strict-groups")
	run(2, `"kind": "group-selector"`, "baseline", "check", "--baseline=base.json", "--strict-groups", "--partial", "--format=json")
	put(".deslop.json", strings.Replace(missingGroupPolicy, `"schemaVersion":1`, `"schemaVersion":1,"scan":{"partial":true}`, 1))
	run(2, `architecture group "store" selector`, "baseline", "create", "--strict-groups", "--output=invalid.json")
	run(2, `architecture group "store" selector`, "baseline", "prune", "--baseline=base.json", "--strict-groups", "--output=invalid.json")
	if _, err := os.Stat(filepath.Join(root, "invalid.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("incomplete analysis produced a baseline snapshot: %v", err)
	}
	put(".deslop.json", policy)
	put("domain/domain.go", `// A line shift preserves a stable fingerprint.
package domain
import _ "example.test/policy/storage"
`)
	run(0, `"baseline": "existing"`, "baseline", "check", "--baseline=base.json", "--format=json")
	const suppression = `{"rule":"cross-layer-access","subject":"example.test/policy/domain","reason":"Drain legacy storage","expires":"2099-01-01"}`
	put(".deslop.json", strings.TrimSuffix(policy, "}")+`,"suppressions":[`+suppression+`]}`)
	run(0, "", "baseline", "create", "--output=suppressed.json")
	run(0, `(existing, suppressed)`, "baseline", "check", "--baseline=suppressed.json", "--as-of=2098-12-31")
	run(1, `(existing, expired)`, "baseline", "check", "--baseline=suppressed.json", "--as-of=2099-01-01")
	run(1, `(existing, expired)`, "scan", "--baseline=suppressed.json", "--as-of=2099-01-01")
	run(0, `(existing, expired)`, "baseline", "check", "--baseline=suppressed.json", "--as-of=2099-01-01", "--fail-on=none")
	const renewal = `{"rule":"cross-layer-access","subject":"example.test/policy/domain","reason":"Approved extension","expires":"2099-02-01"}`
	put(".deslop.json", strings.TrimSuffix(policy, "}")+`,"suppressions":[`+suppression+`,`+renewal+`]}`)
	run(0, `(existing, suppressed)`, "baseline", "check", "--baseline=suppressed.json", "--as-of=2099-01-01")
	put(".deslop.json", policy)
	put("storage/second/second.go", "package second\n")
	put("domain/domain.go", `package domain
import _ "example.test/policy/storage"
import _ "example.test/policy/storage/second"
`)
	run(1, `"baseline": "worsened"`, "baseline", "check", "--baseline=base.json", "--format=json")
	run(2, "cannot replace", "scan", "--output=domain/domain.go")
	put("domain/broken.go", "package domain\nvar x = missing\n")
	run(2, "incomplete", "scan")
	run(2, `"status": "partial"`, "scan", "--partial", "--format=json")
	run(2, "complete analysis", "baseline", "prune", "--baseline=base.json", "--output=base.json")
}
