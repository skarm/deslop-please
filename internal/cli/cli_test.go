package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
	"github.com/skarm/deslop-please/internal/cli"
)

func TestRunReportsExpiredParentDeadline(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithDeadline(t.Context(), time.Time{})
	defer cancel()
	var stdout, stderr bytes.Buffer
	if code := cli.Run(ctx, []string{"version"}, &stdout, &stderr); code != 2 ||
		stdout.Len() != 0 || !strings.Contains(stderr.String(), context.DeadlineExceeded.Error()) {
		t.Fatalf("expired deadline: code=%d, stdout=%q, stderr=%q", code, &stdout, &stderr)
	}
}

func TestRunReportsParentDeadlineDuringOutput(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var stderr bytes.Buffer
		out := &waitOnWrite{done: ctx.Done()}
		if code := cli.Run(ctx, []string{"version"}, out, &stderr); code != 2 ||
			out.Len() == 0 || !strings.Contains(stderr.String(), context.DeadlineExceeded.Error()) {
			t.Fatalf("deadline during output: code=%d, stdout=%q, stderr=%q", code, out, &stderr)
		}
	})
}

type waitOnWrite struct {
	bytes.Buffer
	done <-chan struct{}
}

func (w *waitOnWrite) Write(p []byte) (int, error) {
	<-w.done
	return w.Buffer.Write(p)
}

func TestExplicitScopeOverridesConfig(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	data := []byte(`{"schemaVersion":1,"scan":{"jobs":4,"failOn":"error","timeout":"2s","tests":true,"offline":false}}`)
	if err := os.WriteFile(filepath.Join(root, ".deslop.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	settings, source, err := cli.ResolveScanForTest([]string{
		"--root=" + root, "--jobs=1", "--fail-on=none", "--offline=true", "--tests=false", "./...",
	})
	if err != nil || source != "root" || *settings.Jobs != 1 || *settings.FailOn != "none" ||
		settings.Tests || !*settings.Offline || *settings.Timeout != "2s" {
		t.Fatalf("resolved scope = %+v, %q, %v", settings, source, err)
	}
}

func TestConfiguredBuildTagsRemainSingleValues(t *testing.T) {
	t.Parallel()
	for _, tags := range []string{`[""]`, `["first,second"]`} {
		t.Run(tags, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			for name, content := range map[string]string{
				"go.mod":       "module example.test/tags\n\ngo 1.27.4\n",
				"source.go":    "package tags\n",
				".deslop.json": `{"schemaVersion":1,"scan":{"tags":` + tags + `}}`,
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			args := []string{"config", "validate", "--root=" + root}
			if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 2 ||
				stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid Go build tag") {
				t.Errorf("invalid profile was accepted during validation: code=%d, stdout=%q, stderr=%q", code, &stdout, &stderr)
			}
			stdout.Reset()
			stderr.Reset()
			args = make([]string, 0, 4)
			args = append(args, "scan", "--root="+root, "--fail-on=none")
			if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 2 ||
				stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid Go build tag") {
				t.Errorf("invalid configured tag: code=%d, stdout=%q, stderr=%q", code, &stdout, &stderr)
			}
			stdout.Reset()
			stderr.Reset()
			if code := cli.Run(t.Context(), append(args, "--tags=first,second"), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
				t.Errorf("explicit tags should override: code=%d, stderr=%q", code, &stderr)
			}
		})
	}
}

func TestConfigValidateChecksRuleGroupReferences(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		rules string
		code  int
	}{
		{"undefined API group", `"api-leak":{"options":{"forbiddenGroups":["missing"]}}`, 2},
		{"undefined specialization group", `"special-general-mixture":{"enabled":false,"options":{"genericGroups":["general"],"specializedGroups":["missing"]}}`, 2},
		{"defined groups", `"api-leak":{"options":{"forbiddenGroups":["special"]}},"special-general-mixture":{"options":{"genericGroups":["general"],"specializedGroups":["special"]}}`, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			data := `{"schemaVersion":1,"groups":[{"id":"general","packages":["example.test/general"]},{"id":"special","packages":["example.test/special"]}],"rules":{` + tt.rules + `}}`
			if err := os.WriteFile(filepath.Join(root, ".deslop.json"), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := cli.Run(t.Context(), []string{"config", "validate", "--root=" + root}, &stdout, &stderr)
			if code != tt.code {
				t.Fatalf("code=%d, stdout=%q, stderr=%q", code, &stdout, &stderr)
			}
			if tt.code == 2 && (stdout.Len() != 0 || !strings.Contains(stderr.String(), "undefined group")) {
				t.Fatalf("stdout=%q, stderr=%q", &stdout, &stderr)
			}
		})
	}
}

func TestScanAppliesUnmatchedPolicyWithoutGroups(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		policy string
		code   int
	}{
		{"allow", 0},
		{"warn", 1},
		{"error", 2},
	} {
		t.Run(tt.policy, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writePartialOutputFiles(t, root, map[string]string{
				"go.mod":       "module example.test/ungrouped\n\ngo 1.27.4\n",
				"ungrouped.go": "package ungrouped\n",
				".deslop.json": `{"schemaVersion":1,"groups":[],"unmatched":"` + tt.policy + `"}`,
			})
			var out, stderr bytes.Buffer
			code := cli.Run(t.Context(), []string{"scan", "--root=" + root, "--rules=cross-layer-access", "--format=json"}, &out, &stderr)
			if code != tt.code {
				t.Fatalf("scan returned %d, want %d; stdout=%s stderr=%s", code, tt.code, &out, &stderr)
			}
			if tt.policy == "error" {
				if out.Len() != 0 || !strings.Contains(stderr.String(), `package "example.test/ungrouped" has no architecture group`) {
					t.Fatalf("scan did not identify the ungrouped package: stdout=%s stderr=%s", &out, &stderr)
				}
				return
			}
			var got analysis.Report
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Status != analysis.Complete || len(got.Findings) != tt.code {
				t.Fatalf("unexpected scan status or findings: %s, %+v", got.Status, got.Findings)
			}
			if tt.policy == "warn" {
				f := got.Findings[0]
				if f.Subject != "example.test/ungrouped" || f.RuleID != "cross-layer-access" || f.Severity != analysis.Warning {
					t.Fatalf("unexpected unmatched warning: %+v", f)
				}
			}
		})
	}
}

func TestEmbeddedFieldSelectorsAcrossCommands(t *testing.T) {
	t.Parallel()
	const owner = "example.test/embedded/model#type:Holder"
	const field = owner + ".State"
	const legacy = owner + "#field:State:1"
	for _, id := range []string{field, legacy} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			for name, source := range map[string]string{
				"go.mod": "module example.test/embedded\n\ngo 1.27.4\n",
				"app.go": `package embedded
import "example.test/embedded/model"
func Replace(h *model.Holder) { h.State = nil }
`,
				"model/model.go": `package model
type State struct{}
type Holder struct{ *State }
func (h Holder) Current() *State { return h.State }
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
			quotedID := strconv.Quote(id)
			config := `{"schemaVersion":1,"rules":{
				"field-leak":{"options":{"representationFields":[` + strconv.Quote(field) + `]}},
				"decision-leakage":{"options":{"decisions":[{"id":"embedded-state","owner":` + strconv.Quote(owner) +
				`,"anchors":[{"kind":"reference","target":` + quotedID + `}]}]}}
			},"suppressions":[{"rule":"field-leak","subject":` + quotedID + `,"reason":"migration"}]}`
			if err := os.WriteFile(filepath.Join(root, ".deslop.json"), []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			run := func(dst any, args ...string) {
				t.Helper()
				var stdout, stderr bytes.Buffer
				if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 0 {
					t.Fatalf("%s: code=%d, stderr=%q", args[0], code, &stderr)
				}
				if err := json.Unmarshal(stdout.Bytes(), dst); err != nil {
					t.Fatal(err)
				}
			}
			var scan analysis.Report
			run(&scan, "scan", "--root="+root, "--format=json", "--fail-on=none", "--as-of=2026-11-28", "--rules=field-leak,decision-leakage")
			if !slices.ContainsFunc(scan.Findings, func(f analysis.Finding) bool {
				return f.RuleID == "field-leak" && f.Subject == field && f.Suppression == analysis.SuppressionSuppressed &&
					slices.ContainsFunc(f.Evidence, func(e analysis.Evidence) bool {
						return e.Kind == "configured-representation" && e.Target == field
					})
			}) || !slices.ContainsFunc(scan.Findings, func(f analysis.Finding) bool {
				return f.RuleID == "decision-leakage" && slices.ContainsFunc(f.Evidence, func(e analysis.Evidence) bool {
					return e.Target == field
				})
			}) {
				t.Fatalf("missing canonical field findings for %q: %+v", id, scan.Findings)
			}
			var impact cli.ImpactResultForTest
			run(&impact, "impact", "--root="+root, "--format=json", "--symbol="+id)
			if impact.Target != field || !slices.ContainsFunc(impact.Dependents, func(d cli.DependentForTest) bool {
				return d.ID == "example.test/embedded#func:Replace"
			}) {
				t.Fatalf("wrong impact for %q: %+v", id, impact)
			}
		})
	}
}

func TestRenderReportsCancellationDuringWrite(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	code, err := cli.RenderScanForTest(ctx, cancelOnWrite{cancel}, analysis.NewReport("test"))
	if code != 2 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled render: code=%d, err=%v", code, err)
	}
}

func TestBaselinePruneRejectsOversizedOutput(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("go.mod", []byte("module example.test/cycle\n\ngo 1.27.4\n"))
	write("cycle.go", []byte(`package cycle
type A struct{}
type B struct{}
func (A) Use() { B{}.Use() }
func (B) Use() { A{}.Use() }
`))
	write(".deslop.json", []byte(`{"schemaVersion":1,"rules":{"tangle":{"options":{"minNodes":2,"minEdges":2,"minDensity":0}}}}`))
	var stdout, stderr bytes.Buffer
	run := func(mode string, args ...string) int {
		stdout.Reset()
		stderr.Reset()
		return cli.Run(t.Context(), append([]string{"baseline", mode, "--root=" + root, "--rules=tangle"}, args...), &stdout, &stderr)
	}
	if code := run("create", "--output=-"); code != 0 {
		t.Fatalf("create baseline: code=%d, stderr=%q", code, &stderr)
	}
	var base baseline.File
	if err := json.Unmarshal(stdout.Bytes(), &base); err != nil || len(base.Entries) != 1 {
		t.Fatalf("expected one baseline entry, got %d, err=%v", len(base.Entries), err)
	}
	// Compact JSON fits the read limit while the usual indentation
	// of the same retained evidence pushes the output past that limit.
	keys := make([]string, 230_000)
	for i := range keys {
		digits := strconv.FormatInt(int64(i), 16)
		keys[i] = strings.Repeat("0", 64-len(digits)) + digits
	}
	base.Entries[0].Comparison = &analysis.Comparison{Version: 1, Keys: keys}
	packed, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	input := write("packed.json", packed)
	if _, err := baseline.Load(input); err != nil {
		t.Fatalf("compact input must be readable: %v", err)
	}

	const previous = "previous destination\n"
	destination := write("pruned.json", []byte(previous))
	for _, output := range []string{destination, "-"} {
		code := run("prune", "--baseline="+input, "--output="+output)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "16 MiB") {
			t.Errorf("oversized baseline: code=%d, stdout bytes=%d, stderr=%q", code, stdout.Len(), &stderr)
		}
	}
	if data, err := os.ReadFile(destination); err != nil || string(data) != previous {
		t.Fatalf("existing output changed: bytes=%d, err=%v", len(data), err)
	}
}

type cancelOnWrite struct{ cancel context.CancelFunc }

func (w cancelOnWrite) Write(p []byte) (int, error) {
	w.cancel()
	return len(p), nil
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
	check(t, filepath.Join(root, "previous.json"), 0, "scan", "--fail-on=none")
	check(t, input, 2, "scan")
	check(t, input, 2, "graph")
	check(t, input, 2, "graph", "--kind=calls")
	check(t, input, 2, "baseline", "create")
	t.Run("output alias", func(t *testing.T) {
		t.Parallel()
		alias := filepath.Join(root, "alias.json")
		if err := os.Link(input, alias); err != nil {
			t.Skipf("cannot create fixture hardlink: %v", err)
		}
		check(t, alias, 2, "scan")
	})
}

func TestImpactDirectionAndLimits(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	put := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("go.mod", "module example.test/impact\n\ngo 1.27.4\n")
	put("call.go", "package impact\nfunc A(){B()}\nfunc B(){C()}\nfunc C(){}\n")
	var out, err bytes.Buffer
	args := []string{"impact", "--root=" + root, "--symbol=example.test/impact#func:C", "--depth=2", "--limit=1", "--format=json"}
	if code := cli.Run(t.Context(), args, &out, &err); code != 0 || err.Len() != 0 ||
		!strings.Contains(out.String(), `"limitReached": true`) ||
		!strings.Contains(out.String(), `"id": "example.test/impact#func:B"`) ||
		strings.Contains(out.String(), "#func:A") {
		t.Fatalf("impact code/output = %d %s %s", code, out.String(), err.String())
	}
	out.Reset()
	err.Reset()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := cli.Run(ctx, args, &out, &err); code != 130 || out.Len()+err.Len() != 0 {
		t.Fatalf("cancelled impact code/output = %d %s %s", code, out.String(), err.String())
	}
}

func TestPartialImpactExplainsLoadIssue(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, content := range map[string]string{
		"go.mod": "module example.test/partial\n\ngo 1.27.4\n",
		"bad.go": "package partial\nvar _ = missing\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	args := []string{"impact", "--root=" + root, "--kind=packages", "--symbol=example.test/partial", "--partial"}
	if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 2 || stderr.Len() != 0 ||
		!strings.Contains(stdout.String(), "Go type error") {
		t.Fatalf("partial impact: code=%d, stdout=%q, stderr=%q", code, &stdout, &stderr)
	}
}

func TestImpactTextExplainsWorkBudget(t *testing.T) {
	t.Parallel()
	r := cli.ImpactResultForTest{
		Status: analysis.Partial, Target: "target", Kind: "symbols", WorkExhausted: true,
		Dependents: []cli.DependentForTest{{ID: "caller", Depth: 1, Path: []string{"caller", "target"}}},
	}
	var out bytes.Buffer
	if err := cli.WriteImpactTextForTest(r, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1  caller  [caller target]\n") ||
		!strings.Contains(out.String(), "Impact work budget exceeded") ||
		strings.Contains(out.String(), "omitted at the requested limit") {
		t.Fatalf("impact with exhausted work budget: %q", &out)
	}
}

func TestUpstreamModuleCycleChecksContextOutsideReportScope(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	put := func(name, data string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("go.mod", "module example.test/modules\n\ngo 1.27.4\n")
	put("left/state/state.go", "package state\nconst Value = 1\n")
	put("right/state/state.go", "package state\nconst Value = 2\n")
	put("left/client/client.go", "package client\nimport \"example.test/modules/right/state\"\nconst Value = state.Value\n")
	put("right/client/client.go", "package client\nimport \"example.test/modules/left/state\"\nconst Value = state.Value\n")
	put("assets/source.go", "package assets\nimport _ \"embed\"\n//go:embed payload.txt\nvar Payload string\n")
	put("assets/payload.txt", "embedded input\n")
	put("upstream.json", `{"schemaVersion":1,"rules":{"module-cycle":{"options":{"profile":"upstream"}}}}`)

	check := func(wantStatus int, args ...string) analysis.Report {
		t.Helper()
		opts := make([]string, 0, 6+len(args))
		opts = append(opts, "scan", "--root="+root, "--rules=module-cycle", "--format=json", "--partial")
		opts = append(opts, args...)
		opts = append(opts, "./left/client")
		var stdout, stderr bytes.Buffer
		gotStatus := cli.Run(t.Context(), opts, &stdout, &stderr)
		if gotStatus != wantStatus || stderr.Len() != 0 {
			t.Fatalf("scan code=%d, want %d, stderr=%s", gotStatus, wantStatus, &stderr)
		}
		var r analysis.Report
		if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
			t.Fatalf("invalid JSON report: %v\n%s", err, &stdout)
		}
		return r
	}
	r := check(0, "--config="+filepath.Join(root, "upstream.json"))
	if r.Status != analysis.Complete || len(r.Findings) != 1 || r.Findings[0].RuleVersion != "2" ||
		!slices.Equal(r.Coverage.Packages, []string{"example.test/modules/left/client"}) {
		t.Fatalf("unexpected compatibility cycle or scan scope: %+v", r)
	}
	checkOutput := func(message string) {
		t.Helper()
		payload := filepath.Join(root, "assets", "payload.txt")
		var stdout, stderr bytes.Buffer
		args := []string{
			"scan", "--root=" + root, "--rules=module-cycle", "--partial",
			"--config=" + filepath.Join(root, "upstream.json"), "--output=" + payload, "./left/client",
		}
		if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 2 ||
			!strings.Contains(stderr.String(), message) {
			t.Fatalf("widened scan writing to embedded input: %d, %s", code, &stderr)
		}
		if data, err := os.ReadFile(payload); err != nil || string(data) != "embedded input\n" {
			t.Fatalf("unselected package's embedded input changed: %q, %v", data, err)
		}
	}
	checkOutput("cannot replace a Go compilation input")

	put("unrelated/broken.go", "package unrelated\nvar _ = missing\n")
	r = check(2, "--config="+filepath.Join(root, "upstream.json"))
	if r.Status != analysis.Partial || !slices.ContainsFunc(r.Issues, func(issue analysis.Issue) bool {
		return issue.Kind == "type" && issue.Package == "example.test/modules/unrelated"
	}) {
		t.Fatalf("widened load failed without its physical context: %+v", r)
	}
	checkOutput("cannot replace a Go compilation input")
	r = check(0)
	if r.Status != analysis.Complete || len(r.Findings) != 0 || len(r.Issues) != 0 {
		t.Fatalf("default import rule widened its scan: %+v", r)
	}
	if err := os.Remove(filepath.Join(root, "unrelated", "broken.go")); err != nil {
		t.Fatal(err)
	}
	put("assets/padding.s", "// Oversized assembly input outside the report scope.\n")
	if err := os.Truncate(filepath.Join(root, "assets", "padding.s"), 17<<20); err != nil {
		t.Fatal(err)
	}
	r = check(2, "--config="+filepath.Join(root, "upstream.json"))
	if r.Status != analysis.Partial || len(r.Rules) != 1 || !strings.Contains(r.Rules[0].Reason, "source limit exceeded") {
		t.Fatalf("failed widened load did not preserve its reason: %+v", r)
	}
	checkOutput("cannot replace output without the expanded Go input inventory")
	if err := os.Remove(filepath.Join(root, "assets", "padding.s")); err != nil {
		t.Fatal(err)
	}
	put("left/client/client.go", "package client\nvar _ = missing\n")
	r = check(2, "--config="+filepath.Join(root, "upstream.json"))
	if r.Status != analysis.Partial || !slices.ContainsFunc(r.Issues, func(issue analysis.Issue) bool {
		return issue.Kind == "type" && issue.Package == "example.test/modules/left/client"
	}) {
		t.Fatalf("partial selection lost its type error: %+v", r)
	}
	checkOutput("cannot replace output without the expanded Go input inventory")
}

func TestGraphCommandsRejectScanOptions(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"graph", "impact"} {
		for _, option := range []string{"baseline", "rules", "exclude-rules", "as-of", "fail-on", "jobs"} {
			var stdout, stderr bytes.Buffer
			code := cli.Run(t.Context(), []string{command, "--" + option + "=unused"}, &stdout, &stderr)
			if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "flag provided but not defined: -"+option) {
				t.Errorf("%s --%s = %d, %s, %s", command, option, code, &stdout, &stderr)
			}
		}
	}
}
