package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/cli"
)

func TestDocumentedReviewExamples(t *testing.T) {
	t.Parallel()
	const examples = "../../docs/examples"
	run := func(t *testing.T, rule, stage string, args ...string) []byte {
		t.Helper()
		root := filepath.Join(examples, rule, stage)
		args = append(args, "--root="+root, "--rules="+rule, "--offline")
		var stdout, stderr bytes.Buffer
		if code := cli.Run(t.Context(), args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
			t.Fatalf("%v: exit %d, want 0; stdout=%s stderr=%s", args, code, &stdout, &stderr)
		}
		return stdout.Bytes()
	}
	decode := func(t *testing.T, data []byte) analysis.Report {
		t.Helper()
		var got analysis.Report
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if got.Status != analysis.Complete || len(got.Rules) != 1 || got.Rules[0].Status != analysis.RuleRan {
			t.Fatalf("expected the example rule to run on a complete project: status=%q rules=%v issues=%v", got.Status, got.Rules, got.Issues)
		}
		return got
	}

	for _, tc := range []struct{ rule, subject, configFile string }{
		{rule: "tangle", subject: "example.com/service#type:Counter"},
		{rule: "field-leak", subject: "example.com/shop/queue#type:Queue.Head"},
		{rule: "shallow-module", subject: "example.com/shop/pricing", configFile: "upstream.json"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			t.Parallel()
			args := []string{"scan", "--format=json", "--fail-on=none"}
			if tc.configFile != "" {
				args = append(args, "--config="+filepath.Join(examples, tc.rule, tc.configFile))
			}
			before := decode(t, run(t, tc.rule, "before", args...))
			if len(before.Findings) != 1 || before.Findings[0].RuleID != tc.rule || before.Findings[0].Subject != tc.subject {
				t.Errorf("before: got findings %+v, want one %s finding for %s", before.Findings, tc.rule, tc.subject)
			}
			after := decode(t, run(t, tc.rule, "after", args...))
			if len(after.Findings) != 0 {
				t.Errorf("after: got findings %+v, want none", after.Findings)
			}
		})
	}

	t.Run("shallow-module_default_profile", func(t *testing.T) {
		t.Parallel()
		const subject = "example.com/shop/pricing#type:Cart"
		for _, tc := range []struct {
			stage string
			want  float64
		}{{"before", 8}, {"after", 1}} {
			got := decode(t, run(t, "shallow-module", tc.stage, "scan", "--format=json", "--fail-on=none"))
			at := slices.IndexFunc(got.Inventory, func(item analysis.Item) bool {
				return item.Kind == "type-depth" && item.Subject == subject
			})
			if at < 0 {
				t.Fatalf("%s: type-depth inventory for %s is missing", tc.stage, subject)
			}
			if got := got.Inventory[at].Values["A"]; got != tc.want {
				t.Errorf("%s: %s has %v observed surface operations, want %v", tc.stage, subject, got, tc.want)
			}
		}
	})

	t.Run("layer-cycle_baseline", func(t *testing.T) {
		t.Parallel()
		const rule = "layer-cycle"
		config := "--config=" + filepath.Join(examples, rule, "deslop.json")
		snapshot := filepath.Join(t.TempDir(), "baseline.json")
		run(t, rule, "before", "baseline", "create", config, "--output="+snapshot)
		got := decode(t, run(t, rule, "after", "baseline", "check", config, "--baseline="+snapshot, "--format=json"))
		if len(got.Findings) != 0 || got.BaselineSummary[analysis.BaselineResolved] != 1 {
			t.Fatalf("after: findings=%+v baseline=%v; want one resolved cycle", got.Findings, got.BaselineSummary)
		}
	})
}

func TestRepetitionRuleSelectionAndPartialReport(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"go.mod": "module example.test/duplicates\n\ngo 1.27.4\n",
		"duplicates.go": `package duplicates
func Note(int) {}
func Short(x int) int { a := x + 1; a *= 2; a -= x; a ^= 31; return a }
func Long(x int) int { a := x + 1; a *= 2; Note(a); a -= x; a ^= 31; return a }
func SecondLong(x int) int { a := x + 1; a *= 2; Note(a); a -= x; a ^= 31; return a }
func Branches(b bool, x int) int {
	if b { y := x + 3; y *= 5; y -= x; y ^= 17; return y
	} else { z := x + 3; z *= 5; z -= x; z ^= 17; return z }
}
`,
		".deslop.json": `{"schemaVersion":1,"rules":{"near-repetition":{"enabled":true},"branch-repetition":{"enabled":true}}}`,
		"limited.json": `{"schemaVersion":1,"rules":{"near-repetition":{"options":{"maxVariants":1}}}}`,
	})
	run := func(t *testing.T, wantCode int, flags ...string) []byte {
		t.Helper()
		args := make([]string, 0, 5+len(flags))
		args = append(args, "scan", "--root="+root, "--offline", "--format=json", "--fail-on=none")
		args = append(args, flags...)
		var stdout, stderr bytes.Buffer
		if code := cli.Run(t.Context(), args, &stdout, &stderr); code != wantCode || stderr.Len() != 0 {
			t.Fatalf("scan %v: exit %d (want %d), stderr=%s stdout=%s", flags, code, wantCode, &stderr, &stdout)
		}

		return stdout.Bytes()
	}

	serial := run(t, 0, "--jobs=1")
	if parallel := run(t, 0, "--jobs=4"); !bytes.Equal(serial, parallel) {
		t.Fatal("parallel scan changed report output")
	}

	var complete analysis.Report
	if err := json.Unmarshal(serial, &complete); err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]int)
	for _, finding := range complete.Findings {
		counts[finding.RuleID]++
	}
	if complete.Status != analysis.Complete || counts["near-repetition"] != 2 || counts["branch-repetition"] != 1 {
		t.Fatalf("status=%s counts=%v", complete.Status, counts)
	}

	raw := run(t, 2, "--rules=near-repetition", "--partial", "--config="+filepath.Join(root, "limited.json"))
	var partial analysis.Report
	if err := json.Unmarshal(raw, &partial); err != nil {
		t.Fatal(err)
	}
	if partial.Status != analysis.Partial || len(partial.Findings) != 0 || len(partial.Rules) != 1 ||
		partial.Rules[0].Status != analysis.RuleFailed || !strings.Contains(partial.Rules[0].Reason, "variant budget") {
		t.Fatalf("status=%s rules=%+v findings=%+v", partial.Status, partial.Rules, partial.Findings)
	}
}
