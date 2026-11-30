package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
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
