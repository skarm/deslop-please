package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/cli"
)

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
