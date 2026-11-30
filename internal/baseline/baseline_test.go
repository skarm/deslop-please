package baseline_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/skarm/deslop-please/internal/baseline"

	"github.com/skarm/deslop-please/internal/analysis"
)

const baselineByteLimit = 16 << 20

func TestCreateRejectsUnusableReport(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		edit func(*analysis.Report)
	}{
		{"missing scope", func(r *analysis.Report) { r.Coverage.Fingerprint = "" }},
		{"invalid rule", func(r *analysis.Report) { r.Findings[0].RuleID = "Invalid Rule" }},
		{"unsupported evidence version", func(r *analysis.Report) { r.Findings[0].Comparison.Version++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := snapshot([]string{"a"}, 1)
			test.edit(&r)

			if err := r.Normalize(); err != nil {
				t.Fatal(err)
			}
			if _, err := baseline.Create(r); err == nil {
				t.Fatal("created a snapshot that could not be loaded")
			}
		})
	}
}

func TestCreateCopiesComparableEvidence(t *testing.T) {
	t.Parallel()

	r := snapshot([]string{"a"}, 1)
	base, err := baseline.Create(r)
	if err != nil {
		t.Fatal(err)
	}

	r.Findings[0].Comparison.Keys[0] = "changed"
	r.Findings[0].Comparison.Complete = false

	want := &analysis.Comparison{Version: analysis.ComparisonVersion, Keys: []string{"a"}, Complete: true}
	if got := base.Entries[0].Comparison; !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot evidence = %+v, want %+v", got, want)
	}
}

func TestLoadFollowsExplicitSymlink(t *testing.T) {
	t.Parallel()
	scope := strings.Repeat("a", 64)
	content := `{"schemaVersion":1,"scope":` + strconv.Quote(scope) + `,"entries":[]}`
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.Symlink(path, link); err != nil {
		const privilegeNotHeld = syscall.Errno(1314) // Windows ERROR_PRIVILEGE_NOT_HELD.
		if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || errors.Is(err, privilegeNotHeld)) {
			t.Skipf("Windows host lacks symlink creation privileges: %v", err)
		}
		t.Fatal(err)
	}
	if got, err := baseline.Load(link); err != nil || got.Scope != scope {
		t.Fatalf("baseline symlink = %+v, %v", got, err)
	}
}

func TestWriteBaselineWithinLoadBudget(t *testing.T) {
	t.Parallel()
	r := snapshot([]string{"a"}, 1)
	base, err := baseline.Create(r)
	if err != nil {
		t.Fatal(err)
	}
	output, err := base.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, output, 0o600); err != nil {
		t.Fatal(err)
	}
	if read, err := baseline.Load(path); err != nil || len(read.Entries) != 1 ||
		read.Entries[0].Fingerprint != base.Entries[0].Fingerprint {
		t.Fatalf("round trip = %+v, %v", read, err)
	}

	// The limit includes indentation and the trailing newline.
	key := strings.Repeat("a", baselineByteLimit-len(output))
	base.Entries[0].Comparison.Keys[0] += key
	if output, err := base.Marshal(); err != nil || len(output) != baselineByteLimit {
		t.Fatalf("baseline at limit was %d bytes, %v", len(output), err)
	}
	base.Entries[0].Comparison.Keys[0] += "a"
	if output, err := base.Marshal(); err == nil || output != nil {
		t.Fatalf("oversized baseline returned %d bytes, %v", len(output), err)
	}
}

func TestEmptyBaselineWritesEntriesArray(t *testing.T) {
	t.Parallel()
	r := cycleReport()
	base, err := baseline.Create(r)
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := base.Prune(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []baseline.File{base, pruned} {
		output, err := file.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(output), `"entries": []`) {
			t.Errorf("empty entries were serialized incorrectly: %s", output)
		}
	}
}

func TestLoadRequiresEvidenceCompleteness(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, evidence string
		wantError      bool
		complete       bool
	}{
		{"omitted", `{"version":1}`, true, false},
		{"incomplete", `{"version":1,"complete":false}`, false, false},
		{"complete", `{"version":1,"complete":true}`, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "baseline.json")
			digest := strconv.Quote(strings.Repeat("a", 64))
			content := `{"schemaVersion":1,"scope":` + digest + `,"entries":[{"ruleId":"test","fingerprint":` + digest +
				`,"comparableEvidence":` + test.evidence + `}]}`
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			file, err := baseline.Load(path)
			if test.wantError {
				if err == nil {
					t.Fatal("missing required evidence completeness was accepted")
				}
				return
			}
			if err != nil || len(file.Entries) != 1 || file.Entries[0].Comparison == nil ||
				file.Entries[0].Comparison.Complete != test.complete {
				t.Fatalf("baseline evidence = %+v, %v", file.Entries, err)
			}
		})
	}
}

func TestRoundTripAndComparison(t *testing.T) {
	t.Parallel()
	old := snapshot([]string{"a"}, 1)
	base, err := baseline.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(f).Encode(base); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	base, err = baseline.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		keys []string
		want string
	}{
		{[]string{"a"}, "existing"}, {[]string{"a", "b"}, "worsened"}, {[]string{"b"}, "changed"},
	} {
		current := snapshot(test.keys, 30)
		if err := base.Apply(t.Context(), &current); err != nil {
			t.Fatal(err)
		}
		if current.Findings[0].Baseline != test.want || current.BaselineSummary[test.want] != 1 {
			t.Errorf("state = %+v", current)
		}
	}
	partial := snapshot(nil, 1)
	partial.Status = analysis.Partial
	partial.Findings = nil
	if err := base.Apply(t.Context(), &partial); err != nil || partial.BaselineSummary["unknown"] != 1 {
		t.Fatalf("partial state %v, %v", partial.BaselineSummary, err)
	}
	if _, err := base.Prune(t.Context(), partial); err == nil {
		t.Error("pruned a partial baseline")
	}
	if _, err := baseline.Create(partial); err == nil {
		t.Error("created a partial baseline")
	}
	current := snapshot(nil, 1)
	current.Findings = nil
	if pruned, err := base.Prune(t.Context(), current); err != nil || len(pruned.Entries) != 0 {
		t.Errorf("prune = %+v, %v", pruned, err)
	}
	current.Coverage.Fingerprint = analysis.Fingerprint("other")
	if err := base.Apply(t.Context(), &current); err == nil {
		t.Error("matching mismatch was silently accepted")
	}
}

func snapshot(keys []string, line int) analysis.Report {
	r := analysis.NewReport("test")
	r.Coverage.Fingerprint = analysis.Fingerprint("scope")
	r.Findings = append(r.Findings, analysis.Finding{
		RuleID: "test", RuleVersion: "1", Subject: "package#func:example", Message: "Example", Severity: analysis.Warning,
		Category: analysis.Fact, Confidence: analysis.Direct, Location: &analysis.Location{Path: "test.go", Line: line, Column: 1},
		Comparison: &analysis.Comparison{Version: 1, Complete: true, Keys: keys},
	})
	if err := r.Normalize(); err != nil {
		panic(err)
	}
	return r
}

func TestLegacyScopeRequiresAnExactSuppliedMatch(t *testing.T) {
	t.Parallel()
	previous := snapshot([]string{"a"}, 1)
	base, err := baseline.Create(previous)
	if err != nil {
		t.Fatal(err)
	}
	current := snapshot([]string{"a"}, 9)
	current.Coverage.Fingerprint = analysis.Fingerprint("diagnostic scope")
	if err := base.Apply(t.Context(), &current); err == nil {
		t.Fatal("matched a legacy baseline without a legacy scope")
	}
	current.Coverage.LegacyScope = previous.Coverage.Fingerprint
	if err := base.Apply(t.Context(), &current); err != nil || current.Findings[0].Baseline != "existing" {
		t.Fatalf("legacy comparison: %v, %v", current.Findings[0].Baseline, err)
	}
	newer, err := baseline.Create(current)
	if err != nil {
		t.Fatal(err)
	}
	if newer.Scope != current.Coverage.Fingerprint {
		t.Fatalf("creating a new baseline used the legacy scope: %q", newer.Scope)
	}
}

func TestCycleExpansionWithNewFingerprint(t *testing.T) {
	t.Parallel()
	old := cycleReport(cycleFinding("b", "member-b", "member-c", "edge-b-c", "edge-c-b"))
	base, err := baseline.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	unrelated := cycleFinding("unrelated", "api-evidence")
	unrelated.RuleID = "api-leak"

	expansion := cycleReport(unrelated, cycleFinding("a", "member-a", "member-b", "member-c", "edge-b-c", "edge-c-b", "edge-a-b", "edge-c-a"))
	if expansion.Findings[0].RuleID != unrelated.RuleID {
		t.Fatal("fixture must place a non-cycle finding before the comparable cycle")
	}
	if old.Findings[0].Fingerprint == expansion.Findings[1].Fingerprint {
		t.Fatal("fixture must change the cycle fingerprint")
	}
	if err := base.Apply(t.Context(), &expansion); err != nil {
		t.Fatal(err)
	}
	finding := expansion.Findings[1]
	if finding.Baseline != "worsened" || expansion.BaselineSummary["resolved"] != 0 ||
		finding.BaselineEvidence == nil || finding.BaselineEvidence.Added != 3 || finding.BaselineEvidence.Removed != 0 {
		t.Fatalf("expansion lost original cycle: %+v, %+v", finding, expansion.BaselineSummary)
	}
	pruned, err := base.Prune(t.Context(), expansion)
	if err != nil || len(pruned.Entries) != 1 || pruned.Entries[0].Fingerprint != old.Findings[0].Fingerprint {
		t.Fatalf("prune accepted the expansion: %+v %v", pruned, err)
	}
}

func TestCycleMergeKeepsNewFinding(t *testing.T) {
	t.Parallel()
	old := cycleReport(cycleFinding("b", "member-b", "member-c", "edge-b-c"), cycleFinding("d", "member-d", "member-e", "edge-d-e"))
	base, err := baseline.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"a", "b"} {
		t.Run(subject, func(t *testing.T) {
			t.Parallel()
			keys := []string{"member-b", "member-c", "member-d", "member-e", "edge-b-c", "edge-d-e", "edge-e-b"}
			if subject == "a" {
				keys = append(keys, "member-a", "edge-a-b", "edge-e-a")
			}
			merged := cycleReport(cycleFinding(subject, keys...))
			if err := base.Apply(t.Context(), &merged); err != nil {
				t.Fatal(err)
			}
			finding := merged.Findings[0]
			if finding.Baseline != "new" || finding.BaselineEvidence != nil || merged.BaselineSummary["resolved"] != 2 {
				t.Errorf("merge classification = %+v, %+v", finding, merged.BaselineSummary)
			}
			pruned, err := base.Prune(t.Context(), merged)
			if err != nil || !reflect.DeepEqual(pruned.Entries, base.Entries) {
				t.Errorf("prune dropped evidence carried by the merge: %+v, %v", pruned, err)
			}
		})
	}
}

func TestCycleEvidenceReplacementIsNotProofOfMerge(t *testing.T) {
	t.Parallel()
	old := cycleReport(
		cycleFinding("a", "member-a", "member-b", "edge-a-b"),
		cycleFinding("d", "member-d", "member-e", "edge-d-e"),
	)
	base, err := baseline.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	current := cycleReport(cycleFinding("a", "member-a", "member-b", "member-d", "member-e", "edge-a-d", "edge-d-e", "edge-e-b", "edge-b-a"))
	if err := base.Apply(t.Context(), &current); err != nil {
		t.Fatal(err)
	}
	if finding := current.Findings[0]; finding.Baseline != "changed" || finding.BaselineEvidence == nil ||
		finding.BaselineEvidence.Removed != 1 {
		t.Errorf("a fully retained cycle alone cannot prove a merge: %+v", finding)
	}
	pruned, err := base.Prune(t.Context(), current)
	if err != nil || !reflect.DeepEqual(pruned.Entries, base.Entries) {
		t.Errorf("prune dropped retained cycle evidence: %+v, %v", pruned, err)
	}
}

func TestCycleEvidencePostingsKeepSavedEntriesIntact(t *testing.T) {
	t.Parallel()
	saved := cycleReport(
		cycleFinding("a", "common", "member-a"),
		cycleFinding("d", "common", "member-d"),
		cycleFinding("z", "separate", "member-z"),
	)
	base, err := baseline.Create(saved)
	if err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(base.Entries)
	current := cycleReport(cycleFinding("b", "common", "member-a", "member-d", "new-edge"))
	if err := base.Apply(t.Context(), &current); err != nil {
		t.Fatal(err)
	}
	if current.Findings[0].Baseline != "new" {
		t.Errorf("overlapping postings hid a merge: %+v", current.BaselineSummary)
	}
	pruned, err := base.Prune(t.Context(), current)
	if err != nil || len(pruned.Entries) != 2 || !reflect.DeepEqual(base.Entries, before) {
		t.Fatalf("matching changed saved entries or lost a covering match: %+v, %v", pruned, err)
	}
}

func TestIncompleteCycleEvidencePreventsPruningUnmatchedCycle(t *testing.T) {
	t.Parallel()
	for _, incomplete := range []string{"saved", "current"} {
		t.Run(incomplete, func(t *testing.T) {
			t.Parallel()
			saved := cycleFinding("b", "member-b", "member-c", "edge-b-c")
			current := cycleFinding("a", "member-a", "member-b", "member-c", "edge-b-c", "edge-c-a")
			if incomplete == "saved" {
				saved.Comparison.Complete = false
			} else {
				current.Comparison.Complete = false
			}
			otherRule := cycleFinding("d", "member-d", "member-e", "edge-d-e")
			otherRule.RuleID = "layer-cycle"
			old := cycleReport(saved, otherRule)
			base, err := baseline.Create(old)
			if err != nil {
				t.Fatal(err)
			}
			scan := cycleReport(current)
			if err := base.Apply(t.Context(), &scan); err != nil {
				t.Fatal(err)
			}
			if scan.Findings[0].Baseline != "new" || scan.BaselineSummary["resolved"] != 1 || scan.BaselineSummary["unknown"] != 1 {
				t.Errorf("incomplete evidence affected another rule or exempted a new ID: %+v", scan.BaselineSummary)
			}
			pruned, err := base.Prune(t.Context(), scan)
			if err != nil || len(pruned.Entries) != 1 || pruned.Entries[0].RuleID != saved.RuleID {
				t.Errorf("prune dropped an uncertain record or kept an unrelated rule: %+v, %v", pruned, err)
			}
			empty := cycleReport()
			if err := base.Apply(t.Context(), &empty); err != nil {
				t.Fatal(err)
			}
			pruned, err = base.Prune(t.Context(), empty)
			if err != nil || len(pruned.Entries) != 0 || empty.BaselineSummary["resolved"] != 2 {
				t.Errorf("all cycles disappeared: %+v, %+v, %v", pruned, empty.BaselineSummary, err)
			}
		})
	}
}

func cycleReport(findings ...analysis.Finding) analysis.Report {
	r := analysis.NewReport("test")
	r.Coverage.Fingerprint = analysis.Fingerprint("cycle-scope")
	r.Findings = findings
	if err := r.Normalize(); err != nil {
		panic(err)
	}
	return r
}

func cycleFinding(subject string, keys ...string) analysis.Finding {
	slices.Sort(keys)
	return analysis.Finding{
		RuleID: "tangle", RuleVersion: "1", Subject: subject, Message: "cycle",
		Severity: analysis.Info, Category: analysis.Candidate, Confidence: analysis.Direct,
		Comparison: &analysis.Comparison{Version: 1, Keys: keys, Complete: true},
	}
}

func TestBaselineOperationsReturnCancellation(t *testing.T) {
	t.Parallel()
	report := cycleReport(cycleFinding("a", "edge-a-b", "edge-b-a"))
	base, err := baseline.Create(report)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := base.Apply(ctx, &report); !errors.Is(err, context.Canceled) {
		t.Errorf("baseline check cancellation: %v", err)
	}
	if _, err := base.Prune(ctx, report); !errors.Is(err, context.Canceled) {
		t.Errorf("baseline prune cancellation: %v", err)
	}
	if err := baseline.Suppress(ctx, &report, nil, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("suppression cancellation: %v", err)
	}
}

func BenchmarkCycleBaseline(b *testing.B) {
	for _, size := range []struct {
		name        string
		count, keys int
	}{
		{"small", 4, 16},
		{"many-cycles", 128, 96},
		{"large-cycles", 8, 2048},
	} {
		findings := make([]analysis.Finding, size.count)
		for i := range findings {
			keys := make([]string, size.keys)
			for k := range keys {
				keys[k] = analysis.Fingerprint("cycle-key", strconv.Itoa(i), strconv.Itoa(k))
			}
			digits := strconv.Itoa(i)
			findings[i] = cycleFinding("cycle"+strings.Repeat("0", max(0, 3-len(digits)))+digits, keys...)
		}
		r := cycleReport(findings...)
		base, err := baseline.Create(r)
		if err != nil {
			b.Fatal(err)
		}
		data, err := json.Marshal(base)
		if err != nil {
			b.Fatal(err)
		}
		path := filepath.Join(b.TempDir(), "baseline.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			b.Fatal(err)
		}
		base, err = baseline.Load(path)
		if err != nil {
			b.Fatal(err)
		}

		b.Run("apply/"+size.name, func(b *testing.B) {
			b.ReportAllocs()
			ctx := b.Context()
			for b.Loop() {
				if err := base.Apply(ctx, &r); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("prune/"+size.name, func(b *testing.B) {
			b.ReportAllocs()
			ctx := b.Context()
			for b.Loop() {
				if _, err := base.Prune(ctx, r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
