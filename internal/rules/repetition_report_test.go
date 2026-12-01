package rules_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

func repetitionReport(t *testing.T, id, source, options string) analysis.Report {
	t.Helper()
	cfg := config.Config{Rules: map[string]config.Rule{id: {Options: []byte(options)}}}
	selected, err := rules.Select(cfg, []string{id}, nil)
	if err != nil || len(selected) != 1 {
		t.Fatalf("select %s: %v, %v", id, selected, err)
	}

	loaded := &project.Project{Complete: true, Profile: project.Profile{ID: "test"}}
	got := analysis.NewReport("test")
	if err := rules.SetDiagnosticScope(&got.Coverage, loaded, cfg, selected); err != nil {
		t.Fatal(err)
	}
	snapshot := rules.Snapshot{Project: loaded, Index: advancedIndex(t, source)}
	if err := rules.Evaluate(t.Context(), &got, snapshot, cfg, selected, 1); err != nil {
		t.Fatal(err)
	}
	if err := got.Normalize(); err != nil {
		t.Fatal(err)
	}

	return got
}

func TestRepetitionReportRangesAndBaseline(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func First(x int) int {
	á := x + 1
	á *= (
		2)
	á -= 7
	á ^= 31
	return á
}
func Second(y int) int {
	b := y + 1
	b *= (2)
	b -= 7
	b ^= 31
	return b
}
`
	got := repetitionReport(t, "repetition", source, "")
	if len(got.Findings) != 1 {
		t.Fatalf("findings = %+v, want one clone", got.Findings)
	}
	finding := got.Findings[0]
	first := analysis.Location{Path: "fixture.go", Line: 3, Column: 2, EndLine: 8, EndColumn: 10}
	second := analysis.Location{Path: "fixture.go", Line: 11, Column: 2, EndLine: 15, EndColumn: 10}
	if finding.Location == nil || *finding.Location != first || !reflect.DeepEqual(finding.Related, []analysis.Location{second}) ||
		len(finding.Evidence) != 2 || *finding.Evidence[0].Location != first || *finding.Evidence[1].Location != second {
		t.Fatalf("unexpected clone ranges: %+v", finding)
	}

	checkRepetitionFormats(t, got, first, second)

	legacy := got
	legacy.Findings = []analysis.Finding{finding}
	position := first
	position.EndLine, position.EndColumn = 0, 0
	legacy.Findings[0].Location = &position
	legacy.Findings[0].Related = nil
	saved, err := baseline.Create(legacy)
	if err != nil {
		t.Fatal(err)
	}

	shifted := repetitionReport(t, "repetition", "\n\n"+source, "")
	if err := saved.Apply(t.Context(), &shifted); err != nil {
		t.Fatal(err)
	}
	if len(shifted.Findings) != 1 || shifted.Findings[0].Baseline != analysis.BaselineExisting ||
		shifted.Findings[0].Location.Line != first.Line+2 {
		t.Fatalf("shifted baseline = %+v", shifted.Findings)
	}
}

func checkRepetitionFormats(t *testing.T, r analysis.Report, first, second analysis.Location) {
	t.Helper()
	var out bytes.Buffer
	if err := report.Write(&out, report.FormatText, r); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"fixture.go:3:2: (ends at 8:10)", "fixture.go:11:2: (ends at 15:10)"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("text report missing range %q: %s", line, out.String())
		}
	}

	out.Reset()
	if err := report.Write(&out, report.FormatJSON, r); err != nil {
		t.Fatal(err)
	}
	var decoded analysis.Report
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Findings) != 1 || !reflect.DeepEqual(decoded.Findings[0].Location, &first) ||
		!reflect.DeepEqual(decoded.Findings[0].Related, []analysis.Location{second}) {
		t.Fatalf("JSON ranges = %+v", decoded.Findings)
	}

	out.Reset()
	if err := report.Write(&out, report.FormatSARIF, r); err != nil {
		t.Fatal(err)
	}
	type region struct {
		StartLine, StartColumn, EndLine, EndColumn int
	}
	type location struct {
		Physical struct{ Region region } `json:"physicalLocation"`
	}
	var sarif struct {
		Runs []struct {
			ColumnKind string
			Results    []struct {
				Locations        []location
				RelatedLocations []location
			}
		}
	}
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatal(err)
	}
	if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 1 || sarif.Runs[0].ColumnKind != "unicodeCodePoints" {
		t.Fatalf("SARIF runs = %+v", sarif.Runs)
	}
	result := sarif.Runs[0].Results[0]
	if len(result.Locations) != 1 || len(result.RelatedLocations) != 1 ||
		result.Locations[0].Physical.Region != (region{first.Line, first.Column, first.EndLine, first.EndColumn}) ||
		result.RelatedLocations[0].Physical.Region != (region{second.Line, second.Column, second.EndLine, second.EndColumn}) {
		t.Fatalf("SARIF ranges = %+v", result)
	}
}

func TestNearRepetitionUsesMaximalRangeAndResolvedCall(t *testing.T) {
	t.Parallel()
	const source = `package fixture
type logger struct{}
func (logger) note(value int) {}
func getLogger() logger { return logger{} }
func Short(x int) int {
	a := x + 1
	a *= 2
	a += x
	a -= 7
	a ^= 31
	a %= 19
	return a
}
func Long(y int) int {
	b := y + 1
	b *= 2
	b += y
	getLogger().note(b)
	b -= 7
	b ^= 31
	b %= 19
	return b
}
`
	r := repetitionReport(t, "near-repetition", source, "")
	if r.Status != analysis.Complete || len(r.Findings) != 1 {
		t.Fatalf("near repetition status=%s findings=%+v", r.Status, r.Findings)
	}
	f := r.Findings[0]
	if f.Severity != analysis.Info || f.Category != analysis.Candidate || f.Metrics["statements"] != 7 ||
		f.Metrics["pairs"] != 1 || len(f.Evidence) != 3 || len(f.Related) != 2 ||
		f.Location.Line != 15 || f.Location.EndLine != 22 {
		t.Fatalf("expected one maximal candidate with complete ranges: %+v", f)
	}
	if e := f.Evidence[2]; e.Kind != "inserted-call" || !strings.HasSuffix(e.Target, "#method:logger.note") ||
		e.Location.Line != 18 || e.Order != 1 {
		t.Fatalf("inserted call = %+v", e)
	}
}

func TestNearRepetitionRejectsUnprovenMatches(t *testing.T) {
	t.Parallel()
	const declarations = `package fixture
func Note(int) {}
type Logger interface { Note(int) }
`
	for _, tc := range []struct{ name, short, long string }{
		{"ambiguous_call", "a := x + 1; a *= 2; Note(a); a ^= 31; return a", "a := x + 1; a *= 2; Note(a); Note(a); a ^= 31; return a"},
		{"ambiguous_first_call", "Note(x); a := x + 1; a *= 2; a ^= 31; return a", "Note(x); Note(x); a := x + 1; a *= 2; a ^= 31; return a"},
		{"endpoint", "a := x + 1; a *= 2; a -= x; a ^= 31; return a", "Note(x); a := x + 1; a *= 2; a -= x; a ^= 31; return a"},
		{"argument_role", "a := x + 1; a *= 2; a -= x; a ^= 31; return a", "a := x + 1; a *= 2; Note(a); a -= y; a ^= 31; return a"},
		{"typed_literal", "a := x + 1; a *= 2; a -= x; a ^= 31; return a", "a := x + 1; a *= 2; Note(a); a -= x; a ^= 32; return a"},
		{"interface_dispatch", "a := x + 1; a *= 2; a -= x; a ^= 31; return a", "a := x + 1; a *= 2; logger.Note(a); a -= x; a ^= 31; return a"},
		{"closure", "a := x + 1; a *= 2; a -= x; a ^= 31; return a", "a := x + 1; a *= 2; func() {}(); a -= x; a ^= 31; return a"},
		{"deferred_call", "a := x + 1; a *= 2; a -= x; a ^= 31; return a", "a := x + 1; a *= 2; defer Note(a); a -= x; a ^= 31; return a"},
		{"error_guards", "if e!=nil{return e}; if e!=nil{return e}; if e!=nil{return e}; if e!=nil{return e}; return nil", "if e!=nil{return e}; if e!=nil{return e}; Note(x); if e!=nil{return e}; if e!=nil{return e}; return nil"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result := "int"
			if tc.name == "error_guards" {
				result = "error"
			}
			params := "(x,y int, logger Logger, e error) "
			source := declarations + "func Short" + params + result + " {" + tc.short + "}\n" +
				"func Long" + params + result + " {" + tc.long + "}\n"
			got := repetitionReport(t, "near-repetition", source, "")
			if got.Status != analysis.Complete || len(got.Findings) != 0 {
				t.Fatalf("unproven match reported: status=%q findings=%+v", got.Status, got.Findings)
			}
		})
	}
}

func TestNearRepetitionPairBudgetCountsIndependentOwners(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func Note(int) {}
func Long(flag bool, x int) int {
	if flag { a := x + 1; a *= 2; a -= x; a ^= 31; return a }
	a := x + 1; a *= 2; Note(a); a -= x; a ^= 31; return a
}
func Short(flag bool, x int) int { a := x + 1; a *= 2; a -= x; a ^= 31; return a }
func Unrelated(flag bool, x int) int { a := x + 333; a *= 2; Note(a); a -= x; a ^= 31; return a }
`
	got := repetitionReport(t, "near-repetition", source, `{"maxPairs":1}`)
	if got.Status != analysis.Complete || len(got.Findings) != 1 || got.Findings[0].Metrics["pairs"] != 1 {
		t.Fatalf("status=%s rules=%+v findings=%+v", got.Status, got.Rules, got.Findings)
	}
}

func TestNearRepetitionSkipsOversizedWindowsWithoutAnIndependentOwner(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func Note(int) {}
func F(flag bool, x int) int {
	if flag {
		if flag {
			// REPEAT
		}
		x += 7; x *= 3; x -= 2; return x
	}
	if flag { x += 1 }
	x += 7; Note(x); x *= 3; x -= 2; return x
}
`
	input := strings.Replace(source, "// REPEAT", strings.Repeat("x += 111111;\n", 512), 1)
	got := repetitionReport(t, "near-repetition", input, "")
	if got.Status != analysis.Complete || len(got.Findings) != 0 {
		t.Fatalf("status=%s rules=%+v findings=%+v", got.Status, got.Rules, got.Findings)
	}
}

func TestRepetitionReportShowsAnIndependentOwnerAtTheEvidenceLimit(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func First(flag bool, x int) int {
	if flag { a := x + 1; a *= 2; a -= x; a ^= 31; return a }
	a := x + 1; a *= 2; a -= x; a ^= 31; return a
}
func Second(flag bool, x int) int { a := x + 1; a *= 2; a -= x; a ^= 31; return a }
`
	got := repetitionReport(t, "repetition", source, `{"maxOccurrencesPerGroup":2}`)
	if len(got.Findings) != 1 || len(got.Findings[0].Evidence) != 2 || len(got.Findings[0].Related) != 1 ||
		got.Findings[0].Metrics["occurrences"] != 3 {
		t.Fatalf("findings=%+v", got.Findings)
	}
	evidence := got.Findings[0].Evidence
	if !strings.HasSuffix(evidence[0].Subject, "#func:First") || !strings.HasSuffix(evidence[1].Subject, "#func:Second") {
		t.Fatalf("evidence=%+v", evidence)
	}
}

func TestNearRepetitionBaselineAndSearchLimits(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func First(int) {}
func Second(int) {}
func Short(x int) int { a := x + 1; a *= 2; a -= x; a ^= 31; return a }
func Long(x int) int { a := x + 1; a *= 2; First(a); a -= x; a ^= 31; return a }
`
	before := repetitionReport(t, "near-repetition", source, "")
	saved, err := baseline.Create(before)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Findings) != 1 {
		t.Fatalf("baseline findings = %+v", before.Findings)
	}
	for _, tc := range []struct{ name, source, status string }{
		{"line_shift", "\n\n" + source, analysis.BaselineExisting},
		{"different_call", strings.Replace(source, "First(a)", "Second(a)", 1), analysis.BaselineChanged},
		{"new_pair", strings.Replace(source, "func Short(x int) int {", "func Short(x int) int { if x < 0 { b := x + 1; b *= 2; b -= x; b ^= 31; return b };", 1), analysis.BaselineWorsened},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			after := repetitionReport(t, "near-repetition", tc.source, "")
			if err := saved.Apply(t.Context(), &after); err != nil {
				t.Fatal(err)
			}
			for _, finding := range after.Findings {
				if finding.Fingerprint == before.Findings[0].Fingerprint {
					if finding.Baseline != tc.status {
						t.Errorf("baseline status = %q, want %q; finding=%+v", finding.Baseline, tc.status, finding)
					}
					return
				}
			}
			t.Fatalf("missing original finding identity: %+v", after.Findings)
		})
	}

	for _, tc := range []struct{ source, options, reason string }{
		{source + "func Another(x int) int { a := x + 1; a *= 2; a -= x; a ^= 31; return a }", `{"maxPairs":1}`, "candidate pair budget"},
		{source + "func Another(x int) int { a := x + 1; a *= 2; First(a); a -= x; a ^= 31; return a }", `{"maxVariants":1}`, "skipped-call variant budget"},
	} {
		limited := repetitionReport(t, "near-repetition", tc.source, tc.options)
		if limited.Status != analysis.Partial || len(limited.Rules) != 1 || limited.Rules[0].Status != analysis.RuleFailed ||
			!strings.Contains(limited.Rules[0].Reason, tc.reason) || len(limited.Findings) != 0 {
			t.Fatalf("limit result = status=%q rules=%+v findings=%+v", limited.Status, limited.Rules, limited.Findings)
		}
	}
}
