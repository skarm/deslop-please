package rules_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
)

func TestNearRepetitionResolvesImplicitTypeSwitchVariables(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func Note(int) {}
func Short(x any, flag bool) {
	switch v := x.(type) {
	case int:
		if flag { v++; v *= 2; v -= 3; v ^= 4; v++ }
	}
}
func Long(x any, flag bool) {
	switch w := x.(type) {
	case int:
		if flag { w++; w *= 2; Note(w); w -= 3; w ^= 4; w++ }
	}
}
`
	got := repetitionReport(t, "near-repetition", source, "")
	if got.Status != analysis.Complete || len(got.Findings) != 1 || got.Findings[0].Metrics["pairs"] != 1 {
		t.Fatalf("status=%s findings=%+v, want one pair using implicit variables", got.Status, got.Findings)
	}
}

func TestNearRepetitionExcludesSharedPrimaryRangeFromRelated(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func Note(int) {}
func Short(x int) int {
	if x < 0 { b := x + 1; b *= 2; b -= x; b ^= 31; return b }
	a := x + 1; a *= 2; a -= x; a ^= 31; return a
}
func Long(x int) int { a := x + 1; a *= 2; Note(a); a -= x; a ^= 31; return a }
`
	got := repetitionReport(t, "near-repetition", source, "")
	if got.Status != analysis.Complete || len(got.Findings) != 1 {
		t.Fatalf("status=%s findings=%+v", got.Status, got.Findings)
	}
	f := got.Findings[0]
	if f.Location == nil || f.Metrics["pairs"] != 2 || len(f.Evidence) != 6 ||
		len(f.Related) != 3 || slices.Contains(f.Related, *f.Location) {
		t.Fatalf("want two pairs with only the short ranges and inserted call related, got %+v", f)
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
	short := analysis.Location{Path: "fixture.go", Line: 6, Column: 2, EndLine: 12, EndColumn: 10}
	long := analysis.Location{Path: "fixture.go", Line: 15, Column: 2, EndLine: 22, EndColumn: 10}
	call := analysis.Location{Path: "fixture.go", Line: 18, Column: 2, EndLine: 18, EndColumn: 21}
	if f.Severity != analysis.Info || f.Category != analysis.Candidate || f.Metrics["statements"] != 7 ||
		f.Metrics["pairs"] != 1 || len(f.Evidence) != 3 || !slices.Equal(f.Related, []analysis.Location{short, call}) ||
		f.Location == nil || *f.Location != long {
		t.Fatalf("expected one maximal candidate with complete ranges: %+v", f)
	}
	for i, want := range []struct {
		kind, subject, target string
		location              analysis.Location
	}{
		{"short-sequence", "#func:Short", "", short},
		{"long-sequence", "#func:Long", "", long},
		{"inserted-call", "#func:Long", "example.test/advanced#method:logger.note", call},
	} {
		e := f.Evidence[i]
		if e.Kind != want.kind || e.Subject != "example.test/advanced"+want.subject || e.Target != want.target ||
			e.Location == nil || *e.Location != want.location || e.Order != 1 {
			t.Errorf("evidence %d = %+v, want %+v in pair 1", i, e, want)
		}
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
