package rules_test

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

func TestRepetitionV3SkipsImplicitTypeSwitchVariables(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func Observe(int) {}
func A(x any, flag bool) {
	switch v := x.(type) {
	case int:
		if flag { Observe(v); Observe(v); Observe(v); Observe(v); Observe(v) }
	}
}
func B(x any, flag bool) {
	switch v := x.(type) {
	case int:
		if flag { Observe(v); Observe(v); Observe(v); Observe(v); Observe(v) }
	}
}
`
	// Existing v3 baselines have no entry for these windows.
	got := repetitionReport(t, "repetition", source, "")
	if got.Status != analysis.Complete || len(got.Findings) != 0 {
		t.Fatalf("status=%s findings=%+v, want no v3 clones", got.Status, got.Findings)
	}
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
		len(finding.Evidence) != 2 || finding.Evidence[0].Location == nil || *finding.Evidence[0].Location != first ||
		finding.Evidence[1].Location == nil || *finding.Evidence[1].Location != second {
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
		shifted.Findings[0].Location == nil || shifted.Findings[0].Location.Line != first.Line+2 {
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

func TestRepetitionIncludesResolvedLocalConstantValue(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func AdjustA(x int) int {
	const step = 2
	x += step
	x *= step
	x -= step
	x ^= step
	x += step
	return x
}
func AdjustB(x int) int {
	const step = 3
	x += step
	x *= step
	x -= step
	x ^= step
	x += step
	return x
}
func AdjustC(x int) int {
	const factor = 1 << 1
	x += factor
	x *= factor
	x -= factor
	x ^= factor
	x += factor
	return x
}
`)
	findings, err := rules.Repetition(t.Context(), i, nil)
	if err != nil || len(findings) != 1 {
		t.Fatalf("repetition findings: %+v, error: %v", findings, err)
	}
	owners := make([]string, 0, len(findings[0].Evidence))
	for _, evidence := range findings[0].Evidence {
		owners = append(owners, strings.TrimPrefix(evidence.Subject, "example.test/advanced#func:"))
	}
	slices.Sort(owners)
	if !slices.Equal(owners, []string{"AdjustA", "AdjustC"}) || findings[0].Metrics["statements"] != 6 {
		t.Errorf("repeated uses of the same constant value: owners %v, finding %+v", owners, findings[0])
	}
}

func TestRepetitionUsesTypedLiteralValues(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func Step() {}
func Decimal() int {
	Step(); Step(); Step(); Step(); Step()
	return 16
}
func Hexadecimal() int {
	Step(); Step(); Step(); Step(); Step()
	return 0x10
}
func Float() float64 {
	Step(); Step(); Step(); Step(); Step()
	return 16
}
func Rune() rune {
	Step(); Step(); Step(); Step(); Step()
	return '\x10'
}
func Int32() int32 {
	Step(); Step(); Step(); Step(); Step()
	return 16
}
`)
	findings, err := rules.Repetition(t.Context(), i, jsontext.Value(`{"minStatements":6,"maxStatements":6}`))
	if err != nil || len(findings) != 2 {
		t.Fatalf("typed repetition findings = %+v, error = %v", findings, err)
	}
	for n, want := range [][]string{{"Decimal", "Hexadecimal"}, {"Int32", "Rune"}} {
		owners := make([]string, 0, len(findings[n].Evidence))
		for _, evidence := range findings[n].Evidence {
			owners = append(owners, strings.TrimPrefix(evidence.Subject, "example.test/advanced#func:"))
		}
		slices.Sort(owners)
		if !slices.Equal(owners, want) {
			t.Errorf("typed repetition owners = %v, want %v", owners, want)
		}
	}
}

func TestTypedRepetitionRejectsVersionTwoBaseline(t *testing.T) {
	t.Parallel()
	const id = "repetition"
	cfg := config.Config{}
	selected, err := rules.Select(cfg, []string{id}, nil)
	if err != nil || len(selected) != 1 || selected[0].Version != "3" {
		t.Fatalf("selected typed repetition = %+v, error = %v", selected, err)
	}

	loaded := &project.Project{Profile: project.Profile{ID: "test"}}
	current := analysis.NewReport("test")
	if err := rules.SetDiagnosticScope(&current.Coverage, loaded, cfg, selected); err != nil {
		t.Fatal(err)
	}

	selected[0].Version = "2"
	legacy := analysis.NewReport("test")
	if err := rules.SetDiagnosticScope(&legacy.Coverage, loaded, cfg, selected); err != nil {
		t.Fatal(err)
	}
	saved, err := baseline.Create(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := saved.Apply(t.Context(), &current); err == nil || !strings.Contains(err.Error(), "baseline scope") {
		t.Fatalf("baseline from repetition version 2 was not rejected for scope: %v", err)
	}
}

func TestRepetitionDistinguishesSameNamedLiteralTypesAcrossPackages(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"a/count.go": "package a; type Count int",
		"b/count.go": "package b; type Count int",
		"api.go": `package fixture
import (
	"example.test/p/a"
	"example.test/p/b"
)
func step() {}
func First() a.Count {
	step(); step(); step(); step(); step()
	return 16
}
func SameType() a.Count {
	step(); step(); step(); step(); step()
	return 0x10
}
func OtherType() b.Count {
	step(); step(); step(); step(); step()
	return 16
}
`,
	})
	findings, err := rules.Repetition(t.Context(), i, jsontext.Value(`{"minStatements":6,"maxStatements":6}`))
	if err != nil || len(findings) != 1 {
		t.Fatalf("typed literal findings = %+v, error = %v", findings, err)
	}
	subjects := make([]string, 0, len(findings[0].Evidence))
	for _, evidence := range findings[0].Evidence {
		subjects = append(subjects, evidence.Subject)
	}
	slices.Sort(subjects)
	if !slices.Equal(subjects, []string{"example.test/p#func:First", "example.test/p#func:SameType"}) {
		t.Errorf("same named types from different packages admitted: %v", subjects)
	}
}

func BenchmarkRepetition(b *testing.B) {
	for _, functions := range []int{8, 64} {
		b.Run("functions="+strconv.Itoa(functions), func(b *testing.B) {
			var source strings.Builder
			source.WriteString("package fixture\n")
			for function := range functions {
				fmt.Fprintf(&source, "func F%d(a, z int) int {\n\tv := a + %d\n", function, function%4)
				for step := range 16 {
					fmt.Fprintf(&source, "\tv = (v ^ a*%d) + z\n", step+1)
				}
				source.WriteString("\treturn v\n}\n")
			}
			semantic := advancedIndex(b, source.String())
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				findings, err := rules.Repetition(ctx, semantic, nil)
				if err != nil || len(findings) == 0 {
					b.Fatalf("repetition produced %d findings, error %v", len(findings), err)
				}
			}
		})
	}
}

func TestCloneOverlapAndIdentity(t *testing.T) {
	t.Parallel()
	const body = `package fixture
func A(a int) {
	a++
	a++
	a++
	a++
	a++
	a++
}
func B(b int) {
	b++
	b++
	b++
	b++
	b++
}
`
	var fingerprint string
	for _, code := range []string{body, strings.Replace(body, "func A", "func Other() {}\nfunc A", 1)} {
		i := advancedIndex(t, code)
		found, err := rules.Repetition(t.Context(), i, nil)
		if err != nil || len(found) != 1 || found[0].Metrics["occurrences"] != 2 {
			t.Fatalf("repetition with overlapping windows: %+v %v", found, err)
		}
		found[0].RuleID, found[0].RuleVersion, found[0].Severity = "repetition", "1", analysis.Info
		r := analysis.NewReport("test")
		r.Findings = found
		if err := r.Normalize(); err != nil {
			t.Fatal(err)
		}
		if fingerprint != "" && fingerprint != r.Findings[0].Fingerprint {
			t.Fatal("unrelated block changed clone identity")
		}
		fingerprint = r.Findings[0].Fingerprint
	}
}

func TestRepetitionReportsOversizedCanonicalWindows(t *testing.T) {
	t.Parallel()
	longName := strings.Repeat("Value", 7000)
	i := encapsulationFixture(t, map[string]string{
		"p.go": strings.ReplaceAll(`package p
var OversizedValue int
func First(x int) int {
	x++
	x *= 2
	x -= 3
	x *= 4
	return OversizedValue
}
func Second(x int) int {
	x++
	x *= 2
	x -= 3
	x *= 4
	return OversizedValue
}
`, "OversizedValue", longName),
	})
	selected, err := rules.Select(config.Config{}, []string{"repetition"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report := analysis.NewReport("test")
	snapshot := rules.Snapshot{Project: &project.Project{Complete: true}, Index: i}
	if err := rules.Evaluate(t.Context(), &report, snapshot, config.Config{}, selected, 1); err != nil {
		t.Fatal(err)
	}
	if report.Status != analysis.Partial || len(report.Findings) != 0 || len(report.Rules) != 1 ||
		report.Rules[0].Status != analysis.RuleFailed || !strings.Contains(report.Rules[0].Reason, "canonical window budget") {
		t.Fatalf("an oversized window must make the rule incomplete: status=%s findings=%d rules=%+v", report.Status, len(report.Findings), report.Rules)
	}
}

func TestRepetitionKeepsCopyWithDiscardedResult(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func CopyOne(dst, src []int) {
	_ = copy(dst[0:], src)
	_ = copy(dst[1:], src)
	_ = copy(dst[2:], src)
	_ = copy(dst[3:], src)
	_ = copy(dst[4:], src)
}
func CopyTwo(to, from []int) {
	_ = copy(to[0:], from)
	_ = copy(to[1:], from)
	_ = copy(to[2:], from)
	_ = copy(to[3:], from)
	_ = copy(to[4:], from)
}
func LenOne(xs []int) {
	_ = len(xs)
	_ = len(xs)
	_ = len(xs)
	_ = len(xs)
	_ = len(xs)
}
func LenTwo(ys []int) {
	_ = len(ys)
	_ = len(ys)
	_ = len(ys)
	_ = len(ys)
	_ = len(ys)
}
`)
	findings, err := rules.Repetition(t.Context(), i, nil)
	if err != nil || len(findings) != 1 {
		t.Fatalf("copy has observable writes, len alone does not: %+v, %v", findings, err)
	}
	subjects := make([]string, 0, len(findings[0].Evidence))
	for _, evidence := range findings[0].Evidence {
		subjects = append(subjects, evidence.Subject)
	}
	slices.Sort(subjects)
	if !slices.Equal(subjects, []string{"example.test/advanced#func:CopyOne", "example.test/advanced#func:CopyTwo"}) {
		t.Fatalf("repetition evidence = %v", subjects)
	}
}

func TestRepetitionKeepsParameterRolesAndSkipsIdioms(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func First(a,b int) { a++; a++; a++; a++; a++ }
func Same(x,y int) { x++; x++; x++; x++; x++ }
func Different(a,b int) { b++; b++; b++; b++; b++ }
func Blank1(a int) { _=a; _=a; _=a; _=a; _=a }
func Blank2(b int) { _=b; _=b; _=b; _=b; _=b }
func Guard1(e error) error { if e!=nil{return e}; if e!=nil{return e}; if e!=nil{return e}; if e!=nil{return e}; if e!=nil{return e}; return nil }
func Guard2(err error) error { if err!=nil{return err}; if err!=nil{return err}; if err!=nil{return err}; if err!=nil{return err}; if err!=nil{return err}; return nil }
`)
	findings, err := rules.Repetition(t.Context(), i, jsontext.Value(`{"maxStatements":5}`))
	if err != nil || len(findings) != 1 || len(findings[0].Evidence) != 2 ||
		!strings.HasSuffix(findings[0].Evidence[0].Subject, "#func:First") ||
		!strings.HasSuffix(findings[0].Evidence[1].Subject, "#func:Same") {
		t.Fatalf("parameter position and boilerplate: %+v, %v", findings, err)
	}
	if _, err := rules.Repetition(t.Context(), i, jsontext.Value(`{"maxStatements":5,"maxWindowsPerOwner":1}`)); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Errorf("per-owner budget not enforced: %v", err)
	}
}

func TestRepetitionKeepsSliceAndLoopChildRoles(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func Low(s []int, n int) []int { s = s[n:]; n++; n++; n++; return s }
func High(s []int, n int) []int { s = s[:n]; n++; n++; n++; return s }
func Init(n int) { for n++; ; { break }; n++; n++; n++; _ = n }
func Post(n int) { for ; ; n++ { break }; n++; n++; n++; _ = n }
`)
	findings, err := rules.Repetition(t.Context(), i, jsontext.Value(`{"maxStatements":5}`))
	if err != nil || len(findings) != 0 {
		t.Fatalf("optional child positions joined semantically distinct regions: %+v, %v", findings, err)
	}
}
