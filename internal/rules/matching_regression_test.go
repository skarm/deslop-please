package rules_test

import (
	"encoding/json/jsontext"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/rules"
)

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

func TestOverexposureOptionalSlotsDoNotRequireSetupWindows(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func Set(value int) {}
func ClientA() { Set(65) }
func ClientB() { Set(65) }
func Noise() { Set(1); Set(2); Set(3) }
type Resource struct{}
func (*Resource) Open() {}
func (*Resource) Configure() {}
func SetupA(r *Resource) { r.Open(); r.Configure() }
func SetupB(r *Resource) { func() { r.Open(); r.Configure() }() }
`)
	const optional = `{"id":"slots","caller":"example.test/advanced#func:Client*","target":"example.test/advanced#func:Set","optionalSlots":[0]}`
	const setup = `{"id":"setup","caller":"example.test/advanced#func:Noise"}`
	const workingSetup = `{"id":"setup","caller":"example.test/advanced#func:Setup*"}`
	const invalidOptional = `{"id":"slots","caller":"example.test/advanced#func:Client*","target":"example.test/advanced#func:Missing","optionalSlots":[0]}`
	for _, tc := range []struct {
		name, scenarios, windowCap string
		status                     analysis.Status
		ruleStatus, finding        string
	}{
		{"optional only", optional, "1", analysis.Complete, analysis.RuleRan, "slots"},
		{"setup excludes unrelated caller", workingSetup, "1", analysis.Complete, analysis.RuleRan, "setup"},
		{"setup budget only", optional + "," + setup, "1", analysis.Partial, analysis.RuleFailed, "slots"},
		{"optional target missing", invalidOptional + "," + workingSetup, "16", analysis.Partial, analysis.RuleFailed, "setup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const rule = "overexposure"
			opts := jsontext.Value(`{"maxWindowsPerOwner":` + tc.windowCap + `,"commonScenarios":[` + tc.scenarios + `]}`)
			cfg := config.Config{Rules: map[string]config.Rule{rule: {Options: opts}}}
			selected, err := rules.Select(cfg, []string{rule}, nil)
			if err != nil {
				t.Fatal(err)
			}
			report := analysis.NewReport("test")
			snapshot := rules.Snapshot{Project: &project.Project{Complete: true}, Index: i}
			if err := rules.Evaluate(t.Context(), &report, snapshot, cfg, selected, 1); err != nil {
				t.Fatal(err)
			}
			if report.Status != tc.status || len(report.Rules) != 1 || report.Rules[0].Status != tc.ruleStatus {
				t.Errorf("status %s, rules %+v", report.Status, report.Rules)
			}
			if len(report.Findings) != 1 || report.Findings[0].Identity != tc.finding {
				t.Errorf("expected independent %s finding, got %+v", tc.finding, report.Findings)
			}
		})
	}
}

func TestOverexposureTracksFixedSlotsOfVariadicFunctions(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func Configure(mode string, args ...int) {}
func CallerA() { Configure("default", 2) }
func CallerB(args []int) { Configure("default", args...) }
func CallerC() { Configure("other") }
`)
	run := func(t *testing.T, slot string) ([]analysis.Finding, error) {
		t.Helper()
		rule := rules.Selection{ID: "overexposure", Options: jsontext.Value(`{"commonScenarios":[
			{"id":"mode","caller":"example.test/advanced#func:Caller*","target":"example.test/advanced#func:Configure","optionalSlots":[` + slot + `]}
		]}`)}
		findings, _, _, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})

		return findings, err
	}

	t.Run("fixed slot", func(t *testing.T) {
		t.Parallel()
		findings, err := run(t, "0")
		if err != nil || len(findings) != 1 || findings[0].Metrics["callers"] != 2 {
			t.Fatalf("fixed slot findings = %+v, error = %v", findings, err)
		}
	})

	t.Run("variadic slot", func(t *testing.T) {
		t.Parallel()
		if _, err := run(t, "1"); err == nil || !strings.Contains(err.Error(), "variadic parameter") {
			t.Fatalf("variadic slot must be reported as unsupported: %v", err)
		}
	})
}

func TestBaselineTracksAdditionalWorkflowEvidence(t *testing.T) {
	t.Parallel()
	const original = `package fixture
func Accept(value int) {}
func ClientA() { Accept(1) }
func ClientB() { Accept(1) }
type State struct{ a, b int }
func (s *State) Front() int { v := s.a+s.b; s.Child(); return v }
func (s *State) Child() { s.a = 1; _ = s.b }
`
	const opts = `{"commonScenarios":[
		{"id":"common","caller":"example.test/advanced#func:Client*","target":"example.test/advanced#func:Accept","optionalSlots":[0]}
	]}`
	const optional, conjoined = "overexposure", "conjoined-functions"
	cfg := config.Config{Rules: map[string]config.Rule{optional: {Options: jsontext.Value(opts)}}}
	selected, err := rules.Select(cfg, []string{conjoined, optional}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &project.Project{Profile: project.Profile{ID: "fixture"}, Complete: true}
	scan := func(source string) analysis.Report {
		t.Helper()
		report := analysis.NewReport("fixture")
		if err := rules.SetDiagnosticScope(&report.Coverage, p, cfg, selected); err != nil {
			t.Fatal(err)
		}
		snapshot := rules.Snapshot{Project: p, Index: advancedIndex(t, source)}
		if err := rules.Evaluate(t.Context(), &report, snapshot, cfg, selected, 2); err != nil {
			t.Fatal(err)
		}
		if err := report.Normalize(); err != nil {
			t.Fatal(err)
		}
		if report.Status != analysis.Complete || len(report.Findings) != 2 {
			t.Fatalf("expected one finding from each rule, got %+v", report)
		}

		return report
	}
	before := scan(original)
	saved, err := baseline.Create(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := saved.Apply(t.Context(), &before); err != nil {
		t.Fatal(err)
	}
	for _, finding := range before.Findings {
		if finding.Baseline != analysis.BaselineExisting {
			t.Errorf("unchanged %s baseline status %s", finding.RuleID, finding.Baseline)
		}
	}
	changed := strings.NewReplacer("Accept(1) }", "Accept(1); Accept(2) }", "_ = s.b", "s.b = 1").Replace(original)
	after := scan(changed)
	if err := saved.Apply(t.Context(), &after); err != nil {
		t.Fatal(err)
	}
	for _, finding := range after.Findings {
		if finding.Baseline != analysis.BaselineWorsened || finding.BaselineEvidence == nil ||
			finding.BaselineEvidence.Added == 0 || finding.BaselineEvidence.Removed != 0 {
			t.Errorf("additional %s evidence: %+v", finding.RuleID, finding)
		}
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
