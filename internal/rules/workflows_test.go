package rules_test

import (
	"encoding/json"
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

func TestContractLinksRecognizeEquivalentHTTPSURLs(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture

// Canonical links to [the implementation].
//
// [the implementation]: https://pkg.go.dev/example.test/advanced#local
func Canonical() {}

// Equivalent links to [the implementation].
//
// [the implementation]: https://PKG.Go.DEV:443/example.test/advanced#local
func Equivalent() {}

// OtherPort links to [the implementation].
//
// [the implementation]: https://pkg.go.dev:444/example.test/advanced#local
func OtherPort() {}

// OtherPath links to [the implementation].
//
// [the implementation]: https://pkg.go.dev/example.test/Advanced#local
func OtherPath() {}

// EscapedLetter links to [the implementation].
//
// [the implementation]: https://pkg.go.dev/example.test/%61dvanced#local
func EscapedLetter() {}

// EscapedSlash links to [the implementation].
//
// [the implementation]: https://pkg.go.dev/example.test%2fadvanced#local
func EscapedSlash() {}

func local() {}
`)
	items, err := rules.ContractFacts(t.Context(), i)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"Canonical": 1, "Equivalent": 1, "OtherPort": 0, "OtherPath": 0,
		"EscapedLetter": 1, "EscapedSlash": 0,
	}
	const prefix = "example.test/advanced#func:"
	for _, item := range items {
		name := strings.TrimPrefix(item.Subject, prefix)
		count, exists := want[name]
		if !exists {
			continue
		}
		if len(item.Evidence) != count || count == 1 && item.Evidence[0].Target != prefix+"local" {
			t.Errorf("GoDoc link for %s = %+v, want %d link(s) to local", name, item.Evidence, count)
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Errorf("missing contract inventory for %v", want)
	}
}

func TestWorkflowPreservesArgumentIdentityAndScenarioScope(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type State int
func Stage1(*State) {}
func Stage2(*State) {}
func SameOne(a,b *State) { Stage1(a); Stage2(a) }
func SameTwo(c,d *State) { Stage1(c); Stage2(c) }
func SplitOne(a,b *State) { Stage1(a); Stage2(b) }
func SplitTwo(c,d *State) { Stage1(c); Stage2(d) }
func (s *State) Setup() { (*s)++ }
func (s *State) Use() { (*s)++ }
func PublicOne(s *State) { s.Setup(); s.Use() }
func PublicTwo(s *State) { s.Setup(); s.Use() }
func Other(s *State) { s.Setup(); s.Use() }
`)
	rule := rules.Selection{ID: "caller-workflow"}
	_, inventory, _, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
	if err != nil || len(inventory) != 3 {
		t.Fatalf("typed workflows = %+v, %v", inventory, err)
	}
	for _, entry := range inventory {
		if slices.ContainsFunc(entry.Evidence, func(e analysis.Evidence) bool { return strings.Contains(e.Subject, "#func:Same") }) &&
			slices.ContainsFunc(entry.Evidence, func(e analysis.Evidence) bool { return strings.Contains(e.Subject, "#func:Split") }) {
			t.Errorf("different argument bindings merged: %+v", entry)
		}
	}
	rule = rules.Selection{ID: "overexposure", Options: jsontext.Value(`{"commonScenarios":[{"id":"common","caller":"example.test/advanced#func:Public*"}]}`)}
	findings, _, _, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
	if err != nil || len(findings) != 1 || len(findings[0].Evidence) != 4 ||
		slices.ContainsFunc(findings[0].Evidence, func(e analysis.Evidence) bool { return strings.HasSuffix(e.Subject, "#func:Other") }) {
		t.Fatalf("example outside the configured callers entered evidence: %+v, %v", findings, err)
	}
}

func TestWorkflowEvidenceShowsFactoryResultBinding(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type Session struct{ value int }
func New() *Session { return &Session{} }
func (s *Session) Prepare() { s.value++ }
func CallerOne() { s := New(); s.Prepare() }
func CallerTwo() { s := New(); s.Prepare() }
`)
	rule := rules.Selection{ID: "overexposure", Options: jsontext.Value(`{"commonScenarios":[{"id":"common","caller":"example.test/advanced#func:Caller*"}]}`)}
	findings, _, skipped, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
	if err != nil || skipped || len(findings) != 1 || len(findings[0].Evidence) != 4 {
		t.Fatalf("factory workflow: %+v, skipped=%t, err=%v", findings, skipped, err)
	}
	for n, e := range findings[0].Evidence {
		want := "Receiver binding 1 within the sequence"
		if n%2 == 0 {
			want = "Result binding 1 within the sequence"
		}
		if e.Reason != want {
			t.Errorf("step %d evidence = %q, want %q", n, e.Reason, want)
		}
	}
}

func TestTemporalEvidenceNamesSharedFieldAndDecision(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type Track struct{ state int }
func anchor(string) {}
func (s *Track) Set() { s.state++; anchor("private") }
func (s *Track) Check() int { anchor("private"); return s.state }
func UseOne(s *Track) { s.Set(); _ = s.Check() }
func UseTwo(s *Track) { s.Set(); _ = s.Check() }
`)
	rule := rules.Selection{ID: "temporal-decomposition"}
	cfg := config.Config{Rules: map[string]config.Rule{
		"decision-leakage": {Options: jsontext.Value(`{"decisions":[{"id":"protocol-shape","owner":"example.test/advanced#type:Track","anchors":[{"kind":"literal-slot","target":"example.test/advanced#func:anchor","slot":"0","value":"private"}]}]}`)},
	}}
	findings, _, skipped, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, cfg)
	if err != nil || skipped || len(findings) != 2 {
		t.Fatalf("temporal findings = %+v, skipped=%t, err=%v", findings, skipped, err)
	}
	contains := func(kind string, match func(analysis.Evidence) bool) bool {
		return slices.ContainsFunc(findings, func(f analysis.Finding) bool {
			return strings.HasPrefix(f.Identity, kind) && slices.ContainsFunc(f.Evidence, match)
		})
	}
	if !contains("representation:", func(e analysis.Evidence) bool {
		return e.Kind == "representation-write" && strings.HasSuffix(e.Target, "#type:Track.state")
	}) ||
		!contains("decision:", func(e analysis.Evidence) bool { return e.Scope == "protocol-shape" && e.Kind == "literal-slot" }) {
		t.Errorf("shared cause has no visible semantic or source proof: %+v", findings)
	}
}

func TestTemporalRepresentationRequiresTheSameReceiverBinding(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type State struct{ value int }
func (s *State) Set() { s.value++ }
func (s *State) Get() int { return s.value }
func First(a,b *State) { a.Set(); _ = b.Get() }
func Second(a,b *State) { a.Set(); _ = b.Get() }
func Third(a *State) { a.Set(); _ = (*State).Get(a) }
func Fourth(s *State) { (*State).Set(s); _ = s.Get() }
`)
	rule := rules.Selection{ID: "temporal-decomposition"}
	findings, _, skipped, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
	if err != nil || skipped || len(findings) != 1 || findings[0].Comparison == nil || !slices.Equal(findings[0].Comparison.Keys,
		[]string{"example.test/advanced#func:Fourth", "example.test/advanced#func:Third"}) {
		t.Fatalf("different receiver bindings admitted a shared-state candidate: %+v, %t, %v", findings, skipped, err)
	}
}

func TestOptionalSlotsCountIndependentCallers(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func configure(string) {}
func Only() {
	func() { configure("common-secret") }()
	func() { configure("common-secret") }()
}
func Another() { configure("common-secret") }
`)
	for _, tc := range []struct {
		caller string
		want   int
	}{
		{caller: "example.test/advanced#func:Only*", want: 0},
		{caller: "example.test/advanced", want: 1},
	} {
		rule := rules.Selection{ID: "overexposure", Options: jsontext.Value(`{"commonScenarios":[{"id":"test","caller":"` + tc.caller + `","target":"example.test/advanced#func:configure","optionalSlots":[0]}]}`)}
		findings, _, skipped, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
		if err != nil || skipped || len(findings) != tc.want || tc.want != 0 && len(findings[0].Evidence) != 2 {
			t.Fatalf("%q admitted repeated closures as independent callers: %+v, %t, %v", tc.caller, findings, skipped, err)
		}
		if data, err := json.Marshal(findings); err != nil || strings.Contains(string(data), "common-secret") {
			t.Fatalf("optional argument leaked into report: %s, %v", data, err)
		}
	}
}

func TestParameterChainsCyclesAndConversions(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func Consume(v int) int { return v+1 }
func Relay(v int) int { return Consume(v) }
func Front(v int) int { return Relay(v) }
func Left(v int) { Right(v) }
func Right(v int) { Left(v) }
func EndAny(v any) {}
func ReceiveAny(v any) { EndAny(v) }
func Convert(v int) { ReceiveAny(v) }
`)
	findings, items, err := rules.ParameterForwardingRule(t.Context(), i, jsontext.Value(`{"advisory":true}`))
	if err != nil || len(findings) != 1 || len(items) != 2 {
		t.Fatalf("forwarding = %+v, %+v, %v", findings, items, err)
	}
	if items[0].Kind != "parameter-chain" || items[0].Evidence[2].Kind != "parameter-use" || items[1].Kind != "parameter-cycle" ||
		items[1].Values["members"] != 2 || !strings.Contains(items[1].Subject, "#func:Left") {
		t.Errorf("missing proven endpoint or deterministic SCC: %+v", items)
	}
}

func TestParameterForwardingKeepsContextAndRejectsUnprovenCalls(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
import ("context"; "database/sql")
type API interface{ Send(context.Context) }
func Use(ctx context.Context) { _ = ctx.Err() }
func Relay(ctx context.Context) { Use(ctx) }
func Front(ctx context.Context, b bool) {
	if b { Relay(ctx) } else { Relay(ctx) }
}
func ViaInterface(ctx context.Context, a API) { a.Send(ctx) }
func SendMore(ctx context.Context, a API) { ViaInterface(ctx, a) }
func Variadic(ctx context.Context, flags ...bool) { Use(ctx) }
func WithVariadic(ctx context.Context) { Variadic(ctx, true) }
func Captured(ctx context.Context) { Relay(ctx); func() { _ = ctx.Err() }() }
func UseTx(tx *sql.Tx) { _ = tx.Rollback() }
func RelayTx(tx *sql.Tx) { UseTx(tx) }
func FrontTx(tx *sql.Tx) { RelayTx(tx) }
func Drop(k int) {}
func RelayDrop(k int) { Drop(k) }
func FrontDrop(k int) { RelayDrop(k) }
func Read(k int) int { return k + 1 }
func RelayAgain(k int) int { return Read(k) }
func FrontAgain(k int) int { return RelayAgain(k) }
`)
	findings, items, err := rules.ParameterForwardingRule(t.Context(), i, nil)
	if err != nil || len(findings) != 0 || len(items) != 4 || !strings.Contains(items[0].Subject, "#func:Front#") || items[0].Evidence[0].Reason != "2 forwarding sites; first site shown" {
		t.Fatalf("parameter inventory included a speculative hop or blocking context propagation: %+v, %+v, %v", findings, items, err)
	}
	findings, _, err = rules.ParameterForwardingRule(t.Context(), i, jsontext.Value(`{"advisory":true}`))
	if err != nil || len(findings) != 1 || !strings.Contains(findings[0].Subject, "#func:FrontAgain#") {
		t.Fatalf("context or transaction reached advisory findings: %+v, %v", findings, err)
	}
}
