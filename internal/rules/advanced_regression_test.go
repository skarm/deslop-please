package rules_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
)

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

func TestDecisionScopeAndPrecedence(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type Invariant int
func save(string) {}
func (Invariant) First() { save("opaque-value") }
func (Invariant) Second() { save("opaque-value") }
func other() { save("opaque-value") }
func (Invariant) Check() { func() { save("opaque-value") }() }
`)
	const first = `{"kind":"literal-slot","target":"example.test/advanced#func:save","slot":"0","value":"opaque-value"}`
	const same = `{"kind":"literal-slot","target":"example.test/advanced#func:save","slot":"0"}`
	const conflicting = `{"kind":"literal-slot","target":"example.test/advanced#func:save","slot":"0","allowedConsumers":["example.test/advanced#func:other"]}`
	options := func(owner, anchors string) jsontext.Value {
		return jsontext.Value(`{"decisions":[{"id":"storage-format","owner":"` + owner + `","anchors":[` + anchors + `]}]}`)
	}
	const owner = "example.test/advanced#type:Invariant"
	findings, inventory, skipped, err := rules.DecisionLeakage(t.Context(), i, options(owner, first+","+same))
	if err != nil || skipped || len(findings) != 1 || len(inventory) != 1 || inventory[0].Values["owners"] != 2 ||
		inventory[0].Values["observations"] != 4 || len(findings[0].Evidence) != 4 ||
		!strings.HasSuffix(findings[0].Evidence[0].Scope, "storage-format") {
		t.Fatalf("decision owner and matching sites = %+v, %+v, %t, %v", findings, inventory, skipped, err)
	}
	data, err := json.Marshal(findings)
	if err != nil || strings.Contains(string(data), "opaque-value") {
		t.Fatalf("decision value escaped into findings: %s, %v", data, err)
	}
	for _, test := range []struct{ owner, anchors, problem string }{
		{owner, first + "," + conflicting, "overlapping anchors"},
		{"example.test/advanced#func:*", first, "multiple owners"},
		{"example.test/advanced#func:absent", first, "unresolved"},
	} {
		if _, _, _, err := rules.DecisionLeakage(t.Context(), i, options(test.owner, test.anchors)); err == nil || !strings.Contains(err.Error(), test.problem) {
			t.Errorf("%s: %v", test.problem, err)
		}
	}
}

func TestDecisionAnchorsAgreeAtSharedPosition(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type State struct{ Value int }
func owner(s State) bool { return s.Value > 1 }
func outside(s State) bool { return s.Value > 1 }
`)
	const predicate = `{"kind":"predicate","target":"example.test/advanced#type:State.Value"}`
	const reference = `{"kind":"reference","target":"example.test/advanced#type:State.Value"}`
	const permitted = `{"kind":"reference","target":"example.test/advanced#type:State.Value","allowedConsumers":["example.test/advanced#func:outside"]}`
	options := func(anchor string) jsontext.Value {
		return jsontext.Value(`{"decisions":[{"id":"range","owner":"example.test/advanced#func:owner","anchors":[` + predicate + "," + anchor + `]}]}`)
	}

	t.Run("count once", func(t *testing.T) {
		t.Parallel()
		findings, inventory, skipped, err := rules.DecisionLeakage(t.Context(), i, options(reference))
		if err != nil || skipped || len(findings) != 1 || len(inventory) != 1 {
			t.Fatalf("decision findings = %+v, inventory = %+v, skipped = %t, error = %v", findings, inventory, skipped, err)
		}
		if inventory[0].Values["observations"] != 2 || len(findings[0].Evidence) != 2 {
			t.Fatalf("overlapping anchors counted the same position twice: %+v", inventory[0])
		}
	})

	t.Run("reject conflicting permissions", func(t *testing.T) {
		t.Parallel()
		if _, _, _, err := rules.DecisionLeakage(t.Context(), i, options(permitted)); err == nil || !strings.Contains(err.Error(), "overlapping anchors") {
			t.Fatalf("conflicting permissions at a shared position: %v", err)
		}
	})
}

func TestDecisionObservationsRespectPackageInitializerOwners(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func Input(value string) string { return value }
var Owner, Peer = Input("shared"), Input("shared")
func Tuple(value string) (string, string) { return value, value }
var Left, Right = Tuple("shared")
`)
	for _, tc := range []struct {
		name, owner, target, anchor string
		observations                float64
		findings                    int
	}{
		{"distinct literal expressions", "Owner", "Input", `"kind":"literal-slot","slot":"0"`, 2, 1},
		{"distinct references", "Owner", "Input", `"kind":"reference"`, 2, 1},
		{"single tuple literal", "Left", "Tuple", `"kind":"literal-slot","slot":"0"`, 1, 0},
		{"single tuple reference", "Left", "Tuple", `"kind":"reference"`, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			options := jsontext.Value(`{"decisions":[{"id":"initial-value","owner":"example.test/advanced#var:` + tc.owner +
				`","anchors":[{` + tc.anchor + `,"target":"example.test/advanced#func:` + tc.target + `"}]}]}`)
			findings, inventory, skipped, err := rules.DecisionLeakage(t.Context(), i, options)
			if err != nil || skipped || len(findings) != tc.findings || len(inventory) != 1 ||
				inventory[0].Values["observations"] != tc.observations || inventory[0].Values["owners"] != tc.observations {
				t.Fatalf("initializer findings = %+v, inventory = %+v, skipped = %t, error = %v", findings, inventory, skipped, err)
			}
		})
	}
}

func TestUnconfiguredRepeatedPredicatesRemainInventory(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type Store struct { State string }
func One(s Store) bool { return s.State == "internal-value-1" }
func Two(s Store) bool { return "internal-value-1" == s.State }
func Three(s Store) bool { return s.State == "internal-value-2" }
`)
	findings, inventory, skipped, err := rules.DecisionLeakage(t.Context(), i, nil)
	if err != nil || skipped || len(findings) != 0 || len(inventory) != 1 ||
		inventory[0].Kind != "repeated-predicate" || inventory[0].Values["owners"] != 2 {
		t.Fatalf("inventory = %+v, findings = %+v, skip=%v, err=%v", inventory, findings, skipped, err)
	}
	data, err := json.Marshal(inventory)
	if err != nil || strings.Contains(string(data), "internal-value-") {
		t.Fatalf("raw constant leaked into inventory: %s, %v", data, err)
	}
}

func TestSpecializationFollowsResolvedMethodAcrossAlias(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"special/s.go": `package special
type Service int
func (s Service) Call() int { return int(s)+1 }
`,
		"bridge/b.go": `package bridge
import "example.test/p/special"
type Service = special.Service
`,
		"generic/g.go": `package generic
import "example.test/p/bridge"
func Work(s bridge.Service) int { return s.Call() }
`,
	})
	b, err := graph.NewBuilder("test", graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	packages, err := b.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{SchemaVersion: 1, Groups: []config.Group{
		{ID: "general", Packages: []string{"example.test/p/generic"}},
		{ID: "special", Packages: []string{"example.test/p/special"}},
	}}
	if err := cfg.Validate(rules.ValidateOptions); err != nil {
		t.Fatal(err)
	}
	s := rules.Snapshot{Index: i, Graphs: index.Graphs{Packages: packages}}
	options := jsontext.Value(`{"genericGroups":["general"],"specializedGroups":["special"]}`)
	findings, skipped, err := rules.Specialization(t.Context(), s, cfg, options)
	if err != nil || skipped || len(findings) != 1 ||
		!slices.ContainsFunc(findings[0].Evidence, func(e analysis.Evidence) bool {
			return e.Kind == "call" && strings.HasSuffix(e.Target, "special#method:Service.Call")
		}) {
		t.Fatalf("direct method use through Go alias = %+v, %t, %v", findings, skipped, err)
	}
}

func TestSpecializationReportsOnlySelectedSources(t *testing.T) {
	t.Parallel()
	const module = "example.test/specialization"
	files := map[string]string{
		"go.mod": "module " + module + "\n\ngo 1.27\n",
		"entry/entry.go": "package entry\n" +
			"import (\"" + module + "/generic\"; \"" + module + "/other\")\n" +
			"var Value = generic.Value + other.Value\n",
		"generic/generic.go": "package generic\n" +
			"import \"" + module + "/specialized\"\nconst Value = specialized.Value\n",
		"other/other.go": "package other\n" +
			"import \"" + module + "/specialized\"\nconst Value = specialized.Value\n",
		"specialized/specialized.go": "package specialized\nconst Value = 1\n",
		"broken/broken.go":           "package broken\nvar Invalid int = \"text\"\n",
	}
	cfg := relationshipConfig(t,
		config.Group{ID: "general", Packages: []string{module + "/generic", module + "/other"}},
		config.Group{ID: "specific", Packages: []string{module + "/specialized"}},
	)
	const rule = "special-general-mixture"
	cfg.Rules = map[string]config.Rule{rule: {
		Options: jsontext.Value(`{"genericGroups":["general"],"specializedGroups":["specific"]}`),
	}}
	selected, err := rules.Select(cfg, []string{rule}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		paths   []string
		want    []string
		partial bool
	}{
		{"context only", []string{"./entry"}, nil, false},
		{"one selected source", []string{"./entry", "./generic"}, []string{module + "/generic"}, false},
		{"two selected sources", []string{"./entry", "./generic", "./other"}, []string{module + "/generic", module + "/other"}, false},
		{"incomplete scan", []string{"./..."}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, graphs := fixtureRelationshipGraphs(t, files, tc.paths...)
			i, err := index.Build(t.Context(), p)
			if err != nil || p.Complete == tc.partial {
				t.Fatalf("fixture index: %v, project issues: %v", err, p.Issues)
			}
			report := analysis.NewReport("test")
			err = rules.Evaluate(t.Context(), &report, rules.Snapshot{Project: p, Index: i, Graphs: graphs}, cfg, selected, 1)
			if err != nil || len(report.Rules) != 1 {
				t.Fatalf("evaluate: %+v, error %v", report.Rules, err)
			}
			status, ruleStatus := analysis.Complete, "ran"
			if tc.partial {
				status, ruleStatus = analysis.Partial, "skipped-incomplete"
			}
			if report.Status != status || report.Rules[0].Status != ruleStatus {
				t.Fatalf("status = %s, rule = %+v", report.Status, report.Rules[0])
			}
			got := make([]string, 0, len(report.Findings))
			for _, finding := range report.Findings {
				got = append(got, finding.Subject)
				if finding.Identity != module+"/specialized" || finding.Location == nil {
					t.Errorf("dependency to context package is missing located evidence: %+v", finding)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("specialization subjects = %v, want %v", got, tc.want)
			}
		})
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

func TestWorkflowAndRepetitionWindowBudgetsIncludeClosures(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
func Step() {}
func Caller() {
	_, _ = func() { Step(); Step(); Step(); Step(); Step() }, func() { Step(); Step(); Step(); Step(); Step() }
}
func Other() { Step(); Step(); Step(); Step(); Step() }
`)

	t.Run("workflow", func(t *testing.T) {
		t.Parallel()
		rule := rules.Selection{ID: "caller-workflow", Options: jsontext.Value(`{"minLength":5,"maxLength":5,"maxWindowsPerOwner":1}`)}
		_, _, _, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
		if err == nil || !strings.Contains(err.Error(), "caller workflow search budget exceeded") {
			t.Fatalf("workflow window budget must include the caller's closure: %v", err)
		}
		rule.Options = jsontext.Value(`{"minLength":5,"maxLength":5,"maxWindowsPerOwner":2}`)
		_, inventory, _, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
		if err != nil || len(inventory) != 1 || inventory[0].Values["callers"] != 2 {
			t.Fatalf("workflow within the budget: %+v, %v", inventory, err)
		}
	})

	t.Run("repetition", func(t *testing.T) {
		t.Parallel()
		opts := jsontext.Value(`{"maxStatements":5,"maxWindowsPerOwner":1}`)
		if _, err := rules.Repetition(t.Context(), i, opts); err == nil || !strings.Contains(err.Error(), "repetition window search budget exceeded") {
			t.Fatalf("repetition window budget must include the caller's closure: %v", err)
		}
		opts = jsontext.Value(`{"maxStatements":5,"maxWindowsPerOwner":2}`)
		findings, err := rules.Repetition(t.Context(), i, opts)
		if err != nil || len(findings) != 1 || findings[0].Metrics["occurrences"] != 3 {
			t.Fatalf("repetition within the budget: %+v, %v", findings, err)
		}
	})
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

func TestConjoinedRetainsProvenLateWriteAndExcludesValueCopy(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type State struct{ a,b int }
func (s *State) Caller() {
	_ = s.a; _ = s.a; _ = s.a; _ = s.a; _ = s.a; _ = s.a; _ = s.a; _ = s.a; _ = s.a
	s.a++
	_ = s.b
	(*State).Callee(s)
}
func (s *State) Callee() { _ = s.a; _ = s.b }
func (s *State) DifferentReceiver(other *State) { s.a++; _=s.b; other.Callee() }
func (s State) CopyCaller() { s.a++; _=s.b; s.CopyCallee() }
func (s State) CopyCallee() { _=s.a; _=s.b }
`)
	f, err := rules.Conjoined(t.Context(), i)
	if err != nil || len(f) != 1 || !strings.HasSuffix(f[0].Subject, "#method:State.Caller") ||
		!slices.ContainsFunc(f[0].Evidence, func(e analysis.Evidence) bool {
			return e.Kind == "representation-write" && strings.HasSuffix(e.Target, "#type:State.a") && e.Location.Line == 5
		}) {
		t.Fatalf("late shared state write and copy guard: %+v, %v", f, err)
	}
}
