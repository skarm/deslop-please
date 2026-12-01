package rules_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/rules"
)

func TestNumericDecisionAnchorsUseGoContext(t *testing.T) {
	t.Parallel()

	i := advancedIndex(t, `package fixture
type State struct { Rate float64 }
type Rate float32
type Receiver struct{}
func TakeFloat64(float64) {}
func TakeFloat32(Rate) {}
func TakeInt(int) {}
func TakeAny(any) {}
func TakeComplex(complex64) {}
func TakeGeneric[T ~float32 | ~float64](T) {}
func (Receiver) Take(float64) {}
func TakeVariadic(...float32) {}
func Owner(r Receiver, s State) {
	TakeFloat64(0.1)
	TakeFloat32(0.1)
	TakeInt(2)
	TakeAny(2)
	TakeAny(65)
	TakeComplex(0.1)
	TakeGeneric[float32](0.1)
	r.Take(0.1)
	TakeVariadic(0.1, 9)
	_ = s.Rate < 0.1
}
func Peer(r Receiver, s State) {
	TakeFloat64(1e-1)
	TakeFloat32(1e-1)
	TakeInt(2.0)
	TakeAny(2)
	TakeAny(65)
	TakeComplex(1e-1)
	TakeGeneric[float64](1e-1)
	Receiver.Take(r, 1e-1)
	TakeVariadic(9, 0.1)
	_ = 1e-1 > s.Rate
}
func Other(r Receiver, s State) {
	TakeFloat64(0.2)
	TakeFloat32(0.2)
	TakeInt(3)
	TakeAny(2.0)
	TakeAny('A')
	TakeComplex(0.2)
	TakeGeneric[float32](0.2)
	r.Take(0.2)
	TakeVariadic(9, 0.2)
	_ = s.Rate < 0.2
}
func Whole() { TakeFloat64(2) }
func WholePeer() { TakeFloat64(2.0) }
`)

	for _, tc := range []struct {
		name, kind, target, slot, value string
		owners                          []string
	}{
		{"rounded float64", "literal-slot", "func:TakeFloat64", "0", "0.1", []string{"Owner", "Peer"}},
		{"named float32", "literal-slot", "func:TakeFloat32", "0", "0.1", []string{"Owner", "Peer"}},
		{"integer to float", "literal-slot", "func:TakeFloat64", "0", "2", []string{"Whole", "WholePeer"}},
		{"float to integer", "literal-slot", "func:TakeInt", "0", "2.0", []string{"Owner", "Peer"}},
		{"interface default", "literal-slot", "func:TakeAny", "0", "2", []string{"Owner", "Peer"}},
		{"interface distinguishes rune from int", "literal-slot", "func:TakeAny", "0", "65", []string{"Owner", "Peer"}},
		{"complex", "literal-slot", "func:TakeComplex", "0", "0.1", []string{"Owner", "Peer"}},
		{"instantiated generic", "literal-slot", "func:TakeGeneric", "0", "0.1", []string{"Owner", "Peer"}},
		{"method-expression", "literal-slot", "method:Receiver.Take", "0", "0.1", []string{"Owner", "Peer"}},
		{"variadic elements", "literal-slot", "func:TakeVariadic", "0", "0.1", []string{"Owner", "Peer"}},
		{"floating predicate", "predicate", "type:State.Rate", "<", "0.1", []string{"Owner", "Peer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			spec := `{"decisions":[{"id":"number","owner":"example.test/advanced#func:Owner","anchors":[
				{"kind":` + strconv.Quote(tc.kind) + `,"target":` + strconv.Quote("example.test/advanced#"+tc.target) +
				`,"slot":` + strconv.Quote(tc.slot) + `,"value":` + tc.value + `}]}]}`
			findings, _, skipped, err := rules.DecisionLeakage(t.Context(), i, jsontext.Value(spec))
			if err != nil || skipped || len(findings) != 1 {
				t.Fatalf("findings = %+v, skipped = %t, error = %v", findings, skipped, err)
			}

			owners := make([]string, 0, len(findings[0].Evidence))
			for _, evidence := range findings[0].Evidence {
				owners = append(owners, strings.TrimPrefix(evidence.Subject, "example.test/advanced#func:"))
			}

			slices.Sort(owners)
			if !slices.Equal(owners, tc.owners) {
				t.Errorf("matched owners %v, want %v", owners, tc.owners)
			}
		})
	}
}

func TestTypedDecisionPredicates(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type State struct { V int }
func Owner(s State) bool { return s.V == -0x1 }
func Peer(s State) bool { return -1 == s.V }
func Other(s State) bool { return s.V == 1 }
`)
	data := jsontext.Value(`{"decisions":[{"id":"negative","owner":"example.test/advanced#func:Owner","anchors":[{"kind":"predicate","target":"example.test/advanced#type:State.V","slot":"==","value":-1}]}]}`)
	got, _, _, err := rules.DecisionLeakage(t.Context(), i, data)
	if err != nil || len(got) != 1 || len(got[0].Evidence) != 2 {
		t.Fatalf("numeric predicates = %+v %v", got, err)
	}
	for _, e := range got[0].Evidence {
		if strings.HasSuffix(e.Subject, "Other") {
			t.Fatalf("matched unrelated predicate %+v", e)
		}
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
