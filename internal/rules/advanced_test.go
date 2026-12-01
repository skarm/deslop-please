package rules_test

import (
	"encoding/json/jsontext"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/rules"
)

func TestWorkflowDecisionAndClones(t *testing.T) {
	t.Parallel()
	const source = `package fixture
type Seq struct { x, y int }
func (s *Seq) Setup() { s.x++ }
func (s *Seq) Work() { s.x += s.y }
func (s *Seq) Review() { s.x++; s.y++; s.Work() }
func CallerOne(x *Seq) { x.Setup(); x.Work() }
func CallerTwo(s *Seq) { s.Setup(); s.Work() }

func Save(value string) {}
func Owner() { Save("example-private-value") }
func Foreign() { Save("example-private-value") }
func Irrelevant() { Save("not-the-configured-value") }

func Take(v int) int { return v + 1 }
func Relay(v int) int { return Take(v) }
func Front(v int) int { return Relay(v) }

func CloneOne(x int) int {
	a := x + 1
	a *= 3
	a -= x
	a ^= 31
	return a
}
func CloneTwo(v int) int {
	total := v + 1
	total *= 3
	total -= v
	total ^= 31
	return total
}
func Other(v int) int {
	total := v + 1
	total *= 3
	total -= v
	total ^= 13
	return total
}
`
	i := advancedIndex(t, source)
	opts := jsontext.Value(`{"decisions":[{"id":"save-format","owner":"example.test/advanced#func:Owner","anchors":[{"kind":"literal-slot","target":"example.test/advanced#func:Save","slot":"0","value":"example-private-value"}]}]}`)
	findings, inventory, skipped, err := rules.DecisionLeakage(t.Context(), i, opts)
	if err != nil || skipped || len(findings) != 1 || len(inventory) != 1 || len(findings[0].Evidence) != 2 {
		t.Fatalf("decisions findings=%v inventory=%v skipped=%v err=%v", findings, inventory, skipped, err)
	}
	for _, e := range findings[0].Evidence {
		if strings.Contains(e.Subject, "Irrelevant") || strings.Contains(e.Reason, "example-private-value") {
			t.Errorf("unsafe/incorrect evidence %+v", e)
		}
	}
	rule := rules.Selection{ID: "caller-workflow"}
	_, work, skipped, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
	if err != nil || skipped || len(work) != 1 || len(work[0].Evidence) != 4 {
		t.Fatalf("workflow got %+v, %v, %v", work, skipped, err)
	}
	rule = rules.Selection{ID: "overexposure", Options: jsontext.Value(`{"commonScenarios":[{"id":"default","caller":"example.test/advanced#func:Caller*"}]}`)}
	over, _, skipped, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
	if err != nil || skipped || len(over) != 1 {
		t.Fatalf("overexposure = %+v, %v, %v", over, skipped, err)
	}
	chains, err := rules.ParameterForwarding(t.Context(), i, nil)
	if err != nil || len(chains) != 1 || len(chains[0].Evidence) != 3 ||
		chains[0].Evidence[2].Kind != "parameter-use" || chains[0].Values["steps"] != 2 {
		t.Fatalf("chains = %+v %v", chains, err)
	}
	clones, err := rules.Repetition(t.Context(), i, nil)
	if err != nil || len(clones) != 1 || len(clones[0].Evidence) != 2 {
		t.Fatalf("clones = %+v %v", clones, err)
	}
	collided, err := rules.FindClones(t.Context(), i, rules.CloneOptions{MinStatements: 5, MaxStatements: 5, MaxWindowsPerOwner: 500, MaxOccurrencesPerGroup: 16, MaxComparisons: 1000}, func([]byte) string { return "forced" })
	if err != nil || len(collided) != 1 || len(collided[0].Evidence) != 2 {
		t.Fatalf("colliding clones = %+v %v", collided, err)
	}
	coupled, err := rules.Conjoined(t.Context(), i)
	if err != nil || len(coupled) != 1 {
		t.Fatalf("conjoined = %+v %v", coupled, err)
	}
}

func TestAdvancedConservativeScope(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type Seq struct { writes int }
func (s *Seq) Setup() { s.writes++ }
func (s *Seq) Use() { s.writes++ }
func CallerOne(a,b *Seq) { (*Seq).Setup(a); (*Seq).Use(b) }
func CallerTwo(a,b *Seq) { (*Seq).Setup(a); (*Seq).Use(b) }

func sink(v ...int) { _ = v }
func relay(v ...int) { sink(v...) }
func start(v []int) { relay(v...) }

func Send(defaultPort int) {}
func SendOne() { Send(8080) }
func SendTwo() { Send(8080) }
func SendOther() { Send(9000) }

// Example delegates to [the implementation].
//
// [the implementation]: https://pkg.go.dev/example.test/advanced#local
func Example() {}
func local() {}
`)
	for _, tc := range []struct {
		opts string
		want int
	}{
		{`{"commonScenarios":[{"id":"workflow","caller":"example.test/advanced#func:Caller*"}]}`, 0},
		{`{"commonScenarios":[{"id":"send","caller":"example.test/advanced#func:Send*","target":"example.test/advanced#func:Send","optionalSlots":[0]}]}`, 1},
	} {
		rule := rules.Selection{ID: "overexposure", Options: jsontext.Value(tc.opts)}
		got, _, _, err := rules.WorkflowRules(t.Context(), rule, rules.Snapshot{Index: i}, config.Config{})
		if err != nil || len(got) != tc.want {
			t.Errorf("overexposure = %+v, %v; want %d", got, err, tc.want)
		}
	}
	items, err := rules.ParameterForwarding(t.Context(), i, nil)
	if err != nil || len(items) != 0 {
		t.Errorf("variadic forwarding = %+v %v", items, err)
	}
	items, err = rules.ContractFacts(t.Context(), i)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.Subject == "example.test/advanced#func:Example" {
			if len(item.Evidence) != 1 || item.Evidence[0].Target != "example.test/advanced#func:local" {
				t.Errorf("GoDoc link = %+v", item)
			}
			return
		}
	}
	t.Error("missing public contract for Example")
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
