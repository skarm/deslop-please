package rules_test

import (
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
)

func TestPassThroughRequiresUnchangedContractAndObservedCaller(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"base.go": `package base
func Sum(x, y int) int { return x + y }
func Wrap(x,y int) int { ; return Sum(x,y) }
func Reorder(x,y int) int { return Sum(y,x) }
func Broaden(x,y int) any { return Sum(x,y) }
func Add(x,y int) int { return Sum(x+1,y) }
func Defer(x,y int) int { defer func(){}(); return Sum(x,y) }
func Rec(x int) int { return Rec(x) }
func LoopA(x int) int { return LoopB(x) }
func LoopB(x int) int { return LoopA(x) }
func Named(x,y int)(r int){ return Sum(x,y) }
func pick[T any](a T, rest ...T) T { if len(rest)>0{return rest[0]}; return a }
func Variadic[T any](a T, rest ...T) T { return pick(a,rest...) }
func unused(x,y int) int { return Sum(x,y) }
type Contract interface { Apply(int) int }
type Service struct { target Contract }
func (s Service) Apply(x int) int { return s.target.Apply(x) }
func Callback(fn func(int) int, x int) int { return fn(x) }
type Counter int
func (c *Counter) Add(x int) int { return int(*c) + x }
func MethodExpr(c *Counter, x int) int { return (*Counter).Add(c, x) }
func MethodReceiver(c *Counter, x int) int { return c.Add(x) }
func Client(s Service, c *Counter) { _,_,_,_,_,_,_,_,_,_,_ = Wrap(1,2), Reorder(1,2), Broaden(1,2), Add(1,2), Defer(1,2), Named(1,2), Variadic(1,2), s.Apply(1), Callback(Rec,1), MethodExpr(c,1), MethodReceiver(c,1) }
`,
	})
	findings, inventory, err := rules.Depth(t.Context(), "pass-through", i, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(findings))
	for _, finding := range findings {
		names = append(names, finding.Subject)
		if !slices.ContainsFunc(finding.Evidence, func(e analysis.Evidence) bool { return e.Kind == "caller" && strings.Contains(e.Subject, "Client") }) {
			t.Errorf("missing caller evidence: %+v", finding)
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(names)), []string{"example.test/p#func:MethodExpr", "example.test/p#func:MethodReceiver", "example.test/p#func:Variadic", "example.test/p#func:Wrap"}) {
		t.Fatalf("unexpected forwarding: %+v, facts: %+v", findings, inventory)
	}
	if !slices.ContainsFunc(inventory, func(item analysis.Item) bool {
		return strings.HasSuffix(item.Subject, "#method:Service.Apply") && item.Evidence[0].Certainty == analysis.Inferred
	}) {
		t.Fatalf("missing interface contract fact: %+v", inventory)
	}
	if !slices.ContainsFunc(inventory, func(item analysis.Item) bool {
		return strings.HasSuffix(item.Subject, "#func:unused")
	}) {
		t.Fatalf("the uncalled wrapper should remain inventory: %+v", inventory)
	}
}

func TestInterfaceBloatUsesStaticEmbeddedAndAliasMethodSets(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"contract/contract.go": `package contract
type Base interface { A(); B() }
type Large interface { Base; C(); D(); E(); F() }
type Alias = Large
type Constraint interface { ~int; A() }
func Generic[T Constraint](t T) { t.A() }
`,
		"one/use.go": `package one
import "example.test/p/contract"
func Use(x contract.Alias) { x.A(); _ = x.B }
`,
		"two/use.go": `package two
import "example.test/p/contract"
func Use(x contract.Large) { x.C(); contract.Large.D(x) }
`,
	})
	findings, items, err := rules.Depth(t.Context(), "interface-bloat", i, nil)
	if err != nil || len(findings) != 1 {
		t.Fatalf("interface decision: %+v, inventory: %+v; err=%v", findings, items, err)
	}
	f := findings[0]
	if f.Subject != "example.test/p/contract#type:Large" || f.Metrics["methodSet"] != 6 || f.Metrics["distinctMethodSets"] != 2 {
		t.Fatalf("wrong named method set: %+v", f)
	}
	for _, item := range items {
		if item.Values["observedMethods"] != 2 || item.Subject != f.Subject {
			t.Errorf("wrong observed method subset: %+v", item)
		}
	}
	for _, options := range []string{`{"minMethods":7}`, `{"minConsumers":3}`, `{"maxUsedFraction":0.2}`} {
		findings, _, err = rules.Depth(t.Context(), "interface-bloat", i, jsontext.Value(options))
		if err != nil || len(findings) != 0 {
			t.Fatalf("threshold %s gave %v, %v", options, findings, err)
		}
	}
}

func TestShallowAccessorCandidatesRequireAnObservedCaller(t *testing.T) {
	t.Parallel()
	i := advancedIndex(t, `package fixture
type Counter struct{ value int }
func (c Counter) Value() int { return c.value }
func (c Counter) Uncalled() int { return c.value }
func (c Counter) Doubled() int { return c.value * 2 }
func Caller(c Counter) int { return c.Value() + c.Doubled() }
`)
	findings, _, err := rules.Depth(t.Context(), "shallow-module", i, nil)
	if err != nil || len(findings) != 0 {
		t.Fatalf("accessor findings with the option disabled = %+v, error = %v", findings, err)
	}
	findings, _, err = rules.Depth(t.Context(), "shallow-module", i, jsontext.Value(`{"accessorCandidates":true}`))
	if err != nil || len(findings) != 1 || findings[0].Subject != "example.test/advanced#method:Counter.Value" {
		t.Fatalf("accessor findings with the option enabled = %+v, error = %v", findings, err)
	}
	evidence := findings[0].Evidence
	if len(evidence) != 2 || evidence[0].Subject != "example.test/advanced#func:Caller" ||
		evidence[1].Target != "example.test/advanced#type:Counter.value" {
		t.Fatalf("accessor proof lacks the caller or field: %+v", evidence)
	}
}

func TestShallowCompatibilityAndInventory(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		shown, hidden int
		want          bool
	}{{7, 0, false}, {8, 8, true}, {8, 9, false}} {
		t.Run(strconv.Itoa(test.shown)+"-"+strconv.Itoa(test.hidden), func(t *testing.T) {
			t.Parallel()
			var store, client strings.Builder
			store.WriteString("package store\ntype T struct { private int }\n")
			client.WriteString("package client\nimport \"example.test/p/store\"\nfunc Use(s store.T) int { return 0")
			for n := range test.shown {
				fmt.Fprintf(&store, "func (s T) Show%d() int { return s.private + %d }\n", n, n)
				fmt.Fprintf(&client, " + s.Show%d()", n)
			}
			for n := range test.hidden {
				fmt.Fprintf(&store, "func (s T) hidden%d() int { return s.private + %d }\n", n, n)
			}
			client.WriteString(" }\n")
			i := encapsulationFixture(t, map[string]string{"store/store.go": store.String(), "client/use.go": client.String()})
			findings, items, err := rules.Depth(t.Context(), "shallow-module", i, nil)
			if err != nil || len(findings) != 0 {
				t.Fatalf("default must leave structural measurements in inventory: %v, %v", findings, err)
			}
			storeItem := slices.IndexFunc(items, func(item analysis.Item) bool {
				return item.Kind == "package-depth" && item.Package == "example.test/p/store"
			})
			if storeItem < 0 || items[storeItem].Values["A"] != float64(test.shown+1) ||
				items[storeItem].Values["B"] != float64(test.shown+test.hidden) || items[storeItem].Values["P"] != 0 {
				t.Fatalf("wrong A/B/P: %+v", items)
			}
			findings, _, err = rules.Depth(t.Context(), "shallow-module", i, jsontext.Value(`{"profile":"upstream"}`))
			if err != nil || (len(findings) != 0) != test.want {
				t.Fatalf("wrong upstream verdict: %+v, %v", findings, err)
			}
			if test.want && (findings[0].Metrics["shown"] != float64(test.shown) || findings[0].Metrics["hidden"] != float64(test.hidden) ||
				!slices.ContainsFunc(findings[0].Evidence, func(entry analysis.Evidence) bool {
					return entry.Kind == "shallow-list" && strings.HasSuffix(entry.Subject, "#type:T")
				})) {
				t.Errorf("wrong compatibility evidence: %+v", findings)
			}
		})
	}
}

func TestShallowCompatibilityKeepsSeparateTypeLists(t *testing.T) {
	t.Parallel()
	var store, client strings.Builder
	store.WriteString("package store\ntype A int\ntype B int\n")
	client.WriteString("package client\nimport \"example.test/p/store\"\nfunc Use(a store.A,b store.B) int { return 0")
	for n := range 4 {
		fmt.Fprintf(&store, "func (a A) F%d() int { return int(a) + %d }\nfunc (b B) F%d() int { return int(b) + %d }\n", n, n, n, n)
		fmt.Fprintf(&client, " + a.F%d() + b.F%d()", n, n)
	}
	client.WriteString(" }\n")
	i := encapsulationFixture(t, map[string]string{"store/store.go": store.String(), "client/use.go": client.String()})
	findings, _, err := rules.Depth(t.Context(), "shallow-module", i, jsontext.Value(`{"profile":"upstream"}`))
	if err != nil || len(findings) != 0 {
		t.Fatalf("the compatibility width applies to each list: %+v %v", findings, err)
	}
}

func TestShallowCompatibilityKeepsWorkingInterfaceThroughRelocatedFacades(t *testing.T) {
	t.Parallel()
	const workingMethodsPerSet = 8
	for _, ninthHidden := range []bool{false, true} {
		t.Run("ninth-hidden-"+strconv.FormatBool(ninthHidden), func(t *testing.T) {
			t.Parallel()
			var store, additions, bridge, client strings.Builder
			store.WriteString("package store\ntype T int\n")
			additions.WriteString("package store\n")
			bridge.WriteString("package bridge\nimport \"example.test/p/store\"\n")
			client.WriteString("package client\nimport (\"example.test/p/store\"; \"example.test/p/bridge\")\nfunc Use(s store.T) int { return 0")
			for n := range workingMethodsPerSet {
				fmt.Fprintf(&store, "func (s T) Show%d() int { return int(s) + %d }\n", n, n+1)
				fmt.Fprintf(&store, "func (s T) hidden%d() int { return int(s) * %d }\n", n, n+2)
				fmt.Fprintf(&additions, "func (s T) pad%d() int { return s.hidden%d() }\n", n, n)
				fmt.Fprintf(&bridge, "func F%d(s store.T) int { return s.Show%d() }\n", n, n)
				fmt.Fprintf(&client, " + bridge.F%d(s)", n)
			}
			if ninthHidden {
				additions.WriteString("func (s T) hiddenMore() int { return int(s) - 11 }\n")
			}
			client.WriteString(" }\n")
			i := encapsulationFixture(t, map[string]string{
				"store/working.go": store.String(), "store/relocated.go": additions.String(),
				"bridge/bridge.go": bridge.String(), "client/client.go": client.String(),
			})
			f, _, err := rules.Depth(t.Context(), "shallow-module", i, jsontext.Value(`{"profile":"upstream"}`))
			if err != nil {
				t.Fatal(err)
			}
			if ninthHidden {
				if len(f) != 0 {
					t.Fatalf("ninth working hidden method should change the conclusion: %+v", f)
				}
				return
			}
			if len(f) != 1 || f[0].Package != "example.test/p/store" || f[0].Metrics["shown"] != workingMethodsPerSet ||
				f[0].Metrics["hidden"] != workingMethodsPerSet {
				t.Fatalf("facade or transparent padding changed the observed working interface: %+v", f)
			}
			if !slices.ContainsFunc(f[0].Evidence, func(e analysis.Evidence) bool {
				return e.Kind == "caller" && e.Location.Path == "client/client.go" &&
					strings.HasSuffix(e.Target, "#method:T.Show0") && strings.Contains(e.Reason, "example.test/p/bridge#func:F0")
			}) {
				t.Errorf("working method lacks the relocated caller or the actual first hop: %+v", f[0].Evidence)
			}
		})
	}
}

func TestPassThroughAggregatesWithoutRepeatingIndividualFindings(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"work/work.go": `package work
func target(x int) int { return x+1 }
func First(x int) int { return target(x) }
func Second(x int) int { return target(x) }
func Third(x int) int { return target(x) }
`,
		"client/client.go": `package client
import "example.test/p/work"
func Use() int { return work.First(0)+work.Second(1)+work.Third(2) }
`,
	})
	findings, inventory, err := rules.Depth(t.Context(), "pass-through", i, nil)
	if err != nil || len(findings) != 1 || len(inventory) != 3 || findings[0].Subject != "example.test/p/work" ||
		findings[0].Metrics["delegates"] != 3 || findings[0].Metrics["fraction"] != 0.75 {
		t.Fatalf("unexpected aggregate: %+v %+v %v", findings, inventory, err)
	}
	findings, _, err = rules.Depth(t.Context(), "pass-through", i, jsontext.Value(`{"minFraction":0.8}`))
	if err != nil || len(findings) != 3 {
		t.Fatalf("below aggregation threshold: %+v %v", findings, err)
	}
}
