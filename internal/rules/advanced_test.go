package rules_test

import (
	"encoding/json/jsontext"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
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

func advancedIndex(t testing.TB, source string) *index.Index {
	t.Helper()
	root := t.TempDir()
	for k, v := range map[string]string{"go.mod": "module example.test/advanced\n\ngo 1.27.4\n", "fixture.go": source} {
		if err := os.WriteFile(filepath.Join(root, k), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true})
	if err != nil || !p.Complete {
		t.Fatalf("load %+v %v", p, err)
	}
	i, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	return i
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
