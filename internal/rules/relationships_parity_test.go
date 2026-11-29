package rules_test

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
)

func TestUpstreamModuleCycleParity(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		want []string
	}{
		{name: "direct", want: []string{"kinds", "socket"}},
		{name: "alias", want: []string{"kinds", "socket"}},
		{name: "alias-chain", want: []string{"kinds", "socket"}},
		{name: "generic-alias", want: []string{"kinds", "socket"}},
		{name: "composite-alias", want: []string{"bridge", "kinds", "socket"}},
		{name: "relay", want: []string{"bridge", "kinds", "socket"}},
		{name: "moved"},
		{name: "test-only"},
		{name: "blank"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			root := writeModuleParityFixture(t, test.name)
			g, issues, err := moduleParityGraph(t, root)
			if err != nil || len(issues) > 0 {
				t.Fatalf("semantic context issues %+v, error %v", issues, err)
			}
			findings := evaluateRelationships(t, "module-cycle", g, nil, config.Config{}, `{"profile":"upstream"}`)
			requireModuleParityMembers(t, findings, test.want)
			if test.name != "alias" {
				return
			}
			if got := cycleStepTargets(findings[0]); !slices.Contains(got, parityModule+"/kinds/model#type:Stream") {
				t.Fatalf("type alias was not attributed to its original declaration: %v", got)
			}
			narrow, issues, err := moduleParityGraph(t, root, "./socket/listen")
			if err != nil || len(issues) > 0 {
				t.Fatalf("narrowed semantic context %+v, error %v", issues, err)
			}
			narrowed := evaluateRelationships(t, "module-cycle", narrow, nil, config.Config{}, `{"profile":"upstream"}`)
			requireModuleParityMembers(t, narrowed, test.want)
			if fingerprintOf(t, narrowed[0]) != fingerprintOf(t, findings[0]) ||
				!slices.Equal(narrowed[0].Comparison.Keys, findings[0].Comparison.Keys) {
				t.Fatalf("narrowing scope broke the complete SCC or its comparison: %+v", narrowed[0])
			}
			unrelated, issues, err := moduleParityGraph(t, root, "./bridge/types")
			if err != nil || len(issues) > 0 {
				t.Fatalf("alias-only scope issues %+v, error %v", issues, err)
			}
			outside := evaluateRelationships(t, "module-cycle", unrelated, nil, config.Config{}, `{"profile":"upstream"}`)
			requireModuleParityMembers(t, outside, nil)
		})
	}
}

func TestUpstreamModuleCycleWidenedLoadIssues(t *testing.T) {
	t.Parallel()
	root := writeModuleParityFixture(t, "alias")
	path := filepath.Join(root, "unrelated", "broken.go")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("package unrelated\nvar Wrong int = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, issues, err := moduleParityGraph(t, root, "./socket/listen")
	if err == nil || g != nil {
		t.Fatalf("incomplete full context: graph %p, error %v", g, err)
	}
	if !slices.ContainsFunc(issues, func(issue project.Issue) bool {
		return issue.Kind == "type" && issue.Path == "unrelated/broken.go"
	}) {
		t.Fatalf("wider loader discarded structured issues: %+v", issues)
	}
}

const parityModule = "example.test/cycleparity"

func writeModuleParityFixture(t *testing.T, variant string) string {
	t.Helper()
	listener := "package listen\nimport \"" + parityModule + "/kinds/model\"\nfunc Open() model.Stream { return model.Stream{} }\n"
	factory := "package factory\nimport \"" + parityModule + "/socket/limits\"\nconst Backlog = limits.Default\n"
	files := map[string]string{
		"go.mod":                  "module " + parityModule + "\n\ngo 1.26\n",
		"socket/limits/limits.go": "package limits\nconst Default = 8\n",
		"kinds/model/model.go":    "package model\ntype Stream struct{}\n",
	}
	switch variant {
	case "alias", "alias-chain", "generic-alias", "composite-alias":
		files["bridge/types/types.go"] = "package types\nimport \"" + parityModule + "/kinds/model\"\ntype Stream = model.Stream\n"
		listener = "package listen\nimport \"" + parityModule + "/bridge/types\"\nfunc Open() types.Stream { return types.Stream{} }\n"
		switch variant {
		case "alias-chain":
			files["bridge/aliases/aliases.go"] = "package aliases\nimport \"" + parityModule + "/kinds/model\"\ntype Stream = model.Stream\n"
			files["bridge/types/types.go"] = "package types\nimport \"" + parityModule + "/bridge/aliases\"\ntype Stream = aliases.Stream\n"
		case "generic-alias":
			files["bridge/types/types.go"] = "package types\nimport \"" + parityModule + "/kinds/model\"\ntype Stream[T any] = model.Stream[T]\n"
			files["kinds/model/model.go"] = "package model\ntype Stream[T any] struct { Item T }\n"
			listener = "package listen\nimport \"" + parityModule + "/bridge/types\"\nfunc Open() types.Stream[int] { return types.Stream[int]{} }\n"
		case "composite-alias":
			files["bridge/types/types.go"] = "package types\nimport \"" + parityModule + "/kinds/model\"\ntype Stream = *model.Stream\n"
			listener = "package listen\nimport \"" + parityModule + "/bridge/types\"\nfunc Open() types.Stream { return nil }\n"
		}
	case "relay":
		files["bridge/relay/relay.go"] = "package relay\nimport \"" + parityModule + "/kinds/model\"\nfunc Create() model.Stream { return model.Stream{} }\n"
		listener = "package listen\nimport \"" + parityModule + "/bridge/relay\"\nfunc Open() any { return relay.Create() }\n"
	case "moved":
		factory = "package factory\nconst Backlog = 8\n"
	case "test-only":
		files["kinds/factory/factory_test.go"] = factory
		factory = "package factory\n"
	case "blank":
		factory = strings.ReplaceAll(strings.ReplaceAll(factory, "import ", "import _ "), "limits.Default", "8")
	}
	files["socket/listen/listen.go"] = listener
	files["kinds/factory/factory.go"] = factory
	return writeParityFiles(t, files)
}

func writeParityFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func moduleParityGraph(t *testing.T, root string, patterns ...string) (*graph.Graph, []project.Issue, error) {
	t.Helper()
	opts := project.Options{Root: root, Offline: true, Tests: true, Patterns: patterns}
	p, err := project.Load(t.Context(), opts)
	if err != nil || !p.Complete {
		t.Fatalf("initial load = %+v, error %v", p, err)
	}
	widened, err := project.LoadProductionContext(t.Context(), p, opts.Patterns)
	var issues []project.Issue
	universe := p
	if widened != nil {
		issues = widened.Issues
		universe = widened
	}
	if err != nil {
		return nil, issues, err
	}
	semantic, err := index.Build(t.Context(), universe)
	if err != nil {
		return nil, issues, err
	}
	g, err := index.BuildUpstreamModuleGraph(t.Context(), p, universe, semantic)
	return g, issues, err
}

func requireModuleParityMembers(t *testing.T, findings []analysis.Finding, names []string) {
	t.Helper()
	if len(names) == 0 {
		if len(findings) != 0 {
			t.Fatalf("wanted no cycles, got %+v", findings)
		}
		return
	}
	if len(findings) != 1 {
		t.Fatalf("wanted one cycle over %v, got %+v", names, findings)
	}
	var members []string
	for _, e := range findings[0].Evidence {
		if e.Kind == "cycle-member" {
			members = append(members, strings.TrimPrefix(e.Subject, parityModule+"/"))
		}
	}
	if !slices.Equal(members, names) {
		t.Fatalf("component = %v, want %v", members, names)
	}
}

func cycleStepTargets(finding analysis.Finding) []string {
	var targets []string
	for _, evidence := range finding.Evidence {
		if evidence.Kind == "cycle-step" {
			targets = append(targets, evidence.Target)
		}
	}
	return targets
}

func TestUpstreamTangleCountsTypedConstant(t *testing.T) {
	t.Parallel()
	program := "package cycle\ntype First int\nconst Link First = 1\nfunc (x First) Start() int {return int(x) + F2()}\n"
	var programSb208 strings.Builder
	for j := 2; j < 7; j++ {
		programSb208.WriteString("func F" + strconv.Itoa(j) + "() int { return 1 + F" + strconv.Itoa(j+1) + "() }\n")
	}
	program += programSb208.String()
	program += "func F7() int {return int(Link)}\n"
	const m = "example.test/typedcycle"
	p, _ := fixtureRelationshipGraphs(t, map[string]string{"go.mod": "module " + m + "\n\ngo 1.26\n", "const.go": program})
	i, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	owners, err := index.BuildUpstreamOwners(t.Context(), i, p.Profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := evaluateRelationships(t, "tangle", nil, owners, config.Config{}, `{"profile":"upstream"}`)
	if len(got) != 1 || got[0].Metrics["members"] != 8 || !slices.Contains(cycleStepTargets(got[0]), m+"#const:Link") {
		t.Fatalf("typed const should complete an eight-owner SCC with located evidence: %+v", got)
	}
}

func TestUpstreamTangleGoPackageBoundaries(t *testing.T) {
	t.Parallel()
	const m = "example.test/homes"
	files := map[string]string{
		"go.mod": "module " + m + "\n\ngo 1.26\n",
		"kernel/types.go": `package kernel
type Tasks struct { Pending int }
type Timers struct { Count int }
`,
		"kernel/tasks.go": `package kernel
func (t *Tasks) Spawn(timers *Timers) { timers.Arm(t); t.Pending++ }
func (t *Tasks) Wake() { t.Pending++ }
`,
		"kernel/timers.go": `package kernel
func (t *Timers) Arm(tasks *Tasks) { if t.Count == 0 { tasks.Wake() }; t.Count++ }
`,
	}
	p, _ := fixtureRelationshipGraphs(t, files)
	i, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	owners, err := index.BuildUpstreamOwners(t.Context(), i, p.Profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	tasks := m + "/kernel#type:Tasks"
	timers := m + "/kernel#type:Timers"
	for _, id := range []string{tasks, timers} {
		if node, ok := owners.Node(id); !ok || node.Package != m+"/kernel" {
			t.Fatalf("method files changed declaration home for %s: %+v", id, node)
		}
	}
	for _, edge := range []struct{ from, to, file string }{
		{tasks, timers, "kernel/tasks.go"},
		{timers, tasks, "kernel/timers.go"},
	} {
		if !slices.ContainsFunc(owners.Outgoing(edge.from), func(found graph.Edge) bool {
			return found.To == edge.to && slices.ContainsFunc(found.Sites, func(site graph.Site) bool {
				return site.Path == edge.file && site.Line > 0
			})
		}) {
			t.Errorf("method in separate file lost its source evidence: %+v", edge)
		}
	}
	got := evaluateRelationships(t, "tangle", nil, owners, config.Config{}, `{"profile":"upstream"}`)
	if len(got) != 0 {
		t.Fatalf("two Go owners in separate files still share their package home: %+v", got)
	}

	inverted, _ := fixtureRelationshipGraphs(t, map[string]string{
		"go.mod": files["go.mod"],
		"tasks/tasks.go": `package tasks
type Scheduler interface { Arm() }
type Tasks struct{ Pending int }
func (t *Tasks) Spawn(s Scheduler) { s.Arm(); t.Pending++ }
func (t *Tasks) Wake() { t.Pending++ }
`,
		"timers/timers.go": `package timers
import "example.test/homes/tasks"
type Timers struct { Queue *tasks.Tasks }
func (t *Timers) Arm() { t.Queue.Wake() }
`,
	})
	indexed, err := index.Build(t.Context(), inverted)
	if err != nil {
		t.Fatal(err)
	}
	acyclic, err := index.BuildUpstreamOwners(t.Context(), indexed, inverted.Profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	separate := evaluateRelationships(t, "tangle", nil, acyclic, config.Config{}, `{"profile":"upstream"}`)
	if len(separate) != 0 || slices.Contains(acyclic.Successors(m+"/tasks#type:Tasks"), m+"/timers#type:Timers") {
		t.Fatalf("interface dispatch introduced an unsupported cross-package return edge: %+v", separate)
	}
}
