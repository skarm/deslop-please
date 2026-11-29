package index_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/skarm/deslop-please/internal/index"

	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/project"
)

func TestUpstreamOwnerProjection(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, content := range map[string]string{
		"go.mod": "module example.test/compat\n\ngo 1.26\n",
		"code.go": `package compat

const Limit = 8

type Leaf struct { Value int }
func (l Leaf) Score(n int) int { return l.Value + n + Limit }

type State struct { leaf Leaf }
func (s State) wrap(n int) int { return s.leaf.Score(n) }
func (s State) relay(n int) int { return s.wrap(n) }
func (s State) Exposed() Leaf { return s.leaf }
func Use(s State, n int) int { if n < 0 { return 0 }; return s.relay(n) }
func Read(s State) Leaf { if s.leaf.Value < 0 { return Leaf{} }; return s.Exposed() }

func RecursiveA(n int) int { return RecursiveB(n) }
func RecursiveB(n int) int { return RecursiveA(n) }

type Contract interface { Score(int) int }
func Delegate(c Contract, n int) int { return c.Score(n) }
func Caller(c Contract, n int) int { if n < 0 { return 0 }; return Delegate(c, n) }

var Initial = State{}

func (s *State) Update(value Leaf) { s.leaf = value }
func Change(s *State, value Leaf) { if value.Value < 0 { return }; s.Update(value) }
`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	p, err := project.Load(ctx, project.Options{Root: root, Offline: true})
	if err != nil || !p.Complete {
		t.Fatalf("load = %+v, error %v", p, err)
	}
	idx, err := index.Build(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	base, err := index.BuildGraphs(ctx, p, idx)
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := index.BuildUpstreamOwners(ctx, idx, p.Profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "example.test/compat#"
	use, leaf, state := prefix+"func:Use", prefix+"type:Leaf", prefix+"type:State"
	if !slices.Contains(base.Owners.Successors(use), state) || slices.Contains(base.Owners.Successors(use), leaf) {
		t.Fatalf("default owner graph was changed: %+v", base.Owners.Outgoing(use))
	}
	for _, suffix := range []string{"const:Limit", "var:Initial"} {
		if _, exists := base.Owners.Node(prefix + suffix); exists {
			t.Errorf("default graph unexpectedly contains %s", suffix)
		}
		if _, exists := upstream.Node(prefix + suffix); !exists {
			t.Errorf("compatibility graph omits %s", suffix)
		}
	}
	if !slices.Contains(upstream.Successors(leaf), prefix+"const:Limit") {
		t.Errorf("constant dependency is missing: %+v", upstream.Outgoing(leaf))
	}
	for _, test := range []struct {
		from, to, kind, original string
		line                     int
	}{
		{use, leaf, "call", prefix + "method:State.relay", 12},
		{use, state, "read", prefix + "method:State.relay", 12},
		{prefix + "func:Read", state, "read", prefix + "method:State.Exposed", 13},
		{prefix + "func:RecursiveA", prefix + "func:RecursiveB", "call", "", 15},
		{prefix + "func:RecursiveB", prefix + "func:RecursiveA", "call", "", 16},
		{prefix + "func:Caller", prefix + "func:Delegate", "call", "", 20},
		{prefix + "func:Change", state, "write", prefix + "method:State.Update", 25},
	} {
		if !slices.ContainsFunc(upstream.Outgoing(test.from), func(edge graph.Edge) bool {
			if edge.To != test.to || edge.Kind != test.kind || edge.Certainty != graph.Direct {
				return false
			}
			return slices.ContainsFunc(edge.Sites, func(site graph.Site) bool {
				return site.Path == "code.go" && site.Line == test.line && site.Target == test.original
			})
		}) {
			t.Errorf("missing original physical evidence for %+v, got %+v", test, upstream.Outgoing(test.from))
		}
	}
	// The declared parameter type is a real owner dependency. The
	// interface invocation cannot prove a direct concrete call.
	for _, edge := range upstream.Outgoing(prefix + "func:Delegate") {
		if edge.Kind == "call" {
			t.Errorf("interface dispatch was turned into a direct call: %+v", edge)
		}
	}
}
