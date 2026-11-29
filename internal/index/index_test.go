package index_test

import (
	"context"
	"fmt"
	"go/constant"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/index"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/project"
)

func BenchmarkBuildReferences(b *testing.B) {
	const functionsPerFile = 128
	for _, size := range []struct {
		name      string
		functions int
		tailUses  int
	}{
		{"small", 64, 0},
		{"refs4095", 584, 6},
		{"refs4096", 584, 7},
		{"refs4103", 586, 0},
		{"refs4655", 664, 6},
		{"medium", 1_024, 0},
		{"refs8751", 1_250, 0},
		{"large", 8_192, 0},
	} {
		b.Run(size.name, func(b *testing.B) {
			root := b.TempDir()
			write := func(name, contents string) {
				b.Helper()
				if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
					b.Fatal(err)
				}
			}
			write("go.mod", "module example.test/indexbench\n\ngo 1.27.4\n")
			write("state.go", "package indexbench\ntype State struct{ Total int }\nfunc inc(v int) int { return v+1 }\n")
			for first := 0; first < size.functions; first += functionsPerFile {
				var source strings.Builder
				source.WriteString("package indexbench\n")
				for fn := first; fn < min(first+functionsPerFile, size.functions); fn++ {
					fmt.Fprintf(&source, "func Update%d(s *State,v int) int { s.Total += inc(v); return s.Total }\n", fn)
				}
				digits := strconv.Itoa(first)
				write("update_"+strings.Repeat("0", max(0, 4-len(digits)))+digits+".go", source.String())
			}
			if size.tailUses != 0 {
				write("tail.go", "package indexbench\nfunc tail(v int) {\n"+strings.Repeat("_ = v\n", size.tailUses)+"}\n")
			}
			p, err := project.Load(b.Context(), project.Options{Root: root, Offline: true})
			if err != nil || !p.Complete {
				b.Fatalf("load = %+v, %v", p, err)
			}
			b.ReportAllocs()
			var semantic *index.Index
			for b.Loop() {
				semantic, err = index.Build(b.Context(), p)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(semantic.References)), "refs/op")
		})
	}
}

func TestTaggedEmbeddedFieldObservations(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/tags\n\ngo 1.27.4\n",
		"code.go": "package tags\nimport \"example.test/tags/dep\"\n" +
			"type Plain struct{}\ntype Pointer struct{}\ntype Generic[T any] struct{}\n" +
			"type Tagged struct {\n Plain `json:\"plain\"`\n *Pointer `json:\"pointer\"`\n" +
			" Generic[int] `json:\"generic\"`\n *dep.Foreign[bool] `json:\"foreign\"`\n}\n",
		"dep/type.go": "package dep\ntype Foreign[T any] struct{}\n",
	})
	for name, value := range map[string]string{"Plain": "plain", "Pointer": "pointer", "Generic": "generic", "Foreign": "foreign"} {
		const holder = "example.test/tags#type:Tagged"
		if !slices.ContainsFunc(got.Decisions, func(site index.DecisionSite) bool {
			symbol := got.Symbols[site.Target]
			return site.Kind == "tag" && site.Owner == holder && site.Slot == "json" && site.Digest == index.LiteralDigest(value) &&
				symbol.Kind == "field" && symbol.Owner == holder && symbol.Name == name
		}) {
			t.Errorf("missing json tag on field %s: %+v", name, got.Decisions)
		}
	}
}

func TestEmbeddedFieldIdentityAcrossScopes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, source := range map[string]string{
		"go.mod": "module example.test/identity\n\ngo 1.27.4\n",
		"app.go": `package identity
import "example.test/identity/model"
func Read(m model.Alias, p model.Promoted) {
	_ = m.Direct
	_ = m.Plain
	_ = m.Pointer
	_ = m.Generic
	_ = m.Foreign
	_ = p.Foreign
}
func Call(c model.Contract, v int) int { return c.Apply(v) }
`,
		"model/model.go": `package model
import "example.test/identity/dep"
type Plain struct{}
type Pointer struct{}
type Generic[T any] struct{}
type Holder (struct {
	Plain
	*Pointer
	Nested struct{ *Pointer }
	Generic[int]
	*dep.Foreign[bool]
	Direct int
})
type Alias = Holder
type Promoted struct{ Holder }
type Contract (interface { Apply(int) int })
`,
		"dep/dep.go": "package dep\ntype Foreign[T any] struct{}\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const owner = "example.test/identity/model#type:Holder"
	want := []string{owner + ".Direct", owner + ".Plain", owner + ".Pointer", owner + ".Generic", owner + ".Foreign", owner + ".Foreign"}
	for _, pattern := range []string{".", "./..."} {
		t.Run(pattern, func(t *testing.T) {
			t.Parallel()
			p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Patterns: []string{pattern}})
			if err != nil || !p.Complete {
				t.Fatalf("load: %+v, %v", p, err)
			}
			idx, err := index.Build(t.Context(), p)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ref := range idx.References {
				if ref.Source != "example.test/identity#func:Read" || ref.Kind != index.RefRead {
					continue
				}
				field := idx.Symbols[ref.Target]
				if field.Kind == index.SymbolField {
					got = append(got, field.ID)
					if field.Owner != owner || field.External != (pattern == ".") {
						t.Errorf("field owner or provenance: %+v", field)
					}
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("field targets = %v, want %v", got, want)
			}
			const method = "example.test/identity/model#type:Contract.Apply"
			if !slices.ContainsFunc(idx.References, func(ref index.Reference) bool {
				return ref.Source == "example.test/identity#func:Call" && ref.Target == method && ref.Certainty == analysis.Inferred
			}) {
				t.Errorf("missing dynamic reference to %s", method)
			}
			if symbol := idx.Symbols[method]; symbol.Kind != index.SymbolInterfaceMethod || symbol.External != (pattern == ".") {
				t.Errorf("interface method identity or provenance: %+v", symbol)
			}
			if legacy := "example.test/identity/model#method:Contract.Apply"; idx.CanonicalSymbolID(legacy) != method {
				t.Errorf("legacy interface method ID %s no longer resolves", legacy)
			}
			if pattern == "./..." {
				if nested := idx.Symbols[idx.CanonicalSymbolID(owner+"#field:Pointer:2")]; nested.Kind != index.SymbolField || nested.Location.Line != 9 {
					t.Errorf("nested anonymous field lost its distinct identity: %+v", nested)
				}
				if legacy := owner + "#field:Direct:1"; idx.CanonicalSymbolID(legacy) != owner+".Direct" {
					t.Errorf("legacy parenthesized field ID %s no longer resolves", legacy)
				}
			}
		})
	}
}

func TestFieldIdentityThroughDefinedPointerAndAnonymousStruct(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, source := range map[string]string{
		"go.mod": "module example.test/fields\n\ngo 1.27.4\n",
		"use.go": `package fields
import "example.test/fields/model"
func View(v model.View) int { return v.Value }
func Direct(e model.Embedded) int { return e.Value }
func Left(o model.Outer) int { return o.Left.Value }
func Right(o model.Outer) int { return o.Right.Value }
func Hidden() int { return model.NewVisible().Nested.Value }
func Alias() int { return model.NewAlias().Nested.Value }
func Independent(o model.Independent) int { return o.Nested.Value }
func CrossPackage() int { nested := model.NewWrapped().Nested; return nested.Value }
func Slice(o model.Container) int { return o.Items[0].Value }
`,
		"model/types.go": `package model
import "example.test/fields/origin"
type Embedded struct{ Value int }
type Base struct{ Embedded }
type View *Base
type Outer struct {
	Left struct{ Value int }
	Right struct{ Value int }
}
type visible struct{ Nested struct{ Value int } }
type aDerived visible
func NewVisible() visible { return visible{} }
type hiddenAlias = struct{ Nested struct{ Value int } }
type aAliasDerived hiddenAlias
func NewAlias() hiddenAlias { return hiddenAlias{} }
type Independent = struct{ Nested struct{ Value int } }
type Wrapped origin.Public
func NewWrapped() Wrapped { return Wrapped{} }
type Container struct{ Items []struct{ Value int } }
`,
		"origin/types.go": `package origin
type Public originHidden
type originHidden struct{ Nested struct{ Value int } }
`,
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, pattern := range []string{".", "./..."} {
		t.Run(pattern, func(t *testing.T) {
			t.Parallel()
			p, err := project.Load(t.Context(), project.Options{Root: root, Patterns: []string{pattern}, Offline: true})
			if err != nil || !p.Complete {
				t.Fatalf("load: %+v, %v", p, err)
			}
			idx, err := index.Build(t.Context(), p)
			if err != nil {
				t.Fatal(err)
			}
			const module = "example.test/fields"
			for caller, target := range map[string]string{
				"View":         "/model#type:Embedded.Value",
				"Direct":       "/model#type:Embedded.Value",
				"Left":         "/model#object:Outer.UF0.F0",
				"Right":        "/model#object:Outer.UF1.F0",
				"Hidden":       "/model#object:visible.UF0.F0",
				"Alias":        "/model#object:hiddenAlias.aF0.F0",
				"Independent":  "/model#object:Independent.aF0.F0",
				"CrossPackage": "/origin#object:originHidden.UF0.F0",
				"Slice":        "/model#object:Container.UF0.EF0",
			} {
				if !slices.ContainsFunc(idx.References, func(ref index.Reference) bool {
					return ref.Source == module+"#func:"+caller && ref.Target == module+target && ref.Kind == index.RefRead
				}) {
					t.Errorf("%s does not read %s: %+v", caller, target, idx.References)
				}
			}
			if _, phantom := idx.Symbols[module+"/model#type:Base.Value"]; phantom {
				t.Error("promoted field was declared on Base")
			}
			if pattern == "./..." {
				for previous, canonical := range map[string]string{
					"/model#type:Outer#field:Value:1": "/model#object:Outer.UF0.F0",
					"/model#object:aDerived.UF0.F0":   "/model#object:visible.UF0.F0",
					"/origin#object:Public.UF0.F0":    "/origin#object:originHidden.UF0.F0",
				} {
					if id := idx.CanonicalSymbolID(module + previous); id != module+canonical {
						t.Errorf("legacy nested field %s resolves to %s, want %s", previous, id, canonical)
					}
				}
			}
		})
	}
}

func TestGroupedInitializerDependencies(t *testing.T) {
	t.Parallel()
	idx := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/initvars\n\ngo 1.27.4\n",
		"code.go": `package initvars
var A, B = Pair()
var C, D = Left(), Right()
func Pair() (int, int) { return 1, 2 }
func Left() int { return 3 }
func Right() int { return 4 }
`,
	})
	const module = "example.test/initvars"
	for name, call := range map[string]string{"A": "Pair", "B": "Pair", "C": "Left", "D": "Right"} {
		var targets []string
		for _, ref := range idx.References {
			if ref.Source == module+"#var:"+name && ref.Kind == index.RefCall {
				targets = append(targets, ref.Target)
			}
		}
		if !slices.Equal(targets, []string{module + "#func:" + call}) {
			t.Errorf("%s calls %v, want %s", name, targets, call)
		}
	}
}

func TestGroupedInitializerDecisionOwners(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/decisionowners\n\ngo 1.27.4\n",
		"code.go": `package decisionowners
type State struct{ Level int }
var Current State
func Decide(value int) int { return value }
func Pair(value int) (int, int) { return value, value }
var A, B = Decide(1), Decide(2)
var C, D = Pair(3)
var E, F = Current.Level > 4, Current.Level > 5
`,
	})
	const pkg = "example.test/decisionowners#"
	want := []struct {
		owner, kind, target string
		value               int64
	}{
		{"var:A", index.DecisionLiteralSlot, "func:Decide", 1},
		{"var:B", index.DecisionLiteralSlot, "func:Decide", 2},
		{"file:code.go", index.DecisionLiteralSlot, "func:Pair", 3},
		{"var:E", index.DecisionPredicate, "type:State.Level", 4},
		{"var:F", index.DecisionPredicate, "type:State.Level", 5},
	}
	if len(got.Decisions) != len(want) {
		t.Fatalf("decision observations = %+v, want one observation per expression", got.Decisions)
	}
	for _, site := range want {
		if !slices.ContainsFunc(got.Decisions, func(got index.DecisionSite) bool {
			return got.Kind == site.kind && got.Owner == pkg+site.owner && got.Target == pkg+site.target &&
				got.Digest == index.ConstantDigest(constant.MakeInt64(site.value))
		}) {
			t.Errorf("missing %s observation for %s: %+v", site.kind, site.owner, got.Decisions)
		}
	}
}

func TestBlankMethodsKeepSeparateCallers(t *testing.T) {
	t.Parallel()
	idx := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/blank\n\ngo 1.27.4\n",
		"code.go": `package blank
type T struct{}
func (T) _() { First() }
func (T) _() { Second() }
func First() {}
func Second() {}
`,
	})
	blanks := 0
	for id, fn := range idx.Functions {
		sym := idx.Symbols[id]
		if sym.Kind != index.SymbolMethod || sym.Name != "_" {
			continue
		}
		blanks++
		if len(fn.Calls) != 1 || fn.Calls[0].Location.Line != sym.Location.Line {
			t.Errorf("method at %v contains another declaration's calls: %+v", sym.Location, fn.Calls)
		}
	}
	if blanks != 2 {
		t.Errorf("indexed %d blank methods, want 2", blanks)
	}
}

func TestFieldWritesThroughArraySlicesKeepStorageOwnership(t *testing.T) {
	t.Parallel()
	idx := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/arraywrites\n\ngo 1.27.4\n",
		"code.go": `package arraywrites
type Box struct{ Values [2]int }
func Local(b Box) {
	b.Values[:][:][0] = 1
	clear(b.Values[:])
	copy(b.Values[:], []int{2})
}
func Shared(b *Box) {
	b.Values[:][:][0] = 1
	clear(b.Values[:])
	copy(b.Values[:], []int{2})
}
`,
	})
	const module = "example.test/arraywrites"
	for _, caller := range []string{"Local", "Shared"} {
		count := 0
		for _, ref := range idx.References {
			if ref.Source != module+"#func:"+caller || ref.Target != module+"#type:Box.Values" || ref.Kind != index.RefWrite {
				continue
			}
			count++
			if ref.Shared != (caller == "Shared") {
				t.Errorf("%s: unexpected storage ownership for %+v", caller, ref)
			}
		}
		if count != 3 {
			t.Errorf("%s: got %d field writes, want 3", caller, count)
		}
	}
}

func TestBooleanPredicateObservations(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/predicate\n\ngo 1.27.4\n",
		"code.go": `package predicate
type State struct{ Enabled bool }
const EnabledByDefault = true
func BuiltinTrue(s State) bool { return s.Enabled == true }
func BuiltinFalse(s State) bool { return false != s.Enabled }
func NamedConstant(s State) bool { return s.Enabled == EnabledByDefault }
func ShadowedFalse(s State) bool { const false = true; return s.Enabled != false }
`,
	})
	const pkg = "example.test/predicate#"
	for _, tc := range []struct{ owner, operation, digest string }{
		{"BuiltinTrue", "==", index.ConstantDigest(constant.MakeBool(true))},
		{"BuiltinFalse", "!=", index.ConstantDigest(constant.MakeBool(false))},
		{"NamedConstant", "==", pkg + "const:EnabledByDefault"},
		{"ShadowedFalse", "!=", pkg + "func:ShadowedFalse#local:false:1"},
	} {
		if !slices.ContainsFunc(got.Decisions, func(site index.DecisionSite) bool {
			return site.Kind == "predicate" && site.Owner == pkg+"func:"+tc.owner && site.Target == pkg+"type:State.Enabled" &&
				site.Slot == tc.operation && site.Digest == tc.digest
		}) {
			t.Errorf("missing predicate for %s: %+v", tc.owner, got.Decisions)
		}
	}
}

func TestParenthesizedWorkflowCalls(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/workflow\n\ngo 1.27.4\n",
		"code.go": `package workflow
func Open() int { return 0 }
func Close() int { return 0 }
func Plain() { _ = Open(); _ = Close() }
func Parenthesized() { _ = (Open()); _ = ((Close())) }
`,
	})
	const pkg = "example.test/workflow#func:"
	for _, fn := range []string{"Plain", "Parenthesized"} {
		if !slices.ContainsFunc(got.Blocks, func(block index.Block) bool {
			return block.Owner == pkg+fn && len(block.Workflows) == 1 && len(block.Workflows[0]) == 2 &&
				block.Workflows[0][0].Target == pkg+"Open" && block.Workflows[0][1].Target == pkg+"Close"
		}) {
			t.Errorf("missing ordered workflow for %s", fn)
		}
	}
}

func TestConstantCallArgumentsPreserveGoType(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/arguments\n\ngo 1.27.4\n",
		"code.go": `package arguments
type Letter = rune
type Code rune
func Accept(any) {}
func Rune() { Accept('A') }
func Int() { Accept(65) }
func AliasedRune() { Accept(Letter(65)) }
func NamedRune() { Accept(Code(65)) }
`,
	})
	digests := make(map[string]string)
	for _, name := range []string{"Rune", "Int", "AliasedRune", "NamedRune"} {
		calls := got.Functions["example.test/arguments#func:"+name].Calls
		if len(calls) != 1 || len(calls[0].ArgumentDigests) != 1 || calls[0].ArgumentDigests[0] == "" {
			t.Fatalf("%s has no single constant argument: %+v", name, calls)
		}
		digests[name] = calls[0].ArgumentDigests[0]
	}
	if digests["Rune"] == digests["Int"] || digests["Rune"] == digests["NamedRune"] {
		t.Error("constants with different Go types matched in an interface argument")
	}
	if digests["Rune"] != digests["AliasedRune"] {
		t.Error("a type alias changed the identity of an interface argument")
	}
}

func TestPointerCompositeLiteralsReferenceDeclaredFields(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/pointerliterals\n\ngo 1.27.4\n",
		"code.go": `package pointerliterals
type Item struct{ Value int }
func Explicit() []*Item { return []*Item{&Item{Value: 1}} }
func Keyed() []*Item { return []*Item{{Value: 1}} }
func Positional() map[int]*Item { return map[int]*Item{1: {2}} }
`,
	})
	const pkg = "example.test/pointerliterals#"
	for _, name := range []string{"Explicit", "Keyed", "Positional"} {
		if !slices.ContainsFunc(got.References, func(ref index.Reference) bool {
			return ref.Source == pkg+"func:"+name && ref.Target == pkg+"type:Item.Value" && ref.Kind == "composite-init"
		}) {
			t.Errorf("missing initialization of Item.Value in %s", name)
		}
	}
}

func TestGenericAccessorsPreserveSharedStorage(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/genericaccessors\n\ngo 1.27.4\n",
		"code.go": `package genericaccessors
type Shared[S ~[]int] struct { v S }
func (s Shared[S]) Values() S { return s.v }
type Pointer[P ~*int] struct { v P }
func (p Pointer[P]) Value() P { return p.v }
type Either[T ~[]int | ~[2]int] struct { v T }
func (e Either[T]) Values() T { return e.v }
`,
	})
	const pkg = "example.test/genericaccessors#"
	for method, operation := range map[string]string{
		"Shared.Values": index.AccessorReturnMutable,
		"Pointer.Value": index.AccessorReturnMutable,
		"Either.Values": index.AccessorReturnCopy,
	} {
		accessors := got.Functions[pkg+"method:"+method].Accessors
		if len(accessors) != 1 || accessors[0].Operation != operation {
			t.Errorf("%s accessors = %+v, want a single %s accessor", method, accessors, operation)
		}
	}
}

func TestGroupedConstantsKeepDependenciesOfImplicitInitializers(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/implicitconst\n\ngo 1.27.4\n",
		"code.go": `package implicitconst
type Scalar int
const Left, Right, Fresh = 1, 2, 3
const (
	_, First Scalar = Left + iota, Right
	Second, Third
	Fourth Scalar = Fresh
	Fifth
)
`,
	})
	const pkg = "example.test/implicitconst#"
	for name, dependency := range map[string]string{"First": "Right", "Second": "Left", "Third": "Right", "Fourth": "Fresh", "Fifth": "Fresh"} {
		var reads, types []string
		for _, ref := range got.References {
			if ref.Source != pkg+"const:"+name {
				continue
			}
			switch ref.Kind {
			case index.RefRead:
				reads = append(reads, ref.Target)
			case index.RefTypeUse:
				types = append(types, ref.Target)
			}
		}
		if !slices.Equal(reads, []string{pkg + "const:" + dependency}) || !slices.Equal(types, []string{pkg + "type:Scalar"}) {
			t.Errorf("%s dependencies = %v, %v; want %s and Scalar", name, reads, types, dependency)
		}
	}
}

func TestFieldWritesThroughImplicitPointerSelections(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/pointerselection\n\ngo 1.27.4\n",
		"code.go": `package pointerselection
type Element struct { Value int }
type Ptr *Element
type Embedding struct { *Element }
type State struct { P Ptr; E Embedding; Copy Element }
func Change(s State) { s.P.Value++; s.E.Value++; s.Copy.Value++ }
`,
	})
	const pkg = "example.test/pointerselection#"
	for name, shared := range map[string]bool{"P": true, "E": true, "Copy": false} {
		at := slices.IndexFunc(got.References, func(ref index.Reference) bool {
			return ref.Source == pkg+"func:Change" && ref.Target == pkg+"type:State."+name && ref.Kind == index.RefReadWrite
		})
		if at < 0 || got.References[at].Shared != shared {
			t.Errorf("missing write to %s with shared=%t", name, shared)
		}
	}
}

func TestCallResultLeftHandOperandsUsePreAssignmentBinding(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/simultaneous\n\ngo 1.27.4\n",
		"code.go": `package simultaneous
type State struct { values []int }
func (s State) Values() []int { return s.values }
func First(s State) {
	x := s.Values()
	x, x[0] = []int{0}, 1
	x[0] = 2
}
func Last(s State) {
	x := s.Values()
	x[0], x = 1, []int{0}
	x[0] = 2
}
func Replaced(s State) {
	x := s.Values()
	x = []int{0}
	x[0] = 1
}
`,
	})
	const pkg = "example.test/simultaneous#"
	for name, line := range map[string]int{"First": 6, "Last": 11, "Replaced": 0} {
		at := slices.IndexFunc(got.References, func(ref index.Reference) bool {
			return ref.Source == pkg+"func:"+name && ref.Target == pkg+"method:State.Values" && ref.Kind == index.RefCall
		})
		if at < 0 {
			t.Fatalf("missing Values call from %s", name)
		}
		uses := got.References[at].ResultUses
		if line == 0 && len(uses) != 0 || line != 0 && (len(uses) != 1 || uses[0].Location.Line != line || uses[0].Kind != index.RefWrite) {
			t.Errorf("%s result uses = %+v; want only mutation on line %d (0 means no mutation)", name, uses, line)
		}
	}
}

func TestCallResultMutationsAfterVarDeclaration(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/vardecl\n\ngo 1.27.4\n",
		"code.go": `package vardecl
type State struct { values []int; count *int }
func (s State) Values() ([]int, *int) { return s.values, s.count }
func Change(s State) {
	var (
		values, count = s.Values()
		index = 0
	)
	values[index] = 1
	*count++
}
func AfterOpaqueInitializer(s State, opaque func() int) {
	var values, _ = s.Values()
	var index = opaque()
	values[index] = 1
}
`,
	})
	const pkg = "example.test/vardecl#"
	for _, name := range []string{"Change", "AfterOpaqueInitializer"} {
		at := slices.IndexFunc(got.References, func(ref index.Reference) bool {
			return ref.Source == pkg+"func:"+name && ref.Target == pkg+"method:State.Values" && ref.Kind == index.RefCall
		})
		if at < 0 {
			t.Fatalf("missing Values call from %s", name)
		}
		uses := got.References[at].ResultUses
		if name == "AfterOpaqueInitializer" {
			if len(uses) != 0 {
				t.Errorf("result mutations after opaque initializer = %+v", uses)
			}
			continue
		}
		if len(uses) != 2 || uses[0].Slot != 0 || uses[0].Kind != index.RefWrite || uses[0].Location.Line != 9 ||
			uses[1].Slot != 1 || uses[1].Kind != index.RefReadWrite || uses[1].Location.Line != 10 {
			t.Errorf("result mutations = %+v, want the slice write on line 9 and pointer increment on line 10", uses)
		}
	}
}

func TestExternalTestPackageDoesNotMergeWithSamePathPackage(t *testing.T) {
	t.Parallel()
	const module = "example.test/symvariants"
	const production = module + "/a_test"
	const externalTest = production + " [" + module + "/a.test]"
	root := writeObservationFixture(t, map[string]string{
		"go.mod": "module " + module + "\n\ngo 1.27.4\n",
		"a/a.go": "package a\n",
		"a/external_test.go": `package a_test
type State struct { Data struct { Value int } }
type Derived State
func Run() { FromExternalTest() }
func FromExternalTest() {}
func Read(s Derived) int { return s.Data.Value }
`,
		"a_test/production.go": `package a_test
type Carrier struct { Data struct { Value int } }
type State = Carrier
type Derived State
func Run() { ProductionOnly() }
func ProductionOnly() {}
func Read(s Derived) int { return s.Data.Value }
`,
	})
	check := func(got *index.Index, namespace, callee, fieldOwner string, test bool) {
		t.Helper()
		run := namespace + "#func:Run"
		if symbol := got.Symbols[run]; symbol.Kind != index.SymbolFunc || symbol.Package != namespace || symbol.Test != test {
			t.Errorf("independent %s symbol = %+v", run, symbol)
		}
		calls := got.Functions[run].Calls
		if len(calls) != 1 || calls[0].Target != namespace+"#func:"+callee {
			t.Errorf("calls from %s = %+v, want %s", run, calls, callee)
		}
		if !slices.ContainsFunc(got.References, func(ref index.Reference) bool {
			return ref.Source == namespace+"#func:Read" && ref.Target == namespace+"#object:"+fieldOwner+".UF0.F0" && ref.Test == test
		}) {
			t.Errorf("nested field reference missing for %s", namespace)
		}
	}
	full := loadObservationFixture(t, project.Options{Root: root, Offline: true, Tests: true})
	check(full, production, "ProductionOnly", "Carrier", false)
	check(full, externalTest, "FromExternalTest", "State", true)
	if id := full.CanonicalSymbolID(production + "#func:Run"); id != production+"#func:Run" {
		t.Errorf("legacy spelling shadowed the production symbol: %s", id)
	}
	narrow := loadObservationFixture(t, project.Options{Root: root, Offline: true, Tests: true, Patterns: []string{"./a"}})
	check(narrow, externalTest, "FromExternalTest", "State", true)
	if id := narrow.CanonicalSymbolID(production + "#func:Run"); id != externalTest+"#func:Run" {
		t.Errorf("legacy spelling did not resolve in the test-only scope: %s", id)
	}
}

func buildObservationFixture(t *testing.T, files map[string]string) *index.Index {
	t.Helper()
	return loadObservationFixture(t, project.Options{Root: writeObservationFixture(t, files), Offline: true})
}

func writeObservationFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, source := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func loadObservationFixture(t *testing.T, options project.Options) *index.Index {
	t.Helper()
	p, err := project.Load(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}

	if !p.Complete {
		t.Fatalf("incomplete project: %+v", p.Issues)
	}
	got, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestSemanticReferences(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, source := range map[string]string{
		"go.mod": "module example.test/sem\n\ngo 1.27.4\n",
		"code.go": `package sem
type Base[T any] struct { X T; List []T }
type Outer struct { *Base[int] }
type Contract interface { Apply(int) int }
func (x *Base[T]) Set(v T) { x.X = v }
func (x *Base[T]) Get() T { return x.X }
func Direct(x int) int { return x }
func Wrap(x int) int { return Direct(x) }
func Indirect(c Contract) int { return c.Apply(5) }
func Edit(v Outer) { v.X++; v.List[0] = 3; _ = &v.X }
func Literal() Base[int] { return Base[int]{X:1} }
func Pos(v Outer) {
//line made-up.go:99
	_ = "é"; _ = v.X
}
type Item struct{}
type Parameterized struct{ Base[Item] }
type Parenthesized (interface { Apply(int) int })
func Parens(c Parenthesized) int { return c.Apply(5) }
`,
		"code_test.go": `package sem
func testOnly(v Outer) { _ = v.X }
func testIndirect(c Contract) int { return c.Apply(5) }
func testParens(c Parenthesized) int { return c.Apply(5) }
`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true, Tests: true})
	if err != nil || !p.Complete {
		t.Fatalf("load: %+v %v", p, err)
	}
	got, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "example.test/sem#"
	field := prefix + "type:Base.X"
	if symbol := got.Symbols[field]; symbol.Kind != "field" || symbol.Owner != prefix+"type:Base" {
		t.Fatalf("declaring field = %+v", symbol)
	}
	for _, test := range []struct {
		source, target, kind string
		certainty            analysis.Certainty
		test                 bool
	}{
		{"method:Base.Set", field, "write", analysis.Direct, false},
		{"method:Base.Get", field, "read", analysis.Direct, false},
		{"func:Edit", field, "read-write", analysis.Direct, false},
		{"func:Edit", field, "address", analysis.Direct, false},
		{"func:Edit", prefix + "type:Base.List", "write", analysis.Direct, false},
		{"func:Literal", field, "composite-init", analysis.Direct, false},
		{"func:Indirect", prefix + "type:Contract.Apply", "call", analysis.Inferred, false},
		{"func:testIndirect", prefix + "type:Contract.Apply", "call", analysis.Inferred, true},
		{"func:Parens", prefix + "type:Parenthesized.Apply", "call", analysis.Inferred, false},
		{"func:testParens", prefix + "type:Parenthesized.Apply", "call", analysis.Inferred, true},
		{"func:testOnly", field, "read", analysis.Direct, true},
		{"type:Parameterized", prefix + "type:Base", "embed", analysis.Direct, false},
		{"type:Parameterized", prefix + "type:Item", "type-use", analysis.Direct, false},
	} {
		if !slices.ContainsFunc(got.References, func(r index.Reference) bool {
			return r.Source == prefix+test.source && r.Target == test.target && r.Kind == test.kind && r.Certainty == test.certainty && r.Test == test.test
		}) {
			t.Errorf("missing %+v", test)
		}
	}
	for legacy, canonical := range map[string]string{
		prefix + "method:Contract.Apply":                       prefix + "type:Contract.Apply",
		prefix + "type:Parenthesized#interface-method:Apply:1": prefix + "type:Parenthesized.Apply",
	} {
		if got.CanonicalSymbolID(legacy) != canonical {
			t.Errorf("legacy interface method ID %s no longer resolves to %s", legacy, canonical)
		}
	}
	if slices.ContainsFunc(got.References, func(r index.Reference) bool {
		return r.Source == prefix+"type:Parameterized" && r.Target == prefix+"type:Item" && r.Kind == "embed"
	}) {
		t.Error("a generic type argument was classified as an embedded field")
	}
	if function := got.Functions[prefix+"func:Wrap"]; function.ForwardTo != prefix+"func:Direct" || len(function.ParameterIDs) != 1 {
		t.Errorf("wrapper facts %+v", function)
	}
	gotPos := slices.IndexFunc(got.References, func(r index.Reference) bool { return r.Source == prefix+"func:Pos" && r.Target == field })
	if gotPos < 0 || got.References[gotPos].Location != (analysis.Location{Path: "code.go", Line: 14, Column: 17}) {
		var pos analysis.Location
		if gotPos >= 0 {
			pos = got.References[gotPos].Location
		}
		t.Errorf("physical Unicode location = %+v", pos)
	}
	graphs, err := index.BuildGraphs(context.Background(), p, got)
	if err != nil {
		t.Fatal(err)
	}
	if len(graphs.Owners.Outgoing(prefix+"func:Wrap")) != 1 || len(graphs.Symbols.Outgoing(prefix+"func:testOnly")) == 0 {
		t.Errorf("missing independent graph relations")
	}
	if _, exists := graphs.Owners.Node(prefix + "func:testOnly"); exists {
		t.Error("test declarations entered the production owner graph")
	}
	ruleGraphs, err := index.BuildRuleGraphs(t.Context(), p, got)
	if err != nil {
		t.Fatal(err)
	}
	if ruleGraphs.Symbols != nil || !reflect.DeepEqual(ruleGraphs.Packages, graphs.Packages) || !reflect.DeepEqual(ruleGraphs.Owners, graphs.Owners) {
		t.Error("the rule graphs must match the full snapshot's package and owner graphs")
	}
	got.References = append(got.References, index.Reference{
		Source: prefix + "func:Wrap", Target: "missing", Kind: index.RefCall, Certainty: analysis.Direct,
	})
	if _, err := index.BuildRuleGraphs(t.Context(), p, got); err == nil {
		t.Fatal("accepted an invalid symbol relationship")
	}
}

func TestRangeAssignmentReferences(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/rangeassign\n\ngo 1.27.4\n",
		"code.go": `package rangeassign
type State struct { Index, Value int; Input []int }
func Store(s *State) {
	for s.Index, s.Value = range s.Input {}
}
func Copy(s State) {
	for s.Index = range s.Input {}
}
`,
	})
	const prefix = "example.test/rangeassign#"
	for _, want := range []struct {
		function, field, kind string
		shared                bool
	}{
		{"Store", "Index", index.RefWrite, true},
		{"Store", "Value", index.RefWrite, true},
		{"Store", "Input", index.RefRead, false},
		{"Copy", "Index", index.RefWrite, false},
		{"Copy", "Input", index.RefRead, false},
	} {
		at := slices.IndexFunc(got.References, func(ref index.Reference) bool {
			return ref.Source == prefix+"func:"+want.function && ref.Target == prefix+"type:State."+want.field
		})
		if at < 0 {
			t.Errorf("%s: missing reference to %s", want.function, want.field)
		} else if ref := got.References[at]; ref.Kind != want.kind || ref.Shared != want.shared {
			t.Errorf("%s reference to %s = %+v, want kind %s, shared %t", want.function, want.field, ref, want.kind, want.shared)
		}
	}
}

func TestPromotedInterfaceMethodCallCertainty(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/promoted\n\ngo 1.27.4\n",
		"code.go": `package promoted
type Contract interface { Apply(int) int }
type Embedded struct { Contract }
type Promoted struct { *Embedded }
type Concrete struct{}
func (Concrete) Apply(v int) int { return v }
type Static struct{ Concrete }
func Dynamic(p Promoted, v int) int { return p.Apply(v) }
func DynamicExpr(p Promoted, v int) int { return Promoted.Apply(p, v) }
func Direct(p Static, v int) int { return p.Apply(v) }
func Shadow() { type Concrete interface { Apply(int) int } }
`,
	})
	const prefix = "example.test/promoted#"
	for _, want := range []struct {
		function, method, receiver string
		certainty                  analysis.Certainty
	}{
		{"Dynamic", "type:Contract.Apply", prefix + "type:Contract", analysis.Inferred},
		{"DynamicExpr", "type:Contract.Apply", prefix + "type:Contract", analysis.Inferred},
		{"Direct", "method:Concrete.Apply", "", analysis.Direct},
	} {
		id, target := prefix+"func:"+want.function, prefix+want.method
		at := slices.IndexFunc(got.References, func(ref index.Reference) bool {
			return ref.Source == id && ref.Target == target && ref.Kind == index.RefCall
		})
		if at < 0 {
			t.Errorf("%s: missing call reference to %s", id, target)
		} else if ref := got.References[at]; ref.Certainty != want.certainty || ref.InterfaceReceiver != want.receiver {
			t.Errorf("%s: call reference = %+v, want certainty %s and interface receiver %q", id, ref, want.certainty, want.receiver)
		}
		fn := got.Functions[id]
		if len(fn.Calls) != 1 || fn.Calls[0].Target != target || fn.Calls[0].Certainty != want.certainty ||
			fn.ForwardTo != target || fn.ForwardCertainty != want.certainty {
			t.Errorf("%s: call and forwarding observations = %+v, want target %s and certainty %s", id, fn, target, want.certainty)
		}
	}
	if id := prefix + "method:Concrete.Apply"; got.CanonicalSymbolID(id) != id {
		t.Errorf("local interface shadowed concrete method ID %s", id)
	}
}

func TestPartialPackageGraphOmitsInvalidImportPath(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, contents := range map[string]string{
		"go.mod": "module example.test/partialimports\n\ngo 1.27.4\n",
		"code.go": `package partialimports
import (
	_ "example.test/missing"
	_ "not a package path"
)
`,
		"valid.go": "package partialimports\nfunc Available() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true})
	if err != nil || p.Complete {
		t.Fatalf("load = %+v, %v, want incomplete project", p, err)
	}
	for _, issue := range p.Issues {
		if strings.Contains(issue.Package, "not a package path") || strings.Contains(issue.Message, "not a package path") {
			t.Fatalf("invalid import literal leaked into load issue %+v", issue)
		}
	}
	idx, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	graphs, err := index.BuildGraphs(t.Context(), p, idx)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := graphs.Packages.Node("not a package path"); exists {
		t.Error("invalid import literal became a package graph node")
	}
	if _, exists := graphs.Packages.Node("example.test/missing"); !exists {
		t.Error("missing dependency with a valid import path disappeared from the partial graph")
	}
}

func TestIndexTraversalStopsAfterObservingCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	proceed := index.TraversalStepForTest(ctx)
	for range 4_096 {
		if !proceed() {
			if proceed() {
				t.Fatal("traversal resumed when visiting a sibling of a cancelled subtree")
			}
			return
		}
	}
	t.Fatal("traversal failed to observe cancellation")
}

func TestInlineAliasMemberIDsIgnoreParentheses(t *testing.T) {
	t.Parallel()
	got := buildObservationFixture(t, map[string]string{
		"go.mod": "module example.test/memberalias\n\ngo 1.27.4\n",
		"code.go": `package memberalias
type Element struct{}
type Pointer struct{}
type Generic[T any] struct{}
type PlainStruct = struct { Value int; Element; *Pointer; Generic[int] }
type WrappedStruct = (struct { Value int; Element; *Pointer; Generic[int] })
type PlainInterface = interface { Apply() }
type WrappedInterface = (interface { Apply() })
`,
	})
	const prefix = "example.test/memberalias#type:"
	for _, want := range []struct {
		owner, member, kind, legacySuffix string
	}{
		{"PlainStruct", "Value", index.SymbolField, ""},
		{"WrappedStruct", "Value", index.SymbolField, "#field:Value:1"},
		{"PlainInterface", "Apply", index.SymbolInterfaceMethod, ""},
		{"WrappedInterface", "Apply", index.SymbolInterfaceMethod, "#interface-method:Apply:1"},
	} {
		owner := prefix + want.owner
		id := owner + "." + want.member
		if symbol := got.Symbols[id]; symbol.Kind != want.kind || symbol.Owner != owner {
			t.Errorf("symbol %s = %+v, want %s owned by %s", id, symbol, want.kind, owner)
		}
		if want.legacySuffix != "" && got.CanonicalSymbolID(owner+want.legacySuffix) != id {
			t.Errorf("legacy ID %s does not resolve to %s", owner+want.legacySuffix, id)
		}
	}
	for _, name := range []string{"PlainStruct", "WrappedStruct"} {
		owner := prefix + name
		for _, name := range []string{"Element", "Pointer", "Generic"} {
			id := owner + "." + name
			if symbol := got.Symbols[id]; symbol.Kind != index.SymbolField || symbol.Owner != owner || got.CanonicalSymbolID(id) != id {
				t.Errorf("alias embedding changed identity %s: %+v", id, symbol)
			}
			if name != "Element" && got.CanonicalSymbolID(owner+"#field:"+name+":1") != id {
				t.Errorf("legacy embedded field ID no longer resolves to %s", id)
			}
		}
	}
}

func TestImmediateClosureCallsHaveDirectTargets(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, source := range map[string]string{
		"go.mod": "module example.test/closures\n\ngo 1.27.4\n",
		"code.go": `package closures
func Leaf() {}
func Run() {
	(func() { Leaf() })()
	stored := func() { Leaf() }
	stored()
}
func Wrapper(n int) int { return func(x int) int { return x + 1 }(n) }
`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(t.Context(), project.Options{Root: root, Offline: true})
	if err != nil || !p.Complete {
		t.Fatalf("load: %+v, %v", p, err)
	}
	semantic, err := index.Build(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	graphs, err := index.BuildGraphs(t.Context(), p, semantic)
	if err != nil {
		t.Fatal(err)
	}
	const run = "example.test/closures#func:Run"
	const closure = run + "#closure:1"
	const leaf = "example.test/closures#func:Leaf"
	view, err := semantic.FunctionCallView(t.Context(), graphs.Symbols, run, 2, index.CallViewLimits{})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(view.Nodes))
	for _, node := range view.Nodes {
		ids = append(ids, node.ID)
	}
	if !slices.Equal(ids, []string{run, closure, leaf}) || len(view.Edges) != 2 ||
		view.Edges[0].From != run || view.Edges[0].To != closure || len(view.Edges[0].Sites) != 1 ||
		view.Edges[0].Sites[0].Line != 4 {
		t.Fatalf("rooted closure view = %+v", view)
	}
	if calls := semantic.Functions[run].Calls; len(calls) != 2 || calls[0].Target != closure ||
		calls[0].Certainty != analysis.Direct || calls[1].Target != "" || calls[1].Certainty != analysis.Unknown {
		t.Errorf("call observations = %+v", calls)
	}
	if fn := semantic.Functions["example.test/closures#func:Wrapper"]; fn.ForwardTo != "" {
		t.Errorf("function literal with its own work classified as a forwarding target: %+v", fn)
	}
}
