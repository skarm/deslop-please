package rules_test

import (
	"encoding/json/jsontext"
	"slices"
	"strconv"
	"strings"
	"testing"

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
