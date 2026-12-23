package rules_test

import (
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/rules"
)

func TestBranchRepetitionReservesBudgetForComparableBranches(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func F(flag bool, x int) {
	if flag {
		x++; x++; x++; x++; x++; x++; x++
	} else {
		x++; x++; x++; x++; x++
	}
	if flag {
		x++; x++; x++; x++; x++; x++
	} else {
		x++; x++; x++; x++; x++; x++
	}
}
`
	got := repetitionReport(t, "branch-repetition", source, `{"minStatements":6,"maxWindowsPerOwner":2}`)
	if got.Status != analysis.Complete || len(got.Findings) != 1 || got.Findings[0].Metrics["occurrences"] != 2 {
		t.Fatalf("status=%s rules=%+v findings=%+v, want only the second conditional", got.Status, got.Rules, got.Findings)
	}
}

func TestBranchRepetitionOnlyIndexesLengthsSharedByAlternatives(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func F(mode, x int) {
	switch mode {
	case 0:
		x++; x++; x++; x++; x++; x++; x++
	case 1:
		return
	default:
		x++; x++; x++; x++; x++; x++
	}
}
`
	// Two six-statement windows in case 0 and one in default can match.
	got := repetitionReport(t, "branch-repetition", source, `{"minStatements":6,"maxWindowsPerOwner":3}`)
	if got.Status != analysis.Complete || len(got.Findings) != 1 || got.Findings[0].Metrics["statements"] != 6 {
		t.Fatalf("status=%s rules=%+v findings=%+v", got.Status, got.Rules, got.Findings)
	}
}

func TestBranchRepetitionResolvesImplicitTypeSwitchVariables(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func Observe(any) {}
func Match(x any) {
	switch v := x.(type) {
	case int, int64:
		Observe(v); Observe(v); Observe(v); Observe(v); Observe(v)
	case bool, string:
		Observe(v); Observe(v); Observe(v); Observe(v); Observe(v)
	}
}
func DifferentTypes(x any) {
	switch v := x.(type) {
	case int:
		Observe(v); Observe(v); Observe(v); Observe(v); Observe(v)
	case string:
		Observe(v); Observe(v); Observe(v); Observe(v); Observe(v)
	}
}
func Nested(x any, flag bool) {
	switch v := x.(type) {
	case int:
		if flag {
			Observe(v); Observe(v); Observe(v); Observe(v); Observe(v)
		} else {
			Observe(v); Observe(v); Observe(v); Observe(v); Observe(v)
		}
	}
}
`
	got := repetitionReport(t, "branch-repetition", source, "")
	if got.Status != analysis.Complete || len(got.Findings) != 2 {
		t.Fatalf("status=%s findings=%+v, want findings for Match and Nested", got.Status, got.Findings)
	}
	for i, owner := range []string{"Match", "Nested"} {
		evidence := got.Findings[i].Evidence
		if len(evidence) != 2 || !strings.HasSuffix(evidence[0].Subject, "#func:"+owner) ||
			!strings.HasSuffix(evidence[1].Subject, "#func:"+owner) {
			t.Errorf("evidence=%+v, want both branches of %s", evidence, owner)
		}
	}
}

func TestBranchRepetitionOnlyComparesSiblingAlternatives(t *testing.T) {
	t.Parallel()
	const source = `package fixture

func IfChain(a, b bool, x int) int {
	if a {
		y := x + 1; y *= 2; y -= x; y ^= 15; return y
	} else if b {
		z := x + 1; z *= 2; z -= x; z ^= 15; return z
	} else {
		w := x + 1; w *= 2; w -= x; w ^= 15; return w
	}
}

func Switch(mode, x int) int {
	switch mode {
	case 1:
		y := x + 7; y *= 3; y -= x; y ^= 18; return y
	case 2:
		z := x + 7; z *= 3; z -= x; z ^= 18; return z
	default:
		return 0
	}
}

func TypeSwitch(mode any, x int) int {
	switch mode.(type) {
	case int:
		y := x + 7; y *= 3; y -= x; y ^= 25; return y
	case string:
		z := x + 7; z *= 3; z -= x; z ^= 25; return z
	default:
		return 0
	}
}

func Separate(a, b bool, x int) int {
	if a {
		y := x + 1; y *= 2; y -= x; y ^= 30; return y
	}
	if b {
		z := x + 1; z *= 2; z -= x; z ^= 30; return z
	}
	return 0
}
`
	got := repetitionReport(t, "branch-repetition", source, "")
	if got.Status != analysis.Complete || len(got.Findings) != 3 {
		t.Fatalf("status=%s findings=%+v", got.Status, got.Findings)
	}

	for n, want := range []struct {
		owner string
		lines []int
	}{{"IfChain", []int{5, 7, 9}}, {"Switch", []int{16, 18}}, {"TypeSwitch", []int{27, 29}}} {
		for at, evidence := range got.Findings[n].Evidence {
			if at >= len(want.lines) || !strings.HasSuffix(evidence.Subject, "#func:"+want.owner) ||
				evidence.Location == nil || evidence.Location.Line != want.lines[at] || evidence.Location.EndLine != want.lines[at] ||
				evidence.Order != 1 || evidence.Kind != "branch-sequence" {
				t.Fatalf("evidence for %s = %+v", want.owner, got.Findings[n].Evidence)
			}
		}
		if got.Findings[n].Metrics["branchGroups"] != 1 || len(got.Findings[n].Evidence) != len(want.lines) ||
			len(got.Findings[n].Related) != len(want.lines)-1 {
			t.Errorf("branch finding for %s = %+v", want.owner, got.Findings[n])
		}
	}

	// Case bodies have their own index and do not enter the cross-function scan.
	exact, err := rules.Repetition(t.Context(), advancedIndex(t, source+
		"func Outside(x int) int { a := x + 7; a *= 3; a -= x; a ^= 18; return a }"), nil)
	if err != nil || len(exact) != 0 {
		t.Fatalf("branch-only statements appeared in repetition: %+v, %v", exact, err)
	}
}

func TestBranchRepetitionAggregatesIdenticalClonesAndShowsBothBranches(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func F(a, b bool, x int) {
	if a {
		y := x + 1; y *= 2; y -= x; y ^= 15; _ = y
		z := x + 1; z *= 2; z -= x; z ^= 15; _ = z
	} else {
		w := x + 1; w *= 2; w -= x; w ^= 15; _ = w
	}
	if b {
		y := x + 1; y *= 2; y -= x; y ^= 15; _ = y
	} else {
		z := x + 1; z *= 2; z -= x; z ^= 15; _ = z
	}
}
`
	got := repetitionReport(t, "branch-repetition", source, `{"maxOccurrencesPerGroup":2}`)
	if got.Status != analysis.Complete || len(got.Findings) != 1 {
		t.Fatalf("status=%s findings=%+v", got.Status, got.Findings)
	}
	finding := got.Findings[0]
	if finding.Metrics["occurrences"] != 5 || finding.Metrics["branchGroups"] != 2 || finding.Comparison == nil || !finding.Comparison.Complete ||
		len(finding.Comparison.Keys) != 7 || len(finding.Evidence) != 2 ||
		finding.Evidence[0].Location == nil || finding.Evidence[1].Location == nil ||
		finding.Evidence[0].Location.Line != 4 || finding.Evidence[1].Location.Line != 7 {
		t.Fatalf("aggregated branch finding = %+v", finding)
	}
}

func TestBranchRepetitionKeepsShorterMatchWithAnotherAlternative(t *testing.T) {
	t.Parallel()
	const source = `package fixture
func F(mode, x int) int {
	switch mode {
	case 0:
		y := x + 1; y *= 2; y -= x; y ^= 15; y += 3; return y
	case 1:
		y := x + 1; y *= 2; y -= x; y ^= 15; y += 3; return y
	default:
		y := x + 1; y *= 2; y -= x; y ^= 15; y += 3; return y + 1
	}
}
`
	got := repetitionReport(t, "branch-repetition", source, "")
	byLength := make(map[int]int)
	for _, finding := range got.Findings {
		byLength[int(finding.Metrics["statements"])] = len(finding.Evidence)
	}
	if got.Status != analysis.Complete || len(got.Findings) != 2 || byLength[6] != 2 || byLength[5] != 3 {
		t.Fatalf("status=%s findings=%+v", got.Status, got.Findings)
	}
}
