package report_test

import (
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/report"
)

func TestFieldPictureUsesCountsBeforeTruncatingSites(t *testing.T) {
	t.Parallel()
	out := report.FindingPicture(analysis.Finding{
		RuleID: "field-leak", Subject: "p#type:State.Items",
		Evidence:    []analysis.Evidence{{Kind: "field-read", Subject: "only-retained-example"}},
		Metrics:     map[string]float64{"accesses": 72, "owners": 12},
		OwnerCounts: []analysis.OwnerCount{{Owner: "b", Count: 31}, {Owner: "a", Count: 31}},
	})
	a, b := strings.Index(out, "a · 31 access"), strings.Index(out, "b · 31 access")
	if a < 0 || b <= a || strings.Contains(out, "only-retained") || !strings.Contains(out, "10 access site(s) and 10 owner(s) omitted") {
		t.Fatalf("incorrect owner spread:\n%s", out)
	}
}

func TestProjectedCyclePicture(t *testing.T) {
	t.Parallel()
	picture := report.FindingPicture(analysis.Finding{
		RuleID: "layer-cycle",
		Evidence: []analysis.Evidence{
			{
				Kind: "cycle-step", Order: 2, PathFrom: "storage", PathTo: "app",
				Subject: "p/storage/use", Target: "p/app/model",
			},
			{
				Kind: "cycle-step", Order: 1, PathFrom: "app", PathTo: "storage",
				Subject: "p/app/use", Target: "p/storage/model",
				Location: &analysis.Location{Path: "app/use/imports.go", Line: 3, Column: 2},
			},
		},
		Metrics: map[string]float64{"witnessLength": 2},
	})
	want := "  ├─ app → storage · app/use/imports.go:3:2 · via p/app/use → p/storage/model\n" +
		"  └─ storage → app · via p/storage/use → p/app/model\n"
	if picture != want {
		t.Fatalf("projected witness = %q, want %q", picture, want)
	}
}
