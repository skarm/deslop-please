package baseline_test

import (
	"slices"
	"testing"

	"github.com/skarm/deslop-please/internal/baseline"

	"github.com/skarm/deslop-please/internal/config"
)

const suppressionAuditLimit = 64

func TestSuppression(t *testing.T) {
	t.Parallel()
	const (
		fingerprintExpiry = "2026-11-27"
		subjectExpiry     = "2026-11-28"
	)
	report := snapshot([]string{"x"}, 7)
	suppressions := []config.Suppression{
		{Rule: "test", Path: "**/*.go", Reason: "path"},
		{Rule: "test", Subject: report.Findings[0].Subject, Reason: "subject", Expires: subjectExpiry},
		{Rule: "test", Fingerprint: report.Findings[0].Fingerprint, Reason: "fingerprint", Expires: fingerprintExpiry},
	}
	for _, test := range []struct {
		asOf, want, reason string
		audit              []string
	}{
		{"2026-11-25", "suppressed", "fingerprint", []string{"suppressed", "shadowed", "shadowed"}},
		{fingerprintExpiry, "suppressed", "subject", []string{"expired", "suppressed", "shadowed"}},
		{subjectExpiry, "suppressed", "path", []string{"expired", "expired", "suppressed"}},
	} {
		copied := report
		copied.Findings = slices.Clone(report.Findings)
		if err := baseline.Suppress(t.Context(), &copied, suppressions, test.asOf); err != nil {
			t.Fatal(err)
		}
		f := copied.Findings[0]
		if f.Suppression != test.want || f.SuppressionReason != test.reason {
			t.Errorf("suppression for %s = %s/%s", test.asOf, f.Suppression, f.SuppressionReason)
		}
		if f.SuppressionAudit == nil {
			t.Fatalf("suppression audit missing for %s", test.asOf)
		}
		states := make([]string, 0, len(f.SuppressionAudit.Decisions))
		for _, decision := range f.SuppressionAudit.Decisions {
			states = append(states, decision.State)
		}
		if !slices.Equal(states, test.audit) || f.SuppressionAudit.Decisions[0].Reason != "fingerprint" ||
			f.SuppressionAudit.Decisions[0].Expires != fingerprintExpiry {
			t.Errorf("suppression audit for %s = %+v", test.asOf, f.SuppressionAudit)
		}
	}
	if err := baseline.Suppress(t.Context(), &report, suppressions[1:], "2026-11-29"); err != nil || report.Findings[0].Suppression != "expired" {
		t.Errorf("expiry: %v %v", report.Findings[0], err)
	}
}

func TestSuppressionAuditKeepsLateExpiredMatch(t *testing.T) {
	t.Parallel()
	report := snapshot([]string{"x"}, 7)
	suppressions := make([]config.Suppression, 0, suppressionAuditLimit+2)
	suppressions = append(suppressions, config.Suppression{Rule: "test", Subject: report.Findings[0].Subject, Reason: "effective"})
	for range suppressionAuditLimit {
		suppressions = append(suppressions, config.Suppression{Rule: "test", Path: "**/*.go", Reason: "shadowed"})
	}
	suppressions = append(suppressions, config.Suppression{Rule: "test", Path: "**/*.go", Reason: "late expiry", Expires: "2026-11-28"})
	if err := baseline.Suppress(t.Context(), &report, suppressions, "2026-11-29"); err != nil {
		t.Fatal(err)
	}
	finding := report.Findings[0]
	audit := finding.SuppressionAudit
	if audit == nil || len(audit.Decisions) != suppressionAuditLimit || audit.Omitted != 2 ||
		audit.Decisions[0].Reason != "effective" || audit.Decisions[suppressionAuditLimit-1].Reason != "late expiry" {
		t.Fatalf("retained suppression decisions = %+v", audit)
	}
}

func TestSuppressionAuditRetainsAllMatchesAtLimit(t *testing.T) {
	t.Parallel()
	for _, expired := range []bool{false, true} {
		r := snapshot([]string{"x"}, 7)
		policy := config.Suppression{Rule: "test", Path: "**/*.go", Reason: "matched"}
		if expired {
			policy.Expires = "2026-11-28"
		}
		policies := slices.Repeat([]config.Suppression{policy}, suppressionAuditLimit)
		if err := baseline.Suppress(t.Context(), &r, policies, "2026-11-29"); err != nil {
			t.Fatal(err)
		}
		audit := r.Findings[0].SuppressionAudit
		if audit == nil || len(audit.Decisions) != len(policies) || audit.Omitted != 0 {
			t.Errorf("expired=%v: audit omitted a decision within the limit: %+v", expired, audit)
		}
	}
}

func TestSuppressReplacesPreviousDecisions(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, wantAsOf string
		policies       []config.Suppression
	}{
		{"different policy", "2026-11-28", []config.Suppression{{Rule: "test", Subject: "different", Reason: "new"}}},
		{"no policy", "", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			r := snapshot([]string{"x"}, 7)
			previous := []config.Suppression{{Rule: "test", Subject: r.Findings[0].Subject, Reason: "previous"}}
			if err := baseline.Suppress(t.Context(), &r, previous, "2026-11-27"); err != nil {
				t.Fatal(err)
			}
			if err := baseline.Suppress(t.Context(), &r, test.policies, "2026-11-28"); err != nil {
				t.Fatal(err)
			}
			finding := r.Findings[0]
			if finding.Suppression != "" || finding.SuppressionReason != "" || finding.SuppressionAudit != nil || r.AsOf != test.wantAsOf {
				t.Errorf("previous evaluation survived: %q %q %+v, asOf %q", finding.Suppression, finding.SuppressionReason, finding.SuppressionAudit, r.AsOf)
			}
		})
	}
}

func TestInvalidSuppressionPolicyPreservesPreviousEvaluation(t *testing.T) {
	t.Parallel()
	r := snapshot([]string{"x"}, 7)
	const previousDate = "2026-11-27"
	previous := []config.Suppression{{Rule: "test", Subject: r.Findings[0].Subject, Reason: "previous"}}
	if err := baseline.Suppress(t.Context(), &r, previous, previousDate); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		date     string
		policies []config.Suppression
	}{
		{"tomorrow", previous},
		{"2026-11-28", []config.Suppression{{Rule: "test", Path: ".", Reason: "new"}}},
	} {
		if err := baseline.Suppress(t.Context(), &r, test.policies, test.date); err == nil {
			t.Fatal("invalid suppression evaluation succeeded")
		}
		if f := r.Findings[0]; r.AsOf != previousDate || f.SuppressionReason != "previous" || f.SuppressionAudit == nil {
			t.Errorf("rejected evaluation modified previous result: asOf %q, %+v", r.AsOf, f)
		}
	}
}
