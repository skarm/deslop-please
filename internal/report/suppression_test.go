package report_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/report"

	"github.com/skarm/deslop-please/internal/analysis"
)

func TestExpiredSuppressionRemainsVisibleAcrossFormats(t *testing.T) {
	t.Parallel()
	r := analysis.NewReport("test")
	r.Findings = []analysis.Finding{{
		RuleID: "field-leak", RuleVersion: "1", Severity: analysis.Info, Message: "Example",
		Subject: "example.test#type:Queue.Items", Category: analysis.Candidate, Confidence: analysis.Direct,
		Suppression: "expired", SuppressionReason: "review\x1b[2J",
		SuppressionAudit: &analysis.SuppressionAudit{Decisions: []analysis.SuppressionDecision{{
			State: "expired", Selector: "fingerprint", Reason: "review\x1b[2J", Expires: "2026-11-28",
		}}, Omitted: 2},
	}}
	var output bytes.Buffer
	if err := report.Write(&output, "text", r); err != nil {
		t.Fatal(err)
	}
	if s := output.String(); !strings.Contains(s, "expired fingerprint suppression on 2026-11-28 · review") ||
		!strings.Contains(s, "2 additional suppression decision(s) omitted") || strings.Contains(s, "\x1b") {
		t.Errorf("unexpected terminal audit %q", s)
	}
	output.Reset()
	if err := report.Write(&output, "sarif", r); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Runs []struct {
			Results []struct {
				Suppressions []json.RawMessage
				Properties   struct {
					SuppressionAudit analysis.SuppressionAudit
				}
			}
		}
	}
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	result := decoded.Runs[0].Results[0]
	if len(result.Suppressions) != 0 || result.Properties.SuppressionAudit.Omitted != 2 ||
		len(result.Properties.SuppressionAudit.Decisions) != 1 ||
		result.Properties.SuppressionAudit.Decisions[0].State != "expired" {
		t.Fatalf("expired match should be recorded without SARIF suppression: %+v", result)
	}
}
