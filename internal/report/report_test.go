package report_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/report"
)

func TestMain(m *testing.M) {
	flag.Bool("update-report-golden", false, "update snapshots for report fixtures")
	flag.Parse()
	os.Exit(m.Run())
}

func TestWriteJSONPreservesLegacyEncodingAndWriteBoundary(t *testing.T) {
	t.Parallel()
	input := map[string]any{
		"escaped": "<x>&\u2028\u2029",
		"empty":   []string{},
		"nil":     []string(nil),
		"number":  json.Number("1e+02"),
		"raw":     json.RawMessage(`{"z": "\u0061", "a": 2}`),
	}
	var want bytes.Buffer
	legacy := json.NewEncoder(&want)
	legacy.SetIndent("", "  ")
	if err := legacy.Encode(input); err != nil {
		t.Fatal(err)
	}
	writer := new(countingReportWriter)
	if err := report.WriteJSON(writer, input); err != nil || writer.calls != 1 || !bytes.Equal(writer.Bytes(), want.Bytes()) {
		t.Fatalf("encoding = %s in %d writes, %v; want %s in one write", writer.Bytes(), writer.calls, err, want.Bytes())
	}
	writer = new(countingReportWriter)
	input["unsupported"] = math.NaN()
	if err := report.WriteJSON(writer, input); err == nil || writer.calls != 0 {
		t.Fatalf("invalid JSON value returned %v after %d writes", err, writer.calls)
	}
	delete(input, "unsupported")
	writer.err = errors.New("output unavailable")
	if err := report.WriteJSON(writer, input); !errors.Is(err, writer.err) || writer.calls != 1 {
		t.Fatalf("write failure returned %v after %d writes", err, writer.calls)
	}
}

type countingReportWriter struct {
	bytes.Buffer
	calls int
	err   error
}

func (w *countingReportWriter) Write(data []byte) (int, error) {
	w.calls++
	if w.err != nil {
		return 0, w.err
	}
	return w.Buffer.Write(data)
}

func TestStableFormats(t *testing.T) {
	r := analysis.NewReport("test")
	r.Status = analysis.Partial
	r.Coverage = analysis.Coverage{GoVersion: "go1.27.4", Profile: "profile", Packages: []string{"example.test/app"}, Patterns: []string{"./..."}, Capabilities: []string{"packages"}, Fingerprint: "scope", ConfigSource: "default"}
	loc := analysis.Location{Path: "weird dir/é.go", Line: 2, Column: 3}
	other := analysis.Location{Path: "same.go", Line: 1, Column: 1}
	r.Issues = append(r.Issues, analysis.Issue{Kind: "type", Location: &loc, Message: "Package type information is incomplete."})
	r.Findings = append(r.Findings, analysis.Finding{
		RuleID: "tangle", RuleVersion: "1", Severity: analysis.Info, Category: analysis.Candidate, Confidence: analysis.Direct,
		Subject: "A", Location: &loc, Related: []analysis.Location{other}, Profiles: []string{"profile"}, Message: "Coupled owners.",
		Evidence: []analysis.Evidence{
			{Kind: "cycle-step", Order: 2, Subject: "B", Target: "A", Location: &other, Profile: "profile", Certainty: analysis.Direct},
			{Kind: "cycle-step", Order: 1, Subject: "A", Target: "B", Location: &loc, Profile: "profile", Certainty: analysis.Direct},
		}, Metrics: map[string]float64{"members": 2, "witnessLength": 2, "relationships": 2},
	})
	r.Inventory = append(r.Inventory, analysis.Item{RuleID: "long-file", Kind: "navigation", Location: &loc, Subject: loc.Path, Values: map[string]float64{"physicalLines": 1000, "physicalLinesThreshold": 800}})
	if err := r.Normalize(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ format, fixture string }{
		{report.FormatText, "report.txt"}, {report.FormatJSON, "report.json"}, {report.FormatSARIF, "report.sarif"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			var out bytes.Buffer
			if err := report.Write(&out, tc.format, r); err != nil {
				t.Fatalf("write %s: %v", tc.format, err)
			}
			switch tc.format {
			case report.FormatSARIF:
				if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "weird%20dir/%C3%A9.go") ||
					!strings.Contains(out.String(), `"executionSuccessful": false`) {
					t.Errorf("SARIF missing structured URI or completeness")
				}
				checkSARIFCycleEvidence(t, out.Bytes(), r.Findings[0].Evidence)
			case report.FormatText:
				lines := strings.Split(out.String(), "\n")
				a := slices.IndexFunc(lines, func(s string) bool { return strings.Contains(s, "A → B") })
				b := slices.IndexFunc(lines, func(s string) bool { return strings.Contains(s, "B → A") })
				if a < 0 || b <= a || !strings.Contains(out.String(), "1000 / 800") {
					t.Errorf("picture lost its order or threshold")
				}
			}
			golden(t, tc.fixture, out.Bytes())
		})
	}
}

func checkSARIFCycleEvidence(t *testing.T, output []byte, original []analysis.Evidence) {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				Properties struct {
					Subject  string              `json:"subject"`
					Evidence []analysis.Evidence `json:"evidence"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(output, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("missing SARIF cycle result: %+v", doc)
	}
	result := doc.Runs[0].Results[0].Properties
	if result.Subject != "A" || len(result.Evidence) != 2 {
		t.Fatalf("SARIF subject or cycle evidence missing: %+v", result)
	}
	first, second := result.Evidence[0], result.Evidence[1]
	if first.Order != 1 || first.Subject != "A" || first.Target != "B" || first.Location == nil || first.Location.Path != "weird dir/é.go" ||
		second.Order != 2 || second.Subject != "B" || second.Target != "A" || second.Location == nil || second.Location.Path != "same.go" {
		t.Errorf("SARIF evidence does not describe the ordered cycle: %+v", result.Evidence)
	}
	if original[0].Order != 2 || original[1].Order != 1 {
		t.Errorf("SARIF reordered the report's evidence: %+v", original)
	}
}

func TestTextShowsSafeEvidenceScopeAndReason(t *testing.T) {
	t.Parallel()
	r := analysis.NewReport("test")
	r.Findings = []analysis.Finding{{Evidence: []analysis.Evidence{
		{Kind: "literal-slot", Target: "setup", Scope: "protocol-shape\n", Reason: "Observed slot 0\x1b"},
	}}}
	var out bytes.Buffer
	if err := report.Write(&out, "text", r); err != nil {
		t.Fatal(err)
	}
	if want := "literal-slot setup [protocol-shape�] · Observed slot 0�\n"; !strings.Contains(out.String(), want) || strings.Contains(out.String(), "\x1b") {
		t.Errorf("evidence line %q missing or unsafe in %q", want, out.String())
	}
}

func TestTextShowsScanCoverageAndRuleOutcomes(t *testing.T) {
	t.Parallel()
	r := analysis.NewReport("test")
	r.Coverage.Build = &analysis.BuildProfile{
		GOOS: "linux", GOARCH: "arm64", Tags: []string{"custom", "integration"}, Tests: true, Offline: true,
	}
	r.Rules = []analysis.RuleStatus{
		{ID: "tangle", Status: analysis.RuleRan},
		{ID: "cross-layer-access", Status: analysis.RuleSkippedNotConfigured, Reason: "required project policy is absent"},
		{ID: "field-leak", Status: analysis.RuleSkippedIncomplete, Reason: "required input unavailable: semantic-index"},
		{ID: "repetition", Status: analysis.RuleFailed, Reason: "analysis budget exceeded\x1b"},
	}
	var out bytes.Buffer
	if err := report.Write(&out, report.FormatText, r); err != nil {
		t.Fatal(err)
	}
	want := "Coverage\n" +
		"  Profile: linux/arm64 · tags: custom, integration · tests: true · workspace: false · offline: true · vendor: false · cgo: false\n" +
		"  Rules: 1/4 ran · 2 skipped · 1 failed\n" +
		"    cross-layer-access [skipped-not-configured]: required project policy is absent\n" +
		"    field-leak [skipped-incomplete]: required input unavailable: semantic-index\n" +
		"    repetition [failed]: analysis budget exceeded�\n"
	if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "\x1b") {
		t.Errorf("coverage block missing or unsafe in %q", out.String())
	}
}

func TestTextIdentifiesFindingWithoutSourceLocation(t *testing.T) {
	t.Parallel()
	r := analysis.NewReport("test")
	for _, suffix := range []string{"/alpha", "/beta"} {
		r.Findings = append(r.Findings, analysis.Finding{
			RuleID: "cross-layer-access", Severity: analysis.Warning, Subject: "example.test/app" + suffix,
			Message: "Package has no configured architecture group",
		})
	}
	var out bytes.Buffer
	if err := report.Write(&out, "text", r); err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if want := f.Subject + ": warning[cross-layer-access]"; !strings.Contains(out.String(), want) {
			t.Errorf("locationless finding %q missing in %q", want, out.String())
		}
	}
}

func TestSafeTextPreservesRightToLeftLetters(t *testing.T) {
	t.Parallel()
	if got := report.SafeText("مرحبا\u200f"); got != "مرحبا�" {
		t.Errorf("SafeText = %q, want %q", got, "مرحبا�")
	}
}

func golden(t *testing.T, name string, data []byte) {
	t.Helper()
	const dir = "testdata"
	path := filepath.Join(dir, name)
	if flag.Lookup("update-report-golden").Value.String() == "true" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatalf("update %s: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if bytes.Equal(data, want) {
		return
	}
	actualLines, expectedLines := bytes.SplitAfter(data, []byte("\n")), bytes.SplitAfter(want, []byte("\n"))
	for i := range min(len(actualLines), len(expectedLines)) {
		if !bytes.Equal(actualLines[i], expectedLines[i]) {
			t.Fatalf("%s first differs at line %d\n got: %q\nwant: %q", path, i+1, actualLines[i], expectedLines[i])
		}
	}
	t.Fatalf("%s differs in length: got %d bytes, want %d", path, len(data), len(want))
}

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
