package report_test

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/skarm/deslop-please/internal/report"

	"github.com/skarm/deslop-please/internal/analysis"
)

func TestSARIFMessagesEscapeLiteralBraces(t *testing.T) {
	t.Parallel()
	r := analysis.NewReport("test")
	r.Findings = []analysis.Finding{{
		RuleID: "group", RuleVersion: "1", Severity: analysis.Warning, Category: analysis.Fact,
		Confidence: analysis.Direct, Subject: "A", Message: "The label {0} contains braces.",
	}}
	r.Issues = []analysis.Issue{{Kind: "load", Message: `Go package pattern "./{0}/..." matched no packages.`}}
	if err := r.Normalize(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := report.Write(&out, report.FormatSARIF, r); err != nil {
		t.Fatal(err)
	}

	type messageEntry struct {
		Message struct {
			Text      string
			Arguments []string
		}
	}
	var log struct {
		Runs []struct {
			Results     []messageEntry
			Invocations []struct {
				ToolExecutionNotifications []messageEntry
			}
		}
	}
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || len(log.Runs[0].Invocations) != 1 ||
		len(log.Runs[0].Invocations[0].ToolExecutionNotifications) != 1 {
		t.Fatalf("unexpected SARIF run: %+v", log)
	}
	run := log.Runs[0]
	for _, tc := range []struct {
		entry messageEntry
		want  string
	}{
		{run.Results[0], "The label {{0}} contains braces."},
		{run.Invocations[0].ToolExecutionNotifications[0], `Go package pattern "./{{0}}/..." matched no packages.`},
	} {
		if msg := tc.entry.Message; msg.Text != tc.want || len(msg.Arguments) != 0 {
			t.Errorf("SARIF message = %+v, want literal text %q", msg, tc.want)
		}
	}
}

func FuzzSARIFRelativePath(f *testing.F) {
	f.Add("C:part/α # %?.go")
	f.Add("dir/file:part.go")
	f.Fuzz(func(t *testing.T, name string) {
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || !utf8.ValidString(name) {
			return
		}
		loc := report.ToSARIFLocation(analysis.Location{Path: name, Line: 1, Column: 1}, 0)
		uri, err := url.Parse(loc.Physical.Artifact.URI)
		if err != nil || uri.IsAbs() || uri.Host != "" || uri.Fragment != "" || uri.RawQuery != "" || uri.Path != name {
			t.Fatalf("path lost its relative URI semantics: %q -> %#v (%v)", name, uri, err)
		}
	})
}
