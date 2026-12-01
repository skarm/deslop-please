// Package report renders versioned analysis results.
package report

import (
	"bufio"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/skarm/deslop-please/internal/analysis"
)

// Format names shared by the report writers and the CLI.
const (
	FormatText  = "text"
	FormatJSON  = "json"
	FormatSARIF = "sarif"
	FormatDOT   = "dot"
	FormatSVG   = "svg"
	FormatYAML  = "yaml"
)

// Write renders an analysis report as text, JSON, or SARIF.
func Write(w io.Writer, format string, r analysis.Report) error {
	switch format {
	case FormatJSON:
		return WriteJSON(w, r)
	case FormatText:
		return writeText(w, r)
	case FormatSARIF:
		return writeSARIF(w, r)
	default:
		return errors.New("unsupported report format")
	}
}

// StagedFile wraps a private file that the caller publishes only after a
// successful write. The caller discards the file on error.
type StagedFile struct{ *os.File }

// WriteJSON writes an indented JSON document with a trailing newline. A
// StagedFile receives chunks. Other writers receive one write after encoding.
func WriteJSON(w io.Writer, value any) error {
	if staged, ok := w.(StagedFile); ok {
		buf := bufio.NewWriterSize(staged, 64<<10)

		enc := jsontext.NewEncoder(buf, json.DefaultOptionsV1(), jsontext.WithIndent("  "))
		if err := jsonv2.MarshalEncode(enc, value); err != nil {
			return err
		}

		return buf.Flush()
	}

	data, err := MarshalJSON(value)
	if err != nil {
		return err
	}

	_, err = w.Write(data)

	return err
}

// MarshalJSON returns a complete indented JSON document with a trailing newline.
func MarshalJSON(value any) ([]byte, error) {
	data, err := jsonv2.Marshal(value, json.DefaultOptionsV1(), jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}

	return append(data, '\n'), nil
}

func writeText(w io.Writer, r analysis.Report) error {
	var err error

	printf := func(format string, args ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, args...)
		}
	}
	printf("Analysis %s · %d package(s) · %s\n", r.Status, len(r.Coverage.Packages), r.Coverage.GoVersion)
	writeTextCoverage(printf, r.Coverage, r.Rules)

	for _, issue := range r.Issues {
		printf("%s%s: %s\n", prefix(issue.Location), SafeText(issue.Kind), SafeText(issue.Message))
	}

	for _, f := range r.Findings {
		writeTextFinding(printf, f)
	}

	for _, item := range r.Inventory {
		if item.Kind == analysis.ItemNavigation {
			printf("%s", navigationPicture(item))
		}
	}

	printf("%d finding(s), %d inventory record(s), %d review prompt(s)\n", len(r.Findings), len(r.Inventory), len(r.ReviewHints))

	return err
}

func writeTextCoverage(printf func(string, ...any), coverage analysis.Coverage, rules []analysis.RuleStatus) {
	printf("\nCoverage\n")

	if build := coverage.Build; build != nil {
		tags := "none"
		if len(build.Tags) != 0 {
			tags = SafeText(strings.Join(build.Tags, ", "))
		}

		printf("  Profile: %s/%s · tags: %s · tests: %t · workspace: %t · offline: %t · vendor: %t · cgo: %t\n",
			SafeText(build.GOOS), SafeText(build.GOARCH), tags, build.Tests, build.Workspace, build.Offline, build.Vendor, build.CGO)
	} else if coverage.Profile != "" {
		printf("  Profile: %s\n", SafeText(coverage.Profile))
	}

	if len(coverage.Patterns) != 0 {
		printf("  Patterns: %s\n", SafeText(strings.Join(coverage.Patterns, ", ")))
	}

	if coverage.ConfigSource != "" {
		printf("  Config: %s\n", SafeText(coverage.ConfigSource))
	}

	for _, pkg := range coverage.SkippedPackages {
		printf("  Skipped package %s: %s\n", SafeText(pkg.Package), SafeText(pkg.Reason))
	}

	var ran, skipped, failed int

	for _, rule := range rules {
		switch rule.Status {
		case analysis.RuleRan:
			ran++
		case analysis.RuleSkippedNotConfigured, analysis.RuleSkippedIncomplete:
			skipped++
		case analysis.RuleFailed:
			failed++
		}
	}

	printf("  Rules: %d/%d ran · %d skipped · %d failed\n", ran, len(rules), skipped, failed)

	for _, rule := range rules {
		if rule.Status == analysis.RuleRan {
			continue
		}

		printf("    %s [%s]", SafeText(rule.ID), SafeText(rule.Status))

		if rule.Reason != "" {
			printf(": %s", SafeText(rule.Reason))
		}

		printf("\n")
	}

	printf("\n")
}

func writeTextFinding(printf func(string, ...any), f analysis.Finding) {
	var state []string

	for _, s := range []string{f.Baseline, f.Suppression} {
		if s != "" {
			state = append(state, s)
		}
	}

	suffix := ""
	if len(state) != 0 {
		suffix = " (" + strings.Join(state, ", ") + ")"
	}

	findingPrefix := prefix(f.Location)
	if findingPrefix == "" && f.Subject != "" {
		findingPrefix = SafeText(f.Subject) + ": "
	}

	printf("%s%s[%s]: %s%s\n", findingPrefix, f.Severity, f.RuleID, SafeText(f.Message), suffix)

	if audit := f.SuppressionAudit; audit != nil {
		for _, decision := range audit.Decisions {
			if decision.State == analysis.SuppressionExpired {
				printf("  expired %s suppression on %s · %s\n", SafeText(decision.Selector), SafeText(decision.Expires), SafeText(decision.Reason))
			}
		}

		if audit.Omitted != 0 {
			printf("  %d additional suppression decision(s) omitted\n", audit.Omitted)
		}
	}

	if change := f.BaselineEvidence; change != nil {
		printf("  Comparable evidence: +%d −%d\n", change.Added, change.Removed)
	}

	if picture := findingPicture(f); picture != "" {
		printf("%s", picture)
	}

	for _, e := range f.Evidence {
		switch e.Kind {
		case analysis.EvidenceCycleStep, analysis.EvidenceCycleMember, analysis.EvidenceCycleRelationship, analysis.EvidenceCycleWitnessLimit:
			continue
		}

		printf("  %s", prefix(e.Location))

		if e.Order > 0 {
			printf("[%d] ", e.Order)
		}

		printf("%s %s", SafeText(e.Kind), SafeText(e.Target))

		if e.Scope != "" {
			printf(" [%s]", SafeText(e.Scope))
		}

		if e.Reason != "" {
			printf(" · %s", SafeText(e.Reason))
		}

		printf("\n")
	}

	if f.Hypothesis != "" {
		printf("  %s\n", SafeText(f.Hypothesis))
	}
}

func prefix(pos *analysis.Location) string {
	if pos == nil {
		return ""
	}

	start := SafeText(pos.Path) + ":" + strconv.Itoa(pos.Line) + ":" + strconv.Itoa(pos.Column) + ": "
	if pos.EndLine > 0 {
		return start + "(ends at " + strconv.Itoa(pos.EndLine) + ":" + strconv.Itoa(pos.EndColumn) + ") "
	}

	return start
}

// SafeText replaces control characters and bidirectional formatting marks in
// source-derived display text.
func SafeText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return unicode.ReplacementChar
		}

		return r
	}, value)
}
