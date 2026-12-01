package report

import (
	"cmp"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
)

type sarifMessage struct {
	Text string `json:"text"`
}

func literalSARIFMessage(text string) sarifMessage {
	// SARIF 2.1.0 §3.11.5 reserves braces for message placeholders.
	text = strings.ReplaceAll(text, "{", "{{")

	return sarifMessage{Text: strings.ReplaceAll(text, "}", "}}")}
}

type sarifLocation struct {
	ID       int `json:"id,omitempty"`
	Physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine   int `json:"startLine"`
			StartColumn int `json:"startColumn"`
			EndLine     int `json:"endLine,omitempty"`
			EndColumn   int `json:"endColumn,omitempty"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	RuleIndex    int                `json:"ruleIndex"`
	Level        string             `json:"level"`
	Message      sarifMessage       `json:"message"`
	Locations    []sarifLocation    `json:"locations,omitempty"`
	Related      []sarifLocation    `json:"relatedLocations,omitempty"`
	Fingerprints sarifFingerprints  `json:"partialFingerprints"`
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
	Properties   sarifProperties    `json:"properties"`
}

type sarifFingerprints struct {
	Deslop string `json:"deslop/v1"`
}

type sarifProperties struct {
	Baseline         string                     `json:"baseline,omitempty"`
	BaselineEvidence *analysis.BaselineDelta    `json:"baselineEvidence,omitempty"`
	Category         analysis.Category          `json:"category"`
	Confidence       analysis.Certainty         `json:"confidence"`
	Evidence         []analysis.Evidence        `json:"evidence,omitempty"`
	OwnerCounts      []analysis.OwnerCount      `json:"ownerCounts,omitempty"`
	FieldNeighbors   *analysis.FieldNeighbors   `json:"fieldNeighbors,omitempty"`
	Subject          string                     `json:"subject"`
	SuppressionAudit *analysis.SuppressionAudit `json:"suppressionAudit,omitempty"`
}

func writeSARIF(w io.Writer, r analysis.Report) error {
	const (
		version = "2.1.0"
		schema  = "https://json.schemastore.org/sarif-" + version + ".json"
	)

	versions := make(map[string]string)
	for _, rule := range r.Rules {
		versions[rule.ID] = rule.Version
	}

	for _, finding := range r.Findings {
		versions[finding.RuleID] = finding.RuleVersion
	}

	ids := make([]string, 0, len(versions))
	for id := range versions {
		ids = append(ids, id)
	}

	slices.Sort(ids)
	descriptors := make([]map[string]any, 0, len(ids))

	indices := make(map[string]int, len(ids))
	for i, id := range ids {
		indices[id] = i
		descriptors = append(descriptors, map[string]any{"id": id, "properties": map[string]string{"ruleVersion": versions[id]}})
	}

	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		results = append(results, findingToSARIF(f, indices[f.RuleID]))
	}

	type notification struct {
		Level     string          `json:"level"`
		Message   sarifMessage    `json:"message"`
		Locations []sarifLocation `json:"locations,omitempty"`
	}

	notifications := make([]notification, 0, len(r.Issues))

	for _, issue := range r.Issues {
		level := "error"
		if issue.Kind == "warning" {
			level = "warning"
		}

		n := notification{Level: level, Message: literalSARIFMessage(issue.Message)}
		if issue.Location != nil && issue.Location.Path != "" {
			n.Locations = []sarifLocation{toSARIFLocation(*issue.Location, 0)}
		}

		notifications = append(notifications, n)
	}

	invocation := map[string]any{"executionSuccessful": r.Status == analysis.Complete}
	if len(notifications) != 0 {
		invocation["toolExecutionNotifications"] = notifications
	}

	run := map[string]any{
		"columnKind": "unicodeCodePoints",
		"tool":       map[string]any{"driver": map[string]any{"name": "deslop", "version": r.ToolVersion, "rules": descriptors}},
		"results":    results, "invocations": []any{invocation},
		"properties": map[string]any{"analysisStatus": r.Status, "coverage": r.Coverage, "inventoryCount": len(r.Inventory), "rules": r.Rules},
	}

	return WriteJSON(w, map[string]any{"version": version, "$schema": schema, "runs": []any{run}})
}

func findingToSARIF(f analysis.Finding, ruleIndex int) sarifResult {
	level := string(f.Severity)
	if f.Severity == analysis.Info {
		level = "note"
	}

	rs := sarifResult{
		RuleID: f.RuleID, RuleIndex: ruleIndex, Level: level,
		Message: literalSARIFMessage(f.Message), Fingerprints: sarifFingerprints{Deslop: f.Fingerprint},
		Properties: sarifProperties{
			Baseline: f.Baseline, BaselineEvidence: f.BaselineEvidence, Category: f.Category, Confidence: f.Confidence,
			Evidence: sarifEvidence(f.Evidence), OwnerCounts: f.OwnerCounts, FieldNeighbors: f.FieldNeighbors,
			Subject: f.Subject, SuppressionAudit: f.SuppressionAudit,
		},
	}

	if f.Location != nil && f.Location.Path != "" {
		rs.Locations = []sarifLocation{toSARIFLocation(*f.Location, 0)}
	}

	for _, related := range f.Related {
		if related.Path != "" {
			rs.Related = append(rs.Related, toSARIFLocation(related, len(rs.Related)+1))
		}
	}

	if f.Suppression == analysis.SuppressionSuppressed {
		rs.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: f.SuppressionReason}}
	}

	return rs
}

func sarifEvidence(evidence []analysis.Evidence) []analysis.Evidence {
	if !slices.ContainsFunc(evidence, func(e analysis.Evidence) bool { return e.Kind == analysis.EvidenceCycleStep }) {
		return evidence
	}

	ordered := slices.Clone(evidence)
	// The report orders evidence by source position. A cycle walk follows the
	// step order, which can differ from the order of its contributing files.
	slices.SortStableFunc(ordered, func(a, b analysis.Evidence) int {
		aStep, bStep := a.Kind == analysis.EvidenceCycleStep, b.Kind == analysis.EvidenceCycleStep
		switch {
		case aStep && bStep:
			return cmp.Compare(a.Order, b.Order)
		case aStep:
			return -1
		case bStep:
			return 1
		default:
			return 0
		}
	})

	return ordered
}

func toSARIFLocation(loc analysis.Location, id int) sarifLocation {
	var result sarifLocation

	result.ID = id

	p := strings.Split(loc.Path, "/")
	for i := range p {
		p[i] = strings.ReplaceAll(url.PathEscape(p[i]), ":", "%3A")
	}

	result.Physical.Artifact.URI = strings.Join(p, "/")
	result.Physical.Region.StartLine = loc.Line
	result.Physical.Region.StartColumn = loc.Column
	result.Physical.Region.EndLine = loc.EndLine
	result.Physical.Region.EndColumn = loc.EndColumn

	return result
}
