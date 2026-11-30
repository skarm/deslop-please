package baseline

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
)

const maxSuppressionAudit = 64

// Suppress applies configured selectors to report findings, replacing previous
// suppression decisions and audit records. An empty asOf uses the current UTC
// date when selectors are configured.
func Suppress(ctx context.Context, r *analysis.Report, suppressions []config.Suppression, asOf string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if len(suppressions) == 0 {
		return clearSuppressions(ctx, r)
	}

	if asOf == "" {
		asOf = time.Now().UTC().Format(time.DateOnly)
	} else if _, err := time.Parse(time.DateOnly, asOf); err != nil {
		return errors.New("suppression as-of date must be YYYY-MM-DD")
	}

	policies, err := suppressionPolicies(suppressions)
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	r.AsOf = asOf

	for i := range r.Findings {
		if err := ctx.Err(); err != nil {
			return err
		}

		finding := &r.Findings[i]
		applySuppression(finding, policies[finding.RuleID], asOf)
	}

	return nil
}

func clearSuppressions(ctx context.Context, r *analysis.Report) error {
	// Recorded decisions always have an AsOf date.
	if r.AsOf == "" {
		return nil
	}

	for i := range r.Findings {
		if err := ctx.Err(); err != nil {
			return err
		}

		finding := &r.Findings[i]
		finding.Suppression, finding.SuppressionReason, finding.SuppressionAudit = "", "", nil
	}

	r.AsOf = ""

	return nil
}

type suppressionSelector struct {
	config.Suppression
	path        config.Pattern
	specificity int
	kind        string
}

func suppressionPolicies(suppressions []config.Suppression) (map[string][]suppressionSelector, error) {
	const (
		pathSpecificity = iota + 1
		subjectSpecificity
		fingerprintSpecificity
	)

	policies := make(map[string][]suppressionSelector)

	for _, rule := range suppressions {
		s := suppressionSelector{Suppression: rule, specificity: fingerprintSpecificity, kind: "fingerprint"}
		if rule.Subject != "" {
			s.specificity = subjectSpecificity
			s.kind = "subject"
		}

		if rule.Path != "" {
			s.specificity = pathSpecificity
			s.kind = "path"

			p, err := config.CompilePattern(rule.Path)
			if err != nil {
				return nil, err
			}

			s.path = p
		}

		policies[rule.Rule] = append(policies[rule.Rule], s)
	}

	for id := range policies {
		slices.SortStableFunc(policies[id], func(a, b suppressionSelector) int {
			return cmp.Compare(b.specificity, a.specificity)
		})
	}

	return policies, nil
}

type auditDecision struct {
	analysis.SuppressionDecision
	order int
}

func applySuppression(finding *analysis.Finding, policies []suppressionSelector, asOf string) {
	var (
		winner, firstExpired *auditDecision
		other                []auditDecision
	)

	matched := 0

	for order, s := range policies {
		if !s.matches(finding) {
			continue
		}

		matched++

		d := auditDecision{
			State: analysis.SuppressionShadowed, Selector: s.kind, Reason: s.Reason, Expires: s.Expires,
			order: order,
		}
		if s.Expires != "" && asOf >= s.Expires {
			d.State = analysis.SuppressionExpired
			if firstExpired == nil {
				firstExpired = &d
				continue
			}
		} else if winner == nil {
			d.State = analysis.SuppressionSuppressed
			winner = &d

			continue
		}
		// A match always contributes an effective decision. An additional
		// expired match, if present, can displace the final ordinary record.
		if len(other) < maxSuppressionAudit-1 {
			other = append(other, d)
		}
	}

	effective := winner
	if effective == nil {
		effective = firstExpired
	}

	if effective == nil {
		finding.Suppression, finding.SuppressionReason, finding.SuppressionAudit = "", "", nil
		return
	}

	finding.Suppression, finding.SuppressionReason = effective.State, effective.Reason
	finding.SuppressionAudit = suppressionAudit(other, winner, firstExpired, matched)
}

func (s suppressionSelector) matches(finding *analysis.Finding) bool {
	return s.Fingerprint != "" && s.Fingerprint == finding.Fingerprint ||
		s.Subject != "" && s.Subject == finding.Subject ||
		s.Path != "" && (finding.Location != nil && s.path.Match(finding.Location.Path) ||
			finding.LegacySuppressionPath != "" && s.path.Match(finding.LegacySuppressionPath))
}

func suppressionAudit(other []auditDecision, winner, firstExpired *auditDecision, matched int) *analysis.SuppressionAudit {
	if winner != nil && firstExpired != nil && len(other) == maxSuppressionAudit-1 {
		other = other[:len(other)-1]
	}

	if winner != nil {
		other = append(other, *winner)
	}

	if firstExpired != nil {
		other = append(other, *firstExpired)
	}

	slices.SortFunc(other, func(a, b auditDecision) int { return cmp.Compare(a.order, b.order) })

	audit := &analysis.SuppressionAudit{Decisions: make([]analysis.SuppressionDecision, 0, len(other)), Omitted: matched - len(other)}
	for _, d := range other {
		audit.Decisions = append(audit.Decisions, d.SuppressionDecision)
	}

	return audit
}
