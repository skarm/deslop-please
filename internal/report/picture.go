package report

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
)

func findingPicture(f analysis.Finding) string {
	switch f.RuleID {
	case "module-cycle", "layer-cycle", "tangle":
		return cyclePicture(f)
	case "field-leak":
		return fieldPicture(f)
	case "shallow-module":
		if threshold := int(f.Metrics[analysis.MetricDepthThreshold]); threshold > 0 {
			shown := thresholdBar(int(f.Metrics[analysis.MetricDepthShown]), threshold)
			hidden := thresholdBar(int(f.Metrics[analysis.MetricDepthHidden]), threshold)
			widest := thresholdBar(int(f.Metrics[analysis.MetricDepthWidest]), threshold)

			return "  shown  " + shown + "\n  hidden " + hidden + "\n  widest " + widest + "\n"
		}
	}

	return ""
}

func cyclePicture(f analysis.Finding) string {
	var out strings.Builder

	var steps []analysis.Evidence

	members, edges := 0, 0

	for _, e := range f.Evidence {
		switch e.Kind {
		case analysis.EvidenceCycleStep:
			steps = append(steps, e)
		case analysis.EvidenceCycleMember:
			members++
		case analysis.EvidenceCycleRelationship:
			edges++
		}
	}

	if len(steps) == 0 {
		return ""
	}

	slices.SortFunc(steps, func(a, b analysis.Evidence) int { return cmp.Compare(a.Order, b.Order) })

	const maxWitnessSteps = 8

	shown := steps[:min(maxWitnessSteps, len(steps))]
	for i, e := range shown {
		branch := "├─"
		if i == len(shown)-1 {
			branch = "└─"
		}

		from, to := e.Subject, e.Target
		if e.PathFrom != "" && e.PathTo != "" {
			from, to = e.PathFrom, e.PathTo
		}

		fmt.Fprintf(&out, "  %s %s → %s", branch, bounded(from), bounded(to))

		if pairs := int(f.Metrics[analysis.MetricCycleAnchorPackagePairs]); i == 0 && pairs > 0 {
			fmt.Fprintf(&out, " · %d package pair(s)", pairs)
		}

		if e.Location != nil {
			fmt.Fprintf(&out, " · %s:%d:%d", bounded(e.Location.Path), e.Location.Line, e.Location.Column)
		}

		if from != e.Subject || to != e.Target {
			fmt.Fprintf(&out, " · via %s → %s", bounded(e.Subject), bounded(e.Target))
		}

		fmt.Fprintln(&out)
	}

	if remaining := int(f.Metrics[analysis.MetricCycleWitnessLength]) - len(shown); remaining > 0 {
		fmt.Fprintf(&out, "  … %d witness edge(s) omitted\n", remaining)
	}

	if memberCount, edgeCount := int(f.Metrics[analysis.MetricCycleMembers]), int(f.Metrics[analysis.MetricCycleRelationships]); memberCount > members || edgeCount > edges {
		fmt.Fprintf(&out, "  … %d member(s), %d relationship(s) beyond retained evidence\n", max(0, memberCount-members), max(0, edgeCount-edges))
	}

	return out.String()
}

func fieldPicture(f analysis.Finding) string {
	var out strings.Builder

	perOwner := map[string]int{}
	quantity := "access(es)"

	for _, owner := range f.OwnerCounts {
		perOwner[owner.Owner] = owner.Count
	}

	if len(perOwner) == 0 {
		quantity = "retained site(s)"

		for _, e := range f.Evidence {
			if strings.HasPrefix(e.Kind, analysis.EvidenceFieldPrefix) {
				perOwner[e.Subject]++
			}
		}
	}

	owners := slices.SortedFunc(maps.Keys(perOwner), func(a, b string) int { return cmp.Or(cmp.Compare(perOwner[b], perOwner[a]), cmp.Compare(a, b)) })
	if len(owners) == 0 {
		return ""
	}

	accessCount, ownerCount := int(f.Metrics[analysis.MetricFieldAccesses]), int(f.Metrics[analysis.MetricFieldOwners])
	fmt.Fprintf(&out, "  %s · %d access(es) from %d owner(s)\n", bounded(f.Subject), accessCount, ownerCount)

	shownSites := 0

	const maxFieldOwners = 8

	shownOwners := min(maxFieldOwners, len(owners))
	for _, owner := range owners[:shownOwners] {
		fmt.Fprintf(&out, "  ├─ %s · %d %s\n", bounded(owner), perOwner[owner], quantity)
		shownSites += perOwner[owner]
	}

	if sites, owners := accessCount-shownSites, ownerCount-shownOwners; sites > 0 || owners > 0 {
		fmt.Fprintf(&out, "  └─ … %d access site(s) and %d owner(s) omitted\n", max(0, sites), max(0, owners))
	}

	if fields := f.FieldNeighbors; fields != nil {
		writeFieldNeighbors(&out, "Other fields used outside", fields.ExternallyAccessed, fields.ExternallyAccessedOmitted)
		writeFieldNeighbors(&out, "Other fields with no observed external access", fields.NoExternalAccessObserved, fields.NoExternalAccessObservedOmitted)
	}

	return out.String()
}

func writeFieldNeighbors(out *strings.Builder, label string, fields []analysis.FieldNeighbor, omitted int) {
	fmt.Fprintf(out, "  %s · ", label)

	if len(fields) == 0 {
		out.WriteString("none\n")
		return
	}

	for i, field := range fields {
		if i > 0 {
			out.WriteString(", ")
		}

		out.WriteString(bounded(field.Name))
	}

	if omitted > 0 {
		fmt.Fprintf(out, ", +%d more", omitted)
	}

	out.WriteByte('\n')
}

func navigationPicture(item analysis.Item) string {
	var out strings.Builder

	for _, key := range slices.Sorted(maps.Keys(item.Values)) {
		measured, ok := strings.CutSuffix(key, analysis.NavigationThresholdSuffix)
		if !ok || item.Values[key] <= 0 {
			continue
		}

		fmt.Fprintf(&out, "%snavigation[%s] %s · %s\n", prefix(item.Location), item.RuleID, measured, thresholdBar(int(item.Values[measured]), int(item.Values[key])))
	}

	return out.String()
}

func thresholdBar(v, threshold int) string {
	const barWidth = 12

	v = max(0, v)
	if threshold <= 0 {
		return strconv.Itoa(v)
	}

	filled := int(min(1, float64(v)/float64(threshold)) * barWidth)

	return strings.Repeat("━", filled) + strings.Repeat("─", barWidth-filled) + " " + strconv.Itoa(v) + " / " + strconv.Itoa(threshold)
}

func bounded(value string) string {
	const maxLabelRunes = 72

	chars := []rune(SafeText(value))
	if len(chars) > maxLabelRunes {
		return string(chars[:maxLabelRunes-1]) + "…"
	}

	return string(chars)
}
