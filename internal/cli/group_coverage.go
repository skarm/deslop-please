package cli

import (
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

type groupCoverageDiff struct {
	Before           *rules.GroupCoverage `json:"before,omitempty"`
	After            *rules.GroupCoverage `json:"after,omitempty"`
	UngroupedChanges *ungroupedChanges    `json:"ungroupedChanges,omitempty"`
}

type ungroupedChanges struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

func validateGroupCoverage(coverage *rules.GroupCoverage) error {
	if coverage == nil {
		return nil
	}

	packages := coverage.UngroupedPackages
	if packages == nil || coverage.GroupedPackages < 0 || coverage.GroupedPackages > math.MaxInt-len(packages) {
		return errors.New("group graph snapshot has invalid group coverage")
	}

	slices.Sort(packages)

	for i, path := range packages {
		if path == "" || i > 0 && path == packages[i-1] {
			return errors.New("group graph coverage contains an empty or duplicate ungrouped package path")
		}
	}

	return nil
}

func diffGroupCoverage(before, after *rules.GroupCoverage) *groupCoverageDiff {
	if before == nil && after == nil {
		return nil
	}

	diff := &groupCoverageDiff{Before: before, After: after}
	if before != nil && after != nil {
		diff.UngroupedChanges = &ungroupedChanges{
			Added:   newUngroupedPackages(after.UngroupedPackages, before.UngroupedPackages),
			Removed: newUngroupedPackages(before.UngroupedPackages, after.UngroupedPackages),
		}
	}

	return diff
}

func newUngroupedPackages(packages, other []string) []string {
	added := make([]string, 0)

	for _, path := range packages {
		if _, exists := slices.BinarySearch(other, path); !exists {
			added = append(added, path)
		}
	}

	return added
}

func groupCoverageSummary(coverage rules.GroupCoverage) string {
	return fmt.Sprintf("%d of %d packages grouped", coverage.GroupedPackages, coverage.GroupedPackages+len(coverage.UngroupedPackages))
}

func writeDOTGroupCoverage(w io.Writer, coverage rules.GroupCoverage) error {
	if _, err := fmt.Fprintf(w, "// Group coverage · %s\n", groupCoverageSummary(coverage)); err != nil {
		return err
	}

	for _, path := range coverage.UngroupedPackages {
		if _, err := fmt.Fprintf(w, "// Ungrouped package %s\n", report.SafeText(path)); err != nil {
			return err
		}
	}

	return nil
}

func (d *groupCoverageDiff) writeText(printf func(string, ...any)) {
	if d == nil {
		printf("Group coverage unavailable in both snapshots\n")
		return
	}

	for _, side := range []struct {
		label    string
		coverage *rules.GroupCoverage
	}{{"before", d.Before}, {"after", d.After}} {
		if side.coverage == nil {
			printf("Group coverage %s · unavailable\n", side.label)
			continue
		}

		printf("Group coverage %s · %s\n", side.label, groupCoverageSummary(*side.coverage))

		if d.UngroupedChanges == nil {
			for _, path := range side.coverage.UngroupedPackages {
				printf("    Ungrouped package %s\n", report.SafeText(path))
			}
		}
	}

	if d.UngroupedChanges == nil {
		return
	}

	changes := d.UngroupedChanges
	printf("Ungrouped packages · %d added · %d removed\n", len(changes.Added), len(changes.Removed))

	for _, path := range d.After.UngroupedPackages {
		marker := " "
		if _, added := slices.BinarySearch(changes.Added, path); added {
			marker = "+"
		}

		printf("    %s %s\n", marker, report.SafeText(path))
	}

	for _, path := range changes.Removed {
		printf("    - %s\n", report.SafeText(path))
	}
}
