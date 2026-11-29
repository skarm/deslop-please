package rules_test

import (
	"encoding/json/jsontext"
	"slices"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/rules"
)

const fieldLeakRule = "field-leak"

func TestFieldLeakGenericIndexedStorage(t *testing.T) {
	t.Parallel()

	i := encapsulationFixture(t, map[string]string{
		"model/model.go": `package model
type SliceBox[S ~[]int] struct { Items S }
type MapBox[M ~map[int]int] struct { Items M }
type RefBox[S ~[]int | ~*[1]int] struct { Items S }
type MixedBox[S ~[]int | ~[1]int] struct { Items S }
type Narrow interface { ~[]int | ~[1]int; ~[]int }
type NarrowBox[S Narrow] struct { Items S }
`,
		"client/client.go": `package client
import "example.test/p/model"
func Slice[S ~[]int](q model.SliceBox[S]) { q.Items[0] = 1 }
func Map[M ~map[int]int](q model.MapBox[M]) { q.Items[0] = 1 }
func Reference[S ~[]int | ~*[1]int](q model.RefBox[S]) { q.Items[0] = 1 }
func Mixed[S ~[]int | ~[1]int](q model.MixedBox[S]) { q.Items[0] = 1 }
func Array(q model.MixedBox[[1]int]) { q.Items[0] = 1 }
func Intersection[S model.Narrow](q model.NarrowBox[S]) { q.Items[0] = 1 }
`,
	})
	opts := jsontext.Value(`{"representationFields":[
		"example.test/p/model#type:SliceBox.Items","example.test/p/model#type:MapBox.Items",
		"example.test/p/model#type:RefBox.Items","example.test/p/model#type:MixedBox.Items",
		"example.test/p/model#type:NarrowBox.Items"]}`)
	findings, inventory, skipped, err := rules.Encapsulation(t.Context(), fieldLeakRule, i, config.Config{}, opts)
	if err != nil || skipped || len(findings) != 4 {
		t.Fatalf("findings = %+v, skipped = %t, error = %v", findings, skipped, err)
	}

	for _, entry := range findings {
		if entry.Metrics["confirmedStorageWrites"] != 1 {
			t.Errorf("unexpected storage writes for %s: %v", entry.Subject, entry.Metrics)
		}
	}

	if !slices.ContainsFunc(inventory, func(item analysis.Item) bool {
		return item.Subject == "example.test/p/model#type:MixedBox.Items" && item.Kind == "field-write" &&
			item.Values["accesses"] == 2 && item.Values["confirmedStorageWrites"] == 0
	}) {
		t.Errorf("mixed and array writes have no conservative inventory: %+v", inventory)
	}
}

func TestFieldLeakBaselineTracksConfirmedStorage(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, mutation, options string }{
		{"write", "s.N = 1", `{}`},
		{"address", "_ = &s.N", `{"profile":"upstream"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := config.Config{Rules: map[string]config.Rule{fieldLeakRule: {Options: jsontext.Value(tc.options)}}}
			selected, err := rules.Select(cfg, []string{fieldLeakRule}, nil)
			if err != nil {
				t.Fatal(err)
			}

			p := &project.Project{Profile: project.Profile{ID: "fixture"}, Complete: true}
			scan := func(second string) analysis.Report {
				t.Helper()

				i := encapsulationFixture(t, map[string]string{
					"model/model.go": `package model
type State struct { N int; other int }
func (s *State) Reset() { s.N = 0; s.other++ }
`,
					"client/client.go": `package client
import "example.test/p/model"
func First(s *model.State) { ` + tc.mutation + ` }
func Second(s ` + second + `model.State) { ` + tc.mutation + ` }
`,
				})
				r := analysis.NewReport("fixture")
				if err := rules.SetDiagnosticScope(&r.Coverage, p, cfg, selected); err != nil {
					t.Fatal(err)
				}
				if err := rules.Evaluate(t.Context(), &r, rules.Snapshot{Project: p, Index: i}, cfg, selected, 1); err != nil {
					t.Fatal(err)
				}
				if err := r.Normalize(); err != nil {
					t.Fatal(err)
				}
				if len(r.Findings) != 1 {
					t.Fatalf("unexpected report: %+v", r)
				}

				return r
			}

			before := scan("")
			saved, err := baseline.Create(before)
			if err != nil {
				t.Fatal(err)
			}

			after := scan("*")
			if err := saved.Apply(t.Context(), &after); err != nil {
				t.Fatal(err)
			}

			finding := after.Findings[0]
			if finding.Baseline != analysis.BaselineWorsened || finding.BaselineEvidence == nil ||
				finding.BaselineEvidence.Added != 1 || finding.BaselineEvidence.Removed != 0 {
				t.Errorf("same access becoming a storage access: %+v", finding)
			}

			oldRules := slices.Clone(selected)
			oldRules[0].Version = "1"
			var oldCoverage analysis.Coverage
			if err := rules.SetDiagnosticScope(&oldCoverage, p, cfg, oldRules); err != nil {
				t.Fatal(err)
			}

			old := saved
			old.Scope = oldCoverage.Fingerprint
			if err := old.Apply(t.Context(), &after); err == nil {
				t.Error("previous field-leak evidence format was reported comparable")
			}
		})
	}
}
