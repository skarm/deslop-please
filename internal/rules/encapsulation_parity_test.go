package rules_test

import (
	"encoding/json/jsontext"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/rules"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
)

func TestFieldLeakTupleSlotProvenanceAcrossRelocatedWrappers(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"queue/state.go": `package queue
type Queue struct { items []int; head int; copied int; kept int }
func (q *Queue) Work() { q.items[0]++; q.head++; q.copied += q.kept }
`,
		"queue/access.go": `package queue
func (q *Queue) Parts() ([]int, *int) {
	head, items := &q.head, q.items
	return items, head
}
func (q Queue) CopyAddress() *int { return &q.copied }
`,
		"bridge/first.go": `package bridge
import "example.test/p/queue"
func From(q *queue.Queue) ([]int, *int) { return q.Parts() }
`,
		"bridge/second.go": `package bridge
import "example.test/p/queue"
func Relay(q *queue.Queue) ([]int, *int) { return From(q) }
`,
		"client/client.go": `package client
import (
	"example.test/p/bridge"
	"example.test/p/queue"
)
func Use(q *queue.Queue) {
	items, head := bridge.Relay(q)
	items[0]++
	(*head)++
}
func CopyOnly(q *queue.Queue) { (*q.CopyAddress())++ }
func Reassigned(q *queue.Queue, items []int) {
	_, head := bridge.Relay(q)
	head = &items[0]
	(*head)++
}
func Unknown(q *queue.Queue, call func()) {
	items, _ := bridge.Relay(q)
	call()
	items[0]++
}
func Replaced(q *queue.Queue) {
	items, _ := bridge.Relay(q)
	*q = queue.Queue{}
	items[0]++
}
func ReadOnly(q *queue.Queue) int {
	_, head := bridge.Relay(q)
	return *head
}
`,
	})
	for _, preset := range []jsontext.Value{nil, jsontext.Value(`{"profile":"upstream"}`)} {
		got, _, _, err := rules.Encapsulation(t.Context(), "field-leak", i, config.Config{}, preset)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 {
			t.Fatalf("%s: got %v", preset, got)
		}
		for _, want := range []struct {
			field string
			line  int
		}{{"items", 8}, {"head", 9}} {
			at := slices.IndexFunc(got, func(f analysis.Finding) bool {
				return strings.HasSuffix(f.Subject, "Queue."+want.field)
			})
			if at < 0 {
				t.Errorf("%s: missing field %s", preset, want.field)
				continue
			}
			f := got[at]
			if f.Location == nil || f.Location.Path != "client/client.go" || f.Location.Line != want.line ||
				f.Metrics["confirmedStorageWrites"] != 1 {
				t.Errorf("%s: wrong storage evidence for %s: %+v", preset, want.field, f)
			}
			if !slices.ContainsFunc(f.Evidence, func(e analysis.Evidence) bool {
				return e.Kind == "field-read-write" && strings.HasSuffix(e.Subject, "#func:Use") &&
					strings.Contains(e.Reason, "#func:Relay → ") && strings.Contains(e.Reason, "#func:From → ") &&
					strings.HasSuffix(e.Reason, "#method:Queue.Parts")
			}) {
				t.Errorf("%s: no proof of the selected tuple result through all wrappers: %+v", preset, f.Evidence)
			}
		}
	}
}

func TestUpstreamFieldLeakRequiresWorkingAndValueBearingKeptField(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"queue/state.go": `package queue
type Open struct { Head int; Data []int; marker [0]byte }
func (q *Open) Work() { q.Head++; q.Data[0]++ }

type Idle struct { Data []int; kept int }
func (q *Idle) SetData(v []int) { q.Data = v }

type Held struct { Data []int; kept int }
func (q *Held) Work() int { return len(q.Data) + q.kept }
`,
		"client/client.go": `package client
import "example.test/p/queue"
func Touch(open *queue.Open, idle *queue.Idle, held *queue.Held) {
	_ = open.Head
	open.Data[0]++
	idle.Data[0]++
	held.Data[0]++
}
`,
	})
	for _, mode := range []struct {
		options jsontext.Value
		wanted  string
	}{{nil, "#type:Open.Data"}, {jsontext.Value(`{"profile":"upstream"}`), "#type:Held.Data"}} {
		f, _, _, err := rules.Encapsulation(t.Context(), "field-leak", i, config.Config{}, mode.options)
		if err != nil || len(f) != 1 || !strings.HasSuffix(f[0].Subject, mode.wanted) {
			t.Fatalf("%s: findings=%+v; err=%v", mode.options, f, err)
		}
		if len(mode.options) != 0 && !slices.ContainsFunc(f[0].Evidence, func(e analysis.Evidence) bool {
			return e.Kind == "kept-representation-field" && strings.HasSuffix(e.Target, "#type:Held.kept")
		}) {
			t.Errorf("missing evidence about the value-bearing retained field: %+v", f[0].Evidence)
		}
	}
}

func TestUpstreamFieldLeakExemptsOnlyProvenSCCPeers(t *testing.T) {
	t.Parallel()
	i := encapsulationFixture(t, map[string]string{
		"q/q.go": `package q
type Queue struct { InGroup, Direct, TestOnly []int; kept int }
func (q *Queue) Work(p *Peer) { p.Observe(); q.InGroup[0]++; q.Direct[0]++; q.TestOnly[0]++ }
type Peer struct{}
func (p *Peer) Write(q *Queue) { q.InGroup[0]++ }
func (p *Peer) Observe() {}
func Outside(q *Queue) { q.Direct[0]++ }
`,
		"q/q_test.go": `package q
func testingOnly(q *Queue) { q.TestOnly[0]++ }
`,
	})
	for _, mode := range []struct {
		options jsontext.Value
		want    []string
	}{
		{nil, nil},
		{jsontext.Value(`{"boundary":"owner"}`), []string{"Queue.Direct", "Queue.InGroup"}},
		{jsontext.Value(`{"profile":"upstream"}`), []string{"Queue.Direct"}},
	} {
		findings, _, _, err := rules.Encapsulation(t.Context(), "field-leak", i, config.Config{}, mode.options)
		if err != nil {
			t.Fatal(err)
		}
		subjects := make([]string, 0, len(findings))
		for _, finding := range findings {
			subjects = append(subjects, strings.TrimPrefix(finding.Subject, "example.test/p/q#type:"))
			if finding.Location == nil || finding.Location.Path != "q/q.go" {
				t.Fatalf("test-only access escaped filtering: %+v", finding)
			}
		}
		slices.Sort(subjects)
		if !slices.Equal(subjects, mode.want) {
			t.Errorf("%s: got %v, want %v", mode.options, subjects, mode.want)
		}
	}
}
