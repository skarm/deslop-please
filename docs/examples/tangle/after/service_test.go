package service

import (
	"slices"
	"testing"
)

func TestApplyIncrementPublishesEachNewValue(t *testing.T) {
	t.Parallel()
	var counter Counter
	var journal Journal
	var notifier Notifier
	for _, want := range [][]int{{1}, {1, 2}} {
		value := want[len(want)-1]
		ApplyIncrement(&counter, &journal, &notifier)
		if got := counter.Value(); got != value {
			t.Errorf("counter after increment %d = %d, want %d", value, got, value)
		}
		if !slices.Equal(journal.records, want) || !slices.Equal(notifier.logged, want) || !slices.Equal(notifier.observed, want) {
			t.Errorf("increment %d: records=%v logged=%v observed=%v, want %v in each", value, journal.records, notifier.logged, notifier.observed, want)
		}
	}
}
