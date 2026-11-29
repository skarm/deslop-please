package worker_test

import (
	"testing"

	"example.com/shop/queue"
	"example.com/shop/worker"
)

func TestDiscardRemovesOnlyTheNextItem(t *testing.T) {
	t.Parallel()
	input := []int{10, 20}
	q := queue.New(input...)
	input[1] = 30

	worker.Discard(q)
	if got, ok := q.Pop(); !ok || got != 20 {
		t.Fatalf("Pop after Discard = (%d, %t), want (20, true)", got, ok)
	}

	worker.Discard(q)
	worker.Discard(q)
	if _, ok := q.Pop(); ok {
		t.Fatal("Discard on an empty queue made an item available")
	}
}
