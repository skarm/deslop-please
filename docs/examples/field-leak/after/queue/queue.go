// Package queue stores items in insertion order.
package queue

import "slices"

// Queue stores items and tracks the position of the next item.
type Queue struct {
	items []int
	head  int
}

// New creates a queue with its own copy of items.
func New(items ...int) *Queue {
	return &Queue{items: slices.Clone(items)}
}

// Pop removes the next item and reports whether the queue contained one.
func (q *Queue) Pop() (int, bool) {
	if q.head >= len(q.items) {
		return 0, false
	}
	n := q.items[q.head]
	q.head++
	return n, true
}
