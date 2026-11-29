// Package queue stores items in insertion order.
package queue

// Queue stores items and tracks the position of the next item.
type Queue struct {
	Items []int
	Head  int
}

// Pop removes the next item and reports whether the queue contained one.
func (q *Queue) Pop() (int, bool) {
	if q.Head >= len(q.Items) {
		return 0, false
	}
	n := q.Items[q.Head]
	q.Head++
	return n, true
}
