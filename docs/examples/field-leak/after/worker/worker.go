// Package worker consumes items from a queue.
package worker

import "example.com/shop/queue"

// Discard removes the next item if one is available.
func Discard(q *queue.Queue) {
	q.Pop()
}
