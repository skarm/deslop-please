// Package worker consumes items from a queue.
package worker

import "example.com/shop/queue"

// Discard advances the queue position directly.
func Discard(q *queue.Queue) {
	q.Head++
}
