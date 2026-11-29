// Package service records and publishes counter increments.
package service

// Counter tracks an integer that increases one step at a time.
type Counter struct{ value int }

// Value returns the current count.
func (c *Counter) Value() int { return c.value }

// Increment advances the count and returns the new value.
func (c *Counter) Increment() int {
	c.value++
	return c.value
}

// Journal saves the counts recorded so far.
type Journal struct{ records []int }

// Record saves value to the journal.
func (j *Journal) Record(value int) {
	j.records = append(j.records, value)
}

// Notifier accumulates the counts it receives from the workflow.
type Notifier struct{ logged, observed []int }

// Logged records that the count was saved to the journal.
func (n *Notifier) Logged(value int) { n.logged = append(n.logged, value) }

// Observe reports value as the new count.
func (n *Notifier) Observe(value int) { n.observed = append(n.observed, value) }

// ApplyIncrement advances the count, saves it, and notifies in that order.
func ApplyIncrement(c *Counter, j *Journal, n *Notifier) {
	value := c.Increment()
	j.Record(value)
	n.Logged(value)
	n.Observe(value)
}
