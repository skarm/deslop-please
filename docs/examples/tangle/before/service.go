// Package service records and publishes counter increments.
package service

// Counter tracks an integer that increases one step at a time.
type Counter struct{ value int }

// Value returns the current count.
func (c *Counter) Value() int { return c.value }

// Increment advances the count, saves it to the journal, and reports it.
func (c *Counter) Increment(j *Journal, n *Notifier) {
	c.value++
	j.Record(c.value, n)
	n.Observe(c)
}

// Journal saves the counts recorded so far.
type Journal struct{ records []int }

// Record saves value and notifies the caller's notifier.
func (j *Journal) Record(value int, n *Notifier) {
	j.records = append(j.records, value)
	n.Logged(value)
}

// Notifier accumulates the counts it receives from the workflow.
type Notifier struct{ logged, observed []int }

// Logged records that the count was saved to the journal.
func (n *Notifier) Logged(value int) { n.logged = append(n.logged, value) }

// Observe reports the counter's current value.
func (n *Notifier) Observe(c *Counter) { n.observed = append(n.observed, c.Value()) }
