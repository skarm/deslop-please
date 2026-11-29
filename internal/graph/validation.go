package graph

import (
	"fmt"
	"math"
)

// Validator checks graph observations and limits without retaining source sites
// or constructing a snapshot.
type Validator struct {
	observationRules
	counts map[EdgeKey]int
}

// NewValidator uses the same profile and graph limits as [NewBuilder].
func NewValidator(profile string, limits Limits) (*Validator, error) {
	rules, err := newObservationRules(profile, limits)
	if err != nil {
		return nil, err
	}

	return &Validator{observationRules: rules, counts: make(map[EdgeKey]int)}, nil
}

// AddEdge validates and counts an observation of a typed relationship.
func (v *Validator) AddEdge(key EdgeKey, site Site) error {
	var sites []Site
	if site != (Site{}) {
		sites = []Site{site}
	}

	if err := v.validateEdge(key, 1, sites); err != nil {
		return err
	}

	count := v.counts[key]
	if count == 0 && len(v.counts) >= v.limits.Edges {
		return fmt.Errorf("%w: edges", ErrLimit)
	}

	if count == math.MaxInt {
		return fmt.Errorf("%w: edge observations", ErrLimit)
	}

	v.counts[key] = count + 1

	return nil
}
