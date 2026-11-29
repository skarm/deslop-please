// Package model encodes values for display.
package model

import "example.com/layer/domain/contracts"

// Encode returns the value supplied by spec.
func Encode(spec contracts.Spec) int { return spec.Value }
