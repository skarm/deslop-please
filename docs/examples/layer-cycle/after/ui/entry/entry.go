// Package entry adapts user input for the domain model.
package entry

import (
	"example.com/layer/domain/contracts"
	"example.com/layer/domain/model"
)

// Display encodes a value for display.
func Display(value int) int {
	return model.Encode(contracts.Spec{Value: value})
}
