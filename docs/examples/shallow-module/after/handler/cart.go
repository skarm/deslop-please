// Package handler exposes a price preview to callers.
package handler

import "example.com/shop/pricing"

// Preview returns the quoted price in cents for the given cart.
func Preview(cart pricing.Cart) (int, error) {
	return cart.Quote()
}
