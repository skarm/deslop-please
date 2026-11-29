// Package handler exposes a price preview to callers.
package handler

import "example.com/shop/pricing"

// Preview returns the quoted price in cents for the given cart.
func Preview(cart pricing.Cart) (int, error) {
	if err := cart.Validate(); err != nil {
		return 0, err
	}
	subtotal := cart.Subtotal()
	net := subtotal - cart.Discount(subtotal)
	shipping := cart.Shipping()
	packing := cart.Packing()
	tax := cart.Tax(net)
	total := cart.Total(net, tax, shipping, packing)
	return cart.Round(total), nil
}
