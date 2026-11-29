// Package pricing calculates cart prices in cents.
package pricing

import "errors"

// Cart holds item prices in cents and the choices that affect the quote.
type Cart struct {
	Prices []int
	Pickup bool
	Member bool
}

// Validate checks that the cart has items and each price is nonnegative.
func (c Cart) Validate() error {
	if len(c.Prices) == 0 {
		return errors.New("cart is empty")
	}
	for _, price := range c.Prices {
		if price < 0 {
			return errors.New("negative item price")
		}
	}
	return nil
}

// Subtotal sums the item prices.
func (c Cart) Subtotal() int {
	total := 0
	for _, price := range c.Prices {
		total += price
	}
	return total
}

// Discount returns the membership discount calculated from subtotal.
func (c Cart) Discount(subtotal int) int {
	if c.Member {
		return subtotal / 10
	}
	return 0
}

// Shipping returns the shipping charge for the selected delivery method.
func (c Cart) Shipping() int {
	if c.Pickup {
		return 0
	}
	return 500
}

// Packing returns the total charge for packing the items.
func (c Cart) Packing() int {
	return len(c.Prices) * 50
}

// Tax returns the tax on the discounted item price.
func (c Cart) Tax(net int) int {
	return net * 5 / 100
}

// Total adds the discounted price, tax, and fees.
func (c Cart) Total(net, tax, shipping, packing int) int {
	return net + tax + shipping + packing
}

// Round rounds the total to the nearest five cents.
func (c Cart) Round(total int) int {
	return (total + 2) / 5 * 5
}
