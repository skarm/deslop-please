// Package pricing calculates cart prices in cents.
package pricing

import "errors"

// Cart holds item prices in cents and the choices that affect the quote.
type Cart struct {
	Prices []int
	Pickup bool
	Member bool
}

func (c Cart) validate() error {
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

func (c Cart) subtotal() int {
	total := 0
	for _, price := range c.Prices {
		total += price
	}
	return total
}

func (c Cart) discount(subtotal int) int {
	if c.Member {
		return subtotal / 10
	}
	return 0
}

func (c Cart) shipping() int {
	if c.Pickup {
		return 0
	}
	return 500
}

func (c Cart) packing() int {
	return len(c.Prices) * 50
}

func (c Cart) tax(net int) int {
	return net * 5 / 100
}

func (c Cart) total(net, tax, shipping, packing int) int {
	return net + tax + shipping + packing
}

func (c Cart) round(total int) int {
	return (total + 2) / 5 * 5
}

// Quote validates the cart and returns its rounded total in cents.
func (c Cart) Quote() (int, error) {
	if err := c.validate(); err != nil {
		return 0, err
	}
	subtotal := c.subtotal()
	net := subtotal - c.discount(subtotal)
	shipping := c.shipping()
	packing := c.packing()
	tax := c.tax(net)
	total := c.total(net, tax, shipping, packing)
	return c.round(total), nil
}
