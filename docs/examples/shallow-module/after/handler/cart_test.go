package handler

import (
	"testing"

	"example.com/shop/pricing"
)

func TestPreview(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cart    pricing.Cart
		want    int
		wantErr string
	}{
		{name: "shipping", cart: pricing.Cart{Prices: []int{100, 900}}, want: 1650},
		{name: "member pickup", cart: pricing.Cart{Prices: []int{100, 900}, Member: true, Pickup: true}, want: 1045},
		{name: "rounds down", cart: pricing.Cart{Prices: []int{2}, Pickup: true}, want: 50},
		{name: "rounds up", cart: pricing.Cart{Prices: []int{3}, Pickup: true}, want: 55},
		{name: "empty", wantErr: "cart is empty"},
		{name: "negative price", cart: pricing.Cart{Prices: []int{-10}}, wantErr: "negative item price"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Preview(tc.cart)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("Preview(%+v) returned unexpected error %q", tc.cart, err)
				}
			} else if err == nil || err.Error() != tc.wantErr {
				t.Errorf("Preview(%+v) returned %v, want error %q", tc.cart, err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("Preview(%+v) = %d cents, want %d", tc.cart, got, tc.want)
			}
		})
	}
}
