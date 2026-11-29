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
		{name: "empty", wantErr: "cart is empty"},
		{name: "negative price", cart: pricing.Cart{Prices: []int{-10}}, wantErr: "negative item price"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Preview(tc.cart)
			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}
			if got != tc.want || gotErr != tc.wantErr {
				t.Fatalf("got (%d, %q), want (%d, %q)", got, gotErr, tc.want, tc.wantErr)
			}
		})
	}
}
