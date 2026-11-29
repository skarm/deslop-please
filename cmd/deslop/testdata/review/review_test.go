package review

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

func TestRemoveContract(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		fn   func(context.Context, func() error) error
		want error
	}{
		{"strict missing", RemoveStrict, fs.ErrNotExist},
		{"idempotent missing", Remove, nil},
	} {
		got := test.fn(t.Context(), func() error { return fmt.Errorf("remove item: %w", fs.ErrNotExist) })
		if !errors.Is(got, test.want) {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
		got = test.fn(t.Context(), func() error { return fmt.Errorf("remove item: %w", fs.ErrPermission) })
		if !errors.Is(got, fs.ErrPermission) {
			t.Errorf("%s dropped permission failure: %v", test.name, got)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got = test.fn(ctx, func() error { t.Fatal("attempted removal after cancellation"); return nil })
		if !errors.Is(got, context.Canceled) {
			t.Errorf("%s lost cancellation: %v", test.name, got)
		}
	}
}

func TestAuditPreservesResult(t *testing.T) {
	t.Parallel()
	var observed error
	err := RemoveWithAudit(t.Context(), func() error { return fs.ErrPermission }, func(err error) { observed = err })
	if !errors.Is(observed, fs.ErrPermission) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("audit or caller lost failure: %v, %v", observed, err)
	}
}
