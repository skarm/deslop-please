package review

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"testing"
)

func TestCountPreservesTheInput(t *testing.T) {
	t.Parallel()
	if got := Count(nil); got != 0 {
		t.Errorf("Count(nil) = %d, want 0", got)
	}
	input := []int{9, 2, 9, 4, 2}
	if got := Count(input); got != 3 {
		t.Errorf("Count(%v) = %d, want 3 distinct entries", input, got)
	}
	if want := []int{9, 2, 9, 4, 2}; !slices.Equal(input, want) {
		t.Errorf("Count changed the caller's input to %v, want %v", input, want)
	}
}

func TestRemoveContract(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		fn   func(context.Context, func() error) error
		want error
	}{
		{"strict_remove", RemoveStrict, fs.ErrNotExist},
		{"idempotent_remove", Remove, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			got := test.fn(t.Context(), func() error { calls++; return nil })
			if got != nil || calls != 1 {
				t.Errorf("successful removal = %v after %d calls, want nil after one call", got, calls)
			}
			got = test.fn(t.Context(), func() error { return fmt.Errorf("remove item: %w", fs.ErrNotExist) })
			if !errors.Is(got, test.want) {
				t.Errorf("missing item: got %v, want %v", got, test.want)
			}
			got = test.fn(t.Context(), func() error { return fmt.Errorf("remove item: %w", fs.ErrPermission) })
			if !errors.Is(got, fs.ErrPermission) {
				t.Errorf("permission failure: got %v, want ErrPermission", got)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			calls = 0
			got = test.fn(ctx, func() error { calls++; return nil })
			if !errors.Is(got, context.Canceled) || calls != 0 {
				t.Errorf("canceled removal = %v after %d calls, want context.Canceled without calling remove", got, calls)
			}
		})
	}
}

func TestAuditPreservesResult(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		removeErr, want error
	}{
		{name: "removed"},
		{name: "already_absent", removeErr: fs.ErrNotExist},
		{name: "permission_failure", removeErr: fs.ErrPermission, want: fs.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var operations []string
			var observed []error
			err := RemoveWithAudit(t.Context(), func() error {
				operations = append(operations, "remove")
				return tc.removeErr
			}, func(err error) {
				operations = append(operations, "audit")
				observed = append(observed, err)
			})
			if want := []string{"remove", "audit"}; !slices.Equal(operations, want) {
				t.Errorf("operation order = %v, want %v", operations, want)
			}
			if len(observed) != 1 || !errors.Is(observed[0], tc.want) || !errors.Is(err, tc.want) {
				t.Fatalf("observed errors = %v, returned error = %v; want one audit with %v and the same result for the caller", observed, err, tc.want)
			}
		})
	}
}
