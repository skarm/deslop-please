package review

import (
	"context"
	"errors"
	"io/fs"
)

// Count returns the number of distinct entries. Its iteration uses
// [the current deduplication implementation], referenced here for maintainers.
//
// The caller retains ownership of the input slice. The slice may contain
// duplicates and it may be nil. This operation works on a single snapshot
// of the entries supplied by the caller, who controls concurrent mutation.
// ARCHITECTURE_REVIEW_COMMENT_SENTINEL
//
// [the current deduplication implementation]: https://pkg.go.dev/example.test/review#count
func Count(entries []int) int { return count(entries) }

func count(entries []int) int {
	seen := make(map[int]struct{})
	for _, n := range entries {
		seen[n] = struct{}{}
	}
	return len(seen)
}

func RemoveStrict(ctx context.Context, remove func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return remove()
}

// Remove ensures that the item is absent. Cancellation and failures that
// prevent removal retain their original errors.
func Remove(ctx context.Context, remove func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := remove()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func RemoveWithAudit(ctx context.Context, remove func() error, audit func(error)) error {
	err := Remove(ctx, remove)
	audit(err)
	return err
}
