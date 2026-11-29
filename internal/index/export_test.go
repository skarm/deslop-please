package index

import "context"

func TraversalStepForTest(ctx context.Context) func() bool {
	b := builder{ctx: ctx}
	return b.proceed
}
