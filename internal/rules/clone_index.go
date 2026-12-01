package rules

import (
	"context"
	"errors"
)

const (
	maxCloneIndexBytes    = 64 << 20
	maxCloneSearchWindows = 250_000
)

// cloneFormIndex uses the whole canonical form as a hash-map key. Go verifies
// key equality after hashing, so equal hashes alone cannot establish a clone.
type cloneFormIndex struct {
	forms map[string]*cloneForm
	bytes int
}

type cloneForm struct {
	canonical string
	sites     []cloneOccurrence
}

var errCloneIndexBudget = errors.New("clone index memory budget exceeded")

func (i *cloneFormIndex) add(canonical []byte, site cloneOccurrence) error {
	form := i.forms[string(canonical)]
	// Reserve room for growth of each occurrence slice and for each map entry.
	reserve := 64
	if form == nil {
		reserve += len(canonical) + 128
	}

	if reserve > maxCloneIndexBytes-i.bytes {
		return errCloneIndexBudget
	}

	i.bytes += reserve
	if form == nil {
		if i.forms == nil {
			i.forms = make(map[string]*cloneForm)
		}

		key := string(canonical)
		form = &cloneForm{canonical: key}
		i.forms[key] = form
	}

	form.sites = append(form.sites, site)

	return nil
}

func visitCloneWindows(ctx context.Context, block, statements, minLength, maxLength int, visit func(cloneOccurrence) error) error {
	for start := 0; start+minLength <= statements; start++ {
		for end := start + minLength; end <= min(start+maxLength, statements); end++ {
			if err := ctx.Err(); err != nil {
				return err
			}

			if err := visit(cloneOccurrence{block, start, end}); err != nil {
				return err
			}
		}
	}

	return nil
}
