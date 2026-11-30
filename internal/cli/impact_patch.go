package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/inputfile"
)

type patchEdit struct {
	Path      string `json:"path"`
	Line      int    `json:"line"`
	LineCount int    `json:"lineCount"`
	Deleted   bool   `json:"deleted,omitempty"`
}

func readImpactPatch(ctx context.Context, name string, in io.Reader) ([]patchEdit, error) {
	if name != "-" {
		file, err := inputfile.Open(name)
		if err != nil {
			return nil, errors.New("cannot open Git patch as a regular file")
		}
		defer func() { _ = file.Close() }()

		return parseImpactPatch(ctx, file)
	}

	if in == nil {
		return nil, errors.New("impact --diff=- requires an input stream")
	}

	// An inherited stdin descriptor can be blocked in a read that has no
	// deadline support. The command can still exit when its context expires.
	type result struct {
		edits []patchEdit
		err   error
	}

	done := make(chan result, 1)

	go func() {
		edits, err := parseImpactPatch(ctx, in)
		done <- result{edits, err}
	}()

	select {
	case completed := <-done:
		return completed.edits, completed.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type patchHunk struct {
	old, new int
	next     int
	first    int
}

func (h *patchHunk) consume(line string) bool {
	if line == "" {
		return false
	}

	switch line[0] {
	case ' ':
		h.old--
		h.new--
		h.next++
	case '-':
		h.old--
	case '+':
		h.new--
		h.next++
	default:
		return false
	}

	return h.old >= 0 && h.new >= 0
}

func (h *patchHunk) flush(edits []patchEdit, file string, deleted bool) []patchEdit {
	if h.first != 0 && path.Ext(file) == ".go" {
		line, count := h.first, h.next-h.first
		if count == 0 {
			line-- // A deletion is positioned after this line in the current file.
		}

		edits = append(edits, patchEdit{Path: file, Line: line, LineCount: count, Deleted: deleted})
	}

	h.first = 0

	return edits
}

func (h *patchHunk) readLine(line, file string, deleted bool, edits []patchEdit) ([]patchEdit, error) {
	if strings.HasPrefix(line, " ") {
		edits = h.flush(edits, file, deleted)
	} else if h.first == 0 {
		h.first = h.next
	}

	if !h.consume(line) {
		return nil, errors.New("invalid Git patch hunk body")
	}

	if h.old == 0 && h.new == 0 {
		edits = h.flush(edits, file, deleted)
	}

	return edits, nil
}

type impactPatchParser struct {
	hunk      patchHunk
	edits     []patchEdit
	oldFile   string
	file      string
	deleted   bool
	seen      bool
	oldHeader bool
}

func (p *impactPatchParser) readLine(line string) error {
	if line == `\ No newline at end of file` {
		return nil
	}

	var err error

	if p.hunk.old != 0 || p.hunk.new != 0 {
		p.edits, err = p.hunk.readLine(line, p.file, p.deleted, p.edits)

		return err
	}

	switch {
	case strings.HasPrefix(line, "diff --git "):
		if p.oldHeader && p.file == "" {
			return errors.New("incomplete Git patch file header")
		}

		p.seen, p.deleted, p.oldHeader = true, false, false
		p.oldFile, p.file = "", ""
	case !p.seen && strings.TrimSpace(line) != "":
		return errors.New("impact --diff expects a unified Git patch")
	case !p.oldHeader && strings.HasPrefix(line, "--- "):
		p.oldFile, err = patchPath(line[4:], "a/")
		p.oldHeader = true
	case p.oldHeader && p.file == "" && strings.HasPrefix(line, "+++ "):
		if line[4:] != "/dev/null" {
			p.file, err = patchPath(line[4:], "b/")

			return err
		}

		if p.oldFile == "" {
			return errors.New("git patch has no source or destination path")
		}

		p.file, p.deleted = p.oldFile, true
	case strings.HasPrefix(line, "@@"):
		if p.file == "" {
			return errors.New("git patch hunk has no file header")
		}

		p.hunk, err = parsePatchHunk(line)
	case (p.oldHeader || strings.HasPrefix(line, "+")) && strings.TrimSpace(line) != "":
		return errors.New("unexpected data outside a Git patch hunk")
	}

	return err
}

func parseImpactPatch(ctx context.Context, in io.Reader) ([]patchEdit, error) {
	const maxPatchBytes = 16 << 20

	limited := &io.LimitedReader{R: in, N: maxPatchBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(nil, maxPatchBytes+1)

	var parser impactPatchParser

	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := parser.readLine(scanner.Text()); err != nil {
			return nil, err
		}
	}

	switch {
	case limited.N == 0:
		return nil, fmt.Errorf("git patch exceeds %d MiB", maxPatchBytes>>20)
	case scanner.Err() != nil:
		return nil, errors.New("cannot read Git patch")
	case parser.hunk.old != 0 || parser.hunk.new != 0:
		return nil, errors.New("truncated Git patch hunk")
	case parser.oldHeader && parser.file == "":
		return nil, errors.New("incomplete Git patch file header")
	default:
		return parser.edits, ctx.Err()
	}
}

func patchPath(value, prefix string) (string, error) {
	if value == "/dev/null" {
		return "", nil
	}

	value = strings.TrimSuffix(value, "\t")
	if strings.HasPrefix(value, `"`) {
		decoded, err := strconv.Unquote(value)
		if err != nil {
			return "", errors.New("invalid quoted path in Git patch")
		}

		value = decoded
	}

	name, ok := strings.CutPrefix(value, prefix)
	if !ok || !filepath.IsLocal(filepath.FromSlash(name)) || name == "." || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") {
		return "", errors.New("git patch paths must be local and use the standard a/ and b/ prefixes")
	}

	return name, nil
}

func parsePatchHunk(line string) (patchHunk, error) {
	const invalid = "invalid Git patch hunk header"

	parts := strings.Fields(line)
	if len(parts) < 4 || parts[0] != "@@" || parts[3] != "@@" {
		return patchHunk{}, errors.New(invalid)
	}

	_, old, okOld := patchCoordinates(parts[1], "-")
	start, count, okNew := patchCoordinates(parts[2], "+")

	if !okOld || !okNew || old+count == 0 {
		return patchHunk{}, errors.New(invalid)
	}

	if count == 0 {
		start++
	}

	return patchHunk{old: old, new: count, next: start}, nil
}

func patchCoordinates(raw, prefix string) (int, int, bool) {
	value, ok := strings.CutPrefix(raw, prefix)
	if !ok {
		return 0, 0, false
	}

	line, size, specified := strings.Cut(value, ",")
	if !specified {
		size = "1"
	}

	start, startErr := strconv.ParseUint(line, 10, 30)
	count, countErr := strconv.ParseUint(size, 10, 30)

	return int(start), int(count), startErr == nil && countErr == nil && (start != 0 || count == 0)
}
