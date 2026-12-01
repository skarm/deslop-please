package cli_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/skarm/deslop-please/internal/cli"
)

func TestDiffImpactRejectsReadErrorAfterCompleteHunk(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"go.mod":   "module example.test/impact\n\ngo 1.27.4\n",
		"model.go": "package impact\nfunc Save() { println(2) }\n",
	})
	const patch = "diff --git a/model.go b/model.go\n--- a/model.go\n+++ b/model.go\n@@ -2 +2 @@\n-" +
		"func Save() { println(1) }\n+func Save() { println(2) }\n"
	args := []string{"impact", "--root=" + root, "--diff=-", "--format=json"}
	var stdout, stderr bytes.Buffer
	if code := cli.RunWithInput(t.Context(), args, strings.NewReader(patch), &stdout, &stderr); code != 0 || stderr.Len() != 0 ||
		!strings.Contains(stdout.String(), "example.test/impact#func:Save") {
		t.Fatalf("complete patch: exit=%d, stdout=%q, stderr=%q, want impact for Save", code, &stdout, &stderr)
	}

	stdout.Reset()
	stderr.Reset()
	interrupted := io.MultiReader(strings.NewReader(patch), iotest.ErrReader(io.ErrUnexpectedEOF))
	if code := cli.RunWithInput(t.Context(), args, interrupted, &stdout, &stderr); code != 2 || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), "cannot read Git patch") {
		t.Fatalf("patch read failure: exit=%d, stdout=%q, stderr=%q, want a read diagnostic and no report", code, &stdout, &stderr)
	}
}

func TestDiffImpactCancelsWhileWaitingForInput(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"go.mod":   "module example.test/impact\n\ngo 1.27.4\n",
		"model.go": "package impact\nfunc Save() {}\n",
	})
	reader := blockedPatchInput{
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		finished: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(t.Context())
	var stdout, stderr bytes.Buffer
	var code int
	done := make(chan struct{})
	go func() {
		defer close(done)
		code = cli.RunWithInput(ctx, []string{"impact", "--root=" + root, "--diff=-"}, reader, &stdout, &stderr)
	}()
	t.Cleanup(func() {
		cancel()
		close(reader.release)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("command did not exit after cancellation and release of its input")
		}
		select {
		case <-reader.started:
			select {
			case <-reader.finished:
			case <-time.After(5 * time.Second):
				t.Error("patch read did not return after release")
			}
		default:
		}
	})

	select {
	case <-reader.started:
	case <-done:
		t.Fatalf("command exited before reading the patch: code=%d stderr=%s", code, &stderr)
	case <-time.After(15 * time.Second):
		t.Fatal("command did not start reading the patch")
	}
	cancel()
	select {
	case <-done:
		if code != 130 || stdout.Len()+stderr.Len() != 0 {
			t.Fatalf("canceled command: code=%d stdout=%q stderr=%q", code, &stdout, &stderr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("command stayed blocked reading the patch after cancellation")
	}
}

type blockedPatchInput struct {
	started  chan struct{}
	release  chan struct{}
	finished chan struct{}
}

func (r blockedPatchInput) Read([]byte) (int, error) {
	defer close(r.finished)
	close(r.started)
	<-r.release
	return 0, io.EOF
}
