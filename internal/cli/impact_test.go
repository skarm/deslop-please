package cli_test

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/skarm/deslop-please/internal/cli"
)

func TestDiffImpactCancelsWhileWaitingForInput(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"go.mod":   "module example.test/impact\n\ngo 1.27.4\n",
		"model.go": "package impact\nfunc Save() {}\n",
	})
	started, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- cli.RunWithInput(ctx, []string{"impact", "--root=" + root, "--diff=-"},
			blockedPatchInput{started, release}, &stdout, &stderr)
	}()

	select {
	case <-started:
	case code := <-done:
		t.Fatalf("command exited before reading the patch: code=%d stderr=%s", code, &stderr)
	case <-time.After(15 * time.Second):
		t.Fatal("command did not start reading the patch")
	}
	cancel()
	select {
	case code := <-done:
		if code != 130 || stdout.Len()+stderr.Len() != 0 {
			t.Fatalf("canceled command: code=%d stdout=%q stderr=%q", code, &stdout, &stderr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("command stayed blocked reading the patch after cancellation")
	}
}

type blockedPatchInput struct {
	started chan<- struct{}
	release <-chan struct{}
}

func (r blockedPatchInput) Read([]byte) (int, error) {
	close(r.started)
	<-r.release
	return 0, io.EOF
}
