package cli_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/cli"
)

func TestGraphDiffTextKeepsSnapshotFieldsOnOneLine(t *testing.T) {
	t.Parallel()
	const header = `{"schemaVersion":1,"kind":"groups","status":"complete","profile":"test","nodes":[{"id":"a"},{"id":"b"}],"edges":[`
	const edge = `{"from":"a","to":"b","kind":"import","certainty":"direct","count":1,"sites":[{"origin":"example.test/a","target":"example.test/b","path":"a/new\nname.go","line":1,"column":2}]}`
	root := t.TempDir()
	writePartialOutputFiles(t, root, map[string]string{
		"before.json": header + `]}`,
		"after.json":  header + edge + `]}`,
	})
	var out, stderr bytes.Buffer
	args := []string{"graph", "diff", "--before=" + filepath.Join(root, "before.json"), "--after=" + filepath.Join(root, "after.json")}
	if code := cli.Run(t.Context(), args, &out, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("graph diff exit=%d, stderr=%q, want success", code, &stderr)
	}
	const want = "    example.test/a -> example.test/b at a/new�name.go:1:2"
	if !strings.Contains(out.String(), want) {
		t.Errorf("graph diff output = %q, want one evidence line %q", &out, want)
	}
}
