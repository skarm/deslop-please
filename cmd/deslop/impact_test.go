package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testImpactGitPatch(t *testing.T, exe string) {
	t.Helper()
	root := t.TempDir()
	const module = "example.test/impact"
	put := func(name, text string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = root
		env := slices.DeleteFunc(cmd.Environ(), func(variable string) bool { return strings.HasPrefix(variable, "GIT_") })
		env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(root, "empty-config"))
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return out
	}
	const original = `package impact

type (
	Model struct {
		Count int
	}
	Other struct{}
)

func Compute(m Model) int { return int(m.Count) + 1 }

func (m Model) Value() int64 {
	_ = m.Count
	return int64(m.Count)
}

func Unchanged() {}
`
	put("go.mod", "module "+module+"\n\ngo 1.27.4\n")
	put("change file.go", original)
	put("removed.go", "package impact\nfunc Removed() {}\n")
	put("client/client.go", "package client\nimport \""+module+"\"\nfunc Call() int { return impact.Compute(impact.Model{}) }\n")
	git("init", "--quiet")
	git("add", "--", ".")
	git("-c", "user.name=Deslop Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Test base")
	put("change file.go", strings.NewReplacer("Count int\n", "Count int64\n", "+ 1", "+ 2", "\t_ = m.Count\n", "").Replace(original))
	put("added.go", "package impact\nfunc Added() int { return 42 }\n")
	git("add", "--", "added.go")
	if err := os.Remove(filepath.Join(root, "removed.go")); err != nil {
		t.Fatal(err)
	}
	patch := git("diff", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/", "HEAD", "--", ".")
	put("changes.patch", string(patch))

	run := func(input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"impact", "--offline"}, args...)...)
		cmd.Dir, cmd.Stdin = root, bytes.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil || stderr.Len() != 0 {
			t.Fatalf("impact %v: %v\nstdout: %s\nstderr: %s", args, err, out, &stderr)
		}
		return out
	}
	var got struct {
		Status  string
		Changes []struct {
			Symbol, Kind string
			Location     struct{ Path string }
			Dependents   []struct {
				ID      string
				Witness []string
			}
		}
		Unmapped []struct {
			Path    string
			Deleted bool
		}
	}
	output := run(patch, "--diff=-", "--format=json")
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, change := range got.Changes {
		ids = append(ids, change.Symbol)
		if change.Symbol == module+"#func:Added" {
			continue
		}
		if change.Location.Path != "change file.go" {
			t.Errorf("unexpected location for %s: %+v", change.Symbol, change.Location)
		}
	}
	wantIDs := []string{module + "#func:Added", module + "#func:Compute", module + "#method:Model.Value", module + "#type:Model"}
	if got.Status != "complete" || !slices.Equal(ids, wantIDs) {
		t.Fatalf("impact = %s %v, want complete and %v", got.Status, ids, wantIDs)
	}
	caller := module + "/client#func:Call"
	for _, at := range []int{1, 3} {
		change := got.Changes[at]
		found := false
		for _, d := range change.Dependents {
			found = found || d.ID == caller && slices.Equal(d.Witness, []string{caller, change.Symbol})
		}
		if !found {
			t.Errorf("%s is missing the direct witness from %s: %+v", change.Symbol, caller, change.Dependents)
		}
	}
	if len(got.Unmapped) != 1 || got.Unmapped[0].Path != "removed.go" || !got.Unmapped[0].Deleted {
		t.Errorf("deleted file coverage: %+v", got.Unmapped)
	}
	if fileOutput := run(nil, "--diff=changes.patch", "--format=json"); !bytes.Equal(fileOutput, output) {
		t.Errorf("patch file and stdin produced different reports\nfile: %s\nstdin: %s", fileOutput, output)
	}
	zeroContext := git("diff", "--no-color", "--unified=0", "--src-prefix=a/", "--dst-prefix=b/", "HEAD", "--", ".")
	if zeroOutput := run(zeroContext, "--diff=-", "--format=json"); !bytes.Equal(zeroOutput, output) {
		t.Errorf("zero-context patch changed impact\nzero context: %s\nstandard context: %s", zeroOutput, output)
	}
	if text := string(run(patch, "--diff=-")); !strings.Contains(text, caller) || !strings.Contains(text, "removed.go") {
		t.Errorf("text report lost dependent or unmapped file: %s", text)
	}
	if empty := run(nil, "--diff=-", "--format=json"); !bytes.Contains(empty, []byte(`"changes": []`)) || !bytes.Contains(empty, []byte(`"unmapped": []`)) {
		t.Errorf("empty patch should report no changes: %s", empty)
	}

	const fileHeader = "diff --git a/added.go b/added.go\n--- a/added.go\n+++ b/added.go\n"
	for _, tc := range []struct{ name, patch, message string }{
		{"truncated_hunk", fileHeader + "@@ -1 +1 @@\n-package impact\n", "truncated Git patch hunk"},
		{"overlong_hunk", fileHeader + "@@ -2 +2 @@\n-func Added() {}\n+func Added() int { return 42 }\n+extra data\n", "unexpected data outside a Git patch hunk"},
		{"missing_old_header", "diff --git a/added.go b/added.go\n+++ b/added.go\n", "unexpected data outside a Git patch hunk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), exe, "impact", "--offline", "--diff=-", "--format=json")
			cmd.Dir, cmd.Stdin = root, strings.NewReader(tc.patch)
			out, err := cmd.Output()
			status, ok := errors.AsType[*exec.ExitError](err)
			if !ok {
				t.Fatalf("expected command exit 2: stdout=%q error=%v", out, err)
			}
			if status.ExitCode() != 2 || !bytes.Contains(status.Stderr, []byte(tc.message)) || len(out) != 0 {
				t.Fatalf("exit=%d stdout=%q stderr=%q; want exit 2 and error %q", status.ExitCode(), out, status.Stderr, tc.message)
			}
		})
	}
}
