package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testContractReview(t *testing.T, exe string) {
	t.Helper()
	fixture, err := filepath.Abs("testdata/review")
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(t.TempDir(), "baseline.json")
	run := func(code int, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Dir = fixture
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		status := 0
		if err != nil {
			e := &exec.ExitError{}
			ok := errors.As(err, &e)
			if !ok {
				t.Fatal(err)
			}
			status = e.ExitCode()
		}
		if status != code {
			t.Fatalf("%v: code %d, want %d. stderr=%s", args, status, code, &stderr)
		}
		return append(out, stderr.Bytes()...)
	}
	run(0, "scan", "--fail-on=info")
	run(0, "baseline", "create", "--output="+base)
	original, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(cfg, []byte(`{"schemaVersion":1,"rules":{"contract":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	data := run(0, "baseline", "check", "--baseline="+base, "--config="+cfg, "--fail-on=info", "--format=json")
	var report struct {
		Findings  []json.RawMessage
		Inventory []struct {
			RuleID, Subject string
			Values          map[string]float64
			Evidence        []struct{ Kind, Target string }
		}
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 || bytes.Contains(data, []byte("ARCHITECTURE_REVIEW_COMMENT_SENTINEL")) {
		t.Fatal("review facts became findings or leaked comment text")
	}
	docLink, errorResult := false, false
	for _, item := range report.Inventory {
		if item.RuleID != "contract" {
			continue
		}
		for _, evidence := range item.Evidence {
			docLink = docLink || evidence.Kind == "godoc-local-link" && strings.HasSuffix(evidence.Target, "#func:count")
		}
		if item.Subject == "example.test/review#func:RemoveStrict" {
			errorResult = item.Values["errorResults"] == 1 && item.Values["resultSlots"] == 1
		}
	}
	if !docLink || !errorResult {
		t.Fatalf("contract evidence missing: docLink=%v, declaredErrorResult=%v", docLink, errorResult)
	}
	withInventory := filepath.Join(t.TempDir(), "baseline.json")
	run(0, "baseline", "create", "--config="+cfg, "--output="+withInventory)
	current, err := os.ReadFile(withInventory)
	if err != nil || !bytes.Equal(original, current) {
		t.Fatalf("inventory changed the baseline bytes: %v", err)
	}
	if out := run(0, "rules", "explain", "review-error-contract"); !bytes.Contains(out, []byte("review-only")) {
		t.Fatalf("missing review classification: %s", out)
	}
	if out := run(2, "scan", "--rules=review-error-contract"); !bytes.Contains(out, []byte("review topic")) {
		t.Fatalf("review topic did not explain why it cannot be selected: %s", out)
	}
	test := exec.CommandContext(t.Context(), "go", "test", "./...")
	test.Dir = fixture
	if out, err := test.CombinedOutput(); err != nil {
		t.Fatalf("review fixture behavior: %v\n%s", err, out)
	}
}
