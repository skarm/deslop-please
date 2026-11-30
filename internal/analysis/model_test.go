package analysis_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
)

func TestFingerprintPreservesFraming(t *testing.T) {
	t.Parallel()
	fields := []string{"", "δ\x00\xff", strings.Repeat("a", 127), strings.Repeat("b", 128), strings.Repeat("c", 137), strings.Repeat("δ", 1025), "tail"}
	var framed []byte
	for _, field := range fields {
		if got, want := analysis.FingerprintBytes([]byte(field)), analysis.Fingerprint(field); got != want {
			t.Fatalf("byte fingerprint for %d bytes = %s, want %s", len(field), got, want)
		}

		framed = binary.AppendUvarint(framed, uint64(len(field)))
		framed = append(framed, field...)
	}
	digest := sha256.Sum256(framed)
	if got, want := analysis.Fingerprint(fields...), hex.EncodeToString(digest[:]); got != want {
		t.Fatalf("fingerprint = %s, want %s", got, want)
	}
}

func TestFindingIdentityAndOrder(t *testing.T) {
	t.Parallel()
	finding := analysis.Finding{
		RuleID: "policy", RuleVersion: "1", Subject: "p.F", Message: "finding", Severity: analysis.Info, Confidence: analysis.Direct, Category: analysis.Fact,
		Location: &analysis.Location{Path: "code.go", Line: 17, Column: 2}, Profiles: []string{"z", "a", "a"},
		Evidence: []analysis.Evidence{{Kind: "read", Profile: "z", Subject: "p.F"}, {Kind: "write", Profile: "a", Subject: "p.F"}},
	}
	r := analysis.NewReport("test")
	r.Findings = append(r.Findings, finding)
	if err := r.Normalize(); err != nil {
		t.Fatal(err)
	}
	before := r.Findings[0].Fingerprint
	if !slices.Equal(r.Findings[0].Profiles, []string{"a", "z"}) || before == "" || r.Findings[0].Evidence[1].ID == "" {
		t.Fatalf("finding was not normalized: %+v", r.Findings[0])
	}
	finding.Location.Line++
	finding.Severity = analysis.Error
	r.Findings[0] = finding
	if err := r.Normalize(); err != nil || r.Findings[0].Fingerprint != before {
		t.Fatalf("fingerprint changed after line/severity change: %v", err)
	}
	r.Findings = append(r.Findings, finding)
	if err := r.Normalize(); err == nil {
		t.Fatal("accepted duplicate findings")
	}
	if analysis.Fingerprint("ab", "c") == analysis.Fingerprint("a", "bc") {
		t.Fatal("ambiguous fingerprint tuple")
	}
}

func TestValidFingerprint(t *testing.T) {
	t.Parallel()
	valid := strings.Repeat("0123456789abcdef", 4)
	if !analysis.ValidFingerprint(valid) || !analysis.ValidFingerprint(analysis.Fingerprint("subject")) {
		t.Fatal("rejected a lowercase SHA-256 fingerprint")
	}
	for _, invalid := range []string{valid[:63], valid + "0", strings.ToUpper(valid), "g" + valid[1:]} {
		if analysis.ValidFingerprint(invalid) {
			t.Errorf("accepted invalid SHA-256 fingerprint %q", invalid)
		}
	}
}

func FuzzFingerprintPreservesFieldBoundaries(f *testing.F) {
	f.Add("abc", "δ", "")
	f.Add("\x00", "\xff", "\x00")
	f.Fuzz(func(t *testing.T, first, moved, last string) {
		if moved == "" {
			return
		}
		if analysis.Fingerprint(first+moved, last) == analysis.Fingerprint(first, moved+last) {
			t.Fatal("two distinct tuples with the same concatenation shared a fingerprint")
		}
	})
}

func BenchmarkFingerprint(b *testing.B) {
	b.Run("evidence", func(b *testing.B) {
		for b.Loop() {
			_ = analysis.Fingerprint("field-read", "example.test/service#func:Update", "example.test/store#type:Store.total", "internal/service/service.go", "12", "2")
		}
	})
	b.Run("long", func(b *testing.B) {
		text := strings.Repeat("representative context ", 150)
		for b.Loop() {
			_ = analysis.Fingerprint("decision", text, "example.test/store#type:Store.total")
		}
	})
}
