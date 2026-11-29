package analysis_test

import (
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/analysis"
)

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
