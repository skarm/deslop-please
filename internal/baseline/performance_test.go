package baseline_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/baseline"

	"github.com/skarm/deslop-please/internal/analysis"
)

func BenchmarkCycleBaseline(b *testing.B) {
	for _, size := range []struct {
		name        string
		count, keys int
	}{
		{"small", 4, 16},
		{"many-cycles", 128, 96},
		{"large-cycles", 8, 2048},
	} {
		findings := make([]analysis.Finding, size.count)
		for i := range findings {
			keys := make([]string, size.keys)
			for k := range keys {
				keys[k] = analysis.Fingerprint("cycle-key", strconv.Itoa(i), strconv.Itoa(k))
			}
			digits := strconv.Itoa(i)
			findings[i] = cycleFinding("cycle"+strings.Repeat("0", max(0, 3-len(digits)))+digits, keys...)
		}
		r := cycleReport(findings...)
		base, err := baseline.Create(r)
		if err != nil {
			b.Fatal(err)
		}
		data, err := json.Marshal(base)
		if err != nil {
			b.Fatal(err)
		}
		path := filepath.Join(b.TempDir(), "baseline.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			b.Fatal(err)
		}
		base, err = baseline.Load(path)
		if err != nil {
			b.Fatal(err)
		}

		b.Run("apply/"+size.name, func(b *testing.B) {
			b.ReportAllocs()
			ctx := b.Context()
			for b.Loop() {
				if err := base.Apply(ctx, &r); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("prune/"+size.name, func(b *testing.B) {
			b.ReportAllocs()
			ctx := b.Context()
			for b.Loop() {
				if _, err := base.Prune(ctx, r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
