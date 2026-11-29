package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/skarm/deslop-please/internal/report"

	"go.yaml.in/yaml/v4"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

func TestWriteCallData(t *testing.T) {
	t.Parallel()
	const profile = "build-profile"
	const root = "example.org/app#func:Main"
	const callee = "example.org/lib#func:Run"
	for _, tt := range []struct {
		name   string
		view   index.CallView
		status analysis.Status
		issues []analysis.Issue
		want   string
	}{
		{
			name: "package pairs",
			view: index.CallView{
				Profile: profile,
				Nodes: []index.CallNode{
					{ID: "example.org/app", InternalPairs: 3},
					{ID: "example.org/lib"},
				},
				Edges: []graph.Edge{{
					From: "example.org/app", To: "example.org/lib", Kind: "call", Certainty: graph.Direct,
					Count: 2,
				}},
			},
			status: analysis.Complete,
			want: `{"schemaVersion":1,"kind":"calls","view":"packages","status":"complete","profile":"build-profile",
				"nodes":[{"id":"example.org/app","internalPairs":3},{"id":"example.org/lib","internalPairs":0}],
				"edges":[{"from":"example.org/app","to":"example.org/lib","kind":"call","certainty":"direct","count":2}],
				"issues":[]}`,
		},
		{
			name: "rooted calls",
			view: index.CallView{
				Profile: profile,
				Root:    root,
				Depth:   3,
				Nodes: []index.CallNode{
					{ID: root, Name: "Main", Kind: "func", SourcePath: "app/main.go", Package: "example.org/app"},
					{ID: callee, Name: "Run", Package: "example.org/lib", Depth: 1},
				},
				Edges: []graph.Edge{{
					From: root, To: callee, Kind: "call", Certainty: graph.Direct,
					Count:          9,
					Sites:          []graph.Site{{Path: "app/main.go", Line: 7, Column: 3}},
					SitesTruncated: true,
				}},
			},
			status: analysis.Partial,
			issues: []analysis.Issue{
				{Kind: "type", Package: "example.org/app", Location: &analysis.Location{Path: "app/main.go", Line: 7, Column: 3}, Message: "check failed: # details\n---"},
				{Kind: "load", Message: "true"},
			},
			want: `{"schemaVersion":1,"kind":"calls","view":"function","status":"partial","profile":"build-profile",
				"root":"example.org/app#func:Main","depth":3,
				"nodes":[{"id":"example.org/app#func:Main","package":"example.org/app","depth":0},
					{"id":"example.org/lib#func:Run","package":"example.org/lib","depth":1}],
				"edges":[{"from":"example.org/app#func:Main","to":"example.org/lib#func:Run","kind":"call","certainty":"direct",
					"count":9,"sites":[{"path":"app/main.go","line":7,"column":3}],"sitesTruncated":true}],
				"issues":[{"kind":"type","package":"example.org/app","location":{"path":"app/main.go","line":7,"column":3},
					"message":"check failed: # details\n---"},{"kind":"load","message":"true"}]}`,
		},
		{
			name:   "empty collections",
			view:   index.CallView{Profile: profile},
			status: analysis.Complete,
			want: `{"schemaVersion":1,"kind":"calls","view":"packages","status":"complete","profile":"build-profile",
				"nodes":[],"edges":[],"issues":[]}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			if err := report.WriteCallData(t.Context(), &out, "json", tt.view, tt.status, tt.issues); err != nil {
				t.Fatal(err)
			}
			var got, want bytes.Buffer
			if err := json.Compact(&got, out.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := json.Compact(&want, []byte(tt.want)); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want.Bytes()) {
				t.Errorf("call graph JSON = %s, want %s", &got, &want)
			}
			out.Reset()
			if err := report.WriteCallData(t.Context(), &out, "yaml", tt.view, tt.status, tt.issues); err != nil {
				t.Fatal(err)
			}
			var yamlDocument, jsonDocument any
			if err := yaml.Load(out.Bytes(), &yamlDocument); err != nil {
				t.Fatal(err)
			}
			gotYAML, err := json.Marshal(yamlDocument)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(want.Bytes(), &jsonDocument); err != nil {
				t.Fatal(err)
			}
			wantYAML, err := json.Marshal(jsonDocument)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotYAML, wantYAML) {
				t.Errorf("decoded call graph YAML = %s, want %s", gotYAML, wantYAML)
			}
		})
	}
}

func TestWriteCallDataCanceled(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"json", "yaml"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var out bytes.Buffer
			view := index.CallView{Profile: "build-profile"}
			err := report.WriteCallData(ctx, &out, format, view, analysis.Complete, nil)
			if !errors.Is(err, context.Canceled) || out.Len() != 0 {
				t.Fatalf("canceled call graph wrote %d bytes and returned %v", out.Len(), err)
			}

			duringWrite, stop := context.WithCancel(t.Context())
			defer stop()
			err = report.WriteCallData(duringWrite, cancelCallDataWriter{stop}, format, view, analysis.Complete, nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("call graph canceled during write returned %v", err)
			}
		})
	}
}

func TestWriteCallDataPropagatesWriteError(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"json", "yaml"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			writeErr := errors.New("destination unavailable")
			w := &countingReportWriter{err: writeErr}
			view := index.CallView{Profile: "build-profile"}
			if err := report.WriteCallData(t.Context(), w, format, view, analysis.Complete, nil); !errors.Is(err, writeErr) {
				t.Errorf("WriteCallData returned %v, want %v", err, writeErr)
			}
			if w.calls == 0 {
				t.Error("WriteCallData never reached the destination")
			}
		})
	}
}

type cancelCallDataWriter struct{ cancel context.CancelFunc }

func (w cancelCallDataWriter) Write(data []byte) (int, error) {
	w.cancel()
	return len(data), nil
}
