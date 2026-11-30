package config_test

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/skarm/deslop-please/internal/config"
)

func TestBoundaryAllowSurvivesJSONRoundTrip(t *testing.T) {
	t.Parallel()

	const document = `{"schemaVersion":1,"boundaries":[{"from":"implicit","deny":["storage"]},{"from":"empty","allow":[]},{"from":"allow","allow":["storage"]}]}`
	want := []config.Boundary{
		{From: "implicit", Deny: []string{"storage"}},
		{From: "empty", Allow: []string{}},
		{From: "allow", Allow: []string{"storage"}},
	}
	var original config.Config
	if err := config.Decode([]byte(document), &original); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original.Boundaries, want) {
		t.Fatalf("initial decode changed the boundary policy: got %#v, want %#v", original.Boundaries, want)
	}
	for _, test := range []struct {
		name    string
		marshal func(config.Config) ([]byte, error)
	}{
		{"json_v1", func(c config.Config) ([]byte, error) { return jsonv1.Marshal(c) }},
		{"json_v2", func(c config.Config) ([]byte, error) { return json.Marshal(c) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			data, err := test.marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			var decoded config.Config
			if err := config.Decode(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded.Boundaries, want) {
				t.Fatalf("boundary policy changed after round trip: got %#v, want %#v; encoded %s", decoded.Boundaries, want, data)
			}
		})
	}
}

func TestStrictDecode(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, input, wantErr string }{
		{"valid_document", `{"schemaVersion":1}`, ""},
		{"escaped_duplicate_key", `{"schemaVersion":1,"schema\u0056ersion":1}`, "duplicate"},
		{"incorrect_field_case", `{"schemaVersion":1,"Scan":{}}`, "unknown"},
		{"unknown_nested_field", `{"schemaVersion":1,"scan":{"other":1}}`, "unknown"},
		{"trailing_document", `{"schemaVersion":1} {}`, "invalid"},
		{"null_field", `{"schemaVersion":null}`, "null"},
		{"integer_overflow", `{"schemaVersion":123456789012345678901234567890}`, "invalid"},
		{"duplicate_in_raw_options", `{"schemaVersion":1,"rules":{"tangle":{"options":{"x":1,"x":2}}}}`, "duplicate"},
		{"invalid_utf8", "{\"schemaVersion\":1,\"scan\":{\"failOn\":\"\xff\"}}", "invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got config.Config
			err := config.Decode([]byte(tt.input), &got)
			if tt.wantErr == "" {
				if err != nil || got.SchemaVersion != 1 {
					t.Errorf("Decode(%q) = %+v, %v, want schema version 1", tt.input, got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Decode(%q) error = %v, want %q", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestDecodeEnforcesNestingLimitInRawOptions(t *testing.T) {
	t.Parallel()
	const arrayDepthAtLimit = 61 // Three containing objects bring the depth to 64.
	for _, test := range []struct {
		name    string
		depth   int
		wantErr bool
	}{
		{name: "at_limit", depth: arrayDepthAtLimit},
		{name: "over_limit", depth: arrayDepthAtLimit + 1, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			option := strings.Repeat("[", test.depth) + "0" + strings.Repeat("]", test.depth)
			data := `{"schemaVersion":1,"rules":{"tangle":{"options":` + option + `}}}`
			var cfg config.Config
			err := config.Decode([]byte(data), &cfg)
			if test.wantErr {
				if err == nil || !strings.Contains(err.Error(), "nesting exceeds 64 levels") {
					t.Errorf("Decode at depth %d returned %v, want nesting error", test.depth+3, err)
				}
			} else if err != nil || string(cfg.Rules["tangle"].Options) != option {
				t.Errorf("Decode at depth %d returned %+v, %v, want the original options", test.depth+3, cfg.Rules, err)
			}
		})
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"schemaVersion":1}`))
	f.Add([]byte(`{"schemaVersion":1,"schemaVersion":false}`))
	f.Add([]byte(`{"schemaVersion":1,"scan":{"offline":false,"jobs":1},"rules":{"tangle":{"options":{"z":1,"a":"feature"}}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var cfg config.Config
		if err := config.Decode(b, &cfg); err != nil {
			return
		}
		encoded, err := json.Marshal(cfg, json.Deterministic(true))
		if err != nil {
			t.Fatalf("marshal accepted configuration: %v", err)
		}
		var decoded config.Config
		if err := config.Decode(encoded, &decoded); err != nil {
			t.Fatalf("decode re-encoded configuration %q: %v", encoded, err)
		}
		got, err := json.Marshal(decoded, json.Deterministic(true))
		if err != nil || !bytes.Equal(got, encoded) {
			t.Fatalf("configuration changed across the round trip: %q => %q, %v", encoded, got, err)
		}
	})
}
