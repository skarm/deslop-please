package config_test

import (
	"encoding/json/jsontext"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/skarm/deslop-please/internal/config"
)

func TestLoadConfig(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	validate := func(id string, _ jsontext.Value) error {
		if id != "tangle" {
			return errors.New("unknown rule")
		}
		return nil
	}
	cfg, source, err := config.Load(root, "", validate)
	if err != nil || cfg.SchemaVersion != 1 || source != "default" {
		t.Fatalf("default = %v, %q, %v", cfg, source, err)
	}
	path := filepath.Join(root, ".deslop.json")
	doc := `{"schemaVersion":1,"groups":[{"id":"layer","packages":["example.com/a/**"]}],"rules":{"tangle":{"enabled":false}}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, source, err = config.Load(root, "", validate)
	if err != nil || source != "root" {
		t.Fatalf("root config source = %q, error %v, want root", source, err)
	}
	if len(cfg.Groups) != 1 || cfg.Groups[0].ID != "layer" || len(cfg.Groups[0].Patterns) != 1 || !cfg.Groups[0].Patterns[0].Match("example.com/a") {
		t.Errorf("root config did not compile the layer group: %+v", cfg.Groups)
	}
	if enabled := cfg.Rules["tangle"].Enabled; enabled == nil || *enabled {
		t.Errorf("root config did not explicitly disable tangle: %+v", cfg.Rules)
	}
	if _, _, err := config.Load(root, filepath.Join(root, "missing.json"), validate); err == nil {
		t.Fatal("accepted missing explicit config")
	}
}

func TestLoadRequiresDirectoryForRootConfig(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	file := filepath.Join(root, "regular")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	validate := func(string, jsontext.Value) error { return nil }

	for _, name := range []string{"", file} {
		if _, _, err := config.Load(name, "", validate); err == nil || !strings.Contains(err.Error(), "cannot open configuration root") {
			t.Errorf("loading from root %q returned %v", name, err)
		}
	}
	if _, source, err := config.Load(root+string(os.PathSeparator), "", validate); err != nil || source != "default" {
		t.Errorf("loading from directory with trailing separator returned %q, %v", source, err)
	}
}

func TestConfigPolicyValidation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, fields, want string
	}{
		{"explicit empty allow", `"groups":[{"id":"a","packages":["p/a/**"]}],"boundaries":[{"from":"a","allow":[]}]`, ""},
		{"unknown group", `"groups":[{"id":"a","packages":["p/a"]}],"boundaries":[{"from":"a","deny":["foreign"]}]`, "target group"},
		{"duplicate group", `"groups":[{"id":"a","packages":["p/a"]},{"id":"a","packages":["p/b"]}]`, "unique id"},
		{"broken group pattern", `"groups":[{"id":"a","packages":["p/**x"]}]`, "double star"},
		{"policy includes itself", `"groups":[{"id":"a","packages":["p/a"]}],"boundaries":[{"from":"a","allow":["a"]}]`, "target group"},
		{"unknown rule", `"rules":{"other":{"enabled":true}}`, "unknown rule"},
		{"invalid severity", `"rules":{"check":{"severity":"quiet"}}`, "severity"},
		{"multiple suppression selectors", `"suppressions":[{"rule":"check","path":"p/a","subject":"p#a","reason":"migration"}]`, "one selector"},
		{"invalid reason", `"suppressions":[{"rule":"check","path":"p/a","reason":" "}]`, "reason"},
		{"invalid fingerprint", `"suppressions":[{"rule":"check","fingerprint":"1234","reason":"migration"}]`, "SHA-256"},
		{"invalid date", `"suppressions":[{"rule":"check","subject":"p#a","reason":"migration","expires":"2027-02-29"}]`, "YYYY-MM-DD"},
		{"invalid suppression glob", `"suppressions":[{"rule":"check","path":"p/**x","reason":"migration"}]`, "path"},
		{"invalid unmatched policy", `"unmatched":"ignore"`, "unmatched"},
		{"too many jobs", `"scan":{"jobs":129}`, "jobs"},
		{"timeout beyond limit", `"scan":{"timeout":"2h"}`, "timeout"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var cfg config.Config
			if err := config.Decode([]byte(`{"schemaVersion":1,`+test.fields+`}`), &cfg); err != nil {
				t.Fatal(err)
			}
			err := cfg.Validate(func(id string, _ jsontext.Value) error {
				if id != "check" {
					return errors.New("unknown rule")
				}
				return nil
			})
			if test.want == "" {
				if err != nil || len(cfg.Boundaries) != 1 || cfg.Boundaries[0].Allow == nil || len(cfg.Boundaries[0].Allow) != 0 {
					t.Fatalf("explicit empty allow lost: %v, %v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadEnforcesConfigSizeLimit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	validate := func(string, jsontext.Value) error { return nil }
	const document = `{"schemaVersion":1}`
	const documentedConfigLimit = 1 << 20
	path := filepath.Join(root, "config.json")
	atLimit := document + strings.Repeat(" ", documentedConfigLimit-len(document))
	if err := os.WriteFile(path, []byte(atLimit), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, source, err := config.Load(root, path, validate); err != nil || source != "explicit" || cfg.SchemaVersion != 1 {
		t.Fatalf("configuration at 1 MiB = %+v, %q, %v", cfg, source, err)
	}
	if err := os.WriteFile(path, []byte(atLimit+" "), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.Load(root, path, validate); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("configuration at 1 MiB plus one byte returned %v", err)
	}
}

func TestLoadFollowsOnlyExplicitConfigSymlink(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	external := filepath.Join(t.TempDir(), "config.json")
	validate := func(string, jsontext.Value) error { return nil }
	if err := os.WriteFile(external, []byte(`{"schemaVersion":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, config.DefaultFilename)
	if err := os.Symlink(external, link); err != nil {
		const privilegeNotHeld = syscall.Errno(1314) // Windows ERROR_PRIVILEGE_NOT_HELD.
		if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || errors.Is(err, privilegeNotHeld)) {
			t.Skipf("Windows host lacks symlink creation privileges: %v", err)
		}
		t.Fatal(err)
	}
	if cfg, source, err := config.Load(root, link, validate); err != nil || source != "explicit" || cfg.SchemaVersion != 1 {
		t.Fatalf("explicit configuration symlink = %+v, %q, %v", cfg, source, err)
	}
	if _, _, err := config.Load(root, "", validate); err == nil || !strings.Contains(err.Error(), "regular") {
		t.Fatalf("default symlink crossed the trust boundary: %v", err)
	}
}
