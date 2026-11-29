package project

import (
	"context"
	"encoding/json"
	"errors"
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const minToolchain = "go1.27.4"

const (
	goCacheEnv    = "GOCACHE"
	goModCacheEnv = "GOMODCACHE"
	goWorkEnv     = "GOWORK"
	pathEnv       = "PATH"
)

const workspaceOff = "off"

type goTool struct {
	path    string
	env     []string
	version string
	goroot  string
	cleanup func()
}

func goEnvironment(ctx context.Context, root, work string, profile Profile) (*goTool, error) {
	cmd := exec.CommandContext(ctx, "go", "env", "-json", "GOVERSION", "GOROOT", goCacheEnv, goModCacheEnv)
	if cmd.Err != nil || !filepath.IsAbs(cmd.Path) {
		return nil, errors.New("cannot find the Go toolchain on an absolute PATH; install Go " + minToolchain[2:] + " or later")
	}

	resolvedGo, err := filepath.EvalSymlinks(cmd.Path)
	if err != nil {
		return nil, errors.New("cannot resolve the Go toolchain executable")
	}

	if _, inside := relative(root, resolvedGo); inside {
		return nil, errors.New("the Go toolchain executable resolves inside the analyzed project")
	}
	// Go uses its telemetry directory before module environment settings in
	// some commands. A private disabled directory also keeps host telemetry
	// settings and counters outside this subprocess.
	scratch, err := tempOutside(root, "deslop-tool-")
	if err != nil {
		return nil, err
	}

	tool := &goTool{path: cmd.Path, cleanup: func() { _ = os.RemoveAll(scratch) }}

	ready := false
	defer func() {
		if !ready {
			tool.cleanup()
		}
	}()

	telemetry := filepath.Join(scratch, "telemetry")
	if err := os.Mkdir(telemetry, 0o700); err != nil {
		return nil, errors.New("cannot prepare Go tool environment")
	}

	if err := os.WriteFile(filepath.Join(telemetry, "mode"), []byte("off"), 0o600); err != nil {
		return nil, errors.New("cannot disable subprocess telemetry")
	}

	env := controlledEnv(work, telemetry, scratch, profile)
	cmd.Args[0] = cmd.Path
	cmd.Dir = root

	cmd.Env = append(append([]string{}, env...), goWorkEnv+"="+workspaceOff)
	output, err := cmd.Output()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if err != nil {
		return nil, errors.New("cannot query Go toolchain environment")
	}

	var data struct {
		GOVERSION  string
		GOROOT     string
		GOCACHE    string
		GOMODCACHE string
	}
	if err := json.Unmarshal(output, &data); err != nil ||
		!version.IsValid(data.GOVERSION) || !filepath.IsAbs(data.GOROOT) {
		return nil, errors.New("unexpected Go toolchain environment")
	}

	if version.Compare(data.GOVERSION, minToolchain) < 0 {
		return nil, errors.New("the Go toolchain must be at least " + minToolchain)
	}

	for _, cache := range []struct{ key, dir string }{{goCacheEnv, data.GOCACHE}, {goModCacheEnv, data.GOMODCACHE}} {
		if !filepath.IsAbs(cache.dir) {
			return nil, errors.New(cache.key + " must be an absolute path to an external cache")
		}

		resolved, err := existingAncestor(cache.dir)
		if err != nil {
			return nil, errors.New("cannot resolve " + cache.key)
		}

		if _, inside := relative(root, resolved); inside {
			return nil, errors.New(cache.key + " must be outside the analyzed project")
		}
	}

	tool.env = env
	tool.version = data.GOVERSION
	tool.goroot = data.GOROOT
	ready = true

	return tool, nil
}

func tempOutside(root, prefix string) (string, error) {
	dir, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", errors.New("cannot resolve the process temporary directory")
	}

	if _, inside := relative(root, dir); inside {
		return "", errors.New("the process temporary directory must be outside the analyzed project")
	}

	dir, err = os.MkdirTemp(dir, prefix)
	if err != nil {
		return "", errors.New("cannot create project loader temporary directory")
	}

	return dir, nil
}

// existingAncestor resolves symlinks above a possibly nonexistent cache path.
func existingAncestor(path string) (string, error) {
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			return resolved, nil
		}

		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}

		parent := filepath.Dir(path)
		if path == parent {
			return "", err
		}

		path = parent
	}
}

func controlledEnv(work, telemetry, scratch string, profile Profile) []string {
	var env []string

	for _, key := range []string{
		"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "WINDIR",
		// GOMAXPROCS controls tool parallelism without changing the build profile.
		"XDG_CACHE_HOME", "GOPATH", goModCacheEnv, goCacheEnv, "GOMAXPROCS",
	} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}

	proxy, sumdb := "https://proxy.golang.org", "sum.golang.org"
	if profile.Offline || profile.Vendor {
		proxy, sumdb = "off", "off"
	}

	env = append(env,
		pathEnv+"="+absolutePATH(),
		"GO111MODULE=on", "GOENV=off", "GOTOOLCHAIN=local", "GOPACKAGESDRIVER=off",
		"GOFLAGS=", "GOAUTH=off", "CGO_ENABLED=0", "GOVCS=*:off",
		goWorkEnv+"="+work, "GOOS="+profile.GOOS, "GOARCH="+profile.GOARCH,
		"GOPROXY="+proxy, "GOSUMDB="+sumdb, "GONOPROXY=none", "GONOSUMDB=none",
		"GOPRIVATE=", "GOINSECURE=", "TEST_TELEMETRY_DIR="+telemetry, "GOTMPDIR="+scratch,
	)
	if runtime.GOOS == "windows" {
		env = append(env, "TMP="+scratch, "TEMP="+scratch)
	} else {
		env = append(env, "TMPDIR="+scratch)
	}

	return env
}

func absolutePATH() string {
	var dirs []string

	for _, dir := range filepath.SplitList(os.Getenv(pathEnv)) {
		if filepath.IsAbs(dir) {
			dirs = append(dirs, dir)
		}
	}

	return strings.Join(dirs, string(os.PathListSeparator))
}
