package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func testCallGraphCLI(t *testing.T, exe string) {
	t.Helper()
	root := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		target := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const source = `package calls
import "example.test/calls/lib"
func Entry() { rootHop(); rootHop() }
func rootHop() { lib.Target(); lib.Target() }
type Service struct{}
func (Service) Save() { Entry() }
func (Service) Clash() {}
func Clash() {}
`
	put("go.mod", "module example.test/calls\n\ngo 1.27.4\n")
	put("calls.go", source)
	put("lib/lib.go", `package lib
func Target() { DepthThree() }
func DepthThree() { BeyondDefault() }
func BeyondDefault() {}
func Clash() {}
`)
	put("cmd/app/main.go", `package main
import "example.test/calls"
func main() { calls.Entry() }
`)

	run := func(wantCode int, args ...string) (data []byte, stderr string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"graph"}, args...)...)
		cmd.Dir = root
		var out, diagnostic bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diagnostic
		code := 0
		if err := cmd.Run(); err != nil {
			exit := &exec.ExitError{}
			ok := errors.As(err, &exit)
			if !ok {
				t.Fatal(err)
			}
			code = exit.ExitCode()
		}
		if code != wantCode {
			t.Fatalf("%v: exit %d, want %d. stdout: %s\nstderr: %s", args, code, wantCode, out.String(), diagnostic.String())
		}
		return out.Bytes(), diagnostic.String()
	}
	checkSVG := func(data []byte, want ...string) {
		t.Helper()
		var svg struct {
			XMLName xml.Name `xml:"http://www.w3.org/2000/svg svg"`
		}
		if err := xml.Unmarshal(data, &svg); err != nil {
			t.Fatalf("invalid SVG: %v", err)
		}
		for _, fragment := range want {
			if !bytes.Contains(data, []byte(fragment)) {
				t.Errorf("SVG missing %q", fragment)
			}
		}
		if bytes.Contains(data, []byte(root)) || bytes.Contains(data, []byte(filepath.ToSlash(root))) {
			t.Error("SVG disclosed the absolute project path")
		}
	}

	stdout, stderr := run(0, "--kind=calls", "--output=package-calls.svg")
	if len(stdout) != 0 || stderr != "" {
		t.Fatalf("file output wrote to stdout or stderr: %s %s", stdout, stderr)
	}
	packageSVG, err := os.ReadFile(filepath.Join(root, "package-calls.svg"))
	if err != nil {
		t.Fatal(err)
	}
	checkSVG(packageSVG, "Package call map", "example.test/calls", "example.test/calls/lib")
	if bytes.Contains(packageSVG, []byte("DepthThree")) {
		t.Error("package view contains an individual function")
	}

	const symbol = "--symbol=example.test/calls#func:Entry"
	oneLevel, stderr := run(0, "--kind=calls", "--format=svg", symbol, "--depth=1")
	if stderr != "" {
		t.Fatalf("unexpected diagnostic: %s", stderr)
	}
	checkSVG(oneLevel, "Function call graph", "Entry", "rootHop", "calls.go:3")
	if bytes.Contains(oneLevel, []byte("Target")) {
		t.Error("depth 1 includes the second-level call")
	}
	defaultDepth, _ := run(0, "--kind=calls", symbol)
	checkSVG(defaultDepth, "Target", "DepthThree")
	if bytes.Contains(defaultDepth, []byte("BeyondDefault")) {
		t.Error("default depth includes the fourth-level call")
	}
	repeated, _ := run(0, "--kind=calls", symbol)
	if !bytes.Equal(defaultDepth, repeated) {
		t.Error("call SVG changed on repeated runs")
	}
	method, _ := run(0, "--kind=calls", "--symbol=example.test/calls#method:Service.Save", "--depth=1")
	checkSVG(method, "Service.Save", "Entry")
	for _, tc := range []struct {
		name, id string
		patterns []string
	}{
		{"main", "example.test/calls/cmd/app#func:main", nil},
		{"Save", "example.test/calls#method:Service.Save", nil},
		{"Clash", "example.test/calls/lib#func:Clash", []string{"./lib"}},
	} {
		short, diagnostic := run(0, append([]string{"--kind=calls", "--symbol", tc.name}, tc.patterns...)...)
		full, _ := run(0, append([]string{"--kind=calls", "--symbol=" + tc.id}, tc.patterns...)...)
		checkSVG(short, tc.id)
		if diagnostic != "" || !bytes.Equal(short, full) {
			t.Errorf("selector %q differs from full ID %q: %s", tc.name, tc.id, diagnostic)
		}
	}

	stdout, stderr = run(2, "--kind=calls", "--symbol=Clash", "--output=package-calls.svg")
	wantIDs := []string{
		`  "example.test/calls#func:Clash"`,
		`  "example.test/calls#method:Service.Clash"`,
		`  "example.test/calls/lib#func:Clash"`,
	}
	header, candidates, _ := strings.Cut(strings.TrimSuffix(stderr, "\n"), "\n")
	if len(stdout) != 0 || !strings.Contains(header, `"Clash" is ambiguous`) || candidates != strings.Join(wantIDs, "\n") {
		t.Fatalf("ambiguous symbol: stdout %q, stderr %q", stdout, stderr)
	}
	if current, err := os.ReadFile(filepath.Join(root, "package-calls.svg")); err != nil || !bytes.Equal(current, packageSVG) {
		t.Fatalf("ambiguous symbol replaced the existing SVG: %v", err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--kind=calls", "--format=dot"}, "--kind=calls"},
		{[]string{"--format=svg"}, "--kind=calls"},
		{[]string{"--format=yaml"}, "--kind=calls"},
		{[]string{"--kind=calls", "--depth=3"}, "--depth requires --symbol"},
		{[]string{"--kind=calls", symbol, "--depth=33"}, "depth from 1 to 32"},
		{[]string{"--kind=calls", "--symbol="}, "function or method name or a full ID"},
		{[]string{"--kind=symbols", symbol}, "require --kind=calls"},
		{[]string{"--kind=calls", "--output=calls.go"}, "cannot replace Go source files"},
	} {
		out, diagnostic := run(2, tc.args...)
		if len(out) != 0 || !strings.Contains(diagnostic, tc.want) {
			t.Errorf("%v: stdout %q, stderr %q; want empty stdout and %q", tc.args, out, diagnostic, tc.want)
		}
	}
	if contents, err := os.ReadFile(filepath.Join(root, "calls.go")); err != nil || string(contents) != source {
		t.Fatalf("protected source file changed: %q, %v", contents, err)
	}
	stdout, stderr = run(2, "--kind=calls", "--symbol=example.test/calls#func:Unknown", "--output=package-calls.svg")
	if len(stdout) != 0 || !strings.Contains(stderr, "stable ID from graph --kind=symbols") {
		t.Fatalf("unknown symbol: stdout %q, stderr %q", stdout, stderr)
	}
	if current, err := os.ReadFile(filepath.Join(root, "package-calls.svg")); err != nil || !bytes.Equal(current, packageSVG) {
		t.Fatalf("failed rendering replaced the existing SVG: %v", err)
	}

	checkCallGraphData(t, root, run, wantIDs)
	var wide strings.Builder
	wide.WriteString("package wide\nfunc Wide() {\n")
	for i := range 200 {
		fmt.Fprintf(&wide, "Leaf%d()\n", i)
	}
	wide.WriteString("}\n")
	for i := range 200 {
		fmt.Fprintf(&wide, "func Leaf%d() {}\n", i)
	}
	put("wide/wide.go", wide.String())
	wideJSON, diagnostic := run(0, "--kind=calls", "--format=json", "--symbol=Wide", "--depth=1", "./wide")
	wideGraph := decodeCallGraphJSON(t, wideJSON, "function", "complete")
	if diagnostic != "" || len(wideGraph.Nodes) != 201 || len(wideGraph.Edges) != 200 {
		t.Fatalf("wide JSON graph: %d nodes, %d edges, diagnostic %q", len(wideGraph.Nodes), len(wideGraph.Edges), diagnostic)
	}
	out, diagnostic := run(2, "--kind=calls", "--symbol=Wide", "--depth=1", "./wide")
	if len(out) != 0 || !strings.Contains(diagnostic, "SVG limits") {
		t.Fatalf("wide SVG graph: stdout length %d, stderr %q", len(out), diagnostic)
	}

	put("broken/broken.go", "package broken\nvar Missing = unknown\n")
	stdout, stderr = run(2, "--kind=calls")
	if len(stdout) != 0 || !strings.Contains(stderr, "analysis is incomplete") {
		t.Fatalf("incomplete graph: stdout %q, stderr %q", stdout, stderr)
	}
	partial, _ := run(2, "--kind=calls", "--partial")
	checkSVG(partial, "Partial analysis", "example.test/calls/lib")
	partialJSON, _ := run(2, "--kind=calls", "--format=json", "--partial")
	report := decodeCallGraphJSON(t, partialJSON, "packages", "partial")
	if len(report.Issues) == 0 || len(report.Edges) != 2 {
		t.Fatalf("partial JSON graph: issues %s, edges %+v", report.Issues, report.Edges)
	}
	partialYAML, diagnostic := run(2, "--kind=calls", "--format=yaml", "--partial")
	if diagnostic != "" {
		t.Fatalf("partial YAML graph: %s", diagnostic)
	}
	assertCallGraphYAMLMatchesJSON(t, partialYAML, partialJSON)
}

func checkCallGraphData(t *testing.T, root string, run func(int, ...string) ([]byte, string), wantIDs []string) {
	t.Helper()
	const module = "example.test/calls"
	const entry = module + "#func:Entry"
	const hop = module + "#func:rootHop"
	packagesJSON, diagnostic := run(0, "--kind=calls", "--format=json")
	packages := decodeCallGraphJSON(t, packagesJSON, "packages", "complete")
	if diagnostic != "" || packages.Root != nil || packages.Depth != nil || len(packages.Issues) != 0 {
		t.Fatalf("package JSON unexpectedly includes root, depth, or issues: %s %s", packagesJSON, diagnostic)
	}
	wantNodes := map[string]int{module: 2, module + "/cmd/app": 0, module + "/lib": 2}
	if len(packages.Nodes) != len(wantNodes) {
		t.Fatalf("package JSON nodes: %+v", packages.Nodes)
	}
	for _, node := range packages.Nodes {
		want, ok := wantNodes[node.ID]
		if !ok || node.InternalPairs == nil || *node.InternalPairs != want || node.Depth != nil || node.Package != nil {
			t.Fatalf("unexpected package JSON node: %+v", node)
		}
		delete(wantNodes, node.ID)
	}
	wantEdges := map[[2]string]struct{}{{module, module + "/lib"}: {}, {module + "/cmd/app", module}: {}}
	if len(packages.Edges) != len(wantEdges) {
		t.Fatalf("package JSON edges: %+v", packages.Edges)
	}
	for _, edge := range packages.Edges {
		key := [2]string{edge.From, edge.To}
		if _, exists := wantEdges[key]; !exists || edge.Kind != "call" || edge.Certainty != "direct" || edge.Count != 1 || edge.Sites != nil {
			t.Fatalf("unexpected package JSON edge: %+v", edge)
		}
		delete(wantEdges, key)
	}

	rootedJSON, diagnostic := run(0, "--kind=calls", "--format=json", "--symbol=Entry", "--depth=1")
	rooted := decodeCallGraphJSON(t, rootedJSON, "function", "complete")
	if diagnostic != "" || rooted.Root == nil || *rooted.Root != entry || rooted.Depth == nil || *rooted.Depth != 1 ||
		rooted.Profile != packages.Profile || len(rooted.Nodes) != 2 || len(rooted.Edges) != 1 {
		t.Fatalf("unexpected rooted JSON: %s %s", rootedJSON, diagnostic)
	}
	wantDepths := map[string]int{entry: 0, hop: 1}
	for _, node := range rooted.Nodes {
		depth, ok := wantDepths[node.ID]
		if !ok || node.Depth == nil || *node.Depth != depth || node.Package == nil || *node.Package != module || node.InternalPairs != nil {
			t.Fatalf("unexpected rooted JSON node: %+v", node)
		}
		delete(wantDepths, node.ID)
	}
	edge := rooted.Edges[0]
	if edge.From != entry || edge.To != hop || edge.Kind != "call" || edge.Certainty != "direct" || edge.Count != 2 || len(edge.Sites) != 2 {
		t.Fatalf("unexpected rooted JSON edge: %+v", edge)
	}
	for _, site := range edge.Sites {
		if site.Path != "calls.go" || site.Line != 3 || site.Column <= 0 {
			t.Fatalf("unexpected call site: %+v", site)
		}
	}
	if edge.Sites[0].Column >= edge.Sites[1].Column {
		t.Fatalf("call sites are not in source order: %+v", edge.Sites)
	}
	full, diagnostic := run(0, "--kind=calls", "--format=json", "--symbol="+entry, "--depth=1")
	if diagnostic != "" || !bytes.Equal(rootedJSON, full) {
		t.Fatalf("JSON changed with the full ID: %s %s", full, diagnostic)
	}

	const output = "package-calls.json"
	out, diagnostic := run(0, "--kind=calls", "--format=json", "--output="+output)
	if len(out) != 0 || diagnostic != "" {
		t.Fatalf("JSON file output: stdout %q, stderr %q", out, diagnostic)
	}
	out, diagnostic = run(2, "--kind=calls", "--format=json", "--symbol=Clash", "--output="+output)
	_, candidates, _ := strings.Cut(strings.TrimSuffix(diagnostic, "\n"), "\n")
	if len(out) != 0 || candidates != strings.Join(wantIDs, "\n") {
		t.Fatalf("ambiguous JSON selector: stdout %q, stderr %q", out, diagnostic)
	}
	if current, err := os.ReadFile(filepath.Join(root, output)); err != nil || !bytes.Equal(current, packagesJSON) {
		t.Fatalf("ambiguous JSON selector replaced the existing report: %v", err)
	}

	const yamlOutput = "package-calls.yaml"
	out, diagnostic = run(0, "--kind=calls", "--format=yaml", "--output="+yamlOutput)
	if len(out) != 0 || diagnostic != "" {
		t.Fatalf("YAML file output: stdout %q, stderr %q", out, diagnostic)
	}
	packagesYAML, err := os.ReadFile(filepath.Join(root, yamlOutput))
	if err != nil {
		t.Fatal(err)
	}
	assertCallGraphYAMLMatchesJSON(t, packagesYAML, packagesJSON)

	rootedYAML, diagnostic := run(0, "--kind=calls", "--format=yaml", "--symbol=Entry", "--depth=1")
	repeatedYAML, repeatedDiagnostic := run(0, "--kind=calls", "--format=yaml", "--symbol="+entry, "--depth=1")
	if diagnostic != "" || repeatedDiagnostic != "" || !bytes.Equal(rootedYAML, repeatedYAML) {
		t.Fatalf("YAML changed with the full ID: %s %s", diagnostic, repeatedDiagnostic)
	}
	assertCallGraphYAMLMatchesJSON(t, rootedYAML, rootedJSON)
}

func assertCallGraphYAMLMatchesJSON(t *testing.T, yamlData, jsonData []byte) {
	t.Helper()
	var document any
	if err := yaml.Load(yamlData, &document); err != nil {
		t.Fatalf("invalid call graph YAML: %v", err)
	}
	converted, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(converted, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(jsonData, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded call graph YAML differs from JSON\nYAML: %s\nJSON: %s", yamlData, jsonData)
	}
}

type cliCallGraphJSON struct {
	SchemaVersion int    `json:"schemaVersion"`
	Kind          string `json:"kind"`
	View          string `json:"view"`
	Status        string `json:"status"`
	Profile       string `json:"profile"`
	Root          *string
	Depth         *int
	Nodes         []struct {
		ID            string  `json:"id"`
		Package       *string `json:"package"`
		Depth         *int    `json:"depth"`
		InternalPairs *int    `json:"internalPairs"`
	}
	Edges []struct {
		From, To, Kind, Certainty string
		Count                     int
		Sites                     []struct {
			Path         string
			Line, Column int
		}
		SitesTruncated bool
	}
	Issues []json.RawMessage
}

func decodeCallGraphJSON(t *testing.T, data []byte, view, status string) cliCallGraphJSON {
	t.Helper()
	var result cliCallGraphJSON
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		t.Fatalf("invalid %s call graph JSON: %v\n%s", view, err, data)
	}
	if result.SchemaVersion != 1 || result.Kind != "calls" || result.View != view || result.Status != status ||
		result.Profile == "" || result.Nodes == nil || result.Edges == nil || result.Issues == nil {
		t.Fatalf("unexpected %s call graph document: %s", view, data)
	}
	return result
}
