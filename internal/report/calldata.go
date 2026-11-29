package report

import (
	"context"
	"fmt"
	"io"

	"go.yaml.in/yaml/v4"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

// CallGraphKind identifies the graph command's direct-call projection.
const CallGraphKind = "calls"

type callDataNode struct {
	ID            string `json:"id" yaml:"id"`
	InternalPairs *int   `json:"internalPairs,omitempty" yaml:"internalPairs,omitempty"`
	Package       string `json:"package,omitempty" yaml:"package,omitempty"`
	Depth         *int   `json:"depth,omitempty" yaml:"depth,omitempty"`
}

// WriteCallData writes the semantic projection of a direct-call graph as JSON or YAML.
func WriteCallData(ctx context.Context, w io.Writer, format string, view index.CallView, status analysis.Status, issues []analysis.Issue) error {
	const schemaVersion = 1

	if err := ctx.Err(); err != nil {
		return err
	}

	result := struct {
		SchemaVersion int              `json:"schemaVersion" yaml:"schemaVersion"`
		Kind          string           `json:"kind" yaml:"kind"`
		View          string           `json:"view" yaml:"view"`
		Status        analysis.Status  `json:"status" yaml:"status"`
		Profile       string           `json:"profile" yaml:"profile"`
		Root          string           `json:"root,omitempty" yaml:"root,omitempty"`
		Depth         int              `json:"depth,omitempty" yaml:"depth,omitempty"`
		Nodes         []callDataNode   `json:"nodes" yaml:"nodes"`
		Edges         []graph.Edge     `json:"edges" yaml:"edges"`
		Issues        []analysis.Issue `json:"issues" yaml:"issues"`
	}{
		SchemaVersion: schemaVersion,
		Kind:          CallGraphKind,
		View:          "packages",
		Status:        status,
		Profile:       view.Profile,
		Nodes:         make([]callDataNode, len(view.Nodes)),
		Edges:         view.Edges,
		Issues:        issues,
	}

	rooted := view.Root != ""
	if rooted {
		result.View = "function"
		result.Root = view.Root
		result.Depth = view.Depth
	}

	if result.Edges == nil {
		result.Edges = []graph.Edge{}
	}

	if result.Issues == nil {
		result.Issues = []analysis.Issue{}
	}

	for i := range view.Nodes {
		if err := ctx.Err(); err != nil {
			return err
		}

		node := &view.Nodes[i]
		entry := &result.Nodes[i]

		entry.ID = node.ID
		if rooted {
			entry.Package = node.Package
			entry.Depth = &node.Depth
		} else {
			entry.InternalPairs = &node.InternalPairs
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	switch format {
	case FormatJSON:
		if err := WriteJSON(w, result); err != nil {
			return err
		}
	case FormatYAML:
		dumper, err := yaml.NewDumper(w)
		if err != nil {
			return err
		}

		if err := dumper.Dump(result); err != nil {
			return err
		}

		if err := dumper.Close(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported call graph data format %q", format)
	}

	return ctx.Err()
}
