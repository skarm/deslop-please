package index

import (
	"go/ast"
	"go/doc/comment"
	"go/token"
	"go/types"
	"net/url"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
)

// DocLink records a resolved link from an exported declaration's doc comment
// to an unexported declaration in the same package.
type DocLink struct {
	Source, Target string
	Location       analysis.Location
}

func (b *builder) docLinks(file *ast.File) {
	pkg := b.pkg.Raw.Types
	if b.file.Generated || b.file.Test || pkg == nil {
		return
	}

	parser := comment.Parser{LookupSym: func(recv, name string) bool {
		return resolveDocSymbol(pkg, recv, name) != nil
	}}
	visit := func(id string, group *ast.CommentGroup) {
		if group == nil || !b.Symbols[id].Exported {
			return
		}

		seen := make(map[string]struct{})
		b.addDocLinks(pkg, id, group.Pos(), parser.Parse(group.Text()).Content, seen)
	}

	for _, decl := range file.Decls {
		if !b.proceed() {
			return
		}

		switch n := decl.(type) {
		case *ast.FuncDecl:
			visit(b.owners[n], n.Doc)
		case *ast.GenDecl:
			b.visitSpecDocs(n, visit)
		}
	}
}

func (b *builder) visitSpecDocs(decl *ast.GenDecl, visit func(string, *ast.CommentGroup)) {
	for _, spec := range decl.Specs {
		var (
			names []*ast.Ident
			group *ast.CommentGroup
		)

		switch x := spec.(type) {
		case *ast.TypeSpec:
			names = []*ast.Ident{x.Name}
			group = x.Doc
		case *ast.ValueSpec:
			names = x.Names
			group = x.Doc
		}

		if group == nil && len(decl.Specs) == 1 {
			group = decl.Doc
		}

		for _, name := range names {
			visit(b.ids[b.pkg.Raw.TypesInfo.Defs[name]], group)
		}
	}
}

func resolveDocSymbol(pkg *types.Package, recv, name string) types.Object {
	if recv == "" {
		return pkg.Scope().Lookup(name)
	}

	t, ok := pkg.Scope().Lookup(recv).(*types.TypeName)
	if !ok {
		return nil
	}

	obj, _, _ := types.LookupFieldOrMethod(t.Type(), true, pkg, name)
	if _, ok := obj.(*types.Func); ok {
		return obj
	}

	return nil
}

func (b *builder) addDocLinks(pkg *types.Package, id string, pos token.Pos, blocks []comment.Block, seen map[string]struct{}) {
	const maxLinksPerComment = 32

	for _, block := range blocks {
		var text []comment.Text

		switch block := block.(type) {
		case *comment.Paragraph:
			text = block.Text
		case *comment.Heading:
			text = block.Text
		case *comment.List:
			for _, item := range block.Items {
				b.addDocLinks(pkg, id, pos, item.Content, seen)
			}
		}

		for _, item := range text {
			if len(seen) >= maxLinksPerComment {
				return
			}

			target := b.docLinkTarget(pkg, item)
			if _, exists := seen[target]; target == "" || exists {
				continue
			}

			seen[target] = struct{}{}
			b.DocLinks = append(b.DocLinks, DocLink{Source: id, Target: target, Location: b.location(pos)})
		}
	}
}

func (b *builder) docLinkTarget(pkg *types.Package, item comment.Text) string {
	var recv, name string

	switch link := item.(type) {
	case *comment.DocLink:
		if link.ImportPath != "" {
			return ""
		}

		recv, name = link.Recv, link.Name
	case *comment.Link:
		// An explicit current-package fragment can name private declarations.
		// Resolve it locally without requesting the URL.
		u, err := url.Parse(link.URL)
		if err != nil || u.Scheme != "https" || u.Path != "/"+pkg.Path() || u.Fragment == "" {
			return ""
		}

		// URL.Path decodes escapes, including reserved characters that
		// can occur in Go import paths. Preserve their URI semantics.
		escaped := strings.ToLower(u.RawPath)
		if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%2b") {
			return ""
		}

		const docHost = "pkg.go.dev"

		host, port, _ := strings.Cut(u.Host, ":")
		// URI host names use ASCII case folding. The length check excludes
		// non-ASCII runes that Unicode case folding would equate with ASCII.
		if len(host) != len(docHost) || !strings.EqualFold(host, docHost) ||
			port != "" && strings.TrimLeft(port, "0") != "443" {
			return ""
		}

		fragment := strings.TrimPrefix(u.Fragment, "*")
		if before, after, ok := strings.Cut(fragment, "."); ok {
			recv, name = before, after
		} else {
			name = fragment
		}
	default:
		return ""
	}

	obj := resolveDocSymbol(pkg, recv, name)
	if obj == nil || obj.Exported() || obj.Pkg() != pkg {
		return ""
	}

	return b.resolve(obj)
}
