// Package index converts a Go load session into stable declarations and references.
// Analysis consumers treat the index, ASTs and go/types objects as read-only.
package index

import (
	"cmp"
	"context"
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"iter"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/types/objectpath"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/project"
)

// Symbol kinds identify declarations in the semantic index.
const (
	SymbolFunc            = "func"
	SymbolMethod          = "method"
	SymbolClosure         = "closure"
	SymbolType            = "type"
	SymbolField           = "field"
	SymbolInterfaceMethod = "interface-method"
	SymbolLocal           = "local"
	SymbolConst           = "const"
	SymbolVar             = "var"
	symbolFile            = "file"
	symbolObject          = "object"
)

// Symbol describes an indexed Go declaration and its lexical owner, if any.
type Symbol struct {
	ID, Package, Kind, Name, Owner                  string
	Location                                        analysis.Location
	Exported, Generated, Test, External, Documented bool
	Object                                          types.Object
}

// Reference kinds distinguish semantic uses of Go declarations.
const (
	RefCall          = "call"
	RefMethodValue   = "method-value"
	RefTypeUse       = "type-use"
	RefEmbed         = "embed"
	RefRead          = "read"
	RefWrite         = "write"
	RefReadWrite     = "read-write"
	RefAddress       = "address"
	refCompositeInit = "composite-init"
)

// Reference records a classified use of a declaration at a source location.
type Reference struct {
	Source, Target, Kind               string
	Location                           analysis.Location
	Certainty                          analysis.Certainty
	Generated, Test, InterfaceContract bool
	Shared                             bool
	InterfaceReceiver                  string
	OwnReceiver, InvariantCheck        bool
	ResultAccess                       string
	ResultShared                       bool
	ResultUses                         []ResultUse
}

// Import records a package import and its source location.
type Import struct {
	Source, Target  string
	Location        analysis.Location
	Generated, Test bool
}

// Call records a call site, its resolution certainty, and observed argument bindings.
// Target identifies the indexed callee when available.
type Call struct {
	Target          string
	Receiver        string
	OwnReceiver     bool
	Certainty       analysis.Certainty
	Location        analysis.Location
	Slots           []string
	SlotOffset      int
	Variadic        bool
	ArgumentDigests []string
}

// Function holds the body, parameter identities, and call observations for an
// indexed function, method, or closure.
type Function struct {
	ID               string
	Body             *ast.BlockStmt
	ParameterIDs     []string
	Statements       int
	ForwardTo        string
	ForwardCertainty analysis.Certainty
	Calls            []Call
	Accessors        []Accessor
}

// Accessor operations describe how a method exposes its receiver's field.
const (
	AccessorSet           = "set"
	AccessorReturnCopy    = "return-copy"
	AccessorReturnAddress = "return-address"
	AccessorReturnMutable = "return-mutable"
)

// Accessor is a method operation that directly exposes its receiver's field.
type Accessor struct {
	Field     string
	Operation string
	Location  analysis.Location
}

// ResultUse records a direct use of a newly bound call result in its block.
type ResultUse struct {
	Slot     int
	Kind     string
	Location analysis.Location
}

// File describes an indexed source file and its owning package and module.
type File struct {
	project.File
	Package    string
	ModuleRoot string
	Statements int
}

// Index holds declarations, references, and observations for one Go build profile.
// Consumers must treat it as read-only.
type Index struct {
	Symbols      map[string]Symbol
	Functions    map[string]Function
	References   []Reference
	Imports      []Import
	Files        []File
	Decisions    []DecisionSite
	Blocks       []Block
	BranchGroups [][]Block
	// StatementCalls maps standalone call expressions by AST identity.
	StatementCalls map[*ast.CallExpr]string
	DocLinks       []DocLink
	Complete       bool

	legacySymbolIDs        map[string]string
	externalTestNamespaces map[string]string
}

// CanonicalSymbolID resolves older IDs for members and external test symbols.
// An existing production symbol keeps its original ID.
func (i *Index) CanonicalSymbolID(id string) string {
	if canonical := i.legacySymbolIDs[id]; canonical != "" {
		return canonical
	}

	if _, exists := i.Symbols[id]; exists || len(i.externalTestNamespaces) == 0 {
		return id
	}

	path, member, ok := strings.Cut(id, "#")

	namespace := i.externalTestNamespaces[path]
	if !ok || namespace == "" {
		return id
	}

	qualified := namespace + "#" + member
	if canonical := i.legacySymbolIDs[qualified]; canonical != "" {
		return canonical
	}

	if _, exists := i.Symbols[qualified]; exists {
		return qualified
	}

	return id
}

// SourceFileSymbol returns the lexical owner for path in a package namespace.
// An unknown file returns the zero symbol.
func (i *Index) SourceFileSymbol(namespace, path string) Symbol {
	return i.Symbols[fileSymbolID(namespace, path)]
}

func fileSymbolID(namespace, path string) string { return namespace + "#" + symbolFile + ":" + path }

func (i *Index) rememberSymbolID(legacy, canonical string) {
	if i.legacySymbolIDs == nil {
		i.legacySymbolIDs = make(map[string]string)
	}

	i.legacySymbolIDs[legacy] = canonical
}

type builder struct {
	ctx context.Context
	*Index
	pkg             project.Package
	file            project.File
	ids             map[types.Object]string
	owners          map[ast.Node]string
	valueOwners     map[ast.Node][]string
	ordinals        map[string]int
	testPackages    map[*types.Package]string
	fieldTypes      map[project.TypeName]project.FieldTypeLink
	fieldOwners     map[project.TypeName]project.TypeName
	fieldPaths      objectpath.Encoder
	fieldPathsSeen  map[*types.Var]struct{}
	nestedFieldIDs  map[*types.Var]string
	visited         int
	references      []Reference
	referenceChunks [][]Reference
	referenceCount  int
}

const maxReferences = 2_000_000

// referencesPerChunk sets the growth chunk size after the initial slice is
// full at or above this threshold. Chunks keep earlier records in place until
// Build copies them into the contiguous result.
const referencesPerChunk = 4_096

// Build indexes the available typed syntax for the target packages in p.
// The result carries the project's completeness status.
func Build(ctx context.Context, p *project.Project) (*Index, error) {
	result := &Index{Symbols: make(map[string]Symbol), Functions: make(map[string]Function), Complete: p.Complete}

	b := builder{
		ctx: ctx, Index: result, ids: make(map[types.Object]string),
		owners: make(map[ast.Node]string), valueOwners: make(map[ast.Node][]string), ordinals: make(map[string]int),
		fieldTypes: p.FieldTypes, fieldOwners: make(map[project.TypeName]project.TypeName),
		fieldPathsSeen: make(map[*types.Var]struct{}),
	}
	targets := p.TargetPackages()
	b.indexExternalTestNamespaces(targets)

	if err := b.indexNestedFieldIDs(p); err != nil {
		return nil, err
	}

	// Declare every target first, so a reference always resolves to a declaration
	// independently of package order.
	if err := b.indexFiles(targets, b.declare); err != nil {
		return nil, err
	}

	if err := b.indexFiles(targets, func(file *ast.File) {
		b.collect(file)
		b.observations(file)
		b.docLinks(file)
	}); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	references, err := b.finishReferences()
	if err != nil {
		return nil, err
	}

	result.References = references
	// Compare by index so the sort doesn't copy large records into the comparator.
	sort.Slice(result.References, func(i, j int) bool {
		a, b := &result.References[i], &result.References[j]
		if order := compareLocation(a.Location, b.Location); order != 0 {
			return order < 0
		}

		if order := cmp.Compare(a.Source, b.Source); order != 0 {
			return order < 0
		}

		if order := cmp.Compare(a.Target, b.Target); order != 0 {
			return order < 0
		}

		return a.Kind < b.Kind
	})
	slices.SortFunc(result.Imports, func(a, b Import) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Target, b.Target), compareLocation(a.Location, b.Location))
	})
	slices.SortFunc(result.Files, func(a, b File) int { return cmp.Compare(a.Path, b.Path) })

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

func (b *builder) indexExternalTestNamespaces(targets iter.Seq[project.Package]) {
	for pkg := range targets {
		if pkg.Variant != project.ExternalTest || pkg.Raw == nil || pkg.Raw.Types == nil {
			continue
		}

		if b.testPackages == nil {
			b.testPackages = make(map[*types.Package]string)
			b.externalTestNamespaces = make(map[string]string)
		}

		namespace := pkg.SymbolNamespace()
		b.testPackages[pkg.Raw.Types] = namespace
		b.externalTestNamespaces[pkg.ImportPath] = namespace
	}
}

func (b *builder) symbolNamespace(pkg *types.Package) string {
	if namespace := b.testPackages[pkg]; namespace != "" {
		return namespace
	}

	return pkg.Path()
}

func (b *builder) indexFiles(targets iter.Seq[project.Package], index func(*ast.File)) error {
	for pkg := range targets {
		if pkg.Raw.TypesInfo == nil || pkg.Raw.Fset == nil {
			continue
		}

		if err := b.ctx.Err(); err != nil {
			return err
		}

		b.pkg = pkg

		files := make(map[string]project.File, len(pkg.Files))
		for _, file := range pkg.Files {
			files[file.Physical] = file
		}

		for _, f := range pkg.Raw.Syntax {
			if err := b.ctx.Err(); err != nil {
				return err
			}

			position := pkg.Raw.Fset.PositionFor(f.Package, false)

			file, ok := files[position.Filename]
			if !ok {
				continue
			}

			b.file = file

			index(f)

			if b.referenceCount >= maxReferences {
				return errors.New("semantic reference limit exceeded")
			}
		}
	}

	return nil
}

func (b *builder) finishReferences() ([]Reference, error) {
	if len(b.referenceChunks) == 0 {
		return b.references, nil
	}

	result := make([]Reference, b.referenceCount)

	var offset int

	for _, chunk := range b.referenceChunks {
		if err := b.ctx.Err(); err != nil {
			return nil, err
		}

		offset += copy(result[offset:], chunk)
	}

	copy(result[offset:], b.references)

	return result, b.ctx.Err()
}

func (b *builder) proceed() bool {
	const nodesPerCancellationCheck = 256
	if b.visited%nodesPerCancellationCheck == 0 && b.ctx.Err() != nil {
		// Stay at the checkpoint so PreorderStack also prunes siblings.
		return false
	}

	b.visited++

	return true
}

func (b *builder) declare(file *ast.File) {
	prefix := b.pkg.SymbolNamespace()
	fileOwner := fileSymbolID(prefix, b.file.Path)
	b.owners[file] = fileOwner
	b.addSymbol(fileOwner, symbolFile, b.file.Path, "", file.Package, nil, false)
	info := b.pkg.Raw.TypesInfo

	ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
		if !b.proceed() {
			return false
		}

		switch n := n.(type) {
		case *ast.FuncDecl:
			b.declareFunction(n, prefix, fileOwner)
		case *ast.FuncLit:
			owner := b.enclosing(stack)
			id := b.next(owner, SymbolClosure)
			b.owners[n] = id
			b.addSymbol(id, SymbolClosure, "", owner, n.Pos(), nil, false)
			b.Functions[id] = Function{ID: id, Body: n.Body}
		case *ast.TypeSpec:
			b.declareType(n, stack, prefix)
		case *ast.ValueSpec:
			b.declareValues(n, stack, prefix)
		case *ast.Ident:
			b.declareIdentifier(n, stack, prefix)
		}

		return true
	})

	for _, decl := range file.Decls {
		if !b.proceed() {
			return
		}

		if group, ok := decl.(*ast.GenDecl); ok && group.Tok == token.CONST && len(group.Specs) > 1 {
			b.recordImplicitConstValues(group)
		}

		fn, ok := decl.(*ast.FuncDecl)
		if !ok || b.owners[fn] == "" {
			continue
		}

		id := b.owners[fn]
		record := b.Functions[id]

		for _, param := range fn.Type.Params.List {
			if len(param.Names) == 0 {
				record.ParameterIDs = append(record.ParameterIDs, "")
			}

			for _, name := range param.Names {
				record.ParameterIDs = append(record.ParameterIDs, b.ids[info.Defs[name]])
			}
		}

		b.Functions[id] = record
	}
}

func (b *builder) declareFunction(n *ast.FuncDecl, prefix, fileOwner string) {
	obj, _ := b.pkg.Raw.TypesInfo.Defs[n.Name].(*types.Func)
	if obj == nil {
		return
	}

	id, owner, kind := prefix+"#"+SymbolFunc+":"+n.Name.Name, "", SymbolFunc
	if receive := receiverName(obj); receive != "" {
		kind = SymbolMethod
		id = prefix + "#" + SymbolMethod + ":" + receive + "." + obj.Name()
		owner = prefix + "#" + SymbolType + ":" + receive

		if obj.Name() == "_" {
			id = b.next(fileOwner, SymbolMethod+":"+receive+"._")
		}
	} else if obj.Name() == "init" || obj.Name() == "_" {
		id = b.next(fileOwner, obj.Name())
	}

	b.owners[n] = id
	b.addSymbol(id, kind, obj.Name(), owner, n.Name.Pos(), obj, n.Doc != nil)
	b.Functions[id] = Function{ID: id, Body: n.Body}
}

func (b *builder) declareType(n *ast.TypeSpec, stack []ast.Node, prefix string) {
	obj, _ := b.pkg.Raw.TypesInfo.Defs[n.Name].(*types.TypeName)
	if obj == nil {
		return
	}

	id, owner := prefix+"#"+SymbolType+":"+n.Name.Name, ""
	if obj.Parent() != obj.Pkg().Scope() {
		owner = b.enclosing(stack)
		id = b.next(owner, SymbolType+":"+n.Name.Name)
	}

	b.owners[n] = id
	doc := declarationHasDoc(n.Doc, stack)

	b.addSymbol(id, SymbolType, obj.Name(), owner, n.Name.Pos(), obj, doc)
}

func (b *builder) declareValues(n *ast.ValueSpec, stack []ast.Node, prefix string) {
	var grouped []string
	if len(n.Names) > 1 {
		grouped = make([]string, len(n.Names))
	}

	for i, name := range n.Names {
		obj := b.pkg.Raw.TypesInfo.Defs[name]
		if obj == nil || obj.Pkg() == nil || obj.Parent() != obj.Pkg().Scope() || name.Name == "_" {
			continue
		}

		kind := SymbolVar
		if _, ok := obj.(*types.Const); ok {
			kind = SymbolConst
		}

		id := prefix + "#" + kind + ":" + name.Name
		if len(n.Names) == 1 {
			b.owners[n] = id
		} else {
			grouped[i] = id
		}

		doc := declarationHasDoc(n.Doc, stack)

		b.addSymbol(id, kind, obj.Name(), "", name.Pos(), obj, doc)
	}

	if len(grouped) != 0 {
		b.recordGroupedValues(n, grouped)
	}
}

// A tuple expression supplies every declared value. In an expression list,
// each initializer supplies only its corresponding value.
func (b *builder) recordGroupedValues(n *ast.ValueSpec, ids []string) {
	if len(n.Values) == len(ids) {
		for i, expr := range n.Values {
			if ids[i] != "" {
				b.valueOwners[expr] = ids[i : i+1 : i+1]
			}
		}
	}

	owners := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != "" {
			owners = append(owners, id)
		}
	}

	if len(owners) == 0 {
		return
	}

	if n.Type != nil {
		b.valueOwners[n.Type] = owners
	}

	if len(n.Values) == 1 {
		b.valueOwners[n.Values[0]] = slices.Clip(owners)
	}
}

// An empty const spec repeats the preceding explicit type and expressions.
// Attribute each reused expression to the constant in the corresponding slot.
func (b *builder) recordImplicitConstValues(group *ast.GenDecl) {
	info := b.pkg.Raw.TypesInfo

	var explicit *ast.ValueSpec

	for _, spec := range group.Specs {
		if !b.proceed() {
			return
		}

		constant, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}

		if len(constant.Values) != 0 {
			explicit = constant
			continue
		}

		if explicit == nil || len(explicit.Values) != len(constant.Names) {
			continue
		}

		for at, name := range constant.Names {
			if owner := b.ids[info.Defs[name]]; owner != "" {
				b.addImplicitConstOwner(explicit.Values[at], explicit, owner)

				if explicit.Type != nil {
					b.addImplicitConstOwner(explicit.Type, explicit, owner)
				}
			}
		}
	}
}

func (b *builder) addImplicitConstOwner(expr ast.Expr, explicit *ast.ValueSpec, owner string) {
	owners := b.valueOwners[expr]
	if original := b.owners[explicit]; len(owners) == 0 && original != "" {
		owners = append(owners, original)
	}

	b.valueOwners[expr] = append(owners, owner)
}

func declarationHasDoc(doc *ast.CommentGroup, stack []ast.Node) bool {
	if doc != nil {
		return true
	}

	if len(stack) == 0 {
		return false
	}

	decl, ok := stack[len(stack)-1].(*ast.GenDecl)

	return ok && len(decl.Specs) == 1 && decl.Doc != nil
}

func (b *builder) declareIdentifier(n *ast.Ident, stack []ast.Node, prefix string) {
	obj := b.pkg.Raw.TypesInfo.Defs[n]
	if obj == nil || obj.Pkg() == nil || n.Name == "_" || b.ids[obj] != "" {
		return
	}

	switch obj := obj.(type) {
	case *types.Var:
		owner := b.enclosing(stack)

		if obj.IsField() {
			id := b.memberID(stack, owner, SymbolField, obj.Name(), isStruct)
			if id != owner+"."+obj.Name() {
				if stable := b.fieldObjectID(obj); stable != "" {
					b.rememberSymbolID(id, stable)
					id = stable
				}
			}

			b.addSymbol(id, SymbolField, obj.Name(), owner, n.Pos(), obj, false)
		} else {
			b.addSymbol(b.next(owner, SymbolLocal+":"+obj.Name()), SymbolLocal, obj.Name(), owner, n.Pos(), obj, false)
		}
	case *types.Const, *types.Label:
		owner := b.enclosing(stack)
		b.addSymbol(b.next(owner, SymbolLocal+":"+obj.Name()), SymbolLocal, obj.Name(), owner, n.Pos(), obj, false)
	case *types.Func:
		owner := b.enclosing(stack)

		id := b.memberID(stack, owner, SymbolInterfaceMethod, obj.Name(), isInterface)

		if recv := receiverName(obj); recv != "" && owner == prefix+"#"+SymbolType+":"+recv {
			b.rememberSymbolID(prefix+"#"+SymbolMethod+":"+recv+"."+obj.Name(), id)
		}

		b.addSymbol(id, SymbolInterfaceMethod, obj.Name(), owner, n.Pos(), obj, false)
	}
}

// memberID keeps the old ordinal reserved for parenthesized type bodies so
// that subsequent anonymous members retain their identifiers.
func (b *builder) memberID(stack []ast.Node, owner, kind, name string, isBody func(ast.Node) bool) string {
	// A directly declared member has Field, FieldList, its type body and TypeSpec ancestors.
	const (
		typeBodyOffset = 3
		typeSpecOffset = typeBodyOffset + 1
	)

	id := owner + "." + name
	if len(stack) >= typeSpecOffset && isBody(stack[len(stack)-typeBodyOffset]) &&
		b.owners[stack[len(stack)-typeSpecOffset]] == owner {
		return id
	}

	legacy := b.next(owner, kind+":"+name)
	if b.directMemberDeclaration(stack, owner, isBody) != nil {
		b.rememberSymbolID(legacy, id)
		return id
	}

	return legacy
}

// directMemberDeclaration finds the type declaration containing the nearest
// field directly. Parentheses and embedded type syntax can add ancestors.
func (b *builder) directMemberDeclaration(stack []ast.Node, owner string, isBody func(ast.Node) bool) *ast.TypeSpec {
	for i := len(stack) - 1; i >= 3; i-- {
		if _, ok := stack[i].(*ast.Field); !ok {
			continue
		}

		if !isBody(stack[i-2]) {
			return nil
		}

		for j := i - 3; j >= 0; j-- {
			switch node := stack[j].(type) {
			case *ast.ParenExpr:
				continue
			case *ast.TypeSpec:
				if b.owners[node] == owner {
					return node
				}

				return nil
			default:
				return nil
			}
		}

		return nil
	}

	return nil
}

func (b *builder) next(owner, kind string) string {
	key := owner + "#" + kind
	b.ordinals[key]++

	return key + ":" + strconv.Itoa(b.ordinals[key])
}

func (b *builder) addSymbol(id, kind, name, owner string, pos token.Pos, obj types.Object, doc bool) {
	b.Symbols[id] = Symbol{
		ID: id, Package: b.pkg.SymbolNamespace(), Kind: kind, Name: name, Owner: owner,
		Location: b.location(pos), Exported: token.IsExported(name), Generated: b.file.Generated,
		Test: b.file.Test, Documented: doc, Object: obj,
	}
	if obj != nil {
		b.ids[obj] = id
	}
}

func (b *builder) enclosing(stack []ast.Node) string {
	for _, s := range slices.Backward(stack) {
		if owner := b.owners[s]; owner != "" {
			return owner
		}
	}

	return ""
}

func (b *builder) location(pos token.Pos) analysis.Location {
	p := b.pkg.Raw.Fset.PositionFor(pos, false)
	if !p.IsValid() {
		return analysis.Location{}
	}

	return analysis.Location{Path: b.file.Path, Line: p.Line, Column: b.file.Column(p.Offset, p.Column)}
}

func compareLocation(a, b analysis.Location) int {
	if order := cmp.Compare(a.Path, b.Path); order != 0 {
		return order
	}

	if order := cmp.Compare(a.Line, b.Line); order != 0 {
		return order
	}

	return cmp.Compare(a.Column, b.Column)
}

func receiverName(fn *types.Func) string {
	sig := fn.Signature()
	if sig.Recv() == nil {
		return ""
	}

	named := namedType(sig.Recv().Type())
	if named == nil {
		return ""
	}

	return named.Obj().Name()
}

func namedType(t types.Type) *types.Named {
	t = types.Unalias(t)
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}

	named, _ := t.(*types.Named)
	if named == nil {
		return nil
	}

	return named.Origin()
}

func (b *builder) resolve(obj types.Object) string {
	if obj == nil || obj.Pkg() == nil {
		return ""
	}

	switch x := obj.(type) {
	case *types.Var:
		obj = x.Origin()
	case *types.Func:
		obj = x.Origin()
	}

	if id, found := b.ids[obj]; found {
		return id
	}

	pkg := b.symbolNamespace(obj.Pkg())
	id, kind, owner := "", "", ""

	switch obj := obj.(type) {
	case *types.Func:
		kind = SymbolFunc

		if recv := receiverName(obj); recv != "" {
			owner = pkg + "#" + SymbolType + ":" + recv

			methodID := pkg + "#" + SymbolMethod + ":" + recv + "." + obj.Name()
			if dynamicReceiver(obj.Signature().Recv().Type()) {
				id, kind = owner+"."+obj.Name(), SymbolInterfaceMethod
				b.rememberSymbolID(methodID, id)
			} else {
				id, kind = methodID, SymbolMethod
			}
		}
	case *types.Var:
		kind = SymbolVar
		if obj.IsField() {
			id, kind = b.fieldObjectID(obj), SymbolField
		}
	case *types.TypeName:
		kind = SymbolType
	case *types.Const:
		kind = SymbolConst
	}

	if id == "" && kind != "" && obj.Parent() == obj.Pkg().Scope() {
		id = pkg + "#" + kind + ":" + obj.Name()
	}

	if id == "" {
		if path, err := objectpath.For(obj); err == nil {
			id, kind = pkg+"#"+symbolObject+":"+string(path), symbolObject
		}
	}

	b.ids[obj] = id
	if id != "" {
		if _, exists := b.Symbols[id]; !exists {
			b.Symbols[id] = Symbol{
				ID: id, Package: pkg, Kind: kind, Name: obj.Name(), Owner: owner,
				External: true, Exported: obj.Exported(), Object: obj,
			}
		}
	}

	return id
}

func (b *builder) fieldID(t types.Type, field *types.Var) string {
	if field == nil {
		return ""
	}

	origin := field.Origin()

	view := project.FieldTypeName(t, b.symbolNamespace)
	if owner := b.fieldOwner(view); owner.Package != "" && origin.Pkg() != nil && owner.Package == b.symbolNamespace(origin.Pkg()) {
		typeID := fieldTypeID(owner)

		id := typeID + "." + origin.Name()
		if named := namedType(t); named != nil {
			if legacyOwner := project.FieldTypeName(named, b.symbolNamespace); legacyOwner.Package != "" && legacyOwner != owner {
				b.rememberSymbolID(fieldTypeID(legacyOwner)+"."+origin.Name(), id)
			}
		} else if _, exists := b.fieldPathsSeen[origin]; !exists {
			b.fieldPathsSeen[origin] = struct{}{}
			if path, err := b.fieldPaths.For(origin); err == nil {
				b.rememberSymbolID(owner.Package+"#"+symbolObject+":"+string(path), id)
			}
		}

		b.ids[origin] = id
		if _, exists := b.Symbols[id]; !exists {
			if decl := origin.Pkg().Scope().Lookup(owner.Name); decl != nil {
				b.resolve(decl)
			}

			b.Symbols[id] = Symbol{
				ID: id, Package: owner.Package, Kind: SymbolField, Name: origin.Name(),
				Owner: typeID, External: true, Exported: origin.Exported(), Object: origin,
			}
		}

		return id
	}

	if id := b.ids[origin]; id != "" {
		return id
	}

	if owner := namedType(t); owner != nil {
		typeID := b.resolve(owner.Obj())
		if typeID != "" {
			id := typeID + "." + field.Name()

			b.ids[field.Origin()] = id
			if _, exists := b.Symbols[id]; !exists {
				b.Symbols[id] = Symbol{
					ID: id, Package: b.symbolNamespace(owner.Obj().Pkg()), Kind: SymbolField,
					Name: field.Name(), Owner: typeID, External: true, Exported: field.Exported(), Object: field.Origin(),
				}
			}

			return id
		}
	}

	return b.resolve(field)
}

func fieldTypeID(t project.TypeName) string { return t.Package + "#" + SymbolType + ":" + t.Name }

// fieldOwner follows declarations from the selected type to a struct literal.
// The path may cross packages and comes from separately checked source, so no
// object pointer comparisons between type-checking sessions are needed.
func (b *builder) fieldOwner(view project.TypeName) project.TypeName {
	if owner, cached := b.fieldOwners[view]; cached {
		return owner
	}

	var (
		path   []project.TypeName
		result project.TypeName
	)

	for current := view; current.Package != "" && b.ctx.Err() == nil; {
		if owner, cached := b.fieldOwners[current]; cached {
			result = owner
			break
		}
		// An unresolved sentinel also breaks cycles in incomplete inputs.
		b.fieldOwners[current] = project.TypeName{}
		path = append(path, current)

		next := b.fieldTypes[current].Target
		if current == next {
			result = current
			break
		}

		current = next
	}

	for _, name := range path {
		b.fieldOwners[name] = result
	}

	return result
}
