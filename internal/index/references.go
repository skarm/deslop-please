package index

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strconv"

	"golang.org/x/mod/module"

	"github.com/skarm/deslop-please/internal/analysis"
)

func (b *builder) collect(file *ast.File) {
	record := File{File: b.file, Package: b.pkg.SymbolNamespace(), ModuleRoot: b.pkg.ModuleRoot}
	resultUses := make(map[*ast.CallExpr][]ResultUse)

	b.collectImports(file)

	ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
		if !b.proceed() || b.referenceCount >= maxReferences {
			return false
		}

		if block, ok := n.(*ast.BlockStmt); ok {
			b.collectLocalResultUses(block, resultUses)
			return true
		}

		switch n.(type) {
		case *ast.Ident, *ast.SelectorExpr, *ast.CompositeLit, *ast.CallExpr:
		default:
			if statement, ok := n.(ast.Stmt); ok && executable(statement) {
				owner, _ := b.referenceOwner(n, stack)

				record.Statements++

				b.countStatement(owner)
			}

			return true
		}

		owner, additional := b.referenceOwner(n, stack)
		b.collectReference(n, stack, owner, resultUses)

		for _, id := range additional {
			if !b.proceed() || b.referenceCount >= maxReferences {
				return false
			}

			b.collectReference(n, stack, id, resultUses)
		}

		return true
	})

	for _, decl := range file.Decls {
		if !b.proceed() {
			return
		}

		if node, ok := decl.(*ast.FuncDecl); ok {
			b.collectFunctionBehavior(node)
		}
	}

	b.Files = append(b.Files, record)
}

func (b *builder) referenceOwner(node ast.Node, stack []ast.Node) (string, []string) {
	if len(b.valueOwners) == 0 {
		return b.enclosing(stack), nil
	}

	if ids := b.valueOwners[node]; len(ids) != 0 {
		return ids[0], ids[1:]
	}

	for _, parent := range slices.Backward(stack) {
		if id := b.owners[parent]; id != "" {
			return id, nil
		}

		if ids := b.valueOwners[parent]; len(ids) != 0 {
			return ids[0], ids[1:]
		}
	}

	return "", nil
}

func (b *builder) collectReference(n ast.Node, stack []ast.Node, owner string, resultUses map[*ast.CallExpr][]ResultUse) {
	switch n := n.(type) {
	case *ast.Ident:
		b.collectIdentifier(n, stack, owner, resultUses)
	case *ast.SelectorExpr:
		b.collectSelector(n, stack, owner, resultUses)
	case *ast.CompositeLit:
		b.collectComposite(n, owner)
	case *ast.CallExpr:
		b.collectCall(n, stack, owner, resultUses)
	}
}

func (b *builder) collectImports(file *ast.File) {
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err == nil && path != "C" {
			target := path
			if imported := b.pkg.Raw.Imports[path]; imported != nil {
				target = imported.PkgPath
			}

			if module.CheckImportPath(target) == nil {
				b.Imports = append(b.Imports, Import{Source: b.pkg.SymbolNamespace(), Target: target, Location: b.location(spec.Pos()), Generated: b.file.Generated, Test: b.file.Test})
			}
		}
	}
}

func (b *builder) countStatement(owner string) {
	f := b.Functions[owner]
	if f.ID != "" {
		f.Statements++
		b.Functions[owner] = f
	}
}

func (b *builder) collectIdentifier(n *ast.Ident, stack []ast.Node, owner string, resultUses map[*ast.CallExpr][]ResultUse) {
	info := b.pkg.Raw.TypesInfo

	if len(stack) == 0 {
		return
	}

	parent := stack[len(stack)-1]
	if selector, ok := parent.(*ast.SelectorExpr); ok && selector.Sel == n {
		return
	}

	if kv, ok := parent.(*ast.KeyValueExpr); ok && kv.Key == n {
		if v, ok := info.Uses[n].(*types.Var); ok && v.IsField() {
			return
		}
	}

	obj := info.Uses[n]

	kind, certainty := b.useKind(obj, n, stack)
	if field, ok := obj.(*types.Var); ok && field.IsField() && info.Defs[n] != nil {
		kind = RefEmbed

		if use := info.Defs[n]; use != nil && use.Type() != nil {
			if named := namedType(use.Type()); named != nil {
				obj = named.Obj()
			}
		}
	} else if _, ok := obj.(*types.TypeName); ok && embedded(n, stack) {
		kind = RefEmbed
	}

	id := b.resolve(obj)
	if ref := b.ref(owner, id, kind, certainty, n.Pos(), withinInterface(stack), false); ref != nil && kind == RefCall {
		b.setResultUses(ref, n, stack, resultUses)
	}
}

func (b *builder) collectSelection(n *ast.SelectorExpr, sel *types.Selection, stack []ast.Node, owner string, resultUses map[*ast.CallExpr][]ResultUse) {
	obj := sel.Obj()
	kind, certainty := b.useKind(obj, n, stack)
	id := ""
	shared := false
	ownField := false
	interfaceReceiver := ""

	if field, ok := obj.(*types.Var); ok && field.IsField() {
		t := declaringReceiver(sel)
		id = b.fieldID(t, field)
		kind, shared = b.access(n, stack, sel)
		ownField = b.ownReceiverField(n, owner, id)
	} else {
		id = b.resolve(obj)

		if dispatch := declaringReceiver(sel); dynamicReceiver(dispatch) {
			if receiver := namedType(dispatch); receiver != nil {
				interfaceReceiver = b.resolve(receiver.Obj())
			}

			if kind == RefCall {
				certainty = analysis.Inferred
			}
		}
	}

	if ref := b.ref(owner, id, kind, certainty, n.Sel.Pos(), withinInterface(stack), shared); ref != nil {
		ref.InterfaceReceiver = interfaceReceiver
		ref.OwnReceiver = ownField

		ref.InvariantCheck = ownField && b.comparesWithPrivateField(n, owner, stack)
		if kind == RefCall {
			b.setResultUses(ref, n, stack, resultUses)
		}
	}
}

func (b *builder) collectSelector(n *ast.SelectorExpr, stack []ast.Node, owner string, resultUses map[*ast.CallExpr][]ResultUse) {
	info := b.pkg.Raw.TypesInfo
	if sel := info.Selections[n]; sel != nil {
		b.collectSelection(n, sel, stack, owner, resultUses)
		return
	}

	obj := info.Uses[n.Sel]

	kind, certainty := b.useKind(obj, n, stack)
	if _, ok := obj.(*types.TypeName); ok && embedded(n, stack) {
		kind = RefEmbed
	}

	if ref := b.ref(owner, b.resolve(obj), kind, certainty, n.Sel.Pos(), withinInterface(stack), false); ref != nil && kind == RefCall {
		b.setResultUses(ref, n, stack, resultUses)
	}
}

func (b *builder) collectComposite(n *ast.CompositeLit, owner string) {
	info := b.pkg.Raw.TypesInfo

	t := info.TypeOf(n)
	if t == nil {
		return
	}

	// A literal with an elided element type can have type *T.
	if pointer, ok := t.Underlying().(*types.Pointer); ok {
		t = pointer.Elem()
	}

	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return
	}

	for i, elt := range n.Elts {
		var field *types.Var

		pos := elt.Pos()
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if name, ok := kv.Key.(*ast.Ident); ok {
				field, _ = info.Uses[name].(*types.Var)
			}
		} else if i < st.NumFields() {
			field = st.Field(i)
		}

		b.ref(owner, b.fieldID(t, field), refCompositeInit, analysis.Direct, pos, false, false)
	}
}

func (b *builder) collectCall(n *ast.CallExpr, stack []ast.Node, owner string, resultUses map[*ast.CallExpr][]ResultUse) {
	if literal, ok := ast.Unparen(n.Fun).(*ast.FuncLit); ok {
		if ref := b.ref(owner, b.owners[literal], RefCall, analysis.Direct, literal.Pos(), withinInterface(stack), false); ref != nil {
			ref.ResultAccess, ref.ResultShared = b.access(n, stack, nil)
			ref.ResultUses = resultUses[n]
		}
	}

	f := b.Functions[owner]
	if f.ID == "" {
		return
	}

	call := b.call(n)
	if method, ok := b.Symbols[owner].Object.(*types.Func); ok && call.Receiver != "" {
		if receiver := method.Signature().Recv(); receiver != nil {
			call.OwnReceiver = call.Receiver == b.resolve(receiver)
		}
	}

	if call.Target != "" || call.Certainty == analysis.Unknown {
		f.Calls = append(f.Calls, call)
		b.Functions[owner] = f
	}
}

func (b *builder) collectFunctionBehavior(node *ast.FuncDecl) {
	info := b.pkg.Raw.TypesInfo

	id := b.owners[node]
	if id == "" || node.Body == nil || node.Name.Name == "_" {
		return
	}

	f := b.Functions[id]
	f.Accessors = b.fieldAccessors(node, id)
	b.Functions[id] = f

	call := forwardedCall(node.Body)
	if call == nil {
		return
	}

	resolved := b.call(call)
	if resolved.Target == "" || resolved.Target == id || b.Symbols[resolved.Target].Kind == SymbolClosure || slices.Contains(f.ParameterIDs, "") {
		return
	}

	function, ok := info.Defs[node.Name].(*types.Func)
	if !ok {
		return
	}

	sig := function.Signature()
	targetSig, _ := info.TypeOf(call.Fun).(*types.Signature)

	argumentOffset, ok := b.forwardArgumentOffset(call, sig)
	if !ok {
		return
	}

	if sig.Variadic() != call.Ellipsis.IsValid() || targetSig == nil || len(f.ParameterIDs) < argumentOffset ||
		!slices.Equal(resolved.Slots, f.ParameterIDs[argumentOffset:]) ||
		!sameParameterTypes(sig.Params(), argumentOffset, targetSig.Params()) ||
		!sameParameterTypes(sig.Results(), 0, targetSig.Results()) {
		return
	}

	if node.Type.Results != nil && slices.ContainsFunc(node.Type.Results.List, func(result *ast.Field) bool {
		return len(result.Names) != 0
	}) {
		return
	}

	f.ForwardTo, f.ForwardCertainty = resolved.Target, resolved.Certainty
	b.Functions[id] = f
}

func (b *builder) forwardArgumentOffset(call *ast.CallExpr, sig *types.Signature) (int, bool) {
	info := b.pkg.Raw.TypesInfo
	// Delegating through arbitrary expressions can evaluate receiver-side work.
	selector, ok := unparenIndexedBase(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return 0, true
	}

	sel := info.Selections[selector]
	if sel == nil || sel.Kind() != types.MethodVal ||
		sig.Recv() != nil && b.receiverProjection(selector.X, sig.Recv()) {
		return 0, true
	}

	first, explicit := ast.Unparen(selector.X).(*ast.Ident)

	return 1, explicit && sig.Params().Len() != 0 && info.Uses[first] == sig.Params().At(0)
}

func (b *builder) receiverProjection(expr ast.Expr, receiver *types.Var) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return b.pkg.Raw.TypesInfo.Uses[x] == receiver
	case *ast.SelectorExpr:
		sel := b.pkg.Raw.TypesInfo.Selections[x]
		id, ok := ast.Unparen(x.X).(*ast.Ident)

		return ok && sel != nil && sel.Kind() == types.FieldVal && b.pkg.Raw.TypesInfo.Uses[id] == receiver
	}

	return false
}

func executable(s ast.Stmt) bool {
	switch s.(type) {
	case *ast.BlockStmt, *ast.EmptyStmt, *ast.CaseClause, *ast.CommClause, *ast.LabeledStmt:
		return false
	}

	return true
}

func (b *builder) ref(from, to, kind string, certainty analysis.Certainty, pos token.Pos, contract, shared bool) *Reference {
	if from == "" || to == "" || b.referenceCount >= maxReferences {
		return nil
	}

	if len(b.references) >= referencesPerChunk && len(b.references) == cap(b.references) {
		b.referenceChunks = append(b.referenceChunks, b.references)
		b.references = make([]Reference, 0, referencesPerChunk)
	}

	b.references = append(b.references, Reference{
		Source: from, Target: to, Kind: kind,
		Location: b.location(pos), Certainty: certainty, Generated: b.file.Generated, Test: b.file.Test, InterfaceContract: contract, Shared: shared,
	})
	b.referenceCount++

	return &b.references[len(b.references)-1]
}

func embedded(site ast.Expr, stack []ast.Node) bool {
	for i, s := range slices.Backward(stack) {
		switch node := s.(type) {
		case *ast.Field:
			if len(node.Names) != 0 || i < 2 || !(isStruct(stack[i-2]) || isInterface(stack[i-2])) {
				return false
			}

			return embeddedTypeBase(node.Type) == site
		case *ast.FuncType:
			return false
		}
	}

	return false
}

func embeddedTypeBase(expr ast.Expr) ast.Expr {
	expr = ast.Unparen(expr)
	if ptr, ok := expr.(*ast.StarExpr); ok {
		expr = ptr.X
	}

	return unparenIndexedBase(expr)
}

func withinInterface(stack []ast.Node) bool {
	return slices.ContainsFunc(stack, isInterface)
}

func isInterface(n ast.Node) bool { _, ok := n.(*ast.InterfaceType); return ok }
func isStruct(n ast.Node) bool    { _, ok := n.(*ast.StructType); return ok }

func (b *builder) useKind(obj types.Object, site ast.Expr, stack []ast.Node) (string, analysis.Certainty) {
	switch obj.(type) {
	case *types.TypeName:
		return RefTypeUse, analysis.Direct
	case *types.Func:
		for _, s := range slices.Backward(stack) {
			switch n := s.(type) {
			case *ast.CallExpr:
				if unparenIndexedBase(n.Fun) == site {
					return RefCall, analysis.Direct
				}

				return RefMethodValue, analysis.Direct
			case *ast.ParenExpr, *ast.IndexExpr, *ast.IndexListExpr:
			default:
				return RefMethodValue, analysis.Direct
			}
		}

		return RefMethodValue, analysis.Direct
	case *types.Var:
		kind, _ := b.access(site, stack, nil)
		return kind, analysis.Direct
	default:
		return RefRead, analysis.Direct
	}
}

func declaringReceiver(sel *types.Selection) types.Type {
	t := sel.Recv()
	for i, index := range sel.Index() {
		if i == len(sel.Index())-1 {
			break
		}

		shape := t.Underlying()
		if ptr, ok := shape.(*types.Pointer); ok {
			// Field selection can implicitly dereference a defined pointer type.
			shape = ptr.Elem().Underlying()
		}

		st, ok := shape.(*types.Struct)
		if !ok || index >= st.NumFields() {
			return t
		}

		t = st.Field(index).Type()
	}

	return t
}

func dynamicReceiver(t types.Type) bool {
	_, ok := t.Underlying().(*types.Interface)
	return ok
}

func (b *builder) access(expr ast.Expr, stack []ast.Node, sel *types.Selection) (kind string, shared bool) {
	info := b.pkg.Raw.TypesInfo
	shared = sel != nil && sel.Indirect()

	for _, s := range slices.Backward(stack) {
		switch p := s.(type) {
		case *ast.ParenExpr:
			expr = p

		case *ast.StarExpr:
			if p.X != expr {
				return RefRead, false
			}

			expr = p
			shared = true
		case *ast.SelectorExpr:
			if p.X != expr {
				return RefRead, false
			}

			selection := info.Selections[p]
			shared = shared || selection != nil && selection.Indirect()
			expr = p
		case *ast.IndexExpr:
			if p.X != expr {
				return RefRead, false
			}

			shared = shared || elementStorageShared(info, p.X)

			expr = p
		case *ast.SliceExpr:
			if p.X != expr {
				return RefRead, false
			}

			expr = p
		default:
			return terminalAccess(info, s, expr, shared)
		}
	}

	return RefRead, false
}

func terminalAccess(info *types.Info, node ast.Node, expr ast.Expr, shared bool) (string, bool) {
	switch p := node.(type) {
	case *ast.UnaryExpr:
		if p.Op == token.AND && p.X == expr {
			return RefAddress, shared
		}

		return RefRead, false
	case *ast.AssignStmt:
		if slices.Contains(p.Lhs, expr) {
			if p.Tok == token.ASSIGN || p.Tok == token.DEFINE {
				return RefWrite, shared
			}

			return RefReadWrite, shared
		}

		return RefRead, false
	case *ast.RangeStmt:
		if p.Tok == token.ASSIGN && (p.Key == expr || p.Value == expr) {
			return RefWrite, shared
		}

		return RefRead, false
	case *ast.IncDecStmt:
		if p.X == expr {
			return RefReadWrite, shared
		}

		return RefRead, false
	case *ast.CallExpr:
		id, named := ast.Unparen(p.Fun).(*ast.Ident)
		if named && len(p.Args) != 0 && p.Args[0] == expr {
			if builtin, ok := info.Uses[id].(*types.Builtin); ok &&
				slices.Contains([]string{"clear", "copy", "delete"}, builtin.Name()) {
				return RefWrite, shared || elementStorageShared(info, expr)
			}
		}
	}

	return RefRead, false
}

func elementStorageShared(info *types.Info, expr ast.Expr) bool {
	for {
		slice, ok := ast.Unparen(expr).(*ast.SliceExpr)
		if !ok {
			return indexUsesSharedStorage(info.TypeOf(expr))
		}

		// Slicing a copied array produces a slice of the copy.
		expr = slice.X
	}
}

func sameParameterTypes(a *types.Tuple, offset int, b *types.Tuple) bool {
	if a.Len()-offset != b.Len() {
		return false
	}

	for i := 0; i < b.Len(); i++ {
		if !types.Identical(a.At(i+offset).Type(), b.At(i).Type()) {
			return false
		}
	}

	return true
}

func forwardedCall(body *ast.BlockStmt) *ast.CallExpr {
	var call *ast.CallExpr

	for _, s := range body.List {
		switch n := s.(type) {
		case *ast.EmptyStmt:
			continue
		case *ast.ReturnStmt:
			if call != nil || len(n.Results) != 1 {
				return nil
			}

			call, _ = ast.Unparen(n.Results[0]).(*ast.CallExpr)
		case *ast.ExprStmt:
			if call != nil {
				return nil
			}

			call, _ = ast.Unparen(n.X).(*ast.CallExpr)
		default:
			return nil
		}

		if call == nil {
			return nil
		}
	}

	return call
}

func unparenIndexedBase(expr ast.Expr) ast.Expr {
	switch node := ast.Unparen(expr).(type) {
	case *ast.IndexExpr:
		return ast.Unparen(node.X)
	case *ast.IndexListExpr:
		return ast.Unparen(node.X)
	default:
		return node
	}
}

// callTarget resolves the callee and receiver. The boolean reports whether the
// signature is known and call can record argument bindings.
func (b *builder) callTarget(node *ast.CallExpr) (Call, bool) {
	result := Call{Location: b.location(node.Fun.Pos()), Certainty: analysis.Unknown}

	info := b.pkg.Raw.TypesInfo
	if info.Types[node.Fun].IsType() || info.Types[node.Fun].IsBuiltin() {
		result.Certainty = analysis.Direct
		return result, false
	}

	fun := unparenIndexedBase(node.Fun)

	var (
		obj       *types.Func
		signature *types.Signature
	)

	switch x := fun.(type) {
	case *ast.Ident:
		obj, _ = info.Uses[x].(*types.Func)
	case *ast.SelectorExpr:
		obj, _ = info.Uses[x.Sel].(*types.Func)
	case *ast.FuncLit:
		if ast.Unparen(node.Fun) == x && b.owners[x] != "" {
			signature, _ = info.TypeOf(x).(*types.Signature)
			if signature != nil {
				result.Target = b.owners[x]
			}
		}
	}

	if obj != nil {
		result.Target = b.resolve(obj)
		signature = obj.Signature()
	}

	if signature == nil {
		return result, false
	}

	result.Variadic = signature.Variadic()
	result.Certainty = analysis.Direct

	if sel, ok := fun.(*ast.SelectorExpr); ok {
		b.setCallReceiver(&result, node, sel)
	}

	return result, true
}

func (b *builder) call(node *ast.CallExpr) Call {
	result, resolved := b.callTarget(node)
	if !resolved || len(node.Args) == 0 {
		return result
	}

	info := b.pkg.Raw.TypesInfo

	result.Slots = make([]string, len(node.Args))
	for slot, arg := range node.Args {
		if ident, ok := ast.Unparen(arg).(*ast.Ident); ok {
			result.Slots[slot] = b.resolve(info.Uses[ident])
		}

		digest := ""

		if argument := info.Types[arg]; argument.Value != nil {
			t := types.Default(types.Unalias(argument.Type))
			if basic, ok := t.(*types.Basic); ok {
				t = types.Typ[basic.Kind()]
			}

			digest = analysis.Fingerprint("constant-argument", types.TypeString(t, (*types.Package).Path), ConstantDigest(argument.Value))

			if len(result.ArgumentDigests) == 0 {
				result.ArgumentDigests = make([]string, len(node.Args))
			}
		}

		if len(result.ArgumentDigests) != 0 {
			result.ArgumentDigests[slot] = digest
		}
	}

	return result
}

func (b *builder) setCallReceiver(result *Call, node *ast.CallExpr, sel *ast.SelectorExpr) {
	info := b.pkg.Raw.TypesInfo

	s := info.Selections[sel]
	if s == nil {
		return
	}

	if dynamicReceiver(declaringReceiver(s)) {
		result.Certainty = analysis.Inferred
	}

	receiver := sel.X

	if s.Kind() == types.MethodExpr {
		result.SlotOffset = 1

		if len(node.Args) != 0 {
			receiver = node.Args[0]
		}
	}

	if ident, ok := ast.Unparen(receiver).(*ast.Ident); ok {
		if variable, ok := info.Uses[ident].(*types.Var); ok {
			result.Receiver = b.resolve(variable)
		}
	}
}
