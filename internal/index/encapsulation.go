package index

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
)

func (b *builder) ownReceiverField(selector *ast.SelectorExpr, method, field string) bool {
	if b.Symbols[method].Owner == "" || b.Symbols[field].Owner != b.Symbols[method].Owner {
		return false
	}

	fn, ok := b.Symbols[method].Object.(*types.Func)
	if !ok {
		return false
	}

	receiver := fn.Signature().Recv()

	base := ast.Unparen(selector.X)
	if ptr, ok := base.(*ast.StarExpr); ok {
		base = ast.Unparen(ptr.X)
	}

	id, ok := base.(*ast.Ident)

	return ok && receiver != nil && b.pkg.Raw.TypesInfo.Uses[id] == receiver
}

func (b *builder) comparesWithPrivateField(field *ast.SelectorExpr, method string, stack []ast.Node) bool {
	var operand ast.Expr = field

	for _, s := range slices.Backward(stack) {
		switch parent := s.(type) {
		case *ast.ParenExpr:
			operand = parent
		case *ast.BinaryExpr:
			switch parent.Op {
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			default:
				return false
			}

			var other ast.Expr

			switch operand {
			case parent.X:
				other = parent.Y
			case parent.Y:
				other = parent.X
			default:
				return false
			}

			selector, ok := ast.Unparen(other).(*ast.SelectorExpr)
			if !ok || selector.Sel.Name == field.Sel.Name {
				return false
			}

			selection := b.pkg.Raw.TypesInfo.Selections[selector]
			if selection == nil {
				return false
			}

			target, ok := selection.Obj().(*types.Var)

			return ok && target.IsField() && !target.Exported() &&
				b.ownReceiverField(selector, method, b.fieldID(declaringReceiver(selection), target))
		default:
			return false
		}
	}

	return false
}

func (b *builder) setResultUses(ref *Reference, callee ast.Expr, stack []ast.Node, local map[*ast.CallExpr][]ResultUse) {
	for at, s := range slices.Backward(stack) {
		switch node := s.(type) {
		case *ast.ParenExpr, *ast.IndexExpr, *ast.IndexListExpr:
			continue
		case *ast.CallExpr:
			if unparenIndexedBase(node.Fun) == callee {
				ref.ResultAccess, ref.ResultShared = b.access(node, stack[:at], nil)
				ref.ResultUses = local[node]
			}
		}

		break
	}
}

type resultBinding struct {
	call *ast.CallExpr
	slot int
}

// collectLocalResultUses tracks mutations through freshly bound slice, map,
// and pointer results in a straight-line block. Opaque evaluation or a branch
// ends the proof of storage origin. The rule checks whether the callee is a
// transparent accessor.
func (b *builder) collectLocalResultUses(block *ast.BlockStmt, result map[*ast.CallExpr][]ResultUse) {
	var active map[types.Object]resultBinding

	for _, stmt := range block.List {
		if !b.proceed() {
			return
		}

		switch node := stmt.(type) {
		case *ast.AssignStmt, *ast.IncDecStmt, *ast.ExprStmt, *ast.EmptyStmt:
		case *ast.DeclStmt:
			active = b.collectDeclaredResultUses(node, active, result)
			continue
		default:
			clear(active)
			continue
		}

		if len(active) != 0 {
			if b.resultStorageWritesKnown(stmt, active) {
				b.observeResultMutations(stmt, active, result)
			} else {
				clear(active)
			}
		}

		if assign, ok := stmt.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE {
			if call := b.resultCall(assign.Rhs); call != nil {
				for slot, expr := range assign.Lhs {
					if ident, ok := expr.(*ast.Ident); ok {
						active = b.bindCallResult(call, ident, slot, active)
					}
				}
			}
		}
	}
}

func (b *builder) collectDeclaredResultUses(stmt *ast.DeclStmt, active map[types.Object]resultBinding, result map[*ast.CallExpr][]ResultUse) map[types.Object]resultBinding {
	decl, ok := stmt.Decl.(*ast.GenDecl)
	if !ok || decl.Tok != token.VAR {
		clear(active)
		return active
	}

	for _, spec := range decl.Specs {
		if !b.proceed() {
			break
		}

		vars, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}

		if len(active) != 0 {
			b.observeResultMutations(vars, active, result)
		}

		if call := b.resultCall(vars.Values); call != nil {
			for slot, name := range vars.Names {
				active = b.bindCallResult(call, name, slot, active)
			}
		}
	}

	return active
}

func (b *builder) resultStorageWritesKnown(stmt ast.Stmt, active map[types.Object]resultBinding) bool {
	info := b.pkg.Raw.TypesInfo

	var writes []ast.Expr

	switch stmt := stmt.(type) {
	case *ast.AssignStmt:
		writes = stmt.Lhs
	case *ast.IncDecStmt:
		writes = []ast.Expr{stmt.X}
	}

	for _, expr := range writes {
		if name, direct := ast.Unparen(expr).(*ast.Ident); direct {
			if local, ok := info.Uses[name].(*types.Var); ok && local.Pkg() != nil && local.Parent() == local.Pkg().Scope() {
				return false
			}

			continue
		}

		name := resultStorageRoot(expr)
		if _, known := active[info.Uses[name]]; !known {
			return false
		}
	}

	return true
}

func (b *builder) observeResultMutations(stmt ast.Node, active map[types.Object]resultBinding, result map[*ast.CallExpr][]ResultUse) {
	info := b.pkg.Raw.TypesInfo

	type observation struct {
		binding resultBinding
		use     ResultUse
	}

	var (
		pending  []observation
		replaced []types.Object
	)

	mayChangeStorage := false

	ast.PreorderStack(stmt, nil, func(node ast.Node, stack []ast.Node) bool {
		if mayChangeStorage || !b.proceed() {
			return false
		}

		switch node := node.(type) {
		case *ast.FuncLit:
			mayChangeStorage = true
		case *ast.CallExpr:
			mayChangeStorage = !b.knownResultUseCall(node)
		case *ast.Ident:
			object := info.Uses[node]

			binding, tracked := active[object]
			if !tracked {
				break
			}

			kind, shared := b.access(node, stack, nil)
			if kind == RefAddress {
				mayChangeStorage = true
			}

			if kind == RefWrite || kind == RefReadWrite {
				if shared {
					pending = append(pending, observation{
						binding,
						ResultUse{Slot: binding.slot, Kind: kind, Location: b.location(node.Pos())},
					})
				} else {
					replaced = append(replaced, object)
				}
			}
		}

		return !mayChangeStorage
	})

	if mayChangeStorage {
		clear(active)
	} else {
		// Go evaluates all indexed and indirect left-hand operands
		// before assigning to any of them.
		for _, object := range replaced {
			delete(active, object)
		}

		for _, event := range pending {
			result[event.binding.call] = append(result[event.binding.call], event.use)
		}
	}
}

func (b *builder) resultCall(values []ast.Expr) *ast.CallExpr {
	info := b.pkg.Raw.TypesInfo

	if len(values) != 1 {
		return nil
	}

	call, ok := ast.Unparen(values[0]).(*ast.CallExpr)
	if !ok || info.Types[call.Fun].IsType() || info.Types[call.Fun].IsBuiltin() {
		return nil
	}

	return call
}

func (b *builder) bindCallResult(call *ast.CallExpr, ident *ast.Ident, slot int, active map[types.Object]resultBinding) map[types.Object]resultBinding {
	variable := b.pkg.Raw.TypesInfo.Defs[ident]
	if ident.Name == "_" || variable == nil || !mutableResult(variable.Type()) {
		return active
	}

	if active == nil {
		active = make(map[types.Object]resultBinding)
	}

	active[variable] = resultBinding{call, slot}

	return active
}

func resultStorageRoot(expr ast.Expr) *ast.Ident {
	for {
		switch value := ast.Unparen(expr).(type) {
		case *ast.Ident:
			return value
		case *ast.SelectorExpr:
			expr = value.X
		case *ast.StarExpr:
			expr = value.X
		case *ast.IndexExpr:
			expr = value.X
		case *ast.SliceExpr:
			expr = value.X
		default:
			return nil
		}
	}
}

func (b *builder) knownResultUseCall(call *ast.CallExpr) bool {
	info := b.pkg.Raw.TypesInfo
	if info.Types[call.Fun].IsType() {
		return true
	}

	if name, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
		if builtin, ok := info.Uses[name].(*types.Builtin); ok {
			switch builtin.Name() {
			case "cap", "clear", "copy", "delete", "len":
				return true
			}
		}
	}

	return false
}

func (b *builder) fieldAccessors(fn *ast.FuncDecl, method string) []Accessor {
	function, ok := b.Symbols[method].Object.(*types.Func)
	if !ok || function.Signature().Recv() == nil {
		return nil
	}

	var body []ast.Stmt

	for _, statement := range fn.Body.List {
		if _, skipped := statement.(*ast.EmptyStmt); !skipped {
			body = append(body, statement)
		}
	}

	if len(body) == 2 {
		return b.returnAccessors(b.boundFieldResults(body), method, function.Signature())
	}

	if len(body) != 1 {
		return nil
	}

	switch stmt := body[0].(type) {
	case *ast.ReturnStmt:
		return b.returnAccessors(stmt.Results, method, function.Signature())
	case *ast.AssignStmt:
		return b.setAccessor(stmt, method, function.Signature())
	}

	return nil
}

func (b *builder) ownFieldOf(expr ast.Expr, method string) (string, token.Pos) {
	info := b.pkg.Raw.TypesInfo

	selector, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok || info.Selections[selector] == nil {
		return "", token.NoPos
	}

	selection := info.Selections[selector]

	field, ok := selection.Obj().(*types.Var)
	if !ok || !field.IsField() {
		return "", token.NoPos
	}

	id := b.fieldID(declaringReceiver(selection), field)
	if b.ownReceiverField(selector, method, id) {
		return id, selector.Sel.Pos()
	}

	return "", token.NoPos
}

// boundFieldResults resolves a return list that reorders freshly bound fields.
func (b *builder) boundFieldResults(body []ast.Stmt) []ast.Expr {
	info := b.pkg.Raw.TypesInfo
	assign, bind := body[0].(*ast.AssignStmt)

	ret, returns := body[1].(*ast.ReturnStmt)
	if !bind || !returns || assign.Tok != token.DEFINE || len(assign.Lhs) != len(assign.Rhs) || len(assign.Lhs) != len(ret.Results) {
		return nil
	}

	bound := make(map[types.Object]ast.Expr, len(assign.Lhs))
	for at, expr := range assign.Lhs {
		if name, ok := expr.(*ast.Ident); ok && info.Defs[name] != nil {
			bound[info.Defs[name]] = assign.Rhs[at]
		}
	}

	replaced := make([]ast.Expr, 0, len(ret.Results))
	for _, expr := range ret.Results {
		name, ok := ast.Unparen(expr).(*ast.Ident)
		if !ok || bound[info.Uses[name]] == nil {
			return nil
		}

		replaced = append(replaced, bound[info.Uses[name]])
		delete(bound, info.Uses[name])
	}

	return replaced
}

func (b *builder) returnAccessors(results []ast.Expr, method string, signature *types.Signature) []Accessor {
	if len(results) == 0 {
		return nil
	}

	info := b.pkg.Raw.TypesInfo
	_, sharedReceiver := types.Unalias(signature.Recv().Type()).(*types.Pointer)
	accessors := make([]Accessor, 0, len(results))

	for _, expr := range results {
		op := AccessorReturnCopy

		if unary, ok := ast.Unparen(expr).(*ast.UnaryExpr); ok && unary.Op == token.AND {
			expr = unary.X

			if sharedReceiver {
				op = AccessorReturnAddress
			}
		} else if mutableResult(info.TypeOf(expr)) {
			op = AccessorReturnMutable
		}

		field, pos := b.ownFieldOf(expr, method)
		if field == "" {
			return nil
		}

		accessors = append(accessors, Accessor{Field: field, Operation: op, Location: b.location(pos)})
	}

	return accessors
}

func (b *builder) setAccessor(stmt *ast.AssignStmt, method string, signature *types.Signature) []Accessor {
	info := b.pkg.Raw.TypesInfo

	if stmt.Tok != token.ASSIGN || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 || signature.Params().Len() != 1 {
		return nil
	}

	if _, ok := types.Unalias(signature.Recv().Type()).(*types.Pointer); !ok {
		return nil
	}

	source, ok := ast.Unparen(stmt.Rhs[0]).(*ast.Ident)
	if !ok || info.Uses[source] != signature.Params().At(0) {
		return nil
	}

	if field, pos := b.ownFieldOf(stmt.Lhs[0], method); field != "" {
		return []Accessor{{Field: field, Operation: AccessorSet, Location: b.location(pos)}}
	}

	return nil
}
