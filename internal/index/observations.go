package index

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
)

// Decision kinds identify the indexed observation an analysis rule can match.
const (
	DecisionPredicate   = "predicate"
	DecisionLiteralSlot = "literal-slot"
	DecisionTag         = "tag"
)

// DecisionSite records a predicate, call argument, or struct tag that can
// match a configured decision anchor. Digest holds a value fingerprint or
// a resolved constant ID.
type DecisionSite struct {
	Kind, Owner, Target, Slot, Digest string
	Location                          analysis.Location
	// NumericContext is the resolved basic type of the parameter or field.
	// Invalid means that the context does not choose a numeric type.
	NumericContext types.BasicKind
	// NumericType records the literal's type after Go applies its context.
	NumericType types.BasicKind
}

// WorkflowCall records a direct call and its receiver binding in a workflow.
type WorkflowCall struct {
	Call
	Receiver string
}

// Block holds statements, straight-line call sequences, and semantic bindings
// for an indexed block.
type Block struct {
	Owner      string
	Workflows  [][]WorkflowCall
	Statements []ast.Stmt
	Info       *types.Info
	Roles      map[types.Object]string
	Location   func(token.Pos) analysis.Location
	ObjectID   func(types.Object) string
}

func (b *builder) observations(file *ast.File) {
	if b.file.Generated || b.file.Test {
		return
	}

	fset, source := b.pkg.Raw.Fset, b.file
	pos := func(pos token.Pos) analysis.Location {
		at := fset.PositionFor(pos, false)
		return analysis.Location{Path: source.Path, Line: at.Line, Column: source.Column(at.Offset, at.Column)}
	}
	// Only already resolved objects appear in these immutable block records.
	ids := b.ids
	bindingRoles := make(map[string]map[types.Object]string)
	id := func(obj types.Object) string {
		switch x := obj.(type) {
		case *types.Var:
			obj = x.Origin()
		case *types.Func:
			obj = x.Origin()
		}

		return ids[obj]
	}

	block := Block{Info: b.pkg.Raw.TypesInfo, Location: pos, ObjectID: id}

	ast.PreorderStack(file, nil, func(node ast.Node, stack []ast.Node) bool {
		if !b.proceed() {
			return false
		}

		switch n := node.(type) {
		case *ast.CallExpr:
			b.observeCall(n, stack)
		case *ast.BinaryExpr:
			b.observePredicate(b.decisionOwner(n, stack), n)
		case *ast.Field:
			b.observeTags(b.decisionOwner(n, stack), n)
		case *ast.BlockStmt:
			b.observeBlock(block, b.enclosing(stack), n, stack, bindingRoles)
		case *ast.IfStmt:
			b.observeBranches(block, ifBranchBodies(n, stack), stack, bindingRoles)
		case *ast.SwitchStmt:
			b.observeBranches(block, caseBodies(n.Body), stack, bindingRoles)
		case *ast.TypeSwitchStmt:
			b.observeBranches(block, caseBodies(n.Body), stack, bindingRoles)
		}

		return true
	})
}

func (b *builder) decisionOwner(node ast.Node, stack []ast.Node) string {
	owner, additional := b.referenceOwner(node, stack)
	if len(additional) != 0 {
		// One expression can initialize multiple declarations, but it is
		// still a single decision at their common lexical owner.
		return b.enclosing(stack)
	}

	return owner
}

func (b *builder) addDecision(site DecisionSite, where token.Pos) {
	if site.Target != "" {
		site.Location = b.location(where)
		b.Decisions = append(b.Decisions, site)
	}
}

func (b *builder) predicateDigest(expr ast.Expr) string {
	info := b.pkg.Raw.TypesInfo
	if digest := literalDigest(info, expr); digest != "" {
		return digest
	}

	var obj types.Object

	switch x := expr.(type) {
	case *ast.Ident:
		obj = info.Uses[x]
	case *ast.SelectorExpr:
		obj = info.Uses[x.Sel]
	}

	c, ok := obj.(*types.Const)
	if !ok {
		return ""
	}

	if c.Parent() == types.Universe && c.Val().Kind() == constant.Bool {
		return ConstantDigest(c.Val())
	}

	return b.resolve(c)
}

func (b *builder) observeCall(n *ast.CallExpr, stack []ast.Node) {
	call, _ := b.callTarget(n)
	if call.Certainty != analysis.Direct || call.Target == "" {
		return
	}

	if b.Symbols[call.Target].Kind != SymbolClosure && isStatementCall(stack) {
		if b.StatementCalls == nil {
			b.StatementCalls = make(map[*ast.CallExpr]string)
		}

		b.StatementCalls[n] = call.Target
	}

	b.observeLiteralArguments(b.decisionOwner(n, stack), n, call)
}

func isStatementCall(stack []ast.Node) bool {
	for _, ancestor := range slices.Backward(stack) {
		switch ancestor.(type) {
		case *ast.ParenExpr:
			continue
		case *ast.ExprStmt:
			return true
		default:
			return false
		}
	}

	return false
}

func (b *builder) observeLiteralArguments(owner string, n *ast.CallExpr, call Call) {
	info := b.pkg.Raw.TypesInfo

	signature, _ := info.TypeOf(n.Fun).(*types.Signature)
	if signature == nil {
		return
	}

	params := signature.Params()
	if params.Len() == 0 {
		return
	}

	for slot, arg := range n.Args {
		if slot < call.SlotOffset || !signature.Variadic() && slot >= params.Len() {
			continue
		}

		literal := ast.Unparen(arg)
		if digest := literalDigest(info, literal); digest != "" {
			paramSlot := min(slot, params.Len()-1)

			param := params.At(paramSlot).Type()
			if signature.Variadic() && !n.Ellipsis.IsValid() && paramSlot == params.Len()-1 {
				slice, ok := param.Underlying().(*types.Slice)
				if !ok {
					continue
				}

				param = slice.Elem()
			}

			b.addDecision(DecisionSite{
				Kind: DecisionLiteralSlot, Owner: owner, Target: call.Target, Slot: strconv.Itoa(paramSlot - call.SlotOffset),
				Digest: digest, NumericContext: decisionNumericKind(param), NumericType: decisionNumericKind(info.TypeOf(literal)),
			}, arg.Pos())
		}
	}
}

func decisionNumericKind(t types.Type) types.BasicKind {
	if t != nil {
		if basic, ok := t.Underlying().(*types.Basic); ok && basic.Kind() >= types.Int && basic.Kind() <= types.Complex128 {
			return basic.Kind()
		}
	}

	return types.Invalid
}

func (b *builder) observePredicate(owner string, n *ast.BinaryExpr) {
	info := b.pkg.Raw.TypesInfo

	if n.Op != token.EQL && n.Op != token.NEQ && n.Op != token.LSS && n.Op != token.LEQ && n.Op != token.GTR && n.Op != token.GEQ {
		return
	}

	for _, pair := range [][2]ast.Expr{{n.X, n.Y}, {n.Y, n.X}} {
		sel, ok := ast.Unparen(pair[0]).(*ast.SelectorExpr)
		if !ok {
			continue
		}

		selection := info.Selections[sel]
		if selection == nil || selection.Kind() != types.FieldVal {
			continue
		}

		field, _ := selection.Obj().(*types.Var)
		target := b.fieldID(declaringReceiver(selection), field)

		other := ast.Unparen(pair[1])
		digest := b.predicateDigest(other)

		if digest != "" {
			op := n.Op
			if pair[0] == n.Y {
				op = map[token.Token]token.Token{token.EQL: token.EQL, token.NEQ: token.NEQ, token.GTR: token.LSS, token.GEQ: token.LEQ, token.LSS: token.GTR, token.LEQ: token.GEQ}[op]
			}

			b.addDecision(DecisionSite{
				Kind: DecisionPredicate, Owner: owner, Target: target, Slot: op.String(),
				Digest: digest, NumericContext: decisionNumericKind(info.TypeOf(sel)), NumericType: decisionNumericKind(info.TypeOf(other)),
			}, sel.Sel.Pos())
		}
	}
}

func (b *builder) observeTags(owner string, n *ast.Field) {
	info := b.pkg.Raw.TypesInfo

	if n.Tag == nil {
		return
	}

	text, err := strconv.Unquote(n.Tag.Value)
	if err != nil {
		return
	}

	tags := readTags(text)

	names := n.Names
	if len(names) == 0 {
		switch x := embeddedTypeBase(n.Type).(type) {
		case *ast.Ident:
			names = []*ast.Ident{x}
		case *ast.SelectorExpr:
			names = []*ast.Ident{x.Sel}
		}
	}

	for _, name := range names {
		target := b.resolve(info.Defs[name])
		for _, tag := range tags {
			b.addDecision(DecisionSite{Kind: DecisionTag, Owner: owner, Target: target, Slot: tag.key, Digest: LiteralDigest(tag.value)}, n.Tag.Pos())
		}
	}
}

func (b *builder) observeBlock(block Block, owner string, n *ast.BlockStmt, stack []ast.Node, bindingRoles map[string]map[types.Object]string) {
	if _, ok := b.Functions[owner]; !ok {
		return
	}

	block = bindBlock(block, owner, stack, bindingRoles)

	block.Statements = withoutEmptyStatements(n.List)
	if len(block.Statements) != 0 {
		block.Workflows = b.workflowSequences(n.List, block.Info, block.ObjectID)
		b.Blocks = append(b.Blocks, block)
	}
}

func bindBlock(block Block, owner string, stack []ast.Node, bindingRoles map[string]map[types.Object]string) Block {
	roles, known := bindingRoles[owner]
	if !known {
		roles = formalRoles(block.Info, stack)
		bindingRoles[owner] = roles
	}

	block.Owner, block.Roles = owner, roles

	return block
}

func withoutEmptyStatements(statements []ast.Stmt) []ast.Stmt {
	empty := func(stmt ast.Stmt) bool {
		_, ok := stmt.(*ast.EmptyStmt)
		return ok
	}

	if !slices.ContainsFunc(statements, empty) {
		return statements
	}

	return slices.DeleteFunc(slices.Clone(statements), empty)
}

func ifBranchBodies(node *ast.IfStmt, stack []ast.Node) [][]ast.Stmt {
	if node.Else == nil {
		return nil
	}

	if len(stack) != 0 {
		if parent, ok := stack[len(stack)-1].(*ast.IfStmt); ok && parent.Else == node {
			// The first if accounts for the complete else-if chain.
			return nil
		}
	}

	var bodies [][]ast.Stmt

	for node != nil {
		bodies = append(bodies, node.Body.List)

		switch alternate := node.Else.(type) {
		case *ast.IfStmt:
			node = alternate
		case *ast.BlockStmt:
			return append(bodies, alternate.List)
		default:
			return bodies
		}
	}

	return bodies
}

func caseBodies(body *ast.BlockStmt) [][]ast.Stmt {
	if len(body.List) < 2 {
		return nil
	}

	bodies := make([][]ast.Stmt, 0, len(body.List))
	for _, stmt := range body.List {
		if clause, ok := stmt.(*ast.CaseClause); ok {
			bodies = append(bodies, clause.Body)
		}
	}

	return bodies
}

func (b *builder) observeBranches(block Block, bodies [][]ast.Stmt, stack []ast.Node, bindingRoles map[string]map[types.Object]string) {
	if len(bodies) < 2 {
		return
	}

	owner := b.enclosing(stack)
	if _, ok := b.Functions[owner]; !ok {
		return
	}

	block = bindBlock(block, owner, stack, bindingRoles)

	branches := make([]Block, 0, len(bodies))
	for _, body := range bodies {
		block.Statements = withoutEmptyStatements(body)
		if len(block.Statements) != 0 {
			branches = append(branches, block)
		}
	}

	if len(branches) > 1 {
		b.BranchGroups = append(b.BranchGroups, branches)
	}
}

func (b *builder) workflowSequences(statements []ast.Stmt, info *types.Info, id func(types.Object) string) [][]WorkflowCall {
	var (
		workflows [][]WorkflowCall
		sequence  []WorkflowCall
	)

	flush := func() {
		if len(sequence) >= 2 {
			workflows = append(workflows, sequence)
		}

		sequence = nil
	}

	for _, statement := range statements {
		call, ok := b.workflowCall(statement, info, id)
		if !ok {
			flush()
			continue
		}

		sequence = append(sequence, call)
	}

	flush()

	return workflows
}

func (b *builder) workflowCall(statement ast.Stmt, info *types.Info, id func(types.Object) string) (WorkflowCall, bool) {
	call := statementCall(statement)
	if call == nil {
		return WorkflowCall{}, false
	}

	resolved := b.call(call)
	if resolved.Target == "" || resolved.Certainty != analysis.Direct || !simpleCall(call) {
		return WorkflowCall{}, false
	}

	recv := resolved.Receiver
	if fn, ok := b.Symbols[resolved.Target].Object.(*types.Func); ok && fn.Signature().Recv() != nil && recv == "" {
		return WorkflowCall{}, false
	}

	if assign, ok := statement.(*ast.AssignStmt); ok {
		for _, lhs := range assign.Lhs {
			ident, ok := lhs.(*ast.Ident)
			if !ok || ident.Name != "_" && info.Defs[ident] == nil {
				return WorkflowCall{}, false
			}

			if len(assign.Lhs) == 1 && recv == "" {
				recv = id(info.Defs[ident])
			}
		}
	}

	return WorkflowCall{Call: resolved, Receiver: recv}, true
}

func formalRoles(info *types.Info, ancestors []ast.Node) map[types.Object]string {
	for _, ancestor := range slices.Backward(ancestors) {
		var signature *types.Signature

		switch fn := ancestor.(type) {
		case *ast.FuncDecl:
			if obj, ok := info.Defs[fn.Name].(*types.Func); ok {
				signature = obj.Signature()
			}
		case *ast.FuncLit:
			signature, _ = info.TypeOf(fn.Type).(*types.Signature)
		default:
			continue
		}

		if signature == nil {
			return nil
		}

		result := make(map[types.Object]string)
		if receiver := signature.Recv(); receiver != nil {
			result[receiver] = "receiver"
		}

		for slot := range signature.Params().Len() {
			result[signature.Params().At(slot)] = "parameter:" + strconv.Itoa(slot)
		}

		for slot := range signature.Results().Len() {
			result[signature.Results().At(slot)] = "result:" + strconv.Itoa(slot)
		}

		return result
	}

	return nil
}

func readTags(text string) []struct{ key, value string } {
	const maxTagEntries = 64

	var result []struct{ key, value string }
	for len(text) > 0 && len(result) < maxTagEntries {
		text = strings.TrimLeft(text, " ")

		n := strings.IndexByte(text, ':')
		if n <= 0 || strings.ContainsAny(text[:n], " \"\t\n") {
			break
		}

		key := text[:n]
		text = text[n+1:]

		prefix, err := strconv.QuotedPrefix(text)
		if err != nil || prefix[0] != '"' {
			break
		}

		result = append(result, struct{ key, value string }{key, reflect.StructTag(key + ":" + prefix).Get(key)})
		text = text[len(prefix):]
	}

	return result
}

// LiteralDigest fingerprints text as a Go string constant.
func LiteralDigest(text string) string {
	return ConstantDigest(constant.MakeString(text))
}

// ConstantDigest fingerprints a Go constant's kind and exact value.
// It returns an empty string for nil or unknown values.
func ConstantDigest(value constant.Value) string {
	if value == nil || value.Kind() == constant.Unknown {
		return ""
	}

	return analysis.Fingerprint("literal", value.Kind().String(), value.ExactString())
}

func literalDigest(info *types.Info, e ast.Expr) string {
	switch expr := e.(type) {
	case *ast.BasicLit:
		return ConstantDigest(info.Types[e].Value)
	case *ast.UnaryExpr:
		if expr.Op == token.ADD || expr.Op == token.SUB {
			if _, ok := ast.Unparen(expr.X).(*ast.BasicLit); ok {
				return ConstantDigest(info.Types[e].Value)
			}
		}
	}

	return ""
}

func statementCall(stmt ast.Stmt) *ast.CallExpr {
	var expr ast.Expr

	switch s := stmt.(type) {
	case *ast.ExprStmt:
		expr = s.X
	case *ast.AssignStmt:
		if len(s.Rhs) != 1 {
			return nil
		}

		for _, x := range s.Lhs {
			if _, ok := x.(*ast.Ident); !ok {
				return nil
			}
		}

		expr = s.Rhs[0]
	}

	call, _ := ast.Unparen(expr).(*ast.CallExpr)

	return call
}

func simpleCall(call *ast.CallExpr) bool {
	for _, arg := range call.Args {
		switch ast.Unparen(arg).(type) {
		case *ast.BasicLit, *ast.Ident:
		default:
			return false
		}
	}

	return true
}
