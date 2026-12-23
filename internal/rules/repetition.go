package rules

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
)

type cloneOptions struct {
	MinStatements          int `json:"minStatements,omitempty"`
	MaxStatements          int `json:"maxStatements,omitempty"`
	MaxWindowsPerOwner     int `json:"maxWindowsPerOwner,omitempty"`
	MaxOccurrencesPerGroup int `json:"maxOccurrencesPerGroup,omitempty"`
	MaxComparisons         int `json:"maxComparisons,omitempty"`
}

const (
	minCloneStatements = 5
	maxCloneStatements = 20
)

func repetitionOptions(data jsontext.Value) (cloneOptions, error) {
	const (
		maxCloneWindowsPerOwner = 10_000
		maxCloneOccurrences     = 128
		maxCloneComparisons     = 500_000
	)

	opts := cloneOptions{
		MinStatements: minCloneStatements, MaxStatements: maxCloneStatements,
		MaxWindowsPerOwner: 2048, MaxOccurrencesPerGroup: 16, MaxComparisons: 250_000,
	}
	if len(data) > 0 {
		if err := config.Decode(data, &opts); err != nil {
			return opts, err
		}
	}

	if opts.MinStatements < minCloneStatements || opts.MaxStatements < opts.MinStatements || opts.MaxStatements > maxCloneStatements ||
		opts.MaxWindowsPerOwner < 1 || opts.MaxWindowsPerOwner > maxCloneWindowsPerOwner ||
		opts.MaxOccurrencesPerGroup < 2 || opts.MaxOccurrencesPerGroup > maxCloneOccurrences ||
		opts.MaxComparisons < 1 || opts.MaxComparisons > maxCloneComparisons {
		return opts, errors.New("invalid repetition window, evidence or comparison bounds")
	}

	return opts, nil
}

type cloneOccurrence struct {
	block, start, end int
}

type cloneBucket struct {
	sites      []cloneOccurrence
	crossOwner bool
}

type cloneGroup struct {
	subject     string
	occurrences []cloneOccurrence
}

func repetition(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Finding, error) {
	opts, err := repetitionOptions(data)
	if err != nil {
		return nil, err
	}

	return findClones(ctx, i, opts, analysis.FingerprintBytes)
}

func findClones(ctx context.Context, i *index.Index, opts cloneOptions, hash func([]byte) string) ([]analysis.Finding, error) {
	buckets, order, err := cloneBuckets(ctx, i, opts, hash)
	if err != nil {
		return nil, err
	}

	groups, err := verifyCloneBuckets(ctx, i, opts, buckets, order)
	if err != nil {
		return nil, err
	}

	slices.SortStableFunc(groups, func(a, b cloneGroup) int {
		x, y := a.occurrences[0], b.occurrences[0]
		return cmp.Or(cmp.Compare(y.end-y.start, x.end-x.start), cmp.Compare(x.block, y.block), cmp.Compare(x.start, y.start))
	})

	blocked := make(map[ast.Stmt]struct{})

	var findings []analysis.Finding

	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		accepted, owners, pending := distinctCloneOccurrences(i, group, blocked)
		if len(owners) < 2 {
			continue
		}

		maps.Copy(blocked, pending)

		shown := shownCloneSites(i, accepted, opts.MaxOccurrencesPerGroup)
		evidence := make([]analysis.Evidence, 0, len(shown))

		related := make([]analysis.Location, 0, len(shown)-1)
		for ordinal, site := range shown {
			block := i.Blocks[site.block]
			where := cloneRange(block, site.start, site.end)

			evidence = append(evidence, analysis.Evidence{Kind: "typed-sequence", Subject: block.Owner, Location: &where, Certainty: analysis.Direct})
			if ordinal > 0 {
				related = append(related, where)
			}
		}

		first := accepted[0]

		var comparison []string

		for owner, occurrences := range owners {
			for ordinal := 1; ordinal <= occurrences; ordinal++ {
				comparison = append(comparison, analysis.Fingerprint(owner, strconv.Itoa(ordinal)))
			}
		}

		slices.Sort(comparison)
		findings = append(findings, analysis.Finding{
			Subject:  group.subject,
			Location: evidence[0].Location, Category: analysis.Candidate, Confidence: analysis.Direct,
			Message:    "Independent functions contain structurally equivalent typed statement sequences.",
			Hypothesis: "Check whether the sequences would change together before sharing an implementation.",
			Metrics:    map[string]float64{"statements": float64(first.end - first.start), "occurrences": float64(len(accepted))},
			Evidence:   evidence, Related: related,
			Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true, Keys: comparison},
		})
	}

	return findings, nil
}

func cloneRange(block index.Block, start, end int) analysis.Location {
	location := block.Location(block.Statements[start].Pos())
	last := block.Location(block.Statements[end-1].End())
	location.EndLine, location.EndColumn = last.Line, last.Column

	return location
}

func shownCloneSites(i *index.Index, accepted []cloneOccurrence, limit int) []cloneOccurrence {
	shown := accepted[:min(len(accepted), limit)]
	if len(shown) == len(accepted) {
		return shown
	}

	first := callerOwner(i, i.Blocks[shown[0].block].Owner)
	isAnotherOwner := func(site cloneOccurrence) bool {
		return callerOwner(i, i.Blocks[site.block].Owner) != first
	}

	if slices.ContainsFunc(shown, isAnotherOwner) {
		return shown
	}

	// Keep the primary location and include a site that proves independence.
	other := slices.IndexFunc(accepted[len(shown):], isAnotherOwner)

	return append(slices.Clone(shown[:len(shown)-1]), accepted[len(shown)+other])
}

func cloneBuckets(ctx context.Context, i *index.Index, opts cloneOptions, hash func([]byte) string) (map[string]cloneBucket, []string, error) {
	counts := map[string]int{}
	buckets := make(map[string]cloneBucket)

	var order []string

	encoder := newRepetitionV3Encoder()

	total := 0

	for blockID, block := range i.Blocks {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		owner := callerOwner(i, block.Owner)
		for start := range block.Statements {
			for length := opts.MinStatements; length <= opts.MaxStatements && start+length <= len(block.Statements); length++ {
				total++

				counts[owner]++
				if err := checkCloneWindowBudget(ctx, total, counts[owner], opts.MaxWindowsPerOwner); err != nil {
					return nil, nil, err
				}

				ok, err := encoder.encode(block, block.Statements[start:start+length])
				if err != nil {
					return nil, nil, err
				}

				if !ok {
					continue
				}

				key := hash(encoder.data)

				if addCloneOccurrence(i, buckets, key, cloneOccurrence{blockID, start, start + length}) {
					order = append(order, key)
				}
			}
		}
	}

	return buckets, order, nil
}

func checkCloneWindowBudget(ctx context.Context, total, ownerCount, ownerLimit int) error {
	const maxCloneWindows = 250_000

	if total > maxCloneWindows || ownerCount > ownerLimit {
		return errors.New("repetition window search budget exceeded")
	}

	if total%256 == 0 {
		return ctx.Err()
	}

	return nil
}

// addCloneOccurrence reports whether this is the first window with that hash.
func addCloneOccurrence(i *index.Index, buckets map[string]cloneBucket, key string, site cloneOccurrence) bool {
	bucket := buckets[key]

	first := len(bucket.sites) == 0
	if !first && i.Blocks[bucket.sites[0].block].Owner != i.Blocks[site.block].Owner {
		bucket.crossOwner = true
	}

	bucket.sites = append(bucket.sites, site)
	buckets[key] = bucket

	return first
}

func verifyCloneBuckets(ctx context.Context, i *index.Index, opts cloneOptions, buckets map[string]cloneBucket, order []string) ([]cloneGroup, error) {
	// Compare canonical trees only when their hash is shared across owners.
	// Keeping just the coordinates avoids retaining every distinct tree.
	comparisons := 0

	var groups []cloneGroup

	encoder := newRepetitionV3Encoder()

	for _, key := range order {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		bucket := buckets[key]
		if !bucket.crossOwner {
			continue
		}

		var err error

		groups, err = appendVerifiedClones(ctx, i, opts, bucket, &comparisons, groups, &encoder)
		if err != nil {
			return nil, err
		}
	}

	return groups, nil
}

func appendVerifiedClones(ctx context.Context, i *index.Index, opts cloneOptions, bucket cloneBucket, comparisons *int, groups []cloneGroup, encoder *cloneEncoder) ([]cloneGroup, error) {
	const maxCollisionDataBytes = 64 << 20

	type verified struct {
		canonical  string
		sites      []cloneOccurrence
		crossOwner bool
	}

	var verifiedGroups []verified

	memory := 0

	for _, site := range bucket.sites {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		block := i.Blocks[site.block]

		ok, err := encoder.encode(block, block.Statements[site.start:site.end])
		if err != nil {
			return nil, err
		}

		if !ok {
			return nil, errors.New("repetition window changed during verification")
		}

		at := len(verifiedGroups)
		for n := range verifiedGroups {
			*comparisons++
			if *comparisons > opts.MaxComparisons {
				return nil, errors.New("repetition comparison budget exceeded")
			}

			if verifiedGroups[n].canonical == string(encoder.data) {
				at = n
				break
			}
		}

		if at == len(verifiedGroups) {
			memory += len(encoder.data)
			if memory > maxCollisionDataBytes {
				return nil, errors.New("repetition collision data budget exceeded")
			}

			verifiedGroups = append(verifiedGroups, verified{canonical: string(encoder.data)})
		}

		group := &verifiedGroups[at]
		if len(group.sites) > 0 && i.Blocks[group.sites[0].block].Owner != block.Owner {
			group.crossOwner = true
		}

		group.sites = append(group.sites, site)
	}

	for _, group := range verifiedGroups {
		if group.crossOwner {
			groups = append(groups, cloneGroup{
				subject:     "typed-sequence:" + analysis.Fingerprint("clone-class-v1", group.canonical),
				occurrences: group.sites,
			})
		}
	}

	return groups, nil
}

func distinctCloneOccurrences(i *index.Index, group cloneGroup, blocked map[ast.Stmt]struct{}) ([]cloneOccurrence, map[string]int, map[ast.Stmt]struct{}) {
	owners := make(map[string]int)
	pending := make(map[ast.Stmt]struct{})

	var accepted []cloneOccurrence

	for _, site := range group.occurrences {
		block := i.Blocks[site.block]

		statements, overlap := cloneStatements(block.Statements[site.start:site.end], blocked, pending)

		if overlap {
			continue
		}

		for _, statement := range statements {
			pending[statement] = struct{}{}
		}

		accepted = append(accepted, site)
		owners[callerOwner(i, block.Owner)]++
	}

	return accepted, owners, pending
}

func cloneStatements(roots []ast.Stmt, blocked, pending map[ast.Stmt]struct{}) ([]ast.Stmt, bool) {
	var statements []ast.Stmt

	overlap := false

	for _, root := range roots {
		ast.Inspect(root, func(node ast.Node) bool {
			if statement, ok := node.(ast.Stmt); ok {
				_, occupied := blocked[statement]
				if !occupied {
					_, occupied = pending[statement]
				}

				if occupied {
					overlap = true
					return false
				}

				statements = append(statements, statement)
			}

			return !overlap
		})

		if overlap {
			break
		}
	}

	return statements, overlap
}

// cloneEncoder reuses its buffer and bindings across windows. Callers copy
// the bytes when a canonical form must survive the next window.
type cloneEncoder struct {
	allowUnindexedLocals bool
	data                 []byte
	renamed              map[types.Object]localSpelling
	typeNames            map[types.Type]string
	literals             map[cloneLiteral]string
}

// Both passes of repetition v3 must skip implicit type-switch variables
// to preserve the set of findings recorded in existing baselines.
func newRepetitionV3Encoder() cloneEncoder {
	encoder := newCloneEncoder()
	encoder.allowUnindexedLocals = false

	return encoder
}

func newCloneEncoder() cloneEncoder {
	return cloneEncoder{
		allowUnindexedLocals: true,
		renamed:              make(map[types.Object]localSpelling), typeNames: make(map[types.Type]string),
		literals: make(map[cloneLiteral]string),
	}
}

func (e *cloneEncoder) encode(block index.Block, statements []ast.Stmt) (bool, error) {
	const maxCanonicalWindowBytes = 32 << 10

	e.data = e.data[:0]

	if block.Info == nil || block.ObjectID == nil {
		return false, nil
	}

	if !slices.ContainsFunc(statements, func(stmt ast.Stmt) bool { return cloneHasBehavior(stmt, block.Info) }) {
		return false, nil
	}

	clear(e.renamed)

	overBudget := false
	write := func(s string) {
		if len(s) > maxCanonicalWindowBytes-len(e.data) {
			overBudget = true
			return
		}

		e.data = strconv.AppendQuote(e.data, s)
	}

	ok := true

	spelling := cloneSpelling{
		allowUnindexedLocals: e.allowUnindexedLocals,
		block:                block, first: statements[0].Pos(), last: statements[len(statements)-1].End(),
		renamed: e.renamed, typeNames: e.typeNames, literals: e.literals,
	}
	for _, stmt := range statements {
		depth := 0

		ast.Inspect(stmt, func(n ast.Node) bool {
			if n == nil {
				depth--
				return true
			}

			if !ok || overBudget {
				return false
			}

			switch n.(type) {
			case *ast.EmptyStmt, *ast.Comment, *ast.CommentGroup:
				return false
			}

			e.data = strconv.AppendInt(e.data, int64(depth), 10)
			e.data = append(e.data, ':')
			e.data = append(e.data, reflect.TypeOf(n).String()...)
			e.data = append(e.data, ' ')

			switch n := n.(type) {
			case *ast.Ident:
				if !spelling.writeIdent(n, write, &e.data) {
					ok = false
					return false
				}
			case *ast.BasicLit:
				write(spelling.literal(n))
			case *ast.BinaryExpr:
				write(n.Op.String())
			case *ast.UnaryExpr:
				write(n.Op.String())
			case *ast.AssignStmt:
				write(n.Tok.String())
			case *ast.IncDecStmt:
				write(n.Tok.String())
			case *ast.BranchStmt:
				write(n.Tok.String())
			case *ast.RangeStmt:
				write(n.Tok.String())
			case *ast.GenDecl:
				write(n.Tok.String())
			case *ast.CallExpr:
				write(strconv.FormatBool(n.Ellipsis.IsValid()))
			case *ast.ChanType:
				write(strconv.Itoa(int(n.Dir)))
			case *ast.TypeSpec:
				write(strconv.FormatBool(n.Assign.IsValid()))
			case *ast.SliceExpr:
				write(strconv.FormatBool(n.Slice3) + "/" + strconv.FormatBool(n.Low != nil) + "/" +
					strconv.FormatBool(n.High != nil) + "/" + strconv.FormatBool(n.Max != nil))
			case *ast.ForStmt:
				write(strconv.FormatBool(n.Init != nil) + "/" + strconv.FormatBool(n.Cond != nil) + "/" + strconv.FormatBool(n.Post != nil))
			case *ast.FuncLit, *ast.BadDecl, *ast.BadExpr, *ast.BadStmt:
				ok = false
				return false
			case *ast.Ellipsis:
				write(token.ELLIPSIS.String())
			}

			e.data = append(e.data, '\n')

			if overBudget || len(e.data) > maxCanonicalWindowBytes {
				overBudget = true
				return false
			}

			depth++

			return true
		})
	}

	if overBudget {
		return false, errors.New("repetition canonical window budget exceeded")
	}

	return ok, nil
}

type localSpelling struct{ definition, use string }

type cloneSpelling struct {
	allowUnindexedLocals bool
	block                index.Block
	first, last          token.Pos
	renamed              map[types.Object]localSpelling
	typeNames            map[types.Type]string
	literals             map[cloneLiteral]string
}

type cloneLiteral struct {
	info *types.Info
	expr *ast.BasicLit
}

func (s cloneSpelling) literal(literal *ast.BasicLit) string {
	const (
		maxCachedLiterals    = 2048
		maxLiteralTokenBytes = 256
	)

	key := cloneLiteral{info: s.block.Info, expr: literal}
	if token, found := s.literals[key]; found {
		return token
	}

	token := s.literalToken(literal)
	if len(s.literals) < maxCachedLiterals && len(token) <= maxLiteralTokenBytes {
		s.literals[key] = token
	}

	return token
}

func (s cloneSpelling) literalToken(literal *ast.BasicLit) string {
	value := s.block.Info.Types[literal]
	if digest := index.ConstantDigest(value.Value); digest != "" && value.Type != nil {
		typ := types.Unalias(value.Type)
		if basic, ok := typ.(*types.Basic); ok {
			typ = types.Typ[basic.Kind()]
		}

		return s.typeName(typ) + ":" + digest
	}

	// Struct tags are syntax nodes without a type in go/types.
	return literal.Kind.String() + ":" + analysis.Fingerprint(literal.Value)
}

func (s cloneSpelling) writeIdent(n *ast.Ident, write func(string), out *[]byte) bool {
	if n.Name == "_" {
		write("_")
		return true
	}

	obj := s.block.Info.Defs[n]

	def := obj != nil
	if obj == nil {
		obj = s.block.Info.Uses[n]
	}

	if obj == nil {
		return false
	}

	if pkg, yes := obj.(*types.PkgName); yes {
		write(pkg.Imported().Path())
		return true
	}

	stable := s.block.ObjectID(obj)
	// An implicit variable declared by a type switch has no identifier to index.
	variable, isVar := obj.(*types.Var)
	unindexedLocal := s.allowUnindexedLocals && stable == "" && isVar && variable.Kind() == types.LocalVar

	if strings.Contains(stable, "#local:") || unindexedLocal || def && obj.Parent() != nil && obj.Pkg() != nil && obj.Parent() != obj.Pkg().Scope() {
		spelling, seen := s.renamed[obj]
		if !seen {
			role := s.block.Roles[obj]
			if role == "" && obj.Pos() >= s.first && obj.Pos() < s.last {
				role = "window-local"
			} else if role == "" {
				role = "external-local"
			}

			suffix := "/" + role + "/" + strconv.Itoa(len(s.renamed)+1) + "/" + s.typeName(obj.Type())
			if value, ok := obj.(*types.Const); ok {
				suffix += "/" + index.ConstantDigest(value.Val())
			}

			spelling = localSpelling{strconv.Quote("true" + suffix), strconv.Quote("false" + suffix)}
			s.renamed[obj] = spelling
		}

		if def {
			*out = append(*out, spelling.definition...)
		} else {
			*out = append(*out, spelling.use...)
		}
	} else if stable != "" {
		write(stable)
	} else if obj.Pkg() == nil {
		write("builtin/" + obj.Name())
	} else {
		return false
	}

	return true
}

func (s cloneSpelling) typeName(typ types.Type) string {
	const (
		maxCachedTypeNames = 256
		maxTypeNameBytes   = 256
	)

	if name, found := s.typeNames[typ]; found {
		return name
	}

	// The type spelling depends only on the read-only type object.
	// The local role and ordinal still depend on the current window.
	name := types.TypeString(typ, func(p *types.Package) string { return p.Path() })
	if len(s.typeNames) < maxCachedTypeNames && len(name) <= maxTypeNameBytes {
		s.typeNames[typ] = name
	}

	return name
}

func cloneHasBehavior(stmt ast.Stmt, info *types.Info) bool {
	switch n := stmt.(type) {
	case *ast.EmptyStmt:
		return false
	case *ast.ReturnStmt:
		return slices.ContainsFunc(n.Results, func(expr ast.Expr) bool {
			switch ast.Unparen(expr).(type) {
			case *ast.Ident, *ast.BasicLit:
				return false
			default:
				return true
			}
		})
	case *ast.AssignStmt:
		if !slices.ContainsFunc(n.Lhs, func(expr ast.Expr) bool {
			name, ok := ast.Unparen(expr).(*ast.Ident)
			return !ok || name.Name != "_"
		}) {
			return cloneRHSHasEffect(n.Rhs, info)
		}
	case *ast.IfStmt:
		return !simpleErrorReturn(n, info)
	}

	return true
}

func cloneRHSHasEffect(rhs []ast.Expr, info *types.Info) bool {
	hasEffect := false

	for _, expression := range rhs {
		ast.Inspect(expression, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.CallExpr:
				callee := info.Types[node.Fun]
				if !callee.IsType() && !callee.IsBuiltin() {
					hasEffect = true
				} else if name, ok := ast.Unparen(node.Fun).(*ast.Ident); ok && callee.IsBuiltin() {
					switch info.Uses[name] {
					case types.Universe.Lookup("copy"), types.Universe.Lookup("append"), types.Universe.Lookup("recover"):
						// These built-ins can change state even when their result is ignored.
						hasEffect = true
					}
				}
			case *ast.UnaryExpr:
				hasEffect = hasEffect || node.Op == token.ARROW
			}

			return !hasEffect
		})
	}

	return hasEffect
}

func simpleErrorReturn(n *ast.IfStmt, info *types.Info) bool {
	if n.Init == nil && n.Else == nil && len(n.Body.List) == 1 {
		compare, comparison := ast.Unparen(n.Cond).(*ast.BinaryExpr)

		ret, returns := n.Body.List[0].(*ast.ReturnStmt)
		if comparison && compare.Op == token.NEQ && returns && len(ret.Results) == 1 {
			ident, ok := ast.Unparen(ret.Results[0]).(*ast.Ident)
			if ok {
				object := info.Uses[ident]
				if object != nil && types.AssignableTo(object.Type(), types.Universe.Lookup("error").Type()) {
					for _, operands := range [][2]ast.Expr{{compare.X, compare.Y}, {compare.Y, compare.X}} {
						lhs, lhsOK := ast.Unparen(operands[0]).(*ast.Ident)

						rhs, rhsOK := ast.Unparen(operands[1]).(*ast.Ident)
						if lhsOK && rhsOK && info.Uses[lhs] == object && info.Uses[rhs] == types.Universe.Lookup("nil") {
							return true
						}
					}
				}
			}
		}
	}

	return false
}

const (
	evidenceRepresentationRead  = "representation-read"
	evidenceRepresentationWrite = "representation-write"
)

const minSharedFields = 2

func conjoined(ctx context.Context, i *index.Index) ([]analysis.Finding, error) {
	const (
		maxRepresentationFieldChecks = 2_000_000
	)

	fieldUse, err := receiverFieldUse(ctx, i)
	if err != nil {
		return nil, err
	}

	var findings []analysis.Finding

	type edge struct {
		source string
		call   index.Call
	}

	var edges []edge

	for _, owner := range slices.Sorted(maps.Keys(fieldUse)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(fieldUse[owner]) < minSharedFields {
			continue
		}

		seen := make(map[string]struct{})

		for _, call := range i.Functions[owner].Calls {
			if call.Certainty != analysis.Direct || !call.OwnReceiver || call.Target == owner || len(fieldUse[call.Target]) < minSharedFields {
				continue
			}

			if _, exists := seen[call.Target]; exists {
				continue
			}

			seen[call.Target] = struct{}{}
			edges = append(edges, edge{source: owner, call: call})
		}
	}

	work := 0

	for _, e := range edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		r := e.call
		from, to := fieldUse[e.source], fieldUse[r.Target]

		work += len(from)
		if work > maxRepresentationFieldChecks {
			return nil, errors.New("conjoined representation matching budget exceeded")
		}

		shared, pairFields, evidence := compareReceiverFieldUse(from, to)

		if len(shared) < minSharedFields || len(pairFields) == 0 {
			continue
		}

		evidence = append(evidence, analysis.Evidence{
			Kind: "call", Subject: e.source, Target: r.Target, Location: &r.Location,
			Certainty: analysis.Direct, Reason: "The call uses the caller's receiver binding.",
		})
		findings = append(findings, analysis.Finding{
			Subject: e.source, Identity: r.Target, Package: i.Symbols[e.source].Package,
			Location: &r.Location, Category: analysis.Candidate, Confidence: analysis.Direct, Evidence: evidence,
			Message:    "A direct caller and callee both operate on shared representation fields.",
			Hypothesis: "Check which state invariants require both operations to be understood together.",
			Metrics:    map[string]float64{"sharedFields": float64(len(shared)), "readWritePairs": float64(len(pairFields))},
			Comparison: conjoinedComparison(shared, pairFields),
		})
	}

	return findings, nil
}

type fieldOperations struct {
	read, write *index.Reference
}

func receiverFieldUse(ctx context.Context, i *index.Index) (map[string]map[string]fieldOperations, error) {
	fieldUse := make(map[string]map[string]fieldOperations)

	for n, r := range i.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if r.Generated || r.Test || !r.OwnReceiver || r.Certainty != analysis.Direct || i.Symbols[r.Target].Kind != index.SymbolField {
			continue
		}

		read, write := reads(r.Kind), r.Shared && writes(r.Kind)
		if !read && !write {
			continue
		}

		if fieldUse[r.Source] == nil {
			fieldUse[r.Source] = map[string]fieldOperations{}
		}

		found := fieldUse[r.Source][r.Target]
		if read && found.read == nil {
			found.read = &r
		}

		if write && found.write == nil {
			found.write = &r
		}

		fieldUse[r.Source][r.Target] = found
	}

	return fieldUse, nil
}

func compareReceiverFieldUse(from, to map[string]fieldOperations) ([]string, []string, []analysis.Evidence) {
	const maxRepresentationEvidence = 24

	var (
		shared, pairFields         []string
		interactions, similarities []analysis.Evidence
	)

	add := func(dst []analysis.Evidence, ref *index.Reference, kind string) []analysis.Evidence {
		return append(dst, analysis.Evidence{
			Kind: kind, Subject: ref.Source, Target: ref.Target,
			Location: &ref.Location, Certainty: analysis.Direct,
		})
	}

	for _, field := range slices.Sorted(maps.Keys(from)) {
		left, right := from[field], to[field]
		if right.read == nil && right.write == nil {
			continue
		}

		shared = append(shared, field)

		writer, reader := left.write, right.read
		if writer == nil || reader == nil {
			writer, reader = right.write, left.read
		}

		if writer != nil && reader != nil {
			pairFields = append(pairFields, field)

			if len(interactions) < maxRepresentationEvidence {
				interactions = add(interactions, writer, evidenceRepresentationWrite)
				interactions = add(interactions, reader, evidenceRepresentationRead)
			}
		} else if len(similarities) < maxRepresentationEvidence {
			for _, side := range []fieldOperations{left, right} {
				if side.read != nil {
					similarities = add(similarities, side.read, evidenceRepresentationRead)
				} else {
					similarities = add(similarities, side.write, evidenceRepresentationWrite)
				}
			}
		}
	}

	interactions = append(interactions, similarities[:min(len(similarities), maxRepresentationEvidence-len(interactions))]...)

	return shared, pairFields, interactions
}

func conjoinedComparison(shared, pairFields []string) *analysis.Comparison {
	comparison := &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true}
	for _, field := range shared {
		addComparisonKey(comparison, field)

		if !comparison.Complete {
			return comparison
		}
	}

	for _, field := range pairFields {
		addComparisonKey(comparison, analysis.Fingerprint("conjoined-read-write-pair", field))

		if !comparison.Complete {
			break
		}
	}

	return comparison
}

func reads(kind string) bool  { return kind == index.RefRead || kind == index.RefReadWrite }
func writes(kind string) bool { return kind == index.RefWrite || kind == index.RefReadWrite }
