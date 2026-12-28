package connect

import (
	"errors"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// edgeCodes are the codes of the contract for what a caller may know. A fault of this server has others.
var edgeCodes = map[string]connect.Code{
	"connect.CodeAborted":            connect.CodeAborted,
	"connect.CodeAlreadyExists":      connect.CodeAlreadyExists,
	"connect.CodeFailedPrecondition": connect.CodeFailedPrecondition,
	"connect.CodeInvalidArgument":    connect.CodeInvalidArgument,
	"connect.CodeNotFound":           connect.CodeNotFound,
	"connect.CodePermissionDenied":   connect.CodePermissionDenied,
	"connect.CodeResourceExhausted":  connect.CodeResourceExhausted,
	"connect.CodeUnauthenticated":    connect.CodeUnauthenticated,
	"connect.CodeUnavailable":        connect.CodeUnavailable,
	"connect.CodeUnimplemented":      connect.CodeUnimplemented,
}

// edgeDetails are the details of the contract, by the constant of the refusal that has one. MoreProofNeededDetails is
// the edge's own, and the detail of a renewal that a tenant refused is written with the answer of that call.
var edgeDetails = map[string]string{
	"AddressUnreachable":      "AddressUnreachableDetails",
	"CallerInHold":            "RecoveryHoldDetails",
	"DOBRequired":             "DOBRequiredDetails",
	"DomainAliasNamesHeld":    "DomainAliasRefusedDetails",
	"DomainInUse":             "DomainInUseDetails",
	"DomainWaitsForStaff":     "DomainNeedsStaffDetails",
	"IdentifierHeld":          "IdentifierHeldDetails",
	"MadeAccountRefused":      "ManagedAccountRefusedDetails",
	"MadeAccountsNotAdmitted": "ManagedAccountRefusedDetails",
	"MergeInRecoveryHold":     "RecoveryHoldDetails",
	"ProofAddressUnreachable": "AddressUnreachableDetails",
	"ProofNameHeld":           "IdentifierHeldDetails",
	"ProofPasswordToChange":   "PasswordChangeRequiredDetails",
}

var (
	// edgeTells finds an address, an id, a token or a verb nobody filled in.
	edgeTells = regexp.MustCompile(`[^\s"]@[^\s"]|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}|\b[0-9a-f]{16,}\b|[0-9]{7,}|\beyJ|%[a-z]`)
	// edgeTelling finds a part of a sentence that by its name is somebody's, or another error's words.
	edgeTelling = regexp.MustCompile(`(^|\.)(id|ids|email|address|phone|typed|secret|token|code|password)$` +
		`|(ID|IDs|Email|Address|Phone|Typed|Secret|Token|Code|Password)$|\berr\b`)
	// edgeTold are those that may be told all the same.
	edgeTold = map[string]string{
		"app: err.Error()":            "why an owner's invitation opens nothing, in words of the console that name nobody",
		"apps: samlNotTaken(err).Say": "which rule a message breaks, in words of ours that repeat nothing of it",
		"event: err.Error()":          "what is wrong with a URL, which it never repeats",
		"grant: err.Error()":          "which rule a registration breaks, in words of ours that repeat nothing of it",
		"words: err.Error()":          "where the words an admin just sent cannot be read, with their first characters",
	}

	edgeVerb = regexp.MustCompile(`%[+#]?[a-z]`)
)

func TestEveryRefusalHasItsAnswer(t *testing.T) {
	t.Parallel()
	listed := map[refusal.Reason]bool{}
	for _, entry := range refusal.Catalog() {
		listed[entry.Reason] = true
	}
	constants, given, refusals := edgeReasons(t), map[string]string{}, 0
	for _, tree := range edgeTrees(t) {
		for _, call := range tree.refusals {
			refusals++
			at := tree.files.Position(call.Pos()).String()
			require.Len(t, call.Args, 3, at)

			var says []string
			for _, say := range tree.values(call.Args[2], nil) {
				if say.text == "" { // A variable before it got its sentence.
					continue
				}
				says = append(says, say.text)
				assert.NotRegexp(t, edgeTells, say.text, at)
				for _, part := range say.parts {
					if _, ok := edgeTold[tree.name+": "+part]; !ok {
						assert.NotRegexp(t, edgeTelling, part, "%s: the sentence %q may tell something about somebody", at, say.text)
					}
				}
			}
			require.NotEmpty(t, says, "%s says nothing", at)

			for _, reason := range tree.values(call.Args[1], nil) {
				name, ok := strings.CutPrefix(strings.Join(reason.parts, ""), "refusal.")
				if !ok {
					continue // It was refused for this before, and is found where it was.
				}
				require.Contains(t, constants, name, at)
				assert.True(t, listed[constants[name]], "%s: %s is not in the catalog", at, name)
				detail := tree.details[call]
				if detail != "" {
					assert.Equal(t, edgeDetails[name], detail, "%s: %s", at, name)
					given[name] = detail
				}
				for _, code := range tree.values(call.Args[0], nil) {
					word := strings.Join(code.parts, "")
					if from, ok := strings.CutSuffix(word, ".Code"); ok && types.ExprString(call.Args[2]) == from+".Say" {
						continue // It was refused with this code and in these words before, and is found where it was.
					}
					require.Contains(t, edgeCodes, word, "%s: no refusal has this code", at)
					for _, say := range says {
						edgeAnswered(t, at, identity.Refuse(edgeCodes[word], constants[name], say).With(edgeDetail(t, detail)))
					}
				}
			}
		}
	}
	assert.Greater(t, refusals, 300, "the packages were not read")
	assert.Equal(t, edgeDetails, given, "what the contract gives a refusal, and what the tree does")
}

// edgeAnswered checks the answer a refusal becomes: as it is, with a step the caller can take, and with none they can.
func edgeAnswered(t *testing.T, at string, r *identity.Refusal) {
	t.Helper()
	answer, details := edgeAnswer(t, NewEdge(EdgeDeps{}).Answer(t.Context(), r))
	assert.Equal(t, r.Code, answer.Code(), at)
	assert.Equal(t, r.Say, answer.Message(), at)
	if r.Detail == nil {
		assert.Empty(t, details, at)
	} else {
		require.Len(t, details, 1, at)
		callsSame(t, r.Detail, details[0])
		if stepsField(r.Detail.ProtoReflect().Descriptor()) == nil {
			return // The contract has no steps for it, so none are asked for.
		}
	}

	for _, steps := range [][]identity.Step{{edgePasswordOrPasskey}, nil} {
		edge := NewEdge(EdgeDeps{Offers: &edgeOffers{steps: steps}})
		answer, details := edgeAnswer(t, edge.Answer(t.Context(), r.Until(edgeMissing)))
		assert.Equal(t, r.Code, answer.Code(), at)
		assert.Equal(t, r.Say, answer.Message(), at)
		require.Len(t, details, 1, "%s: with nothing about steps, a page does not know that there are none", at)
		if r.Detail == nil {
			require.IsType(t, &identitypb.MoreProofNeededDetails{}, details[0], at)
		} else {
			require.IsType(t, r.Detail, details[0], at)
		}
		said := details[0].ProtoReflect()
		list := said.Get(stepsField(said.Descriptor())).List()
		require.Equal(t, len(steps), list.Len(), at)
		if len(steps) > 0 {
			callsSame(t, edgePasswordOrPasskeyProto(), list.Get(0).Message().Interface())
		}
	}
}

// edgeDetail is an empty message of the contract, or none where it has no name.
func edgeDetail(t *testing.T, name string) proto.Message {
	t.Helper()
	if name == "" {
		return nil
	}
	kind, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName("identity.v1." + name))
	require.NoError(t, err)
	return kind.New().Interface()
}

// edgeTree is one package of this service as its source has it. Nothing it imports is read, so what is another
// package's is known only by how it is written.
type edgeTree struct {
	name  string
	files *token.FileSet
	info  *types.Info
	// given is all that a variable is anywhere in the package: a parameter gets it from every call of its function.
	given map[types.Object][]ast.Expr
	// refusals are the calls of identity.Refuse, and details the messages some of them are given, by their names.
	refusals []*ast.CallExpr
	details  map[*ast.CallExpr]string
}

// edgeNoImports has no package.
type edgeNoImports struct{}

func (edgeNoImports) Import(string) (*types.Package, error) {
	return nil, errors.New("what a package imports is not read")
}

// edgeTrees reads the packages of this service that refuse something.
func edgeTrees(t *testing.T) []*edgeTree {
	t.Helper()
	sources := map[string][]string{}
	require.NoError(t, filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() && entry.Name() == "testdata":
			return filepath.SkipDir
		case strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go"):
			sources[filepath.Dir(path)] = append(sources[filepath.Dir(path)], path)
		}
		return nil
	}))
	var trees []*edgeTree
	for _, files := range sources {
		if tree := edgeRead(t, files); len(tree.refusals) > 0 {
			trees = append(trees, tree)
		}
	}
	return trees
}

// edgeReasons are the constants of the package refusal and what each is.
func edgeReasons(t *testing.T) map[string]refusal.Reason {
	t.Helper()
	sources, err := filepath.Glob(filepath.Join("..", "refusal", "*.go"))
	require.NoError(t, err)
	reasons := map[string]refusal.Reason{}
	for _, object := range edgeRead(t, slices.DeleteFunc(sources, func(source string) bool {
		return strings.HasSuffix(source, "_test.go")
	})).info.Defs {
		if c, ok := object.(*types.Const); ok && c.Val().Kind() == constant.String {
			reasons[c.Name()] = refusal.Reason(constant.StringVal(c.Val()))
		}
	}
	return reasons
}

// edgeRead reads the files of one package.
func edgeRead(t *testing.T, sources []string) *edgeTree {
	t.Helper()
	w := &edgeTree{
		files: token.NewFileSet(), given: map[types.Object][]ast.Expr{}, details: map[*ast.CallExpr]string{},
		info: &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}},
	}
	parsed := make([]*ast.File, len(sources))
	for i, source := range sources {
		file, err := parser.ParseFile(w.files, source, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		parsed[i], w.name = file, file.Name.Name
	}
	w.each(parsed, func(call *ast.CallExpr) {
		if w.refuses(call) {
			w.refusals = append(w.refusals, call)
		}
	})
	// No import is found, so there is always an error. What it finds out about the names of the package itself stands.
	names := types.Config{Importer: edgeNoImports{}, Error: func(error) {}}
	if _, err := names.Check(w.name, w.files, parsed, w.info); err != nil {
		t.Logf("%s: %v", w.name, err)
	}
	w.follow(parsed)
	w.each(parsed, func(call *ast.CallExpr) {
		fun, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || fun.Sel.Name != "With" || len(call.Args) != 1 {
			return
		}
		if name, ok := edgeMessage(call.Args[0]); ok {
			for _, refused := range w.refusedBy(fun.X, nil) {
				w.details[refused] = name
			}
		}
	})
	return w
}

// each calls do with every call in the files.
func (w *edgeTree) each(files []*ast.File, do func(*ast.CallExpr)) {
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				do(call)
			}
			return true
		})
	}
}

// follow finds out what every variable of the package is given.
func (w *edgeTree) follow(files []*ast.File) {
	takes := map[types.Object][]types.Object{} // The parameters of every function that has a name.
	named := func(name types.Object, function *ast.FuncType) {
		if name == nil {
			return // Nobody can call it.
		}
		for _, field := range function.Params.List {
			for _, param := range field.Names {
				takes[name] = append(takes[name], w.info.Defs[param])
			}
		}
	}
	gets := func(name, value ast.Expr) {
		ident, ok := name.(*ast.Ident)
		if !ok {
			return
		}
		object := w.info.ObjectOf(ident)
		if object == nil {
			return // The blank name keeps nothing.
		}
		if function, ok := value.(*ast.FuncLit); ok {
			named(object, function.Type)
		}
		w.given[object] = append(w.given[object], value)
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				named(w.info.Defs[n.Name], n.Type)
			case *ast.AssignStmt:
				for i, name := range n.Lhs {
					gets(name, n.Rhs[min(i, len(n.Rhs)-1)])
				}
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if len(n.Values) > 0 {
						gets(name, n.Values[min(i, len(n.Values)-1)])
					}
				}
			}
			return true
		})
	}
	w.each(files, func(call *ast.CallExpr) {
		for i, param := range takes[w.called(call)] {
			if i < len(call.Args) && param != nil {
				w.given[param] = append(w.given[param], call.Args[i])
			}
		}
	})
}

// called is the function of the package, or the variable that holds one, that a call names.
func (w *edgeTree) called(call *ast.CallExpr) types.Object {
	var name *ast.Ident
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		name = fun
	case *ast.SelectorExpr:
		name = fun.Sel
	default:
		return nil
	}
	if function, ok := w.info.Uses[name].(*types.Func); ok {
		return function.Origin()
	}
	return w.info.Uses[name]
}

// refuses says whether a call is one of identity.Refuse.
func (w *edgeTree) refuses(call *ast.CallExpr) bool {
	said := types.ExprString(call.Fun)
	return said == "identity.Refuse" || said == "Refuse" && w.name == "identity"
}

// edgeMessage is the name of the contract's message that an expression makes.
func edgeMessage(e ast.Expr) (string, bool) {
	made, ok := e.(*ast.UnaryExpr)
	if !ok {
		return "", false
	}
	message, ok := made.X.(*ast.CompositeLit)
	if !ok {
		return "", false
	}
	return strings.CutPrefix(types.ExprString(message.Type), "identitypb.")
}

// refusedBy are the calls of identity.Refuse that an expression goes back to. past are the variables it came by.
func (w *edgeTree) refusedBy(e ast.Expr, past []types.Object) []*ast.CallExpr {
	switch e := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		if w.refuses(e) {
			return []*ast.CallExpr{e}
		}
		if fun, ok := e.Fun.(*ast.SelectorExpr); ok &&
			slices.Contains([]string{"With", "Until", "UntilFor", "OnAccounts"}, fun.Sel.Name) {
			return w.refusedBy(fun.X, past)
		}
	case *ast.Ident:
		object := w.info.ObjectOf(e)
		if object == nil || slices.Contains(past, object) {
			return nil
		}
		var all []*ast.CallExpr
		for _, value := range w.given[object] {
			all = append(all, w.refusedBy(value, append(slices.Clone(past), object))...)
		}
		return all
	}
	return nil
}

// edgeValue is something an expression may be: its text, with a "…" for every part that no literal and no constant
// says, and those parts as the source has them.
type edgeValue struct {
	text  string
	parts []string
}

// values are all that an expression may be, whichever way the code went. past are the variables it came by.
func (w *edgeTree) values(e ast.Expr, past []types.Object) []edgeValue {
	e = ast.Unparen(e)
	unknown := []edgeValue{{text: "…", parts: []string{types.ExprString(e)}}}
	switch e := e.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(e.Value)
		if err != nil {
			text = e.Value // A number, which stands for itself.
		}
		return []edgeValue{{text: text}}
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return unknown
		}
		var all []edgeValue
		for _, left := range w.values(e.X, past) {
			for _, right := range w.values(e.Y, past) {
				all = append(all, edgeValue{text: left.text + right.text, parts: slices.Concat(left.parts, right.parts)})
			}
		}
		return all
	case *ast.CallExpr:
		return w.printed(e, past, unknown)
	case *ast.Ident:
		return w.named(e, past, unknown)
	}
	return unknown
}

// printed are the values of a call that puts others into a text, and unknown those of any other call.
func (w *edgeTree) printed(call *ast.CallExpr, past []types.Object, unknown []edgeValue) []edgeValue {
	all, parts := []edgeValue{{text: "…"}}, call.Args
	switch types.ExprString(call.Fun) {
	case "strconv.Itoa", "strconv.Quote":
	case "fmt.Sprintf":
		all, parts = w.values(call.Args[0], past), call.Args[1:]
	default:
		return unknown
	}
	for i := range all {
		all[i].text = edgeVerb.ReplaceAllString(all[i].text, "…")
		for _, part := range parts {
			for _, value := range w.values(part, past) {
				all[i].parts = append(all[i].parts, value.parts...)
			}
		}
	}
	return all
}

// named are the values of a constant or a variable, and unknown where nothing in the package says one.
func (w *edgeTree) named(name *ast.Ident, past []types.Object, unknown []edgeValue) []edgeValue {
	object := w.info.ObjectOf(name)
	if c, ok := object.(*types.Const); ok {
		switch c.Val().Kind() {
		case constant.Unknown:
			return unknown
		case constant.String:
			return []edgeValue{{text: constant.StringVal(c.Val())}}
		default:
			return []edgeValue{{text: c.Val().String()}}
		}
	}
	if object == nil {
		return unknown
	}
	if slices.Contains(past, object) {
		return nil // It is what it was given elsewhere.
	}
	var all []edgeValue
	for _, value := range w.given[object] {
		all = append(all, w.values(value, append(slices.Clone(past), object))...)
	}
	if len(all) == 0 {
		return unknown
	}
	return all
}
