package email

import (
	"fmt"
	"strings"
	"text/template/parse"
	"unicode"
)

// singleLineFunc names the function every interpolation of the plain-text
// part runs through.
const singleLineFunc = "singleLine"

// noValueText is what text/template prints for a missing map key, kept so a
// value that is absent reads as it did before singleLine.
const noValueText = "<no value>"

// singleLine renders a value interpolated into the plain-text part as one
// line. The text part is not escaped, so a name or other text a person chose
// that carried a line break could start lines of its own, or a MIME boundary
// line that opens a part of the message the sender never wrote. Each run of
// control characters, and of the line and paragraph separators, becomes one
// space.
func singleLine(v any) string {
	if v == nil {
		return noValueText
	}
	var b strings.Builder
	inRun := false
	for _, r := range fmt.Sprint(v) {
		if unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			if !inRun {
				b.WriteByte(' ')
			}
			inRun = true
			continue
		}
		inRun = false
		b.WriteRune(r)
	}
	return b.String()
}

// singleLineInterpolations appends singleLine to every interpolation
// ({{.Field}}) of a parsed text template, as html/template appends its
// escapers: a template author cannot leave one out, and a field added later
// is covered without anyone remembering to.
func singleLineInterpolations(n parse.Node) {
	switch n := n.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, child := range n.Nodes {
			singleLineInterpolations(child)
		}
	case *parse.ActionNode:
		if len(n.Pipe.Decl) > 0 {
			return // a variable assignment prints nothing
		}
		n.Pipe.Cmds = append(n.Pipe.Cmds, &parse.CommandNode{
			NodeType: parse.NodeCommand,
			Pos:      n.Pos,
			Args:     []parse.Node{parse.NewIdentifier(singleLineFunc).SetPos(n.Pos)},
		})
	case *parse.IfNode:
		singleLineInterpolations(n.List)
		singleLineInterpolations(n.ElseList)
	case *parse.RangeNode:
		singleLineInterpolations(n.List)
		singleLineInterpolations(n.ElseList)
	case *parse.WithNode:
		singleLineInterpolations(n.List)
		singleLineInterpolations(n.ElseList)
	}
}
