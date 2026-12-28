package identity

import "context"

// Project is the project a piece of work is for, with the two sections of its settings this design decides by. It is
// put in the context once, where the project is resolved, so nothing below reads the settings again and one request
// sees one version of them.
type Project struct {
	ID   string
	Ways ProjectWays
	Look ProjectLook
}

type projectKey struct{}

// WithProject returns ctx for work on p.
func WithProject(ctx context.Context, p Project) context.Context {
	return context.WithValue(ctx, projectKey{}, p)
}

// ProjectOf returns the project the work is for. It is the zero Project where none was put there, and every table
// refuses that one.
func ProjectOf(ctx context.Context) Project {
	p, _ := ctx.Value(projectKey{}).(Project)
	return p
}

// Caller is who makes the call being served, as Gate found them. It is the zero Caller for a call nobody signed in
// makes, but for what the connection says: Procedure, Network, UserAgent and Language.
//
// ProjectID is the project the caller's token is for. It is not always the project the work is for (ProjectOf): the
// console of the host serves people of its own staff project, and works on the project a request names. It is empty
// where the call came with no token.
//
// Staff says the caller stands in for a company's people as the product's staff (Rule.Staff), and Operator that they
// are the host's. Credential names the machine credential the call came with, which has no account.
//
// Reason is why the call is made, where its request has a field for that. Gate has checked it: a person of the staff
// gave one, it has at most MostReason characters and none of control. So nobody else checks it, and whoever writes the
// audit line takes it from here. It is empty where the request has no such field, and where a machine credential gave
// none.
type Caller struct {
	Procedure  string
	UserID     string
	SID        string
	ProjectID  string
	Claims     Claims
	Staff      bool
	Operator   bool
	Credential string
	Reason     string
	Network    string
	UserAgent  string
	Language   string
}

type callerKey struct{}

// WithCaller returns ctx for a call c makes.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// CallerOf returns who makes the call. It is the zero Caller in work nobody asked for, such as a sweep.
func CallerOf(ctx context.Context) Caller {
	c, _ := ctx.Value(callerKey{}).(Caller)
	return c
}

// By is how the caller is kept wherever a row says who did something: their account, "credential:" and its name, or
// "system" for work nobody asked for.
func (c Caller) By() string {
	switch {
	case c.UserID != "":
		return c.UserID
	case c.Credential != "":
		return "credential:" + c.Credential
	default:
		return "system"
	}
}
