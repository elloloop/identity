package message

import "context"

// fromServerKey marks a send in the context whose From is the server's own address.
type fromServerKey struct{}

// FromServer marks a send as one that leaves under the server's own address. It goes by the server's relay, whatever
// relay the project has: no other takes mail under that address.
func FromServer(ctx context.Context) context.Context {
	return context.WithValue(ctx, fromServerKey{}, true)
}

// IsFromServer says whether a send was marked by FromServer.
func IsFromServer(ctx context.Context) bool {
	marked, _ := ctx.Value(fromServerKey{}).(bool)
	return marked
}

// under returns ctx marked where the address a message leaves under is the server's.
func under(ctx context.Context, whose string) context.Context {
	if whose == FromHost {
		return FromServer(ctx)
	}
	return ctx
}
