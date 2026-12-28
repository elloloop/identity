package connect

import (
	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/service"
)

// errOperatorSurfaceOff answers an operator call on a server with no control
// plane.
var errOperatorSurfaceOff = connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
