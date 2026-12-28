package connect

import (
	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// dateOfBirthInput preserves the public API's legacy zero-as-absent semantics.
func dateOfBirthInput(legacy int64, explicit *int64) (*int64, error) {
	if explicit != nil {
		if legacy != 0 && legacy != *explicit {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.DateOfBirthInvalid,
				"date_of_birth_ms and date_of_birth_unix_ms do not agree")
		}
		return new(*explicit), nil
	}
	if legacy == 0 {
		return nil, nil //nolint:nilnil // An omitted date is a valid optional input.
	}
	return new(legacy), nil
}
