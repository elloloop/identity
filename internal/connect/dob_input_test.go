package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestDateOfBirthInput(t *testing.T) {
	for _, tc := range []struct {
		name           string
		legacy         int64
		explicit, want *int64
		invalid        bool
	}{
		{name: "absent"},
		{name: "legacy historical", legacy: -1000, want: new(int64(-1000))},
		{name: "legacy positive", legacy: 1000, want: new(int64(1000))},
		{name: "explicit epoch", explicit: new(int64(0)), want: new(int64(0))},
		{name: "explicit historical", explicit: new(int64(-1000)), want: new(int64(-1000))},
		{name: "matching", legacy: 1000, explicit: new(int64(1000)), want: new(int64(1000))},
		{name: "conflicting", legacy: 1000, explicit: new(int64(0)), invalid: true},
		{name: "conflicting before 1970", legacy: -1000, explicit: new(int64(1000)), invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dateOfBirthInput(tc.legacy, tc.explicit)
			if tc.invalid {
				var refused *identity.Refusal
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
				assert.Equal(t, refusal.DateOfBirthInvalid, refused.Reason)
				assert.NotContains(t, refused.Say, "1000", "a date of birth is in no message")
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
