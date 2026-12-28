package connect

import "github.com/elloloop/identity/internal/session"

// ProjectGates are what a project's settings say before a session is opened or renewed, in the order they are asked.
func ProjectGates() []session.Gate { return []session.Gate{projectOpen{}, namelessAllowed{}} }
