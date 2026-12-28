package grant

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// serviceAt returns the service with a resource, as the project has it now, or nil.
func (s *Service) serviceAt(ctx context.Context, resource string) (*service, error) {
	row, err := s.d.Services.At(ctx, resource)
	return serviceIn(row, err)
}

// holdService is serviceAt with the row kept from changing until the transaction ends, so that no yes is written for a
// service that is just being removed.
func (s *Service) holdService(ctx context.Context, resource string) (*service, error) {
	row, err := s.d.Services.Hold(ctx, resource)
	return serviceIn(row, err)
}

// serviceIn reads the row of one service, where there is one.
func serviceIn(row *identity.ResourceServer, err error) (*service, error) {
	if err != nil {
		return nil, fmt.Errorf("reading a service: %w", err)
	}
	if row == nil {
		return nil, nil //nolint:nilnil // Nil is "no such service".
	}
	svc, err := ofServer(*row)
	if err != nil {
		return nil, err
	}
	return &svc, nil
}

// services returns all services of the project, in the order of their ids. Those with no scopes are among them.
func (s *Service) services(ctx context.Context) ([]service, error) {
	rows, err := s.d.Services.All(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the services: %w", err)
	}
	all := make([]service, 0, len(rows))
	for _, row := range rows {
		svc, err := ofServer(row)
		if err != nil {
			return nil, err
		}
		all = append(all, svc)
	}
	return all, nil
}

// ofServer reads a resource server's row. One of before services had names is named by its resource.
func ofServer(row identity.ResourceServer) (service, error) {
	scopes, err := readScopes(row.Scopes)
	if err != nil {
		return service{}, fmt.Errorf("service %s: %w", row.ID, err)
	}
	return service{
		ID: row.ID, Resource: row.Resource, Name: cmp.Or(row.Name, row.Resource), Places: row.Places, NonHuman: row.NonHuman,
		Scopes: scopes,
	}, nil
}

// asked returns the service that a request names. Where it names none and the project has one that takes programs, it is
// that one, as a program written before there were several names none.
//
// A resource is compared as it is written, and one that is sent empty is none (RFC 6749, 3.1). A service with no scopes
// takes no program, which is answered as if it were not there.
func (s *Service) asked(ctx context.Context, resources []string) (service, error) {
	named := slices.Compact(slices.Sorted(slices.Values(resources)))
	named = slices.DeleteFunc(named, func(resource string) bool { return resource == "" })
	switch len(named) {
	case 0:
		return s.onlyService(ctx)
	case 1:
		if !isText(named[0]) {
			return service{}, noService("The request names a service that this project does not have.")
		}
		svc, err := s.serviceAt(ctx, named[0])
		if err != nil {
			return service{}, err
		}
		if svc == nil || len(svc.Scopes) == 0 {
			return service{}, noService("The request names a service that this project does not have.")
		}
		return *svc, nil
	default:
		return service{}, noService("The request names several services. Ask for one at a time.")
	}
}

// onlyService returns the one service that takes programs, for a request that names none.
func (s *Service) onlyService(ctx context.Context) (service, error) {
	all, err := s.services(ctx)
	if err != nil {
		return service{}, err
	}
	all = slices.DeleteFunc(all, func(svc service) bool { return len(svc.Scopes) == 0 })
	switch len(all) {
	case 0:
		return service{}, noService("No service of this project takes programs.")
	case 1:
		return all[0], nil
	default:
		return service{}, noService("The request does not name the service it is for, and there are several.")
	}
}

// noService is the refusal of a request that is for no one service.
func noService(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramServiceInvalid, say)
}

// Metadata returns what a program reads before it asks for anything, or nil while the project lets no program act: a
// program that finds none knows that there is nothing to ask for.
//
// The scopes are those of every service, each once and in the order of their text.
func (s *Service) Metadata(ctx context.Context) (map[string]any, error) {
	settings := identity.ProjectOf(ctx).Ways.Programs
	if !settings.On {
		return nil, nil //nolint:nilnil // Nil is "nothing to ask for", and is answered with a 404.
	}
	issuer, err := s.d.Origins.Of(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading where the project's pages are: %w", err)
	}
	all, err := s.services(ctx)
	if err != nil {
		return nil, err
	}
	scopes := map[string]bool{}
	for _, svc := range all {
		for _, scope := range svc.Scopes {
			scopes[scope.Scope] = true
		}
	}
	return metadata(issuer, settings, slices.Sorted(maps.Keys(scopes))), nil
}
