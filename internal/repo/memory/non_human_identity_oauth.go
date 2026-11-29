package memory

import (
	"context"
	"sort"

	"github.com/elloloop/identity/internal/service"
)

var _ service.NonHumanIdentityOAuthRepository = (*Repo)(nil)

func (r *Repo) CreateNonHumanIdentityAuthorization(_ context.Context, request *service.NonHumanIdentityAuthorization) error {
	if err := service.ValidateNonHumanIdentityAuthorization(request); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nonHumanIdentityAuthorizations == nil {
		r.nonHumanIdentityAuthorizations = make(map[string]*service.NonHumanIdentityAuthorization)
		r.nonHumanIdentityOAuthCodes = make(map[string]string)
		r.nonHumanIdentityOAuthRefresh = make(map[string]*service.NonHumanIdentityOAuthRefresh)
	}
	if r.nonHumanIdentityAuthorizations[request.ID] != nil {
		return service.ErrAlreadyExists
	}
	client := r.oauthClients[request.ClientID]
	if client == nil || client.Revision != request.ClientRevision || client.ValidateOAuthRequest(request.RedirectURI, request.Resource, request.Scopes, service.OAuthGrantAuthorizationCode) != nil {
		return service.ErrPermissionDenied
	}
	r.nonHumanIdentityAuthorizations[request.ID] = request.Clone()
	return nil
}

func (r *Repo) GetNonHumanIdentityAuthorization(_ context.Context, id string) (*service.NonHumanIdentityAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nonHumanIdentityAuthorizations[id].Clone(), nil
}

func (r *Repo) FindNonHumanIdentityAuthorizationByCode(_ context.Context, hash string) (*service.NonHumanIdentityAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nonHumanIdentityAuthorizations[r.nonHumanIdentityOAuthCodes[hash]].Clone(), nil
}

func (r *Repo) FindNonHumanIdentityAuthorizationByRefresh(_ context.Context, hash string) (*service.NonHumanIdentityAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	token := r.nonHumanIdentityOAuthRefresh[hash]
	if token == nil {
		return nil, nil
	}
	return r.nonHumanIdentityAuthorizations[token.AuthorizationID].Clone(), nil
}

func (r *Repo) oauthAuthorityLocked(ownerID, nonHumanIdentityID, sid, clientID string) service.NonHumanIdentityOAuthAuthority {
	a := service.NonHumanIdentityOAuthAuthority{Client: r.oauthClients[clientID].Clone()}
	if u := r.users[ownerID]; u != nil {
		copy := *u.Clone()
		a.Owner = &copy
	}
	if u := r.users[nonHumanIdentityID]; u != nil {
		copy := *u.Clone()
		a.NonHumanIdentity = &copy
	}
	for _, s := range r.sessions {
		if s.SID == sid {
			copy := *s
			a.HumanSession = &copy
			break
		}
	}
	for _, edge := range r.guardianEdges {
		if edge.ChildUserID == ownerID {
			a.HasGuardian = true
			break
		}
	}
	return a
}

func (r *Repo) NonHumanIdentityOAuthAuthority(_ context.Context, ownerID, nonHumanIdentityID, sid, clientID string) (service.NonHumanIdentityOAuthAuthority, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.oauthAuthorityLocked(ownerID, nonHumanIdentityID, sid, clientID), nil
}

func (r *Repo) MutateNonHumanIdentityAuthorization(_ context.Context, id string, m service.NonHumanIdentityOAuthMutation) (*service.NonHumanIdentityAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.nonHumanIdentityAuthorizations[id]
	if current == nil {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	owner, nonHumanIdentity, sid := current.OwnerID, current.NonHumanIdentityID, current.HumanSID
	if m.Operation == service.NonHumanIdentityOAuthApprove || m.Operation == service.NonHumanIdentityOAuthDeny {
		owner, nonHumanIdentity, sid = m.OwnerID, m.NonHumanIdentityID, m.HumanSID
	}
	authority := r.oauthAuthorityLocked(owner, nonHumanIdentity, sid, current.ClientID)
	authority.Machine = r.nonHumanIdentityMachines[current.MachineID].Clone()
	next, err := service.ApplyNonHumanIdentityOAuthMutation(current, authority, r.nonHumanIdentityOAuthRefresh[m.RefreshHash], m)
	if next == nil {
		return nil, err
	}
	if m.NextRefreshHash != "" && err == nil {
		if r.nonHumanIdentityOAuthRefresh[m.NextRefreshHash] != nil {
			return nil, service.ErrAlreadyExists
		}
	}
	if next.CodeHash != "" {
		if prior := r.nonHumanIdentityOAuthCodes[next.CodeHash]; prior != "" && prior != id {
			return nil, service.ErrAlreadyExists
		}
	}
	r.nonHumanIdentityAuthorizations[id] = next
	if next.CodeHash != "" {
		r.nonHumanIdentityOAuthCodes[next.CodeHash] = id
	}
	if err == nil && m.Operation == service.NonHumanIdentityOAuthRotate {
		r.nonHumanIdentityOAuthRefresh[m.RefreshHash].ConsumedAtMs = m.AtMs
	}
	if err == nil && m.NextRefreshHash != "" {
		r.nonHumanIdentityOAuthRefresh[m.NextRefreshHash] = &service.NonHumanIdentityOAuthRefresh{Hash: m.NextRefreshHash, AuthorizationID: id, ExpiresAtMs: m.RefreshExpiresAtMs}
	}
	return next.Clone(), err
}

func (r *Repo) ListNonHumanIdentityAuthorizations(_ context.Context, ownerID, after string, limit int) ([]*service.NonHumanIdentityAuthorization, error) {
	if ownerID == "" || limit < 1 || limit > service.MaxNonHumanIdentityOAuthListLimit {
		return nil, service.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0)
	for id, g := range r.nonHumanIdentityAuthorizations {
		if g.OwnerID == ownerID && id > after {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]*service.NonHumanIdentityAuthorization, 0, len(ids))
	for _, id := range ids {
		out = append(out, r.nonHumanIdentityAuthorizations[id].Clone())
	}
	return out, nil
}

func (r *Repo) revokeNonHumanIdentityOAuthUserLocked(before, after *service.User, atMs int64) {
	if !service.NonHumanIdentityOAuthAuthorityLost(before, after) {
		return
	}
	for _, machine := range r.nonHumanIdentityMachines {
		if machine.OwnerID == before.ID {
			r.revokeNonHumanIdentityMachineLocked(machine, atMs)
		}
	}
	for _, g := range r.nonHumanIdentityAuthorizations {
		if (g.OwnerID == before.ID || g.NonHumanIdentityID == before.ID) && g.RevokedAtMs == 0 {
			g.RevokedAtMs = atMs
			g.Revision++
		}
	}
}

func (r *Repo) revokeNonHumanIdentityOAuthSIDLocked(sid string, atMs int64) {
	for _, g := range r.nonHumanIdentityAuthorizations {
		if g.MachineID == "" && g.HumanSID == sid && g.RevokedAtMs == 0 {
			g.RevokedAtMs = atMs
			g.Revision++
		}
	}
}

func (r *Repo) DeleteExpiredNonHumanIdentityAuthorizations(_ context.Context, beforeMs int64, limit int) error {
	if limit < 1 || limit > service.MaxUserListLimit {
		return service.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	expired := make([]string, 0)
	for id, g := range r.nonHumanIdentityAuthorizations {
		if g.MachineID == "" && max(g.ExpiresAtMs, g.GrantExpiresAtMs) > 0 && max(g.ExpiresAtMs, g.GrantExpiresAtMs) < beforeMs {
			expired = append(expired, id)
		}
	}
	sort.Strings(expired)
	if len(expired) > limit {
		expired = expired[:limit]
	}
	ids := make(map[string]bool, len(expired))
	for _, id := range expired {
		ids[id] = true
		g := r.nonHumanIdentityAuthorizations[id]
		delete(r.nonHumanIdentityOAuthCodes, g.CodeHash)
		delete(r.nonHumanIdentityAuthorizations, id)
	}
	for hash, token := range r.nonHumanIdentityOAuthRefresh {
		if ids[token.AuthorizationID] {
			delete(r.nonHumanIdentityOAuthRefresh, hash)
		}
	}
	return nil
}

func (r *Repo) revokeNonHumanIdentityOAuthOwnerLocked(owner string, atMs int64) {
	for _, machine := range r.nonHumanIdentityMachines {
		if machine.OwnerID == owner {
			r.revokeNonHumanIdentityMachineLocked(machine, atMs)
		}
	}
	for _, grant := range r.nonHumanIdentityAuthorizations {
		if grant.OwnerID == owner && grant.RevokedAtMs == 0 {
			grant.RevokedAtMs = atMs
			grant.Revision++
		}
	}
}
