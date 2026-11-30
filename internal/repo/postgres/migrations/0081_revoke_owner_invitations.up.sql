-- 0081_revoke_owner_invitations.up.sql
--
-- No invitation gives a tenant's ownership: it moves only by
-- TransferTenantOwnership. An ordinary invitation, or a managed account's
-- set-up link, that would grant the owner role is revoked here rather than
-- left to be accepted, as 0055 and 0077 revoke what can no longer be
-- honoured. A link grants its role only to an account that holds no
-- membership of its tenant, so the pending owner-role rows revoked are:
--   - every ordinary invitation (user_id is empty: it names no account yet);
--   - every set-up link whose account holds no membership of the tenant.
-- A reset link of a managed owner, whose account keeps its own membership
-- and role, grants nothing and is left pending. Revoked means status
-- 'revoked', as RevokeTenantInvitation writes it.
--
-- tenant_invitations and tenant_memberships have no row security (0016), so
-- one statement covers every project. The UPDATE takes ROW EXCLUSIVE on
-- tenant_invitations and row locks on the rows it revokes; lock_timeout
-- bounds the wait. On a timeout the file rolls back and version 81 is left
-- dirty: `identity migrate force 80`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

UPDATE tenant_invitations i SET status = 'revoked'
 WHERE i.status = 'pending' AND i.role = 'owner'
   AND NOT EXISTS (SELECT 1 FROM tenant_memberships m
                    WHERE m.project_id = i.project_id AND m.tenant_id = i.tenant_id
                      AND i.user_id <> '' AND m.user_id = i.user_id);
