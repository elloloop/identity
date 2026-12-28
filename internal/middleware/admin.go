package middleware

// AdminAPISecretHeader carries the server's own secret (config.AdminAPISecret). It opens one call,
// CreateFirstPlatformAdmin, and nothing once there is a platform admin: every other call of the control plane is for a
// platform admin who signed in. The gate compares it in constant time, and counts it where it is sent with another call.
//
// The name lives here, so that the middleware, the gate and the tests share it.
const AdminAPISecretHeader = "X-Admin-Secret"

// TenantOperatorKeyHeader carries a tenant_operator project credential
// ("<public id>.<secret>"). It authorizes the tenant operations
// (app.TenantOperatorProcedures) on its own project, without a platform
// admin; the gate verifies it on every call. The rate limit on those calls
// counts the requests that carry it (PathLimit.Header), so it lives here
// beside the secret's.
const TenantOperatorKeyHeader = "X-Tenant-Operator-Key"
