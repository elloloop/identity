package connect

// DirectoryKeyHeader carries a directory_reader project credential
// ("<public id>.<secret>") to the directory reads it authorizes, LookupUsers
// and MatchTenantMemberPhones. It is deliberately not the Authorization
// header: the JWT layer never sees it, so the credential cannot be confused
// with a session on any other RPC, and the handlers that verify it are the
// only code that reads it.
const DirectoryKeyHeader = "X-Directory-Key"

// ManagedChildKeyHeader carries the credential of a backend that asks what a
// managed child may do now (GetManagedChildAuthorization).
const ManagedChildKeyHeader = "X-Managed-Child-Key"
