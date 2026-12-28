package store

// The statements a mail service has run for every sign-in of every mail program, so that a test can ask for their plans.
var (
	MailHolderQuery   = mailHolder
	MailByDigestQuery = mailByDigest
	MailUsedQuery     = mailUsed
)
