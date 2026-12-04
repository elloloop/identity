package service

// hostPolicyScope is a project that has opted in to the host's defaults, so
// the server configuration a test sets is what its policy values read. A
// project that has not opted in gets the compiled defaults instead, which the
// policy tests below use.
func hostPolicyScope(s *ProjectScope) *ProjectScope {
	s.LoginDefaults.Source = IntegrationSourceHostDefault
	s.Sessions.Source = IntegrationSourceHostDefault
	s.Lifetimes.Source = IntegrationSourceHostDefault
	s.Cooldowns.Source = IntegrationSourceHostDefault
	return s
}
