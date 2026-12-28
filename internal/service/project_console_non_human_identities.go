package service

// ConsoleCall is a call a console account makes on one of its projects: who
// is calling, and the project it names.
type ConsoleCall struct {
	CallerID  string
	ProjectID string
}
