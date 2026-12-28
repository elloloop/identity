package email

import "go.uber.org/zap"

// sendFields are the fields every line about sending m has: the redacted
// recipient, and the message's ID and Kind where it has them. The subject is
// not among them, as it may hold a sign-in code.
func sendFields(m Message) []zap.Field {
	fields := []zap.Field{zap.String("to", Redact(m.To))}
	if m.ID != "" {
		fields = append(fields, zap.String("message_id", m.ID))
	}
	if m.Kind != "" {
		fields = append(fields, zap.String("kind", m.Kind))
	}
	return fields
}
