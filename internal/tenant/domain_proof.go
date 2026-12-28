package tenant

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

// found is what a name server said about a company's record. It is three words and not two: a server that did not
// answer says nothing about who owns a domain, and nobody loses one by it.
type found int

const (
	recordUnknown found = iota
	recordThere
	recordAbsent
)

// String is what the log says of it.
func (f found) String() string {
	switch f {
	case recordThere:
		return "there"
	case recordAbsent:
		return "absent"
	default:
		return "unknown"
	}
}

// recordPrefix is what the value of every record begins with, so the owner of a domain sees what it is for.
const recordPrefix = "identity-domain-verify="

// recordOf is the TXT record that proves a domain is a company's: where it goes and what it holds. The value is worked
// out and not kept, so it is the same whenever the company asks for it.
//
// It has no secret in it: whoever can publish a record for a name owns it, and the value says for which company they
// mean it. The lengths keep two pairs of ids from ever giving one value.
func recordOf(projectID, tenantID, domain string) (name, value string) {
	scope := strconv.Itoa(len(projectID)) + ":" + projectID + ":" + strconv.Itoa(len(tenantID)) + ":" + tenantID
	return domain, recordValue(scope, domain)
}

// recordBefore is the value that was handed out before values named the company. It counts only for a domain added
// then (Domain.LegacyTxtChallenge), and is never handed out.
func recordBefore(projectID, domain string) string { return recordValue(projectID, domain) }

func recordValue(scope, domain string) string {
	sum := sha256.Sum256([]byte(scope + ":" + strings.ToLower(domain)))
	return recordPrefix + hex.EncodeToString(sum[:])
}

// lookUp asks whether a domain's owner publishes the record that names one company. It waits for a name server, so it
// is never called in a transaction.
func (s *Service) lookUp(ctx context.Context, d identity.Domain) found {
	name, value := recordOf(d.ProjectID, d.TenantID, d.Domain)
	accepted := []string{value}
	if d.LegacyTxtChallenge {
		accepted = append(accepted, recordBefore(d.ProjectID, d.Domain))
	}

	published, err := s.recordsOf(ctx, name)

	answer := recordAbsent
	line := []zap.Field{zap.String("tenant_id", d.TenantID), zap.String("domain_id", d.ID)}
	switch {
	case err != nil && !noSuchName(err):
		answer = recordUnknown
		line = append(line, zap.String("cause", unanswered(err)))
	case err == nil && slices.ContainsFunc(published, func(text string) bool {
		return slices.Contains(accepted, strings.TrimSpace(text))
	}):
		answer = recordThere
	}
	observability.LoggerFor(ctx, s.d.Log).Info("domain_record_looked_up", append(line, zap.Stringer("found", answer))...)
	return answer
}

// recordsOf asks a name server for the TXT records of a name, and waits no longer for it than the host lets it.
func (s *Service) recordsOf(ctx context.Context, name string) ([]string, error) {
	limits, err := s.d.Limits(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading how long a name server may take: %w", err)
	}
	asked, cancel := context.WithTimeout(ctx, time.Duration(limits.LookupMs)*time.Millisecond)
	defer cancel()
	return s.d.Records.LookupTXT(asked, name)
}

// noSuchName says whether a name server answered that there is no such name, or no such record of it.
func noSuchName(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

// unanswered is why a name server gave no answer, without the name it was asked for.
func unanswered(err error) string {
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns) && dns.IsTimeout, errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case dns != nil:
		return dns.Err
	default:
		return fmt.Sprintf("%T", err)
	}
}

// takeable says whether a company that proves a domain now may have it, though another has it verified. What staff
// said, and what the product gave, is not taken back by a record. What a record proved is, once that record is certainly
// gone.
func takeable(holder *identity.Domain, theirs found) bool {
	return holder == nil || !onWord(*holder) && theirs == recordAbsent
}

// onWord says whether a domain was verified on somebody's word: that of staff, or of the product's mail service. No
// record was asked for, so that there is none says nothing.
func onWord(d identity.Domain) bool {
	return d.VerificationMethod == byStaff || d.VerificationMethod == byProduct
}
