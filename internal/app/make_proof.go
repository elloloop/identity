package app

import (
	"errors"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/store"
)

// makeProof makes the one way in: a proof is begun, finished and turned into a session, whatever it was proved by. The
// ways and a company's sign-in must be there already.
func makeProof(h *host, a *areas) error {
	provers, err := proversOf(a)
	if err != nil {
		return err
	}
	return put("proof", &a.proof.Service, proof.New, proof.Deps{
		Log:         h.log,
		DB:          h.db,
		Attempts:    store.NewProofAttempts(h.db),
		Provers:     provers,
		Accounts:    &a.account,
		Names:       &a.account,
		Passwords:   &a.account,
		Keys:        a.ways.Ceremonies(),
		Sessions:    &a.session,
		Reach:       &a.session,
		Rules:       &a.tenant,
		Members:     &a.member,
		Places:      &a.member,
		Invitations: &a.member,
		Connections: &a.connection,
		OwnSignIns:  &a.connection,
		Attached:    &a.attach,
		Waiting:     &a.directory,
		SetUp:       &a.member,
		Leaving:     &a.member,
		Guardians:   &a.family,
		Offers:      &a.session,
		Looks:       &a.words,
		Events:      &a.event,
		Teller:      &a.message,
		Languages:   &a.words,
		Relay:       &a.message,
		PublicMail:  h.cfg,
		Providers:   h.own,
		Codes:       &a.ways,
		Verifier:    verifier{a},
		Access:      h.own,
		People:      today{h, a},
		Later:       h.errands.Later,
		Limits:      h.own.Limits,
		Sends:       today{h, a}.Sends,
		Now:         h.now,
	})
}

// proversOf lists every way to prove who one is, the one of a company last. Each is asked for its name when the area is
// made, so what proves them must be there: a place that nothing stands in cannot answer.
func proversOf(a *areas) ([]identity.Prover, error) {
	if a.ways.Service == nil {
		return nil, errors.New("the ways to prove who one is are not made yet (ways)")
	}
	if a.connection.Service == nil {
		return nil, errors.New("what proves a person by their company is not made yet (connection)")
	}
	provers := append(a.ways.Provers(), a.connection.Service)
	return provers, eachOnce(provers)
}

// eachOnce refuses two ways of one name, as the later one would be asked for what the first began.
func eachOnce(provers []identity.Prover) error {
	seen := make(map[string]bool, len(provers))
	for _, p := range provers {
		way := p.Way()
		if seen[way] {
			return errors.New("two ways to prove who one is have the name " + way)
		}
		seen[way] = true
	}
	return nil
}
