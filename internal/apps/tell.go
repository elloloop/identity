package apps

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/netguard"
)

const (
	// tellAtOnce is how many words are on their way at the same moment, and tellOneApp how many of them to one app.
	tellAtOnce = 8
	tellOneApp = 2
	// tellRound is how many app sessions one round takes, and tellShare how many of them of one app. So an app that
	// never answers holds up no other, however many wait for it.
	tellRound = 100
	tellShare = 20
	// tellWait is how long an app has to answer.
	tellWait = 5 * time.Second
	// tellForMs is how long an app is told again that takes no word.
	tellForMs = 24 * 60 * 60 * 1000
	// answerMost is how much of an app's answer is read.
	answerMost = 4 << 10
)

// Tell tells the apps of a project, round after round until none is due, that sessions of theirs ended. It says how
// many of these words were taken. It is run every few seconds and whenever somebody was just put out of an app.
//
// An app that takes no word is no error here: its session comes back by itself. When ctx ends, the words that are on
// their way are finished and the others are left to the next run.
//
// Two servers may run it at once, as each session is given to one of them. One that stops in the middle leaves its
// sessions to a later run, and an app that hears a word twice changes nothing.
func (s *Service) Tell(ctx context.Context) (told int, err error) {
	var errs []error
	for ctx.Err() == nil {
		// By itself: no transaction is open while an app is spoken to.
		due, err := s.d.Openings.Due(ctx, s.now(), tellShare, tellRound)
		if err != nil {
			errs = append(errs, fmt.Errorf("reading which apps are due to be told: %w", err))
			break
		}
		n, more, err := s.round(ctx, due)
		told, errs = told+n, append(errs, err)
		if len(due) < tellRound && !more {
			break
		}
	}
	return told, errors.Join(errs...)
}

// round tells the apps of these sessions, and says how many words were taken.
//
// A slow app holds up no other: it gets tellOneApp words at once, and no new one once it has had tellWait. What is left
// for it comes back at its next time, which was set when it was read.
//
// more says that an app was spoken to in time of all that was taken for it, so that others may be waiting for it: its
// share was full, or another server took a part of it.
func (s *Service) round(ctx context.Context, due []store.AppSessionRow) (told int, more bool, err error) {
	of := map[string][]store.AppSessionRow{}
	for _, row := range due {
		of[row.ClientID] = append(of[row.ClientID], row)
	}
	var (
		busy    = make(chan struct{}, tellAtOnce)
		tellers sync.WaitGroup
		mu      sync.Mutex
		errs    []error
	)
	for _, rows := range of {
		waiting := make(chan store.AppSessionRow, len(rows))
		for _, row := range rows {
			waiting <- row
		}
		close(waiting)
		began := sync.OnceValue(observability.StartStopwatch)
		spoken := 0
		next := func(row store.AppSessionRow) bool {
			busy <- struct{}{}
			defer func() { <-busy }()
			if ctx.Err() != nil || began().Elapsed() > tellWait {
				return false
			}
			taken, err := s.word(context.WithoutCancel(ctx), row)
			mu.Lock()
			defer mu.Unlock()
			errs = append(errs, err)
			if taken {
				told++
			}
			spoken++
			more = more || spoken == len(rows)
			return true
		}
		for range min(tellOneApp, len(rows)) {
			tellers.Go(func() {
				for row := range waiting {
					if !next(row) {
						return
					}
				}
			})
		}
	}
	tellers.Wait()
	return told, more, errors.Join(errs...)
}

// word tells one app about one session, says whether it took the word, and keeps how it went. An error is one of the
// store.
func (s *Service) word(ctx context.Context, row store.AppSessionRow) (bool, error) {
	if row.Tell == nil {
		return false, s.settled(ctx, row, 0)
	}
	failure := s.say(ctx, row)
	now := s.now()
	if failure == nil {
		if err := s.settled(ctx, row, now); err != nil {
			return false, err
		}
		if err := s.d.Apps.Saw(ctx, row.ClientID, store.SeenTold, now); err != nil {
			return false, fmt.Errorf("writing that an app took a word: %w", err)
		}
		return true, nil
	}

	if err := s.d.Apps.TellingFailed(ctx, row.ClientID, now); err != nil {
		return false, fmt.Errorf("writing that an app takes no word: %w", err)
	}
	log := s.telling(ctx, row)
	log.Warn("app not told", zap.Error(failure))
	if now <= row.EndedAtMs+tellForMs { // Its next time stands already.
		return false, nil
	}
	if err := s.settled(ctx, row, 0); err != nil {
		return false, err
	}
	log.Error("app never told")
	return false, nil
}

// settled ends the telling of an app session: its app took the word at a time, or 0 for never.
func (s *Service) settled(ctx context.Context, row store.AppSessionRow, atMs int64) error {
	if err := s.d.Openings.Told(ctx, row.ID, atMs); err != nil {
		return fmt.Errorf("writing how an app was told: %w", err)
	}
	return nil
}

// telling is the log with the app session that an app is told of.
func (s *Service) telling(ctx context.Context, row store.AppSessionRow) *zap.Logger {
	return observability.LoggerFor(ctx, s.d.Log).With(refusal.ProjectID(row.ProjectID),
		zap.String("client_id", row.ClientID), zap.String("app_session_id", row.ID), zap.Int32("tries", row.TellTries))
}

// say sends an app its word. The error says in a few words why it was not taken, and holds no address, no answer and no
// token. A word that this service could not make is a fault of ours, and is tried again like one an app did not take.
func (s *Service) say(ctx context.Context, row store.AppSessionRow) error {
	saml := row.Tell.Kind == KindSAML
	made := s.logoutToken // The tools behind a gate are told as an OIDC app is.
	if saml {
		made = s.samlGone
	}
	f, err := made(ctx, row)
	if err != nil {
		s.telling(ctx, row).Error("the word to an app was not made", zap.Error(err))
		return errors.New("the word could not be made")
	}
	return s.post(ctx, row.Tell.URL, f, saml)
}

// form is what is posted to an app: one field.
type form struct {
	Field string
	Value string
}

// post sends a form to an app. An error says that it was not taken: any answer but one from 200 to 299, or a redirect
// where redirectIsTaken, as many SAML apps answer a form with one. No redirect is followed.
func (s *Service) post(ctx context.Context, address string, f form, redirectIsTaken bool) error {
	ctx, cancel := context.WithTimeout(ctx, tellWait)
	defer cancel()
	fields := url.Values{f.Field: {f.Value}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(fields))
	if err != nil {
		return errors.New("its address is none")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := *s.d.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	answer, err := client.Do(req)
	if err != nil {
		return unanswered(err)
	}
	defer func() { _ = answer.Body.Close() }()
	// Read so that the connection can be used again. What it says, and whether it ends, changes nothing.
	_, _ = io.CopyN(io.Discard, answer.Body, answerMost)

	switch hundreds := answer.StatusCode / 100; {
	case hundreds == 2, hundreds == 3 && redirectIsTaken:
		return nil
	default:
		return fmt.Errorf("it answered with %d", answer.StatusCode)
	}
}

// unanswered says why an app gave no answer, in words of ours: an error of net/http holds the address.
func unanswered(err error) error {
	var late net.Error
	switch {
	case errors.Is(err, netguard.ErrBlocked):
		return errors.New("its address is not one to call")
	case errors.As(err, &late) && late.Timeout():
		return errors.New("no answer in time")
	default:
		return errors.New("it was not reached")
	}
}

// logoutEvent is the claim that makes a token a word about the end of a session.
const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// logoutTokenSeconds is how long such a word can be used.
const logoutTokenSeconds = 120

// logoutToken makes the signed word to an OIDC app that a session ended. It is made new for each try, so it is never
// too old.
func (s *Service) logoutToken(ctx context.Context, row store.AppSessionRow) (form, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return form{}, err
	}
	token, err := s.d.Signer.SignLogoutToken(ctx, logoutClaims(issuer, row, s.now()))
	if err != nil {
		return form{}, fmt.Errorf("signing the word that a session ended: %w", err)
	}
	return form{Field: "logout_token", Value: token}, nil
}

// logoutClaims returns what that word says: whose session it was and which, and nothing else about the person. It never
// has a nonce, by which an app could take it for an id token: the standard forbids it.
func logoutClaims(issuer string, row store.AppSessionRow, nowMs int64) map[string]any {
	at := nowMs / 1000
	return map[string]any{
		"iss":    issuer,
		"aud":    row.ClientID,
		"iat":    at,
		"exp":    at + logoutTokenSeconds,
		"jti":    row.ID + "-" + strconv.FormatInt(int64(row.TellTries), 10),
		"sub":    row.UserID,
		"sid":    row.ID,
		"events": map[string]any{logoutEvent: map[string]any{}},
	}
}

// Watch records what a project's operators look at: the age of the oldest end that an app was not told of, and how many
// apps neither took a word nor asked nor renewed in a day.
func (s *Service) Watch(ctx context.Context) error {
	now := s.now()
	oldest, err := s.d.Openings.OldestUntold(ctx)
	if err != nil {
		return fmt.Errorf("reading since when an app waits to be told: %w", err)
	}
	blind, err := s.d.Apps.Blind(ctx, now-seenForMs)
	if err != nil {
		return fmt.Errorf("counting the apps that nothing is heard of: %w", err)
	}
	var untold time.Duration
	if oldest > 0 { // The clock of the server that ended it may be ahead of this one's.
		untold = time.Duration(max(0, now-oldest)) * time.Millisecond
	}
	s.d.Meters.Unseen(ctx, identity.ProjectOf(ctx).ID, untold.Seconds(), int64(blind))
	return nil
}
