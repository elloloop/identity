package session

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The states of a QR sign-in, as they are kept.
const (
	qrPending  = "pending"
	qrApproved = "approved"
	qrRejected = "rejected"
	qrExpired  = "expired"
	qrConsumed = "consumed"
)

// qrCollectMs is how long past its end an approved request may still be collected. An approval may come just before
// the end, and the new device sees it only when it next asks.
const qrCollectMs = 30 * 1000

// qrWrongNumber is why a request ended whose number was typed wrong, in its audit line.
const qrWrongNumber = "wrong_number"

// errQRNotOpened undoes a collection that opened no session. Nobody outside collect sees it.
var errQRNotOpened = errors.New("no session was opened")

// QRStarted is a request to sign in on a new device. PollSecret is for that device alone: it is never in URL, so
// whoever only sees the code cannot collect the session. Number is what the person types on the device that approves.
type QRStarted struct {
	SessionID  string
	URL        string
	ExpiresIn  int64
	PollSecret string
	Number     string
}

// QRShown is a request as the device that is asked to approve it shows it. The device's words are its own, and nobody
// has checked them.
type QRShown struct {
	Status      string
	DeviceInfo  string
	DeviceIP    string
	ExpiresAtMs int64
}

// QRPolled is what the new device is told. SignedIn and User are there only when Status is approved.
type QRPolled struct {
	Status   string
	SignedIn *identity.SignedIn
	User     *identity.User
}

// StartQR begins a sign-in on a new device, which shows the code and the number.
func (s *Service) StartQR(ctx context.Context, deviceInfo, userAgent string) (QRStarted, error) {
	set, err := s.settings(ctx)
	if err != nil {
		return QRStarted{}, err
	}
	if set.AppBase == "" {
		return QRStarted{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.QRLoginNotSetUp,
			"the project has no page a QR code could open")
	}
	number, err := newNumber()
	if err != nil {
		return QRStarted{}, err
	}
	secret, now := newPollSecret(), s.now()
	row := store.QRLoginRow{
		ID:                 identity.NewID(),
		ProjectID:          identity.ProjectOf(ctx).ID,
		SessionID:          identity.NewID(),
		Status:             qrPending,
		NewDeviceInfo:      cutUserAgent(deviceInfo),
		NewDeviceIP:        identity.CallerOf(ctx).Network,
		NewDeviceUserAgent: cutUserAgent(userAgent),
		PollSecretHash:     digestOf(secret),
		Number:             number,
		ExpiresAtMs:        now + set.QRSeconds*1000,
		CreatedAtMs:        now,
		UpdatedAtMs:        now,
	}
	if err := s.d.Handoffs.Insert(ctx, row); err != nil {
		return QRStarted{}, fmt.Errorf("keeping a QR sign-in: %w", err)
	}
	return QRStarted{
		SessionID:  row.SessionID,
		URL:        set.AppBase + "/qr-login/" + row.SessionID,
		ExpiresIn:  set.QRSeconds,
		PollSecret: secret,
		Number:     number,
	}, nil
}

// ShowQR returns a request to a signed-in person who scanned its code, so they see what they would let in. The number
// is not in it: whoever approves reads it from the new device.
func (s *Service) ShowQR(ctx context.Context, sessionID string) (QRShown, error) {
	row, status, err := s.qrNamed(ctx, sessionID, s.now())
	if err != nil {
		return QRShown{}, err
	}
	return QRShown{
		Status:      status,
		DeviceInfo:  row.NewDeviceInfo,
		DeviceIP:    row.NewDeviceIP,
		ExpiresAtMs: row.ExpiresAtMs,
	}, nil
}

// DecideQR lets a new device in, or turns it away, and returns the status the request has then. To let it in the
// person types the number the new device shows: a wrong one ends the request. It is looked at last, so whoever has to
// prove something first may send the call again.
//
// An approval alone opens nothing: PollQR asks about the account and the session again.
func (s *Service) DecideQR(ctx context.Context, sessionID string, approve bool, number string) (string, error) {
	now := s.now()
	row, status, err := s.qrNamed(ctx, sessionID, now)
	if err != nil {
		return "", err
	}
	if status != qrPending {
		return "", qrNotWaiting(status)
	}
	if !approve {
		return s.qrTurnAway(ctx, row.SessionID, now, "")
	}
	if err := s.qrMayApprove(ctx); err != nil {
		return "", err
	}
	if !sameNumber(number, row.Number) {
		// There is one try, so nobody guesses two digits.
		if _, err := s.qrTurnAway(ctx, row.SessionID, now, qrWrongNumber); err != nil {
			return "", err
		}
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.QRLoginNumberWrong,
			"the number is not the one the new device shows; start again there")
	}
	return s.qrLetIn(ctx, row.SessionID, now)
}

// PollQR tells the new device where its request stands, and once it was approved signs it in, once.
func (s *Service) PollQR(ctx context.Context, sessionID, pollSecret string) (QRPolled, error) {
	if sessionID == "" {
		return QRPolled{}, qrNotNamed()
	}
	now := s.now()
	row, err := s.d.Handoffs.Get(ctx, sessionID)
	if err != nil {
		return QRPolled{}, fmt.Errorf("reading a QR sign-in: %w", err)
	}
	if row == nil || !sameSecret(pollSecret, row.PollSecretHash) {
		// All of these read alike, so the code alone tells nobody anything.
		return QRPolled{Status: qrExpired}, nil
	}
	status, err := s.qrStands(ctx, *row, now)
	if err != nil {
		return QRPolled{}, err
	}
	if status != qrApproved {
		return QRPolled{Status: status}, nil
	}
	if row.UserID == "" {
		return QRPolled{}, errors.New("an approved QR sign-in names no account")
	}
	if err := s.qrMayCollect(ctx, *row, now); err != nil {
		return QRPolled{}, s.qrNotCollected(ctx, *row, now, err)
	}
	return s.qrHandOver(ctx, *row)
}

// qrHandOver collects an approved request and reads the account for the answer. Both are one transaction, so an answer
// that could not be made leaves the request to the device's next question.
func (s *Service) qrHandOver(ctx context.Context, row store.QRLoginRow) (QRPolled, error) {
	var polled QRPolled
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		status, in, err := s.collect(ctx, row)
		if err != nil {
			return err
		}
		polled = QRPolled{Status: status, SignedIn: in}
		if in == nil {
			return nil
		}
		polled.User, err = s.User(ctx, in.SID)
		return err
	})
	if err != nil {
		return QRPolled{}, err
	}
	return polled, nil
}

// collect opens the session of an approved request, and returns the status the request has then. It has no session where
// another poll was first, or where the session that approved it is over.
//
// The new session opens the doors the approver's opens and no more: it gets the same proofs and no visit, so each
// company's door is asked again. It has a sid, a life and a line in the list of its own, and outlives the one that
// approved it.
func (s *Service) collect(ctx context.Context, row store.QRLoginRow) (status string, in *identity.SignedIn, err error) {
	now := s.now()
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		in = nil
		status, err = s.qrUseUp(ctx, row, now)
		if err != nil {
			return err
		}
		if status != qrApproved {
			return errQRNotOpened
		}
		proofs, err := s.qrProofs(ctx, row.ApprovedBySID, now)
		if err != nil {
			return err
		}
		signedIn, err := s.Open(ctx, identity.NewSession{UserID: row.UserID, Proved: proofs})
		if err != nil {
			return err
		}
		in = &signedIn
		return nil
	})
	switch {
	case err == nil:
		return status, in, nil
	case !errors.Is(err, errQRNotOpened):
		return "", nil, err
	case status == qrExpired:
		if err := s.d.Handoffs.Expire(ctx, row.SessionID, now, row.ExpiresAtMs); err != nil {
			return "", nil, fmt.Errorf("ending a QR sign-in whose approver signed out: %w", err)
		}
	}
	return status, nil, nil
}

// qrUseUp takes an approved request for the caller, in the transaction that opens its session. It returns approved where
// this call was first, consumed where another was, and expired where the session that approved it is over.
func (s *Service) qrUseUp(ctx context.Context, row store.QRLoginRow, nowMs int64) (string, error) {
	// This writes the account's row, so it comes before the row is shared below: two polls that share it and then both
	// write it would wait for each other. Where nobody is signed in the transaction is undone, and this with it.
	if err := s.d.People.Seen(ctx, row.UserID, true, nowMs); err != nil {
		return "", fmt.Errorf("writing when an account last signed in: %w", err)
	}
	may, err := s.d.Sessions.HoldAccount(ctx, row.UserID)
	if err != nil {
		return "", fmt.Errorf("holding the account of a QR sign-in: %w", err)
	}
	if !may {
		return "", notActive()
	}
	by, err := s.d.Sessions.Hold(ctx, row.ApprovedBySID)
	if err != nil {
		return "", fmt.Errorf("holding the session that approved a QR sign-in: %w", err)
	}
	if by == nil || by.RevokedAtMs != 0 {
		return qrExpired, nil
	}
	first, err := s.d.Handoffs.Consume(ctx, row.SessionID, nowMs)
	if err != nil {
		return "", fmt.Errorf("using up a QR sign-in: %w", err)
	}
	if !first {
		return qrConsumed, nil
	}
	return qrApproved, nil
}

// qrNamed returns the request a signed-in person names, and where it stands at nowMs.
func (s *Service) qrNamed(ctx context.Context, sessionID string, nowMs int64) (store.QRLoginRow, string, error) {
	if sessionID == "" {
		return store.QRLoginRow{}, "", qrNotNamed()
	}
	row, err := s.d.Handoffs.Get(ctx, sessionID)
	if err != nil {
		return store.QRLoginRow{}, "", fmt.Errorf("reading a QR sign-in: %w", err)
	}
	if row == nil {
		return store.QRLoginRow{}, "", identity.Refuse(connect.CodeNotFound, refusal.QRLoginUnknown, "QR login session not found")
	}
	status, err := s.qrStands(ctx, *row, nowMs)
	if err != nil {
		return store.QRLoginRow{}, "", err
	}
	return *row, status, nil
}

// qrStands is where a request stands at nowMs. One that ran out is kept as that, where its row does not say so yet.
func (s *Service) qrStands(ctx context.Context, row store.QRLoginRow, nowMs int64) (string, error) {
	status := qrState(row, nowMs)
	if status != qrExpired || row.Status == qrExpired {
		return status, nil
	}
	ranOutBy := nowMs
	if row.Status == qrApproved {
		ranOutBy -= qrCollectMs
	}
	if err := s.d.Handoffs.Expire(ctx, row.SessionID, nowMs, ranOutBy); err != nil {
		return "", fmt.Errorf("keeping that a QR sign-in ran out: %w", err)
	}
	return qrExpired, nil
}

// qrMayApprove refuses a session that may not hand over what it has. A token outlives the end of its session, and an
// account that was switched off, by minutes, so both are read again. A session in a recovery hold may not do itself
// what a new session of the same account could. And as a token alone must not make a session that lasts, whoever has it
// proves again how it was opened.
func (s *Service) qrMayApprove(ctx context.Context) error {
	v, err := s.live(ctx, identity.CallerOf(ctx).SID, "")
	if err != nil {
		return err
	}
	if err := mayBe(v.Account); err != nil {
		return err
	}
	if door.InHold(v.Visitor) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.QRLoginInHold,
			"recovery_session: sign in on the other device instead")
	}
	if missing := door.HandOver(v.Visitor); len(missing) > 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded,
			"prove again how you signed in, and approve it then").Until(missing)
	}
	return nil
}

// qrLetIn keeps that the caller approved a request.
func (s *Service) qrLetIn(ctx context.Context, sessionID string, nowMs int64) (string, error) {
	caller := identity.CallerOf(ctx)
	return s.qrDecide(ctx, store.QRLoginRow{
		SessionID:          sessionID,
		Status:             qrApproved,
		UserID:             caller.UserID,
		ApprovedBySID:      caller.SID,
		ApprovedDeviceInfo: cutUserAgent(caller.UserAgent),
		UpdatedAtMs:        nowMs,
	}, identity.AuditEvent{EventType: auditQRApproved, Target: caller.UserID, Success: true})
}

// qrTurnAway keeps that the caller turned a request away. why is empty where they chose to, and says otherwise what
// ended it.
func (s *Service) qrTurnAway(ctx context.Context, sessionID string, nowMs int64, why string) (string, error) {
	line := identity.AuditEvent{EventType: auditQRRejected, Target: identity.CallerOf(ctx).UserID, Success: why == ""}
	if why != "" {
		line.Details = qrBecause(why)
	}
	return s.qrDecide(ctx, store.QRLoginRow{SessionID: sessionID, Status: qrRejected, UpdatedAtMs: nowMs}, line)
}

// qrDecide keeps what became of a request that waits, with its line in the audit list, and returns the status it has
// then. It refuses where somebody else decided first.
func (s *Service) qrDecide(ctx context.Context, to store.QRLoginRow, line identity.AuditEvent) (string, error) {
	first := false
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		first, err = s.d.Handoffs.Decide(ctx, to)
		if err != nil {
			return fmt.Errorf("deciding a QR sign-in: %w", err)
		}
		if !first {
			return nil
		}
		if err := s.d.Events.Audit(ctx, line); err != nil {
			return fmt.Errorf("writing who decided a QR sign-in: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if first {
		return to.Status, nil
	}
	_, status, err := s.qrNamed(ctx, to.SessionID, to.UpdatedAtMs)
	if err != nil {
		return "", err
	}
	return "", qrNotWaiting(status)
}

// qrMayCollect asks of the account that approved a request what every sign-in asks, before anything is used up. So a
// refusal leaves the request approved, and the device's next question works once its cause is gone.
func (s *Service) qrMayCollect(ctx context.Context, row store.QRLoginRow, nowMs int64) error {
	v, err := s.d.Visitors.Of(ctx, row.UserID, "")
	if err != nil {
		return fmt.Errorf("reading the account of a QR sign-in: %w", err)
	}
	if v == nil {
		return notActive()
	}
	whole, err := complete(*v, identity.ProjectOf(ctx).Ways, s.d.PublicMail, identity.CallerOf(ctx).Network, nowMs)
	if err != nil {
		return err
	}
	if err := mayBe(whole.Account); err != nil {
		return err
	}
	whole.Session.SID = row.ApprovedBySID // Whoever may not be in the project any more loses the session that approved.
	if err := s.letIn(ctx, whole); err != nil {
		return err
	}
	proofs, err := s.qrProofs(ctx, row.ApprovedBySID, nowMs)
	if err != nil {
		return err
	}
	return s.pass(ctx, whole, identity.NewSession{UserID: row.UserID, Proved: proofs})
}

// qrNotCollected writes that an approved device was not signed in, and returns why. A device asks every few seconds, so
// the same refusal is written once in noteAgainMs. A fault is no refusal, and is only returned.
func (s *Service) qrNotCollected(ctx context.Context, row store.QRLoginRow, nowMs int64, why error) error {
	reason := string(reasonOf(why))
	key := "qr " + row.SessionID + " " + reason
	if reason == "" || !s.noted.first(key, nowMs) {
		return why
	}
	details, err := json.Marshal(entryRefused{Reason: reason})
	if err == nil {
		err = s.d.Events.Audit(ctx, identity.AuditEvent{
			EventType: auditNotIn, Actor: row.UserID, Target: row.UserID, Details: details,
		})
	}
	if err != nil {
		s.noted.forget(key)
		return fmt.Errorf("writing that a sign-in was refused: %w", err)
	}
	return why
}

// qrProofs are the proofs of the session that approved a request, as the new one gets them.
func (s *Service) qrProofs(ctx context.Context, approvedBySID string, nowMs int64) ([]identity.SessionProof, error) {
	proofs, err := s.d.Proofs.Of(ctx, approvedBySID)
	if err != nil {
		return nil, fmt.Errorf("reading the proofs of the session that approved a QR sign-in: %w", err)
	}
	return copied(proofs, nowMs, identity.ProjectOf(ctx).Ways.Times.RecentSeconds), nil
}

// copied are the proofs of one session as another gets them: the same ways, and none of them recent, as nobody proved
// anything on the new device.
func copied(proofs []identity.SessionProof, nowMs, recentSeconds int64) []identity.SessionProof {
	newest := nowMs - recentSeconds*1000 - 1
	all := make([]identity.SessionProof, 0, len(proofs))
	for _, p := range proofs {
		p.SID = ""
		p.ProvedAtMs = min(p.ProvedAtMs, newest)
		all = append(all, p)
	}
	return all
}

// qrState is where a request stands at a moment, whatever its row still says.
func qrState(row store.QRLoginRow, nowMs int64) string {
	switch {
	case row.Status == qrPending && nowMs >= row.ExpiresAtMs,
		row.Status == qrApproved && nowMs >= row.ExpiresAtMs+qrCollectMs:
		return qrExpired
	default:
		return row.Status
	}
}

// newNumber is two digits, from 10 to 99, each as likely as any other. There is no leading zero, so nobody types one
// digit instead of two.
func newNumber() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(90))
	if err != nil {
		return "", fmt.Errorf("choosing the number of a QR sign-in: %w", err)
	}
	return strconv.FormatInt(n.Int64()+10, 10), nil
}

// newPollSecret is what only the new device has.
func newPollSecret() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails: it ends the process when the system has no randomness
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// sameSecret says whether a secret is the one a digest was kept of.
func sameSecret(secret, digest string) bool {
	return secret != "" && subtle.ConstantTimeCompare([]byte(digestOf(secret)), []byte(digest)) == 1
}

// sameNumber says whether the number typed is the one shown. A request that shows none is approved by nobody.
func sameNumber(typed, shown string) bool {
	return typed != "" && subtle.ConstantTimeCompare([]byte(typed), []byte(shown)) == 1
}

// qrNotWaiting refuses to decide a request that nobody can decide any more.
func qrNotWaiting(status string) error {
	if status == qrExpired {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.QRLoginExpired, "the QR login session expired")
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.QRLoginNotPending,
		"the QR login session is not pending: status="+status)
}

func qrNotNamed() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.QRLoginNotNamed, "session_id is required")
}

// qrBecause are the details of a line that says why a request was turned away. why is a word of the server's own, never a
// caller's.
func qrBecause(why string) json.RawMessage {
	return json.RawMessage(`{"reason":` + strconv.Quote(why) + `}`)
}
