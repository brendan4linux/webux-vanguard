// SPDX-License-Identifier: AGPL-3.0-or-later

// Package auth implements Vanguard operator accounts: argon2id passwords,
// mandatory TOTP second factor with single-use recovery codes, and opaque
// server-side sessions (only a SHA-256 of each token is stored).
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/secrets"
)

const (
	StagePassword = "password" // password accepted, 2FA (or 2FA enrolment) pending
	StageFull     = "full"

	RoleAdmin    = "admin"
	RoleOperator = "operator"

	SourceLocal = "local" // Vanguard-only account (argon2id password)
	SourcePAM   = "pam"   // the host's Linux account, checked through PAM

	pendingTTL      = 5 * time.Minute
	maxMFAAttempts  = 5
	maxFailedLogins = 5
	lockoutDuration = 15 * time.Minute
)

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrLocked             = errors.New("account temporarily locked")
	ErrDisabled           = errors.New("account disabled")
	ErrNoSession          = errors.New("no valid session")
	ErrNotFound           = errors.New("not found")
	ErrExists             = errors.New("already exists")
	ErrLastAdmin          = errors.New("cannot remove or disable the last active admin")
	ErrNotInGroup         = errors.New("not a member of the required group")
	ErrHostManaged        = errors.New("this account's password is managed by the server (PAM); change it there")

	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$`)
)

// Operator is a Vanguard user account: either a local account or a Linux
// account on this host that signed in through PAM.
type Operator struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	Role        string `json:"role"`
	Source      string `json:"source"`
	TOTPEnabled bool   `json:"totp_enabled"`
	Disabled    bool   `json:"disabled"`
	CreatedAt   int64  `json:"created_at"`
	LastLoginAt int64  `json:"last_login_at"`
	// IdPEmail is the account this operator must use at the external 2FA
	// provider (Okta / Google), if one is configured.
	IdPEmail string `json:"idp_email"`
}

// Session is an operator's login session.
type Session struct {
	TokenHash   string
	OperatorID  int64
	Stage       string
	MFAAttempts int
	CreatedAt   int64
	ExpiresAt   int64
}

// PAMPolicy lets Linux users of this host sign in, like Webux: the host
// must accept the password and the user must be in Group.
type PAMPolicy struct {
	System      System
	Group       string
	AdminGroup  string // optional; see config.PAMConfig
	DefaultRole string
}

// Service owns operator, 2FA and session state.
type Service struct {
	DB          *sql.DB
	Box         *secrets.Box
	IdleTimeout time.Duration
	MaxLifetime time.Duration
	Now         func() time.Time
	PAM         *PAMPolicy // nil = PAM sign-in disabled
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func totpAAD(opID int64) string { return fmt.Sprintf("operator:%d:totp", opID) }

// ── Operators ──────────────────────────────────────────────────────────────

const opCols = `id, username, role, source, totp_enabled, disabled, created_at, last_login_at, idp_email`

func scanOperator(row interface{ Scan(...any) error }) (*Operator, error) {
	var o Operator
	var totp, dis int
	if err := row.Scan(&o.ID, &o.Username, &o.Role, &o.Source, &totp, &dis, &o.CreatedAt, &o.LastLoginAt, &o.IdPEmail); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	o.TOTPEnabled, o.Disabled = totp == 1, dis == 1
	return &o, nil
}

// ValidateUsername enforces operator username rules.
func ValidateUsername(u string) error {
	if !usernameRe.MatchString(u) {
		return errors.New("username must be 2-32 characters: letters, digits, '.', '_' or '-'")
	}
	return nil
}

// CreateOperator adds an account. 2FA enrolment happens at first login.
func (s *Service) CreateOperator(username, password, role string) (*Operator, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if role != RoleAdmin && role != RoleOperator {
		return nil, errors.New("role must be admin or operator")
	}
	if err := ValidatePassword(password, username); err != nil {
		return nil, err
	}
	h, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	res, err := s.DB.Exec(`INSERT INTO operators (username, password_hash, role, created_at) VALUES (?,?,?,?)`,
		username, h, role, s.now().Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrExists
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetOperator(id)
}

func (s *Service) GetOperator(id int64) (*Operator, error) {
	return scanOperator(s.DB.QueryRow(`SELECT `+opCols+` FROM operators WHERE id = ?`, id))
}

func (s *Service) GetOperatorByName(username string) (*Operator, error) {
	return scanOperator(s.DB.QueryRow(`SELECT `+opCols+` FROM operators WHERE username = ?`, username))
}

func (s *Service) ListOperators() ([]Operator, error) {
	rows, err := s.DB.Query(`SELECT ` + opCols + ` FROM operators ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Operator{}
	for rows.Next() {
		o, err := scanOperator(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

// CountOperators is used to detect a fresh install.
func (s *Service) CountOperators() (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM operators`).Scan(&n)
	return n, err
}

func (s *Service) activeAdminsExcluding(id int64) (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM operators WHERE role='admin' AND disabled=0 AND id != ?`, id).Scan(&n)
	return n, err
}

// UpdateOperator changes role and/or disabled flag, refusing to remove the last admin.
func (s *Service) UpdateOperator(id int64, role string, disabled bool) error {
	o, err := s.GetOperator(id)
	if err != nil {
		return err
	}
	if role != RoleAdmin && role != RoleOperator {
		return errors.New("role must be admin or operator")
	}
	if o.Role == RoleAdmin && !o.Disabled && (role != RoleAdmin || disabled) {
		n, err := s.activeAdminsExcluding(id)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrLastAdmin
		}
	}
	d := 0
	if disabled {
		d = 1
	}
	if _, err := s.DB.Exec(`UPDATE operators SET role=?, disabled=? WHERE id=?`, role, d, id); err != nil {
		return err
	}
	if disabled {
		return s.DeleteOperatorSessions(id, "")
	}
	return nil
}

// SetIdPEmail links an operator to an account at the external 2FA
// provider. Empty clears it.
func (s *Service) SetIdPEmail(id int64, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email != "" {
		a, err := mail.ParseAddress(email)
		if err != nil || a.Address != email {
			return errors.New("enter a plain email address, e.g. alex@example.com")
		}
	}
	res, err := s.DB.Exec(`UPDATE operators SET idp_email=? WHERE id=?`, email, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteOperator removes an account (sessions and recovery codes cascade).
func (s *Service) DeleteOperator(id int64) error {
	o, err := s.GetOperator(id)
	if err != nil {
		return err
	}
	if o.Role == RoleAdmin && !o.Disabled {
		n, err := s.activeAdminsExcluding(id)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrLastAdmin
		}
	}
	_, err = s.DB.Exec(`DELETE FROM operators WHERE id=?`, id)
	return err
}

// Authenticate verifies a username/password with per-account lockout.
// A local account is checked against its argon2id hash. Any other name is
// handed to PAM (when enabled): the host must accept the password and the
// user must be in the configured group; the operator row is created on first
// sign-in. Local accounts win when a name exists in both places.
// It always performs a password check so timing doesn't reveal whether
// the username exists.
func (s *Service) Authenticate(username, password string) (*Operator, error) {
	var (
		id              int64
		name, hash, src string
		failed, dis     int
		lockedUntil     int64
	)
	err := s.DB.QueryRow(`SELECT id, username, password_hash, source, failed_attempts, locked_until, disabled FROM operators WHERE username = ?`,
		username).Scan(&id, &name, &hash, &src, &failed, &lockedUntil, &dis)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if !found || src == SourcePAM {
		if s.PAM == nil {
			VerifyPassword(password, dummyHash)
			return nil, ErrInvalidCredentials
		}
		// Usernames are case-insensitive in Vanguard but not on Linux:
		// only the exact name that was provisioned may use the row.
		if found && name != username {
			VerifyPassword(password, dummyHash)
			return nil, ErrInvalidCredentials
		}
		return s.authenticatePAM(username, password, found, id, failed, lockedUntil, dis == 1)
	}

	now := s.now().Unix()
	ok := VerifyPassword(password, hash)
	if lockedUntil > now {
		return nil, ErrLocked
	}
	if !ok {
		return nil, s.recordFailure(id, failed)
	}
	if dis == 1 {
		return nil, ErrDisabled
	}
	s.DB.Exec(`UPDATE operators SET failed_attempts=0, locked_until=0 WHERE id=?`, id)
	return s.GetOperator(id)
}

// recordFailure counts a bad password and locks the account after too many.
func (s *Service) recordFailure(id int64, failed int) error {
	now := s.now().Unix()
	failed++
	lock := int64(0)
	if failed >= maxFailedLogins {
		lock = now + int64(lockoutDuration.Seconds())
		failed = 0
	}
	s.DB.Exec(`UPDATE operators SET failed_attempts=?, locked_until=? WHERE id=?`, failed, lock, id)
	if lock > 0 {
		return ErrLocked
	}
	return ErrInvalidCredentials
}

func (s *Service) authenticatePAM(username, password string, found bool, id int64, failed int, lockedUntil int64, disabled bool) (*Operator, error) {
	p := s.PAM
	if found && lockedUntil > s.now().Unix() {
		return nil, ErrLocked
	}
	if err := p.System.Authenticate(username, password); err != nil {
		if found {
			return nil, s.recordFailure(id, failed)
		}
		return nil, ErrInvalidCredentials
	}
	groups, err := p.System.Groups(username)
	if err != nil {
		return nil, fmt.Errorf("%w: group lookup failed: %v", ErrNotInGroup, err)
	}
	if !contains(groups, p.Group) {
		return nil, fmt.Errorf("%w %q", ErrNotInGroup, p.Group)
	}
	role := p.DefaultRole
	if p.AdminGroup != "" {
		role = RoleOperator
		if contains(groups, p.AdminGroup) {
			role = RoleAdmin
		}
	}
	if !found {
		if err := ValidateUsername(username); err != nil {
			return nil, fmt.Errorf("%w (Linux user %q cannot be a Vanguard operator: %v)", ErrInvalidCredentials, username, err)
		}
		res, err := s.DB.Exec(`INSERT INTO operators (username, password_hash, role, source, created_at) VALUES (?,?,?,?,?)`,
			username, "", role, SourcePAM, s.now().Unix())
		if err != nil {
			return nil, err
		}
		id, _ = res.LastInsertId()
		return s.GetOperator(id)
	}
	if disabled {
		return nil, ErrDisabled
	}
	if p.AdminGroup != "" {
		s.DB.Exec(`UPDATE operators SET role=? WHERE id=?`, role, id)
	}
	s.DB.Exec(`UPDATE operators SET failed_attempts=0, locked_until=0 WHERE id=?`, id)
	return s.GetOperator(id)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// RevokeLostAccess ends the sessions of PAM operators who can no longer sign
// in: PAM was turned off, their Linux account is gone, or they left the
// group. Returns the affected usernames. Call periodically.
func (s *Service) RevokeLostAccess() []string {
	rows, err := s.DB.Query(`SELECT DISTINCT o.id, o.username FROM operators o
		JOIN sessions se ON se.operator_id = o.id WHERE o.source = ?`, SourcePAM)
	if err != nil {
		return nil
	}
	type op struct {
		id   int64
		name string
	}
	var list []op
	for rows.Next() {
		var o op
		if rows.Scan(&o.id, &o.name) == nil {
			list = append(list, o)
		}
	}
	rows.Close()
	var revoked []string
	for _, o := range list {
		if s.PAM != nil {
			if groups, err := s.PAM.System.Groups(o.name); err == nil && contains(groups, s.PAM.Group) {
				continue
			}
		}
		if s.DeleteOperatorSessions(o.id, "") == nil {
			revoked = append(revoked, o.name)
		}
	}
	return revoked
}

// ChangePassword verifies the current password then sets a new one and ends
// every other session for the account.
func (s *Service) ChangePassword(id int64, current, next, keepTokenHash string) error {
	var hash, username, src string
	if err := s.DB.QueryRow(`SELECT password_hash, username, source FROM operators WHERE id=?`, id).Scan(&hash, &username, &src); err != nil {
		return err
	}
	if src == SourcePAM {
		return ErrHostManaged
	}
	if !VerifyPassword(current, hash) {
		return ErrInvalidCredentials
	}
	return s.SetPassword(id, username, next, keepTokenHash)
}

// SetPassword sets a password without checking the old one (CLI / admin reset).
func (s *Service) SetPassword(id int64, username, pw, keepTokenHash string) error {
	if o, err := s.GetOperator(id); err != nil {
		return err
	} else if o.Source == SourcePAM {
		return ErrHostManaged
	}
	if err := ValidatePassword(pw, username); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(`UPDATE operators SET password_hash=?, failed_attempts=0, locked_until=0 WHERE id=?`, h, id); err != nil {
		return err
	}
	return s.DeleteOperatorSessions(id, keepTokenHash)
}

// ── Second factor ──────────────────────────────────────────────────────────

// BeginTOTPEnrolment creates (or replaces) an unconfirmed TOTP secret.
// Refused once 2FA is already enabled: an admin must reset it first.
func (s *Service) BeginTOTPEnrolment(id int64) ([]byte, error) {
	o, err := s.GetOperator(id)
	if err != nil {
		return nil, err
	}
	if o.TOTPEnabled {
		return nil, errors.New("2FA is already enabled")
	}
	secret, err := NewTOTPSecret()
	if err != nil {
		return nil, err
	}
	sealed, err := s.Box.Seal(secret, totpAAD(id))
	if err != nil {
		return nil, err
	}
	if _, err := s.DB.Exec(`UPDATE operators SET totp_secret_enc=?, totp_last_step=0 WHERE id=?`, sealed, id); err != nil {
		return nil, err
	}
	return secret, nil
}

func (s *Service) totpSecret(id int64) ([]byte, int64, error) {
	var sealed []byte
	var last int64
	if err := s.DB.QueryRow(`SELECT totp_secret_enc, totp_last_step FROM operators WHERE id=?`, id).Scan(&sealed, &last); err != nil {
		return nil, 0, err
	}
	if len(sealed) == 0 {
		return nil, 0, errors.New("2FA enrolment has not been started")
	}
	secret, err := s.Box.Open(sealed, totpAAD(id))
	return secret, last, err
}

// checkTOTP verifies code and atomically advances totp_last_step (replay guard).
func (s *Service) checkTOTP(id int64, code string) (bool, error) {
	secret, last, err := s.totpSecret(id)
	if err != nil {
		return false, err
	}
	step, ok := VerifyTOTP(secret, code, s.now(), last)
	if !ok {
		return false, nil
	}
	res, err := s.DB.Exec(`UPDATE operators SET totp_last_step=? WHERE id=? AND totp_last_step < ?`, step, id, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ConfirmTOTPEnrolment checks the first code from the authenticator, enables
// 2FA and returns a fresh set of recovery codes (shown to the user once).
func (s *Service) ConfirmTOTPEnrolment(id int64, code string) ([]string, error) {
	ok, err := s.checkTOTP(id, code)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("code did not match; check your device clock and try again")
	}
	if _, err := s.DB.Exec(`UPDATE operators SET totp_enabled=1 WHERE id=?`, id); err != nil {
		return nil, err
	}
	return s.RegenerateRecoveryCodes(id)
}

// VerifySecondFactor accepts a TOTP code or an unused recovery code.
// Returns the method used ("totp" or "recovery").
func (s *Service) VerifySecondFactor(id int64, code string) (string, bool, error) {
	if LooksLikeRecoveryCode(code) {
		res, err := s.DB.Exec(`UPDATE recovery_codes SET used_at=? WHERE id = (
			SELECT id FROM recovery_codes WHERE operator_id=? AND code_hash=? AND used_at=0 LIMIT 1)`,
			s.now().Unix(), id, HashRecoveryCode(code))
		if err != nil {
			return "recovery", false, err
		}
		n, _ := res.RowsAffected()
		return "recovery", n == 1, nil
	}
	ok, err := s.checkTOTP(id, code)
	return "totp", ok, err
}

// RegenerateRecoveryCodes replaces all recovery codes for an operator.
func (s *Service) RegenerateRecoveryCodes(id int64) ([]string, error) {
	codes, err := NewRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE operator_id=?`, id); err != nil {
		return nil, err
	}
	for _, c := range codes {
		if _, err := tx.Exec(`INSERT INTO recovery_codes (operator_id, code_hash) VALUES (?,?)`, id, HashRecoveryCode(c)); err != nil {
			return nil, err
		}
	}
	return codes, tx.Commit()
}

// RecoveryCodesRemaining counts unused recovery codes.
func (s *Service) RecoveryCodesRemaining(id int64) (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM recovery_codes WHERE operator_id=? AND used_at=0`, id).Scan(&n)
	return n, err
}

// ResetTOTP removes an operator's 2FA so they must enrol again at next login,
// and signs them out everywhere.
func (s *Service) ResetTOTP(id int64) error {
	if _, err := s.DB.Exec(`UPDATE operators SET totp_secret_enc=NULL, totp_enabled=0, totp_last_step=0 WHERE id=?`, id); err != nil {
		return err
	}
	if _, err := s.DB.Exec(`DELETE FROM recovery_codes WHERE operator_id=?`, id); err != nil {
		return err
	}
	return s.DeleteOperatorSessions(id, "")
}

// ── Sessions ───────────────────────────────────────────────────────────────

// NewSession issues a fresh random token. Pending (password-only) sessions
// expire after five minutes; full sessions after IdleTimeout, capped at MaxLifetime.
func (s *Service) NewSession(opID int64, stage, ip, ua string) (string, *Session, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now().Unix()
	exp := now + int64(pendingTTL.Seconds())
	if stage == StageFull {
		exp = now + int64(s.IdleTimeout.Seconds())
		if s.MaxLifetime < s.IdleTimeout {
			exp = now + int64(s.MaxLifetime.Seconds())
		}
	}
	if len(ua) > 256 {
		ua = ua[:256]
	}
	sess := &Session{TokenHash: hashToken(tok), OperatorID: opID, Stage: stage, CreatedAt: now, ExpiresAt: exp}
	_, err := s.DB.Exec(`INSERT INTO sessions (token_hash, operator_id, stage, created_at, last_seen_at, expires_at, ip, user_agent)
		VALUES (?,?,?,?,?,?,?,?)`, sess.TokenHash, opID, stage, now, now, exp, ip, ua)
	if err != nil {
		return "", nil, err
	}
	if stage == StageFull {
		s.DB.Exec(`UPDATE operators SET last_login_at=? WHERE id=?`, now, opID)
	}
	return tok, sess, nil
}

// Lookup resolves a token to its session and operator, sliding the idle
// expiry forward for full sessions.
func (s *Service) Lookup(tok string) (*Session, *Operator, error) {
	if tok == "" {
		return nil, nil, ErrNoSession
	}
	h := hashToken(tok)
	var sess Session
	err := s.DB.QueryRow(`SELECT token_hash, operator_id, stage, mfa_attempts, created_at, expires_at FROM sessions WHERE token_hash=?`, h).
		Scan(&sess.TokenHash, &sess.OperatorID, &sess.Stage, &sess.MFAAttempts, &sess.CreatedAt, &sess.ExpiresAt)
	if err != nil {
		return nil, nil, ErrNoSession
	}
	now := s.now().Unix()
	if now >= sess.ExpiresAt {
		s.DeleteSession(h)
		return nil, nil, ErrNoSession
	}
	op, err := s.GetOperator(sess.OperatorID)
	if err != nil || op.Disabled || (op.Source == SourcePAM && s.PAM == nil) {
		s.DeleteSession(h)
		return nil, nil, ErrNoSession
	}
	if sess.Stage == StageFull {
		exp := now + int64(s.IdleTimeout.Seconds())
		if hard := sess.CreatedAt + int64(s.MaxLifetime.Seconds()); exp > hard {
			exp = hard
		}
		sess.ExpiresAt = exp
		s.DB.Exec(`UPDATE sessions SET last_seen_at=?, expires_at=? WHERE token_hash=?`, now, exp, h)
	}
	return &sess, op, nil
}

// RecordMFAFailure increments the pending session's failure count and kills
// the session once the limit is reached. Returns true if the session survives.
func (s *Service) RecordMFAFailure(sess *Session) bool {
	sess.MFAAttempts++
	if sess.MFAAttempts >= maxMFAAttempts {
		s.DeleteSession(sess.TokenHash)
		return false
	}
	s.DB.Exec(`UPDATE sessions SET mfa_attempts=? WHERE token_hash=?`, sess.MFAAttempts, sess.TokenHash)
	return true
}

func (s *Service) DeleteSession(tokenHash string) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE token_hash=?`, tokenHash)
	return err
}

// DeleteOperatorSessions ends all sessions for an operator except keepHash.
func (s *Service) DeleteOperatorSessions(opID int64, keepHash string) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE operator_id=? AND token_hash != ?`, opID, keepHash)
	return err
}

// PruneSessions deletes expired sessions; call periodically.
func (s *Service) PruneSessions() {
	s.DB.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, s.now().Unix())
}
