// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// RFC 6238 TOTP with the parameters every authenticator app supports:
// HMAC-SHA1, 6 digits, 30-second step.
const (
	totpDigits = 6
	totpPeriod = 30
	totpSkew   = 1 // accept one step either side for clock drift
	totpIssuer = "Webux Vanguard"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns 20 random bytes (160 bits, the RFC 4226 recommendation).
func NewTOTPSecret() ([]byte, error) {
	s := make([]byte, 20)
	_, err := rand.Read(s)
	return s, err
}

// TOTPSecretBase32 renders a secret the way authenticator apps expect.
func TOTPSecretBase32(secret []byte) string { return b32.EncodeToString(secret) }

// TOTPURI builds the otpauth:// URI encoded into the enrolment QR code.
func TOTPURI(secret []byte, account string) string {
	label := url.PathEscape(totpIssuer + ":" + account)
	q := url.Values{}
	q.Set("secret", TOTPSecretBase32(secret))
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// totpAt computes the code for a given time step.
func totpAt(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, bin%1_000_000)
}

// VerifyTOTP checks code against secret at time now. lastStep is the most
// recent step already accepted for this account: any step <= lastStep is
// rejected so a code can't be replayed. On success it returns the matched step,
// which the caller must persist as the new lastStep.
func VerifyTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	var matched int64
	ok := 0
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		step := cur + d
		if subtle.ConstantTimeCompare([]byte(totpAt(secret, step)), []byte(code)) == 1 && step > lastStep {
			matched, ok = step, 1
		}
	}
	return matched, ok == 1
}

// GenerateTOTP returns the current code for secret (used by tests and tooling).
func GenerateTOTP(secret []byte, now time.Time) string {
	return totpAt(secret, now.Unix()/totpPeriod)
}
