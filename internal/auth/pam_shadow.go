// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !pam || !cgo

package auth

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// systemAuthenticate is used when Vanguard is built without `-tags pam`
// (the static, cross-compiled build). Like Webux's default build it checks
// /etc/shadow directly, so it covers local accounts only; build with
// `make build-pam` for the full PAM stack (SSSD/LDAP, pam_faillock, ...).
// Reading /etc/shadow needs root or CAP_DAC_READ_SEARCH (the systemd unit
// grants the latter).
func systemAuthenticate(_ string, username, password string) error {
	fail := errors.New("authentication failed")
	hash, ok := shadowEntry(username, time.Now())
	if !ok {
		return fail
	}
	if strings.HasPrefix(hash, "$2") {
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
			return fail
		}
		return nil
	}
	got, err := cryptPassword(password, hash)
	if err != nil || subtle.ConstantTimeCompare([]byte(got), []byte(hash)) != 1 {
		return fail
	}
	return nil
}

func cryptPassword(password, setting string) (string, error) { return pureGoCrypt(password, setting) }

// shadowEntry returns the user's hash if the account is usable: it has a
// password, is not locked, and neither the account nor the password has
// expired (mirroring pam_unix's account checks).
func shadowEntry(username string, now time.Time) (string, bool) {
	f, err := os.Open(shadowPath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 2 || fields[0] != username {
			continue
		}
		hash := fields[1]
		if hash == "" || hash == "*" || strings.HasPrefix(hash, "!") || !strings.HasPrefix(hash, "$") {
			return "", false
		}
		day := now.Unix() / 86400
		num := func(i int) (int64, bool) {
			if len(fields) <= i || fields[i] == "" {
				return 0, false
			}
			n, err := strconv.ParseInt(fields[i], 10, 64)
			return n, err == nil
		}
		// Account expiry date (days since epoch).
		if exp, ok := num(7); ok && day >= exp {
			return "", false
		}
		// Password must be changed (forced or aged out): pam_unix refuses
		// these with "new password required", so refuse them too.
		if last, ok := num(2); ok {
			if last == 0 {
				return "", false
			}
			if max, ok := num(4); ok && max >= 0 && max < 99999 && day > last+max {
				return "", false
			}
		}
		return hash, true
	}
	return "", false
}

var shadowPath = "/etc/shadow"

// Backend describes how host passwords are checked, for logs.
func Backend() string { return "shadow (build with -tags pam for full PAM)" }
