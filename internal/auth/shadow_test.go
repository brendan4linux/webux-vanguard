// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !pam || !cgo

package auth

import (
	"os"
	"strconv"
	"testing"
	"time"
)

func TestShadowVerify(t *testing.T) {
	// SHA-512 crypt of "secret-pw" with salt "saltsalt" (from `openssl passwd -6`).
	const h = "$6$saltsalt$IG4VjV/YSq/MNgIB45HCraj2ZVoOSH7w7Kmdnqbp3QUKqCLjZHLltSXHE4yBSLdnLa0QoF75KtXO.LtmabF3o1"
	day := time.Now().Unix() / 86400
	f := t.TempDir() + "/shadow"
	content := "alice:" + h + ":" + itoa(day-1) + ":0:99999:7:::\n" +
		"locked:!" + h + ":" + itoa(day-1) + ":0:99999:7:::\n" +
		"expired:" + h + ":" + itoa(day-1) + ":0:99999:7::" + itoa(day-1) + ":\n" +
		"mustchange:" + h + ":0:0:99999:7:::\n" +
		"aged:" + h + ":" + itoa(day-100) + ":0:30:7:::\n"
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	old := shadowPath
	shadowPath = f
	defer func() { shadowPath = old }()

	if err := systemAuthenticate("", "alice", "secret-pw"); err != nil {
		t.Fatalf("alice: %v", err)
	}
	for _, u := range []string{"locked", "expired", "mustchange", "aged", "ghost"} {
		if systemAuthenticate("", u, "secret-pw") == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if systemAuthenticate("", "alice", "wrong") == nil {
		t.Error("wrong password accepted")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
