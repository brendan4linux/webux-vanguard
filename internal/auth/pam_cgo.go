// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build pam && cgo

package auth

/*
#cgo LDFLAGS: -lpam
#include <security/pam_appl.h>
#include <stdlib.h>
#include <string.h>

// Answers every prompt with the password held in appdata_ptr (same as Webux).
static int vg_pam_conv(int num_msg, const struct pam_message **msg,
                       struct pam_response **resp, void *appdata_ptr) {
    if (num_msg <= 0 || num_msg > PAM_MAX_NUM_MSG) return PAM_CONV_ERR;
    struct pam_response *r = calloc(num_msg, sizeof(struct pam_response));
    if (!r) return PAM_BUF_ERR;
    for (int i = 0; i < num_msg; i++) {
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF ||
            msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            r[i].resp = strdup((const char*)appdata_ptr);
            if (!r[i].resp) {
                for (int j = 0; j < i; j++) free(r[j].resp);
                free(r);
                return PAM_BUF_ERR;
            }
        }
    }
    *resp = r;
    return PAM_SUCCESS;
}

static int vg_pam_auth(const char *service, const char *user, const char *password) {
    struct pam_conv conv = { vg_pam_conv, (void*)password };
    pam_handle_t *pamh = NULL;
    int ret = pam_start(service, user, &conv, &pamh);
    if (ret != PAM_SUCCESS) return ret;
    ret = pam_authenticate(pamh, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
    if (ret == PAM_SUCCESS) ret = pam_acct_mgmt(pamh, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
    pam_end(pamh, ret);
    return ret;
}
*/
import "C"

import (
	"errors"
	"log/slog"
	"os"
	"unsafe"
)

// systemAuthenticate runs the PAM auth and account stacks for service.
// If /etc/pam.d/<service> is missing, it uses "login" (as Webux does) so a
// hand-copied binary still works; packages install /etc/pam.d/vanguard.
func systemAuthenticate(service, username, password string) error {
	if service == "" {
		service = "vanguard"
	}
	if _, err := os.Stat("/etc/pam.d/" + service); err != nil {
		slog.Warn("PAM service file missing; using \"login\"", "service", service)
		service = "login"
	}
	svc, usr, pw := C.CString(service), C.CString(username), C.CString(password)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(usr))
	defer func() {
		C.memset(unsafe.Pointer(pw), 0, C.size_t(len(password)))
		C.free(unsafe.Pointer(pw))
	}()
	if ret := C.vg_pam_auth(svc, usr, pw); ret != C.PAM_SUCCESS {
		return errors.New("authentication failed")
	}
	return nil
}

// Backend describes how host passwords are checked, for logs.
func Backend() string { return "PAM" }
