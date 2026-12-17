#!/bin/sh
# Post-install / post-upgrade hook for vanguard packages (deb, rpm, pacman).
# Also shipped in the .tar.gz as /usr/local/share/vanguard/install.sh: after
#   sudo tar xzf vanguard-<version>-linux-<arch>.tar.gz -C /
# run  sudo sh /usr/local/share/vanguard/install.sh  to finish setup.
# Safe to run repeatedly.

DATA_DIR=/var/lib/vanguard
CONFIG_DIR=/etc/vanguard
CONFIG=$CONFIG_DIR/config.yaml

# ── Service account (no login, no home of its own) ────────────────────────
if ! id vanguard >/dev/null 2>&1; then
    NOLOGIN=/bin/false
    for s in /usr/sbin/nologin /sbin/nologin /usr/bin/nologin; do
        [ -x "$s" ] && { NOLOGIN=$s; break; }
    done
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --user-group --home-dir "$DATA_DIR" --no-create-home \
            --shell "$NOLOGIN" --comment "Webux Vanguard" vanguard
    elif command -v adduser >/dev/null 2>&1; then
        # BusyBox / Alpine
        addgroup -S vanguard 2>/dev/null || true
        adduser -S -D -H -h "$DATA_DIR" -s "$NOLOGIN" -G vanguard vanguard
    fi
fi

# ── Data dir: tokens, TOTP seeds and secret.key live here, owner-only ─────
mkdir -p "$DATA_DIR"
chown -R vanguard:vanguard "$DATA_DIR"
chmod 700 "$DATA_DIR"

# ── Config: readable by the service, not by everyone ──────────────────────
mkdir -p "$CONFIG_DIR"
chown root:vanguard "$CONFIG_DIR"
chmod 750 "$CONFIG_DIR"
[ -f "$CONFIG" ] && { chown root:vanguard "$CONFIG"; chmod 640 "$CONFIG"; }

# ── PAM sign-in: /etc/pam.d/vanguard + the access group ──────────────────
# Operators sign in with their Linux account on this host, like Webux, if
# they are in the group named by "pam.group" in config.yaml (default webux).
PAM_GROUP=webux
if [ -f "$CONFIG" ]; then
    G=$(sed -n '/^pam:/,/^[^[:space:]#]/{s/^[[:space:]]\{1,\}group:[[:space:]]*//p}' "$CONFIG" 2>/dev/null \
        | head -1 | sed 's/#.*//' | tr -d "\"' ")
    [ -n "$G" ] && PAM_GROUP="$G"
fi
if ! getent group "$PAM_GROUP" >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
        groupadd --system "$PAM_GROUP" 2>/dev/null || true
    elif command -v addgroup >/dev/null 2>&1; then
        addgroup -S "$PAM_GROUP" 2>/dev/null || true
    fi
fi
# Without systemd there is no CAP_DAC_READ_SEARCH: where /etc/shadow is
# group-readable by "shadow" (Debian, Alpine), let the service read it.
if [ ! -d /run/systemd/system ] && getent group shadow >/dev/null 2>&1; then
    usermod -a -G shadow vanguard 2>/dev/null || addgroup vanguard shadow 2>/dev/null || true
fi

# ── Read listen port from config (default 9443) ───────────────────────────
PORT=9443
if [ -f "$CONFIG" ]; then
    ADDR=$(grep -E '^[[:space:]]*listen_addr:' "$CONFIG" 2>/dev/null | head -1 \
        | sed 's/.*listen_addr:[[:space:]]*//; s/#.*//' | tr -d "\"' ")
    [ -n "$ADDR" ] && PORT="${ADDR##*:}"
fi

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -z "$IP" ] && IP="localhost"

# ── Enable and (re)start ──────────────────────────────────────────────────
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable vanguard 2>/dev/null || true
    systemctl restart vanguard 2>/dev/null || true
    echo "Vanguard service started."
elif [ -f /etc/init.d/vanguard ]; then
    chmod +x /etc/init.d/vanguard
    if command -v update-rc.d >/dev/null 2>&1; then
        update-rc.d vanguard defaults >/dev/null 2>&1 || true
    elif command -v chkconfig >/dev/null 2>&1; then
        chkconfig --add vanguard 2>/dev/null || true
    fi
    /etc/init.d/vanguard restart >/dev/null 2>&1 || true
    echo "Vanguard service started."
fi

echo ""
echo "  Vanguard installed: https://${IP}:${PORT}"
echo "  Config: $CONFIG    Data: $DATA_DIR"
echo "  Sign in with a Linux account on this host that is in the '$PAM_GROUP' group:"
echo "      sudo usermod -aG $PAM_GROUP <user>     (then set up 2FA at first sign-in)"
echo "  Or a local break-glass account:  sudo -u vanguard vanguard admin create -username <name>"
echo "  Note: self-signed cert; accept the browser warning on first visit"
echo ""
