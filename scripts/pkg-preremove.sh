#!/bin/sh
# Pre-remove hook: stop and disable the service. Runs on removal only, not on
# upgrade (packages are built with --after-upgrade, which makes fpm's
# remove scripts upgrade-aware).

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl disable --now vanguard 2>/dev/null || true
elif [ -f /etc/init.d/vanguard ]; then
    /etc/init.d/vanguard stop 2>/dev/null || true
    if command -v update-rc.d >/dev/null 2>&1; then
        update-rc.d -f vanguard remove 2>/dev/null || true
    elif command -v chkconfig >/dev/null 2>&1; then
        chkconfig --del vanguard 2>/dev/null || true
    fi
fi
