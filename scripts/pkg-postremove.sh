#!/bin/sh
# Post-remove hook. The data directory and the vanguard user are kept on
# purpose: the database holds your operators, 2FA seeds and sealed node tokens.

command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null || true

echo "Vanguard removed. Data preserved at /var/lib/vanguard"
echo "To erase everything: sudo rm -rf /var/lib/vanguard /etc/vanguard && sudo userdel vanguard"
