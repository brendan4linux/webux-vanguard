#!/bin/sh
# Vanguard package builder: .deb, .rpm, .pkg.tar.zst, .tar.gz for all arches.
# Same targets, naming and layout as Webux's scripts/build-packages.sh.
# Requires: fpm (gem install fpm); rpmbuild for .rpm; zstd + bsdtar for .pkg.tar.zst
#
# Usage:
#   ./scripts/build-packages.sh                     # version from git tag, all arches
#   ./scripts/build-packages.sh 0.2.0               # explicit version, all arches
#   ./scripts/build-packages.sh 0.2.0 amd64         # single arch
#   ./scripts/build-packages.sh 0.2.0 "amd64 386"   # any list
#
# Binaries come from ./build/release/vanguard-pam-linux-<arch> (make
# release-pam, preferred) or ./build/release/vanguard-linux-<arch> (make release).
# Or run ../build-packages.sh to build binaries and packages in one go.
#
set -e
cd "$(dirname "$0")/.."

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'
info()    { printf "${BLUE}→${NC} %s\n" "$*"; }
success() { printf "${GREEN}✓${NC} %s\n" "$*"; }
warn()    { printf "${YELLOW}!${NC} %s\n" "$*"; }
die()     { printf "${RED}✗ ERROR:${NC} %s\n" "$*" >&2; exit 1; }
sep()     { printf "\n${BOLD}── %s ──${NC}\n" "$*"; }

# ── Version ───────────────────────────────────────────────────────────────
if [ -n "$1" ]; then
    VERSION="$1"
else
    VERSION="$(git describe --tags --exact-match 2>/dev/null \
               || git describe --tags 2>/dev/null \
               || echo '')"
    [ -z "$VERSION" ] && die "No git tag found. Run: git tag v0.2.0  OR  $0 0.2.0"
fi
VERSION="$(echo "$VERSION" | sed 's/^v//')"
DEB_VERSION="$(echo "$VERSION" | sed 's/-/~/g')"
RPM_VERSION="$(echo "$VERSION" | sed 's/-[0-9]*-g[0-9a-f]*$//' | sed 's/-/./g')"
PAC_VERSION="$(echo "$VERSION" | sed 's/-/_/g')"   # pacman forbids '-' in pkgver

sep "Vanguard Package Builder v${VERSION}"
info "Deb: $DEB_VERSION  RPM: $RPM_VERSION  pacman: $PAC_VERSION"

# ── Architecture(s) ───────────────────────────────────────────────────────
ARCHES="amd64 arm64 armv7"          # same set Webux packages
[ -n "$2" ] && ARCHES="$2"

RELEASE="./build/release"
OUT="./build/packages"
SCRIPTS="./scripts"
CONFIG="./config.example.yaml"
mkdir -p "$OUT"
chmod +x "$SCRIPTS"/pkg-*.sh "$SCRIPTS/vanguard.initd" 2>/dev/null || true

NAME=vanguard
URL="https://github.com/brendan4linux/webux-vanguard"
LICENSE="AGPL-3.0"
MAINTAINER="Brendan <brendan4linux@github.com>"
DESC_LONG="Webux Vanguard — 2FA-protected command and control for fleets of Webux servers"
DESC="Webux Vanguard fleet management"

# ── Prereqs ───────────────────────────────────────────────────────────────
sep "Checking prerequisites"
command -v fpm >/dev/null 2>&1 || die "fpm not found — gem install fpm"
success "fpm $(fpm --version 2>/dev/null)"
HAS_RPM=false;    command -v rpmbuild >/dev/null 2>&1 && HAS_RPM=true
HAS_PACMAN=false; command -v zstd >/dev/null 2>&1 && command -v bsdtar >/dev/null 2>&1 && HAS_PACMAN=true
[ "$HAS_RPM" = "true" ]    && success "rpmbuild found"        || warn "rpmbuild missing — skipping .rpm (apt install rpm / dnf install rpm-build)"
[ "$HAS_PACMAN" = "true" ] && success "zstd + bsdtar found"   || warn "zstd/bsdtar missing — skipping .pkg.tar.zst (apt install zstd libarchive-tools)"

# Files every native package installs. /etc/vanguard/config.yaml is a
# config file: upgrades never overwrite an edited copy (pacman wants the
# path without its leading slash in "backup").
COMMON_FILES() {
    echo "$1=/usr/local/bin/vanguard"
    echo "$SCRIPTS/vanguard.service=/usr/lib/systemd/system/vanguard.service"
    echo "$SCRIPTS/vanguard.initd=/etc/init.d/vanguard"
    echo "$CONFIG=/etc/vanguard/config.yaml"
    echo "$SCRIPTS/vanguard.pam=/etc/pam.d/vanguard"
}
# --after-upgrade makes fpm's remove scripts upgrade-aware, so an upgrade
# restarts the service instead of stopping and disabling it.
HOOKS="--after-install $SCRIPTS/pkg-postinstall.sh
--after-upgrade $SCRIPTS/pkg-postinstall.sh
--before-remove $SCRIPTS/pkg-preremove.sh
--after-remove $SCRIPTS/pkg-postremove.sh"
CONF="/etc/vanguard/config.yaml"
PAMCONF="/etc/pam.d/vanguard"

# ── Package one arch ──────────────────────────────────────────────────────
package_arch() {
    ARCH="$1"
    # Prefer the PAM build (CGO + libpam, like Webux's webux-pam-*); the
    # static build checks /etc/shadow directly (local accounts only).
    BINARY="$RELEASE/vanguard-pam-linux-$ARCH"
    DEB_DEPS=""; RPM_DEPS=""; PAC_DEPS=""
    if [ -f "$BINARY" ]; then
        DEB_DEPS="--depends libpam0g"; RPM_DEPS="--depends pam"; PAC_DEPS="--depends pam"
    else
        BINARY="$RELEASE/vanguard-linux-$ARCH"
        [ -f "$BINARY" ] || { warn "Skipping $ARCH — no $BINARY (run: make release)"; return 0; }
        warn "$ARCH: no PAM build, packaging the static binary (shadow-only sign-in; run: make release-pam-$ARCH)"
    fi

    case "$ARCH" in
        amd64) DEB_ARCH=amd64;  RPM_ARCH=x86_64;  PACMAN_ARCH=x86_64 ;;
        arm64) DEB_ARCH=arm64;  RPM_ARCH=aarch64; PACMAN_ARCH=aarch64 ;;
        armv7) DEB_ARCH=armhf;  RPM_ARCH=armv7hl; PACMAN_ARCH=armv7h ;;
        386)   DEB_ARCH=i386;   RPM_ARCH=i686;    PACMAN_ARCH=i686 ;;
        *)     DEB_ARCH=$ARCH;  RPM_ARCH=$ARCH;   PACMAN_ARCH=$ARCH ;;
    esac

    sep "[$ARCH] Building packages ($(du -sh "$BINARY" | cut -f1) binary)"
    # shellcheck disable=SC2046
    set -- $(COMMON_FILES "$BINARY")

    # .tar.gz — extract at / then run install.sh to create the user and service
    TARBALL="$OUT/${NAME}-${VERSION}-linux-${ARCH}.tar.gz"
    info "tar.gz → $TARBALL"
    fpm -s dir -t tar --name "$NAME" --version "$VERSION" --prefix / \
        --package "$TARBALL" --force --log error \
        "$@" "$SCRIPTS/pkg-postinstall.sh=/usr/local/share/vanguard/install.sh"
    built "$TARBALL"

    # .deb (Debian, Ubuntu, Raspberry Pi OS, Mint …)
    DEB="$OUT/${NAME}_${DEB_VERSION}_${DEB_ARCH}.deb"
    info ".deb → $DEB"
    # shellcheck disable=SC2086
    fpm -s dir -t deb \
        --name "$NAME" --version "$DEB_VERSION" \
        --architecture "$DEB_ARCH" \
        --description "$DESC_LONG" --url "$URL" --license "$LICENSE" \
        --maintainer "$MAINTAINER" --category admin \
        --deb-no-default-config-files $DEB_DEPS \
        $HOOKS --config-files "$CONF" --config-files "$PAMCONF" \
        --package "$DEB" --force --log error "$@" \
        || { warn ".deb failed for $ARCH"; return 0; }
    built "$DEB"

    # .rpm (RHEL, Rocky, Alma, Fedora, openSUSE …)
    if [ "$HAS_RPM" = "true" ]; then
        RPM="$OUT/${NAME}-${RPM_VERSION}-1.${RPM_ARCH}.rpm"
        info ".rpm → $RPM"
        # shellcheck disable=SC2086
        fpm -s dir -t rpm \
            --name "$NAME" --version "$RPM_VERSION" --iteration 1 \
            --architecture "$RPM_ARCH" \
            --description "$DESC" --url "$URL" --license "$LICENSE" \
            --maintainer "$MAINTAINER" --category "Applications/System" \
            --rpm-os linux $RPM_DEPS \
            $HOOKS --config-files "$CONF" --config-files "$PAMCONF" \
            --package "$RPM" --force --log error "$@" \
            || { warn ".rpm failed for $ARCH"; return 0; }
        built "$RPM"
    fi

    # .pkg.tar.zst (Arch, Manjaro, CachyOS, EndeavourOS …)
    if [ "$HAS_PACMAN" = "true" ]; then
        PACPKG="$OUT/${NAME}-${PAC_VERSION}-1-${PACMAN_ARCH}.pkg.tar.zst"
        info ".pkg.tar.zst → $PACPKG"
        # shellcheck disable=SC2086
        fpm -s dir -t pacman \
            --name "$NAME" --version "$PAC_VERSION" --iteration 1 \
            --architecture "$PACMAN_ARCH" \
            --description "$DESC" --url "$URL" --license "$LICENSE" \
            --maintainer "$MAINTAINER" $PAC_DEPS \
            $HOOKS --config-files "${CONF#/}" --config-files "${PAMCONF#/}" \
            --package "$PACPKG" --force --log error "$@" \
            || { warn ".pkg.tar.zst failed for $ARCH"; return 0; }
        built "$PACPKG"
    fi
}

BUILT=""
built() { BUILT="$BUILT $(basename "$1")"; success "$(du -sh "$1" | cut -f1)  $1"; }

for ARCH in $ARCHES; do
    package_arch "$ARCH"
done
[ -n "$BUILT" ] || die "Nothing was built — run: make release"

# ── Checksums ─────────────────────────────────────────────────────────────
SUMFILE="$OUT/checksums-${VERSION}.sha256"
(cd "$OUT" && sha256sum $BUILT) > "$SUMFILE"
success "Checksums → $SUMFILE"

sep "Done — $OUT/"
(cd "$OUT" && ls -lh $BUILT) \
    | awk '{printf "  %6s  %s\n", $5, $9}'
printf "\n${BOLD}Install:${NC}\n"
printf "  Debian/Ubuntu:  sudo apt install $OUT/${NAME}_${DEB_VERSION}_amd64.deb\n"
printf "  RHEL/Fedora:    sudo dnf install $OUT/${NAME}-${RPM_VERSION}-1.x86_64.rpm\n"
printf "  Arch (pacman):  sudo pacman -U $OUT/${NAME}-${PAC_VERSION}-1-x86_64.pkg.tar.zst\n"
printf "  Universal:      sudo tar xzf $OUT/${NAME}-${VERSION}-linux-amd64.tar.gz -C / && sudo sh /usr/local/share/vanguard/install.sh\n"
printf "  Then:           sudo usermod -aG webux <user>   # sign in with that Linux account + 2FA\n\n"
