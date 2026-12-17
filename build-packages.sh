#!/bin/sh
# One-shot release build: frontend + binaries for every arch + all packages.
#
#   ./build-packages.sh              # version from git tag
#   ./build-packages.sh 0.2.0        # explicit version
#   ./build-packages.sh 0.2.0 amd64  # one arch
#
# Output: ./build/packages/  (.deb .rpm .pkg.tar.zst .tar.gz + checksums)
# Needs: Go 1.25+, Node 20+, fpm (gem install fpm), rpm, zstd, bsdtar
# For PAM builds (preferred): libpam0g-dev, plus gcc-aarch64-linux-gnu /
# gcc-arm-linux-gnueabihf and libpam0g-dev:arm64 / :armhf for the ARM arches.
set -e
cd "$(dirname "$0")"

VERSION="${1:-$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || echo '')}"
[ -n "$VERSION" ] || { echo "No git tag found. Run: git tag v0.2.0  OR  $0 0.2.0" >&2; exit 1; }
ARCHES="${2:-amd64 arm64 armv7}"

make web VERSION="$VERSION"
for a in $ARCHES; do
    make --no-print-directory "release-$a" VERSION="$VERSION"
    # PAM build (preferred by the packages). Needs a C cross-compiler and
    # libpam for that arch (see Makefile); falls back to the static binary.
    rm -f "build/release/vanguard-pam-linux-$a"
    make --no-print-directory "release-pam-$a" VERSION="$VERSION" \
        || echo "! $a: PAM build failed (missing compiler/libpam?); packaging the static build" >&2
done
sh ./scripts/build-packages.sh "$VERSION" "$ARCHES"
