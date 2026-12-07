#!/bin/sh
# One-shot release build: frontend + binaries for every arch + all packages.
#
#   ./build-packages.sh              # version from git tag
#   ./build-packages.sh 0.2.0        # explicit version
#   ./build-packages.sh 0.2.0 amd64  # one arch
#
# Output: ./build/packages/  (.deb .rpm .pkg.tar.zst .tar.gz + checksums)
# Needs: Go 1.25+, Node 20+, fpm (gem install fpm), rpm, zstd, bsdtar
set -e
cd "$(dirname "$0")"

VERSION="${1:-$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || echo '')}"
[ -n "$VERSION" ] || { echo "No git tag found. Run: git tag v0.2.0  OR  $0 0.2.0" >&2; exit 1; }
ARCHES="${2:-amd64 arm64 armv7}"

make web VERSION="$VERSION"
for a in $ARCHES; do make --no-print-directory "release-$a" VERSION="$VERSION"; done
sh ./scripts/build-packages.sh "$VERSION" "$ARCHES"
