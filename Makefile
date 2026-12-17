BINARY  := vanguard
CMD_DIR := ./cmd/vanguard
WEB_DIR := ./web
OUT_DIR := ./build
SCRIPTS_DIR := ./scripts

PKG_DIR := ./build/packages

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0-dev")
# Strip leading 'v': deb/rpm versions must start with a digit (v1.0.0 → 1.0.0)
PKG_VERSION := $(VERSION:v%=%)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: all web build test check dev clean install uninstall help \
        build-pam release-pam release-pam-amd64 release-pam-arm64 release-pam-armv7 release-pam-386 \
        release release-amd64 release-arm64 release-armv7 release-386 \
        package package-amd64 package-arm64 package-armv7 checksums

## all: build frontend then backend (default)
all: build

## web: build the Svelte 5 frontend and stage it for embedding
web:
	cd $(WEB_DIR) && npm ci && npm run build
	find $(CMD_DIR)/dist -mindepth 1 ! -name .gitkeep -exec rm -rf {} +
	cp -r $(WEB_DIR)/dist/. $(CMD_DIR)/dist/

## build: single static binary in ./build
build: web
	@mkdir -p $(OUT_DIR)
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -trimpath -o $(OUT_DIR)/$(BINARY) $(CMD_DIR)
	@echo "✓ $(OUT_DIR)/$(BINARY)"

## test: Go tests + Svelte type check
test:
	go test ./...
	cd $(WEB_DIR) && npm run check

## dev: run the backend against ./data (pair with `cd web && npm run dev`)
dev:
	@mkdir -p data
	VANGUARD_DATA_DIR=./data go run $(CMD_DIR) -config ./config.yaml

# ── Release (same arches as Webux) ────────────────────────────────────────────
# Per-arch targets reuse the embedded UI from 'make web', so CI can build them
# in parallel after one 'make web'. The binary is pure Go (CGO off, SQLite via
# wasm), so every arch cross-compiles from any host.

_build_cross:
	@mkdir -p $(OUT_DIR)/release
	@echo "  → $(GOOS)/$(GOARCH)$(if $(GOARM), v$(GOARM)) → $(OUT_BINARY)"
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) GOARM=$(GOARM) \
		go build -ldflags "$(LDFLAGS)" -trimpath -o $(OUT_BINARY) $(CMD_DIR)

release-amd64:
	@$(MAKE) --no-print-directory _build_cross GOOS=linux GOARCH=amd64 GOARM= OUT_BINARY=$(OUT_DIR)/release/$(BINARY)-linux-amd64

release-arm64:
	@$(MAKE) --no-print-directory _build_cross GOOS=linux GOARCH=arm64 GOARM= OUT_BINARY=$(OUT_DIR)/release/$(BINARY)-linux-arm64

release-armv7:
	@$(MAKE) --no-print-directory _build_cross GOOS=linux GOARCH=arm GOARM=7 OUT_BINARY=$(OUT_DIR)/release/$(BINARY)-linux-armv7

release-386:
	@$(MAKE) --no-print-directory _build_cross GOOS=linux GOARCH=386 GOARM= OUT_BINARY=$(OUT_DIR)/release/$(BINARY)-linux-386

# ── PAM builds (CGO + libpam), preferred by the packages, like Webux ───────
# Native:  apt install libpam0g-dev  |  dnf install pam-devel  |  pacman -S pam
# Cross:   a C cross-compiler and that arch's libpam headers/libs, e.g. on
#          Debian/Ubuntu: dpkg --add-architecture arm64 && apt install
#          gcc-aarch64-linux-gnu libpam0g-dev:arm64   (CC is picked below)
PAM_CC_amd64 := x86_64-linux-gnu-gcc
PAM_CC_arm64 := aarch64-linux-gnu-gcc
PAM_CC_armv7 := arm-linux-gnueabihf-gcc
PAM_CC_386   := i686-linux-gnu-gcc
HOST_ARCH    := $(shell go env GOARCH)

## build-pam: PAM-enabled binary for this machine in ./build
build-pam: web
	@mkdir -p $(OUT_DIR)
	CGO_ENABLED=1 go build -tags pam -ldflags "$(LDFLAGS)" -trimpath -o $(OUT_DIR)/$(BINARY) $(CMD_DIR)
	@echo "✓ $(OUT_DIR)/$(BINARY) (PAM; needs libpam on the target)"

_build_pam_cross:
	@mkdir -p $(OUT_DIR)/release
	@echo "  → PAM linux/$(GOARCH)$(if $(GOARM), v$(GOARM)) → $(OUT_BINARY) (CC=$(PCC))"
	CGO_ENABLED=1 CC=$(PCC) GOOS=linux GOARCH=$(GOARCH) GOARM=$(GOARM) \
		go build -tags pam -ldflags "$(LDFLAGS)" -trimpath -o $(OUT_BINARY) $(CMD_DIR)

release-pam-amd64 release-pam-arm64 release-pam-armv7 release-pam-386:
	@a=$(@:release-pam-%=%); \
	case $$a in armv7) ga=arm; gm=7;; *) ga=$$a; gm=;; esac; \
	cc=$(PAM_CC_$(@:release-pam-%=%)); \
	[ "$$ga" = "$(HOST_ARCH)" ] && ! command -v $$cc >/dev/null 2>&1 && cc=cc; \
	$(MAKE) --no-print-directory _build_pam_cross GOARCH=$$ga GOARM=$$gm PCC=$$cc \
		OUT_BINARY=$(OUT_DIR)/release/$(BINARY)-pam-linux-$$a

## release-pam: PAM builds for amd64, arm64, armv7 (needs cross toolchains; see above)
release-pam: web
	@$(MAKE) --no-print-directory release-pam-amd64 release-pam-arm64 release-pam-armv7

## release: build frontend then cross-compile amd64, arm64, armv7, 386
release: web
	@$(MAKE) --no-print-directory release-amd64 release-arm64 release-armv7 release-386
	@ls -lh $(OUT_DIR)/release/
	@echo "Next: make package   (requires fpm: gem install fpm)"

## checksums: SHA256 of the release binaries
checksums:
	@cd $(OUT_DIR)/release && sha256sum $(BINARY)-linux-* > checksums.sha256
	@cat $(OUT_DIR)/release/checksums.sha256

# ── Packaging (fpm) ───────────────────────────────────────────────────────────
## package: .deb, .rpm, .pkg.tar.zst, .tar.gz for amd64, arm64, armv7
package:
	@sh $(SCRIPTS_DIR)/build-packages.sh $(PKG_VERSION) "amd64 arm64 armv7"
	@ls -lh $(PKG_DIR)/

package-amd64 package-arm64 package-armv7 package-386:
	@sh $(SCRIPTS_DIR)/build-packages.sh $(PKG_VERSION) $(@:package-%=%)

## install: install binary + service on this machine (requires root)
install: build
	install -m 755 $(OUT_DIR)/$(BINARY) /usr/local/bin/$(BINARY)
	mkdir -p /etc/vanguard
	[ -f /etc/vanguard/config.yaml ] || install -m 640 config.example.yaml /etc/vanguard/config.yaml
	install -m 644 $(SCRIPTS_DIR)/vanguard.service /usr/lib/systemd/system/vanguard.service
	sh $(SCRIPTS_DIR)/pkg-postinstall.sh

## uninstall: remove from this machine (data kept in /var/lib/vanguard)
uninstall:
	sh $(SCRIPTS_DIR)/pkg-preremove.sh
	rm -f /usr/local/bin/$(BINARY) /usr/lib/systemd/system/vanguard.service
	sh $(SCRIPTS_DIR)/pkg-postremove.sh

## help: list targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## /  /'

## clean: remove build outputs
clean:
	rm -rf $(OUT_DIR) $(WEB_DIR)/dist
	find $(CMD_DIR)/dist -mindepth 1 ! -name .gitkeep -exec rm -rf {} +
