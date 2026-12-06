BINARY  := vanguard
CMD_DIR := ./cmd/vanguard
WEB_DIR := ./web
OUT_DIR := ./build

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0-dev")
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: all web build test check dev clean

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

clean:
	rm -rf $(OUT_DIR) $(WEB_DIR)/dist
	find $(CMD_DIR)/dist -mindepth 1 ! -name .gitkeep -exec rm -rf {} +
