BIN := target/release/hoptic
DEBUG_BIN := target/debug/hoptic
FRONTEND := frontend
PREFIX := $(HOME)/.local

.PHONY: all build release setcap setcap-debug check test fmt clippy clean frontend frontend-dev frontend-check frontend-test install

all: build

build:
	cargo build

# The release build embeds the web UI, so it depends on the frontend build.
release: frontend
	cargo build --release

# Build the web UI into frontend/dist, where rust-embed picks it up. In
# debug builds rust-embed reads the files at runtime, so rebuilding the UI
# does not require rebuilding hoptic. vite empties dist/ on every build, so
# the .gitkeep that lets a fresh clone compile is recreated afterwards.
frontend:
	cd $(FRONTEND) && npm ci && npm run build && touch dist/.gitkeep

# Serve the UI from Vite with the backend proxied to 127.0.0.1:7700; for
# iterating on the UI without touching Rust.
frontend-dev:
	cd $(FRONTEND) && npm run dev

frontend-check:
	cd $(FRONTEND) && npm run check

frontend-test:
	cd $(FRONTEND) && npm test

# Grant CAP_NET_RAW to the binary so it can send raw probes without root.
# Must be re-run after every rebuild: a rebuild writes a new file and the
# capability does not carry over.
setcap: release
	sudo setcap cap_net_raw+p $(BIN)

setcap-debug: build
	sudo setcap cap_net_raw+p $(DEBUG_BIN)

# Full install for a systemd user service: release binary with the UI
# embedded, linked into ~/.local/bin, then the capability granted on the
# INSTALLED copy. install(1) does not carry file capabilities, so setcap
# has to run after the copy, not before.
install: release
	install -D $(BIN) $(PREFIX)/bin/hoptic
	sudo setcap cap_net_raw+p $(PREFIX)/bin/hoptic
	@echo "installed $(PREFIX)/bin/hoptic - copy hoptic.service into ~/.config/systemd/user and enable it (see README)"

check: fmt clippy test

fmt:
	cargo fmt --check

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test

clean:
	cargo clean
