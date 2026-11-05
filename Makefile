BIN := target/release/hoptic
DEBUG_BIN := target/debug/hoptic

.PHONY: all build release setcap setcap-debug check test fmt clippy clean

all: build

build:
	cargo build

release:
	cargo build --release

# Grant CAP_NET_RAW to the binary so it can send raw probes without root.
# Must be re-run after every rebuild: a rebuild writes a new file and the
# capability does not carry over.
setcap: release
	sudo setcap cap_net_raw+ep $(BIN)

setcap-debug: build
	sudo setcap cap_net_raw+ep $(DEBUG_BIN)

check: fmt clippy test

fmt:
	cargo fmt --check

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test

clean:
	cargo clean
