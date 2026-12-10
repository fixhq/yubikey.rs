.PHONY: test check test-yubikey

# Runs every test that needs no hardware, for the whole workspace and with all
# features enabled.
test:
	cargo test --workspace --all-features

# Runs the linters, with the same commands and settings as CI: formatting,
# clippy for both feature sets, the documentation build as docs.rs does it, the
# license and source policy (deny.toml) and the advisory audit. The last two
# need cargo-deny and cargo-audit installed.
check:
	cargo fmt --all -- --check
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
	RUSTC_BOOTSTRAP=1 RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --locked --workspace --lib --no-deps --all-features
	cargo deny --locked check bans licenses sources
	cargo audit --deny warnings

# Runs the tests that talk to a real YubiKey (firmware 5.7 or newer, in its
# default state). They CHANGE THE KEY: they overwrite retired slot 1 and change
# the management key, then set it back to the default. See "Testing" in
# README.md. Set YUBIKEY_SERIAL if more than one YubiKey is attached.
test-yubikey:
	cargo test --all-features -- --ignored
