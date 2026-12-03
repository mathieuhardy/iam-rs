.PHONY: check

check:
	@cargo fmt --all --check
	@cargo check --release --workspace --all-targets --all-features
	@cargo clippy --release --workspace --all-targets --all-features -- -D warnings
	@cargo nextest run --release --workspace --all-targets --all-features
	@cargo doc --release --workspace --all-features --no-deps
