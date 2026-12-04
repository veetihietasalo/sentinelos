# Contributing to SentinelOS

Thanks for looking at SentinelOS. Contributions—whether code, Kani proofs, bug reports, or architecture feedback—are very welcome.

## Where to start

- Look for open issues labelled [`good first issue`](https://github.com/veetihietasalo/sentinelos/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/veetihietasalo/sentinelos/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).
- Read [`docs/os/STATE.md`](docs/os/STATE.md) for current architecture state and open decisions (including [Discussion #69](https://github.com/veetihietasalo/sentinelos/discussions/69) on WASM vs. Ring 3 user mode).
- Prefer changes inside `kernel` or `ui` (`#![forbid(unsafe_code)]`) when starting out; `hal` changes have an extra review gate described below.

## Local setup and checks

You need stable Rust (see `kernel/rust-toolchain.toml`), `make`, `qemu-system-x86_64`, `xorriso`, and the pinned Limine release (`v11.4.1-binary`):

```bash
rustup target add x86_64-unknown-none
cd kernel
git clone --branch v11.4.1-binary --depth 1 https://github.com/limine-bootloader/limine.git limine
make -C limine
```

Before opening a PR, run:

```bash
cd kernel
cargo fmt --all --check
cargo clippy --target x86_64-unknown-none -- -D warnings
cargo clippy -p boot --features test-hooks --target x86_64-unknown-none -- -D warnings
# Host unit tests require an x86_64 target (e.g. x86_64-unknown-linux-gnu, or x86_64-apple-darwin under Rosetta on Apple Silicon):
cargo test -p kernel --lib --target x86_64-unknown-linux-gnu
cargo test -p hal --lib --target x86_64-unknown-linux-gnu
make test
make check-no-vector
make check-ata-callers
make check-component-imports
```

If you add or touch a Kani proof harness, discharge it locally first and keep solver time under **60 s** (split compositionally rather than weakening what is proven):

```bash
cd kernel
cargo kani -p kernel --harness <HARNESS_NAME> -Z unstable-options --ignore-global-asm
```

## The `hal` TCB rule

All `unsafe` code is isolated to `kernel/crates/hal` and `kernel/crates/boot`. Any PR that modifies `hal` or `boot` must:

1. Include a clear `// SAFETY:` comment on every new or modified `unsafe` block.
2. Update [`kernel/docs/hal-tcb.md`](kernel/docs/hal-tcb.md) with the primitive, soundness argument, and verification evidence.
3. Receive explicit human maintainer sign-off before merge.

## Human and AI-assisted PRs

SentinelOS itself was largely built with coding agents under strict mechanical gates, so both human-written and agent-assisted PRs are welcome. Every PR is held to the same contract:

- You must understand and be able to explain what your PR changes.
- All CI gates must pass (`Kernel CI`, `Verify (Miri + Kani)`, `SMP KVM proof`, `Workflow hygiene`), with `kernel` and `ui` remaining `#![forbid(unsafe_code)]`.
- Keep PRs focused on one clear slice; boot proofs should be hard assertions in `kernel/xtask`, not prose.
