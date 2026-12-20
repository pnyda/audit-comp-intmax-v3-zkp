# INTMAX3 - bug reports

## Directory structure

Each directory inside `examples/` represents a vulnerability. `examples/<name>/README.md` describes an issue. If a PoC is written in Rust, `examples/<name>/main.rs` is the entrypoint. If a PoC is written in Solidity, `contracts/test/<name>.t.sol` is the entrypoint. If a PoC is written in bash, `examples/<name>/main.sh` is the entrypoint. If a PoC is written in Node.js, `examples/<name>/main.js` is the entrypoint. If a PoC is written in Python, `examples/<name>/main.py` is the entrypoint.

## examples/<name>/README.md template

```md
# Severity

Pick from Critical/High/Medium/Low/Info.

# Kind of Vulnerability

Pick from Completeness/Soundness/Zero-Knowledge/Wallet/API/DoS/XSS/Liveness/Smart Contract/Race Condition/Other.

# User story

How does this vulnerability affect users? Explain it in non-technical terms.

# Eligibility

Why is this vulnerability eligible for the audit competition? https://immunefi.com/audit-competition/audit-comp-intmax-v3/

# Vulnerability

Describe this vulnerability in technical terms.

# Exploit

Describe how to exploit this vulnerability in technical terms.

# Reproduction

Describe how to reproduce the exploit locally using the included PoC code.

# Fix

Describe how to fix this vulnerability
```

## Agent instructions

Some vulnerabilities in the verifier require a modified prover to trigger. In that case, the modified prover should be implemented as a feature flag, not a patch file. `Cargo.toml` should specify that the PoC requires a feature flag to run, using [required-features](https://doc.rust-lang.org/cargo/reference/cargo-targets.html#the-required-features-field).

A PoC written in Solidity must attack the unmodified L1 contracts, not mocks. However, it's fine to mock contracts that are not the target of the attack.

If a PoC is written in Solidity, add a relative symlink from `examples/<name>/<name>.t.sol` to `contracts/test/<name>.t.sol`.

All fixtures needed for an attack must be generated programatically. Include in `examples/<name>` the code to generate fixtures.

## Rust compiler cache (Kache)

Cargo uses [Kache](https://github.com/kunobi-ninja/kache) through
`.cargo/config.toml`. Install it before building:

```bash
# Kache needs Rust 1.95+ to install from source, independently of this repo's older nightly.
# Run outside the repo so its wrapper is not used while installing Kache itself.
cd ~
cargo +stable install kache --locked
kache doctor --probe
```

Alternatively, use a [prebuilt package](https://ninja.kunobi.com/docs/kache/getting-started/installation).
Keep both `kache` and its matching `kache-engine` on `PATH`. No global `kache init`
is required: this repository already configures the compiler wrapper. Then run the
usual Cargo commands from the repository; `kache stats --last-build` reports reuse.

To build without Kache (including before installing it), use
`RUSTC_WRAPPER= cargo build --release`.
