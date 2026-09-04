---
name: rust-development
description: >-
  Use this skill when setting up the Rust project structure, configuring
  Cargo workspaces, handling errors, or cross-compiling for mobile targets
  (Android NDK, iOS). Covers Rust-specific patterns for the ZK engine.
---

# Rust Development Patterns

This skill covers Rust-specific setup and patterns for the ZK Identity
Verification Engine.

## Cargo Workspace Structure

Organize the project as a Cargo workspace with separate crates for each
component:

```
zk-identity/
├── Cargo.toml              # Workspace root
├── crates/
│   ├── zk-core/            # Core crypto operations (BBS+, Bulletproofs)
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── zk-prover/          # Prover-side logic (proof generation)
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── zk-verifier/        # Verifier-side logic (proof checking)
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── zk-authority/       # Authority-side logic (credential issuance)
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── zk-transport/       # QR encoding, serialization (FR-7a, FR-7b)
│   │   ├── Cargo.toml
│   │   └── src/
│   └── zk-mobile/          # Mobile FFI bindings (Android/iOS)
│       ├── Cargo.toml
│       └── src/
└── tests/                  # Integration tests
```

### Workspace Cargo.toml

```toml
[workspace]
members = [
    "crates/zk-core",
    "crates/zk-prover",
    "crates/zk-verifier",
    "crates/zk-authority",
    "crates/zk-transport",
    "crates/zk-mobile",
]

[workspace.dependencies]
# Pin crypto dependencies to exact versions
bulletproofs = "=4.0.0"
curve25519-dalek = "=4.1.3"
merlin = "=3.0.0"
serde = { version = "1", features = ["derive"] }
thiserror = "2"
zeroize = { version = "1", features = ["derive"] }
rand = "0.8"
```

## Error Handling

Use `thiserror` for library errors, `anyhow` only in binaries:

```rust
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ZkError {
    #[error("Proof verification failed")]
    VerificationFailed,

    #[error("Credential has expired")]
    CredentialExpired,

    #[error("Invalid nonce: {reason}")]
    InvalidNonce { reason: String },

    #[error("Cryptographic operation failed")]
    CryptoError(#[from] CryptoLibError),

    #[error("Serialization error")]
    SerializationError(#[from] serde_cbor::Error),
}
```

**Security rule**: Error messages must never reveal details about WHY
verification failed — only that it failed. See `crypto-code-review` skill.

## Memory Safety for Secrets

Use `zeroize` to clear secrets from memory:

```rust
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
struct SecretKey {
    bytes: [u8; 32],
}

// Automatic zeroization when the struct is dropped
```

## Cross-Compilation for Mobile

### Android (via NDK)

```bash
# Install targets
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android

# Configure NDK in .cargo/config.toml
# [target.aarch64-linux-android]
# linker = "/path/to/ndk/toolchains/.../aarch64-linux-android-clang"

# Build
cargo build --target aarch64-linux-android --release -p zk-mobile
```

### iOS

```bash
# Install targets
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

# Build
cargo build --target aarch64-apple-ios --release -p zk-mobile

# Create universal binary for simulator
lipo -create \
    target/aarch64-apple-ios-sim/release/libzk_mobile.a \
    target/x86_64-apple-ios/release/libzk_mobile.a \
    -output libzk_mobile_sim.a
```

### FFI Bindings

Expose Rust functions to mobile platforms via C-compatible FFI:

```rust
// In zk-mobile/src/lib.rs
#[no_mangle]
pub extern "C" fn generate_proof(
    credential_ptr: *const u8,
    credential_len: usize,
    nonce_ptr: *const u8,
    nonce_len: usize,
    result_ptr: *mut u8,
    result_len: *mut usize,
) -> i32 {
    // Reconstruct Rust types from raw pointers
    // Generate proof
    // Write result to output buffer
    // Return 0 on success, error code on failure
}
```

Use `cbindgen` to auto-generate C headers, then consume from
Kotlin (JNI) or Swift (C interop).

## CI Pipeline

```yaml
# Key CI steps
- cargo fmt --check          # Formatting
- cargo clippy -- -D warnings  # Linting
- cargo test                 # All tests
- cargo audit                # Security audit
- cargo build --release      # Release build
- cargo build --target aarch64-linux-android  # Android cross-compile
```
