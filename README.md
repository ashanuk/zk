# Zero-Knowledge Identity Verification Engine

A cryptographic system where a **Prover** (credential holder) can prove predicates about their identity attributes (e.g. "age ≥ 18") to a **Verifier**, without revealing the underlying values — using BBS+ signatures for selective disclosure and Bulletproofs for range proofs.

By **Kriptonians**.

---

## Documentation

| Document | Description |
|----------|-------------|
| [`docs/srs.md`](docs/srs.md) | Software Requirements Specification — functional requirements, design rationale, cryptographic scheme decisions |
| [`docs/requirements.md`](docs/requirements.md) | Requirements analysis — security objectives, threat model, real-world use cases |
| [`ZK-SRS.pdf`](ZK-SRS.pdf) | Original SRS document (PDF) |
| [`ZK-req.pdf`](ZK-req.pdf) | Original requirements document (PDF) |

---

## AI Editor Setup

This repository is configured to work with **all major AI coding assistants**. When your colleagues open this repo in any of the following editors, the AI will automatically have context about the project architecture, requirements, and constraints.

| Editor | Config Location | How It Works |
|--------|----------------|--------------|
| **Antigravity** | `.agents/rules/`, `.agents/skills/`, `AGENTS.md` | Always-on project rule + on-demand skills for SRS and requirements |
| **Claude Code** | `CLAUDE.md` | Loaded automatically as project instructions |
| **VS Code Copilot** | `.github/copilot-instructions.md` | Loaded automatically in Copilot Chat |
| **Cursor** | `.cursor/rules/*.mdc` | Always-on project rule + model-decision rules for SRS and requirements |
| **Windsurf** | `.windsurfrules` | Loaded automatically by Cascade agent |

All configs point to the same source-of-truth documents in `docs/`.

### For Contributors

1. Clone the repo and open it in your preferred AI editor
2. The AI assistant will automatically load project context
3. When working on crypto/architecture, ask the AI to reference the SRS
4. When working on security features, ask the AI to reference the requirements analysis
5. Use local virtual environments (`venv`) for any Python work

---

## Architecture

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Authority   │     │   Prover    │     │  Verifier   │
│  (Issuer)    │     │  (Holder)   │     │  (Relying   │
│              │     │             │     │   Party)    │
│ Signs attrs  │────▶│ Stores cred │────▶│ Gets yes/no │
│ once (static)│     │ Generates   │     │ result only │
│ periodically │     │ ZK proofs   │     │ No raw data │
│ (dynamic)    │     │             │     │             │
└─────────────┘     └─────────────┘     └─────────────┘
```

## Key Properties

- **Data minimization**: Verifier only learns yes/no, never raw attribute values
- **No trusted setup**: BBS+ and Bulletproofs avoid ceremony-based trust
- **Offline-first**: QR-based verification works without internet
- **Device-bound**: Credentials locked to the holder's device
- **Replay-resistant**: Fresh nonce in every proof session

> **⚠️ Prototype**: The cryptographic core uses custom proof constructions built on `arkworks-rs` primitives. The math is sound and passes comprehensive tests, but has not been independently audited for production use.
---

## Running the Full System

| Component | Where it runs | Code |
|-----------|---------------|------|
| **Authority**: issuance (FR-1), status sync (FR-1b), revocation (FR-9) | `zk-server` (HTTP) | `crates/zk-server` |
| **Verifier**: online nonces and verification (FR-7b) | `zk-server` (HTTP) | `crates/zk-server` |
| **Prover**: proof generation (FR-2–FR-4, NFR-2) and offline Verifier (FR-7a) | On device, via WebAssembly | `crates/zk-wasm` + `frontend/` |

Prerequisites: Rust 1.98.1, [`wasm-pack`](https://rustwasm.github.io/wasm-pack/), Node.js.

**Development** (two terminals):

```bash
cargo run -p zk-server                  # http://127.0.0.1:8080
cd frontend && npm install && npm run dev   # http://localhost:5173, proxies /api to the server
```

**Single process** (the server also serves the built frontend):

```bash
(cd frontend && npm run build)
ZK_STATIC_DIR=frontend/dist cargo run -p zk-server --release   # open http://127.0.0.1:8080
```

**Two devices with QR scanning (FR-7a):** browsers only allow camera access on `https://` or `localhost`, so serve the dev frontend over HTTPS on your LAN:

```bash
cargo run -p zk-server
cd frontend && npm run dev:lan   # prints https://<your-ip>:5173 (self-signed cert: accept the warning)
```

Open that URL on both devices, using one as the Prover and one as the Verifier. The Verifier's nonce appears as a QR code for the Prover to scan. The proof packet appears as an animated QR (several frames in a loop) for the Verifier to scan. Copy/paste still works as a fallback.

**Android / iOS (Capacitor):** start the server reachable on the LAN (`ZK_SERVER_ADDR=0.0.0.0:8080`) and build the app with `VITE_API_URL=http://<your-ip>:8080` (see `frontend/.env.example`).

Demo flow: Prover tab → generate device key → request credential → (optional) sync status → Verifier tab → generate nonce → scan its QR (or paste it) in the Prover tab → generate proof → scan the proof QR (or paste the packet) in the Verifier tab → verify. The Authority tab revokes a credential so you can watch online verification reject it.

API (`crates/zk-server/src/routes.rs`):

| Method & path | Purpose |
|---------------|---------|
| `GET /api/authority/public-params` | Authority public keys and schema (JSON) |
| `POST /api/authority/credentials` | Enrol: attributes + device public key → base64-CBOR credential |
| `GET /api/authority/credentials/{id}/status` | Freshly signed status object |
| `POST /api/authority/credentials/{id}/revoke` | Revoke (demo: unauthenticated) |
| `POST /api/verifier/nonces` | Fresh single-use nonce |
| `POST /api/verifier/verify` | `{ packet }` → predicate results only |

> Demo limits: Authority keys are regenerated on every server start, so any credentials issued before a restart become invalid. There is no auth on revoke, and TLS (SRS 4.8) is expected from a reverse proxy.
