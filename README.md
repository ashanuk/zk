# Zero-Knowledge Identity Verification Engine

A cryptographic system where a **Prover** (credential holder) proves predicates about their identity attributes, such as "age ≥ 18", to a **Verifier**, without revealing the underlying values. It uses BBS+ signatures for selective disclosure and Bulletproofs for range proofs.

By **Kriptonians**.

> **⚠️ Prototype.** The cryptographic core uses custom proof constructions built on `arkworks-rs` primitives. It passes a comprehensive test suite but has **not been independently audited**. Do not use it in production.

---

## Contents

- [How it works](#how-it-works)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Ways to run it](#ways-to-run-it)
- [Demo walkthrough](#demo-walkthrough)
- [Configuration](#configuration)
- [HTTP API](#http-api)
- [Testing](#testing)
- [Demo limitations](#demo-limitations)
- [Documentation](#documentation)
- [AI editor setup](#ai-editor-setup)

---

## How it works

Three parties, as specified in [`docs/srs.md`](docs/srs.md):

```
 ┌──────────────────┐   enrol, status sync   ┌──────────────────┐    nonce ◀── / ──▶ proof     ┌──────────────────┐
 │    Authority     │ ◀────────────────────▶ │      Prover      │ ◀──────────────────────────▶ │     Verifier     │
 │     (issuer)     │       (FR-1, 1b)       │     (holder)     │  QR offline (FR-7a) or       │ (relying party)  │
 │                  │                        │                  │  HTTPS online (FR-7b)        │                  │
 │ signs credential │                        │ keeps credential │                              │ learns yes / no  │
 │ revokes (FR-9)   │                        │ + device key,    │                              │ only, never the  │
 │                  │                        │ builds ZK proofs │                              │ values (FR-8)    │
 └──────────────────┘                        └──────────────────┘                              └──────────────────┘
      zk-server                               phone / browser (wasm)                         zk-server (online) or
                                                                                              on-device (offline)
```

| Party | Runs in | Does | Requirements |
|---|---|---|---|
| **Authority** | `zk-server` | Holds the signing keys; issues device-bound credentials, signs status objects, revokes | FR-1, FR-1b, FR-9 |
| **Prover** | On the device: browser or Android/iOS app via WebAssembly | Holds the credential and device key; generates proofs locally | FR-2–FR-4, NFR-2 |
| **Verifier** (online) | `zk-server` | Issues single-use nonces, verifies proofs, live revocation check | FR-3, FR-5, FR-6, FR-7b |
| **Verifier** (offline) | On the device | Verifies with cached Authority public keys and no network | FR-7a, NFR-3 |

**Key properties**

- **Data minimization.** The Verifier only learns yes/no per predicate, never raw attribute values.
- **No trusted setup.** BBS+ and Bulletproofs need no setup ceremony.
- **Offline-first.** QR-based verification works without internet.
- **Device-bound.** Each credential carries an Authority-signed device public key, and every proof includes a nonce-bound proof of possession of the matching private key.
- **Replay-resistant.** Every proof is bound to a fresh, single-use Verifier nonce.

---

## Repository layout

| Path | What it is |
|---|---|
| [`crates/zk-core`](crates/zk-core) | Shared types: attributes, credentials, predicates, status objects, errors |
| [`crates/zk-authority`](crates/zk-authority) | Key generation, BBS+ issuance, status signing |
| [`crates/zk-prover`](crates/zk-prover) | BBS+ proof of knowledge, range proofs, linking proofs, packet assembly |
| [`crates/zk-verifier`](crates/zk-verifier) | Packet verification, nonce store, status checks |
| [`crates/zk-transport`](crates/zk-transport) | QR chunking protocol (CRC32 + Base45, animated frames) and NFC simulator |
| [`crates/zk-server`](crates/zk-server) | HTTP backend (axum) hosting the Authority and the online Verifier |
| [`crates/zk-wasm`](crates/zk-wasm) | WebAssembly bindings for the on-device Prover, offline Verifier and QR transport |
| [`frontend/`](frontend) | React + Vite demo app, packaged for Android/iOS with Capacitor |
| [`docs/`](docs) | SRS, requirements analysis, design decisions (ADRs) |

---

## Quick start

**Prerequisites:** Rust 1.98.1, [`wasm-pack`](https://rustwasm.github.io/wasm-pack/), Node.js 22+.

Two terminals:

```bash
# 1. Backend: Authority + online Verifier on http://127.0.0.1:8080
cargo run -p zk-server

# 2. Frontend: builds the wasm crypto core, serves http://localhost:5173
source "$HOME/.cargo/env"  # ensure cargo and wasm-pack are in PATH
cd frontend
npm install
npm run dev
```

> **Note:** If `npm run dev` fails with `wasm-pack: not found`, run `source "$HOME/.cargo/env"` (or open a new terminal session) so your shell picks up Cargo binaries.

Open http://localhost:5173. The dev server forwards `/api` requests to the backend.

---

## Ways to run it

### Single process

The backend can also serve the built frontend:

```bash
(cd frontend && npm install && npm run build)
ZK_STATIC_DIR=frontend/dist cargo run -p zk-server --release
# open http://127.0.0.1:8080
```

### Two devices with QR scanning

Browsers only allow camera access on `https://` or `localhost` pages. `dev:lan` serves the frontend over HTTPS on your local network with a self-signed certificate:

```bash
cargo run -p zk-server
cd frontend && npm run dev:lan    # prints https://<your-ip>:5173
```

Open that URL on both devices and accept the certificate warning once. Use one device as the Prover and the other as the Verifier. The Verifier's nonce appears as a QR code for the Prover to scan. The proof appears as an animated QR (several frames in a loop) for the Verifier to scan.

### Android emulator or USB phone

One-time setup, if you don't already have an emulator. This uses the SDK command-line tools (Android Studio's Device Manager works too):

```bash
sdkmanager "emulator" "system-images;android-36;google_apis;x86_64"
avdmanager create avd -n zk_pixel7 -k "system-images;android-36;google_apis;x86_64" -d pixel_7
```

Then, each time:

```bash
cargo run -p zk-server
cd frontend && npm run android:emulator
```

[`android:emulator`](frontend/scripts/android-emulator.sh) uses a connected phone (USB debugging enabled) if there is one. Otherwise it boots an emulator itself: `$ZK_AVD`, or the first one found. It then builds the web app, syncs it into the Android project, builds a debug APK, and installs and launches it. It warns if `zk-server` isn't running.

The app reaches the backend at `http://localhost:8080`: the script runs `adb reverse tcp:8080 tcp:8080`, which forwards that port to your machine. Android normally blocks plain HTTP. [`network_security_config.xml`](frontend/android/app/src/main/res/xml/network_security_config.xml) allows it only for loopback and `10.0.2.2` (the emulator's alias for your machine), so any other backend host must use HTTPS.

The emulator has no real camera unless your machine has a webcam, so use copy/paste for the nonce and proof there. QR scanning works on a real phone.

### iOS, or a backend on another host

Build the app against an HTTPS backend:

```bash
cd frontend
VITE_API_URL=https://zk.example.com npm run cap:ios
```

---

## Demo walkthrough

1. **Prover tab.** Generate a device key, then request a credential from the Authority. Only the device *public* key is sent.
2. **Sync status (optional).** Fetches a freshly signed "not revoked" status object to attach to proofs.
3. **Verifier tab.** Choose *Online* (server verifies) or *Offline* (this device verifies), then generate a nonce.
4. **Prover tab.** Scan the nonce QR (or paste the nonce), tick what to prove (age, income, citizenship), then generate the proof.
5. **Verifier tab.** Scan the animated proof QR (or paste the packet). The verdict shows yes/no per claim and nothing else.
6. **Try the guarantees.**
   - **Replay:** verify the same packet again. It's rejected because the nonce was already used.
   - **Revocation:** revoke the credential in the **Authority tab**, then repeat steps 3–5 in Online mode. It's rejected.

---

## Configuration

**Backend (`zk-server`)**

| Variable | Default | Purpose |
|---|---|---|
| `ZK_SERVER_ADDR` | `127.0.0.1:8080` | Bind address. Use `0.0.0.0:8080` to accept LAN connections. |
| `ZK_CORS_ORIGINS` | Vite dev and Capacitor origins | Comma-separated list of allowed browser origins |
| `ZK_STATIC_DIR` | unset | Also serve a built frontend from this directory |

**Frontend**

| Variable | Default | Purpose |
|---|---|---|
| `VITE_API_URL` | unset (same origin, `/api`) | Absolute backend URL, baked in at build time. Needed for app builds. See [`frontend/.env.example`](frontend/.env.example). |
| `ZK_SERVER_URL` | `http://127.0.0.1:8080` | Where the Vite dev server forwards `/api` requests |

---

## HTTP API

Defined in [`crates/zk-server/src/routes.rs`](crates/zk-server/src/routes.rs). Credentials, status objects and proof packets travel as base64-encoded CBOR strings.

| Method & path | Role | Purpose |
|---|---|---|
| `GET /api/health` | — | Liveness check |
| `GET /api/authority/public-params` | Authority | Public keys and credential schema (JSON) |
| `POST /api/authority/credentials` | Authority | Enrol: attributes + device public key → credential (FR-1) |
| `GET /api/authority/credentials/{id}/status` | Authority | Freshly signed status object (FR-1b) |
| `POST /api/authority/credentials/{id}/revoke` | Authority | Revoke a credential (FR-9) |
| `POST /api/verifier/nonces` | Verifier | Fresh single-use nonce (FR-3, FR-6) |
| `POST /api/verifier/verify` | Verifier | `{ "packet": "…" }` → per-predicate yes/no and status (FR-5, FR-8) |

---

## Testing

```bash
cargo test --workspace                                  # unit, integration and end-to-end tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

cd frontend && npm run lint && npm run build            # type-check, lint, production build
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs fmt, clippy, the test suite and `cargo audit` on pushes and PRs to `main`. [`Dockerfile.test`](Dockerfile.test) runs the suite in a clean Linux container.

---

## Demo limitations

- **Keys reset on restart.** Authority keys are generated when the server starts and kept in memory, so a restart invalidates every issued credential. Reload the app and enrol again.
- **No access control.** The revoke endpoint is unauthenticated; it stands in for the Authority's hotline / lost-phone console.
- **No TLS in the server.** `zk-server` speaks plain HTTP. FR-7b requires an encrypted channel, so put it behind a reverse proxy that terminates TLS (SRS 4.8).
- **Software device key.** In the demo the device private key lives in WebAssembly memory for the life of the page. A production Prover must use Android Keystore / iOS Secure Enclave (NFR-2).
- **One enrolment per holder.** Each holder ID can be enrolled once per server run.

---

## Documentation

| Document | Description |
|---|---|
| [`docs/srs.md`](docs/srs.md) | Software Requirements Specification: FR-1–FR-9, NFR-1–NFR-4, design rationale, cryptographic scheme decisions |
| [`docs/requirements.md`](docs/requirements.md) | Requirements analysis: security objectives, threat model, real-world use cases |
| [`docs/cryptographic_scheme_selection.md`](docs/cryptographic_scheme_selection.md) | Why BBS+, Bulletproofs and BLS12-381 |
| [`docs/decisions/`](docs/decisions) | Architecture decision records (CBOR/QR limits, range proofs, status signatures, device binding) |
| [`docs/todo.md`](docs/todo.md) | Open work items |

---

## AI editor setup

This repository is configured for the major AI coding assistants. Each loads the same project context (architecture, requirements and constraints), and all of them point to the source-of-truth documents in `docs/`.

| Editor | Config location | How it works |
|---|---|---|
| **Antigravity** | `.agents/rules/`, `.agents/skills/`, `AGENTS.md` | Always-on project rule + on-demand skills for SRS and requirements |
| **Claude Code** | `CLAUDE.md` | Loaded automatically as project instructions |
| **VS Code Copilot** | `.github/copilot-instructions.md` | Loaded automatically in Copilot Chat |
| **Cursor** | `.cursor/rules/*.mdc` | Always-on project rule + model-decision rules for SRS and requirements |
| **Windsurf** | `.windsurfrules` | Loaded automatically by Cascade agent |

**For contributors**

1. Clone the repo and open it in your preferred AI editor; the project context loads automatically.
2. For crypto or architecture work, have the assistant reference the SRS. For security features, have it reference the requirements analysis.
3. Reference requirement IDs (for example FR-7a) in code comments for security-sensitive code.
4. Use local virtual environments (`venv`) for any Python work.
