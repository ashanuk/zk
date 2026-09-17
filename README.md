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