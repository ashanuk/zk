---
name: git-workflow
description: >-
  Use this skill when setting up Git conventions, creating branches,
  writing commit messages, or reviewing PRs for the ZK identity engine.
  Covers branch naming, commit conventions, and PR review process.
---

# Git Workflow

Standard Git workflow for the ZK Identity Verification Engine team.

## Branch Naming

```
<type>/<short-description>

Examples:
  feat/bbs-credential-issuance
  feat/bulletproof-range-proof
  feat/qr-offline-transport
  fix/nonce-replay-vulnerability
  refactor/proof-serialization
  docs/srs-update-fr7
  test/verification-round-trip
  chore/ci-android-cross-compile
```

| Prefix | When to use |
|--------|-------------|
| `feat/` | New feature or requirement implementation |
| `fix/` | Bug fix (especially security fixes) |
| `refactor/` | Code restructuring without behavior change |
| `docs/` | Documentation updates |
| `test/` | Adding or improving tests |
| `chore/` | Build, CI, dependency updates |
| `security/` | Security-sensitive fixes (use for crypto bugs) |

## Commit Messages

Follow Conventional Commits:

```
<type>(scope): <description>

[optional body]

[optional footer — e.g. FR-1, NFR-2 references]
```

### Examples

```
feat(prover): implement BBS+ selective disclosure proof generation

Implements FR-2: Prover can generate ZK proofs for verifier-specified
predicates without revealing attribute values.

Uses pairing_crypto for BBS+ operations over BLS12-381.

Refs: FR-2, FR-4
```

```
fix(verifier): reject proofs with already-consumed nonces

Previously, a consumed nonce could be replayed within the same
server session due to missing lookup in the used-nonce table.

Refs: FR-6
Security: replay-prevention
```

```
test(crypto): add round-trip tests for credential issuance flow

Covers: valid credential → proof → verification (happy path),
expired credential rejection, wrong Authority key rejection.

Refs: FR-1, FR-5
```

## PR Review Process

### Before Opening a PR

- [ ] All tests pass locally (`cargo test`)
- [ ] Code formatted (`cargo fmt`)
- [ ] No clippy warnings (`cargo clippy -- -D warnings`)
- [ ] Security audit clean (`cargo audit`)
- [ ] Commit messages follow conventions
- [ ] PR description references the FR/NFR being implemented

### PR Description Template

```markdown
## What

Brief description of what this PR does.

## Requirements

- FR-X: [requirement description]
- NFR-Y: [requirement description]

## Changes

- List of key changes

## Security Considerations

- Any security implications of this change
- Crypto review needed? Yes/No

## Testing

- [ ] Unit tests added
- [ ] Integration tests added
- [ ] KAT vectors verified
- [ ] Tested on physical device (if mobile)
```

### Review Rules

1. **Crypto code requires 2 reviewers** — at least one reviewer must have
   crypto background
2. **Security-labeled PRs block merge** until explicitly approved
3. **No force-pushes to main** — all changes via reviewed PRs
4. **Squash merge** to keep history clean

## Protected Branches

| Branch | Protection |
|--------|-----------|
| `main` | Require PR, 2 approvals for crypto code, CI must pass |
| `release/*` | Require PR, full test suite + security audit |
