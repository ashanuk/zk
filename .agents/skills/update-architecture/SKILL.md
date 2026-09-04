---
name: update-architecture
description: >-
  Use this skill when an architecture change has been confirmed by the user.
  Provides a step-by-step procedure for updating ALL workspace context files
  (docs, AGENTS.md, CLAUDE.md, Copilot, Cursor, Windsurf configs) to keep
  them in sync after an architectural change to the ZK identity engine.
---

# Update Architecture — Context Sync Procedure

This skill guides you through updating **all workspace context files** after
a user-confirmed architecture change. Every AI editor config must stay in sync
with the source-of-truth documents.

## When to Use

Activate this skill **only after** the user has explicitly confirmed an
architecture change that was flagged by the Architecture Change Guard.

## Update Procedure

Follow these steps **in order**. Do not skip any step.

### Step 1: Update the Source of Truth

Update the primary documentation files first:

1. **`docs/srs.md`** — Update the affected sections:
   - Section 1.3 (Definitions) if new terms are introduced
   - Section 2.1 (Actors) if the party model changes
   - Section 2.3 (Attribute Classification) if credential types change
   - Section 3 (Functional Requirements) if FRs are added/modified/removed
   - Section 4 (Design Rationale) if the crypto stack or design decisions change
   - Section 5 (Non-Functional Requirements) if NFRs change
   - Requirements Mapping table if the mapping changes

2. **`docs/requirements.md`** — Update if the change affects:
   - Security requirements table
   - Three-party model description
   - Use case examples

### Step 2: Update All Editor Context Files

After the source-of-truth docs are updated, propagate the changes to every
editor config file. Each file has a **summary** of the architecture — update
the summary to match the new state.

Update **all** of the following files:

| # | File | What to update |
|---|------|---------------|
| 1 | `AGENTS.md` | Architecture, Crypto Stack, Key Constraints sections |
| 2 | `CLAUDE.md` | Architecture, Cryptographic Stack, Critical Constraints, Open Design Items |
| 3 | `.agents/rules/project-context.md` | Architecture, Crypto Stack, Key Constraints sections |
| 4 | `.agents/skills/zk-srs/SKILL.md` | Quick Reference tables, Crypto Stack Decision |
| 5 | `.agents/skills/zk-requirements/SKILL.md` | Quick Reference table (if security requirements changed) |
| 6 | `.github/copilot-instructions.md` | Architecture, Crypto Stack, Coding Guidelines |
| 7 | `.cursor/rules/project-context.mdc` | Architecture, Crypto Stack, Critical Constraints |
| 8 | `.cursor/rules/zk-srs.mdc` | Quick Reference table, Crypto Stack summary |
| 9 | `.cursor/rules/zk-requirements.mdc` | Quick Reference table (if affected) |
| 10 | `.windsurfrules` | `<architecture>`, `<crypto_stack>`, `<critical_constraints>` tags |

### Step 3: Verify Consistency

After updating all files, verify:

1. **Cross-check**: Read the Architecture/Crypto sections from at least 3
   different config files and confirm they say the same thing
2. **No stale references**: Search for any remaining references to the old
   architecture that were missed (e.g. old crypto scheme names, removed actors)
3. **FR/NFR IDs**: If requirement IDs changed, search the entire codebase for
   old IDs in comments and update them

### Step 4: Inform the User

Tell the user:
- Which files were updated
- A summary of what changed in the architecture
- Any code that may need refactoring as a result

## Important Notes

- **All 10+ files must be updated** — never update just the source docs and
  forget the editor configs. A colleague using Cursor won't see changes you
  only made to `docs/srs.md`.
- **Keep summaries concise** — editor config files should have brief summaries
  pointing to `docs/srs.md` for details, not full copies of the SRS.
- **Preserve format** — each editor has its own format:
  - `.mdc` files need YAML frontmatter
  - `.windsurfrules` uses XML-style tags
  - `CLAUDE.md` and `AGENTS.md` use standard markdown
