# Project Intent

**Project ID:** `acp-gateway`
**Project Name:** `ACP Gateway`
**Status:** Active

Provenance: synthesized at bootstrap adoption (2026-12-12) from [README.md](../../README.md) and
[docs/OPERATIONS.md](../../docs/OPERATIONS.md). Those documents remain the authority for what they describe; this file
summarizes them and does not override them.

## Originating intent

Coding agents work with real credentials, in repositories they can edit, taking instructions from content they read,
so rules kept in the workspace can be rewritten by the agent they constrain. ACP keeps those rules outside the
workspace: before an agent pushes to a protected branch, rewrites history, starts a paid build or deploys, it asks
ACP, which checks a signed policy and its own evidence from GitHub and the build providers and answers with one
decision. It counts when every governed effect in the owner's repositories is decided this way, refusals carry a
remedy the agent can act on, and paid work stays inside signed budgets. A decision service that agents can talk
around, or one that fails open when evidence is missing, does not count.

## Desired state

```text
Agents holding credentials, with rules kept in files they can edit
      ↓
A signed policy on the server, independent verification through GitHub and providers, budgets and containment
      ↓
Every protected effect decided by ACP, audited, and refused with a remedy when it should not happen
```

## Constraints

- **Fail closed:** missing or stale evidence refuses protected effects; local work continues (README, Why).
- **Never repairs:** containment freezes; ACP never force-pushes, deletes or rewrites to fix a violation.
- **Provider settings stay the owner's:** billing, spend caps and build machines are reported, not changed.
- **Secrets:** held in Pistachio; never written to files, logs, URLs or records ([rules/workflow.md](rules/workflow.md)).
- **Spend:** no hosted CI and no Git-triggered builds; production builds start only from `scripts/release.py`.
- **Authorship:** the owner is the only author.

## Non-goals

- Proxying git or sitting in the push path: enforcement comes from a cooperating client or a check outside the agent.
- Writing to project boards or receiving webhooks; board access is read-only.
- Inferring new governed repositories, actions or scope from silence.

## Success questions

At maturity, canonical state should answer:

```text
What is true?
What is authoritative?
What is unresolved?
What is Ready?
What is blocked and why?
What evidence supports current claims?
What effects are currently allowed?
What requires a human decision?
```

## Termination / dormancy

ACP is continuing infrastructure with no planned end. Retiring it means moving every governed repository to another
decision service first; a repository is never left ungoverned by ACP's removal.
