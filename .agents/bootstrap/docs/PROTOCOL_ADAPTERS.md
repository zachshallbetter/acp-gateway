# Protocol adapters

Formal Project Bootstrap is a composition and operating substrate. It does not copy the doctrine of an external protocol into its own authority model. An adapter declares how a pinned protocol is imported, projected, checked, and reconciled.

Each adapter is `profiles/<adapter-id>/adapter.json` and validates against `.agents/bootstrap/schemas/protocol-adapter.schema.json`.

The contract requires immutable protocol identity, supported FPB versions, authority role, imported and projected concepts, lifecycle and evidence mappings, explicit unsupported behavior, six-dimensional compatibility, conformance checks, and adoption/re-pin/deviation behavior.

## Pins

Each adapter pins one protocol in `protocol` and any others it binds in `companions`. `esp-rcp` pins ESP and RCP; `ses-sps` pins SES, SSS and SPS. A pinned protocol records:

| Field | Meaning |
|---|---|
| `id`, `version` | The protocol's identifier and protocol version in the protocols register |
| `repository` | The Git repository that owns the protocol and contains the pinned revision |
| `revisionOrDigest` | `git:<40 hex>`, a commit in `repository`. `sha256:<64 hex>` is accepted for a content digest. A short or symbolic revision is refused |
| `canonicalSource` | The protocol's package directory name in the register. It is the repository root when the repository has the same name, and a directory inside the repository otherwise |

`.agents/bootstrap/scripts/validate-protocol-adapters.py` checks the form of every pin. `.agents/bootstrap/scripts/verify-adapter-pins.py --checkout <dir>` checks the claim itself against local checkouts: the commit exists, the package exists at that commit, and its `VERSION` there is the version the adapter declares. It reports `BEHIND` when the checkout has moved on, which is a re-pin to consider and not an error. It never fetches; without a checkout a pin is `UNVERIFIED`. Run it with `--require` before a release. For IEPE it also compares the `.iepe/protocol-reference.json` that `init-project.py` writes with IEPE's own `schemas/protocol-reference.schema.json` at the pinned commit, For EQP it compares the dispositions an FPB qualification record may carry with EQP's attestation schema at the pin. A re-pin that changes either reports `DRIFT` instead of passing on a version match alone.

A new ESP instance starts under the pin the `esp-rcp` adapter declares; `init-project.py` reads it from the adapter.

## State mappings

Where a pinned protocol lets a project define its own states but requires each to map to a canonical one, the adapter records the mapping in `mappings.states`. ICP requires this (section 5.1), so the `icp` adapter maps every state of the FPB interaction contract, and validation fails when the contract schema gains a state the adapter does not map.

## What the FPB records are not

The FPB qualification record is a reduced projection of the EQP qualification attestation, and the FPB interaction contract is an instance record with a subset of ICP's top-level fields. Neither validates against the upstream schema. Each adapter says so under `unsupported`.

IEPE is the primary operating adapter. EQP qualifies evidence, ICP governs consequential interaction contracts, ESP/RCP govern external-state obligations, and SES/SSS/SPS govern semantic publication. ACP remains the authorization boundary for protected effects.

Generated context may summarize adapter records but never becomes their authority. An installed project's context carries only the adapters it selected; see `CONTEXT_COMPILATION.md`. A protocol re-pin is a compatibility event and may require re-qualification.

Runtime checks are deliberately separate from the adapter declarations:

- `.agents/bootstrap/scripts/validate-qualification.py` validates EQP qualification records and refuses unsupported `QUALIFIED` outcomes.
- `.agents/bootstrap/scripts/validate-interaction-contract.py` requires ACP authorization, idempotency, recovery, and receipts for protected ICP effects.
- `.agents/bootstrap/scripts/recipient-status.py` derives RCP status from an explicit as-of date.
- `.agents/bootstrap/scripts/validate-semantic-surface.py` refuses SES/SSS projections that lack source provenance, collapse access states, or leak renderer/domain authority.
- `.agents/bootstrap/scripts/check-protocol-integrity.py` checks project manifests and JSONL records without mutating them.

For existing projects, `.agents/bootstrap/scripts/reconcile-project.py` reports canonical documents, missing records, adapter pin drift, declared unsupported features, context freshness, authority conflicts, and recommended migration steps. Its first pass is read-only; it does not install an adapter or rewrite a source document.

These checks do not promote work. They establish that a record is structurally and procedurally eligible for the authority that must still make the decision.
