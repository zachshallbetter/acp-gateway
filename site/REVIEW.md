# ACP site review

This review covers the local Overview, Install, Coverage, and Docs pages. The source check used the gateway checkout, the bootstrap tag `v0.7.3`, the staging design, and the November 20 review reference. The Judgment Machines site and authored-prose and digital-presence protocols informed the presentation. The review PDF's check-of-record proposal remains on hold.

| Claim | What the review established |
| --- | --- |
| Browser merges, cloud sessions, and other routes are gated | Coverage depends on the caller. The November 20 reference documents the local hook boundary. The current routes and production configuration were outside this local review. |
| Policy activation requires a redeploy | The owner command writes a signed document through the admin path. The gateway enrollment reference describes both hosts loading it. Activation in production was outside this review. |
| Production has one endpoint, or failover works for every route | The hardening record documents Railway and Vercel. The pinned client documents the conditions for retry and failover. Availability and failover for a specific outage need deployment evidence. |
| The Install flow is verified end to end | The guide uses commands from bootstrap v0.7.3 and the gateway source. The install and enrollment sequence was reviewed against source. The tagged client help confirmed the setup flags. Credential use, policy writes, and production onboarding were outside this review. |
| The staging executor can verify a migration and safely retry | The release example is fictional. Runner, observer, and retry reconciliation are design work. Staging implementation and pilots remain on hold. |
| The docs library is a production snapshot or ready to publish | The library reads local checkouts and pinned releases. The dates shown identify source commits. Some sources are private or unpublished, and public release rights and scope remain unverified. |
| ACP produces verified savings, universal enforcement, or independently audited results | No evidence in this review supports those claims. |

Source references include [gateway enrollment](../docs/OPERATIONS.md#enrolling-a-repository), [production hardening](../docs/PRODUCTION_HARDENING.md), and [the staged execution design](../docs/STAGING_EXECUTOR_SPEC.md).
