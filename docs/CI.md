# CI without hosted runners

ACP can stand in for hosted CI. A project's own gate runs locally or on an
internal runner, ACP records the result against the exact tree it tested and
posts it to the pull request as a check run, and a signed policy can require a
passing result before a production merge.

## Local gate reports

A repository's pull requests can carry the result of a local gate instead of a GitHub-hosted run.
After the repository's documented gate passes or fails through the build register,
a lane, a coordinator or the owner sends it with their own credential (the shared bearer is refused):

```json
POST /internal/ci-report
{"repository": {"owner": "example-org", "name": "example-repo"}, "ref": "refs/heads/feature", "sha": "<40 hex>",
 "gate": {"command": "cargo test --workspace", "exit_code": 0, "duration_seconds": 412.5,
          "log_sha256": "<64 hex>", "machine_id": "<host>", "receipt_id": "<register receipt>"}}
```

ACP checks that the credential covers the repository, that an active policy governs it, and that `sha`
is the head of `ref` on GitHub (`REVISION_MISMATCH` otherwise). It cannot check the run itself, so the
record and the check name who reported it. A result is keyed by what was tested: the commit's **tree**
(read from GitHub, never taken from the caller), the gate (`gate.name` from `.agents/project/ci.json`, else
the command) and `gate.toolchain_sha256`, a digest of the declared toolchain. A squash merge or a
rebase with the same tree is the same result, so it is answered from the record (`replayed: true`) and not
run again; a toolchain change is a new result. One append-only row is kept per key (`ci_reports`), and a
different exit code for the same key is refused (`CI_REPORT_CONFLICT`) unless the failure was
[set aside](#setting-a-failure-aside).
`GET /internal/ci-results?owner=&name=&tree=&gate=&toolchain=` answers whether a pass exists, which
`acp gate` asks before it runs. ACP then posts one completed
`ACP local gate` check run through the checks-only App (see [GITHUB_APP.md](GITHUB_APP.md)); without it, or when
GitHub does not answer, the answer says `check.posted: false` and the same report posts it later.

## Internal CI jobs: ACP schedules, runners run

ACP queues a project's gates (`.agents/project/ci.json`) as jobs for internal runners:

- **Queued** when a pull request opens, reopens or is marked ready and its `hosted_build` decision is `ALLOW`
  (the `pull_request` gates; a failure to queue never changes the decision); before a merge; or by
  `POST /internal/ci-jobs/enqueue {repository, ref, sha, reason}` from a lane, coordinator or the owner for a branch
  head. One job per repository, commit and gate. A gate that already passed on the commit's tree and toolchain is
  not queued, and a newer commit on the same ref cancels the older one's queued jobs.
- **Claimed** by a runner (`POST /internal/ci-jobs/claim {labels, tools}`): the oldest job whose `runner` is one of
  the credential's labels, whose `requires` the runner's tools cover, in a repository the credential covers. The
  lease is the gate's timeout plus five minutes; an expired lease returns the job to the queue, and a third loss
  fails it (`RUNNER_LOST`). A `pull_request` job nobody needs any more is closed instead of handed out:
  `ALREADY_PASSED` when its gate has passed on that tree since it was queued, `PULL_REQUEST_CLOSED` when GitHub
  lists only closed or merged pull requests for its commit. If GitHub can't answer, the job runs. Queuing the same
  commit again reopens it. `pre_merge` and `release` jobs always run.
- **Cloned** with the runner's own Git access, or, for a credential issued with `--clone acp`, with the claim's
  `clone: {token, expires_at, repository}`: a GitHub App token that reads the contents of that one repository and
  expires within the hour (`https://x-access-token:TOKEN@github.com/OWNER/NAME.git`). ACP audits that it issued one
  (`CI_CLONE_TOKEN_ISSUED`), never the token. A job whose repository the App cannot read stays queued and the
  runner gets the next one; with no other job the claim answers `CLONE_NOT_COVERED`.
- **Checked** by that runner while it runs (`POST /internal/ci-jobs/state {job_id}`): `run: false` means the job
  was cancelled or its lease ran out, and the runner stops the gate and reports nothing.
- **Reported** by that runner through `POST /internal/ci-report` with `gate.job_id`. The commit, tree and gate are
  the job's, the result is recorded as `source: run`, the check says it was run by ACP's runner, and the job is done.
  A result refused as `CI_REPORT_CONFLICT` also ends the job (`outcome: conflict`), so it is not run again.
- **Runner credentials** are issued by the owner: `scripts/policy-admin.py caller NAME --kind runner --label linux
  [--label gpu] [--clone acp] --repo OWNER/* --apply`. A runner credential reaches only claim, the job check, report, the
  results lookup and the log upload.
- **Superseded** when a lane, coordinator or the owner reports a result for a branch head: that branch's queued
  jobs for older commits are cancelled (`cancelled_older` in the answer).
- **Cancelled** by a lane, coordinator or the owner: `POST /internal/ci-jobs/cancel {repository, job_ids}` drops up
  to 50 queued or claimed jobs of one repository (a merged branch, a renamed gate). A runner still holding a
  cancelled job gets `JOB_NOT_CLAIMED` when it reports, and an expired lease never requeues it.
- `GET /internal/ci-jobs?owner=&name=` lists a repository's jobs.

## Logs and history

- **Upload.** After reporting, whoever reported the result sends its log:
  `POST /internal/ci-logs?record_key=<from the report>` with the log file's bytes as a `text/plain` body, at most
  4 MiB. ACP accepts only the exact bytes the result's `log_sha256` names (`LOG_DIGEST_MISMATCH` otherwise) and only
  from the same caller (`NOT_THE_REPORTER`). It redacts anything shaped like a credential, then stores the log in a
  private Vercel Blob store that deletes it after 30 days (the store's own TTL). The `ci_logs` row keeps the
  location, the stored digest, the byte counts and how many redactions were made. A larger log isn't kept; the
  result stands without it.
- **Redaction.** ACP's own secret values; GitHub, AWS, Slack, npm, Stripe, Anthropic, OpenAI and Blob tokens;
  JWTs; private key blocks; credentials in URLs; bearer tokens; and the value of any `KEY=value` or `KEY: value`
  whose name contains TOKEN, SECRET, PASSWORD, API_KEY, PRIVATE_KEY, ACCESS_KEY or CREDENTIAL. Each becomes
  `[redacted]` or `[redacted:<kind>]`.
- **Read.** `GET /internal/ci-logs?record_key=[&tail_bytes=]` returns the redacted log (its last MiB by default)
  with `log_sha256` (the record's) and `stored_sha256` (what was stored, checked on every read). Lane, coordinator
  or owner credentials that cover the repository. After 30 days it answers `available: false` and says the log was
  deleted.
- **History.** `GET /internal/ci-runs?owner=&name=[&sha=]` lists results newest first: gate, commit, conclusion,
  duration, time queued, the job's reason, who ran it on which machine, the check run and the log, plus jobs still
  queued, running or lost.
- **Health.** The posture report's `ci` section gives each repository's results over the last 7 days, pass rate,
  median queue time and slowest gates.
- **Flakes.** A result is never overwritten, so a gate that failed and then passes on the same tree is refused with
  `CI_REPORT_CONFLICT`, `flaky: true`; the failure stands.
- **Where.** Only the Vercel endpoint holds the Blob credential (`BLOB_READ_WRITE_TOKEN`); elsewhere uploads and
  reads answer `LOG_STORE_UNAVAILABLE`.

## Setting a failure aside

A failure the machine caused (a wrongly set up runner, say) would otherwise block its tree for good. The repository's
coordinator or the owner can set that one result aside:

```json
POST /internal/ci-results/set-aside
{"record_key": "<from ci-runs or the report>", "reason": "The runner's temp folder was not writable; fixed."}
```

- The failure keeps its row and stays in `ci-runs`, marked `set_aside: {by, at, reason}` (the `ci_result_set_asides`
  table, append-only), and an event records it (`CI_RESULT_SET_ASIDE`). It still counts in the health figures.
- It never counts as a pass. The gate must run again: the tree's finished jobs for it can be queued once more on the
  same commit, and the next result is recorded beside the old one, under its own key. The failing check stays on
  GitHub until then.
- Lanes, runners and the shared bearer are refused (`COORDINATOR_REQUIRED`), as are a pass (`RESULT_PASSED`) and a
  second attempt (`ALREADY_SET_ASIDE`). A flaky gate is not a machine failure: fix what makes it vary.

## Required CI before a production merge

A repository's signed policy can require CI to pass on the tree being merged:
`scripts/policy-admin.py require-ci OWNER/NAME --gate fast --gate full [--source run] --apply` sets
`required_ci: {gates, sources}`. `sources` says which results count: `run` (an internal runner), `reported`
(`acp gate`), or both (the default). `--remove` drops the requirement. For a
`production_merge` of a governed repository with `required_ci`, ACP reads the head's tree and `ci.json`, then:

- `ALLOW` continues to the usual merge checks when every required gate has a passing result, from an accepted
  source, for that tree and toolchain. A squash merge or rebase with the same tree needs no rerun.
- `DENY CI_FAILED` when a required gate's newest result on the tree failed and was not set aside.
- `REVERIFY_REQUIRED CI_PENDING` (`retry_after` 60) when a required gate is queued or running. A missing gate is
  queued then as a `pre_merge` job for internal runners.
- `DENY CI_REQUIRED` when a required gate has no accepted passing result and none is pending or can be queued:
  `ci.json` at that commit doesn't have it, the commit's job for it already ended without an accepted pass,
  or only a result from a source the policy doesn't accept exists.
- `REVERIFY_REQUIRED CI_EVIDENCE_UNAVAILABLE` when the tree can't be read.
