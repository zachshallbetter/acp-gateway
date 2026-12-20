# The GitHub App: ACP Agent Control Plane

<img src="../github-app/logo.png" alt="ACP Agent Control Plane" width="96" align="right">

The gateway reads GitHub through one GitHub App. Agents never hold its key; they
hold a gateway bearer token, and the gateway mints short-lived installation tokens
on their behalf. One kind leaves the gateway: the read-only, one-repository clone token that a CI runner
issued with `--clone acp` receives with each job ([CI.md](CI.md)).

| | |
|---|---|
| Name | **ACP Agent Control Plane** (`acp-agent-control-plane`) |
| Why not plain *Agent Control Plane* | `agent-control-plane` is an existing GitHub account, and an App's slug cannot collide with an account |
| App ID | 4555426 (unchanged by the rename) |
| Owner | `zachshallbetter` |
| Visibility | private — only its owner installs it |
| Definition | [`github-app/manifest.json`](../github-app/manifest.json) (GitHub App manifest format) |
| Icon | [`github-app/logo.svg`](../github-app/logo.svg) (source), [`github-app/logo.png`](../github-app/logo.png) (512×512, what GitHub takes) |
| Webhook | none — the gateway has no webhook endpoint |

The manifest is the source of truth. `gateway.APP_PERMISSIONS` is the same set
(`test_github_app.py` keeps them equal), and `GET /internal/installations` reports,
per installation, `permissions_missing` and `permissions_excess` against it — so a
grant that drifts from the definition is visible without opening GitHub.

## What it may do, and why

Every permission is **read** except three. `checks` is **write** for two check
runs: `ACP local gate` for a CI result and `ACP authorization: <branch>` for a verified capability. `contents` and `pull_requests` are **write** for one
flow the owner starts: when the owner chooses Add for a repository in ACP Console, ACP commits the
bootstrap installer's files to the `acp/bootstrap` branch and opens its pull request
([OPERATIONS.md](OPERATIONS.md#enrollment-offers)). The gateway writes nothing else to GitHub: board
writes (claims, field updates, new items) use the worker's own `gh` credentials. An installation
that hasn't accepted the write permissions still works for everything else; Add then fails with
`ADOPT_FAILED` naming the installation to update.

| Permission | Level | Needed for | Where |
|---|---|---|---|
| `metadata` | read | `GET /repos/{owner}/{name}` — the repository identity ACP verifies a claim against | `github_evidence()` |
| `contents` | read | the registered notice file, `git/ref` for a protected ref, and `compare` for fast-forward — the ref-state evidence behind every `git.protected_ref.update` decision | `github_evidence()` |
| `issues` | read | issue items on a board (title, state, labels, assignees) | `PROJECT_QUERY` |
| `pull_requests` | read | pull-request items and their review state on a board | `PROJECT_QUERY` |
| `organization_projects` | read | ProjectsV2 boards owned by an organization | `project_context()`, `project_list()` |
| `actions` | read | workflow runs per day for a governed repository — posture evidence that a build budget is being spent | `providers.github_runs_per_day()` |
| `checks` | read | check runs on a branch head, by app — what one push sets off | `providers.github_check_runs()` |
| `checks` | write | the `ACP local gate` check run on a reported or runner-run commit (#150, #158), and the `ACP authorization: <branch>` check run | `gateway.post_check_run()` |
| `contents` | write | blobs, a tree, a commit and the `acp/bootstrap` ref for an adoption the owner chose | `gateway.open_adoption_pr()` |
| `pull_requests` | write | the adoption's pull request, or the open one from an earlier attempt | `gateway.open_adoption_pr()` |
| `contents` | read | the repositories an installation can see, and whether each carries `.agents/acp/VERSION` | `gateway.enrollment_listing()` |
| `checks` and `contents` | read | whether a production CLI deploy's commit is merged (`compare`) and its check runs passed | `providers.github_release_readiness()` |

Workflow files themselves are read with `contents`. Organization Actions spend
(`/organizations/{org}/settings/billing/usage`) needs the organization's
`administration` (read) permission. It is not in `github-app/manifest.json`; the owner granted it
to the installations in AcmeProductCo and SnackStudio. Where
an installation lacks it, the posture report lists that spend as unreadable and names the
dashboard budget to set instead.

Calls that need no permission: `GET /app`, `GET /app/installations` and
`POST /app/installations/{id}/access_tokens` use the App's own JWT; `GET /user/{id}`
is public.

Deliberately **not** requested:

- `repository_projects` — that is Projects *classic*, which ProjectsV2 does not use.
- `repository_hooks`, and every webhook event — nothing here receives deliveries. A
  webhook receiver (the `github-projects` skill ships one for its coordinator) should
  be its own App with its own least-privilege grant, not this one.
- any `write` or `admin` level other than `checks: write`.

## Personal boards

No GitHub App can read a user's ProjectsV2 boards: Projects exists as an App
permission only at the organization level. A user owner is served by a classic
personal access token with `read:project`, set as `ACP_GITHUB_TOKEN_<OWNER>` on the
deployment (`ACP_GITHUB_TOKEN_ZACHSHALLBETTER` today). The App is still installed on
the user account for repository evidence — `metadata` and `contents` — which is why
`organization_projects` is not "missing" on a user installation.

## Installations

| Account | Type | Serves |
|---|---|---|
| `zachshallbetter` | User | all repositories — evidence for personal repositories (boards via the PAT above) |
| `AcmeProductCo` | Organization | selected repositories only — `Infinite-Verse`, `Infinite-Studio` (the two governed there) — plus the org's boards. Add a repository here when its policy is registered |

Install from `https://github.com/apps/acp-agent-control-plane/installations/new` (the
gateway derives this link from the App's own record, so it follows a rename).

## Configuration

| Variable | |
|---|---|
| `ACP_GITHUB_APP_ID` | the App's numeric ID |
| `ACP_GITHUB_PRIVATE_KEY` | the App's private key (PEM). A secret: never printed, logged or committed |
| `ACP_GITHUB_INSTALLATION_ID` | optional fallback; installations are discovered from `/app/installations` |

Verify with `GET /internal/app-probe?owner=<login>` (mints a token and shows its
permissions) and `GET /internal/installations?refresh=1` (shows drift).

## Bringing the existing App in line

The App was created by hand, so its settings have drifted from this definition.
GitHub has no API for editing an App's settings; do it at
`https://github.com/settings/apps/<current-slug>`:

1. **General** → name `Agent Control Plane`, description and homepage from
   `manifest.json`, logo `github-app/logo.png`. Webhook: uncheck **Active**.
2. **Permissions & events** → set exactly the table above; set `repository_hooks` and
   Projects (classic) to *No access*; subscribe to no events.
3. Each installation must **accept** the new permissions (GitHub emails the owner and
   shows a banner on the installation). Until it does, the old grant stands.
4. `GET /internal/installations?refresh=1` — every installation should report empty
   `permissions_missing` and `permissions_excess`.

Renaming changes the slug and the install URL. Existing installations and the App
ID are unaffected, so the deployment needs no change.

## Creating it from the manifest

For a new deployment, GitHub's
[manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest)
creates the App from `manifest.json` in one step: POST the manifest to
`https://github.com/settings/apps/new`, then exchange the returned code at
`POST /app-manifests/{code}/conversions` for the App ID and private key. Upload
`logo.png` afterwards — the manifest has no logo field.

## Check runs

`POST /internal/ci-report` posts the `ACP local gate` check run on the reported commit with this App's
installation token for the repository's owner, so one App on every account covers it. `checks: write` can
create check runs; it cannot read or write contents, approve a policy or touch a pull request. Until an
installation accepts `checks: write`, `GET /internal/installations` lists `checks` under
`permissions_missing`, reports are recorded and answered with `check.posted: false`, and sending the same report
again once it is accepted posts the check.

## Rotating the private key

Last rotated 2026-09-25 (current key `SHA256:zPKHPrmGF886yn0ZByo2lyEbxfVfgNWaCoOKc+l9ARs=`);
the previous key, which had been exposed in a session transcript, is deleted.

Rotate whenever the key may have been exposed — including being printed to a
terminal or transcript — and otherwise on a schedule.

1. App settings → **Private keys** → *Generate a private key* (the old one keeps
   working until you delete it).
2. `railway variable set ACP_GITHUB_PRIVATE_KEY --service acp-gateway --environment production --stdin < <new-key>.pem` — this redeploys.
3. `GET /internal/app-probe` must return `installation_token: minted`.
4. Delete the old key in App settings, then delete the downloaded `.pem`.

Generate the key in a browser that saves downloads to disk: GitHub offers each key
for download exactly once, and a key whose file was never saved can only be deleted.
Load it with `railway variable set ACP_GITHUB_PRIVATE_KEY --stdin < key.pem` rather than
`--set "…$(cat …)"`, so the PEM never appears in a command line.

Never read the Railway variables with line-oriented tools (`cut`, `grep` on the
plain listing): the PEM is multi-line and its body prints. Use `--json` and select
key names only.
