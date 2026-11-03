# Project policy proposals

Place unsigned project policy proposals in this directory and submit them through
a reviewed pull request linked to a policy-proposal issue. The
`ACP policy proposal` workflow calls the reusable validator in
`.github/workflows/validate-policy-proposal.yml`. It validates each changed
JSON file against ACP's current policy parser and the required protected-action
baseline using read-only repository permission.

Another repository can call the reusable workflow from a pull-request workflow.
Pin `uses:` to a reviewed ACP commit or release tag and pass the same ref as
`acp_ref`:

```yaml
jobs:
  validate-acp-policy:
    uses: zachshallbetter/acp-gateway/.github/workflows/validate-policy-proposal.yml@<reviewed-acp-ref>
    with:
      acp_ref: <reviewed-acp-ref>
```

The calling workflow should run for pull requests that change
`policy-proposals/**/*.json`; repository owners can require its resulting check
through their own ruleset. The check validates a proposal only and is not an
ACP authorization decision.

This directory is a proposal record. Merge does not alter ACP's active signed
registry, grant an exception, or authorize an action. An ACP operator must
compare the proposal with the live platform baseline, approve and sign the exact
version using the ACP-held signing key, and activate it through the protected
release path. Do not add secrets, signed production policy, exception grants,
or recovery authorizations here.
