# Next cloud iteration: frozen baseline and contracts

Baseline remote `a91057e10405519cc6a0cad36d83ded08dc0b868` (main).
Release archive SHA-256 `42cd3e266231016444da32167fba07a82294b9e68cb29432322b2d6adfbda934`.
The independent, verified source archive is preserved; candidate work is a separate tree.
Previous independent Linux QA: 203 tests with 148 subtests; Windows reports have distinct
scope and are not interchangeable. Windows-only compatibility work is deferred until the
operator is online. Cloud execution retains browser sandbox and separate temporary DBs.

## Interface boundaries

- Agent 01: app/router integration, front-end navigation and types, environment report,
  common release packaging and rollback. No automatic credential reads/model probes.
- Agent 02: additive unified model status, existing local/CLI/leased-work-order dispatch.
  Distinguish platform dispatch/worker submissions from verified actual model calls.
- Agent 03: static project profile bound to project/revision and content digest;
  candidate features/routes/forms are **not** business requirements.
- Agent 04: scenario preview and ordinary unapproved case drafts, based on approved rule
  and independent oracle; exploratory scenarios cannot cause a business failure.
- Agent 05: bounded trace and timeline, direct client observations vs self-report vs
  static relations vs uncertainty; opt-in inclusion in a model request, no causal claims.
- Agent 06: static source graph and bounded impact/retest candidates; preserve strict
  before-match, source version and evidence guards.
- Agent 07: isolated blind test set; never contributes to production code or reveals
  frozen oracle to development agents. Self-acceptance uses separate running verifier and
  target, separate data directories, independent input/output criteria.

New read-only routes: `/api/v2/environment`, `/api/v2/models/status`,
`/api/v2/projects/{id}/revisions/{revision}/profile`,
`/api/v2/projects/{id}/revisions/{revision}/scenarios`,
`/api/v2/projects/{id}/revisions/{revision}/source-graph`,
`/api/v2/runs/{id}/runtime-timeline`. Draft writes use existing case storage
and require review prior to execution. Existing API and DB tables remain authoritative.

Environment checks run on the instance only; GET checks never start external programs,
make requests or write test files. Explicit CLI `python -m veritygate.environment_check --probe --port 0 --data-dir <isolated-existing-dir>`
checks node, Chromium sandbox and temporary file readback. It does not probe model
connectivity. Reports distinguish PASS, FAIL, BLOCKED, SKIPPED, UNKNOWN; presence is
not runtime proof and insufficient evidence is not a business failure.

Do not merge or push partial/failed work; preserve evidence and clearly document
remaining blockers. No user project, credentials, historical records or model files are
copied into the cloud or release. No automatic modifications to a target application.
