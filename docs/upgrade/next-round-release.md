# Cloud iteration release qualification and rollback

Base: `a91057e10405519cc6a0cad36d83ded08dc0b868`. This increment was
developed independently with seven agents (including independent QA). The
operator chose cloud-first; Windows-specific fixes and qualification are deferred.

## Features and independently measured results

- Project profile: static HTML/JS, Vue/Vite, React/Vite, FastAPI and Express
  candidates, controls/routes/entry/configuration gaps. No imported source
  execution, installation, or implicit target probing.
- Scenario generator: explicit approved structured independent oracle, ranked
  previews, draft-only materialization, per-service-run isolation confirmation,
  version/rule checks at approval and run. Exploring unknowns does not establish
  incorrect business results.
- Evidence chain: observed client events, verified evidence identities and hashes,
  self-reported backend spans, static candidates, and uncertainties remain
  distinct. Opt-in trace summary is separate from functional evidence.
- Source graph: static route and dependency candidates, parent-snapshot changes,
  source-scoped regression suggestions. No source coverage or causality claim.
- Model modes: LOCAL_QWEN, CODEX_CLI, SOL_AGENT, OFFLINE; queue/status and guarded
  worker completion/decline, process cancellation and bounded outputs.
- Environment self-check: read-only API and explicit local probe. Existing data,
  model configuration and launch interfaces remain intact.

Linux frozen candidate: **246 tests passed, 150 subtests passed, 0 failed,
0 skipped** (247.64s, real browser/loopback gates explicitly enabled). Vite
production build and Node 6/6 passed. Seven real sandboxed Chromium UI suites
passed using their actual entrypoints (V2 workflow, authorization race, backend
coverage, runtime timeline, project profile, scenario generation, source graph).
Two initial harness invocations via module name failed to resolve sibling
imports; rerun using documented script entrypoint passed. These were not
product failures.

Independent blind QA: 20/20 project/version imports (including source-only
controls); six families, 69 original executions: 40 normal PASS, 8 seeded
fault cases FAIL, 21 native form BLOCKED. The old platform had 12 normal-case
false positives in this same original set. Original defect-case discovery is
8/12 (66.7% with blocked failures retained); do not inflate the denominator.
A separately declared JS programmatic-control alternative, 21 executions,
gave 17 normal PASS and 4 seeded faults FAIL. Combining executable original
cases and explicitly separate controls yields 57/57 normal controls PASS,
12/12 failed-case discovery, 11/11 defect types, 23/23 corrected controls, no
false business reports; it is NOT the original set's success rate.
Supported failing sample file Top3 11/11 (base 10/11); symbol 10/11; precise
shared-impact recommendations 2/2 (base 0/2, broad fallback 2/2).
Self-acceptance used separate running VerityGate verifier and target, isolated
DBs and independent assertions: normal A and restored C PASS, deliberately
faulted report B FAIL. The report mutation is a controlled self-test, not a
claim that this fault existed in the real release.

Real product issue discovered: browser security sandbox blocks native form
submission before the app's submit hook can run. The runner used to record
the click and falsely judge business output. New classifier reports BLOCKED
with evidence before clicking a native submit-capable associated control;
type=button remains executable. No security sandbox was relaxed. The
limitation remains: native form flows are not yet verified in this sandbox.

Two actual GPT-6.2 SOL Agent calls on one approved synthetic order fault:
T3 diagnosis correct (actual 1624, expected 7135, difference -5511), T4
strictly accepted a precise arithmetic replacement and tested in isolated
source copy. Three recalculation cases PASS after patch; separate discount
boundary remains FAIL, unchanged. Patches were not applied to user projects.
T3's original service interrupted, a byte-identical verified preview recovery
submitted the same unmodified response without another model call. T3/T4
dispatch/receipt compatibility rechecked on frozen candidate; model identity
not automatically attested by the external worker interface. 1 diagnosis/1
patch sample is not general accuracy. Qwen not tuned or called; local cloud
Codex CLI incompatible with required isolation flags, BLOCKED without bypass.

## Known limitations

- Real third-party production project qualification not complete; blind fixtures
  are independently authored synthetic applications, plus actual VerityGate.
- Native form submission is blocked, not business failure. Network fault
  injection, automatic destructive operations, complex dynamic paths and
  arbitrary project startup remain unsupported/explicitly unknown.
- Playwright callback delivery may lag across steps in both the prior and
  candidate version; event step context does not establish action causality.
  Original strict timing test retained; this full run passed.
- Backend spans are voluntary self-reports, not confirmed code coverage or
  causal trace. Runtime/source binding gap for registered services preserved.
- Node/TypeScript parser absent from minimal runtime environments means JS/TS
  structural profile is partial, not full support. No Windows/Docker results
  inferred from Linux tests. Direct SOL CLI on Windows was not retested here.
- Model job credentials remain local; local CLI/worker systems cannot be used
  to export credentials. No model-provider fallback and no unauthorized
  source or data sending.

## Install and rollback

This increment does not add, drop, or alter database tables. New draft metadata
and work-order status fields use existing storage. The legacy start scripts
are retained with no new Windows-specific changes. Python 3.12, pinned
requirements, Node >=20.19 and installed sandbox-capable Chromium remain
required. Source archive includes a production frontend build.

Before an authorized live upgrade, stop the current workbench normally; keep a
local copy of the old source and a consistent stopped-process backup of its
configured data directory (including SQLite sidecars, snapshots, evidence and
history), configuration and local models. Do not copy credentials or data into
Git. Validate the archive file hashes and compare current local modifications
with the known baseline; do not overwrite conflicting user changes. Overlay
only validated source files and the new frontend build; preserve all user's
actual configuration, dependencies and data. Start an isolated instance with a
disposable data directory and verify health before starting the normal instance.

For rollback, keep the post-upgrade data untouched in its own backup. Restore
the prior release source and its matching pre-update data snapshot separately.
Do not overwrite history created after upgrade; do not execute newly generated
case definitions in an older runner because its new isolation/approval guards
are absent. Export/review those cases if moving them backward. Stop both
instances before switching directories; do not delete lock files to bypass
ownership. Older data remains available for review. Test Windows-specific
startup, permission and temporary-resource handling when the owner is online.

The final source package contains no live user data, credentials, models,
runtime logs, dependency directories or hidden QA oracle. Git patch excludes
generated build output and private deployment manifest, preserving the existing
repository policy. Exact build/source bytes are hash-listed in the archive.
