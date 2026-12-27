# V4 qualified owner operation integration

## Default deployment remains disabled

The normal ShipReady CLI uses `create_app()`. It has no qualified owner runner
or independent owner reader. The normal strict browser lane retains
`form-action 'none'`, Chromium sandbox and origin guards; the existing
approved API replay lane remains separate. Neither a preview, a caller's role
label, a target POST response, nor a freeform worker submission enables the
owner lane. Owner requests without actual local qualification return a
structured 409 and do not queue or run target actions.

The optional **local trusted embedder** API takes an `OwnerBindings`
instance containing these concrete objects: `OwnerTargetRuntime`,
`OperationReadbackRegistry`, and a local `reader_ref_for(manifest)` resolver.
There is no HTTP API to register these objects, provide a read URL/query,
submit a verdict, or bypass the isolation check. The runtime must already have
independent, freshly verified system isolation and exact local operator
approval for a fixed build, case version, role, permitted origins, action plan
and rule. The independent reader runs outside the write path. DRILL
registrations and simulated isolation are never an actual owner pass.

For a genuinely configured deployment, an explicitly approved single owner
case can be requested by:

```json
{"execution_lane":"OWNER_TARGET","project_id":"registered-project",
 "revision":"fixed-revision","case_ids":["approved-case"],
 "case_versions":{"approved-case":1},"role_ref":"role_<registered-32-hex>",
 "confirm_owner_isolated_target":true}
```

The fields above select pre-enrolled identities only. The role and target
must match the sealed registration, and the rule must still be approved.
Generic case/runtime approval remains blocked if the genuine registry is
absent or stale. No credentials, raw proof, supplied status, or reader is an
accepted request field.

## Seven-stage operation

A frozen owner operation manifest binds project, revision, run, case/version,
rule and plan digests, qualification and build. Queue start and the guard
before each phase recheck current registration and approved rules, run active
state, and plan expiry. The independently enrolled reader captures the two key
record digest arrays in one snapshot for before/repeat/new_key. The isolated
owner runtime dispatches only actual qualified client phases and consumes
one ordered challenge. Detail must carry a matching pseudonymous logical ID.
The comparator distinguishes same total but wrong key ownership, duplicate
and missing writes; missing data, mixed snapshots, out-of-window reads,
uncertain provenance, scope mismatch and canceled runs are not business
PASS. Once a task is canceled a still-running worker cannot start any further
target actions. An already-started authorized action cannot be undone.

Persisted run data includes the frozen manifest, bounded phase proof references
and recorded outcome only. Independently sealed registry bytes live in the
private proof store. Read detail and list views reverify current owner proof
from trusted local registries; if a previously measured conclusion cannot be
rechecked, the current result becomes UNVERIFIED while the recorded status is
preserved. No automatic owner retries, model calls or source modifications.

## Constraints and remaining environment gates

The real external owner deployment requires an independent default-deny
system-level network environment, synthetic user/role accounts, isolated test
database and approved virtual devices with exact build and independently
readable expected source. No such deployment has been established in this
iteration. The owner protocol, independent readback and trusted runtime
integration are tested as separate synthetic/negative controls. Neither a
fixture adapter nor a successful local approved API replay is an AutoTest
acceptance result.

`frontend/qa/project_profile_ui_smoke.py --origin-audit <new output.json>`
runs blank/local-minimal/profile/controlled-negative browser contexts, keeps
the real strict origin guard and records separate build, independent HTTP,
browser HTML and DOM hashes, normalized attempted origins and counts of a
real live unauthorized test receiver. An unexpected origin or HTTP-layer
mismatch is HOLD, not automatically attributed to an AV process. The default
profile UI smoke stays strict. This local diagnostic cannot replace a clean
Windows host or a separate Windows account ACL/symlink check.

Rollback: stop/cancel tasks; revoke affected qualified runtime/reader
registration; preserve owner proof/registry and history. Run prior stable code
only against a compatible stopped backup or separate data store. Owner
operation records/registries are additive, not a migration of old verdicts;
the old runner must not execute new operation rules. Main remains 5011917
and V3 the approved isolated development baseline until independent gates pass.
