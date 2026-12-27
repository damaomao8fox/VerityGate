# V4 independent operation-key readback

This additive registry supplies the three independent read phases of a
seven-phase operation proof. It does not replace V3's one-group readback,
approve an owner project, start a target, use a user account or invoke a
model. The production owner lane remains conditional on a genuinely approved
runtime, fixed build, independently qualified environment and trusted reader.
The tests described here use synthetic isolated targets only.

## Trusted controller contract

Use `OperationReadbackRegistry(private_dir)` from
`shipready.independent_readback`. The directory must already exist in the
controller's isolated storage, with its real path and (on POSIX) owner-only
mode. Do not accept a directory, reader, approval flag, registered receipt or
manifest from a public request or from the tested service. Windows
cross-account private ACL qualification was not performed by this module.

The trusted controller freezes scope
`project_id/revision/run_id/case_id/case_version/plan_digest/rule_digest/target_build`
and the approved ordered digest tuple `(K,K2)`. Register exactly one actual
independent read adapter with:

```python
registry.register_reader(reader_ref, scope=scope, key_digests=(K, K2),
                         reader=approved_readonly_reader, authorized=True)
session = registry.open_session(
    reader_ref, scope=scope, key_digests=(K, K2),
    allowed_delay_ms=frozen_delay, deadline_ns=controller_monotonic_deadline,
    predecessor_resolver=trusted_client_registry.resolve,
)
```

The synchronous reader is invoked once per allowed stage and must read both
keys in **one independent read snapshot/transaction**. Within that invocation
call `new_snapshot_id()` exactly once, then return
`KeyedSnapshot(snapshot_id, (KeySnapshotGroup(snapshot_id,K,ids_for_K),
KeySnapshotGroup(snapshot_id,K2,ids_for_K2)))`; each ID tuple contains only
stable non-sensitive synthetic/pseudonymous result digests. The fixture uses
a separate SQLite readonly connection and one SELECT for both groups; an
owner reader must be independently qualified for its actual read model. A
minted snapshot ID is not itself evidence that an arbitrary callback is a
trusted independent transaction. No raw key, row, credential, SQL, HTTP body
or login state belongs in the artifact.

`capture("before")` precedes actual writes. After the actual distinct
same-first/same-second client witnesses are verified, call
`note_predecessor(same_second_observation_id)` and
`capture("repeat", causal_after=same_second_observation_id)` at the approved
measurement boundary. After actual detail/new-operation witnesses, likewise
note new-operation and capture `new_key`. The trusted resolver rereads the
original client artifact; the registry checks both predecessor phases,
scope, exact earlier read reference and identities again. A window begins
with the reader controller's first verified receipt, and the actual read
must begin after the approved delay and finish before the local deadline.
No cross-clock time inference. Earlier intact but incomplete snapshots are
retained as PARTIAL; a missing or invalid stage is not retried or promoted.

Each successful capture returns a receipt with stable evidence ID/digest,
stage, observation ID and snapshot ID. The controller stores only exact
`{evidence_id,evidence_digest}` phase references in its trusted run record.
The registry stores append-only private scope/session reservations, snapshot
reservations, canonical raw evidence and separately sealed registration.
The evidence pins the SHA-256 of the registration core, including the fixed
keys, scope, actual snapshot ID, prior read and checked client anchors,
reader reference, receipt clock and approved window. Snapshot identity is
minted within the active read callback, so even a never previously used
cached snapshot is rejected. One fixed scope cannot open a second session
after restart, including after an unsuccessful read. A partial file,
missing registration or orphan artifact supplies no proof.

Read-only historical verification opens a fresh registry of the existing
directory and calls:

```python
verified = registry.verify(
    receipt.evidence_id, scope=scope, stage=receipt.stage,
    key_digests=(K, K2), causal_after=previous_observation_id,
    evidence_digest=receipt.evidence_digest,
    predecessor_resolver=trusted_client_registry.resolve,
)
```

The expected digest is from independently trusted run storage. The registry
does not invoke a reader or target during verify, and never accepts a
service-provided independently-verified flag or computed PASS. It rereads
actual private bytes, registration and required reservations, then recursively
rechecks the previous read and both actual client predecessors. Proof
acquired in time remains historically verifiable after expiry; new
measurement cannot. Any changed/missing/cross-scope artifact is unknown.
The resulting OperationObservation/v1 row carries both digest groups,
group snapshot identities, window completeness/elapsed and the exact
previous observation. The V4 role03 comparator, not this registry,
determines whether the approved business invariant holds.

`runtime_events.get_operation_observations_view` is an internal-only
read projection using role03's trusted prefix verifier. It returns verified
scope/phase/receipt/clock metadata and explicit predecessor relationships,
not the key/record digest arrays or a business verdict. Its closure and
metadata refs are supplied by trusted root startup/storage; no new public
submit route or arbitrary registry/source input is enabled. Ordinary legacy
`/observations-v1` remains the trace-only projection.

## Synthetic regression and limitations

```sh
SHIPREADY_CHROMIUM_EXECUTABLE=/path/to/sandboxed/chromium SHIPREADY_REQUIRE_BROWSER=1 \
python -m pytest -q -ra tests/test_operation_readback_v4.py tests/test_observation_v1.py \
tests/test_observation_lab.py tests/test_runtime_timeline.py
```

The new A/B/C real loopback HTTP controls and A/B real browser JS controls
use an isolated synthetic app. The browser is sandboxed, offline and
intercepts only an approved loopback fixture origin/path/method set. Actual
JS clicks, HTTP request/response bytes and visible state are observed. The
same-total wrong-key B keeps both logical records under K even after the new
K2 request, while A/C produce one record per key. Three actual independent
grouped SQLite readonly snapshots distinguish this without trusting totals
or application self-report. Product-native forms, real login, owner
AutoTest and general owner database access are not claimed.

Negative fixtures check a stale cached snapshot, mixed snapshot IDs,
wrong keys, malformed record digests, service self-report, scoped client
predecessor identity, unrelated versus same clock order, exact digest
readback, changed/deleted registry/evidence/client proof, cross-run/target
scope, elapsed window/expiry before and during read, single-session replay
and private path. Historical evidence is reread with its test HTTP target
stopped. Existing public V3 barrier-controlled race/persistence and
operation/trace negatives remain. These synthetic checks are not independent
holdout or real owner trial scores, Windows sign-off, or permissions to
release to the main branch.
