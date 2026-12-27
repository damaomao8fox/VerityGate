# OracleManifest/v1 and incremental VerdictLedger/v1

The ordinary v2 case runner and old requirement coverage fields are unchanged. A new run freezes the rule inventory, exact selected case versions, approved source digests, input/expected digests, comparator version, required action and evidence references, and registered target/ExecutionPlan digest. Old runs with no capture remain LEGACY_NOT_COLLECTED; no later database version is presented as their original oracle.

## Operator contract

An optional requirement field `oracle_contract` can explicitly declare independent semantics, e.g.:

```json
{"schema":"shipready.oracle-contract/v1","source_kind":"approved_spec","comparator_id":"shipready.case_assertions","comparator_version":1,"required_evidence":["functional_assertion","client_trigger"],"unit":"count","precision":0,"timezone":"UTC"}
```

Use the existing `shipready.scenario-oracle/v1` text form in the independent expected field. The source text/paragraph/line span and expected examples are supplied independently by the operator, never derived from the product's actual results. The recorded source kind (approved spec, independent vector, independent reference calculation, invariant) and local approver alias are operator declarations, not independently verified identity or provenance. The registered comparator replays exact typed values or the existing text-contains semantics; unit/precision/timezone metadata does not imply hidden conversion or tolerance. Missing/redacted/truncated or mismatched evidence cannot be reclassified as an actual measured failure.

Explicit machine rules must be approved with a short `approver_ref`, bound to the generated case and requirement version. Approval, enqueue, and start validate the active version, source digest and immutable approval receipt. Rule versions are not rewritten. Existing manual cases with old references keep running by the original policy; the new ledger marks unbound legacy cases unknown.

## Coverage and reviews

The current preview and frozen run progression are separate from legacy coverage. Stages count unique registered rules: known, independently expected, approved case mapping, all required client actions observed, all required evidence available, and all independent assertions passed. One confirmed failure persists even when another required assertion lost evidence. Every numerator and denominator is explicit; no sample means unknown, not 100% coverage.

Use `GET /api/v2/knowledge/projects/{project_id}/coverage?revision=...&run_id=...` for the additive progression. The normal run view provides the read-only verdict ledger. To record a second opinion, use `POST /api/v2/knowledge/projects/{project_id}/verdict-ledger/review` with only `{"revision":"...","run_id":"...","approver_ref":"QA01"}`; the server rechecks and appends. List and read the historical receipts via GET .../verdict-ledger/reviews and .../verdict-ledger/reviews/{record_id} with the exact revision and run query. The stored digest and cross-scope checks protect the historical snapshot; current evidence may differ. No GET appends receipts.

## Operation-key invariant boundary

The separate registered `shipready.operation_key_uniqueness` comparator accepts only an explicitly approved 0 → same key unique one record → another key new separate record contract. Its `operation_key` names two synthetic keys and the approved counts, and `allowed_delay_ms` pins the observation window. It requires independently verified phase evidence for empty baseline, two distinct observed attempts, independent readback after the approved window, reopened detail's logical ID, new observed attempt and final independent readback. Same key and new key must use independently scoped causal references; server self-report or HTTP 200 cannot satisfy this contract.

The pure comparator has synthetic positive and negative controls only. No live owner-target or independent write/readback adapter is signed by this change. Operation-key and other independent-readback contracts stay BLOCKED for ordinary generated execution. This is not proof of a real persistence, permission or idempotency result.

Storage changes strictly add private review-receipt and verdict-review tables. No existing definitions, run verdicts or evidence bytes are overwritten by projection/review. Disable the added sections/hooks for rollback; archive added append-only audit tables before any migration cleanup; do not restore over historical product data.
