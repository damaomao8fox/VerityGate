# Observation/v1 — scoped runtime evidence

Read-only `GET /api/v2/runs/{run_id}/observations-v1?case_id=...&limit=1000`
or trusted code `shipready.runtime_events.get_observations(...)` provides
`shipready.observation/v1` records projected from exact verified run files.
This lookup neither touches the target service nor starts an executor/model.
Existing runtime-timeline and evidence endpoints remain authoritative for
visual inspection; existing run verdict/history is not changed.

Each record binds project, revision, run, case version, event sequence,
step/assertion/page/request/operation ID, receipt clock, source kind,
evidence ID and SHA-256. Optional identities are explicitly null with fixed
reason codes, not synthesized from nearby timestamps. The original trace and
necessary independently verified observation/screenshot references remain
separate. Raw paths, query, DOM text, request/response body, headers, service
span names and credentials are not copied into this metadata endpoint.
Sensitive-looking human-defined locator IDs are omitted.

- `client_observed` means the executor observed the recorded event.
- `service_reported` remains self-report, always partial as proof of actual
  independent state. A valid SDK envelope/HTTP 200 does not prove a write.
- `unknown` means required proof was not collected or cannot be revalidated.
- `independent_service_read` is reserved for an authorized independent
  readback adapter; the legacy trace projection does **not** emit it.

`COMPLETE` applies only to the row's evidence and relevant identifiers, not
a business verdict or overall coverage. `PARTIAL`/`MISSING` preserve
missing identifiers, truncated collection, missing/invalid backend reports
and damaged/deleted observations. Old records without page/operation
identity stay null. Operation and page relations do not prove a UI action
caused a request. The request sequence is the local executor receipt order;
it is never compared numerically to a service's reported offsets.

## Executor integration

The trusted executor may call `trace.select_page(actual_page_object)` when
it has really selected a registered page. Browser request callbacks derive
their page identity from the actual frame/page object, not the currently
selected page. A controller may allocate `op = trace.begin_operation()`
for one explicitly approved logical intent, then pass `operation_id=op`
to its explicit `new_request(..., source="api_step", operation_id=op)` and
directly linked controller events. The same operation can encompass several
requests. Browser callbacks never inherit that operation merely because
they occurred during its step. This does not transmit new IDs to targets;
existing backend correlation headers stay double-authorized.

`shipready.independent_readback.IndependentReadbackSession` is a trusted
in-process integration utility for a separately authorized reader. It
freezes scope, operation, target/policy/input digests, enumerated stages,
reader reference and this process's monotonic deadline before measurement.
A stage can be attempted once. The actual reader must be outside the tested
write handler, be independently approved and return only count, pseudonymous
result digests and fixed state values. There is no generic database or
network reader, no public receipt submission route, and no privilege
extension. Missing/unreachable, pre/post deadline, invalid result and
revoked/unapproved scope produce missing proof, not PASS or FAIL.

The utility returns the immutable Observation/v1 + canonical readback bytes
and digest on successful capture. `sealed_registration(evidence_id)` copies
the exact locally generated registry entry for a trusted append-only store.
`verify_readback_registration(..., expected_scope=..., operation_id=...,
expected_plan_digest=...)` permits historical rereading given the independently
resolved registry and approved plan. Never pass target-service-supplied
registration or plan hashes as trusted inputs. This round provides the
utility and test integration, not an automatic production storage migration,
owner-data reader, native-login binding, or generic cross-service authority.
Until the owner adapter and persisted registry are connected, production
GET cannot claim independent write/readback evidence.

## Deterministic synthetic controls

With pinned sandbox-capable Chromium configured, run:

```sh
SHIPREADY_CHROMIUM_EXECUTABLE=/path/to/chromium SHIPREADY_REQUIRE_BROWSER=1 \
python -m pytest -q -ra tests/test_observation_v1.py tests/test_observation_lab.py
```

The publicly known isolated synthetic fixture uses actual real loopback HTTP
and browser actions. It is not AutoTest or a real owner trial.

- Race: service-controlled arrival/release/render acknowledgement barriers,
  A old-first, A/C new-first all expected PASS, B new-first expected FAIL;
  cancel and real fixture timeout are separate controls. Two render frames
  define the predeclared final observation boundary after both terminal
  consumers. No guessed sleep/retry to turn a fault into a pass. Deleted
  trace after a real control yields missing observation, preserving history.
- Persistence: actual browser save, different route, refresh and separate
  new context on an isolated temporary app, plus independently read-only
  SQLite count/result identities. A/C persist; B returns fake success
  without a write. A separate disposable service restart reads the same
  isolated store. No claim of a real login/relogin workflow.
- Duplicate: actual API POST, same approved synthetic logical intent twice
  and a new key once. A/C deduplicate, B inserts two; new key is separately
  measured. Independent reader unavailable makes the evidence incomplete
  even when the target's own read endpoint and product case say PASS.
- Exact metadata scope, page misbinding, borrowed operation, independently
  verified receipt versus SDK report, digest changes/removal, expiration,
  repeat consumption, denied reader and malformed snapshot are negative
  controls. Tests do not run models or contact external endpoints.

These are known synthetic regression samples, not independent holdout
accuracy, five-family owner-acceptance or Windows sign-off. A page/request
binding is a measured identity/context; missing direct browser initiator or
cross-clock linkage still leaves causality unknown.
