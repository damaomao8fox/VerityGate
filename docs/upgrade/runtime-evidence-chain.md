# Runtime evidence chain

A completed run's **真实运行时追踪 → 查看证据链** opens a read-only, bounded
projection. Case filters bind the projection to that fixed case version.
`GET /api/v2/runs/{run_id}/runtime-timeline?case_id=...&limit=350` returns
the original run/revision, event IDs, monotonically ordered receipt sequence,
relations and verified evidence references. The display defaults to 350 and
is capped at 1,000 events and 420 associations. Failed assertions and their
nearby recorded evidence get priority if not all rows fit. A limit or invalid
artifact is visible via `PARTIAL` or `UNAVAILABLE`; absent events are unknown.

| Basis | Meaning |
| --- | --- |
| `client_observed` | A saved observation from the browser, executor, or its loopback HTTP proxy. Same recorded step context says when the request was *observed*, not which UI action or JS stack caused it. |
| `service_reported` | A proof-backed receipt of a service's self-report, not independent verification of what the service claims. Service offsets and client receipt time are separate clocks. |
| `static_candidate` | A verified source candidate from the source-link adapter, scoped to this observed event. It does not establish runtime execution, coverage, or root cause. |
| `unknown` | Required evidence was missing or could not be matched. An unverified assertion is not replaced with guessed data. |

The chain verifies the exact bytes again, including assertion-note and
screenshot identity when available. It separates DOM measurement time from
later assertion/screenshot sealing, so a response arriving during screenshot
capture is not described as preceding the original DOM read. A screenshot is
linked by ID, not presented as a standalone event with a fabricated time.
Only a real correlated response can attach an approved service report. Missing
or invalid envelopes do not prove absence of backend activity.

T3 and T5 may independently opt in at preview to a **minimal metadata packet**.
The analysis keeps independent functional evidence and existing source/impact
proof. The packet has separate citations (e.g., `TR1`), with the original
trace hash bound to the exact preview. It contains at most three rows, with
numeric sequence/status and bounded kind/method enums; no paths, URLs, query
values, trace labels, service offsets, headers, payloads, screenshots, or
console text. The request is rejected or the optional packet omitted if
scope/digests, authorization, consent, budget or output references do not
match. T5's original regression-expansion policy remains effective. No
automatic call is introduced. Ordinary non-opted input and Qwen settings
remain unchanged.

Registered service/source combinations still do not prove that the actual
service was built from the registered source. Consequently a service T3 with
unverified source remains **program facts / zero model calls**, even if its
runtime evidence chain contains a valid self-report. T5 can explain its
existing qualified impact relations and optionally include this distinct
metadata without turning it into new path or source proof.

## Isolated verification

Run `tests/test_runtime_timeline.py` with the locked interpreter and
`VERITYGATE_CHROMIUM_EXECUTABLE` set to the installed sandbox-capable Chromium.
It uses actual loopback HTTP, real Chromium where configured, explicitly
registered synthetic fixtures, and a mock of the model transport for
protocol assertions. The model fixture is not real inference. The build's
`frontend/qa/backend_coverage_ui_smoke.py` and
`frontend/qa/runtime_ui_smoke.py` check the rendered evidence chain,
mobile layout, and opt-in preview. No changes to user data or running
projects are required.

Known baseline limitation: `test_real_late_response_trace_and_tamper_preserves_functional_result`
can see the browser's request callback during the following executor step.
This happened on both frozen baseline and the candidate under sandboxed
Chromium. In the reproduced case the actual requests, late response order
and functional failure were observed, but the old assumption that callback
step equals originating click was not reliable. The strict test has not been
changed. The view labels the association as observed context; it does not
claim an independently verified initiating action.
