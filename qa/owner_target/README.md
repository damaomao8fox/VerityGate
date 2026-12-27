# Owner-target lane: status and protocol drill

The actual owner application's source, data, accounts, build and evidence are
not part of this fixture. This directory cannot launch or connect to a target.
No imported snapshot is ever transferred from the strict lane.

## Qualification status

- Windows source feasibility survey (read-only, owner-authorized project):
  AutoTest has a Vue/FastAPI/virtual vehicle engine, local SQLite workflow,
  documented login and role checks, task/status/readback, idempotence and
  WebSocket contracts. Static inspection saw a virtual CAN interface.
  This is feasibility metadata, not end-to-end execution proof.
- No personal account, physical vehicle, database, session, token or actual
  application source/evidence was used in cloud. The approved independent
  rule/role matrix and synthetic test accounts still need to be frozen.
- Current cloud sandbox: a separate user/net namespace was created. Its
  network device inventory contained only loopback, but the netlink socket
  query is denied and an isolated loopback connect fails ENETUNREACH (101).
  A minimal bubblewrap isolation attempt also fails creating NETLINK_ROUTE.
  No supported Docker/Podman command is present. This does not qualify a
  live, independently isolated owner runner. No network or browser sandbox
  restriction was removed or overridden.

The production preview explicitly records OWNER_TARGET as BLOCKED. A
structurally valid probe receipt is UNVERIFIED, never PASS. The probe only
checks frozen scope, target-build digest, intended trigger, approved opaque
role reference, expiry, nonce, evidence reference uniqueness/scope and
one-time consumption. No output is accepted as independent observation.
It has no HTTP route, no persistent credentials, and no real dispatch.

## Acceptance prerequisites (before a live pilot)

1. Operator-provisioned fixed, authorized test build in a fresh temporary
   operating environment with no host mounts, no physical devices, no
   personal browser state and only synthetic database contents. Confirm
   virtual-only engine and no alternative physical interface.
2. System-level default-deny egress with only the explicitly approved
   isolated application origins reachable. Keep Chromium sandbox and original
   app CSP. Verify actual allowed-origin and foreign-origin negative controls
   in that environment before business actions. No personal browser or
   unauthorized service is reused.
3. Freeze independent role matrix, target build, case version, rule digest,
   unique operation key, expected count and identifiers, permissible deadline
   and required readback. Operator creates restricted synthetic accounts.
   Login is performed at the target by the trusted operator; credentials
   remain in memory and are never submitted to ShipReady. Login screenshots
   and logs are disabled. Distinct roles and cases use distinct contexts;
   page IDs are bound to actual page objects. Expiry/logout/history refresh
   need separate scenarios.
4. Start with create task → cross-page readback → refresh/relogin readback →
   approved denial by the second role plus independent evidence of no write.
   Compare one intended repeated operation vs a new key. The document must
   define dedup semantics before it is scored. Record actual click/native
   Enter separately from any approved API route; no trigger substitution.
5. Independent evidence verification must resolve and rehash the exact
   scope, actual browser trigger, server-side readback, role and side-effect
   constraints, then bind them to the once-consumed challenge. Untrusted
   or missing returned evidence remains UNVERIFIED, not a business verdict.
6. Report in a separate owner-target lane. Never combine the 69 original
   strict cases with their alternate API/programmatic results, or treat a
   synthetic fixture and an actual owned project as the same group.

The isolated inner ShipReady target remains the fallback for applicable
self-test use cases. It is not an AutoTest result. The strict lane keeps the
existing CSP form-action none, sandbox, offline routing, no credential
headers, and no popup or WebSocket egress.

## V4 trusted local owner protocol (conditional, default disabled)

The V3 probe above remains a regression fixture. V4 adds
`shipready.owner_target.OwnerTargetRuntime`, a separate controller-only
registration, execution and verification boundary. It does not install an
actual LIVE adapter, expose a registration/receipt HTTP route, access the
operator's own project or automatically launch a target. Public owner previews
and default strict/approved-API scheduling retain their prior behavior. The
strict browser's `form-action 'none'`, CSP sandbox, offline route filtering,
credential-header and redirect restrictions are unchanged.

The local controller must install **independently held** approval reader,
isolation evidence reader, client evidence reader, current case/project and
active approved rule readers, and an isolated runner dispatch closure. Mere
configuration strings, imported pages, an externally submitted receipt, or a
caller-supplied "verified" boolean cannot create this runtime. The no-adapter
configuration remains BLOCKED.

- Approval records freeze an explicitly approved current requirement reference
  and digest, immutable case/version/rule/target digest, fixed target build,
  permitted opaque origins, opaque roles and a finite action manifest.
  Registration verifies evidence by reading exact prior sealed bytes through
  the installed trust channels; approval and qualification expire, and can be
  revoked. A LIVE-only preapproval check can match a draft case; dispatch
  requires an independently rechecked, currently approved case and rule.
- Qualification binds actual environment reference, runner digest, fixed
  build and ten independently sealed check results: default-deny system
  egress, positive approved-origin reachability, zero foreign receiver,
  browser sandbox enabled, original CSP preserved, no host mounts or personal
  browser state, synthetic accounts/data, and no physical devices. DRILL
  qualification never counts as a LIVE qualification.
- A once-prepared owner plan pins registration, actual fixed build,
  isolation/policy/plan/action digests, allowed origins, role scope and time.
  A controller-held phase session issues exactly one five-minute-max
  challenge and allows each approved phase once in order. It can interleave
  with independent baseline/repeat/new-key readback. Each phase rechecks
  approval, active rule, live registration, build, qualification and expiry;
  malformed, cancelled, stale or missing receipts may not cause a retry.
  Distinguish native click from native Enter, JS click, navigation, reload
  and synthetic-login/logout UI observations. API replay is not a UI trigger.
- Only a separately held, SHA-verified client witness can satisfy an observed
  phase. The controller's reader, not a receipt or target service, resolves
  its exact prior bytes; identity includes role, actual context slot/context,
  page, operation, request, clock, sequence, causal predecessor and matcher
  key digest. Distinct write phases cannot reuse the same operation/request,
  cross-role/reset context cannot be reused, and detail requires actual
  logical ID digest. Valid gestures alone do not prove business results.
- `verify_client_phase(reference, expected_scope=..., phase=..., causal_after=...)`
  re-resolves and rehashes the exact accepted prior LIVE witness; DRILL or
  missing/tampered bytes return no independent fact. The operation comparator
  must separately verify approved rule, all seven phases and independent
  readback before making a business verdict. An expired challenge cannot
  authorize new work; historical captured bytes remain checkable within their
  originally recorded valid interval.
- The current registry is process-owned and bounded. Restart invalidates
  unfinished challenge state; lost prior registration does not reconstruct
  evidence, and the verifier returns unknown. No public proof restore or
  automatic retry is provided. A qualified future deployment must preserve
  exact authoritative audit facts independently before relying on historical
  re-verification across process lifetimes.

Interfaces (trusted local caller only):
`register(approval_ref, qualification_ref)`,
`permits_case_approval(project, case, rule)`,
`find_registration(project, case, rule)`,
`prepare_owner_plan(registration_id, run_id=...)`,
`verify_owner_plan(plan, project, case, rule)`,
`open_phase_dispatch(plan).dispatch_phase(phase, causal_after)`,
session status/close/cancel, and `verify_client_phase`.
The production execution entry `open_qualified_owner_session` accepts only
the concrete runtime's pre-registered qualified LIVE plan; DRILL is rejected.
Sealed records and their schema fields are defined in `shipready/owner_target.py`.

V4 current host recheck: new user/network namespace contains loopback only,
but querying it is denied by NETLINK_ROUTE and a real isolated loopback
connection fails ENETUNREACH (101). Docker/Podman is not available. The owner
PC was shut down at the operator's request before a new isolation survey. No
actual AutoTest source, database, credential, evidence, device or account was
transferred or used. Actual owner/native/login/operation-key targets remain
BLOCKED. No privilege bypass, host security setting change or egress
exception was attempted.

The V4 `OwnerDrill` fixture uses typed local sealed records and the concrete
runtime, explicitly marked DRILL. It invokes a non-executing protocol
callback, not a browser or model. Its positive receipt only proves contract
structure, returning UNVERIFIED and no trusted owner fact. Wrong build,
policy, role, case/version, environment, runner, trigger, causal predecessor,
duplicate operations/contexts, missing independent evidence, tampered bytes,
expiry, revocation, retirement, cancellation and replay are separate
negative controls in `tests/test_owner_target_v4.py`.
