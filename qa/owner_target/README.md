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
