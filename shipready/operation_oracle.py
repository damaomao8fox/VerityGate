"""One explicitly registered operation-key invariant, not a generic rule DSL.

The caller must be a trusted internal evidence adapter which has independently
verified the observation bytes and correlation. Nothing here imports target
code or accepts an HTTP request. Until a real adapter supplies all phases, the
product keeps this capability BLOCKED; synthetic tests do not sign a live path.
"""
from __future__ import annotations

import re

from .oracle_manifest import (OPERATION_COMPARATOR, OPERATION_PHASES, _OPERATION_SCOPE_KEYS, digest,
                              verify_operation_manifest)

_HASH=re.compile(r"[0-9a-f]{64}\Z")
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_PHASES=OPERATION_PHASES
_READS={"baseline","after_duplicate","after_new"}
_STAGES={"baseline":"before","after_duplicate":"repeat","after_new":"new_key"}
_CLIENT_PHASES=("same_first","same_second","detail","new_operation")


def _hash(value):
    return isinstance(value,str) and bool(_HASH.fullmatch(value))


def _id(value):
    return isinstance(value,str) and bool(_ID.fullmatch(value))


def compare_operation_key(contract, scope, observations):
    """Return PASS/FAIL only from complete scoped, independently read state.

    Each phase carries an explicit causal predecessor. Sequence numbers are
    compared only within a clock, never across services. Raw keys/record IDs
    are represented as digests. The final observation after the approved
    window is required; a transient result is not a final verdict.
    """
    def result(status,reason,refs=()):
        return {"status":status,"reason_code":reason,"evidence_refs":list(refs)}
    try:
        if (contract["comparator_id"]!=OPERATION_COMPARATOR or contract["comparator_version"]!=1 or
                contract["source_kind"]!="business_invariant"):
            return result("BLOCKED","OPERATION_CONTRACT_UNAPPROVED_OR_UNSUPPORTED")
        op=contract["operation_key"]; delay=contract["allowed_delay_ms"]
        if (type(delay) is not int or not 0<=delay<=60000 or
                any(type(op[k]) is not int or op[k]!=v for k,v in (("initial_count",0),("after_duplicate_count",1),("after_new_key_count",1)))):
            return result("BLOCKED","OPERATION_CONTRACT_UNAPPROVED_OR_UNSUPPORTED")
        same,new=digest(op["same_key"]),digest(op["new_key"])
        return _compare_bound(same,new,delay,scope,observations)
    except (KeyError,TypeError,ValueError,AttributeError):
        return result("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")



def _result(status,reason,refs=(),phase_refs=None):
    out={"status":status,"reason_code":reason,"evidence_refs":list(refs)}
    if phase_refs is not None:
        out["phase_refs"]=phase_refs
    return out


def _compare_bound(same,new,delay,scope,observations,*,strict=False,role_ref=None):
    """Registered comparator; V4 calls only after adapter re-verification."""
    result=_result
    try:
        if same==new or not isinstance(observations,list) or len(observations)!=len(_PHASES):
            return result("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")
        rows={row["phase"]:row for row in observations}
        if set(rows)!=set(_PHASES):
            return result("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")
        identities=set(); last_seq={}; previous=None; refs=[]; events=[]
        keys=_OPERATION_SCOPE_KEYS if strict else ("project_id","revision","run_id","case_id","case_version","rule_digest")
        if strict and (not _hash(scope.get("plan_digest")) or not _hash(scope.get("target_build"))):
            return result("UNKNOWN","UNVERIFIED_OR_MISMATCHED_OPERATION_EVIDENCE")
        evidence_ids=set(); evidence_digests=set(); snapshots=set()
        for phase in _PHASES:
            row=rows[phase]
            if (row.get("schema")!="shipready.operation-observation/v1" or row.get("independently_verified") is not True or
                    row.get("completeness")!="COMPLETE" or any(row.get(k)!=scope.get(k) or scope.get(k) is None for k in keys)
                    or not _id(row.get("observation_id")) or row["observation_id"] in identities or
                    not _id(row.get("evidence_id")) or not _hash(row.get("evidence_digest")) or
                    not _id(row.get("clock_id")) or type(row.get("seq")) is not int or row["seq"]<=last_seq.get(row["clock_id"],0)
                    or row.get("causal_after")!=previous):
                return result("UNKNOWN","UNVERIFIED_OR_MISMATCHED_OPERATION_EVIDENCE")
            identities.add(row["observation_id"]); last_seq[row["clock_id"]]=row["seq"];previous=row["observation_id"]
            if strict and (row["evidence_id"] in evidence_ids or row["evidence_digest"] in evidence_digests):
                return result("UNKNOWN","OPERATION_EVIDENCE_REUSED")
            evidence_ids.add(row["evidence_id"]);evidence_digests.add(row["evidence_digest"])
            wanted="independent_service_read" if phase in _READS else "client_observed"
            if row.get("source_kind")!=wanted:
                return result("UNKNOWN","INDEPENDENT_READBACK_REQUIRED")
            if phase in _READS:
                if strict:
                    if (row.get("stage")!=_STAGES[phase] or not _id(row.get("snapshot_id")) or
                            type(row.get("allowed_delay_ms")) is not int or row["allowed_delay_ms"]!=delay or
                            row["snapshot_id"] in snapshots or row.get("group_snapshot_ids")!={same:row["snapshot_id"],new:row["snapshot_id"]}):
                        return result("UNKNOWN","INDEPENDENT_SNAPSHOT_REUSED_OR_UNBOUND")
                    snapshots.add(row["snapshot_id"])
                records=row.get("records")
                if (not isinstance(records,dict) or set(records)!={same,new} or
                    any(not isinstance(v,list) or len(v)>1000 or any(not _hash(item) for item in v)
                        or len(v)!=len(set(v)) for v in records.values())):
                    return result("UNKNOWN","READBACK_SHAPE_OR_UNIQUE_IDS_UNVERIFIED")
                if phase!="baseline" and (row.get("window_complete") is not True or
                    type(row.get("window_elapsed_ms")) is not int or row["window_elapsed_ms"]<delay):
                    return result("UNKNOWN","APPROVED_OBSERVATION_WINDOW_INCOMPLETE")
            elif phase=="detail":
                if row.get("operation_key_digest")!=same or not _hash(row.get("logical_id_digest")):
                    return result("UNKNOWN","DETAIL_RECORD_ID_UNAVAILABLE")
            else:
                expected=new if phase=="new_operation" else same
                if (row.get("operation_key_digest")!=expected or not _id(row.get("operation_id"))
                    or not _id(row.get("request_id")) or row.get("trigger_observed") is not True):
                    return result("UNKNOWN","ACTUAL_OPERATION_TRIGGER_UNVERIFIED")
                events.append((row["operation_id"],row["request_id"]))
            if strict and phase not in _READS and (not _id(row.get("page_id")) or not _id(row.get("operation_id")) or
                    not _id(row.get("request_id")) or row.get("role_ref")!=(role_ref.get(phase) if isinstance(role_ref,dict) else role_ref) or
                    row.get("gesture_kind") not in ({"NAVIGATE","RELOAD","JS_CLICK","NATIVE_CLICK","NATIVE_ENTER"} if phase=="detail" else
                                                  {"JS_CLICK","NATIVE_CLICK","NATIVE_ENTER"}) or
                    row.get("trigger_observed") is not True):
                return result("UNKNOWN","ACTUAL_OWNER_CLIENT_GESTURE_UNVERIFIED")
            refs.append({"evidence_id":row["evidence_id"],"evidence_digest":row["evidence_digest"],"observation_id":row["observation_id"],
                         "source_kind":wanted,"phase":phase})
        if len({x[0] for x in events})!=3 or len({x[1] for x in events})!=3:
            return result("UNKNOWN","REPEATED_TRIGGER_EVIDENCE_REUSED")
        if len({rows[p]["evidence_id"] for p in _READS})!=len(_READS):
            return result("UNKNOWN","INDEPENDENT_READBACK_ARTIFACT_REUSED")
        baseline=rows["baseline"]["records"]
        if baseline[same] or baseline[new]:
            return result("BLOCKED","FROZEN_EMPTY_PRECONDITION_NOT_MET",refs)
        duplicate=rows["after_duplicate"]["records"]
        final=rows["after_new"]["records"]
        if len(duplicate[same])!=1 or duplicate[new]:
            return result("FAIL","APPROVED_DUPLICATE_WRITE_INVARIANT_VIOLATED",refs)
        if rows["detail"]["logical_id_digest"]!=duplicate[same][0]:
            return result("FAIL","DETAIL_AND_INDEPENDENT_READBACK_DISAGREE",refs)
        if (final[same]!=duplicate[same] or len(final[new])!=1 or final[new][0]==duplicate[same][0]):
            return result("FAIL","APPROVED_DISTINCT_KEY_INVARIANT_VIOLATED",refs)
        return result("PASS","COMPLETE_INDEPENDENT_OPERATION_KEY_PROOF",refs)
    except (KeyError,TypeError,ValueError,AttributeError):
        return result("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")


def _scope(manifest):
    return {k:manifest[k] for k in _OPERATION_SCOPE_KEYS}


def _owner_runtime(runtime):
    # Exact trusted server-owned implementation, no duck-typed user callback
    # can furnish a verified client row. Runtime itself is not constructed by
    # public run/approval JSON.
    try:
        from .owner_target import OwnerTargetRuntime
        return type(runtime) is OwnerTargetRuntime
    except ImportError:
        return False


def _readback_registry(registry):
    try:
        from .independent_readback import OperationReadbackRegistry
        return type(registry) is OperationReadbackRegistry
    except ImportError:
        return False


def _ref(value):
    if (isinstance(value,dict) and set(value)=={"evidence_id","evidence_digest"} and
            _id(value["evidence_id"]) and _hash(value["evidence_digest"])):
        return dict(value)
    return None


def _receipt_ref(receipt):
    # A receipt is merely an identifier; verification still resolves exact
    # bytes from the independent registry.
    try:
        return _ref({"evidence_id":receipt.evidence_id,"evidence_digest":receipt.evidence_digest})
    except (AttributeError,TypeError,ValueError):
        return None


def _row_matches(row, reference, scope, phase, causal_after):
    return (isinstance(row,dict) and row.get("schema")=="shipready.operation-observation/v1" and
        row.get("independently_verified") is True and row.get("completeness")=="COMPLETE" and
        all(type(row.get(k)) is type(scope[k]) and row.get(k)==scope[k] for k in _OPERATION_SCOPE_KEYS) and
        row.get("phase")==phase and row.get("causal_after")==causal_after and
        all(row.get(k)==reference[k] for k in ("evidence_id","evidence_digest")) and
        _id(row.get("observation_id")) and _id(row.get("clock_id")) and
        type(row.get("seq")) is int and row["seq"]>0)


class TrustedClientPhaseRegistry:
    """Trusted client-phase resolver for the independent readback collector.

    No status, "verified" flag or state is accepted from callers. Each
    registration is resolved through OwnerTargetRuntime, and subsequent
    resolve() uses a fresh byte/authority check. Entries contain only refs
    and causal bindings. One reference per client phase, no replay as a new
    operation. A new instance can be used for historical verification.
    """
    def __init__(self, runtime, manifest):
        if not _owner_runtime(runtime) or not verify_operation_manifest(manifest):
            raise ValueError("OWNER_CLIENT_REGISTRY_UNAVAILABLE")
        self._runtime=runtime
        self._scope=_scope(manifest)
        self._keys=tuple(manifest["operation_key_digests"])
        self._role=manifest["role_ref"]
        self._actions={action["phase"]:action for action in manifest["client_phases"]}
        self._entries={}
        self._identities={}
        self._evidence_ids=set()
        self._evidence_digests=set()

    def _verify(self, phase, reference, causal_after):
        try:
            if phase not in _CLIENT_PHASES or not _id(causal_after):
                return None
            verified=self._runtime.verify_client_phase(reference,expected_scope=dict(self._scope),
                                                       phase=phase,causal_after=causal_after)
            if not _row_matches(verified,reference,self._scope,phase,causal_after):
                return None
            expected=self._keys[1] if phase=="new_operation" else self._keys[0]
            action=self._actions[phase]
            if (any(verified.get(k)!=action.get(k) for k in ("step_id","gesture_kind","role_ref","operation_key_digest")) or
                    verified.get("source_kind")!="client_observed" or verified.get("operation_key_digest")!=expected or
                    verified.get("trigger_observed") is not True or
                    any(not _id(verified.get(k)) for k in ("page_id","operation_id","request_id")) or
                    verified.get("gesture_kind") not in ({"NAVIGATE","RELOAD","JS_CLICK","NATIVE_CLICK","NATIVE_ENTER"} if phase=="detail"
                                                          else {"JS_CLICK","NATIVE_CLICK","NATIVE_ENTER"}) or
                    phase=="detail" and not _hash(verified.get("logical_id_digest"))):
                return None
            return verified
        except Exception:
            # No raw loader/service errors or sensitive payloads are reflected.
            return None

    def register_phase(self,phase,reference,causal_after):
        reference=_ref(reference)
        if not reference or phase not in _CLIENT_PHASES or phase in self._entries:
            return None
        if phase!=_CLIENT_PHASES[len(self._entries)]:
            return None
        if reference["evidence_id"] in self._evidence_ids or reference["evidence_digest"] in self._evidence_digests:
            return None
        row=self._verify(phase,reference,causal_after)
        if not row or row["observation_id"] in self._identities:
            return None
        self._entries[phase]=(reference,causal_after,row["observation_id"])
        self._identities[row["observation_id"]]=phase
        self._evidence_ids.add(reference["evidence_id"]);self._evidence_digests.add(reference["evidence_digest"])
        return row

    def resolve(self,observation_id):
        phase=self._identities.get(observation_id)
        if phase is None:
            return None
        reference,causal_after,expected_id=self._entries[phase]
        row=self._verify(phase,dict(reference),causal_after)
        return row if row and row["observation_id"]==expected_id else None


def _verify_readback(registry, manifest, client, phase, reference, causal_after):
    try:
        wanted=_STAGES[phase]
        row=registry.verify(reference["evidence_id"],scope=_scope(manifest),stage=wanted,
            key_digests=tuple(manifest["operation_key_digests"]),causal_after=causal_after,
            evidence_digest=reference["evidence_digest"],predecessor_resolver=client.resolve)
        if not _row_matches(row,reference,_scope(manifest),phase,causal_after):
            return None
        keys=set(manifest["operation_key_digests"]);records=row.get("records")
        if (row.get("source_kind")!="independent_service_read" or row.get("stage")!=wanted or
                type(row.get("allowed_delay_ms")) is not int or row["allowed_delay_ms"]!=manifest["allowed_delay_ms"] or
                not _id(row.get("snapshot_id")) or row.get("group_snapshot_ids")!={k:row["snapshot_id"] for k in keys} or
                not isinstance(records,dict) or set(records)!=keys or
                any(not isinstance(v,list) or len(v)>128 or any(not _hash(x) for x in v) or len(set(v))!=len(v)
                    for v in records.values()) or
                phase!="baseline" and (row.get("window_complete") is not True or
                    type(row.get("window_elapsed_ms")) is not int or row["window_elapsed_ms"]<manifest["allowed_delay_ms"])):
            return None
        return row
    except Exception:
        return None


def resolve_verified_operation_observations(manifest, *, owner_runtime=None, client_registry=None,
                                            readback_registry=None, phase_refs=None):
    """Resolve a reverified prefix only. Internal views may expose minimal
    metadata without requiring a complete business verdict. Never execute a
    target or a reader in this projection.
    """
    def out(status,reason,rows=(),refs=None):
        return {"status":status,"reason_code":reason,"rows":list(rows),"phase_refs":refs or {}}
    if not verify_operation_manifest(manifest):
        return out("BLOCKED","OPERATION_ORACLE_MANIFEST_UNTRUSTED")
    if client_registry is not None:
        if type(client_registry) is not TrustedClientPhaseRegistry or client_registry._scope!=_scope(manifest):
            return out("UNKNOWN","OWNER_CLIENT_REGISTRY_SCOPE_MISMATCH")
        if owner_runtime is not None and owner_runtime is not client_registry._runtime:
            return out("UNKNOWN","OWNER_CLIENT_REGISTRY_SCOPE_MISMATCH")
        owner_runtime=client_registry._runtime
    if not _owner_runtime(owner_runtime) or not _readback_registry(readback_registry):
        return out("BLOCKED","INDEPENDENT_OWNER_AND_READBACK_ADAPTER_REQUIRED")
    if not isinstance(phase_refs,dict) or set(phase_refs)-set(_PHASES):
        return out("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING")
    refs={phase:_ref(reference) for phase,reference in phase_refs.items()}
    if (not all(refs.values()) or len({ref["evidence_id"] for ref in refs.values()})!=len(refs) or
            len({ref["evidence_digest"] for ref in refs.values()})!=len(refs)):
        return out("UNKNOWN","OPERATION_EVIDENCE_REFERENCE_INVALID_OR_REUSED")
    client=TrustedClientPhaseRegistry(owner_runtime,manifest)
    rows=[];previous=None;accepted={}
    for phase in _PHASES:
        if phase not in refs:
            return out("UNKNOWN","REQUIRED_INDEPENDENT_PHASES_MISSING",rows,accepted)
        if phase in _READS:
            row=_verify_readback(readback_registry,manifest,client,phase,refs[phase],previous)
        else:
            row=client.register_phase(phase,refs[phase],previous)
        if row is None:
            return out("UNKNOWN","REQUIRED_OPERATION_EVIDENCE_UNVERIFIED",rows,accepted)
        rows.append(row);accepted[phase]=refs[phase]
        previous=row["observation_id"]
    return out("VERIFIED","SEVEN_PHASE_REFERENCES_REVERIFIED",rows,accepted)


def evaluate_verified_operation(manifest, *, owner_runtime=None, client_registry=None,
                                readback_registry=None, phase_refs=None):
    """Read-only V4 adapter. Only genuine reverified evidence from both
    concrete registries can reach the strict comparator. Caller's references
    never supply counts, verdicts, or an independently-verified flag.
    """
    resolved=resolve_verified_operation_observations(manifest,owner_runtime=owner_runtime,client_registry=client_registry,
                                                      readback_registry=readback_registry,phase_refs=phase_refs)
    if resolved["status"]!="VERIFIED":
        return _result(resolved["status"],resolved["reason_code"],phase_refs=resolved["phase_refs"])
    same,new=manifest["operation_key_digests"]
    result=_compare_bound(same,new,manifest["allowed_delay_ms"],_scope(manifest),resolved["rows"],strict=True,
                          role_ref={a["phase"]:a["role_ref"] for a in manifest["client_phases"]})
    return {**result,"phase_refs":resolved["phase_refs"]}

def _plan_matches(manifest, plan):
    try:
        from .execution_plan import _digest
        return (isinstance(plan,dict) and plan.get("mode")=="LIVE" and manifest.get("owner_mode")=="LIVE" and
            all(plan.get(k)==manifest.get(k) for k in _OPERATION_SCOPE_KEYS) and
            all(plan.get(p)==manifest.get(m) for p,m in (("target_digest","target_digest"),("policy_digest","policy_digest"),
                ("registration_id","owner_registration_id"),("approval_digest","owner_approval_digest"),
                ("qualification_digest","owner_qualification_digest"),("action_manifest_digest","action_manifest_digest"),
                ("expires_at","plan_expires_at"))) and
            _digest({k:v for k,v in plan.items() if k!="plan_digest"})==manifest["plan_digest"])
    except (KeyError,ValueError,TypeError,RecursionError):
        return False


def run_verified_operation(manifest, *, owner_runtime, readback_registry, reader_ref,
                           deadline_ns, execution_plan, before_phase=None):
    """One controller-owned attempt for the seven-phase invariant.

    No request content, credential or caller evidence flag is accepted.
    A bound owner session reserves a challenge before the first read; each
    actual write is undertaken at most once by the preinstalled local owner
    executor. The supplied internal guard is consulted before every action
    and read, including again after a business-defined observation window.
    Losing proof, revocation or cancellation stops the remaining phases;
    there is no hidden retry. Only reference metadata is returned for storage.
    """
    from datetime import datetime, timezone
    import time
    if (not verify_operation_manifest(manifest) or not _plan_matches(manifest,execution_plan) or
            not _owner_runtime(owner_runtime) or not _readback_registry(readback_registry) or
            not _id(reader_ref) or type(deadline_ns) is not int or
            before_phase is not None and not callable(before_phase)):
        return _result("BLOCKED","INDEPENDENT_OWNER_AND_READBACK_ADAPTER_REQUIRED",phase_refs={})
    refs={};session=None;previous=None;attempted_write=False
    def stop(code, *, blocked=False):
        # No business verdict from a partial chain, regardless of old target
        # functional status. Return references only for actual produced seals.
        return _result("BLOCKED" if blocked else "UNKNOWN",code,phase_refs=dict(refs))
    try:
        expires=datetime.fromisoformat(manifest["plan_expires_at"].replace("Z","+00:00"))
        now=time.monotonic_ns()
        deadline_ns=min(deadline_ns,now+int((expires-datetime.now(timezone.utc)).total_seconds()*1_000_000_000))
        if deadline_ns<=now:
            return stop("OWNER_OPERATION_DEADLINE_EXPIRED",blocked=True)
        def gate(phase):
            if time.monotonic_ns()>=deadline_ns:
                raise TimeoutError
            if before_phase is not None:
                before_phase(phase)
            if time.monotonic_ns()>=deadline_ns:
                raise TimeoutError
        client=TrustedClientPhaseRegistry(owner_runtime,manifest)
        gate("baseline")
        # Actual runtime rechecks local authorization & reserves a one-shot
        # challenge; this is not an instruction to execute target code yet.
        session=owner_runtime.open_phase_dispatch(execution_plan)
        if session is None:
            return stop("OWNER_PHASE_SESSION_UNAVAILABLE",blocked=True)
        readback=readback_registry.open_session(reader_ref,scope=_scope(manifest),
            key_digests=tuple(manifest["operation_key_digests"]),allowed_delay_ms=manifest["allowed_delay_ms"],
            deadline_ns=deadline_ns,predecessor_resolver=client.resolve)
        for phase in _PHASES:
            gate(phase)
            if phase in _READS:
                if phase!="baseline":
                    if readback.note_predecessor(previous) is not True:
                        return stop("INDEPENDENT_READBACK_CAUSAL_ANCHOR_UNVERIFIED")
                    boundary=time.monotonic_ns()+manifest["allowed_delay_ms"]*1_000_000
                    if boundary>=deadline_ns:
                        return stop("APPROVED_OBSERVATION_WINDOW_INCOMPLETE")
                    # Wait only until the independently approved measurement
                    # window, not arbitrary sleeps/retries to obtain a PASS.
                    while (remaining:=boundary-time.monotonic_ns())>0:
                        time.sleep(min(remaining/1_000_000_000,0.1))
                    gate(phase)
                reference=_receipt_ref(readback.capture(_STAGES[phase],causal_after=previous))
                if reference is None:
                    return stop("REQUIRED_INDEPENDENT_READBACK_MISSING")
                refs[phase]=reference
                row=_verify_readback(readback_registry,manifest,client,phase,reference,previous)
                if row is None:
                    return stop("REQUIRED_OPERATION_EVIDENCE_UNVERIFIED")
                if phase=="baseline" and any(row["records"].values()):
                    # No writes when the approved independent precondition
                    # was not met; later replay remains incomplete, not FAIL.
                    return stop("FROZEN_EMPTY_PRECONDITION_NOT_MET",blocked=True)
            else:
                attempted_write=True
                reference=_ref(session.dispatch_phase(phase,previous))
                if reference is None:
                    return stop("OWNER_CLIENT_PHASE_UNVERIFIED")
                refs[phase]=reference
                row=client.register_phase(phase,reference,previous)
                if row is None:
                    return stop("OWNER_CLIENT_PHASE_UNVERIFIED")
            previous=row["observation_id"]
        # Final read-only replay from *both* registries, not the runner's
        # in-memory successful statuses. No additional target action.
        checked=evaluate_verified_operation(manifest,owner_runtime=owner_runtime,
                                           readback_registry=readback_registry,phase_refs=refs)
        # Persist even previously sealed refs whose current proof was lost;
        # append-only audit must distinguish missing/corrupt evidence later.
        return {**checked,"phase_refs":dict(refs)}
    except TimeoutError:
        return stop("OWNER_OPERATION_DEADLINE_EXPIRED",blocked=not attempted_write)
    except Exception:
        # Callback exceptions, revoked adapters, bad readback, or stale
        # registration end the attempt; never retry or reveal raw messages.
        return stop("OWNER_PHASE_GUARD_OR_RUNTIME_BLOCKED",blocked=not attempted_write)
    finally:
        if session is not None:
            try: session.close()
            except Exception: pass
