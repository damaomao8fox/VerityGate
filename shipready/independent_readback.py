"""Trusted, in-process independent readback for a pre-authorized scope.

An owner-side verifier or isolated fixture supplies the actual reader. This
module is deliberately NOT a public endpoint, generic SQL/HTTP adapter, login
helper, or parser for target-service receipts. The registered reader must be
independent of the tested write path and authorized for the fixed target.
Only bounded counts, pseudonymous result digests and enumerated state leave
the reader. No query, credentials, bodies, errors or database paths persist.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextvars import ContextVar
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from threading import RLock
import time
from typing import Callable
from uuid import uuid4

from .observation_contract import (
    SCOPE_FIELDS, NULLABLE_FIELDS, canonical, digest, digest_valid,
    identifier, operation_id_valid, make_observation, validate_scope, references_match,
    OPERATION_SCOPE_FIELDS, validate_operation_scope, validate_operation_keys,
)

SOURCE = "shipready.independent-readback/v1"
_STAGES = {"before", "after", "reopened", "refreshed", "new_context", "relogin", "restart", "repeat", "new_key", "denied"}
_STATES = {"ABSENT", "READY", "PENDING", "COMPLETE", "CANCELLED", "FAILED", "UNKNOWN"}
_FIELDS = {"record_count","record_digests","state","value_digest"}
_MAX_RECORDS = 128


def _snapshot(value):
    if (not isinstance(value,dict) or set(value)!=_FIELDS or type(value["record_count"]) is not int
            or not 0<=value["record_count"]<=_MAX_RECORDS or not isinstance(value["record_digests"],list)
            or len(value["record_digests"])!=value["record_count"] or not all(digest_valid(x) for x in value["record_digests"])
            or len(set(value["record_digests"]))!=len(value["record_digests"])
            or not isinstance(value["state"],str) or value["state"] not in _STATES
            or (value["value_digest"] is not None and not digest_valid(value["value_digest"]))):
        raise ValueError("READBACK_SCHEMA_INVALID")
    # No row IDs or data; digests must be derived by the trusted reader using
    # scope-specific non-sensitive IDs. Never hash credentials for readback.
    return {"record_count":value["record_count"],"record_digests":sorted(value["record_digests"]),
            "state":value["state"],"value_digest":value["value_digest"]}


@dataclass(frozen=True)
class ReadbackResult:
    observation: dict
    raw: bytes | None
    evidence_digest: str | None


def verify_readback_registration(row: dict, raw: bytes | None, registration: dict, *,
                                 expected_scope: dict, operation_id: str, expected_plan_digest: str) -> dict | None:
    """Reverify an artifact against an immutable *trusted executor* registry.

    The caller resolves registration and expected_plan_digest from approved
    local storage. Never populate either from the artifact, target-service
    JSON, public request, or freeform worker advice. No registry storage or
    network authority is introduced by this pure function.
    """
    try:
        if (not validate_scope(expected_scope) or not operation_id_valid(operation_id)
                or not digest_valid(expected_plan_digest) or not isinstance(raw,bytes) or len(raw)>65536):
            return None
        if (registration["kind"]!="independent_readback" or registration["plan_digest"]!=expected_plan_digest
                or registration["operation_id"]!=operation_id or registration["authorized"] is not True
                or any(registration.get(k)!=expected_scope[k] for k in SCOPE_FIELDS)
                or sha256(raw).hexdigest()!=registration["sha256"] or row!=registration["observation"]):
            return None
        proof={**{k:expected_scope[k] for k in SCOPE_FIELDS},"sha256":registration["sha256"],"kind":"independent_readback",
               "operation_id":operation_id,"event_bindings":{row["event_id"]:{k:row[k] for k in (
                   "seq","event_kind","source_kind","step_id","assertion_id","page_id","request_id","operation_id","clock_id","status")}}}
        if not references_match(row,expected_scope,{registration["evidence_id"]:proof}):return None
        doc=json.loads(raw)
        if (doc.get("source")!=SOURCE or doc.get("plan_digest")!=expected_plan_digest or doc.get("stage")!=registration["stage"]
                or any(doc.get(k)!=expected_scope[k] for k in SCOPE_FIELDS)
                or any(doc.get(k)!=row[k] for k in ("seq","clock_id","event_id","operation_id","step_id","assertion_id"))):
            return None
        start,end,deadline = doc["captured_start_ns"],doc["captured_end_ns"],registration["deadline_ns"]
        if (any(type(v) is not int for v in (start,end,deadline)) or not 0<=start<=end<=deadline
                or doc.get("elapsed_ns")!=end-start):return None
        return _snapshot({k:doc[k] for k in _FIELDS})
    except (KeyError,TypeError,ValueError,RecursionError):
        return None


class IndependentReadbackSession:
    """One clock and one frozen operation; one capture attempt per approved stage.

    Construction is restricted to the application's trusted executor or QA
    code. Do not derive authorized/reader_ref/scope/digests from a service
    report. A deadline is monotonic **in this verifier process** only.
    This utility does not add any egress or permit a public submit route.
    """
    def __init__(self, scope: dict, *, operation_id: str, target_digest: str, policy_digest: str,
                 input_digest: str, reader_ref: str, reader: Callable[[],dict], authorized: bool,
                 stages: tuple[str,...], deadline_ns: int, clock=time.monotonic_ns):
        if (not validate_scope(scope) or not operation_id_valid(operation_id)
                or not all(digest_valid(x) for x in (target_digest,policy_digest,input_digest))
                or not identifier(reader_ref) or type(authorized) is not bool or not callable(reader)
                or not isinstance(stages,tuple) or not stages or len(stages)>len(_STAGES)
                or any(not isinstance(s,str) or s not in _STAGES for s in stages)
                or len(set(stages))!=len(stages) or type(deadline_ns) is not int or deadline_ns<0):
            raise ValueError("READBACK_PLAN_INVALID")
        self._scope={k:scope[k] for k in SCOPE_FIELDS}
        self._operation=operation_id
        self._reader=reader
        self._clock=clock
        self._deadline=deadline_ns
        self._authorized=authorized
        self._stages=stages
        self._attempted=set()
        self._sealed={}
        self._clock_id="rbclock_"+uuid4().hex
        self._seq=0
        self._plan_digest=digest({**self._scope,"operation_id":operation_id,"target_digest":target_digest,
                                 "policy_digest":policy_digest,"input_digest":input_digest,
                                 "reader_ref":reader_ref,"stages":list(stages),"deadline_ns":deadline_ns,
                                 "clock_id":self._clock_id})

    @property
    def plan_digest(self):
        return self._plan_digest

    def _missing(self, reason, step_id, assertion_id):
        fields={"operation_id":self._operation,"step_id":step_id,"assertion_id":assertion_id}
        return ReadbackResult(make_observation(self._scope,source_kind="unknown",completeness="MISSING",
                            null_reasons={k:reason for k in NULLABLE_FIELDS},
                            limitations=[reason],**fields),None,None)

    def capture(self, stage: str, *, step_id: str | None = None, assertion_id: str | None = None) -> ReadbackResult:
        if ((step_id is not None and not identifier(step_id)) or (assertion_id is not None and not identifier(assertion_id))):
            raise ValueError("READBACK_SCOPE_INVALID")
        if stage not in self._stages or stage in self._attempted:
            raise ValueError("READBACK_STAGE_NOT_AVAILABLE")
        self._attempted.add(stage)  # one attempt including failed/unavailable
        if not self._authorized:return self._missing("NOT_AUTHORIZED",step_id,assertion_id)
        start=self._clock()
        if start>self._deadline:return self._missing("EXPIRED",step_id,assertion_id)
        try:
            measured=_snapshot(self._reader())
        except Exception:
            # Do not reflect exception/SQL/connection/credential details.
            return self._missing("READER_UNAVAILABLE",step_id,assertion_id)
        end=self._clock()
        if end>self._deadline or end<start:return self._missing("EXPIRED",step_id,assertion_id)
        self._seq+=1
        ident="rb_"+uuid4().hex
        event_id="read_"+uuid4().hex
        doc={"source":SOURCE,**self._scope,"operation_id":self._operation,"stage":stage,
             "step_id":step_id,"assertion_id":assertion_id,"event_id":event_id,"seq":self._seq,
             "clock_id":self._clock_id,"captured_start_ns":start,"captured_end_ns":end,
             "elapsed_ns":end-start,"plan_digest":self._plan_digest,**measured}
        raw=canonical(doc);checksum=sha256(raw).hexdigest()
        ref={"evidence_id":ident,"evidence_digest":checksum}
        obs=make_observation(self._scope,source_kind="independent_service_read",completeness="COMPLETE",
                             evidence_refs=[ref],null_reasons={k:"NOT_APPLICABLE" for k in NULLABLE_FIELDS},
                             event_id=event_id,event_kind="independent_read",seq=self._seq,clock_id=self._clock_id,
                             operation_id=self._operation,step_id=step_id,assertion_id=assertion_id,status="OBSERVED")
        # A trusted session records what it actually sealed; externally
        # supplied digest strings cannot mint a new proof after execution.
        self._sealed[ident]={**self._scope,"kind":"independent_readback","sha256":checksum,
                             "evidence_id":ident,"observation":obs,"operation_id":self._operation,
                             "authorized":True,"plan_digest":self._plan_digest,"deadline_ns":self._deadline,"stage":stage}
        # Return defensive copies: a consumer mutating an observation cannot
        # rewrite the session's historical binding.
        return ReadbackResult(json.loads(canonical(obs)),raw,checksum)

    def sealed_registration(self,evidence_id: str) -> dict | None:
        """Copy the exact sealed registry record for trusted append-only storage."""
        row=self._sealed.get(evidence_id)
        return json.loads(canonical(row)) if row else None

    def verify(self, row: dict, raw: bytes | None, *, expected_scope: dict, operation_id: str) -> dict | None:
        """Exact readback check against this session's prior sealed records.

        A historical artifact remains valid after the capture deadline if it
        was acquired within it. Expiry never permits a new capture, and a
        changed/missing artifact is currently unverifiable, not recreated.
        Returns only bounded measured facts, never a PASS/FAIL verdict.
        """
        if not isinstance(row,dict):return None
        registration=self._sealed.get(row.get("evidence_id")) if isinstance(row.get("evidence_id"),str) else None
        if not registration:return None
        return verify_readback_registration(row,raw,registration,expected_scope=expected_scope,
                                            operation_id=operation_id,expected_plan_digest=self._plan_digest)


# V4 grouped, transactional-snapshot registry. The V3 API above is retained
# for its original one-group observations; it cannot provide V4 grouped proof.
OPERATION_READBACK_SOURCE = "shipready.operation-readback/v1"
OPERATION_OBSERVATION_SCHEMA = "shipready.operation-observation/v1"
_READ_STAGES = ("before","repeat","new_key")
_PHASE = dict(zip(_READ_STAGES,("baseline","after_duplicate","after_new")))
_PREDECESSOR = {"repeat":"same_second","new_key":"new_operation"}
_SNAPSHOT_ID = re.compile(r"snap_[a-f0-9]{32}\Z",re.ASCII)
_READBACK_ID = re.compile(r"orb_[a-f0-9]{32}\Z",re.ASCII)
_MAX_GROUPED_BYTES = 65536
_ACTIVE_SNAPSHOT_MINT = ContextVar("operation_readback_snapshot_mint",default=None)


def new_snapshot_id() -> str:
    """A trusted reader allocates this once for its actual atomic read."""
    ident="snap_"+uuid4().hex
    active=_ACTIVE_SNAPSHOT_MINT.get()
    if active is not None:active.add(ident)
    return ident


@dataclass(frozen=True)
class KeySnapshotGroup:
    snapshot_id: str
    key_digest: str
    record_digests: tuple[str,...]


@dataclass(frozen=True)
class KeyedSnapshot:
    snapshot_id: str
    groups: tuple[KeySnapshotGroup,...]


@dataclass(frozen=True)
class OperationReadReceipt:
    evidence_id: str
    evidence_digest: str
    stage: str
    observation_id: str
    snapshot_id: str


def _keyed_snapshot(value,keys):
    if (not isinstance(value,KeyedSnapshot) or not isinstance(value.snapshot_id,str)
            or not _SNAPSHOT_ID.fullmatch(value.snapshot_id) or not isinstance(value.groups,tuple)
            or len(value.groups)!=2):
        raise ValueError("KEYED_SNAPSHOT_INVALID")
    records={}
    for group in value.groups:
        if (not isinstance(group,KeySnapshotGroup) or group.snapshot_id!=value.snapshot_id
                or not isinstance(group.key_digest,str) or group.key_digest not in keys or group.key_digest in records
                or not isinstance(group.record_digests,tuple) or len(group.record_digests)>_MAX_RECORDS
                or not all(digest_valid(v) for v in group.record_digests)
                or len(set(group.record_digests))!=len(group.record_digests)):
            raise ValueError("KEYED_SNAPSHOT_INVALID")
        records[group.key_digest]=sorted(group.record_digests)
    if set(records)!=set(keys):raise ValueError("KEYED_SNAPSHOT_INVALID")
    return value.snapshot_id,records


def _exact_scope(value,expected):
    return isinstance(value,dict) and validate_operation_scope(expected) and all(value.get(k)==expected[k] for k in OPERATION_SCOPE_FIELDS)


def _copy(value):
    return json.loads(canonical(value))


_REGISTRY_SCHEMA = "shipready.operation-readback-registration/v1"
_SESSION_SCHEMA = "shipready.operation-readback-session/v1"
_SNAPSHOT_SCHEMA = "shipready.operation-snapshot-reservation/v1"
_MAX_PRIVATE_FILES = 512
_CORE_FIELDS = {"scope","keys","reader_ref","stage","clock_id","deadline_ns","allowed_delay_ms",
                "observation_id","snapshot_id","causal_after","anchor","session_id","session_digest",
                "snapshot_reservation","snapshot_reservation_digest"}
_ARTIFACT_FIELDS = {"source",*OPERATION_SCOPE_FIELDS,"stage","phase","snapshot_id","records","group_snapshot_ids","observation_id",
                    "clock_id","seq","causal_after","captured_start_ns","captured_end_ns","deadline_ns",
                    "window_elapsed_ms","window_complete","allowed_delay_ms","anchor_received_ns",
                    "previous_read_evidence_id","previous_read_evidence_digest","registration_digest"}


def _resolve_client(resolver,scope,keys,observation_id,phase):
    """Trusted resolver performs actual artifact readback; check scope again."""
    if not callable(resolver) or not identifier(observation_id):return None
    try:
        row=resolver(observation_id)
        if (not _exact_scope(row,scope) or row["schema"]!=OPERATION_OBSERVATION_SCHEMA
                or row["observation_id"]!=observation_id or row["phase"]!=phase or row["source_kind"]!="client_observed"
                or row["independently_verified"] is not True or row["completeness"]!="COMPLETE"
                or not identifier(row["evidence_id"]) or not digest_valid(row["evidence_digest"])
                or not identifier(row["clock_id"]) or type(row["seq"]) is not int or row["seq"]<=0):
            return None
        expected=keys[1] if phase=="new_operation" else keys[0]
        if row.get("operation_key_digest")!=expected:return None
        if phase=="detail":
            if not digest_valid(row.get("logical_id_digest")):return None
        elif (row.get("trigger_observed") is not True or not identifier(row.get("operation_id"))
              or not identifier(row.get("request_id"))):
            return None
        page=row.get("page_id")
        if page is not None and not identifier(page):return None
        return _copy({k:row[k] for k in row if k in (*OPERATION_SCOPE_FIELDS,"schema","observation_id",
                     "phase","source_kind","independently_verified","completeness","evidence_id","evidence_digest",
                     "clock_id","seq","causal_after","operation_key_digest","logical_id_digest","trigger_observed",
                     "operation_id","request_id","page_id")})
    except (KeyError,TypeError,ValueError,OSError,RecursionError,RuntimeError):
        return None


def _client_chain(registry,scope,keys,stage,observation_id,prior_ref,resolver):
    """Reread previous actual read and both client identities, never clocks across services."""
    if (stage not in _PREDECESSOR or not isinstance(prior_ref,dict)
            or not identifier(prior_ref.get("evidence_id")) or not digest_valid(prior_ref.get("evidence_digest"))):return None
    previous_stage="before" if stage=="repeat" else "repeat"
    prior=registry.verify(prior_ref.get("evidence_id"),scope=scope,stage=previous_stage,
                          key_digests=keys,causal_after=prior_ref.get("causal_after"),
                          evidence_digest=prior_ref.get("evidence_digest"),predecessor_resolver=resolver)
    if prior is None or prior["completeness"]!="COMPLETE":return None
    last=_resolve_client(resolver,scope,keys,observation_id,_PREDECESSOR[stage])
    if last is None or not identifier(last.get("causal_after")):return None
    earlier=_resolve_client(resolver,scope,keys,last["causal_after"],"same_first" if stage=="repeat" else "detail")
    if (earlier is None or earlier.get("causal_after")!=prior["observation_id"]
            or earlier["observation_id"]==last["observation_id"] or earlier["evidence_id"]==last["evidence_id"]
            or (earlier["clock_id"]==last["clock_id"] and earlier["seq"]>=last["seq"])):
        return None
    if stage=="repeat" and (earlier["operation_id"]==last["operation_id"] or earlier["request_id"]==last["request_id"]):
        return None
    return {"earlier":earlier,"last":last,
            "previous_read":{"evidence_id":prior["evidence_id"],"evidence_digest":prior["evidence_digest"],
                             "causal_after":prior["causal_after"],"observation_id":prior["observation_id"]}}


class OperationReadbackRegistry:
    """Trusted local reader registrations and append-only private evidence.

    The caller must be the isolated trusted verifier and register an actually
    independent, approved reader for the fixed scope. One session reservation
    per scope prevents replay after restart or unsuccessful attempts. A
    separate snapshot reservation prevents reusing a snapshot identity.

    Every artifact binds the hash of independently retained registry metadata.
    Reopen an existing registry with the exact trusted receipt digest and a
    trusted client-evidence resolver for historical verification; no new reader
    is called, no file is recreated, and no elapsed time is inferred across
    process restarts. The private directory is a trusted storage boundary;
    it is never selected from a public request or target service.
    """
    def __init__(self,private_dir: Path):
        directory=Path(private_dir).absolute()
        if directory.is_symlink() or not directory.is_dir() or directory.resolve()!=directory:
            raise ValueError("READBACK_PRIVATE_DIRECTORY_REQUIRED")
        self._directory=directory
        info=self._directory.stat()
        if os.name=="posix" and (stat.S_IMODE(info.st_mode)&0o077 or info.st_uid!=os.getuid()):
            raise ValueError("READBACK_PRIVATE_DIRECTORY_REQUIRED")
        self._dir_identity=(info.st_dev,info.st_ino)
        self._lock=RLock()
        self._readers={}
        self._sessions={}
        self._artifacts={}

    def _check_dir(self):
        info=self._directory.stat()
        if (self._directory.is_symlink() or self._directory.resolve()!=self._directory or not stat.S_ISDIR(info.st_mode)
                or (info.st_dev,info.st_ino)!=self._dir_identity
                or (os.name=="posix" and (stat.S_IMODE(info.st_mode)&0o077 or info.st_uid!=os.getuid()))):
            raise ValueError("READBACK_PRIVATE_DIRECTORY_CHANGED")

    def _write_private(self,name,value):
        self._check_dir()
        raw=canonical(value)
        if not 0<len(raw)<=_MAX_GROUPED_BYTES:raise ValueError("OPERATION_READBACK_SIZE")
        if sum(1 for _ in self._directory.iterdir())>=_MAX_PRIVATE_FILES:
            raise ValueError("OPERATION_READBACK_REGISTRY_LIMIT")
        file=self._directory/name
        flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)
        fd=os.open(file,flags,0o600)
        try:
            with os.fdopen(fd,"wb") as stream:
                fd=-1
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
        finally:
            if fd!=-1:os.close(fd)
        return sha256(raw).hexdigest(),len(raw)

    def _read_private(self,name,expected_digest=None,expected_size=None):
        self._check_dir()
        file=self._directory/name
        if file.is_symlink() or file.resolve().parent!=self._directory:
            raise ValueError("OPERATION_READBACK_UNTRUSTED_PATH")
        flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)
        fd=os.open(file,flags)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=_MAX_GROUPED_BYTES
                    or (expected_size is not None and info.st_size!=expected_size)
                    or (os.name=="posix" and (stat.S_IMODE(info.st_mode)&0o077 or info.st_uid!=os.getuid()))):
                raise ValueError("OPERATION_READBACK_UNTRUSTED_FILE")
            with os.fdopen(fd,"rb") as stream:
                fd=-1;raw=stream.read(info.st_size+1)
        finally:
            if fd!=-1:os.close(fd)
        checksum=sha256(raw).hexdigest()
        if len(raw)!=info.st_size or (expected_digest is not None and checksum!=expected_digest):
            raise ValueError("OPERATION_READBACK_DIGEST_MISMATCH")
        doc=json.loads(raw)
        if canonical(doc)!=raw:raise ValueError("OPERATION_READBACK_NONCANONICAL")
        return doc,checksum,len(raw)

    def register_reader(self,reader_ref: str, *, scope: dict, key_digests: tuple[str,str],
                        reader: Callable[[tuple[str,str]],KeyedSnapshot], authorized: bool):
        if (not identifier(reader_ref) or not validate_operation_scope(scope) or not validate_operation_keys(key_digests)
                or authorized is not True or not callable(reader)):
            raise ValueError("OPERATION_READER_REGISTRATION_INVALID")
        with self._lock:
            self._check_dir()
            if reader_ref in self._readers or len(self._readers)>=64:
                raise ValueError("OPERATION_READER_REGISTRATION_CONFLICT")
            self._readers[reader_ref]=({k:scope[k] for k in OPERATION_SCOPE_FIELDS},key_digests,reader)

    @staticmethod
    def _session_id(scope,keys):
        # Another keyset cannot reopen an already consumed run/case/plan.
        return "session_"+digest({k:scope[k] for k in OPERATION_SCOPE_FIELDS})

    def open_session(self,reader_ref: str, *, scope: dict, key_digests: tuple[str,str], allowed_delay_ms: int,
                     deadline_ns: int, predecessor_resolver: Callable[[str],dict|None], clock=time.monotonic_ns):
        if (not identifier(reader_ref) or not validate_operation_scope(scope) or not validate_operation_keys(key_digests)
                or type(allowed_delay_ms) is not int or not 0<=allowed_delay_ms<=60_000
                or type(deadline_ns) is not int or deadline_ns<0 or not callable(predecessor_resolver) or not callable(clock)):
            raise ValueError("OPERATION_READBACK_PLAN_INVALID")
        with self._lock:
            self._check_dir()
            registered=self._readers.get(reader_ref)
            if (registered is None or not _exact_scope(registered[0],scope) or registered[1]!=key_digests
                    or reader_ref in self._sessions):
                raise ValueError("OPERATION_READBACK_PLAN_NOT_REGISTERED")
            session=OperationReadbackSession(self,reader_ref,scope,key_digests,registered[2],
                                             allowed_delay_ms,deadline_ns,predecessor_resolver,clock)
            session_id=self._session_id(scope,key_digests)
            marker={"schema":_SESSION_SCHEMA,"scope":session._scope,"keys":list(key_digests),"reader_ref":reader_ref,
                    "clock_id":session._clock_id,"allowed_delay_ms":allowed_delay_ms,"deadline_ns":deadline_ns}
            try:checksum,_=self._write_private(session_id+".json",marker)
            except FileExistsError:
                # Even a previous failed/missing stage consumes this scope.
                raise ValueError("OPERATION_READBACK_SESSION_ALREADY_RESERVED") from None
            session._reservation=(session_id,checksum)
            self._sessions[reader_ref]=session
            return session

    def _save(self,session,doc,anchor):
        with self._lock:
            if self._sessions.get(session._reader_ref) is not session:
                raise ValueError("OPERATION_READBACK_SESSION_UNKNOWN")
            ident="orb_"+uuid4().hex
            snapshot_id=doc["snapshot_id"]
            mark_id="snapshot_"+digest(snapshot_id)
            snapshot_mark={"schema":_SNAPSHOT_SCHEMA,"snapshot_id":snapshot_id,"scope":session._scope,
                           "stage":doc["stage"],"observation_id":doc["observation_id"],"evidence_id":ident}
            # A crash leaves an unused reservation/orphan, not an accepted
            # artifact. Never reuse or synthesize a replacement proof.
            mark_sha,_=self._write_private(mark_id+".json",snapshot_mark)
            core={"scope":session._scope,"keys":list(session._keys),"reader_ref":session._reader_ref,
                  "stage":doc["stage"],"clock_id":session._clock_id,"allowed_delay_ms":session._delay,
                  "deadline_ns":session._deadline,"observation_id":doc["observation_id"],
                  "snapshot_id":snapshot_id,"causal_after":doc["causal_after"],"anchor":_copy(anchor) if anchor else None,
                  "session_id":session._reservation[0],"session_digest":session._reservation[1],
                  "snapshot_reservation":mark_id,"snapshot_reservation_digest":mark_sha}
            doc={**doc,"registration_digest":digest(core)}
            checksum,size=self._write_private(ident+".json",doc)
            registration={"schema":_REGISTRY_SCHEMA,"core":core,"evidence_id":ident,
                          "evidence_digest":checksum,"bytes":size}
            registration_sha,_=self._write_private(ident+".registry.json",registration)
            # Process-local cache stores only digest/resolver. The real source
            # of trust remains the immutable registry and exact bytes.
            self._artifacts[ident]={"digest":checksum,"registration_digest":registration_sha,
                                     "resolver":session._resolver}
            return OperationReadReceipt(ident,checksum,doc["stage"],doc["observation_id"],snapshot_id)

    def verify(self,evidence_id: str, *, scope: dict, stage: str, key_digests: tuple[str,str],
               causal_after: str|None, evidence_digest: str|None=None,
               predecessor_resolver: Callable[[str],dict|None]|None=None) -> dict|None:
        """Reread trusted registry and evidence, including after restart.

        A reopened registry NEEDS evidence_digest from the controller's
        recorded receipt and a read-only client resolver for linked stages.
        No reader or target is invoked in this method. No public caller
        supplies registry metadata or a claimed independently-verified flag.
        """
        try:
            if (not isinstance(evidence_id,str) or not _READBACK_ID.fullmatch(evidence_id)
                    or not validate_operation_scope(scope) or not validate_operation_keys(key_digests)
                    or stage not in _READ_STAGES or (causal_after is not None and not identifier(causal_after))
                    or (evidence_digest is not None and not digest_valid(evidence_digest))):
                return None
            with self._lock:
                live=self._artifacts.get(evidence_id)
                trusted_digest=evidence_digest or (live["digest"] if live else None)
                if trusted_digest is None or (live and live["digest"]!=trusted_digest):return None
                registration,_,_=self._read_private(evidence_id+".registry.json",
                                                     live["registration_digest"] if live else None)
                if (not isinstance(registration,dict) or set(registration)!={"schema","core","evidence_id","evidence_digest","bytes"}
                        or registration["schema"]!=_REGISTRY_SCHEMA or registration["evidence_id"]!=evidence_id
                        or registration["evidence_digest"]!=trusted_digest or type(registration["bytes"]) is not int):
                    return None
                core=registration["core"]
                if (not isinstance(core,dict) or set(core)!=_CORE_FIELDS or not _exact_scope(core["scope"],scope)
                        or core["keys"]!=list(key_digests) or core["stage"]!=stage or core["causal_after"]!=causal_after):
                    return None
                doc,_,_=self._read_private(evidence_id+".json",trusted_digest,registration["bytes"])
                if not isinstance(doc,dict) or set(doc)!=_ARTIFACT_FIELDS or doc["registration_digest"]!=digest(core):
                    return None
                if core["session_id"]!=self._session_id(scope,key_digests) or not digest_valid(core["session_digest"]):
                    return None
                marker,_,_=self._read_private(core["session_id"]+".json",core["session_digest"])
                if marker!={"schema":_SESSION_SCHEMA,"scope":core["scope"],"keys":list(key_digests),
                            "reader_ref":core["reader_ref"],"clock_id":core["clock_id"],
                            "allowed_delay_ms":core["allowed_delay_ms"],"deadline_ns":core["deadline_ns"]}:
                    return None
                if (not isinstance(core["snapshot_id"],str) or not _SNAPSHOT_ID.fullmatch(core["snapshot_id"])
                        or core["snapshot_reservation"]!="snapshot_"+digest(core["snapshot_id"])
                        or not digest_valid(core["snapshot_reservation_digest"])):
                    return None
                mark,_,_=self._read_private(core["snapshot_reservation"]+".json",core["snapshot_reservation_digest"])
                if mark!={"schema":_SNAPSHOT_SCHEMA,"snapshot_id":core["snapshot_id"],"scope":core["scope"],
                          "stage":stage,"observation_id":core["observation_id"],"evidence_id":evidence_id}:return None
                # Do not allow a caller to replace the existing session's
                # trusted client verifier. Reopened registry uses the
                # trusted verifier explicitly supplied by startup/03 adapter.
                resolver=live["resolver"] if live else predecessor_resolver
            return self._verified_row(doc,core,evidence_id,trusted_digest,scope,key_digests,resolver)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
            return None

    def _verified_row(self,doc,core,eid,checksum,scope,keys,resolver):
        stage=core["stage"]
        if (not _exact_scope(doc,scope) or doc.get("source")!=OPERATION_READBACK_SOURCE
                or doc.get("stage")!=stage or doc.get("phase")!=_PHASE[stage]
                or doc.get("snapshot_id")!=core["snapshot_id"] or doc.get("observation_id")!=core["observation_id"]
                or doc.get("causal_after")!=core["causal_after"] or doc.get("clock_id")!=core["clock_id"]
                or type(doc.get("seq")) is not int or doc["seq"]!=_READ_STAGES.index(stage)+1
                or doc.get("deadline_ns")!=core["deadline_ns"] or doc.get("allowed_delay_ms")!=core["allowed_delay_ms"]
                or not identifier(core["reader_ref"]) or not identifier(core["clock_id"]) or not identifier(core["observation_id"])):
            return None
        rec=doc.get("records")
        if (not isinstance(rec,dict) or set(rec)!=set(keys) or any(not isinstance(v,list) for v in rec.values())
                or doc.get("group_snapshot_ids")!={k:doc["snapshot_id"] for k in keys}):return None
        _keyed_snapshot(KeyedSnapshot(doc["snapshot_id"],tuple(KeySnapshotGroup(doc["snapshot_id"],k,tuple(rec[k]))
                        for k in keys)),keys)
        start,end,deadline,delay=doc["captured_start_ns"],doc["captured_end_ns"],core["deadline_ns"],core["allowed_delay_ms"]
        if any(type(x) is not int for x in (start,end,deadline,delay)) or not 0<=delay<=60_000 or not 0<=start<=end<deadline:
            return None
        anchor=core["anchor"]
        if stage=="before":
            if anchor is not None or any(doc.get(k) is not None for k in ("anchor_received_ns","previous_read_evidence_id",
                          "previous_read_evidence_digest","causal_after")):return None
            elapsed=0;complete=True
        else:
            if (not isinstance(anchor,dict) or type(anchor.get("received_ns")) is not int or anchor["received_ns"]<0
                    or not isinstance(anchor.get("previous_read"),dict) or not callable(resolver)):
                return None
            chain=_client_chain(self,scope,keys,stage,doc["causal_after"],anchor["previous_read"],resolver)
            if (chain is None or chain!={k:v for k,v in anchor.items() if k!="received_ns"}
                    or doc.get("anchor_received_ns")!=anchor["received_ns"] or start<anchor["received_ns"]
                    or doc.get("previous_read_evidence_id")!=anchor["previous_read"]["evidence_id"]
                    or doc.get("previous_read_evidence_digest")!=anchor["previous_read"]["evidence_digest"]):return None
            elapsed=(start-anchor["received_ns"])//1_000_000;complete=elapsed>=delay
        if type(doc.get("window_elapsed_ms")) is not int or doc["window_elapsed_ms"]!=elapsed or doc.get("window_complete") is not complete:
            return None
        return {"schema":OPERATION_OBSERVATION_SCHEMA,**{k:scope[k] for k in OPERATION_SCOPE_FIELDS},
                "phase":_PHASE[stage],"stage":stage,"snapshot_id":doc["snapshot_id"],
                "observation_id":doc["observation_id"],"records":_copy(rec),"clock_id":doc["clock_id"],
                "group_snapshot_ids":_copy(doc["group_snapshot_ids"]),
                "seq":doc["seq"],"causal_after":doc["causal_after"],"evidence_id":eid,"evidence_digest":checksum,
                "window_complete":complete,"window_elapsed_ms":elapsed,"allowed_delay_ms":delay,"source_kind":"independent_service_read",
                "completeness":"COMPLETE" if complete else "PARTIAL","independently_verified":True,
                "page_id":None,"operation_id":None,"request_id":None,
                "null_reasons":{"page_id":"NOT_APPLICABLE","operation_id":"NOT_APPLICABLE","request_id":"NOT_APPLICABLE"}}


class OperationReadbackSession:
    """Only opened by the trusted registry. No public constructor workflow."""
    def __init__(self,registry,reader_ref,scope,keys,reader,delay_ms,deadline_ns,resolver,clock):
        self._registry=registry
        self._reader_ref=reader_ref
        self._scope={k:scope[k] for k in OPERATION_SCOPE_FIELDS}
        self._keys=keys
        self._reader=reader
        self._delay=delay_ms
        self._deadline=deadline_ns
        self._resolver=resolver
        self._clock=clock
        self._clock_id="rbclock_"+uuid4().hex
        self._attempted=[]
        self._receipts={}
        self._anchors={}
        self._lock=RLock()
        self._reservation=None

    def _chain(self,stage,observation_id):
        previous_stage="before" if stage=="repeat" else "repeat"
        receipt=self._receipts.get(previous_stage)
        if receipt is None:return None
        previous_anchor=self._anchors.get(previous_stage)
        prior_ref={"evidence_id":receipt.evidence_id,"evidence_digest":receipt.evidence_digest,
                   "causal_after":previous_anchor["last"]["observation_id"] if previous_anchor else None}
        return _client_chain(self._registry,self._scope,self._keys,stage,observation_id,prior_ref,self._resolver)

    def note_predecessor(self,observation_id: str) -> bool:
        """Mark the first verified predecessor receipt on this local read clock.

        The business delay starts no earlier than this observation. Repeated
        notes are refused; unrelated-clock timestamps never start the window.
        """
        with self._lock:
            if not identifier(observation_id) or len(self._attempted) not in (1,2):return False
            stage=_READ_STAGES[len(self._attempted)]
            if stage in self._anchors:return False
            chain=self._chain(stage,observation_id)
            if chain is None:return False
            at=self._clock()
            if type(at) is not int or not 0<=at<self._deadline:return False
            self._anchors[stage]={**chain,"received_ns":at}
            return True

    def capture(self,stage: str, causal_after: str|None=None) -> OperationReadReceipt|None:
        """Single actual grouped read attempt at the predeclared stage.

        Returns an artifact receipt, not a truth flag. An early but intact
        snapshot may be retained as PARTIAL; it cannot be used as a FAIL.
        """
        with self._lock:
            if len(self._attempted)>=3 or stage!=_READ_STAGES[len(self._attempted)]:
                raise ValueError("OPERATION_READBACK_STAGE_NOT_AVAILABLE")
            self._attempted.append(stage)
            anchor=self._anchors.get(stage)
            if stage=="before":
                if causal_after is not None:return None
            elif (anchor is None or causal_after!=anchor["last"]["observation_id"]
                    or self._chain(stage,causal_after)!={k:v for k,v in anchor.items() if k!="received_ns"}):
                return None
            start=self._clock()
            if type(start) is not int or not 0<=start<self._deadline:return None
            if anchor and start<anchor["received_ns"]:return None
            elapsed=0 if anchor is None else (start-anchor["received_ns"])//1_000_000
            complete=anchor is None or elapsed>=self._delay
            issued=set();token=_ACTIVE_SNAPSHOT_MINT.set(issued)
            try:
                snapshot_id,records=_keyed_snapshot(self._reader(self._keys),self._keys)
                # A pre-cached or previously acquired snapshot (even an ID
                # never used by this registry) cannot stand in for the new
                # read. The trusted reader must allocate exactly one fresh
                # snapshot identity during this invocation.
                if issued!={snapshot_id}:return None
            except Exception:
                # No raw reader errors, query text, values or credentials.
                return None
            finally:_ACTIVE_SNAPSHOT_MINT.reset(token)
            end=self._clock()
            if type(end) is not int or not start<=end<self._deadline:return None
            doc={"source":OPERATION_READBACK_SOURCE,**self._scope,"stage":stage,"phase":_PHASE[stage],
                 "snapshot_id":snapshot_id,"records":records,"group_snapshot_ids":{k:snapshot_id for k in self._keys},
                 "observation_id":"orbobs_"+uuid4().hex,
                 "clock_id":self._clock_id,"seq":len(self._attempted),"causal_after":causal_after,
                 "captured_start_ns":start,"captured_end_ns":end,"deadline_ns":self._deadline,
                 "window_elapsed_ms":elapsed,"window_complete":complete,"allowed_delay_ms":self._delay,
                 "anchor_received_ns":anchor["received_ns"] if anchor else None,
                 "previous_read_evidence_id":anchor["previous_read"]["evidence_id"] if anchor else None,
                 "previous_read_evidence_digest":anchor["previous_read"]["evidence_digest"] if anchor else None}
            try:receipt=self._registry._save(self,doc,anchor)
            except (OSError,ValueError,TypeError):return None
            self._receipts[stage]=receipt
            return receipt
