"""Append-only, scope-bound model dispatch observations (not provider proofs).

No prompt, raw output, request/control credentials, user path or API key is
stored. The checked wire and response digests are deliberately distinct.
"""
from __future__ import annotations

import json
import re
import sqlite3

from .v2_common import utc_now

SCHEMA = "shipready.dispatch-receipt/v1"
PROVIDERS = {"LOCAL_QWEN", "CODEX_CLI", "SOL_AGENT", "OFFLINE"}
EVENTS = {
    "prepared", "dispatch_requested", "process_started", "process_exited",
    "claimed", "sealed", "response_received", "validated", "rejected",
    "interrupted", "cancelled", "expired", "cache_reused", "program_only",
    "recovery_started", "recovery_disabled",
}
HEX = re.compile(r"[a-f0-9]{64}\Z")
_SAFE_OLDEST = ("execution_evidence", "timings")


def ensure_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS v2_dispatch_receipts(
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        provider TEXT NOT NULL, job_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
        project_id TEXT NOT NULL, revision TEXT NOT NULL, run_id TEXT, case_id TEXT,
        task TEXT NOT NULL, event TEXT NOT NULL, input_digest TEXT NOT NULL,
        dispatch_digest TEXT, response_digest TEXT, recovery_of TEXT,
        execution_evidence TEXT NOT NULL, validation_status TEXT NOT NULL,
        timings TEXT NOT NULL, recorded_at TEXT NOT NULL,
        UNIQUE(job_id,event))""")
    db.execute("CREATE INDEX IF NOT EXISTS v2_receipts_project ON v2_dispatch_receipts(project_id,provider,event)")
    db.execute("CREATE INDEX IF NOT EXISTS v2_receipts_job ON v2_dispatch_receipts(job_id,event_id)")


def has_table(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='v2_dispatch_receipts'").fetchone() is not None


def attempt_id(job_id):
    return "attempt_" + job_id


def _event_dict(row):
    event=dict(row)
    for key in _SAFE_OLDEST:
        event[key]=json.loads(event[key])
    event["schema"]=SCHEMA
    return event


def history(db,job_id):
    if not has_table(db):return []
    return [_event_dict(r) for r in db.execute("SELECT * FROM v2_dispatch_receipts WHERE job_id=? ORDER BY event_id",(job_id,))]


def summary(db,job_id):
    rows=history(db,job_id)
    if not rows:return None
    item=rows[-1].copy()
    item["events"]=[e["event"] for e in rows]
    item["execution_evidence"]={}
    item["timings"]={}
    for row in rows:
        observed=row["execution_evidence"]
        prior_witness=item["execution_evidence"].get("operator_witness_declared",False)
        item["execution_evidence"].update(observed)
        if prior_witness:item["execution_evidence"]["operator_witness_declared"]=True
        item["timings"].update(row["timings"])
    # An operator attestation or a locally observed CLI exit is not a
    # cryptographically verified external model identity, output or call count.
    item["execution_evidence"]["external_model_identity_verified"]=False
    item["execution_evidence"]["external_model_calls"]=0 if item["provider"] in ("LOCAL_QWEN","OFFLINE") else None
    item["execution_evidence"]["isolated_retest_status"]="NOT_RECORDED"
    return item


def _json(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False)


def record(db,row,event,*,provider=None,dispatch_digest=None,response_digest=None,recovery_of=None,
           evidence=None,validation_status=None,timings=None):
    """Append at most one server-observed stage per job, preserving bindings."""
    row=dict(row)
    if event not in EVENTS:raise ValueError("Unknown dispatch event")
    prior=db.execute("SELECT * FROM v2_dispatch_receipts WHERE job_id=? ORDER BY event_id DESC LIMIT 1",(row["job_id"],)).fetchone()
    if prior:
        prior=dict(prior)
        if provider is not None and provider!=prior["provider"]:raise ValueError("Dispatch mode changed")
        provider=prior["provider"]
        for k in ("project_id","revision","run_id","case_id","task","input_digest"):
            if row[k]!=prior[k]:raise ValueError("Dispatch binding changed")
        for name,received in (("dispatch_digest",dispatch_digest),("response_digest",response_digest),("recovery_of",recovery_of)):
            if received is not None and prior[name] is not None and received!=prior[name]:raise ValueError("Dispatch digest or recovery binding changed")
        dispatch_digest=dispatch_digest if dispatch_digest is not None else prior["dispatch_digest"]
        response_digest=response_digest if response_digest is not None else prior["response_digest"]
        recovery_of=recovery_of if recovery_of is not None else prior["recovery_of"]
        validation_status=validation_status if validation_status is not None else prior["validation_status"]
    # Legacy jobs never get an invented historical receipt via an update.
    elif event not in ("prepared","recovery_started"):
        return False
    if provider not in PROVIDERS:raise ValueError("Unknown dispatch provider")
    if not isinstance(row["input_digest"],str) or not HEX.fullmatch(row["input_digest"]):
        raise ValueError("Invalid input digest")
    if event=="recovery_started" and (provider!="SOL_AGENT" or
            not isinstance(recovery_of,str) or not re.fullmatch(r"attempt_agentanalysis_[a-f0-9]{32}",recovery_of)):
        raise ValueError("Unbound replay")
    if event=="prepared" and recovery_of is not None:raise ValueError("Fresh dispatch cannot be a replay")
    for digest in (dispatch_digest,response_digest):
        if digest is not None and not HEX.fullmatch(digest):raise ValueError("Invalid dispatch digest")
    evidence=evidence or {};timings=timings or {}
    permitted={"platform_dispatch_requested","process_started","process_exit_code","operator_claimed",
               "worker_submission_received","operator_witness_declared","operator_witness_reused","response_digest_kind","cache_reused",
               "program_only","replay","recovery_digest_sealed","external_model_identity_verified",
               "reason_code"}
    if set(evidence)-permitted:
        raise ValueError("Invalid dispatch evidence fields")
    bools=permitted-{"process_exit_code","response_digest_kind","reason_code"}
    if any(type(evidence[key]) is not bool for key in bools&evidence.keys()):
        raise ValueError("Invalid dispatch evidence flag")
    if "process_exit_code" in evidence and type(evidence["process_exit_code"]) is not int:
        raise ValueError("Invalid process exit observation")
    if evidence.get("response_digest_kind") not in (None,"cli_utf8_result_file","canonical_worker_json",
            "operator_sealed_canonical_json","canonical_validated_adapter_output"):
        raise ValueError("Unknown response digest source")
    if "reason_code" in evidence and (not isinstance(evidence["reason_code"],str) or
            not re.fullmatch(r"[A-Z0-9_]{1,64}",evidence["reason_code"])):
        raise ValueError("Invalid reason code")
    if evidence.get("external_model_identity_verified"):
        raise ValueError("This ledger cannot independently attest external model identity")
    if provider!="CODEX_CLI" and event in ("process_started","process_exited"):
        raise ValueError("Non-CLI dispatch has no observed subprocess")
    if provider!="SOL_AGENT" and any(evidence.get(k) for k in ("operator_claimed","operator_witness_declared","operator_witness_reused","replay")):
        raise ValueError("Operator attestation is not an inline provider observation")
    timing_keys={"queue_ms","operator_handoff_ms","validation_ms","lifecycle_ms","inference_ms","process_ms","provider_roundtrip_ms","total_wall_ms","recovery_gap_ms"}
    if set(timings)-timing_keys or any(v is not None and (type(v) is not int or v<0) for v in timings.values()):
        raise ValueError("Invalid dispatch timings")
    if timings.get("inference_ms") is not None:
        raise ValueError("Actual external inference duration is not measured by this dispatch ledger")
    db.execute("""INSERT INTO v2_dispatch_receipts
        (provider,job_id,attempt_id,project_id,revision,run_id,case_id,task,event,input_digest,dispatch_digest,
         response_digest,recovery_of,execution_evidence,validation_status,timings,recorded_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (provider,row["job_id"],attempt_id(row["job_id"]),row["project_id"],row["revision"],row["run_id"],
         row["case_id"],row["task"],event,row["input_digest"],dispatch_digest,response_digest,recovery_of,
         _json(evidence),validation_status or "NOT_CHECKED",_json(timings),utc_now()))
    return True


def aggregate(db,project_id):
    if not has_table(db):return {}
    counts={}
    for provider,event,n in db.execute("""SELECT provider,event,count(*) FROM v2_dispatch_receipts
        WHERE ? IS NULL OR project_id=? GROUP BY provider,event""",(project_id,project_id)):
        counts.setdefault(provider,{})[event]=n
    for provider,n in db.execute("""SELECT provider,count(DISTINCT job_id) FROM v2_dispatch_receipts
        WHERE (? IS NULL OR project_id=?) AND json_extract(execution_evidence,'$.operator_witness_declared')=1
        GROUP BY provider""",(project_id,project_id)):
        counts.setdefault(provider,{})["operator_witness_declared"]=n
    return counts
