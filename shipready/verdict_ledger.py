"""Append-only reviews and conservative, read-only VerdictLedger/v1 projection.

Functional run status remains the saved runner's status. This stricter audit
does not rewrite it. No service report is accepted as independent write/state
proof and no new target requests are made while projecting a run.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from contextlib import closing

from .oracle_manifest import MANIFEST_SCHEMA, SCOPE_SCHEMA, approver_alias, digest
from .v2_common import connect, error, new_id, utc_now

SCHEMA = "VerdictLedger/v1"
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_TERMINAL={"PASS","FAIL","PARTIAL","BLOCKED","UNVERIFIED","CANCELLED"}


def _hash(value):
    return isinstance(value,str) and bool(_SHA.fullmatch(value))


def _valid_scope(record):
    scope=record.get("oracle_scope")
    if not isinstance(scope,dict) or scope.get("schema")!=SCOPE_SCHEMA:
        return None
    try:
        if (scope["scope_digest"]!=digest({k:v for k,v in scope.items() if k!="scope_digest"}) or
                any(scope.get(k)!=record.get(k) for k in ("project_id","revision"))):
            return None
        if not isinstance(scope.get("requirements"),list) or not isinstance(scope.get("manifests"),list):
            return None
        if len(scope["requirements"])>300 or len(scope["manifests"])>7000:
            return None
        if len({r["reference"] for r in scope["requirements"]})!=len(scope["requirements"]):
            return None
        for m in scope["manifests"]:
            if (m.get("schema")!=MANIFEST_SCHEMA or m.get("manifest_digest")!=digest({k:v for k,v in m.items() if k!="manifest_digest"}) or
                any(m.get(k)!=scope.get(k) for k in ("project_id","revision","target_digest"))):
                return None
        return scope
    except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
        return None


def _traces(record):
    # Directly read the already scoped artifact, not get_run() (which may call
    # this projection). The file path stays local and is never returned.
    from .v2_runs import verified_evidence_path
    from hashlib import sha256
    found={}
    duplicate=set()
    for item in record.get("evidence",[]):
        if item.get("kind")!="runtime_trace" or item.get("available") is not True:
            continue
        key=item.get("case_id")
        try:
            raw=verified_evidence_path(record["run_id"],item["evidence_id"]).read_bytes()
            if sha256(raw).hexdigest()!=item["sha256"]:
                continue
            note=json.loads(raw)
            if any(note.get(k)!=record.get(k) for k in ("project_id","revision","run_id")) or note.get("case_id")!=key:
                continue
            entry={"events":note["events"],"case_version":note.get("case_version"),
                   "truncated":note.get("truncated") is True,"evidence_id":item["evidence_id"],"evidence_digest":item["sha256"]}
            if key in found:
                duplicate.add(key)
            found[key]=entry
        except Exception:
            continue
    return {k:v for k,v in found.items() if k not in duplicate}


def _artifacts(obs, artifacts, kinds):
    refs=obs.get("evidence_ids")
    if not isinstance(refs,list) or not refs or len(refs)!=len(set(refs)):
        return None
    selected=[]
    for ident in refs:
        item=artifacts.get(ident)
        if not item or not (item.get("available") is True and _hash(item.get("sha256")) and
                             item.get("case_id")==obs.get("case_id") and item.get("assertion_id")==obs.get("assertion_id")):
            return None
        selected.append({"evidence_id":ident,"evidence_digest":item["sha256"],"kind":item["kind"]})
    return selected if set(kinds) <= {item["kind"] for item in selected} else None


def _scoped_obs(m, record, obs, assertion_id):
    return (obs.get("run_id")==record["run_id"] and obs.get("revision")==m["revision"] and
            obs.get("case_id")==m["case_id"] and obs.get("case_version")==m["case_version"] and
            obs.get("assertion_id")==assertion_id)


def _trace_event(trace, obs, kind):
    rows=[e for e in trace["events"] if e.get("kind")==kind and e.get("assertion_id")==obs["assertion_id"] and
          e.get("case_id")==obs["case_id"] and e.get("step_id")==obs.get("step_id") and e.get("status")==obs.get("status")
          and e.get("observation_evidence_ids")==obs.get("evidence_ids")]
    return rows[0] if len(rows)==1 else None


def _obs_ref(record, obs, item, event, trace):
    return {"schema":"Observation/v1","run_id":record["run_id"],"project_id":record["project_id"],"revision":record["revision"],
            "case_id":obs["case_id"],"case_version":obs["case_version"],"step_id":obs.get("step_id"),
            "assertion_id":obs["assertion_id"],"page_id":None,"request_id":event.get("request_id"),"operation_id":None,
            "seq":event["seq"],"clock_id":event.get("clock_id"),"source_kind":"client_observed","evidence_id":item["evidence_id"],
            "evidence_digest":item["evidence_digest"],"completeness":"COMPLETE",
            "runtime_event_id":event["event_id"],"trace_evidence_id":trace["evidence_id"],
            "trace_evidence_digest":trace["evidence_digest"],
            "unknown_reason":"原执行器未采集独立页面/操作标识；此处仅为已验证断言及执行事件。"}


def _entry(record, scope, m, requirement, code, execution="UNKNOWN", assertion="UNKNOWN",
           evidence_status="UNKNOWN", refs=None, recorded=None):
    out={"schema":SCHEMA,"run_id":record["run_id"],"project_id":record["project_id"],"revision":record["revision"],
         "case_id":m["case_id"],"case_version":m["case_version"],"requirement_id":m.get("requirement_id"),
         "requirement_version":m.get("requirement_version"),"rule_digest":m["rule_digest"],
         "manifest_digest":m["manifest_digest"],"oracle_scope_digest":scope["scope_digest"],
         "target_digest":m["target_digest"],"policy_digest":m.get("policy_digest"),"lane":m.get("lane"),
         "assertion_id":requirement["assertion_id"],"comparator_id":m.get("comparator_id"),
         "execution_status":execution,"assertion_status":assertion,"evidence_status":evidence_status,
         "reason_code":code,"observation_refs":refs or [],"recorded_assertion_status":recorded,
         "recorded_at":record.get("finished_at"),"prior_record_id":None}
    return {**out,"projection_id":digest(out)}


def _replayable(value):
    # Do not infer hidden actuals from redaction or bounded/truncated values.
    if isinstance(value,str):
        return len(value)<16000 and not any(marker in value for marker in ("[redacted]","[truncated]","[unavailable]"))
    if isinstance(value,list):
        return len(value)<500 and all(_replayable(item) for item in value)
    if isinstance(value,dict):
        return len(value)<200 and all(len(k)<150 and _replayable(item) for k,item in value.items())
    return value is None or type(value) in (int,float,bool)


def _strict_equal(left,right):
    if type(left) is not type(right): return False
    if isinstance(left,list): return len(left)==len(right) and all(_strict_equal(x,y) for x,y in zip(left,right))
    if isinstance(left,dict): return set(left)==set(right) and all(_strict_equal(left[k],right[k]) for k in left)
    return left==right


def _compare(observation):
    actual,expected=observation.get("actual"),observation.get("expected")
    if not _replayable(actual) or not _replayable(expected):
        return None
    if observation["kind"]=="text_contains":
        return isinstance(actual,str) and isinstance(expected,str) and expected in actual
    return _strict_equal(actual,expected)


def _one(record, scope, m, requirement, plan, results, observations, artifacts, trace):
    ident=requirement["assertion_id"]
    obs=observations.get(ident,[])
    recorded=obs[0].get("recorded_status",obs[0].get("status")) if len(obs)==1 else None
    def finish(code, execution="UNKNOWN", assertion="UNKNOWN", evidence="UNKNOWN", refs=None):
        return _entry(record,scope,m,requirement,code,execution,assertion,evidence,refs,recorded)
    if not m["selected"]:
        return finish("CASE_NOT_SELECTED","NOT_TESTED","UNKNOWN","MISSING")
    if not plan or plan.get("case_version")!=m["case_version"] or plan.get("rule_digest")!=m["rule_digest"] or len(results)!=1:
        return finish("PLAN_OR_RESULT_SCOPE_MISMATCH","UNKNOWN","UNKNOWN","MISSING")
    result=results[0]
    if result.get("case_version")!=m["case_version"] or result.get("rule_digest")!=m["rule_digest"]:
        return finish("CASE_VERSION_OR_RULE_CHANGED","UNKNOWN","UNKNOWN","MISSING")
    if m.get("validity")!="PINNED_APPROVED":
        return finish("INDEPENDENT_ORACLE_UNBOUND","UNKNOWN","UNKNOWN","NOT_COLLECTED")
    if not trace or trace.get("case_version")!=m["case_version"]:
        return finish("CLIENT_TRIGGER_EVIDENCE_MISSING","BLOCKED" if result.get("status")=="BLOCKED" else "UNKNOWN",
                      "UNKNOWN","MISSING")
    prefixes=[]
    refs=[]
    for required in requirement["required_steps"]:
        step_id=required["step_id"]
        candidates=observations.get("step:"+step_id,[])
        if len(candidates)!=1:
            return finish("REQUIRED_ACTION_NOT_OBSERVED","BLOCKED","UNKNOWN","INCOMPLETE",refs)
        step=candidates[0]
        if (not _scoped_obs(m,record,step,"step:"+step_id) or step.get("step_id")!=step_id or
                step.get("kind")!="step" or step.get("status")!="OBSERVED" or step.get("expected")!=required["action"]):
            return finish("REQUIRED_ACTION_NOT_OBSERVED","BLOCKED","UNKNOWN","INCOMPLETE",refs)
        step_refs=_artifacts(step,artifacts,[])
        event=_trace_event(trace,step,"step_end")
        before=[e for e in trace["events"] if e.get("kind")=="step_start" and e.get("case_id")==m["case_id"]
                and e.get("step_id")==step_id and e.get("action")==required["action"]]
        if (not step_refs or not event or event.get("action")!=required["action"] or len(before)!=1 or
                before[0]["seq"]>=event["seq"] or prefixes and before[0]["seq"]<=prefixes[-1]):
            return finish("ACTION_EVIDENCE_INCOMPLETE","UNKNOWN","UNKNOWN","INCOMPLETE",refs)
        prefixes.append(event["seq"])
        refs.extend(_obs_ref(record,step,item,event,trace) for item in step_refs)
    if len(obs)!=1:
        return finish("REQUIRED_ASSERTION_MISSING_OR_DUPLICATE","EXECUTED","UNKNOWN","INCOMPLETE",refs)
    value=obs[0]
    if (not _scoped_obs(m,record,value,ident) or value.get("kind")!=requirement["kind"] or
            value.get("step_id")!=requirement["step_id"] or digest(value.get("expected"))!=requirement["expected_digest"] or
            digest(value.get("target"))!=requirement["target_digest"]):
        return finish("ASSERTION_OR_EXPECTATION_SCOPE_MISMATCH","EXECUTED","UNKNOWN","INCOMPLETE",refs)
    assertion_refs=_artifacts(value,artifacts,requirement["artifacts"])
    measured=_trace_event(trace,value,"assertion")
    if (value.get("status") not in {"PASS","FAIL"} or not assertion_refs or not measured or
            "value_available" not in measured or (prefixes and measured["seq"]<=prefixes[-1])):
        # Existing functional FAIL can be a step/locator/environment error;
        # the ledger requires an independent actual measurement, not a string
        # describing why no measurement occurred. Redacted actuals are fine:
        # value_available=False is a measured trace's explicit field.
        return finish("ASSERTION_MEASUREMENT_OR_ARTIFACT_UNVERIFIED","EXECUTED","UNKNOWN","INCOMPLETE",refs)
    refs.extend(_obs_ref(record,value,item,measured,trace) for item in assertion_refs)
    matched=_compare(value)
    if matched is None:
        return finish("ACTUAL_VALUE_REDACTED_OR_UNREPLAYABLE","EXECUTED","UNKNOWN","INCOMPLETE",refs)
    if ("PASS" if matched else "FAIL")!=value["status"]:
        return finish("REGISTERED_COMPARATOR_REPLAY_MISMATCH","EXECUTED","UNKNOWN","INCOMPLETE",refs)
    return finish("VERIFIED_MEASURED_ASSERTION","EXECUTED",value["status"],"COMPLETE",refs)


def project_ledger(record, *, _verified_traces=None):
    """Only for internal revalidated run views. Caller-supplied HTTP verdicts
    cannot reach this function; optional trace injection is a unit-test seam.
    """
    scope=_valid_scope(record)
    base={"schema":SCHEMA,"run_id":record.get("run_id"),"project_id":record.get("project_id"),"revision":record.get("revision"),
          "projection_kind":"READ_ONLY_RECHECK","entries":[],"prior_record_id":None,
          "recorded_at":record.get("finished_at"),"limitations":[]}
    if scope is None:
        base["status"]="INVALID_FROZEN_SCOPE" if record.get("oracle_scope") is not None else "LEGACY_NOT_COLLECTED"
        base["limitations"].append("本轮无可核验的冻结独立预期范围；不会追溯补造当时的账本。")
        return base
    traces=_traces(record) if _verified_traces is None else _verified_traces
    plans=defaultdict(list); results=defaultdict(list); obs=defaultdict(lambda:defaultdict(list)); artifacts={}
    duplicates=set()
    for p in record.get("planned_cases",[]):
        plans[p["case_id"]].append(p)
    for r in record.get("cases",[]):
        results[r["case_id"]].append(r)
    for o in record.get("observations",[]):
        obs[o["case_id"]][o["assertion_id"]].append(o)
    for e in record.get("evidence",[]):
        if e["evidence_id"] in artifacts: duplicates.add(e["evidence_id"])
        artifacts[e["evidence_id"]]=e
    for duplicate in duplicates: artifacts.pop(duplicate,None)
    rows=[]
    for m in scope["manifests"]:
        if not m["selected"]:
            continue
        key=m["case_id"]
        plan=plans[key][0] if len(plans[key])==1 else None
        for required in m["required_evidence"]:
            rows.append(_one(record,scope,m,required,plan,results[key],obs[key],artifacts,traces.get(key)))
    base.update(status="PROJECTED",scope_digest=scope["scope_digest"],entries=rows,
        limitations=["冻结规则与当前可回读证据分开呈现；原有历史结论不改写。",
            "只裁决已绑定规则和实际完成的动作/测量；服务自报、HTTP 200 或孤立截图不是独立持久化证据。"])
    return base


def coverage_progression(scope, ledger=None, *, mode="FROZEN_RUN"):
    """A rule is the unit: every mapped approved case and every required
    assertion must be evaluated, not simply one passing observation.
    """
    if not scope or mode in {"LEGACY_UNCOLLECTED","RUN_REVISION_MISMATCH"}:
        return {"schema":"shipready.coverage-progression/v1","scope_mode":mode,"total":None,
                "stages":[],"rows":[],"status":"UNKNOWN","limitations":["当时的冻结范围未采集或与所选快照不同。"]}
    required=defaultdict(list)
    for m in scope["manifests"]:
        if m.get("source_ref"):
            key=(m["source_ref"],m["case_id"],m["case_version"])
            required[key].extend(requirement["assertion_id"] for requirement in m["required_evidence"])
    observed=defaultdict(list)
    for entry in (ledger or {}).get("entries",[]):
        key=(str(entry.get("requirement_id"))+"@"+str(entry.get("requirement_version")),entry["case_id"],entry["case_version"])
        observed[key].append(entry)
    rows=[]
    for rule in scope["requirements"]:
        if not rule["applicable"]:
            continue
        independent=rule["independent_expected"] is True
        mapped=bool(rule["mapped_cases"])
        complete_actions=True; complete_evidence=True; has_fail=False; all_pass=True; has_observations=False
        reasons=[]
        for case in rule["mapped_cases"]:
            key=(rule["reference"],case["case_id"],case["case_version"])
            ids=required[key]
            entries=observed[key]
            has_observations |= bool(entries)
            all_actions=bool(ids) and len(entries)==len(ids) and set(ids)=={e["assertion_id"] for e in entries} and all(
                e["execution_status"]=="EXECUTED" for e in entries)
            all_evidence=all_actions and all(e["evidence_status"]=="COMPLETE" and e["assertion_status"] in {"PASS","FAIL"} for e in entries)
            complete_actions &= all_actions
            complete_evidence &= all_evidence
            has_fail |= any(e["assertion_status"]=="FAIL" and e["evidence_status"]=="COMPLETE" for e in entries)
            all_pass &= all_evidence and all(e["assertion_status"]=="PASS" for e in entries)
            reasons.extend(e["reason_code"] for e in entries if e["reason_code"]!="VERIFIED_MEASURED_ASSERTION")
            if not entries: reasons.append("REQUIRED_CASE_NOT_SELECTED_OR_UNRECORDED")
        approved_case=independent and mapped
        executed=approved_case and complete_actions
        evidence_complete=executed and complete_evidence
        passed=evidence_complete and all_pass and not has_fail
        blocked=any(reason in {"REQUIRED_ACTION_NOT_OBSERVED","CLIENT_TRIGGER_EVIDENCE_MISSING"} for reason in reasons) or rule["reason_code"]=="ORACLE_EVIDENCE_LANE_UNAVAILABLE"
        state="FAIL" if has_fail else "PASS" if passed else "BLOCKED" if blocked else "NOT_TESTED" if not mapped or not has_observations else "UNKNOWN"
        if mode=="CURRENT_INVENTORY_PREVIEW":
            state="BLOCKED" if rule["reason_code"]=="ORACLE_EVIDENCE_LANE_UNAVAILABLE" else "NOT_TESTED"
        rows.append({"reference":rule["reference"],"known":True,"independent_expected":independent,
            "approved_case":approved_case,"actions_executed":executed,"evidence_complete":evidence_complete,"passed":passed,
            "status":state,"incomplete":not evidence_complete,"reason_codes":sorted(set(reasons+[rule["reason_code"]]))})
    fields=(("known","已登记适用规则"),("independent_expected","有批准的独立预期"),("approved_case","有已批准用例"),
            ("actions_executed","全部所需动作已观察"),("evidence_complete","全部必需证据可裁决"),("passed","全部独立断言通过"))
    total=len(rows); last=total
    stages=[]
    for key,label in fields:
        n=sum(row[key] for row in rows)
        stages.append({"key":key,"label":label,"n":n,"d":last,"scope_denominator":total,
                       "ratio":None if not last else round(n/last*100,1)})
        last=n
    counts={key:sum(r["status"]==key for r in rows) for key in ("PASS","FAIL","BLOCKED","NOT_TESTED","UNKNOWN")}
    return {"schema":"shipready.coverage-progression/v1","scope_mode":mode,"scope_digest":scope["scope_digest"],
            "total":total,"retired_excluded":len(scope["requirements"])-total,"stages":stages,"rows":rows,
            "counts":counts,"incomplete":sum(r["incomplete"] for r in rows),"status":"UNKNOWN" if not total else "AVAILABLE",
            "limitations":["规则去重。一个确证失败仍为失败；同时保留其它断言缺证。",
                           "各阶段分母为上一阶段；scope_denominator 为全部冻结适用规则。未测、未知、受阻不计通过。"]}


def _review_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS v2_verdict_reviews(
        record_id TEXT PRIMARY KEY, prior_record_id TEXT, run_id TEXT NOT NULL, project_id TEXT NOT NULL,
        revision TEXT NOT NULL, scope_digest TEXT NOT NULL, reviewer_ref TEXT NOT NULL,
        recorded_at TEXT NOT NULL, projection_digest TEXT NOT NULL, projection TEXT NOT NULL)""")


def append_review(project_id, revision, run_id, reviewer_ref):
    from .v2_runs import get_run
    reviewer=approver_alias(reviewer_ref)
    run=get_run(run_id)
    if run["project_id"]!=project_id or run["revision"]!=revision:
        error(409,"VERDICT_SCOPE_MISMATCH","运行与项目/版本不一致。")
    if run.get("status") not in _TERMINAL:
        error(409,"VERDICT_RUN_NOT_TERMINAL","仅检查终态运行。")
    if "owner_operation_manifest" in run:
        try:
            from .qualified_owner_context import current_owner_bindings
            bindings=current_owner_bindings()
        except ImportError:
            bindings=None
        audit=project_owner_operation_ledger(run,owner_runtime=bindings.owner_runtime if bindings else None,
            readback_registry=bindings.readback_registry if bindings else None)
        if not audit.get("scope_digest"):
            error(409,"VERDICT_SCOPE_UNAVAILABLE","独立业主验收冻结范围未能核验，不补造历史账本。")
        projection={**audit,"status":"PROJECTED","owner_operation_status":audit["status"]}
    else:
        projection=project_ledger(run)
    if projection["status"]!="PROJECTED":
        error(409,"VERDICT_SCOPE_UNAVAILABLE","旧运行或已损坏的冻结范围不能补造历史账本。")
    # All statuses and digests derive from the server recheck, never the
    # payload. A repeated explicit review remains an append-only receipt.
    payload=json.dumps(projection,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
    if len(payload)>12*1024*1024:
        error(409,"VERDICT_REVIEW_TOO_LARGE","账本超过复核存储预算。")
    with closing(connect()) as conn, conn:
        _review_table(conn)
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT count(*) FROM v2_verdict_reviews WHERE run_id=?",(run_id,)).fetchone()[0]>=100:
            error(409,"VERDICT_REVIEW_LIMIT","本轮已经达到追加记录上限；保留所有已有回执。")
        previous=conn.execute("""SELECT record_id FROM v2_verdict_reviews WHERE run_id=? AND project_id=? AND revision=?
            ORDER BY rowid DESC LIMIT 1""",(run_id,project_id,revision)).fetchone()
        row={"record_id":new_id("verreview"),"prior_record_id":previous[0] if previous else None,
            "run_id":run_id,"project_id":project_id,"revision":revision,"scope_digest":projection["scope_digest"],
            "reviewer_ref":reviewer,"recorded_at":utc_now(),"projection_digest":digest(projection)}
        conn.execute("INSERT INTO v2_verdict_reviews VALUES (?,?,?,?,?,?,?,?,?,?)",(*row.values(),payload))
        return {**row,"projection":projection,"reviewer_basis":"declared_local_operator"}


def list_reviews(project_id, revision, run_id):
    from .v2_runs import get_run
    run=get_run(run_id)
    if run["project_id"]!=project_id or run["revision"]!=revision:
        error(409,"VERDICT_SCOPE_MISMATCH","运行与项目/版本不一致。")
    with closing(connect()) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='v2_verdict_reviews'").fetchone():
            return []
        return [dict(row) for row in conn.execute("""SELECT record_id,prior_record_id,run_id,project_id,revision,
            scope_digest,reviewer_ref,recorded_at,projection_digest FROM v2_verdict_reviews WHERE run_id=? AND project_id=? AND revision=?
            ORDER BY rowid DESC LIMIT 100""",(run_id,project_id,revision))]

def review_detail(project_id, revision, run_id, record_id):
    from .v2_runs import get_run
    run=get_run(run_id)
    if run["project_id"]!=project_id or run["revision"]!=revision:
        error(409,"VERDICT_SCOPE_MISMATCH","运行与项目/版本不一致。")
    with closing(connect()) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='v2_verdict_reviews'").fetchone():
            error(404,"VERDICT_REVIEW_NOT_FOUND","复核回执不存在。")
        row=conn.execute("""SELECT * FROM v2_verdict_reviews WHERE run_id=? AND project_id=? AND revision=?
            AND record_id=?""",(run_id,project_id,revision,record_id)).fetchone()
        if row is None:
            error(404,"VERDICT_REVIEW_NOT_FOUND","复核回执不存在。")
        item=dict(row)
        try:
            projection=json.loads(item["projection"])
            if (digest(projection)!=item["projection_digest"] or any(projection.get(k)!=item[k]
                    for k in ("run_id","project_id","revision","scope_digest"))):
                raise ValueError
        except (ValueError,TypeError,KeyError):
            error(409,"VERDICT_REVIEW_UNTRUSTED","历史复核回执摘要或范围不一致。")
        return {**item,"projection":projection,"historical_only":True,"limitations":["这是当时的复核投影；当前证据状态须另行复验。"]}


def project_owner_operation_ledger(record, *, owner_runtime=None, readback_registry=None):
    """Separate additive owner-operation audit projection; never mutate history.

    Manifest and two-field receipt references are resolved from the server's
    saved run, not from a request. A current PASS/FAIL exists only after both
    actual client and independent readback registries reverify all phases.
    """
    from .oracle_manifest import OPERATION_ASSERTION_ID, OPERATION_COMPARATOR, verify_operation_manifest
    from .operation_oracle import evaluate_verified_operation, _plan_matches
    manifest=record.get("owner_operation_manifest")
    historical=record.get("owner_operation_recorded")
    if not isinstance(historical,dict):historical={}
    base={"schema":SCHEMA,"projection_kind":"READ_ONLY_RECHECK",
          "run_id":record.get("run_id"),"project_id":record.get("project_id"),"revision":record.get("revision"),
          "recorded_status":historical.get("status") if historical.get("status") in {"PASS","FAIL","UNKNOWN","BLOCKED","UNVERIFIED"} else None,
          "recorded_reason_code":historical.get("reason_code"),"recorded_at":record.get("finished_at"),
          "case_id":None,"case_version":None,"entry":None,"entries":[]}
    if manifest is None:
        return {**base,"status":"BLOCKED","reason_code":"OWNER_OPERATION_ORACLE_NOT_COLLECTED","evidence_status":"MISSING"}
    if (not verify_operation_manifest(manifest) or any(record.get(k)!=manifest.get(k) for k in ("run_id","project_id","revision"))):
        return {**base,"status":"UNKNOWN","reason_code":"OWNER_OPERATION_MANIFEST_SCOPE_MISMATCH","evidence_status":"UNVERIFIED"}
    plans=[p for p in record.get("planned_cases",[]) if p.get("case_id")==manifest["case_id"] and
           p.get("case_version")==manifest["case_version"] and p.get("rule_digest")==manifest["rule_digest"]
           and p.get("execution_plan_digest")==manifest["plan_digest"]]
    execution_plans=record.get("execution_plans")
    if len(plans)!=1 or not isinstance(execution_plans,list) or len(execution_plans)!=1 or not _plan_matches(manifest,execution_plans[0]):
        return {**base,"status":"UNKNOWN","reason_code":"OWNER_OPERATION_MANIFEST_SCOPE_MISMATCH","evidence_status":"UNVERIFIED"}
    base.update(case_id=manifest["case_id"],case_version=manifest["case_version"],scope_digest=manifest["manifest_digest"])
    actual=evaluate_verified_operation(manifest,owner_runtime=owner_runtime,readback_registry=readback_registry,
                                       phase_refs=record.get("owner_operation_phase_refs"))
    passed=actual["status"] in {"PASS","FAIL"}
    # Historical record remains separate even if the current proof vanished.
    # If current reverified outcome differs from a recorded business verdict,
    # the discrepancy is unknown, not a rewritten verdict.
    mismatch=passed and base["recorded_status"] in {"PASS","FAIL"} and base["recorded_status"]!=actual["status"]
    status="UNKNOWN" if mismatch else actual["status"]
    reason="OWNER_OPERATION_HISTORICAL_VERDICT_MISMATCH" if mismatch else actual["reason_code"]
    evidence="COMPLETE" if passed and not mismatch else "MISSING" if status=="BLOCKED" else "UNVERIFIED"
    entry={"schema":SCHEMA,"run_id":manifest["run_id"],"project_id":manifest["project_id"],"revision":manifest["revision"],
        "case_id":manifest["case_id"],"case_version":manifest["case_version"],
        "requirement_id":manifest["requirement_id"],"requirement_version":manifest["requirement_version"],
        "rule_digest":manifest["rule_digest"],"manifest_digest":manifest["manifest_digest"],
        "target_digest":manifest["target_digest"],"target_build":manifest["target_build"],"policy_digest":manifest["policy_digest"],
        "plan_digest":manifest["plan_digest"],"lane":"OWNER_TARGET","assertion_id":OPERATION_ASSERTION_ID,
        "comparator_id":OPERATION_COMPARATOR,"execution_status":"EXECUTED" if evidence=="COMPLETE" else status,
        "assertion_status":status,"evidence_status":evidence,"reason_code":reason,
        "observation_refs":actual.get("evidence_refs",[]) if evidence=="COMPLETE" else [],
        "recorded_assertion_status":base["recorded_status"],"recorded_at":record.get("finished_at"),"prior_record_id":None}
    entry["projection_id"]=digest(entry)
    return {**base,"status":status,"reason_code":reason,"evidence_status":evidence,"entry":entry,"entries":[entry]}
