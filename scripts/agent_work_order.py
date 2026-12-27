#!/usr/bin/env python3
"""Trusted operator handoff for ShipReady SOL Agent jobs.

No model/API key or private tool is accessed by this script. Only local
loopback HTTP. The operator separately runs the approved worker and returns
its entire JSON object. File permissions protect the local capability; never
give the worker the control file or its directory.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
from urllib.parse import urlsplit

import httpx

MODEL="gpt-6.2-sol"
PROVIDER="sol_agent"
BASE="/api/v2/analysis/agent"
ID=re.compile(r"agentanalysis_[0-9a-f]{32}\Z")
DIGEST=re.compile(r"[0-9a-f]{64}\Z")
TOKEN=re.compile(r"[A-Za-z0-9_-]{32,128}\Z")
TERMINAL={"complete","blocked","cancelled","expired"}
WORKER_FAILURES=("WORKER_UNAVAILABLE","WORKER_PERMISSION_DENIED","WORKER_TIMEOUT","WORKER_RESULT_UNAVAILABLE")


class WorkOrderError(RuntimeError):
    pass


def _require(condition,message):
    if not condition:raise WorkOrderError(message)


def _decode(raw,limit=24000):
    _require(len(raw)<=limit,"JSON exceeds the permitted size.")
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out:raise ValueError("duplicate key")
            out[k]=v
        return out
    def invalid(_):raise ValueError("non-finite")
    try:value=json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=invalid)
    except (ValueError,UnicodeError,RecursionError):raise WorkOrderError("Expected a complete strict JSON object, with no duplicate keys.") from None
    _require(type(value) is dict,"Expected a JSON object.")
    return value


def _read_json(path,limit=24000):
    with Path(path).open("rb") as f:return _decode(f.read(limit+1),limit)


def _write_new(path,value):
    # Exclusive creation: no overwrite or symlink following.
    raw=(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False)+"\n").encode("utf-8")
    if os.name=="nt":
        from scripts import windows_private_acl
        try:fd=windows_private_acl.create_file(path)
        except windows_private_acl.PrivateAclError:
            raise WorkOrderError("Windows private file ACL creation or verification failed; no control written.") from None
    elif os.name=="posix":
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    else:raise WorkOrderError("Private control storage unsupported on this platform.")
    with os.fdopen(fd,"wb") as f:f.write(raw)


def _private_dir(path):
    p=Path(path)
    _require(p.is_dir() and not p.is_symlink(),"Control directory must be a real private directory.")
    if os.name=="posix":
        s=p.stat()
        _require(s.st_uid==os.getuid() and s.st_mode&0o077==0,"Control directory must be owner-only (0700).")
    elif os.name=="nt":
        from scripts import windows_private_acl
        try:windows_private_acl.verify_private(p,directory=True)
        except windows_private_acl.PrivateAclError:
            raise WorkOrderError("Control directory requires a protected private Windows ACL.") from None
    else:raise WorkOrderError("Private control storage unsupported on this platform.")
    return p


def _control(path):
    p=_private_dir(path)/"submit_control.json"
    _require(p.is_file() and not p.is_symlink(),"Missing private submit control.")
    if os.name=="posix":
        s=p.stat()
        _require(s.st_uid==os.getuid() and s.st_mode&0o077==0 and stat.S_ISREG(s.st_mode),"Submit control must be owner-only (0600).")
    elif os.name=="nt":
        from scripts import windows_private_acl
        try:windows_private_acl.verify_private(p,directory=False)
        except windows_private_acl.PrivateAclError:
            raise WorkOrderError("Submit control requires a protected private Windows ACL.") from None
    value=_read_json(p)
    old_fields={"base_url","job_id","project_id","lease_capability"}
    new_fields=old_fields|{"attempt_id","input_digest","dispatch_digest","recovery_capability"}
    _require(set(value) in (old_fields,new_fields),"Unexpected submit control structure.")
    if set(value)==new_fields:
        _require(value["attempt_id"]=="attempt_"+value["job_id"] and
                 all(type(value[k]) is str and DIGEST.fullmatch(value[k]) for k in ("input_digest","dispatch_digest"))
                 and type(value["recovery_capability"]) is str and TOKEN.fullmatch(value["recovery_capability"]),
                 "Invalid private recovery binding.")
    _require(type(value["job_id"]) is str and ID.fullmatch(value["job_id"]),"Invalid work order ID.")
    _require(type(value["lease_capability"]) is str and TOKEN.fullmatch(value["lease_capability"]),"Invalid lease.")
    _require(type(value["project_id"]) is str and bool(value["project_id"]),"Invalid project scope.")
    _base_url(value["base_url"])
    return p,value


def _create_private_dir(path=None):
    if os.name=="nt":
        from scripts import windows_private_acl
        directory=Path(path) if path else Path(tempfile.gettempdir())/("shipready-agent-"+secrets.token_hex(16))
        try:return windows_private_acl.create_directory(directory)
        except windows_private_acl.PrivateAclError:
            raise WorkOrderError("Windows private directory ACL creation or verification failed.") from None
    if os.name!="posix":raise WorkOrderError("Private control storage unsupported on this platform.")
    if path:
        directory=Path(path);directory.mkdir(mode=0o700,parents=False,exist_ok=False)
    else:directory=Path(tempfile.mkdtemp(prefix="shipready-agent-"))
    return _private_dir(directory)


def _base_url(value):
    try:
        u=urlsplit(value)
        local=ipaddress.ip_address(u.hostname or "").is_loopback
        valid=(local and u.scheme=="http" and u.port is not None and not u.username and not u.password
               and u.path in ("","/") and not u.query and not u.fragment)
    except (ValueError,TypeError):valid=False
    _require(valid,"Use a literal loopback HTTP URL with explicit port, e.g. http://127.0.0.1:8000.")
    return value.rstrip("/")


def _client(base_url):
    return httpx.Client(base_url=_base_url(base_url),timeout=45,follow_redirects=False,trust_env=False)


def _call(client,method,path,body=None,want=200):
    # Do not print server error bodies, raw request/model data or capabilities.
    try:
        with client.stream(method,path,**({"json":body} if body is not None else {})) as r:
            if r.status_code!=want:
                raise WorkOrderError(f"Local service returned HTTP {r.status_code} ({method} work order operation).")
            data=bytearray()
            for chunk in r.iter_bytes(8192):
                _require(len(data)+len(chunk)<=128000,"Local work order response exceeds the permitted size.")
                data.extend(chunk)
        return _decode(data,128000)
    except httpx.HTTPError:raise WorkOrderError("Local work order request failed; do not retry submissions automatically.") from None


def _request(value):
    allowed={"project_id","revision","task","run_id","case_id","requirements","rules","targets",
             "related_job_id","provider","cloud_consent","preview_digest","include_runtime_trace"}
    _require(set(value)<=allowed and {"project_id","revision","task","cloud_consent","preview_digest"}<=set(value),
             "Expected the exported task request, not a model payload, token, or answer.")
    _require(value.get("provider",PROVIDER)==PROVIDER and value["cloud_consent"] is True,
             "An explicit sol_agent cloud consent is required.")
    _require(type(value["preview_digest"]) is str and DIGEST.fullmatch(value["preview_digest"]),
             "A confirmed preview digest is required.")
    return {**value,"provider":PROVIDER}


def prepare_work_order(client,base_url,request,outdir):
    """Only the trusted operator calls this. No model is invoked."""
    base_url=_base_url(base_url)
    req=_request(request)
    p=_private_dir(outdir)
    _require(not any(p.iterdir()),"Handoff directory must be empty to prevent stale lease reuse.")
    preview=_call(client,"POST",BASE+"/preview",req)
    _require(preview.get("preview_digest")==req["preview_digest"],
             "Inputs changed since consented preview; return to the UI.")
    _require(preview.get("authorized") is True and preview.get("status")=="ready",
             "Agent preview is not authorized or ready.")
    created=_call(client,"POST",BASE+"/jobs",req,want=202)
    job=created.get("job_id")
    _require(type(job) is str and ID.fullmatch(job),"The service returned an invalid job identity.")
    if created.get("status")!="queued":
        # The server may finish a program-only result without any external call.
        _require(created.get("status") in TERMINAL,"Unexpected job state.")
        return {"job_id":job,"status":created["status"],"external_payload":False}
    try:
        capability=created.get("claim_capability")
        _require(type(capability) is str and TOKEN.fullmatch(capability),"Missing one-time claim capability.")
        claimed=_call(client,"POST",BASE+"/jobs/"+job+"/claim",
                     {"claim_capability":capability,"worker_label":"trusted-local-operator","project_id":req["project_id"]})
        lease=claimed.get("lease_capability")
        _require(claimed.get("status")=="claimed" and type(lease) is str and TOKEN.fullmatch(lease),
                 "Missing claimed lease.")
        payload={k:claimed[k] for k in ("system_prompt","model_input","response_schema")}
        _require(type(payload["system_prompt"]) is str and type(payload["model_input"]) is dict
                 and type(payload["response_schema"]) is dict,"Invalid redacted task payload.")
        _require(claimed.get("wire_digest")==preview.get("wire_digest"),"Claimed payload no longer matches preview.")
        # Persist the submit lease only in owner-only control. The external
        # payload is created separately and contains exactly three fields.
        control={"base_url":base_url,"job_id":job,"project_id":req["project_id"],"lease_capability":lease}
        if "recovery_capability" in claimed:
            recovery=claimed["recovery_capability"]
            _require(type(recovery) is str and TOKEN.fullmatch(recovery) and
                     claimed.get("attempt_id")=="attempt_"+job and
                     claimed.get("input_digest")==preview.get("preview_digest"),
                     "Invalid private recovery binding.")
            control.update(recovery_capability=recovery,attempt_id=claimed["attempt_id"],
                           input_digest=claimed["input_digest"],dispatch_digest=claimed["wire_digest"])
        _write_new(p/"submit_control.json",control)
        _write_new(p/"task_payload.json",payload)
        return {"job_id":job,"status":"claimed","external_payload":True}
    except Exception:
        # Avoid a queued/claimed orphan if a local file write or claim fails.
        # Never retry a claim or model submission.
        try:
            ended=_call(client,"POST",BASE+"/jobs/"+job+"/cancel")
            if ended.get("status") in TERMINAL:
                (p/"submit_control.json").unlink(missing_ok=True)
        except WorkOrderError:
            pass
        raise


def _forget_if_terminal(client,p,job):
    try:row=_call(client,"GET",BASE+"/jobs/"+job)
    except WorkOrderError:return None
    if row.get("status") in TERMINAL and not row.get("recovery_available"):p.unlink(missing_ok=True)
    return row


def submit_work_order(client,control_path,control,output,worker_model,observed=False):
    _require(worker_model==MODEL,"Explicit actual worker declaration must be gpt-6.2-sol.")
    _require(type(output) is dict,"Worker answer must be a strict JSON object.")
    job=control["job_id"];p=Path(control_path)
    row=_forget_if_terminal(client,p,job)
    _require(row and row.get("status")=="claimed" and row.get("project_id")==control["project_id"],
             "Lease is no longer claimed for this project.")
    try:
        result=_call(client,"POST",BASE+"/jobs/"+job+"/submit",
                     {"lease_capability":control["lease_capability"],"worker_model":worker_model,
                      "project_id":control["project_id"],"output":output,**_operator_witness(control,output,observed)})
    except WorkOrderError:
        # Network failure can be ambiguous. Never resubmit automatically;
        # only inspect terminal status and forget a consumed lease.
        _forget_if_terminal(client,p,job)
        raise
    if result.get("status") in TERMINAL:p.unlink(missing_ok=True)
    return {"job_id":job,"status":result.get("status"),"worker_submission_received":result.get("worker_submission_received")}


def _response_digest(output):
    encoded=json.dumps(output,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
    _require(len(encoded)<=16000,"Worker answer exceeds permitted size.")
    return sha256(encoded).hexdigest()


def _recovery_binding(control,output):
    _require("recovery_capability" in control,"This legacy work order cannot prove a recovery binding.")
    return { "project_id":control["project_id"],"input_digest":control["input_digest"],
             "dispatch_digest":control["dispatch_digest"],"response_digest":_response_digest(output) }


def _operator_witness(control,output,observed):
    if not observed:return {}
    binding=_recovery_binding(control,output)
    return {"execution_witness":{"kind":"trusted_operator_observed","attempt_id":control["attempt_id"],
                                 "dispatch_digest":binding["dispatch_digest"],"response_digest":binding["response_digest"]}}


def seal_work_order(client,control_path,control,output,observed=False):
    job=control["job_id"];p=Path(control_path)
    row=_forget_if_terminal(client,p,job)
    _require(row and row.get("status")=="claimed" and row.get("project_id")==control["project_id"],
             "Original claim is no longer active.")
    result=_call(client,"POST",BASE+"/jobs/"+job+"/seal",
                 {**_recovery_binding(control,output),"lease_capability":control["lease_capability"],
                  **_operator_witness(control,output,observed)})
    return {"job_id":job,"status":result["status"],"sealed":True,"model_called":False}


def recover_work_order(client,control_path,control,output,worker_model,observed=False):
    _require(worker_model==MODEL,"Explicit worker declaration required.")
    binding=_recovery_binding(control,output)
    job=control["job_id"];p=Path(control_path)
    row=_forget_if_terminal(client,p,job)
    _require(row and row.get("status")=="blocked" and row.get("recovery_available") and row.get("project_id")==control["project_id"],
             "The original interrupted order has no valid, unconsumed sealed reply.")
    try:
        result=_call(client,"POST",BASE+"/jobs/"+job+"/recover",
                     {**binding,"recovery_capability":control["recovery_capability"],"worker_model":worker_model,
                      "output":output,**_operator_witness(control,output,observed)},want=202)
    except WorkOrderError:
        _forget_if_terminal(client,p,job)
        raise
    p.unlink(missing_ok=True)
    return {"job_id":result.get("job_id"),"recovery_of":result.get("recovery_of"),
            "status":result.get("status"),"new_model_called":False}


def decline_work_order(client,control_path,control,reason_code):
    """Record an operator-observed blocker without a model result or a retry."""
    _require(reason_code in WORKER_FAILURES,"Provide one supported fixed work order failure reason.")
    job=control["job_id"];p=Path(control_path)
    row=_forget_if_terminal(client,p,job)
    _require(row and row.get("status")=="claimed" and row.get("project_id")==control["project_id"],
             "Lease is no longer claimed for this project.")
    try:
        result=_call(client,"POST",BASE+"/jobs/"+job+"/decline",
                     {"lease_capability":control["lease_capability"],"project_id":control["project_id"],
                      "reason_code":reason_code})
    except WorkOrderError:
        _forget_if_terminal(client,p,job)
        raise
    if result.get("status") in TERMINAL:p.unlink(missing_ok=True)
    return {k:result[k] for k in ("job_id","status","failure_reason_code","worker_submission_received")}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    prep=sub.add_parser("prepare",help="create/claim from the approved UI JSON; never launch a model")
    prep.add_argument("--base-url",default="http://127.0.0.1:8000")
    prep.add_argument("--request",type=Path,required=True)
    prep.add_argument("--directory",type=Path,help="new private directory; otherwise create a temporary directory")
    send=sub.add_parser("submit",help="submit actual complete worker JSON exactly once")
    send.add_argument("--directory",type=Path,required=True)
    send.add_argument("--output",type=Path,required=True)
    send.add_argument("--worker-model",choices=[MODEL],required=True)
    seal=sub.add_parser("seal",help="seal canonical worker reply digest only (before network interruption)")
    seal.add_argument("--directory",type=Path,required=True)
    seal.add_argument("--output",type=Path,required=True)
    seal.add_argument("--observed-worker",action="store_true",help="operator declares external execution was personally observed")
    recover=sub.add_parser("recover",help="one re-submission of exact sealed original reply after restart, no new inference")
    recover.add_argument("--directory",type=Path,required=True)
    recover.add_argument("--output",type=Path,required=True)
    recover.add_argument("--worker-model",choices=[MODEL],required=True)
    recover.add_argument("--observed-worker",action="store_true")
    send.add_argument("--observed-worker",action="store_true")
    decline=sub.add_parser("decline",help="end one lease with an operator-observed failure, no model answer")
    decline.add_argument("--directory",type=Path,required=True)
    decline.add_argument("--reason-code",choices=WORKER_FAILURES,required=True)
    cancel=sub.add_parser("cancel",help="cancel the private claimed work order")
    cancel.add_argument("--directory",type=Path,required=True)
    args=parser.parse_args()
    try:
        if args.command=="prepare":
            req=_read_json(args.request)
            base_url=_base_url(args.base_url)
            directory=_create_private_dir(args.directory)
            with _client(base_url) as client:
                result=prepare_work_order(client,base_url,req,directory)
            print(json.dumps({**result,"private_directory":str(directory.resolve())},ensure_ascii=False))
            if result["external_payload"]:
                print("Read ONLY task_payload.json's three fields and give their CONTENT to the approved Agent. Never share paths, control files, or capabilities.")
        else:
            path,control=_control(args.directory)
            with _client(control["base_url"]) as client:
                if args.command=="submit":
                    output=_read_json(args.output,16000)
                    result=submit_work_order(client,path,control,output,args.worker_model,observed=args.observed_worker)
                elif args.command=="seal":
                    result=seal_work_order(client,path,control,_read_json(args.output,16000),args.observed_worker)
                elif args.command=="recover":
                    result=recover_work_order(client,path,control,_read_json(args.output,16000),args.worker_model,args.observed_worker)
                elif args.command=="decline":
                    result=decline_work_order(client,path,control,args.reason_code)
                else:
                    result=_call(client,"POST",BASE+"/jobs/"+control["job_id"]+"/cancel")
                    if result.get("status") in TERMINAL:path.unlink(missing_ok=True)
                    result={k:result[k] for k in ("job_id","status")}
            print(json.dumps(result,ensure_ascii=False))
    except (WorkOrderError,OSError,KeyError,TypeError,ValueError) as exc:
        # Never provide full server bodies/tracebacks or capability values.
        parser.exit(1,"Work order operation stopped: "+(str(exc) if isinstance(exc,WorkOrderError) else type(exc).__name__)+"\n")


if __name__=="__main__":
    main()
