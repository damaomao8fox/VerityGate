"""Public lane, trigger, immutable-scope and owner-protocol regression tests.

All actual browser inputs are synthetic offline fixtures. The owner exchange
is specifically a contract negative control; it does not count as execution.
"""
from __future__ import annotations

import asyncio
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from qa.runtime.harness import MODELS_OFF, req, case, run, step, text, assert_evidence
from qa.owner_target.contract import ContractRefused, OwnerContractProbe
from shipready.api import create_app
from shipready.execution_plan import (STRICT, API_REPLAY, OWNER, NATIVE, JS_CONTROL, UNKNOWN,
    build_execution_plan, verify_execution_plan, target_digest, markup_trigger, _digest)
from shipready.v2_execution import _guarded_click, Issue

HTML="""<!doctype html><html>
<form id="order" data-testid="order" action="/unused" target="_self">
 <button data-testid="default">default submit</button>
 <button type="invalid" data-testid="invalid">invalid defaults to submit</button>
 <input type="submit" data-testid="submit-input" formaction="/overridden">
 <input type="image" data-testid="image-input" alt="image submit">
 <input type="search" data-testid="entry-text">
 <button type="button" data-testid="simple">ordinary</button>
 <button type="button" data-testid="programmatic">request submit</button>
 <button type="button" data-testid="changing">initially JS</button>
 <button type="button" data-testid="toggle">change trigger</button>
</form>
<button form="order" data-testid="external">external associated submit</button>
<label data-testid="label" for="outside-submit">label activation</label>
<input id="outside-submit" type="submit" form="order">
<a href="/unused" target="_blank" data-testid="other-window">new window</a>
<output data-testid="result">idle</output>
<script>
const out=document.querySelector('output'), form=document.querySelector('form');
const get=id=>document.querySelector('[data-testid='+id+']');
form.addEventListener('submit', e=>{e.preventDefault();out.textContent='submitted';});
get('simple').addEventListener('click',()=>out.textContent='changed');
get('programmatic').addEventListener('click',()=>form.requestSubmit());
get('toggle').addEventListener('click',()=>{get('changing').type='submit'});
</script></html>"""


def _import(c,name="Strict synthetic trigger fixture"):
    return req(c,"POST","/projects/import",{"name":name,"mode":"static","entry":"index.html",
        "files":[{"path":"index.html","content":HTML}]},201)


def _preview(c,p,d,lane=None):
    params={"case_id":d["case_id"],"case_version":d["case_version"],**({"lane":lane} if lane else {})}
    r=c.get(f'/api/v2/projects/{p["project_id"]}/revisions/{p["revision"]}/execution-plan',params=params)
    assert r.status_code==200,r.text
    return r.json()


def test_static_form_hints_and_readonly_case_preview():
    with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, MODELS_OFF):
        with TestClient(create_app(data_dir=Path(td)),base_url="http://127.0.0.1",client=("127.0.0.1",40221)) as c:
            p=_import(c)
            base=f'/projects/{p["project_id"]}/revisions/{p["revision"]}'
            profile=req(c,"GET",base+"/profile")
            controls={row["test_id"]:row for row in profile["controls"]}
            for tid in ("default","invalid","submit-input","image-input","external"):
                assert controls[tid]["trigger_kind"]==NATIVE
                assert controls[tid]["requires_live_recheck"]
            assert controls["entry-text"]["implicit_enter_candidate"] is True
            assert controls["simple"]["trigger_kind"]==JS_CONTROL
            assert controls["submit-input"]["action_override"] is True
            assert controls["other-window"]["target_nonself"] is True
            assert profile["execution_capabilities"]["owner_lane_status"]=="BLOCKED"
            approved=case(c,p["project_id"],"Native",[step("open"),step("click","default")],
                          [text("result","submitted")],["Independent synthetic requirement"])
            draft=case(c,p["project_id"],"Draft",[step("open"),step("click","default")],
                       [text("result","submitted")],["Independent synthetic requirement"],approve=False)
            plan=_preview(c,p,approved)
            assert plan["schema"]=="shipready.execution-plan/v1"
            assert plan["lane"]==STRICT and plan["trigger_kind"]==NATIVE
            assert plan["readiness"]=="REQUIRES_RUNTIME_CHECK"
            assert plan["block_reason"]=="STATIC_NATIVE_CANDIDATE_RUNTIME_GUARD_REQUIRED"
            assert not plan["trigger_observed"] and not plan["authorization_granted"]
            assert plan["target_digest"]==target_digest(p)
            assert verify_execution_plan(plan,p,approved)
            api=_preview(c,p,approved,API_REPLAY)
            assert api["readiness"]=="BLOCKED" and api["block_reason"]=="ORIGINAL_TRIGGER_SUBSTITUTION_FORBIDDEN"
            assert not verify_execution_plan(api,p,approved)
            owner=_preview(c,p,approved,OWNER)
            assert owner["readiness"]=="BLOCKED" and not owner["owner_executor_verified"] and not owner["allowed_origin_ids"]
            assert not verify_execution_plan(owner,p,approved)
            assert _preview(c,p,draft)["block_reason"]=="CASE_NOT_APPROVED"
            assert c.get("/api/v2"+base+"/execution-plan",
                         params={"case_id":approved["case_id"],"case_version":approved["case_version"],"credential":"synthetic-marker"}).status_code==422
            newer_scope=_import(c,"Other project")
            assert c.get(f'/api/v2/projects/{newer_scope["project_id"]}/revisions/{newer_scope["revision"]}/execution-plan',
                         params={"case_id":approved["case_id"],"case_version":approved["case_version"]}).status_code==409
            assert req(c,"GET","/runs")==[]


def test_api_only_plan_stays_separate_no_target_probe():
    with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, MODELS_OFF):
        with TestClient(create_app(data_dir=Path(td)),base_url="http://127.0.0.1",client=("127.0.0.1",40222)) as c:
            p=req(c,"POST","/projects/import",{"name":"Registered unreachable test origin","mode":"service",
              "service":{"base_url":"http://127.0.0.1:65492","path_prefix":"/api","allowed_methods":["GET"],"authorized":True}},201)
            d=case(c,p["project_id"],"Read contract",[step("api",path="/api/state",method="GET")],
                [{"kind":"api_status","expected":200}],["Independent approved contract"])
            plan=_preview(c,p,d)
            assert plan["lane"]==API_REPLAY and plan["trigger_kind"]=="API_REPLAY"
            assert plan["readiness"]=="APPROVED_API_REPLAY_CANDIDATE"
            assert verify_execution_plan(plan,p,d)
            assert not plan["trigger_observed"] and req(c,"GET","/runs")==[]
            out=deepcopy(p);out["service"]["allowed_methods"]=["POST"]
            assert not verify_execution_plan(plan,out,d)
            blocked=build_execution_plan(out,d)
            assert blocked["block_reason"]=="API_OUTSIDE_REGISTERED_SCOPE"


def _frozen():
    h=lambda symbol:"".join(symbol)*64
    p={"project_id":"project_"+("1"*32),"revision":"rev_"+("2"*32),"content_digest":h("a"),
       "mode":"static","can_run":True,"entry":"index.html","entry_url":"/index.html","source_binding":"verified"}
    c={"project_id":p["project_id"],"case_id":"case_"+("3"*32),"case_version":1,
       "rule_digest":h("b"),"review_state":"approved","steps":[{"step_id":"s1","action":"click","target":{"test_id":"submit"}}],
       "assertions":[{"kind":"text","expected":"done"}]}
    profile={"project_id":p["project_id"],"revision":p["revision"],"content_digest":p["content_digest"],
             "controls":[{"test_id":"submit","trigger_kind":NATIVE}]}
    return p,c,profile


def test_plan_hash_and_expiry_and_trigger_scope():
    p,c,profile=_frozen()
    now=datetime(2026,1,1,tzinfo=timezone.utc)
    valid=build_execution_plan(p,c,profile,now=now)
    assert verify_execution_plan(valid,p,c,now=now)
    for k,value in (("rule_digest","f"*64),("case_version",2),("target_digest","0"*64),
                    ("policy_digest","1"*64),("allowed_origin_ids",[]),("role_ref","role_"+"0"*32),
                    ("authorization_granted",True),("lane",OWNER)):
        invalid={**valid,k:value};invalid["plan_digest"]=_digest({a:b for a,b in invalid.items() if a!="plan_digest"})
        assert not verify_execution_plan(invalid,p,c,now=now)
    assert not verify_execution_plan(valid,p,c,now=now+timedelta(minutes=11))
    retired={**c,"review_state":"retired"}
    assert not verify_execution_plan(valid,p,retired,now=now)
    newer={**p,"revision":"rev_"+"4"*32}
    assert not verify_execution_plan(valid,newer,c,now=now)
    assert markup_trigger("input",{"type":"text","form":"f"},inside_form=False)["implicit_enter_candidate"]
    assert markup_trigger("button",{"type":"button"},inside_form=True)["trigger_kind"]==JS_CONTROL
    assert markup_trigger("button",{":type":"determinedAtRuntime"},inside_form=True)["trigger_kind"]==UNKNOWN


def _receipt(challenge):
    ref={"evidence_id":"ev_"+"5"*32,"evidence_digest":"9"*64,"run_id":challenge["run_id"],
         "case_id":challenge["case_id"],"case_version":challenge["case_version"],"assertion_id":"a1"}
    return {**{k:v for k,v in challenge.items() if k!="expires_at"},"schema":"shipready.owner-contract-receipt/v1",
        "execution_claim":"OBSERVED_SELF_REPORTED","observed_trigger_kind":NATIVE,"evidence_refs":[ref]}


def test_owner_contract_probe_rejects_replay_and_scope_never_gives_pass():
    p,c,profile=_frozen()
    now=datetime(2026,1,1,tzinfo=timezone.utc)
    owner=build_execution_plan(p,c,profile,requested_lane=OWNER,role_ref="role_"+"e"*32,now=now)
    probe=OwnerContractProbe(owner,run_id="run_"+"f"*32,target_build_digest="6"*64,trigger_kind=NATIVE,now=now)
    challenge=probe.challenge()
    receipt=_receipt(challenge)
    invalids=[{**receipt,"project_id":"project_other"},{**receipt,"policy_digest":"0"*64},
              {**receipt,"target_build_digest":"1"*64},{**receipt,"trigger_kind":JS_CONTROL},
              {**receipt,"challenge":"2"*64},{**receipt,"claimed_credentials":"unused synthetic marker"},
              {**receipt,"evidence_refs":[]},
              {**receipt,"evidence_refs":[{**receipt["evidence_refs"][0],"case_version":2}]},
              {**receipt,"evidence_refs":[receipt["evidence_refs"][0],receipt["evidence_refs"][0]]}]
    for bad in invalids:
        with unittest.TestCase().assertRaises(ContractRefused):probe.consume(bad,now=now)
    result=probe.consume(receipt,now=now)
    assert result["protocol_probe_consumed"] and not result["target_execution_verified"]
    assert result["execution_status"]=="UNVERIFIED" and result["assertion_status"]=="UNVERIFIED"
    with unittest.TestCase().assertRaises(ContractRefused):probe.consume(receipt,now=now)
    expired=OwnerContractProbe(owner,run_id="run_"+"4"*32,target_build_digest="6"*64,trigger_kind=NATIVE,now=now)
    expired_receipt=_receipt(expired.challenge())
    with unittest.TestCase().assertRaises(ContractRefused):expired.consume(expired_receipt,now=now+timedelta(minutes=6))
    cancelled=OwnerContractProbe(owner,run_id="run_"+"7"*32,target_build_digest="6"*64,trigger_kind=NATIVE,now=now)
    cancelled_receipt=_receipt(cancelled.challenge());cancelled.cancel()
    with unittest.TestCase().assertRaises(ContractRefused):cancelled.consume(cancelled_receipt,now=now)
    # A random caller cannot promote a probe-only blocked plan to a qualified dispatch.
    promoted={**owner,"readiness":"READY","owner_executor_verified":True}
    promoted["plan_digest"]=_digest({k:v for k,v in promoted.items() if k!="plan_digest"})
    with unittest.TestCase().assertRaises(ContractRefused):
        OwnerContractProbe(promoted,run_id="run_x",target_build_digest="6"*64,trigger_kind=NATIVE,now=now)


def test_guard_rechecks_the_pinned_live_handle_before_actual_click():
    class Handle:
        def __init__(self):self.reads=0;self.calls=[]
        async def evaluate(self,_):
            self.reads+=1
            return {"connected":True,"controls":[],"popup":False,"native":self.reads>1,
                    "nonNativeButton":self.reads==1}
        async def click(self,*,timeout,trial=False):self.calls.append(trial)
        async def dispose(self):pass
    class Locator:
        def __init__(self):self.handle=Handle()
        async def element_handle(self,**_):return self.handle
    loc=Locator()
    async def exercise():
        try:await _guarded_click(loc,1000,{})
        except Issue as exc:assert exc.status=="BLOCKED"
        else:raise AssertionError("native semantics changed during trial")
    asyncio.run(exercise())
    assert loc.handle.calls==[True]  # no actual click after trigger change


@unittest.skipUnless(os.environ.get("SHIPREADY_REQUIRE_BROWSER")=="1","Real sandbox browser qualification")
def test_real_sandbox_trigger_matrix_no_native_false_business_verdict():
    with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, MODELS_OFF):
        with TestClient(create_app(data_dir=Path(td)),base_url="http://127.0.0.1",client=("127.0.0.1",40223)) as c:
            p=_import(c)
            cases=[];expected={}
            for tid in ("default","invalid","submit-input","image-input","external","label","other-window","programmatic"):
                d=case(c,p["project_id"],tid,[step("open"),step("click",tid)],[text("result","submitted")],
                       ["Independent synthetic trigger contract"])
                cases.append(d);expected[d["case_id"]]="BLOCKED"
            changed=case(c,p["project_id"],"Change current trigger",
                         [step("open"),step("click","toggle"),step("click","changing")],
                         [text("result","submitted")],["Independent synthetic trigger contract"])
            normal=case(c,p["project_id"],"Ordinary explicit control",[step("open"),step("click","simple")],
                        [text("result","changed")],["Independent synthetic trigger contract"])
            cases.extend([changed,normal]);expected[changed["case_id"]]="BLOCKED";expected[normal["case_id"]]="PASS"
            actual=run(c,p,cases)
            observed={row["case_id"]:row["status"] for row in actual["cases"]}
            assert observed==expected,[(row["title"],row["status"],row["actual"]) for row in actual["cases"]]
            assert not any(o["status"]=="FAIL" for o in actual["observations"])
            assert_evidence(c,actual)
