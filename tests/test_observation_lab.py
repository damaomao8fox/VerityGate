"""Controlled synthetic end-to-end evidence lanes (NOT AutoTest owner trial).

Actual sandboxed ShipReady browser/API runs, explicit HTTP barriers, actual
readonly independent DB observations, frozen expected outcomes. No sleep to
change requests or choose a passing attempt; only bounded condition waits.
The independent result is never counted as the platform's own assertion.
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from qa.runtime_observation_lab import Lab, running_lab, row_digest, snapshot
from qa.runtime.harness import MODELS_OFF, case, req, step, text
from shipready.api import create_app
from shipready.independent_readback import IndependentReadbackSession
from shipready.observation_contract import digest, page_id_valid, validate_observation

_BROWSER = bool(os.getenv("SHIPREADY_CHROMIUM_EXECUTABLE"))


class ObservationLab(unittest.TestCase):
    def setUp(self):
        folder=TemporaryDirectory(prefix="shipready-observation-lab-")
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.data=self.root/"runner"
        env=patch.dict(os.environ,{**MODELS_OFF,"SHIPREADY_SOL_AGENT_ENABLED":"0","SHIPREADY_ENABLE_SOL":"0"})
        env.start();self.addCleanup(env.stop)
        self.c=TestClient(create_app(data_dir=self.data),base_url="http://127.0.0.1")
        self.c.__enter__();self.addCleanup(self.c.__exit__,None,None,None)

    def project(self,host,title,methods=("GET",)):
        return req(self.c,"POST","/projects/import",{"name":title,"mode":"service",
                   "service":{"base_url":host,"path_prefix":"/","allowed_methods":list(methods),"authorized":True}},201)

    def start(self,p,check):
        return req(self.c,"POST","/runs",{"project_id":p["project_id"],"revision":p["revision"],
                   "case_ids":[check["case_id"]],"case_versions":{check["case_id"]:check["case_version"]}},202)

    def complete(self,r):
        deadline=time.monotonic()+50
        while time.monotonic()<deadline:
            result=req(self.c,"GET","/runs/"+r["run_id"])
            if result["status"] not in {"QUEUED","RUNNING"}:return result
            time.sleep(.04)  # bounded status polling, not a test action/delay
        self.fail("run completion deadline")

    def observed(self,r):
        out=req(self.c,"GET","/runs/"+r["run_id"]+"/observations-v1")
        self.assertTrue(all(validate_observation(x) for x in out["observations"]),out["status"])
        return out

    def await_event(self,event,reason,timeout=5):
        self.assertTrue(event.wait(timeout),reason)

    @unittest.skipUnless(_BROWSER,"Explicit sandboxed Chromium required")
    def test_release_order_abc_cancel_timeout_missing(self):
        scenarios=(("A","old_first","normal","PASS"),("A","new_first","normal","PASS"),
                   ("B","new_first","normal","FAIL"),("C","new_first","normal","PASS"),
                   ("A","new_first","cancel","PASS"),("C","new_first","timeout","PASS"))
        for index,(variant,order,termination,want) in enumerate(scenarios):
            with self.subTest(variant=variant,order=order,termination=termination):
                lab=Lab(self.root/f"race-{index}.sqlite",variant=variant,termination=termination)
                with running_lab(lab) as host:
                    p=self.project(host,"Synthetic controlled race")
                    check=case(self.c,p["project_id"],"Independent latest entity",
                               [step("open"),step("click","choose-a"),
                                step("wait","ready",value="ready-A",timeout_ms=5000),
                                step("click","choose-b"),step("wait","settled",value="stable",timeout_ms=5000)],
                               [text("selected","B"),text("reading","B"),
                                text("old-outcome","completed" if termination=="normal" else "aborted")],
                               ["Independent fixture latest entity and terminal render boundary"],
                               {"synthetic":True,"paths":["/metric","/ack","/barrier"],
                                "query_values":{"entity":["A","B"],"outcome":["completed","aborted"]},
                                "response_values":{"entity":["A","B"]},"dom_values":["A","B","completed","aborted","stable"]})
                    running=self.start(p,check)
                    try:
                        self.await_event(lab.arrived["A"],"first request did not reach approved fixture")
                        self.await_event(lab.arrived["B"],"second request did not reach approved fixture")
                        self.assertEqual(lab.request_order,["A","B"])
                        if termination=="normal":
                            first,second=("A","B") if order=="old_first" else ("B","A")
                            lab.released[first].set()
                            self.await_event(lab.acked[first],"first rendered acknowledgement missing")
                            lab.released[second].set()
                            self.await_event(lab.acked[second],"second rendered acknowledgement missing")
                            self.assertEqual(lab.ack_order,[first,second])
                        else:
                            # Cancellation/timeout is the app's own fixed
                            # AbortController policy; the observer waits for
                            # real terminal acknowledgement before releasing A.
                            lab.released["B"].set()
                            self.await_event(lab.acked["B"],"current entity acknowledgement missing")
                            self.await_event(lab.acked["A"],"old entity cancellation or timeout not observed")
                            self.assertEqual(lab.outcomes["A"],"aborted")
                            lab.released["A"].set()
                        r=self.complete(running)
                        self.assertEqual(r["functional_status"],want,r["cases"])
                    finally:lab.release_all()
                trace=req(self.c,"GET","/runs/"+r["run_id"]+"/trace")
                starts=[e for e in trace["events"] if e["kind"]=="request_start" and e.get("path")=="/metric"]
                self.assertEqual(len(starts),2)
                self.assertTrue(all(page_id_valid(e.get("page_id")) for e in starts),starts)
                self.assertEqual(len({e["page_id"] for e in starts}),1)
                self.assertTrue(all(e.get("operation_id") is None for e in starts))
                obs=self.observed(r)
                self.assertTrue(all(e["operation_id"] is None for e in obs["observations"] if e["event_kind"]=="request_start"))
                if index==1:
                    # Real trace removed from this isolated successful run:
                    # the previous functional history is not rewritten, but
                    # the current runtime evidence must be marked missing.
                    item=next(e for e in r["evidence"] if e["kind"]=="runtime_trace")
                    file=self.data/"v2-evidence"/r["run_id"]/item["filename"]
                    raw=file.read_bytes();file.unlink()
                    try:
                        missing=self.observed(r)
                        self.assertEqual(missing["status"],"UNAVAILABLE")
                        self.assertEqual(missing["counts"]["MISSING"],1)
                        self.assertEqual(req(self.c,"GET","/runs/"+r["run_id"])["functional_status"],"PASS")
                    finally:file.write_bytes(raw)

    def session(self,p,check,r,op,key,reader,deadline,stages):
        scope={"project_id":p["project_id"],"revision":p["revision"],"run_id":r["run_id"],
               "case_id":check["case_id"],"case_version":check["case_version"]}
        return scope,IndependentReadbackSession(scope,operation_id=op,target_digest=digest(p["revision"]),
                policy_digest=digest("independent synthetic operation contract V1"),input_digest=digest(key),
                reader_ref="isolated-readonly-sqlite",reader=reader,authorized=True,stages=stages,deadline_ns=deadline)

    @staticmethod
    def captured(session,stage,scope,op):
        result=session.capture(stage)
        return result,session.verify(result.observation,result.raw,expected_scope=scope,operation_id=op)

    @unittest.skipUnless(_BROWSER,"Explicit sandboxed Chromium required")
    def test_persistence_abc_real_pages_readonly_reopen_and_restart(self):
        for variant in "ABC":
            with self.subTest(variant=variant):
                path=self.root/f"persist-{variant}.sqlite";lab=Lab(path,variant=variant,family="persist")
                op="op_"+uuid4().hex
                deadline=time.monotonic_ns()+40_000_000_000
                with running_lab(lab) as host:
                    p=self.project(host,"Synthetic persistent task readback",("GET","POST"))
                    check=case(self.c,p["project_id"],"Independent empty database then exactly one saved task",
                               [step("open"),step("click","save"),step("wait","status",value="saved",timeout_ms=5000),
                                step("open",path="/records"),step("wait","loaded",value="loaded",timeout_ms=5000),
                                step("reload"),step("wait","loaded",value="loaded",timeout_ms=5000)],
                               [text("saved-id","1",step_id="s3"),text("count","1",step_id="s5"),
                                text("record-id","1",step_id="s5"),text("count","1",step_id="s7"),text("record-id","1",step_id="s7")],
                               ["Independent approved empty database and persisted record identity"])
                    running=self.start(p,check)
                    try:
                        self.await_event(lab.write_arrived,"save action did not reach synthetic server")
                        scope,s=self.session(p,check,running,op,"persist",lambda:snapshot(path,"persist"),deadline,
                                             ("before","after","new_context","restart","repeat"))
                        first,before=self.captured(s,"before",scope,op)
                        self.assertEqual(before["record_count"],0)
                        lab.allow_write.set()
                        r=self.complete(running)
                        self.assertEqual(r["functional_status"],"FAIL" if variant=="B" else "PASS",r["cases"])
                        after_result,after=self.captured(s,"after",scope,op)
                        self.assertEqual(after["record_count"],0 if variant=="B" else 1)
                        self.assertEqual(after["record_digests"],[] if variant=="B" else [row_digest("persist",1)])
                        self.assertIsNone(s.verify(after_result.observation,None,expected_scope=scope,operation_id=op))
                        self.assertEqual(lab.write_intents,["persist"])
                    finally:lab.release_all()
                    # A second run creates a fresh browser context; its own
                    # evidence remains in that scope, not attached as an
                    # assertion or page identity of the earlier run.
                    check2=case(self.c,p["project_id"],"Fresh independent browser context read",
                                [step("open",path="/records"),step("wait","loaded",value="loaded",timeout_ms=5000)],
                                [text("count","1"),text("record-id","1")],["Independent persisted record rule"])
                    reopened=self.complete(self.start(p,check2))
                    self.assertNotEqual(reopened["run_id"],r["run_id"])
                    self.assertEqual(reopened["functional_status"],"FAIL" if variant=="B" else "PASS")
                    _,new_context=self.captured(s,"new_context",scope,op)
                    self.assertEqual(new_context,after)
                # Restart only the disposable fixture using the same approved
                # store. This is a separate harness HTTP observation, not a
                # new product case or a generic login/persistence claim.
                with running_lab(Lab(path,variant=variant,family="persist")) as host2:
                    with httpx.Client(trust_env=False,follow_redirects=False,timeout=2) as c:
                        restarted=c.get(host2+"/records/persist")
                    self.assertEqual(restarted.status_code,200)
                    self.assertEqual(restarted.json()["count"],after["record_count"])
                    _,restart=self.captured(s,"restart",scope,op)
                    self.assertEqual(restart,after)

    def test_repeat_submission_abc_and_independent_missing(self):
        for index,variant in enumerate(("A","B","C","A")):
            with self.subTest(variant=variant,independent_missing=index==3):
                path=self.root/f"repeat-{index}.sqlite";lab=Lab(path,variant=variant,family="repeat")
                operation="op_"+uuid4().hex;op2="op_"+uuid4().hex
                deadline=time.monotonic_ns()+25_000_000_000
                with running_lab(lab) as host:
                    p=self.project(host,"Synthetic operation-key duplicate control",("GET","POST"))
                    check=case(self.c,p["project_id"],"Two writes for same key create exactly one logical task",
                               [{"action":"api","method":"POST","path":"/create","value":{"intent":"dedup"}},
                                {"action":"api","method":"POST","path":"/create","value":{"intent":"dedup"}},
                                {"action":"api","method":"POST","path":"/create","value":{"intent":"new"}},
                                {"action":"api","method":"GET","path":"/records/dedup"},
                                {"action":"api","method":"GET","path":"/records/new"}],
                               [{"kind":"api_field","field":"count","expected":1,"step_id":"s4"},
                                {"kind":"api_field","field":"count","expected":1,"step_id":"s5"}],
                               ["Independent approved unique logical operation and new-key rule"])
                    running=self.start(p,check)
                    missing=[False]
                    def reader():
                        if missing[0]:raise OSError("independent observer unavailable")
                        return snapshot(path,"dedup")
                    try:
                        self.await_event(lab.write_arrived,"first approved POST not observed")
                        scope,s=self.session(p,check,running,operation,"dedup",reader,deadline,("before","repeat"))
                        scope2,s2=self.session(p,check,running,op2,"new",lambda:snapshot(path,"new"),deadline,("before","new_key"))
                        self.assertEqual(self.captured(s,"before",scope,operation)[1]["record_count"],0)
                        self.assertEqual(self.captured(s2,"before",scope2,op2)[1]["record_count"],0)
                        lab.allow_write.set()
                        r=self.complete(running)
                        self.assertEqual(r["functional_status"],"FAIL" if variant=="B" else "PASS",r["cases"])
                        self.assertEqual(lab.write_intents,["dedup","dedup","new"])
                        missing[0]=index==3
                        result,actual=self.captured(s,"repeat",scope,operation)
                        if missing[0]:
                            # Target itself returns PASS; independently
                            # required evidence is absent, so no complete
                            # operation-quality judgement may be made.
                            self.assertIsNone(actual)
                            self.assertEqual(result.observation["completeness"],"MISSING")
                            self.assertEqual(result.observation["limitations"],["READER_UNAVAILABLE"])
                        else:
                            self.assertEqual(actual["record_count"],2 if variant=="B" else 1)
                        new=self.captured(s2,"new_key",scope2,op2)[1]
                        self.assertEqual(new["record_count"],1)
                    finally:lab.release_all()
