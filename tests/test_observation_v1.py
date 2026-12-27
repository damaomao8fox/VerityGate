"""Observation/v1 shape, scope, exact evidence, and genuine loopback receipts.

The isolated targets and explicit negative controls are synthetic, not owner
application results. No model, auth credential, external network or user data.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from hashlib import sha256
import os
import unittest

from fastapi.testclient import TestClient

from shipready.api import create_app
from shipready.independent_readback import IndependentReadbackSession, verify_readback_registration
from shipready.observation_contract import (
    SCHEMA, digest, operation_id_valid, page_id_valid, references_match, validate_observation,
)
from shipready.runtime_trace import TraceRun, validate_document
from qa.backend_runtime.harness import policy, run_service, service_registration, MODELS_OFF
from qa.runtime.harness import case, req, run


class ObservationContracts(unittest.TestCase):
    def test_page_and_operation_are_explicit_and_legacy_compatible(self):
        rev={"project_id":"project-test","revision":"rev-test","mode":"static","files":[]}
        case={"case_id":"case-test","case_version":1,"steps":[]}
        run=TraceRun("run-test",rev)
        t=run.case(case)
        a,b=object(),object()
        t.current_step="first"
        pa=t.select_page(a)
        self.assertTrue(page_id_valid(pa))
        t.current_step="second";pb=t.select_page(b)
        self.assertNotEqual(pa,pb)
        op=t.begin_operation();self.assertTrue(operation_id_valid(op))
        # Request callback is for A while the executor's selected page is B.
        class Req:
            method="GET";url="http://127.0.0.1:1234/"
            resource_type="fetch";frame=SimpleNamespace(page=a)
        meta=t.browser_request(Req(),True)
        self.assertEqual(meta["page_id"],pa)
        self.assertIsNone(meta["operation_id"])
        t.request_event(meta,"request_response",200)
        other_op=t.begin_operation();self.assertNotEqual(op,other_op)
        api1=t.new_request("GET","http://127.0.0.1:1234/",True,source="api_step",operation_id=op)
        api2=t.new_request("GET","http://127.0.0.1:1234/",True,source="api_step",operation_id=op)
        self.assertNotEqual(api1["request_id"],api2["request_id"])
        self.assertEqual(api1["operation_id"],api2["operation_id"])
        t.request_event(api1,"api_response",200)
        t.request_event(api2,"api_response",200)
        doc=t.seal()
        record={"project_id":"project-test","revision":"rev-test","run_id":"run-test","mode":"static",
                "planned_cases":[{"case_id":"case-test","case_version":1}]}
        item={"case_id":"case-test","assertion_id":"trace"}
        self.assertTrue(validate_document(doc,record,item))
        by_kind=[e for e in doc["events"] if e["kind"]=="request_response"]
        self.assertEqual(by_kind[0]["page_id"],pa)
        self.assertNotIn("operation_id",by_kind[0])
        bad=deepcopy(doc);next(e for e in bad["events"] if e["kind"]=="request_response")["page_id"]=pb
        self.assertFalse(validate_document(bad,record,item))
        bad=deepcopy(doc);next(e for e in bad["events"] if e["kind"]=="request_start")["operation_id"]=op
        self.assertFalse(validate_document(bad,record,item))
        # Even another already-declared operation in this same case cannot
        # borrow this request's response or original evidence binding.
        bad=deepcopy(doc);next(e for e in bad["events"] if e["kind"]=="api_response")["operation_id"]=other_op
        self.assertFalse(validate_document(bad,record,item))
        # Historical format lacking page/operation fields remains readable;
        # no page or operation identity may be reconstructed from time.
        legacy=deepcopy(doc)
        legacy["events"]=[{k:v for k,v in e.items() if k not in {"page_id","operation_id"}} for e in legacy["events"]
                          if e["kind"] not in {"page_observed","page_selected","operation_start"}]
        self.assertTrue(validate_document(legacy,record,item))
        # Explicit old-format projection fixture: no live executor, and no
        # inference of page/operation from an otherwise valid old trace.
        from shipready.observation_view import _event_row
        old_start=next(e for e in legacy["events"] if e["kind"]=="api_request")
        eid="trace-legacy"
        old_row=_event_row(record,{**old_start,"case_version":1,"evidence_id":eid},legacy,
                           {eid:{"case_id":"case-test","sha256":sha256(json.dumps(legacy).encode()).hexdigest()}},
                           {},set(),{})
        self.assertTrue(validate_observation(old_row))
        self.assertIsNone(old_row["operation_id"])
        self.assertEqual(old_row["null_reasons"]["operation_id"],"MISSING_OPERATION")
        self.assertEqual(old_row["completeness"],"PARTIAL")

    def test_readback_is_scope_bound_authorized_once_and_time_bound(self):
        scope={"project_id":"p1","revision":"r1","run_id":"run1","case_id":"case1","case_version":1}
        op="op_"+"a"*32
        calls=[]
        now=[1]
        answer={"record_count":1,"record_digests":[digest("synthetic-only")],"state":"READY","value_digest":None}
        def reader():calls.append(True);return answer
        def session(authorized=True,fn=reader,deadline=10):
            return IndependentReadbackSession(scope,operation_id=op,target_digest=digest("target"),
                policy_digest=digest("policy"),input_digest=digest("intent"),reader_ref="reader-test",
                reader=fn,authorized=authorized,stages=("before","after","repeat"),deadline_ns=deadline,clock=lambda:now[0])
        denied=session(False).capture("before")
        self.assertEqual(denied.observation["completeness"],"MISSING")
        self.assertFalse(calls)
        s=session()
        first=s.capture("before",step_id="s1",assertion_id="assert1")
        self.assertTrue(validate_observation(first.observation))
        self.assertEqual(first.observation["source_kind"],"independent_service_read")
        self.assertEqual(s.verify(first.observation,first.raw,expected_scope=scope,operation_id=op),answer)
        registration=s.sealed_registration(first.observation["evidence_id"])
        self.assertEqual(verify_readback_registration(first.observation,first.raw,registration,
                    expected_scope=scope,operation_id=op,expected_plan_digest=s.plan_digest),answer)
        self.assertIsNone(verify_readback_registration(first.observation,first.raw,registration,
                    expected_scope=scope,operation_id=op,expected_plan_digest=digest("wrong-plan")))
        self.assertIsNone(verify_readback_registration(first.observation,first.raw,{**registration,"deadline_ns":0},
                    expected_scope=scope,operation_id=op,expected_plan_digest=s.plan_digest))
        self.assertIsNone(s.verify(first.observation,first.raw+b" ",expected_scope=scope,operation_id=op))
        self.assertIsNone(s.verify(first.observation,None,expected_scope=scope,operation_id=op))
        self.assertIsNone(s.verify(first.observation,first.raw,expected_scope={**scope,"project_id":"other"},operation_id=op))
        self.assertIsNone(s.verify(first.observation,first.raw,expected_scope=scope,operation_id="op_"+"b"*32))
        forged=deepcopy(first.observation);forged["seq"]=99
        self.assertIsNone(s.verify(forged,first.raw,expected_scope=scope,operation_id=op))
        # A valid-looking metadata declaration alone cannot upgrade a trace
        # receipt to an independent readback fact.
        self.assertFalse(references_match(first.observation,scope,{first.observation["evidence_id"]:
            {**scope,"sha256":first.evidence_digest,"kind":"runtime_trace"}}))
        with self.assertRaises(ValueError):s.capture("before")
        now[0]=11
        expired=s.capture("after")
        self.assertEqual(expired.observation["limitations"],["EXPIRED"])
        self.assertEqual(len(calls),1)
        # Historical evidence acquired in time stays readable; no fresh read.
        self.assertEqual(s.verify(first.observation,first.raw,expected_scope=scope,operation_id=op),answer)
        now[0]=1
        def over_deadline():
            now[0]=11;return answer
        self.assertEqual(session(fn=over_deadline).capture("before").observation["limitations"],["EXPIRED"])
        now[0]=1
        def lost():raise OSError("synthetic-private-exception-should-not-leave-reader")
        missing=session(fn=lost).capture("before")
        self.assertEqual(missing.observation["limitations"],["READER_UNAVAILABLE"])
        self.assertNotIn("synthetic-private",str(missing))
        bad=session(fn=lambda:{**answer,"unapproved_value":"synthetic-secret"}).capture("before")
        self.assertEqual(bad.observation["completeness"],"MISSING")

    def test_actual_backend_receipt_and_damaged_evidence(self):
        with TemporaryDirectory(prefix="obs-v1-") as name,patch.dict(os.environ,MODELS_OFF):
            root=Path(name);data=root/"runner"
            with run_service("instrumented",root/"svc","B") as host, TestClient(create_app(data_dir=data),base_url="http://127.0.0.1") as c:
                project=req(c,"POST","/projects/import",{"name":"Observation synthetic SDK","mode":"service",
                    "service":service_registration(host,True)},201)
                # The integrated controller explicitly allocates an operation
                # for this API step. Bind the unchanged independent HTTP 200
                # expectation to that exact step (the actual response is 503).
                check=case(c,project["project_id"],"Independent status control",
                           [{"step_id":"s1","action":"api","method":"GET","path":"/api/error"}],
                           [{"kind":"api_status","expected":200,"step_id":"s1"}],
                           ["synthetic-independent-rule"],policy(paths=("/api/error",)))
                actual=run(c,project,[check])
                self.assertEqual(actual["functional_status"],"FAIL")
                rid=actual["run_id"];cid=check["case_id"]
                url=f"/runs/{rid}/observations-v1"
                obs=req(c,"GET",url+"?case_id="+cid)
                self.assertEqual(obs["schema"],SCHEMA)
                self.assertFalse(obs["business_verdict_derived"])
                self.assertFalse(obs["independent_readback_collected"])
                self.assertTrue(all(validate_observation(r) for r in obs["observations"]))
                service=[r for r in obs["observations"] if r["source_kind"]=="service_reported"]
                self.assertTrue(service)
                self.assertTrue(all(r["completeness"]=="PARTIAL" for r in service))
                self.assertFalse(any(r["source_kind"]=="independent_service_read" for r in obs["observations"]))
                start=next(r for r in obs["observations"] if r["event_kind"]=="api_request")
                self.assertIsNone(start["page_id"])
                self.assertEqual(start["null_reasons"]["page_id"],"NOT_APPLICABLE")
                op=start["operation_id"]
                self.assertTrue(operation_id_valid(op),"integrated executor must bind the controller API operation")
                self.assertNotIn("operation_id",start["null_reasons"])
                group=[r for r in obs["observations"] if r["request_id"]==start["request_id"]]
                self.assertTrue({"api_request","upstream_start","upstream_response","api_response","api_finished",
                                 "backend_trace_received","backend_span"} <= {r["event_kind"] for r in group})
                self.assertTrue(all(r["operation_id"]==op and r["evidence_id"]==start["evidence_id"]
                                    and r["evidence_digest"]==start["evidence_digest"] for r in group))
                response=next(r for r in group if r["event_kind"]=="api_response")
                self.assertEqual(response["status"],503)
                declaration=next(r for r in obs["observations"] if r["event_kind"]=="operation_start")
                self.assertEqual(declaration["operation_id"],op)
                self.assertLess(declaration["seq"],start["seq"])
                assertion=next(r for r in obs["observations"] if r["event_kind"]=="assertion")
                self.assertEqual(assertion["operation_id"],op)
                self.assertEqual(assertion["status"],"FAIL")
                self.assertEqual(assertion["evidence_id"],start["evidence_id"])
                self.assertGreater(len(assertion["evidence_refs"]),1)
                stored=c.get(f"/api/v2/runs/{rid}/evidence/{start['evidence_id']}")
                self.assertEqual(stored.status_code,200)
                self.assertEqual(sha256(stored.content).hexdigest(),start["evidence_digest"])
                stored_group=[e for e in stored.json()["events"] if e.get("request_id")==start["request_id"]]
                self.assertEqual({e["event_id"] for e in stored_group},{e["event_id"] for e in group})
                self.assertTrue(all(e["operation_id"]==op for e in stored_group))
                self.assertTrue(all(r["run_id"]==rid and r["project_id"]==project["project_id"] and r["case_version"]==1 for r in obs["observations"]))
                ids={ref["evidence_id"]:ref["evidence_digest"] for r in obs["observations"] for ref in r["evidence_refs"]}
                for eid,checksum in ids.items():
                    content=c.get(f"/api/v2/runs/{rid}/evidence/{eid}").content
                    self.assertEqual(sha256(content).hexdigest(),checksum)
                self.assertNotIn("/api/error",str(obs));self.assertNotIn("http.handler",str(obs))
                req(c,"GET",url+"?case_id=outside-scope",code=404)
                req(c,"GET",url+"?limit=1001",code=422)
                note=next(e for e in actual["evidence"] if e["kind"]=="api_observation" and e["assertion_id"]=="a1")
                path=data/"v2-evidence"/rid/note["filename"]
                original=path.read_bytes()
                path.write_bytes(original+b" ")
                try:
                    damaged=req(c,"GET",url)
                    row=next(r for r in damaged["observations"] if r["event_kind"]=="assertion")
                    self.assertEqual(row["source_kind"],"unknown")
                    self.assertEqual(row["status"],"UNVERIFIED")
                    self.assertNotIn(note["evidence_id"],[x["evidence_id"] for x in row["evidence_refs"]])
                finally:path.write_bytes(original)
                trace=next(e for e in actual["evidence"] if e["kind"]=="runtime_trace")
                path=data/"v2-evidence"/rid/trace["filename"];original=path.read_bytes()
                path.unlink()
                try:
                    unavailable=req(c,"GET",url)
                    self.assertEqual(unavailable["status"],"UNAVAILABLE")
                    row,=unavailable["observations"]
                    self.assertEqual(row["completeness"],"MISSING")
                    self.assertIsNone(row["seq"]);self.assertIsNone(row["evidence_id"]);self.assertIsNone(row["request_id"])
                    self.assertEqual(req(c,"GET",f"/runs/{rid}")["functional_status"],"FAIL")
                finally:path.write_bytes(original)
