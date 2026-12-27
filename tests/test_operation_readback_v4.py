"""Grouped independent operation readback protocol and genuine synthetic controls.

Public synthetic HTTP/JS fixtures and protocol-only negative samples,
not AutoTest/owner trial, not native form, not a live model or real login.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx

from shipready.independent_readback import (
    KeyedSnapshot, KeySnapshotGroup, OperationReadbackRegistry, new_snapshot_id,
    OPERATION_OBSERVATION_SCHEMA,
)
from shipready.observation_contract import canonical, digest
from qa.grouped_readback_lab import grouped_lab, grouped_reader, KEYS, KEY_DIGESTS, logical_id


def scope():
    return {"project_id":"fixture-project","revision":"fixture-revision","run_id":"run_"+uuid4().hex,
            "case_id":"case-fixture","case_version":1,"rule_digest":digest("independent business invariant"),
            "plan_digest":digest("fixed plan"),"target_build":digest("approved synthetic build")}


class ClientProofs:
    """Trusted fixture observer, not a public or production input adapter.

    For the actual fixture tests seal() is called only after a measured
    action/HTTP response. In protocol-negative tests it deliberately seals
    fixed synthetic fixture observations (not claims of an actual action).
    Resolver rechecks exact bytes and expected immutable registration.
    """
    def __init__(self,directory,frozen):
        directory.mkdir(mode=0o700);self.directory=directory;self.scope=frozen.copy();self._entries={}
        self.seq=0;self.clock="clientclock_"+uuid4().hex
    def seal(self,phase,key,prior,*,response_id=None,page_id=None,request_id=None,operation_id=None,source_kind="client_observed",
             fixture_clock=None,fixture_seq=None):
        self.seq+=1
        oid="clientobs_"+uuid4().hex;eid="clientev_"+uuid4().hex
        row={"schema":OPERATION_OBSERVATION_SCHEMA,**self.scope,"phase":phase,"observation_id":oid,
             "operation_key_digest":key,"causal_after":prior,"evidence_id":eid,"clock_id":fixture_clock or self.clock,
             "seq":self.seq if fixture_seq is None else fixture_seq,
             "source_kind":source_kind,"completeness":"COMPLETE","page_id":page_id,"operation_id":operation_id or "op_"+uuid4().hex,
             "request_id":request_id or "rq_"+uuid4().hex}
        if phase=="detail":row["logical_id_digest"]=response_id or logical_id(1)
        else:row["trigger_observed"]=True
        raw=canonical(row);path=self.directory/(eid+".json");path.write_bytes(raw);path.chmod(0o600)
        checksum=sha256(raw).hexdigest()
        self._entries[oid]=(path,checksum,row)
        return oid
    def resolve(self,oid):
        try:
            path,checksum,expected=self._entries[oid]
            raw=path.read_bytes()
            if sha256(raw).hexdigest()!=checksum or json.loads(raw)!=expected:return None
            return {**expected,"evidence_digest":checksum,"independently_verified":True}
        except (OSError,KeyError,ValueError):return None


def open_registry(root,frozen,reader,proofs,*,clock=time.monotonic_ns,delay=0,deadline=None):
    private=root/"readback";private.mkdir(mode=0o700,exist_ok=True)
    r=OperationReadbackRegistry(private)
    r.register_reader("fixture-independent",scope=frozen,key_digests=KEY_DIGESTS,reader=reader,authorized=True)
    sess=r.open_session("fixture-independent",scope=frozen,key_digests=KEY_DIGESTS,allowed_delay_ms=delay,
        deadline_ns=clock()+30_000_000_000 if deadline is None else deadline,predecessor_resolver=proofs.resolve,clock=clock)
    return r,sess,private


def verify(reg,frozen,receipt,prior,resolver=None,**kwargs):
    return reg.verify(receipt.evidence_id,scope=frozen,stage=receipt.stage,key_digests=KEY_DIGESTS,
                      causal_after=prior,evidence_digest=receipt.evidence_digest,predecessor_resolver=resolver,**kwargs)


class GroupedReadbackProtocol(unittest.TestCase):
    def test_actual_http_three_grouped_reads_wrong_key_and_historical_reverify(self):
        # A/C correct grouping, B same total but wrong assignment to K.
        for variant in "ABC":
            with self.subTest(variant=variant),TemporaryDirectory(prefix="grouped-v4-http-") as name:
                folder=Path(name);path=folder/"fixture.sqlite";frozen=scope();calls=[]
                proofs=ClientProofs(folder/"client",frozen)
                with grouped_lab(path,variant) as host, httpx.Client(trust_env=False,follow_redirects=False,timeout=3) as c:
                    registry,session,private=open_registry(folder,frozen,grouped_reader(path,calls),proofs)
                    baseline=session.capture("before")
                    b=verify(registry,frozen,baseline,None)
                    self.assertEqual(b["records"],{KEY_DIGESTS[0]:[],KEY_DIGESTS[1]:[]})
                    self.assertEqual(b["group_snapshot_ids"],{k:b["snapshot_id"] for k in KEY_DIGESTS})
                    first=c.post(host+"/create",json={"intent":KEYS[0]})
                    self.assertEqual(first.status_code,200)
                    first_id=first.json()["id"]
                    p1=proofs.seal("same_first",KEY_DIGESTS[0],b["observation_id"])
                    second=c.post(host+"/create",json={"intent":KEYS[0]})
                    self.assertEqual(second.status_code,200);self.assertEqual(second.json()["id"],first_id)
                    p2=proofs.seal("same_second",KEY_DIGESTS[0],p1)
                    self.assertTrue(session.note_predecessor(p2));self.assertFalse(session.note_predecessor(p2))
                    repeated=session.capture("repeat",p2)
                    dup=verify(registry,frozen,repeated,p2)
                    self.assertEqual(dup["records"],{KEY_DIGESTS[0]:[logical_id(first_id)],KEY_DIGESTS[1]:[]})
                    detail=c.get(host+"/detail");self.assertEqual(detail.status_code,200)
                    p3=proofs.seal("detail",KEY_DIGESTS[0],dup["observation_id"],response_id=logical_id(detail.json()["id"]))
                    fresh=c.post(host+"/create",json={"intent":KEYS[1]})
                    self.assertEqual(fresh.status_code,200);new_id=fresh.json()["id"]
                    p4=proofs.seal("new_operation",KEY_DIGESTS[1],p3)
                    self.assertTrue(session.note_predecessor(p4))
                    final=session.capture("new_key",p4)
                    row=verify(registry,frozen,final,p4)
                    self.assertEqual(len(calls),3)
                    self.assertEqual(sum(len(v) for v in row["records"].values()),2)
                    want={KEY_DIGESTS[0]:[logical_id(first_id)],KEY_DIGESTS[1]:[logical_id(new_id)]}
                    if variant=="B":want={KEY_DIGESTS[0]:sorted([logical_id(first_id),logical_id(new_id)]),KEY_DIGESTS[1]:[]}
                    self.assertEqual(row["records"],want)
                    self.assertEqual(len({x.snapshot_id for x in (baseline,repeated,final)}),3)
                    self.assertTrue(all(x["source_kind"]=="independent_service_read" and x["completeness"]=="COMPLETE" for x in (b,dup,row)))
                    self.assertEqual([x["seq"] for x in (b,dup,row)],[1,2,3])
                    self.assertEqual(len({x["clock_id"] for x in (b,dup,row)}),1)
                # Reopen private registry without a reader, with exact
                # controller receipt digest. The target HTTP service is OFF.
                reopened=OperationReadbackRegistry(private)
                self.assertEqual(verify(reopened,frozen,final,p4,proofs.resolve),row)
                self.assertIsNone(reopened.verify(final.evidence_id,scope=frozen,stage="new_key",key_digests=KEY_DIGESTS,causal_after=p4,
                                                   predecessor_resolver=proofs.resolve)) # trusted expected digest required
                self.assertIsNone(verify(reopened,{**frozen,"run_id":"other-run"},final,p4,proofs.resolve))
                self.assertIsNone(verify(reopened,{**frozen,"target_build":digest("different")},final,p4,proofs.resolve))
                self.assertIsNone(verify(reopened,frozen,final,p1,proofs.resolve))
                self.assertIsNone(reopened.verify(final.evidence_id,scope=frozen,stage="new_key",
                    key_digests=(KEY_DIGESTS[0],digest("wrong")),causal_after=p4,evidence_digest=final.evidence_digest,
                    predecessor_resolver=proofs.resolve))
                for target in (private/(final.evidence_id+".json"),private/(final.evidence_id+".registry.json"),proofs._entries[p1][0]):
                    raw=target.read_bytes();target.write_bytes(raw+b" ")
                    try:self.assertIsNone(verify(reopened,frozen,final,p4,proofs.resolve))
                    finally:target.write_bytes(raw)
                    target.unlink()
                    try:self.assertIsNone(verify(reopened,frozen,final,p4,proofs.resolve))
                    finally:target.write_bytes(raw);target.chmod(0o600)
                self.assertEqual(verify(reopened,frozen,final,p4,proofs.resolve),row)
                reopened.register_reader("another-ref",scope=frozen,key_digests=KEY_DIGESTS,reader=grouped_reader(path,calls),authorized=True)
                with self.assertRaises(ValueError):
                    reopened.open_session("another-ref",scope=frozen,key_digests=KEY_DIGESTS,allowed_delay_ms=0,
                        deadline_ns=time.monotonic_ns()+1_000_000_000,predecessor_resolver=proofs.resolve)
                self.assertEqual(len(calls),3)

    @unittest.skipUnless(os.getenv("SHIPREADY_CHROMIUM_EXECUTABLE"),"Explicit sandboxed Chromium required")
    def test_actual_sandboxed_browser_js_actions_and_grouped_readback(self):
        # Synthetic JS buttons only; this is not an owner-target/native-form
        # qualification. Browser default offline, all HTTP explicitly routed
        # to the single authorized synthetic fixture. No session credentials.
        from playwright.sync_api import sync_playwright, expect
        from urllib.parse import urlsplit

        origin="https://registered.shipready.invalid"
        csp=("default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; "
             "base-uri 'none'; sandbox allow-scripts allow-same-origin")
        for variant in ("A","B"):
            with self.subTest(variant=variant),TemporaryDirectory(prefix="grouped-v4-browser-") as name:
                folder=Path(name);path=folder/"fixture.sqlite";frozen=scope();calls=[]
                proofs=ClientProofs(folder/"client",frozen)
                with grouped_lab(path,variant) as host,httpx.Client(trust_env=False,follow_redirects=False,timeout=3) as http,sync_playwright() as pw:
                    browser=pw.chromium.launch(executable_path=os.environ["SHIPREADY_CHROMIUM_EXECUTABLE"],
                                              chromium_sandbox=True,args=["--disable-dev-shm-usage"])
                    context=browser.new_context(offline=True,service_workers="block")
                    observed={};unauthorized=[]
                    def forward(route):
                        request=route.request;u=urlsplit(request.url)
                        permitted=(u.scheme=="https" and u.netloc=="registered.shipready.invalid" and not u.query and not u.fragment
                                   and (request.method,u.path) in {("GET","/"),("POST","/create"),("GET","/detail")})
                        if not permitted:
                            unauthorized.append(True);route.abort();return
                        response=http.request(request.method,host+u.path,content=request.post_data_buffer,
                                              headers={"content-type":"application/json"} if request.method=="POST" else {})
                        # Only actual fixture response is delivered. The
                        # trusted observer keeps the bounded digest, never
                        # request/response body or headers in evidence.
                        observed[request]=("rq_"+uuid4().hex,response.status_code,sha256(response.content).hexdigest())
                        route.fulfill(status=response.status_code,body=response.content,
                            content_type=response.headers.get("content-type","application/json"),
                            headers={"Content-Security-Policy":csp,"Cache-Control":"no-store"})
                    context.route("**/*",forward)
                    context.route_web_socket("**/*",lambda socket:socket.close(code=1008,reason="synthetic HTTP only"))
                    page=context.new_page();pg="pg_"+uuid4().hex
                    try:
                        self.assertEqual(page.goto(origin+"/").status,200)
                        registry,session,_=open_registry(folder,frozen,grouped_reader(path,calls),proofs)
                        baseline=session.capture("before");b=verify(registry,frozen,baseline,None)
                        self.assertEqual(b["records"],{k:[] for k in KEY_DIGESTS})
                        def click(phase,button,key,prior,path):
                            op="op_"+uuid4().hex
                            with page.expect_response(lambda r:r.url==origin+path) as arrived:
                                page.get_by_test_id(button).click()
                            response=arrived.value
                            receipt=observed.get(response.request)
                            self.assertIsNotNone(receipt,"browser response has no actual forwarded request")
                            rid,status,body_digest=receipt
                            self.assertEqual(response.status,status)
                            self.assertEqual(status,200)
                            self.assertEqual(sha256(response.body()).hexdigest(),body_digest)
                            actual_id=response.json()["id"]
                            expect(page.get_by_test_id("state")).to_have_text(("detail-" if phase=="detail" else "created-")+str(actual_id))
                            obs=proofs.seal(phase,key,prior,response_id=logical_id(actual_id),page_id=pg,request_id=rid,operation_id=op)
                            return obs,actual_id
                        p1,first=click("same_first","same",KEY_DIGESTS[0],b["observation_id"],"/create")
                        p2,second=click("same_second","same",KEY_DIGESTS[0],p1,"/create")
                        self.assertEqual(first,second)
                        self.assertTrue(session.note_predecessor(p2));rep=session.capture("repeat",p2)
                        after=verify(registry,frozen,rep,p2)
                        self.assertEqual(after["records"],{KEY_DIGESTS[0]:[logical_id(first)],KEY_DIGESTS[1]:[]})
                        p3,detail=click("detail","detail",KEY_DIGESTS[0],after["observation_id"],"/detail")
                        self.assertEqual(detail,first)
                        p4,new=click("new_operation","other",KEY_DIGESTS[1],p3,"/create")
                        self.assertTrue(session.note_predecessor(p4));final=session.capture("new_key",p4)
                        row=verify(registry,frozen,final,p4)
                        expected={KEY_DIGESTS[0]:[logical_id(first)],KEY_DIGESTS[1]:[logical_id(new)]}
                        if variant=="B":expected={KEY_DIGESTS[0]:sorted([logical_id(first),logical_id(new)]),KEY_DIGESTS[1]:[]}
                        self.assertEqual(row["records"],expected)
                        self.assertEqual(len(calls),3)
                        actual=proofs.resolve(p4)
                        self.assertEqual(actual["page_id"],pg)
                        self.assertEqual(actual["causal_after"],p3)
                        self.assertEqual(len({proofs.resolve(x)["request_id"] for x in (p1,p2,p3,p4)}),4)
                        self.assertFalse(unauthorized)
                    finally:context.close();browser.close()

    def test_bad_readers_stale_cached_mixed_snapshot_wrong_keys_and_self_report_fail_closed(self):
        def valid(keys):
            sid=new_snapshot_id()
            return KeyedSnapshot(sid,tuple(KeySnapshotGroup(sid,k,()) for k in keys))
        cached=valid(KEY_DIGESTS) # created BEFORE capture, never accepted as new measurement
        def mixed(keys):
            sid=new_snapshot_id();other=new_snapshot_id()
            return KeyedSnapshot(sid,(KeySnapshotGroup(sid,keys[0],()),KeySnapshotGroup(other,keys[1],())))
        def wrong(keys):
            sid=new_snapshot_id()
            return KeyedSnapshot(sid,(KeySnapshotGroup(sid,keys[0],()),KeySnapshotGroup(sid,digest("wrong"),())))
        def malformed(keys):
            sid=new_snapshot_id()
            return KeyedSnapshot(sid,(KeySnapshotGroup(sid,keys[0],("not digest",)),KeySnapshotGroup(sid,keys[1],())))
        def self_report(keys):
            sid=new_snapshot_id()
            return {"snapshot_id":sid,"records":{k:[] for k in keys},"source_kind":"service_reported","independently_verified":True}
        for reader in (lambda _:cached,mixed,wrong,malformed,self_report):
            with self.subTest(reader=reader.__name__),TemporaryDirectory(prefix="grouped-negative-") as name:
                folder=Path(name);frozen=scope();proofs=ClientProofs(folder/"client",frozen);calls=[]
                def wrapped(keys):
                    calls.append(keys)
                    return reader(keys)
                registry,session,private=open_registry(folder,frozen,wrapped,proofs)
                self.assertIsNone(session.capture("before"))
                self.assertEqual(len(calls),1)
                self.assertFalse(list(private.glob("orb_*.json")))
                with self.assertRaises(ValueError):session.capture("before")
                # Scope reservation is consumed even though no artifact valid.
                reopened=OperationReadbackRegistry(private)
                reopened.register_reader("another",scope=frozen,key_digests=KEY_DIGESTS,reader=valid,authorized=True)
                with self.assertRaises(ValueError):
                    reopened.open_session("another",scope=frozen,key_digests=KEY_DIGESTS,allowed_delay_ms=0,
                        deadline_ns=time.monotonic_ns()+1_000_000_000,predecessor_resolver=proofs.resolve)

    def test_missing_chain_early_window_expiry_and_service_self_report(self):
        with TemporaryDirectory(prefix="grouped-window-") as name:
            folder=Path(name);frozen=scope();proofs=ClientProofs(folder/"client",frozen);now=[1];calls=[]
            def read(keys):
                calls.append(keys);sid=new_snapshot_id()
                return KeyedSnapshot(sid,tuple(KeySnapshotGroup(sid,k,()) for k in keys))
            registry,session,_=open_registry(folder,frozen,read,proofs,clock=lambda:now[0],delay=25,deadline=100_000_000)
            with self.assertRaises(ValueError):session.capture("repeat","fake")
            baseline=session.capture("before");b=verify(registry,frozen,baseline,None)
            p1=proofs.seal("same_first",KEY_DIGESTS[0],b["observation_id"])
            forged=proofs.seal("same_second",KEY_DIGESTS[0],p1,source_kind="service_reported")
            self.assertFalse(session.note_predecessor(forged))
            missing=proofs.seal("same_second",KEY_DIGESTS[0],"missing-prev")
            self.assertFalse(session.note_predecessor(missing))
            backwards=proofs.seal("same_second",KEY_DIGESTS[0],p1,fixture_seq=1)
            self.assertFalse(session.note_predecessor(backwards))
            # An explicit predecessor on another clock is validated by
            # identity, not by comparing unrelated sequence values.
            p2=proofs.seal("same_second",KEY_DIGESTS[0],p1,fixture_clock="different-clock",fixture_seq=1)
            self.assertTrue(session.note_predecessor(p2))
            early=session.capture("repeat",p2)
            early_row=verify(registry,frozen,early,p2)
            self.assertEqual((early_row["window_complete"],early_row["completeness"]),(False,"PARTIAL"))
            now[0]=99_000_000
            self.assertEqual(verify(registry,frozen,early,p2),early_row) # never retrospectively upgrade window
            p3=proofs.seal("detail",KEY_DIGESTS[0],early.observation_id)
            p4=proofs.seal("new_operation",KEY_DIGESTS[1],p3)
            self.assertFalse(session.note_predecessor(p4))
            self.assertIsNone(session.capture("new_key",p4))
            self.assertEqual(len(calls),2)
        with TemporaryDirectory(prefix="grouped-expire-") as name:
            folder=Path(name);frozen=scope();proofs=ClientProofs(folder/"client",frozen);now=[1];calls=[]
            def read(keys):calls.append(keys);raise AssertionError("expired/denied reader must not run")
            registry,session,private=open_registry(folder,frozen,read,proofs,clock=lambda:now[0],deadline=1)
            now[0]=2
            self.assertIsNone(session.capture("before"));self.assertEqual(calls,[])
            self.assertFalse(list(private.glob("orb_*.json")))
        with TemporaryDirectory(prefix="grouped-expire-during-") as name:
            folder=Path(name);frozen=scope();proofs=ClientProofs(folder/"client",frozen);now=[1];calls=[]
            def overdue(keys):
                calls.append(keys);sid=new_snapshot_id();now[0]=9
                return KeyedSnapshot(sid,tuple(KeySnapshotGroup(sid,k,()) for k in keys))
            registry,session,private=open_registry(folder,frozen,overdue,proofs,clock=lambda:now[0],deadline=8)
            self.assertIsNone(session.capture("before"));self.assertEqual(len(calls),1)
            self.assertFalse(list(private.glob("orb_*.json")))

    def test_symlink_permissions_and_authorization(self):
        with TemporaryDirectory(prefix="grouped-guard-") as name:
            folder=Path(name);frozen=scope();proofs=ClientProofs(folder/"client",frozen)
            private=folder/"readback";private.mkdir(mode=0o700)
            registry=OperationReadbackRegistry(private)
            def never(_):raise AssertionError("denied reader")
            with self.assertRaises(ValueError):
                registry.register_reader("denied",scope=frozen,key_digests=KEY_DIGESTS,reader=never,authorized=False)
            with self.assertRaises(ValueError):
                registry.open_session("denied",scope=frozen,key_digests=KEY_DIGESTS,allowed_delay_ms=0,
                    deadline_ns=time.monotonic_ns()+1_000_000_000,predecessor_resolver=proofs.resolve)
            if os.name=="posix":
                private.chmod(0o755)
                with self.assertRaises(ValueError):OperationReadbackRegistry(private)
                private.chmod(0o700)
                link=folder/"link";link.symlink_to(private,target_is_directory=True)
                with self.assertRaises(ValueError):OperationReadbackRegistry(link)

    def test_metadata_projection_keeps_only_verified_prefix_not_grouped_values(self):
        from shipready import operation_oracle
        from shipready.runtime_events import get_operation_observations_view
        with TemporaryDirectory(prefix="grouped-projection-") as name:
            folder=Path(name);frozen=scope();proofs=ClientProofs(folder/"client",frozen)
            def read(keys):
                sid=new_snapshot_id()
                return KeyedSnapshot(sid,tuple(KeySnapshotGroup(sid,k,()) for k in keys))
            registry,session,_=open_registry(folder,frozen,read,proofs)
            receipt=session.capture("before");row=verify(registry,frozen,receipt,None)
            # Projection-only isolated test: 03 owns real trusted prefix
            # resolution; feed the actually reverified read row directly to
            # test the metadata boundary, not to fake an owner business run.
            result={"status":"UNKNOWN","rows":[row],"reason_code":"REQUIRED_OPERATION_EVIDENCE_UNVERIFIED"}
            with patch.object(operation_oracle,"resolve_verified_operation_observations",return_value=result,create=True):
                view=get_operation_observations_view(frozen,readback_registry=registry)
                item,=view["observations"]
                self.assertTrue(view["independent_readback_collected"])
                self.assertFalse(view["independent_readback_complete"])
                self.assertFalse(view["business_verdict_derived"])
                self.assertEqual(view["verified_phase_count"],1)
                self.assertEqual(len(view["missing_phases"]),6)
                self.assertEqual(item["evidence_digest"],receipt.evidence_digest)
                self.assertNotIn("records",item);self.assertNotIn("group_snapshot_ids",item)
                self.assertTrue(all(k not in str(view) for k in KEY_DIGESTS))
            result["rows"][0]={**row,"run_id":"other"}
            with patch.object(operation_oracle,"resolve_verified_operation_observations",return_value=result,create=True):
                view=get_operation_observations_view(frozen,readback_registry=registry)
                self.assertEqual(view["observations"],[])
                self.assertFalse(view["independent_readback_collected"])
