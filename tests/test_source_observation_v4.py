"""Public V4 source candidate fixtures. No hidden QA answers or real user data."""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import uvicorn

from shipready.api import create_app
from shipready.source_graph import build_dependency_graph
from shipready.source_index import build_source_index
from shipready.v2_common import request_scope


def fixture_files(family,fault,rename):
    core="payload" if not rename else "u_z"
    middle="service" if not rename else "u_m"
    pub="public_api" if not rename else "u_x"
    repo="Sink" if not rename else "BinR"
    public="View" if not rename else "LayerR"
    action="insert" if not rename else "commit_atom"
    calc="adjust" if not rename else "project_atom"
    guard="permit" if not rename else "predicate_atom"
    files={
        "pkg/main.py":(
            "from fastapi import FastAPI, HTTPException\n"
            f"from .{pub} import new_view as initializer\n"
            "app=FastAPI()\nactor=initializer()\n"
            "@app.get('/ready')\ndef readiness():return {'ok':True}\n"
            ),
        f"pkg/{pub}.py":f"from .{middle} import factory as new_view\n",
        f"pkg/{middle}.py":(
            f"from .{core} import {repo} as Box, {calc} as model, {guard} as allowed\n"
            f"def factory():return {public}()\n"
            f"class {public}:\n"
            "    def __init__(self):\n        tmp=Box()\n        self.storage=tmp\n"
            f"    def apply(self,item):\n        return self.storage.{action}(item)\n"
            "    def amount(self):\n        return self.storage.amount()\n"
            "    def compute(self,n):\n        return self.storage.compute(n)\n"
            "    def authorized(self,role):\n        return allowed(role)\n"
            ),
        f"pkg/{core}.py":(
            f"class {repo}:\n"
            "    def __init__(self):\n        self.entries=[]\n"
            f"    def {action}(self,item):\n"
            +("        return {'accepted':True}\n" if fault and family=="write" else
              "        self.entries.append(item)\n        return {'accepted':True}\n")
            +"    def amount(self):return len(self.entries)\n"
            f"    def compute(self,n):return {calc}(n)\n"
            f"def {calc}(n):\n    return n * {2 if fault and family=='field' else 3}\n"
            f"def {guard}(role):\n    return role {'!=' if fault and family=='permission' else '=='} 'operator'\n"),
        "pkg/decoy.py":(
            f"def {calc}(n):return -100\n"
            f"def {guard}(role):return True\n"
            f"class {repo}:\n    def {action}(self,item):return None\n")
    }
    files["pkg/main.py"]+=(
        "@app.post('/store')\ndef create(body:dict):return actor.apply(body['item'])\n"
        "@app.get('/size')\ndef size_view():return {'metrics':{'total':actor.amount()}}\n"
        "@app.get('/measurement')\ndef measurement():return {'metrics':{'total':actor.compute(3)}}\n"
        "@app.get('/permission')\ndef restricted():\n    if not actor.authorized('reader'):\n"
        "        raise HTTPException(status_code=403)\n    return {'ok':True}\n")
    symbol={ "write":f"{repo}.{action}", "field":calc,"permission":guard}[family]
    return files,(f"pkg/{core}.py",symbol)


@contextmanager
def target(family,fault):
    """Actual trusted loopback service, not a claimed deployed-build attestation."""
    entries=[]
    app=FastAPI()
    @app.get("/ready")
    def ready():return {"ok":True}
    @app.post("/store")
    def store(body:dict):
        if not(fault and family=="write"):entries.append(body["item"])
        return {"accepted":True}
    @app.get("/size")
    def size_view():return {"metrics":{"total":len(entries)}}
    @app.get("/measurement")
    def measurement():return {"metrics":{"total":(2 if fault and family=="field" else 3)*3}}
    @app.get("/permission")
    def restricted():
        if not(fault and family=="permission"):raise HTTPException(status_code=403)
        return {"ok":True}
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1",0))
        host=f"http://127.0.0.1:{listener.getsockname()[1]}"
        server=uvicorn.Server(uvicorn.Config(app,access_log=False,log_config=None,lifespan="off"))
        thread=Thread(target=server.run,kwargs={"sockets":[listener]},daemon=True)
        thread.start()
        try:
            limit=time.monotonic()+8
            while thread.is_alive() and not server.started and time.monotonic()<limit:time.sleep(.02)
            if not server.started:raise RuntimeError("public target failed to start")
            yield host
        finally:
            server.should_exit=True;thread.join(8)
            if thread.is_alive():raise RuntimeError("public target failed to stop")


def make_index(tmp,files):
    manifest=[]
    for path,content in files.items():
        p=tmp/path;p.parent.mkdir(parents=True,exist_ok=True);raw=content.encode()
        p.write_bytes(raw);manifest.append({"path":path,"size":len(raw),"sha256":sha256(raw).hexdigest()})
    return build_source_index(tmp,{"project_id":"p","revision":"r","files":manifest})


class StaticAliasesV4(unittest.TestCase):
    def test_factory_exported_instance_and_receiver_alias_do_not_guess_same_names(self):
        with TemporaryDirectory() as tmp:
            files={"srv/repo.py":"class Collector:\n    def store(self,key):return key\n"
                                   "instance=Collector()\n",
                   "srv/link.py":"from .repo import instance as exact\nwriter=exact\n",
                   "srv/middle.py":"from . import link as bridge\n"
                                   "class Broker:\n    def __init__(self):\n        self.channel=bridge.writer\n"
                                   "    def accept(self,key):return self.channel.store(key)\n"
                                   "def make():return Broker()\n",
                   "srv/public.py":"from .middle import make as get_instance\n"
                                   "actor=get_instance()\n"
                                   "def endpoint(key):\n    alias=actor\n    return alias.accept(key)\n"
                                   "def shadow(actor):return actor.accept('x')\n",
                   "srv/decoy.py":"class Collector:\n    def store(self,key):return -1\n"}
            index=make_index(Path(tmp),files);graph=build_dependency_graph(index)
            links={(e["from_symbol"],index.symbols[e["to_ref_id"]].path,e["to_symbol"]) for e in graph.call_edges}
            self.assertIn(("endpoint","srv/middle.py","Broker.accept"),links)
            self.assertIn(("Broker.accept","srv/repo.py","Collector.store"),links)
            self.assertFalse(any(a=="shadow" or b=="srv/decoy.py" for a,b,_ in links))
            files["srv/middle.py"]=files["srv/middle.py"].replace("self.channel=bridge.writer","self.channel=runtime_choice()")
            graph2=build_dependency_graph(make_index(Path(tmp),files))
            self.assertFalse(any(e["from_symbol"]=="Broker.accept" and e["to_symbol"]=="Collector.store" for e in graph2.call_edges))

    def test_js_named_reexport_ctor_this_field_and_shadow(self):
        with TemporaryDirectory() as tmp:
            files={
                "leaf.js":"export class Store { put(item){return item;} }\n",
                "bridge.js":"export {Store as Box} from './leaf.js';\n",
                "middle.js":"import {Box as Storage} from './bridge.js';\n"
                            "export class Facade { constructor(){this.repo=new Storage();} accept(item){return this.repo.put(item);} }\n",
                "entry.js":"import {Facade as Shop} from './middle.js';\n"
                           "const actor=new Shop(); const pointer=actor;\n"
                           "export function submit(x){return pointer.accept(x);}\n"
                           "export function shadow(actor){return actor.accept('x');}\n",
                "decoy.js":"export class Store { put(item){return -1;} }\n"}
            index=make_index(Path(tmp),files)
            if not any(s.language=="javascript" for s in index.symbols.values()):
                self.skipTest("Platform TypeScript parser unavailable")
            graph=build_dependency_graph(index)
            links={(e["from_symbol"],index.symbols[e["to_ref_id"]].path,e["to_symbol"]) for e in graph.call_edges}
            self.assertIn(("submit","middle.js","Facade.accept"),links)
            self.assertIn(("Facade.accept","leaf.js","Store.put"),links)
            self.assertFalse(any(a=="shadow" or b=="decoy.js" for a,b,_ in links))
            files["middle.js"]=files["middle.js"].replace("accept(item){","reset(){this.repo=pick();} accept(item){")
            graph2=build_dependency_graph(make_index(Path(tmp),files))
            self.assertFalse(any(e["from_symbol"]=="Facade.accept" and e["to_symbol"]=="Store.put" for e in graph2.call_edges))


class RealAPIObservationV4(unittest.TestCase):
    def test_fresh_nonrepeat_mutation_field_permission_and_renamed_controls(self):
        for family in ("write","field","permission"):
            for rename in (False,True):
                with self.subTest(family=family,rename=rename), TemporaryDirectory() as tmp, patch.dict(os.environ,{
                    "SHIPREADY_DATA_DIR":tmp,"SHIPREADY_LIVE_ENABLED":"0","SHIPREADY_SOL_AGENT_ENABLED":"0"}):
                    with TestClient(create_app(data_dir=Path(tmp))) as client:
                        def req(method,path,data=None,status=200):
                            res=client.request(method,"/api/v2"+path,**({} if data is None else {"json":data}))
                            self.assertEqual(res.status_code,status,res.text[:700])
                            return res.json()
                        def project(fault,host,parent=None):
                            files,truth=fixture_files(family,fault,rename)
                            body={"name":"Independent public V4 fixture","mode":"combined",
                                  "service":{"base_url":host,"path_prefix":"/","allowed_methods":["GET","POST"],"authorized":True},
                                  "files":[{"path":p,"content":v} for p,v in files.items()]}
                            if parent:
                                body["parent_revision"]=parent["revision"]
                                row=req("POST",f"/projects/{parent['project_id']}/revisions",body,201)
                            else:row=req("POST","/projects/import",body,201)
                            return row,truth,files
                        def cases(project):
                            if family=="write":
                                steps=[{"action":"api","method":"POST","path":"/store","step_id":"create","value":{"item":"PUBLIC"}},
                                       {"action":"api","method":"GET","path":"/size","step_id":"measure"}]
                                assertion={"kind":"api_field","field":"metrics.total","expected":1,"step_id":"measure"}
                            elif family=="field":
                                steps=[{"action":"api","method":"GET","path":"/measurement","step_id":"measure"}]
                                assertion={"kind":"api_field","field":"metrics.total","expected":9,"step_id":"measure"}
                            else:
                                steps=[{"action":"api","method":"GET","path":"/permission","step_id":"measure"}]
                                assertion={"kind":"api_status","expected":403,"step_id":"measure"}
                            def approved(title,steps,assertion):
                                row=req("POST","/cases",{"project_id":project["project_id"],"title":title,
                                    "requirement_refs":["GENERIC-PUBLIC-V4"],"oracle_source":"Independent public fixture input and expected result.",
                                    "steps":steps,"assertions":[assertion],
                                    "trace_policy":{"synthetic":True,"paths":[step["path"] for step in steps]}},201)
                                return req("POST",f"/cases/{row['case_id']}/approve",{})
                            return [approved("Independent measurement",steps,assertion),approved("Unrelated readiness",
                                    [{"action":"api","method":"GET","path":"/ready","step_id":"read"}],
                                    {"kind":"api_field","field":"ok","expected":True,"step_id":"read"})]
                        def run(project,cases):
                            rr=req("POST","/runs",{"project_id":project["project_id"],"revision":project["revision"],
                                "case_ids":[c["case_id"] for c in cases]},202)
                            until=time.monotonic()+25
                            while time.monotonic()<until:
                                rr=req("GET",f"/runs/{rr['run_id']}")
                                if rr["status"] not in {"QUEUED","RUNNING"}:return rr
                                time.sleep(.05)
                            self.fail("public run deadline")
                        # A and B are independent imports; B proves Top3
                        # without knowing a parent diff. C uses B's pinned
                        # cases to verify recovery and exact impact association.
                        with target(family,False) as host:
                            a,_,_=project(False,host)
                            normal=run(a,cases(a))
                            self.assertEqual({r["status"] for r in normal["cases"]},{"PASS"})
                        with target(family,True) as host:
                            b,truth,files=project(True,host)
                            bound=cases(b)
                            broken=run(b,bound)
                            self.assertEqual({r["case_id"]:r["status"] for r in broken["cases"]},
                                             {bound[0]["case_id"]:"FAIL",bound[1]["case_id"]:"PASS"})
                            rid=broken["run_id"]
                            result=req("GET",f"/runs/{rid}/source")
                            ranked=[(r["path"],r["symbol"]) for r in result["source_refs"][:3]]
                            self.assertIn(truth,ranked,[(r["path"],r["symbol"],r["reason"]) for r in result["source_refs"]])
                            self.assertFalse(any(r[0]=="pkg/decoy.py" for r in ranked))
                            self.assertEqual(result["source_attribution_binding"]["status"],"PINNED_TARGET_UNVERIFIED_BUILD")
                            self.assertFalse(result["source_attribution_binding"]["deployed_build_verified"])
                            ref=next(r for r in result["source_refs"] if (r["path"],r["symbol"])==truth)
                            projection=next(r for r in result["impact_candidates"] if r["symbol_id"]==ref["ref_id"])
                            self.assertEqual(projection["source_digest"],sha256(files[truth[0]].encode()).hexdigest())
                            self.assertFalse(projection["actual_write_confirmed"])
                            self.assertFalse(projection["auto_apply"])
                            self.assertIn(bound[0]["case_id"],projection["retest_case_versions"],projection)
                            self.assertNotIn(bound[1]["case_id"],projection["retest_case_versions"])
                            anchors=req("GET",f"/runs/{rid}/trace-links")["observation_anchors"]
                            expected_kind="observed_preceding_mutation" if family=="write" else "observed_assertion_request"
                            self.assertTrue(any(r["kind"]==expected_kind for r in anchors),anchors)
                            if not rename and family=="field":
                                # Alter only the disposable record, rehash the
                                # tampered plan and pin. Target identity still
                                # differs from the immutable registration.
                                from shipready import v2_runs
                                with request_scope(Path(tmp)),v2_runs._db() as conn,conn:
                                    record=v2_runs._raw(conn,rid)
                                    plan=record["execution_plans"][0]
                                    plan["target_digest"]="1"*64
                                    plan["plan_digest"]=sha256(json.dumps({k:v for k,v in plan.items() if k!="plan_digest"},
                                             sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()).hexdigest()
                                    pin=next(r for r in record["planned_cases"] if r["case_id"]==plan["case_id"])
                                    pin["execution_plan_digest"]=plan["plan_digest"]
                                    conn.execute("UPDATE v2_runs SET record=? WHERE run_id=?",(v2_runs._json(record),rid))
                                refused=req("GET",f"/runs/{rid}/source")
                                self.assertEqual(refused["source_binding"],"mismatch")
                                self.assertEqual(refused["source_refs"],[])
                                self.assertEqual(req("GET",f"/runs/{rid}/trace-links")["observation_anchors"],[])
                        with target(family,False) as host:
                            c,_,_=project(False,host,b)
                            recovered=run(c,bound)
                            self.assertEqual({r["status"] for r in recovered["cases"]},{"PASS"})
                            imp=req("GET",f"/runs/{recovered['run_id']}/impact")
                            self.assertIn(bound[0]["case_id"],imp["exact_regression_case_versions"],imp)
                            self.assertNotIn(bound[1]["case_id"],imp["exact_regression_case_versions"],imp)
                            req("GET",f"/runs/{recovered['run_id']}/source/{ref['ref_id']}",status=404)

@unittest.skipUnless(os.getenv("SHIPREADY_RUNTIME_QA")=="1","Explicit real Chromium runtime QA")
class BrowserObservationV4(unittest.TestCase):
    def test_single_persisted_click_new_reexport_and_writer_candidates(self):
        from qa.runtime.harness import req,case,run,step,text
        for rename in (False,True):
            with self.subTest(rename=rename),TemporaryDirectory() as tmp,patch.dict(os.environ,{
                "SHIPREADY_DATA_DIR":tmp,"SHIPREADY_LIVE_ENABLED":"0","SHIPREADY_SOL_AGENT_ENABLED":"0"}):
                storage="storage.js" if not rename else "q_z.js"
                writer="updateValue" if not rename else "apply_atom"
                def files(fault):
                    return [{"path":"index.html","content":"<!doctype html><button type='button' id='action' data-testid='apply'>Apply</button><button type='button' id='help' data-testid='help'>Help</button><span id='state' data-testid='state'>none</span><span data-testid='side' id='side'>idle</span><script type='module' src='./main.js'></script>"},
                            {"path":storage,"content":f"export function {writer}(data){{"+("" if fault else "localStorage.setItem('pub-v4',data);")+"return true;}\nexport function readValue(){return localStorage.getItem('pub-v4')||'none';}\n"},
                            {"path":"exports.js","content":f"export {{{writer} as writeValue, readValue}} from './{storage}';"},
                            {"path":"main.js","content":"import {writeValue,readValue} from './exports.js';\n"
                             "const send=writeValue;\n"
                             "function draw(){document.getElementById('state').textContent=readValue();}\n"
                             "function commit(){send('saved');document.getElementById('state').textContent='saved';}\n"
                             "function other(){document.getElementById('side').textContent='ready';}\n"
                             "document.getElementById('action').addEventListener('click',commit);\n"
                             "document.getElementById('help').addEventListener('click',other);\ndraw();\n"}]
                with TestClient(create_app(data_dir=Path(tmp))) as client:
                    def prepare(project):
                        one=case(client,project["project_id"],"Independent persistence",[step("click","apply"),step("reload")],
                                 [{"kind":"persisted_text","target":{"test_id":"state"},"expected":"saved"}],["PUBLIC-V4-UI"])
                        control=case(client,project["project_id"],"Unrelated help",[step("click","help")],
                                     [text("side","ready")],["PUBLIC-V4-UI"])
                        return [one,control]
                    p=req(client,"POST","/projects/import",{"name":"Public read after reload","mode":"static","files":files(False)},201)
                    controls=run(client,p,prepare(p))
                    self.assertEqual({r["status"] for r in controls["cases"]},{"PASS"})
                    b=req(client,"POST","/projects/import",{"name":"Public read after reload","mode":"static","files":files(True)},201)
                    approved=prepare(b);broken=run(client,b,approved)
                    self.assertEqual({r["case_id"]:r["status"] for r in broken["cases"]},
                                     {approved[0]["case_id"]:"FAIL",approved[1]["case_id"]:"PASS"})
                    source=req(client,"GET",f"/runs/{broken['run_id']}/source")
                    self.assertEqual(source["source_attribution_binding"]["status"],"PINNED_STATIC_SNAPSHOT")
                    ranked=[(r["path"],r["symbol"]) for r in source["source_refs"][:3]]
                    self.assertIn((storage,writer),ranked,ranked)
                    row=next(r for r in source["source_refs"] if (r["path"],r["symbol"])==(storage,writer))
                    self.assertEqual(row.get("observation_anchor_kind"),"observed_action_binding",row)
                    projection=next(r for r in source["impact_candidates"] if r["symbol_id"]==row["ref_id"])
                    self.assertIn(approved[0]["case_id"],projection["retest_case_versions"])
                    self.assertNotIn(approved[1]["case_id"],projection["retest_case_versions"])
                    c=req(client,"POST",f"/projects/{b['project_id']}/revisions",
                          {"mode":"static","parent_revision":b["revision"],"files":files(False)},201)
                    fixed=run(client,c,approved)
                    self.assertEqual({r["status"] for r in fixed["cases"]},{"PASS"})

    def test_public_race_actual_reordering_not_proof_of_applying_response(self):
        # Existing named public fixture, deliberately NOT counted as a novel
        # independent or held-out project.
        from qa.runtime.harness import req,case,run,step,text,running_service,fixture_files,service_meta,race_steps,TRACE_POLICY
        with TemporaryDirectory() as tmp,patch.dict(os.environ,{"SHIPREADY_DATA_DIR":tmp,"SHIPREADY_LIVE_ENABLED":"0",
                                                                "SHIPREADY_SOL_AGENT_ENABLED":"0"}):
            with TestClient(create_app(data_dir=Path(tmp)/"runner")) as client:
                for variant in "ABC":
                    with running_service("race",Path(tmp)/variant,variant) as host:
                        p=req(client,"POST","/projects/import",{"mode":"combined","name":"Public ordered-response fixture",
                              "files":fixture_files(variant),"service":service_meta(host)},201)
                        sample=case(client,p["project_id"],"Independent vehicle displayed after rapid selection",race_steps(),[
                            text("chart-vehicle","CAR-C",step_id="s5"),text("chart-value","330",step_id="s5")],["PUBLIC-V4-RACE"],TRACE_POLICY)
                        rr=run(client,p,[sample])
                        self.assertEqual(rr["status"],"FAIL" if variant=="B" else "PASS")
                        links=req(client,"GET",f"/runs/{rr['run_id']}/trace-links")
                        self.assertTrue(any(r["kind"]=="out_of_order_response" for r in links["runtime_relations"]))
                        anchors=[a for a in links["observation_anchors"] if a["kind"]=="observed_response_reordering"]
                        if variant=="B":
                            self.assertTrue(anchors,links["unknowns"])
                            self.assertTrue(all(a["candidate_only"] and a["backend_execution"]=="unknown" and not a["actual_write_confirmed"] for a in anchors))
                            source=req(client,"GET",f"/runs/{rr['run_id']}/source")
                            self.assertIn(("app.js","selectVehicle"),[(r["path"],r["symbol"]) for r in source["source_refs"][:3]])
                        else:
                            self.assertFalse(anchors)


if __name__=="__main__":unittest.main()
