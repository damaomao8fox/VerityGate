"""Profile contract, revision integrity, supported ecosystems, and safe limits."""
from __future__ import annotations

import base64
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from fastapi import HTTPException
from fastapi.testclient import TestClient

from veritygate import project_profile as profiler
from veritygate import v2_projects as projects
from veritygate import v2_project_profile as api
from veritygate.api import create_app
from veritygate.v2_common import request_scope


_REPO = Path(__file__).resolve().parents[1]
_JS_READY = bool(shutil.which("node") and (_REPO / "frontend/node_modules/typescript/lib/typescript.js").is_file())


def folder(contents):
    return [{"path": name, "content": body} for name, body in contents.items()]


def zip_b64(contents):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in contents.items():
            archive.writestr(name, content)
    return base64.b64encode(out.getvalue()).decode("ascii")


class ProjectProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="veritygate-profile-tests-")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        scope = request_scope(self.dir)
        scope.__enter__()
        self.addCleanup(scope.__exit__, None, None, None)

    def import_(self, contents=None, **extra):
        envelope = {"name":"Synthetic Profile", "mode":"source", **extra}
        if contents is not None:
            envelope["files"] = folder(contents)
        return projects.create_revision(envelope)

    @staticmethod
    def profile(m):
        return api.get_project_profile(m["project_id"], m["revision"])

    def test_plain_html_folder_and_wrapped_zip(self):
        data = {
            "index.html": ('<!doctype html><script src="/assets/app.js"></script><form data-testid="create-order">'
                           '<input name="units" data-testid="qty" type="number" required value="never-echo">'
                           '<button type="submit" data-testid="submit-order">Save</button></form>'),
            "assets/app.js": "console.log('silent at import');",
            ".env": "ignored-secret-literal",
        }
        plain = self.import_(data, mode="static")
        archive = {f"StoreDemo/{name}": value for name,value in data.items()}
        archive["__MACOSX/StoreDemo/._index.html"] = "extra zip metadata"
        wrapped = self.import_(mode="static", zip_base64=zip_b64(archive))
        for m in (plain, wrapped):
            with self.subTest(mode=m["asset_root"]):
                self.assertTrue(m["can_run"])
                profile = self.profile(m)
                self.assertEqual(profile["schema_version"], 1)
                self.assertEqual(profile["content_digest"], m["content_digest"])
                self.assertEqual(profile["setup"]["readiness"], "STATIC_READY")
                self.assertIn("html", profile["stacks"])
                self.assertEqual(profile["pages"][0]["path"], "/index.html")
                form = profile["forms"][0]
                self.assertEqual(form["test_id"], "create-order")
                self.assertEqual(form["fields"][0]["test_id"], "qty")
                self.assertTrue(form["fields"][0]["required"])
                self.assertEqual(form["source_sha256"], sha256(data["index.html"].encode()).hexdigest())
                self.assertEqual(projects.read_static_asset(m["project_id"], m["revision"], "/assets/app.js")[0],
                                 data["assets/app.js"].encode())
                for raw in ("ignored-secret-literal", "never-echo"):
                    self.assertNotIn(raw, json.dumps(profile))
        self.assertEqual(wrapped["asset_root"], "StoreDemo")
        self.assertEqual(self.profile(wrapped)["structure"]["wrapper"], "StoreDemo")
        self.assertEqual(len(wrapped["ignored"]), 2)

    def test_vite_source_does_not_attain_static_readiness(self):
        data = {
            "VueApp/package.json":'{"dependencies":{"vue":"3"},"devDependencies":{"vite":"6"}}',
            "VueApp/index.html":'<html><script src="/src/main.js" type="module"></script></html>',
            "VueApp/src/main.js":"import {createApp} from 'vue'; createApp({}).mount('#app')",
        }
        m = self.import_(mode="static", zip_base64=zip_b64(data))
        self.assertFalse(m["can_run"])
        self.assertIn("vue", self.profile(m)["stacks"])
        self.assertEqual(self.profile(m)["setup"]["readiness"],"BLOCKED")
        self.assertIn("Vite framework source", " ".join(m["missing"]))

    def test_fastapi_literal_mount_param_model_and_no_code_execution(self):
        marker = self.dir / "script-ran"
        m=self.import_({
            "backend/app.py": f'''
from fastapi import FastAPI as App
from .orders import router as orders
import uvicorn
app = App()
app.include_router(orders,prefix="/v1")
open({str(marker)!r},"w").write("unexpected")
if __name__=="__main__":
    uvicorn.run(app,port=8142)
''',
            "backend/orders.py": '''
from fastapi import APIRouter, Query
from pydantic import BaseModel, Field
router = APIRouter(prefix="/orders")
class Item(BaseModel):
    cents: int
    note: str = Field(default="private-default-that-must-not-be-shown")
@router.post("/{order_id}",response_model=Item)
def place(order_id:int,item:Item,page:int=Query(default=1,alias="p")):
    return item
''',
            "backend/requirements.txt": "fastapi==0.120.0\nuvicorn[standard]>=0.34\n",
        })
        profile=self.profile(m)
        self.assertFalse(marker.exists())
        self.assertEqual(profile["structure"]["layout"],"backend")
        self.assertEqual(set(profile["stacks"]),{"python","fastapi"})
        endpoint,=profile["api_endpoints"]
        self.assertEqual((endpoint["method"],endpoint["path"],endpoint["path_complete"]),
                         ("POST","/v1/orders/{order_id}",True))
        self.assertEqual(endpoint["handler"], "place")
        self.assertEqual([field["kind"] for field in endpoint["request_fields"]], ["path","body","query"])
        self.assertEqual([field["name"] for field in endpoint["request_fields"]], ["order_id","item","p"])
        self.assertEqual([field["name"] for field in endpoint["response_fields"]], ["cents","note"])
        self.assertEqual([field["required"] for field in profile["data_models"][0]["fields"]], [True,False])
        self.assertEqual(profile["setup"]["port_candidates"][0]["port"],8142)
        self.assertEqual(profile["setup"]["entry_candidates"][0]["module_candidate"],"backend.app")
        self.assertNotIn("private-default-that-must-not-be-shown",json.dumps(profile))

    def test_dynamic_fastapi_paths_are_not_guessed(self):
        p=self.profile(self.import_({
            "api.py": '''
from fastapi import FastAPI, APIRouter
from os import environ
app=FastAPI()
a=APIRouter()
app.include_router(a,prefix=environ["PREFIX"])
@a.get("/visible-definition")
def here(): return {"answer":1}
@a.get(environ["DYNAMIC_PATH"])
def opaque(): return {"other":2}
s = "example @app.get('/not-a-route')"
class Tool:
    def get(self,x): return x
t=Tool()
@t.get("/not-http")
def ordinary(): return None
''',
        }))
        self.assertEqual(p["status"],"PARTIAL")
        self.assertEqual([(r["path"],r["path_complete"]) for r in p["api_endpoints"]],[("/visible-definition",False)])
        self.assertTrue({"PYTHON_DYNAMIC_MOUNT","PYTHON_DYNAMIC_ROUTE"}.issubset({r["code"] for r in p["limitations"]}))

    @unittest.skipUnless(_JS_READY, "the optional installed TS parser is absent")
    def test_vue_vite_with_fastapi_combined(self):
        p=self.profile(self.import_({
            "frontend/package.json":'{"dependencies":{"vue":"3","vue-router":"4"},"devDependencies":{"vite":"6"},"scripts":{"dev":"private command text kept unread","build":"vite build"}}',
            "frontend/vite.config.ts":"import {defineConfig} from 'vite'; export default defineConfig({server:{port:5310}});",
            "frontend/src/routes.ts": "import {createRouter as router} from 'vue-router'; const routes=[{path:'/cart',children:[{path:'preview'}]}]; export default router({routes});",
            "frontend/src/Cart.vue": '''
<template>
 <form data-testid="order-form"><input type="number" name="quantity" data-testid="qty" :required="conditional"/></form>
</template>
<script setup lang="ts">
  async function submit(){return fetch('/ready?token=local-secret-marker')}
</script>
''',
            "backend/app.py": "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/ready')\ndef health(): return {'ok': True}\n",
            "examples/fake.py":"from fastapi import FastAPI\napp=FastAPI()\n@app.get('/sample-only')\ndef fake(): return {}\n",
        },mode="combined",service={"authorized":True,"base_url":"http://127.0.0.1:54325","allowed_methods":["GET"]}))
        self.assertEqual(p["structure"]["layout"],"frontend_backend")
        self.assertEqual(p["source_binding"],"unverified")
        self.assertEqual(p["setup"]["readiness"],"SERVICE_REGISTERED")
        self.assertFalse(p["setup"]["service_probed"])
        self.assertEqual({r["path"] for r in p["pages"]},{"/cart","/cart/preview"})
        self.assertEqual([r["path"] for r in p["api_endpoints"]],["/ready"])
        self.assertEqual([r["path"] for r in p["http_calls"]],["/ready"])
        self.assertEqual(p["forms"][0]["test_id"],"order-form")
        self.assertIsNone(p["forms"][0]["fields"][0]["required"])
        self.assertEqual(p["setup"]["port_candidates"][0]["port"],5310)
        self.assertNotIn("private command text",json.dumps(p))
        self.assertNotIn("local-secret-marker",json.dumps(p))
        self.assertEqual({entry["candidate_command"] for entry in p["setup"]["entry_candidates"] if entry["kind"]=="package_script"},
                         {"npm run dev","npm run build"})

    @unittest.skipUnless(_JS_READY, "the optional installed TS parser is absent")
    def test_react_router_and_forms(self):
        p=self.profile(self.import_({
            "package.json":'{"dependencies":{"react":"19","react-router-dom":"7"}}',
            "src/Routes.tsx":'''
import { Route, createBrowserRouter } from 'react-router-dom'
const routes = [{ path: "/account", children: [{ path: "detail" }] }]
const router = createBrowserRouter(routes)
export const Page = () => <><Route path="/home"/><form data-testid="login">
    <input type="password" name="password" data-testid="passwd" value="not-observable" required={true} />
    <input data-testid={aDynamicId} {...otherProps} />
</form></>
''',
        }))
        self.assertIn("react",p["stacks"])
        self.assertEqual({row["path"] for row in p["pages"]},{"/home","/account","/account/detail"})
        self.assertEqual([field["test_id"] for field in p["forms"][0]["fields"]],["passwd"])
        self.assertEqual([row["test_id"] for row in p["controls"]],["passwd"])
        self.assertNotIn("not-observable",json.dumps(p))

    @unittest.skipUnless(_JS_READY, "the optional installed TS parser is absent")
    def test_express_mount_literal_inputs_and_dynamic_prefix(self):
        payload={
            "package.json":'{"dependencies":{"express":"4"},"main":"server.js","scripts":{"start":"node server.js"}}',
            "server.js":'''
const express = require("express")
const orders = require("./orders.js")
const app = express()
app.use("/api", orders)
app.get("/health", (req,res)=>res.status(200).json({readiness:true}))
app.listen(7164)
// app.delete('/not-a-route', callback)
const ordinary = {get:(path,x)=>x}
ordinary.get('/not-http', callback)
''',
            "orders.js":'''
const {Router:R}=require("express")
const router=R()
router.post("/order/:id",(req,res)=>{const x=req.body.cents;res.json({id:req.params.id,total:x})})
module.exports=router
''',
        }
        p=self.profile(self.import_(payload))
        self.assertIn("express",p["stacks"])
        self.assertEqual(p["structure"]["layout"],"backend")
        self.assertEqual({r["path"] for r in p["api_endpoints"]},{"/api/order/:id","/health"})
        order=next(r for r in p["api_endpoints"] if r["method"]=="POST")
        self.assertTrue(order["path_complete"])
        self.assertEqual({field["name"] for field in order["request_fields"]},{"cents","id"})
        self.assertEqual({field["name"] for field in order["response_fields"]},{"id","total"})
        self.assertEqual(p["setup"]["port_candidates"][0]["port"],7164)
        self.assertIn("server.js",[r.get("path") for r in p["setup"]["entry_candidates"]])
        payload["server.js"]=payload["server.js"].replace('"\/api"','uniquePrefix').replace('"/api"','uniquePrefix')
        derived=self.profile(self.import_(payload))
        order=next(r for r in derived["api_endpoints"] if r["method"]=="POST")
        self.assertEqual(order["path"],"/order/:id")
        self.assertFalse(order["path_complete"])

    def test_missing_parser_is_not_evidence_of_absent_js(self):
        m=self.import_({"package.json":'{"dependencies":{"express":"4"}}',
                        "app.js":"const app=require('express')(); app.get('/ready',()=>{})"})
        with patch("veritygate._profile_web.shutil.which", return_value=None):
            p=self.profile(m)
        self.assertEqual(p["status"],"PARTIAL")
        self.assertIn("express",p["stacks"])
        self.assertFalse(p["api_endpoints"])
        self.assertIn("JS_PARSER_UNAVAILABLE",{row["code"] for row in p["limitations"]})

    def test_manifest_errors_and_source_budgets_are_explicit(self):
        m=self.import_({"package.json":'{"scripts":{}, "scripts":{"x":"untrusted"}}',
                        "invalid.py":"def not parsed", "large.js":"a"*9000,"index.html":"<p>static</p>"})
        with patch.object(profiler,"MAX_PROFILE_FILE_BYTES",1800):
            p=self.profile(m)
        code={row["code"] for row in p["limitations"]}
        self.assertTrue({"MANIFEST_PARSE_UNAVAILABLE","PYTHON_PARSE_UNAVAILABLE","SCAN_LIMIT"}.issubset(code))
        self.assertEqual(p["scan"]["scanned_files"],3)
        self.assertEqual(p["scan"]["skipped_files"],1)
        self.assertEqual(p["status"],"PARTIAL")

    def test_integrity_old_and_new_revisions_fail_closed_on_tamper(self):
        stable=self.import_({"index.html":"<h1>Old</h1>"},mode="static")
        pid=stable["project_id"]
        newer=projects.create_revision({"mode":"static","parent_revision":stable["revision"],
                                        "files":folder({"index.html":"<h1>New</h1>"})},pid)
        a,b=self.profile(stable),self.profile(newer)
        self.assertNotEqual(a["content_digest"],b["content_digest"])
        self.assertEqual(a["revision"],stable["revision"])
        self.assertEqual(b["revision"],newer["revision"])
        root=projects.snapshot_root(pid,newer["revision"])
        (root/"index.html").write_text("<h1>Bad</h1>",encoding="utf-8")
        with self.assertRaises(HTTPException) as caught:
            self.profile(newer)
        self.assertEqual(caught.exception.status_code,409)
        self.assertEqual(caught.exception.detail["code"],"INVALID_SNAPSHOT")
        self.assertNotIn("Bad",json.dumps(caught.exception.detail))
        self.assertEqual(a,self.profile(stable))

    def test_service_only_profile_actual_http_is_read_only(self):
        # The endpoint never probes an operator's registered address. An
        # intentionally unbound loopback endpoint is sufficient for a profile.
        with TestClient(create_app(data_dir=self.dir)) as client:
            target=client.post("/api/v2/projects/import",json={
                "name":"Registered (not probed)","mode":"service",
                "service":{"authorized":True,"base_url":"http://127.0.0.1:65534"},
            })
            self.assertEqual(target.status_code,201,target.text)
            m=target.json()
            url=f'/api/v2/projects/{m["project_id"]}/revisions/{m["revision"]}/profile'
            got=client.get(url)
            self.assertEqual(got.status_code,200,got.text)
            self.assertEqual(client.get(url+"?url=unused").status_code,422)
            self.assertEqual(got.json(),client.get(url).json())
            self.assertEqual(got.json()["status"],"UNKNOWN")
            self.assertFalse(got.json()["setup"]["service_probed"])
            self.assertEqual(got.json()["scan"]["scanned_files"],0)
            self.assertEqual(client.get(url.replace(m["revision"],"rev_"+"0"*32)).status_code,404)
            self.assertEqual(client.get("/api/v2/runs",params={"project_id":m["project_id"]}).json(),[])
