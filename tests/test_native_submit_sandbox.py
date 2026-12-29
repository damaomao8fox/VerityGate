"""Actual browser: fail closed on a known sandbox constraint, not business FAIL."""
from __future__ import annotations
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from veritygate.api import create_app
from qa.runtime.harness import MODELS_OFF, req, case, run, step, text, assert_evidence

HTML = """<!doctype html><html><form id="order">
<button data-testid="submit">Submit</button>
<button type="button" data-testid="js">JS action</button>
</form><output data-testid="result">idle</output>
<script>
const f=document.querySelector('#order'),o=document.querySelector('output');
f.addEventListener('submit', e=>{e.preventDefault();o.textContent='submitted';});
document.querySelector('[data-testid=js]').onclick=()=>{o.textContent='changed';};
</script></html>"""

@unittest.skipUnless(os.environ.get("VERITYGATE_REQUIRE_BROWSER")=="1","Real sandbox browser qualification")
def test_native_submit_is_blocked_but_js_button_is_not():
    with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, MODELS_OFF):
        with TestClient(create_app(data_dir=Path(td)),base_url="http://127.0.0.1",client=("127.0.0.1",40220)) as c:
            p=req(c,"POST","/projects/import",{"name":"Independent form control security check","mode":"static","entry":"index.html",
                "files":[{"path":"index.html","content":HTML}]},201)
            def click_case(target,expected,title):
                return case(c,p["project_id"],title,[step("open"),step("click",target)],[text("result",expected)],["Independent approved requirement"])
            native=click_case("submit","submitted","Native submit")
            js=click_case("js","changed","JS action")
            result=run(c,p,[native,js])
            statuses={row["case_id"]:row["status"] for row in result["cases"]}
            assert statuses=={native["case_id"]:"BLOCKED",js["case_id"]:"PASS"}, result["observations"]
            assert not any(o["case_id"]==native["case_id"] and o["status"]=="FAIL" for o in result["observations"])
            blocked=[o for o in result["observations"] if o["case_id"]==native["case_id"] and o["status"]=="BLOCKED"]
            assert len(blocked)==1 and "安全沙箱" in blocked[0]["actual"] and blocked[0]["evidence_ids"]
            assert_evidence(c,result)
