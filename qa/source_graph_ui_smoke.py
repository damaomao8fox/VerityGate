"""Real Chromium smoke of the source graph on the built upgraded workbench.

Run with VERITYGATE_CHROMIUM_EXECUTABLE pointing to a sandbox-capable Chromium.
Only trusted VerityGate starts; its synthetic imported source is never run.
"""
from __future__ import annotations

import os
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
from playwright.sync_api import expect, sync_playwright

from qa.runtime.harness import running_service


def files(multiplier: int):
    return [
        {"path": "report/main.py", "content":
         "from fastapi import FastAPI\nfrom . import overview\napp=FastAPI()\n"
         "app.include_router(router=overview.router,prefix='/metrics')\n"},
        {"path": "report/overview.py", "content":
         "from fastapi import APIRouter\nfrom .counts import format_count\nrouter=APIRouter()\n"
         "@router.get('/{day:int}')\ndef get_summary(day):\n    return {'total':format_count(day)}\n"},
        {"path": "report/counts.py", "content": f"def format_count(day):\n    return day*{multiplier}\n"},
        {"path": "client.js", "content": "export function readSummary(){ return fetch('/metrics/7'); }\n"},
    ]


def main():
    with TemporaryDirectory(prefix="veritygate-source-panel-") as tmp, running_service("self", Path(tmp)) as host:
        with httpx.Client(base_url=host, trust_env=False, timeout=15) as client:
            first = client.post("/api/v2/projects/import", json={"mode": "source", "name": "Source graph smoke", "files": files(3)})
            assert first.status_code == 201, first.text
            a = first.json()
            second = client.post(f"/api/v2/projects/{a['project_id']}/revisions",
                                 json={"mode": "source", "parent_revision": a["revision"], "files": files(4)})
            assert second.status_code == 201, second.text
            b = second.json()
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ["VERITYGATE_CHROMIUM_EXECUTABLE"], chromium_sandbox=True)
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                issues = []
                page.on("pageerror", lambda err: issues.append(str(err)))
                page.goto(host + "/?workspace=v2", wait_until="domcontentloaded")
                expect(page.locator(".v2-project-header")).to_contain_text(b["revision"])
                panel = page.get_by_test_id("source-graph-panel")
                load = panel.get_by_test_id("source-graph-load")
                expect(load).to_be_visible()
                load.click()
                result = panel.get_by_test_id("source-graph-result")
                expect(result).to_contain_text("GET /metrics/{day:int}")
                expect(result).to_contain_text("运行服务源码版本未核实")
                expect(result).to_contain_text("内容差异")
                expect(result).to_contain_text("report/overview.py")
                if page.evaluate("document.documentElement.scrollWidth > window.innerWidth"):
                    raise AssertionError("Source graph workbench overflows mobile viewport")
                page.get_by_role("button", name="选择此快照", exact=True).click()
                expect(page.locator(".v2-project-header")).to_contain_text(a["revision"])
                expect(result).to_have_count(0)
                load.click()
                expect(result).to_contain_text("GET /metrics/{day:int}")
                expect(result).not_to_contain_text("内容差异")
                assert not issues, issues
            finally:
                browser.close()
    print("PASS real sandboxed Chromium: multi-file graph, route/handler scope, parent diff, revision switch, narrow view")


if __name__ == "__main__":
    main()
