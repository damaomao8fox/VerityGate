"""Real Chromium UI for scenario preview, approval and scoped execution.

Run with the built frontend and an already available sandboxed Chromium.
Starts two separate ephemeral loopback instances with synthetic data only.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI
from playwright.async_api import async_playwright, expect

from veritygate.api import create_app


@contextmanager
def live(app):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(32)
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))
        worker = threading.Thread(target=server.run, kwargs={"sockets":[sock]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic()+12
            while not server.started and worker.is_alive() and time.monotonic()<deadline:
                time.sleep(.04)
            if not server.started:
                raise RuntimeError("isolated Uvicorn did not start")
            yield origin
        finally:
            server.should_exit = True
            worker.join(6)
            if worker.is_alive():
                raise RuntimeError("isolated Uvicorn did not stop")


def req(c, method, path, body=None):
    r=c.request(method,"/api/v2"+path,**({"json":body} if body is not None else {}))
    r.raise_for_status()
    return r.json()


def register(c, target):
    project=req(c,"POST","/projects/import",{
        "name":"Scenario UI isolated service", "mode":"service",
        "service":{"base_url":target,"authorized":True,"allowed_methods":["GET"],"path_prefix":"/fixture"}
    })
    scope=f"/knowledge/projects/{project['project_id']}"
    inv=req(c,"POST",scope+"/api-inventory",{"revision":project["revision"],"document":"Synthetic service method ledger",
            "endpoints":[{"method":"GET","path_template":"/fixture/count"}]})
    req(c,"POST",scope+f"/api-inventory/{inv['inventory_id']}/approve",{"version":1})
    oracle={"schema":"veritygate.scenario-oracle/v1","plans":[{"name":"合成计数","steps":[
        {"action":"api","method":"GET","path":"/fixture/count"}],
        "assertions":[{"kind":"api_field","field":"result","expected_from":"count"}],
        "vectors":[{"name":"固定回合","category":"NORMAL","expected":{"count":4}}]}]}
    rule=req(c,"POST",scope+"/requirements",{"revision":project["revision"],"title":"Independent count criterion",
        "source":{"document":"Independent UI smoke oracle","paragraph":"1","text":"The synthetic count is 4."},
        "expected":json.dumps(oracle,ensure_ascii=False),"scope":"Only the isolated count fixture."})
    req(c,"POST",scope+f"/requirements/{rule['requirement_id']}/approve",{"requirement_version":1})
    return project


async def ui(origin, seen):
    async with async_playwright() as p:
        binary=os.environ.get("VERITYGATE_CHROMIUM_EXECUTABLE")
        # This browser operates the trusted VerityGate UI, not imported source.
        # The execution sandbox and its denying proxy remain unchanged.
        browser=await p.chromium.launch(chromium_sandbox=True, headless=True,
            args=["--disable-background-networking"], **({"executable_path":binary} if binary else {}))
        try:
            context=await browser.new_context(viewport={"width":430,"height":900}, service_workers="block")
            async def same_workbench(route):
                if route.request.url.startswith(origin+"/"):
                    await route.continue_()
                else:
                    await route.abort()
            await context.route("**/*",same_workbench)
            page=await context.new_page()
            bad=[]
            page.on("pageerror",lambda error:bad.append(str(error)))
            await page.goto(origin+"/?workspace=v2")
            await page.get_by_role("button",name="02 用例与审核").click()
            panel=page.get_by_role("region",name="测试场景生成")
            await panel.get_by_role("button",name="生成场景预览").click()
            await expect(panel.get_by_text("可存草稿 1",exact=True)).to_be_visible()
            await panel.get_by_text("合成计数 / 固定回合",exact=True).click()
            await panel.get_by_role("button",name="核对隔离并保存").click()
            save=panel.get_by_role("button",name="保存待审草稿")
            await expect(save).to_be_disabled()
            await panel.get_by_role("checkbox",name="我确认服务是已授权、仅含合成数据的隔离实例。").check()
            await save.click()
            await expect(panel.get_by_text("已有用例 1",exact=True)).to_be_visible()
            assert not seen,seen
            await page.get_by_role("button",name="人工批准",exact=True).click()
            dialog=page.get_by_role("dialog",name="人工审核用例")
            await expect(dialog.get_by_role("button",name="确认批准")).to_be_disabled()
            await dialog.get_by_role("checkbox",name="我已核对真实需求、独立预期来源及所有断言。").check()
            await dialog.get_by_role("button",name="确认批准").click()
            await expect(dialog).not_to_be_visible()
            await page.get_by_role("button",name="03 执行与复核").click()
            run=page.get_by_role("region",name="新建功能验收")
            await run.get_by_role("checkbox",name="合成计数 / 固定回合 · v1").check()
            launch=run.get_by_role("button",name="运行 1 个用例")
            await expect(launch).to_be_disabled()
            await run.get_by_role("checkbox",name="确认本次目标为已授权的独立测试服务及测试数据",exact=False).check()
            await expect(launch).to_be_enabled()
            await launch.click()
            deadline=time.monotonic()+12
            while not seen and time.monotonic()<deadline:
                await asyncio.sleep(.05)
            await expect(launch).to_be_disabled()
            assert seen==["/fixture/count"],seen
            assert not bad,bad
        finally:
            await browser.close()


def main():
    seen=[]
    target=FastAPI()
    @target.get("/fixture/count")
    def count():
        seen.append("/fixture/count")
        return {"result":4}
    with tempfile.TemporaryDirectory(prefix="veritygate-scenario-ui-") as temp, live(target) as dst:
        with live(create_app(data_dir=Path(temp))) as origin, httpx.Client(base_url=origin,trust_env=False,timeout=8) as c:
            project=register(c,dst)
            asyncio.run(ui(origin,seen))
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                r=c.get("/api/v2/runs",params={"project_id":project["project_id"]})
                r.raise_for_status()
                rows=r.json()
                if rows and rows[0]["status"] not in {"QUEUED","RUNNING"}:
                    break
                time.sleep(.05)
            else:
                raise RuntimeError("generated scenario run did not finish")
            assert len(rows)==1 and rows[0]["status"]=="PASS" and rows[0]["scenario_isolated_target_operator_confirmed"],rows
            checks=[o for o in rows[0]["observations"] if o["kind"]=="api_field"]
            assert len(checks)==1 and checks[0]["actual"]==checks[0]["expected"]==4 and checks[0]["status"]=="PASS"
            assert all(item["available"] for item in rows[0]["evidence"])
    print("PASS: real Chromium UI, one separately approved isolated HTTP run, 0 unapproved requests")


if __name__=="__main__":
    main()
