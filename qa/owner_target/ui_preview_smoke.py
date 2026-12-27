"""Real sandboxed Chromium operator preview. Does not run a target."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import socket
import tempfile
from urllib.parse import urlsplit

from fastapi.testclient import TestClient
from playwright.async_api import async_playwright, expect
import uvicorn
from shipready.api import create_app
from qa.runtime.harness import MODELS_OFF, req, case, step, text


async def verify():
    os.environ.update({**MODELS_OFF,"SHIPREADY_SOL_ENABLED":"0","SHIPREADY_SOL_AGENT_ENABLED":"0"})
    with tempfile.TemporaryDirectory(prefix="shipready-plan-ui-") as directory:
        data=Path(directory)
        os.environ["SHIPREADY_DATA_DIR"]=str(data)
        with TestClient(create_app(data_dir=data),base_url="http://127.0.0.1",client=("127.0.0.1",40224)) as client:
            p=req(client,"POST","/projects/import",{
              "name":"Preview-only synthetic target","mode":"static","entry":"index.html",
              "files":[{"path":"index.html","content":'<form><input data-testid="text"><button data-testid="submit">Confirm</button></form><p data-testid="result">idle</p><script>fetch("/must-not-run")</script>'}]
            },201)
            case(client,p["project_id"],"Native preview case",[step("open"),step("click","submit")],
                 [text("result","submitted")],["Independent preview fixture requirement"])
        sock=socket.socket()
        sock.bind(("127.0.0.1",0));sock.listen(128)
        origin=f"http://127.0.0.1:{sock.getsockname()[1]}"
        server=uvicorn.Server(uvicorn.Config(create_app(data_dir=data),log_level="error",access_log=False))
        server_task=asyncio.create_task(server.serve(sockets=[sock]))
        while not server.started:
            if server_task.done():await server_task;raise RuntimeError("ui verifier did not start")
            await asyncio.sleep(.03)
        attempted=[]; errors=[]
        try:
            async with async_playwright() as pw:
                browser=await pw.chromium.launch(executable_path=os.environ["SHIPREADY_CHROMIUM_EXECUTABLE"],chromium_sandbox=True)
                ctx=await browser.new_context(viewport={"width":1380,"height":940})
                async def gate(route):
                    parsed=urlsplit(route.request.url)
                    if parsed.scheme=="http" and parsed.netloc==urlsplit(origin).netloc:
                        attempted.append((route.request.method,parsed.path));await route.continue_()
                    else:
                        errors.append("foreign origin request was blocked")
                        await route.abort()
                await ctx.route("**/*",gate)
                page=await ctx.new_page()
                page.on("pageerror",lambda _:errors.append("browser page error"))
                await page.goto(origin+"/",wait_until="domcontentloaded")
                await page.get_by_role("button",name="升级工作台",exact=True).click()
                panel=page.get_by_test_id("v2-execution-plan")
                await expect(panel).to_be_visible(timeout=20000)
                await expect(panel.get_by_text("静态识别 1 个原生触发候选",exact=False)).to_be_visible()
                await panel.get_by_role("button",name="选择已批准用例预览").click()
                await expect(panel.get_by_label("固定用例版本")).to_be_visible()
                await panel.get_by_role("button",name="生成只读执行计划").click()
                result=panel.get_by_test_id("v2-execution-plan-result")
                await expect(result.get_by_text("原严格沙箱",exact=True)).to_be_visible(timeout=20000)
                await expect(result.get_by_text("原生提交候选（严格沙箱受限）",exact=False).first).to_be_visible()
                await panel.get_by_label("只读预览通道").select_option("OWNER_TARGET")
                await expect(result).to_have_count(0)
                await panel.get_by_role("button",name="生成只读执行计划").click()
                await expect(result.get_by_text("独立目标隔离、执行器与证据尚未核验，禁用此通道。",exact=True)).to_be_visible(timeout=20000)
                await expect(result.get_by_text("未执行、未授予新权限。",exact=False)).to_be_visible()
                await page.set_viewport_size({"width":400,"height":820})
                assert await panel.evaluate("(el)=>el.scrollWidth<=el.clientWidth"), "preview panel overflow"
                assert len([e for e in attempted if e[1].endswith("/execution-plan")])==2,attempted
                assert not errors,errors
                assert all(method=="GET" for method,_ in attempted),attempted
                assert ("GET","/must-not-run") not in attempted
                await browser.close()
        finally:
            server.should_exit=True
            await asyncio.wait_for(server_task,timeout=10)
        print(json.dumps({"result":"PASS","browser":"sandboxed Chromium","preview_requests":2,
                          "owner_lane":"BLOCKED","actual_owner_calls":0,"model_calls":0,
                          "actual_target_calls":0,"foreign_attempts":0,"viewport_width":400}))


if __name__=="__main__":
    asyncio.run(verify())
