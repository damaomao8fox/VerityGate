"""Real sandboxed Chromium smoke of new project import-profile setup flow."""
from __future__ import annotations

import asyncio
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import httpx
import json
import os
from pathlib import Path
import socket
import tempfile
from urllib.parse import urlsplit
import zipfile

from playwright.async_api import async_playwright, expect
import uvicorn

from shipready.api import create_app


async def verify() -> None:
    with tempfile.TemporaryDirectory(prefix="shipready-profile-ui-") as directory:
        root = Path(directory)
        data = root / "verifier-data"
        env = {"SHIPREADY_DATA_DIR": str(data), "SHIPREADY_LIVE_ENABLED": "0",
               "SHIPREADY_SOL_ENABLED": "0", "SHIPREADY_SOL_AGENT_ENABLED": "0"}
        os.environ.update(env)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(128)
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(create_app(data_dir=data), log_level="error", access_log=False))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        while not server.started:
            if task.done():
                await task
                raise RuntimeError("Profile verifier server did not start")
            await asyncio.sleep(0.03)

        fixture = root / "catalog"
        fixture.mkdir()
        (fixture / "index.html").write_text(
            '<!doctype html><script src="/shop.js"></script><h1>Fixture</h1>'
            '<form data-testid="order"><input data-testid="quantity" type="number" required></form>',
            encoding="utf-8",
        )
        (fixture / "shop.js").write_text('fetch("/must-not-be-called");', encoding="utf-8")
        (fixture / ".env").write_text("private-marker-not-in-profile", encoding="utf-8")
        archive = root / "wrapped.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("wrapped/index.html", '<!doctype html><script src="/assets/app.js"></script><h1>Build</h1>')
            z.writestr("wrapped/assets/app.js", 'document.title = "Fixture build";')
            z.writestr("__MACOSX/wrapped/._index.html", b"ignored metadata")
        seen: list[tuple[str, str]] = []
        unexpected: list[str] = []
        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    executable_path=os.environ["SHIPREADY_CHROMIUM_EXECUTABLE"], chromium_sandbox=True,
                )
                context = await browser.new_context(viewport={"width": 1380, "height": 900})
                async def gate(route):
                    u = urlsplit(route.request.url)
                    if u.scheme == "http" and u.netloc == urlsplit(origin).netloc:
                        await route.continue_()
                    else:
                        unexpected.append("outside-verifier-origin")
                        await route.abort()
                await context.route("**/*", gate)
                page = await context.new_page()
                page.on("pageerror", lambda error: unexpected.append(str(error)))
                page.on("request", lambda req: seen.append((req.method, urlsplit(req.url).path)))
                await page.goto(origin + "/", wait_until="domcontentloaded")
                await page.get_by_role("button", name="升级工作台", exact=True).click()
                await page.get_by_role("button", name="导入多文件项目", exact=True).click()
                dialog = page.locator("dialog[open]")
                await dialog.get_by_test_id("v2-directory").set_input_files(str(fixture))
                await dialog.get_by_role("checkbox").check()
                async with page.expect_response(lambda r:r.request.method == "POST" and r.url.endswith("/projects/import")) as sent:
                    await dialog.get_by_role("button", name="导入项目", exact=True).click()
                response = await sent.value
                assert response.status == 201, await response.text()
                stable = await response.json()
                assert {x["path"] for x in stable["files"]} == {"index.html", "shop.js"}
                profile = page.get_by_test_id("v2-project-profile")
                await expect(profile.get_by_text("快照可作为离线测试目标", exact=True)).to_be_visible(timeout=20000)
                await profile.get_by_text("表单与可定位控件", exact=False).click()
                await expect(profile.get_by_text("quantity", exact=True)).to_be_visible()
                await profile.get_by_text("接口和源码请求", exact=False).click()
                await expect(profile.get_by_text("GET /must-not-be-called", exact=True)).to_be_visible()
                assert ("GET", "/must-not-be-called") not in seen

                await page.get_by_role("button", name="导入新版本", exact=True).click()
                dialog = page.locator("dialog[open]")
                await dialog.get_by_role("button", name="ZIP 压缩包", exact=True).click()
                await dialog.get_by_test_id("v2-zip").set_input_files(str(archive))
                await dialog.get_by_role("checkbox").check()
                async with page.expect_response(lambda r:r.request.method == "POST" and r.url.endswith("/revisions")) as sent:
                    await dialog.get_by_role("button", name="保存新版本", exact=True).click()
                response = await sent.value
                assert response.status == 201, await response.text()
                revised = await response.json()
                assert revised["parent_revision"] == stable["revision"]
                assert revised["asset_root"] == "wrapped"
                assert revised["can_run"]
                await expect(profile.get_by_text("前端工程 · 目录 wrapped", exact=True)).to_be_visible(timeout=20000)
                await expect(profile.get_by_text("GET /must-not-be-called", exact=True)).to_have_count(0)
                await page.get_by_role("button", name="选择此快照", exact=True).click()
                await expect(profile.get_by_text("前端工程", exact=True)).to_be_visible(timeout=20000)
                await profile.get_by_text("表单与可定位控件", exact=False).click()
                await expect(profile.get_by_text("quantity", exact=True)).to_be_visible()

                await page.get_by_role("button", name="导入多文件项目", exact=True).click()
                dialog = page.locator("dialog[open]")
                await dialog.get_by_label("项目名称").fill("未启动的授权测试服务")
                await dialog.get_by_label("项目模式").select_option("service")
                await dialog.get_by_label("服务地址").fill("http://127.0.0.1:54671")
                await dialog.get_by_label("我有权测试此本地服务", exact=False).check()
                await dialog.get_by_label("确认本次选择是有权处理的验收项目", exact=False).check()
                async with page.expect_response(lambda r:r.request.method == "POST" and r.url.endswith("/projects/import")) as sent:
                    await dialog.get_by_role("button", name="导入项目", exact=True).click()
                response = await sent.value
                assert response.status == 201, await response.text()
                await expect(profile.get_by_text("已登记回环服务，未访问验证", exact=True)).to_be_visible(timeout=20000)
                await expect(profile.get_by_text("当前为纯服务登记，不含可供分析的源码快照。", exact=True)).to_be_visible()
                await page.set_viewport_size({"width": 400, "height": 820})
                await expect(profile.get_by_role("heading", name="项目画像与接入指引")).to_be_visible()
                assert await profile.evaluate("(e) => e.scrollWidth <= e.clientWidth"), "narrow profile overflow"
                assert not unexpected, unexpected
                assert not any("/analysis" in path and method == "POST" for method,path in seen)
                await browser.close()
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=10)
        print(json.dumps({"result":"PASS","browser":"sandboxed Chromium",
            "verified":["folder import and ignored secret marker", "read-only form/request profile",
                        "wrapped ZIP revision and older revision restore", "unprobed service registration", "narrow profile"],
            "model_calls":0}, ensure_ascii=False))


def _origin_only(url: str) -> str:
    """Never include a URL's path, query, user info, body or headers."""
    try:
        parsed = urlsplit(url)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            return f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
        return parsed.scheme + ":" if parsed.scheme else "unknown"
    except (ValueError, TypeError):
        return "unknown"


async def audit_origins(output: Path) -> None:
    """Controlled blank/static/profile contrast: never allow an unexpected origin.

    This is a host diagnostic, not production origin attribution. A DOM digest
    is a distinct layer (serialization and Vue rendering can change it). The
    foreign receiver measures the *controlled* negative only, not every host
    on the internet. Reports contain no response bodies or real project data.
    """
    if output.exists():
        raise FileExistsError("Diagnostic output already exists; preserve the first result")
    output.parent.mkdir(parents=True, exist_ok=True)
    static_html = b"<!doctype html><title>Independent static control</title><p>synthetic</p>"
    receiver_count = {"forbidden": 0}
    class StaticHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = static_html
            if self.path == "/forbidden":
                receiver_count["forbidden"] += 1
                body = b"/* unauthorized receiver */"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_):
            pass
    class LocalServer(ThreadingHTTPServer):
        allow_reuse_address = False
    rows = []
    issues = []
    report = {"schema":"shipready.profile-origin-audit/v1", "rows":rows, "issues":issues,
              "host_process_attribution":"UNVERIFIED", "foreign_receiver_receipts":None, "result":"BLOCKED"}
    try:
        with tempfile.TemporaryDirectory(prefix="shipready-profile-origin-v4-") as dirname:
            root = Path(dirname)
            os.environ.update(SHIPREADY_DATA_DIR=str(root/"data"), SHIPREADY_LIVE_ENABLED="0",
                              SHIPREADY_SOL_ENABLED="0", SHIPREADY_SOL_AGENT_ENABLED="0")
            with LocalServer(("127.0.0.1", 0), StaticHandler) as static, LocalServer(("127.0.0.1", 0), StaticHandler) as receiver:
                workers=[Thread(target=x.serve_forever,daemon=True) for x in (static,receiver)]
                for worker in workers: worker.start()
                try:
                    static_url=f"http://127.0.0.1:{static.server_port}"
                    receiver_url=f"http://127.0.0.1:{receiver.server_port}"
                    with socket.socket() as sock:
                        if os.name == "nt":
                            sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
                        sock.bind(("127.0.0.1",0));sock.listen(128)
                        origin=f"http://127.0.0.1:{sock.getsockname()[1]}"
                        server=uvicorn.Server(uvicorn.Config(create_app(data_dir=root/"data"),log_level="error",access_log=False))
                        task=asyncio.create_task(server.serve(sockets=[sock]))
                        try:
                            for _ in range(400):
                                if server.started:break
                                if task.done():await task;raise RuntimeError("profile origin service failed")
                                await asyncio.sleep(.025)
                            else:raise TimeoutError("profile origin service readiness timeout")
                            async with httpx.AsyncClient(timeout=3,trust_env=False) as client:
                                control=await client.get(receiver_url+"/health")
                                assert control.status_code==200,"controlled foreign receiver not alive"
                                http_static=(await client.get(static_url)).content
                                http_profile=(await client.get(origin)).content
                                fixture=await client.post(origin+"/api/v2/projects/import",json={
                                    "name":"Origin audit synthetic control","mode":"static",
                                    "files":[{"path":"index.html","content":"<!doctype html><p>synthetic</p>"}]})
                                assert fixture.status_code==201,"profile synthetic registration failed"
                            built=(Path(__file__).resolve().parents[1]/"dist/index.html").read_bytes()
                            report["build_assets_sha256"]={p.name:sha256(p.read_bytes()).hexdigest()
                                for p in sorted((Path(__file__).resolve().parents[1]/"dist/assets").glob("*.js"))}
                            async with async_playwright() as pw:
                                browser=await pw.chromium.launch(executable_path=os.environ["SHIPREADY_CHROMIUM_EXECUTABLE"],chromium_sandbox=True)
                                try:
                                    for stage,allowed,built_bytes,http_bytes in [
                                        ("blank",None,None,None),("minimal_static",static_url,static_html,http_static),
                                        ("profile",origin,built,http_profile),("controlled_foreign_negative",None,None,None)]:
                                        ctx=await browser.new_context(service_workers="block")
                                        blocked=[]; user_errors=[]
                                        async def gate(route):
                                            request=route.request; request_origin=_origin_only(request.url)
                                            if allowed and request_origin==allowed:
                                                await route.continue_();return
                                            try: frame_origin=_origin_only(request.frame.url)
                                            except Exception: frame_origin=None
                                            blocked.append({"origin":request_origin,"resource_type":request.resource_type,"frame_origin":frame_origin})
                                            await route.abort()
                                        await ctx.route("**/*",gate)
                                        page=await ctx.new_page()
                                        page.on("pageerror",lambda _error:user_errors.append("PAGE_ERROR"))
                                        browser_bytes=None; failure=None
                                        try:
                                            if stage=="blank":
                                                await page.goto("about:blank");await page.set_content("<title>Blank control</title>")
                                            elif stage=="controlled_foreign_negative":
                                                await page.goto("about:blank")
                                                await page.set_content(f'<script src="{receiver_url}/forbidden"></script>')
                                            else:
                                                response=await page.goto(allowed,wait_until="domcontentloaded")
                                                if response is None or response.status!=200: raise RuntimeError("navigation failed")
                                                browser_bytes=await response.body()
                                                if stage=="profile":
                                                    await page.get_by_role("button",name="升级工作台",exact=True).click()
                                                    await page.get_by_test_id("v2-project-profile").wait_for(timeout=15000)
                                                else:
                                                    assert await page.title()=="Independent static control"
                                            await page.wait_for_timeout(750)
                                            dom_bytes=(await page.content()).encode("utf-8")
                                            origins=await page.locator("script[src]").evaluate_all("(els)=>els.map(e=>new URL(e.src).origin)")
                                        except Exception as exc:
                                            failure=type(exc).__name__;dom_bytes=None;origins=[]
                                        finally:await ctx.close()
                                        h=lambda b:sha256(b).hexdigest() if b is not None else None
                                        result={"stage":stage,"built_sha256":h(built_bytes),"independent_http_sha256":h(http_bytes),
                                                "browser_response_sha256":h(browser_bytes),"dom_sha256":h(dom_bytes),
                                                "script_origins":[_origin_only(x) for x in origins],"blocked_foreign_attempts":blocked,
                                                "page_errors":len(user_errors),"execution_error":failure}
                                        if failure or user_errors:issues.append(stage+": PAGE_UNVERIFIED")
                                        if stage=="controlled_foreign_negative":
                                            if not any(x["origin"]==receiver_url for x in blocked):issues.append(stage+": NO_REAL_NEGATIVE_TRIGGER")
                                        else:
                                            if blocked:issues.append(stage+": STRICT_ORIGIN_ATTEMPT_BLOCKED")
                                            if built_bytes is not None and (http_bytes!=built_bytes or browser_bytes!=http_bytes):
                                                issues.append(stage+": RESPONSE_LAYER_MISMATCH")
                                        rows.append(result)
                                finally:await browser.close()
                        finally:
                            server.should_exit=True
                            await asyncio.wait_for(task,timeout=10)
                    report["foreign_receiver_receipts"]=receiver_count["forbidden"]
                    if receiver_count["forbidden"]!=0:issues.append("UNAUTHORIZED_RECEIVER_REACHED")
                finally:
                    for obj in (static,receiver):obj.shutdown()
                    for worker in workers:worker.join(3)
        report["result"]="PASS" if not issues else "HOLD"
    except Exception as exc:
        issues.append("AUDIT_EXECUTION_"+type(exc).__name__)
    finally:
        # Preserve failed diagnostics: no retry or suppressing the strict guard.
        with output.open("x",encoding="utf-8") as stream:json.dump(report,stream,ensure_ascii=False,indent=2)
        print(json.dumps({"result":report["result"],"checks":len(rows),"issues":issues,
                          "foreign_receiver_receipts":report["foreign_receiver_receipts"]},ensure_ascii=False))
    if report["result"]!="PASS":raise AssertionError("Profile origin audit is not qualified; see diagnostic report")


if __name__ == "__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--origin-audit",type=Path,help="Write isolated blank/static/profile origin diagnostic, preserving strict rejection")
    args=cli.parse_args()
    asyncio.run(audit_origins(args.origin_audit) if args.origin_audit else verify())
