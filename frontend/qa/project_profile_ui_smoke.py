"""Real sandboxed Chromium smoke of new project import-profile setup flow."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import socket
import tempfile
from urllib.parse import urlsplit
import zipfile

from playwright.async_api import async_playwright, expect
import uvicorn

from veritygate.api import create_app


async def verify() -> None:
    with tempfile.TemporaryDirectory(prefix="veritygate-profile-ui-") as directory:
        root = Path(directory)
        data = root / "verifier-data"
        env = {"VERITYGATE_DATA_DIR": str(data), "VERITYGATE_LIVE_ENABLED": "0",
               "VERITYGATE_SOL_ENABLED": "0", "VERITYGATE_SOL_AGENT_ENABLED": "0"}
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
                    executable_path=os.environ["VERITYGATE_CHROMIUM_EXECUTABLE"], chromium_sandbox=True,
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


if __name__ == "__main__":
    asyncio.run(verify())
