"""Bounded local runtime checks. No model connection or target execution."""
from __future__ import annotations
import argparse
from importlib.metadata import PackageNotFoundError, version
import json
import http.client
import http.server
import secrets
from threading import Thread
import os
import platform
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from typing import Any

from packaging.requirements import Requirement
from .v2_common import data_dir, utc_now

ROOT = Path(__file__).resolve().parent.parent

def _item(name: str, status: str, reason: str, **fields: Any) -> dict[str, Any]:
    return {"check": name, "status": status, "reason": reason, **fields}

def _pins(root: Path) -> dict[str, Any]:
    total = 0
    failures: list[str] = []
    try:
        for raw in (root / "requirements.lock").read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            need = Requirement(line)
            if need.marker is not None and not need.marker.evaluate():
                continue
            total += 1
            try:
                if not need.specifier.contains(version(need.name), prereleases=True):
                    failures.append(need.name)
            except PackageNotFoundError:
                failures.append(need.name)
    except (OSError, ValueError):
        return _item("python_dependencies", "BLOCKED", "LOCKFILE_UNREADABLE")
    return _item("python_dependencies", "PASS" if total and not failures else "BLOCKED",
                 "PINS_MATCH" if total and not failures else "PINS_MISSING_OR_MISMATCH", checked=total, failing=failures)

def _node(probe: bool) -> dict[str, Any]:
    path = shutil.which("node")
    if not path:
        return _item("node", "BLOCKED", "NODE_NOT_FOUND")
    if not probe:
        return _item("node", "UNKNOWN", "NODE_DISCOVERED_VERSION_NOT_PROBED")
    try:
        result = subprocess.run([path, "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=3, check=False,
                                env={k: v for k, v in os.environ.items() if k.upper() in
                                     {"PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TMP", "TEMP", "LANG"}})
        raw = result.stdout.decode("ascii", errors="replace").strip()
        matched = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", raw)
        if result.returncode or not matched:
            return _item("node", "BLOCKED", "NODE_VERSION_CHECK_FAILED")
        supported = tuple(map(int, matched.groups())) >= (20, 19, 0)
        return _item("node", "PASS" if supported else "BLOCKED", "NODE_VERSION_COMPATIBLE" if supported else "NODE_VERSION_TOO_OLD", version=raw)
    except (OSError, subprocess.TimeoutExpired):
        return _item("node", "BLOCKED", "NODE_VERSION_CHECK_FAILED")

def _browser(probe: bool) -> dict[str, Any]:
    if not probe:
        return _item("chromium", "UNKNOWN", "SANDBOX_LAUNCH_NOT_PROBED")
    from playwright.sync_api import sync_playwright
    try:
        with sync_playwright() as play:
            browser = play.chromium.launch(executable_path=os.environ.get("SHIPREADY_CHROMIUM_EXECUTABLE") or None,
                                           chromium_sandbox=True, timeout=12000)
            try:
                context = browser.new_context(offline=True)
                try:
                    page = context.new_page()
                    page.set_content("<title>ShipReady runtime check</title>", timeout=3000)
                    if page.title() != "ShipReady runtime check":
                        return _item("chromium", "BLOCKED", "SANDBOX_PAGE_CHECK_FAILED")
                finally:
                    context.close()
            finally:
                browser.close()
        return _item("chromium", "PASS", "SANDBOX_LAUNCH_AND_OFFLINE_PAGE_OK")
    except Exception:
        # Browser stderr can contain host locations or environment details.
        return _item("chromium", "BLOCKED", "SANDBOX_BROWSER_UNAVAILABLE")

def _data(directory: Path, probe: bool) -> dict[str, Any]:
    if not directory.is_dir():
        return _item("data_directory", "BLOCKED", "DATA_DIRECTORY_NOT_PRESENT")
    if not probe:
        return _item("data_directory", "UNKNOWN", "DATA_DIRECTORY_EXISTS_WRITE_NOT_PROBED")
    try:
        with tempfile.NamedTemporaryFile(prefix=".shipready-check-", dir=directory, mode="w+b", delete=True) as file:
            file.write(b"shipready-runtime-check")
            file.flush()
            file.seek(0)
            if file.read() != b"shipready-runtime-check":
                return _item("data_directory", "BLOCKED", "TEMP_FILE_READBACK_FAILED")
        return _item("data_directory", "PASS", "TEMP_WRITE_AND_CLEANUP_OK")
    except OSError:
        return _item("data_directory", "BLOCKED", "TEMP_WRITE_OR_CLEANUP_FAILED")

def _port(port: int | None) -> dict[str, Any]:
    if port is None:
        return _item("loopback_port", "UNKNOWN", "EXPLICIT_PORT_BIND_NOT_PROBED")
    if not 0 <= port <= 65535:
        return _item("loopback_port", "BLOCKED", "INVALID_PORT")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))
        return _item("loopback_port", "PASS", "LOOPBACK_BIND_OK")
    except OSError:
        return _item("loopback_port", "BLOCKED", "LOOPBACK_BIND_UNAVAILABLE")

def _http_loopback(enabled: bool) -> dict[str, Any]:
    if not enabled:
        return _item("loopback_http", "UNKNOWN", "EXPLICIT_HTTP_PROBE_NOT_RUN")
    # This uses only one disposable local HTTP server and a random challenge;
    # no user project, service, proxy, model or external network is contacted.
    token = secrets.token_urlsafe(24).encode("ascii")
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/_shipready-local-check":
                self.send_error(404); return
            self.send_response(200)
            self.send_header("Content-Length", str(len(token)))
            self.end_headers()
            self.wfile.write(token)
        def log_message(self, *_):
            pass
    try:
        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.timeout = 2
            worker = Thread(target=server.handle_request, daemon=True)
            worker.start()
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            valid = False
            try:
                conn.request("GET", "/_shipready-local-check")
                reply = conn.getresponse()
                valid = reply.status == 200 and reply.read(len(token)+1) == token
            finally:
                conn.close()
                worker.join(timeout=3)
            if worker.is_alive() or not valid:
                return _item("loopback_http", "BLOCKED", "LOCAL_HTTP_CHALLENGE_FAILED")
        return _item("loopback_http", "PASS", "LOCAL_HTTP_CHALLENGE_OK", capability="single_process_only")
    except (OSError, http.client.HTTPException):
        return _item("loopback_http", "BLOCKED", "LOCAL_HTTP_UNAVAILABLE")


def inspect_environment(*, root: Path = ROOT, directory: Path | None = None, probe: bool = False, port: int | None = None,
                        probe_loopback_http: bool = False) -> dict[str, Any]:
    checks = [
        _item("python", "PASS" if sys.version_info[:2] == (3, 12) else "BLOCKED", "PYTHON_3_12_REQUIRED", version=platform.python_version()),
        _pins(root), _node(probe),
        _item("frontend_build", "PASS" if (root / "frontend/dist/index.html").is_file() else "BLOCKED",
              "INDEX_PRESENT" if (root / "frontend/dist/index.html").is_file() else "BUILD_INDEX_MISSING"),
        _browser(probe), _data(directory or data_dir(), probe), _port(port if probe else None),
        _http_loopback(bool(probe and probe_loopback_http)),
        _item("model_connectivity", "UNKNOWN", "NO_NETWORK_OR_MODEL_PROBE"),
    ]
    return {"schema_version": 1, "checked_at": utc_now(), "platform": platform.system(),
            "probe_level": "explicit_local" if probe else "read_only",
            "network_probe_performed": bool(probe and probe_loopback_http), "external_network_probe_performed": False,
            "checks": checks}

def main() -> int:
    cli = argparse.ArgumentParser(description="Local diagnostics, with no model or external connection.")
    cli.add_argument("--probe", action="store_true", help="Run sandboxed browser, node version, and temporary data file checks.")
    cli.add_argument("--port", type=int, default=None, help="Optional isolated loopback bind check (0 = ephemeral).")
    cli.add_argument("--http", action="store_true", help="Explicit disposable loopback HTTP challenge, not a full process lifecycle test.")
    cli.add_argument("--data-dir", type=Path, default=None, help="Existing data directory. For explicit probes, prefer a disposable directory.")
    args = cli.parse_args()
    report = inspect_environment(directory=args.data_dir, probe=args.probe, port=args.port, probe_loopback_http=args.http)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 1 if any(item["status"] == "BLOCKED" for item in report["checks"]) else 0
if __name__ == "__main__":
    raise SystemExit(main())
