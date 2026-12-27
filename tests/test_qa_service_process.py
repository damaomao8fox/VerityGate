"""QA process tests. Socket reservation alone never counts as HTTP readiness."""
import io
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx

from qa import service_process as services
from qa.backend_runtime.harness import run_service
from qa.runtime.harness import FIXTURE, MODELS_OFF, running_service


class ServiceProcessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def launch(self, name):
        return services._launched("server:app", FIXTURE, self.root / name,
                                  {**os.environ, **MODELS_OFF}, 10)

    def test_port_frame_rejects_wrong_instance_and_bad_ports(self):
        for line in (b"", b"other 1234\n", b"id 0\n", b"id 65536\n", b"id 123 4\n"):
            with self.subTest(line=line), self.assertRaises(RuntimeError):
                services._read_port(io.BytesIO(line), "id", 1)
        self.assertEqual(services._read_port(io.BytesIO(b"id 4321\r\n"), "id", 1), 4321)

    def test_parallel_reservations_and_cancel_before_app_start(self):
        endpoints = []
        with ExitStack() as stack:
            for name in ("first.log", "second.log"):
                proc, host = stack.enter_context(self.launch(name))
                addr = urlsplit(host)
                self.assertEqual(addr.hostname, "127.0.0.1")
                self.assertIsNone(proc.poll())
                with socket.socket() as contender, self.assertRaises(OSError):
                    contender.bind((addr.hostname, addr.port))
                endpoints.append((proc, addr.port, name))
            self.assertNotEqual(endpoints[0][1], endpoints[1][1])
        for proc, port, name in endpoints:
            self.assertIsNotNone(proc.poll())
            with socket.socket() as contender:
                contender.bind(("127.0.0.1", port))
            (self.root / name).unlink()

    def test_exception_reaps_child_and_releases_log(self):
        with self.assertRaisesRegex(ValueError, "fixture cancelled"):
            with self.launch("cancel.log") as (proc, _):
                raise ValueError("fixture cancelled")
        self.assertIsNotNone(proc.poll())
        (self.root / "cancel.log").unlink()

    def test_failed_spawn_preserves_error_and_releases_file(self):
        for manager, kind, filename in ((running_service, "race", "race.log"),
                                        (run_service, "instrumented", "service.log")):
            with self.subTest(kind=kind), patch.object(
                subprocess, "Popen", side_effect=OSError("spawn failed")
            ), self.assertRaisesRegex(OSError, "spawn failed"):
                with manager(kind, self.root):
                    self.fail("failed spawn cannot become ready")
            (self.root / filename).unlink()

    def test_http_error_unwraps_permission_but_not_connection_refusal(self):
        for cause in (PermissionError("blocked"), ConnectionRefusedError()):
            error = httpx.ConnectError("startup")
            error.__cause__ = OSError("transport")
            error.__cause__.__context__ = cause
            self.assertIs(services._permission_error(error),
                          cause if isinstance(cause, PermissionError) else None)

    def test_permission_failure_does_not_leave_child_or_log_locked(self):
        with patch.object(socket, "create_connection", side_effect=PermissionError("denied")):
            with self.assertRaisesRegex(PermissionError, "Loopback denied") as caught:
                with run_service("bare", self.root):
                    self.fail("denied service cannot become ready")
        self.assertFalse(getattr(caught.exception, "__notes__", []))
        (self.root / "service.log").unlink()

    def test_unknown_application_is_rejected_before_spawn(self):
        for manager in (running_service, run_service):
            with self.assertRaises(ValueError):
                with manager("unknown", self.root):
                    self.fail("unregistered module")
        self.assertFalse(list(self.root.iterdir()))

    def test_health_must_match_requested_fixture_and_variant(self):
        info = {"status": "ok", "fixture": "synthetic-vehicles", "variant": "A"}
        reply = httpx.Response(200, json=info)
        services._check_identity("server:app", {"SR_RACE_VARIANT": "A"}, reply)
        with self.assertRaisesRegex(RuntimeError, "variant"):
            services._check_identity("server:app", {"SR_RACE_VARIANT": "B"}, reply)
        with self.assertRaisesRegex(RuntimeError, "application"):
            services._check_identity("instrumented_server:app", {"SR_RACE_VARIANT": "A"}, reply)
        with self.assertRaisesRegex(RuntimeError, "contract"):
            services._check_identity("shipready.api:app", {}, reply)

    @unittest.skipUnless(os.environ.get("SHIPREADY_RUNTIME_QA") == "1",
                         "Requires real loopback HTTP")
    def test_both_services_ready_over_http(self):
        with httpx.Client(timeout=3, trust_env=False) as client:
            for manager, kind in ((running_service, "race"), (run_service, "instrumented")):
                with self.subTest(kind=kind), manager(kind, self.root) as host:
                    self.assertEqual(client.get(host + "/health").status_code, 200)
