"""Controlled local subprocess tests: no Codex login, external API, or model."""
from __future__ import annotations

import asyncio
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from shipready import sol


class SubprocessLifecycle(unittest.IsolatedAsyncioTestCase):
    settings=sol.SolSettings(sys.executable)

    async def run_script(self,script,folder,*,timeout=6,payload=None):
        return await sol._run_cli(self.settings,("-c",script),folder=folder,timeout=timeout,
                                  payload=payload,collect_stdout=True)

    async def test_payload_and_environment_are_bounded_and_disjoint(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{"SHIPREADY_API_KEY":"synthetic-secret-mark"}):
            code,out,err=await self.run_script(
                "import os,sys; print('absent' if 'SHIPREADY_API_KEY' not in os.environ else 'unexpected'); "
                "print(sys.stdin.read())",d,payload=b"synthetic approved data")
        self.assertEqual(code,0)
        self.assertEqual(out.splitlines(),[b"absent",b"synthetic approved data"])
        self.assertEqual(err,b"")

    async def test_actual_controlled_process_events_distinct_from_model_evidence(self):
        # This is Python, NOT a provider invocation. Only the process lifecycle
        # can be observed; no assertion about a model identity or inference.
        events=[]
        def observe(kind,**data):events.append((kind,data))
        with tempfile.TemporaryDirectory() as folder:
            code,_,_=await sol._run_cli(self.settings,("-c","pass"),folder=folder,timeout=5,on_event=observe)
            self.assertEqual(code,0)
            self.assertEqual([kind for kind,_ in events],["process_started","process_exited"])
            self.assertEqual(events[1][1]["evidence"]["process_exit_code"],0)
            events.clear()
            with self.assertRaises(sol.SolError):
                await sol._run_cli(self.settings,("-c","import time; time.sleep(60)"),
                                   folder=folder,timeout=.25,on_event=observe)
            self.assertEqual([kind for kind,_ in events],["process_started","process_exited"])
            self.assertNotEqual(events[1][1]["evidence"]["process_exit_code"],0)

    async def test_runaway_diagnostics_stops_subprocess_without_raw_stderr(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(sol.SolError) as exc:
                await self.run_script("import sys,time; sys.stderr.write('not-a-real-secret'*100000); time.sleep(45)",d)
        self.assertEqual(exc.exception.code,"CODEX_DIAGNOSTIC_LIMIT")
        self.assertNotIn("not-a-real-secret",str(exc.exception))

    async def test_timeout_has_fixed_reason_and_no_unbounded_wait(self):
        with tempfile.TemporaryDirectory() as d:
            started=time.monotonic()
            with self.assertRaises(sol.SolError) as exc:
                await self.run_script("import time; time.sleep(60)",d,timeout=.25)
            self.assertEqual(exc.exception.code,"CODEX_TIMEOUT")
            self.assertLess(time.monotonic()-started,5)

    @unittest.skipUnless(os.name=="posix" and Path("/proc/self/stat").exists(),"Linux process-group lifecycle check")
    async def test_cancellation_leaves_no_running_child_or_descendant(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"pids"
            worker=asyncio.create_task(self.run_script(
                "import os,pathlib,subprocess,sys,time; "
                "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
                "pathlib.Path('pids').write_text(str(os.getpid())+' '+str(p.pid)); time.sleep(60)",d,
                timeout=15))
            try:
                async with asyncio.timeout(5):
                    while not p.is_file() or not p.stat().st_size:
                        await asyncio.sleep(.01)
                leader,child=map(int,p.read_text().split())
            finally:
                worker.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await worker
            for pid in (leader,child):
                def stopped():
                    try:
                        raw=(Path("/proc")/str(pid)/"stat").read_text()
                    except FileNotFoundError:
                        return True
                    # Orphaned children may remain zombies until reaped by init.
                    return raw.rsplit(")",1)[1].strip().split()[0]=="Z"
                async with asyncio.timeout(3):
                    while not stopped():
                        await asyncio.sleep(.02)

    async def test_login_check_reports_only_explicit_status_without_model_call(self):
        config={"SHIPREADY_ENABLE_SOL":"1","SHIPREADY_CODEX_EXE":sys.executable}
        with patch.dict(os.environ,config),patch.object(sol,"_run_cli") as call:
            call.return_value=(0,b"",b"Logged in using ChatGPT\nsynthetic-account-omitted@example.invalid")
            result=await sol.login_status(sol.SolSettings.configured())
            self.assertEqual(result,{"login_state":"CHATGPT_SIGNED_IN","reason_code":None,
                                     "model_called":False,"model_reachable":None})
            self.assertEqual(call.await_args.args[1],("login","status"))
            call.return_value=(0,b"Logged in using an API key",b"")
            self.assertEqual((await sol.login_status(sol.SolSettings.configured()))["login_state"],"CHATGPT_SIGN_IN_REQUIRED")
            call.return_value=(1,b"",b"Access is denied. account and path intentionally omitted.")
            self.assertEqual((await sol.login_status(sol.SolSettings.configured()))["reason_code"],"CODEX_PERMISSION_DENIED")

    async def test_incompatible_parser_never_removes_isolation_flags_or_checks_login(self):
        from scripts.check_sol import check_status
        config={"SHIPREADY_ENABLE_SOL":"1","SHIPREADY_CODEX_EXE":sys.executable}
        with patch.dict(os.environ,config),patch.object(sol,"_run_cli") as cli,patch.object(sol,"login_status") as login:
            cli.return_value=(2,b"",b"error: unexpected argument '--no-subagents' found. secret-path-omitted.")
            with redirect_stdout(io.StringIO()) as output:
                self.assertFalse(await check_status())
            readout=output.getvalue()
            self.assertIn("CODEX_CLI_UNSUPPORTED_FLAGS",readout)
            self.assertIn('"login_state": "NOT_CHECKED"',readout)
            self.assertNotIn("secret-path-omitted",readout)
            self.assertEqual(cli.await_args.args[1],(*sol._EXEC_ARGS,"--help"))
            self.assertNotIn("payload",cli.await_args.kwargs)
            cli.assert_awaited_once()
            login.assert_not_called()

    def test_result_is_regular_bounded_utf8(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"result.json"
            with self.assertRaises(sol.SolError):
                sol._read_result(p)
            p.write_text("{}",encoding="utf-8")
            self.assertEqual(sol._read_result(p),"{}")
            p.write_bytes(b"a"*(sol._RESULT_LIMIT+1))
            with self.assertRaises(sol.SolError):
                sol._read_result(p)
            if os.name=="posix":
                target=Path(d)/"synthetic.txt"
                target.write_text("{}",encoding="utf-8")
                p.unlink()
                p.symlink_to(target)
                with self.assertRaises(sol.SolError) as exc:
                    sol._read_result(p)
                self.assertEqual(exc.exception.code,"CODEX_RESULT_INVALID")
