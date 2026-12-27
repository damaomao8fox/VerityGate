"""Run a single trusted QA application on a race-free loopback listener."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
from queue import Empty, Queue
import secrets
import socket
import subprocess
import sys
from threading import Thread
import time


_FIXTURES = {
    "server:app": "synthetic-vehicles",
    "instrumented_server:app": "instrumented-synthetic-vehicles",
    "backend_adversary:app": "synthetic-invalid-backend-trace",
}


def _check_identity(module, env, response):
    info = response.json()
    if not isinstance(info, dict) or info.get("status") != "ok":
        raise RuntimeError(f"Unhealthy QA service {module}")
    if module == "shipready.api:app":
        if info.get("missing") != [] or info.get("analysis_is_opt_in") is not True:
            raise RuntimeError("Unexpected ShipReady health contract")
    elif info.get("fixture") != _FIXTURES[module]:
        raise RuntimeError(f"Wrong QA application for {module}")
    elif module != "backend_adversary:app" and info.get("variant") != env["SR_RACE_VARIANT"]:
        raise RuntimeError(f"Wrong QA variant for {module}")


def _listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(128)
        return sock
    except BaseException:
        sock.close()
        raise


def _serve_child(module, nonce, inherited_fd=None):
    """Own the exact listening socket and watch the private parent pipe on both platforms.

    Windows creates the listener in the actual interpreter; POSIX inherits the
    parent's already-bound descriptor via pass_fds, never releases and rebinds.
    """
    sys.path[0] = os.getcwd()  # same app lookup as python -m uvicorn
    if inherited_fd is None:
        listener_socket = _listener()
    else:
        if os.name == "nt":
            raise RuntimeError("Unexpected inherited QA descriptor on Windows")
        listener_socket = socket.socket(fileno=int(inherited_fd))
    with listener_socket as listener:
        if (listener.getsockname()[0] != "127.0.0.1" or
                listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
            raise RuntimeError("QA service must own the original loopback listener")
        # Only the startup frame goes to the private pipe. App output goes to log.
        print(nonce, listener.getsockname()[1], flush=True)
        os.dup2(2, 1)
        # Do not start importing the application if setup was cancelled.
        if os.read(0, 1) != b"1":
            return
        import uvicorn

        config = uvicorn.Config(module, workers=1, log_level="warning", timeout_graceful_shutdown=3)
        server = uvicorn.Server(config)

        def watch_parent():
            # EOF is delivered on normal teardown and when the test runner disappears.
            try:
                os.read(0, 1)
            except OSError:
                pass
            server.should_exit = True
            # The Windows venv launcher PID can differ from the interpreter PID.
            # Bound this disposable child's lifetime even if its event loop stalls.
            time.sleep(6)
            os._exit(1)

        Thread(target=watch_parent, daemon=True).start()
        server.run(sockets=[listener])


def _read_port(stream, nonce, timeout):
    line = Queue(maxsize=1)
    reader = Thread(target=lambda: line.put(stream.readline(128)), daemon=True)
    reader.start()
    try:
        fields = line.get(timeout=timeout).split()
    except Empty:
        raise TimeoutError("QA listener did not announce a port") from None
    if (len(fields) != 2 or fields[0] != nonce.encode("ascii")
            or not fields[1].isdigit() or not 1 <= int(fields[1]) <= 65535):
        raise RuntimeError("Missing or invalid QA listener announcement")
    return int(fields[1])


def _stop(process):
    if process.stdin is not None:
        process.stdin.close()  # The QA child watches EOF on either platform.
    elif process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
        raise RuntimeError("QA service hung during teardown") from None
    finally:
        if process.stdout is not None:
            process.stdout.close()
    if process.returncode:
        raise RuntimeError(f"QA child exited abnormally ({process.returncode})")


@contextmanager
def _launched(module, cwd, log, env, timeout):
    log.parent.mkdir(parents=True, exist_ok=True)
    process = None
    try:
        with log.open("wb") as stream:
            if os.name == "nt":
                nonce = secrets.token_hex(16)
                process = subprocess.Popen(
                    [sys.executable, "-B", str(Path(__file__).absolute()), module, nonce],
                    cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stream,
                )
                port = _read_port(process.stdout, nonce, timeout)
            else:
                with _listener() as listener:
                    port = listener.getsockname()[1]
                    fd = listener.fileno()
                    nonce = secrets.token_hex(16)
                    process = subprocess.Popen(
                        [sys.executable, "-B", str(Path(__file__).absolute()), module, nonce, str(fd)],
                        cwd=cwd, env=env, pass_fds=(fd,), stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=stream,
                    )
                    announced_port = _read_port(process.stdout, nonce, timeout)
                    if announced_port != port:
                        raise RuntimeError("QA child did not inherit the reserved listener")
        yield process, f"http://127.0.0.1:{port}"
    finally:
        if process is not None:
            primary = sys.exception()
            try:
                _stop(process)
            except Exception as cleanup:
                if primary is None:
                    raise
                primary.add_note(f"QA cleanup also failed: {cleanup}")


def _permission_error(exc):
    # httpx -> httpcore -> OS. Some versions chain via implicit context.
    for _ in range(8):
        if exc is None or isinstance(exc, PermissionError):
            return exc
        exc = exc.__cause__ or exc.__context__
    return None


@contextmanager
def qa_service(module, cwd, log, env, health, *, timeout=30):
    """Publish an endpoint only after the fixture's real HTTP check succeeds."""
    import httpx

    if module != "shipready.api:app" and module not in _FIXTURES:
        raise ValueError("Unregistered QA service")
    deadline = time.monotonic() + timeout
    with _launched(module, cwd, log, env, timeout) as (process, host):
        if process.stdin is not None:
            # The child owns the exact listening socket. Detect a denied
            # loopback before starting the ASGI event loop. This is not the
            # HTTP readiness check.
            try:
                with socket.create_connection(("127.0.0.1", int(host.rsplit(":", 1)[1])), timeout=1):
                    pass
            except PermissionError as exc:
                raise PermissionError(f"Loopback denied for QA service {module}: {exc}") from exc
            process.stdin.write(b"1")
            process.stdin.flush()
        with httpx.Client(timeout=0.5, trust_env=False) as client:
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"QA service {module} exited ({process.returncode}), see {log}")
                try:
                    response = client.get(host + health)
                    if response.status_code == 200 and process.poll() is None:
                        _check_identity(module, env, response)
                        break
                except httpx.HTTPError as exc:
                    denied = _permission_error(exc)
                    if denied is not None:
                        raise PermissionError(f"Loopback denied for QA service {module}: {denied}") from exc
                time.sleep(0.08)
            else:
                raise TimeoutError(f"QA service {module} did not become healthy, see {log}")
        yield host


if __name__ == "__main__":
    _serve_child(*sys.argv[1:])
