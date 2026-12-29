from pathlib import Path
import tempfile
from unittest.mock import patch
from fastapi.testclient import TestClient
from veritygate.api import create_app
from veritygate.environment_check import inspect_environment

def test_read_only_self_check_never_launches_browser_binds_port_or_calls_model():
    with tempfile.TemporaryDirectory() as folder, patch("veritygate.environment_check.subprocess.run") as process, patch("veritygate.environment_check._port", wraps=__import__("veritygate.environment_check",fromlist=["_port"])._port) as port:
        path = Path(folder)
        with TestClient(create_app(data_dir=path)) as client:
            response = client.get("/api/v2/environment")
        assert response.status_code == 200
        data = response.json()
        assert data["probe_level"] == "read_only"
        assert not data["network_probe_performed"]
        observed = {item["check"]: item for item in data["checks"]}
        assert observed["chromium"]["status"] == "UNKNOWN"
        assert observed["model_connectivity"]["status"] == "UNKNOWN"
        assert observed["loopback_port"]["status"] == "UNKNOWN"
        assert observed["data_directory"]["status"] == "UNKNOWN"
        assert not list(path.glob(".veritygate-check-*"))
        process.assert_not_called()
        port.assert_called_once_with(None)

def test_explicit_data_and_port_probe_isolated_and_cleans_up():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        with patch("veritygate.environment_check._browser", return_value={"check":"chromium", "status":"BLOCKED", "reason":"MOCK_UNAVAILABLE"}):
            data = inspect_environment(directory=path, probe=True, port=0)
        observed = {item["check"]: item for item in data["checks"]}
        assert observed["loopback_port"]["status"] == "PASS"
        assert observed["data_directory"]["status"] == "PASS"
        assert observed["chromium"]["status"] == "BLOCKED"
        assert not list(path.glob(".veritygate-check-*"))
