"""Explicit model modes; adapter selection never starts a model.

Inline analysis shares a dispatch contract, but authorization, queuing,
immutable evidence, caching and output acceptance remain the API's job. An
Agent work order is an operator handoff, not a provider that a server can call.
OFFLINE is deterministic acceptance, not an emulated model adapter.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import os
from pathlib import Path

from . import local_analysis as local, sol
from .model_gateway import GatewayError

TASKS = ("T1", "T2", "T3", "T4", "T5")


class ModelMode(StrEnum):
    LOCAL_QWEN = "LOCAL_QWEN"
    CODEX_CLI = "CODEX_CLI"
    SOL_AGENT = "SOL_AGENT"
    OFFLINE = "OFFLINE"


@dataclass(frozen=True)
class InlineAdapter:
    mode: ModelMode

    def configured(self) -> local.LocalSettings | sol.SolSettings:
        if self.mode == ModelMode.CODEX_CLI:
            return sol.SolSettings.configured()
        if self.mode == ModelMode.LOCAL_QWEN:
            return local.LocalSettings.configured()
        raise GatewayError("没有可执行的进程内模型适配器。")

    def dispatch_digest(self,settings,task,data):
        if self.mode==ModelMode.CODEX_CLI and isinstance(settings,sol.SolSettings):
            return sol.dispatch_digest(task,data)
        if self.mode==ModelMode.LOCAL_QWEN and isinstance(settings,local.LocalSettings):
            compact,reverse=local.compact_payload(task,data)
            # Same local Chat Completions body; never include auth headers.
            return local.digest({"model":settings.gateway.model,
                "messages":[{"role":"system","content":local.prompt(task,data)},
                            {"role":"user","content":local.canonical(compact)}],
                "response_format":{"type":"json_schema","json_schema":{"name":"shipready_"+task.lower(),
                    "strict":True,"schema":local.response_schema(task,reverse,compact)}},
                "max_tokens":settings.max_tokens,"reasoning_effort":"none","temperature":0,"stream":False})
        raise GatewayError("分析适配器与现有模型设置不一致。")

    async def request(self, settings: local.LocalSettings | sol.SolSettings, task: str,
                      data: dict, *, on_parsing=None,on_event=None) -> local.Response:
        if task not in TASKS:
            raise GatewayError("不支持此分析任务。")
        if self.mode == ModelMode.CODEX_CLI and isinstance(settings, sol.SolSettings):
            return await sol.request_sol(settings, task, data, on_parsing=on_parsing,**({"on_event":on_event} if on_event else {}))
        if self.mode == ModelMode.LOCAL_QWEN and isinstance(settings, local.LocalSettings):
            return await local.request_local(settings, task, data, on_parsing=on_parsing)
        raise GatewayError("分析适配器与现有模型设置不一致。")


_INLINE = {
    "local": InlineAdapter(ModelMode.LOCAL_QWEN),
    "sol": InlineAdapter(ModelMode.CODEX_CLI),
}


def inline_adapter(provider: str) -> InlineAdapter:
    try:
        return _INLINE[provider]
    except KeyError:
        raise GatewayError("没有可执行的进程内模型适配器。") from None


_PUBLIC_LOCAL_SETTINGS = frozenset({
    "SHIPREADY_LIVE_ENABLED", "SHIPREADY_API_BASE_URL", "SHIPREADY_MODEL", "SHIPREADY_MODEL_TOKEN_FIELD",
    "SHIPREADY_MODEL_ALLOW_LOOPBACK_HTTP", "SHIPREADY_MODEL_TIMEOUT_S", "SHIPREADY_MODEL_MAX_TOKENS",
    "SHIPREADY_MODEL_MAX_RETRIES", "SHIPREADY_MODEL_CALL_BUDGET",
})


def mode_configurations() -> list[dict]:
    """Redacted config observations, never including any credential or probe.

    CLI login and model/server readiness are deliberately not inferred from an
    opt-in flag, an executable path, cache entries, or declared worker results.
    For local Qwen, a present key variable name is replaced by a placeholder
    before validating public settings; its value isn't read by this function.
    """
    from .v2_agent_analysis import enabled as agent_enabled

    def record(mode: ModelMode, state: str, code: str, model: str | None,
               transport: str, *, external: bool = False, trusted_operator: bool = False) -> dict:
        return {"mode": mode.value, "state": state, "reason_code": code, "model": model,
                "dispatch": transport, "tasks": list(TASKS) if model else [], "reachable": None,
                "requires_cloud_consent": external, "requires_trusted_operator": trusted_operator,
                "automatic_cloud_call": False}

    if os.environ.get("SHIPREADY_LIVE_ENABLED") != "1":
        qwen = ("DISABLED", "LOCAL_QWEN_DISABLED")
    else:
        config = {key: os.environ[key] for key in _PUBLIC_LOCAL_SETTINGS if key in os.environ}
        if "SHIPREADY_API_KEY" in set(os.environ):
            config["SHIPREADY_API_KEY"] = "presence-not-verified"
        try:
            local.LocalSettings.configured(config)
        except GatewayError:
            qwen = ("BLOCKED", "LOCAL_QWEN_CONFIGURATION_MISSING_OR_INVALID")
        else:
            qwen = ("CONFIGURED_UNVERIFIED", "LOCAL_QWEN_NOT_PROBED")
    if not sol.enabled():
        cli = ("DISABLED", "CODEX_CLI_DISABLED")
    else:
        # No path access here (it could refer to a removable/remote volume).
        # The existing CLI adapter checks the executable when explicitly used.
        exe = os.getenv("SHIPREADY_CODEX_EXE", "")
        if not exe or "\x00" in exe or not Path(exe).is_absolute():
            cli = ("BLOCKED", "CODEX_CLI_EXECUTABLE_NOT_CONFIGURED")
        else:
            cli = ("CONFIGURED_UNVERIFIED", "CODEX_CLI_EXECUTABLE_AND_LOGIN_NOT_PROBED")
    worker = (("OPERATOR_REQUIRED", "SOL_AGENT_NO_PLATFORM_DISPATCH") if agent_enabled()
              else ("DISABLED", "SOL_AGENT_DISABLED"))
    return [
        record(ModelMode.LOCAL_QWEN, *qwen, local.MODEL, "local_http"),
        record(ModelMode.CODEX_CLI, *cli, sol.MODEL, "codex_subprocess", external=True),
        record(ModelMode.SOL_AGENT, *worker, sol.MODEL, "operator_work_order", external=True, trusted_operator=True),
        record(ModelMode.OFFLINE, "AVAILABLE", "DETERMINISTIC_ACCEPTANCE_WITHOUT_MODEL", None, "none"),
    ]
