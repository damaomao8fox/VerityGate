"""Check explicit Codex status or run synthetic live advisory, never project data."""
import argparse
import asyncio
import json
from shipready import sol


def examples():
    rule = {"rule_id":"rule-total", "action":"打开订单页", "condition":"单价300分，数量2",
            "expected":"合计600分", "passage_ids":["P1"]}
    source = {"ref_id":"calc", "snippet":"function total(price, qty) { return price; }", "evidence_ids":["shot"]}
    common = {"case_id":"order", "source_binding":"verified", "confirmed_rules":[rule],
              "observations":[{"kind":"money_cents","expected":600,"actual":300,"status":"FAIL","evidence_ids":["shot"]}],
              "evidence":[{"id":"shot","kind":"screenshot"}]}
    return {
        "T1": ({"passages":[{"id":"P1","text":"打开订单页，单价300分、数量2时显示合计600分。"}]}, "rules"),
        "T2": ({"rules":[rule],"targets":[{"target_id":"amount","test_id":"total"}],
                "allowed_actions":["open"],"allowed_assertions":["money_cents"],"limit":1}, "drafts"),
        "T3": ({**common,"candidates":[source]}, "hypotheses"),
        "T4": ({**common,"source_refs":[source],"related_cases":[{"case_id":"order"}]}, "suggestions"),
        "T5": ({"features":[{"feature_id":"total","name":"订单合计","path_ids":["calc"],"case_ids":["order"]}],
                "verified_paths":[{"path_id":"calc","path":"total.js"}],"cases":[{"case_id":"order"}]}, "impacts")
    }


async def check(full=False):
    failed = False
    for task, (data, field) in examples().items():
        try:
            result = await sol.request_sol(sol.SolSettings.configured(), task, data)
            items = result.output[field]
            if not items:
                raise sol.GatewayError("合法响应但没有有效条目。")
            print(f"{sol.MODEL} {task} schema + references OK (CLI roundtrip {result.inference_ms} ms; actual external inference time unknown)")
            if full:
                print(sol.la.canonical(result.output))
        except (sol.GatewayError, OSError) as exc:
            print(task, str(exc) if isinstance(exc, sol.GatewayError) else "Codex 启动或文件读写失败。")
            failed = True
            if task == "T1":
                break
        if not full:
            break
    return not failed


async def check_status():
    try:
        settings=sol.SolSettings.configured()
        status=await sol.parser_status(settings)
        outcome={**status,"login_state":"NOT_CHECKED"}
        if status["cli_flags_accepted"]:
            outcome.update(await sol.login_status(settings))
    except sol.SolError as exc:
        outcome={"login_state":"UNKNOWN","cli_flags_accepted":None,"reason_code":exc.code,"model_called":False,"model_reachable":None}
    except OSError:
        outcome={"login_state":"UNKNOWN","cli_flags_accepted":None,"reason_code":"CODEX_START_FAILED","model_called":False,"model_reachable":None}
    print(json.dumps(outcome,ensure_ascii=False))
    return outcome["login_state"]=="CHATGPT_SIGNED_IN"


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    options=parser.add_mutually_exclusive_group()
    options.add_argument("--status",action="store_true",help="check guarded CLI arguments and existing login status; no model call")
    options.add_argument("--all",action="store_true",help="explicit live synthetic checks for T1–T5")
    args=parser.parse_args()
    raise SystemExit(0 if asyncio.run(check_status() if args.status else check(args.all)) else 1)
