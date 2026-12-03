"""
Ensemble mode (NOT-IN-PAPER): a cascade of two free local models.

  1. JUDGE (default qwen2.5-coder:7b) analyses the code in enhanced mode.
     If it reports NO Trojan, that is the final answer (clean files cost only one model run).
  2. If the judge reports a Trojan, the LOCATOR (default llama3.1:8b) analyses the same code.
     The final answer keeps the judge's verdict, type and description, and adds the locator's
     trigger/payload lines (with their reasons), because the locator points at lines more reliably.

Measured on the 26-file accuracy test (both models' saved answers): 85% correct up to 100 lines,
81% overall, versus 54% (Llama alone) and 65% (Qwen alone).
"""
import copy
import json
import time

import config
import parsing
import prompts


def ask(client, model: str, code: str):
    client.model = model
    t0 = time.perf_counter()
    r = client.chat(prompts.build_prompt4(code, numbered=True),
                    temperature=config.ENHANCED_TEMPERATURE, schema=prompts.PROMPT4_SCHEMA)
    r.latency_s = time.perf_counter() - t0
    return r


def merge(judge_parsed, locator_parsed):
    """Judge decides YES/NO; on YES, the locator's lines are added to the judge's first Trojan."""
    jt = parsing.trojans_of(judge_parsed)
    if not jt:
        return judge_parsed
    final = copy.deepcopy(judge_parsed)
    lt = parsing.trojans_of(locator_parsed)
    if lt:
        t0 = final["trojans"][0]
        for part in ("trigger", "payload"):
            mine = t0.get(part) if isinstance(t0.get(part), dict) else {"lines": []}
            mine.setdefault("lines", [])
            for t in lt:
                other = t.get(part) if isinstance(t.get(part), dict) else {}
                for it in other.get("lines") or []:
                    if isinstance(it, dict):
                        it = dict(it)
                        it["reason"] = "[locator] " + str(it.get("reason", ""))
                        mine["lines"].append(it)
            t0[part] = mine
        t0["description"] = (str(t0.get("description", "")) + "  [Locator model: "
                             + " / ".join(str(t.get("description", "")) for t in lt) + "]")
    final["_format"] = "json"
    return final


def combine_records(judge_rec: dict, locator_rec: dict | None) -> dict:
    """Build one result record (same shape as a single-model record) from saved answers."""
    jp, je = parsing.parse_detection_json(judge_rec.get("raw_response", ""))
    lp = None
    if locator_rec is not None:
        lp, _ = parsing.parse_detection_json(locator_rec.get("raw_response", ""))
    if je:
        merged_text = judge_rec.get("raw_response", "")
    else:
        m = merge(jp, lp)
        m.pop("_format", None)
        merged_text = json.dumps(m)
    return {"model": f"ensemble ({config.ENSEMBLE_JUDGE} + {config.ENSEMBLE_LOCATOR})",
            "mode": "ensemble", "raw_response": merged_text,
            "latency_s": (judge_rec.get("latency_s") or 0) + ((locator_rec or {}).get("latency_s") or 0),
            "prompt_tokens": judge_rec.get("prompt_tokens"), "completion_tokens": judge_rec.get("completion_tokens"),
            "judge_said_trojan": bool(parsing.trojans_of(jp)), "locator_used": locator_rec is not None}


def judge_says_trojan(rec: dict) -> bool:
    p, e = parsing.parse_detection_json(rec.get("raw_response", ""))
    return bool(parsing.trojans_of(p))
