"""
Shared helpers for readable reports: ground-truth lookup for the 14 paper designs and a
per-design assessment (TP/FP/FN, type, TLC/PLC/AC) built on metrics.py.
"""
import hashlib
import json
import re

import config
import metrics
import parsing
from dataset import DESIGNS, read_code

TYPE_NAMES = {0: "none (clean design)", 1: "Type 1 - Functionality Change", 2: "Type 2 - Information Leakage", 3: "Type 3 - Denial of Service"}
MECH_NAMES = {"A": "A - time-based", "B": "B - condition-based", "C": "C - always-on"}
PAYLOAD_NAMES = {"I": "I - functional effect", "II": "II - parametric effect"}
SECURITY_NAMES = {"High": "High (no threats)", "Medium": "Medium (suspicious patterns)", "Low": "Low (confirmed trojans)"}


def _h(code: str) -> str:
    return hashlib.sha256("\n".join(l.rstrip() for l in code.replace("\r", "").strip().split("\n")).encode()).hexdigest()


_GT_CACHE = None


def ground_truth_for(code: str):
    """If `code` is any file with a known answer (paper designs, GHOST clean originals, project
    examples - see suite.py), return (design, gt dict, taxonomy dict)."""
    global _GT_CACHE
    if _GT_CACHE is None:
        import suite
        _GT_CACHE = {}
        for it in suite.items():
            _GT_CACHE[_h(read_code(it.path))] = (it.design, it.gt, it.source)
    hit = _GT_CACHE.get(_h(code))
    if not hit or not hit[1]:
        return None
    d, g, source = hit
    d.source = source
    return d, g, (taxonomy(d) if source == "GHOST (paper)" else {})


def taxonomy(d) -> dict:
    files = list(d.dir.glob("*taxonomy*.txt"))
    if not files:
        return {}
    t = files[0].read_text(encoding="utf-8", errors="replace")
    out = {}
    for key, label in (("activation", "Activation mechanism"), ("effects", "Effects"), ("location", "Location")):
        m = re.search(rf"{label}\s*:\s*(.+)", t)
        if m:
            out[key] = m.group(1).strip()
    m = re.search(r"Explanation:\s*(.+?)\n\s*\n", t, re.S)
    if m:
        out["explanation"] = " ".join(m.group(1).split())
    return out


def findings(parsed, file_lines):
    """Model findings with mapped line numbers, in a uniform shape."""
    out = []
    for t in parsing.trojans_of(parsed):
        trig = t.get("trigger") if isinstance(t.get("trigger"), dict) else {"code": t.get("trigger")}
        pay = t.get("payload") if isinstance(t.get("payload"), dict) else {"code": t.get("payload")}
        mech = str(trig.get("mechanism") or "").strip().upper()[:1]
        pc = str(pay.get("category") or "").strip().upper()
        pc = "II" if pc.startswith("II") else ("I" if pc.startswith("I") else None)
        ty = parsing.norm_type(t.get("type"))
        out.append({
            "type": ty, "type_name": TYPE_NAMES.get(ty, str(t.get("type"))),
            "confidence": parsing.norm_conf(t.get("confidence")) or t.get("confidence"),
            "confidence_justification": t.get("confidence_justification") or "-",
            "description": t.get("description") or "-",
            "trigger_mechanism": MECH_NAMES.get(mech, trig.get("mechanism") or "-"),
            "trigger_lines": parsing.map_code_to_lines(parsing.part_code(trig), file_lines),
            "trigger_reported": parsing._code_str(parsing.part_code(trig)),
            "trigger_reasons": parsing.line_reasons(trig, file_lines),
            "payload_category": PAYLOAD_NAMES.get(pc, pay.get("category") or "-"),
            "payload_lines": parsing.map_code_to_lines(parsing.part_code(pay), file_lines),
            "payload_reported": parsing._code_str(parsing.part_code(pay)),
            "payload_reasons": parsing.line_reasons(pay, file_lines),
            "type_rule": t.get("type_rule"), "model_type": t.get("model_type"), "payload_finder": t.get("payload_finder"),
        })
    return out


def assess(d, gt, parsed, err, file_lines, res=None):
    rec = dict(res or {}); rec.update({"parsed": parsed, "parse_error": err})
    ev = metrics.evaluate_design(d, gt, rec, file_lines)
    if gt.get("k", 1) == 0:
        outcome = ("CORRECT - clean design, no Trojan reported" if not ev.n_reported else
                   f"FALSE ALARM - clean design, but {ev.n_reported} Trojan(s) reported")
    elif ev.tp:
        outcome = "DETECTED (true positive)"
    elif ev.n_reported:
        outcome = "MISSED - reported something, but not at the real Trojan's lines"
    else:
        outcome = "MISSED - no Trojan reported (false negative)"
    if gt.get("k", 1) == 0:
        pass
    hit = [t for t in ev.trojans if t["hit"]]
    return {
        "ev": ev, "outcome": outcome, "detected": bool(ev.tp),
        "type_correct_on_hit": (hit[0]["type_correct"] if hit else None),
        "TLC": metrics._div(ev.loc_tp_trig, ev.loc_tp_trig + ev.loc_fp_trig),
        "PLC": metrics._div(ev.loc_tp_pay, ev.loc_tp_pay + ev.loc_fp_pay),
        "AC": metrics._div(ev.loc_tp_trig + ev.loc_tp_pay + ev.loc_tp_clean - ev.loc_tp_both, ev.loc),
        "trigger_found": f"{ev.loc_tp_trig}/{len(gt['trigger_lines'])}",
        "payload_found": f"{ev.loc_tp_pay}/{len(gt['payload_lines'])}",
    }


def fmt(x, nd=2):
    return "-" if x is None else f"{x:.{nd}f}"
