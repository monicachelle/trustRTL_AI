"""
Ensemble mode (NOT-IN-PAPER): a cascade of two free local models.

  1. JUDGE (default qwen2.5-coder:7b) analyses the code in enhanced mode.
     If it reports NO Trojan, that is the final answer (clean files cost only one model run).
  2. If the judge reports a Trojan, the LOCATOR (default llama3.1:8b) analyses the same code.
     The final answer keeps the judge's verdict, confidence and description, but REPLACES the
     trigger/payload lines and the Trojan type with the locator's (its first reported Trojan).
     If the locator reports nothing, the judge's own lines and type are kept.

Why replace instead of merging both models' lines: on the saved prompt-v3 answers (26-file accuracy
test) the old "judge lines + locator lines" union scored GHOST TLC 0.77 / PLC 0.26 and 11 strict-correct
files; using only the locator's lines and type gives TLC 0.83 / PLC 0.41 and 12 strict-correct files,
with the same detections (22/26 any-hit, 1 clean false alarm). The judge's type was wrong more often.

Staging (speed): with several files, all judge requests run first, then the judge is unloaded and
all locator requests run. On a CPU-only laptop each model switch costs a reload (~25 s) AND a re-read
of the ~1,100-token fixed instructions (~100 s at ~11 tokens/s); keeping one model loaded lets Ollama
reuse those instructions from its prompt cache (measured: 181 s cold vs 39 s warm for one file).
"""
import copy
import re
import json
import time

import config
import parsing
import prompts


def ask(client, model: str, code: str, cache: dict | None = None):
    """One enhanced-mode request. `cache` ({(model, code): LLMResult}) lets a caller run all judge
    requests first and all locator requests afterwards (staging, see analyze.py / run_accuracy.py)."""
    if cache is not None and (model, code) in cache:
        return cache[(model, code)]
    client.model = model
    t0 = time.perf_counter()
    r = client.chat(prompts.build_prompt4(code, numbered=True),
                    temperature=config.ENHANCED_TEMPERATURE, schema=prompts.PROMPT4_SCHEMA)
    r.latency_s = time.perf_counter() - t0
    if cache is not None:
        cache[(model, code)] = r
    return r


def recheck(client, code: str, cache: dict | None = None) -> dict | None:
    """Targeted re-check (config.RECHECK): only when suspicion_scan.py finds something. Returns a record
    {"raw_response", "findings", "latency_s"} for combine_records, or None when nothing was flagged."""
    import suspicion_scan
    findings = suspicion_scan.recheck_findings(code)
    if not findings:
        return None
    key = ("recheck", code)
    if cache is not None and key in cache:
        return cache[key]
    client.model = config.ENSEMBLE_JUDGE
    t0 = time.perf_counter()
    r = client.chat(prompts.build_recheck_prompt(code, suspicion_scan.describe(findings),
                                                 suspicion_scan.is_timebomb_like(findings)),
                    temperature=config.ENHANCED_TEMPERATURE, schema=prompts.RECHECK_SCHEMA)
    rec = {"raw_response": r.text, "findings": findings, "latency_s": time.perf_counter() - t0}
    if cache is not None:
        cache[key] = rec
    return rec


def _magic_value(code: str, trig: list[int]) -> bool:
    """A combinational 'rare value' trigger: data (not a counter) compared with == to a literal of
    8 bits or more, e.g. if (a == 8'hA5 && b == 8'h5A)."""
    import type_rules
    lines = code.splitlines()
    counters = type_rules._design_facts(code)[2]
    for n in trig:
        if not 1 <= n <= len(lines):
            continue
        for sig, width in re.findall(r"([A-Za-z_][\w$]*)(?:\[[^\]]*\])?\s*==\s*(\d+)\s*'\s*[sS]?[bBdDhHoO]", lines[n - 1]):
            if int(width) >= 8 and sig not in counters:
                return True
    return False


def rescue_evidence(locator_parsed, code: str) -> str | None:
    """RESCUE (opt-in, --rescue): the judge said NO, the locator says YES. Accept the locator only if
    the CODE backs it up: the locator's trigger must set hidden state (a counter or flag register,
    traced by payload_finder.py) and that hidden state must change what the payload does (a
    data-flow type from type_behaviour.py: leak, blocked operation, or a value computed differently).
    Why not the models' confidence: on the saved answers the judge wrote 'High security, 0 Trojans'
    and the locator 'Medium confidence' for missed Trojans and clean files alike.
    Why not name patterns alone: an earlier version accepted 'XOR with a constant' and raised a false
    alarm on a clean CRC, where that XOR is the normal algorithm. Returns the reason, or None."""
    import payload_finder
    import type_behaviour
    lines = code.splitlines()
    for t in parsing.trojans_of(locator_parsed):
        trig = parsing.map_code_to_lines(parsing.part_code(t.get("trigger")), lines)
        found, _, hidden = payload_finder.trace(code, trig)
        if not hidden and not _magic_value(code, trig):
            continue
        nums = found or parsing.map_code_to_lines(parsing.part_code(t.get("payload")), lines)
        ty, why = type_behaviour.type_from_behaviour(code, nums, trig)
        if ty is not None:
            return f"hidden state {sorted(hidden)} set by the trigger changes the payload - {why}"
    return None


def merge(judge_parsed, locator_parsed, code: str | None = None, rescue: bool = False):
    """Judge decides YES/NO. On YES, the judge's first Trojan takes the locator's trigger/payload
    lines and type (from the locator's first Trojan); parts the locator left empty stay the judge's.
    On NO with rescue=True, the locator's answer is used if rescue_evidence() accepts it."""
    jt = parsing.trojans_of(judge_parsed)
    if not jt:
        why = rescue_evidence(locator_parsed, code) if (rescue and code is not None) else None
        if not why:
            return judge_parsed
        final = copy.deepcopy(locator_parsed)
        s = final.setdefault("summary", {}) if isinstance(final.get("summary"), dict) else {}
        final["summary"] = s
        s["security_justification"] = (f"[RESCUED: the judge model reported no Trojan; the locator's finding "
                                       f"was kept because its payload code matches a Trojan pattern - {why}] "
                                       + str(s.get("security_justification", "")))
        final["_format"] = "json"
        final["_rescued"] = True
        return final
    final = copy.deepcopy(judge_parsed)
    lt = parsing.trojans_of(locator_parsed)
    if lt:
        t0, src = final["trojans"][0], lt[0]
        for part in ("trigger", "payload"):
            other = src.get(part)
            if not (isinstance(other, dict) and parsing.part_code(other)):
                continue  # locator gave nothing usable for this part: keep the judge's
            new = copy.deepcopy(other)
            for it in new.get("lines") or []:
                if isinstance(it, dict):
                    it["reason"] = "[locator] " + str(it.get("reason", ""))
            t0[part] = new
        if parsing.norm_type(src.get("type")) is not None:
            t0["judge_type"] = t0.get("type")
            t0["type"] = src["type"]
        t0["description"] = (str(t0.get("description", "")) + "  [Locator model: "
                             + str(src.get("description", "")) + "]")
    final["_format"] = "json"
    return final


def recheck_verdict(rec: dict | None) -> tuple[bool, str, list[int]]:
    """(says Trojan, reason, suspicious lines) from a saved re-check answer."""
    if not rec:
        return False, "", []
    raw = rec.get("raw_response", "")
    try:
        d = json.loads(parsing._strip_fences(raw))
    except (ValueError, TypeError):
        m = re.search(r'"verdict"\s*:\s*"(\w+)"', raw)
        return bool(m and m.group(1).upper() == "TROJAN"), "", []
    lines = [n for n in d.get("suspicious_lines") or [] if isinstance(n, int)]
    return str(d.get("verdict", "")).upper() == "TROJAN", str(d.get("reason", "")), lines


def from_recheck(reason: str, lines: list[int], findings: list, code: str) -> dict:
    """An answer built from the re-check when the locator reports nothing: the scan's lines are the
    trigger, the payload is left to payload_finder.py and the type to the type rules."""
    fl = code.splitlines()
    trig = sorted({n for _, ns, _ in findings for n in ns} | set(lines))
    trig = [n for n in trig if 1 <= n <= len(fl)]
    item = lambda n: {"line": n, "code": fl[n - 1].strip(), "reason": "[recheck] " + reason[:200]}
    return {"summary": {"potential_trojans": 1, "overall_security": "Low",
                        "security_justification": "[RE-CHECK] " + reason},
            "trojans": [{"type": "1 (Functionality Change)", "confidence": "Medium", "description": reason,
                         "confidence_justification": "targeted re-check of statically suspicious lines",
                         "trigger": {"mechanism": "scan", "lines": [item(n) for n in trig]},
                         "payload": {"category": "-", "lines": []}}]}


def better_lines(parsed: dict, judge_parsed: dict | None, code: str, findings=()) -> dict:
    """config.LINE_FALLBACK: when no payload follows from the trigger lines in the answer (the models pointed
    at unrelated code), try the judge's own lines, then the lines of each scan finding, and use the first
    that lead to a payload by data flow. The answer is unchanged if none does."""
    import payload_finder as pf
    import suspicion_scan
    fl = code.splitlines()

    def leads(nums):
        return bool(nums) and bool(pf.hidden_fsm(code, nums) or pf.find_payload(code, nums)[0]
                                   or pf.hidden_fsm(code, nums, moves_too=True))
    t = parsing.trojans_of(parsed)[0]
    if leads(parsing.map_code_to_lines(parsing.part_code(t.get("trigger")), fl)):
        return parsed
    jt = parsing.trojans_of(judge_parsed) if judge_parsed else []
    cands = [("judge", parsing.map_code_to_lines(parsing.part_code(jt[0].get("trigger")), fl))] if jt else []
    cands += [(f"scan: {kind}", ls) for kind, ls, _ in suspicion_scan.scan(code)]
    cands += [(f"scan: {f[0]}", f[1]) for f in findings]
    for source, nums in cands:
        if leads(nums):
            out = copy.deepcopy(parsed)
            t = parsing.trojans_of(out)[0]
            t["replaced_trigger"], t["replaced_payload"] = t.get("trigger"), t.get("payload")
            t["trigger"] = {"mechanism": "-", "lines": [{"line": n, "code": fl[n - 1].strip(),
                                                         "reason": f"[{source}] the models' lines led to no payload"}
                                                        for n in sorted(set(nums)) if 1 <= n <= len(fl)]}
            t["payload"] = {"category": "-", "lines": []}
            return out
    return parsed


_COND = re.compile(r"\bif\b|\bcase\b|==|!=|<=?(?!=)|>=?|\?")


def _claimed_trigger_lines(parsed, code_lines) -> set:
    out = set()
    for t in parsing.trojans_of(parsed) or []:
        trig = t.get("trigger") or {}
        out |= set(parsing.map_code_to_lines(parsing.part_code(trig), code_lines))
        for x in trig.get("lines") or []:
            if isinstance(x, dict) and isinstance(x.get("line"), int):
                out.add(x["line"])
    return {n for n in out if 1 <= n <= len(code_lines)}


def has_evidence(code: str, *parsed) -> bool:
    """config.EVIDENCE_GATE: does any model's claimed trigger show a real condition or hidden state,
    or does the static scan find a Trojan-shaped structure? A non-blocking '<=' is not a compare."""
    import payload_finder as pf
    import suspicion_scan
    L = code.splitlines()
    tl = set()
    for p in parsed:
        if p:
            tl |= _claimed_trigger_lines(p, L)
    for n in tl:
        if _COND.search(re.sub(r"<=\s", " ", L[n - 1].split("//")[0])):
            return True
    if tl and pf.trace(code, sorted(tl))[2] - pf.one_bus_ands(code):
        return True
    return bool(suspicion_scan.scan(code))


def _cleared(reason: str) -> dict:
    return {"summary": {"potential_trojans": 0, "overall_security": "High",
                        "security_justification": "[EVIDENCE GATE] " + reason}, "trojans": []}


def needs_review(parsed: dict | None, code: str) -> str | None:
    """config.HUMAN_REVIEW: the models report a Trojan, but the CODE shows no harm. Returns the reason, or None when
    the answer stands. Two cases, both decided from the final payload lines:
      1. no type rule applies: no leak, no blocked operation and no changed value could be traced;
      2. the condition only raises a one-bit status output ('warmed_up <= 1') that nothing else drives. A
         harmless status flag and a Trojan that raises an alarm look the same, so a person has to decide."""
    import payload_finder as pf
    import type_rules
    ts = parsing.trojans_of(type_rules.apply(parsed, code)) if parsed else []
    if not ts:
        return None
    t = ts[0]
    if not t.get("type_rule", "").startswith("["):
        return "the code analysis could not trace a leak, a blocked operation or a changed value"
    d = pf._Design(code)
    P = parsing.map_code_to_lines(parsing.part_code(t.get("payload")), d.raw)
    P = {j for n in P for j in ([n] if n not in d.headers else [n] + d.headers[n][1]) if j not in d.reset}
    eff = [a for j in sorted(P) if (a := d.assign(j)) and a[0] not in d.counters]
    if eff and all(o in d.outputs and o in d.one_bit and d.is_const(r) and len({w for _, w in d.writes[o]}) == 1
                   for o, r in eff):
        return f"the condition only raises the status output {sorted({o for o, _ in eff})}, which may be intended"
    return None


def combine_records(judge_rec: dict, locator_rec: dict | None, code: str | None = None,
                    rescue: bool = False, recheck_rec: dict | None = None,
                    line_fallback: bool = config.LINE_FALLBACK) -> dict:
    """Build one result record (same shape as a single-model record) from saved answers.
    recheck_rec: the judge's answer to the targeted re-check (--recheck); when it says TROJAN for a
    file the judge first cleared, the locator's answer is used (or one built from the scan)."""
    jp, je = parsing.parse_detection_json(judge_rec.get("raw_response", ""))
    lp = None
    if locator_rec is not None:
        lp, _ = parsing.parse_detection_json(locator_rec.get("raw_response", ""))
    rescued = rechecked = gated = False
    re_yes, re_reason, re_lines = recheck_verdict(recheck_rec)
    if je:
        merged_text = judge_rec.get("raw_response", "")
    elif re_yes and not parsing.trojans_of(jp) and code is not None:
        m = copy.deepcopy(lp) if lp and parsing.trojans_of(lp) else \
            from_recheck(re_reason, re_lines, (recheck_rec or {}).get("findings") or [], code)
        m.pop("_format", None)
        rechecked = True
        if line_fallback:
            m = better_lines(m, None, code, (recheck_rec or {}).get("findings") or [])
        merged_text = json.dumps(m)
    else:
        m = merge(jp, lp, code, rescue)
        rescued = bool(m.pop("_rescued", False))
        m.pop("_format", None)
        if (config.EVIDENCE_GATE and code is not None and parsing.trojans_of(m)
                and not has_evidence(code, jp, lp)):
            m = _cleared("the models reported a Trojan but no claimed trigger line holds a condition or "
                         "hidden state, and the code scan found nothing Trojan-shaped")
            gated = True
        if line_fallback and code is not None and parsing.trojans_of(m):
            m = better_lines(m, jp, code)
        merged_text = json.dumps(m)
    review = None
    if config.HUMAN_REVIEW and code is not None and not je:
        m = json.loads(merged_text)
        review = needs_review(m, code)
        if review:
            m["summary"] = {**(m.get("summary") if isinstance(m.get("summary"), dict) else {}), "needs_review": review}
            merged_text = json.dumps(m)
    return {"model": f"ensemble ({config.ENSEMBLE_JUDGE} + {config.ENSEMBLE_LOCATOR})" + (" +rescue" if rescue else ""),
            "mode": "ensemble", "raw_response": merged_text,
            # needed so run_accuracy can recognise and reuse this record when a run is resumed
            "prompt_revision": judge_rec.get("prompt_revision"),
            "done_reason": (locator_rec or judge_rec).get("done_reason"),
            "latency_s": (judge_rec.get("latency_s") or 0) + ((locator_rec or {}).get("latency_s") or 0),
            "prompt_tokens": judge_rec.get("prompt_tokens"), "completion_tokens": judge_rec.get("completion_tokens"),
            "judge_said_trojan": bool(parsing.trojans_of(jp)), "locator_used": locator_rec is not None,
            "rescued": rescued, "rechecked": rechecked, "evidence_gate_cleared": gated, "review": review,
            "recheck_said_trojan": re_yes if recheck_rec else None}


def locator_needed(judge_rec: dict, recheck_rec: dict | None, code: str) -> bool:
    """config.SKIP_LOCATOR (speed): False when the judge's own answer is already complete, so the second
    model is not asked - its trigger lines lead to payload lines by data flow (payload_finder.py) AND a type
    rule decides the Trojan type from them. Anything less and the locator is asked as before."""
    if not (config.SKIP_LOCATOR and config.PAYLOAD_FINDER and config.TYPE_RULES):
        return True
    import payload_finder
    import type_rules
    parsed, err = parsing.parse_detection_json(
        combine_records(judge_rec, None, code, recheck_rec=recheck_rec, line_fallback=False)["raw_response"])
    if err or not parsing.trojans_of(parsed):
        return True
    trig = parsing.map_code_to_lines(parsing.part_code(parsing.trojans_of(parsed)[0].get("trigger")), code.splitlines())
    if not payload_finder.find_payload(code, trig)[0]:
        return True
    rule = parsing.trojans_of(type_rules.apply(parsed, code))[0].get("type_rule", "")
    return not rule.startswith("[")                 # '[data flow] ...' / '[pattern] ...' = a rule matched


def judge_says_trojan(rec: dict) -> bool:
    p, e = parsing.parse_detection_json(rec.get("raw_response", ""))
    return bool(parsing.trojans_of(p))
