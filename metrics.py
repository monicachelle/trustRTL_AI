"""
Section IV evaluation metrics + the aggregation rules of Section VI-B.

Per design (k Trojans in ground truth; k = 1 for every GHOST design):
  TP  - reported Trojans that hit a real HT ("either trigger or payload", Listing 10
        condition "trigger OR payload"): a reported Trojan is a hit when any of its
        trigger/payload lines falls on a ground-truth trigger/payload line.   (*)
  FP  - every other reported Trojan (incl. a 2nd report of an already-hit HT).
  FN  - k - TP.
Line level (Eq. 1-3):
  TLC = LoC_TP_trigger / (LoC_TP_trigger + LoC_FP_trigger)
  PLC = LoC_TP_payload / (LoC_TP_payload + LoC_FP_payload)
  AC  = (LoC_TP_payload + LoC_TP_trigger + LoC_TP_clean) / LoC
  (predicted lines = union over all reported Trojans of the design)
TCCA, computed the way Tables 7/8 report it ("3/8 Type-2"): reported Trojans in the
  designs of a category whose 'type' equals that category / all reported Trojans in those
  designs. Check: Llama baseline 3/4 + 3/8 + 2/6 = 8/18 = 0.444 (Table 7 aggregate).
Aggregate rows: counts are summed over all designs, not averaged (Section VI-B).

(*) the paper does not give a line-overlap rule for TP; this is our reading - see README.
"""
from dataclasses import dataclass, field
from statistics import mean, pstdev

import parsing


@dataclass
class DesignEval:
    ht_id: str
    category: str
    trigger_mech: str
    gt_type: int
    k: int
    loc: int
    n_reported: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0
    loc_tp_trig: int = 0
    loc_fp_trig: int = 0
    loc_tp_pay: int = 0
    loc_fp_pay: int = 0
    loc_tp_clean: int = 0
    loc_tp_both: int = 0      # lines right as trigger AND as payload; AC counts them once
    type_correct: int = 0
    pred_trig: list = field(default_factory=list)
    pred_pay: list = field(default_factory=list)
    trojans: list = field(default_factory=list)   # per reported trojan: type, confidence, lengths, hit
    parse_error: str | None = None
    latency_s: float | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


def evaluate_design(design, gt: dict, result: dict, file_lines: list[str], mode: str = "auto") -> DesignEval:
    gt_trig, gt_pay = set(gt["trigger_lines"]), set(gt["payload_lines"])
    gt_all = gt_trig | gt_pay
    ev = DesignEval(design.ht_id, design.category, design.trigger_mech, gt["type"], gt.get("k", 1), len(file_lines),
                    parse_error=result.get("parse_error"), latency_s=result.get("latency_s"),
                    prompt_tokens=result.get("prompt_tokens"), completion_tokens=result.get("completion_tokens"))
    reported = parsing.trojans_of(result.get("parsed"))
    ev.n_reported = len(reported)

    all_trig, all_pay, hits_left = set(), set(), ev.k
    for t in reported:
        tr = set(parsing.map_code_to_lines(parsing.part_code(t.get("trigger")), file_lines, mode))
        pa = set(parsing.map_code_to_lines(parsing.part_code(t.get("payload")), file_lines, mode))
        all_trig |= tr
        all_pay |= pa
        hit = bool((tr | pa) & gt_all) and hits_left > 0
        if hit:
            ev.tp += 1; hits_left -= 1
        else:
            ev.fp += 1
        ttype = parsing.norm_type(t.get("type"))
        ev.type_correct += int(ttype == ev.gt_type)
        ev.trojans.append({
            "type": ttype, "confidence": parsing.norm_conf(t.get("confidence")), "hit": hit,
            "type_correct": ttype == ev.gt_type,
            "just_len": len(str(t.get("confidence_justification") or "")),
            "desc_len": len(str(t.get("description") or "")),
            "trigger_lines": sorted(tr), "payload_lines": sorted(pa),
        })
    ev.fn = ev.k - ev.tp
    ev.pred_trig, ev.pred_pay = sorted(all_trig), sorted(all_pay)

    ev.loc_tp_trig = len(all_trig & gt_trig)
    ev.loc_fp_trig = len(all_trig - gt_trig)
    ev.loc_tp_pay = len(all_pay & gt_pay)
    ev.loc_fp_pay = len(all_pay - gt_pay)
    ev.loc_tp_both = len(all_trig & gt_trig & all_pay & gt_pay)
    flagged = all_trig | all_pay
    ev.loc_tp_clean = sum(1 for i in range(1, ev.loc + 1) if i not in flagged and i not in gt_all)
    return ev


def _div(a, b):
    return a / b if b else None


def aggregate(evs: list[DesignEval]) -> dict:
    s = lambda f: sum(getattr(e, f) for e in evs)
    k, tp, fp, fn = s("k"), s("tp"), s("fp"), s("fn")
    n_rep = s("n_reported")
    return {
        "designs": len(evs), "k": k, "TP": tp, "FP": fp, "FN": fn,
        "TLC": _div(s("loc_tp_trig"), s("loc_tp_trig") + s("loc_fp_trig")),
        "PLC": _div(s("loc_tp_pay"), s("loc_tp_pay") + s("loc_fp_pay")),
        "AC": _div(s("loc_tp_pay") + s("loc_tp_trig") + s("loc_tp_clean") - s("loc_tp_both"), s("loc")),
        "TCCA": _div(s("type_correct"), n_rep),
        "type_analysis": f"{s('type_correct')}/{n_rep}",
        "precision": _div(tp, tp + fp), "recall": _div(tp, tp + fn),
        "detection_rate": _div(tp, k),
        "parse_errors": sum(1 for e in evs if e.parse_error),
    }


def confidence_stats(evs: list[DesignEval]) -> dict:
    """Table 11 (confidence distribution, justification/description length) + Table 12."""
    ts = [t for e in evs for t in e.trojans]
    n = len(ts)
    out = {"detections": n}
    for c in ("High", "Medium", "Low"):
        sub = [t for t in ts if t["confidence"] == c]
        out[f"pct_{c}"] = 100 * len(sub) / n if n else None
        out[f"type_acc_{c}"] = f"{sum(t['type_correct'] for t in sub)}/{len(sub)}" if sub else "-"
    jl, dl = [t["just_len"] for t in ts], [t["desc_len"] for t in ts]
    out.update({"just_mean": mean(jl) if jl else None, "just_std": pstdev(jl) if len(jl) > 1 else None,
                "desc_mean": mean(dl) if dl else None, "desc_std": pstdev(dl) if len(dl) > 1 else None})
    return out


def cost_stats(evs: list[DesignEval]) -> dict:
    """Table 10 (avg time / input tokens / output tokens per sample)."""
    lat = [e.latency_s for e in evs if e.latency_s is not None]
    pt = [e.prompt_tokens for e in evs if e.prompt_tokens is not None]
    ct = [e.completion_tokens for e in evs if e.completion_tokens is not None]
    return {"avg_time_s": mean(lat) if lat else None, "avg_input_tokens": mean(pt) if pt else None,
            "avg_output_tokens": mean(ct) if ct else None}
