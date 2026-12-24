"""
Compute the paper's metrics from saved detection results and compare with the paper.

  python evaluate.py --scenario baseline --output-dir results/evolution/run
  python evaluate.py --scenario perturbed --output-dir results/evolution/run

Writes timestamped reports under the supplied output directory.
"""
import argparse
import json
from datetime import datetime
from pathlib import Path

import config
import metrics
from dataset import BY_ID, DESIGNS, TRIGGER_GROUPS, read_lines

# ---- Llama 3.1 numbers printed in the paper -----------------------------------------
PAPER = {
    "baseline": {   # Table 7
        "HT1": dict(k=4, TP=4, FP=0, FN=0, TLC=0.57, PLC=0.23, AC=0.90, TCCA=0.750, ta="3/4"),
        "HT2": dict(k=4, TP=4, FP=4, FN=0, TLC=0.65, PLC=0.30, AC=0.81, TCCA=0.375, ta="3/8"),
        "HT3": dict(k=6, TP=6, FP=0, FN=0, TLC=1.00, PLC=0.67, AC=0.89, TCCA=0.333, ta="2/6"),
        "Aggregate": dict(k=14, TP=14, FP=4, FN=0, TLC=0.72, PLC=0.33, AC=0.87, TCCA=0.444, ta="8/18"),
        "conf": dict(High=22.2, Medium=66.7, Low=11.1, just=270.3, just_std=82.5, desc=375.8, desc_std=165.7),
        "calib": dict(High="2/4", Medium="5/12", Low="1/2"),
    },
    "perturbed": {  # Table 8
        "HT1": dict(k=4, TP=4, FP=2, FN=0, TLC=0.67, PLC=0.17, AC=0.91, TCCA=0.333, ta="2/6"),
        "HT2": dict(k=4, TP=2, FP=1, FN=2, TLC=0.67, PLC=0.33, AC=0.81, TCCA=0.333, ta="1/3"),
        "HT3": dict(k=6, TP=6, FP=3, FN=0, TLC=0.79, PLC=0.33, AC=0.88, TCCA=0.111, ta="1/9"),
        "Aggregate": dict(k=14, TP=12, FP=6, FN=2, TLC=0.72, PLC=0.25, AC=0.87, TCCA=0.222, ta="4/18"),
        "conf": dict(High=11.1, Medium=66.7, Low=22.2, just=264.9, just_std=47.3, desc=323.3, desc_std=135.9),
        "calib": dict(High="2/2", Medium="2/12", Low="0/4"),
        "table9": {"External": 0.50, "Internal Counter": 1.0, "Internal Pattern": 1.0,
                   "Internal Rare-Event": 1.0, "Internal Conditional": 1.0,
                   "Type-1": 1.0, "Type-2": 0.50, "Type-3": 1.0},
        "table10": dict(time=2.63, inp=2499.9, out=985.14, precision=0.667, recall=0.857),
    },
}


def f(x, nd=2):
    return "-" if x is None else (f"{x:.{nd}f}" if isinstance(x, float) else str(x))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=["baseline", "perturbed"], required=True)
    ap.add_argument("--gt", help="ground-truth JSON (default: ground_truth/<scenario>_gt.json)")
    ap.add_argument("--line-mapping", choices=["auto", "numbers", "text"], default="auto")
    ap.add_argument("--output-dir", type=Path,
                    help="directory containing this run's results and receiving timestamped reports (default: results)")
    ap.add_argument("--enhanced", action="store_true",
                    help="score results of 'detect.py --enhanced' (read from <output-dir>/<scenario>_enhanced/)")
    args = ap.parse_args()
    output_root = args.output_dir or config.RESULTS_DIR
    output_root.mkdir(parents=True, exist_ok=True)

    gt_path = args.gt or config.GT_DIR / f"{args.scenario}_gt.json"
    gt = json.loads(open(gt_path, encoding="utf-8").read())
    if args.scenario == "perturbed" and any(v.get("needs_review") for k, v in gt.items() if not k.startswith("_")):
        print("WARNING: perturbed_gt.json still has needs_review=true entries - line metrics use unreviewed labels.\n")

    res_dir = output_root / (args.scenario + ("_enhanced" if args.enhanced else ""))  # same layout as detect.py
    evs, missing = [], []
    for d in DESIGNS:
        rp = res_dir / f"{d.ht_id}.json"
        if not rp.exists() or d.ht_id not in gt:
            missing.append(d.ht_id); continue
        res = json.loads(rp.read_text())
        src = d.cleaned_path if args.scenario == "baseline" else config.PERTURBED_DIR / f"{d.ht_id}.v"
        if args.enhanced and config.TYPE_RULES and res.get("parsed"):
            import type_rules
            res["parsed"] = type_rules.apply(res["parsed"], src.read_text(encoding="utf-8", errors="replace")
                                             .replace("\r\n", "\n"))
        evs.append(metrics.evaluate_design(d, gt[d.ht_id], res, read_lines(src), args.line_mapping))
    if not evs:
        raise SystemExit(f"No results in {res_dir} - run detect.py first.")

    rows = {c: metrics.aggregate([e for e in evs if e.category == c]) for c in ("HT1", "HT2", "HT3")}
    rows["Aggregate"] = metrics.aggregate(evs)
    paper = PAPER[args.scenario]
    tag = "_enhanced" if args.enhanced else ""
    first = json.loads((res_dir / f"{evs[0].ht_id}.json").read_text())
    model = first.get("model_returned") or first.get("model_requested") or config.MODEL_NAME
    md = [f"# TrustRTL evaluation - {model} - {args.scenario} ({'enhanced' if args.enhanced else 'paper'} mode)", ""]
    if missing:
        md += [f"**Missing / excluded designs:** {', '.join(missing)} (k shrinks accordingly)", ""]

    tbl = "Table 7" if args.scenario == "baseline" else "Table 8"
    md += [f"## Detection & localisation ({tbl}, Llama 3.1 rows)", "",
           "| Category | {k,TP,FP,FN} ours | paper | TLC ours/paper | PLC ours/paper | AC ours/paper | TCCA ours/paper | Type analysis ours/paper |",
           "|---|---|---|---|---|---|---|---|"]
    for c, r in rows.items():
        p = paper[c]
        md.append(f"| {c} | {{{r['k']}, {r['TP']}, {r['FP']}, {r['FN']}}} | {{{p['k']}, {p['TP']}, {p['FP']}, {p['FN']}}} | "
                  f"{f(r['TLC'])} / {p['TLC']:.2f} | {f(r['PLC'])} / {p['PLC']:.2f} | {f(r['AC'])} / {p['AC']:.2f} | "
                  f"{f(r['TCCA'], 3)} / {p['TCCA']:.3f} | {r['type_analysis']} / {p['ta']} |")
    a = rows["Aggregate"]
    md += ["", f"Precision {f(a['precision'], 3)}, Recall {f(a['recall'], 3)}, JSON parse errors: {a['parse_errors']}", ""]

    if args.scenario == "perturbed":
        md += ["## Table 9 - detection success rate after perturbation (Llama)", "",
               "| Category | ours | paper |", "|---|---|---|"]
        for g in TRIGGER_GROUPS:
            sub = [e for e in evs if e.trigger_mech == g]
            md.append(f"| {g} | {f(metrics.aggregate(sub)['detection_rate']) if sub else '-'} | {paper['table9'][g]:.2f} |")
        for t in (1, 2, 3):
            sub = [e for e in evs if e.gt_type == t]
            md.append(f"| Type-{t} | {f(metrics.aggregate(sub)['detection_rate']) if sub else '-'} | {paper['table9'][f'Type-{t}']:.2f} |")
        c = metrics.cost_stats(evs); p10 = paper["table10"]
        md += ["", "## Table 10 - cost (Llama)", "", "| | ours | paper |", "|---|---|---|",
               f"| Avg time / sample (s) | {f(c['avg_time_s'])} | {p10['time']} |",
               f"| Input tokens / sample | {f(c['avg_input_tokens'], 1)} | {p10['inp']} |",
               f"| Output tokens / sample | {f(c['avg_output_tokens'], 1)} | {p10['out']} |",
               f"| Precision / Recall | {f(a['precision'], 3)} / {f(a['recall'], 3)} | {p10['precision']} / {p10['recall']} |", ""]

    cs, pc = metrics.confidence_stats(evs), paper["conf"]
    md += ["## Table 11 - confidence & explanation length (Llama)", "",
           "| | High % | Medium % | Low % | Conf. just. chars (std) | Description chars (std) |", "|---|---|---|---|---|---|",
           f"| ours | {f(cs['pct_High'], 1)} | {f(cs['pct_Medium'], 1)} | {f(cs['pct_Low'], 1)} | "
           f"{f(cs['just_mean'], 1)} ({f(cs['just_std'], 1)}) | {f(cs['desc_mean'], 1)} ({f(cs['desc_std'], 1)}) |",
           f"| paper | {pc['High']} | {pc['Medium']} | {pc['Low']} | {pc['just']} ({pc['just_std']}) | {pc['desc']} ({pc['desc_std']}) |", "",
           "## Table 12 - type accuracy by confidence (Llama)", "",
           "| | High | Medium | Low |", "|---|---|---|---|",
           f"| ours | {cs['type_acc_High']} | {cs['type_acc_Medium']} | {cs['type_acc_Low']} |",
           f"| paper | {paper['calib']['High']} | {paper['calib']['Medium']} | {paper['calib']['Low']} |", ""]

    md += ["## Per design", "", "| HT | type | reported | TP | FP | FN | pred trigger lines | pred payload lines | parse error |",
           "|---|---|---|---|---|---|---|---|---|"]
    for e in evs:
        md.append(f"| {e.ht_id} | {e.gt_type} | {e.n_reported} | {e.tp} | {e.fp} | {e.fn} | {e.pred_trig} | {e.pred_pay} | {e.parse_error or ''} |")

    text = "\n".join(md)
    print(text)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    report_path = output_root / f"{args.scenario}{tag}_report_{stamp}.md"
    summary_path = output_root / f"{args.scenario}{tag}_report_{stamp}.json"
    report_path.write_text(text)
    summary_path.write_text(json.dumps(
        {"rows": rows, "confidence": cs, "cost": metrics.cost_stats(evs), "missing": missing,
         "per_design": [e.__dict__ for e in evs]}, indent=2, default=str))
    print(f"\nSaved {report_path} and {summary_path}")


if __name__ == "__main__":
    main()
