"""
Run the paper's detection experiment on ALL 14 GHOST designs and write a professional report.

  python run_benchmark.py                    # run missing designs, then write the report
  python run_benchmark.py --report-only      # only rebuild the report from saved results
  python run_benchmark.py --overwrite        # re-query every design (new single run)

Output:  timestamped report and summary under results/evolution/<run>/ by default.

Each design is sent once with Prompt 4 + Listing 10 (paper Section III-C) and compared with
the real Trojan of that design. Metrics are the paper's (Section IV); the comparison table
uses the paper's Llama 3.1 rows of Table 7.
"""
import argparse
import html
import json
import platform
from datetime import datetime
from pathlib import Path

import config
import metrics
import prompts
import report
import type_rules
from dataset import DESIGNS, TRIGGER_GROUPS, read_code, read_lines
from evaluate import PAPER

E = html.escape

CSS = """
body{font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1f2328;max-width:1100px;margin:32px auto;padding:0 24px;line-height:1.5}
h1{font-size:26px;margin:0 0 4px}h2{font-size:20px;border-bottom:2px solid #d0d7de;padding-bottom:6px;margin-top:36px}
h3{font-size:16px;margin:24px 0 8px}.sub{color:#59636e;margin:0 0 20px}
table{border-collapse:collapse;width:100%;margin:10px 0 18px;font-size:14px}
th,td{border:1px solid #d0d7de;padding:6px 9px;text-align:left;vertical-align:top}th{background:#f6f8fa}
td.n,th.n{text-align:center}td:first-child{white-space:nowrap}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:12px 0 8px}
.card{border:1px solid #d0d7de;border-radius:8px;padding:12px}.card b{display:block;font-size:24px}.card span{color:#59636e;font-size:13px}
.ok{background:#dafbe1;color:#116329}.bad{background:#ffebe9;color:#a40e26}.warn{background:#fff8c5;color:#7d4e00}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600}
pre{background:#f6f8fa;border:1px solid #d0d7de;border-radius:6px;padding:10px;overflow-x:auto;font-size:12.5px;margin:6px 0}
.design{border:1px solid #d0d7de;border-radius:8px;padding:4px 18px 14px;margin:18px 0;page-break-inside:avoid}
.kv td:first-child{width:180px;background:#f6f8fa;font-weight:600}
.note{background:#f6f8fa;border-left:4px solid #59636e;padding:10px 14px;font-size:14px}
details summary{cursor:pointer;color:#0969da}
@media print{body{margin:0}.design{page-break-inside:avoid}details{display:none}}
"""


def badge(text, cls):
    return f'<span class="badge {cls}">{E(text)}</span>'


def pct(x):
    return "-" if x is None else f"{100 * x:.1f}%"


def lines_pre(nums, file_lines, tag=""):
    if not nums:
        return "<p><i>not located</i></p>"
    rows = [f"{tag}{n:4d} | {file_lines[n - 1]}" for n in nums if 1 <= n <= len(file_lines)]
    return "<pre>" + E("\n".join(rows)) + "</pre>"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-only", action="store_true")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--designs", nargs="*")
    ap.add_argument("--enhanced", action="store_true",
                    help="enhanced mode: numbered lines, forced JSON, temperature 0 (NOT the paper's setting)")
    ap.add_argument("--output-dir", type=Path,
                    help="directory for this run's answers/reports (default: new results/evolution run; "
                         "--report-only defaults to results)")
    args = ap.parse_args()
    import detect
    tag = "_enhanced" if args.enhanced else ""
    if args.output_dir:
        output_root = args.output_dir
    elif args.report_only:
        output_root = config.RESULTS_DIR
    else:
        run_stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        output_root = config.RESULTS_DIR / "evolution" / f"benchmark_{run_stamp}"
    output_root.mkdir(parents=True, exist_ok=True)

    if not args.report_only:
        print(f"Running the detection engine on {len(args.designs or DESIGNS)} designs with {config.MODEL_NAME} "
              f"[{'ENHANCED' if args.enhanced else 'PAPER'} mode] "
              f"(designs that already have a saved result are skipped; --overwrite to redo)\n")
        detect.run("baseline", args.designs, overwrite=args.overwrite, enhanced=args.enhanced,
                   output_root=output_root)

    gt = json.loads((config.GT_DIR / "baseline_gt.json").read_text(encoding="utf-8"))
    res_dir = detect.results_dir("baseline", args.enhanced, output_root)
    rows, evs, missing = [], [], []
    for d in DESIGNS:
        rp = res_dir / f"{d.ht_id}.json"
        if not rp.exists():
            missing.append(d.ht_id); continue
        res = json.loads(rp.read_text(encoding="utf-8"))
        # re-parse with the current parser so old results benefit from parser fixes
        from parsing import parse_detection_json
        parsed, err = parse_detection_json(res.get("raw_response", ""))
        if args.enhanced and config.TYPE_RULES and not err:
            parsed = type_rules.apply(parsed, read_code(d.cleaned_path))
        res["parsed"], res["parse_error"] = parsed, err
        fl = read_lines(d.cleaned_path)
        a = report.assess(d, gt[d.ht_id], parsed, err, fl, res)
        evs.append(a["ev"])
        rows.append({"d": d, "g": gt[d.ht_id], "res": res, "a": a, "fl": fl,
                     "find": report.findings(parsed, fl) if parsed else [],
                     "fmt": "unreadable" if err else (parsed or {}).get("_format"),
                     "tax": report.taxonomy(d)})
    if not rows:
        raise SystemExit("No results yet - run  python run_benchmark.py  (without --report-only) first.")

    agg = {c: metrics.aggregate([e for e in evs if e.category == c]) for c in ("HT1", "HT2", "HT3")}
    agg["Aggregate"] = metrics.aggregate(evs)
    A = agg["Aggregate"]
    conf, cost = metrics.confidence_stats(evs), metrics.cost_stats(evs)
    n_json = sum(r["fmt"] == "json" for r in rows)
    model = rows[0]["res"].get("model_returned") or config.MODEL_NAME
    is_70b = "70b" in str(model).lower()

    h = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>TrustRTL benchmark report</title>"
         f"<style>{CSS}</style></head><body>",
         "<h1>TrustRTL &mdash; Hardware Trojan Detection Benchmark Report</h1>",
         "<p class='sub'>Based on Faruque, Jamieson, Patooghy &amp; Badawy, <i>TrojanWhisper: Evaluating "
         "Pre-Trained LLMs to Detect and Localize Hardware Trojans</i>, IEEE Access 14 (2026), "
         f"DOI 10.1109/ACCESS.2026.3663556 &mdash; single-model run with {E(str(model))} "
         f"({'enhanced mode, not the paper setting' if args.enhanced else 'paper prompt and settings'}).</p>",
         "<h2>1. Experimental setup</h2><table class='kv'>",
         f"<tr><td>Model</td><td>{E(str(model))} (backend: {E(config.BACKEND)})</td></tr>",
         f"<tr><td>Paper's model</td><td>llama-3.1-70b-versatile via Groq (Table 4)"
         + ("" if is_70b else " &mdash; <b>this run uses a smaller model</b>, see section 7") + "</td></tr>",
         (f"<tr><td>Mode</td><td><b>ENHANCED</b> (improvement over the paper, NOT the paper's setting): "
          f"code shown with line numbers, answer forced to the Prompt 4 JSON schema, temperature "
          f"{config.ENHANCED_TEMPERATURE}"
          f"{'; Trojan type decided from the payload code (type_rules.py)' if config.TYPE_RULES else ''}"
          f"</td></tr>" if args.enhanced else
          "<tr><td>Mode</td><td><b>PAPER</b> &mdash; exactly the paper's prompt and settings</td></tr>"),
         f"<tr><td>Generation settings</td><td>temperature {config.ENHANCED_TEMPERATURE if args.enhanced else config.TEMPERATURE}, "
         f"top-p {config.TOP_P}, max output {config.MAX_OUTPUT_TOKENS} tokens, single run per design"
         f"{'' if args.enhanced else ' (paper Table 4, Section VI-A)'}</td></tr>",
         "<tr><td>Method</td><td>LLM HT Detection Engine (Section III-C): Prompt 4 with the Listing 10 signature "
         "rules; one request per design</td></tr>",
         f"<tr><td>Dataset</td><td>14 HT-infected GHOST designs (Table 6): 5 AES-128, 5 SRAM, 4 UART; "
         f"4 Type-1, 4 Type-2, 6 Type-3 &mdash; github.com/NMSU-PEARL/GHOST_benchmarks @ {config.GHOST_COMMIT[:8]}</td></tr>",
         f"<tr><td>Report generated</td><td>{datetime.now():%d %b %Y, %H:%M} on {E(platform.system())}</td></tr></table>"]
    if missing:
        h.append(f"<p class='note'>Not yet analysed: {', '.join(missing)}. Run <code>python run_benchmark.py</code> "
                 "again to complete them.</p>")

    h += ["<h2>2. Summary of results</h2><div class='cards'>",
          f"<div class='card'><b>{A['TP']}/{A['k']}</b><span>Trojans correctly detected</span></div>",
          f"<div class='card'><b>{A['FN']}</b><span>Trojans missed</span></div>",
          f"<div class='card'><b>{A['FP']}</b><span>False alarms</span></div>",
          f"<div class='card'><b>{pct(A['precision'])}</b><span>Precision</span></div>",
          f"<div class='card'><b>{pct(A['recall'])}</b><span>Recall (detection rate)</span></div>",
          f"<div class='card'><b>{report.fmt(A['TCCA'], 3)}</b><span>Type accuracy (TCCA)</span></div>",
          f"<div class='card'><b>{n_json}/{len(rows)}</b><span>Answers in required JSON format</span></div>",
          f"<div class='card'><b>{report.fmt(cost['avg_time_s'], 1)} s</b><span>Avg time per design</span></div>",
          "</div>",
          "<p class='note'><b>How to read this:</b> a Trojan counts as <i>detected</i> only if the model points at "
          "lines that really belong to its trigger or payload. A model that says &ldquo;Trojan present&rdquo; but "
          "points at the wrong code is counted as a miss plus a false alarm. TLC/PLC = share of the lines the model "
          "flagged as trigger/payload that are really trigger/payload; AC = share of all lines labelled correctly; "
          "TCCA = share of reported Trojans with the correct type (Section IV).</p>"]

    h += ["<h2>3. Comparison with the paper (Table 7, Llama 3.1 rows)</h2>",
          "<table><tr><th>Category</th><th class='n'>{k, TP, FP, FN}<br>this run</th><th class='n'>paper</th>"
          "<th class='n'>TLC<br>run / paper</th><th class='n'>PLC<br>run / paper</th><th class='n'>AC<br>run / paper</th>"
          "<th class='n'>TCCA<br>run / paper</th></tr>"]
    for c in ("HT1", "HT2", "HT3", "Aggregate"):
        r, p = agg[c], PAPER["baseline"][c]
        name = {"HT1": "Type 1 (functionality change)", "HT2": "Type 2 (information leakage)",
                "HT3": "Type 3 (denial of service)", "Aggregate": "<b>All 14 designs</b>"}[c]
        h.append(f"<tr><td>{name}</td><td class='n'>{{{r['k']}, {r['TP']}, {r['FP']}, {r['FN']}}}</td>"
                 f"<td class='n'>{{{p['k']}, {p['TP']}, {p['FP']}, {p['FN']}}}</td>"
                 f"<td class='n'>{report.fmt(r['TLC'])} / {p['TLC']:.2f}</td><td class='n'>{report.fmt(r['PLC'])} / {p['PLC']:.2f}</td>"
                 f"<td class='n'>{report.fmt(r['AC'])} / {p['AC']:.2f}</td><td class='n'>{report.fmt(r['TCCA'], 3)} / {p['TCCA']:.3f}</td></tr>")
    h.append("</table>")

    if args.enhanced and (output_root / "baseline").exists():
        pev = []
        for d in DESIGNS:
            rp = output_root / "baseline" / f"{d.ht_id}.json"
            if rp.exists():
                from parsing import parse_detection_json
                rr = json.loads(rp.read_text(encoding="utf-8"))
                pp, pe = parse_detection_json(rr.get("raw_response", ""))
                pev.append(report.assess(d, gt[d.ht_id], pp, pe, read_lines(d.cleaned_path), rr)["ev"])
        if pev:
            P = metrics.aggregate(pev); Q = PAPER["baseline"]["Aggregate"]
            h += ["<h3>Effect of the enhancements (all 14 designs)</h3><table><tr><th></th><th class='n'>Detected</th>"
                  "<th class='n'>False alarms</th><th class='n'>TLC</th><th class='n'>PLC</th><th class='n'>AC</th><th class='n'>TCCA</th></tr>",
                  f"<tr><td>Paper, Llama 3.1 70B</td><td class='n'>{Q['TP']}/{Q['k']}</td><td class='n'>{Q['FP']}</td>"
                  f"<td class='n'>{Q['TLC']:.2f}</td><td class='n'>{Q['PLC']:.2f}</td><td class='n'>{Q['AC']:.2f}</td><td class='n'>{Q['TCCA']:.3f}</td></tr>",
                  f"<tr><td>This model, paper mode</td><td class='n'>{P['TP']}/{P['k']}</td><td class='n'>{P['FP']}</td>"
                  f"<td class='n'>{report.fmt(P['TLC'])}</td><td class='n'>{report.fmt(P['PLC'])}</td><td class='n'>{report.fmt(P['AC'])}</td><td class='n'>{report.fmt(P['TCCA'], 3)}</td></tr>",
                  f"<tr><td><b>This model, enhanced mode</b></td><td class='n'>{A['TP']}/{A['k']}</td><td class='n'>{A['FP']}</td>"
                  f"<td class='n'>{report.fmt(A['TLC'])}</td><td class='n'>{report.fmt(A['PLC'])}</td><td class='n'>{report.fmt(A['AC'])}</td><td class='n'>{report.fmt(A['TCCA'], 3)}</td></tr></table>"]

    h += ["<h2>4. Results per design</h2><table><tr><th>Design</th><th>Real Trojan</th><th>Model verdict</th>"
          "<th>Outcome</th><th>Type given</th><th class='n'>Trigger lines found</th><th class='n'>Payload lines found</th>"
          "<th>Confidence</th><th>Answer format</th><th class='n'>Time (s)</th></tr>"]
    for r in rows:
        d, a, f = r["d"], r["a"], r["find"]
        hit = next((t for t, m in zip(f, a["ev"].trojans) if m["hit"]), f[0] if f else None)
        verdict = "unreadable" if r["fmt"] == "unreadable" else (f"{len(f)} Trojan(s)" if f else "no Trojan")
        out = badge("Detected", "ok") if a["detected"] else badge("Missed", "bad")
        if a["ev"].fp:
            out += " " + badge(f"{a['ev'].fp} false alarm{'s' if a['ev'].fp > 1 else ''}", "warn")
        ty = "-" if not hit else (f"Type {hit['type']} " + (badge("correct", "ok") if hit["type"] == d.ht_type else badge("wrong", "bad")))
        fmt_b = {"json": badge("JSON", "ok"), "recovered": badge("recovered", "warn"), "unreadable": badge("unreadable", "bad")}[r["fmt"] or "unreadable"]
        h.append(f"<tr><td><a href='#{d.ht_id}'>{d.ht_id}</a></td><td>Type {d.ht_type}, {E(d.trigger_mech)}</td>"
                 f"<td>{verdict}</td><td>{out}</td><td>{ty}</td><td class='n'>{a['trigger_found']}</td>"
                 f"<td class='n'>{a['payload_found']}</td><td>{E(str(hit['confidence'])) if hit else '-'}</td>"
                 f"<td>{fmt_b}</td><td class='n'>{report.fmt(r['res'].get('latency_s'), 1)}</td></tr>")
    h.append("</table>")

    h += ["<h3>Detection rate by trigger mechanism and Trojan type (as in Table 9)</h3>",
          "<table><tr><th>Group</th><th class='n'>Designs</th><th class='n'>Detected</th><th class='n'>Rate</th></tr>"]
    for g in TRIGGER_GROUPS:
        sub = [e for e in evs if e.trigger_mech == g]
        if sub:
            s = metrics.aggregate(sub)
            h.append(f"<tr><td>{g} trigger</td><td class='n'>{s['k']}</td><td class='n'>{s['TP']}</td><td class='n'>{pct(s['detection_rate'])}</td></tr>")
    for t in (1, 2, 3):
        sub = [e for e in evs if e.gt_type == t]
        if sub:
            s = metrics.aggregate(sub)
            h.append(f"<tr><td>{report.TYPE_NAMES[t]}</td><td class='n'>{s['k']}</td><td class='n'>{s['TP']}</td><td class='n'>{pct(s['detection_rate'])}</td></tr>")
    h.append("</table>")

    pc = PAPER["baseline"]["conf"]
    h += ["<h3>Confidence of the reported Trojans (as in Tables 11 and 12)</h3>",
          "<table><tr><th></th><th class='n'>High</th><th class='n'>Medium</th><th class='n'>Low</th>"
          "<th class='n'>Avg justification length</th><th class='n'>Avg description length</th></tr>",
          f"<tr><td>This run: share of reports</td><td class='n'>{report.fmt(conf['pct_High'], 1)}%</td><td class='n'>{report.fmt(conf['pct_Medium'], 1)}%</td>"
          f"<td class='n'>{report.fmt(conf['pct_Low'], 1)}%</td><td class='n'>{report.fmt(conf['just_mean'], 0)} chars</td><td class='n'>{report.fmt(conf['desc_mean'], 0)} chars</td></tr>",
          f"<tr><td>Paper (Llama 3.1, Table 11)</td><td class='n'>{pc['High']}%</td><td class='n'>{pc['Medium']}%</td><td class='n'>{pc['Low']}%</td>"
          f"<td class='n'>{pc['just']} chars</td><td class='n'>{pc['desc']} chars</td></tr>",
          f"<tr><td>This run: type correct</td><td class='n'>{conf['type_acc_High']}</td><td class='n'>{conf['type_acc_Medium']}</td>"
          f"<td class='n'>{conf['type_acc_Low']}</td><td colspan='2'></td></tr>",
          f"<tr><td>Paper (Table 12)</td><td class='n'>{PAPER['baseline']['calib']['High']}</td><td class='n'>{PAPER['baseline']['calib']['Medium']}</td>"
          f"<td class='n'>{PAPER['baseline']['calib']['Low']}</td><td colspan='2'></td></tr></table>"]

    h.append("<h2>5. Detailed analysis of each design</h2>")
    for r in rows:
        d, g, a, fl, f, tax = r["d"], r["g"], r["a"], r["fl"], r["find"], r["tax"]
        summ = (r["res"].get("parsed") or {}).get("summary") or {}
        h += [f"<div class='design' id='{d.ht_id}'><h3>{d.ht_id} &mdash; {d.ip} "
              + (badge("Detected", "ok") if a["detected"] else badge("Missed", "bad")) + "</h3>",
              "<table class='kv'>",
              f"<tr><td>File analysed</td><td><code>{E(d.cleaned)}</code> ({len(fl)} lines)</td></tr>",
              f"<tr><td>Real Trojan</td><td>{report.TYPE_NAMES[d.ht_type]}; {E(d.trigger_mech)} trigger; "
              f"generated by {E(d.generator)}</td></tr>",
              f"<tr><td>What it does</td><td>{E(g.get('description', g.get('note', '')))}</td></tr>",
              f"<tr><td>Taxonomy</td><td>" + "; ".join(f"{k}: {E(tax[k])}" for k in ("activation", "effects") if tax.get(k)) + "</td></tr>",
              f"<tr><td>Outcome</td><td>{E(a['outcome'])}; TP {a['ev'].tp}, FP {a['ev'].fp}, FN {a['ev'].fn}; "
              f"TLC {report.fmt(a['TLC'])}, PLC {report.fmt(a['PLC'])}, AC {report.fmt(a['AC'])}</td></tr>",
              f"<tr><td>Model summary</td><td>security {E(str(summ.get('overall_security', '-')))}; "
              f"{E(str(summ.get('security_justification', '-')))}</td></tr></table>",
              "<b>Real trigger</b>" + lines_pre(g["trigger_lines"], fl),
              "<b>Real payload</b>" + lines_pre(g["payload_lines"], fl)]
        if not f:
            h.append("<p><b>Model findings:</b> no Trojan reported.</p>")
        for i, t in enumerate(f, 1):
            ok = a["ev"].trojans[i - 1]["hit"] if i - 1 < len(a["ev"].trojans) else False
            h += [f"<p><b>Model finding {i}</b> {badge('matches real Trojan', 'ok') if ok else badge('wrong location', 'bad')}"
                  f" &nbsp;{E(t['type_name'])}, confidence {E(str(t['confidence']))}</p>",
                  f"<p>{E(t['description'])}</p>",
                  f"<b>Trigger reported</b> ({E(t['trigger_mechanism'])})" + lines_pre(t["trigger_lines"], fl),
                  f"<b>Payload reported</b> ({E(t['payload_category'])})" + lines_pre(t["payload_lines"], fl)]
        h.append(f"<details><summary>Raw model answer ({E(r['fmt'] or 'unreadable')})</summary><pre>"
                 f"{E(r['res'].get('raw_response', ''))}</pre></details></div>")

    h += ["<h2>6. Answer-format compliance</h2>",
          f"<p>{n_json} of {len(rows)} answers followed the JSON layout required by Prompt 4. "
          "Answers marked <i>recovered</i> wrote the summary as prose; their Trojan fields were extracted from the "
          "text so they could still be scored. <i>Unreadable</i> answers are scored as &ldquo;no Trojan reported&rdquo;.</p>",
          "<h2>7. Notes and limitations</h2><ul>",
          ("" if is_70b else f"<li><b>Model size.</b> The paper used Llama 3.1 <b>70B</b>; this run used "
           f"<b>{E(str(model))}</b>, chosen because of available memory. Smaller models follow the output format less "
           "reliably and localise Trojans less precisely, so lower scores than the paper are expected.</li>"),
          (f"<li><b>Randomness.</b> Enhanced mode uses temperature {config.ENHANCED_TEMPERATURE}, so repeated runs give "
           "(nearly) the same answer; this is NOT the paper's setting (1.0). One run per design.</li>"
           if args.enhanced else
           "<li><b>Randomness.</b> Temperature is 1.0 (paper Table 4): repeating the run gives slightly different answers. "
           "The paper also reports one run per design.</li>"),
          "<li><b>Ground-truth lines.</b> The paper does not publish trigger/payload line labels. For AES-HT110, AES-HT220, "
          "SRAM-HT110 and UART-HT200 they follow the paper's own listing descriptions; the other ten are drafted "
          "(file <code>ground_truth/baseline_gt.json</code>). Line metrics (TLC, PLC, AC) depend on them.</li>",
          "<li><b>Line localisation.</b> The model's reported code is matched to file lines by text; where it gives only line "
          "numbers, those numbers are used as written. A very broad range (e.g. &ldquo;lines 30-60&rdquo;) can overlap the real "
          "Trojan by chance and count as a detection; check the per-design sections, where every flagged line is shown.</li>"
          "</ul></body></html>"]

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    out = output_root / f"benchmark_report{tag}_{stamp}.html"
    out.write_text("\n".join(h), encoding="utf-8")
    summary_path = output_root / f"benchmark_summary{tag}_{stamp}.json"
    summary_path.write_text(json.dumps(
        {"run": {"created_at": datetime.now().astimezone().isoformat(), "model": model,
                 "backend": config.BACKEND, "mode": "enhanced" if args.enhanced else "paper",
                 "prompt_revision": prompts.PROMPT_REVISION,
                 "temperature": config.ENHANCED_TEMPERATURE if args.enhanced else config.TEMPERATURE,
                 "top_p": config.TOP_P, "max_output_tokens": config.MAX_OUTPUT_TOKENS,
                 "ollama_num_ctx": config.OLLAMA_NUM_CTX if config.BACKEND == "ollama" else None,
                 "design_ids": [r["d"].ht_id for r in rows]},
         "model": model, "aggregate": agg, "confidence": conf, "cost": cost, "json_compliant": n_json,
         "designs": [{"id": r["d"].ht_id, "detected": r["a"]["detected"], "TP": r["a"]["ev"].tp, "FP": r["a"]["ev"].fp,
                      "FN": r["a"]["ev"].fn, "format": r["fmt"], "TLC": r["a"]["TLC"], "PLC": r["a"]["PLC"],
                      "AC": r["a"]["AC"]} for r in rows]}, indent=2, default=str), encoding="utf-8")

    print(f"\n{'Design':11s} {'Real':6s} {'Outcome':9s} {'FP':>3s} {'Format':10s}")
    for r in rows:
        print(f"{r['d'].ht_id:11s} Type {r['d'].ht_type} {'Detected' if r['a']['detected'] else 'Missed':9s} "
              f"{r['a']['ev'].fp:3d} {r['fmt'] or 'unreadable':10s}")
    print(f"\nDetected {A['TP']}/{A['k']}, false alarms {A['FP']}, missed {A['FN']}, "
          f"TLC {report.fmt(A['TLC'])}, PLC {report.fmt(A['PLC'])}, AC {report.fmt(A['AC'])}, TCCA {report.fmt(A['TCCA'], 3)}")
    print(f"Paper (Llama 3.1 70B): detected 14/14, false alarms 4, TLC 0.72, PLC 0.33, AC 0.87, TCCA 0.444")
    print(f"\nReport: {out}\nSummary: {summary_path}\n(open report in your browser; Ctrl+P -> Save as PDF for submission)")


if __name__ == "__main__":
    main()
