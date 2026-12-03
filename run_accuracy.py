"""
ACCURACY TEST - "does it give the correct answer, and up to what code size?"

  python run_accuracy.py                 # analyse every file with a known answer (enhanced mode)
  python run_accuracy.py --report-only   # rebuild the report from saved answers
  python run_accuracy.py --only ex1_clean_alu.v SRAM-clean    # just some files
  python run_accuracy.py --model qwen2.5-coder:7b              # test another Ollama model
  (each model's answers are kept in results/accuracy/<model>/ ; the report compares all tested models)

Test set (suite.py): 14 Trojan-infected GHOST designs of the paper, 5 Trojan-free GHOST originals,
and the project's own examples (clean and infected) - 26 files, 12 to 187 lines.

A file counts as CORRECT when
  * it contains a Trojan and the model points at the real Trojan's lines, or
  * it is clean and the model reports NO Trojan.
The report gives the accuracy per code-size band, so you can state honestly:
  "up to N lines this model answers X% of files correctly".

Output: results/accuracy_report_<model>.html and results/accuracy_summary_<model>.json
"""
import argparse
import html
import json
import time
from datetime import datetime

import config
import parsing
import prompts
import report
import suite
from dataset import read_code

BANDS = [(1, 50), (51, 100), (101, 200), (201, 10**6)]
ACC_DIR = config.RESULTS_DIR / "accuracy"
OUT = ACC_DIR  # set per model in main()
E = html.escape


def slug(model: str) -> str:
    return model.replace(":", "_").replace("/", "_").replace(" ", "_").replace("(", "").replace(")", "")


def band_of(n):
    return next(f"{a}-{b}" if b < 10**6 else f"over {a - 1}" for a, b in BANDS if a <= n <= b)


def run_one(client, it, model=None, out_dir=None):
    out_dir = out_dir or OUT
    if model:
        client.model = model
    code = read_code(it.path)
    prompt = prompts.build_prompt4(code, numbered=True)
    t0 = time.perf_counter()
    r = client.chat(prompt, temperature=config.ENHANCED_TEMPERATURE, schema=prompts.PROMPT4_SCHEMA)
    rec = {"id": it.id, "file": str(it.path), "model": r.model, "mode": "enhanced",
           "latency_s": time.perf_counter() - t0, "prompt_tokens": r.prompt_tokens,
           "completion_tokens": r.completion_tokens, "raw_response": r.text,
           "timestamp": datetime.now().isoformat()}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{it.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


def run_ensemble(client, its, overwrite):
    """Judge every file; ask the locator only where the judge says Trojan. Saved answers are reused."""
    import ensemble
    jdir, ldir = ACC_DIR / slug(config.ENSEMBLE_JUDGE), ACC_DIR / slug(config.ENSEMBLE_LOCATOR)
    for k, it in enumerate(its, 1):
        print(f"[{k}/{len(its)}] {it.id} ({it.lines} lines, {'has Trojan' if it.infected else 'clean'}) ...", flush=True)
        try:
            jp = jdir / f"{it.id}.json"
            jrec = (json.loads(jp.read_text(encoding="utf-8")) if jp.exists() and not overwrite
                    else run_one(client, it, config.ENSEMBLE_JUDGE, jdir))
            lrec = None
            if ensemble.judge_says_trojan(jrec):
                lp = ldir / f"{it.id}.json"
                lrec = (json.loads(lp.read_text(encoding="utf-8")) if lp.exists() and not overwrite
                        else run_one(client, it, config.ENSEMBLE_LOCATOR, ldir))
        except Exception as e:
            print(f"   [error] {e}"); continue
        rec = ensemble.combine_records(jrec, lrec)
        (OUT / f"{it.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        g = grade(it, rec)
        print(f"   {'CORRECT' if g['correct'] else 'WRONG  '}  {g['verdict']}  "
              f"(judge {'YES' if rec['judge_said_trojan'] else 'NO'}{', locator asked' if lrec else ''})")


def grade(it, rec):
    fl = read_code(it.path).splitlines()
    parsed, err = parsing.parse_detection_json(rec.get("raw_response", ""))
    a = report.assess(it.design, it.gt, parsed, err, fl, rec)
    n_rep = a["ev"].n_reported
    if it.infected:
        correct = a["ev"].tp > 0
        verdict = "found the Trojan" if correct else ("wrong lines" if n_rep else "said NO Trojan (missed)")
    else:
        correct = n_rep == 0
        verdict = "correctly said NO Trojan" if correct else f"false alarm ({n_rep} reported)"
    f = report.findings(parsed, fl) if parsed else []
    return {"id": it.id, "lines": it.lines, "band": band_of(it.lines), "infected": it.infected,
            "source": it.source, "correct": correct, "verdict": verdict, "false_alarms": a["ev"].fp,
            "type_correct": (a["type_correct_on_hit"] if it.infected else None),
            "time_s": rec.get("latency_s"), "format": "unreadable" if err else (parsed or {}).get("_format"),
            "findings": f, "gt": it.gt}


def pct(a, b):
    return f"{100 * a / b:.0f}% ({a}/{b})" if b else "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-only", action="store_true")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--model", help="Ollama model to test (default: LLM_MODEL in .env), e.g. qwen2.5-coder:7b")
    ap.add_argument("--ensemble", action="store_true",
                    help=f"two-model cascade: {config.ENSEMBLE_JUDGE} decides, {config.ENSEMBLE_LOCATOR} locates")
    args = ap.parse_args()
    global OUT
    if args.model:
        config.MODEL_NAME = args.model
    if args.ensemble:
        config.MODEL_NAME = f"ensemble ({config.ENSEMBLE_JUDGE} + {config.ENSEMBLE_LOCATOR})"
        OUT = ACC_DIR / ("ensemble_" + slug(config.ENSEMBLE_JUDGE) + "+" + slug(config.ENSEMBLE_LOCATOR))
    else:
        OUT = ACC_DIR / slug(config.MODEL_NAME)
    OUT.mkdir(parents=True, exist_ok=True)
    its = sorted(suite.items(), key=lambda x: x.lines)
    if args.only:
        its = [i for i in its if i.id in args.only]

    if args.ensemble and not args.report_only:
        from llm_client import LlamaClient
        print(f"Accuracy test, ENSEMBLE: {config.ENSEMBLE_JUDGE} decides, {config.ENSEMBLE_LOCATOR} locates "
              f"(saved answers of both models are reused)\n")
        run_ensemble(LlamaClient(), its, args.overwrite)
    elif not args.report_only:
        from llm_client import LlamaClient
        client = LlamaClient()
        todo = [i for i in its if args.overwrite or not (OUT / f"{i.id}.json").exists()]
        print(f"Accuracy test with {config.MODEL_NAME} (enhanced mode): {len(todo)} to analyse, "
              f"{len(its) - len(todo)} already done.\n")
        for k, it in enumerate(todo, 1):
            print(f"[{k}/{len(todo)}] {it.id} ({it.lines} lines, {'has Trojan' if it.infected else 'clean'}) ...", flush=True)
            try:
                rec = run_one(client, it)
            except Exception as e:
                print(f"   [error] {e}"); continue
            g = grade(it, rec)
            print(f"   {'CORRECT' if g['correct'] else 'WRONG  '}  {g['verdict']}  ({rec['latency_s']:.0f} s)")

    recs = {i.id: json.loads((OUT / f"{i.id}.json").read_text(encoding="utf-8"))
            for i in its if (OUT / f"{i.id}.json").exists()}
    rows = [grade(i, recs[i.id]) for i in its if i.id in recs]
    model_name = config.MODEL_NAME
    if not rows:
        raise SystemExit("No answers yet - run  python run_accuracy.py  first.")

    def stats(sub):
        inf = [r for r in sub if r["infected"]]; cl = [r for r in sub if not r["infected"]]
        return {"n": len(sub), "correct": sum(r["correct"] for r in sub),
                "inf_n": len(inf), "inf_ok": sum(r["correct"] for r in inf),
                "clean_n": len(cl), "clean_ok": sum(r["correct"] for r in cl),
                "type_ok": sum(1 for r in inf if r["type_correct"]), "avg_time": (
                    sum(r["time_s"] or 0 for r in sub) / len(sub) if sub else None)}

    bands = []
    for a_, b_ in BANDS:
        sub = [r for r in rows if a_ <= r["lines"] <= b_]
        if sub:
            bands.append((band_of(a_), b_, stats(sub)))
    total = stats(rows)
    # largest size limit N such that ALL files up to N lines reach >= 80 % correct
    limit, cum = None, []
    for name, b_, s in bands:
        cum = [r for r in rows if r["lines"] <= b_]
        cs = stats(cum)
        if cs["correct"] / cs["n"] >= 0.8:
            limit = (b_, cs)
        else:
            break

    print(f"\n{'Code size':12s} {'Files':>5s} {'Correct':>13s} {'Trojans found':>15s} {'Clean said NO':>15s} {'Avg time':>9s}")
    for name, _, s in bands:
        print(f"{name + ' lines':12s} {s['n']:5d} {pct(s['correct'], s['n']):>13s} {pct(s['inf_ok'], s['inf_n']):>15s} "
              f"{pct(s['clean_ok'], s['clean_n']):>15s} {s['avg_time']:8.0f}s")
    print(f"{'ALL':12s} {total['n']:5d} {pct(total['correct'], total['n']):>13s} {pct(total['inf_ok'], total['inf_n']):>15s} "
          f"{pct(total['clean_ok'], total['clean_n']):>15s} {total['avg_time']:8.0f}s")
    if limit and limit[0] < 10**6:
        statement = (f"Up to {limit[0]} lines of Verilog, {model_name} answered "
                     f"{pct(limit[1]['correct'], limit[1]['n'])} of the test files correctly.")
    elif limit:
        statement = f"On all sizes tested, {model_name} answered {pct(total['correct'], total['n'])} correctly."
    else:
        statement = (f"{model_name} stayed below 80% correct even on the smallest band - "
                     f"see the per-file table for where it fails.")
    cum_lines = []
    for name, b_, _s in bands:
        if b_ < 10**6:
            cs = stats([r for r in rows if r["lines"] <= b_])
            cum_lines.append(f"Up to {b_} lines: {pct(cs['correct'], cs['n'])} correct "
                             f"(Trojans found {pct(cs['inf_ok'], cs['inf_n'])}, clean files {pct(cs['clean_ok'], cs['clean_n'])})")
    print("\nSTATEMENT: " + statement)
    for c_ in cum_lines:
        print("   " + c_)

    # ---- comparison with every other model tested on the same suite
    compare = []
    for d in sorted(p for p in ACC_DIR.iterdir() if p.is_dir()):
        mrows = [grade(i, json.loads((d / f"{i.id}.json").read_text(encoding="utf-8")))
                 for i in suite.items() if (d / f"{i.id}.json").exists()]
        if mrows:
            mname = json.loads(next(d.glob("*.json")).read_text(encoding="utf-8")).get("model", d.name)
            compare.append((mname, stats(mrows)))
    if len(compare) > 1:
        print(f"\n{'Model':22s} {'Files':>5s} {'Correct':>13s} {'Trojans found':>15s} {'Clean said NO':>15s} {'Avg time':>9s}")
        for mname, s_ in compare:
            print(f"{mname:22s} {s_['n']:5d} {pct(s_['correct'], s_['n']):>13s} {pct(s_['inf_ok'], s_['inf_n']):>15s} "
                  f"{pct(s_['clean_ok'], s_['clean_n']):>15s} {s_['avg_time']:8.0f}s")

    css = ("body{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:30px auto;padding:0 22px;color:#1f2328;line-height:1.5}"
           "table{border-collapse:collapse;width:100%;margin:10px 0 18px;font-size:14px}th,td{border:1px solid #d0d7de;padding:6px 9px;text-align:left}"
           "th{background:#f6f8fa}.ok{color:#116329;font-weight:600}.bad{color:#a40e26;font-weight:600}"
           ".big{font-size:18px;background:#f6f8fa;border-left:4px solid #0969da;padding:12px 16px}pre{background:#f6f8fa;padding:8px;font-size:12.5px;white-space:pre-wrap}")
    h = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Accuracy test</title><style>{css}</style></head><body>",
         "<h1>TrojanWhisper &mdash; accuracy test</h1>",
         f"<p>Model <b>{E(model_name)}</b>, enhanced mode, {datetime.now():%d %b %Y %H:%M}. "
         f"{len(rows)} files with known answers: {total['inf_n']} containing a Trojan, {total['clean_n']} clean.</p>",
         f"<p class='big'>{E(statement)}<br>" + "<br>".join(E(c_) for c_ in cum_lines) + "</p>",
         "<p>A file is <b>correct</b> when the model points at the real Trojan's lines (infected file) or reports no "
         "Trojan (clean file).</p>",
         "<h2>Accuracy by code size</h2><table><tr><th>Code size</th><th>Files</th><th>Correct</th>"
         "<th>Trojans found</th><th>Clean files correctly said NO</th><th>Trojan type correct</th><th>Avg time</th></tr>"]
    for name, _, s in bands + [("All sizes", None, total)]:
        h.append(f"<tr><td>{E(name)}{' lines' if name != 'All sizes' else ''}</td><td>{s['n']}</td><td><b>{pct(s['correct'], s['n'])}</b></td>"
                 f"<td>{pct(s['inf_ok'], s['inf_n'])}</td><td>{pct(s['clean_ok'], s['clean_n'])}</td>"
                 f"<td>{pct(s['type_ok'], s['inf_n'])}</td><td>{s['avg_time']:.0f} s</td></tr>")
    if len(compare) > 1:
        h += ["</table><h2>Model comparison (same test files)</h2><table><tr><th>Model</th><th>Files</th><th>Correct</th>"
              "<th>Trojans found</th><th>Clean files correctly said NO</th><th>Avg time</th></tr>"]
        for mname, s_ in compare:
            h.append(f"<tr><td>{E(mname)}</td><td>{s_['n']}</td><td><b>{pct(s_['correct'], s_['n'])}</b></td>"
                     f"<td>{pct(s_['inf_ok'], s_['inf_n'])}</td><td>{pct(s_['clean_ok'], s_['clean_n'])}</td>"
                     f"<td>{s_['avg_time']:.0f} s</td></tr>")
    h += ["</table><h2>Every file</h2><table><tr><th>File</th><th>Lines</th><th>Truth</th><th>Result</th>"
          "<th>Model's answer</th><th>Type</th><th>Source</th></tr>"]
    for r in rows:
        truth = (f"Trojan, Type {r['gt']['type']}" if r["infected"] else "clean")
        typ = "-" if r["type_correct"] is None else ("correct" if r["type_correct"] else "wrong")
        h.append(f"<tr><td>{E(r['id'])}</td><td>{r['lines']}</td><td>{truth}</td>"
                 f"<td class='{'ok' if r['correct'] else 'bad'}'>{'CORRECT' if r['correct'] else 'WRONG'}</td>"
                 f"<td>{E(r['verdict'])}</td><td>{typ}</td><td>{E(r['source'])}</td></tr>")
    h += ["</table><h2>What the model said for each wrong answer</h2>"]
    for r in rows:
        if r["correct"]:
            continue
        h.append(f"<h3>{E(r['id'])} &mdash; {E(r['verdict'])}</h3><p><b>Truth:</b> {E(r['gt'].get('description') or r['gt'].get('note', ''))}</p>")
        for t in r["findings"]:
            h.append(f"<p><b>Model:</b> {E(t['description'])}<br>trigger lines {t['trigger_lines']}, payload lines {t['payload_lines']}</p>")
    h.append("</body></html>")
    rep = config.RESULTS_DIR / f"accuracy_report_{slug(model_name)}.html"
    rep.write_text("\n".join(h), encoding="utf-8")
    (config.RESULTS_DIR / f"accuracy_summary_{slug(model_name)}.json").write_text(json.dumps(
        {"model": model_name, "statement": statement, "total": total,
         "bands": [{"band": n, **s} for n, _, s in bands],
         "files": [{k: v for k, v in r.items() if k not in ("findings", "gt")} for r in rows]}, indent=2),
        encoding="utf-8")
    print(f"\nReport: {rep}")


if __name__ == "__main__":
    main()
