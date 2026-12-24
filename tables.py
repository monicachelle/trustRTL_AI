"""
Cost and confidence tables from saved runs (NOT-IN-PAPER layout; the paper's cost/confidence tables use
paid API models, ours are free local models on a CPU laptop, so cost is model TIME, not dollars).

usage:  python tables.py results/evolution/<run1> [results/evolution/<run2> ...] [--out file.md]

Table A - cost per run: files, total and per-file model time, time per stage (judge / re-check / locator),
          tokens read and written.
Table B - confidence vs correctness: for every Trojan the pipeline reported, the confidence the model
          stated (High / Medium / Low) and whether the file really had a Trojan (precision per level).
Only saved files are read; no model is called.
"""
import argparse
import json
import statistics as st
from datetime import datetime
from pathlib import Path

import parsing

INTERRUPTED_S = 3600   # a single call this long was cut off (app quit / sleep), not real model time
STAGES = [("judge", "qwen2.5-coder_7b"), ("re-check", "qwen2.5-coder_7b_recheck"), ("locator", "llama3.1_8b")]


def _latest_summary(run: Path):
    fs = sorted(run.glob("accuracy_summary_*.json"), key=lambda f: f.stat().st_mtime)
    return json.loads(fs[-1].read_text(encoding="utf-8")) if fs else None


def _records(folder: Path):
    if not folder.is_dir():
        return {}
    out = {}
    for f in folder.glob("*.json"):
        try:
            out[f.stem] = json.loads(f.read_text(encoding="utf-8"))
        except ValueError:
            pass
    return out


def cost_row(run: Path):
    acc = run / "accuracy"
    summ = _latest_summary(run)
    if not summ:
        return None
    ids = {f["id"] for f in summ["files"]}
    row = {"run": run.name, "files": len(ids)}
    total = 0.0
    tin = tout = cut = 0
    for name, folder in STAGES:
        recs = [r for k, r in _records(acc / folder).items() if k in ids]
        cut += sum((r.get("latency_s") or 0) > INTERRUPTED_S for r in recs)
        t = sum(r.get("latency_s") or 0 for r in recs if (r.get("latency_s") or 0) <= INTERRUPTED_S)
        row[name] = (len(recs), t)
        total += t
        tin += sum(r.get("prompt_tokens") or 0 for r in recs)
        tout += sum(r.get("completion_tokens") or 0 for r in recs)
    per_file = [f.get("time_s") or 0 for f in summ["files"] if (f.get("time_s") or 0) <= INTERRUPTED_S]
    row.update(total=total, mean=total / max(1, len(ids)), median=st.median(per_file) if per_file else 0,
               tin=tin, tout=tout, cut=cut)
    return row


def confidence_rows(runs):
    """{level: [n claims, n on a file that really has a Trojan]}"""
    levels = {}
    for run in runs:
        summ = _latest_summary(run)
        if not summ:
            continue
        truth = {f["id"]: f["infected"] for f in summ["files"]}
        ens = [d for d in (run / "accuracy").glob("ensemble_*") if d.is_dir()]
        for d in ens[:1]:
            for k, r in _records(d).items():
                if k not in truth:
                    continue
                p, e = parsing.parse_detection_json(r.get("raw_response", ""))
                for t in parsing.trojans_of(p)[:1]:
                    lvl = str(t.get("confidence") or "none").split()[0].strip(" -:,.").capitalize() or "None"
                    c = levels.setdefault(lvl, [0, 0])
                    c[0] += 1
                    c[1] += bool(truth[k])
    return levels


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("runs", nargs="+", help="run folders (each with accuracy_summary_*.json and accuracy/)")
    ap.add_argument("--out", help="write the tables to this .md file as well")
    a = ap.parse_args()
    runs = [Path(r) for r in a.runs]
    lines = [f"# Cost and confidence tables ({datetime.now():%d %b %Y %H:%M})", "",
             "## Table A - cost (local CPU, so cost = model time; money cost is 0)", "",
             "| Run | Files | Judge calls / time | Re-check calls / time | Locator calls / time | Total model time | Per file (mean / median) | Tokens in / out |",
             "|---|---|---|---|---|---|---|---|"]
    for run in runs:
        r = cost_row(run)
        if not r:
            lines.append(f"| {run.name} | (no summary) | | | | | | |")
            continue
        fmt = lambda x: f"{x[0]} / {x[1] / 60:.0f} min"
        lines.append(f"| {r['run']}{f' ({r["cut"]} interrupted call excluded)' if r['cut'] else ''} | {r['files']} | {fmt(r['judge'])} | {fmt(r['re-check'])} | {fmt(r['locator'])} | "
                     f"{r['total'] / 60:.0f} min | {r['mean']:.0f} s / {r['median']:.0f} s | {r['tin']:,} / {r['tout']:,} |")
    levels = confidence_rows(runs)
    lines += ["", "## Table B - stated confidence vs correctness (Trojans the pipeline reported)", "",
              "| Confidence stated | Trojans reported | On a file that really has a Trojan | Precision |", "|---|---|---|---|"]
    for lvl in sorted(levels, key=lambda x: {"High": 0, "Medium": 1, "Low": 2}.get(x, 3)):
        n, ok = levels[lvl]
        lines.append(f"| {lvl} | {n} | {ok} | {ok / n:.2f} |")
    text = "\n".join(lines)
    print(text)
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
        print(f"\nSaved: {a.out}")


if __name__ == "__main__":
    main()
