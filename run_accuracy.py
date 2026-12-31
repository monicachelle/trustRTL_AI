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
The report also gives a stricter full-answer score requiring both trigger and payload
localization and the correct Trojan type.
The report gives the accuracy per code-size band, so you can state honestly:
  "up to N lines this model answers X% of files correctly".

Output: timestamped reports and answer files under results/evolution/<run>/ by default.
"""
import argparse
import hashlib
import html
import json
import time
from datetime import datetime
from pathlib import Path

import config
import evaluate
import metrics
import parsing
import prompts
import report
import suite
import type_rules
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
    coverage = audit_input_coverage(code, prompt)
    coverage["prompt_tokens"] = r.prompt_tokens
    coverage["context_limit"] = config.OLLAMA_NUM_CTX if config.BACKEND == "ollama" else None
    coverage["done_reason"] = r.done_reason
    coverage["status"] = coverage_status(coverage, bool(r.text.strip()))
    rec = {"id": it.id, "file": str(it.path), "model": r.model, "backend": config.BACKEND,
           "mode": "enhanced", "prompt_revision": prompts.PROMPT_REVISION,
           "temperature": config.ENHANCED_TEMPERATURE, "top_p": config.TOP_P,
           "max_output_tokens": config.MAX_OUTPUT_TOKENS,
           "ollama_num_ctx": config.OLLAMA_NUM_CTX if config.BACKEND == "ollama" else None,
           "latency_s": time.perf_counter() - t0, "prompt_tokens": r.prompt_tokens,
           "completion_tokens": r.completion_tokens, "done_reason": r.done_reason,
           "coverage": coverage, "raw_response": r.text,
           "timestamp": datetime.now().isoformat()}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{it.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


def audit_input_coverage(code, prompt):
    source_lines = code.splitlines()
    prompt_lines = set(prompt.splitlines())
    included = {line_number for line_number, source_line in enumerate(source_lines, 1)
                if f"{line_number:4d} | {source_line}" in prompt_lines}
    missing = [line_number for line_number in range(1, len(source_lines) + 1)
               if line_number not in included]
    return {
        "source_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "source_line_count": len(source_lines),
        "numbered_source_lines_in_prompt": len(included.intersection(range(1, len(source_lines) + 1))),
        "missing_source_line_numbers": missing,
        "all_source_lines_in_prompt": not missing and len(included) == len(source_lines),
    }


def coverage_status(coverage, response_nonempty):
    if not coverage["all_source_lines_in_prompt"]:
        return "input_incomplete"
    if (config.BACKEND == "ollama" and coverage["prompt_tokens"] is not None
            and coverage["prompt_tokens"] >= config.OLLAMA_NUM_CTX - 1):
        return "context_limited"
    if coverage["done_reason"] in ("length", "max_tokens"):
        return "response_truncated"
    if not response_nonempty:
        return "empty_response"
    return "complete"


def save_coverage_manifest(path, manifest):
    temporary_path = path.with_name(path.name + ".tmp")
    temporary_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    temporary_path.replace(path)


def coverage_manifest_for(its, model_name):
    entries = {}
    for it in its:
        code = read_code(it.path)
        prompt = prompts.build_prompt4(code, numbered=True)
        coverage = audit_input_coverage(code, prompt)
        entries[it.id] = {
            "id": it.id,
            "path": str(it.path),
            "source": it.source,
            "infected": it.infected,
            "status": "pending" if coverage["all_source_lines_in_prompt"] else "input_incomplete",
            **coverage,
        }
    return {
        "model": model_name,
        "prompt_revision": prompts.PROMPT_REVISION,
        "mode": "enhanced",
        "expected_files": len(its),
        "files": {it.id: entries[it.id] for it in its},
    }


def record_matches_run(rec, it, model_name):
    if rec.get("model") != model_name or rec.get("prompt_revision") != prompts.PROMPT_REVISION:
        return False
    coverage = rec.get("coverage") or {}
    return (coverage.get("source_sha256") == hashlib.sha256(read_code(it.path).encode("utf-8")).hexdigest()
            and coverage.get("status") == "complete")


def _saved_or_run(client, it, model, folder, overwrite):
    """A saved answer of `model` for `it` if it matches this run, else a new request."""
    path = folder / f"{it.id}.json"
    if path.exists() and not overwrite:
        rec = json.loads(path.read_text(encoding="utf-8"))
        if not record_matches_run(rec, it, model):
            raise RuntimeError(f"saved {model} answer for {it.id} does not match this input/prompt; "
                               "use a fresh --output-dir or --overwrite")
        return rec, False
    return run_one(client, it, model, folder), True


def run_recheck(client, it, findings, folder, overwrite):
    """Targeted re-check (NOT-IN-PAPER): ask the judge about the lines suspicion_scan.py found.
    Saved answers are reused when the code and the re-check prompt revision are unchanged."""
    import suspicion_scan
    code = read_code(it.path)
    path = folder / f"{it.id}.json"
    sha = hashlib.sha256(code.encode("utf-8")).hexdigest()
    if path.exists() and not overwrite:
        rec = json.loads(path.read_text(encoding="utf-8"))
        if (rec.get("prompt_revision") == prompts.RECHECK_REVISION and rec.get("source_sha256") == sha
                and rec.get("findings") == json.loads(json.dumps(findings))):   # the question lists the findings
            return rec, False
    client.model = config.ENSEMBLE_JUDGE
    prompt = prompts.build_recheck_prompt(code, suspicion_scan.describe(findings),
                                         suspicion_scan.is_timebomb_like(findings))
    t0 = time.perf_counter()
    r = client.chat(prompt, temperature=config.ENHANCED_TEMPERATURE, schema=prompts.RECHECK_SCHEMA)
    rec = {"id": it.id, "model": r.model, "prompt_revision": prompts.RECHECK_REVISION, "source_sha256": sha,
           "findings": findings, "latency_s": time.perf_counter() - t0, "prompt_tokens": r.prompt_tokens,
           "completion_tokens": r.completion_tokens, "done_reason": r.done_reason,
           "raw_response": r.text, "timestamp": datetime.now().isoformat()}
    folder.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec, True


def run_ensemble(client, its, overwrite, manifest, manifest_path, rescue=False, recheck=False):
    """STAGED cascade (speed on a CPU laptop): stage 1 runs the judge on every file, the judge is then
    unloaded, stage 2 runs the locator only on the files the judge flagged. Each model is loaded once
    and reuses Ollama's prompt cache for the fixed instructions. Saved answers are reused."""
    import ensemble
    jdir, ldir = ACC_DIR / slug(config.ENSEMBLE_JUDGE), ACC_DIR / slug(config.ENSEMBLE_LOCATOR)

    def fail(it, e):
        manifest["files"][it.id].update({"status": "error", "error": str(e)})
        save_coverage_manifest(manifest_path, manifest)
        print(f"   [error] {e}")

    judged, asked_judge = {}, 0
    print(f"Stage 1/2: judge {config.ENSEMBLE_JUDGE} on {len(its)} files")
    for k, it in enumerate(its, 1):
        print(f"[{k}/{len(its)}] {it.id} ({it.lines} lines, {'has Trojan' if it.infected else 'clean'}) ...", flush=True)
        manifest["files"][it.id]["status"] = "running"
        save_coverage_manifest(manifest_path, manifest)
        try:
            judged[it.id], new = _saved_or_run(client, it, config.ENSEMBLE_JUDGE, jdir, overwrite)
            asked_judge += new
        except Exception as e:
            fail(it, e); continue
        print(f"   judge: {'TROJAN' if ensemble.judge_says_trojan(judged[it.id]) else 'no Trojan'}"
              f"{'' if new else ' (saved answer)'}")

    rechecks = {}
    if recheck:
        import suspicion_scan
        rdir = ACC_DIR / (slug(config.ENSEMBLE_JUDGE) + "_recheck")
        todo = [(it, f) for it in its if it.id in judged and not ensemble.judge_says_trojan(judged[it.id])
                for f in [suspicion_scan.recheck_findings(read_code(it.path), [it.path.parent])] if f]
        print(f"\nStage 1b: re-check {len(todo)} cleared files with suspicious structures (judge {config.ENSEMBLE_JUDGE})")
        for k, (it, f) in enumerate(todo, 1):
            print(f"[{k}/{len(todo)}] {it.id}: {', '.join(sorted({x[0] for x in f}))} ...", flush=True)
            try:
                rechecks[it.id], new = run_recheck(client, it, f, rdir, overwrite)
                asked_judge += new
            except Exception as e:
                print(f"   [recheck error] {e}"); continue
            yes, why, _ = ensemble.recheck_verdict(rechecks[it.id])
            print(f"   re-check: {'TROJAN' if yes else 'legitimate'} - {why[:100]}")
    re_yes = {i for i, r in rechecks.items() if ensemble.recheck_verdict(r)[0]}
    flagged = [it for it in its if it.id in judged and
               (rescue or it.id in re_yes or ensemble.judge_says_trojan(judged[it.id]))]
    if not rescue:
        skip = [it for it in flagged if not ensemble.locator_needed(judged[it.id], rechecks.get(it.id), read_code(it.path))]
        if skip:
            print(f"\nLocator not needed for {len(skip)} of {len(flagged)} flagged files (the judge's lines are "
                  f"already complete): {', '.join(it.id for it in skip)}")
            flagged = [it for it in flagged if it not in skip]
    located = {}
    if flagged:
        if asked_judge:
            client.unload(config.ENSEMBLE_JUDGE)  # free its RAM before the locator loads
        print(f"\nStage 2/2: locator {config.ENSEMBLE_LOCATOR} on {len(flagged)} "
              f"{'files (rescue: all judged files)' if rescue else 'flagged files'}")
        for k, it in enumerate(flagged, 1):
            print(f"[{k}/{len(flagged)}] {it.id} ...", flush=True)
            try:
                located[it.id], _ = _saved_or_run(client, it, config.ENSEMBLE_LOCATOR, ldir, overwrite)
            except Exception as e:
                fail(it, e)

    print("\nCombining answers")
    for it in its:
        if it.id not in judged or (it.id in {f.id for f in flagged} and it.id not in located):
            continue  # an error was already recorded for this file
        jrec, lrec = judged[it.id], located.get(it.id)
        code = read_code(it.path)
        rec = ensemble.combine_records(jrec, lrec, code, rescue, rechecks.get(it.id))
        prompt = prompts.build_prompt4(code, numbered=True)
        coverage = audit_input_coverage(code, prompt)
        coverage["prompt_tokens"] = rec.get("prompt_tokens")
        coverage["context_limit"] = config.OLLAMA_NUM_CTX if config.BACKEND == "ollama" else None
        coverage["done_reason"] = (lrec or jrec).get("done_reason")
        coverage["status"] = coverage_status(coverage, bool(rec.get("raw_response", "").strip()))
        rec["coverage"] = coverage
        (OUT / f"{it.id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        manifest["files"][it.id].update(coverage)
        manifest["files"][it.id]["status"] = coverage["status"]
        save_coverage_manifest(manifest_path, manifest)
        g = grade(it, rec)
        print(f"   {'REVIEW ' if g['review'] else 'FULL   ' if g['strict_correct'] else ('PARTIAL' if g['correct'] else 'WRONG  ')}  {g['verdict']}  "
              f"(judge {'YES' if rec['judge_said_trojan'] else 'NO'}{', locator asked' if lrec else ''}"
              f"{', RESCUED' if rec.get('rescued') else ''}{', RE-CHECK: Trojan' if rec.get('rechecked') else ''}{', EVIDENCE GATE: cleared' if rec.get('evidence_gate_cleared') else ''})")


def grade(it, rec):
    code = read_code(it.path)
    fl = code.splitlines()
    parsed, err = parsing.parse_detection_json(rec.get("raw_response", ""))
    if config.TYPE_RULES and not err:
        parsed = type_rules.apply(parsed, code)  # accuracy runs are always enhanced/ensemble mode
    a = report.assess(it.design, it.gt, parsed, err, fl, rec)
    n_rep = a["ev"].n_reported
    trigger_localized = a["ev"].loc_tp_trig > 0
    payload_localized = a["ev"].loc_tp_pay > 0
    fully_localized = it.infected and trigger_localized and payload_localized
    detected = a["ev"].tp > 0
    type_correct = a["type_correct_on_hit"] if it.infected else None
    if it.infected:
        correct = detected
        if fully_localized:
            verdict = "found Trojan; trigger and payload lines matched"
        elif trigger_localized:
            verdict = "partial localization; trigger matched, payload did not"
        elif payload_localized:
            verdict = "partial localization; payload matched, trigger did not"
        else:
            verdict = "wrong lines" if n_rep else "said NO Trojan (missed)"
        strict_correct = fully_localized and type_correct is True
    else:
        correct = n_rep == 0
        verdict = "correctly said NO Trojan" if correct else f"false alarm ({n_rep} reported)"
        strict_correct = correct
    review = rec.get("review")
    if review:                          # undecided: neither a found Trojan nor a false alarm, and never "correct"
        verdict = f"NEEDS HUMAN REVIEW ({verdict}) - {review}"
        correct = strict_correct = False
    f = report.findings(parsed, fl) if parsed else []
    return {"id": it.id, "lines": it.lines, "band": band_of(it.lines), "infected": it.infected,
            "source": it.source, "correct": correct, "strict_correct": strict_correct,
            "reported_trojan": n_rep > 0 and not review, "review": review,
            "detected": detected, "fully_localized": fully_localized,
            "trigger_localized": trigger_localized, "payload_localized": payload_localized,
            "verdict": verdict, "false_alarms": a["ev"].fp, "type_correct": type_correct,
            "time_s": rec.get("latency_s"), "format": "unreadable" if err else (parsed or {}).get("_format"),
            "findings": f, "gt": it.gt, "evaluation": a["ev"]}


def pct(a, b):
    return f"{100 * a / b:.0f}% ({a}/{b})" if b else "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-only", action="store_true")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--output-dir", type=Path,
                    help="directory for this run's answers/reports (default: new results/evolution run; "
                         "--report-only defaults to results)")
    ap.add_argument("--compare-dir", type=Path, default=config.RESULTS_DIR / "accuracy",
                    help="directory with prior model answers to include in the comparison table")
    ap.add_argument("--model", help="Ollama model to test (default: LLM_MODEL in .env), e.g. qwen2.5-coder:7b")
    ap.add_argument("--ensemble", action="store_true",
                    help=f"two-model cascade: {config.ENSEMBLE_JUDGE} decides, {config.ENSEMBLE_LOCATOR} locates")
    ap.add_argument("--holdout", nargs="?", type=int, const=1, choices=[1, 2, 3, 4, 5, 6],
                    help="test ONLY an unseen holdout set: 1 = holdout/ (default), 2 = holdout2/, 3 = holdout3/, 4 = holdout4/, 5 = holdout5/")
    ap.add_argument("--recheck", dest="recheck", action="store_true", default=config.RECHECK,
                    help="with --ensemble (ON by default, see RECHECK in config.py): when the judge clears a file "
                         "but suspicion_scan.py finds Trojan-shaped code, ask the judge a targeted second question")
    ap.add_argument("--usercases", action="store_true",
                    help="test the user's own cases in usercases/ (rebuilt from the testcases/ transcripts)")
    ap.add_argument("--no-recheck", dest="recheck", action="store_false",
                    help="with --ensemble: turn the targeted re-check off (the earlier pipeline)")
    ap.add_argument("--rescue", action="store_true",
                    help="with --ensemble: also ask the locator about files the judge cleared, and keep its Trojan "
                         "when the payload code matches a Trojan pattern (slower: one more model call per such file)")
    args = ap.parse_args()
    if args.rescue and not args.ensemble:
        ap.error("--rescue only works together with --ensemble")
    args.recheck = args.recheck and args.ensemble       # re-check is part of the ensemble only
    global ACC_DIR, OUT
    if args.output_dir:
        output_root = args.output_dir
    elif args.report_only:
        output_root = config.RESULTS_DIR
    else:
        run_stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        output_root = config.RESULTS_DIR / "evolution" / f"accuracy_{run_stamp}"
    ACC_DIR = output_root / "accuracy"
    if args.model:
        config.MODEL_NAME = args.model
    if args.ensemble:
        config.MODEL_NAME = (f"ensemble ({config.ENSEMBLE_JUDGE} + {config.ENSEMBLE_LOCATOR})"
                             + (" +rescue" if args.rescue else "") + (" +recheck" if args.recheck else ""))
        OUT = ACC_DIR / ("ensemble_" + slug(config.ENSEMBLE_JUDGE) + "+" + slug(config.ENSEMBLE_LOCATOR)
                         + ("_rescue" if args.rescue else "") + ("_recheck" if args.recheck else ""))
    else:
        OUT = ACC_DIR / slug(config.MODEL_NAME)
    OUT.mkdir(parents=True, exist_ok=True)
    its = sorted(suite.usercase_items() if args.usercases else
                 suite.holdout_items(args.holdout) if args.holdout else suite.items(), key=lambda x: x.lines)
    if args.only:
        known_ids = {it.id for it in its}
        unknown_ids = sorted(set(args.only) - known_ids)
        if unknown_ids:
            ap.error("unknown --only file ID(s): " + ", ".join(unknown_ids))
        its = [i for i in its if i.id in args.only]
    manifest_path = output_root / "coverage_manifest.json"
    if args.report_only and manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    else:
        manifest = coverage_manifest_for(its, config.MODEL_NAME)
        if args.report_only:
            for entry in manifest["files"].values():
                entry["status"] = "unverified_legacy_result"
        else:
            for it in its:
                result_path = OUT / f"{it.id}.json"
                if result_path.exists() and not args.overwrite:
                    saved = json.loads(result_path.read_text(encoding="utf-8"))
                    if not record_matches_run(saved, it, config.MODEL_NAME):
                        raise SystemExit(f"Saved result for {it.id} does not match the current model, prompt, "
                                         "or source coverage. Use a fresh --output-dir or --overwrite.")
                    manifest["files"][it.id].update(saved["coverage"])
                    manifest["files"][it.id]["status"] = "complete"
            save_coverage_manifest(manifest_path, manifest)

    if args.ensemble and not args.report_only:
        from llm_client import LlamaClient
        print(f"Accuracy test, ENSEMBLE: {config.ENSEMBLE_JUDGE} decides, {config.ENSEMBLE_LOCATOR} locates "
              f"(saved answers of both models are reused)\n")
        run_ensemble(LlamaClient(), its, args.overwrite, manifest, manifest_path, args.rescue, args.recheck)
    elif not args.report_only:
        from llm_client import LlamaClient
        client = LlamaClient()
        todo = [i for i in its if args.overwrite or manifest["files"][i.id]["status"] != "complete"]
        print(f"Accuracy test with {config.MODEL_NAME} (enhanced mode): {len(todo)} to analyse, "
              f"{len(its) - len(todo)} already done.\n")
        for k, it in enumerate(todo, 1):
            print(f"[{k}/{len(todo)}] {it.id} ({it.lines} lines, {'has Trojan' if it.infected else 'clean'}) ...", flush=True)
            manifest["files"][it.id]["status"] = "running"
            save_coverage_manifest(manifest_path, manifest)
            try:
                rec = run_one(client, it)
            except Exception as e:
                manifest["files"][it.id].update({"status": "error", "error": str(e)})
                save_coverage_manifest(manifest_path, manifest)
                print(f"   [error] {e}"); continue
            manifest["files"][it.id].update(rec["coverage"])
            manifest["files"][it.id]["status"] = rec["coverage"]["status"]
            save_coverage_manifest(manifest_path, manifest)
            g = grade(it, rec)
            status = "FULL   " if g["strict_correct"] else ("PARTIAL" if g["correct"] else "WRONG  ")
            coverage_note = "" if rec["coverage"]["status"] == "complete" else (
                f"  [coverage: {rec['coverage']['status']}]")
            print(f"   {status}  {g['verdict']}  ({rec['latency_s']:.0f} s){coverage_note}")

    recs = {i.id: json.loads((OUT / f"{i.id}.json").read_text(encoding="utf-8"))
            for i in its if (OUT / f"{i.id}.json").exists()}
    rows = [grade(i, recs[i.id]) for i in its
            if i.id in recs and (not recs[i.id].get("coverage")
                                 or recs[i.id]["coverage"].get("status") == "complete")]
    coverage_counts = {}
    for it in its:
        entry = manifest.get("files", {}).get(it.id, {})
        status = entry.get("status", "unverified")
        coverage_counts[status] = coverage_counts.get(status, 0) + 1
    coverage_complete = coverage_counts.get("complete", 0)
    model_name = config.MODEL_NAME
    if not rows:
        raise SystemExit(f"No complete answers to score. Input coverage: {coverage_counts}. "
                         f"See {manifest_path} for per-file status.")

    def stats(sub):
        inf = [r for r in sub if r["infected"]]; cl = [r for r in sub if not r["infected"]]
        binary_tp = sum(r["reported_trojan"] for r in inf)
        binary_fp = sum(r["reported_trojan"] for r in cl)
        binary_fn = len(inf) - binary_tp
        review_inf, review_cl = sum(bool(r["review"]) for r in inf), sum(bool(r["review"]) for r in cl)
        binary_tn = len(cl) - binary_fp - review_cl
        binary_precision = binary_tp / (binary_tp + binary_fp) if binary_tp + binary_fp else None
        binary_recall = binary_tp / (binary_tp + binary_fn) if binary_tp + binary_fn else None
        return {"n": len(sub), "correct": sum(r["correct"] for r in sub),
                "strict_correct": sum(r["strict_correct"] for r in sub),
                "inf_n": len(inf), "inf_ok": sum(r["correct"] for r in inf),
                "inf_strict_ok": sum(r["strict_correct"] for r in inf),
                "fully_localized": sum(r["fully_localized"] for r in inf),
                "review_inf": review_inf, "review_clean": review_cl, "clean_n": len(cl), "clean_ok": sum(r["correct"] for r in cl),
                "type_ok": sum(1 for r in inf if r["type_correct"]),
                "detection_TP": binary_tp, "detection_FP": binary_fp,
                "detection_FN": binary_fn, "detection_TN": binary_tn,
                "detection_precision": binary_precision, "detection_recall": binary_recall,
                "detection_F1": (2 * binary_precision * binary_recall / (binary_precision + binary_recall)
                                 if binary_precision is not None and binary_recall is not None
                                 and binary_precision + binary_recall else None),
                "avg_time": (
                    sum(r["time_s"] or 0 for r in sub) / len(sub) if sub else None)}

    bands = []
    for a_, b_ in BANDS:
        sub = [r for r in rows if a_ <= r["lines"] <= b_]
        if sub:
            bands.append((band_of(a_), b_, stats(sub)))
    total = stats(rows)
    ghost_rows = [r for r in rows if r["source"] == "GHOST (paper)"]
    ghost_metrics = metrics.aggregate([r["evaluation"] for r in ghost_rows]) if ghost_rows else None
    paper_aggregate = evaluate.PAPER["baseline"]["Aggregate"]
    paper_detection = {
        "precision": paper_aggregate["TP"] / (paper_aggregate["TP"] + paper_aggregate["FP"]),
        "recall": paper_aggregate["TP"] / (paper_aggregate["TP"] + paper_aggregate["FN"]),
    }
    paper_comparison = None
    if ghost_metrics is not None:
        paper_comparison = {
            "designs_evaluated": len(ghost_rows),
            "expected_designs": 14,
            "metrics": ghost_metrics,
            "paper": paper_aggregate,
            "paper_detection": paper_detection,
            "delta_percentage_points": {
                name: (round((ghost_metrics[name] - paper_aggregate[name]) * 100, 1)
                       if ghost_metrics[name] is not None else None)
                for name in ("TLC", "PLC", "AC", "TCCA")
            },
        }
    # Largest size limit N such that ALL files up to N lines reach >= 80% any-hit score.
    limit, cum = None, []
    for name, b_, s in bands:
        cum = [r for r in rows if r["lines"] <= b_]
        cs = stats(cum)
        if cs["correct"] / cs["n"] >= 0.8:
            limit = (b_, cs)
        else:
            break

    print(f"\n{'Code size':12s} {'Files':>5s} {'Any-hit':>12s} {'Strict':>12s} "
          f"{'Trojan hits':>13s} {'Both lines':>12s} {'Clean said NO':>15s} {'Avg time':>9s}")
    for name, _, s in bands:
        print(f"{name + ' lines':12s} {s['n']:5d} {pct(s['correct'], s['n']):>12s} "
              f"{pct(s['strict_correct'], s['n']):>12s} {pct(s['inf_ok'], s['inf_n']):>13s} "
              f"{pct(s['fully_localized'], s['inf_n']):>12s} {pct(s['clean_ok'], s['clean_n']):>15s} "
              f"{s['avg_time']:8.0f}s")
    print(f"{'ALL':12s} {total['n']:5d} {pct(total['correct'], total['n']):>12s} "
          f"{pct(total['strict_correct'], total['n']):>12s} {pct(total['inf_ok'], total['inf_n']):>13s} "
          f"{pct(total['fully_localized'], total['inf_n']):>12s} {pct(total['clean_ok'], total['clean_n']):>15s} "
          f"{total['avg_time']:8.0f}s")
    if limit and limit[0] < 10**6:
        statement = (f"Up to {limit[0]} lines of Verilog, {model_name} passed the suite's any-hit score on "
                     f"{pct(limit[1]['correct'], limit[1]['n'])} of files.")
    elif limit:
        statement = f"On all sizes tested, {model_name} passed the suite's any-hit score on {pct(total['correct'], total['n'])}."
    else:
        statement = (f"{model_name} stayed below 80% on the suite's any-hit score even on the smallest band - "
                     f"see the per-file table for details.")
    cum_lines = []
    for name, b_, _s in bands:
        if b_ < 10**6:
            cs = stats([r for r in rows if r["lines"] <= b_])
            cum_lines.append(f"Up to {b_} lines: any-hit {pct(cs['correct'], cs['n'])}; strict "
                             f"{pct(cs['strict_correct'], cs['n'])}; both trigger/payload lines "
                             f"{pct(cs['fully_localized'], cs['inf_n'])}")
    print("\nANY-HIT STATEMENT: " + statement)
    print("STRICT FULL-ANSWER: " + pct(total["strict_correct"], total["n"]) +
          " (infected cases require both trigger and payload localization plus correct type; clean cases require no finding)")
    print(f"BINARY DETECTION: TP={total['detection_TP']} FP={total['detection_FP']} "
          f"FN={total['detection_FN']} TN={total['detection_TN']}; "
          f"precision={report.fmt(total['detection_precision'])}, "
          f"recall={report.fmt(total['detection_recall'])}, F1={report.fmt(total['detection_F1'])}")
    if total["review_inf"] or total["review_clean"]:
        print(f"NEEDS HUMAN REVIEW: {total['review_inf']} with a Trojan (counted as FN above), "
              f"{total['review_clean']} clean (not counted as TN or FP)")
    if paper_comparison:
        pm = paper_comparison["metrics"]
        print(f"PAPER GHOST METRICS ({paper_comparison['designs_evaluated']}/14 designs): "
              f"TP={pm['TP']} FP={pm['FP']} FN={pm['FN']} "
              f"TLC={report.fmt(pm['TLC'])} PLC={report.fmt(pm['PLC'])} "
              f"AC={report.fmt(pm['AC'])} TCCA={report.fmt(pm['TCCA'], 3)}")
    for c_ in cum_lines:
        print("   " + c_)

    # ---- comparison with every other model tested on the same suite
    compare = []
    comparison_roots = {ACC_DIR.resolve(), args.compare_dir.resolve()}
    comparison_dirs = {
        model_dir
        for root in comparison_roots if root.exists()
        for model_dir in root.iterdir() if model_dir.is_dir()
    }
    for d in sorted(comparison_dirs):
        mrows = [grade(i, json.loads((d / f"{i.id}.json").read_text(encoding="utf-8")))
                 for i in its if (d / f"{i.id}.json").exists()]
        if mrows:
            mname = json.loads(next(d.glob("*.json")).read_text(encoding="utf-8")).get("model", d.name)
            compare.append((mname, stats(mrows)))
    if len(compare) > 1:
        print(f"\n{'Model':30s} {'Files':>5s} {'Any-hit':>12s} {'Strict':>12s} "
              f"{'Both lines':>12s} {'Clean said NO':>15s} {'Avg time':>9s}")
        for mname, s_ in compare:
            print(f"{mname:30s} {s_['n']:5d} {pct(s_['correct'], s_['n']):>12s} "
                  f"{pct(s_['strict_correct'], s_['n']):>12s} "
                  f"{pct(s_['fully_localized'], s_['inf_n']):>12s} "
                  f"{pct(s_['clean_ok'], s_['clean_n']):>15s} {s_['avg_time']:8.0f}s")

    css = ("body{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:30px auto;padding:0 22px;color:#1f2328;line-height:1.5}"
           "table{border-collapse:collapse;width:100%;margin:10px 0 18px;font-size:14px}th,td{border:1px solid #d0d7de;padding:6px 9px;text-align:left}"
           "th{background:#f6f8fa}.ok{color:#116329;font-weight:600}.bad{color:#a40e26;font-weight:600}"
           ".big{font-size:18px;background:#f6f8fa;border-left:4px solid #0969da;padding:12px 16px}pre{background:#f6f8fa;padding:8px;font-size:12.5px;white-space:pre-wrap}")
    h = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Accuracy test</title><style>{css}</style></head><body>",
         "<h1>TrustRTL &mdash; accuracy test</h1>",
         f"<p>Model <b>{E(model_name)}</b> via {E(config.BACKEND)}, enhanced mode at "
         f"temperature {config.ENHANCED_TEMPERATURE}, {datetime.now():%d %b %Y %H:%M}. "
         f"Trojan type: {'decided by payload-code rules (type_rules.py)' if config.TYPE_RULES else 'as reported by the model'}. "
         f"{len(rows)} files with known answers: {total['inf_n']} containing a Trojan, {total['clean_n']} clean.</p>",
         f"<p><b>Input coverage audit:</b> {coverage_complete}/{len(its)} selected files have a complete audited "
         f"input and response. Accuracy metrics below use {len(rows)} scored answers; legacy answers without "
         "coverage metadata are marked unverified. See the manifest for per-file status and exclusions.</p>",
         f"<p class='big'>{E(statement)}<br>" + "<br>".join(E(c_) for c_ in cum_lines) + "</p>",
         "<p><b>Any-hit</b> preserves the earlier project score: an infected file passes when any reported line "
         "overlaps a labelled trigger or payload line; a clean file passes when no Trojan is reported. "
         "<b>Strict full-answer</b> additionally requires at least one correctly located trigger line, at least "
         "one correctly located payload line, and the correct Trojan type (or a correct clean verdict).</p>",
         "<h2>Accuracy by code size</h2><table><tr><th>Code size</th><th>Files</th><th>Any-hit (legacy)</th>"
         "<th>Strict full-answer</th><th>Trojans found</th><th>Both trigger &amp; payload localized</th>"
         "<th>Clean files correctly said NO</th><th>Trojan type correct</th><th>Avg time</th></tr>"]
    for name, _, s in bands + [("All sizes", None, total)]:
        h.append(f"<tr><td>{E(name)}{' lines' if name != 'All sizes' else ''}</td><td>{s['n']}</td><td><b>{pct(s['correct'], s['n'])}</b></td>"
                 f"<td><b>{pct(s['strict_correct'], s['n'])}</b></td><td>{pct(s['inf_ok'], s['inf_n'])}</td>"
                 f"<td>{pct(s['fully_localized'], s['inf_n'])}</td><td>{pct(s['clean_ok'], s['clean_n'])}</td>"
                 f"<td>{pct(s['type_ok'], s['inf_n'])}</td><td>{s['avg_time']:.0f} s</td></tr>")
    h += ["</table><h2>Detection separate from localization</h2>",
          "<p>Binary detection counts any non-empty Trojan report as YES; line-hit and strict scores below "
          "separately require correct evidence and localization.</p>",
          "<table><tr><th>Files</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th>"
          "<th>Precision</th><th>Recall</th><th>F1</th></tr>",
          f"<tr><td>{total['n']}</td><td>{total['detection_TP']}</td><td>{total['detection_FP']}</td>"
          f"<td>{total['detection_FN']}</td><td>{total['detection_TN']}</td>"
          f"<td>{report.fmt(total['detection_precision'])}</td><td>{report.fmt(total['detection_recall'])}</td>"
          f"<td>{report.fmt(total['detection_F1'])}</td></tr></table>"]
    if paper_comparison:
        pm, pr = paper_comparison["metrics"], paper_comparison["paper"]
        actual_precision = pm["precision"]
        actual_recall = pm["recall"]
        precision_delta = (f"{(actual_precision - paper_detection['precision']) * 100:+.1f}"
                           if actual_precision is not None else "n/a")
        recall_delta = (f"{(actual_recall - paper_detection['recall']) * 100:+.1f}"
                        if actual_recall is not None else "n/a")
        h += [f"<h2>Paper comparison on GHOST designs ({paper_comparison['designs_evaluated']}/14)</h2>",
              "<p>Uses the project's line-level GHOST labels, some of which were drafted because the paper "
              "does not publish complete trigger/payload line labels. Local models and this enhanced prompt "
              "are not the paper's Llama 3.1 70B/Groq setup; treat this as a benchmark comparison, not a replication.</p>",
              "<table><tr><th>Metric</th><th>TrustRTL</th><th>Paper</th><th>Difference (percentage points)</th></tr>",
              f"<tr><td>Reported-HT precision</td><td>{report.fmt(actual_precision, 3)}</td>"
              f"<td>{report.fmt(paper_detection['precision'], 3)}</td>"
              f"<td>{precision_delta}</td></tr>",
              f"<tr><td>Reported-HT recall</td><td>{report.fmt(actual_recall, 3)}</td>"
              f"<td>{report.fmt(paper_detection['recall'], 3)}</td>"
              f"<td>{recall_delta}</td></tr>"]
        for label, key in (("Trigger line precision (TLC)", "TLC"),
                           ("Payload line precision (PLC)", "PLC"),
                           ("Line accuracy (AC)", "AC"),
                           ("Trojan type accuracy (TCCA)", "TCCA")):
            actual = pm[key]
            reference = pr[key]
            delta = f"{(actual - reference) * 100:+.1f}" if actual is not None else "n/a"
            h.append(f"<tr><td>{label}</td><td>{report.fmt(actual, 3)}</td>"
                     f"<td>{report.fmt(reference, 3)}</td><td>{delta}</td></tr>")
        h.append("</table>")
    if len(compare) > 1:
        h += ["<h2>Historical model comparison (same test files)</h2>",
              "<p>These are saved model answers rescored with the current rubric. Older runs may use different "
              "prompt revisions or settings, so this is project evolution context, not a controlled model-only comparison.</p>",
              "<table><tr><th>Model</th><th>Files</th><th>Any-hit</th>"
              "<th>Strict full-answer</th><th>Trojans found</th><th>Both trigger &amp; payload localized</th>"
              "<th>Clean files correctly said NO</th><th>Avg time</th></tr>"]
        for mname, s_ in compare:
            h.append(f"<tr><td>{E(mname)}</td><td>{s_['n']}</td><td>{pct(s_['correct'], s_['n'])}</td>"
                     f"<td><b>{pct(s_['strict_correct'], s_['n'])}</b></td><td>{pct(s_['inf_ok'], s_['inf_n'])}</td>"
                     f"<td>{pct(s_['fully_localized'], s_['inf_n'])}</td><td>{pct(s_['clean_ok'], s_['clean_n'])}</td>"
                     f"<td>{s_['avg_time']:.0f} s</td></tr>")
        h.append("</table>")
    h += ["<h2>Every file</h2><table><tr><th>File</th><th>Lines</th><th>Truth</th><th>Any-hit</th>"
          "<th>Strict</th><th>Trigger localized</th><th>Payload localized</th><th>Model's answer</th>"
          "<th>Type</th><th>Source</th></tr>"]
    for r in rows:
        truth = (f"Trojan, Type {r['gt']['type']}" if r["infected"] else "clean")
        typ = "-" if r["type_correct"] is None else ("correct" if r["type_correct"] else "wrong")
        h.append(f"<tr><td>{E(r['id'])}</td><td>{r['lines']}</td><td>{truth}</td>"
                 f"<td class='{'ok' if r['correct'] else 'bad'}'>{'CORRECT' if r['correct'] else 'WRONG'}</td>"
                 f"<td class='{'ok' if r['strict_correct'] else 'bad'}'>{'FULL' if r['strict_correct'] else 'PARTIAL/WRONG'}</td>"
                 f"<td>{'yes' if r['trigger_localized'] else 'no'}</td><td>{'yes' if r['payload_localized'] else 'no'}</td>"
                 f"<td>{E(r['verdict'])}</td><td>{typ}</td><td>{E(r['source'])}</td></tr>")
    h += ["</table><h2>What the model said for each wrong answer</h2>"]
    for r in rows:
        if r["strict_correct"]:
            continue
        h.append(f"<h3>{E(r['id'])} &mdash; {E(r['verdict'])}</h3><p><b>Truth:</b> {E(r['gt'].get('description') or r['gt'].get('note', ''))}</p>")
        for t in r["findings"]:
            h.append(f"<p><b>Model:</b> {E(t['description'])}<br>trigger lines {t['trigger_lines']}, payload lines {t['payload_lines']}</p>")
    h.append("</body></html>")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    rep = output_root / f"accuracy_report_{slug(model_name)}_{stamp}.html"
    rep.write_text("\n".join(h), encoding="utf-8")
    summary_path = output_root / f"accuracy_summary_{slug(model_name)}_{stamp}.json"
    summary_path.write_text(json.dumps(
        {"run": {"created_at": datetime.now().astimezone().isoformat(), "model": model_name,
                 "backend": config.BACKEND, "mode": "enhanced",
                "report_prompt_revision": prompts.PROMPT_REVISION,
                "type_rules": config.TYPE_RULES,
                "answer_prompt_revisions": sorted({r.get("prompt_revision", "unrecorded") for r in recs.values()}),
                 "temperature": config.ENHANCED_TEMPERATURE, "top_p": config.TOP_P,
                 "max_output_tokens": config.MAX_OUTPUT_TOKENS,
                 "ollama_num_ctx": config.OLLAMA_NUM_CTX if config.BACKEND == "ollama" else None,
                 "output_dir": str(output_root), "compare_dir": str(args.compare_dir),
                 "file_ids": [it.id for it in its],
                 "coverage": {"expected_files": len(its), "complete_files": coverage_complete,
                              "status_counts": coverage_counts, "manifest": str(manifest_path)}},
         "model": model_name, "statement": statement, "total": total,
         "paper_comparison": paper_comparison,
         "bands": [{"band": n, **s} for n, _, s in bands],
         "files": [{k: v for k, v in r.items() if k not in ("findings", "gt", "evaluation")} for r in rows],
         "comparisons": [{"model": name, **stats_} for name, stats_ in compare]}, indent=2),
        encoding="utf-8")
    print(f"\nReport: {rep}\nSummary: {summary_path}")


if __name__ == "__main__":
    main()
