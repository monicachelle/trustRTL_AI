"""
TrustRTL - interactive Hardware Trojan analyser (Llama 3.1).

You give it Verilog code; it runs the paper's LLM HT Detection Engine (Section III-C:
Prompt 4 + the Listing 10 signatures, Table 4 settings) and prints a detailed report:
  * is a Hardware Trojan present?  (verdict + overall security, Prompt 4 "summary")
  * WHERE is it?  trigger lines and payload lines, shown with their line numbers
  * WHAT is it?   type (1 Functionality Change / 2 Information Leakage / 3 Denial of Service),
                  trigger mechanism (A time / B condition / C always-on),
                  payload category (I functional / II parametric), confidence, description

Usage
  python analyze.py                          # asks you for a file path or pasted code
  python analyze.py my_design.v              # analyse a file directly
  python analyze.py a.v b.v --save           # several files, also save reports to results/analysis/

The analysis itself is exactly the paper's detection step; the readable report layout is
only a presentation of the JSON fields that Prompt 4 asks the model to return.
"""
import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

import config
import parsing
import prompts
import report

LINE = "=" * 78
SUB = "-" * 78
W = 78


def _wrap(label: str, text, indent: int = 20) -> list[str]:
    import textwrap
    text = " ".join(str(text if text is not None else "-").split())
    lines = textwrap.wrap(text, W - indent, break_on_hyphens=False) or ["-"]
    return [f"  {label:<{indent - 2}}{lines[0]}"] + [" " * indent + l for l in lines[1:]]


def _lines_with_reasons(nums, reasons: dict, file_lines) -> list[str]:
    import textwrap
    out = []
    for n in nums:
        if not 1 <= n <= len(file_lines):
            continue
        out.append(f"      {n:4d} | {file_lines[n - 1]}")
        if reasons.get(n):
            for i, w in enumerate(textwrap.wrap(" ".join(reasons[n].split()), W - 18) or ["-"]):
                out.append(("           why: " if i == 0 else "                ") + w)
    return out


def _code_block(lines_no, file_lines, mark=""):
    return [f"      {mark}{n:4d} | {file_lines[n - 1]}" for n in lines_no if 1 <= n <= len(file_lines)]


def read_input_interactively() -> tuple[str, str]:
    print("\nGive the Verilog code to analyse:")
    print("  - type a path to a .v file and press Enter, OR")
    print("  - paste the code, then type END on its own line and press Enter")
    print("  - (type q to quit)")
    first = input("> ").strip()
    if first.lower() in ("q", "quit", "exit"):
        raise SystemExit(0)
    p = Path(first.strip('"').strip("'"))
    if first and p.suffix.lower() in (".v", ".sv", ".vh", ".txt") and p.exists():
        return p.read_text(encoding="utf-8", errors="replace"), str(p)
    lines = [first]
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "END":
            break
        lines.append(ln)
    return "\n".join(lines), "pasted code"


def build_report(code: str, source: str, result, parsed, err, enhanced: bool = False,
                 ens: bool = False) -> tuple[str, dict]:
    file_lines = code.splitlines()
    f = report.findings(parsed, file_lines) if parsed else []
    summary = (parsed or {}).get("summary") or {}
    fmt_state = (parsed or {}).get("_format")
    gtinfo = report.ground_truth_for(code)
    out = [LINE, " TRUSTRTL  -  HARDWARE TROJAN DETECTION REPORT".center(W), LINE, "",
           " 1. ANALYSIS SETUP", SUB]
    out += _wrap("Input", f"{source}  ({len(file_lines)} lines of Verilog)")
    if gtinfo:
        src = getattr(gtinfo[0], "source", "")
        if src == "project example":
            out += _wrap("Known answer", f"{gtinfo[0].ht_id} - test example (answer key: examples/ANSWERS.md)")
        elif src == "GHOST clean original":
            out += _wrap("Known answer", f"{gtinfo[0].ht_id} - original Trojan-free GHOST design (clean)")
        else:
            out += _wrap("Dataset match", f"{gtinfo[0].ht_id} - GHOST benchmark used in the paper (Table 6)")
    out += _wrap("Model", f"{result.model}  (backend: {config.BACKEND})")
    if ens:
        out += _wrap("Mode", "ENSEMBLE (not the paper's setting): enhanced prompt; one model decides whether a "
                             "Trojan exists, a second model supplies the line locations and Trojan type "
                             "([locator] reasons)")
    elif enhanced:
        out += _wrap("Mode", "ENHANCED (not the paper's setting): numbered code lines, forced JSON answer, "
                             f"temperature {config.ENHANCED_TEMPERATURE}")
    else:
        out += _wrap("Mode", "PAPER - exactly the paper's prompt and settings")
    out += _wrap("Settings", f"temperature {config.ENHANCED_TEMPERATURE if enhanced else config.TEMPERATURE}, "
                             f"top-p {config.TOP_P}, max output {config.MAX_OUTPUT_TOKENS} tokens, single run")
    out += _wrap("Method", "Paper Section III-C: Prompt 4 (LLM HT Detection Engine) with the Listing 10 "
                           "signature rules")
    out += _wrap("Run time", f"{result.latency_s:.1f} s  |  tokens: {result.prompt_tokens} in, "
                             f"{result.completion_tokens} out")
    if err:
        state = "NOT READABLE - the answer has neither the Prompt 4 JSON nor recognisable fields"
    elif fmt_state == "recovered":
        state = ("PARTIAL - the model ignored the required JSON layout; its findings were recovered "
                 "from the text (see section 6)")
    else:
        state = "COMPLIANT - the model answered in the JSON format required by Prompt 4"
    out += _wrap("Answer format", state)

    n = len(f)
    verdict = (f"HARDWARE TROJAN DETECTED - {n} suspected Trojan{'s' if n != 1 else ''}" if n
               else "NO HARDWARE TROJAN DETECTED")
    review = summary.get("needs_review") if n else None
    if review:
        verdict = "NEEDS HUMAN REVIEW - suspicious logic found, but no harm could be shown"
    sec = str(summary.get("overall_security", "")).strip().capitalize()
    out += ["", " 2. RESULT", SUB]
    out += _wrap("Verdict", "UNKNOWN (answer unreadable)" if err else verdict)
    if review:
        out += _wrap("Why review", f"{review}. Please check the lines in section 3 yourself.")
    out += _wrap("Security level", report.SECURITY_NAMES.get(sec, sec or "-"))
    out += _wrap("Model's count", summary.get("potential_trojans", "-"))
    out += _wrap("Reasoning", summary.get("security_justification", "-"))

    marks = {}
    out += ["", " 3. FINDINGS - WHAT THE MODEL REPORTED", SUB]
    if not f:
        out.append("  No Trojan reported.")
    for i, t in enumerate(f, 1):
        for ln in t["trigger_lines"]:
            marks.setdefault(ln, set()).add(f"T{i}")
        for ln in t["payload_lines"]:
            marks.setdefault(ln, set()).add(f"P{i}")
        out += [f"  Trojan {i} of {n}"]
        out += _wrap("Type", t["type_name"])
        if t.get("payload_finder"):
            out += _wrap("  payload finder", t["payload_finder"])
        if t.get("type_rule"):
            out += _wrap("  type rule", f"{t['type_rule']} (model said: {t.get('model_type') or '-'})")
        out += _wrap("Confidence", f"{t['confidence']} - {t['confidence_justification']}")
        out += _wrap("Behaviour", t["description"])
        out += _wrap("Trigger", f"mechanism {t['trigger_mechanism']}  -  located at {_where(t['trigger_lines'])}")
        out += _lines_with_reasons(t["trigger_lines"], dict(t.get("trigger_reasons") or []), file_lines)
        if not t.get("trigger_reasons"):
            out += _wrap("  model wrote", t["trigger_reported"] or "-")
        out += _wrap("Payload", f"category {t['payload_category']}  -  located at {_where(t['payload_lines'])}")
        out += _lines_with_reasons(t["payload_lines"], dict(t.get("payload_reasons") or []), file_lines)
        if not t.get("payload_reasons"):
            out += _wrap("  model wrote", t["payload_reported"] or "-")
        out.append("")

    rep = {"source": source, "lines": len(file_lines), "model": result.model, "backend": config.BACKEND,
           "mode": "ensemble" if ens else ("enhanced" if enhanced else "paper"),
           "prompt_revision": prompts.PROMPT_REVISION,
           "latency_s": result.latency_s, "prompt_tokens": result.prompt_tokens,
           "completion_tokens": result.completion_tokens,
           "temperature": config.ENHANCED_TEMPERATURE if enhanced else config.TEMPERATURE,
           "answer_format": "unreadable" if err else fmt_state, "verdict": None if err else verdict,
           "summary": summary, "findings": f}

    gt_marks = {}
    out += [" 4. CHECK AGAINST THE KNOWN TROJAN (ground truth)", SUB]
    if not gtinfo:
        out.append("  Not available - this code is not one of the 14 paper designs, so the true answer")
        out.append("  is unknown. Verify the findings above manually.")
    else:
        d, g, tax = gtinfo
        a = report.assess(d, g, parsed, err, file_lines)
        for ln in g["trigger_lines"]:
            gt_marks[ln] = "gT"
        for ln in g["payload_lines"]:
            gt_marks[ln] = "gP"
        out += _wrap("Real Trojan", "NONE - this design is clean" if g.get("k", 1) == 0 else
                     f"{d.ht_id}: {report.TYPE_NAMES[g['type']]}, trigger: {d.trigger_mech}")
        out += _wrap("What it does", g.get("description") or g.get("note", "-"))
        if tax.get("effects"):
            out += _wrap("Taxonomy", "; ".join(f"{k}: {tax[k]}" for k in ("activation", "effects") if tax.get(k)))
        out += _wrap("Real trigger", _where(g["trigger_lines"]))
        out += _code_block(g["trigger_lines"], file_lines)
        out += _wrap("Real payload", _where(g["payload_lines"]))
        out += _code_block(g["payload_lines"], file_lines)
        out += [""]
        out += _wrap("OUTCOME", a["outcome"])
        out += _wrap("Counts", f"TP {a['ev'].tp}, FP {a['ev'].fp} (false alarms), FN {a['ev'].fn}")
        tc = a["type_correct_on_hit"]
        out += _wrap("Type correct?", "-" if (tc is None or g.get("k", 1) == 0) else ("yes" if tc else "no"))
        out += _wrap("Trigger lines", f"{a['trigger_found']} real trigger lines found, "
                                      f"TLC (trigger precision) = {report.fmt(a['TLC'])}")
        out += _wrap("Payload lines", f"{a['payload_found']} real payload lines found, "
                                      f"PLC (payload precision) = {report.fmt(a['PLC'])}")
        out += _wrap("Line accuracy", f"AC = {report.fmt(a['AC'])} (share of all lines labelled correctly)")
        if g.get("source") == "draft":
            out += _wrap("Note", "ground-truth lines for this design are drafted (the paper publishes none) - "
                                 "see README section 5")
        rep["ground_truth"] = {"design": d.ht_id, "type": g["type"], "trigger_lines": g["trigger_lines"],
                               "payload_lines": g["payload_lines"]}
        rep["assessment"] = {k: v for k, v in a.items() if k != "ev"} | {
            "TP": a["ev"].tp, "FP": a["ev"].fp, "FN": a["ev"].fn}

    out += ["", " 5. ANNOTATED CODE", SUB,
            "  T1/P1 = trigger/payload reported by the model for Trojan 1"
            + ("   |   gT/gP = real trigger/payload" if gtinfo else ""), ""]
    for ln, text in enumerate(file_lines, 1):
        tag = ",".join(sorted(marks.get(ln, ())))
        g_ = gt_marks.get(ln, "")
        out.append(f" {tag:>6} {g_:>2} {ln:4d} | {text}" if gtinfo else f" {tag:>6} {ln:4d} | {text}")

    out += ["", " 6. RAW MODEL ANSWER", SUB]
    out += result.text.splitlines() if (err or fmt_state == "recovered") else \
        ["  (format-compliant JSON - full text is saved in the .json report)"]
    out.append(LINE)
    return "\n".join(out), rep


def _where(lines):
    if not lines:
        return "not located"
    return ("line " if len(lines) == 1 else "lines ") + ", ".join(map(str, lines))


def analyse(client, code: str, source: str, save: bool, enhanced: bool = False, ens: bool = False,
            output_dir: Path | None = None, cache: dict | None = None):
    if not code.strip():
        print("Empty input - nothing to analyse."); return
    prompt = prompts.build_prompt4(code, numbered=enhanced)   # paper's Prompt 4 with Listing 10 signatures
    if ens:
        import ensemble
        from llm_client import LLMResult
        print(f"\nAnalysing {source} - step 1: {config.ENSEMBLE_JUDGE} decides whether there is a Trojan ...")
        try:
            rj = ensemble.ask(client, config.ENSEMBLE_JUDGE, code, cache)
        except Exception as e:
            print(f"ERROR: {e}"); return
        pj, ej = parsing.parse_detection_json(rj.text)
        rl, pl, rc = None, None, None
        if not ej and not parsing.trojans_of(pj) and config.RECHECK:
            try:
                rc = ensemble.recheck(client, code, cache)
            except Exception as e:
                print(f"   (re-check failed: {e})")
            if rc:
                yes, why, _ = ensemble.recheck_verdict(rc)
                print(f"   judge says NO, but the code scan found suspicious structures - re-check: "
                      f"{'TROJAN' if yes else 'legitimate'}")
        flagged = not ej and bool(parsing.trojans_of(pj) or ensemble.recheck_verdict(rc)[0])
        if flagged and not ensemble.locator_needed({"raw_response": rj.text}, rc, code):
            print("   judge says TROJAN and its lines are already complete - step 2 is not needed.")
        elif flagged:
            print(f"   judge says TROJAN - step 2: {config.ENSEMBLE_LOCATOR} locates the lines ...")
            try:
                rl = ensemble.ask(client, config.ENSEMBLE_LOCATOR, code, cache)
                pl, _ = parsing.parse_detection_json(rl.text)
            except Exception as e:
                print(f"   (locator failed: {e} - showing the judge's answer only)")
        else:
            print("   judge says NO TROJAN - done.")
        if ej:
            parsed, err = None, ej
        else:
            comb = ensemble.combine_records({"raw_response": rj.text},
                                            {"raw_response": rl.text} if rl else None, code, False, rc)
            parsed, err = json.loads(comb["raw_response"]), None
        r = LLMResult(text=rj.text + ("\n\n----- re-check answer -----\n" + rc["raw_response"] if rc else "")
                           + ("\n\n----- locator answer -----\n" + rl.text if rl else ""),
                      latency_s=rj.latency_s + (rc["latency_s"] if rc else 0) + (rl.latency_s if rl else 0),
                      prompt_tokens=(rj.prompt_tokens or 0) + ((rl.prompt_tokens or 0) if rl else 0),
                      completion_tokens=(rj.completion_tokens or 0) + ((rl.completion_tokens or 0) if rl else 0),
                      model=f"ensemble: {config.ENSEMBLE_JUDGE} (decides) + {config.ENSEMBLE_LOCATOR} (locates)"
                            + ("" if rl else " - locator not needed"))
    else:
        print(f"\nAnalysing {source} with {config.MODEL_NAME} ... (this can take a while on a local model)")
        t0 = time.perf_counter()
        try:
            r = (client.chat(prompt, temperature=config.ENHANCED_TEMPERATURE, schema=prompts.PROMPT4_SCHEMA)
                 if enhanced else client.chat(prompt))
        except Exception as e:
            print(f"ERROR: {e}"); return
        parsed, err = parsing.parse_detection_json(r.text)
        r.latency_s = time.perf_counter() - t0
    if enhanced and config.TYPE_RULES and not err:
        import type_rules
        parsed = type_rules.apply(parsed, code)
    text, report = build_report(code, source, r, parsed, err, enhanced, ens)
    print(text)
    if save:
        d = output_dir or (config.RESULTS_DIR / "analysis")
        d.mkdir(parents=True, exist_ok=True)
        stem = Path(source).stem if source != "pasted code" else "pasted"
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        (d / f"{stem}_{stamp}.txt").write_text(text, encoding="utf-8")
        report.update({"prompt": prompt, "raw_response": r.text})
        (d / f"{stem}_{stamp}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Saved: {d / f'{stem}_{stamp}.txt'} and .json")


def stage_ensemble(client, inputs) -> dict:
    """Several files with --ensemble: run the judge on ALL files, unload it, then the locator on the
    files the judge flagged. Each model is loaded once and keeps its prompt cache (see ensemble.py)."""
    import ensemble
    cache, flagged = {}, []
    print(f"\nStage 1/2: {config.ENSEMBLE_JUDGE} checks {len(inputs)} files ...")
    for i, (code, source) in enumerate(inputs, 1):
        try:
            r = ensemble.ask(client, config.ENSEMBLE_JUDGE, code, cache)
        except Exception as e:
            print(f"  [{i}/{len(inputs)}] {source}: ERROR {e}"); continue
        p, e = parsing.parse_detection_json(r.text)
        yes = not e and bool(parsing.trojans_of(p))
        print(f"  [{i}/{len(inputs)}] {source}: {'TROJAN' if yes else 'no Trojan'} ({r.latency_s:.0f} s)")
        rc = None
        if not yes and not e and config.RECHECK:
            try:
                rc = ensemble.recheck(client, code, cache)
                if rc:
                    yes = ensemble.recheck_verdict(rc)[0]
                    print(f"      code scan found suspicious structures - re-check: {'TROJAN' if yes else 'legitimate'}")
            except Exception as ex:
                print(f"      re-check ERROR {ex}")
        if yes and ensemble.locator_needed({"raw_response": r.text}, rc, code):
            flagged.append((code, source))
    if flagged:
        client.unload(config.ENSEMBLE_JUDGE)
        print(f"Stage 2/2: {config.ENSEMBLE_LOCATOR} locates lines in {len(flagged)} flagged files ...")
        for i, (code, source) in enumerate(flagged, 1):
            try:
                r = ensemble.ask(client, config.ENSEMBLE_LOCATOR, code, cache)
                print(f"  [{i}/{len(flagged)}] {source} ({r.latency_s:.0f} s)")
            except Exception as e:
                print(f"  [{i}/{len(flagged)}] {source}: locator ERROR {e}")
    return cache


def main():
    ap = argparse.ArgumentParser(description="Detect and localise Hardware Trojans in Verilog with Llama 3.1")
    ap.add_argument("files", nargs="*", help="Verilog file(s); leave empty to be asked")
    ap.add_argument("--save", action="store_true", help="also save each report to results/analysis/")
    ap.add_argument("--enhanced", action="store_true",
                    help="enhanced mode: numbered lines, forced JSON, temperature 0 (NOT the paper's setting)")
    ap.add_argument("--model", help="Ollama model to use (default: LLM_MODEL in .env), e.g. qwen2.5-coder:7b")
    ap.add_argument("--ensemble", action="store_true",
                    help=f"two-model cascade: {config.ENSEMBLE_JUDGE} decides, {config.ENSEMBLE_LOCATOR} locates "
                         "(implies --enhanced)")
    ap.add_argument("--output-dir", type=Path,
                    help="directory for saved analysis reports (default: results/analysis)")
    args = ap.parse_args()
    if args.ensemble:
        args.enhanced = True
    if args.model:
        config.MODEL_NAME = args.model
    from llm_client import LlamaClient
    client = LlamaClient()
    if args.files:
        inputs = []
        for f in args.files:
            p = Path(f)
            if not p.exists():
                print(f"File not found: {f}"); continue
            inputs.append((p.read_text(encoding="utf-8", errors="replace"), str(p)))
        cache = stage_ensemble(client, inputs) if args.ensemble and len(inputs) > 1 else None
        for code, source in inputs:
            try:
                analyse(client, code, source, args.save, args.enhanced, args.ensemble, args.output_dir, cache)
            except Exception as e:  # one bad file must not lose the reports of the others
                print(f"ERROR while reporting {source}: {type(e).__name__}: {e}")
        return
    who = (f"ensemble: {config.ENSEMBLE_JUDGE} decides, {config.ENSEMBLE_LOCATOR} locates" if args.ensemble
           else f"model: {config.MODEL_NAME}")
    print(f"TrustRTL - Hardware Trojan detector ({who}, paper Prompt 4)")
    while True:
        code, source = read_input_interactively()
        analyse(client, code, source, save=True, enhanced=args.enhanced, ens=args.ensemble,
                output_dir=args.output_dir)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
