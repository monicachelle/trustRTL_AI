"""
LLM HT Detection Engine (Section III-C, Fig. 1 bottom) with Llama 3.1.

  python detect.py --scenario baseline            # 14 original GHOST designs (Table 7)
  python detect.py --scenario perturbed           # 14 perturbed designs     (Table 8)
  python detect.py --scenario baseline --designs SRAM-HT110 UART-HT200

One request per design (Section VI-A: single-run evaluation). Existing results are not
re-queried unless --overwrite is given, so a run is never silently repeated.
"""
import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import config
import parsing
import prompts
from dataset import BY_ID, DESIGNS, check_dataset, read_code


def input_file(scenario: str, d):
    if scenario == "baseline":
        return d.cleaned_path
    return config.PERTURBED_DIR / f"{d.ht_id}.v"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=["baseline", "perturbed"], required=True)
    ap.add_argument("--designs", nargs="*", help="subset of HT IDs (default: all 14)")
    ap.add_argument("--signatures", help="JSON file with your own merged signature DB "
                                         "(default: Listing 10 rules, as used in the paper)")
    ap.add_argument("--overwrite", action="store_true", help="re-query designs that already have a result")
    ap.add_argument("--include-unverified", action="store_true",
                    help="perturbed scenario: also run designs whose equivalence check was NOT_SIMULATABLE")
    ap.add_argument("--enhanced", action="store_true",
                    help="enhanced mode (numbered lines, forced JSON, temperature 0) - NOT the paper's setting")
    ap.add_argument("--output-dir", type=Path,
                    help="directory for this run's detection results (default: new results/evolution run)")
    a = ap.parse_args()
    if a.output_dir:
        output_root = a.output_dir
    else:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        output_root = config.RESULTS_DIR / "evolution" / f"detection_{a.scenario}_{stamp}"
    run(a.scenario, a.designs, a.signatures, a.overwrite, a.include_unverified, a.enhanced, output_root)


def results_dir(scenario: str, enhanced: bool = False, output_root: Path | None = None):
    return (output_root or config.RESULTS_DIR) / (scenario + ("_enhanced" if enhanced else ""))


def run(scenario, design_ids=None, signatures=None, overwrite=False, include_unverified=False, enhanced=False,
        output_root: Path | None = None):
    from types import SimpleNamespace
    args = SimpleNamespace(scenario=scenario, designs=design_ids, signatures=signatures,
                           overwrite=overwrite, include_unverified=include_unverified)
    if args.scenario == "baseline":
        missing = check_dataset()
        if missing:
            raise SystemExit("GHOST dataset not found / incomplete. First missing file:\n  " + missing[0] +
                             "\nRun:  python get_dataset.py")

    sig_text = None
    if args.signatures:
        sig_text = open(args.signatures, encoding="utf-8").read()

    manifest = {}
    if args.scenario == "perturbed":
        mpath = config.PERTURBED_DIR / "manifest.json"
        if not mpath.exists():
            raise SystemExit("perturbed/manifest.json not found - run  python perturb.py  first.")
        manifest = json.loads(mpath.read_text())

    from llm_client import LlamaClient
    client = LlamaClient()
    out_dir = results_dir(args.scenario, enhanced, output_root)
    out_dir.mkdir(parents=True, exist_ok=True)

    designs = [BY_ID[i] for i in args.designs] if args.designs else DESIGNS
    for idx, d in enumerate(designs, 1):
        print(f"[{idx}/{len(designs)}] {d.ht_id} ...", flush=True)
        out = out_dir / f"{d.ht_id}.json"
        if out.exists() and not args.overwrite:
            print(f"[skip] {d.ht_id}: result exists ({out.name}); use --overwrite to re-query")
            continue
        if args.scenario == "perturbed":
            st = manifest.get(d.ht_id, {}).get("status")
            if st != "PASS" and not (st == "NOT_SIMULATABLE" and args.include_unverified):
                print(f"[excluded] {d.ht_id}: equivalence status = {st}")
                continue
        src = input_file(args.scenario, d)
        code = read_code(src)
        prompt = prompts.build_prompt4(code, sig_text, numbered=enhanced)

        t0 = time.perf_counter()
        try:
            r = (client.chat(prompt, temperature=config.ENHANCED_TEMPERATURE, schema=prompts.PROMPT4_SCHEMA)
                 if enhanced else client.chat(prompt))
        except Exception as e:  # API errors are reported, not hidden
            print(f"[error] {d.ht_id}: {type(e).__name__}: {e}")
            continue
        parsed, err = parsing.parse_detection_json(r.text)
        total = time.perf_counter() - t0   # Table 10: API latency + result-extraction time

        rec = {
            "ht_id": d.ht_id, "scenario": args.scenario, "input_file": str(src),
            "input_sha256": hashlib.sha256(code.encode()).hexdigest(),
            "model_requested": config.MODEL_NAME, "model_returned": r.model, "backend": config.BACKEND,
            "mode": "enhanced" if enhanced else "paper",
            "temperature": config.ENHANCED_TEMPERATURE if enhanced else config.TEMPERATURE,
            "top_p": config.TOP_P, "max_tokens": config.MAX_OUTPUT_TOKENS,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "latency_s": total, "api_latency_s": r.latency_s,
            "prompt_tokens": r.prompt_tokens, "completion_tokens": r.completion_tokens,
            "signatures": "custom:" + args.signatures if args.signatures else "Listing 10",
            "prompt": prompt, "raw_response": r.text, "parsed": parsed, "parse_error": err,
        }
        out.write_text(json.dumps(rec, indent=2))
        n = len(parsing.trojans_of(parsed))
        print(f"[done] {d.ht_id}: {n} trojan(s) reported, {total:.2f}s"
              + (f"  PARSE ERROR: {err}" if err else ""))


if __name__ == "__main__":
    main()
