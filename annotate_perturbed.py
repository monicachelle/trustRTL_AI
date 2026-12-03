"""
Draft ground truth for the perturbed designs (needed for TLC/PLC/AC/TCCA in Table 8).

The paper does not describe how trigger/payload lines were labelled in the perturbed
files. This helper carries the baseline labels over automatically (apply the LLM's
"Variable renaming" list, then text-match the lines) and writes
ground_truth/perturbed_gt.json with "needs_review": true. ALWAYS open the printed
listing / the JSON and correct it by hand before running evaluate.py - restructuring can
move or split lines in ways a text match cannot follow.

  python annotate_perturbed.py            # draft + print review listing
  python annotate_perturbed.py --show     # only print the listing of the current JSON
"""
import argparse
import json
import re

import config
import parsing
from dataset import BY_ID, read_lines


def apply_renames(line: str, renames: dict[str, str]) -> str:
    for a, b in sorted(renames.items(), key=lambda x: -len(x[0])):
        line = re.sub(rf"\b{re.escape(a)}\b", b, line)
    return line


def show(gt: dict):
    for hid, g in gt.items():
        if hid.startswith("_"):
            continue
        lines = read_lines(config.PERTURBED_DIR / f"{hid}.v")
        print(f"\n===== {hid} (type {g['type']})  needs_review={g.get('needs_review')} =====")
        T, P = set(g["trigger_lines"]), set(g["payload_lines"])
        for i, l in enumerate(lines, 1):
            tag = "T" if i in T else ("P" if i in P else " ")
            print(f"{tag} {i:4d} | {l}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args()
    out_path = config.GT_DIR / "perturbed_gt.json"
    if args.show:
        show(json.loads(out_path.read_text())); return

    base = json.loads((config.GT_DIR / "baseline_gt.json").read_text())
    manifest = json.loads((config.PERTURBED_DIR / "manifest.json").read_text())
    out = {"_info": {"file": "1-based line numbers in perturbed/<HT-ID>.v",
                     "warning": "AUTO-DRAFTED - review every entry and set needs_review to false"}}
    for hid, m in manifest.items():
        if m.get("status") not in ("PASS", "NOT_SIMULATABLE"):
            continue
        plines = read_lines(config.PERTURBED_DIR / f"{hid}.v")
        b, ren = base[hid], m.get("renames", {})
        trig_src = [apply_renames(t, ren) for t in b["trigger_text"].values()]
        pay_src = [apply_renames(t, ren) for t in b["payload_text"].values()]
        trig = parsing.map_code_to_lines("\n".join(trig_src), plines, mode="text")
        pay = [x for x in parsing.map_code_to_lines("\n".join(pay_src), plines, mode="text") if x not in trig]
        out[hid] = {"type": b["type"], "k": 1, "needs_review": True, "renames_used": ren,
                    "trigger_lines": trig, "payload_lines": pay,
                    "unmatched_baseline_trigger": len(trig_src) - len(trig),
                    "unmatched_baseline_payload": len(pay_src) - len(pay)}
        print(f"{hid}: trigger {trig}  payload {pay}  (renames: {len(ren)})")
    out_path.write_text(json.dumps(out, indent=2))
    print(f"\nwrote {out_path}  ->  REVIEW IT (python annotate_perturbed.py --show)")


if __name__ == "__main__":
    main()
