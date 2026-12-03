"""
HT Signature Generation Engine (Section III-A, Fig. 1 top) - OPTIONAL.

The detection results in Tables 7/8 use the final signature rules of Listing 10, which
detect.py already uses by default. Run this only if you also want to regenerate
signatures from Trust-Hub yourself.

Paper inputs: 35 Trust-Hub designs (21 AES-128 T100-T2100, 10 RS232 T200-T901,
4 PIC16F84 T100-T400) -> 52 initial candidate signatures. You must download them from
https://trust-hub.org/#/benchmarks/chip-level-trojan (account needed) and list them in a
manifest JSON:
  [{"name": "RS232-T300", "clean": "path/clean.v", "trojan": "path/trojan.v",
    "metadata": "path/RS232-T300.pdf"}, ...]

  python signature_engine.py extract --manifest trusthub_manifest.json   # Step 1.1 (Prompt 1)
  python signature_engine.py merge                                      # Step 1.2 (Prompt 2)
  python detect.py --scenario baseline --signatures signatures/merged.txt --overwrite

Step 1.3 (validation & ranking) is NOT implemented: the paper gives no validation split,
no weighting formula and no ranking rule, so any implementation would be invented.
"""
import argparse
import json
from pathlib import Path

import config
import parsing
import prompts

SIG_DIR = config.ROOT / "signatures"


def read_any(path: str) -> str:
    p = Path(path)
    if p.suffix.lower() == ".pdf":
        from pypdf import PdfReader
        return "\n".join(page.extract_text() or "" for page in PdfReader(str(p)).pages)
    return p.read_text(encoding="utf-8", errors="replace")


def first_json(text: str):
    import re
    dec = json.JSONDecoder()
    for m in re.finditer(r"\{", text):
        try:
            obj, _ = dec.raw_decode(parsing._lenient(text[m.start():]))
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    return None


def extract(manifest: str):
    from llm_client import LlamaClient
    client = LlamaClient()
    (SIG_DIR / "raw").mkdir(parents=True, exist_ok=True)
    allsig = []
    for item in json.loads(Path(manifest).read_text()):
        out = SIG_DIR / "raw" / f"{item['name']}.json"
        if out.exists():
            rec = json.loads(out.read_text())
        else:
            r = client.chat(prompts.build_prompt1(read_any(item["clean"]), read_any(item["trojan"]),
                                                  read_any(item["metadata"])))
            rec = {"name": item["name"], "raw_response": r.text, "parsed": first_json(r.text)}
            out.write_text(json.dumps(rec, indent=2))
        p = rec.get("parsed") or {}
        n = len(p.get("trigger_patterns", [])) + len(p.get("payload_patterns", []))
        print(f"{item['name']}: {n} candidate signatures")
        if p:
            allsig.append({"design": item["name"], **p})
    (SIG_DIR / "raw_all.json").write_text(json.dumps(allsig, indent=2))
    total = sum(len(s.get("trigger_patterns", [])) + len(s.get("payload_patterns", [])) for s in allsig)
    print(f"\n{total} initial candidate signatures (paper: 52 from 35 designs) -> signatures/raw_all.json")


def merge():
    from llm_client import LlamaClient
    client = LlamaClient()
    raw = (SIG_DIR / "raw_all.json").read_text()
    r = client.chat(prompts.build_prompt2(raw))
    (SIG_DIR / "merged_response.txt").write_text(r.text)
    obj = first_json(r.text)
    text = json.dumps(obj, indent=2) if obj else r.text
    (SIG_DIR / "merged.txt").write_text(text)
    print("merged signature database -> signatures/merged.txt (inserted verbatim into Prompt 4 with --signatures)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract"); e.add_argument("--manifest", required=True)
    sub.add_parser("merge")
    a = ap.parse_args()
    extract(a.manifest) if a.cmd == "extract" else merge()
