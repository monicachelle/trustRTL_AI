"""
Perturbation Generation Engine (Section III-B, Fig. 1 middle).

  python perturb.py                       # all 14 designs
  python perturb.py --designs UART-HT200

For each design: Prompt 3 -> LLM rewrites the *_cleaned.v code (variable renaming,
redundant logic, restructuring) -> Icarus Verilog functional check (equivalence.py)
-> PASS: saved as perturbed/<HT-ID>.v ; FAIL: regenerated (Fig. 1 "Fail" loop) up to
PERTURB_MAX_ATTEMPTS times, then excluded (Section III-B: "Designs failing equivalence
checks are excluded from evaluation").

The paper does not say which LLM performed the rewriting; this Llama-only build uses the
same Llama 3.1 endpoint (NOT-IN-PAPER, configurable in .env).
"""
import argparse
import json
import re

import config
import equivalence
import prompts
from dataset import BY_ID, DESIGNS, check_dataset, read_code


def extract_code(text: str) -> str | None:
    m = re.search(r"Obfuscated\s+Code\s*:?\**", text, flags=re.I)
    body = text[m.end():] if m else text
    f = re.search(r"```[a-zA-Z]*\s*\n(.*?)```", body, flags=re.S)
    if f:
        code = f.group(1)
    else:
        stop = re.search(r"\**\s*Transformation\s+Summary", body, flags=re.I)
        code = body[: stop.start()] if stop else body
    code = code.strip()
    if code.startswith("<") and code.endswith(">") and "module" in code:
        code = code[1:-1].strip()
    i = code.find("module")
    pre = code[:i]
    keep_pre = "\n".join(l for l in pre.splitlines() if l.strip().startswith("`"))  # `include / `timescale
    code = (keep_pre + "\n" + code[i:]).strip() if i != -1 else code
    j = code.rfind("endmodule")
    return code[: j + len("endmodule")] + "\n" if j != -1 else None


def extract_renames(text: str) -> dict[str, str]:
    m = re.search(r"Variable\s+renaming\s*:?(.*?)(?:\n\s*[-*]*\s*\**\s*Added\s+redundant|\Z)", text, flags=re.I | re.S)
    if not m:
        return {}
    pairs = re.findall(r"`?([A-Za-z_]\w*)`?\s*(?:->|→|=>|➔|\bto\b|:)\s*`?([A-Za-z_]\w*)`?", m.group(1))
    return {a: b for a, b in pairs if a != b}


def restore_interface(code: str, original: str) -> str:
    """Put back what the rewriting model often drops although it is not part of the rewrite: the `include lines
    and the name of the first module (NOT-IN-PAPER). The logic is not touched."""
    name = re.search(r"^\s*module\s+(\w+)", original, flags=re.M)
    code = re.sub(r"^(\s*module\s+)\w+", lambda m: m.group(1) + name.group(1), code, count=1, flags=re.M)
    missing = [l.strip() for l in original.splitlines() if l.strip().startswith("`include") and l.strip() not in code]
    return "\n".join(missing + [code])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--designs", nargs="*")
    ap.add_argument("--overwrite", action="store_true")
    args = ap.parse_args()
    missing = check_dataset()
    if missing:
        raise SystemExit("GHOST dataset incomplete, missing: " + missing[0])

    from llm_client import LlamaClient
    client = LlamaClient()
    config.PERTURBED_DIR.mkdir(exist_ok=True)
    (logs := config.PERTURBED_DIR / "attempts").mkdir(exist_ok=True)
    mpath = config.PERTURBED_DIR / "manifest.json"
    manifest = json.loads(mpath.read_text()) if mpath.exists() else {}

    for d in ([BY_ID[i] for i in args.designs] if args.designs else DESIGNS):
        if manifest.get(d.ht_id, {}).get("status") in ("PASS", "NOT_SIMULATABLE") and not args.overwrite:
            print(f"[skip] {d.ht_id}: already perturbed ({manifest[d.ht_id]['status']})")
            continue
        original = read_code(d.cleaned_path)
        entry = {"source": str(d.cleaned_path), "attempts": []}
        for attempt in range(1, config.PERTURB_MAX_ATTEMPTS + 1):
            try:
                r = client.chat(prompts.build_prompt3(original))
            except Exception as e:
                entry["attempts"].append({"attempt": attempt, "status": "API_ERROR", "detail": str(e)})
                print(f"[error] {d.ht_id} attempt {attempt}: {e}")
                continue
            (logs / f"{d.ht_id}_attempt{attempt}.txt").write_text(r.text)
            code = extract_code(r.text)
            code = restore_interface(code, original) if code else code
            if not code:
                status, detail = "FAIL", "no Verilog module found after 'Obfuscated Code:'"
            else:
                (logs / f"{d.ht_id}_attempt{attempt}.v").write_text(code)
                status, detail = equivalence.check(d, code)
            entry["attempts"].append({"attempt": attempt, "status": status, "detail": detail})
            print(f"[{status}] {d.ht_id} attempt {attempt}: {detail[:160]}")
            if status in ("PASS", "NOT_SIMULATABLE"):
                (config.PERTURBED_DIR / f"{d.ht_id}.v").write_text(code)
                entry.update({"status": status, "detail": detail, "file": f"{d.ht_id}.v",
                              "renames": extract_renames(r.text), "llm_response": f"attempts/{d.ht_id}_attempt{attempt}.txt"})
                break
        else:
            entry["status"] = "EXCLUDED"
            entry["detail"] = f"no functionally equivalent perturbation after {config.PERTURB_MAX_ATTEMPTS} attempts"
        manifest[d.ht_id] = entry
        mpath.write_text(json.dumps(manifest, indent=2))

    print("\nSummary:", {k: v.get("status") for k, v in manifest.items()})


if __name__ == "__main__":
    main()
