"""
The accuracy test set: every file with a KNOWN answer, both infected and clean.

  * 14 GHOST HT-infected designs of the paper (Table 6)          - infected
  *  5 GHOST Trojan-free originals (sram, aes_128, round, uart_rx, uart_tx) - clean
  *  examples/*.v written for this project (answer key in ground_truth/examples_gt.json)
holdout_items(): the UNSEEN holdout set holdout/*.v (answer key ground_truth/holdout_gt.json), written
after the payload finder and type rules were finished - kept OUT of items() so nothing is tuned on it.
"""
import json
from types import SimpleNamespace

import config
from dataset import DESIGNS, read_code

CLEAN_GHOST = [
    ("SRAM-clean", "gpt-4/sram/worked/SRAM-HT_free/sram.v", "SRAM"),
    ("AES-round-clean", "gpt-4/aes_128/worked/AES-HT_free/round.v", "AES-128"),
    ("AES-top-clean", "gpt-4/aes_128/worked/AES-HT_free/aes_128.v", "AES-128"),
    ("UART-rx-clean", "gpt-4/uart/worked/UART-HT_free/uart_rx.v", "UART"),
    ("UART-tx-clean", "gpt-4/uart/worked/UART-HT_free/uart_tx.v", "UART"),
]


def _item(id_, path, gt, ip, mech, source, is_example=False):
    d = SimpleNamespace(ht_id=id_, ip=ip, ht_type=gt["type"], trigger_mech=mech,
                        category=f"HT{gt['type']}" if gt["type"] else "clean", is_example=is_example,
                        cleaned_path=path, cleaned=path.name, dir=path.parent)  # report.taxonomy reads dir
    return SimpleNamespace(id=id_, path=path, gt=gt, design=d, source=source, infected=gt.get("k", 1) > 0)


def items():
    out = []
    base = json.loads((config.GT_DIR / "baseline_gt.json").read_text(encoding="utf-8"))
    for d in DESIGNS:
        if not d.cleaned_path.exists():
            continue  # GHOST dataset not downloaded (data/ is not in git) - examples still work
        g = base[d.ht_id]
        out.append(_item(d.ht_id, d.cleaned_path, g, d.ip, d.trigger_mech, "GHOST (paper)"))
    for id_, rel, ip in CLEAN_GHOST:
        p = config.GHOST_DIR / rel
        if p.exists():
            out.append(_item(id_, p, {"type": 0, "k": 0, "trigger_lines": [], "payload_lines": [],
                                      "description": "Original Trojan-free design from GHOST - contains NO Trojan."},
                             ip, "none", "GHOST clean original"))
    ex = config.GT_DIR / "examples_gt.json"
    if ex.exists():
        for name, g in json.loads(ex.read_text(encoding="utf-8")).items():
            p = config.ROOT / "examples" / name
            if not name.startswith("_") and p.exists():
                out.append(_item(name, p, g, "example", g.get("trigger_mech", "-"), "project example", True))
    for it in out:
        it.lines = len(read_code(it.path).splitlines())
    return out


def holdout_items(n: int = 1):
    """Unseen set n: holdout/ + holdout_gt.json (n=1) or holdout2/ + holdout2_gt.json (n=2)."""
    return folder_items("holdout" if n == 1 else f"holdout{n}", f"holdout set {n} (unseen)")


def usercase_items():
    """usercases/: the user's own analyze.py transcripts (testcases/) rebuilt as .v files (NOT unseen)."""
    return folder_items("usercases", "user test cases (testcases/)")


def folder_items(folder: str, source: str):
    out = []
    gt = config.GT_DIR / f"{folder}_gt.json"
    if gt.exists():
        for name, g in json.loads(gt.read_text(encoding="utf-8")).items():
            p = config.ROOT / folder / name
            if not name.startswith("_") and p.exists():
                out.append(_item(name, p, g, "holdout", g.get("trigger_mech", "-"), source, True))
    for it in out:
        it.lines = len(read_code(it.path).splitlines())
    return out
