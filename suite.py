"""
The accuracy test set: every file with a KNOWN answer, both infected and clean.

  * 14 GHOST HT-infected designs of the paper (Table 6)          - infected
  *  5 GHOST Trojan-free originals (sram, aes_128, round, uart_rx, uart_tx) - clean
  *  examples/*.v written for this project (answer key in ground_truth/examples_gt.json)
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
                        cleaned_path=path, cleaned=path.name)
    return SimpleNamespace(id=id_, path=path, gt=gt, design=d, source=source, infected=gt.get("k", 1) > 0)


def items():
    out = []
    base = json.loads((config.GT_DIR / "baseline_gt.json").read_text(encoding="utf-8"))
    for d in DESIGNS:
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
