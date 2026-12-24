"""Run the default ensemble on the usable perturbed designs (key: ground_truth/perturbed_gt.json).
  python results/evolution/run_perturbed_test.py --ensemble --output-dir results/evolution/perturbed_test
"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import config, run_accuracy, suite
from dataset import BY_ID, read_code


def items():
    out = []
    for h, g in json.loads((config.GT_DIR / "perturbed_gt.json").read_text(encoding="utf-8")).items():
        if h.startswith("_"):
            continue
        d = BY_ID[h]
        it = suite._item(h, config.PERTURBED_DIR / f"{h}.v", g, d.ip, d.trigger_mech, "GHOST (paper)")
        it.design.dir, it.design.cleaned = d.cleaned_path.parent, d.cleaned_path.name  # taxonomy text of the original
        it.lines = len(read_code(it.path).splitlines())
        out.append(it)
    return out


suite.items = items
if __name__ == "__main__":
    run_accuracy.main()
