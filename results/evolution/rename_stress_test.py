"""Do the type rules survive renaming? Renames every internal signal (not ports) of every infected test file to
a meaningless name, applies the same renaming to the SAVED model answer, and grades it. No model is run.
  python results/evolution/rename_stress_test.py [folder with other rule modules]
"""
import copy, glob, json, os, random, re, sys, tempfile
from pathlib import Path
root = Path(__file__).resolve().parents[2]
sys.path[:0] = sys.argv[1:2] + [str(root)]
import type_rules as tr, type_behaviour, payload_finder, run_accuracy, suite
from dataset import read_code

os.chdir(root)
KW = {"reg", "wire", "logic", "integer", "signed", "input", "output", "inout", "initial", "begin", "end"}


def names(code):
    text = "\n".join(tr._strip(l) for l in code.splitlines())
    def decl(kinds):
        s = set()
        for d in re.findall(rf"^\s*(?:{kinds})\b([^;)]*)", text, re.M):
            for item in re.sub(r"\[[^\]]*\]", " ", d).split(","):
                ids = [x for x in re.findall(tr.ID, item.split("=")[0]) if x not in KW]
                s |= set(ids[-1:])
        return s
    ports = decl("input|output|inout")
    for head in re.findall(r"\bmodule\s+\w+[^;]*;", text):
        ports |= set(re.findall(tr.ID, head))
    return sorted(decl("reg|wire|logic") - ports)


sets = [("live_suite_20261223", suite.items())] + [
    ("final_holdout5" if n == 5 else f"final_tb_set{n}", suite.holdout_items(n)) for n in range(1, 6)] + [
    ("final_usercases", suite.usercase_items())]
tot = {}
for d, its in sets:
    e = Path(glob.glob(f"results/evolution/{d}/accuracy/ens*_recheck")[0])
    for it in its:
        p = e / f"{it.id}.json"
        if not it.infected or not p.exists():
            continue
        rec = json.loads(p.read_text(encoding="utf-8")); g0 = run_accuracy.grade(it, rec)
        if not g0["detected"]:
            continue
        code = read_code(it.path); rnd = random.Random(it.id)
        ren = {n: "".join(rnd.choice("bcdfghjklmnpqrstvwxz") for _ in range(6)) for n in names(code)}
        sub = lambda s: re.sub(tr.ID, lambda m: ren.get(m.group(0), m.group(0)), s)
        with tempfile.TemporaryDirectory() as tmp:
            q = Path(tmp) / Path(it.path).name; q.write_text(sub(code), encoding="utf-8")
            it2 = copy.copy(it); it2.path = q; it2.design = copy.copy(it.design); it2.design.cleaned_path = q
            rec2 = dict(rec); rec2["raw_response"] = sub(rec["raw_response"].replace("\\n", " \\n ").replace("\\t", " \\t "))
            try: g1 = run_accuracy.grade(it2, rec2)
            except Exception as ex: print(d, it.id, "ERROR", repr(ex)); continue
        t = tot.setdefault(d, [0, 0, 0, 0, 0]); t[0] += 1
        t[1] += bool(g0["type_correct"]); t[2] += bool(g1["type_correct"]); t[3] += bool(g0["payload_localized"]); t[4] += bool(g1["payload_localized"])
        if bool(g0["type_correct"]) != bool(g1["type_correct"]) or not g1["payload_localized"]: print("  ", d, it.id, "type", g0["type_correct"], "->", g1["type_correct"], "payload", g0["payload_localized"], "->", g1["payload_localized"])
print("rules:", tr.__file__)
for d, t in list(tot.items()) + [("TOTAL", [sum(x) for x in zip(*tot.values())])]:
    print(f"{d:24s} detected {t[0]:2d} | type right {t[1]:2d} -> renamed {t[2]:2d} | payload found {t[3]:2d} -> renamed {t[4]:2d}")
