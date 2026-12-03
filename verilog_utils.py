"""Small Verilog text helpers + Icarus Verilog runner used by the perturbation validator."""
import re
import subprocess
from pathlib import Path

import config

ID = r"[A-Za-z_][A-Za-z0-9_$]*"


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def timescale_of(text: str) -> str | None:
    m = re.search(r"^\s*(`timescale\s+[^\n/]+/\s*\S+)", strip_comments(text), flags=re.M)
    return m.group(1).strip() if m else None


def first_module(text: str):
    """Return (module_name, [header port names], body_text) of the first module in a file."""
    t = strip_comments(text)
    m = re.search(rf"\bmodule\s+({ID})\s*(#\s*\(.*?\)\s*)?\((.*?)\)\s*;", t, flags=re.S)
    if not m:
        return None, [], t
    name, header = m.group(1), m.group(3)
    ports = []
    for item in header.split(","):
        ids = re.findall(ID, re.sub(r"\[.*?\]", " ", item))
        ids = [i for i in ids if i not in {"input", "output", "inout", "wire", "reg", "logic", "signed"}]
        if ids:
            ports.append(ids[-1])
    end = t.find("endmodule", m.end())
    return name, ports, t[m.end(): end if end != -1 else len(t)]


def output_ports(text: str) -> list[str]:
    """Names of the first module's output ports (ANSI or non-ANSI style)."""
    t = strip_comments(text)
    m = re.search(rf"\bmodule\s+{ID}\s*(#\s*\(.*?\)\s*)?\((.*?)\)\s*;", t, flags=re.S)
    if not m:
        return []
    outs = []
    for item in m.group(2).split(","):  # ANSI header
        if re.search(r"\boutput\b", item):
            ids = [i for i in re.findall(ID, re.sub(r"\[.*?\]", " ", item))
                   if i not in {"output", "wire", "reg", "logic", "signed"}]
            if ids:
                outs.append(ids[-1])
    _, ports, body = first_module(text)
    for decl in re.findall(r"\boutput\b([^;]*);", body):  # non-ANSI declarations
        for i in re.findall(ID, re.sub(r"\[.*?\]", " ", decl)):
            if i in ports and i not in outs:
                outs.append(i)
    return outs


def null_system_tasks(text: str, tasks=("$display", "$write", "$monitor", "$strobe")) -> str:
    """Replace '$display(...);' etc. with ';' (a legal null statement)."""
    out, i = [], 0
    while i < len(text):
        hit = next((t for t in tasks if text.startswith(t, i)), None)
        if hit is None:
            out.append(text[i]); i += 1; continue
        j = i + len(hit)
        while j < len(text) and text[j] in " \t": j += 1
        if j < len(text) and text[j] == "(":
            depth, k, in_str = 0, j, False
            while k < len(text):
                c = text[k]
                if c == '"' and text[k - 1] != "\\": in_str = not in_str
                elif not in_str and c == "(": depth += 1
                elif not in_str and c == ")":
                    depth -= 1
                    if depth == 0: break
                k += 1
            j = k + 1
        while j < len(text) and text[j] in " \t": j += 1
        if j < len(text) and text[j] == ";": j += 1
        out.append(";"); i = j
    return "".join(out)


def rename_named_connections(tb_text: str, mapping: dict[str, str]) -> str:
    for old, new in mapping.items():
        tb_text = re.sub(rf"\.\s*{re.escape(old)}\s*\(", f".{new}(", tb_text)
    return tb_text


def tb_top_and_connections(tb_text: str, dut_module: str):
    """Return (tb top module name, {dut_port: tb_signal}) for named connections of the DUT instance."""
    t = strip_comments(tb_text)
    top = re.search(rf"\bmodule\s+({ID})", t)
    inst = re.search(rf"\b{re.escape(dut_module)}\s*(#\s*\(.*?\)\s*)?{ID}\s*\((.*?)\)\s*;", t, flags=re.S)
    conns = {}
    if inst:
        for port, sig in re.findall(rf"\.\s*({ID})\s*\(\s*({ID})\s*\)", inst.group(2)):
            conns[port] = sig
    return (top.group(1) if top else None), conns


def monitor_module(tb_top: str, signals: list[str]) -> str:
    """Prints every value change of the DUT outputs (end-of-timestep values via $strobe)."""
    sens = " or ".join(f"{tb_top}.{s}" for s in signals)
    fmt = " ".join("%h" for _ in signals)
    args = ", ".join(f"{tb_top}.{s}" for s in signals)
    return (f"module __tw_monitor;\n  always @({sens})\n"
            f"    $strobe(\"__TW %0t {fmt}\", $time, {args});\nendmodule\n")


def run(cmd: list[str], cwd: Path, timeout: int):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -999, "", f"TIMEOUT after {timeout}s"
    except FileNotFoundError as e:
        return -998, "", f"{e} - is Icarus Verilog installed and on PATH?"


def compile_only(files: list[Path], include_dir: Path, workdir: Path):
    out = workdir / "check.vvp"
    return run([config.IVERILOG, "-g2012", "-I", str(include_dir), "-o", str(out)] + [str(f) for f in files],
               workdir, config.SIM_TIMEOUT_SEC)


def simulate(files: list[Path], include_dir: Path, workdir: Path):
    out = workdir / "sim.vvp"
    rc, so, se = run([config.IVERILOG, "-g2012", "-I", str(include_dir), "-o", str(out)] + [str(f) for f in files],
                     workdir, config.SIM_TIMEOUT_SEC)
    if rc != 0:
        return False, "", "COMPILE: " + se
    rc, so, se = run([config.VVP, "-n", str(out)], workdir, config.SIM_TIMEOUT_SEC)
    if rc == -999:
        return False, so, se
    return True, so, se


def normalise_sim_output(stdout: str) -> list[str]:
    keep, prev = [], None
    for ln in stdout.splitlines():
        s = ln.rstrip()
        if not s or s.startswith("VCD info") or "$finish called" in s or "$stop called" in s:
            continue
        if s.startswith("VCD warning"):
            continue
        if s != prev:  # collapse identical consecutive lines (several events in one timestep)
            keep.append(s)
        prev = s
    return keep
