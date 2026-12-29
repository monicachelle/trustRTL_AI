"""
Simulation scan (NOT-IN-PAPER, optional: SIM_SCAN): which conditions NEVER happen in normal use?

Why: suspicion_scan.py only finds Trojan styles it was taught. A triggered Trojan of ANY style must stay
quiet in normal operation, or it would be noticed. So the design is simulated with many random inputs
(Icarus Verilog) and every condition that never becomes true (or never false) is reported. This is the
idea behind "unused circuit identification" in the Hardware Trojan literature.

Limits: rare is not malicious (a long timeout is also quiet), so a hit is only a reason for a second look.
Always-on Trojans and files that cannot be compiled on their own give no result.

How: every 'if (c)' and 'c ? a : b' is wrapped in a function that counts how often c was 1 and 0; one-bit
'assign' wires are watched as well. The top module's clocks toggle, resets are released, and all other
inputs get random values in several styles (fast, mostly 0, mostly 1, held, long runs).
"""
import re
import shutil
import tempfile
import time
from pathlib import Path

import payload_finder as pf
import type_rules as tr
import verilog_utils as vu

CYCLES = 6000                       # per input style
STYLES = 5
MAX_QUIET = 0.25                    # more quiet conditions than this: the random inputs did not reach the design
BUDGET = 8                          # seconds of simulation per file, roughly
_IF = re.compile(r"\bif\s*\(")
_ASSIGN_OP = re.compile(r"(?<![=!<>])(?:<=|=)(?!=)")


def _close(t: str, i: int) -> int:
    """Index of the ')' that matches the '(' at t[i], or -1."""
    depth = 0
    for j in range(i, len(t)):
        depth += {"(": 1, ")": -1}.get(t[j], 0)
        if depth == 0:
            return j
    return -1


def _ternary_conditions(t: str):
    """(start, end) of the condition of every 'c ? a : b' on the right side of an assignment."""
    for m in re.finditer(r"\?", t):
        q = m.start()
        stmt = max(t.rfind(";", 0, q), t.rfind("begin", 0, q))
        op = _ASSIGN_OP.search(t, stmt + 1, q)
        if not op or re.search(r"\d\s*'\s*[bBhHdDoO]\w*$", t[:q]):       # '?' as a don't-care digit
            continue
        depth, j = 0, q - 1
        while j >= op.end():
            c = t[j]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in "?:,":
                break
            j -= 1
        if t[j + 1:q].strip():
            yield j + 1, q


def _modules(t: str):
    """(name, body start, position of 'endmodule') of each module."""
    for m in re.finditer(rf"\bmodule\s+({tr.ID})\s*(#\s*\(.*?\)\s*)?(?:\((.*?)\))?\s*;", t, flags=re.S):
        end = t.find("endmodule", m.end())
        if end > 0:
            yield m.group(1), m.end(), end


def _inputs(t: str, start: int, end: int, head: str) -> list[tuple[str, str]]:
    """[(name, range text)] of the input ports."""
    out = {}
    for decl in re.split(r"[;()]", head + ";" + t[start:end]):
        is_in, rng = False, ""
        for part in re.split(r",(?![^{\[]*[}\]])", decl):
            m = re.match(rf"\s*(input|output|inout)\b\s*(?:wire|reg|logic)?\s*(?:signed)?\s*(\[[^\]]*\])?\s*({tr.ID})\s*$", part)
            if m:
                is_in, rng = m.group(1) == "input", m.group(2) or ""
            name = m.group(3) if m else part.strip()
            if is_in and re.fullmatch(tr.ID, name):
                out[name] = rng
    return list(out.items())


def _instrument(t: str):
    """Code with counters, and {id: (line, kind, text)}."""
    points, edits = {}, []
    line = lambda pos: t.count("\n", 0, pos) + 1
    spans = list(_modules(t))
    per_mod = {s: [] for _, s, _ in spans}

    def home(pos):
        return next((s for _, s, e in spans if s <= pos < e), None)

    def add(pos, kind, text):
        n = len(points)
        points[n] = (line(pos), kind, " ".join(text.split()))
        per_mod[home(pos)].append(n)
        return n

    procs = [m.start() for m in re.finditer(r"\b(?:always|initial)\b", t)]
    for m in _IF.finditer(t):
        a, b = m.end() - 1, _close(t, m.end() - 1)
        if home(a) is None or b < 0 or not any(home(p) == home(a) and p < a for p in procs):
            continue
        n = add(a, "if", t[a + 1:b])
        edits += [(a + 1, f"__cv({n}, |("), (b, "))")]
    for a, b in _ternary_conditions(t):
        if home(a) is None:
            continue
        n = add(a + len(t[a:b]) - len(t[a:b].lstrip()), "?:", t[a:b])
        edits += [(a, f" __cv({n}, |("), (b, ")) ")]
    watch = {}
    for name, s, e in spans:
        body = t[s:e]
        wide = {x for decl in re.split(r"[;()]", t[t.rfind("module", 0, s):s] + ";" + body)
                for m in [re.match(r".*?\b(?:wire|reg|output|input|logic)\b[^\[=]*\[[^\]]*\](.*)", decl, flags=re.S)]
                if m for x in re.findall(tr.ID, m.group(1).split("=")[0])}
        for m in re.finditer(rf"\b(?:assign|wire)\s+({tr.ID})\s*=\s*([^;]*);", body):
            if m.group(1) not in wide and re.search(r"[&|=<>^~!]", m.group(2)):
                watch.setdefault(s, []).append((add(s + m.start(), "assign", f"{m.group(1)} = {m.group(2)}"), m.group(1)))
    for name, s, e in spans:
        ids = per_mod[s]
        if not ids:
            continue
        lo, hi = min(ids), max(ids)
        w = "".join(f" always @({x}) begin if ({x} === 1'b1) __h1[{n}] = 1; if ({x} === 1'b0) __h0[{n}] = 1; end"
                    for n, x in watch.get(s, []))
        last = "".join(f" if ({x} === 1'b1) __h1[{n}] = 1; if ({x} === 1'b0) __h0[{n}] = 1;" for n, x in watch.get(s, []))
        edits.append((e, f" reg [{hi}:{lo}] __h1 = 0, __h0 = 0; integer __k;"
                         " function __cv(input integer n, input c); begin"
                         " if (c === 1'b1) __h1[n] = 1; if (c === 1'b0) __h0[n] = 1; __cv = c; end endfunction" + w +
                         f" always @(posedge __tw_tb.done) begin{last} for (__k = {lo}; __k <= {hi}; __k = __k + 1)"
                         " $display(\"__Q %0d %b %b\", __k, __h1[__k], __h0[__k]); end "))
    for pos, ins in sorted(edits, key=lambda x: -x[0]):       # back to front, positions stay valid
        t = t[:pos] + ins + t[pos:]
    return t, points


def _testbench(top: str, ins, clocks: set, resets: dict) -> str:
    decl = "".join(f"  reg {r} {n} = 0;\n" for n, r in ins)
    ones = "\n".join(
        f"      if (style == 3 ? $urandom_range(0, 19) == 0 : style == 4 ? $urandom_range(0, 299) == 0 : 1) "
        + (f"{n} <= {{$urandom, $urandom, $urandom, $urandom, $urandom, $urandom, $urandom, $urandom}};" if r else
           f"{n} <= style == 1 ? $urandom_range(0, 7) == 0 : style == 2 ? $urandom_range(0, 7) != 0 : $urandom_range(0, 1);")
        for n, r in ins if n not in clocks and n not in resets)
    on = " ".join(f"{n} = {v};" for n, v in resets.items())
    off = " ".join(f"{n} = {1 - v};" for n, v in resets.items())
    tick = " ".join(f"{c} = ~{c};" for c in clocks)
    return f"""`timescale 1ns/1ns
module __tw_tb;
{decl}  reg done = 0;
  integer style, i, cycles;
  task cycle; begin
{ones}
      #2 {tick} #5 {tick} #3 ;
  end endtask
  {top} dut ({', '.join(f'.{n}({n})' for n, _ in ins)});
  initial begin
    if (!$value$plusargs("cycles=%d", cycles)) cycles = 100;
    for (style = 0; style < {STYLES}; style = style + 1) begin
      {on} for (i = 0; i < 5; i = i + 1) cycle;
      {off} for (i = 0; i < cycles; i = i + 1) cycle;
    end
    done = 1; #1 $finish;
  end
endmodule
"""


def _ordinary(d, finding) -> bool:
    """Quiet for a normal reason: a timeout counter that normal logic restarts, or a compare with zero."""
    _, never, text = finding
    if never == "false" and "!=" not in text:
        return True
    if re.search(r"==\s*(?:\d+\s*'\s*[bdhoBDHO])?0+\s*\)*$", text):
        return True
    for c in tr._ids(text) & d.counters:
        if re.search(rf"\b{re.escape(c)}\b\s*(?:==|!=|>=|>)", text) and any(
                not re.search(rf"\b{re.escape(c)}\b\s*[+-]", rhs) for _, rhs in d.writes.get(c, [])):
            return True
    return False


def _stubs(err: str) -> set[str]:
    return set(re.findall(rf"Unknown module type: ({tr.ID})", err))


def run(code: str, include_dirs=()) -> tuple[list[tuple[int, str, str]], str]:
    """([(line, which value never happened, condition)], status). status: 'ok' or why nothing was simulated."""
    t = vu.strip_comments(code)
    t = vu.null_system_tasks(t)
    for m in reversed(list(_IF.finditer(t))):                  # 'if (c) end' (statement was removed): add ';'
        b = _close(t, m.end() - 1)
        if b > 0 and re.match(r"\s*(end|endcase)\b", t[b + 1:]):
            t = t[:b + 1] + ";" + t[b + 1:]
    mods = list(_modules(t))
    if not mods:
        return [], "no module found"
    used = {m.group(1) for m in re.finditer(rf"\b({tr.ID})\s*(?:#\s*\(.*?\)\s*)?{tr.ID}\s*\(", t, flags=re.S)}
    top, s, e = next((m for m in mods if m[0] not in used), mods[0])
    head = re.search(rf"\bmodule\s+{top}\b(.*?);", t, flags=re.S).group(1)
    ins = _inputs(t, s, e, head)
    names = {n for n, _ in ins}
    edges = re.findall(rf"\b(posedge|negedge)\s+({tr.ID})", t[s:e])
    resets = {}
    for n in names:
        if pf.is_reset(n, names):
            low = bool(re.search(r"(_n|_l|_ni|n)$", n, re.I)) or ("negedge", n) in edges \
                or bool(re.search(rf"if\s*\(\s*[!~]\s*{n}\s*\)", t[s:e]))
            if re.search(rf"if\s*\(\s*{n}\s*\)", t[s:e]) and ("negedge", n) not in edges:
                low = False
            resets[n] = 0 if low else 1
    clocks = {n for _, n in edges if n in names and n not in resets} \
        | {n for n in names if re.search(r"(^|_)(clk|clock)(_|$)", n, re.I)}
    if not clocks and "always" in t:
        clocks = {n for n in names if re.search(r"cl(oc)?k", n, re.I)}
    ins_code, points = _instrument(t)
    if not points:
        return [], "no conditions"
    # parameters used in port ranges are not visible in the testbench: use a generous fixed width
    ins = [(n, r if not r or re.fullmatch(r"\[\s*\d+\s*:\s*\d+\s*\]", r) else "[31:0]") for n, r in ins]
    work = Path(tempfile.mkdtemp(prefix="tw_sim_"))
    try:
        (work / "dut.v").write_text(ins_code, encoding="utf-8")
        (work / "tb.v").write_text(_testbench(top, ins, clocks, resets), encoding="utf-8")
        inc = [x for d in include_dirs for x in ("-I", str(d))]
        files = ["dut.v", "tb.v"]
        for _ in range(2):
            rc, _, err = vu.run([vu.config.IVERILOG, "-g2012", *inc, "-s", "__tw_tb", "-o", "s.vvp", *files], work, 30)
            missing = _stubs(err)
            if rc == 0 or not missing or len(files) > 2:
                break
            stub = ""
            for m in missing:                                  # unknown block: outputs stay unknown (x)
                call = re.search(rf"\b{m}\s*(?:#\s*\(.*?\)\s*)?{tr.ID}\s*\((.*?)\)\s*;", t, flags=re.S)
                named = re.findall(rf"\.\s*({tr.ID})\s*\(", call.group(1)) if call else []
                count = 0 if named or not call else len(re.split(r",(?![^{(]*[})])", call.group(1)))
                stub += f"module {m}({', '.join('input ' + p for p in named or [f'p{k}' for k in range(count)])}); endmodule\n"
            (work / "stubs.v").write_text(stub, encoding="utf-8")
            files.append("stubs.v")
        if rc != 0:
            return [], "does not compile: " + err.strip()[:200]
        cycles, t0 = 100, time.perf_counter()                 # short run first: how fast is this design?
        rc, so, err = vu.run([vu.config.VVP, "-n", "s.vvp", "+cycles=100"], work, BUDGET * 2)
        if rc == 0:
            cycles = int(min(CYCLES, 100 * BUDGET / (time.perf_counter() - t0)))
            rc, so, err = vu.run([vu.config.VVP, "-n", "s.vvp", f"+cycles={cycles}"], work, BUDGET * 4)
        if rc != 0:
            return [], "simulation stopped: " + err.strip()[:200]
    finally:
        shutil.rmtree(work, ignore_errors=True)
    seen = {}
    for n, a, b in re.findall(r"^__Q (\d+) ([01]) ([01])", so, flags=re.M):
        p = seen.setdefault(int(n), [0, 0])
        p[0] |= int(a); p[1] |= int(b)
    out, tried = [], 0
    d = pf._Design(code)
    for n, (one, zero) in sorted(seen.items()):
        ln, kind, text = points[n]
        ids = tr._ids(text)
        tried += one or zero
        if one == zero or (ids and ids <= set(resets)):        # both seen, or never evaluated
            continue
        out.append((ln, "true" if zero else "false", text))
    if len(out) >= 5 and len(out) > MAX_QUIET * tried:          # e.g. a UART that needs 50000 cycles per byte
        return [], f"not exercised: {len(out)} of {tried} conditions never changed"
    return [f for f in out if not _ordinary(d, f)], "ok"
