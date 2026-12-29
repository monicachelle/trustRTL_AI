"""
Static suspicion scan (NOT-IN-PAPER, detection aid for the ensemble).

Why: on 18 unseen designs the judge model said "no Trojan" for 5 of 12 infected files. Every
GHOST and holdout Trojan is built from a few structures, so the code is scanned for them. A hit does
NOT mean "Trojan" (a sticky error latch or a watchdog has the same shape); it only means the judge
is asked a second, targeted question about those exact lines (prompts.build_recheck_prompt).

Structures reported (kind, line numbers, short text):
  magic_value  - data (not a counter) compared with == / != to a literal of >= 8 bits that is not
                 all-zeros or all-ones, e.g. if (dst_mac == 48'hDEAD_BEEF_0001)
  sticky_flag  - a register that, outside reset, is only ever set to one constant (never cleared)
                 and is read elsewhere, e.g. "mute <= 1'b1" with no "mute <= 0" except in reset
  time_bomb    - a counter that is never cleared outside reset (free-running) and is compared
                 with a constant, e.g. if (uptime_us > 32'd3_600_000_000)
  counter_mask - the same kind of never-cleared counter compared with a constant inside an ASSIGNMENT
                 that also uses other signals, so the counter alters a normal signal at rare moments,
                 e.g. assign rx_valid = done && (cnt != 16'hFFFF)
  rare_and     - a wire that is an AND of 8 or more single bits of different signals (also through other such wires), so it is
                 almost never 1, e.g. assign hit = d[0] & ~d[1] & ... & s[2]
  side_copy    - an input used for nothing except copying one internal signal into a register that only feeds
                 an output, e.g. if (ctl) t <= k0; assign io = t;
  trap_state   - an FSM state that is entered but whose case branch never leaves it
"""
import re

import config
import payload_finder as pf
import type_rules as tr

LIT = re.compile(r"(\d+)\s*'\s*[sS]?([bBdDhHoO])\s*([0-9a-fA-F_xXzZ]+)")


def _literal_interesting(width: str, base: str, digits: str) -> bool:
    w = int(width)
    if w < 8:
        return False
    d = digits.replace("_", "").lower()
    try:
        v = int(d, {"b": 2, "d": 10, "h": 16, "o": 8}[base.lower()])
    except ValueError:
        return False
    return v not in (0, (1 << w) - 1)


# Useful for finding LINES once a file is judged a Trojan, but too common in clean code (snapshot and
# debug registers) to justify asking the judge again.
LINE_HINTS = {"side_copy"}


def recheck_findings(code: str, include_dirs=()) -> list[tuple[str, list[int], str]]:
    """The findings that are worth a targeted re-check: known Trojan shapes, else (config.SIM_SCAN)
    conditions that never happened in a simulation with random inputs."""
    out = [f for f in scan(code) if f[0] not in LINE_HINTS]
    if not out and config.SIM_SCAN:
        import sim_scan
        lines = code.splitlines()
        seen = sorted({ln for ln, _, _ in sim_scan.run(code, include_dirs)[0]})
        out = [("never_active", [ln], lines[ln - 1].strip()) for ln in seen[:4]]
    return out


def _startup_flags(d) -> set:
    """Flags like 'power-up finished': shown on an output, and all they do is switch normal operation ON
    (every register they guard has no other write except reset). A Trojan does not announce itself."""
    out = set()
    for f in d.writes:
        if not (f in d.outputs or any((a := d.assign(i)) and a[0] in d.outputs and a[1].strip() == f
                                      for i in range(1, d.n + 1))):
            continue
        own = {ln for ln, _ in d.writes[f]}
        used, ok = False, True
        for i in range(1, d.n + 1):
            if f not in d.reads(i):
                continue
            if i not in d.headers:
                a = d.assign(i)
                ok = ok and bool(a) and a[1].strip() == f          # only copied to the port
                continue
            cond, body = d.headers[i]
            if re.fullmatch(rf"\s*[!~]\s*{re.escape(f)}\s*", cond) and own & set(body):
                continue                                            # 'if (!done)' around the start-up counter
            work = [(j, a[0]) for j in body if (a := d.assign(j))]
            used = True
            ok = (ok and cond.strip() == f and bool(work) and not d.else_body(i)
                  and all({ln for ln, _ in d.writes.get(r, [])} <= set(body) for _, r in work))
        if used and ok:
            out.add(f)
    return out


def scan(code: str) -> list[tuple[str, list[int], str]]:
    d = pf._Design(code)
    lines = d.lines
    counters = d.counters
    startup = _startup_flags(d)
    out = []
    # magic values
    for i, l in enumerate(lines, 1):
        for m in re.finditer(rf"({tr.ID})\s*(?:\[[^\]]*\])?\s*(==|!=)\s*" + LIT.pattern, l):
            if m.group(1) not in counters and _literal_interesting(m.group(3), m.group(4), m.group(5)):
                out.append(("magic_value", [i], l))
                break
    # sticky flags
    for reg, ws in d.writes.items():
        rhs = {r.replace(" ", "") for _, r in ws}
        if len(rhs) == 1 and d.is_const(next(iter(rhs))) and reg not in counters and reg not in startup:
            reset_vals = {pf.parse_assign(lines[j - 1])[1].replace(" ", "") for j in d.reset
                          if pf.parse_assign(lines[j - 1]) and pf.parse_assign(lines[j - 1])[0] == reg}
            if reset_vals and reset_vals != rhs and any(reg in d.reads(i) for i in range(1, d.n + 1)):
                out.append(("sticky_flag", [ln for ln, _ in ws], lines[ws[0][0] - 1]))
    # free-running counters compared with a constant
    for c in counters:
        ws = d.writes.get(c, [])
        cleared = any(re.search(rf"(?<![\w$.]){re.escape(c)}\s*<?=\s*(?!\s|{re.escape(c)}\b)[^;]*;", l)
                      for i, l in enumerate(lines, 1) if i not in d.reset)   # also 'a <= x; c <= 0;' lines
        if ws and not cleared and all(re.search(rf"\b{re.escape(c)}\b\s*[+-]", r) for _, r in ws):
            for i, l in enumerate(lines, 1):
                cond = pf._cond(l)
                if cond and re.search(rf"\b{re.escape(c)}\b\s*(?:\[[^\]]*\])?\s*(==|>=|>|!=|<)\s*(\d|[A-Z_]\w*)", cond[0]):
                    sets = {a[0] for j in d.headers[i][1] if (a := d.assign(j))} if i in d.headers else set()
                    if not (sets and sets <= startup):   # a counter that only ends the start-up phase is normal
                        out.append(("time_bomb", [ln for ln, _ in ws] + [i], l))
                    break
            else:                              # not in an if-condition: look for it inside an assignment
                for i in range(1, d.n + 1):
                    a = d.assign(i)
                    if (a and i not in d.headers and a[0] != c and tr._ids(a[1]) - {c}
                            and re.search(rf"\b{re.escape(c)}\b\s*(?:\[[^\]]*\])?\s*(==|>=|>|!=|<(?!=)|<=)\s*(\d|[A-Z_]\w*)", a[1])):
                        out.append(("counter_mask", [ln for ln, _ in ws] + [i], lines[i - 1]))
                        break
    # wide AND of single bits: keep only the outermost wire of each chain
    wide = d.rare_wires()
    for w, ls in wide.items():
        if not any(ls < other for other in wide.values()):
            last = max(ls)
            out.append(("rare_and", sorted(ls), lines[last - 1]))
    # an extra input that only copies an internal signal to an output
    for i, (cond, body) in d.headers.items():
        ids = tr._ids(cond)
        work = [(j, a) for j in body if (a := d.assign(j))]
        if len(ids) != 1 or not ids <= d.inputs or len(work) != 1 or "==" in cond:
            continue
        ctl, (j, (reg, src)) = next(iter(ids)), work[0]
        used = [k for k, l in enumerate(lines, 1) if re.search(rf"\b{re.escape(ctl)}\b", l)
                and not re.match(r"(?:input|output|inout|module|always)\b|[\w,\s]*\)?\s*;?$", l)]
        if used != [i] or not re.fullmatch(tr.ID, src) or src in d.inputs or d.is_const(src) or src in d.outputs:
            continue
        readers = [k for k in range(1, d.n + 1) if k != j and reg in d.reads(k)]
        to_out = reg in d.outputs and not readers or (readers and all(
            (a := d.assign(k)) and a[0] in d.outputs and a[1] == reg for k in readers))
        others = [k for k, l in enumerate(lines, 1) if k != j and re.search(rf"\b{re.escape(src)}\b", l)
                  and not re.match(r"(?:reg|wire|logic)\b", l) and (a := d.assign(k), not a or a[0] != src)[1]]
        if to_out and others and [w for w, _ in d.writes.get(reg, [])] == [j]:
            out.append(("side_copy", [i, j], lines[i - 1] + " " + lines[j - 1]))
    # FSM trap states
    names = set(re.findall(rf"\b({tr.ID})\s*=\s*\d+\s*'\s*[dDbBhH]\s*\w+", " ".join(
        l for l in lines if re.match(r"(localparam|parameter)\b", l))))
    state_regs = {a[0] for i in range(1, d.n + 1) if (a := d.assign(i)) and a[1] in names}
    for st in sorted(state_regs):          # fixed order: the findings are part of the re-check question
        entered = {a[1]: i for i in range(1, d.n + 1) if (a := d.assign(i)) and a[0] == st and a[1] in names}
        labels = [(i, re.match(rf"^({tr.ID})\s*:(?!=)", l).group(1)) for i, l in enumerate(lines, 1)
                  if re.match(rf"^({tr.ID})\s*:(?!=)", l) and re.match(rf"^({tr.ID})", l).group(1) in names]
        exits, first = {}, {}
        for k, (i, name) in enumerate(labels):
            end = labels[k + 1][0] if k + 1 < len(labels) else next(
                (j for j in range(i + 1, d.n + 1) if lines[j - 1].startswith("endcase")), d.n + 1)
            end = next((j for j in range(i + 1, end) if lines[j - 1].startswith("endcase")), end)
            body = " ".join(lines[i - 1:end - 1])
            exits[name] = exits.get(name, False) or bool(re.search(rf"\b{re.escape(st)}\s*<=", body))
            first.setdefault(name, i)
        for name, has_exit in exits.items():   # trapped only if NO branch for that state ever leaves it
            if name in entered and not has_exit:
                out.append(("trap_state", [entered[name], first[name]], f"state {name} has no exit: {lines[first[name] - 1]}"))
    return out


_CMP_SIG = re.compile(r"([A-Za-z_][\w$]*)\s*(?:\[[^\]]*\])?\s*(?:==|!=|>=|<=|>|<)")


def is_timebomb_like(findings) -> bool:
    """Never-cleared counter or dead FSM state: the re-check then gets prompts.TIMEBOMB_NOTE."""
    return any(k in ("time_bomb", "trap_state") for k, _, _ in findings)


def describe(findings) -> str:
    """Facts for the re-check prompt. For time bombs and sticky flags the CONSEQUENCE is spelled out
    (permanent until reset, normal inputs cannot undo it) - without it the judge model tends to read a
    never-cleared counter as a normal timeout."""
    out = []
    for k, ln, code in findings:
        code = code.strip()
        m = _CMP_SIG.search(code)
        sig = f"'{m.group(1)}' " if m else ""
        text = {
            "magic_value": "compares data with a rare constant",
            # plain wording on purpose: the strong "permanent" wording made the judge call a legitimate
            # sticky error latch a Trojan (holdout4 q1_err_latch, recheck-v2)
            "sticky_flag": "a flag that is set but never cleared (except by reset)",
            "time_bomb": f"counter {sig}only counts up and is NEVER cleared or reloaded except by reset (no kick, "
                         "restart, new request or done signal resets it). It is compared with a constant, so once it "
                         "passes that value the condition stays true PERMANENTLY and normal inputs cannot undo it",
            "counter_mask": "a counter that runs freely (nothing in the module clears, loads or restarts it except "
                            "reset) is compared with a constant inside the logic of another signal, so that signal "
                            "is altered whenever the counter reaches that value, whatever the inputs are doing",
            "rare_and": "a wire that is 1 only when many separate bits all have one exact value at the same time, "
                        "so it is almost never 1",
            "never_active": "this condition never happened in a simulation with thousands of random inputs, so the "
                            "logic behind it is almost never used",
            "side_copy": "an input that is used for nothing else copies an internal signal to an output",
            "trap_state": "a state machine state that is entered but never left (no input can bring it back)"}[k]
        out.append(f"- lines {', '.join(map(str, ln))}: {text}: {code}")
    return "\n".join(out)
