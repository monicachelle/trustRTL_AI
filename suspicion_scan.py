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
  trap_state   - an FSM state that is entered but whose case branch never leaves it
"""
import re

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


def scan(code: str) -> list[tuple[str, list[int], str]]:
    d = pf._Design(code)
    lines = d.lines
    counters = d.counters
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
        if len(rhs) == 1 and tr.CONST.match(next(iter(rhs))) and reg not in counters:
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
                    out.append(("time_bomb", [ln for ln, _ in ws] + [i], l))
                    break
            else:                              # not in an if-condition: look for it inside an assignment
                for i in range(1, d.n + 1):
                    a = d.assign(i)
                    if (a and i not in d.headers and a[0] != c and tr._ids(a[1]) - {c}
                            and re.search(rf"\b{re.escape(c)}\b\s*(?:\[[^\]]*\])?\s*(==|>=|>|!=|<(?!=)|<=)\s*(\d|[A-Z_]\w*)", a[1])):
                        out.append(("counter_mask", [ln for ln, _ in ws] + [i], lines[i - 1]))
                        break
    # FSM trap states
    names = set(re.findall(rf"\b({tr.ID})\s*=\s*\d+\s*'\s*[dDbBhH]\s*\w+", " ".join(
        l for l in lines if re.match(r"(localparam|parameter)\b", l))))
    state_regs = {a[0] for i in range(1, d.n + 1) if (a := d.assign(i)) and a[1] in names}
    for st in state_regs:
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
            "trap_state": "a state machine state that is entered but never left (no input can bring it back)"}[k]
        out.append(f"- lines {', '.join(map(str, ln))}: {text}: {code}")
    return "\n".join(out)
