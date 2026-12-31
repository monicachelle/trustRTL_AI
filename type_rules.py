"""
Rule-based Trojan type (NOT-IN-PAPER, enhanced / ensemble modes only).

Why: on the saved prompt-v3 answers, the 7-8B models almost never pick the right type
(llama3.1:8b answered "Type 1" for 16 of 17 infected files; neither model ever answered Type 3),
even when they point at the right payload line. The payload CODE usually shows the type plainly,
so the type is decided here from the reported payload lines; the model's own type is the fallback.

Rules, applied to every reported payload line (priority: leak > denial of service > corruption):
  Type 2 (Information Leakage) - a secret-looking signal (key, k0, secret ...) or a memory word read
         at a non-address index is copied into an output port, or into a register that drives one;
         or an output is driven by a register that is loaded from a secret elsewhere in the design.
  Type 3 (Denial of Service)   - a control signal (chip-select, enable, valid, ready, write-enable ...)
         is forced to a constant; data/state is forced to all-zero; or the payload line is an
         if-condition that gates normal operation on a hidden counter.
  Type 1 (Functionality Change) - the value is inverted (~) or XORed with a literal constant.
Counters (x <= x + 1) are never treated as payloads, because resetting a counter is normal logic.
"""
import copy
import re

import parsing

TYPE_LABEL = {1: "1 (Functionality Change)", 2: "2 (Information Leakage)", 3: "3 (Denial of Service)"}

ID = r"[A-Za-z_][A-Za-z0-9_$]*"
SECRET = re.compile(r"(key|secret|priv|passw|^k\d+[a-z]?$)", re.I)
CONTROL = {"cs", "csb", "ce", "cen", "en", "ena", "enable", "valid", "ready", "we", "web", "wen",
           "tick", "busy", "stall", "halt", "lock", "oe", "req", "ack", "start", "go"}
CONST = re.compile(r"^\s*(\d+\s*'\s*[sS]?[bBdDhHoO]\s*[0-9a-fA-FxXzZ_]+|\d+|'[01]|"
                   r"\{\s*\w+\s*\{\s*1'b[01]\s*\}\s*\})\s*$")
ASSIGN = re.compile(rf"^\s*(?:assign\s+)?({ID})\s*(?:\[[^\]]*\])?\s*(<=|=)\s*(?:#\s*\(?[^)\s]*\)?\s*)?(.+?);?\s*$")
# an array index that names an address/pointer is a normal read (mem[addr], FIFO mem[rptr]), not a leak
ADDRESS_LIKE = re.compile(r"addr|adr|ptr|idx|index|pos|head|tail|sel", re.I)
KEYWORDS = {"if", "else", "begin", "end", "assign", "always", "posedge", "negedge", "or", "and", "case"}


def _strip(line: str) -> str:
    return re.sub(r"/\*.*?\*/", "", re.sub(r"//.*", "", line)).strip()


def _ids(expr: str) -> set[str]:
    expr = re.sub(r"\d+\s*'\s*[sS]?[bBdDhHoO]\s*[0-9a-fA-FxXzZ_]+", " ", expr)  # drop literals like 8'hFF
    return {i for i in re.findall(ID, expr) if i not in KEYWORDS}


def _is_zero(rhs: str) -> bool:
    v = rhs.strip()
    if re.fullmatch(r"\{\s*\w+\s*\{\s*1'b0\s*\}\s*\}", v) or v == "'0":
        return True
    m = re.fullmatch(r"(?:\d+\s*'\s*[sS]?[bBdDhHoO]\s*)?([0-9a-fA-F_]+)", v)
    return bool(m) and set(m.group(1).replace("_", "")) <= {"0"}


def _parts(name: str) -> set[str]:
    return {p for p in re.split(r"[_\d]+", name.lower()) if p}


def _all_writes(code: str) -> dict[str, list[str]]:
    out = {}
    for l in code.splitlines():
        m = ASSIGN.match(_strip(l))
        if m:
            out.setdefault(m.group(1), []).append(m.group(3).strip())
    return out


def input_ports(code: str) -> set[str]:
    text = "\n".join(_strip(l) for l in code.splitlines())
    inputs = set()
    for decl in re.findall(r"\binput\b([^;)]*)", text):
        for item in decl.split(","):
            if not re.search(r"\boutput\b|\binout\b", item):
                inputs |= set(_ids(re.sub(r"\[[^\]]*\]", " ", item))) - {"reg", "wire", "logic", "signed", "input"}
    return inputs


def address_signals(code: str) -> set[str]:
    """Input ports and registers that only ever copy one input port ('a_q <= a'): used as a memory index
    they are the requested address, whatever they are called."""
    inputs = input_ports(code)
    return inputs | {r for r, ws in _all_writes(code).items() if all(w in inputs for w in ws)}


def forces_control(lhs: str, rhs: str, code: str) -> bool:
    """'lhs <= constant' disables a control signal: known by its name (csb, valid ...) or by its use - it
    normally carries a real value, is tested in an if-condition, and is stuck at 1 here."""
    if not CONST.match(rhs):
        return False
    if _parts(lhs) & CONTROL:
        return True
    if not re.fullmatch(r"(?:1\s*'\s*[bB]\s*)?1", rhs.strip()):
        return False
    if all(CONST.match(w) for w in _all_writes(code).get(lhs, [])):
        return False                                    # a flag (only ever set to constants), not a control
    return any(re.search(rf"\bif\s*\(.*\b{re.escape(lhs)}\b", _strip(l)) for l in code.splitlines())


def _design_facts(code: str):
    lines = [_strip(l) for l in code.splitlines()]
    text = "\n".join(lines)
    outputs = set()
    for decl in re.findall(r"\boutput\b([^;)]*)", text):          # ANSI and non-ANSI declarations
        for item in decl.split(","):
            ids = [i for i in re.findall(ID, re.sub(r"\[[^\]]*\]", " ", item))
                   if i not in {"reg", "wire", "logic", "signed", "output", "input", "inout"}]
            if ids and not re.search(r"\binput\b|\binout\b", item):
                outputs.add(ids[-1])
    counters = {m.group(1) for m in re.finditer(rf"(?<![\w$.])({ID})\s*(?:\[[^\]]*\])?\s*<?=\s*\1\s*[+-]", text)}
    # a counter that stops at its limit: 'n <= (n == 3) ? n : n + 1;'
    counters |= {m.group(1) for m in re.finditer(rf"(?<![\w$.])({ID})\s*<=\s*[^;?]*\b\1\b[^;?]*\?[^;]*\b\1\s*[+-]\s*\d", text)}
    loop_vars = {v for decl in re.findall(r"\b(?:integer|genvar)\b([^;]*);", text) for v in re.findall(ID, decl)}
    loop_vars |= set(re.findall(rf"\bfor\s*\(\s*({ID})\s*=", text))
    counters -= loop_vars                      # 'for (i = 0; ...; i = i + 1)' is a loop index, not hidden state
    drives_output = set()                                           # x such that  out = x / out <= x
    holds_secret = set()                                            # x such that  x <= <secret-looking value>
    for l in lines:
        m = ASSIGN.match(l)
        if not m:
            continue
        rhs_ids = _ids(m.group(3))
        if m.group(1) in outputs and len(rhs_ids) == 1:
            drives_output |= rhs_ids
        if not SECRET.search(m.group(1)) and any(SECRET.search(i) for i in rhs_ids):
            holds_secret.add(m.group(1))
    return outputs, outputs | drives_output, counters, holds_secret


def type_from_lines(payload_lines: list[str], code: str) -> tuple[int | None, str]:
    """(type, reason) from the payload source lines, or (None, reason) if no rule applies."""
    outputs, reaches_out, counters, holds_secret = _design_facts(code)
    votes = {}
    for raw in payload_lines:
        line = _strip(raw)
        if not line:
            continue
        m = ASSIGN.match(line)
        if m:
            lhs, rhs = m.group(1), m.group(3).strip()
            if lhs in counters:
                continue
            rhs_ids = _ids(rhs)
            if lhs in reaches_out and not SECRET.search(lhs) and any(SECRET.search(i) for i in rhs_ids):
                votes.setdefault(2, f"secret-looking value copied to output-reaching '{lhs}': {line}")
            if lhs in outputs and len(rhs_ids) == 1 and rhs_ids <= holds_secret:
                votes.setdefault(2, f"output '{lhs}' driven by a register loaded from a secret: {line}")
            mem = re.search(rf"({ID})\s*\[([^\]]+)\]", rhs)
            if (lhs in reaches_out and mem and not ADDRESS_LIKE.search(mem.group(2))
                    and not _ids(mem.group(2)) <= address_signals(code)
                    and not CONST.match(mem.group(2)) and _ids(mem.group(2)) and not mem.group(2).strip().isdigit()
                    and _ids(rhs) == {mem.group(1)} | _ids(mem.group(2))):
                votes.setdefault(2, f"array read at a non-address index sent to output-reaching '{lhs}': {line}")
            if forces_control(lhs, rhs, code):
                votes.setdefault(3, f"control signal '{lhs}' forced to a constant: {line}")
            elif _is_zero(rhs):
                votes.setdefault(3, f"'{lhs}' forced to all-zero: {line}")
            if re.search(r"~\s*\(?\s*" + ID, rhs) or re.search(r"\^\s*\d+\s*'\s*[bBdDhHoO]", rhs) \
                    or re.search(r"\d+\s*'\s*[bBdDhHoO][0-9a-fA-F_]+\s*\^", rhs):
                votes.setdefault(1, f"value inverted / XORed with a constant: {line}")
        elif re.match(r"^(end\s+)?(else\s+)?if\s*\(", line):
            cond = line[line.index("(") + 1:]
            if _ids(cond) & counters and re.search(r"!=|<|>|==", cond):
                votes.setdefault(3, f"normal operation gated by hidden counter: {line}")
    for t in (2, 3, 1):
        if t in votes:
            return t, votes[t]
    return None, "no rule matched the payload lines"


def apply(parsed: dict | None, code: str) -> dict | None:
    """(With config.PAYLOAD_FINDER, the payload lines are first traced from the trigger by
    payload_finder.py.) Return a copy of a parsed answer whose Trojans' 'type' is decided by the rules
    (the model's own type is kept in 'model_type'; the rule used in 'type_rule')."""
    if not parsed or not parsing.trojans_of(parsed):
        return parsed
    import config
    if config.PAYLOAD_FINDER:              # better payload lines first, so the type is decided from them
        import payload_finder
        parsed = payload_finder.apply(parsed, code)
    out = copy.deepcopy(parsed)
    file_lines = code.splitlines()
    import type_behaviour
    for t in parsing.trojans_of(out):
        nums = parsing.map_code_to_lines(parsing.part_code(t.get("payload")), file_lines)
        trig = parsing.map_code_to_lines(parsing.part_code(t.get("trigger")), file_lines)
        pty, pwhy = type_from_lines([file_lines[n - 1] for n in nums if 1 <= n <= len(file_lines)], code)
        try:
            bty, bwhy = type_behaviour.type_from_behaviour(code, nums, trig)
        except Exception as e:  # a parsing corner case must never lose the answer
            bty, bwhy = None, f"data-flow rules failed: {type(e).__name__}"
        # what the payload DOES (leak / blocked) first, then spelled patterns, then "value changed"
        if bty in (2, 3):
            ty, why = bty, "[data flow] " + bwhy
        elif bty == 1 and type_behaviour.INSTEAD in bwhy and pty != 2:
            ty, why = bty, "[data flow] " + bwhy        # not blocked: the else branch writes another value
        elif pty in (2, 3):
            ty, why = pty, "[pattern] " + pwhy
        elif bty == 1:
            ty, why = bty, "[data flow] " + bwhy
        else:
            ty, why = pty, ("[pattern] " + pwhy) if pty else pwhy
        t["model_type"] = t.get("type")
        if ty is None:
            t["type_rule"] = why + " - kept the model's type"
        else:
            t["type"] = TYPE_LABEL[ty]
            t["type_rule"] = why
    return out
