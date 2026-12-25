"""
Payload finder (NOT-IN-PAPER, enhanced / ensemble modes only).

Why: on the live 26-file run the 7-8B models usually point at the right TRIGGER, but in 5 of 14
detected Trojans they point at the wrong PAYLOAD line (often the trigger's own counter update,
e.g. "pc <= pc + 1"). A Trojan's trigger normally sets hidden state - a counter or a flag - and the
payload is wherever that hidden state changes normal behaviour. That is a plain data-flow question,
so it is answered from the code here instead of by the model.

Method, starting from the trigger lines the model reported:
  1. Hidden state = counters named in the trigger lines, plus registers written in the body of a
     trigger condition that are counters, flags (every non-reset write is a constant) or written
     nowhere else ("trigger-only").
  2. A trigger condition that only GATES normal work on a counter ("if (pc != 4'b1010)",
     "if (sc < RS)") is itself a payload, not a trigger. With "!= constant", the assignments in its
     else branch run only at the rare count, so they are payload too.
  3. Follow the hidden state through the design (repeatedly):
       - a condition that reads it and sets more hidden state (e.g. "if (pc >= 8) ta <= 1")
         extends the trigger;
       - a condition that reads it and controls normal logic is a payload line, together with
         body lines that match a Trojan payload pattern (type_rules.py);
       - an assignment that copies it into a normal signal ("assign io = t_state") is a payload.
  4. Inside the body of a trigger condition, normal signals that are set to a Trojan pattern
     ("s0 <= 0", "y <= ~r") are payload lines.
If nothing is found, the model's own payload is kept. Reset branches are ignored throughout.
"""
import copy
import re

import parsing
import type_rules as tr

HEADER = re.compile(r"^(?:\w+\s*:\s*)?(?:end\s+)?(?:else\s+)?if\s*\(")
RESET = re.compile(r"^(n?rst|reset|areset|clr|rst_?n|resetn|reset_?n|nreset)$", re.I)
GATING_OP = re.compile(r"!=|<(?![=<])")
NOT_CONST = re.compile(r"!=\s*\d")                      # "!= 50000", "!= 16'hFFFF"


DECL = re.compile(rf"^(?:wire|reg|logic)\b[^=;]*?\b({tr.ID})\s*=\s*(.+?);?\s*$")
CASE_LABEL = re.compile(r"^(?:\d+\s*'\s*[sS]?[bBdDhHoO]\s*[0-9a-fA-FxXzZ_?]+|\d+|[A-Za-z_]\w*)\s*:(?!=)\s*")


def parse_assign(line: str):
    """(lhs, rhs) for 'x <= e;', 'assign x = e;', 'wire [7:0] x = e;' (declaration with a value),
    '8'hF7: x = e;' (case item) and 'if (c) x = e;' (inline), else None."""
    line = CASE_LABEL.sub("", line, count=1)
    c = _cond(line)
    if c:
        line = c[1].strip()
    line = re.sub(r"^(?:(?:end\s+)?else\s+)?(?:begin\s+)?", "", line)     # also 'else x <= y;' on one line
    m = DECL.match(line)
    if m:
        return m.group(1), m.group(2).strip().rstrip(";").strip()
    m = tr.ASSIGN.match(line)
    return (m.group(1), m.group(3).strip().rstrip(";").strip()) if m else None


def _cond(line: str):
    """(condition text, rest of the line) of an if-header, or None."""
    m = HEADER.match(line)
    if not m:
        return None
    i, depth = m.end(), 1
    while i < len(line) and depth:
        depth += {"(": 1, ")": -1}.get(line[i], 0)
        i += 1
    return line[m.end():i - 1], line[i:]


class _Design:
    def __init__(self, code: str):
        self.raw = code.splitlines()
        self.lines = [tr._strip(l) for l in self.raw]
        self.n = len(self.lines)
        _, _, self.counters, _ = tr._design_facts(code)
        self.outputs = tr._design_facts(code)[0]
        self.headers = {}            # line no -> (condition, body line numbers)
        for i in range(1, self.n + 1):
            c = _cond(self.lines[i - 1])
            if c:
                self.headers[i] = (c[0], self._body(i, c[1]))
        self.reset = set()
        for i, (cond, body) in self.headers.items():
            ids = tr._ids(cond)
            if ids and all(RESET.match(x) for x in ids):
                self.reset |= set(body)
        self.writes = {}             # reg -> [(line, rhs)] outside reset branches
        for i in range(1, self.n + 1):
            a = self.assign(i)
            if a and i not in self.reset:
                self.writes.setdefault(a[0], []).append((i, a[1]))

    def _body(self, i, rest):
        if re.search(r"\bbegin\b", rest):
            return self._block(i + 1)
        if ";" in rest:
            return [i]                                   # if (x) y <= 0;
        j = i + 1
        while j <= self.n and not self.lines[j - 1]:
            j += 1
        if j > self.n:
            return []
        if self.lines[j - 1] == "begin":
            return self._block(j + 1)
        c = _cond(self.lines[j - 1])
        return [j] + (self._body(j, c[1]) if c else [])

    def _block(self, start):
        depth, out = 1, []
        for j in range(start, self.n + 1):
            for tok in re.findall(r"\b(begin|end)\b", self.lines[j - 1]):
                depth += 1 if tok == "begin" else -1
                if depth == 0:
                    return out
            out.append(j)
        return out

    def else_body(self, i):
        """Line numbers in the plain 'else' branch that belongs to the if-header on line i ([] if none)."""
        body = self.headers[i][1]
        if body and body[0] in self.headers and "begin" not in " ".join(self.lines[i - 1:body[0] - 1]):
            return []                                    # if (a) if (b) x; else y; -> the else is the inner if's
        j = max(body, default=i) + 1
        while j <= self.n and self.lines[j - 1] in ("", "end"):
            j += 1
        m = re.match(r"(?:end\s+)?else\b(?!\s*if\b)(.*)$", self.lines[j - 1]) if j <= self.n else None
        return self._body(j, m.group(1)) if m else []

    def assign(self, i):
        """(lhs, rhs) of the assignment on line i, else None - see parse_assign()."""
        return parse_assign(self.lines[i - 1])

    def reads(self, i):
        c = _cond(self.lines[i - 1])
        if c:
            return tr._ids(c[0])
        a = self.assign(i)
        return tr._ids(a[1]) if a else set()

    def is_pattern(self, i, code):
        return tr.type_from_lines([self.raw[i - 1]], code)[0] is not None


def find_payload(code: str, trigger_lines: list[int]) -> tuple[list[int], str]:
    """Payload line numbers implied by the trigger lines, with a short explanation ([] if none)."""
    P, why, _ = trace(code, trigger_lines)
    return P, why


def trace(code: str, trigger_lines: list[int]) -> tuple[list[int], str, set[str]]:
    """(payload lines, explanation, hidden-state signals) traced from the trigger lines."""
    d = _Design(code)
    T = {n for n in trigger_lines if 1 <= n <= d.n}
    if not T:
        return [], "no trigger lines", set()

    def state_like(reg, region, trigger_only=True):
        ws = d.writes.get(reg, [])
        if reg in d.counters:
            return True
        if ws and all(tr.CONST.match(rhs) for _, rhs in ws):
            return True                                   # flag
        return trigger_only and bool(ws) and reg not in d.outputs and all(ln in region for ln, _ in ws)

    S = {x for n in T for x in tr._ids(d.lines[n - 1])} & d.counters
    for n in T:
        a = d.assign(n)
        if a and a[0] in d.counters:
            S.add(a[0])

    def writes_state(body):  # counters / flags only: 'written nowhere else' would be circular here
        return any((a := d.assign(j)) and state_like(a[0], set(), trigger_only=False) for j in body)

    gating = set()
    R = set(T)
    for n in sorted(T):
        if n in d.headers:
            cond, body = d.headers[n]
            if tr._ids(cond) & S and GATING_OP.search(cond) and not writes_state(body):
                gating.add(n)
            else:
                R |= set(body)
    P, why = set(), []
    for n in sorted(T):
        if n in d.headers and n not in gating:
            for j in d.headers[n][1]:
                a = d.assign(j)
                if not a or j in d.reset:
                    continue
                if state_like(a[0], R):
                    S.add(a[0])
                elif d.is_pattern(j, code):
                    P.add(j)
    for n in gating:
        P.add(n)
        P |= {j for j in d.headers[n][1] if d.assign(j) and d.is_pattern(j, code)}
        why.append(f"line {n} gates normal operation on hidden state")
        # 'if (cnt != K) normal; else abnormal;' - the else branch runs only at the rare count
        if NOT_CONST.search(d.headers[n][0]):
            rare = [j for j in d.else_body(n) if (a := d.assign(j)) and j not in d.reset and a[0] not in S]
            if rare:
                P |= set(rare)
                why.append(f"lines {rare} run only when that comparison fails")

    changed = True
    while changed:
        changed = False
        for i in range(1, d.n + 1):
            if i in R or i in P or i in d.reset or not d.reads(i) & S:
                continue
            a = d.assign(i)
            if i in d.headers:
                body = [j for j in d.headers[i][1] if j not in d.reset]
                if writes_state(body):
                    R |= {i} | set(body)
                    for j in body:
                        b = d.assign(j)
                        if b and state_like(b[0], R, trigger_only=False):
                            S.add(b[0])
                        elif b and d.is_pattern(j, code):
                            P.add(j)
                else:
                    P.add(i)
                    P |= {j for j in body if d.assign(j) and d.is_pattern(j, code)}
                    why.append(f"line {i} uses hidden state {sorted(d.reads(i) & S)}")
                changed = True
            elif a and a[0] not in S:
                P.add(i)
                why.append(f"line {i} copies hidden state {sorted(d.reads(i) & S)} into '{a[0]}'")
                changed = True
    P -= T - gating
    if not P:
        # trigger and payload on one line: 'assign valid = done && (cnt != 16'hFFFF)' - a named trigger line
        # that mixes a hidden counter into a normal signal is where the behaviour changes
        for n in sorted(T):
            a = d.assign(n)
            if (a and n not in d.headers and n not in d.reset and a[0] not in S
                    and tr._ids(a[1]) & S & d.counters and tr._ids(a[1]) - S):
                P.add(n)
                why.append(f"line {n} mixes hidden counter {sorted(tr._ids(a[1]) & S & d.counters)} into '{a[0]}'")
    return sorted(P), (("; ".join(why) or "Trojan pattern inside the trigger condition") if P else "nothing found"), S


def hidden_fsm(code: str, trigger_lines: list[int]) -> tuple[list[int], list[int], str] | None:
    """The model named 'if (st == S)' as the trigger, but that line only USES a hidden state machine: the
    trigger is the logic that moves 'st'. Only when 'st' is driven by a dedicated input - a port read
    nowhere else in the module - so a design's normal state machine is never taken for a trigger.
    Returns (trigger lines, payload lines, explanation) or None."""
    d = _Design(code)
    inputs = tr.input_ports(code)
    regs = {r for r in d.writes}
    for n in trigger_lines:
        if n not in d.headers:
            continue
        ids = tr._ids(d.headers[n][0]) & (regs | inputs)
        if len(ids) != 1 or not ids <= regs or ids & d.counters:
            continue
        st = next(iter(ids))
        group = {st} | {rhs for _, rhs in d.writes[st] if rhs in regs and rhs != st}   # st and its next-state signal
        if len(group) > 2:
            continue
        moves = sorted({ln for r in group for ln, _ in d.writes[r]})
        uses = {i: [j for j in range(1, d.n + 1) if re.search(rf"\b{re.escape(i)}\b", d.lines[j - 1])
                    and not re.match(r"(input|output|inout|module)\b", d.lines[j - 1])] for i in inputs}
        own = sorted(i for i, ls in uses.items() if ls and set(ls) <= set(moves))
        if not own:
            continue
        readers = {i for i in range(1, d.n + 1) if st in d.reads(i)} - set(moves)
        pay = readers | {j for i in readers if i in d.headers for j in d.headers[i][1] if d.assign(j)}
        return moves, sorted(pay), f"hidden state machine '{st}' is driven only by the extra input {own}"
    return None


def apply(parsed: dict | None, code: str) -> dict | None:
    """Return a copy of a parsed answer whose first Trojan's payload lines come from find_payload()
    (plus any of the model's payload lines that match a Trojan pattern). The model's own payload is
    kept in 'model_payload'. Unchanged if the finder finds nothing."""
    if not parsed or not parsing.trojans_of(parsed):
        return parsed
    out = copy.deepcopy(parsed)
    t = parsing.trojans_of(out)[0]
    fl = code.splitlines()
    trig = parsing.map_code_to_lines(parsing.part_code(t.get("trigger")), fl)
    fsm = hidden_fsm(code, trig)
    if fsm:
        moves, found, why = fsm
        old_trig = t.get("trigger") if isinstance(t.get("trigger"), dict) else {}
        t["model_trigger"] = old_trig
        t["trigger"] = {"mechanism": old_trig.get("mechanism"),
                        "lines": [{"line": n, "code": fl[n - 1].strip(), "reason": "[payload finder] " + why} for n in moves]}
    else:
        found, why = find_payload(code, trig)
    if not found:
        return out
    model = parsing.map_code_to_lines(parsing.part_code(t.get("payload")), fl)
    keep = [n for n in model if 1 <= n <= len(fl) and tr.type_from_lines([fl[n - 1]], code)[0] is not None]
    old = t.get("payload") if isinstance(t.get("payload"), dict) else {}
    t["model_payload"] = old
    t["payload"] = {"category": old.get("category"),
                    "lines": [{"line": n, "code": fl[n - 1].strip(),
                               "reason": "[payload finder] " + why if n in found else "[model] matches a payload pattern"}
                              for n in sorted(set(found) | set(keep))]}
    t["payload_finder"] = why
    return out
