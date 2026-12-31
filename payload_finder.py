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
import config as _config

HEADER = re.compile(r"^(?:\w+\s*:\s*)?(?:end\s+)?(?:else\s+)?if\s*\(")
RESET = re.compile(r"^(n?rst|reset|areset|clr|rst_?n|resetn|reset_?n|nreset)$", re.I)
RESET_WORD = {"rst", "reset", "rstn", "resetn", "nrst", "nreset", "arst", "arstn", "srst", "srstn", "aresetn", "areset"}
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


def is_reset(name: str, inputs: set[str]) -> bool:
    """A reset signal: a usual reset name, or an INPUT PORT with 'rst' / 'reset' as one of its words
    (sys_rst_l, i_rst_n). Internal signals such as rst_bitCountH only restart a counter, so they do not count."""
    return bool(RESET.match(name)) or (name in inputs and bool(set(name.lower().split("_")) & RESET_WORD))


class _Design:
    def __init__(self, code: str):
        self.raw = code.splitlines()
        self.lines = [tr._strip(l) for l in self.raw]
        self.n = len(self.lines)
        _, _, self.counters, _ = tr._design_facts(code)
        self.outputs = tr._design_facts(code)[0]
        self.inputs = tr.input_ports(code)
        text = "\n".join(self.lines)
        self.params = {m for l in self.lines if re.match(r"(?:localparam|parameter)\b", l)
                       for m in re.findall(rf"({tr.ID})\s*=(?!=)", l)}
        decl = [l for l in self.lines if re.match(r"(?:input|output|inout|reg|wire|logic|integer|genvar)\b", l)]
        self.declared = {x for m in re.findall(r"\b(?:input|output|inout|reg|wire|logic|integer|genvar)\b[^;]*", text)
                         for x in tr._ids(m)}            # a declaration may run over several lines
        self.has_include = "`include" in text
        self.one_bit = {x for l in decl if "[" not in l and not re.match(r"(?:integer|genvar)\b", l) for x in tr._ids(l)}
        self.headers = {}            # line no -> (condition, body line numbers)
        for i in range(1, self.n + 1):
            c = _cond(self.lines[i - 1])
            if c:
                self.headers[i] = (c[0], self._body(i, c[1]))
        self.reset = set()
        for i, (cond, body) in self.headers.items():
            ids = tr._ids(cond)
            if ids and all(is_reset(x, self.inputs) for x in ids):
                self.reset |= set(body)
        for i, l in enumerate(self.lines, 1):            # 'reg ena = 0;' is a start value, not a normal write
            if re.match(r"(?:reg|logic)\b", l) and (a := self.assign(i)) and self.is_const(a[1]):
                self.reset.add(i)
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

    def is_const(self, rhs):
        """A literal, a parameter of this file, or a name defined in an `include file (HI, LO, s_stop)."""
        rhs = rhs.strip()
        return bool(tr.CONST.match(rhs)) or (bool(re.fullmatch(tr.ID, rhs)) and (
            rhs in self.params or (self.has_include and rhs not in self.declared)))

    def rare_and(self):
        """{wire: (number of ANDed bits, lines)} for wires that are only an AND of single bits
        ('a[0] & ~a[1] & ...', also through other such wires)."""
        defs = {}
        for i in range(1, self.n + 1):
            if self.lines[i - 1].startswith("assign") and (a := self.assign(i)):
                defs.setdefault(a[0], []).append((i, a[1]))

        def walk(name, seen):
            if len(defs.get(name, [])) != 1 or name in seen:
                return None
            i, rhs = defs[name][0]
            n, ls = 0, {i}
            for term in re.split(r"&&?", rhs):
                term = re.sub(r"[()~!\s]", "", term)
                if re.fullmatch(rf"{tr.ID}\[\d+\]", term):
                    n += 1
                elif re.fullmatch(tr.ID, term) and (sub := walk(term, seen | {name})):
                    n, ls = n + sub[0], ls | sub[1]
                else:
                    return None
            return n, ls
        return {w: r for w in defs if (r := walk(w, frozenset()))}

    def rare_wires(self):
        """{wire: lines} for ANDs of RARE_BITS or more bits taken from DIFFERENT signals. ANDing the bits of one
        bus is a normal address decoder."""
        def names(ls):
            return {b for n in ls for b in re.findall(rf"({tr.ID})\s*\[\s*\d+\s*\]", self.assign(n)[1])}
        return {w: ls for w, (bits, ls) in self.rare_and().items() if bits >= RARE_BITS and len(names(ls)) > 1}

    def is_pattern(self, i, code):
        return tr.type_from_lines([self.raw[i - 1]], code)[0] is not None


def find_payload(code: str, trigger_lines: list[int]) -> tuple[list[int], str]:
    """Payload line numbers implied by the trigger lines, with a short explanation ([] if none)."""
    P, why, _ = trace(code, trigger_lines)
    return P, why


def trace(code: str, trigger_lines: list[int]) -> tuple[list[int], str, set[str]]:
    """(payload lines, explanation, hidden-state signals) traced from the trigger lines. If the strict pass
    finds no payload, a wider one also follows flags set on a trigger line itself, registers moved by a
    rare-value comparison (a hidden command sequence) and wires that are a wide AND of single bits."""
    d = _Design(code)
    P, why, S = _trace(d, code, trigger_lines, False)
    if not P and _config.TRACE_WIDE:
        wide = _trace(d, code, trigger_lines, True)
        if wide[0]:
            return wide
    if not P and _config.TRACE_WIRE:
        wire = follow_wire(d, set(trigger_lines))
        if wire[0]:
            return wire
    return P, why, S


CONDITION = re.compile(r"[=!]=|<=?|>=?|&|\|\|")


def condition_wires(d, nums) -> set[str]:
    """One-bit internal wires that a given line computes from a condition ('wire hit = (a == ~b);')."""
    out = set()
    for n in nums:
        if not 1 <= n <= d.n or n in d.headers or not re.match(r"(?:assign|wire|logic)\b", d.lines[n - 1]):
            continue
        a = d.assign(n)
        if (a and a[0] in d.declared and a[0] not in d.outputs | d.inputs and CONDITION.search(a[1])
                and not re.search(rf"\[[^\]]*\]\s*{re.escape(a[0])}\b", "\n".join(d.lines))):       # not a bus
            out.add(a[0])
    return out


def one_bus_ands(code: str) -> set[str]:
    """Wires that AND plain bits of a single signal: an ordinary address decoder, no sign of a hidden trigger."""
    d = _Design(code)
    return {w for w, (_, ls) in d.rare_and().items()
            if len({b for n in ls for b in re.findall(rf"({tr.ID})\s*\[\s*\d+\s*\]", d.assign(n)[1])}) == 1}


def follow_wire(d, nums) -> tuple[list[int], str, set[str]]:
    """config.TRACE_WIRE: the trigger is a named one-bit condition without any stored state. The payload is then
    whatever reads that wire: 'y <= x & ~hit', 'y <= hit ? a : b', or the branch of 'if (hit)' (for 'if (!hit)'
    its else branch). Wires that only pass the condition on are followed."""
    W = condition_wires(d, nums)
    P, grew = set(), bool(W)
    while grew:
        grew = False
        for i in range(1, d.n + 1):
            if i in nums or i in P or i in d.reset or not d.reads(i) & W:
                continue
            more = condition_wires(d, [i]) - W
            if more and i not in d.headers:
                W |= more
                grew = True
            elif i in d.headers:
                neg = re.search(rf"[!~]\s*\(?\s*(?:{'|'.join(map(re.escape, W))})\b", d.headers[i][0])
                P |= {j for j in (d.else_body(i) if neg else d.headers[i][1]) if d.assign(j) and j not in d.reset}
            else:
                P.add(i)
    return sorted(P), f"the lines that use the condition {sorted(W)}", W if P else set()


MAGIC = re.compile(r"==\s*(\d+)\s*'\s*[sS]?[bBdDhHoO]\s*[0-9a-fA-F_]+")
RARE_BITS = 8


def _trace(d, code: str, trigger_lines: list[int], wide: bool) -> tuple[list[int], str, set[str]]:
    T = {n for n in trigger_lines if 1 <= n <= d.n}
    if not T:
        return [], "no trigger lines", set()

    def state_like(reg, region, trigger_only=True):
        ws = d.writes.get(reg, [])
        if reg in d.counters:
            return not (_config.TRACE_WIRE and reg in d.outputs)     # a count shown on a port is not hidden
        if ws and all(tr.CONST.match(rhs) for _, rhs in ws):
            return True                                   # flag
        if ws and reg in d.one_bit and all(d.is_const(rhs) for _, rhs in ws):
            return True                                   # flag set to a named constant (ena = HI)
        return trigger_only and bool(ws) and reg not in d.outputs and all(ln in region for ln, _ in ws)

    # a counter whose bits are only some of many ANDed bits is ordinary data there, not the hidden state
    anded = {n for ls in d.rare_wires().values() for n in ls} if _config.TRACE_WIDE else set()
    S = {x for n in T - anded for x in tr._ids(d.lines[n - 1])} & d.counters
    for n in T:
        a = d.assign(n)
        if a and a[0] in d.counters:
            S.add(a[0])

    def writes_state(body):  # counters / flags only: 'written nowhere else' would be circular here
        return any((a := d.assign(j)) and state_like(a[0], set(), trigger_only=False) for j in body)

    gating = set()
    R = set(T)
    if wide:
        for n in T:
            a = d.assign(n)
            if a and n not in d.reset and a[0] not in d.outputs and state_like(a[0], set(), trigger_only=False):
                S.add(a[0])                               # the trigger line itself sets a flag
            near = [n] if n in d.headers else [h for h, (_, body) in d.headers.items() if n in body]
            for h in near:                                # 'if (data == 8'hAA) st <= S1;' moves a hidden sequence
                if any(int(w) >= RARE_BITS for w in MAGIC.findall(d.headers[h][0])) \
                        and not tr._ids(d.headers[h][0]) & d.counters:
                    S |= {b[0] for j in d.headers[h][1] if (b := d.assign(j)) and b[0] not in d.outputs
                          and all(d.is_const(r) for _, r in d.writes.get(b[0], [(0, "x y")]))}
        for w, ls in d.rare_wires().items():
            if ls & T:
                S.add(w)
                R |= ls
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
                    if _config.TRACE_WIDE and not re.search(r"!|~|<", d.headers[i][0]):
                        # 'if (hidden) x <= y;' - runs only while the hidden state is active
                        P |= {j for j in body if (b := d.assign(j)) and b[0] not in S}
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


def hidden_fsm(code: str, trigger_lines: list[int], moves_too: bool = False) -> tuple[list[int], list[int], str] | None:
    """The model named 'if (st == S)' as the trigger, but that line only USES a hidden state machine: the
    trigger is the logic that moves 'st'. Only when 'st' is driven by a dedicated input - a port read
    nowhere else in the module - so a design's normal state machine is never taken for a trigger.
    With moves_too, a line that assigns 'st' also counts. Returns (trigger lines, payload lines, explanation) or None."""
    d = _Design(code)
    inputs = tr.input_ports(code)
    regs = {r for r in d.writes}
    for n in trigger_lines:
        if n not in d.headers and not (moves_too and 1 <= n <= d.n and d.assign(n)):
            continue
        ids = (tr._ids(d.headers[n][0]) if n in d.headers else {d.assign(n)[0]}) & (regs | inputs)
        if len(ids) != 1 or not ids <= regs or ids & d.counters:
            continue
        st = next(iter(ids))
        if n not in d.headers and (st in d.outputs or not re.search(rf"\bcase\s*\(\s*{re.escape(st)}\s*\)", "\n".join(d.lines))):
            continue                                     # an assignment only counts when it moves a real state register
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
        if not found and _config.TRACE_WIDE and (fsm := hidden_fsm(code, trig, moves_too=True)):
            moves, found, why = fsm
            t["model_trigger"] = t.get("trigger")
            t["trigger"] = {"mechanism": "-", "lines": [{"line": n, "code": fl[n - 1].strip(),
                                                         "reason": "[payload finder] " + why} for n in moves]}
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
