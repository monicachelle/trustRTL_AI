"""
Trojan type from what the payload DOES (NOT-IN-PAPER, enhanced / ensemble modes only).

Why: the first type rules (type_rules.py patterns) matched how the 14 GHOST payloads are SPELLED
(signals named key/k0, chip-selects forced to 1 ...). On 6 unseen designs no pattern fired at all.
These rules look at data flow instead, using the hidden state (counters / flags / trigger-only
registers) that payload_finder.py traced from the trigger:

  Type 2 Information Leakage - under the hidden condition, a value that NEVER reaches an output in
         the design's normal logic is routed to an output (directly or through registers/wires).
  Type 3 Denial of Service   - normal operation is blocked: a condition lets work happen only while
         the hidden state is NOT active ("if (pc != 4'b1010)", "if (!jam)"); a hidden flag is OR-ed /
         AND-ed into a signal so it sticks ("full = ... | jam", "ready = ... && !hold"); or, under the
         hidden condition, a signal is forced to zero or a control signal to a constant.
  Type 1 Functionality Change - under the hidden condition a normally-produced value is computed
         differently (inverted, offset, different branch of "flag ? a : b").
Priority 2 > 3 > 1. Returns None when the payload lines show no data flow it can judge.
"""
import re

import payload_finder as pf
import type_rules as tr

COMPARE = re.compile(r"[\w\[\]:.'$]+\s*(?:==|!=|<=|>=|<|>)\s*[\w\[\]:.'$+\- ]+")


INSTEAD = "writes a different value instead"


def _assign(line: str):
    """(lhs, rhs) of an assignment line - shared parser in payload_finder.parse_assign()."""
    return pf.parse_assign(line)


def _ternary(rhs: str):
    """(condition, then, else) of a top-level 'c ? a : b', else None."""
    depth, q = 0, None
    for i, ch in enumerate(rhs):
        depth += {"(": 1, ")": -1, "{": 1, "}": -1, "[": 1, "]": -1}.get(ch, 0)
        if depth == 0 and ch == "?" and q is None:
            q = i
        elif depth == 0 and ch == ":" and q is not None:
            return rhs[:q].strip(), rhs[q + 1:i].strip(), rhs[i + 1:].strip()
    return None


def _negated(cond: str, hidden: set[str]) -> bool:
    """True if the condition requires a hidden signal to be NOT active (normal-operation gate)."""
    for h in hidden:
        h = re.escape(h)
        if re.search(rf"(!|~)\s*{h}\b|\b{h}\b\s*(\[[^\]]*\])?\s*(!=|<(?!=))", cond):
            return True
    return False


def _else_writes(d, i: int) -> list[tuple[int, str, str]]:
    """(line, lhs, rhs) in the else branch of the if on line i that write a signal its then-branch writes too."""
    body = d.headers[i][1]
    if not body:
        return []
    k = max(body) + 1
    while k <= d.n and d.lines[k - 1] in ("", "end"):
        k += 1
    m = re.match(r"^(?:end\s+)?else\b(?!\s*if)\s*(.*)$", d.lines[k - 1]) if k <= d.n else None
    if not m:
        return []
    rest = m.group(1).strip()
    if rest.startswith("begin"):
        nums = [(j, d.lines[j - 1]) for j in d._block(k + 1)]
    else:
        nums = [(k, rest)] if rest else [(k + 1, d.lines[k])] if k < d.n else []
    then = {a[0] for j in body if (a := _assign(d.lines[j - 1]))}
    return [(j, *a) for j, l in nums if (a := _assign(l)) and a[0] in then]


def _terms(rhs: str):
    """Top-level operands of an expression, split at | ^ & + - (and || &&) outside brackets."""
    out, depth, cur = [], 0, ""
    for ch in rhs:
        depth += {"(": 1, ")": -1, "{": 1, "}": -1, "[": 1, "]": -1}.get(ch, 0)
        if depth == 0 and ch in "|^&+-":
            out.append(cur); cur = ""
        else:
            cur += ch
    return [x for x in out + [cur] if x.strip()]


def normal_part(rhs: str, hidden: set[str]) -> str:
    """The part of a payload expression that does NOT depend on the hidden state: the normal branch
    of 'flag ? a : b', or the operands without a hidden signal ('^data ^ (en & secret)' -> '^data')."""
    tern = _ternary(rhs)
    if tern and tr._ids(tern[0]) & hidden:
        return tern[1] if _negated(tern[0], hidden) else tern[2]
    return " ".join(x for x in _terms(rhs) if not tr._ids(x) & hidden)


def _flows(lines, skip, hidden=None):
    """reg/wire -> set of signals assigned from it (edges src -> dst), ignoring the 'skip' lines.
    With `hidden`, a skipped line whose expression reads hidden state still contributes the edges of
    its normal part (normal_part())."""
    edges = {}
    for i, l in enumerate(lines, 1):
        a = _assign(l)
        if not a:
            continue
        rhs = a[1]
        if i in skip:
            # only an expression that itself mixes hidden and normal operands keeps its normal part;
            # a line gated by a hidden 'if' is entirely hidden
            if hidden is None or not tr._ids(rhs) & hidden:
                continue
            rhs = normal_part(rhs, hidden)
        for src in tr._ids(rhs):
            edges.setdefault(src, set()).add(a[0])
    return edges


def _reaches(sig, edges, outputs, seen=None):
    seen = (seen or set()) | {sig}
    if sig in outputs:
        return True
    return any(_reaches(d, edges, outputs, seen) for d in edges.get(sig, ()) if d not in seen)


def _is_state(d, reg: str) -> bool:
    """reg, or the register loaded from it, is the subject of a case statement (state / next_state)."""
    subj = {m for l in d.lines for m in re.findall(rf"\bcase\s*\(\s*({tr.ID})\s*\)", l)}
    return reg in subj or any(reg == rhs for s in subj for _, rhs in d.writes.get(s, []))


def type_from_behaviour(code: str, payload_lines: list[int], trigger_lines: list[int]):
    """(type, reason) or (None, reason)."""
    d = pf._Design(code)
    lines = d.lines
    _, _, hidden = pf.trace(code, trigger_lines)
    T = {n for n in trigger_lines if 1 <= n <= d.n}
    if not hidden:                                      # no traced state: counters/flags named in the trigger
        hidden = {x for n in T for x in tr._ids(lines[n - 1])} & d.counters
    if not hidden and (fsm := pf.hidden_fsm(code, sorted(T), moves_too=True)):
        hidden = {a[0] for n in fsm[0] if (a := d.assign(n))}
    control = {h for h in hidden if h in d.counters or
               (d.writes.get(h) and all(tr.CONST.match(r) or (h in d.one_bit and d.is_const(r)) for _, r in d.writes[h]))}
    control |= hidden & pf.condition_wires(d, range(1, d.n + 1))
    P = [n for n in payload_lines if 1 <= n <= d.n]
    outputs = d.outputs
    all_edges = _flows(lines, set())
    # "if (cnt != N) y <= a; else y <= b;" - the else branch is the hidden one
    instead = {i: _else_writes(d, i) for i in P
               if i in d.headers and tr._ids(d.headers[i][0]) & hidden and _negated(d.headers[i][0], hidden)}
    normal_edges = _flows(lines, set(P) | T | {j for ws in instead.values() for j, _, _ in ws}, hidden)
    parents = {}
    for h, (_, body) in d.headers.items():
        for j in body:
            parents.setdefault(j, []).append(h)

    def under_hidden(i):
        # a condition that needs the hidden state to be INACTIVE guards normal work, not the payload
        return any((h in T or tr._ids(d.headers[h][0]) & hidden) and not _negated(d.headers[h][0], hidden)
                   for h in parents.get(i, []))

    def carried(expr):
        expr = COMPARE.sub(" ", expr)
        return {x for x in tr._ids(expr) - control if not d.is_const(x)}      # HI, LO ... carry no data

    def leak(lhs, expr):
        """A value is routed to an output it never reaches in the design's normal logic."""
        targets = {o for o in outputs if _reaches(lhs, all_edges, {o})}
        for x in sorted(carried(expr)):
            if x == lhs:
                continue
            for o in sorted(targets):
                if x != o and not _reaches(x, normal_edges, {o}):
                    return f"'{x}' never reaches output '{o}' normally, but the payload routes it there"
        return None

    votes = {}
    for i in P:
        line = lines[i - 1]
        c = pf._cond(line)
        a = _assign(line)
        if c and not a:
            for j, lhs, rhs in instead.get(i, []):
                why = leak(lhs, rhs)
                if why:
                    votes.setdefault(2, f"line {j}: {why}")
                elif tr._is_zero(rhs):
                    votes.setdefault(3, f"line {j}: '{lhs}' forced to zero under the hidden condition")
                else:
                    votes.setdefault(1, f"line {j}: hidden state {INSTEAD}: {lines[j - 1]}")
            if instead.get(i):
                continue
            if tr._ids(c[0]) & hidden and _negated(c[0], hidden):
                votes.setdefault(3, f"line {i}: normal operation only while hidden state is inactive: {line}")
            continue
        if not a:
            continue
        lhs, rhs = a
        tern = _ternary(rhs)
        if tern and (tr._ids(tern[0]) & hidden or i in T):     # i in T: trigger and payload on one line
            neg = _negated(tern[0], hidden)
            hid_branch, norm_branch = (tern[2], tern[1]) if neg else (tern[1], tern[2])
            why = leak(lhs, hid_branch)
            if why:
                votes.setdefault(2, f"line {i}: {why}")
            elif tr._is_zero(hid_branch) and not tr._is_zero(norm_branch):
                votes.setdefault(3, f"line {i}: hidden state forces '{lhs}' to zero")
            else:
                votes.setdefault(1, f"line {i}: hidden state switches '{lhs}' to a different value")
            continue
        flag_terms = tr._ids(rhs) & control
        if flag_terms:
            if re.search(rf"(\|\|?)\s*\(?\s*({'|'.join(map(re.escape, flag_terms))})\b", rhs) or \
               re.search(rf"\b({'|'.join(map(re.escape, flag_terms))})\s*\)?\s*\|", rhs) or \
               re.search(rf"&&?\s*[!~]\s*({'|'.join(map(re.escape, flag_terms))})\b", rhs):
                votes.setdefault(3, f"line {i}: hidden flag {sorted(flag_terms)} sticks '{lhs}'")
                continue
        in_hidden = under_hidden(i) or bool(tr._ids(rhs) & hidden)
        if not in_hidden:
            continue
        why = leak(lhs, rhs)
        if why:
            votes.setdefault(2, f"line {i}: {why}")
        elif tr._is_zero(rhs) or tr.forces_control(lhs, rhs, code):
            votes.setdefault(3, f"line {i}: '{lhs}' forced to a constant under the hidden condition")
        elif lhs not in hidden and d.is_const(rhs) and _is_state(d, lhs):
            votes.setdefault(3, f"line {i}: the design's own state machine '{lhs}' is forced to a state under the hidden condition")
        elif lhs not in hidden and _reaches(lhs, all_edges, outputs):
            votes.setdefault(1, f"line {i}: '{lhs}' computed differently under the hidden condition")
    for t in (2, 3, 1):
        if t in votes:
            return t, votes[t]
    return None, "no data-flow rule applied"
