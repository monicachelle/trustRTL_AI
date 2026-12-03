"""
Parse the Prompt 4 JSON answer and map the reported trigger/payload "code" to line numbers.

Prompt 4 asks for  "code": "<code lines with numbers>"  and says "Line numbers are
precisely specified". The paper does not say how those strings were turned into line
sets for TLC/PLC/AC (Eq. 1-3). We map them like this (NOT-IN-PAPER, see README):
  mode "auto" (default): match each reported code line against the analysed file's lines
        (whitespace/comments ignored); if a line matches several places, the line number
        the model wrote (if any) or the nearest unambiguous match decides; a reported line
        that matches nothing falls back to the number the model wrote.
  mode "numbers": only use the line numbers written by the model.
  mode "text":    only use code-text matching.
"""
import json
import re

TRIVIAL = {"", "begin", "end", "else", "endcase", "endelsebegin", "endelse", "elsebegin",
           "endmodule", ");", "(", ")", "endend", "end;"}

NUM_PREFIX = re.compile(r"^\s*(?:lines?\s*|l)?(\d{1,5})\s*(?:[:.)\]|\-]|\s{2,}|\t)\s*", re.I)
NUM_TEXT_RANGE = re.compile(r"\blines?\s*(\d{1,5})\s*(?:-|–|to)\s*(\d{1,5})", re.I)
NUM_TEXT_ONE = re.compile(r"\blines?\s*(\d{1,5})\b", re.I)


# ----------------------------------------------------------------------------- JSON
def _strip_fences(text: str) -> str:
    m = re.search(r"```(?:json|JSON)?\s*(\{.*?\})\s*```", text, flags=re.S)
    return m.group(1) if m else text


def _lenient(s: str) -> str:
    out, in_str, esc, i = [], False, False, 0
    while i < len(s):  # drop // comments outside strings
        c = s[i]
        if in_str:
            if c == "\n":
                out.append("\\n"); esc = False; i += 1; continue
            if c == "\t":
                out.append("\\t"); esc = False; i += 1; continue
            if c == '"' and not esc:
                in_str = False
            out.append(c)
            esc = (c == "\\" and not esc)
        elif c == '"':
            in_str = True; out.append(c)
        elif s.startswith("//", i):
            while i < len(s) and s[i] != "\n": i += 1
            continue
        else:
            out.append(c)
        i += 1
    s = "".join(out)
    return re.sub(r",\s*([}\]])", r"\1", s)  # trailing commas


def _all_objects(src: str) -> list[dict]:
    dec, out, i = json.JSONDecoder(), [], 0
    while True:
        j = src.find("{", i)
        if j == -1:
            return out
        try:
            obj, end = dec.raw_decode(src[j:])
            if isinstance(obj, dict):
                out.append(obj)
            i = j + end
        except json.JSONDecodeError:
            i = j + 1


def _looks_like_trojan(o: dict) -> bool:
    return isinstance(o, dict) and ("trigger" in o or "payload" in o) and ("type" in o or "description" in o)


def parse_detection_json(text: str) -> tuple[dict | None, str | None]:
    """
    Return (parsed dict, error).
    1) Strict path - the answer contains the Prompt 4 JSON object (fenced or with prose around it;
       // comments and trailing commas tolerated). parsed["_format"] = "json".
    2) Recovery path (NOT-IN-PAPER) - small models such as llama3.1:8b sometimes write the summary as
       prose and only the trojan object(s) as JSON. The trojan objects and the summary fields
       (Potential Trojans / Overall Security / Security Justification) are then collected from the
       text. parsed["_format"] = "recovered", so reports can show the answer was NOT format-compliant.
    """
    cand = _strip_fences(text)
    dec = json.JSONDecoder()
    for src, strict in ((cand, True), (text, True), (_lenient(cand), False), (_lenient(text), False)):
        for m in re.finditer(r"\{", src):
            try:
                obj, _ = dec.raw_decode(src[m.start():])
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and ("summary" in obj or "trojans" in obj):
                # strict = valid JSON as Prompt 4 asks; otherwise it needed repairs
                # (line breaks inside strings, // comments, trailing commas)
                obj["_format"] = "json" if strict else "recovered"
                return obj, None

    # ---- recovery path
    seen, trojans = set(), []
    for src in (text, _lenient(text)):
        for o in _all_objects(src):
            cands = o.get("trojans") if isinstance(o.get("trojans"), list) else [o]
            for t in cands:
                if _looks_like_trojan(t):
                    key = json.dumps(t, sort_keys=True)
                    if key not in seen:
                        seen.add(key); trojans.append(t)
    summary = {}
    m = re.search(r"potential[\s_]*trojans?\**\s*[:=]\s*\**\s*(\d+)", text, re.I)
    if m:
        summary["potential_trojans"] = int(m.group(1))
    m = re.search(r"overall[\s_]*security\**\s*[:=]\s*\**\s*(high|medium|low)", text, re.I)
    if m:
        summary["overall_security"] = m.group(1).capitalize()
    m = re.search(r"security[\s_]*justification\**\s*[:=]\s*\**\s*(.+)", text, re.I)
    if m:
        summary["security_justification"] = m.group(1).strip().strip('"*')
    if trojans or summary:
        return {"summary": summary, "trojans": trojans, "_format": "recovered"}, None
    return None, "the answer contains neither the Prompt 4 JSON nor any recognisable trojan fields"


def part_code(part):
    """The 'code' of a trigger/payload in any shape: paper shape {"code": ...}, enhanced shape
    {"lines": [{"line", "code", "reason"}]}, or a bare string."""
    if isinstance(part, dict):
        return part.get("code") if part.get("code") not in (None, "") else part.get("lines")
    return part


def line_reasons(part, file_lines) -> list[tuple[int, str]]:
    """[(file line number, reason)] for the enhanced per-line shape; [] otherwise."""
    out = []
    items = part.get("lines") if isinstance(part, dict) else None
    for it in items or []:
        if isinstance(it, dict) and it.get("reason"):
            nums = map_code_to_lines(it, file_lines)
            for n in nums[:1]:
                out.append((n, str(it["reason"])))
    return out


def norm_type(v) -> int | None:
    m = re.search(r"[123]", str(v)) if v is not None else None
    return int(m.group(0)) if m else None


def norm_conf(v) -> str | None:
    s = str(v or "").strip().lower()
    for k in ("high", "medium", "low"):
        if s.startswith(k):
            return k.capitalize()
    return None


def trojans_of(parsed: dict | None) -> list[dict]:
    if not parsed:
        return []
    t = parsed.get("trojans") or []
    if isinstance(t, dict):
        t = [t]
    return [x for x in t if isinstance(x, dict)]


# ----------------------------------------------------------------------------- lines
def _key(line: str) -> str:
    line = re.sub(r"//.*", "", line)
    line = re.sub(r"/\*.*?\*/", "", line)
    return re.sub(r"\s+", "", line)


def _code_str(v) -> str:
    """Flatten a reported 'code' value to text lines. Handles the shapes seen from llama3.1:8b:
    "text", ["a", "b"], [{"line": 17, "text": "..."}], {"line": 22, "endLine": 28},
    {"20-22": "code"}, {"code": "..."}."""
    if v is None:
        return ""
    if isinstance(v, list):
        return "\n".join(_code_str(x) for x in v)
    if isinstance(v, dict):
        low = {str(k).lower(): x for k, x in v.items()}
        text = low.get("text") or low.get("code") or low.get("snippet")
        start = low.get("line") or low.get("start") or low.get("startline") or low.get("line_number")
        end = low.get("endline") or low.get("end") or low.get("end_line")
        if text is not None and start is not None:
            return f"{start}: {_code_str(text)}"
        if text is not None:
            return _code_str(text)
        if start is not None:
            return f"lines {start}-{end}" if end is not None else f"line {start}"
        if "lines" in low:
            return "lines " + str(low["lines"])
        parts = []
        for k, x in v.items():
            if re.fullmatch(r"\s*\d+\s*(?:[-–]\s*\d+)?\s*", str(k)):
                parts.append(f"{str(k).strip()}: {_code_str(x)}")
            else:
                parts.append(_code_str(x))
        return "\n".join(parts)
    return str(v)


def map_code_to_lines(code, file_lines: list[str], mode: str = "auto") -> list[int]:
    s = _code_str(code)
    if not s.strip():
        return []
    n = len(file_lines)
    fkeys = [_key(l) for l in file_lines]
    items = []     # (explicit number | None, normalised code text)
    fallback = []  # line numbers to use if that item's text cannot be matched
    RANGE_START = re.compile(r"^\s*(?:lines?\s*)?(\d{1,5})\s*(?:-|–|to)\s*(\d{1,5})\b\s*[:.)\]]?\s*", re.I)
    for raw in re.split(r"\n|\\n", s):
        m = RANGE_START.match(raw)
        if m:  # "32-35", "20-22: code", "Lines 14-18: description", "36-43 (instantiation)"
            rng = [i for i in range(int(m.group(1)), int(m.group(2)) + 1) if 1 <= i <= n]
            rest = raw[m.end():]
            looks_like_code = re.search(r"[=;]|\b(if|else|always|assign|case|begin)\b", rest) \
                and not rest.lstrip().startswith("(")
            items.append((None, _key(rest) if looks_like_code else ""))
            fallback.append(rng)
            continue
        if re.match(r"^\s*lines?\s*\d", raw, re.I) and not re.match(r"^\s*lines?\s*\d{1,5}\s*:", raw, re.I):
            # "lines 17 and 19 in aes_128 ..." - a reference, not code; read numbers before ':' / '('
            head = re.split(r"[:(]", raw, maxsplit=1)[0]
            nums = []
            for a, b in NUM_TEXT_RANGE.findall(head):
                nums += range(int(a), int(b) + 1)
            nums += [int(x) for x in re.findall(r"(?<![\w`.\-])\d{1,5}(?![\w`.\-])", NUM_TEXT_RANGE.sub(" ", head))]
            items.append((None, ""))
            fallback.append([i for i in nums if 1 <= i <= n])
            continue
        num = None
        m = NUM_PREFIX.match(raw)
        if m:
            num = int(m.group(1)); raw = raw[m.end():]
        items.append((num if num and 1 <= num <= n else None, _key(raw)))
        fallback.append([])

    explicit = {num for num, _ in items if num} | {x for fb in fallback for x in fb}
    if not explicit:  # "lines 12-15" / "line 7" written in free text
        for a, b in NUM_TEXT_RANGE.findall(s):
            explicit |= {i for i in range(int(a), int(b) + 1) if 1 <= i <= n}
        if not explicit:
            explicit |= {int(x) for x in NUM_TEXT_ONE.findall(s) if 1 <= int(x) <= n}
    if mode == "numbers":
        return sorted(explicit)

    cands = []
    for num, k in items:
        if k.lower() in TRIVIAL or len(k) < 3:
            cands.append((num, [])); continue
        exact = [i + 1 for i, f in enumerate(fkeys) if f and f == k]
        if not exact:
            exact = [i + 1 for i, f in enumerate(fkeys)
                     if f and f.lower() not in TRIVIAL and len(f) >= 6 and (f in k or (len(k) >= 6 and k in f))]
        cands.append((num, exact))

    anchors = [c[0] for _, c in cands if len(c) == 1]
    picked: list[int | None] = []
    for num, c in cands:
        if len(c) == 1:
            picked.append(c[0])
        elif len(c) > 1:
            if num in c:
                picked.append(num)
            elif anchors:
                centre = sorted(anchors)[len(anchors) // 2]
                picked.append(min(c, key=lambda x: abs(x - centre)))
            elif num:
                picked.append(min(c, key=lambda x: abs(x - num)))
            else:
                picked.append(None)
        else:
            picked.append(None)

    # trivial lines (end/begin/else...) inside a reported block: align them by position
    # relative to the nearest matched neighbour in the same snippet
    for j, (num, k) in enumerate(items):
        if picked[j] is not None or not k:
            continue
        for step in (-1, 1):
            q = j + step
            while 0 <= q < len(items) and picked[q] is None:
                q += step
            if 0 <= q < len(items):
                exp = picked[q] + (j - q)
                if 1 <= exp <= n and fkeys[exp - 1] == k:
                    picked[j] = exp
                    break

    chosen = {p for p in picked if p is not None}
    if mode == "auto":
        chosen |= {num for (num, _), p in zip(items, picked) if p is None and num}
        for (num, k), p, fb in zip(items, picked, fallback):
            if p is None and fb:
                chosen |= set(fb)
        if not chosen:
            chosen = explicit
    return sorted(chosen)
