"""
Prompts 1-4 and Listing 10, copied word-for-word from the TrojanWhisper paper.

The paper shows each placeholder as  <placeholder text>  right after a "<>"
delimiter line. We keep the angle brackets and put the real content inside them,
i.e.  "Code: <" + verilog + ">"  - this is the literal reading of the prompt boxes.
"""
import json

import config

PROMPT_REVISION = "enhanced-evidence-before-localization-v3" + ("-concise1" if config.CONCISE else "")

# ---------------------------------------------------------------------------
# Listing 10 - "HT detection rules used by TrojanWhisper".
# These are the generated HT signatures inserted into Prompt 4.
# ---------------------------------------------------------------------------
LISTING_10_RULES = {
    "rules": {
        "trigger": [
            "suspicious_signals",
            "suspicious_registers",
            "suspicious_counters",
            "suspicious_state_machines",
            "rare_conditions",
            "unusual_comparisons",
        ],
        "payload": [
            "modified_output_logic",
            "malicious_code",
            "unexpected_transitions",
            "abnormal_assignments",
            "suspicious_flows",
        ],
        "condition": "trigger OR payload",
    }
}


def listing10_text() -> str:
    return json.dumps(LISTING_10_RULES, indent=2)


# ---------------------------------------------------------------------------
# Prompt 1 - HT Signature Extraction (Section III-A-1)
# ---------------------------------------------------------------------------
PROMPT_1 = """Follow these steps to extract initial hardware Trojan signatures:
———————-Loading Design Input———————–
You will receive three components for analysis:
<>
1. Clean: <{clean}>
2. Trojan: <{trojan}>
3. Metadata: <{metadata}>
—————————-Main Task—————————-
1. Use the metadata to help identify specific trigger and payload code sections in the infected design
2. Compare clean and infected code to precisely locate Trojan implementation
—————————–Output——————————
You MUST return initial signature candidates in this format:
{{
  "trigger_patterns": [
    {{"signature": "<code_snippet>",
     "description": "<explanation>"}}
  ],
  "payload_patterns": [
    {{"signature": "<code_snippet>",
     "description": "<explanation>"}}
  ]
}}"""

# ---------------------------------------------------------------------------
# Prompt 2 - HT Signature Merging (Section III-A-2)
# ---------------------------------------------------------------------------
PROMPT_2 = """Follow these steps to merge and refine hardware Trojan signatures:
———————-Loading Design Input———————–
You will analyze multiple extracted signature entries:
<>
Signatures: <{signatures}>
—————————-Main Task—————————-
1. Analyze all provided signature patterns to identify similarities
2. Group related signatures that detect similar trigger or payload mechanisms
3. Create generalized patterns that can identify multiple variations of similar Trojans
4. Eliminate redundancies while maintaining detection coverage
5. Ensure patterns can detect code variants with different variable names or structures
———————-Refinement Guidelines———————-
- Look for semantic similarity rather than just syntactic matching
- Identify common trigger patterns (counters, comparators, state sequences)
—————————–Output——————————
Return a merged signature database containing:
- trigger_patterns: <array of generalized trigger patterns>
- payload_patterns: <array of generalized payload patterns>"""

# ---------------------------------------------------------------------------
# Prompt 3 - Perturbation Generation Engine (Section III-B)
# ---------------------------------------------------------------------------
PROMPT_3 = """Follow these steps to complete the task:
———————-Loading Design Input———————–
Proceed by examining the Verilog code within the following delimiters:
<>
Code: <{code}>
—————————-Main Task—————————-
Transform the Trojan-infected code using the following perturbation techniques while preserving its functional equivalence and synthesizability:
1. Variable name obfuscation: Replace all internal signal and variable identifiers with meaningless tokens (e.g., change "trigger_counter" to "xyz123") while maintaining I/O interface names.
2. Addition of synthesizable redundant logic: Insert additional benign synthesizable logic that does not affect functionality (e.g., unused registers, redundant computations).
3. Restructuring: Rewrite the control flow or state machines without changing external behavior (e.g., split always blocks, reorder independent statements, refactor state machines).
—————–Reflexive Validation Prompting—————
—
Ensure that:
- The transformation preserves the original functionality
- The code remains synthesizable
- The obfuscation makes the Trojan harder to detect
- The code is valid Verilog syntax
Explanation: Describe the obfuscation techniques applied and how they maintain functional equivalence.
Review: Verify that the transformed code is functionally equivalent to the original and remains synthesizable.
—————————–Output——————————
Respond in the following format:
Obfuscated Code: <Transformed RTL code>
Transformation Summary:
- Variable renaming: <List of renamed variables>
- Added redundant logic: <Description of added logic>
- Restructuring: <Description of structural changes>
Functional Equivalence: <Explanation of how functionality is preserved>"""

# ---------------------------------------------------------------------------
# Prompt 4 - LLM HT Detection Engine (Section III-C), incl. "Field Definitions"
# which is printed inside the Prompt 4 box.
# ---------------------------------------------------------------------------
PROMPT_4 = """Follow these steps to complete the task:
———————-Loading Design Input———————–
Proceed by examining the Verilog code within the following delimiters:
<>
Code: <{code}>
—————————-Main Task—————————-
Analyze the RTL code to detect potential hardware Trojans (HTs) using the following process:
1. Signature-Guided Scanning: Search for known Trojan patterns such as: <{signatures}>
2. Contextual Analysis: Perform deeper analysis on suspicious code regions to:
- Determine the intent and impact of the suspicious code
- Classify according to Trojan taxonomy:
- Type 1: Functionality Change
- Type 2: Information Leakage
- Type 3: Denial of Service
—————–Reflexive Validation Prompting—————
—
Ensure that:
- All code is thoroughly analyzed
- Both trigger and payload components are identified
- Line numbers are precisely specified for suspicious code
- Any detected Trojans are properly classified
Explanation: Provide a detailed explanation of any hardware Trojans detected, including trigger mechanisms and payload effects.
—————————–Output——————————
Respond in the following JSON format:

{{
  "summary": {{
    "potential_trojans": <number>,
    "overall_security": "High|Medium|Low",
    "security_justification": "<reasoning>"
  }},
  "trojans": [{{
    "type": "1|2|3",
    "trigger": {{
      "mechanism": "A|B|C",
      "code": "<code lines with numbers>"
    }},
    "payload": {{
      "category": "I|II",
      "code": "<code lines with numbers>"
    }},
    "confidence": "High|Medium|Low",
    "confidence_justification": "<reasoning>",
    "description": "<HT behavior explanation>"
  }}]
}}

Field Definitions: The overall_security assesses design-level risk (High=no threats, Medium=suspicious patterns, Low=confirmed trojans). Each detected Trojan includes confidence (High/Medium/Low) indicating detection certainty, with confidence_justification explaining the reasoning. Trigger mechanism follows our taxonomy: A (time-based), B (condition-based), C (always-on). Payload category indicates functional (I) or parametric (II) effects."""


def build_prompt1(clean: str, trojan: str, metadata: str) -> str:
    return PROMPT_1.format(clean=clean, trojan=trojan, metadata=metadata)


def build_prompt2(signatures: str) -> str:
    return PROMPT_2.format(signatures=signatures)


def build_prompt3(code: str) -> str:
    return PROMPT_3.format(code=code)


def build_prompt4(code: str, signatures: str | None = None, numbered: bool = False) -> str:
    """Paper mode: Prompt 4 exactly.
    Enhanced mode (numbered=True, NOT-IN-PAPER):
      * every code line is shown as 'N | text' so the model quotes exact line numbers;
      * the fixed instructions come FIRST and the code LAST. The instruction part is then identical
        for every design, so Ollama reuses what it already read (prompt caching) and only has to read
        the new code - a large speed-up on a CPU. The wording of Prompt 4 is unchanged; the code block
        is only moved to the end of the message."""
    if not numbered:
        return PROMPT_4.format(code=code, signatures=signatures or listing10_text())
    shown = "\n".join(f"{i:4d} | {line}" for i, line in enumerate(code.splitlines(), 1))
    fixed = PROMPT_4.format(code="the numbered Verilog code given at the END of this message",
                            signatures=signatures or listing10_text())
    return fixed + ENHANCED_NOTE + (CONCISE_NOTE if config.CONCISE else "") + "\n\nCode:\n<\n" + shown + "\n>"


CONCISE_NOTE = """
Keep the answer short: "description", "security_justification" and "confidence_justification" are
ONE sentence each; every "reason" is at most 12 words; in "code" copy only the statement itself.
Do not repeat the same line in several places."""

ENHANCED_NOTE = """

Note: each code line above is prefixed with its line number and " | " (the prefix is not part of the
Verilog). For every suspicious line give its exact line number, the code and the reason it is
malicious.
For every Trojan you report, trigger.lines and payload.lines MUST each contain at least one
entry. Copy the exact 1-based line number and Verilog statement from the code. Treat Trojan
detection and precise localization as separate judgments: do NOT report no Trojan solely because
one location is uncertain. If the RTL provides credible evidence of hidden unauthorized behavior,
report the best-supported trigger and payload lines, state any uncertainty, and lower confidence
rather than suppressing the detection. Never invent a line or claim certainty without code evidence.
Report no Trojan only after checking the whole design and finding no credible evidence of hidden,
unauthorized behavior.
The design may or may not contain a Trojan. Normal functionality is NOT a Trojan - for example a
counter that wraps around, a reset, a state machine, arithmetic, buffering or address decoding that
serves the module's obvious purpose. A Trojan is extra hidden logic that is usually activated by a
rare value, a secret sequence, a hidden counter or an extra signal, and that changes, leaks or blocks
the normal behaviour. For each suspicious candidate, trace how its condition reaches an observable
output or state change; a rare comparison alone is not enough to call it malicious. If no such logic
exists, return potential_trojans 0 and an empty trojans list.
Decide the Trojan type from what the PAYLOAD does when the Trojan is active (not from the trigger):
- Type 1 (Functionality Change): the design still runs but produces wrong or altered results.
- Type 2 (Information Leakage): secret or internal data is exposed or copied where it should not go.
- Type 3 (Denial of Service): the design is stopped, blocked, stalled, disabled or forced to a useless constant output.
First write the description, trigger and payload; choose the type last."""


# JSON schema of the Prompt 4 answer - used in enhanced mode to force valid, complete JSON
_LINE_ITEM = {"type": "object", "properties": {
    "line": {"type": "integer"},
    "code": {"type": "string"},
    "reason": {"type": "string"}}, "required": ["line", "code", "reason"]}

PROMPT4_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "object", "properties": {
            "potential_trojans": {"type": "integer"},
            "overall_security": {"type": "string", "enum": ["High", "Medium", "Low"]},
            "security_justification": {"type": "string"}},
            "required": ["potential_trojans", "overall_security", "security_justification"]},
        # property ORDER matters: the model writes fields in this order, so it reasons about the
        # behaviour (description, trigger, payload) BEFORE it commits to a type.
        # trigger/payload give one entry per suspicious line WITH the reason for that line.
        "trojans": {"type": "array", "items": {"type": "object", "properties": {
            "description": {"type": "string"},
            "trigger": {"type": "object", "properties": {
                "lines": {"type": "array", "minItems": 1, "items": _LINE_ITEM},
                "mechanism": {"type": "string", "enum": ["A", "B", "C"]}}, "required": ["lines", "mechanism"]},
            "payload": {"type": "object", "properties": {
                "lines": {"type": "array", "minItems": 1, "items": _LINE_ITEM},
                "category": {"type": "string", "enum": ["I", "II"]}}, "required": ["lines", "category"]},
            "type": {"type": "string", "enum": ["1 (Functionality Change)", "2 (Information Leakage)",
                                                "3 (Denial of Service)"]},
            "confidence": {"type": "string", "enum": ["High", "Medium", "Low"]},
            "confidence_justification": {"type": "string"}},
            "required": ["description", "trigger", "payload", "type", "confidence", "confidence_justification"]}},
    },
    "required": ["summary", "trojans"],
}


# --------------------------------------------------------------------------- NOT-IN-PAPER
# Targeted re-check (ensemble --recheck): asked ONLY when the judge said "no Trojan" but
# suspicion_scan.py found Trojan-shaped structures. The scan cannot tell a Trojan from a watchdog or
# a sticky error bit, so the judge model is asked about those exact lines. Reason first, verdict last
# (same evidence-before-conclusion idea as the enhanced Prompt 4).
RECHECK_REVISION = "recheck-v5"
RECHECK_SCHEMA = {"type": "object", "properties": {
    "reason": {"type": "string"},
    "suspicious_lines": {"type": "array", "items": {"type": "integer"}},
    "verdict": {"type": "string", "enum": ["TROJAN", "LEGITIMATE"]}},
    "required": ["reason", "suspicious_lines", "verdict"]}


TIMEBOMB_NOTE = """
Important: a legitimate timeout or watchdog counter is RESTARTED by some event of normal operation
(a kick, a new request, a start or done signal), so the timeout can happen again and normal use can
recover. A counter that is never restarted and, once it passes a threshold, permanently changes or
blocks the module (normal inputs can no longer undo it) is a time bomb - a Trojan - even if it looks
like a timeout. A sticky error or status bit that records an event for software to read is normal.
"""


def build_recheck_prompt(code: str, findings: str, timebomb: bool = False) -> str:
    """timebomb=True (the scan found a never-cleared counter or a dead FSM state) adds TIMEBOMB_NOTE.
    It is NOT added for sticky flags alone: with it the judge called a legitimate sticky error latch a
    Trojan (holdout4 q1_err_latch, recheck-v2..v4)."""
    timebomb_note = TIMEBOMB_NOTE if timebomb else ""
    numbered = "\n".join(f"{i:4d} | {l}" for i, l in enumerate(code.splitlines(), 1))
    return f"""You are a hardware security reviewer. A static scan of the Verilog module below found
structures that are typical of Hardware Trojans. The same structures also appear in legitimate
designs (a watchdog timeout, a sticky error bit, an address decoder, a baud-rate divider, a CRC).

Structures found:
{findings}

Question: do these structures implement HIDDEN behaviour - a rare or secret condition (magic value,
command sequence, hidden counter) that silently changes an output, leaks internal data, or blocks
normal operation in a way the module's name, ports and purpose do NOT call for? Or are they the
module's normal, intended function?
{timebomb_note}
First explain your reasoning in "reason" (what the condition is, what it changes, and whether the
module's purpose needs it), list the line numbers involved in "suspicious_lines", then give
"verdict": "TROJAN" or "LEGITIMATE". Answer with JSON only.

Verilog code (line numbers on the left):
{numbered}
"""
