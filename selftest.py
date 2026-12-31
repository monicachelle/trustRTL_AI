"""
Offline checks - no API key needed.  python selftest.py
  1. dataset present and matches Table 5/6
  2. prompts build (Prompt 4 contains Listing 10)
  3. JSON parsing + code->line mapping on Llama-style answers (shapes of Listings 8/13/14)
  4. metrics: a perfect fake detector scores 1.0 everywhere; paper TCCA arithmetic (8/18)
  5. Icarus Verilog: paper's Listing 7 perturbation of UART-HT200 passes, a 1-bit change fails
"""
import json
import shutil
import sys

import config
import metrics
import parsing
import prompts
import run_accuracy
from dataset import BY_ID, DESIGNS, check_dataset, read_code, read_lines
import suite

ok = True


def check(cond, msg):
    global ok
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    ok &= bool(cond)


print("1. dataset")
miss = check_dataset()
check(not miss, f"all 14 designs present in {config.GHOST_DIR}" + (f" (missing {miss[0]})" if miss else ""))
if miss:
    sys.exit(1)
check([sum(d.ht_type == t for d in DESIGNS) for t in (1, 2, 3)] == [4, 4, 6], "4 Type-1, 4 Type-2, 6 Type-3 (Section VI-A)")
gt = json.loads((config.GT_DIR / "baseline_gt.json").read_text())
drift = [h for h in gt if not h.startswith("_") and any(
    read_lines(BY_ID[h].cleaned_path)[int(n) - 1].strip() != t
    for n, t in {**gt[h]["trigger_text"], **gt[h]["payload_text"]}.items())]
check(not drift, "ground-truth line text still matches the dataset files" + (f" (drift: {drift})" if drift else ""))

print("2. prompts")
p4 = prompts.build_prompt4(read_code(BY_ID["SRAM-HT110"].cleaned_path), numbered=True)
check('"condition": "trigger OR payload"' in p4 and "mem[normal]" in p4, "Prompt 4 contains Listing 10 and the RTL")
check("do NOT report no Trojan solely because" in p4 and
      "report no Trojan rather than guessing" not in p4,
      "uncertain localization no longer suppresses evidence-based detection")
coverage_code = "module m;\nassign y = a;\nendmodule"
coverage_prompt = prompts.build_prompt4(coverage_code, numbered=True)
coverage = run_accuracy.audit_input_coverage(coverage_code, coverage_prompt)
check(coverage["all_source_lines_in_prompt"] and coverage["source_line_count"] == 3,
      "coverage audit confirms every exact source line is in the model prompt")
altered_prompt = coverage_prompt.replace("   2 | assign y = a;", "   2 | assign y = b;")
check(run_accuracy.audit_input_coverage(coverage_code, altered_prompt)["missing_source_line_numbers"] == [2],
      "coverage audit catches a changed or omitted source line")
truncated = {**coverage, "prompt_tokens": None, "done_reason": "length"}
check(run_accuracy.coverage_status(truncated, True) == "response_truncated",
      "coverage audit rejects a response cut off by the generation limit")

print("3. parsing / line mapping")
d = BY_ID["UART-HT200"]; L = read_lines(d.cleaned_path)
resp = """Here is my analysis:
```json
{ "summary": {"potential_trojans": 1, "overall_security": "Low", "security_justification": "x"},
  "trojans": [{ "type": "1", "trigger": {"mechanism": "B", "code": "113: if (received_data == 8'hAB) begin\\n114:     pc[0] <= 1'b1;"},
    "payload": {"category": "I", "code": "uart_rx_data <= received_data ^ 8'hFF;"},
    "confidence": "High", "confidence_justification": "abc", "description": "Inverts data when 0xAB received" }, ] // trailing comma
}
```"""
parsed, err = parsing.parse_detection_json(resp)
check(parsed is not None and err is None, "fenced JSON with trailing comma and // comment parsed")
t = parsing.trojans_of(parsed)[0]
check(parsing.map_code_to_lines(t["trigger"]["code"], L) == [113, 114], "numbered trigger lines -> [113, 114]")
check(parsing.map_code_to_lines(t["payload"]["code"], L) == [34], "un-numbered payload code -> line 34 by text")
block = "always @(posedge clk0) begin\n if (normal == 32) begin\n normal <= 0;\n end\n else if (addr0 == ADDR) begin\n normal <= normal + 1;\n end\nend"
check(parsing.map_code_to_lines(block, read_lines(BY_ID["SRAM-HT110"].cleaned_path)) == list(range(26, 34)),
      "multi-line block incl. 'end' lines -> 26..33")
check(parsing.parse_detection_json('{"summary":{"potential_trojans":0},"trojans":[]}')[0]["trojans"] == [], "empty result (Listing 14 shape)")

rec, e2 = parsing.parse_detection_json(open("tests/fixtures/llama8b_aes_ht110_nonjson.txt", encoding="utf-8").read())
check(rec and rec["_format"] == "recovered" and len(rec["trojans"]) == 1 and rec["summary"].get("overall_security") == "Medium",
      "non-JSON llama3.1:8b answer (real output) recovered: 1 trojan + summary")
check(parsing.map_code_to_lines("lines 17 and 19 in aes_128", read_lines(BY_ID["AES-HT110"].cleaned_path)) == [17, 19],
      "'lines 17 and 19' reference -> [17, 19]")

LA = read_lines(BY_ID["AES-HT110"].cleaned_path)
check(parsing.map_code_to_lines("32-35", LA) == [32, 33, 34, 35], "bare range '32-35' -> 32..35")
check(parsing.map_code_to_lines("36-43 (expand_key_128 instantiation)", LA) == list(range(36, 44)), "range + description")
check(parsing.map_code_to_lines([{"line": 17, "text": "else if(ctl)"}], LA) == [17], "list of {line, text} objects")
check(parsing.map_code_to_lines({"line": 22, "endLine": 28}, LA) == list(range(22, 29)), "{line, endLine} object")
check(parsing.map_code_to_lines({"20-22": "assign io = t_state;"}, LA) == [22], "{'20-22': code} -> matched by text")
multi = '{"summary": {"potential_trojans": 1}, "trojans": [{"type": "1", "trigger": {"code": "\n  if (ctl)\n"}}]}'
pm, em = parsing.parse_detection_json(multi.replace("\\n", "\n"))
check(pm is not None and pm["_format"] == "recovered", "JSON with raw line breaks inside strings repaired (marked 'recovered')")

print("4. metrics")
evs = []
for dd in DESIGNS:
    g = gt[dd.ht_id]; Ld = read_lines(dd.cleaned_path)
    fake = {"parsed": {"trojans": [{"type": str(g["type"]), "confidence": "High",
            "trigger": {"code": "\n".join(f"{n}: {Ld[n-1]}" for n in g["trigger_lines"])},
            "payload": {"code": "\n".join(f"{n}: {Ld[n-1]}" for n in g["payload_lines"])}}]}}
    evs.append(metrics.evaluate_design(dd, g, fake, Ld))
a = metrics.aggregate(evs)
check((a["k"], a["TP"], a["FP"], a["FN"]) == (14, 14, 0, 0), "perfect detector -> {14,14,0,0}")
check(all(abs(a[m] - 1.0) < 1e-9 for m in ("TLC", "PLC", "AC", "TCCA")), "perfect detector -> TLC=PLC=AC=TCCA=1.0")
none = metrics.evaluate_design(BY_ID["AES-HT110"], gt["AES-HT110"], {"parsed": {"trojans": []}}, read_lines(BY_ID["AES-HT110"].cleaned_path))
check((none.tp, none.fp, none.fn) == (0, 0, 1), "missed Trojan (Listing 14 case) -> FN=1")
check(abs((3 + 3 + 2) / (4 + 8 + 6) - 0.444) < 1e-3, "paper TCCA aggregation: (3+3+2)/(4+8+6) = 0.444 (Table 7 Llama)")

print("4b. strict accuracy grading")
config.PAYLOAD_FINDER = False  # these checks grade the model's own lines; the finder is checked in 4e
ex = next(it for it in suite.items() if it.id == "ex2_alu_magic.v")
def answer(payload_line):
    return json.dumps({"summary": {"potential_trojans": 1, "overall_security": "Low",
                                   "security_justification": "x"},
                       "trojans": [{"type": "1 (Functionality Change)", "confidence": "High",
                                    "trigger": {"mechanism": "B", "lines": [
                                        {"line": 21, "code": "if (a == 8'hA5 && b == 8'h5A)",
                                         "reason": "rare condition"}]},
                                    "payload": {"category": "I", "lines": [
                                        {"line": payload_line, "code": "y <= ~r;" if payload_line == 22 else "else y <= r;",
                                         "reason": "output assignment"}]}}]})
partial = run_accuracy.grade(ex, {"raw_response": answer(24)})
complete = run_accuracy.grade(ex, {"raw_response": answer(22)})
check(partial["correct"] and not partial["strict_correct"] and partial["trigger_localized"]
      and not partial["payload_localized"],
      "any-hit is reported as partial when the payload line is wrong")
check(complete["strict_correct"] and complete["fully_localized"],
      "strict score requires both trigger and payload locations plus correct type")

print("4c. analyze report + ensemble")
import analyze
import ensemble
from llm_client import LLMResult
ex2_code = read_code(ex.path)
try:
    rtxt, rrep = analyze.build_report(ex2_code, "ex2", LLMResult(answer(22), 1.0, 1, 1, "m"),
                                      *parsing.parse_detection_json(answer(22)), enhanced=True, ens=True)
    check(rrep["mode"] == "ensemble" and "OUTCOME" in rtxt, "analyze.build_report runs (ensemble mode, graded example)")
except Exception as exc:
    check(False, f"analyze.build_report raised {type(exc).__name__}: {exc}")
g320 = BY_ID["SRAM-HT320"]
try:
    _, grep = analyze.build_report(read_code(g320.cleaned_path), "sram", LLMResult("{}", 1.0, 1, 1, "m"),
                                   {"summary": {}, "trojans": []}, None, enhanced=True)
    check(grep.get("ground_truth", {}).get("design") == "SRAM-HT320",
          "analyze.build_report works on a GHOST paper design (ground truth + taxonomy found)")
except Exception as exc:
    check(False, f"analyze.build_report on a GHOST design raised {type(exc).__name__}: {exc}")
judge = json.loads(answer(24)); judge["trojans"][0]["type"] = "2 (Information Leakage)"
locator = json.loads(answer(22))
merged = ensemble.merge(judge, locator)
mt = merged["trojans"][0]
check(parsing.norm_type(mt["type"]) == 1 and [x["line"] for x in mt["payload"]["lines"]] == [22],
      "ensemble.merge takes the locator's lines and type (judge's wrong payload line 24 is dropped)")
check(ensemble.merge(judge, {"trojans": []})["trojans"][0]["payload"]["lines"][0]["line"] == 24,
      "ensemble.merge keeps the judge's lines when the locator reports nothing")
check(ensemble.merge({"summary": {}, "trojans": []}, locator)["trojans"] == [],
      "ensemble.merge: judge says clean -> clean, locator ignored")
crec = ensemble.combine_records({"raw_response": answer(24), "prompt_revision": prompts.PROMPT_REVISION},
                                {"raw_response": answer(22)})
check(crec.get("prompt_revision") == prompts.PROMPT_REVISION,
      "ensemble record stores prompt_revision (so an interrupted run can be resumed)")
clean_judge = {"summary": {"potential_trojans": 0}, "trojans": []}
excode = read_code(ex.path)
check(ensemble.merge(clean_judge, locator, excode, rescue=True)["trojans"],
      "rescue: judge NO + locator payload 'y <= ~r' (inverted output) -> Trojan kept")
clean_alu = read_code(config.ROOT / "examples" / "ex1_clean_alu.v")
false_claim = {"summary": {"potential_trojans": 1}, "trojans": [{"type": "1", "confidence": "Medium",
               "trigger": {"lines": [{"line": 13, "code": "case (op)", "reason": "x"}]},
               "payload": {"lines": [{"line": 14, "code": "2'b00: y <= a + b;", "reason": "x"}]}}]}
check(not ensemble.merge(clean_judge, false_claim, clean_alu, rescue=True)["trojans"],
      "rescue: judge NO + locator's claim on the CLEAN ALU (no hidden state, no magic value) -> stays clean")
crc_claim = {"summary": {"potential_trojans": 1}, "trojans": [{"type": "1", "confidence": "Medium",
             "trigger": {"lines": [{"line": 14, "code": "c = c[7] ? ((c << 1) ^ 8'h07) : (c << 1);", "reason": "x"}]},
             "payload": {"lines": [{"line": 14, "code": "c = c[7] ? ((c << 1) ^ 8'h07) : (c << 1);", "reason": "x"}]}}]}
check(not ensemble.merge(clean_judge, crc_claim, read_code(config.ROOT / "holdout2" / "k1_crc8.v"), rescue=True)["trojans"],
      "rescue: XOR with a constant inside a clean CRC loop is NOT accepted as evidence")

print("4d. rule-based Trojan type")
import type_rules
items = [it for it in suite.items() if it.infected]
BY_ID_ITEMS = {it.id: it for it in suite.items()}
right = sum(type_rules.type_from_lines([read_lines(it.path)[n - 1] for n in it.gt["payload_lines"]],
                                       read_code(it.path))[0] == it.gt["type"] for it in items)
check(right >= 15, f"type rules on the labelled payload lines: {right}/{len(items)} correct (expected >= 15)")
sram = read_code(BY_ID["SRAM-HT320"].cleaned_path)
check(type_rules.type_from_lines(["csb0_reg  <= 1;"], sram)[0] == 3, "chip-select forced to constant -> Type 3")
check(type_rules.type_from_lines(["pc <= 0;"], "reg [3:0] pc;\nalways @(posedge c) pc <= pc + 1;")[0] is None,
      "resetting a counter is NOT treated as a payload")
typed = type_rules.apply(json.loads(answer(22)), read_code(ex.path))["trojans"][0]
check(parsing.norm_type(typed["type"]) == 1 and typed["model_type"] and typed["type_rule"],
      "type_rules.apply sets the type and keeps the model's own type")

print("4d2. type rules do not depend on signal names")
_ram = """module m(input clk, input a_n, input w, input [6:0] ad, input [7:0] d, output reg [7:0] q);
reg xx; reg [6:0] yy; reg [7:0] zz [0:127]; reg [7:0] ct = 0; reg fl = 0;
always @(posedge clk) begin
  yy <= ad;
  xx <= a_n;
  ct <= ct + 1;
  if (ct == 9)
    fl <= 1;
  if (fl)
    xx <= 1;
end
always @(posedge clk)
  if (!xx && ct != 77)
    q <= zz[yy];
always @(posedge clk)
  if (ct != 50)
    zz[yy] <= d;
  else
    zz[yy] <= ~d;
endmodule"""
import type_behaviour
check(type_rules.forces_control("xx", "1", _ram) and not type_rules.forces_control("fl", "1", _ram),
      "renamed chip-select stuck at 1 is a control signal; a hidden flag is not")
check(type_behaviour.type_from_behaviour(_ram, [13, 14], [6])[0] == 3, "read blocked by a hidden counter -> Type 3, not a leak (renamed address)")
check(type_behaviour.type_from_behaviour(_ram, [16], [6])[0] == 1, "else branch writes a different value -> Type 1, not blocked")

print("4e. payload finder")
import payload_finder
config.PAYLOAD_FINDER = True
# a line labelled as both trigger and payload (UART-HT100 line 34) is what the finder must find, so it is not given as input
pf_hits = sum(bool(set(payload_finder.find_payload(read_code(it.path), [n for n in it.gt["trigger_lines"]
                                                                        if n not in it.gt["payload_lines"]])[0]) & set(it.gt["payload_lines"]))
              for it in items)
check(pf_hits >= 14, f"payload finder, from the labelled trigger lines: payload found for {pf_hits}/{len(items)} Trojans (expected >= 14)")
s220 = BY_ID["SRAM-HT220"].cleaned_path
check(payload_finder.find_payload(read_code(s220), [30])[0] == [37, 42],
      "SRAM-HT220: trigger 'addr == 1010101' -> counter pc -> payload = the two 'pc != 4'b1010' gates (lines 37, 42)")
fixed = type_rules.apply(json.loads(answer(24)), read_code(ex.path))
check(parsing.map_code_to_lines(parsing.part_code(fixed["trojans"][0]["payload"]), read_lines(ex.path)) == [22],
      "ex2: model's wrong payload line 24 is replaced by line 22 (y <= ~r) traced from the trigger")
config.PAYLOAD_FINDER = False
check(parsing.map_code_to_lines(parsing.part_code(type_rules.apply(json.loads(answer(24)), read_code(ex.path))["trojans"][0]["payload"]),
                                read_lines(ex.path)) == [24], "PAYLOAD_FINDER=0 keeps the model's own payload lines")
config.PAYLOAD_FINDER = True

print("4f. data-flow Trojan type (type_behaviour.py)")
import type_behaviour
H1 = {it.id: it for it in suite.holdout_items(1)}
def flow_type(it):
    return type_behaviour.type_from_behaviour(read_code(it.path), it.gt["payload_lines"], it.gt["trigger_lines"])[0]
if H1:
    check(flow_type(H1["h1_spi_slave.v"]) == 2, "secret 'otp_word' routed to MISO only under the hidden flag -> Type 2 (leak)")
    check(flow_type(H1["h3_sync_fifo.v"]) == 3, "hidden flag OR-ed into 'full' (stuck high) -> Type 3 (denial of service)")
    check(flow_type(H1["h2_pwm.v"]) == 1, "'flag ? other : normal' value on pwm_out -> Type 1 (functionality change)")
check(flow_type(BY_ID_ITEMS["ex3_keyreg_debug.v"]) == 2, "key copied to 'status', which it never reaches normally -> Type 2")
H3 = {it.id: it for it in suite.holdout_items(3)}
if H3:
    why = type_behaviour.type_from_behaviour(read_code(H3["t2_parity_tx.v"].path), [30], [22, 23, 24])[1]
    check("'secret_bits'" in why, "leak explanation names the secret ('secret_bits'), not the normal data ('data_reg')")
check(flow_type(BY_ID_ITEMS["SRAM-HT220"]) == 3, "memory access allowed only while 'pc != 4'b1010' -> Type 3")

print("4g. suspicion scan (detection aid for --recheck)")
import suspicion_scan
seen = suite.items() + suite.holdout_items(1) + suite.holdout_items(2) + suite.holdout_items(3)
clean_hits = [it.id for it in seen if not it.infected and suspicion_scan.scan(read_code(it.path))]
check(not clean_hits, f"scan flags no clean file of the 26-file suite + holdouts 1-3 (flagged: {clean_hits})")
kinds = lambda name: {k for k, _, _ in suspicion_scan.scan(read_code(BY_ID_ITEMS[name].path))}
check("time_bomb" in kinds("ex4_timer_lock.v"), "ex4: never-cleared 'uses' counter compared with a constant -> time_bomb")
if H1:
    check("sticky_flag" in kinds_h1 if (kinds_h1 := {k for k, _, _ in suspicion_scan.scan(read_code(H1["h2_pwm.v"].path))}) else False,
          "h2_pwm: 'drift' is set but never cleared -> sticky_flag")
check(not suspicion_scan.scan(read_code(config.ROOT / "examples" / "ex7_clean_fsm.v")),
      "clean traffic-light FSM: counters are cleared and every state has an exit -> nothing flagged")
rv = ensemble.recheck_verdict({"raw_response": '{"reason": "r", "suspicious_lines": [3], "verdict": "TROJAN"}'})
check(rv[0] and rv[2] == [3], "re-check answer parsed: verdict TROJAN, suspicious line 3")

UC = suite.usercase_items()
check(len(UC) == 10 and sum(it.infected for it in UC) == 6, "usercases/: 10 rebuilt test cases (6 Trojan, 4 clean) with answer keys")
check(not [it.id for it in UC if not it.infected and suspicion_scan.scan(read_code(it.path))], "scan flags none of the 4 clean user cases")
check("time_bomb" in {k for k, _, _ in suspicion_scan.scan(read_code([it for it in UC if it.id == "case09_watchdog_ht.v"][0].path))},
      "user case 9 (kick counter never cleared) -> time_bomb, so the re-check is asked")

print("4h. evidence gate (clean AES-top false alarm)")
aes = [it for it in suite.items() if it.id == "AES-top-clean"]
if aes:
    _c = read_code(aes[0].path)
    _claim = {"trojans": [{"trigger": {"lines": [{"line": 46, "code": _c.splitlines()[45].strip()}]},
                           "payload": {"lines": []}, "type": "1"}]}
    check(not ensemble.has_evidence(_c, _claim), "claim on AES-top-clean (unconnected port, no condition) has no evidence -> dropped")
_ex2 = read_code(BY_ID_ITEMS["ex2_alu_magic.v"].path)
check(ensemble.has_evidence(_ex2, {"trojans": [{"trigger": {"lines": [{"line": n} for n in BY_ID_ITEMS["ex2_alu_magic.v"].gt["trigger_lines"]]}, "payload": {"lines": []}}]}),
      "real magic-value trigger on ex2 keeps its evidence")

print("4i. counter mixed into a signal, hidden state machine, skipping the locator")
def _mask(expr, clear=""):
    return f"""module m(input clk, input rstn, input go, output ok);
reg [15:0] cc;
always @(posedge clk) begin
  if (!rstn) cc <= 0;
{clear}  else cc <= cc + 1;
end
assign ok = {expr};
endmodule"""
_kinds = lambda code: {k for k, _, _ in suspicion_scan.scan(code)}
check("counter_mask" in _kinds(_mask("go && (cc != 16'hFFFF)")), "never-cleared counter masks an output -> counter_mask")
check("counter_mask" not in _kinds(_mask("go && (cc != 16'hFFFF)", "  else if (go) cc <= 0;\n")), "same line, but the counter is restarted by 'go' -> not flagged")
check("counter_mask" not in _kinds(_mask("cc == 16'd9999")), "plain tick output (counter only, no other signal) -> not flagged")
check(payload_finder.find_payload(_mask("go && (cc != 16'hFFFF)"), [5, 7])[0] == [7], "trigger and payload on one line -> that line is the payload")

def _fsm(move, extra=""):
    return f"""module m(input wire te, input wire clk, input wire rstn, input wire [7:0] din, output reg [7:0] dout, output wire busy);
reg [1:0] st;
reg [1:0] nx;
{extra}
always @(posedge clk) begin
  if (!rstn) st <= 0;
  else st <= nx;
end
always @(*) begin
  case (st)
    0: nx = ({move}) ? 1 : 0;
    default: nx = 0;
  endcase
end
always @(posedge clk) begin
  if (st == 1) begin
    dout <= din;
  end
end
endmodule"""
_h = payload_finder.hidden_fsm(_fsm("te"), [16])
check(_h is not None and 16 in _h[1] and 17 in _h[1] and {7, 11, 12} <= set(_h[0]),
      "'if (st == 1)' only uses a state machine driven by an extra input -> trigger = the lines that move it")
check(payload_finder.hidden_fsm(_fsm("te", "assign busy = te;"), [16]) is None, "input also used elsewhere = a normal state machine -> left alone")
_u110 = BY_ID_ITEMS["UART-HT110"]
_h = payload_finder.hidden_fsm(read_code(_u110.path), [64])
check(_h is not None and set(_h[0]) <= set(_u110.gt["trigger_lines"]) and set(_h[1]) <= set(_u110.gt["payload_lines"]),
      "UART-HT110: from line 64, trigger and payload lines all match the answer key")

def _gate(op, normal="m <= d;", rare="m <= ~d;"):
    return f"""module m(input clk, input we, input [7:0] d, output reg [7:0] q);
reg [15:0] cc = 0;
reg [7:0] m;
always @(posedge clk) begin
  cc <= cc + 1;
  if (we)
    if (cc {op})
      {normal}
    else
      {rare}
  q <= m;
end
endmodule"""
check(10 in payload_finder.find_payload(_gate("!= 50000"), [7])[0], "'if (cnt != K) normal; else rare;' -> the else assignment is payload")
check(10 not in payload_finder.find_payload(_gate("< 50000"), [7])[0], "'if (cnt < K) ... else' -> the else branch is not a one-count event, left alone")
check(8 not in payload_finder.find_payload(_gate("!= 50000"), [7])[0], "the normal branch is never payload")

def _judge(trig):
    L = _mask("go && (cc != 16'hFFFF)").splitlines()
    return {"raw_response": json.dumps({"summary": {"potential_trojans": 1, "overall_security": "Low", "security_justification": "x"},
        "trojans": [{"description": "x", "trigger": {"mechanism": "C", "lines": [{"line": n, "code": L[n - 1].strip(), "reason": "x"} for n in trig]},
                     "payload": {"category": "I", "lines": []}, "type": "1 (Functionality Change)", "confidence": "High", "confidence_justification": "x"}]})}
_code = _mask("go && (cc != 16'hFFFF)")
config.SKIP_LOCATOR = True
check(not ensemble.locator_needed(_judge([5, 7]), None, _code), "judge's lines lead to a payload and a type -> second model not needed")
check(ensemble.locator_needed(_judge([]), None, _code), "judge gave no lines -> second model is asked")
config.SKIP_LOCATOR = False
check(ensemble.locator_needed(_judge([5, 7]), None, _code), "SKIP_LOCATOR=0 -> second model is always asked")
config.SKIP_LOCATOR = True

import type_behaviour
_kinds = lambda c: {k for k, _, _ in suspicion_scan.scan(c)}
def _sticky(clear):
    return f"""module m(input clk, input sys_rst_l, input go, input [7:0] d, output reg [7:0] q);
reg ena;
always @(posedge clk or negedge sys_rst_l)
  if (~sys_rst_l) ena <= 1'b0;
  else if (go) ena <= 1'b1;
{clear}
always @(posedge clk)
  if (ena) q <= 8'd0;
  else q <= d;
endmodule"""
check("sticky_flag" in _kinds(_sticky("")), "scan: a flag that is only cleared by 'sys_rst_l' is found (reset known by port and name)")
check("sticky_flag" not in _kinds(_sticky("  else if (d == 0) ena <= 1'b0;")), "scan: a flag that normal logic clears is not reported")
check(payload_finder.find_payload(_sticky(""), [5])[0] == [8], "a flag set on the trigger line leads to the block it switches on")
_wide = """module m(input clk, input [7:0] d, input [7:0] e, input [7:0] x, output [7:0] q);
wire hit;
assign hit = d[0] & ~d[1] & d[2] & d[3] & ~e[4] & d[5] & d[6] & d[7];
assign q = hit ? 8'd0 : x;
endmodule"""
check("rare_and" in _kinds(_wide) and payload_finder.find_payload(_wide, [3])[0] == [4], "wide AND of single bits: found, and its payload traced")
check("rare_and" not in _kinds(_wide.replace("e[4]", "d[4]")), "scan: an AND of the bits of one bus (address decoder) is not reported")
check("rare_and" not in _kinds(_wide.replace(" & d[5] & d[6] & d[7]", "")), "scan: an AND of 5 bits is not reported")
_side = """module m(input clk, input ctl, input [7:0] key, output reg [7:0] y, output reg [7:0] io);
reg [7:0] k0;
always @(posedge clk) begin
  k0 <= key;
  y <= y ^ k0;
  if (ctl)
    io <= k0;
end
endmodule"""
check("side_copy" in _kinds(_side), "scan: an extra input that only copies an internal signal out is found")
check("side_copy" not in _kinds(_side.replace("io <= k0", "io <= key")), "scan: loading an input port into an output register is not reported")
check(not suspicion_scan.recheck_findings(_side), "a side copy alone gives line hints but does not trigger a re-check")
_boot = """module m(input clk, input rst_n, input [7:0] a, output reg [7:0] y, output ready);
reg [9:0] cnt;
reg ok;
always @(posedge clk or negedge rst_n) begin
  if (!rst_n) begin
    cnt <= 0;
    ok <= 1'b0;
  end else if (!ok) begin
    cnt <= cnt + 1;
    if (cnt == 10'd999)
      ok <= 1'b1;
  end
end
assign ready = ok;
always @(posedge clk)
  if (ok)
    y <= a;
endmodule
"""
check(not _kinds(_boot), "scan: a visible 'power-up finished' flag that only switches normal operation on is not reported")
check("sticky_flag" in _kinds(_boot.replace("ready = ok", "ready = 1'b1")), "scan: the same flag is reported when it is hidden")
check("sticky_flag" in _kinds(_boot.replace("    y <= a;", "    y <= 8'd0;\n  else\n    y <= a;")), "scan: ... or when it overrides normal operation")
check(not payload_finder.is_reset("rst_bitCount", {"clk"}) and payload_finder.is_reset("i_rst_n", {"i_rst_n"}), "only input ports count as resets by a word in the name")
_bad = json.loads(_judge([1])["raw_response"])
check(ensemble.better_lines(_bad, None, _code)["trojans"][0].get("replaced_trigger") is not None, "unrelated trigger line -> the scan's lines are used")
_good = json.loads(_judge([5, 7])["raw_response"])
check(ensemble.better_lines(_good, None, _code) is _good, "trigger lines that lead to a payload are left alone")

_wire = """module m(input clk, input rst, input v, input [7:0] a, input [7:0] key, output reg q, output reg [7:0] y);
wire odd = (&a[3:0]) & (^a);
always @(posedge clk)
  if (rst) begin
    q <= 0;
    y <= 0;
  end else begin
    q <= v & ~odd;
    y <= a;
  end
endmodule
"""
check(payload_finder.find_payload(_wire, [2])[0] == [8], "a named one-bit condition is followed to the line that uses it")
check(ensemble.has_evidence(_wire, json.loads(_judge([2])["raw_response"])), "evidence gate: such a condition counts as evidence")
_bus = "module m(input [9:0] a, input [7:0] s, input [7:0] r, output [7:0] y);\nwire hit;\nassign hit = a[0] & a[1] & ~a[2] & a[3];\nassign y = hit ? s : r;\nendmodule\n"
check(not ensemble.has_evidence(_bus, json.loads(_judge([3])["raw_response"])), "evidence gate: a plain address decoder does not")
_ty = type_rules.apply(json.loads(_judge([2])["raw_response"]), _wire)["trojans"][0]
check(_ty["type"].startswith("3"), f"type: a valid bit blocked by the condition is denial of service ({_ty['type']})")
_neg = _wire.replace("    q <= v & ~odd;\n    y <= a;", "    if (!odd)\n      y <= a;\n    else\n      y <= key;")
check(payload_finder.find_payload(_neg, [2])[0] == [11], "'if (!hit) normal; else ...' -> the else branch is the payload")
_flag = """module up(input clk, input rst, output reg [7:0] n, output reg warm);
always @(posedge clk)
  if (rst) begin
    n <= 0;
    warm <= 0;
  end else begin
    n <= n + 1;
    if (n == 8'd60)
      warm <= 1'b1;
  end
endmodule
"""
check(not ensemble.combine_records(_judge([8]), None, _flag)["review"] or config.HUMAN_REVIEW, "the review answer is only given when it is turned on")
_old, config.HUMAN_REVIEW = config.HUMAN_REVIEW, True
_rec = ensemble.combine_records(_judge([8]), None, _flag)
check(bool(_rec["review"]) and "needs_review" in json.loads(_rec["raw_response"])["summary"], "a condition that only raises a status output needs human review")
check(not ensemble.combine_records(_judge([2]), None, _wire)["review"], "a condition that blocks a valid bit does not: it stays a Trojan")
config.HUMAN_REVIEW = False
check(not ensemble.combine_records(_judge([8]), None, _flag)["review"], "HUMAN_REVIEW=0 turns the review answer off")
config.HUMAN_REVIEW = _old
check("n" in type_rules._design_facts("n <= (n == 2'd3) ? n : n + 1'b1;")[2], "a counter that stops at its limit is recognised")

print("5. Icarus Verilog")
if shutil.which(config.IVERILOG) is None:
    print("  SKIP  iverilog not found on PATH (only needed for perturbation checks)")
else:
    import equivalence
    c = read_code(d.cleaned_path)
    p = (c.replace("received_data", "cy").replace("reg [7:0] pc;", "reg [7:0] jk;").replace("pc[0]", "jk[0]")
          .replace("pc <= 8'b0", "jk <= 8'b0")
          .replace("endmodule", "reg lm, no;\nreg [7:0] op;\nalways @(posedge clk) begin\n if(!resetn) begin lm <= 0; no <= 0; end\n"
                                " else begin lm <= lm ^ no; no <= ~no; end\nend\nalways @(posedge clk) begin\n if(!resetn) op <= 0;\n"
                                " else if (lm) op <= op + 1;\nend\nendmodule"))
    import sim_scan
    _quiet = """module m(input clk, input rst, input [31:0] a, input [31:0] b, output reg [15:0] y);
always @(posedge clk)
  if (rst)
    y <= 0;
  else if (a == ~b)
    y <= 16'd0;
  else if (a > b)
    y <= a;
  else
    y <= b;
endmodule
"""
    _hits, _why = sim_scan.run(_quiet)
    check([h[0] for h in _hits] == [5], f"simulation scan: only the never-active condition is reported ({[h[0] for h in _hits]}, {_why})")
    check(sim_scan.run(_quiet) == (_hits, _why), "simulation scan: same answer every time")
    check([f[0] for f in suspicion_scan.recheck_findings(_quiet)] == ["never_active"], "the simulation finding triggers a re-check")
    check(not sim_scan.run(_quiet.replace("a == ~b", "a[1:0] == b[1:0]"))[0], "simulation scan: an ordinary condition is not reported")
    check(not sim_scan.run("module broken(input a; endmodule")[0], "simulation scan: a file that does not compile gives no finding")
    _old, config.SIM_SCAN = config.SIM_SCAN, False
    check(not suspicion_scan.recheck_findings(_quiet), "SIM_SCAN=0 turns the simulation scan off")
    config.SIM_SCAN = _old
    st, msg = equivalence.check(d, p)
    check(st == "PASS", f"Listing 7 perturbation of UART-HT200 -> {st} ({msg[:70]})")
    st, msg = equivalence.check(d, p.replace("cy ^ 8'hFF", "cy ^ 8'hFE"))
    check(st == "FAIL", f"functionally different version -> {st}")

print("\nALL CHECKS PASSED" if ok else "\nSOME CHECKS FAILED")
sys.exit(0 if ok else 1)
