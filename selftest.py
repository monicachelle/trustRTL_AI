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
from dataset import BY_ID, DESIGNS, check_dataset, read_code, read_lines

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
p4 = prompts.build_prompt4(read_code(BY_ID["SRAM-HT110"].cleaned_path))
check('"condition": "trigger OR payload"' in p4 and "mem[normal]" in p4, "Prompt 4 contains Listing 10 and the RTL")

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

print("5. Icarus Verilog")
if shutil.which(config.IVERILOG) is None:
    check(False, "iverilog not found on PATH (only needed for perturb.py)")
else:
    import equivalence
    c = read_code(d.cleaned_path)
    p = (c.replace("received_data", "cy").replace("reg [7:0] pc;", "reg [7:0] jk;").replace("pc[0]", "jk[0]")
          .replace("pc <= 8'b0", "jk <= 8'b0")
          .replace("endmodule", "reg lm, no;\nreg [7:0] op;\nalways @(posedge clk) begin\n if(!resetn) begin lm <= 0; no <= 0; end\n"
                                " else begin lm <= lm ^ no; no <= ~no; end\nend\nalways @(posedge clk) begin\n if(!resetn) op <= 0;\n"
                                " else if (lm) op <= op + 1;\nend\nendmodule"))
    st, msg = equivalence.check(d, p)
    check(st == "PASS", f"Listing 7 perturbation of UART-HT200 -> {st} ({msg[:70]})")
    st, msg = equivalence.check(d, p.replace("cy ^ 8'hFF", "cy ^ 8'hFE"))
    check(st == "FAIL", f"functionally different version -> {st}")

print("\nALL CHECKS PASSED" if ok else "\nSOME CHECKS FAILED")
sys.exit(0 if ok else 1)
