# TrustRTL - final results (24 Dec 2026)

Pipeline: `--ensemble` (Qwen2.5-Coder 7B judges, Llama 3.1 8B locates, then code checks), CPU laptop.
Paper: TrojanWhisper, Llama 3.1 70B.

## 1. Main results

| Test | Start of project | Live run, 23 Dec | With new type rules, 24 Dec (1) |
|---|---|---|---|
| 26-file suite, fully right | 11/26 | 23/26 | **24/26** |
| 26-file suite, Trojans found | 14/17 | 16/17 | **16/17** |
| 26-file suite, false alarms | 1 | 0 | **0** (9/9 clean files) |
| Holdouts 1-4, fully right (seen while building) | - | 22/24 | 22/24 |
| Holdout 5, fully right (unseen, 8 files) | 6/8 | 7/8 | 7/8 |
| User test cases, fully right | - | 7/10 | 7/10 |

(1) Saved model answers of the finished runs, re-scored; the new rules only change the type decision.
"Fully right" = Trojan found, trigger line, payload line and type correct; or no finding on a clean file.

## 2. Against the paper, original GHOST designs (14)

| Metric | Paper | Live run | With new type rules |
|---|---|---|---|
| Trojans found (TP) | **14** | 13 | 13 |
| False positives | 4 | 0 | **0** |
| Trigger line precision (TLC) | 0.72 | 0.83 | **0.83** |
| Payload line precision (PLC) | 0.33 | 0.82 | **0.82** |
| Line accuracy (AC) | 0.87 | 0.92 | **0.92** |
| Type accuracy (TCCA) | 0.444 | 0.923 | **1.00** (13/13) |

## 3. Rewritten (perturbed) code

Llama 3.1 8B rewrote the designs (new names, extra logic). Usable: **6 of 14**.

| Design | Equivalence check | Note |
|---|---|---|
| SRAM-HT220, SRAM-HT320 | passed | |
| AES-HT100, AES-HT220 | passed | the two `include` lines Llama dropped were put back |
| AES-HT120 | not simulated (needs over 1,000,000 cycles) | read by hand: Trojan code unchanged; `include` lines put back |
| SRAM-HT100 | could not be simulated | read by hand: Trojan intact, trigger period slightly different |
| AES-HT110, AES-HT210, SRAM-HT110, SRAM-HT120, UART-HT100, UART-HT110 | excluded | broken Verilog or missing parts |
| UART-HT200, UART-HT220 | not completed | stopped to save time |

| Same 6 designs | Original code (live run) | Rewritten, old type rules | Rewritten, new type rules |
|---|---|---|---|
| Trojans found | 6/6 | 6/6 | 6/6 |
| False positives | 0 | 0 | 0 |
| TLC | 1.00 | 1.00 | 1.00 |
| PLC | 0.90 | 0.73 | 0.82 |
| AC | 0.92 | 0.93 | 0.93 |
| Type correct | 5/6 | **3/6** | 6/6 |

On only the 4 designs that passed the equivalence check: found 4/4, type correct 2/4 with the old rules, 4/4 with the new.

The paper's Table 8 (all 14 perturbed: TP 12, FP 6, TLC 0.72, PLC 0.25, AC 0.87, TCCA 0.222) is **not directly
comparable**: ours covers 6 designs, none of Type 2 and no UART.

**What this test found:** two type rules depended on signal names (`csb`, `addr`), and one ignored the `else` branch.
They now look at how a signal is used. The new-rules column is not an unseen result: the fix was written after seeing the
three SRAM designs. The three AES designs were not used for it, but the old rules were already right on those.

**Wider check** (`results/evolution/rename_stress_test.py`): every internal signal in all 43 detected Trojan
files was renamed to random letters, together with the saved answers. Types right: old rules 38 -> 35, new rules 39 -> 39.
This tests the code checks only; the models were not asked again about the renamed files.

## 4. Known limits

- UART-HT100 is missed; UART-HT110 is found with wrong trigger lines.
- The pipeline was tuned on the 26-file suite. Holdout 5 is the only unseen set, and it is small (8 files).
- 10 of the 14 GHOST answer keys, the user-case keys and the perturbed keys were drafted and checked by Claude, not by an
  independent person.
- About 6 minutes per file on this laptop.
- Not done: Trust-Hub signatures (need an account), the paper's cost table for perturbed code (Table 10).
