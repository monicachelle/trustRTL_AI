# TrustRTL - final results (25 Dec 2026)

Pipeline: `--ensemble` (Qwen2.5-Coder 7B judges, Llama 3.1 8B locates, then code checks), CPU laptop.
Paper: TrojanWhisper, Llama 3.1 70B.

## 1. Main results

| Test | Start of project | Live run, 23 Dec | **Live run, 25 Dec** |
|---|---|---|---|
| 26-file suite, fully right | 11/26 | 23/26 | **26/26** |
| 26-file suite, Trojans found | 14/17 | 16/17 | **17/17** |
| 26-file suite, false alarms | 1 | 0 | **0** (9/9 clean files) |
| Average model time per file | - | 346 s | **234 s** |
| Holdouts 1-4, fully right (seen while building) (1) | - | 22/24 | 22/24 |
| Holdout 5, fully right (unseen when first run, 8 files) (1) | 6/8 | 7/8 | 7/8 |
| User test cases, fully right (1) | - | 7/10 | 7/10 |

(1) Not run live again on 25 Dec: saved model answers, re-scored with the final code.
"Fully right" = Trojan found, trigger line, payload line and type correct; or no finding on a clean file.

After the 25 Dec live run one more payload rule was added (see section 3). The live run's saved answers were scored
again with the final code: still 26/26, same metrics.

**What changed since 24 Dec:** the scan also flags a never-cleared counter mixed into a normal signal (finds
UART-HT100); the payload finder follows a hidden state machine back to the lines that move it (UART-HT110) and looks
in the `else` branch of `if (counter != constant)`; Llama is skipped when Qwen's lines already lead to a payload and a
type (`SKIP_LOCATOR`): 9 of 18 flagged files in the live run.

## 2. Against the paper, original GHOST designs (14)

| Metric | Paper | Live run, 23 Dec | **Live run, 25 Dec** |
|---|---|---|---|
| Trojans found (TP) | 14 | 13 | **14** |
| False positives | 4 | 0 | **0** |
| Trigger line precision (TLC) | 0.72 | 0.83 | **0.95** |
| Payload line precision (PLC) | 0.33 | 0.82 | **0.88** |
| Line accuracy (AC) | 0.87 | 0.92 | **0.93** |
| Type accuracy (TCCA) | 0.444 | 0.923 | **1.00** (14/14) |

These 14 designs were used to build the rules, so this is **not an unseen result**. The paper's models were not tuned
on them in this way.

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

**25 Dec:** skipping Llama first lowered this set from 6/6 to 5/6 fully right: in the rewritten SRAM-HT100 the payload is
in the `else` of `if (counter != 50000)`, where the payload finder did not look. It now does, and the saved answers give
6/6 again with the metrics of the last column. This fix was also written after seeing the design.

**Wider check** (`results/evolution/rename_stress_test.py`): every internal signal in all 43 detected Trojan
files was renamed to random letters, together with the saved answers. Types right: old rules 38 -> 35, new rules 39 -> 39.
This tests the code checks only; the models were not asked again about the renamed files.

## 4. Known limits

- The pipeline was tuned on the 26-file suite, so 26/26 shows that the known problems are fixed, not how it does on new
  designs. Holdout 5 is the only set that was unseen when first run, and it is small (8 files, 7/8).
- UART-HT100 and UART-HT110 are found only by the re-check; Qwen's first answer still says "no Trojan" for both. For
  UART-HT110 the scan flags a state with no exit, which is not the real reason the design is malicious.
- One full live run per version; run-to-run variation and the effect of each part on its own were not measured.
- 10 of the 14 GHOST answer keys, the user-case keys and the perturbed keys were drafted and checked by Claude, not by an
  independent person. The 10 GHOST keys also agree with the descriptions shipped with the dataset, and a second AI tool
  that was shown the keys agreed with them (27 Dec).
- About 4 minutes per file on this laptop. The two live runs were on different days with different free memory, so not
  all of the time saved comes from skipping Llama.
- Not done: Trust-Hub signatures (need an account), the paper's cost table for perturbed code (Table 10).
