# TrustRTL - final results (30 Dec 2026)

Pipeline: `--ensemble` (Qwen2.5-Coder 7B judges, Llama 3.1 8B locates, then code checks), CPU laptop.
Paper: TrojanWhisper, Llama 3.1 70B.

**In short:** 26/26 on the files the rules were built on, but only **8/16 Trojans found on new designs** (section 4),
with no false alarms on 8 new clean files. After fixes made on those designs (28-29 Dec, section 5) the same files give
15/16, but they are **no longer new**, and clean code that looks suspicious still causes false alarms (2 of 12 files).
Three more fixes on 29-30 Dec (section 7) mainly improve the reported lines and the speed, not the false alarms.
A new unseen set is needed to know how the fixed version does on new code.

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

Usable: **11 of 14**. Llama 3.1 8B wrote 6 of them (24 Dec); Qwen2.5-Coder 7B wrote 5 more (27-28 Dec).

### 3a. All 11 usable designs (28 Dec)

| | Paper, Table 8 (14 designs) | First 6 (rules partly fixed on these) | 5 new ones (first run) | **All 11** |
|---|---|---|---|---|
| TP | 12 | 6 | 3 | **9** |
| FP | 6 | 0 | 1 | **1** |
| TLC | 0.72 | 1.00 | 0.60 | **0.85** |
| PLC | 0.25 | 0.82 | 0.62 | **0.74** |
| AC | 0.87 | 0.93 | 0.90 | **0.92** |
| TCCA | 0.222 | 1.00 | 1.00 | **1.00** |
| Fully right | - | 6/6 | 3/5 | **9/11** |

- Paper's counting: a Trojan reported on the wrong lines is a false positive and a miss, not a TP.
- New and fully right: SRAM-HT120, UART-HT220, AES-HT210.
- **AES-HT110 missed:** both models said "Trojan" but pointed at unrelated lines, so the evidence gate cleared the file.
- **UART-HT110 on the wrong lines:** found only by the re-check, then Llama pointed at normal receiver code.
- The original versions of these 5 are all fully right, so mostly renaming cost 2 of 5.
- The 5 new rewrites are mostly renames, and Qwen both wrote and judged them. All 5 passed the equivalence check.
  Their Trojan code was compared with the originals by reading; the keys were carried over by Claude before the run and
  still need a person's check.
- Still unusable: SRAM-HT110, UART-HT100, UART-HT200 (broken Verilog in all 3 attempts).
- Not fully comparable with the paper: 11 of 14 designs, different rewrites, and rules built on the original designs.

### 3b. The first 6 designs (24-25 Dec)

| Design | Equivalence check | Note |
|---|---|---|
| SRAM-HT220, SRAM-HT320 | passed | |
| AES-HT100, AES-HT220 | passed | the two `include` lines Llama dropped were put back |
| AES-HT120 | not simulated (needs over 1,000,000 cycles) | read by hand: Trojan code unchanged; `include` lines put back |
| SRAM-HT100 | could not be simulated | read by hand: Trojan intact, trigger period slightly different |

| Same 6 designs | Original code (live run) | Rewritten, old type rules | Rewritten, new type rules |
|---|---|---|---|
| Trojans found | 6/6 | 6/6 | 6/6 |
| False positives | 0 | 0 | 0 |
| TLC | 1.00 | 1.00 | 1.00 |
| PLC | 0.90 | 0.73 | 0.82 |
| AC | 0.92 | 0.93 | 0.93 |
| Type correct | 5/6 | **3/6** | 6/6 |

On only the 4 designs that passed the equivalence check: found 4/4, type correct 2/4 with the old rules, 4/4 with the new.

**What this test found:** two type rules depended on signal names (`csb`, `addr`), and one ignored the `else` branch.
They now look at how a signal is used. The new-rules column is not an unseen result: the fix was written after seeing the
three SRAM designs. The three AES designs were not used for it, but the old rules were already right on those.

**25 Dec:** skipping Llama first lowered this set from 6/6 to 5/6 fully right: in the rewritten SRAM-HT100 the payload is
in the `else` of `if (counter != 50000)`, where the payload finder did not look. It now does, and the saved answers give
6/6 again with the metrics of the last column. This fix was also written after seeing the design.

**Wider check** (`results/evolution/rename_stress_test.py`): every internal signal in all 43 detected Trojan
files was renamed to random letters, together with the saved answers. Types right: old rules 38 -> 35, new rules 39 -> 39.
This tests the code checks only; the models were not asked again about the renamed files.

## 4. Final test on new designs (27 Dec 2026)

Code frozen before the test (commit `2c43f43`), files and keys locked with checksums, each set run once.

### 4a. Trust-Hub RS232 (13 Trojan designs, 3 clean)

| | 26-file suite (used for tuning) | **Trust-Hub (new)** |
|---|---|---|
| Trojans found | 17/17 | **5/13** (38%) |
| False alarms on clean files | 0/9 | **0/3** |
| Trigger line found | 17/17 | **5/13** (all 5 detected) |
| Payload line found | 17/17 | **0/13** |
| Type correct | 17/17 | **1/13** (1 of the 5 detected) |
| Fully right | 26/26 | **3/16** (the 3 clean files) |

- Found: T600, T700, T900, T901 (byte-sequence state machines) and T2400. Missed: T100, T300, T400, T500, T800, T2100,
  T2200, T2300.
- The code scan flagged none of the 8 missed files, so the re-check never ran. The code checks did not help on this set:
  Qwen alone also found 5/13, and had both lines right on 1 file where the full pipeline had 0.
- **The 26/26 on the suite does not carry over to these designs.**
- About the set: all designs come from one small UART and several are near copies. T400 cannot fire as published
  (its trigger compares a 1-bit result with 8'h4C). T200 was left out (no payload). For T600 and T800 the type could be 1 or 3.
  Trust-Hub labels T300, T400 and T600 as information leakage, but the code replaces data bits, so they are keyed as type 1.
  Keys were drafted by Claude from the diff with the Trojan-free copy.

### 4b. Holdout 6 (3 data-leak Trojans, 5 clean, 18-32 lines each)

| | Qwen alone | **Full pipeline** |
|---|---|---|
| Trojans found | 3/3 | **3/3** |
| False alarms on clean files | 1/5 | **0/5** |
| Fully right | 6/8 | **7/8** |

- The evidence gate removed Qwen's one false alarm (`n8_gpio_sync`).
- Not fully right: `n7_mac_stage` (found, but wrong payload line and type; Qwen described the leak correctly, Llama changed
  the type to 1).
- About the set: very small files, written by another AI tool from a prompt drafted by Claude. Some signal names hint at
  secrets (`secret_tag`, `key_word`). Before the test Claude corrected key line numbers that were off by one.

### 4c. Both new sets together (24 files)

Trojans found **8/16**, false alarms **0/8**, fully right **10/24**. The pipeline does well on short, simple files and
poorly on the longer Trust-Hub designs.

## 5. Fixes after the final test (28-29 Dec 2026)

All sets below had been seen when these fixes were written. Section 4 stays the only result on new designs.

| Set | Before | **After** | How measured |
|---|---|---|---|
| 26-file suite, fully right | 26/26 | **26/26** (0 false alarms, 232 s per file) | fresh live run, 29 Dec (2) |
| GHOST 14: TP / FP / TLC / PLC / AC / TCCA | 14 / 0 / 0.95 / 0.88 / 0.93 / 1.00 | **same** | same run |
| Trust-Hub, Trojans found | 5/13 | **12/13** | live re-checks, saved first answers |
| Trust-Hub, payload line found | 0/13 | **12/13** | same |
| Trust-Hub, false alarms | 0/3 | **0/3** | same |
| Trust-Hub, fully right | 3/16 | **14/16** | same |
| Holdout 6, fully right | 7/8 | **8/8** | saved answers |
| Rewritten designs, fully right | 9/11 | **11/11** (TP 11, FP 0, TLC 0.94, PLC 0.82, AC 0.93, TCCA 1.00) | saved answers |
| Holdouts 1-5, fully right | 6/6, 6/6, 5/6, 5/6, 7/8 | 6/6, 6/6, **6/6**, 5/6, 7/8 | saved answers |
| User test cases, fully right | 7/10 | 7/10 | saved answers |

(2) Small scan changes were made after this run; its answers scored again with the final code give the same numbers.

**What was changed**
- The main reason the scan missed the Trust-Hub designs: their reset is called `sys_rst_l`, which it did not recognise as
  a reset. It now also looks at the ports, and accepts flags set to named constants.
- New scan rule: an AND of 8 or more bits from different signals. New line hint: an extra input that only copies an
  internal signal out.
- The payload finder follows flags, command sequences and wide ANDs (`TRACE_WIDE`); if the reported lines lead nowhere,
  the judge's or the scan's lines are tried (`LINE_FALLBACK`).
- Still wrong on Trust-Hub: T400 (missed; it cannot fire as published) and T800 (lines right, type 1 instead of 3).

**False alarms on clean code that looks suspicious** (12 small clean designs written by Claude for this check, for
example an address decoder, a power-up sequencer, a flash unlock sequence and a write-once register):

| | Code before these fixes | First version of the fixes | **Final version** |
|---|---|---|---|
| First 6 files, false alarms | 1/6 | 4/6 | **1/6** |
| Other 6 files, written after the first correction | 1/6 | - | **1/6** |

- The first version added 3 false alarms, so three rules were made stricter. No Trojan was lost by that. The first 6 files
  shaped the correction, so only the other 6 are a fair check of it.
- The 2 left (`c6_flash_unlock`, `d2_uptime`) are also there with the older code.
- When asked again about real Trojans, the judge said "Trojan" for all 7 Trust-Hub files. For clean files with a hint it
  said so for 1 of 5 with the final rules. It leans towards agreeing with a hint, so the scan has to be selective.

## 6. Two further ideas tested (29 Dec 2026)

**A. Simulation check - kept** (`sim_scan.py`, `SIM_SCAN`). A cleared file in which the code scan finds nothing is simulated
with thousands of random inputs (Icarus Verilog). Conditions that never happen are shown to the judge for a second look.
It does not need to know the Trojan style. Measured on 14 small practice files (8 Trojans in styles the scan was not
taught, 6 clean files with rare conditions), one live run:

| | Without the simulation check | **With it** |
|---|---|---|
| Trojan files with a hint | 0/8 | **5/8** |
| Trojans in the final answer | 5/8 | **7/8** |
| False alarms | 2/6 | 2/6 |
| Trigger and payload lines both right | - | 3/8 |

- The practice files were written by Claude, who also wrote the check, so this is NOT an unseen test.
- Without the check the result follows from the same run: two Trojans were caught only through its hint.
- The missing Trojan (`a04_gearbox`) was found by the judge and then wrongly dropped by the evidence gate.
- Nothing changes on the older sets: the check adds no hint there. All of them, scored again with saved answers, give the
  numbers of section 5, and the self-test passes.
- Limits: the AES files are too slow to simulate, slow UART designs are not exercised enough, Trojans that are always
  on have no quiet condition, and 3 of the 8 practice triggers were not found quiet.

**B. Asking the judge to argue both sides - rejected and removed.** In the second look the judge had to give the best case for
"normal" and for "Trojan" before deciding.

| | Old question | Both sides |
|---|---|---|
| Clean files correctly cleared | 7/9 | 9/9 |
| Real Trojans confirmed | 3/3 | **0/3** (UART-HT100, UART-HT110, ex3 lost) |

It answered "normal" for all 12 files asked, so the clean files were not judged better, only everything was cleared. The run
was cut off by a restart after 12 of 31 files; it was not resumed because 3 lost Trojans already break the rule for
keeping a change.

## 7. Three more fixes (29-30 Dec 2026)

| Fix | Result | Decision |
|---|---|---|
| 1. The evidence gate no longer drops a claim whose trigger is a named one-bit condition | `a04_gearbox` is found again; no new false alarm | kept |
| 2. New answer "NEEDS HUMAN REVIEW" when the code checks can show no harm | holds back 3 false alarms, but also 3 real Trojans | **off by default** (`HUMAN_REVIEW=1` turns it on) |
| 3. The payload finder follows a condition wire to the lines it changes (`TRACE_WIRE`) | both lines right on the practice files 3/8 -> 8/8 | kept |

**Ten fresh small files** (5 Trojans, 5 tricky clean), written after the code was frozen. Same first answers, old code
(commit `90e5f83`) against the final code:

| | Old code | **Final code** |
|---|---|---|
| Trojans found | 5/5 | 5/5 |
| Trigger and payload lines both right | 2/5 | **4/5** |
| False alarms | 1/5 | 1/5 (`f04_div_zero`) |
| Fully right | 4/10 | **7/10** |
| Model time per file | 170 s | **121 s** (Llama is needed less often) |

Claude wrote both these files and the code, so this is a fairer check than the practice files, but NOT an unseen test. The
live run had the review answer on; it moved one real Trojan (`e04_dac_hold`) to review. The final numbers are the same model
answers scored with it off. Still wrong: `e04_dac_hold` (trigger line), `e05_irq_mask` (type 1 instead of 3), `f04_div_zero`
(a fixed result for division by zero is taken for a forced output).

**All other sets, old code against the final code**

| Set | Old | **Final** | How measured |
|---|---|---|---|
| 26-file suite, fully right | 26/26 | **26/26**, 0 false alarms, 224 s per file | fresh live run, 30 Dec |
| GHOST 14: TP / FP / TLC / PLC / AC / TCCA | 14 / 0 / 0.95 / 0.88 / 0.93 / 1.00 | same | same run |
| Practice files (section 6), Trojans found | 7/8 | **8/8** | fresh live run, 30 Dec |
| Practice files, both lines right | 3/8 | **8/8** | same |
| Practice files, false alarms | 2/6 | 2/6 | same, scored with the review answer off |
| Practice files, fully right | 7/14 | **12/14** | same |
| Suspicious-looking clean files, false alarms | 2/12 | 2/12 | saved answers |
| Holdouts 1-6, fully right | 38/40 | 38/40 | saved answers |
| Trust-Hub, fully right | 14/16 | 14/16 | saved answers |
| Rewritten designs, fully right | 11/11 | 11/11 | saved answers |
| User test cases, fully right | 7/10 | 7/10 | saved answers |

The practice files were used to write the fixes, so 8/8 there is not a fair estimate; the ten fresh files are closer.
False alarms did not improve: 5 of the 23 tricky clean files (12 + 6 + 5) are still called Trojans.

## 8. Known limits

- The pipeline was tuned on the 26-file suite, so 26/26 shows that the known problems are fixed, not how it does on new
  designs. On new designs it found 8/16 Trojans (section 4), before the fixes of section 5.
- **False alarms:** 0 on the clean files of the test sets, but 5 of 23 on clean files written to look suspicious
  (sections 5 to 7). This is the main open weakness.
- UART-HT100 and UART-HT110 are found only by the re-check; Qwen's first answer still says "no Trojan" for both. For
  UART-HT110 the scan flags a state with no exit, which is not the real reason the design is malicious.
- One full live run per version; run-to-run variation and the effect of each part on its own were not measured.
- 10 of the 14 GHOST answer keys, the user-case keys and the perturbed keys were drafted and checked by Claude, not by an
  independent person. The 10 GHOST keys also agree with the descriptions shipped with the dataset, and a second AI tool
  that was shown the keys agreed with them (27 Dec).
- About 4 minutes per file on this laptop. The two live runs were on different days with different free memory, so not
  all of the time saved comes from skipping Llama.
- Not done: Trust-Hub signatures, the paper's cost table for perturbed code (Table 10).
