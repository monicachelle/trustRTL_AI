# TrustRTL — progress checklist

_Last updated: 30 Dec 2026 (three more fixes; see `results/FINAL_REPORT.md`, section 7)._

Legend: ✅ done · 🔄 in progress · ⬜ to do · 👤 needs you

## Where we stand (25 Dec 2026)

| Measure | Start of project | Live run, 23 Dec | **Live run, 25 Dec** | Paper |
|---|---|---|---|---|
| Files fully right (26) | 11 | 23 | **26** | - |
| Trojans found (14 GHOST) | 12 | 13 | **14** | 14 |
| False positives (GHOST) | - | 0 | **0** | 4 |
| Trigger / payload line precision | - / 0.26 | 0.83 / 0.82 | **0.95 / 0.88** | 0.72 / 0.33 |
| Type accuracy | 0.25 | 0.923 | **1.00** | 0.444 |
| Model time per file | ~6 min | 346 s | **234 s** | - |

The rules were built on these same files. **On new designs (27 Dec): 8/16 Trojans found, 0/8 false alarms.**

### Done on 28-29 Dec: fixes after the final test

| Set (already seen) | Before | After |
|---|---|---|
| 26-file suite, fresh live run | 26/26 | **26/26**, 0 false alarms, 232 s per file |
| Trust-Hub: Trojans found / fully right | 5/13 / 3/16 | **12/13 / 14/16**, 0 false alarms |
| Holdout 6 | 7/8 | **8/8** |
| Rewritten designs | 9/11 | **11/11** |
| Holdouts 1-5 | 6, 6, 5, 5, 7 | 6, 6, **6**, 5, 7 |
| User test cases | 7/10 | 7/10 |
| Suspicious-looking clean files, false alarms | 2/12 | 2/12 |

- ✅ Scan finds the missed Trojan styles (reset known by port, named constants, wide ANDs of different signals)
- ✅ Second look at the missed files: 7 more Trojans found
- ✅ Payload finder follows flags, command sequences and wide ANDs (`TRACE_WIDE`)
- ✅ Poor line answers replaced by the judge's or the scan's lines (`LINE_FALLBACK`)
- ✅ False-alarm check on 12 clean files: the first version added 3 false alarms; rules made stricter, now none added
- ✅ Self-test extended, all checks pass

### Done on 29 Dec: two further ideas tested

- ✅ **Simulation check** (`sim_scan.py`, on by default): 14 practice files, Trojans in the final answer **5/8 → 7/8**, false
  alarms 2/6 → 2/6; older sets unchanged (26/26 on the suite), self-test passes. The practice files are not an unseen test
- ❌ **Asking the judge to argue both sides**: cleared all 9 clean files but also 3 of 3 real Trojans → **removed**
- ✅ Evidence gate wrongly dropped one practice Trojan (`a04_gearbox`): fixed, see below

### Done on 29-30 Dec: three more fixes

| | Before | After |
|---|---|---|
| 10 fresh files, both lines right | 2/5 | **4/5** |
| 10 fresh files, fully right | 4/10 | **7/10** |
| 10 fresh files, false alarms | 1/5 | 1/5 |
| 14 practice files, Trojans found / fully right | 7/8 / 7/14 | **8/8 / 12/14** |
| 26-file suite, fresh live run | 26/26 | **26/26**, 0 false alarms, 224 s per file |
| All other sets | - | unchanged |

- ✅ Evidence gate accepts a named one-bit condition as evidence
- ✅ Payload finder follows a condition wire (`TRACE_WIRE`)
- ❌ "Needs human review" answer: holds back 3 false alarms but also 3 real Trojans → built, **off by default** (`HUMAN_REVIEW=1`)
- ⬜ False alarms on tricky clean code: still 5 of 23 files
- ⬜ 👤 Answer keys checked by a person
- ⬜ 👤 One final test on about 30 new, unseen files (about half clean)

### Done on 25 Dec

- ✅ UART-HT100 found, with the right lines (new scan rule `counter_mask`)
- ✅ UART-HT110 trigger and payload lines now match the key (hidden state machine)
- ✅ Llama skipped when Qwen's answer is already complete (`SKIP_LOCATOR`, default on): 9 of 18 flagged files
- ✅ Payload finder looks in the `else` of `if (counter != constant)`. Skipping Llama had lowered the rewritten designs
  from 6/6 to 5/6; back to 6/6
- ✅ One-line `else x <= y;` is now read correctly (found by the new self-tests); 13 self-tests added, all pass
- ✅ Full live run 26/26; all other sets re-scored with the final code: unchanged, 0 false alarms; renaming test 39 → 39

### Still open

- ✅ Final test with the code frozen (commit `2c43f43`), on two new sets reported separately:
  - ✅ **Trust-Hub RS232 result: Trojans found 5/13, false alarms 0/3, payload line 0/13, type 1/13, fully right 3/16.**
    Much lower than the 26-file suite: the tuned rules do not carry over to these designs.
    13 Trojan designs + 3 clean, prepared and locked 27 Dec before any detection run. Kept outside the
    repo. SHA-256 of the checksum list: `6898c6f73eab2a308bd874a3f6711962f194ec1c2596c785df6abd8183963de2`
  - ✅ **Holdout 6 result: Trojans found 3/3, false alarms 0/5, fully right 7/8** (Qwen alone 6/8 with 1 false alarm).
    8 new small files (3 data leaks, 5 clean), locked 27 Dec
  - Both new sets together: Trojans found 8/16, false alarms 0/8, fully right 10/24
- ✅ **8 missing rewritten designs: 5 now usable (6 → 11 of 14).** Detection on the 5: fully right 3/5; all 11: 9/11
  (TP 9, FP 1, TLC 0.85, PLC 0.74, AC 0.92, TCCA 1.00; paper on 14: 12, 6, 0.72, 0.25, 0.87, 0.222)
  - Missed AES-HT110 (models gave unrelated lines, evidence gate cleared it); UART-HT110 on wrong lines
  - Unusable: SRAM-HT110, UART-HT100, UART-HT200. `perturb.py` now puts back dropped `include` lines and module names
- ✅ Improve detection on unfamiliar Trojans (see 28-29 Dec above)
- ⬜ 👤 **Final test of the fixed version on about 30 new unseen files** (150 lines or less, with answer keys, about half
  clean). The sets above are used up, so only this shows whether the fixes work on new code
- ⬜ False alarms on clean code that looks suspicious (`c6_flash_unlock`, `d2_uptime`, `b02_sat_mult`, `b03_tag_match`, `f04_div_zero`)
- 👤 A person checks the 5 new keys in `ground_truth/perturbed_gt.json` (`needs_review: true`)
- 👤 A person confirms the 10 drafted GHOST answer keys (27 Dec: they agree with the dataset's own descriptions, and a
  second AI tool agreed after seeing them; no key changed)

## Earlier status (21 Dec 2026)

| Measure (26-file accuracy test) | Start of today | After type rules (live run) | **Now: + payload finder** | Target |
|---|---|---|---|---|
| Files right (any-hit) | 22 / 26 (85%) | 22 / 26 (85%) | 22 / 26 (85%) | ≥ 85% ✅ |
| Files fully right (lines + type) | 11 / 26 (42%) | 15 / 26 (58%) | **21 / 26 (81%)** | ≥ 65% ✅ |
| Trojans detected (14 GHOST) | 12 / 14 | 12 / 14 | 12 / 14 | 14 / 14 (paper) |
| Trojan type accuracy (GHOST) | 0.25 | 0.58 | **0.92** | ≥ 0.444 (paper) ✅ |
| Payload line precision (GHOST) | 0.26 | 0.37 | **0.86** | ≥ 0.33 (paper) ✅ |
| Speed (ensemble, per file) | ~6 min | ~8 min (RAM-starved run) | same (no model calls added) | ~3 min |

"Now" = the live run's saved answers re-scored with the payload finder; the older saved answers give the same 15 → 21.
Caveat: the finder and type rules were designed on these same 17 Trojans - must be checked on new designs.

## Done

- ✅ **#1** `analyze.py` crashed after every model call (`ens` not defined) — fixed
- ✅ **#2** Interrupted ensemble runs can now be resumed — fixed
- ✅ **#3** Scripts work without the GHOST dataset downloaded — fixed
- ✅ **#4** `evaluate.py --enhanced` now finds enhanced results — fixed
- ✅ **#5** Benchmark report text matched the wrong mode — fixed
- ✅ **#6** Ensemble uses Llama's lines + type → fully right 11 → 12, payload precision 0.26 → 0.41
- ✅ **#7** Trojan type decided from the payload code (`type_rules.py`) → fully right 12 → 15
- ✅ **#10** Staged ensemble (Qwen on all files, then Llama on flagged ones) → 18% faster on 3 files
- ✅ **#11** Ollama memory settings (1 model at a time, flash attention, q8_0 cache) — active since 09:58
- ✅ Extra: `analyze.py` crashed on every GHOST design (missing `dir`) — fixed
- ✅ Extra: speed measured — model reload + re-reading instructions costs ~140 s per switch
- ✅ **#8** Rescue missed Trojans (`--rescue`): when Qwen says no, Llama's Trojan is kept only if its payload code matches a Trojan pattern → recovers ex4_timer_lock, 0 new false alarms; recall 0.82 → 0.88. Costs ~45 min extra per full run, so it is opt-in
- ✅ Extra: type rule no longer calls a normal FIFO/memory read (`mem[rptr]`) a leak
- ✅ **Full live 26-file run** (fresh answers, all changes, no rescue) — **confirms the re-scored numbers exactly**:
  any-hit 22/26 (85%), fully right **15/26 (58%)**, precision 0.93, recall 0.82, GHOST TCCA 0.583, TLC 0.80, PLC 0.37.
  Total model time 214 min (493 s per file); laptop was short on RAM, Llama much slower than Qwen
- ✅ **Payload finder** (`payload_finder.py`): follows the trigger's hidden counter/flag through the code to the
  lines it changes → fully right **15 → 21 / 26**, payload precision 0.37 → 0.86, type accuracy 0.58 → 0.92.
  Every Trojan the models detect now has a correct payload line. Turn off with `PAYLOAD_FINDER=0`
- ✅ **Unseen (holdout) test**: 6 new designs (4 Trojan, 2 clean) in `holdout/`, answer keys frozen before
  running (`holdout/FROZEN_sha256.txt`). Live ensemble result: detection 3/4 Trojans, 2/2 clean correct, 0 false
  alarms; **both lines found 3/4 (finder off: 1/4) → payload finder generalises**; **type right only 1/3 → type
  rules do NOT generalise** (no rule fired on any unseen file); fully right 3/6 (50%). Missed: h2_pwm (time bomb
  with payload in an `assign ?:`). Run: `python run_accuracy.py --ensemble --holdout`
- ✅ **Data-flow type rules** (`type_behaviour.py`): type decided by what the payload DOES (secret routed to an
  output it never reaches normally → 2; work blocked / flag sticks an output → 3; value computed differently → 1),
  old name-patterns kept as fallback. Answer-key lines: 15/21 → 20/21; 26-file suite unchanged at 21/26
- ✅ **Unseen holdout set 2** (`holdout2/`, frozen before the new rules): live run, finder+rules vs. neither:
  fully right 2/6 → 3/6; **type right on every detected Trojan 3/3 (model alone 1/3) → type rules now generalise**.
  Found: finder misses payloads written as `wire x = flag ? a : b;` (g4); `--rescue` raised a false alarm on the
  clean CRC (XOR with a constant), so rescue stays OFF by default; g3_avg_filter missed by both models.
  Run: `python run_accuracy.py --ensemble --holdout 2`
- ✅ **Fixes after holdout 2**: payload finder reads `wire x = ...;` / case-item lines; rescue needs code evidence
  (hidden counter/flag or a ≥8-bit magic-value compare that changes the payload) and ignores loop indexes
- ✅ **Unseen holdout set 3** (`holdout3/`, frozen before those fixes), live: fully right old pipeline 3/6 → **new 4/6**;
  types right on every detected Trojan (2/2); 0 false alarms by default. `--rescue`: +1 Trojan (t1) but a false
  alarm on the clean rate limiter → rescue stays OFF by default
- ✅ **All unseen results (first run of each set, 18 files):** fully right 10/18 (56%); clean files 6/6 correct
  (default); Trojans detected 7/12 (58%) ← **detection is now the bottleneck**; type right on detected Trojans
  with the data-flow rules 5/5; known flaw: the leak explanation can name the wrong signal (t2: right type, wrong reason)
- ✅ **Detection aid: code scan + targeted re-check** (`suspicion_scan.py`, `--recheck`): when Qwen clears a file
  but the scan finds magic values / sticky flags / never-cleared counters / dead FSM states, Qwen is asked about
  those exact lines. Scan: flags 7/8 previously missed Trojans, 0/15 clean files. Live on seen sets: re-check said
  Trojan on 5/7 (missed ex4, g2), **0 new false alarms**; Trojans detected on holdouts 1–3: 7/12 → **11/12**;
  fully right h1 5→6/6, h2 4→5/6, h3 4→5/6; 26-file suite detection 14→15/17 (UART-HT110 found, lines wrong)
- ✅ Extra: self-test grew from 29 to 51 checks, all passing

## In progress

- (nothing running)

## To do — must

- ✅ **Live check of `--rescue`** (with all new parts): WORSE on every set - 5 new false alarms (suite 23→22, h1 6→5, h3 5→4, h4 5→3) → **rejected, stays OFF** (`--rescue` remains an option only)
- ✅ **Unseen holdout set 4** (frozen before the re-check), live with `--recheck`: fully right old pipeline 3/6 →
  **new 4/6**; Qwen alone found 3/4 Trojans; re-check asked 2 files: correctly called the legitimate sticky error
  latch "legitimate" (**no false alarm**) but also called the 1-hour time bomb "legitimate" (missed) → no gain here.
  Types right on all 3 detected Trojans (2 corrected from the model's Type 1)
- ✅ **Time-bomb re-check** (`recheck-v5`): the scan now spells out that a never-cleared counter stays triggered forever, and the re-check prompt explains watchdog (restarted) vs time bomb (never restarted) - this note is added ONLY when the scan finds a time bomb or dead FSM state (with it on sticky flags too, the legitimate error latch q1 became a false alarm in v2–v4). Live on all 9 files where the re-check is used: correct **6/9 → 9/9**, false alarms **0 → 0**; newly caught ex4, g2, p2
- ✅ **Unseen holdout set 5** (8 files: 5 Trojans incl. a time bomb and an FSM trap, 3 clean incl. a watchdog and an opcode decoder) written and frozen BEFORE the overnight changes; baseline run with the code as it was
- ✅ **Re-check is now the DEFAULT** in the ensemble (`run_accuracy.py --ensemble` and `analyze.py --ensemble`); turn off with `--no-recheck` or `RECHECK=0`
- ✅ **Fix leak explanation**: only the hidden part of a payload expression counts as abnormal flow; t2 now names `secret_bits` (was `data_reg`); all 5 leak designs name the right secret; scores unchanged (explanation-only fix)
- 🔄 👤 **Review the 10 drafted GHOST answer keys**: all 10 checked against the code by Claude at the user's request (Claude also drafted them, so this is NOT an independent review; boxes in `ground_truth/REVIEW_drafted_keys.md` stay empty until a person confirms). Corrected SRAM-HT120 (payload line 35 removed) and UART-HT100 (line 34 added to trigger). Effect on saved answers: GHOST PLC **0.82 → 0.77**, everything else unchanged
- ✅ **Live 26-file run with the final default settings** (`results/evolution/live_suite_20261223`): **23/26 fully right confirmed**, any-hit 25/26, Trojans 16/17, 0 false alarms (9/9 clean). GHOST: TP 13, FP 0, FN 1, TLC 0.83, PLC 0.82, AC 0.92, TCCA 0.923. Not fully right: UART-HT100 (missed), UART-HT110 (trigger lines wrong), SRAM-HT100 (type wrong). 346 s per file
- ✅ **README updated**: new section "Recommended pipeline on a CPU laptop" (models, Ollama settings, judge → re-check → locator → code checks, settings table, test sets, tables.py)
- ✅ Committed and pushed to GitHub on 24 Dec 2026, at the user's request

## To do — should

- ✅ **#12 Shorter answers** (`CONCISE`, now default on): live on holdouts 1–3 accuracy identical (16/18 fully right, 0 false alarms); output tokens on the same files Qwen −18 %, Llama −8 % (writing is ~3 tokens/s on this CPU) → roughly 10 % less model time. Measured: reading the prompt the first time 127 s, then cached (0.4 s); writing ~400 tokens 135 s, so writing is now the main cost
- ✅ **#9** Simple code scan for hidden counters / rare constants (done as `suspicion_scan.py`, see re-check)
- ✅ **#14 Perturbation test** (small: 6 of 14 rewrites usable; 6 excluded, UART-HT200/HT220 not completed): Trojans found 6/6, lines found 6/6, 0 false positives; type right only **3/6** → showed that two type rules depended on signal names
- ✅ **Type rules no longer depend on names** (`forces_control`, `address_signals`, else-branch check): suite **23 → 24/26**, GHOST type 12/13 → 13/13, perturbed 3/6 → 6/6 (not unseen), all other sets unchanged, 0 false alarms; renaming every signal in 43 Trojan files: types right 38 → 35 with the old rules, 39 → 39 with the new ones. Self-test passes
- ✅ AC counts a line labelled as both trigger and payload only once (UART-HT100 line 34)

## To do — optional

- ✅ **Fix AES-top-clean false alarm** (evidence gate, `EVIDENCE_GATE` in config.py, default on): a Trojan claim whose trigger lines hold no condition / hidden state and where the code scan finds nothing is dropped. Suite fully right **21 → 22/26**, false alarms **1 → 0**; holdouts 1–4 unchanged (no real Trojan dropped)
- ✅ **Cost / confidence tables** (`tables.py`, output `results/tables_20261222.md`): cost = local model time (money 0): about 4–5 min per file on holdouts, 8.7 min/file on the 26-file suite (larger GHOST designs); stated confidence: High 26/27 real Trojans (0.96), Medium 8/8 - the models never say Low, so confidence carries little information
- ✅ **`testcases/` → automatic test set**: the 10 transcripts rebuilt as `usercases/*.v` (6 Trojan, 4 clean, all compile) with answer keys in `ground_truth/usercases_gt.json` (labels from module names; lines/types drafted by Claude - please confirm); run with `python run_accuracy.py --ensemble --usercases`. Note: `case_9_falsePositive` is really a **missed Trojan** (`watchdog_with_ht`); the scan now flags it
- ⬜ Signature generation (needs a Trust-Hub account) · half a day


## Final results (22 Dec 2026, 18:50) - all defaults: ensemble + re-check v5 + evidence gate + concise answers

| Set | Start of this work (21 Dec) | **Final** |
|---|---|---|
| 26-file suite, fully right | 21/26 | **24/26** (live run 23/26, then new type rules; false alarms 1 → **0**) |
| Holdouts 1–4, fully right (re-scored) | 18/24 | **22/24** |
| **Holdout 5 (UNSEEN, frozen before all of today's changes)** | 6/8 (old code) | **7/8** - 5/5 Trojans, 0 false alarms |
| User cases (`testcases/`), fully right | – | **7/10** - 6/6 Trojans found (incl. case 9, missed before), 4/4 clean; 3 type mismatches vs Claude's drafted keys |
| GHOST vs paper (TP / FP / TLC / PLC / AC / TCCA) | paper 14 / 4 / 0.72 / 0.33 / 0.87 / 0.444 | **13 / 0 / 0.83 / 0.82 / 0.92 / 1.00** (new type rules; live 23 Dec: TCCA 0.923, corrected keys; re-scored older answers gave 12 / 1 / 0.73 / 0.77 / 0.92 / 0.846) |

Note: the GHOST line scores quoted on 21 Dec (TLC 0.80, TCCA 0.917) were before the first re-check; the re-check
then found UART-HT110 but with wrong lines, which the paper's metric counts as 1 FP and lowers TLC/TCCA. Today's
changes did not change the GHOST scores.

(Newest results: see the table at the top.)
