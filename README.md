# TrojanWhisper — Llama 3.1 implementation

Implementation of **"TrojanWhisper: Evaluating Pre-Trained LLMs to Detect and Localize Hardware Trojans"**
(Faruque, Jamieson, Patooghy, Badawy — IEEE Access, vol. 14, 2026, DOI 10.1109/ACCESS.2026.3663556),
restricted to **one model: Llama 3.1** (the paper also evaluates GPT-4o and Gemini 1.5 Pro; those parts are
not implemented here).

---

## 1. What maps to what

| Paper | File |
|---|---|
| Table 4 settings (temperature 1.0, top-p 1.0, 128k in, ~32k out, single run) | `config.py` |
| Prompt 1, Prompt 2, Prompt 3, Prompt 4 (+ Field Definitions), Listing 10 rules (verbatim) | `prompts.py` |
| Table 5/6 dataset: the 14 GHOST HT designs, types, trigger mechanisms | `dataset.py` |
| §III-A HT Signature Generation Engine (Steps 1.1, 1.2) — optional | `signature_engine.py` |
| §III-B Perturbation Generation Engine (Prompt 3 + Icarus Verilog check + retry loop of Fig. 1) | `perturb.py`, `equivalence.py`, `verilog_utils.py` |
| §III-C LLM HT Detection Engine (Prompt 4 with Listing 10 signatures, JSON report) | `detect.py`, `llm_client.py`, `parsing.py` |
| §IV metrics: {k,TP,FP,FN}, TLC (Eq. 1), PLC (Eq. 2), AC (Eq. 3), TCCA; §VI-B aggregation | `metrics.py` |
| Tables 7, 8, 9, 10, 11, 12 (Llama rows, side-by-side with the paper's numbers) | `evaluate.py` |
| Ground-truth trigger/payload lines needed by TLC/PLC/AC | `ground_truth/baseline_gt.json`, `annotate_perturbed.py` |
| Offline sanity checks (no API key needed) | `selftest.py` |
| Dataset: 14 GHOST designs bundled in `data/`; full automatic download | `get_dataset.py` |
| **Full benchmark on all 14 paper designs -> professional HTML report** | `run_benchmark.py`, `report.py` |
| **Interactive analyser: give any Verilog code, get "Trojan present? where? what?"** (the §III-C engine) | `analyze.py` |

---

## 2. Where to run it

Your own laptop in **VS Code**. Llama 3.1 runs either **locally in Ollama** (default) or in the cloud on OpenRouter.
You need:

* **Ollama** — https://ollama.com/download, then in a terminal: `ollama pull llama3.1:70b`
  (the paper's model size, needs about 48 GB RAM/VRAM). On a normal laptop use `ollama pull llama3.1:8b` and set
  `LLM_MODEL=llama3.1:8b` in `.env`. That is a smaller model than the paper's 70B, so results will be weaker.
  If your machine can't run 70B, the OpenRouter option in `.env.example` runs the same 70B model in the cloud.

* **Python 3.10 or newer** (paper: 3.10.14) — https://www.python.org/downloads/ (Windows: tick *"Add python.exe to PATH"*).
* **Git** — https://git-scm.com/downloads
* **Icarus Verilog** (only for the perturbation step) — paper used v11.0.
  Windows installer: https://bleyer.org/icarus/ (pick `iverilog-v11-...-x64_setup.exe`, tick *"Add executable folder(s) to the user PATH"*).
  Linux: `sudo apt install iverilog`. macOS: `brew install icarus-verilog`.

Google Colab also works (`!git clone ...`, `!pip install ...`, `!apt install iverilog`), but VS Code is simpler for viewing the files.

---

## 3. Step-by-step

Open a terminal in VS Code (**Terminal → New Terminal**). The commands are the same on Windows, Linux and macOS except where marked.

```bash
# 1) go into the project folder (where this README is)
cd trojanwhisper

# 2) create + activate a virtual environment
python -m venv .venv
#    Windows (PowerShell):  .venv\Scripts\Activate.ps1
#    Windows (cmd):         .venv\Scripts\activate.bat
#    Linux / macOS:         source .venv/bin/activate
pip install -r requirements.txt

# 3) dataset: ALREADY INCLUDED in data/GHOST_benchmarks (the paper's 14 designs).
#    Nothing to do. Optional - download the complete GHOST repository automatically:
#    python get_dataset.py --force

# 4) create .env  (default = Ollama, llama3.1:70b; edit LLM_MODEL if you pulled 8b)
#    Windows: copy .env.example .env      Linux/macOS: cp .env.example .env

# 5) offline self-test - must print "ALL CHECKS PASSED"
python selftest.py
```

### Analyse any Verilog code (input -> detailed report)

```bash
python analyze.py                      # asks: type a .v path, OR paste code and finish with a line END
python analyze.py path/to/design.v     # or give the file directly
```

The report says whether a Hardware Trojan is present (verdict and overall security). For each Trojan found it gives:
its type (1/2/3), its confidence with the model's reasoning, and a behaviour description; the trigger mechanism and
the exact line numbers of the trigger code; the payload category and the exact line numbers of the payload code.
It ends with the full code listing, with T1/P1 marks next to those lines. In interactive mode every report is also
saved to `results/analysis/`.
Try it on a dataset file, for example
`python analyze.py data/GHOST_benchmarks/gpt-4/aes_128/worked/AES-HT110/aes_128_HT2_gpt-4_A1_cleaned.v`.

### Test your model on ALL 14 paper designs (recommended)

```bash
python run_benchmark.py                # one request per design, then writes the report
python run_benchmark.py --report-only  # rebuild the report from saved answers
```

Open `results/benchmark_report.html` in a browser (Ctrl+P → Save as PDF). The report has:
- the setup,
- summary cards (detected, missed, false alarms, precision, recall, type accuracy),
- a side-by-side comparison with the paper's Table 7 Llama rows,
- a per-design table,
- detection rates by trigger kind and type (as in Table 9),
- confidence statistics (as in Tables 11/12),
- a detailed section for every design showing the real Trojan's lines next to the lines the model flagged, plus the raw answer.

Designs that already have a saved answer are not queried again.

### Enhanced mode (improvement over the paper, for smaller/free models)

```bash
python run_benchmark.py --enhanced     # -> results/benchmark_report_enhanced.html
python analyze.py --enhanced design.v
```

Enhanced mode fixes the three failure causes seen with `llama3.1:8b` in paper mode:
- **Miscounted line numbers:** the code is shown with its line numbers, plus one explanatory sentence after Prompt 4.
- **Broken JSON:** the answer is forced to the Prompt 4 JSON schema (Ollama structured output / JSON mode).
- **Random answers at temperature 1.0:** temperature 0 is used instead.

Prompt 4, the Listing 10 rules and the metrics are otherwise unchanged. Results are saved separately in
`results/baseline_enhanced/`, and the report compares the paper, your paper-mode run and your enhanced run.
**Paper mode (no flag) remains the faithful reproduction.**

### Experiment 1 — baseline (reproduces Table 7, Llama 3.1 rows)

```bash
python detect.py   --scenario baseline       # 14 API calls, one per design
python evaluate.py --scenario baseline       # prints Table 7 (ours vs paper) + Tables 11/12
```

### Experiment 2 — perturbed (reproduces Table 8, Llama 3.1 rows + Tables 9, 10)

```bash
python perturb.py                            # Prompt 3 + Icarus Verilog check, up to 3 tries per design
python annotate_perturbed.py                 # drafts ground truth for the perturbed files
python annotate_perturbed.py --show          # REVIEW the T/P marks; fix ground_truth/perturbed_gt.json by hand,
                                             # then set "needs_review": false
python detect.py   --scenario perturbed      # add --include-unverified to also run NOT_SIMULATABLE designs
python evaluate.py --scenario perturbed
```

Outputs:

* `results/<scenario>/<HT-ID>.json`: exact prompt, raw Llama answer, parsed JSON, latency, tokens.
* `results/<scenario>_report.md`: the tables, with the paper's values next to yours.
* `perturbed/<HT-ID>.v`, `perturbed/manifest.json`, `perturbed/attempts/`: perturbed designs and their equivalence status.

A design that already has a result is **not** queried again (the paper uses single runs). Use `--overwrite` to re-run it.

**Run times.** Detection takes a few seconds per design. The perturbation check takes seconds for most designs, but **AES-HT120 takes a long time**: its GHOST testbench loops 1,000,000 clock cycles through the full AES, which is more than 15 minutes per simulation, and it is simulated twice.

### Optional — Signature Generation Engine (§III-A)

The paper's detection runs use the final rules of Listing 10, which `detect.py` already inserts into Prompt 4.
To regenerate signatures yourself, first download the 35 Trust-Hub designs (account needed; https://trust-hub.org/#/benchmarks/chip-level-trojan):
21 AES-128 T100–T2100, 10 RS232 T200–T901 and 4 PIC16F84 T100–T400. List them in a manifest (format in the
`signature_engine.py` docstring), then:

```bash
python signature_engine.py extract --manifest trusthub_manifest.json
python signature_engine.py merge
python detect.py --scenario baseline --signatures signatures/merged.txt --overwrite
```

---

## 4. Llama 3.1 only — and the model endpoint problem

Using **only Llama 3.1** is valid. The paper evaluates each model **independently** with the same prompts, and
reports separate Llama 3.1 rows in every table. Nothing in the pipeline combines the three models; ensembling is only
mentioned as future work. Your comparison targets are therefore the **Llama 3.1 rows**, not the paper's headline
"100% precision/recall", which is Gemini 1.5 Pro's result.

**Important:** the paper called Llama 3.1 through **Groq** as `llama-3.1-70b-versatile` (Table 4). Groq shut that
model down in Dec 2024/Jan 2025, and later shut down its replacement (`llama-3.3-70b-versatile`) too. The exact
endpoint therefore no longer exists. This code keeps the paper's Groq client (`LLM_BACKEND=groq`) and adds an
OpenAI-compatible backend for hosts that still serve the **same Llama 3.1 70B Instruct weights**: OpenRouter
`meta-llama/llama-3.1-70b-instruct`, DeepInfra `meta-llama/Meta-Llama-3.1-70B-Instruct`, or local Ollama.
The weights, prompts and sampling settings are the same as the paper's; only the server differs.
The cost is roughly $0.4 per million tokens on OpenRouter, so all 28 runs together cost a few US cents.

---

## 5. Deviations and decisions NOT stated in the paper

Everything else uses the paper's values. These points are where the paper gives no value or method, or where the
original resource no longer exists. In each case the code still runs, and each one is marked `NOT-IN-PAPER` in
the code.

| # | Item | What the paper says | What this code does |
|---|---|---|---|
| 1 | Llama endpoint | Groq, `llama-3.1-70b-versatile` | Model retired by Groq → same Llama 3.1 70B weights in local Ollama (`llama3.1:70b`, default) or OpenRouter (Groq still selectable). Ollama's context window is set to 16,384 tokens (`OLLAMA_NUM_CTX`) instead of 128k, to fit laptop RAM; that is enough for Prompt 4 plus any GHOST design |
| 2 | Max output tokens | ~32k | 32768 by default; lower it in `.env` only if your host rejects it (answers are about 1k tokens, Table 10) |
| 3 | Which file is analysed | "RTL code to be analyzed" | The design's `*_cleaned.v` alone. Its identifiers match the paper's listings, and Table 10's ~2,500 input tokens per sample only fits one file, not the 590-line `table.v` |
| 4 | Ground-truth trigger/payload lines | Not published | `ground_truth/baseline_gt.json`. 4 designs (AES-HT110, AES-HT220, SRAM-HT110, UART-HT200) use the split the paper itself states for Listings 11, 3, 2 and 1. The other 10 are **drafts** (trigger = activation statements, payload = malicious-effect statements, declarations excluded). **Review them**: TLC/PLC/AC depend on them |
| 5 | Turning "code lines with numbers" into line sets | Not specified | `parsing.py`: match the reported code text to file lines; references such as "lines 34-41" are read as line numbers; otherwise fall back to the model's line numbers (`--line-mapping numbers` / `text` to change this) |
| 6 | When a reported Trojan counts as TP | "either trigger or payload" (Listing 10: "trigger OR payload") | TP if any reported trigger/payload line overlaps the ground-truth trigger/payload lines; extra reports are FP |
| 7 | TCCA formula | §IV-C text, and Tables 7/8 "x/y Type-n" | Table formula: correctly-typed reports / all reports in that category's designs. This reproduces the paper's own aggregate (3+3+2)/(4+8+6) = 0.444 |
| 8 | Answer not in the required JSON | Not discussed (the paper's 70B model followed the format) | No retry. If the Trojan objects/summary can be found in the text (common with `llama3.1:8b`), they are recovered and the answer is labelled **recovered** in every report; otherwise it is **unreadable** and counted as "no Trojan reported" |
| 9 | LLM used for perturbation | Not stated | Same Llama 3.1 endpoint |
| 10 | Perturbation retries | Fig. 1 "Fail" loop, no limit | 3 attempts (`PERTURB_MAX_ATTEMPTS`), then excluded as the paper says |
| 11 | Equivalence testbenches | "testbench outputs ... across multiple test vectors", testbenches not published | The GHOST `*_tb.v` of each design. Reference = annotated `*_A1.v` (same circuit; most `*_cleaned.v` files do not compile). Ports are remapped by position, testbench prints are nulled, and both runs get the same `` `timescale ``. What is compared is a cycle-by-cycle trace of all DUT outputs. Verified: the paper's Listing 7 perturbation PASSES, and a 1-bit change FAILS |
| 12 | Designs that cannot be checked | — | Status `NOT_SIMULATABLE` (e.g. SRAM-HT100: its testbench waits on internal signal `uut.trojan_counter`, which no longer exists after renaming). Excluded by default; `--include-unverified` runs them |
| 13 | Ground truth of perturbed files | Not described | `annotate_perturbed.py` drafts it from the rename list. You must review it |
| 14 | Icarus version | v11.0 | Any version that has `-g2012` works; v11.0 is recommended on Windows to match |
| 15 | Signature Step 1.3 (validation & ranking) | No validation split, weights or ranking rule given | Not implemented (it would be invented). Detection uses Listing 10, the paper's final rules |
| 16 | Std. deviation in Table 11 | Not specified | Population standard deviation |
| 17 | **Enhanced mode** (only with `--enhanced`) | Paper: raw code, free-form answer, temperature 1.0 | Numbered code lines + one note sentence, JSON-schema-forced answer, temperature 0. An improvement, not part of the paper; reported separately |

---

## 6. Will my numbers match the paper exactly?

They will be close but **not identical**, and that is expected:

* **Temperature is 1.0** (Table 4). Every run samples differently. The paper reports one run, and §VI-G-2 itself
  notes that "repeated analyses of the same design may yield slightly different results". Compare trends
  (detection stays high; HT2 is hardest after perturbation; TCCA is low for Llama; PLC < TLC), not exact decimals.
* **Your perturbed designs are new LLM outputs**, not the paper's (which were never published), so Table 8 can only
  be matched in spirit.
* **Line metrics depend on the ground-truth labels** (deviation 4), which the paper did not publish.

The paper's Llama numbers (printed by `evaluate.py`):

| | {k,TP,FP,FN} | TLC | PLC | AC | TCCA |
|---|---|---|---|---|---|
| Baseline (Table 7) | {14,14,4,0} | 0.72 | 0.33 | 0.87 | 0.444 |
| Perturbed (Table 8) | {14,12,6,2} | 0.72 | 0.25 | 0.87 | 0.222 |
| Table 10 (perturbed) | precision 66.7%, recall 85.7%, 2.63 s/sample, 2499.9 in / 985.14 out tokens | | | | |

---

## 7. Troubleshooting

* `Cannot reach Ollama`: start the Ollama app. `model not found`: run `ollama pull <LLM_MODEL>`.
* `LLM_API_KEY is empty` (OpenRouter/Groq only): you did not put the key in `.env`.
* An error mentioning `max_tokens`: add `MAX_OUTPUT_TOKENS=8192` to `.env`.
* `404 model not found`: check `LLM_MODEL` against your provider's model list.
* `iverilog not found`: reinstall Icarus with the PATH option, or set `IVERILOG=` and `VVP=` full paths in `.env`.
* PowerShell refuses to activate the venv: run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.
