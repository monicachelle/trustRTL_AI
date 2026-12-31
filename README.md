# TrustRTL

TrustRTL is a Python tool for analyzing Verilog RTL for potential hardware
Trojans. Its detection workflow is based on the research paper
“TrojanWhisper: Evaluating Pre-Trained LLMs to Detect and Localize Hardware
Trojans.” TrustRTL also provides benchmark and accuracy evaluations.

The default configuration uses Llama 3.1 through Ollama. You can also configure
an OpenAI-compatible provider or Groq. The paper's original Groq model endpoint
may no longer be available.

## What it can do

- Analyze one or more Verilog files and report suspected Trojans, trigger and
  payload locations, confidence, and a readable code listing.
- Run the 14-design GHOST benchmark and generate an HTML report.
- Run the project's accuracy suite and generate HTML and JSON summaries.
- Optionally use enhanced JSON-constrained detection or a two-model ensemble.
- Generate perturbed designs and check equivalence with Icarus Verilog.

## Requirements

- Python 3.10 or newer
- An LLM backend and model (Ollama is the default)
- Icarus Verilog for perturbation, equivalence checking and the simulation check

## Setup

Run these commands from the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Install Ollama, then download a model that fits your machine. For example:

```powershell
ollama pull llama3.1:8b
```

Set `LLM_MODEL=llama3.1:8b` in `.env`. The default is `llama3.1:70b`, which
requires substantially more memory. Start Ollama before running analyses.
For other providers, configure the backend, model, base URL, and API key in
`.env`; see `.env.example` for examples.

Run the offline checks (no model/API request required):

```powershell
python selftest.py
```

## Analyze Verilog

Analyze a file directly:

```powershell
python analyze.py path\to\design.v
```

Or run without arguments to enter a file path or paste Verilog interactively:

```powershell
python analyze.py
```

Useful options:

```powershell
python analyze.py design.v --enhanced
python analyze.py design.v --model qwen2.5-coder:7b
python analyze.py design.v --ensemble
python analyze.py design1.v design2.v --save
python analyze.py design.v --enhanced --output-dir results\evolution\trial-01
```

The standard mode follows the paper's prompt and sampling settings. `--enhanced`
uses numbered source lines, constrained JSON output, and a configurable lower
temperature. Detection and localization are treated separately: uncertainty
about an exact location should lower confidence, not automatically suppress a
credible detection. The schema requires at least one trigger and payload line
for reported Trojans, but this cannot guarantee correct results. `--ensemble` uses the configured judge
and locator models; it is an experimental option and is not the paper's
single-model setup.

## Recommended pipeline on a CPU laptop (`--ensemble`)

This is the setup the project was tuned on (CPU only, 12 GB RAM). It is not the
paper's single-model setting.

```powershell
ollama pull qwen2.5-coder:7b
ollama pull llama3.1:8b
setx OLLAMA_MAX_LOADED_MODELS 1
setx OLLAMA_FLASH_ATTENTION 1
setx OLLAMA_KV_CACHE_TYPE q8_0
```

Restart Ollama after `setx`. What `--ensemble` does, in order:

1. **Judge** (`qwen2.5-coder:7b`) decides whether each file has a Trojan. It
   rarely raises false alarms.
2. **Re-check** (on by default): when the judge says "no" but
   `suspicion_scan.py` finds Trojan-shaped code, the judge is asked about those
   exact lines. Examples of such code: a magic value, a sticky flag, a counter
   that is never cleared, or an FSM state with no exit. If it finds nothing,
   `sim_scan.py` simulates the file with random inputs and the judge is asked
   about conditions that never happened.
3. **Locator** (`llama3.1:8b`) gives trigger and payload lines for flagged
   files. With several files, all judge calls run first, then the judge is
   unloaded, so each model stays loaded only once. It is skipped for a file when
   the judge's own lines already lead to a payload and a Trojan type.
4. **Code checks after the models answer** (no extra model calls):
   - `payload_finder.py` traces the trigger's hidden counter or flag to the
     payload lines.
   - `type_behaviour.py` and `type_rules.py` decide the Trojan type from the
     data flow (leak, denial of service or changed function).
   - The **evidence gate** drops a Trojan claim when no claimed trigger line holds
     a condition or hidden state and the scan finds nothing.

| Setting (`.env`) | Flag | Default | Meaning |
|---|---|---|---|
| `RECHECK` | `--no-recheck` | on | Targeted re-check of cleared but suspicious files |
| `SIM_SCAN` | - | on | Also simulate cleared files with random inputs and re-check conditions that never happen (needs Icarus Verilog; skipped without it) |
| `EVIDENCE_GATE` | - | on | Drop claims with no trigger evidence |
| `PAYLOAD_FINDER` | - | on | Trace payload lines from the trigger |
| `TYPE_RULES` | - | on | Data-flow / pattern Trojan type |
| `CONCISE` | - | on | Shorter free-text answers (same accuracy on holdouts 1–3, fewer tokens) |
| `TRACE_WIDE` | - | on | Payload finder also follows hidden flags, command sequences and wide ANDs |
| `LINE_FALLBACK` | - | on | If the reported lines lead to no payload, try the judge's or the scan's lines |
| `TRACE_WIRE` | - | on | Payload finder also follows a one-bit condition wire to the lines it changes |
| `HUMAN_REVIEW` | - | off | Answer "NEEDS HUMAN REVIEW" instead of "Trojan" when the code checks can show no harm (fewer false alarms, but some real Trojans land there too) |
| `SKIP_LOCATOR` | - | on | Do not ask the locator when the judge's answer is already complete (faster) |
| - | `--rescue` | off | Also ask the locator about cleared files |

Test sets:

- `python run_accuracy.py --ensemble` runs the 26-file suite.
- `--holdout N` (N = 1–6) runs an unseen holdout set. Each set was written and
  frozen before the related change; checksums are in `holdoutN/FROZEN_sha256.txt`.
- `--usercases` runs the 10 cases rebuilt from `testcases/`.
- `python tables.py <run folders>` builds the cost and confidence tables from
  saved runs.
- `python results/evolution/run_perturbed_test.py --ensemble --output-dir <folder>`
  runs the usable rewritten designs in `perturbed/`; `rename_stress_test.py` in the
  same folder checks that the type rules survive renaming (no model needed).
- Final numbers: `results/FINAL_REPORT.md`.

## Benchmark and accuracy runs

The GHOST dataset is **not included in this GitHub repository**. Download it
before running the full benchmark:

```powershell
python get_dataset.py
```

Run all benchmark designs and generate the HTML report:

```powershell
python run_benchmark.py
```

New benchmark runs are isolated under `results\evolution/` with timestamped
reports, so previous results remain available. Use
`--output-dir results\evolution\<run-name>` to name or resume a run. With
`--report-only` and no output directory, the tool reads the legacy `results/`
answers and writes a new timestamped report without replacing older reports. Use
`--report-only` to rebuild it from saved answers, `--designs` to select
design IDs, `--overwrite` to rerun saved designs, or `--enhanced` for enhanced
mode. For example:

```powershell
python run_benchmark.py --designs AES-HT100 AES-HT110
python run_benchmark.py --report-only
python run_benchmark.py --enhanced
python run_benchmark.py --enhanced --output-dir results\evolution\llama32-benchmark
```

The full accuracy suite uses the GHOST dataset as well as the project examples,
so download GHOST first. To run only a bundled example without the dataset, pass
its filename to `--only`:

```powershell
python get_dataset.py
python run_accuracy.py
python run_accuracy.py --only ex1_clean_alu.v
```

See `python run_accuracy.py --help` for options to select files, test a model,
compare against prior model answers, or rebuild reports from saved answers.
New accuracy reports separate the earlier any-line-hit score from a stricter
full-answer score that requires correct trigger and payload locations and the
Trojan type. This makes partial localization visible instead of counting it as
a complete result.
New accuracy runs are isolated under `results\evolution/` by default; use
`--output-dir results\evolution\<run-name>` to name or resume one. For example:

```powershell
python run_accuracy.py --model llama3.2:latest --output-dir results\evolution\llama32-trial --compare-dir results\accuracy
python run_accuracy.py --report-only --model llama3.2:latest --output-dir results\evolution\llama32-trial --compare-dir results\accuracy
```

Each inference run writes `coverage_manifest.json` alongside the reports. It
records a source hash, prompt hash, source-line count, whether every exact source
line was included in the numbered prompt, model response completion, and any
context-limit or inference error. Accuracy scoring excludes new results flagged
as incomplete; legacy results without this metadata are identified as
unverified. Reusing an output directory with a different model, prompt revision,
or source file requires `--overwrite` or a fresh output directory.

## Perturbation and equivalence checking

Install Icarus Verilog and ensure `iverilog` and `vvp` are on `PATH` (or set
their locations in `.env`). Then run:

```powershell
python perturb.py
python annotate_perturbed.py
python annotate_perturbed.py --show
python detect.py --scenario perturbed --output-dir results\evolution\perturbed-run
python evaluate.py --scenario perturbed --output-dir results\evolution\perturbed-run
```

Review the generated annotations before using them for evaluation. Perturbation
outputs and generated reports are local data, not source files.

## Repository contents and generated files

- `analyze.py`, `run_benchmark.py`, and `run_accuracy.py` are the main entry
  points.
- `prompts.py`, `detect.py`, `parsing.py`, and `report.py` implement detection
  and result presentation.
- `metrics.py`, `evaluate.py`, and `suite.py` support evaluation.
- `examples/`, `ground_truth/`, and `tests/` contain examples, labels, and test
  fixtures.

The repository intentionally excludes `.env`, virtual environments, the
downloaded `data/` directory, and generated `results/` files. These are ignored
by `.gitignore`; benchmark results are created locally when you run the tools.

## Important notes

- LLM output is not proof that a design is safe or malicious. Review findings
  and validate RTL independently before making security decisions.
- Reproducing paper results depends on the model endpoint, model version,
  sampling behavior, dataset, and ground-truth labels. Results can differ from
  the paper.
- The optional signature generation workflow requires Trust-Hub designs, which
  are not downloaded automatically.
