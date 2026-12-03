# TrojanWhisper

TrojanWhisper is a Python tool for analyzing Verilog RTL for potential hardware
Trojans. It implements the LLM-based detection workflow described in
“TrojanWhisper: Evaluating Pre-Trained LLMs to Detect and Localize Hardware
Trojans,” and can also run benchmark and accuracy evaluations.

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
- Icarus Verilog for perturbation and equivalence checking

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
```

The standard mode follows the paper's prompt and sampling settings. `--enhanced`
uses numbered source lines, constrained JSON output, and a configurable lower
temperature. `--ensemble` uses the configured judge and locator models; it is
an experimental option and is not the paper's single-model setup.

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

The report is written to `results/benchmark_report.html`. Use
`--report-only` to rebuild it from saved answers, `--designs` to select
design IDs, `--overwrite` to rerun saved designs, or `--enhanced` for enhanced
mode. For example:

```powershell
python run_benchmark.py --designs AES-HT100 AES-HT110
python run_benchmark.py --report-only
python run_benchmark.py --enhanced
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
or rebuild reports from saved answers.

## Perturbation and equivalence checking

Install Icarus Verilog and ensure `iverilog` and `vvp` are on `PATH` (or set
their locations in `.env`). Then run:

```powershell
python perturb.py
python annotate_perturbed.py
python annotate_perturbed.py --show
python detect.py --scenario perturbed
python evaluate.py --scenario perturbed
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
