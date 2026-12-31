"""
TrustRTL implementation of the TrojanWhisper paper (IEEE Access 2026,
DOI 10.1109/ACCESS.2026.3663556) - Llama 3.1 only.

Every value in this file is copied from the paper. The section/table that each
value comes from is written next to it. Anything that is NOT from the paper is
marked with  # NOT-IN-PAPER  and is explained in README.md -> "Deviations".
"""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")

# ---------------------------------------------------------------------------
# Table 4 - LLM configuration parameters (Llama 3.1 column)
# ---------------------------------------------------------------------------
PAPER_MODEL_VERSION = "llama-3.1-70b-versatile"   # Table 4 "Model Version"
TEMPERATURE = 1.0                                  # Table 4 "Temperature"
TOP_P = 1.0                                        # Table 4 "Top-p"
MAX_INPUT_TOKENS = 128_000                         # Table 4 "Max Input Tokens" (128k)
PAPER_MAX_OUTPUT_TOKENS = 32_768                   # Table 4 "Max Output Tokens" (~32k)
KNOWLEDGE_CUTOFF = "Dec 2023"                      # Table 4 "Knowledge Cutoff"

# Section VI-A: "the Groq Client library for Llama 3.1"
# Groq shut down llama-3.1-70b-versatile (Dec 2024 / Jan 2025), so the paper's exact
# endpoint can no longer be called. BACKEND lets you pick:
#   "groq"   -> paper's client library (only works if your Groq account still serves the model)
#   "ollama" -> Llama 3.1 running locally in Ollama (llama3.1:70b = paper's model size) # NOT-IN-PAPER
#   "openai" -> any OpenAI-compatible host serving the SAME Llama 3.1 70B Instruct weights
#               (OpenRouter, DeepInfra ...)                                  # NOT-IN-PAPER
BACKEND = os.getenv("LLM_BACKEND", "ollama").strip().lower()
MODEL_NAME = os.getenv("LLM_MODEL", "llama3.1:70b" if BACKEND == "ollama" else "meta-llama/llama-3.1-70b-instruct")
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://openrouter.ai/api/v1")
API_KEY = os.getenv("LLM_API_KEY", "")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
# Ollama's default context window (2k-4k tokens) would silently cut the prompt. The paper's
# 128k window needs far more RAM than a laptop has; 8192 tokens fits Prompt 4 + every file of the
# accuracy suite (largest ~3.4k prompt + ~0.75k answer tokens). Raise it for very large Verilog
# files - it costs RAM on a 12 GB laptop.                                    # NOT-IN-PAPER
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", 8192))
# how long Ollama keeps the model loaded after an answer (speed only; does not change results)
OLLAMA_KEEP_ALIVE = os.getenv("OLLAMA_KEEP_ALIVE", "60m")
# Hosts cap completion length differently (OpenRouter: 8k-16k). Default = paper value;
# lower it in .env only if your host rejects 32768.                          # NOT-IN-PAPER (override)
MAX_OUTPUT_TOKENS = int(os.getenv("MAX_OUTPUT_TOKENS", PAPER_MAX_OUTPUT_TOKENS))

# Section VI-A: "All experiments were conducted as single-run evaluations"
NUM_RUNS = 1

# ---------------------------------------------------------------------------
# ENHANCED MODE (NOT-IN-PAPER, version-1 improvement; paper mode stays the default)
#   --enhanced on analyze.py / run_benchmark.py:
#   * code lines shown with their numbers + one explanatory sentence (prompts.ENHANCED_NOTE)
#   * answer forced to the Prompt 4 JSON schema (Ollama structured output / JSON mode)
#   * temperature ENHANCED_TEMPERATURE instead of the paper's 1.0 (focused, repeatable answers)
# ---------------------------------------------------------------------------
ENHANCED_TEMPERATURE = float(os.getenv("ENHANCED_TEMPERATURE", 0.0))
# Enhanced/ensemble only: decide the Trojan type from the reported payload code (type_rules.py)
# instead of trusting the small model's label. Set TYPE_RULES=0 in .env to keep the model's type.
TYPE_RULES = os.getenv("TYPE_RULES", "1").strip() not in ("0", "false", "no", "off")
# Enhanced/ensemble only: trace the reported trigger's hidden counter/flag through the code to find the
# payload lines (payload_finder.py) - runs before TYPE_RULES. Set PAYLOAD_FINDER=0 to keep the model's lines.
PAYLOAD_FINDER = os.getenv("PAYLOAD_FINDER", "1").strip() not in ("0", "false", "no", "off")
# Ensemble only: when the judge clears a file but suspicion_scan.py finds Trojan-shaped code, ask the
# judge a targeted second question about those lines (prompts.build_recheck_prompt). Default ON;
# RECHECK=0 in .env (or --no-recheck) turns it off.
RECHECK = os.getenv("RECHECK", "1").strip() not in ("0", "false", "no", "off")
# Ensemble only: a Trojan claim must point at SOME trigger evidence - a trigger line with a condition
# (if / case / compare / ?:), hidden state traced by payload_finder.py, or a suspicion_scan.py hit.
# Claims with none (e.g. "an unconnected port" on clean AES) are dropped. EVIDENCE_GATE=0 turns it off.
# Enhanced/ensemble: ask for short free-text fields (speed - on a CPU writing the answer is ~3 tokens/s and
# is now the largest part of the time). Changes the prompt, so saved answers are not reused across it.
CONCISE = os.getenv("CONCISE", "1").strip() not in ("0", "false", "no", "off")
EVIDENCE_GATE = os.getenv("EVIDENCE_GATE", "1").strip() not in ("0", "false", "no", "off")
# Ensemble only: answer "NEEDS HUMAN REVIEW" instead of "Trojan" when the models report one but the code shows no
# leak, blocked operation or changed value (ensemble.needs_review). OFF by default: on saved and new answers it held
# back 3 false alarms but also 3 real Trojans. HUMAN_REVIEW=1 turns it on.
HUMAN_REVIEW = os.getenv("HUMAN_REVIEW", "0").strip() not in ("0", "false", "no", "off")
# Ensemble only (speed): do not ask the locator when the judge's own trigger lines already lead to payload
# lines by data flow and a type rule matches them (ensemble.locator_needed). SKIP_LOCATOR=0 always asks it.
SKIP_LOCATOR = os.getenv("SKIP_LOCATOR", "1").strip() not in ("0", "false", "no", "off")
# Second look: also simulate a cleared file with random inputs and ask about conditions that never happen
# (sim_scan.py, needs Icarus Verilog). SIM_SCAN=0 turns it off.
SIM_SCAN = os.getenv("SIM_SCAN", "1").strip() not in ("0", "false", "no", "off")
# Payload finder: when the strict trace finds nothing, also follow flags set on a trigger line, hidden command
# sequences and wide ANDs of single bits. TRACE_WIDE=0 turns it off.
TRACE_WIDE = os.getenv("TRACE_WIDE", "1").strip() not in ("0", "false", "no", "off")
# Payload finder: a trigger that is a named one-bit condition ('wire hit = a == ~b;') is followed to the lines
# that use it. TRACE_WIRE=0 turns it off.
TRACE_WIRE = os.getenv("TRACE_WIRE", "1").strip() not in ("0", "false", "no", "off")
# Ensemble only: when the reported trigger lines lead to no payload, use the judge's or the code scan's lines
# instead if those do (ensemble.better_lines). LINE_FALLBACK=0 turns it off.
LINE_FALLBACK = os.getenv("LINE_FALLBACK", "1").strip() not in ("0", "false", "no", "off")

# ENSEMBLE MODE (NOT-IN-PAPER, --ensemble): two free local models in a cascade
#   JUDGE decides whether a Trojan exists (qwen2.5-coder:7b rarely raises false alarms);
#   only if it says YES, LOCATOR is also asked (llama3.1:8b is good at pointing to the lines),
#   and both models' lines are reported.
ENSEMBLE_JUDGE = os.getenv("ENSEMBLE_JUDGE", "qwen2.5-coder:7b")
ENSEMBLE_LOCATOR = os.getenv("ENSEMBLE_LOCATOR", "llama3.1:8b")

# ---------------------------------------------------------------------------
# Section III-B / VI-A - perturbation validation with Icarus Verilog (v11.0)
# ---------------------------------------------------------------------------
IVERILOG = os.getenv("IVERILOG", "iverilog")
VVP = os.getenv("VVP", "vvp")
PAPER_ICARUS_VERSION = "11.0"
# Fig. 1 shows a "Fail -> back to LLM-Driven Transformations" loop but gives no limit.
PERTURB_MAX_ATTEMPTS = int(os.getenv("PERTURB_MAX_ATTEMPTS", 3))          # NOT-IN-PAPER
# AES-HT120's GHOST testbench loops 1,000,000 clock cycles -> ~20+ min per simulation.
SIM_TIMEOUT_SEC = int(os.getenv("SIM_TIMEOUT_SEC", 3600))                  # NOT-IN-PAPER

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
GHOST_DIR = Path(os.getenv("GHOST_DIR", ROOT / "data" / "GHOST_benchmarks"))
GHOST_COMMIT = "078cec60f163552ea85881ee3f37d5581ccf5c61"  # commit the ground truth was drafted on
RESULTS_DIR = ROOT / "results"
PERTURBED_DIR = ROOT / "perturbed"
GT_DIR = ROOT / "ground_truth"
