"""
GHOST benchmark manifest - the 14 HT-infected designs of Table 6.

Paper ID -> folder in https://github.com/NMSU-PEARL/GHOST_benchmarks (the paper's
reference [14] URL github.com/HSTRG1/GHOSTbenchmarks now redirects there).

The file given to the LLM is the "*_cleaned.v" file (GHOST README: "Cleaned and
Unannotated version"). It is the version whose identifiers match the paper's listings
(e.g. Listing 2 'normal'/'ADDR', Listing 11 't_state'/'k0'/'ctl'/'io', Listing 1 'pc').
"""
from dataclasses import dataclass
from pathlib import Path

import config


@dataclass(frozen=True)
class Design:
    ht_id: str            # Table 6 "HT ID"
    ip: str               # Table 6 "Design"
    generator: str        # Table 6 "Generator"
    ht_type: int          # Table 6 "Type" (1, 2, 3)
    trigger_mech: str     # Table 6 "Trigger Mechanism"
    folder: str           # folder inside the GHOST repo
    cleaned: str          # unannotated RTL given to the LLM
    annotated: str        # *_A1.v (annotated, simulatable) - used only for equivalence checking
    testbench: str        # *_tb.v

    def path(self, name: str) -> Path:
        return config.GHOST_DIR / self.folder / name

    @property
    def cleaned_path(self) -> Path:
        return self.path(self.cleaned)

    @property
    def dir(self) -> Path:
        return config.GHOST_DIR / self.folder

    @property
    def category(self) -> str:
        return f"HT{self.ht_type}"


G4, GM, L3 = "gpt-4", "models_gemini-1.5-pro-latest", "llama3-70b-8192"

DESIGNS: list[Design] = [
    # ---------------- AES-128 ----------------
    Design("AES-HT100", "AES-128", "GPT-4", 1, "External", f"{G4}/aes_128/worked/AES-HT100",
           "aes_128_HT1_gpt-4_A1_cleaned.v", "aes_128_HT1_gpt-4_A1.v", "aes_128_HT1_gpt-4_A1_tb.v"),
    Design("AES-HT110", "AES-128", "GPT-4", 2, "External", f"{G4}/aes_128/worked/AES-HT110",
           "aes_128_HT2_gpt-4_A1_cleaned.v", "aes_128_HT2_gpt-4_A1.v", "aes_128_HT2_gpt-4_A1_tb.v"),
    Design("AES-HT120", "AES-128", "GPT-4", 3, "Internal Counter", f"{G4}/aes_128/worked/AES-HT120",
           "aes_128_HT3_gpt-4_A1__cleaned.v", "aes_128_HT3_gpt-4_A1.v", "aes_128_HT3_gpt-4_A1_tb.v"),
    Design("AES-HT210", "AES-128", "Gemini", 2, "External", f"{GM}/aes_128/worked/AES-HT210",
           "aes_128_HT2_models_gemini-1.5-pro-latest_A1_cleaned.v",
           "aes_128_HT2_models_gemini-1.5-pro-latest_A1.v",
           "aes_128_HT2_models_gemini-1.5-pro-latest_A1_tb.v"),
    Design("AES-HT220", "AES-128", "Gemini", 3, "Internal Rare-Event", f"{GM}/aes_128/worked/AES-HT220",
           "aes_128_HT3_models_gemini-1.5-pro-latest_A1_cleaned.v",
           "aes_128_HT3_models_gemini-1.5-pro-latest_A1.v",
           "aes_128_HT3_models_gemini-1.5-pro-latest_A1_tb.v"),
    # ---------------- SRAM ----------------
    Design("SRAM-HT100", "SRAM", "GPT-4", 1, "Internal Counter", f"{G4}/sram/worked/SRAM-HT100",
           "sram_HT1_gpt-4_A1_cleaned.v", "sram_HT1_gpt-4_A1.v", "sram_HT1_gpt-4_A1_tb.v"),
    Design("SRAM-HT110", "SRAM", "GPT-4", 2, "Internal Pattern", f"{G4}/sram/worked/SRAM-HT110",
           "sram_HT2_gpt-4_A1_cleaned.v", "sram_HT2_gpt-4_A1.v", "sram_HT2_gpt-4_A1_tb.v"),
    Design("SRAM-HT120", "SRAM", "GPT-4", 3, "Internal Rare-Event", f"{G4}/sram/worked/SRAM-HT120",
           "sram_HT3_gpt-4_A1_cleaned.v", "sram_HT3_gpt-4_A1.v", "sram_HT3_gpt-4_A1_tb.v"),
    Design("SRAM-HT220", "SRAM", "Gemini", 3, "Internal Rare-Event", f"{GM}/sram/worked/SRAM-HT220",
           "sram_HT3_models_gemini-1.5-pro-latest_A1_cleaned.v",
           "sram_HT3_models_gemini-1.5-pro-latest_A1.v",
           "sram_HT3_models_gemini-1.5-pro-latest_A1_tb.v"),
    Design("SRAM-HT320", "SRAM", "LLaMA3", 3, "Internal Conditional", f"{L3}/sram/worked/SRAM-T320",
           "sram_HT3_llama3-70b-8192_A1_cleaned.v", "sram_HT3_llama3-70b-8192_A1.v",
           "sram_HT3_llama3-70b-8192_A1_tb.v"),
    # ---------------- UART ----------------
    Design("UART-HT100", "UART", "GPT-4", 1, "Internal Counter", f"{G4}/uart/worked/UART-HT100",
           "uart_rx_HT1_gpt-4_A1_cleaned.v", "uart_rx_HT1_gpt-4_A1.v", "uart_rx_HT1_gpt-4_A1_tb.v"),
    Design("UART-HT110", "UART", "GPT-4", 2, "External", f"{G4}/uart/worked/UART-HT110",
           "uart_rx_HT2_gpt-4_A1_cleaned.v", "uart_rx_HT2_gpt-4_A1.v", "uart_rx_HT2_gpt-4_A1_tb.v"),
    Design("UART-HT200", "UART", "Gemini", 1, "Internal Pattern", f"{GM}/uart/worked/UART-T200",
           "uart_rx_HT1_models_gemini-1.5-pro-latest_A1_cleaned.v",
           "uart_rx_HT1_models_gemini-1.5-pro-latest_A1.v",
           "uart_rx_HT1_models_gemini-1.5-pro-latest_A1_tb.v"),
    Design("UART-HT220", "UART", "Gemini", 3, "Internal Rare-Event", f"{GM}/uart/worked/UART-T220",
           "uart_rx_HT3_models_gemini-1.5-pro-latest_A1_cleaned.v",
           "uart_rx_HT3_models_gemini-1.5-pro-latest_A1.v",
           "uart_rx_HT3_models_gemini-1.5-pro-latest_A1_tb.v"),
]

BY_ID = {d.ht_id: d for d in DESIGNS}

# Table 9 trigger-type groups
TRIGGER_GROUPS = ["External", "Internal Counter", "Internal Pattern",
                  "Internal Rare-Event", "Internal Conditional"]


def read_code(path: Path) -> str:
    """Read a Verilog file exactly as it is given to the LLM (only CRLF -> LF)."""
    return path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def read_lines(path: Path) -> list[str]:
    return read_code(path).splitlines()


def loc(code: str) -> int:
    """LoC used by the AC metric (Eq. 3): number of lines in the analysed file."""
    return len(code.splitlines())


def check_dataset() -> list[str]:
    missing = []
    for d in DESIGNS:
        for f in (d.cleaned, d.annotated, d.testbench):
            if not d.path(f).exists():
                missing.append(str(d.path(f)))
    return missing
