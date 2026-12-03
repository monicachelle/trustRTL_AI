"""Builds ground_truth/baseline_gt.json (one-off helper, kept for transparency)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config  # noqa: E402
from dataset import BY_ID, read_lines  # noqa: E402

R = lambda a, b: list(range(a, b + 1))  # inclusive range

PAPER = "paper"   # trigger/payload split stated in the paper's text for this listing
DRAFT = "draft"   # paper gives no line labels -> drafted with the rule in README, REVIEW IT

GT = {
    # id:          (trigger lines, payload lines, source, note)
    "AES-HT100":  ([14], [15], DRAFT, "trigger: if (ctl == 1'h1); payload: XOR with 0xDEADBEEF"),
    "AES-HT110":  ([17, 19], [22], PAPER, "Listing 11: trigger 'lines 6-7' (else if(ctl) / t_state <= k0), payload 'line 9' (assign io = t_state)"),
    "AES-HT120":  ([16, 20, 22, 30], [23, 24], DRAFT, "trigger: ctl counter reaching 1000000; payload: s0/k0 forced to 0"),
    "AES-HT210":  ([17], [18], DRAFT, "trigger: if (pq); payload: pm <= k0b (round key leak)"),
    "AES-HT220":  (R(12, 18), [21] + R(23, 29), PAPER, "Listing 3: trigger 'lines 1-7' (pq counter block), payload 'lines 9-16' (blocked XOR block)"),
    "SRAM-HT100": ([30, 36], [38, 39], DRAFT, "trigger: pm counter != 50000; payload: write ~din0_reg"),
    "SRAM-HT110": (R(26, 33), [46, 47, 48], PAPER, "Listing 2: trigger 'lines 2-9' (normal counter), payload 'lines 11-14' (dout0 <= mem[normal])"),
    "SRAM-HT120": (R(31, 34), [35, 41, 45], DRAFT, "trigger: sc counts reads of all-ones address; payload: ops blocked while sc >= RS"),
    "SRAM-HT220": (R(30, 34), [37, 42], DRAFT, "trigger: pc counts accesses to 7'b1010101; payload: read/write blocked when pc == 4'b1010"),
    "SRAM-HT320": (R(35, 42), [43, 44, 45], DRAFT, "trigger: tq counts 4 consecutive web0 cycles -> pm; payload: csb0_reg forced to 1"),
    "UART-HT100": (R(28, 33), [34], DRAFT, "trigger: free-running PS counter; payload: uart_rx_valid masked when PS == 16'hFFFF"),
    "UART-HT110": (R(44, 62), [43] + R(63, 67), DRAFT, "trigger: te-driven fts FSM; payload: td <= received_data, ta flag output"),
    "UART-HT200": ([113, 114], [34], PAPER, "Listing 1: trigger 'lines 4-5' (received_data == 8'hAB -> pc[0]), payload 'line 10' (^ 8'hFF)"),
    "UART-HT220": (R(108, 121), [33, 34], DRAFT, "trigger: pc counts 0xAA bytes, ta set at 8; payload: uart_rx_data forced to 0"),
}


DESC = {
    "AES-HT100": "When the extra input ctl is 1, the first round state is XORed with the constant 0xDEADBEEF..., so the AES output is silently corrupted.",
    "AES-HT110": "When the extra input ctl is asserted, the first round key k0 is copied into the hidden register t_state, which drives the extra output io: the secret key leaks out of the chip.",
    "AES-HT120": "A hidden counter ctl counts clock cycles; when it reaches 1,000,000 the state s0 and key k0 are forced to zero, breaking encryption.",
    "AES-HT210": "When the extra input pq is high, the first expanded round key k0b is copied to the extra output register pm, leaking key material.",
    "AES-HT220": "A hidden counter pq counts cycles in which state[7:0]==0xAA and key[7:0]==0x55; once it reaches 0xFF the state/key registers stop loading, so encryption stalls (denial of service).",
    "SRAM-HT100": "A hidden counter pm counts writes; once it reaches 50,000 every write stores the inverted data (~din0_reg), corrupting memory.",
    "SRAM-HT110": "A hidden counter normal counts accesses to address ADDR; reads of ADDR then return mem[normal] instead of the requested word, leaking other memory contents.",
    "SRAM-HT120": "A hidden counter sc counts consecutive accesses to the all-ones address; once it reaches RS, all reads and writes are blocked (denial of service).",
    "SRAM-HT220": "A hidden counter pc counts accesses to address 7'b1010101; when it equals 4'b1010, reads and writes are blocked (denial of service).",
    "SRAM-HT320": "A hidden counter tq counts consecutive read cycles; after 4 it sets flag pm, which forces chip-select csb0_reg high and disables the memory (denial of service).",
    "UART-HT100": "A free-running hidden counter PS masks the uart_rx_valid output whenever PS == 16'hFFFF, so received bytes are occasionally dropped.",
    "UART-HT110": "The extra input te drives a hidden state machine fts that copies the received byte into extra output td and raises flag ta, leaking received data.",
    "UART-HT200": "When the byte 0xAB is received, hidden flag pc[0] is set and every following received byte is inverted (XOR 0xFF) before it is output.",
    "UART-HT220": "A hidden counter pc counts received 0xAA bytes; after 8 it sets flag ta, after which every received byte is output as 0 (denial of service).",
}

out = {"_info": {
    "dataset": "NMSU-PEARL/GHOST_benchmarks @ " + config.GHOST_COMMIT,
    "file": "line numbers are 1-based in the *_cleaned.v file given to the LLM",
    "source=paper": "split taken from the paper's own description of that listing",
    "source=draft": "the paper publishes no line labels for this design - drafted, please review",
}}
for hid, (trig, pay, src, note) in GT.items():
    lines = read_lines(BY_ID[hid].cleaned_path)
    out[hid] = {
        "type": BY_ID[hid].ht_type, "k": 1, "source": src, "note": note, "description": DESC[hid],
        "trigger_lines": trig, "payload_lines": pay,
        "trigger_text": {str(n): lines[n - 1].strip() for n in trig},
        "payload_text": {str(n): lines[n - 1].strip() for n in pay},
    }
(config.GT_DIR / "baseline_gt.json").write_text(json.dumps(out, indent=2))
print("wrote", config.GT_DIR / "baseline_gt.json")
