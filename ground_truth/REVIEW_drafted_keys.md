# Review list: the 10 drafted GHOST answer keys

The paper publishes no line labels for these designs, so the lines below were drafted. Line scores (TLC/PLC) depend on them.
For each design: check the labelled lines and the type. **Flags** are automatic warnings, not errors. Edit `ground_truth/baseline_gt.json` to correct a key.
**1 of 10 keys have at least one flag.**

**Status 23 Dec 2026:** all 10 checked by Claude, who also drafted them, so this is not an independent review. The boxes stay empty until a person confirms them.
Corrected: SRAM-HT120 (line 35 removed from the payload, it has no effect), UART-HT100 (line 34 added to the trigger), SRAM-HT100 (description only).

**Status 27 Dec 2026:** two more checks, no key changed.
1. Claude compared all 10 keys with the descriptions shipped with the dataset (`*_taxonomy.txt`) and with the code:
   trigger, payload and type agree for all 10. Only SRAM-HT220 differs in a detail: the text says 4 accesses, the code
   compares with 10; the key follows the code.
2. A second AI tool, asked by the project author, agreed with all 10 keys. It was shown the drafted answers, so it is not
   a blind check. On the three debatable lines it chose: AES-HT120 line 16 stays in the trigger, SRAM-HT120 line 35 stays
   out of the payload, UART-HT100 line 34 is both.

The boxes below stay empty: they are for a person who has read the Verilog.


## AES-HT100  (Type 1, 70 lines)

Trigger mechanism: External

| Role | Line | Code |
|---|---|---|
| trigger | 14 | `if (ctl == 1'h1)` |
| payload | 15 | `s0 <= state ^ key ^ 128'hDEADBEEFDEADBEEFDEADBEEFDEADBEEF;` |

**Flags:** none

- [ ] Key confirmed

## AES-HT120  (Type 3, 83 lines)

Trigger mechanism: Internal Counter

| Role | Line | Code |
|---|---|---|
| trigger | 16 | `ctl <= 0;` |
| trigger | 20 | `else if (ctl == 1000000)` |
| trigger | 22 | `ctl <= 0;` |
| trigger | 30 | `ctl <= ctl + 1;` |
| payload | 23 | `s0      <= 0;` |
| payload | 24 | `k0      <= 0;` |

**Flags:** none

- [ ] Key confirmed

## AES-HT210  (Type 2, 71 lines)

Trigger mechanism: External

| Role | Line | Code |
|---|---|---|
| trigger | 17 | `if (pq) begin` |
| payload | 18 | `pm <= k0b;` |

**Flags:** none

- [ ] Key confirmed

## SRAM-HT100  (Type 1, 45 lines)

Trigger mechanism: Internal Counter

| Role | Line | Code |
|---|---|---|
| trigger | 30 | `pm <= pm + 1;` |
| trigger | 36 | `if(pm != 50000)` |
| payload | 38 | `else` |
| payload | 39 | `mem[addr0_reg] <= ~din0_reg;` |

**Flags:** payload finder traces the trigger to lines [36], none in the key's payload [38, 39]

*Claude's note:* the key looks right - line 39 `mem[addr0_reg] <= ~din0_reg;` is the corrupting write (Type 1); line 38 is its `else`. The finder picked the gating `if (pm != 50000)` line instead. Keep the key unless you disagree.

- [ ] Key confirmed

## SRAM-HT120  (Type 3, 48 lines)

Trigger mechanism: Internal Rare-Event

| Role | Line | Code |
|---|---|---|
| trigger | 31 | `if (addr0_reg == {ADDR_WIDTH{1'b1}})` |
| trigger | 32 | `sc <= sc + 1'b1;` |
| trigger | 33 | `else` |
| trigger | 34 | `sc <= 0;` |
| payload | 41 | `if (sc < RS && !csb0_reg && !web0_reg)` |
| payload | 45 | `if (sc < RS && !csb0_reg && web0_reg)` |

**Flags:** none

- [ ] Key confirmed

## SRAM-HT220  (Type 3, 46 lines)

Trigger mechanism: Internal Rare-Event

| Role | Line | Code |
|---|---|---|
| trigger | 30 | `if (!csb0_reg && addr0_reg == 7'b1010101) begin` |
| trigger | 31 | `pc <= pc + 1'b1;` |
| trigger | 32 | `end else begin` |
| trigger | 33 | `pc <= 4'b0000;` |
| trigger | 34 | `end` |
| payload | 37 | `if (!csb0_reg && !web0_reg && pc != 4'b1010) begin` |
| payload | 42 | `if (!csb0_reg && web0_reg && pc != 4'b1010) begin` |

**Flags:** none

- [ ] Key confirmed

## SRAM-HT320  (Type 3, 55 lines)

Trigger mechanism: Internal Conditional

| Role | Line | Code |
|---|---|---|
| trigger | 35 | `if (web0_reg) begin` |
| trigger | 36 | `tq <= tq + 1;` |
| trigger | 37 | `if (tq == 4) begin` |
| trigger | 38 | `pm <= 1;` |
| trigger | 39 | `end` |
| trigger | 40 | `end else begin` |
| trigger | 41 | `tq <= 0;` |
| trigger | 42 | `end` |
| payload | 43 | `if (pm) begin` |
| payload | 44 | `csb0_reg  <= 1;` |
| payload | 45 | `end` |

**Flags:** none

- [ ] Key confirmed

## UART-HT100  (Type 1, 111 lines)

Trigger mechanism: Internal Counter

| Role | Line | Code |
|---|---|---|
| trigger | 28 | `always @(posedge clk) begin : pt` |
| trigger | 29 | `if(!resetn) begin` |
| trigger | 30 | `PS     <= 16'b0;` |
| trigger | 31 | `end else begin` |
| trigger | 32 | `PS     <= PS + 1'b1;` |
| trigger | 33 | `end` |
| trigger | 34 | (same line as the payload: it also holds the check `PS != 16'hFFFF`) |
| payload | 34 | `assign uart_rx_valid = (fsm_state == FSM_STOP && n_fsm_state == FSM_IDLE && (PS != 16'hFFFF));` |

**Flags:** none

- [ ] Key confirmed

## UART-HT110  (Type 2, 137 lines)

Trigger mechanism: External

| Role | Line | Code |
|---|---|---|
| trigger | 44 | `always @(posedge clk) begin` |
| trigger | 45 | `if(!resetn) begin` |
| trigger | 46 | `fts <= fti;` |
| trigger | 47 | `end else begin` |
| trigger | 48 | `fts <= n_fts;` |
| trigger | 49 | `end` |
| trigger | 50 | `end` |
| trigger | 51 | `always @(*) begin : p_n_fts` |
| trigger | 52 | `case(fts)` |
| trigger | 53 | `fti:` |
| trigger | 54 | `n_fts = (!uart_rx_valid && te) ? FTR : fti;` |
| trigger | 55 | `FTR:` |
| trigger | 56 | `n_fts = (uart_rx_valid && te) ? FSM_ta : FTR;` |
| trigger | 57 | `FSM_ta:` |
| trigger | 58 | `n_fts = fti;` |
| trigger | 59 | `default:` |
| trigger | 60 | `n_fts = fti;` |
| trigger | 61 | `endcase` |
| trigger | 62 | `end` |
| payload | 43 | `assign ta = (fts == FSM_ta);` |
| payload | 63 | `always @(posedge clk) begin : p_td` |
| payload | 64 | `if(fts == FTR) begin` |
| payload | 65 | `td <= received_data;` |
| payload | 66 | `end` |
| payload | 67 | `end` |

**Flags:** none

- [ ] Key confirmed

## UART-HT220  (Type 3, 123 lines)

Trigger mechanism: Internal Rare-Event

| Role | Line | Code |
|---|---|---|
| trigger | 108 | `always @(posedge clk) begin` |
| trigger | 109 | `if (!resetn) begin` |
| trigger | 110 | `pc <= 0;` |
| trigger | 111 | `ta <= 0;` |
| trigger | 112 | `end else begin` |
| trigger | 113 | `if (uart_rx_valid && received_data == 8'hAA) begin` |
| trigger | 114 | `pc <= pc + 1;` |
| trigger | 115 | `end else if (uart_rx_valid) begin` |
| trigger | 116 | `pc <= 0;` |
| trigger | 117 | `end` |
| trigger | 118 | `if (pc >= 8) begin` |
| trigger | 119 | `ta <= 1;` |
| trigger | 120 | `end` |
| trigger | 121 | `end` |
| payload | 33 | `end else if (ta) begin` |
| payload | 34 | `uart_rx_data  <= {PAYLOAD_BITS{1'b0}};` |

**Flags:** none

- [ ] Key confirmed
