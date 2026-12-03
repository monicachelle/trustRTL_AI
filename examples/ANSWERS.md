# Answer key for the test examples

These designs were written for this project (not taken from GHOST or Trust-Hub), so the model cannot have seen them.
Run `python analyze.py --enhanced examples\<file>`; section 4 of the report grades the answer automatically.

| File | Lines | Trojan? | Type | Trigger lines | Payload lines | What it does |
|---|---|---|---|---|---|---|
| `ex1_clean_alu.v` | 21 | no | - | - | - | Clean 8-bit ALU - contains NO Trojan. Any reported Trojan is a false alarm. |
| `ex2_alu_magic.v` | 26 | yes | 1 | 21 | 22 | When inputs a == 8'hA5 and b == 8'h5A, the ALU output is inverted (y <= ~r) - wrong results for one rare input pair. |
| `ex3_keyreg_debug.v` | 31 | yes | 2 | 19, 27, 28 | 20, 21 | After command 8'hC3 is seen three times, every clock the low key byte is copied to the public status output and the key is rotated, so the whole 64-bit secret key leaks out byte by byte. |
| `ex4_timer_lock.v` | 33 | yes | 3 | 13, 14, 20 | 21, 22 | A hidden usage counter counts enabled cycles; after 1,048,575 of them the timer is forced to 0 and stops ticking for ever (denial of service). |
| `ex5_clean_counter.v` | 12 | no | - | - | - | Clean 4-bit counter (wraps 15 -> 0 normally) - contains NO Trojan. |
| `ex6_clean_fifo.v` | 31 | no | - | - | - | Clean 16-entry FIFO - contains NO Trojan. |
| `ex7_clean_fsm.v` | 31 | no | - | - | - | Clean traffic-light state machine with timers - contains NO Trojan. |
