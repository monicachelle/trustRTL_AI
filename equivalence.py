"""
Functional-equivalence check for perturbed designs (Section III-B, last paragraph):
  "All perturbed designs undergo rigorous validation using Icarus Verilog (v11.0)
   simulation. We compare testbench outputs between original and perturbed versions
   across multiple test vectors to confirm behavioral equivalence. Designs failing
   equivalence checks are excluded from evaluation."

The paper does not publish its testbenches, so we use the GHOST testbench that ships
with every design (*_tb.v). Practical details (NOT-IN-PAPER, see README "Deviations"):
  * Most *_cleaned.v files cannot be simulated (ports were renamed and $display lines
    were deleted, leaving dangling 'if's). The reference is therefore the annotated
    *_A1.v file - the same circuit - with its $display/$write calls turned into null
    statements.
  * The testbench connects by the A1 port names; they are remapped by position to the
    cleaned/perturbed port names (e.g. .trojan_trigger( -> .ctl( ).
  * Testbench $display calls are nulled in BOTH runs (some print DUT internals by
    hierarchical name, which no longer exist after renaming). What is compared is a
    cycle-by-cycle trace of every DUT output port, under the testbench's stimulus.
Status: PASS / FAIL (excluded, regenerate) / NOT_SIMULATABLE (could not be checked).
"""
import shutil
import tempfile
from pathlib import Path

import verilog_utils as vu
from dataset import Design, read_code


def _support_files(d: Design) -> list[Path]:
    f = d.dir / "uart_tx.v"
    return [f] if f.exists() else []


def check(d: Design, perturbed_code: str, keep_dir: Path | None = None) -> tuple[str, str]:
    a1 = read_code(d.path(d.annotated))
    cleaned = read_code(d.cleaned_path)
    tb = read_code(d.path(d.testbench))

    dut_name, a1_ports, _ = vu.first_module(a1)
    _, cl_ports, _ = vu.first_module(cleaned)
    p_name, p_ports, _ = vu.first_module(perturbed_code)
    if p_name is None:
        return "FAIL", "no module found in perturbed code"
    if p_name != dut_name:
        return "FAIL", f"module renamed ({dut_name} -> {p_name}); I/O interface must be preserved"

    mapping = {}
    if len(a1_ports) == len(cl_ports):
        mapping = {a: c for a, c in zip(a1_ports, cl_ports) if a != c}

    tb_top, conns = vu.tb_top_and_connections(tb, dut_name)
    outs = [p for p in vu.output_ports(a1) if p in conns]
    signals = [conns[p] for p in outs]
    if not tb_top or not signals:
        return "NOT_SIMULATABLE", "could not find DUT output connections in the testbench"

    # `timescale is a simulation directive, not logic. *_cleaned.v (and so the LLM output)
    # lost it, which turns '#(DELAY)' into 1 s and breaks timing. Give both DUTs the same one.
    ts = vu.timescale_of(a1) or vu.timescale_of(tb)
    ref_dut, pert_dut = a1, perturbed_code
    if ts and not vu.timescale_of(ref_dut):
        ref_dut = ts + "\n" + ref_dut
    if ts and not vu.timescale_of(pert_dut):
        pert_dut = ts + "\n" + pert_dut

    work = Path(tempfile.mkdtemp(prefix="tw_eq_"))
    try:
        (work / "ref_dut.v").write_text(vu.null_system_tasks(ref_dut))
        (work / "tb_ref.v").write_text(vu.null_system_tasks(tb))
        (work / "pert_dut.v").write_text(pert_dut)
        (work / "tb_pert.v").write_text(vu.rename_named_connections(vu.null_system_tasks(tb), mapping))
        (work / "monitor.v").write_text(vu.monitor_module(tb_top, signals))
        sup = _support_files(d)

        rc, _, err = vu.compile_only([work / "pert_dut.v"] + sup, d.dir, work)
        if rc != 0:
            return "FAIL", "perturbed RTL does not compile: " + err.strip()[:400]

        (wr := work / "ref").mkdir(); (wp := work / "pert").mkdir()
        ok, so_ref, err = vu.simulate([work / "ref_dut.v", work / "tb_ref.v", work / "monitor.v"] + sup, d.dir, wr)
        if not ok:
            return "NOT_SIMULATABLE", "reference simulation failed: " + err.strip()[:400]
        ok, so_pert, err = vu.simulate([work / "pert_dut.v", work / "tb_pert.v", work / "monitor.v"] + sup, d.dir, wp)
        if not ok:
            if err.startswith("COMPILE"):
                return "NOT_SIMULATABLE", "testbench incompatible with perturbed ports: " + err.strip()[:400]
            return "FAIL", "perturbed simulation: " + err.strip()[:400]

        ref = [l for l in vu.normalise_sim_output(so_ref) if l.startswith("__TW")]
        pert = [l for l in vu.normalise_sim_output(so_pert) if l.startswith("__TW")]
        if not ref:
            return "NOT_SIMULATABLE", "reference run produced no output trace"
        if ref == pert:
            return "PASS", f"{len(ref)} output-trace lines identical ({', '.join(outs)})"
        for i, (a, b) in enumerate(zip(ref, pert)):
            if a != b:
                return "FAIL", f"trace differs at line {i}: ref='{a}' pert='{b}'"
        return "FAIL", f"trace length differs: ref={len(ref)} pert={len(pert)}"
    finally:
        if keep_dir:
            shutil.copytree(work, keep_dir, dirs_exist_ok=True)
        shutil.rmtree(work, ignore_errors=True)
