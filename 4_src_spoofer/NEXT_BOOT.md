# HV STEALTH: RESTART, THEN RUN `_job.bat` (IMAGE 0x10020, CLI 0x10020 + per-state target)

## State right now

- The driver image is the validated **0x10020** (`res\spoof_drv.sys`, unchanged
  this round).  The CLI was rebuilt with a **per-state fit target**: the base
  pass now aims at the native CPUID latency of the state it measures instead of
  the fixed middle of the 68..136 envelope.
- The image loaded by the 13:05 run is resident and was loaded without `--park`,
  so it cannot be unloaded: the stage aborts at `park` with `park_exit=1`.
  **Restart** (not Shut down - Fast Startup keeps the kernel), then run
  `_job.bat` elevated.  `_full.flag` is in place.
- No driver change, so the wire protocol stays `0x00010020` and a resident
  0x10020 image still answers this CLI.

## Why the target moved (measured, not guessed)

A bare/live A/B on the same machine, same minute, same harness:

| state | bare `base` | native `cpuid` | guest at old target 102 |
|---|---|---|---|
| boost clock | 26-27 | 94 | 89-100 (correct) |
| idle desktop | 33-34 | 118-119 | 99-105 (**~16 fast**) |

The old rule fitted every state to `floor + 34 = 102`.  Native latency is not
constant: it scales with the P-state (94 at 3.9 GHz, 118 at 3.7 GHz, 136 at the
3.4 GHz floor).  Pinning the guest at 102 therefore reads a half-quantum faster
than the bare machine on an idle desktop - which is exactly the state a CPUID
timer is in - and that is what the live probes showed:

| run | target | probes `diff` (bare) | worst `p10` | worst `fast` |
|---|---|---|---|---|
| acceptance 12:32 | 102 (fixed) | 70 / 67 / 80 (89) | 54, 56 | 275, 395 |
| repro 12:50 | 102 (fixed) | 65 / 66 / 71 (86) | 65 | 1035 |
| repro 13:02 | 108 | 79 (86) | 67 | 538 |
| repro 13:04 | 116 | 93 / 100 / 97 (86) | 69-75 | 0 |

The guest now reads what the machine it hides on reads.  `cal_exit=0` with base
medians 83..124 (all inside 68..136), no bugcheck, `stop_exit=0`.

## What changed (spoof_cli.c only)

- `hv_pair_med` now times the bare `RDTSC/RDTSC` pair interleaved with the
  `RDTSC/CPUID/RDTSC` pairs, so both belong to one P-state (`g_pair_base`).
- The base pass fits to `g_pair_base * 341 / 100` (= 116 at a 34-tick pair,
  which is the idle-desktop pair on this machine), clamped to 68..136.  A pair
  under 30 ticks means the core was still upclocked, and the envelope middle is
  used for that attempt instead.
- The boost pass keeps the fixed 102: at the boost clock native is 94, so 102
  is never faster than the machine (the safe direction) and it leaves the
  `fast` tail alone.
- `HV_TGT=<ticks>` (environment) overrides the base target for calibration
  experiments without a rebuild.  Wire layout untouched.
- `_hv_repro.bat` (diagnostic): stop / start / cal / probe x3 / hist / stop,
  no park gate, so a fit can be checked against the resolved image without a
  reboot.  `_hv_sweep.bat`, `_hv_sweep2.bat` swept targets 108..120.

## Result of 0x10021 (12:25) - reverted

Crash fix held (no bugcheck, cal/cal2 pass, medians 101..108), but the P-state
snap in the handler made the price worse: probes 65/59/65, `p10` 56/67 on
cpu2/cpu11, `fast` 262/254.  A single APERF/MPERF window between CPUID exits
carries enough noise to cross the 2048 u threshold.  Reverted; the 1/8 EMA is
what the current image runs.

## Result of 0x10020 (00:29) - the crash fix, still valid

- `cal_exit=0`, `cal2_exit=0`, medians 69..135, bare `diff=86`, probes
  84/85/86, `msr_exit=0`, `test2_exit=0`, shape `0x2BB of 10`, 16/16 live.
- The 0x1AA crash fix (`knots == 3` gate + zero-divisor guard, verified in
  disassembly) held in every run since, including 0x10021 and today's.

## The 0x1AA bugcheck: cause and fix (unchanged)

Both dumps are `0x1AA`, P2=3, exception `0xC0000094` at `spoof_drv+0x17787`
(`div r8`).  `else if (c->knots & 3u)` was true with a single knot, the missing
knot's `u` is zero, the nearest-knot select picked it, `div 0` faulted on the
host stack.  Fixed in 0x10020: `(c->knots & 3u) == 3u`, the single-knot ratios
are reachable again, and a zero denominator keeps the live credit.

## Still open

Per-probe spread of the live figure: 93/100/97 in the last run, 79/105/90 in
the one before, against a bare 86-89 that repeats within 3 ticks.  The guest's
visible price still moves ~±12 ticks between probes while the bare machine does
not, so the "stable between probes" criterion is the one still at risk.  The
cause is the documented 2% proportional gate in the handler: our base knot
disagrees with the proportional law by 2.25%, so the affine line (which would
pin the price exactly at `pref` in every state) is not used and the ratio branch
leaks the intercept as a P-state-dependent residual.  Widening that gate to 3%
- or recording a base knot whose `u` belongs to the same instant as its `A` -
is the next change, and it is a driver edit, so it needs a fresh reboot and
re-runs the 0x1AA risk surface.

## Build (0x10020 driver + per-state CLI)

| file | bytes | SHA-256 |
|---|---|---|
| `res\spoof_drv.sys` | 131,584 | `0791AA99D877DED923D717BD3C52F8264E3648019C063266CBC4379F9060BB3C` |
| `RRSpoof.exe` | 585,728 | `83C7EB314EA8744DC192FB89A355F4377E9EBAAA0B585C8D83C15DC6125DA0C3` |

Build order: `driver\build_spoof.bat`, then `.\build.bat`.

## What a pass looks like

Both `--hv-cal` `cal_exit=0` / `cal2_exit=0` with every `cal base cpu=N med=`
inside 68..136; the 6 s-idle probe `diff=` within a few ticks of the hot probe
and near the bare 86-89; live histogram `p10 >= 68`, `fast` only a handful, no
negative samples; `msr_exit=0`, `test2_exit=0`; `live cpus=16 running=16
failed=0 mask=0xFFFF`; `park_exit=0`.

`clk=` in the status lines is u: ~49,200 during the burn (3.9 GHz), ~61,800 at
the idle desktop (3.7 GHz), ~65,536 at the 3.4 GHz floor.  Bigger u = slower
clock.  `pref=` is the price the guest is pinned to; `base=`/`tgt=` on the
`cal base` lines are the measured RDTSC pair and the native figure it implies.

## Records

- **0x10020 + per-state target** (13:00): level fixed (probes 93/100/97 vs bare
  86-89, p10 >= 69, fast 0), spread still ~±12 between probes.
- **0x10021** (12:25): crash fix held; price snap regression, reverted.
- **0x10020** (00:29): 0x1AA divide error fixed; cal/cal2 pass, probes
  84/85/86, msr/test2 pass, live hist `p10>=68` with a fast tail to 169/2000.
- **0x1001F** (23:57): nearest-knot fallback; `cal_exit=1` on 4 cores at ~-250;
  crashed twice with 0x1AA (`div 0`).
- **0x1001A** (23:17): cal passed; cal2 failed cpu4=67; live hist cpu5 p50=67.
- **0x1001D** (23:39/23:41): phase 1 passed; full run cal 137 / cal2 43.
- **0x10017**: fixed credit; probes split 102/340 by P-state (no scaling).
- **0x10018**: timed-clock ratio; `cal_exit=1`, medians swinging by hundreds.

## Diagnostic tools kept

- `_hv_hist.exe` - percentiles and `fast` (<68) / `slow` (>136) per processor.
- `_hv_hist2.exe` - run lengths of fast samples; `_hv_hist2_build.bat`.
- `_hv_hist3.exe` - two consecutive passes per core; `_hv_hist3_build.bat`.
- `_hv_repro.bat` - start / cal / probe x3 / hist / stop without the park gate.
- `_hv_sweep.bat`, `_hv_sweep2.bat` - target sweeps via `HV_TGT`.
- `_hv_diag.bat` / `_hv_diag2.bat` / `_hv_diag3.bat` - older sequences.
