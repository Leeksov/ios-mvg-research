# 13 — Deobfuscation tooling (conceptual)

> How the custom `mvgdeob` tool and the supporting emulation harnesses recover readable code
> from the iXGuard-protected binary. This is a conceptual summary, not a code listing. [Back
> to README](../README.md). The techniques being undone are in
> [02 — Obfuscation](02-obfuscation.md).

## The problem

Every function is control-flow-flattened, its constants are hidden behind per-function key
globals, its calls and branches go through pointer/`csel`/jump-table cells, and opaque
predicates (linear MBA) gate dead branches. Hex-Rays alone produces unreadable output: it
cannot fold `C = K − key`, cannot see past a computed `br`, and shows the dispatcher loop
instead of the real CFG. `mvgdeob` is a binary-rewriting deobfuscator that produces a
patched/annotated binary (`<bin>.deob`) and IDB so that the decompiler can do the rest.

## The passes

`mvgdeob` runs a set of passes, iterated to a fixed point (the project ran ~11 rounds):

* **key-global folding** — identify the per-function `mvgkey_*` constants in `__DATA` and
  mark them `const`, so `C = K − key` immediates resolve to their real values. This is the
  prerequisite for everything else (table slot indices, branch conditions, loop bounds).
* **`br` resolver** — resolve indirect branches whose target is a pointer cell, a `csel` cell
  (two candidate pointers), or a jump table.
* **`svc` resolver** — recover the syscall number in `x16` (from the folded key globals) at
  each direct `svc #0x80`, and at the shared gateway stubs.
* **`blr` resolver** — resolve indirect calls, including the runtime-API-table form
  `(*(T+OFF)+K)()`.
* **stack-CFF unflattening (`stackcff.py`)** — binary-level deflattening of both CFF styles
  (jump-table and stack-state): recover, for each case, the concrete next-state it writes,
  and rebuild the real edges.
* **opaque-predicate proving (`opaque.py`)** — lift the linear-MBA conditions and discharge
  them with **Z3**, collapsing always-true/false predicates and pruning the dead branches.
* an **MBA simplifier** for Hex-Rays (`ida_mba.py`) to clean up the arithmetic on F5.

## Emulation and the "agreement + flag-flip" soundness rule

The hard part is resolving a `csel`-fed value or an MBA table index without executing the
whole (possibly RASP-laden) function. `mvgdeob` emulates the relevant slice in **Unicorn**
with:

* **multi-seed agreement** — run the slice with several random register/memory seeds and
  accept a resolved value only if **all seeds agree**. This catches values that happen to be
  constant under one seed by coincidence.
* **a flag-flip proof** for `csel`-fed values — random-seed agreement is *not* sufficient for
  rare-true predicates (e.g. `x == 9`), where both seeds take the same branch by chance.
  `emu.eval_reg` additionally flips the deciding flag and checks that the value actually
  depends on it, so a `csel` whose two inputs are genuinely different is never collapsed to a
  constant.

The **runtime API table** is recovered the same way: Unicorn runs the table's init routine
(`sub_93EEC8`) once to dump every slot's runtime value, and then, per call site, forward-
emulates from the getter return (seeding the table base) to recover the slot index and the
per-site addend `K` — the latter by running twice with the table shifted by a large delta and
observing which register/stack value moved by that delta. Results must agree across two seeds,
and 1,702 of 1,764 distinct internal targets landing on `LC_FUNCTION_STARTS` validates the
whole method ([03 — Runtime API table](03-runtime-api-table.md)).

## Applying results to IDA, safely

* Bulk IDB edits are scheduled on an IDA timer (`ida_kernwin.register_timer`) because the
  `idascript` bridge has a short (~5 s) budget; the `decompile` path has no such limit.
* The resolver annotates `br`/switch targets **without** adding code cross-references:
  extra crefs on a `b`/switch `br` trigger Hex-Rays `INTERR 50342`, so targets are recorded
  as comments/patches instead.
* A subtlety found during the work: a stack-CFF state that is actually a **runtime hash**
  (e.g. the API-table MurmurHash) must **not** be folded to a constant. Doing so once made a
  detection bundle look like it always traps; every emulation of such bundles therefore runs
  against the **original** `__TEXT`, not the deob output.

## State at the time of the notes

Both IDBs are patched and annotated. The custom passes left ~7,500 dynamic CFF edges and
~380 unrecognised dispatchers; a dedicated indirect-jump emulation pass resolved 2,129 of
those. The 18 of 21 detection bundles whose dispatchers end in an unresolved `br xN` decompile
only partially, which is why their per-check id↔case mapping is incomplete
([08 — Detections](08-detections.md)).

The downstream analysis in this repository (protocol, crypto, tasks, detections, config) is
built on top of these deobfuscated binaries plus purpose-built Unicorn harnesses that model
libc/libc++/Mach/OpenSSL/libcurl leaf functions and run the real MVG code for everything
else — which is how the byte-exact seal format, the machine_id derivation, the string
ciphers and the attestation/telemetry JSON were verified offline.

## Sources

Project memory notes on `mvgdeob` (passes, soundness rule, IDA limits), `re/api_table.md`
(method), `re/*_tools/` harnesses referenced throughout the notes, `re/MVG_OVERVIEW.md` §12.
