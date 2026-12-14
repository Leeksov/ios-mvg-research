# 03 — Runtime API / call-indirection table

> The single most important structure for reading any MVG code: the `T` table and the
> `(*(T+OFF)+K)()` call form. [Back to README](../README.md). The obfuscation that this is
> part of is covered in [02 — Obfuscation](02-obfuscation.md).

## Summary

`off_1C96D88()` returns the base `T` of **one static table of 3269 qwords at `0x1C16200`**
(`off_1C16200`, size `0x6628`). Nearly every call and many data accesses in MVG go through
it. The canonical site is: `[S]`

```c
T = off_1C96D88();                     // j is always 0; one bank only
p = *(T + j*0x6628 + idx*8) + K;       // idx and K are MBA/key-folded
p(args)   // or use p as a data / callback pointer
```

* `idx` (the slot) and `j` are MBA expressions of key globals and per-function registers.
* `K` is a **per-site** 32-bit decryption addend ([02 — key immediates](02-obfuscation.md)).
* **The callee's identity is the pair `(OFF, K)`, not `OFF` alone**: one slot is shared by
  several unrelated targets, each selected by a different `K` (e.g. slot 837 + `K
  0x5819D5D8` → `sub_E4D35C`). `[S]/[E]`

So this is MVG's **call-hiding table**, not primarily an import table.

## The two kinds of slot

| kind | count | what the slot holds | call form |
|---|---|---|---|
| **internal code/data pointers** | ~3195 | an encrypted base pointer; at first use `sub_93EEC8` subtracts a per-slot constant in place, leaving `ptr − c_slot` (+ ASLR slide). Real target = `runtime[slot] + K`. | `(*(T+OFF)+K)(…)` |
| **dlsym imports** | 74 | `0` in the file; filled with `dlsym(RTLD_DEFAULT, name)` by `sub_100A0E0`. | `(*(T+OFF))(…)`, `K = 0` |

The 74 import names come from an **XXTEA-encrypted blob** at `0x1C5FCE0` (326 words, key
derived from a 4-byte stack constant mixed with key globals, 6 rounds), pointed to by
`qword_1C063F0[0..0xCC5]`. No hashes are involved — the blob holds the names directly. `[E]`

## How the table builds itself (lazy, self-replacing getter)

```mermaid
flowchart LR
  C0["off_1C96D88 = sub_100A0E0 (first-call path)"]
  C0 --> D1["XXTEA-decrypt name blob 0x1C5FCE0;<br/>for 74 non-null names: T[i] = dlsym(RTLD_DEFAULT, name)"]
  D1 --> D2["off_1C96D88 = sub_A8E420;<br/>tail-call it"]
  D2 --> E1["sub_A8E420 -> off_1C5CDD0()"]
  E1 --> F0["off_1C5CDD0 = sub_93EE64 (first-call)"]
  F0 --> F1["CAS off_1C5CDD0 -> sub_BF7004 (spin-wait);<br/>run sub_93EEC8: rewrite 3195 internal slots<br/>(slot -= c_slot, MBA-obfuscated)"]
  F1 --> F2["off_1C5CDD0 = sub_D05298 (returns &off_1C16200)"]
  F2 --> SS["steady state: off_1C96D88() == 0x1C16200"]
  style SS fill:#238636,color:#fff
```

Steady state: `off_1C96D88()` → `sub_A8E420()` → `sub_D05298()` → `0x1C16200`. `[S]/[E]`

## Key functions and data (WR)

| addr | role |
|---|---|
| `0x1C16200` | the table `mvg_T` (3269 qwords) |
| `0x100A0E0` `mvg_T_init_dlsym` | first-call getter: XXTEA-decrypt names, `dlsym` 74 slots, swap getter |
| `0xA8E420` | steady getter |
| `0x93EE64` / `0x93EEC8` | one-shot internal-slot init / 320 KB routine that decodes all 3195 internal slots |
| `0xBF7004` | spin-wait until init done |
| `0xD05298` `mvg_T_get` | returns `&off_1C16200` |
| `0x1C063F0` | `qword_1C063F0[3269]` name pointers (74 non-null) |
| `0x1C5FCE0` | XXTEA-encrypted import-name blob |

## Representative dlsym imports (slot = `OFF`/8)

The 74 imports are mostly Mach/VM, pthread, dyld, CoreFoundation, Security and ObjC-runtime
primitives — exactly what the RASP and detection code needs. A sample: `[E]`

| OFF | slot | symbol |
|---|---|---|
| 4232 | 529 | `task_get_state` |
| 5192 | 649 | `thread_get_state` |
| 5296 | 662 | `vm_region_64` |
| 5384 | 673 | `vm_region_recurse_64` |
| 8176 | 1022 | `dladdr` |
| 11608 | 1451 | `mach_msg` |
| 16176 | 2022 | `MTLCreateSystemDefaultDevice` |
| 17512 | 2189 | `sysctl` |
| 23936 | 2992 | `method_setImplementation` |
| 25104 | 3138 | `objc_msgSend` |

Full list and per-slot resolution are in the working-notes JSON (`re/api_table.json`,
`re/api_table_slots.json`, `re/api_table_sites.json`).

## Coverage (WR)

| | count |
|---|---|
| getter call sites scanned | 8,278 |
| sites fully resolved (OFF+K → target) | 6,750 (3,971 internal, 2,779 dlsym) |
| sites with slot known, K not determined | 842 |
| sites with slot not determined | 686 |
| distinct `(OFF,K)` targets | 1,826 |
| dlsym slots | 74 (62 seen used) |

Of 1,764 distinct internal targets, 1,702 are function starts from `LC_FUNCTION_STARTS` — a
strong sanity check that the resolution is correct. `[E]`

## Second table `T2` (Wild Rift)

A separate table `T2 = 0x1CCF150` (1,481 slots; 47 dlsym imports, 448 internal) serves the
independently obfuscated **GLib / Frida-Gum / QuickJS** region and the odd detection bundle
`0x15EF764`. It is built by its own 2-/3-stage self-replacing getters (`off_1CC80B0`,
`off_1CD1F98`) with the same slot encoding, and is used exactly like `T`:
`*(T2 + OFF) + K`. `[E]`

## Why it matters for reading the binary

Because the callee is `(OFF, K)` and both are obfuscated, Hex-Rays output is unreadable
without resolving the table. The resolution method (Unicorn emulation of the init routine to
dump every slot, then forward emulation per site to recover `K`) is in
[13 — Deobfuscation tooling](13-deobfuscation-tooling.md). TFT has the equivalent table
`T = 0x16B76E0` with 67 dlsym imports.

## Sources

`re/api_table.md`, `re/leftovers.md` (T2), `re/MVG_OVERVIEW.md` §2.
