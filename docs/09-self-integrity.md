# 09 — Self-integrity (anti-tamper / anti-hook)

> How MVG protects its own code and data: prologue checks, hash checks, the two protobuf-path
> region checks, the dyld-shared-cache compare, and the three response classes. [Back to
> README](../README.md). The report plumbing is in [08 — Detections](08-detections.md).
> Addresses are Wild Rift. Evidence: `[S]` static, `[E]` emulated, `[G]` inferred.

## Mechanisms

| mechanism | where | compares | on mismatch |
|---|---|---|---|
| **prologue checks** | 4,230 sites (3,741 resolved) | first 8 bytes of ~1,314 own functions vs the expected prologue (e.g. `0xA9017BFDD10083FF`, `0xA901FBFDD100C3FF`) | set a status bit → deferred `code_integrity.prologue` report |
| **syscall-gateway checksum** | bundles | djb2-xor over the first 32 bytes of the raw-`svc` gateway stubs `0xC7D8E8` / `0xE1B3D8` / `0xC212E0` | flip a flag / set `*qword_1D197D0 = 1` |
| **API-table hash** | bundles | MurmurHash2 (`0x5BD1E995`) over the runtime API table `0x1C16200`, expect `0x6B5E9CD1` | `brk #1` after smashing the frame |
| **string-blob hash** | bundles | sdbm (`65599*h+b`) or MurmurHash2 of each encrypted `__const` blob before decrypt | tamper flag / `brk #1` / garbage `objc_msgSend` |
| **`brk #1` traps** | 1,009 sites / 586 functions | — | SIGTRAP; frame pointer wiped first (useless backtrace) |

Prologue and import/GOT checks are the bulk of the detection catalog (kinds 1024 and 2048 —
see [08](08-detections.md)): **the "silent status words" are deferred reports**, not merely
flags. A failed prologue check writes `{kind 1024, ev={id, 0x52B90841}}` into a
**thread-local** record and sets a bit; hundreds of unrelated functions start with `if
(status & 1) wrapper(&tls_record)`, and that wrapper both reports (turning the hooked
prologue into `code_integrity.prologue` in the next attestation) and verifies that the
report cell still holds the genuine callback, trapping/corrupting if it does not. `[S]`

## The two protobuf-path region checks

These are inlined into protobuf lite and set `*mvg_det_tamper_flag_ptr = 1` on failure (a
silent flag, not a crash; only their own djb2 gateway self-check crashes). They are the
checks a re-implementation or a dumped/instrumented client meets first. `[S]/[E]`

### `mvg_rasp_text_region_check` (`0xAEF6CC`, inside `ParseFromArray`)
1. djb2-xor over 32 bytes of its svc gateway (mismatch → `__break(1)`).
2. own Mach-O header; require `magic & 0xFFFFFFFE == 0xFEEDFACE`.
3. walk the load commands: record `__TEXT.vmsize` from the executable `LC_SEGMENT_64`, and
   `cryptoff`/`cryptsize` from `LC_ENCRYPTION_INFO(_64)` with `cryptid == 1`.
4. via `vm_region_64`: if still FairPlay-encrypted (`cryptid == 1`), the encrypted range must
   map to the expected VM regions; if decrypted (`cryptid == 0`), require
   `vm_region_64(header).size == __TEXT.vmsize`.

A decrypted dump that is re-laid-out, page-zeroed, re-signed with a different `__TEXT`
vmsize, or run from a region that does not match the load command, fails.

### `mvg_rasp_caller_in_image_check` (`0xFA9AD0`, inside `ArenaStringPtr::Set`)
Captures the thread's PC (`thread_get_state`), builds a sorted array of every executable
segment of **dyld + all loaded images** (`task_info(TASK_DYLD_INFO)` for dyld,
`_dyld_get_image_header` for the rest), and `bsearch`es the PC. **PC not in any registered
image segment → tamper flag.** Running MVG's protobuf code from a copied/relocated buffer
(Frida Interceptor trampoline, Stalker copy, a dump not in dyld's image list, JIT) fails.

## dyld-shared-cache integrity compare (`0xD2DB74`, kind 4096)

Driven from `mvg_core_init`/`login`/`logout`/`app_event`: `hooked = isBR(vm_region_recurse_64
[0..2])` **or** `mvg_det_dyld_cache_walk(mvg_det_dyld_cache_integrity)` returns non-zero →
report `code_integrity.system_libs`. `[S]`

* `mvg_det_dyld_cache_walk` (`0xA00BC0`): locate the shared-cache mapping via
  `task_info(TASK_DYLD_INFO)` (`all_image_infos+176`), coalesce the mapping ranges, walk them
  with `vm_region_recurse_64`, and for each **dirtied** (`pages_dirtied != 0`) or
  **executable** sub-region call the integrity callback. The sticky result caches in
  `0x1D17EA8`.
* `mvg_det_dyld_cache_integrity` (`0xD2DB74`, 4,544 lines): resolve the region's owning
  dylib, open the on-disk cache (raw `svc` `open`/`mmap`/`close`/`munmap`) from 5 candidate
  paths (incl. `/System/Volumes/Preboot/Cryptexes/OS/…` and
  `/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64(e)`), check the header magic
  (`"dyld_v1  arm64e"` / `"dyld_v1   arm64"`), locate the backing sub-file / `.dyldlinkedit` /
  `__LINKEDIT`, and **compare the on-disk bytes against memory byte-by-byte** (not hashed).
  Any difference → non-zero. Catches inline hooks in system libraries (Substrate
  `MSHookFunction`, ElleKit, Dobby, fishhook-free patches) and any shared-cache text patch.
  `[S]`

## App-integrity: the dylib allowlist

`mvg_worker_main` and `mvg_core_app_event` hash the install name of each `LC_LOAD*_DYLIB` of
the own image with **djb2-xor seed `0x3CFDBD5B`** and binary-search a sorted **1045-hash
table** (`0x18A3780`, self-checked). All 1,045 hashes were mapped to install names: 285
public frameworks × 3 install-name forms, ~187 Swift overlays, and exactly MVG's 5 plain
dependencies (`libSystem.B`, `libc++.1`, `libobjc.A`, `libresolv.9`, `libz.1`). No
PrivateFramework is allowed, so any non-Apple `LC_LOAD_DYLIB` (an injected tweak,
FridaGadget, Substrate) misses the table and is reported `{708038824, 2077235165}`. `[E]`

## Image-copy monitor (DetectionOption 4)

`mvg_det_opt4_start_monitor` (`0x8D8C7C`) starts a thread (`0x1002C50` → `mvg_det_opt4_scan`
`0xF20560`) that resolves code addresses via `dladdr` and flags a renamed/duplicated
`mvg.framework` image (the compared path contains `"mvg.framework"`). It records a violation
and, when `DetectionOption{4} == 2`, dispatches an event; the records are read back by the
kind-9 `cvr`/`cPc` commands. It can be switched off by the `wds` command. `[S]/[G]`

## Three response classes

```mermaid
flowchart LR
  I["integrity failure"] --> C{class}
  C -->|"API-table / string-blob / CFF-state hash,<br/>gateway djb2, replaced callback cell"| CRASH["immediate brk #1 /<br/>garbage objc_msgSend /<br/>smashed frame  (no server control)"]
  C -->|"debugger (P_TRACED / HW breakpoints)<br/>& DetectionOption{2}!=0"| DELAY["delayed UIKit IMP swap<br/>(random, ~2 s later)"]
  C -->|"prologue status bits,<br/>tamper flag, junk increments"| SILENT["silent 'corrupt later' /<br/>deferred attestation report"]
  C -->|"jailbreak, emulator, hooking,<br/>memory, app/system integrity"| REPORT["sticky flag + <MLB> log + event<br/>(reported only on server pull)"]
  style CRASH fill:#da3633,color:#fff
```

Only the immediate-crash class is unconditional and not server-controllable; everything else
is a flag that the server reads later or a delayed reaction the server can disable. `[S]`

## Sources

`re/detections.md` §4, `re/detection_flow.md`, `re/detection_catalog.md`, `re/internals.md`
§3–5 (region checks, dyld-cache compare, cfprefsd XPC), `re/blobs.md` §4 (allowlist),
`re/MVG_OVERVIEW.md` §8.
