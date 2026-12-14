# 08 — Detections

> The 21 RASP check bundles, the runtime detectors, the 10 report channels, and how a
> detection becomes an attestation field. [Back to README](../README.md). Self-integrity
> (prologue/hash/trap) is in [09 — Self-integrity](09-self-integrity.md); how results reach
> the server is [07 — Tasks & modules](07-tasks-and-modules.md). Evidence: `[S]` static,
> `[E]` emulated/decrypted, `[G]` inferred.

## Shape of the detection layer

| layer | where | what |
|---|---|---|
| **A. check bundles** | 21 very large CFF functions (140–205 KB each) | inlined jailbreak/environment checks via raw syscalls and sandbox probes; 17 run at image load via `__mod_init_func`, 4 are unreferenced |
| **B. runtime detectors** | protection thread + inline guards | debugger, emulator, hooking, memory-access, system-library, import/GOT, prologue checks |
| **C. self-integrity** | everywhere | [09 — Self-integrity](09-self-integrity.md) |
| **D. reporting** | 10 callback cells → sticky flags | this document |

All checks are **structural** — there are no jailbreak name/path string compares in the
callbacks; the callbacks never even read the check id, only the category `kind`. `[S]`

## The 10 report channels

A failed check calls `cell(&rec)` with `rec = {u32 kind; u64 *ev}` and `ev = {category/bundle
magic, check_id}`. Each of 10 cells (exported random-named `__data` pointers) starts with a
**default handler** (buffer the last record, set a "pending" byte) and is swapped to the
**real callback** by 118 installer functions at load time. The real callback sets a
**sticky per-category flag** and a details bitmask, writes an encrypted `<MLB>` log record,
and posts an event. `[S]`

| cell (WR export) | real callback | kinds | attestation field | local reaction |
|---|---|---|---|---|
| `_U9nsWhn_rRV` | `mvg_det_cb_jailbreak` `0xBD714C` | 1 | `environment_attestation.jailbreak` | DetectionOption{1}=0 → log only |
| `_k2dEaxL2FK` | `mvg_det_cb_debugger` `0x117EDD4` | 2 | `environment_attestation.debugger` | **UIViewController IMP swap (delayed crash)** unless DetectionOption{2}=0 |
| `_DxeS_cf9NU`/`_GQQppx4JTbF`/`_YCOWOlMZV6A` | `mvg_det_cb_integrity` `0xC9380C` | 1024, 2048 | `code_integrity.prologue` / `.symbol_table` | listener logs once |
| `_ehRTGlZCw` | `mvg_det_cb_system_libs` `0xD8CE74` | 4096 | `code_integrity.system_libs` | none |
| `_J4HoDyLH` | `mvg_det_cb_memory_access` `0x1025574` | 0x8000 | `environment_attestation.memory_access` | none |
| `_qGVlmKisstN` | `mvg_det_cb_emulator` `0x873638` | 0x100000 | `environment_attestation.emulator` | DetectionOption{3}<2 → log only |
| `_dKrUHlPVtm` | `mvg_det_cb_hooking` `0xF1C250` | 8 | `environment_attestation.hooking_frameworks` | int-map key 2 = 0 → log only |
| `_sxEIb4H1zRlU` | `mvg_det_cb_app_integrity` `0x103DA18` | 32/64/128 | `app_integrity.app_signature`/`.loaded_libraries`/`.macho_fields` | int-map key 3 |

Several attestation fields are never set in this build (`root`, `virtual_environment`,
`selinux`, `code_integrity.tracing`/`.text_checksum`) — leftovers of a shared mobile schema
(Android). `[S]`

## Detection → report → server flow

```mermaid
flowchart TB
  CHK["check fires: report(&{kind, &{magic, check_id}})"] --> CELL{"cell holds?"}
  CELL -->|"default handler"| BUF["buffer last record; pending=1"]
  BUF -->|"installer replays"| CB
  CELL -->|"real callback"| CB["mvg_det_cb_<category>"]
  CB --> FLAG["set sticky flag + details bitmask (never cleared)"]
  CB --> MLB["encrypted <MLB> log record"]
  CB --> EV["event bus (only code 3 has a listener)"]
  CB --> REACT{"category?"}
  REACT -->|"debugger & DetectionOption{2}!=0"| SWAP["sleep(2); random IMP swap of<br/>-[UIViewController view] / -initWithCoder:"]
  REACT -->|"others"| NONE["no local reaction"]

  FLAG --> PULL["server sends type-5 task (mobile_attestation)"]
  PULL --> JSON["mvg_att_build_mobile_attestation_json 0xC6C990"]
  JSON --> TR["TaskResult -> TaskResultRequest (type 9)"]
  TR --> GW["gateway"]
  style SWAP fill:#da3633,color:#fff
  style PULL fill:#1f6feb,color:#fff
```

The sticky flags are read in exactly **one** place, `mvg_att_build_mobile_attestation_json`
(`0xC6C990`), whose only caller is the **type-5 mobile task**. So detections are **pulled by
the server**, never pushed in the heartbeat or at login, and the **check ids never go on the
wire** — only category bits do. The only automatic local reaction is the debugger UIKit IMP
swap (a delayed, unattributable crash), gated by the server's `DetectionOption{2}`. Immediate
`brk #1` crashes are a separate self-integrity path ([09](09-self-integrity.md)), not routed
through these callbacks. `[S]`

## What each category actually checks

### Jailbreak (kind 1, 73 checks, 21 bundles)
All structural. Representative checks (`[S]/[E]`):

* Dopamine/rootless `/var/jb` (`readlink`, raw `svc`, or sandbox probe), Dopamine daemons
  (`jailbreakd`, `idownloadd`), `libjailbreak` symbols via `dlsym` (`jbdswDebugMe`,
  `jbdswForkFix`, …), `generalhook.dylib` (systemhook), **RootHide via a hand-built cfprefsd
  raw-XPC `mach_msg`** reading the RootHide preference domain (bypasses `CFPreferences`
  hooks), XinaA15/vnodebypass saved-state sandbox probes, Cydia/Sileo/dpkg paths, Frida
  server plist.
* **Root FS not the sealed APFS snapshot** (`getfsstat64`, iOS ≥13): the root mount must
  carry `MNT_SNAPSHOT`.
* **Developer Mode / AMFI** (`sysctl` name2oid of `security.mac.amfi.developer_mode_status`
  and `launch_env_logging`): both OIDs must resolve under the same parent with the dev-mode
  leaf ≤ the launch-env-logging leaf — this catches a **re-registered/hooked** AMFI sysctl;
  the dev-mode value itself is never read.
* **F_ADDSIGS probes** (6 per bundle): write a random `$TMPDIR` file and `fcntl(F_ADDSIGS)`
  with an embedded ad-hoc signature blob — **success means the matching jailbreak's trust
  cache is loaded in the kernel**. The six blobs are the decrypted ad-hoc signatures of
  **Dopamine `idownloadd` (3 builds)**, **Dopamine `boomerang` (2 builds)** and
  **`com.apple.jbinit`** (palera1n `[G]`). This works even when every jailbreak file is
  hidden. `[E]`

### Emulator (kind 0x100000, 1 check)
`MTLCreateSystemDefaultDevice() != nil && [device name] != nil` (under a trylock). That is
the whole check — no Corellium/`hw.*`/GPU-name compare. A second, separate signal
(`emulator.emulation.evidence`) sets a bit when `hw.machine` maps to a name starting with
`"iOS Simulator"`. `[S]/[E]`

### Hooking frameworks (kind 8, 2 checks)
Not a name check. Every **newly loaded** `MH_DYLIB` is parsed to its code signature:
**ad-hoc CodeDirectory with no CMS blob** (id 1351739286), or a **CMS with 0 or ≥4
certificates** (id 519424120) — catching injected/re-signed tweak dylibs, Substrate/ElleKit/
libhooker loaders and `ldid`-re-signed FridaGadget by *signature shape*, not by name.
Separately, bundle `0x11D665C` carries an **executable-memory trampoline scanner** that
`__break(1)`s (crashes, does not report) on register-save thunk patterns in freshly
allocated RX pages. `[S]`

### Memory access (kind 0x8000, 1 check)
A **honeypot region**: an anonymous page is mapped once and never touched; each check calls
`vm_region_64(VM_REGION_EXTENDED_INFO)` and reports if `ref_count` is no longer 0, which
means an external reader (`vm_read`, a memory scanner, a debugger) materialised the VM
object. `[S]/[E]`

### System libraries (kind 4096, 1 check)
Either an inline `BR Xn` trampoline in the first instructions of `vm_region_recurse_64`, or
a failure of the **dyld-shared-cache compare** (`0xD2DB74`): walk executable/dirtied
shared-cache regions and compare the in-memory bytes against the on-disk cache (5 candidate
paths, incl. Cryptexes). Catches inline hooks in system libraries. Detail in
[09 — Self-integrity](09-self-integrity.md). `[S]`

### Debugger (kind 2)
Hardware-breakpoint check (`task_get_state`/`thread_get_state` `ARM_DEBUG_STATE64`, non-zero
`bvr`/`wvr`) and `P_TRACED` (`sysctl KERN_PROC_PID`) in `MvgInit` and the bundles. Local
reaction = the delayed UIKit IMP swap (above).

### Import/GOT & prologue (kinds 2048 / 1024)
Covered in [09 — Self-integrity](09-self-integrity.md) (they are the bulk of the catalog).

## Detection catalog (summary)

The full catalog is the CSV in the working notes; **do not inline the 1,680 rows**. Schema
and counts: `[S]/[E]`

`detection_catalog.csv` — one row per check id — columns:

```
check_id, check_id_hex, kind, kind_hex, category, report_cell, callback,
response, check_group, what_is_tested, target_or_compared, expected,
n_sites, n_functions, site_functions
```

**1,680 check ids / 5,677 report sites** across 1,403 functions. By category:

| category | kind | ids | sites |
|---|---|---|---|
| `code_integrity.prologue` | 1024 | 1,495 | 4,535 |
| `code_integrity.symbol_table` (import/GOT) | 2048 | 98 | 139 |
| jailbreak | 1 | 72–73 | 366 |
| debugger | 2 | 7 | 24 |
| app_integrity.loaded_libraries / app_signature | 64/32 | 2–3 | up to 10 |
| hooking_frameworks | 8 | 2 | 22 |
| memory_access | 0x8000 | 1 | 26 |
| emulator | 0x100000 | 1 | 17 |
| code_integrity.system_libs | 4096 | 1 | 5 |

Representative rows (what the CSV looks like):

| check_id | kind | category | what_is_tested |
|---|---|---|---|
| 18021566 | 1 | jailbreak | `readlink("/var/jb")` |
| 856596106 | 1 | jailbreak | root FS not the sealed APFS snapshot (`getfsstat64`) |
| 1803324512 | 1 | jailbreak | AMFI dev-mode / launch-env-logging sysctl OID order |
| 450833591 | 1 | jailbreak | F_ADDSIGS probe #1 (Dopamine `idownloadd` trust cache) |
| 34683432 | 0x100000 | emulator | Metal device present + named |
| 1351739286 | 8 | hooking | ad-hoc dylib without CMS |
| 519424120 | 8 | hooking | CMS with 0 or ≥4 certificates |
| 1642784479 | 0x8000 | memory_access | honeypot `ref_count` touched |
| 1109920821 | 4096 | system_libs | dyld-shared-cache compare / `vm_region_recurse_64` hook |

The bulk (prologue/import ids) are per-inlined-guard-instance constants; the two most-checked
prologue ids guard `sub_BFC394` and `sub_8503B8` with ~595 sites each. Jailbreak check ids
are **global per check** (same id in every bundle). `[S]/[E]`

## Config control

The server's `DetectionOption{id, value}` (default 2) selects, per category, "log only" vs
"log + event", and controls the debugger IMP swap (`id 2`, only value 0 disables it) and the
image-copy monitor (`id 4`). No server switch affects the immediate integrity crashes. The
config arrives as a signed file, not a network message — see
[10 — Telemetry & config](10-telemetry-and-config.md). `[S]`

## Sources

`re/detections.md`, `re/detection_flow.md`, `re/detection_catalog.md`
(`re/detection_catalog.csv`), `re/internals.md`, `re/blobs.md` (F_ADDSIGS blobs, allowlist).
