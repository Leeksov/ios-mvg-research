# 11 — Wild Rift vs TFT

> What changed between the Wild Rift build (MVG 1.5.7.1) and the TFT build (MVG 1.6.3.419):
> the removed JS engine, the updated jailbreak list, the new-but-dead protobuf messages, and
> the name maps. [Back to README](../README.md). Evidence: `[S]` static, `[E]`
> emulated/decrypted, `[G]` inferred.

## What is identical

Both builds share the **same server RSA-2048 key** (SHA-256(DER) `c38dce1a…af33`), the
**same log RSA-4096 key** (`10246c97…317c`), the **same `machine_id` HMAC key**
(`eO8eY9DMhIJT0v9MB0pO4XRRMLENoiEH`), the **same gateway path and telemetry host**, the
**same 6 exported functions**, the **same RASP framework** (runtime API table, prologue/hash
checks, `brk #1` traps), and the **same Embedded Vanguard puzzle** and flag `*****`
([12 — Easter eggs](12-easter-eggs.md)). The whole auth/heartbeat/task protocol chain and the
crypto are unchanged. `[E]`

## What changed

| item | Wild Rift | TFT |
|---|---|---|
| SDK version | 1.5.7.1 | 1.6.3.419 |
| CI branch | `hotfix_v1.5.7` | `main` |
| imports | 679 | 361 |
| MessageLite vtables | 58 | 66 (+8 new types) |
| Frida-Gum / GumJS / QuickJS / GLib | present | **removed entirely** |
| zlib | 1.2.13 | 1.2.11 |
| segments | `__TEXT`,`__DATA` | `__TEXT`,`__DATA_CONST`,`__DATA`, chained fixups; static libc++abi |
| jailbreak bundles | 21 (17 + 4) | 20 (16 + 4) |
| dlsym imports (table) | 74 | 67 (adds `unmount`, `utimes`, `faccessat`) |

## No JavaScript module engine on TFT

The GumJS path is gone and so is everything it needed: `mmap`, `mprotect`,
`sys_icache_invalidate`, `mach_vm_remap/protect/write`, `thread_set_state`,
`pthread_introspection_hook_install`, `posix_spawn`, all libm, kqueue, sockets, and
JavaScriptCore. A type-1 **module task** is answered by
`mvg_task_module_reply_unsupported` (`0x9E90F8`) with a fixed `{"dm+": {metadata, status,
reason}}` result — "module engine not available". There is no CDN download, no module
decrypt/load, and no hash/signature check of modules. `[S]`

**Dead-on-iOS schema.** TFT adds protobuf messages that the iOS client parses into the config
object and **never reads back** (every getter has zero callers, verified against direct `bl`,
all 43,321 runtime `blr` sites, data pointers and K-encoded constants): `[S]`

* `ScreenProtectionOptions` / `ScreenProtectionFeature` / `ScreenProtectionAppBlacklist` —
  no `UIScreen`/`isCaptured`/capture-notification/`secureTextEntry`/`windowLevel` code exists;
  on Android these would drive FLAG_SECURE / overlay / blacklisted-app checks `[G]`.
* `ComplianceOptions` (bool + `map<string,string> options`) — no getter at all.
* `PlayIntegrityOptions` — three getters, no caller.
* `PS5Options` — generated protobuf code only.

These, plus `TaskToken`, `TaskResponse`, `ModuleResult`, `ModuleCDNData` and
`TaskResultResponse`, exist only as generated code. `HeartbeatRequest.additional_requested_tasks`
(field 5) is likewise never filled on iOS. They reflect a **shared cross-platform 1.6
protocol** (PS5, Android/Play Integrity, iOS) that iOS ignores. See
[`data/vanguard_tft.proto`](../data/vanguard_tft.proto). `[S]/[G]`

## Updated jailbreak list

The TFT jailbreak catalog (`re/tft_detection_catalog.csv`): **20 checks the same as WR, 20
added, 16 removed.** Check ids are per-build random, so the comparison is by artefact. `[E]`

**Added in TFT:** palera1n `/binpack`, `/.mount_rw`; Taurine (`/taurine/*`,
`.installed_taurine`); unc0ver (`/var/lib/undecimus/apt`, `.installed_unc0ver`); Kok3shi
`kjc.loader`; `/private/var/mnt/jb/mnt1`; checkra1n/Odyssey `/payload(.dylib)`;
Electra/Chimera `/.bootstrapped`; `MobileSubstrate.dylib`; the Sileo **binary**; `cydia.log`;
`/Library/dpkg/status`; `frida-server`; `dropbear`; `/var/motd`; NewTerm snapshot; `/var/Apps`;
Dopamine symbols `_jbdswInterceptUserspacePanic`, `_jbdswProcessLibrary`. New libc wrappers
`unmount`/`utimes`/`faccessat` (used as existence tricks: `unmount` failing with `EPERM`
rather than `ENOENT`, or `utimes` returning `EFAULT`, means the path exists and the sandbox
cannot hide it).

**Removed in TFT:** the sealed-APFS-snapshot check (`getfsstat64` — **0 sites, not even
imported**, so this removal is certain `[S]`); every `enable-dylibs-to-override-cache` probe;
every `/usr/lib/libmis.dylib` probe; `_sendJBDMessageSystemWide`, `_jbdswProcessBinary`; the
`systemhook` dyld-image scan; rootlessJB3 / iosbinpack64 / tweaksupport; `fakevar`;
rocketbootstrapd; `jailbreakd-stdout.log`; `Logs/Cydia`; the `/Applications/Sileo.app`
directory probe (replaced by the binary probe). The common core (AMFI sysctl, cfprefsd XPC,
generalhook/Xina/vnodebypass sandbox probes, `/var/jb`, F_ADDSIGS, `__LINKEDIT` walk, Metal,
`access(/,W_OK)`) is unchanged. `[E]`

## Name maps

The 12 random-named RASP callback exports are different per build (WR `_k2dEaxL2FK` …; TFT
`_EjVHjuRxgb` …) and the role mapping of those 12 was not carried over. A **5,286-pair
WR↔TFT function map** (`re/tft_tools/wr2tft_map.json`) propagates names via exports →
token-similarity → 30 rounds of call-graph propagation; the crypto/key/protobuf anchors are
emulation-verified (e.g. `mvg_core_init` WR `0xEBD390` → TFT `0x9212C8`,
`mvg_crypto_seal_payload` WR `0xEC6A40` → TFT `0x8A04D4`). `[E]/[G]`

## Sources

`re/tft_vs_wr.md`, `re/tft_new.md`, `re/tft_detail.md` (`re/tft_detection_catalog.csv`),
`re/proto/diff.md`.
