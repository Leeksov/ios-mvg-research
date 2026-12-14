# 01 — Identity & build

> What `mvg.framework` is, the two shipping versions, the on-disk layout, and the exported
> public API. [Back to README](../README.md).

## What it is

`mvg.framework` is **Riot Games' Mobile Vanguard**, the mobile port of the desktop Vanguard
anti-cheat (protobuf package `vanguard.*`, telemetry host `telemetry.vg.ac.pvp.net`,
User-Agent `mvg/<version>`). It is an **arm64 Mach-O** dynamic framework that the host game
links statically; it is not a kernel component and not a separate process. It brings its own
network stack, its own device identification, its own environment scanning and its own
encrypted logging, and it talks to a Riot backend over HTTPS independently of the game.

The build is protected by **Guardsquare iXGuard** (the notes also call it "BitGuard"): every
function is control-flow-flattened, immediates are hidden behind per-function key constants,
calls and branches go through pointer cells, and a thick RASP (runtime application
self-protection) layer is woven through the whole binary. See
[02 — Obfuscation](02-obfuscation.md).

Statically linked third-party code (all with their string literals encrypted):

* **OpenSSL 1.1.1** (crypto, TLS) — WR links zlib 1.2.13, TFT zlib 1.2.11.
* **libcurl 7.74.0** (HTTP transport).
* **protobuf-lite** (C++, MessageLite; no descriptors, field names survive only in the
  UTF-8-validation strings).
* **spdlog** (rotating file logger).
* **Frida-Gum + GumJS (QuickJS), GLib/GIO, json-glib** — **Wild Rift only**. This is the
  server-driven JavaScript module engine ([07 — Tasks & modules](07-tasks-and-modules.md)).
  TFT ships no JS engine at all. `[S]`

Build-environment paths leak out of the decrypted strings: `[E]`

* `/Users/jenkins/workspace/mvg-ios-ci_hotfix_v1.5.7/…` (Wild Rift CI)
* `/Users/jenkins/workspace/mvg-ios-ci_main/…` (TFT CI)
* a developer tree `/Users/tngo/Riot/anticheat/mvg/thirdparty/openssl/ios/arm64/ssl/cert.pem`

The CI branch names confirm the version split: **Wild Rift is built from `hotfix_v1.5.7`,
TFT from `main`.** The `version.xcconfig` shipped in the IPA is common to iOS and Android.

## Versions

| | Wild Rift | TFT |
|---|---|---|
| MVG SDK version | **1.5.7.1** (`xmmword 0x18A8600 = {1,5,7,1}`) | **1.6.3.419** (`xmmword 0x15491B0 = {1,6,3,419}`) `[S]` |
| User-Agent | `mvg/1.5.7.1` | `mvg/1.6.3.419` `[E]` |
| IDB (this research) | `f71b4819812b` | `fd949dcf3de7` |
| `__TEXT` size / true functions | `0x1B58000` / 37,107 | `0x15E8000` / 22,957 `[S]` |
| Imported symbols | 679 | 361 `[S]` |
| MessageLite vtables (protobuf) | 58 | 66 `[S]` |

TFT is a **smaller** binary chiefly because the Frida-Gum/GumJS engine and everything it
needed (`mmap`, `mprotect`, `thread_set_state`, sockets, libm, …) were dropped. See
[11 — TFT differences](11-tft-differences.md).

## File / segment layout

| Build | Segments | Notes |
|---|---|---|
| Wild Rift | `__TEXT`, `__DATA` | classic rebase/bind |
| TFT | `__TEXT`, `__DATA_CONST`, `__DATA` | chained fixups; statically linked libc++abi (`__lcxx_override`, Itanium demangler) `[S]` |

ObjC surface is deliberately tiny: MVG **defines no classes**. The only Objective-C artefact
is a single category, `NSObject(NSPDInternal)`, whose one class method `+initialize`
(`0x90C27C` WR) is the covert boot trigger (see
[04 — Startup & session](04-startup-and-session.md)). There is **no `+load`**, no
non-lazy class list. `[S]`

Static construction runs through `__mod_init_func` (41 entries in WR): 2 that install the
RASP report callbacks, 17 that are jailbreak check bundles, 20 ordinary C++/TU initialisers,
and 2 GLib/Gum constructor registrations ([08 — Detections](08-detections.md),
[04 — Startup & session](04-startup-and-session.md)).

## Exported public API

The framework exports **6 functions** plus **12 data symbols with random per-build names**.

| Export | WR addr | TFT addr | What it is |
|---|---|---|---|
| `MvgInit` | `0xD6A750` | `0xEBA388` | `int MvgInit(const MvgConfig*)` — RASP prologue + core init |
| `MvgRegisterLogin` | `0x9BDA98` | `0xFC4664` | start a session (spawns the session thread) |
| `MvgRegisterLogout` | `0xF990B4` | `0xBC1C28` | `int MvgRegisterLogout(void)` — cancel the session thread |
| `MvgRegisterAppEvent` | `0xCCA484` | `0xDCC84C` | `int MvgRegisterAppEvent(const int *event)` — log foreground/background `[G]` |
| `MvgIsConnected` | `0xFF92E8` | `0xAEDD80` | `bool MvgIsConnected(void)` = `g_state == 0` |
| `MvgGetMvgState` | `0x8AF5B0` | `0x8E361C` | `int MvgGetMvgState(void)` — returns the raw state value |

The host drives MVG with just three of these: `MvgInit(cfg)` once, then `MvgRegisterLogin`
once the state reaches **7 (initialised)**, and `MvgRegisterAppEvent` on
foreground/background transitions. `MvgInit`'s config struct: `[S]`

```c
typedef void (*MvgStateCallback)(int state);
typedef struct MvgConfig {
    MvgStateCallback on_state;  /* +0x00  state-change callback; NULL -> warning, no callback      */
    const char      *id;        /* +0x08  game_id; copied to a global; the literal "unknown"
                                           is rejected (state 8, return -100)                        */
    const char      *str2;      /* +0x10  app version string -> performance_report.app_info.version */
    uint32_t         u24;       /* +0x18  passed to sub_CB1A04(), which is `mov w0,#0; ret`
                                           in this build -> the value is unused (-200 path is dead)  */
} MvgConfig;
int MvgInit(const MvgConfig *cfg);  /* 0 ok; -100 / -200 error; NULL cfg -> state 8, -100 */
```

### The 12 random-named data exports

These are **not functions**. They live in `__data` (WR `0x1BB6F40..0x1BF33A0`) and are
pointer cells / descriptors used by the RASP layer — ten of them are the **report callback
cells** (one per threat class, [08 — Detections](08-detections.md)), one holds a constant,
and one (`_NAWcSW2RhMz`, 88 bytes) is the bound-import integrity descriptor. Exporting them
lets other Guardsquare-protected images in the process share the same RASP sinks `[G]`; the
game itself never calls them. Their symbol names are **randomised per build** (WR
`_k2dEaxL2FK`, `_U9nsWhn_rRV`, …; TFT `_EjVHjuRxgb`, `_G4rcp1fPwT`, …), which is why the
role mapping does not carry across builds.

## Sources

Working notes behind this page: `re/MVG_OVERVIEW.md`, `re/api_lifecycle.md`,
`re/tft_vs_wr.md`, `re/strings.md`, `re/blobs.md` (build paths, static links).
