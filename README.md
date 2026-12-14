# iOS Mobile Vanguard (MVG) — Reverse-Engineering Research

Independent static reverse-engineering notes on **Riot Games' Mobile Vanguard**
(`mvg.framework`), the iOS port of the Vanguard anti-cheat. Two shipping builds were
studied:

| Game | MVG SDK version | CI branch | IDB |
|---|---|---|---|
| **Wild Rift** | **1.5.7.1** | `mvg-ios-ci_hotfix_v1.5.7` | `f71b4819812b` |
| **Teamfight Tactics (TFT)** | **1.6.3.419** | `mvg-ios-ci_main` | `fd949dcf3de7` |

The framework is an arm64 Mach-O protected by **Guardsquare iXGuard / "BitGuard"**
(control-flow flattening, per-function key immediates, indirect `br`/`blr` through
pointer cells, direct `svc`, mixed boolean-arithmetic opaque predicates, and a dense
RASP layer). It statically links OpenSSL 1.1.1, libcurl 7.74, protobuf-lite, spdlog,
and — in Wild Rift only — **Frida-Gum + GumJS (QuickJS)** as a server-driven script
engine.

> **Disclaimer.** This is independent static reverse-engineering research of a shipping
> anti-cheat, carried out for interoperability and security study. It contains **no code,
> keys, or instructions for bypassing or defeating** the protection, **no device
> credentials, no captured per-launch private keys, and nothing about live
> man-in-the-middle, certificate unpinning, or on-device instrumentation.** All
> protocol work described here was done offline against a static binary; every test key
> was generated locally. Only public server keys (which the client ships) are reproduced.
> Server/hostnames and symbol addresses are recorded because they are build-specific
> facts of the binary, not operational guidance.

## What MVG is

```mermaid
flowchart TB
  subgraph Game["Host game process (Wild Rift / TFT)"]
    APP["Game code"]
    MVG["mvg.framework (statically linked)"]
    APP -->|"MvgInit / MvgRegisterLogin / MvgRegisterAppEvent"| MVG
  end

  subgraph Core["MVG core"]
    BOOT["Boot sequence (IOSurface-triggered thread)"]
    WORKER["Worker: client RSA keygen, dylib allowlist"]
    SESSION["Session thread: auth → access → heartbeat"]
    PROT["Protection thread: antidebug/hook/tamper/emu/root"]
    RASP["RASP self-integrity (prologue / hash / brk traps)"]
    DET["21 jailbreak/env check bundles + runtime detectors"]
    TASK["Task + module engine (GumJS, WR only)"]
    LOG["Encrypted spdlog logger (<MLB> records)"]
  end

  subgraph Riot["Riot backend"]
    GW["Gateway  /vanguard/v1/gateway"]
    TEL["telemetry.vg.ac.pvp.net"]
    MLOGS["mlogs.vg.ac.pvp.net/upload"]
  end

  MVG --> BOOT --> PROT
  MVG --> WORKER --> SESSION
  SESSION <-->|"sealed protobuf Envelope (HTTPS, no pinning)"| GW
  GW -->|"HeartbeatResponse tasks"| TASK
  TASK -->|"TaskResultRequest (attestation JSON)"| GW
  DET --> RASP
  DET -.->|"sticky flags read only on server pull"| TASK
  SESSION -.->|"JSON error/perf reports"| TEL
  LOG -.->|"on-demand upload"| MLOGS
```

MVG runs its **own** network stack (static libcurl, TLS peer verification disabled, no
pinning) and does its own identification, environment scanning and reporting independently
of the game. Detections are **collected into sticky flags** on device and are reported to
the server only when the server *pulls* them with a task; almost nothing is pushed in the
heartbeat or at login.

## Table of contents

| # | Document | Topic |
|---|---|---|
| 01 | [Identity & build](docs/01-identity-and-build.md) | what `mvg.framework` is, versions, file/segment layout, exports |
| 02 | [Obfuscation](docs/02-obfuscation.md) | iXGuard CFF, K-key immediates, indirect branches, `svc`, MBA, trap RASP |
| 03 | [Runtime API table](docs/03-runtime-api-table.md) | `off_1C96D88` → T (3269 slots), dlsym imports, encrypted internal pointers, `(*(T+OFF)+K)()` |
| 04 | [Startup & session](docs/04-startup-and-session.md) | boot timeline, `MvgInit`, worker, session thread, state machine |
| 05 | [Protocol](docs/05-protocol.md) | Envelope, message types, auth→access→heartbeat→tasks, host failover |
| 06 | [Crypto & keys](docs/06-crypto-and-keys.md) | the `"RG"` seal format, key chain, per-launch and per-message keys |
| 07 | [Tasks & modules](docs/07-tasks-and-modules.md) | Task/MobileTaskData/Module, native commands, GumJS modules (WR) |
| 08 | [Detections](docs/08-detections.md) | 21 RASP bundles, jailbreak/emulator/hook/debugger checks, 10 report channels |
| 09 | [Self-integrity](docs/09-self-integrity.md) | prologue checks, hashes, text-region & PC-in-image checks, dyld-cache compare |
| 10 | [Telemetry & config](docs/10-telemetry-and-config.md) | JSON telemetry, error-id catalogue, signed config container |
| 11 | [TFT differences](docs/11-tft-differences.md) | WR vs TFT: jailbreak list, dead messages, no JS engine |
| 12 | [Easter eggs](docs/12-easter-eggs.md) | the Embedded Vanguard puzzle and `*****` |
| 13 | [Deobfuscation tooling](docs/13-deobfuscation-tooling.md) | how the custom `mvgdeob` tool works (conceptual) |

Reference data lives under [`data/`](data/): the reconstructed protobuf schemas
[`vanguard_wr.proto`](data/vanguard_wr.proto), [`vanguard_tft.proto`](data/vanguard_tft.proto)
and [`errorx.proto`](data/errorx.proto).

## Reading conventions

* **Addresses are build-specific.** Unless a line says "TFT", every hex address is from the
  Wild Rift build (`mvg` 1.5.7.1, IDB `f71b4819812b`). They are not stable across builds and
  are quoted only as anchors into that binary.
* **Confidence tags** are carried over from the working notes and kept throughout:
  * `[S]` — static: read directly from disassembly/decompilation.
  * `[E]` — confirmed by emulation (Unicorn) or by decrypting/computing the data.
  * `[G]` — guess / inference not directly verified.
* Message and field names follow the reconstructed schema in `data/`. Fields whose name
  could not be recovered are written `field_N`.
