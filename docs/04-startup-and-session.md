# 04 — Startup & session

> From dyld load to "connected": the boot sequence, `MvgInit`, the worker, the session
> thread, and the public state machine. [Back to README](../README.md). Addresses are Wild
> Rift. Protocol detail is in [05 — Protocol](05-protocol.md); crypto in
> [06 — Crypto & keys](06-crypto-and-keys.md).

## Boot sequence (`sequenceDiagram`)

```mermaid
sequenceDiagram
    autonumber
    participant dyld
    participant initfns as __mod_init_func (41)
    participant objc as +[NSObject initialize] hook
    participant boot as mvg_boot_sequence thread
    participant prot as protection thread
    participant game as Host game
    participant worker as mvg_worker_main
    participant sess as mvg_session_main

    dyld->>initfns: map image, run 41 initializers (synchronous)
    Note over initfns: [0,1] install 10 RASP report cells<br/>[2..17],[38] = 17 jailbreak check bundles (sticky flags)<br/>[18..37] C++ TU ctors; [39,40] GLib/Gum
    dyld->>game: main() / UIApplicationMain
    game->>objc: first IOSurface* class +initialize
    objc->>boot: detached std::thread (once)
    Note over boot: holds boot mutex 0x1D18D00
    boot->>boot: cs (empty)
    boot->>boot: c  = load cached signed config (.bmp/MVGC)
    boot->>prot: p  = start protection thread; request(-1) all categories
    boot->>boot: l  = logging init (RSA-4096 key, writer thread, log file)
    boot->>boot: cf (empty); log "Boot sequence completed", version, ARM64
    game->>game: MvgInit(cfg)
    Note over game: waits <=5s for boot mutex
    game->>worker: spawn (detached)
    worker->>worker: dylib allowlist; client RSA-2048 keygen
    worker-->>game: state 7 (initialised) via callback on a new thread
    game->>sess: MvgRegisterLogin(...) (only after state 7)
    sess->>prot: request(1) antidebug
    sess->>sess: auth -> access -> state 0 CONNECTED
    loop every 90 s
        sess->>prot: request(5) antidebug+antitamper
        sess->>sess: heartbeat; run pulled tasks
    end
```

## 1. What runs at image load

dyld runs 41 `__mod_init_func` entries in table order, synchronously on the loading thread,
**before `main()`**: `[S]`

* **entries 0–1** install the real callbacks of all 10 RASP report cells (and replay any
  record buffered before the cell was installed);
* **entries 2–17 and 38** are the **17 jailbreak/environment check bundles**
  ([08 — Detections](08-detections.md)). Each runs **once**, sets **sticky flags** on
  detection, creates no threads, and is never called again. At this point logging is not up
  (log lines are dropped) and no event listener exists — the only load-time side effect is
  the debugger reaction (config not loaded yet, so `DetectionOption{2}` defaults to 2 and the
  UIKit IMP swap is armed);
* **entries 18–37** are per-translation-unit C++ static initializers (they also re-install
  the cells);
* **entries 39–40** register GLib/Gum constructors.

There is **no `+load`**. The only ObjC category, `NSObject(NSPDInternal)`, adds one class
method `+initialize` (`0x90C27C`). The runtime calls it for every class that has no
`+initialize` of its own. When the **first class whose name starts with `IOSurface`** is
initialised (i.e. when the graphics stack comes up for the first rendered frame `[G]`), the
hook starts `mvg_boot_sequence` (`0xEAEF34`) **once**, on a detached thread
(`mvg_boot_spawn_thread` `0xFC81A4`). This is a deliberately quiet trigger: no `+load`, no
exported init, the `"IOSurface"` string encrypted, and the only caller of the boot sequence
is this hook. `[S]`

## 2. The boot sequence `cs → c → p → l → cf`

The thread holds a `std::timed_mutex` (`0x1D18D00`) for its whole run, then does five steps.
A step that fails sets its status to 1 and the rest are skipped. `[S]/[E]`

| step | function | what it does | fails when |
|---|---|---|---|
| **cs** | `0xB89F28` | **empty** (timing only; a GOT check). Meaning unconfirmed — compiled out on iOS; guess "crash-handler setup" `[G]` | never |
| **c** | `0x11C1950` | load the **cached signed config**: search `{bundle, Documents(or /tmp), "/tmp/"}` for a `*.bmp` ending in `MVGC`, ECDSA-verify, AES-GCM-decrypt, apply if in window and newer ([10 — config](10-telemetry-and-config.md)). The unpack result is ignored, so "no config" still gives status 0 | roots list empty (−2) |
| **p** | `0xAA6208` | start the detached **protection thread** `mvg_prot_thread_main` (`0xF8A7D4`), then `mvg_prot_request(-1)` = run all categories | thread spawn fails |
| **l** | `0x100F87C` | **logging init**: log key (config `WrapKey` or embedded RSA-4096 SPKI), writer thread, open `…/mvg/logs/mvg_log_current.txt`. Until this runs, every log record is dropped | key empty / init fails; or `LoggingOptions.disabled` set → logging stays off |
| **cf** | `0xE2A08C` | **empty** (timing only); then log "Boot sequence completed", "MVG version: 1.5.7.1", "MVG flavor: ARM64". Meaning unconfirmed `[G]` | never |

The protection thread runs a request loop: `mvg_prot_request(mask)` overwrites a mask word
and signals, and the thread runs the requested categories — `0x01` antihook, `0x02`
antidebug, `0x04` antitamper, `0x08` antiemulation, `0x10` antiroot, `0x20` antidevenv
(log-only in this build). Each armed category sets a bit in `bp_sq`. These checks are
separate from the 17 load-time bundles. `[S]/[E]`

### Boot status block `mvg_boot_status` (`0x1C25FE8`, 0x48 bytes)

Copied by `mvg_boot_get_status` and reported as `bootup_attestation` in the attestation
JSON. Each status is **−1 (never run)**, **0 (ok)** or **1 (fail)**; each `*_rt` is the step
duration in ms (CLOCK_MONOTONIC). `[S]`

```c
struct mvg_boot_status {              // 0x1C25FE8
    int32  cs_status, c_status, p_status, l_status, cf_status;  /* +0x00..+0x10 */
    double cs_rt, c_rt, p_rt, l_rt, cf_rt;                      /* +0x18..+0x38 */
    uint8  lock_timeout;              /* +0x40  set if the 5 s try_lock_for failed */
};
// attestation also carries bp_sq (0x1D18924, armed-category bitmask)
// and bp_rl (0x1D18928, reaction level; |=2 when the debugger IMP swap is armed)
```

## 3. MvgInit → worker → login → session

`MvgInit` (`0xD6A750`) runs its own RASP prologue, then `mvg_core_init` (`0xEBD390`):
waits up to 5 s for the boot mutex, parses the config, stores the state callback and game
id, registers the kind-9 commands and the event listener, builds the client, **spawns the
detached worker `mvg_worker_main`**, requests all protections, and returns 0 with the state
still **1**. `[S]`

**Worker `mvg_worker_main` (`0xA41EB8`)** holds `std::mutex 0x1C88028` for its body:

1. walks its **own** load commands and checks each `LC_LOAD*_DYLIB` install name against a
   sorted **1045-hash allowlist** (`0x18A3780`, djb2-xor seed `0x3CFDBD5B`); a miss reports
   app-integrity (see [08](08-detections.md), [09](09-self-integrity.md));
2. `mvg_crypto_init_keys` → generate the **per-launch client RSA-2048 keypair** and decrypt
   the embedded server key ([06](06-crypto-and-keys.md));
3. on success sets **state 7** and notifies; on failure **state 8**. It is a one-shot init,
   not a loop. `[S]`

**`MvgRegisterLogin(const MvgLoginInfo*)` (`0x9BDA98` → `mvg_core_login` `0x10CDD68`)**
takes the same mutex (so it waits for the worker), and:

```c
typedef struct MvgLoginInfo {
    const char *game_token;    /* +0x00  -> AuthenticationRequest.game_token (4)              */
    const char *gateway_hosts; /* +0x08  ';'-separated host list, "https://"+h+"/vanguard/v1/gateway" */
    const char *external_sid;  /* +0x10  optional -> global 0x1D19AC0 -> external_sid (13)     */
} MvgLoginInfo;
```

* state == 1 (not initialised) → error 14001/−1, **return −1**;
* `li == NULL` → −2; no hosts → −3; no game_token → −4;
* otherwise it cancels any previous session thread, spawns the detached
  **session thread `mvg_session_main`**, and returns 0. `[S]`

> **Startup race** `[S, consequence G]`: the worker does its RASP prelude *before* it locks
> `0x1C88028`. A `Login` issued immediately after `MvgInit` can take the mutex first, see
> state 1, and fail with −1 (telemetry 14001/4). The host must wait for the **state-7
> callback** (or `MvgGetMvgState() == 7`) before calling `Login`.

**Session thread `mvg_session_main` (`0xE6B750`)** is the connection state machine: it
requests antidebug, runs `authentication → access`, sets **state 0 (connected)**, and then
heartbeats every 90 s, running whatever tasks the server pulls, until it is cancelled
(logout) or fails out. The full loop, result codes and token handling are in
[05 — Protocol](05-protocol.md). On logout, `MvgRegisterLogout` cancels the owner thread;
the loop notices at the top of the next round (up to 90 s later), publishes **state 2**, and
exits — **no network disconnect message is sent**. `[S]`

## 4. State machine (`dword_1C7F110`)

Published through `mvg_set_state` → `mvg_notify_state`, which runs an import-integrity check
and then calls the host callback on a **fresh detached thread**. `MvgGetMvgState()` returns
the raw value; `MvgIsConnected()` is `state == 0`. `[S]`

```mermaid
stateDiagram-v2
    [*] --> S1
    S1: 1 not-initialised (static initial)
    S7: 7 initialised (worker ready)
    S0: 0 connected
    S2: 2 logged out / session stopped
    S3: 3 rejected / banned (auth HTTP 403 -> 2031)
    S4: 4 server/token failure (5xx -> 2032; bad access token -> 2039)
    S5: 5 other connection error
    S8: 8 fatal init error

    S1 --> S7: worker crypto ready
    S1 --> S8: init error / MvgInit(NULL)
    S7 --> S0: auth + access OK
    S7 --> S3: auth 403
    S7 --> S4: auth/access 5xx / 2039
    S7 --> S5: other error (13002/13003)
    S0 --> S2: MvgRegisterLogout / new Login (thread cancel)
    S0 --> S3: heartbeat 403
    S0 --> S4: repeated failure, last code 2032/2039
    S0 --> S5: repeated failure, other (13001)
    S0 --> S0: heartbeat every 90 s
    S8 --> [*]
```

| value | meaning | notes |
|---|---|---|
| 0 | connected / session established | `MvgIsConnected()` true |
| 1 | not initialised / idle | static initial value |
| 2 | logged out / session stopped | set on logout or a fresh login; no network message `[G]` |
| 3 | rejected / banned | auth HTTP 403 → code 2031 |
| 4 | server / token failure | HTTP ≥500 → 2032; bad access token → 2039 |
| 5 | other connection error | logs internal 13001/13002/13003 |
| 6 | — | never stored in this build |
| 7 | initialised / worker running | re-announced on re-init |
| 8 | fatal init error | `MvgInit(NULL)`, init/crypto failure |

## Sources

`re/boot.md`, `re/api_lifecycle.md`, `re/session.md`, `re/native_tasks.md` (boot status),
`re/MVG_OVERVIEW.md` §3–4.
