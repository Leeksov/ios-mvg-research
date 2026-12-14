# 07 — Tasks & modules

> How the server drives the client: `HeartbeatResponse` tasks, the native mobile commands,
> and the embedded Frida-Gum/GumJS JavaScript module engine (Wild Rift only). [Back to
> README](../README.md). The transport is in [05 — Protocol](05-protocol.md). Evidence:
> `[S]` static, `[E]` emulated/decrypted, `[G]` inferred.

## Overview

A `HeartbeatResponse` carries `action` (1 = run tasks) and a repeated `Task{1 id, 2 type, 9
data}`. The dispatcher (`mvg_task_dispatch_active_tasks` `0x9C3A80`) switches on `Task.type`:

* **type 3 — mobile task**: `Task.data` is a `MobileTaskData`; a native switch on its "kind"
  runs a collector or action and returns a JSON `TaskResult`.
* **type 1 — module task**: `Task.data` is a `ModuleTaskData{Module}`; the `Module.source`
  (field 3) is **plaintext JavaScript delivered inline**, run in the embedded
  Frida-Gum/GumJS engine. **Wild Rift only** — TFT has no JS engine and answers type-1 tasks
  with a fixed "unsupported" result.
* any other type → error telemetry 8001; empty `data` → 8002.

Results go back as a `TaskResultRequest` (Envelope type 9); the response body is discarded.
Importantly, **detection state is only reported when the server pulls it** (mobile kind 5,
the `mobile_attestation` task) — see [08 — Detections](08-detections.md).

```mermaid
flowchart TB
  HR["HeartbeatResponse{action, tasks[]}"] --> DISP["mvg_task_dispatch_active_tasks (switch Task.type)"]
  DISP -->|"type 3 mobile"| MOB["mvg_task_mobile_dispatch (switch kind)"]
  DISP -->|"type 1 module (WR)"| MODP["parse ModuleTaskData -> Module"]
  DISP -->|"other / empty"| ERR["error telemetry 8001 / 8002"]

  MOB -->|"kind 1"| K1["collectors (export_detection, device_properties, app_files, library_code_hashes)"]
  MOB -->|"kind 4"| K4["screenshot: JPEG of key window -> {sg:{2:b64}}"]
  MOB -->|"kind 5"| K5["mobile_attestation JSON (detection flags + bootup_attestation)"]
  MOB -->|"kind 6"| K6["loaded_libraries (lib_list, renamed, regions, checksums)"]
  MOB -->|"kind 9"| K9["named command registry (14 commands)"]

  MODP --> GUM["GumJS runner: gum_script_backend_create_sync(source)"]
  GUM --> RPC["post ['frida:rpc',42,'call','run',[taskId, b64(args), b64(blob)]]"]
  RPC --> JS["rpc.exports.run(...) -> {response, runningTime}"]
  JS --> SUB

  K1 --> SUB["mvg_task_submit_result -> TaskResult"]
  K4 --> SUB
  K5 --> SUB
  K6 --> SUB
  K9 --> SUB
  SUB --> TRR["TaskResultRequest (type 9, response ignored)"]
  style GUM fill:#8957e5,color:#fff
```

## Mobile tasks (type 3) — the kinds

`MobileTaskData{1 field_1, 2 command (kind), 3 args (JSON), 4 payload}`. The native switch
on the kind: `[S]/[E]`

| kind | enum (`MobileCommand`) | handler | what it does | result JSON |
|---|---|---|---|---|
| 1 | RUN_DETECTIONS | `mvg_mtask_k1_collectors` `0x11260C0` | run the requested collectors | `{<collector>: …}` |
| 4 | TRIGGER_SCREENSHOT | `0x1139344` | JPEG of the key window at `quality/100` (default 0.33), not on the main thread | `{"sg":{"2": base64(jpeg)}}` |
| 5 | RETRIEVE_MOBILE_ATTESTATION | `0xC6C990` | build the attestation JSON (all sticky detection flags + `bootup_attestation`) | `{"mobile_attestation": {…}}` |
| 6 | RETRIEVE_LOADED_LIBRARIES | `0xB9B510` | loaded-dylib report (`lib_list`, `renamed_libraries`, `region_filenames`, `lib_checksums`) | `{"loaded_libraries": {…}}` |
| 9 | RUN_ASYNC | `0x9D3B98` → `mvg_cmd_start` `0xA68D50` | the named command registry (below) | `{"<id>": {…}}` |
| other | — | — | error telemetry 8005 |

### Kind-1 collectors `[S]/[E]`

* `export_detection` — walks every loaded image's export table for requested symbol names.
* `device_properties` — `sysctl` hw.*, CPU topology, Metal device name, RAM, model table →
  `{model, manufacturer, os_version, memory, cpu{…}, gpu{…}}`.
* `app_files` — lists every file under the bundle (`fts`/`dirent`), returns `{root_dir,
  file_list}`.
* `library_code_hashes` — the opt-4 monitor's code-hash records.

### Kind-9 named commands (14, registry `0x1D1A600`)

Each handler is `h(std::string payload, json *out)`; results share the shape
`{"<id>": {"metadata": {"runmode": …}, "status": n, …}}` with `status` 0 ok / 1 soft / 2
error / 3 refused. `[S]/[E]`

| id | what it does | notable side effect |
|---|---|---|
| `cvr` / `cPc` | read the DetectionOption-4 monitor's violation / code-hash records | — |
| `ocl` | class name → owning bundle path (`NSClassFromString` / `bundleForClass`) | — |
| `dll` | **three-way loaded-image diff**: `_dyld_image_count` vs `dyld_all_image_infos` (via `task_info`+`vm_read`) vs a load-command walk, plus `$DYLD_INSERT_LIBRARIES` read straight from `environ` and the VM-region file names. Any disagreement = a hidden/injected image. | — |
| `raf` | app-file list (= kind-1 `app_files`) | — |
| `mti` | `task_info(TASK_EXTMOD_INFO)`: counts of external `task_for_pid` / thread injection / `thread_set_state` on this process | — |
| `rci` | read the applied server-config version | — |
| `cfu` | **write a config file** then rescan+apply (see [10](10-telemetry-and-config.md); effectively a no-op in this build without a `../` traversal name, but always reports success) | writes a file |
| `wds` | disable the opt-4 integrity monitor for the rest of the process | global state |
| `dm+` / `dm-` | **start / stop the Frida-Gum/GumJS module engine** (WR; parse `{scheduler, tp_size, policy}` / `{force}`) | engine state, exec mode |
| `aar` / `aaa` / `aad` | App Attest attestation / assertion / delete key (see [10](10-telemetry-and-config.md)) | Keychain |

The `dll` command's three independent image views are the core anti-injection check: a
tweak injector that unregisters itself from the public `_dyld_image_count()` but is still in
`dyld_all_image_infos.infoArray` (or vice-versa) shows up as a non-empty `deltas`, and
`$DYLD_INSERT_LIBRARIES` is read from `environ` directly so a hook on `getenv` cannot hide
it. `[S]`

## Module tasks (type 1) — the GumJS engine (Wild Rift only)

The `Module` message carries the JS inline: `[S]`

| field | C++ off | use |
|---|---|---|
| 3 `source` | +24 | **JavaScript source** (NUL-appended, run as-is) |
| 4 `arguments` | +32 | JSON `{priority, timeout, exclusive}` + base64'd as RPC arg 2 |
| 5 `blob` | +40 | base64'd as RPC arg 3 |
| 11 `cdn_url` | +56 | **no reader in WR** (dead; TFT moved CDN data into its own `ModuleCDNData` message) |

There is **no download, no decryption and no signature check of module code**: the bytes
are copied from the protobuf and handed to `gum_script_backend_create_sync` unchanged.
Integrity relies on the gateway channel (TLS + the seal). The runner
(`mvg_gumjs_run_script` `0x7CEFD8`) obtains the QuickJS backend, loads the script, posts the
RPC call, runs a GLib main loop with timeout sources, and collects the result:

```js
// the contract a server module must satisfy
rpc.exports = {
  run(taskId, argumentsB64, blobB64) {        // base64(Module.arguments) / base64(Module.blob)
    ...                                        // full Frida JS API is exposed
    return { response: <string|json>, runningTime: <int> };   // -> TaskResult.data
  }
};
```

The embedded JS runtime was recovered and matched to upstream **frida-gum commit 3c34c238
(17.2.13-5)**: 7 QuickJS-bytecode modules (`entrypoint-quickjs.js`, `core.js`,
`message-dispatcher.js`, `worker.js`, `console.js`, `hexdump.js`,
`error-handler-quickjs.js`) decrypted from table `0x1B94DF0` and found **byte-behaviour
identical to stock Frida** — `rpc.exports` / `frida:rpc` work exactly as upstream, so the
module runs with the full Frida JS API (Interceptor, Stalker, Memory, Process, Module,
Thread, CModule, …). The engine is enabled/disabled by the kind-9 `dm+`/`dm-` commands and
runs inline only when its exec mode is 2. `[E]`

The `<MLB>2!…<MLE>` blobs in the binary are **encrypted log templates**, not JS modules; no
embedded JS module ships in the binary. `[E]`

### TFT: no engine

In TFT, a type-1 module task goes to `mvg_task_module_reply_unsupported` (`0x9E90F8`), which
returns a fixed `{"dm+": {metadata, status, reason}}` result ("engine not available"). Frida
-Gum/GumJS/QuickJS and all the imports they needed are gone, and there is no CDN fetch path.
See [11 — TFT differences](11-tft-differences.md). `[S]`

## Sources

`re/tasks.md`, `re/commands.md`, `re/native_tasks.md`, `re/internals.md` (`dll`, `dm±`),
`re/blobs.md` §5 (Frida runtime), `re/tft_new.md` §3.
