# 10 — Telemetry, logging & config

> The JSON telemetry channel and its error-id catalogue, the encrypted `<MLB>` log pipeline,
> and the signed/encrypted server-config container (plus App Attest / DeviceCheck). [Back to
> README](../README.md). The seal and key chain are in [06 — Crypto & keys](06-crypto-and-keys.md).
> Addresses are Wild Rift. Evidence: `[S]` static, `[E]` emulated/decrypted, `[G]` inferred.

## 1. JSON telemetry

One endpoint, `POST https://telemetry.vg.ac.pvp.net/telemetry`,
`Content-Type: application/json`, 10 s, success = curl OK **and** HTTP 200. Two body kinds:
`error_report` (`mvg_net_post_error_telemetry` `0xA8AAA8`) and `performance_report`
(`mvg_net_post_perf_telemetry` `0xD19638`, extra header `X-VG-Event-Source: perf`). `[S]/[E]`

Error reports are fire-and-forget on a detached thread; **`catastrophic` is always `false`**
in this build; `error_context` is `""` except on one path, where it is a base64'd RSA-4096/
GCM-encrypted log message only Riot can read. `error_report` body: `[E]`

```json
{
  "source": "mvg",
  "type": "error_report",
  "version": "1.5.7.1",
  "metadata": { "error_id": <int>, "error_reason": <int>, "error_context": "<string>" },
  "catastrophic": false,
  "app_info": { "id": <game id, "" before first session>, "version": "" },
  "os_info":  { "type": 4, "arch": 4, "version": <OS version> }
}
```

`performance_report` is sent only when the server config enables it (`ConfigPayload.field_4`,
default off) and `MvgInit` stored the client info; it carries wall/thread/process CPU timings
in a `metadata` object.

### `error_id` catalogue (summary)

The ids are plain immediates at the call sites; **do not inline all ~70 rows**. They cluster
by subsystem (`[S]`):

| range | subsystem | examples |
|---|---|---|
| 501, 1006 | crypto / log key gen | 501 client RSA keygen or embedded PEM load failed; 1006 RNG fill failed |
| 5007–5025 | detection-callback sanity | record NULL or wrong `kind` for memory/app-integrity/integrity/system-libs |
| 6006–6023 | ObjC/UIKit worker, FTS walk, data dir | 6014–6016 `fts_open/read/close`; 6021–6023 exclude-from-backup |
| 7014–7019 | device-info collectors | 7016/7017 model-table miss; 7018/7019 cpuinfo |
| 8001–8012 | task dispatch | 8001 bad `Task.type`; 8005 bad mobile kind; 8004 task-result send failed |
| 10001–11029 | collectors / screenshot | 10012 device-props build; 11027 screenshot on main thread |
| 13001–13004 | **session** (retry-queued) | 13001 heartbeat gave up; 13002 auth; 13003 access; 13004 concurrent session |
| 14001 | `MvgRegisterLogin` arg/state | reason −1..−4 |
| 18006–18012 | config apply | parse failure / blocked |
| 24000–24012 | logging / log upload | 24000 mkdir; 24012 upload non-200 |
| 34000 | DetectionOption-4 monitor | integrity-scan error |
| 35001–35007 | module engine (WR) | parse / base64 / schedule / shutdown |

Only **13001–13004** are retried: a 100-entry in-memory deque (`mvg_g_error_queue`
`0x1D18350`) flushed after each successful heartbeat; lost on exit. Everything else is sent
at most once. `[S]`

## 2. Encrypted logging — the `<MLB>2!…<MLE>` records

Logs go to spdlog logger "PROD" → `<app dir>/mvg/logs/mvg_log_current.txt` (rotating, 1 MiB,
1 backup, rotate-on-open ⇒ at most ~2 MiB). **Every line is encrypted twice** and only Riot
can read it: `[S]/[E]`

* a **build-time** `<MLB>2!…<MLE>` template: `2` is the key version, then
  `base64(RSA-4096-OAEP(SHA-512)(aes_key))` `:` `base64(AES-256-GCM(ct‖tag‖iv))`. Even the
  log **tags** are `<MLB>` blobs.
* a **runtime** re-encryption of the formatted result with the same RSA-4096 scheme (config
  `WrapKey` or the embedded SPKI, SHA-256(DER) `10246c97…317c`, identical in both builds).

The AES key and IV are random per message, the RSA block is 512 bytes, and no key/nonce
repeats across blobs; **none of the 106 static blobs is decryptable** (no private key in the
binary). They are log/telemetry message templates, pre-encrypted when the SDK was built.

On-demand upload (`mvg_log_collect_on_demand` → `POST https://mlogs.vg.ac.pvp.net/upload`,
91 s) sends `{"logfile":{"type":1,"payload":base64(file)},"puuid":<player id>}`. The content
stays `<MLB>`-encrypted inside. **No static caller of the upload entrypoint
`mvg_log_start_upload` (`0xEB6160`) exists** in either build — its address is only taken
indirectly, so the trigger is unknown (possibly a server-pushed JS module calling it as a
`NativeFunction` `[G]`). TFT adds an AWS API-Gateway fallback host
(`https://dx0zemk46m.execute-api.us-east-1.amazonaws.com`) tried only when the pvp.net POST
fails. `[S]/[E]`

## 3. Server config — a signed, encrypted file (not a network message)

The config is **never carried by TokenResponse/HeartbeatResponse**. It arrives only as a
**file disguised as a `.bmp`**: payload between markers `MVGBBGVM` … `MVGEEGVM`, file ending
in `MVGC`. It is shipped in the app bundle or pushed by the kind-9 `cfu` command, and found
by scanning `{bundle, Documents(or /tmp), "/tmp/"}`. `[S]/[E]`

```mermaid
flowchart LR
  F["*.bmp file ending in MVGC"] --> X["extract payload between MVGBBGVM..MVGEEGVM"]
  X --> SP["split: u32 n | ct[n] | iv[12] | tag[16] | u32 m | sig[m]"]
  SP --> SIG{"ECDSA-P256/SHA-256 verify<br/>(embedded EC pubkey)"}
  SIG -->|fail| DROP["drop"]
  SIG -->|ok| DEC["AES-256-GCM decrypt<br/>key = 'FEDCBAZYXWVUTSRQPONMLKJIHGFEDCBA'"]
  DEC --> HDR{"valid_from*1000 <= now_ms <= valid_to*1000<br/>&& version > current?"}
  HDR -->|no| DROP
  HDR -->|yes| APPLY["ParseFromArray -> mvg_g_config (vanguard.Config)"]
  style APPLY fill:#238636,color:#fff
```

`vanguard.Config = {1 int64 valid_from, 2 int64 valid_to, 3 uint32 version, 4 ConfigPayload}`.
The signing key is an embedded **EC P-256** SPKI (extractable, `prime256v1`); without the
private key a config cannot be forged. The AES key is a hard-coded ASCII string (hidden with
XXTEA), so any config file can be **decrypted** offline — but not re-signed. Downgrade/replay
protection is only the strict version increase and the (device-clock) validity window.
`[S]/[E]`

`ConfigPayload` drives the detection layer: `[S]`

| field | consumer |
|---|---|
| 1 `logging` (LoggingOptions) | log `WrapKey` + key version; `disabled` (field 6) switches logging off |
| 2 `detections` (repeated DetectionOption) | per-category "log only" vs "log + event"; debugger IMP swap (id 2); image-copy monitor (id 4). Default value **2** ([08](08-detections.md)) |
| 3 `crash` (CrashOptions) | three bools, **no consumer** in this build (purpose open `[G]`) |
| 4 `performance_enabled` (bool) | enables `performance_report` |
| 6 `bool_options`, 7 `int_options` | int-map keys gate hooking (2), app-integrity (3/4) and App Attest (6) |
| 8/9/10 (TFT: Compliance/ScreenProtection/PlayIntegrity) | **dead on iOS** ([11](11-tft-differences.md)) |

## 4. App Attest & DeviceCheck

Only the App Attest **key id** (Keychain `com.riotgames.acaa.svc` / `keyId`) and a
**DeviceCheck token** are sent, in `AuthenticationRequest.metadata` — attestations and
assertions are produced only on server demand: `[S]/[E]`

* **`aar`** = `attestKey:` → result key `registration` (base64 attestation object);
* **`aaa`** = `generateAssertion:` → result key `assertion`;
* **`aad`** = delete the Keychain key reference.

In both `aar` and `aaa` the `clientDataHash` is **SHA-256 of the base64-decoded server
`nonce`/`challenge`** — the client signs only the server nonce, nothing from the request
body or session. The private key stays in the Secure Enclave. Preconditions: the
`com.apple.developer.devicecheck.appattest-environment` entitlement and iOS 14. `[S]/[E]`

## Sources

`re/telemetry.md` (error-id catalogue), `re/mlb.md` (logging), `re/config_attest.md`
(config, App Attest), `re/leftovers.md` (cfu LZMA, upload trigger), `re/native_tasks.md` §4.
