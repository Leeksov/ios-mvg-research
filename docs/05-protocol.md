# 05 — Network protocol

> The gateway transport, the `Envelope` frame, the message types, the
> auth→access→heartbeat→tasks exchange and host failover. [Back to README](../README.md).
> Payload encryption is in [06 — Crypto & keys](06-crypto-and-keys.md); the schema is in
> [`data/vanguard_wr.proto`](../data/vanguard_wr.proto). All protocol work was done
> **offline**; evidence tags are `[S]` static, `[E]` emulation-verified, `[G]` inferred.

## Transport

MVG makes its own HTTPS requests through **statically linked libcurl 7.74 + OpenSSL 1.1.1**;
there is no `NSURLSession`/`CFNetwork`/`SecTrust` in the import table. One wrapper
(`mvg_net_http_request` `0x922234`) sets options on a template handle: `[S]/[E]`

* `CURLOPT_USE_SSL = CURLUSESSL_ALL`, but **`CURLOPT_SSL_VERIFYPEER = 0`** — the certificate
  chain is **not verified**;
* no CAINFO/CAPATH, **no `CURLOPT_PINNEDPUBLICKEY`** (no pinning), no explicit VERIFYHOST
  (default 2 still checks the hostname against the cert SAN/CN), HTTP/1.1.

| channel | URL | content-type | UA | timeout |
|---|---|---|---|---|
| gateway | `https://<host>/vanguard/v1/gateway` | `application/x-protobuf` | `mvg/<ver>` | 90 s |
| error telemetry | `https://telemetry.vg.ac.pvp.net/telemetry` | `application/json` | none | 10 s |
| perf telemetry | same | `application/json` + `X-VG-Event-Source: perf` | none | 10 s |
| log upload | `https://mlogs.vg.ac.pvp.net/upload` (TFT adds an AWS API-Gateway fallback) | `application/json` | `mvg/<ver>` | 91 s |

The gateway `<host>` is **not in the binary**: it comes from the `MvgRegisterLogin`
`gateway_hosts` argument, a `;`-separated list tried in order
([04 — Startup & session](04-startup-and-session.md)). Telemetry and config are covered in
[10 — Telemetry & config](10-telemetry-and-config.md).

## The `Envelope` frame

```
08 <type>            field 1 varint  MessageType
12 <len> <payload>   field 2 bytes   sealed inner message (the "RG" blob, doc 06)
18 04                field 3 varint  version, always 4 on requests (never read on responses)
                     field 4 bytes   never set, never read (candidate: server signature)
```

`MessageType` (enum from the schema): `[S]/[E]`

| value | name | dir | client behaviour |
|---|---|---|---|
| 0 | INVALID | resp | → error 2021 (empty/garbage body also parses as type 0) |
| 1 | EMPTY | resp | logged, then type check → 2022 |
| 2 | ERROR_RESPONSE | resp | ≠ expected → 2022 |
| 3 | AUTH_REQUEST | req | `AuthenticationRequest` |
| 4 | ACCESS_REQUEST | req | `AccessRequest{auth_token}` |
| 5 | TOKEN_RESPONSE | resp | expected reply to 3 and 4 |
| 6 | MODULES_RESPONSE | — | no client parser |
| 7 | HEARTBEAT_REQUEST | req | `HeartbeatRequest{access_token}` |
| 8 | HEARTBEAT_RESPONSE | resp | expected reply to 7 |
| 9 | TASK_RESULT_REQUEST | req | `TaskResultRequest`; **response body discarded**, only HTTP status matters |
| 10 | CLIENT_DISCONNECT_REQUEST | — | **never sent** (no sender) |
| 11 | TASK_RESULT_RESPONSE | — | never parsed |

An Envelope of the right type with an **empty payload** is accepted as an empty (default)
message. `[E]`

## The exchange (`sequenceDiagram`)

```mermaid
sequenceDiagram
    autonumber
    participant S as mvg_session_main
    participant GW as Riot gateway
    Note over S: session_count++ (if already >0 -> telemetry 13004)
    S->>GW: Envelope{3 AUTH, AuthenticationRequest}  (sealed -> embedded server key)
    GW-->>S: Envelope{5 TOKEN, TokenResponse kind=1 AUTH}  (sealed -> client key)
    Note over S: store auth record {token, exp, server_key, session_id}
    S->>GW: Envelope{4 ACCESS, AccessRequest{auth_token}}  (sealed -> auth.server_key)
    GW-->>S: Envelope{5 TOKEN, TokenResponse kind=2 ACCESS}
    Note over S: store access record; mvg_set_state(0) CONNECTED
    loop every 90 s
        S->>GW: Envelope{7 HEARTBEAT, HeartbeatRequest{access_token}}  (sealed -> access.server_key)
        GW-->>S: Envelope{8 HEARTBEAT_RESPONSE, {action, tasks[], active_tasks[]}}
        alt HTTP 401 / 417
            S->>GW: Envelope{4 ACCESS} (refresh access token)
            GW-->>S: Envelope{5 TOKEN kind=2}
        end
        alt action == 1 (run tasks)
            Note over S: dispatch Task[] (doc 07)
            S->>GW: Envelope{9 TASK_RESULT, TaskResultRequest}  (response ignored)
        end
    end
    Note over S: logout = thread cancel -> state 2 (NO disconnect message)
```

## `AuthenticationRequest` contents (`mvg_net_send_authentication`)

The identity bundle sent once per session. `[S]/[E]`

| # | field | source |
|---|---|---|
| 1 | `machine_id` | `"idfv;<IDFV>||kcidfv;<HMAC>"` ([06](06-crypto-and-keys.md)) |
| 2 | `os_info` | `{type IOS_OS(4), arch ARM64(4), version}` |
| 4 | `game_token` | `MvgRegisterLogin` arg +0 |
| 5 | `client_rsa_public_key` | base64 DER SPKI of the per-launch client RSA-2048 key |
| 6, 7 | `sdk_version`, `version_7` | `{1,5,7,1}` (WR) / `{1,6,3,419}` (TFT) |
| 8 | `game_id` | `MvgInit cfg->id` |
| 9 | `field_9` | constant **3** (likely `GameType BACON` = Wild Rift `[G]`) |
| 11 | `app_info` | `{bundle id, version_name}` |
| 12 | `device_info` | CPU / memory / GPU + `device_properties{manufacturer, model}` |
| 13 | `external_sid` | `MvgRegisterLogin` arg +0x10 |
| 15 | `metadata` map | `{"device_check": <DeviceCheck token>, "app_attest_key_id": <keyId>}` ([10](10-telemetry-and-config.md)) |

`TokenResponse` is `{1 token, 2 exp, 3 token_type (1 AUTH / 2 ACCESS), 4
server_rsa_public_key, 5 ephemeral_identifiers, 6 feature_flags, 7 config, 8 session_id, 9}`.
The client keeps **two token records** of the form

```c
struct token_record { std::string token; std::string exp; EVP_PKEY *server_key; std::string session_id; };
```

one for `auth` (requires `token_type == 1`, else error 2003) and one for `access` (requires
`token_type == 2`, else 2024). `exp` is copied but never parsed — token refresh is purely
reactive to HTTP 401/417. Maps 6/7 and `ephemeral_identifiers` are not read on these paths.
`[S]/[E]`

## Host failover and status mapping

`mvg_net_gateway_send` (`0xA5F138`) splits `gateway_hosts` on `;` and tries each host in
order: `[E]`

* a curl/transport error → return **2018 at once** (no failover on DNS/connect/TLS/timeout);
* HTTP 200 → stop (parse the response Envelope; parse error → 2020);
* otherwise fail over to the next host only when `status ≥ 501`, **or** `400 ≤ status ≤ 500`
  and the response lacks **both** `x-cid` **and** `x-cid-trace` headers (these two headers
  mark an authoritative answer from Riot's backend; the client never *sends* them);
* when all hosts are exhausted the result is 0 and the last status is returned.

Per-sender status mapping (the callers turn the final HTTP status into MVG codes): `[S]/[E]`

| sender | 200 | 401 | 403 | 417 | other 4xx | ≥500 |
|---|---|---|---|---|---|---|
| auth (type 3) | open; `token_type==1` else **2003** | 2033 | **2031** | 2033 | 2033 | **2032** |
| access (type 4) | open; `token_type==2` else **2024** | **2039** | 2033 | 2033 | 2033 | 2032 |
| heartbeat (type 7) | open | **2040** | 2033 | **2041** | 2033 | 2032 |
| task results (type 9) | 0 (body ignored) | 2033 | 2033 | 2033 | 2033 | 2032 |

The session loop maps these to states: **2031 → state 3**, **2032 → state 4**, **2039 →
state 4** (access), **2040/2041 → refresh the access token then retry**. A round that fails
is counted; the **4th** failed round ends the session (state 4 if the last code was
2032/2039, else telemetry 13001 + state 5). Heartbeat can never return 2031, so the
`r==2031 → state 3` branch after a heartbeat is dead. `[S]`

Gateway-internal codes: 2004–2006 (serialize/seal), 2018 (transport), 2020 (response
parse), 2042 (empty host list); opener codes 2021–2023; crypto 1001/1002
([06](06-crypto-and-keys.md)). Internal error-ids 13001–13004 and 14001 are telemetry, not
states ([10](10-telemetry-and-config.md)).

## Logout / disconnect

No `DisconnectRequest` is ever built or sent; its constructors are reachable only from
generic protobuf code. Logout cancels the session thread, which publishes **state 2** at the
next round and exits silently. `[S]`

## Sources

`re/protocol.md` (emulation-verified, incl. a 20-case failover matrix), `re/network.md`,
`re/session.md`, `re/proto/diff.md`, `re/proto/names.md`.
