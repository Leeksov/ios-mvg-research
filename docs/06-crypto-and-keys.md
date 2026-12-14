# 06 — Crypto & keys

> The `"RG"` seal format, the request/response key chain, and every key involved. [Back to
> README](../README.md). Used by [05 — Protocol](05-protocol.md); the log-record crypto is
> in [10 — Telemetry & config](10-telemetry-and-config.md). All keys shown are **public**;
> no private key is in the binary and none is reproduced here. Evidence: `[S]` static,
> `[E]` emulation-verified, `[G]` inferred.

## The seal format (`"RG"` blob)

Every inner protobuf message is sealed with a hybrid scheme by `mvg_crypto_seal_payload`
(`0xEC6A40`): a random AES-256-GCM content key, wrapped with RSA-OAEP(SHA-512/MGF1-SHA-512)
under the recipient's public key. Byte-exact layout, verified by emulation: `[E]`

```
off    len   content
0      2     "RG"  (0x52 0x47)
2      2     L, big-endian u16 = EVP_PKEY_size(recipient) = 0x0100 for RSA-2048
4      L     RSA-OAEP( recipient public key, aes_key[32] )
             padding OAEP (4), OAEP digest SHA-512, MGF1 digest SHA-512, empty label
4+L    12    iv (GCM nonce)
16+L   n     AES-256-GCM ciphertext of the inner protobuf (n = plaintext length, no padding)
end    16    GCM tag           (no AAD; Envelope.type is NOT bound to the ciphertext)
total = 4 + 256 + 12 + n + 16 = n + 288
```

Recorded OpenSSL call order for the seal: `RAND_bytes(key,32)` then `RAND_bytes(iv,12)`;
`EVP_PKEY_CTX_new → encrypt_init → SET_RSA_PADDING(OAEP) → SET_RSA_OAEP_MD(sha512) →
SET_RSA_MGF1_MD(sha512) → EVP_PKEY_encrypt`; `EVP_aes_256_gcm → SET_IVLEN(12) →
EncryptUpdate (no AAD) → EncryptFinal → GET_TAG(16)`; then `OPENSSL_cleanse` of the key and
iv. Errors: 1003 (RSA/AES failed), 1008 (bad key size). `[E]`

**Open** (`mvg_crypto_open_payload` `0xB7640C`) is the exact reverse under the per-launch
client **private** key: it validates the magic, `L == EVP_PKEY_size`, and the minimum
length (else **1001**); RSA-OAEP-unwrap failure (wrong key) → **1002**; a bad GCM tag → 1001
(not a separate code). An empty payload opens to an empty message (result 0). `[E]`

## The key chain

Requests are sealed with a **chain** of keys: each request is sealed to the public key the
server returned in the previous reply. Responses are always sealed to the one per-launch
client key. `[E]`

```mermaid
flowchart TB
  EMB["Embedded server RSA-2048 (mvg_g_server_pubkey_embedded 0x1D19B50)<br/>SHA-256(SPKI)=c38dce1a...af33, identical in WR and TFT"]
  CLIENT["Per-launch client RSA-2048 keypair<br/>(generated once per app launch, memory only)"]

  EMB -->|"seals"| AUTHREQ["AuthenticationRequest (type 3)"]
  AUTHREQ -->|"reply sealed to client key"| TOK1["TokenResponse (AUTH)<br/>carries auth.server_key"]
  CLIENT -.->|"client pubkey sent as field 5"| AUTHREQ
  CLIENT -.->|"private key opens every response"| TOK1

  TOK1 -->|"auth.server_key seals"| ACCREQ["AccessRequest (type 4)"]
  ACCREQ -->|"reply sealed to client key"| TOK2["TokenResponse (ACCESS)<br/>carries access.server_key"]
  CLIENT -.->|"private key opens"| TOK2

  TOK2 -->|"access.server_key seals"| HB["HeartbeatRequest (7) + TaskResultRequest (9)<br/>carry access.token"]
  HB -->|"reply sealed to client key"| HBR["HeartbeatResponse (8)"]
  CLIENT -.->|"private key opens"| HBR

  subgraph PER["Per-message, every seal"]
    AESK["random AES-256 key + 12-byte IV (RAND_bytes)"]
  end
  AESK -.-> AUTHREQ
  AESK -.-> ACCREQ
  AESK -.-> HB
```

| key | where | used for |
|---|---|---|
| **embedded server key** RSA-2048 | decrypted at worker init into `0x1D19B50`; SHA-256(DER SPKI) `c38dce1a…af33`; **identical in WR and TFT** | sealing **AuthenticationRequest only** `[E]` |
| **auth.server_key** | `TokenResponse.server_rsa_public_key` of the AUTH reply | sealing **AccessRequest** `[E]` |
| **access.server_key** | `server_rsa_public_key` of the ACCESS reply | sealing **HeartbeatRequest and TaskResultRequest** `[E]` |
| **client keypair** RSA-2048 | `mvg_crypto_rsa_keygen` `0xCB09E4`, once per process, memory only | public half → `AuthenticationRequest.client_rsa_public_key`; private half opens **every** response `[S]` |
| **per-message AES-256 key + IV** | `RAND_bytes`, fresh per seal | the GCM layer of each seal `[S]` |

The embedded server public key (the only one the client ships) is a standard RSA-2048 SPKI,
`e = 65537`; it is reproduced in the working notes as `re/server_pubkey.pem`. It is used
**only** for the first request; after that the server rotates the sealing key on every reply.

## Other keyed material

* **`machine_id`** (`mvg_id_build_machine_id` `0x9D7F60`) = `"idfv;" + IDFV + "||kcidfv;" +
  kc`, where `kc` is a Keychain-stored value: the hex of `HMAC-SHA256(key =
  "eO8eY9DMhIJT0v9MB0pO4XRRMLENoiEH", msg = IDFV)` computed on first run and cached in the
  Keychain (generic-password item, **invisible account name U+3164 HANGUL FILLER**, no
  service). The Keychain value records the **first IDFV ever seen**, so it survives
  reinstalls and lets the server link them. The same HMAC key appears in both builds. `[E]`
* **DeviceCheck / App Attest** feed only `AuthenticationRequest.metadata`
  ([10 — Telemetry & config](10-telemetry-and-config.md)), not `machine_id`.
* **Log records** (`<MLB>2!…`) use their own RSA-4096 OAEP-SHA512 + AES-256-GCM scheme to a
  key only Riot holds (embedded SPKI SHA-256(DER) `10246c97…317c`, same in both builds) —
  see [10](10-telemetry-and-config.md).
* **Config container** is signed with ECDSA-P256/SHA-256 and encrypted with AES-256-GCM
  under a **hard-coded** key string `FEDCBAZYXWVUTSRQPONMLKJIHGFEDCBA` — see
  [10](10-telemetry-and-config.md).

## Anti-tamper on the crypto/protocol path

Two checks are inlined into protobuf parse/serialize and corrupt the saved LR (crash on
return) or set the tamper flag when the client runs from a dump or under instrumentation —
they are not protocol features but are met by anyone re-implementing the client:
`mvg_rasp_text_region_check` (`0xAEF6CC`) and `mvg_rasp_caller_in_image_check` (`0xFA9AD0`).
Detail in [09 — Self-integrity](09-self-integrity.md). `[S]/[E]`

## Sources

`re/protocol.md` §3–4 (byte-exact, emulation-verified), `re/session.md` §3–4,
`re/network.md` §3, `re/mlb.md`, `re/config_attest.md`.
