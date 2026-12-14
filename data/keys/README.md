# Keys embedded in / extracted from mvg.framework

All of these are **public** keys that ship inside the binary (extractable statically by
anyone with the file). No live secret material is here. The per-launch client RSA key pair
is generated at runtime and never stored, so it is not — and cannot be — part of a static dump.

| file | what it is | used for |
|---|---|---|
| `server_pubkey.pem` / `.der` | embedded server RSA-2048 public key (SHA-256(SPKI) `c38dce1a…af33`) | client seals `AuthenticationRequest` to it |
| `config_pubkey.pem` / `.der` | config RSA public key | verifies/decrypts pushed configuration |
| `config_sig_pubkey_p256.pem` | EC P-256 public key | verifies the signed-config signature |
| `mlb_log_pubkey.pem` | MLB log public key | wraps the log/telemetry upload key |
| `test_vectors/test_*.pem` | **synthetic** RSA pairs generated during this research | only to validate the reversed seal/open code offline; not used by the app |

The `test_vectors/*priv*.pem` are throwaway keys created for protocol verification — they are
not real app keys.
