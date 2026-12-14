# 12 — Easter eggs & the Embedded Vanguard puzzle

> A deliberately hidden two-stage puzzle in the binary. [Back to README](../README.md).
> Evidence: `[S]` static, `[E]` emulated/decrypted.

Both builds carry an "Embedded Vanguard" puzzle planted by the authors. It has two stages,
and the stage-2 payload is the flag `*****`.

| stage | where (Wild Rift) | text |
|---|---|---|
| 1, hint | XXTEA blob `0x1C01E68` → `std::string 0x1D18140` inside `mvg_rasp_gate` (`0x1037748`) | *"If you see this, then you've found a hint to the secret Embedded Vanguard puzzle. Follow the unreachable code to proceed."* |
| 2, flag | `sub_85520C`, reachable only through a branch of `mvg_rasp_gate` that is never taken | *"You found the secret Embedded Vanguard artifact, reach out to ***** on discord with this flag: *****"* |

## Stage 1 — the hint

`mvg_rasp_gate` is the RASP gate that `MvgInit`, `MvgIsConnected`, `MvgGetMvgState` and login
call. Once per process it XXTEA-decrypts the 128 bytes at `0x1C01E68` (standard XXTEA, delta
`0x9E3779B9`, 7 rounds, key `{0xD28602D3,0,0,0}`) into `std::string 0x1D18140`. Nothing ever
reads that string — it exists only to be found. It is Guardsquare's ordinary XXTEA string
encryption; offline decryption reproduces the text exactly. `[E]`

## Stage 2 — "follow the unreachable code"

The tail of `mvg_rasp_gate` has a branch:

```
0x1038B84  CMP X8, X9          ; X8 = a1, X9 = 1
0x1038B98  B.EQ loc_1038F00    ; taken only if a1 == 1
   loc_1038F00: X8 = T[22096] + 0x2B0286D0 = 0x85520C ; MOV X0, X21(a1) ; BLR X8
else       the normal path (sub_BBA968)
```

Every caller passes a pointer (a config/context), never the integer `1`, so **`sub_85520C`
is never executed** — it has no xref, no data pointer and is not in `__mod_init_func`. If it
*were* reached with `a1 == 1` it would crash (it `memcpy`s 128 bytes to address 1). The gate
even protects the puzzle function with an sdbm hash over its bytes. `[S]`

`sub_85520C` is the **flag builder**: `memset(buf[128], 0)`, a loop `i = 0..112` whose body
is a large binary-search tree that stores one immediate ASCII character per leaf (a `(i+1)%7`
test skips some indices), then `memcpy(a1, buf, 0x80)`. The flag text is **never stored as a
string** in the binary, so a string/blob scan cannot find it. Emulating `sub_85520C` with a
heap buffer yields the stage-2 text and the flag `*****`. `[E]`

## TFT

The TFT build has the **same stage-2 function** (`sub_CD2490`) producing the **identical
text and flag `*****`** (verified by emulation), and it too has no xrefs. The TFT
stage-1 hint string was not located — either it is absent, or encrypted with a different
scheme/key layout; the TFT gate that would call `sub_CD2490` was not identified. `[E]`

## Other string/leak findings

Not puzzle content, but worth noting as curios surfaced during the string work: the build
paths `/Users/jenkins/workspace/mvg-ios-ci_*` and a developer tree
`/Users/tngo/Riot/anticheat/mvg/…` leak out of the decrypted strings
([01 — Identity & build](01-identity-and-build.md)), and the `machine_id` Keychain item uses
an **invisible account name** (U+3164 HANGUL FILLER) so it reads as blank in Keychain dumps
([06 — Crypto & keys](06-crypto-and-keys.md)).

## Sources

`re/puzzle.md`, `re/MVG_OVERVIEW.md` §10, `re/session.md` §6.
