# 02 — Obfuscation (Guardsquare iXGuard / "BitGuard")

> The protection techniques applied to every function, and how they are undone. [Back to
> README](../README.md). Tooling that defeats these is summarised in
> [13 — Deobfuscation tooling](13-deobfuscation-tooling.md).

Every function in `mvg.framework` is transformed by Guardsquare iXGuard. The layers below
compose, so a single call site can involve a key-folded immediate feeding an MBA expression
that indexes the [runtime API table](03-runtime-api-table.md), reached through a flattened
dispatcher, guarded by a prologue hash. Addresses are from the Wild Rift build.

## Techniques

### 1. Per-function key immediates (`K − key`)
Constants are not stored as immediates. Each function has one or more per-function key
qwords in `__DATA,__data` (`mvgkey_*`), and a real constant `C` appears at a site as
`C = K − key`, where `K` is the 32-bit immediate actually in the instruction. Typing the key
globals as `const` and folding lets the decompiler recover `C`. `[S]`

This is the mechanism behind the **API-table call form** `(*(T+OFF)+K)(…)`: `K` is a
per-site decryption addend, not a field offset (see [03](03-runtime-api-table.md)).

### 2. Control-flow flattening (CFF)
Natural control flow is replaced by a dispatcher loop driven by a **state variable**. MVG
uses two CFF styles:

* **jump-table CFF** — the state selects a case through a jump table;
* **stack-state CFF** — the state lives in a stack slot `[sp,#k]` and is updated before each
  `b` back to the dispatcher.

Deflattening recovers the real edges by resolving which successor state each block writes.
`[S]/[E]`

### 3. Indirect `br` / `blr` through cells
Direct branches and calls are replaced by indirect `br`/`blr` whose target comes from a
pointer cell, a `csel` cell (two candidate pointers selected by a flag), or a jump table.
The deobfuscator resolves most of these by emulation; a minority remain dynamic. `[S]/[E]`

> **IDB note.** Adding code cross-references on these `br` sites causes Hex-Rays
> `INTERR 50342`, so the resolver annotates targets without adding crefs.

### 4. Direct `svc #0x80`
Rather than calling libc syscall wrappers, MVG issues raw `svc #0x80` with the syscall
number in `x16` taken from the key globals (e.g. `getpid`, `__mac_syscall` 381,
`getfsstat64` 347, `unmount` 159, `sysctl`/`name2oid`). This hides the syscalls from import
analysis and lets the detection code bypass any hook on the libc wrappers. There are also
djb2-checked "svc gateway" stubs (`0xC7D8E8`, `0xE1B3D8`, `0xC212E0`) shared by many
callers. `[S]`

### 5. Mixed boolean-arithmetic (MBA) opaque predicates
Table indices, branch conditions and loop bounds are expressed as linear-MBA functions of
the key globals and of per-function registers. Opaque predicates (always-true/false
conditions dressed up as arithmetic) gate dead branches; they are proved with Z3. `[S]/[E]`

### 6. RASP: prologue checks, hashes, and `brk #1` traps
Self-integrity is everywhere (see [09 — Self-integrity](09-self-integrity.md) for detail):

* **Prologue checks** (4,230 sites, 3,741 resolved): compare the first 8 bytes of one of
  ~1,314 own functions against the expected prologue (e.g. `0xA9017BFDD10083FF`).
* **MurmurHash2 / djb2 / sdbm** over the API table, string blobs and own code.
* **`brk #1` traps** (1,009 sites in 586 functions), reached on an integrity mismatch; the
  frame pointer is wiped first so the backtrace is useless.

String literals themselves are encrypted per buffer (XOR-pool, Feistel/ARX, PCG32, RC4
variant, XXTEA, Simon16-CTR) and decrypted once behind a one-shot flag; nearly every string
in the framework is hidden this way ([10 — Telemetry & config](10-telemetry-and-config.md)
covers the cipher families, which also carry the `<MLB>` log templates).

## CFF: flattened vs deflattened

A real function compiles to a natural CFG (left). iXGuard rewrites it into a single
dispatcher that reads a state variable and jumps to the matching case; each case does a
slice of the original work and then writes the **next** state before branching back to the
dispatcher (right). The edges are gone from the static CFG — only the dispatcher sees them —
and the state transitions are hidden behind MBA and `csel`/jump-table cells.

```mermaid
flowchart LR
  subgraph O["Original CFG (what the code means)"]
    direction TB
    A["entry: setup"] --> B{"cond?"}
    B -->|true| C["work A"]
    B -->|false| D["work B"]
    C --> E["join / return"]
    D --> E
  end

  subgraph F["iXGuard CFF (what the binary shows)"]
    direction TB
    H["entry: state = S0"] --> DISP{{"dispatcher: switch(state)"}}
    DISP -->|S0| K0["setup; state = cond ? S1 : S2"]
    DISP -->|S1| K1["work A; state = S3"]
    DISP -->|S2| K2["work B; state = S3"]
    DISP -->|S3| K3["join; return"]
    K0 --> DISP
    K1 --> DISP
    K2 --> DISP
    K3 -.->|exit| X(["ret"])
    style DISP fill:#1f6feb,color:#fff
  end
```

The deobfuscator's job is to run the right-hand machine symbolically, recover for each case
which concrete next-state it writes (folding the key/MBA arithmetic and proving the opaque
predicates), and so rebuild the left-hand graph. Where a successor depends on a value the
analysis cannot fix (e.g. a hash of live pointers), the edge stays dynamic — which is why a
few bundle dispatchers still end in an unresolved `br xN` and only partially decompile
([08 — Detections](08-detections.md)).

## Residual state

After the custom passes, both IDBs are patched and annotated. Remaining at the time of the
notes: ~7.5k dynamic CFF edges and ~380 unrecognised dispatchers, of which an indirect-jump
pass resolved 2,129 by emulation. Full detail and method:
[13 — Deobfuscation tooling](13-deobfuscation-tooling.md). `[S]/[E]`

## Sources

`re/MVG_OVERVIEW.md` §2/§12, `re/api_table.md`, `re/internals.md`, `re/strings.md`,
`re/blobs.md`, and the project memory notes on the `mvgdeob` passes.
