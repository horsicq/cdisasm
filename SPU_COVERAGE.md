# SPU coverage — cdisasm 12.20.0 / xxasm 0.8.0

This SPU evidence inventory is retained unchanged in unpublished cdisasm
12.21.0 / xxasm 0.9.0. The R5/R6 retro additions cover 31 profiles in
separate MOS65XX, Z80 and M680X backends; the current `README.md` describes
their coverage and witness rules.
Their raw-directive/two-decoder rule does not change the SPU evidence
counts or qualifications below.

SPU is a separate C11 architecture with its own CPU group `0x00060000` and
public form, alias, profile and channel recipes. It consumes no PPC profile
bits. Cell's PowerPC PPE remains in PPC. The manually transcribed inventory
contains **199 forms, 31 alias recipes, three profiles and 28 channel names**.

| Profile | Forms | Scope |
| --- | ---: | --- |
| `spu` | 194 | Required ISA1.0 instructions and architectural SPU channel names |
| `cell-spu` | 194 | Same instructions, with Cell/MFC channel vocabulary |
| `spu12-dp` | 199 | Baseline plus optional ISA1.2 `dfceq`, `dfcmeq`, `dfcgt`, `dfcmgt`, `dftsv` |

All **587 intended form/profile pairs** have exact independent assembly
witnesses. The optional ISA profile does not assert implementation on every
Cell revision. Numeric channels0–127 remain representable independently of
their names or execution-state availability.

## Public contract

Instructions always occupy four big-endian bytes. Mode0/32 means32-bit
addressing; the128-bit register data width is separate. Every nonzero decoder
flag is rejected, including little-endian storage. xxasm's data directives
have independent endian selection; `.word` and `.long` emit four bytes.

The result preserves raw fields, controls, signed/scaled displacements and
effective targets separately. Ordinary decode uses the explicit conventional
local-store mask`0x3ffff` (256KiB); `cdisasm_spu_decode_lslr()` accepts another
valid low-ones mask. Generic SPU ISA does not mandate that local-store size.
Registers0–127 retain their class/access metadata. False dependencies and
defined encoding bits survive all four formatter styles. Reserved fields
are rejected; valid bytes do not promise successful execution.

xxasm consumes public recipes and decodes every candidate back to matching
typed operands, controls, form/semantic IDs, word and target. It accepts
`$N`, `$LR`, `$SP`, numeric/named channels, local `Nf`/`Nb` labels, forward
expressions, `.` and local `@h`/`@l` fragments. Aliases emit one instruction;
`nop N` preserves a false-target register. Semicolons and `#` start comments;
object relocations, implicit long branches and GNU statement lists are outside
the flat-binary contract. Relative displacement ranges remain explicit.

`USE_ARCH_SPU` and `XXASM_ENABLE_SPU` default ON. Installed consumers can use
`COMPONENTS spu` with `cdisasm::cdisasm_spu` / `xxasm::xxasm_spu`.
`xxasm_has_spu()` reports linked availability. Formatting is independently
optional; immutable configuration and overlay checks prevent mismatched
consumers. Runtime builds need no tests, general tools, Python or oracle.

## Evidence and remaining limits

All199 IBM SPU ISA v1.2 (2007-01-27) TableA-1 entries and definition prefixes
are reconciled. Other authorities are Assembly Language Specification v1.6
(2007-09-03), ABI v1.8 and CBE Architecture v1.01. Primary-manual facts supply
the catalog. Unmodified GNU binutils2.45.1 `spu-elf` is an external assembler
and decoder; real branch fixtures use its linker, with relocations resolved.
GNU assembler/decoder share lineage and are independent of the library,
not of one another. LLVM21/Capstone5 have no validated SPU capability.

| Normal4 evidence | Count |
| --- | ---: |
| Samples / internal exact four-style round trips | 2,348 / 9,392 |
| GNU decode same / manual-classified KNOWN / unexplained | 2,253 / 95 / 0 |
| Primary assembly exact / rejected / unequal bytes | 9,200 / 144 / 48 |
| Exact-byte outcomes with classified warning (subset of exact) | 288 |
| Actual STOPD reordered secondary exact | 12 |
| Alias exact / known rejected sources | 360 / 12 |
| Exact form/profile witnesses / exact pair/style witnesses | 587 / 2,348 |
| Equivalence-only pairs / unverified pairs / missing samples | 0 / 0 / 0 |

Earlier expanded32 evidence has18,784 samples,75,136 internal round trips,
18,225 same/559KNOWN decodes,73,008 exact/1,432 rejected/696 unequal primary
assemblies,324 exact STOPD secondaries and the same complete pair/style
coverage. GNU STOPD uses RC,RA,RB source order while the manual-field API
uses RA,RB,RC. The explicit nonzero-RA HBRP alias extension and certain
ignored-field/undefined-effect samples remain narrow oracle limitations.
Rejected or changed-byte attempts receive no exact credit; every primary
and secondary outcome remains retained.

There is **no SPU execution, numerical or physical-hardware evidence**.
Independent assembly/decoding and internal round trips establish encoding
coverage only. SPU's complete declared pair coverage does not waive PPC's
64 unverified assembly pairs or any of its source/execution gaps.
The detailed installed xxasm syntax guide is `share/xxasm/docs/spu.md`.
