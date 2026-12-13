# PowerPC coverage — cdisasm 12.20.0 / xxasm 0.8.0

This PowerPC evidence inventory is retained unchanged in unpublished cdisasm
12.21.0 / xxasm 0.9.0. The R5/R6 retro additions cover 31 profiles in
separate MOS65XX, Z80 and M680X backends; the current `README.md` describes
their coverage and witness rules.
Their raw-directive/two-decoder rule does not change the PowerPC evidence
counts or qualifications below.

The released libraries provide the Job 30 exact-core source inventory as
a finite, manually sourced encoding inventory:
**2,961 forms, 1,522 aliases, 46 profiles and 3,492 SPR name records**.
The intended inventory contains **43,957 form/profile/mode/storage/encoding
pairs in 117 configurations**. SPU is a separate architecture; see
[SPU coverage](SPU_COVERAGE.md). These counts do not claim complete support
for every instruction or implementation represented by a processor name.

The two C11 libraries share cdisasm's public form, field and alias recipes.
xxasm verifies every emitted instruction through typed decoding with the same
profile, facilities, width, address and byte order. Runtime tables live in
`src/`; installed builds need no Python, development catalogs or oracle tools.
GNU, LLVM, Capstone and QEMU are external validation tools, never production
opcode sources. Architectural facts are transcribed from primary manuals.

## Encoding and source scope

| Profile group | Declared inventory |
| --- | --- |
| `ppc32`, `601`, `603`, `604`, `750` | Classic scalar, FP, memory, branches, CR/SPR and selected system instructions; 601 has its own POWER compatibility subset |
| `7400`, `7410`, `7450`, `7455` | Original AltiVec/VMX and model-specific scalar/cache/TLB inventory |
| `750cl`, `gekko`, `broadway` | Paired-single arithmetic and quantized transfers; 750CL displacement forms retain the qualification below |
| `ppc64`, `970`, `power4`–`power10` | Explicit scalar64/server-generation inventories, VMX/VSX/DFP/crypto/HTM and POWER10 prefix/MMA where selected |
| `403`, `405`, `440`, `460`, `476` | Exact documented PPC4xx subsets; `403` remains GA and `460` remains the FPU-less 440-core subset |
| `403gcx`, `460ex` | 139 GCX forms including MMU; 218 EX/EXr/GT forms including 51 scalar-FP operations, with no record FP or square root |
| `e500v1`, `e500v2` | SPE and embedded FP, with per-generation exclusions; 64-bit SPE values do not imply 64-bit execution |
| `e500mc`, `e5500`, `e6500` | Conventional FP and enumerated Book-E/system facilities; e6500 adds VMX and elemental sync; none has SPE |
| `vle`, `e200z0`, `e200z0h`, `e200z3`, `e200z4`, `e200z6`, `e200z7` | Explicit VLE/classic selections, SCI8, exact-core context/system/SPE/EFPU subsets; z0/z0h are VLE-only |
| `e200z425bn3`, `e200z710n3` | Exact MPC5777M cores, VLE-only BE32, with 916/238 forms; each has 32 scalar EFPU2 forms and three MPU operations; only z425Bn3 has the 678-form LSP inventory |
| `a2`, `a2qpx` | Original-A2 subset, watch/debug exclusions and finite SPR ownership; QPX adds 118 canonical forms and its distinct register class |
| `power`, `power2` | Original POWER/POWER2, 185/196 forms, historical aliases and five-bit SPR layout; POWER2 quad transfers allow FPR31 wrap |

CPU identity, execution width, storage byte order and enabled facilities are
separate. Zero decoder flags select BE; VLE-only cores additionally require
the VLE decode flag. Classic instructions use four bytes;
POWER10 prefixes use two ordered words, swapped independently for LE storage.
VLE has separate 2/4-byte BE framing. Incompatible PS/SPE/QPX/LSP/VMX dialects
are never combined into an unrestricted profile; scalar EFP and LSP coexist
only on the explicitly documented core. Default formatting uses reversible
aliases and numeric registers; base mnemonics and named registers give four
tested styles. Reserved bits and unavailable facilities are rejected, while
represented ignored controls retain their bits.

The 3.1/3.1B/3.1C audit maps all **1,184** relevant 3.1C inventory rows to
**1,200** server bindings, with 25 historical forms separately retained.
The deciding Power ISA 3.1C PDF SHA-256 is
`56372d23ece7e9e2c1b381a639443982a3e16e38109df1c141d655b779b61fdb`.
Instruction definitions decide appendix contradictions. `lxvkq` permits
UIM1–9 and 16–24 only; assembler acceptance does not legalize UIM0.
Server `tlbie` retains 32/64 decoding, but defined execution requires SF=1;
privilege and LPCR state are not inferred from instruction bytes.

## Job 30 exact MPC5777M scope

The complete General Market MPC5777MRM Rev.4 with Rev.4.3 addendum and the
public manufacturer LSPAPURM Rev.3 decide the two new profiles. Their names
identify exact cores: they do not expand the existing `e200z4`/`e200z7`
profiles or imply support for every SoC revision. Both execute in 32-bit
VLE mode with BE instruction storage. Scalar EFPU2 uses its separate EFP
facility; enabling it does not imply SPE SIMD or 64-bit execution.

The LSP inventory transcribes 680 named table assignments into 678 forms
and ten explicitly documented aliases. Even GPR-pair restrictions, scaled
load/store displacements, update restrictions and immediate bounds are
checked. Modify-indexed forms expose their control/index and pointer GPRs;
their register-dependent circular addressing is not simulated. `mpure`,
`mpuwe` and `mpusync` are privileged on both new profiles; `mpusync` is a
documented no-op. The defined `dcbz` encoding retains its unconditional
Alignment-interrupt classification on these cores.

The SPR inventory adds 75/76 exact-profile name records. Conflicting SIR
selectors and unresolved DBCNT ownership remain unnamed; DBCR3 is explicitly
unimplemented. `e_dni`/`se_dni` have named behavior but no recovered VLE bit
diagrams. Numeric SPR encodings remain available independently of names.
POWER9 L2QOSR width64 is qualified manufacturer test metadata; POWER9 GSR
width remains conflicted and POWER10 L2QOSR width remains unknown.

In xxasm, `processor e200z425bn3` and `processor e200z710n3` default to VLE.
`efp off`/`efp on` control scalar EFP on either core; `lsp off`/`lsp on`
control LSP on z425Bn3 independently. Neither directive grants a facility
absent from the selected profile. Direct decoder callers use
`CDISASM_PPC_DECODE_VLE` and can disable `CDISASM_PPC_FEATURE_EFP` or
`CDISASM_PPC_FEATURE_LSP` through the existing feature mask API.

## Job 32 independent assembly evidence

Current evidence is **43,891 exact + four PNOP equivalence-only + 62 unverified
= 43,957 pairs**. Strict assembly completeness remains **FAIL / exit 1**.
The unmodified public Ghidra MPC5746R extension independently encodes both
signed LSP comparisons after adding only `cr`/`r` register-class prefixes;
all indices and bytes remain identical. Its standard PowerPC grammar also
accepts all 36 unchanged `dssall 3` sources, preserving the ignored STRM field.
The two LSP numeric-parser rejections and every GNU/LLVM failure remain retained.
An exhaustive external comparison sweep matches **16,384/16,384** signed-LSP
field combinations. This establishes finite encodings, not execution or
exact-core applicability inferred from the external tool's language name.

The 62 unresolved pairs are ten VLE DNH, four e6500 `sync 1,14`, eight A2 watch
and 40 historical POWER-field pairs. A newly acquired public ST GNU2.28
toolchain gives **54 rejections and ten known wrong-byte results** for the
original 64 residuals, with no new exact witness; ten LSP aliases still reject.
The new adapter is optional and hash-pinned. An absent tool supplies no credit.
There are 38 added compiled witness vectors. Normal4 decoder counts below
were freshly reproduced with zero unexplained differences; expanded32 results
remain historical because this job changes no runtime facility.

Fresh source research leaves the named primary-source and physical/native
execution limits in force. In particular, the new SIR992 debugger screenshot
does not settle the exact-core962/992 conflict. AN4802 identifies saturation
on MPC5777M rev2.0 z710n3, but EREF permits implementations to omit category
members, so the missing exact-core ISAT instruction inventory remains open.

## Historical Job 30 encoding evidence

The fresh full inventory has **43,853 exact independent assembly pairs,
40 ignored-field equivalences and 64 unverified pairs = 43,957**.
Strict assembly completeness remains **FAIL / exit 1**. All original 58
unverified pairs remain; the six additions are four DNH pairs on the two
new cores and two signed LSP comparisons for which the vendor assembler
clears the required signedness bit. Of 1,154 new pairs, **1,148 are exact**.
No decoder result or canonical-alias witness is promoted to assembly of an
unsupported source spelling. All 89,560 oracle outcomes, including primary
rejections and wrong bytes, are retained in the development evidence.

The catalog passes **527,484 exact four-style round trips**, with zero gaps,
mismatches or missing samples. Persistent compiled tests include 1,148 new
independently assembled vectors alongside the existing 41,211 oracle vectors.
The strict decoder matrices cover all 117 contexts, with zero unexplained
differences. Counts below are **same / manual-backed KNOWN**:

| Oracle | Normal4: 175,828 samples | Expanded32: 1,406,624 samples |
| --- | ---: | ---: |
| GNU 2.47.50.20261021 | 168,952 / 6,876 | 1,353,888 / 52,736 |
| LLVM 21.1.8 | 156,816 / 19,012 | 1,253,941 / 152,683 |
| Capstone 5.0.7 | 132,058 / 43,770 | 1,051,423 / 355,201 |

The untouched pinned vendor GNU2.28 contributes 682 exact LSP/MPU witnesses
and two classified wrong-byte outcomes; its broad selector does not establish
hardware availability. Its 55 erroneous reserved-source acceptances and ten
unsupported alias spellings remain explicit limitations. No new physical,
numerical, privileged execution or native Windows evidence is claimed.

## Job 22 original A2 additions

Job 22 adds the original-A2 zero-immediate `attn` word (`00000200`),
all eight external-PID byte/halfword/word/doubleword transfers and distinct
XO371 `mftb` for `a2` and `a2qpx`, in both widths and storage byte orders.
These additions contribute 80 intended pairs through nine reused forms and
one appended form. Nonzero ignored `attn` immediates remain outside the admitted
subset; rejection does not assert a hardware trap. IBM's BG/Q SDK establishes
QPX-owned `AXUCR0` selector 976 for both read and write, exposed only on
`a2qpx`; its unspecified width stays unknown. Numeric SPR access remains
available independently of symbolic ownership. This is a finite encoding
addition, with no A2O inheritance or hardware/debug-execution claim.

## Historical Job 22/28 encoding validation

Fresh assembly covers all 42,803 intended pairs: **42,705 exact, 40
ignored-field equivalence-only and 58 unverified**. All 80 added A2 pairs
have exact witnesses. Strict completeness still exits 1 for the unchanged
six VLE dnh, eight A2 watch, four e6500 sync and 40 historical POWER-field
pairs. The 472 QPX canonical tuples and 48 aliases retain fresh exact LLVM10
witnesses. AXUCR0 numeric read/write probes match GNU and LLVM in all four
mode/storage contexts (16 exact witnesses); external named-alias rejections
remain classified separately from this library's symbolic annotation.

The pre-release all-architecture regression passed **661/661 cdisasm and
33/33 xxasm tests**, with generated verification OFF. Release verification
also enables the standalone generated/evidence checks after the MIPS refresh. The three-sample PPC catalog
passes **513,636 exact four-style round trips**, with no gaps, mismatches or
missing samples. ASan/UBSan passes the changed-path suites and one-sample
catalog (171,212 round trips); LeakSanitizer remains disabled for the existing
environment limitation. Formatting-disabled focused tests pass.

All strict decoder runs cover 115 contexts and have zero unexplained differences:

| Oracle | Normal4 same / KNOWN | Expanded32 same / KNOWN |
|---|---:|---:|
| GNU 2.47.50.20261021 | 167,144 / 4,068 | 1,339,460 / 30,236 |
| LLVM 21.1.8 | 155,980 / 15,232 | 1,247,247 / 122,449 |
| Capstone 5.0.7 | 131,462 / 39,750 | 1,046,677 / 323,019 |

Each normal run has 171,212 samples. Expanded32 results are retained from
job22, the last runtime/facility completion, with 1,369,696 samples per tool.
KNOWN outcomes remain classified disagreements, not matching results.

## Historical Job 22/28 assembly evidence

Primary definition, independent assembly, independent decoding and execution
remain separate axes. Assembly is **42,705 exact + 40 equivalence-only + 58
unverified = 42,803 pairs**; **strict completeness remains FAIL / exit 1**.
All 80 added A2 pairs are exact. Ghidra closes 18 original `ehpriv` pairs;
LLVM10 supplies 472 canonical QPX and 48 alias witnesses. Retained primary
outcomes total 86,568, plus 432 secondary and 2,018 source-mode attempts.
Primary rejections and wrong bytes remain visible after successful retries.

| Original independently unassembled family | Pairs |
| --- | ---: |
| `e_dnh 3,478` / `se_dnh`, VLE/e200z4/e200z7 | 3 + 3 |
| e6500 `sync 1,14`, both widths/storage orders | 4 |
| A2/A2QPX `wchkall 0` XO902, both widths/orders | 8 |
| POWER/POWER2 controls/address fields: `clcs`, `clf`, `cli`, `dclst`, `mfsr`, `mfsri`, `mtsri`, `rac`, `rfi`, `rfsvc` | 40 |

The separate 40 equivalence-only pairs are 36 `dssall` and four PNOP ignored
fields. Internal round trips, decoder matches, raw byte directives, execution
or locally patched oracles do not close exact independent-assembly gaps.

## Final remaining-gap ledger

| Area | Release disposition and remaining boundary |
| --- | --- |
| POWER6 raw transfers | `mffgpr`/`mftgpr` unsupported pending public IBM encoding diagrams and raw-mode applicability; no raw profile |
| ISA3.1C reconciliation and TLB policy | Declared encoding audit closed; later RFCs/POWER11 outside scope; execution preconditions remain separate |
| Generic/classic SPRs | Finite architectural/exact-model tables audited, with no undocumented-resource claim or implementation inheritance into generic profiles |
| 750CL | Preliminary v1.0 indexed transfers documented; four released displacement PSQ forms retained only as qualified compatibility pending a deciding erratum |
| Gekko/Broadway | Independently audited finite manufacturer tables; public-archive provenance retains historical confidentiality/preliminary labels; manuals are not redistributed |
| 970 | Inventory qualified to 970FX v1.7; original970 equivalence remains unproven |
| POWER4–7 SPRs | Complete implementation Book IV/HID/firmware/debug tables unrecovered; sourced architectural/PMU subsets only |
| POWER8–10 SPRs | Finite published tables audited; POWER9 L2QOSR width64 has qualified IBM test-metadata evidence; POWER9 GSR remains source-conflicted and POWER10 L2QOSR width remains unknown |
| 403/405/440/476/403GCX SPRs | Exact edition/core tables audited; GCX SMR selector unavailable; 476 optional CCR2 BO14/15 interpretation remains qualified |
| 460/460ex SPRs and APUs | Full PPC440H6/PPC464 core table unavailable; only proven XER/LR/CTR names; other460 variants and custom APUs outside scope |
| e500/e200 SPRs | Finite exact-core tables audited, including 151 MPC5777M records; SIR selector conflict, DBCNT ownership and z425L1FINV0 remain unresolved; genericVLE has only three proven common names; SoC/revision differences stay explicit |
| e5500 SPRs | Full E5500RM unavailable; conservative121-selector/114-spelling subset,46 preferred reads/105 writes/ten display-only rows |
| 403GCX MMU; 460EX/EXr/GT FPU | Declared inventories closed with714 independently assembled pairs; auxiliary DCR/MMIO engines do not imply new opcodes |
| Full SPE2.1 | Additional integer, complex/product, combined-vector/conversion/rearrangement and load/store/addressing encodings remain source-blocked; exact per-SoC bindings qualified |
| Optional embedded units | LSP closed for exact e200z425Bn3 and MPU closed for exact e200z425Bn3/e200z710n3; ISAT/AutoSAR, cache-bypass/write-through and other model bindings remain source-limited; VLE DNI diagrams remain missing |
| Existing embedded families | SCI8/context/eight FMA families/23 EFPU2 forms/enhanced reservations audited; metadata APU IDs do not establish opcode availability |
| Elemental sync | e6500 L0/1,E0–15 and reversible `esync` policy implemented; no inferred other-core availability; four exact assembly gaps remain |
| Original A2 | XO902 watch/wclr aliases/debug exclusions and finite SPR directions implemented; QPX-only AXUCR0=976 read/write added, width unknown |
| A2 finite additions | Eight external-PID transfers and distinct XO371 `mftb` implemented; `attn` admits only zero ignored immediate. Eight unnamed reserved-NOP rows remain outside scope |
| POWER/POWER2 | Declared AppendixE inventory closed; unused slash fields use a finite zero-filled subset, without asserting other words trap on hardware |
| Historical source limits | POWER2 IMR/DABR/DSAR/TSR/ILCR selectors missing; individual `mtmsr`/`mtsr`/`mtsri` OEA pages unrecovered, with explicit appendix/shared-format authority retained |
| Xenon VMX128 | Unsupported; public paper/patent formats do not supply a complete shipped opcode map; no profile or policy change to reverse engineering |
| SPU | Declared decoder/encoder inventory and587 independent pairs complete; sample/alias oracle limits remain; no execution evidence |
| Linux native identification | Conservative process-visible POWER4–10 auxv mapping; masked/conflicting/unknown data returns UNKNOWN, and guests never inherit physical-host identity |
| Other native detection | FreeBSD was booted but remains UNKNOWN because compatibility identity is ambiguous; AIX/Darwin are preparation only. Bare metal, classic/console/embedded/SoC/APU, ambiguous970, POWER, A2/QPX and VLE remain unsupported |
| Exact independent assembly | Job32: 43,891 exact + four PNOP equivalence-only + 62 unverified = 43,957 pairs; strict completeness remains FAIL. Signed LSP comparisons and all 36 dssall pairs now have exact witnesses. QPX retains exact LLVM10 witnesses; ten unsupported LSP alias spellings remain a separate limitation |
| Execution/numerical | Finite numerical and privileged QEMU campaigns below; known failures remain. Physical silicon and universal numerical/system conformance remain untested |
| Windows | AMD64 MinGW builds and Wine11 execution/package evidence; native Microsoft Windows and PE32 remain untested |

The development ledger retains 31 original-gap subitem dispositions, all 46
profile inventories, exact manual editions/pages and failed acquisition
attempts. Missing evidence means not obtained, not proved nonexistent.
New sources or implementations require a new reviewed change and validation.

## Execution and additional validation limits

These retained campaigns describe exact models and states, not universal
hardware or numerical conformance. QEMU11.1.2 job19 has 178 templates,
1,497 cases and 2,994 producer-stream executions: 1,479 passing cases and
18 known `fres` failures. The held ISA3.0C signed-half table contradicts its
general infinity rule; a table defect is an inference, not an official erratum.
The original failures and their edition qualification remain recorded.

The new POWER10/ISA3.1C job24 campaign has 416 templates, 832 cases and
1,664 executions: 768 passing cases and **64 known numerical failures**
(32 each BE64/LE64). For zero with ZE0, QEMU returns signed half instead of
signed infinity/FPRF. Enabled-exception cases retain 256 SIGFPE snapshots;
FE-disabled delivery is unsupported. MPFR supplies 192 scalar templates,
384 passing cases/768 executions; it does not define estimate/DFP/SIMD rules.
Dolphin passes 20 reciprocal helper inputs only, without instruction/state
or silicon credit. RPCS3 PPU/SPU attempts are unsupported, with zero executed
instructions. These sets overlap and must not be summed as coverage totals.

Job25 actually booted privileged QEMU guests: 18 boots, 33 model/cases,
**26 passing + seven KNOWN failing**, and 132 executions (104 pass/28 fail).
GNU/xxasm agree on 116 assembled regions; 110 execute. POWER10 LE64 SF1/radix
passes eight cases; ppce500 BE32 e500v2/e500mc/e5500/e6500 has 25 cases,
18 pass/seven fail. Failures are four model-specific trap SRR1 errors,
e6500 cache geometry and DCBZ32 readback, and e500mc L1CFG0 geometry.
Conformance mode still fails. e5500 geometry remains observational; SF0,
HV, SMP/coherence and full interrupt behavior remain untested. The original
39 other profiles plus the two Job 30 exact cores give 41 currently untested
profiles for this privileged execution campaign.

Job26 Linux uses real kernels: 12 boots (11 pass/one unsupported pre-main
LE64 VSX-masked startup), 17 actual auxv observations (five POWER10 positives,
12 UNKNOWN), separately 680 injected cases and 51 additional errno checks.
BE32/BE64/LE64 processes and compatibility/masked negatives were exercised.
Full-guest POWER10 LE64 ASan+UBSan and standalone UBSan each pass the real
collector and 40 fixtures; the old user-mode timeout remains historical.
LeakSanitizer stays disabled (`detect_leaks=0`). Three actual FreeBSD15.1
PPC64LE boots give 21 interface queries and three correct UNKNOWN results;
compatibility identity is insufficient for safe positive mapping.

Wine11 runs AMD64 PE suites and installed C/C++/DLL/CLI variants. It is
Windows-compatible evidence, not native Microsoft Windows validation.
Native Windows, PE32, AIX/Darwin target runs, Linux LE32, FreeBSD BE and all
physical PPC/console/A2/QPX/476 execution remain untested. Native bundles are
local preparation only; no account, upload, submission or physical action
was performed. Source-blocked POWER6/SPE2.1/Xenon and SPR scopes remain open.

Job 30 closes the optional `XXASM_ENABLE_M68K=OFF` 27-constant build defect
and both missing M68K samples, with exact independent GNU witnesses. It also
closes the 96 MIPS audit-sampling dispositions and the MIPS16 slow-case gap
through explicit family contexts and xxasm fixes. No `tools/data/mips/`
files change. These finite regression closures do not establish exhaustive
M68K/MIPS semantics or hardware execution.

Use `find_package(cdisasm CONFIG REQUIRED COMPONENTS ppc)` with
`cdisasm::cdisasm_ppc`; availability is fixed by the installed public headers.
Numeric unknown selectors preserve encoding without promising execution.

## Post-P5 GNU validation

The reviewed Debian GNU 2.47.50.20261120 oracle passes strict comparison:
175,828 normal samples = 169,026 exact + 6,802 manual-backed KNOWN;
1,406,624 expanded samples = 1,354,110 exact + 52,514 KNOWN, with zero
unexplained differences in either run. The exact banner is admitted only by
reviewed predicates; future versions are not automatically accepted.

Standard lswx destination equality with RA/RB is rejected independently of XER.
Documented 601, 403/405/403GCX and historical POWER behavior remains distinct.
Other loaded-range overlap can depend on execution state. This correction and
oracle-version audit do not close the independent assembly or hardware gaps
listed above. Earlier Job 30 counts remain historical evidence.
