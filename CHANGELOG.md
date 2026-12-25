# cdisasm changelog

## 12.21.0 — 2026-11-29

- Complete the A0–A6 IA-64 static encoding/native-profile review under D1–D8:
  123 formats, 2,812 recipes, 485 aliases and six topics; all 129 ledger items
  complete, zero pending. Full-scope static/manual acceptance passes. The
  complete external byte-witness gate retains 625 catalog gaps; two GNU MLX
  source spellings remain unsupported despite exact alias byte witnesses.
- Revalidate W1's 2,939 catalog and 641 alias specimens across five decoder
  configurations from four lineages. Exact support covers 2,314 catalog and
  all 641 alias specimens; final classes and finite manual resolutions are
  recorded in IA64_COVERAGE.md, with zero unexplained disagreements.
- Add optional supplied-CFM validation, register mapping and selected frame
  effects without changing stateless decoding or existing structure layouts.
  NaT, privilege, PSR/RSC faults and RSE spill/fill remain execution-only.
- Add instruction-group dependency analysis over generated manual classes:
  explicit registers, AR/FPSR, PSR/CR, indirect/translation resources, CFM,
  DAHR and RSE Rule14 with seven hidden components for every member of the
  RSE reader and writer classes. Reports distinguish definite and possible
  hazards. Every nonempty report remains INCOMPLETE: a report without
  conflicts is not a dependency-free certificate.
- Check serialization along the supplied path, within and across groups: 51
  of the 57 nongroup rows (41 DATA, five INSTR, five special cases) against
  `srlz.d`, `srlz.i` and `rfi` placement, including predicated serializers.
  Reports carry the table semantics and a remedy (group boundary or
  serialization); an option adds advice records for a misplaced `srlz`.
- Treat a predicated short `br.cond`/`br.call`/`br.ret` as taken whenever its
  own writes occur, and a p0 short branch and `br.ia` as always ending their
  group. Let the caller mark a bundle as a join (predicate and index-register
  knowledge is dropped) or as a path start (nothing carries over).
- Add the incremental `cdisasm_ia64_dependency_session_*` API (create, append,
  supply, mark, rollback, destroy, with a probe flag); the batch function is
  a wrapper around a session.
- Accept known machine state (`cdisasm_ia64_dependency_state`: GR values and
  CFM.sor), supplied by the caller or derived from `movl`/`adds`/`addl` and
  `alloc` on the path, to prove or exclude indirect-index, region, UNAT-bit
  and rotating-register overlaps.
- Public dependency structures grew inside the unpublished 12.21.0 line:
  `cdisasm_ia64_dependency.remedy` (in existing padding) and trailing
  `flags`, `bundle_entry` and `state` members of
  `cdisasm_ia64_dependency_options`. Callers that zero-initialize the options
  stay source-compatible; no released ABI is affected.
- Not settled by the manuals and not evaluated: the CR[GPTA] register number,
  the CPUID row, CR[LID] write-after-write, the three CR[EOI]/CR[IVR] rows
  without a second instruction class and implementation-specific RSE state.
  Branch targets are not followed.
- Correct ignored-field masks, PSR immediate masks and br.ia predication;
  refine optional/native facilities and expose operand-aware CPUID requirements.
  Add checked shared alias expansion, enforce imm21 for generic MLX aliases,
  reject zero in unsigned decrement aliases and preserve the cmp4 2^32 endpoint.
  Existing form identities and canonical encodings remain stable.

Unpublished release candidate; version remains 12.21.0. Pairs with xxasm 0.9.0.

- Tighten IA-64 static operand decoding and assembly: enforce AR/CR namespaces,
  legal units, read-only writes and write-back base restrictions; refine IIB0/1
  native availability. Add checked nop.i/break.i MLX compatibility aliases.
  Stateful and dependency analysis are separate optional layers; static
  decoding remains unchanged.
- Add an experimental IA-64 complete-bundle decoder: 2,812 recipes across all
  123 inventoried formats, 485 aliases, 18 operand symbols, five profiles,
  and a public slot/cursor API.
  Generic decoding consumes 16 bytes and returns all logical instructions.
  An independent census covers 2,686 named forms. Exact formatting retains
  recipe identity and ignored bits; checked recipe/alias encoding and static
  operand/placement helpers are available. Manual review is complete; GNU
  witness coverage and hardware execution remain separate limits. See IA64_COVERAGE.md.
  xxasm 0.9.0 and CXAsm now consume these public recipes for IA-64 assembly,
  including exact selectors and explicit/automatic bundles.
- Correct PPC lswx destination/base/index legality while preserving documented
  601, embedded-core and POWER behavior. Strict GNU validation admits the
  reviewed Debian 2.47.50.20261120 banner with narrow existing predicates.
- Add 29 retro profiles across MOS65XX, Intel/Z80/SM83/eZ80 and M680X,
  with 6,900 public forms and 21,855 profile/form/state tuples. Preserve
  existing CPU/form identities and previously supported profile decoding.
- The base `6502` and `z80` profiles support optional undocumented opcodes.
  Their 105 NMOS and 1,076 Z80 additions are community-documented, not
  manufacturer-documented, with named references and two independent oracle
  lineages. Six Z80 ED cells and six repeated/ED-prefix chains remain excluded;
  two indexed-CB candidate entries are covered dispatch transitions.
- Remove the `6502-undoc`, `6510` and `z80-undoc` selections. To migrate,
  select `6502` or `z80` and set `CDISASM_MOS65XX_DECODE_UNDOCUMENTED` or
  `CDISASM_Z80_DECODE_UNDOCUMENTED` for the decode call. Both retired CPU IDs
  are reserved.
- R6 adds `65ce02`, `huc6280`, enhanced `hd6309`, `ez80` and `ez80-adl`.
  Support Z/base-page/word-relative forms, seven-byte block transfers,
  enhanced Motorola registers/indexing/TFM and explicit eZ80 16/24-bit modes
  with legal per-instruction width suffixes. HD6309 enhancements and HuC6280
  non-one-hot TAM/TMA masks are community-documented, not manufacturer-documented.
- Preserve explicit 65816/65802 E/M/X declarations, Intel or Zilog syntax on
  8080/8085, fixed family byte order, relative-address rules, BRK signatures
  (HuC6280 uses one byte), and exact opcode/postbyte selectors. Every encoder
  candidate is verified through the public catalog and typed decode-back.
- All 21,855 intended tuples have exact internal round trips: 393,194 byte
  comparisons with zero gaps or mismatches. External evidence remains separate.
  The earlier 9,703 documented tuples have 9,657 mnemonic witnesses plus 46
  raw-directive/two-decoder witnesses; R6 adds 490 MOS and 436 HD6309 nominal
  mnemonic witnesses. Its 4,598 distinct eZ80 mode/forms have 4,578 mnemonic
  witnesses plus 20 raw-directive/two-decoder witnesses.
- Raw-directive witnesses require retained mnemonic attempts, exact bytes
  emitted by an independent assembler, and two independent decoder lineages
  agreeing with the source and cdisasm on class, length and applicable operands.
  They receive no mnemonic-assembly credit and cannot replace catalog coverage.
- Retain explicit limits: 4510/45GS02, CPU12 factory TMP2/TMP3 controls and
  HCS12X/XGATE are unsupported; nonzero ignored 65CE02 AUG payloads lack exact
  external mnemonic witnesses; six HD6309 Capstone computed-PCR-target results
  remain nonexact. eZ80 includes the qualified F91 instruction set and a finite
  prefix grammar. Encoding checks make no execution, timing or peripheral claim.
- Add installed family components, static/shared and disabled-backend package
  checks, CXAsm processor/help integration and exact-byte CLI coverage. Runtime
  has no manual or oracle dependency. Existing PPC/SPU qualifications remain;
  retained PPC evidence is 43,891 exact, four equivalence-only and 62 unverified
  pairs.

## 12.20.0 — 2026-11-28

- Release exact MPC5777M `e200z425bn3` and `e200z710n3` profiles with
  xxasm 0.8.0: 678 LSP forms, ten manual LSP aliases, 32 scalar-EFP bindings,
  three MPU operations and 151 SPR records. Both cores use 32-bit VLE with
  BE instruction storage; data byte order remains independent. Existing
  profile contracts and public IDs are preserved.
- The shared catalog has 2,961 forms, 1,522 aliases, 46 profiles, 3,492 SPR
  records and 43,957 intended pairs in 117 configurations. Of 1,154 new
  pairs, 1,148 have exact independent witnesses. SPU remains a separate
  199-form architecture with 587 independently assembled pairs.
- Retain 43,853 exact assembly pairs, 40 ignored-field equivalences and
  64 unverified pairs. Strict completeness remains FAIL: all original 58
  gaps survive, with four new DNH and two signed-LSP-compare pairs. Vendor
  wrong-byte results, 55 permissive reserved-source acceptances and ten
  rejected LSP alias spellings remain classified separately.
- Close the optional M68K-disabled build defect, both missing M68K catalog
  samples, 96 MIPS audit dispositions and the MIPS16 RESTORE slow-case gap.
  Preserve typed PPC decode-back, M68K/ColdFire behavior and all other
  architecture regressions.
- Publish the current exact-core scope and remaining-source ledger.
  Numerical failures (18 historical plus 64 POWER10), seven privileged
  emulator failures and untested physical/native-Windows platforms remain
  explicit; encoding validation does not establish execution conformance.

## 12.19.0 — 2026-11-27

- Release the original-A2 additions with xxasm 0.7.0: zero-immediate `attn`,
  eight external-PID transfers and distinct XO371 `mftb`, plus QPX-owned
  AXUCR0 selector 976 read/write aliases. Preserve all prior IDs and profiles.
  Totals: 2,246 forms, 1,493 aliases, 44 profiles, 3,341 SPR records and
  42,803 intended pairs; all 80 added pairs have exact external witnesses.
- Preserve typed public-form encoding and fix provisional forward-symbol TBR
  selection without bypassing final validation. SPU remains 199 forms and
  587 independently assembled pairs in a separate architecture.
- Add pinned Ghidra evidence for 18 original `ehpriv` tuples; retain actual
  LLVM10 QPX assembly. PPC strict completeness remains FAIL: 42,705 exact,
  40 equivalence-only and 58 unverified. No decoder match substitutes for it.
- Reconcile finite numerical, privileged-QEMU and native-collector evidence.
  Preserve 18 historical and 64 POWER10 numerical failures, seven privileged
  model/case failures, FreeBSD UNKNOWN and the unsupported masked guest.
  No physical PPC or native Microsoft Windows execution is claimed.
- Refresh installed scope documents, CXAsm integration, Linux/MinGW/Wine
  publisher validation and native-Windows preparation; refresh retained MIPS
  evidence only after the final source freeze.

## 12.18.0 — 2026-11-24

- Release the PPC gap-closure inventory: 2,245 forms, 1,491 aliases, 44
  profiles and 3,340 finite SPR records. Preserve released identities and
  typed public form recipes; add 250 forms, 1,049 aliases and four profiles
  over12.17.0.
- Reconcile ISA3.1/3.1B/3.1C controls and server policies; audit finite
  implementation SPR inventories; add403GCX,460EX/EXr/GT, e6500 elemental
  sync, original-A2 watch controls and explicit POWER/POWER2 inventories.
- Add separate SPU decoder/formatter/public API:199 forms,31 aliases,
  three profiles and28 named channels, with fixed BE instruction storage.
  xxasm0.6.0 uses the same public recipes for verified SPU encoding.
- Add conservative Linux PPC native identification from process-visible
  auxv, with unknown fallbacks and no physical-host/PVR probing.
- Publish/install PPC and SPU coverage and remaining-gap documents.
  PPC independent assembly remains42,607 exact/40 equivalence-only/76
  unverified; strict completeness still fails. SPU has587 exact pair witnesses.
  Bounded QEMU evidence retains18 known numerical failures and establishes
  no physical-hardware or full numerical conformance.
