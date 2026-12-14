# cdisasm

A C11 disassembler for x86, ARM, MIPS, Motorola 68000, PowerPC, SPU, MOS 6502, Z80, and Motorola 8/16-bit families. It
returns structured instructions and can format them as text. Coverage varies
by CPU and instruction set.

Unpublished version **12.21.0** includes the MOS65XX, Intel/Z80/SM83/eZ80 and
Motorola/Hitachi 8/16-bit backends. R6 adds `65ce02`, `huc6280`, `hd6309`,
`ez80` and `ez80-adl`. The optional NMOS 6502 and Z80 opcodes and the enhanced
HD6309 instructions are community-documented. Public catalogs supply both decoding and xxasm
encoding; runtime has no dependency on manuals or external oracles.
The family sections below describe supported scope and exclusions.
Existing PowerPC and SPU profiles are unchanged. Retained PPC evidence has
43,891 exact pairs, four equivalence-only pairs and 62 unverified pairs; see
[PPC coverage and remaining gaps](PPC_COVERAGE.md) and
[SPU coverage](SPU_COVERAGE.md).

```sh
cmake -S . -B build
cmake --build build --config Release
```

Link `cdisasm::cdisasm`. See the [public headers](include/cdisasm/) for the API
and supported CPU profiles.

License: [MIT](LICENSE). See [additional notices](LICENSES/) for generated data.

### Selecting architectures

Each decoder has a CMake switch named `USE_ARCH_<FAMILY>`. The family names
are `X86`, `ARM`, `MIPS`, `M68K`, `PPC`, `SPU`, `MOS65XX`, `Z80` and `M680X`.
For example, `-DUSE_ARCH_ARM=OFF` omits ARM. Consumers linking
`cdisasm::cdisasm` can test the corresponding numeric macros in C or C++.

### MOS 6502 family

`USE_ARCH_MOS65XX` builds the separate MOS backend and the installed
`cdisasm::cdisasm_mos65xx` target (`mos65xx` package component). Public typed
forms in `cdisasm_mos65xx.h` supply both decoding and xxasm encoding. Profiles
are documented `6502`, common `65c02`, `r65c02`, `w65c02s`, `65816`, `65802`, `65ce02` and `huc6280`.
The common CMOS profile excludes vendor bit operations and WDC WAI/STP;
Rockwell and WDC inventories remain distinct. The `6502` profile decodes
documented opcodes by default. Set `CDISASM_MOS65XX_DECODE_UNDOCUMENTED` in
`flags.bitmap[0]` to include all 105 community-documented NMOS opcodes,
including JAM and unstable encodings. 65CE02 adds Z/base-page/word-relative forms;
HuC6280 adds mapper, port, test and seven-byte block-transfer instructions.
4510 and 45GS02 remain separate, unsupported extensions.

Classic profiles use mode16; 65816/65802 use logical mode24 (mode0 selects
the profile default). 65802 computes logical bank addresses like65816 but
has only16 physical address pins. All operand bytes are little endian.
Zero decode flags select emulation with eight-bit M/X widths. Architecture
flags `CDISASM_MOS65XX_DECODE_NATIVE`, `_M16` and `_X16` declare the current
state; M16/X16 require native mode. Decoding never tracks state between calls.
Results preserve encoded offsets without inventing unknown D/DBR/index values.

BRK consumes its signature/padding byte, including on 6502, so a lone BRK
opcode is truncated. HuC6280 instead uses the manual-defined one-byte BRK.
65816/65802 relative targets wrap within the 16-bit program bank; 65CE02
word-relative branches use the instruction address plus two as their PC base.
Both formatter modes retain `z:/a:/f:` address qualifiers;
`CDISASM_MOS65XX_FORMAT_EXACT_ENCODING` adds `.opXX` selectors for duplicate
NOP, JAM, ANC and SBC encodings. These xxasm extensions
preserve every byte. The result's status distinguishes empty, truncated,
invalid, unsupported and bad-argument cases; checked generic decode preserves
an output whose size or CPU group is invalid. Encoding tests establish no
processor execution or cycle-accuracy claim.

The MOS catalog contains 516 forms, 186 semantic names and 210 instruction
alias entries. All 4,101 profile/state/opcode tuples have exact xxasm round
trips. Every one of the 490 new 65CE02/HuC6280 opcode/profile tuples has an
exact independent mnemonic assembly witness. Non-one-hot TAM/TMA masks are
community-documented, not manufacturer-documented; all 512 raw controls have
ASL and MAME agreement. The six earlier documented profiles retain 3,315
independent mnemonic witnesses; 40 WDC reserved-NOP tuples use independent raw-data assembly plus Capstone
and MAME decoding against the manufacturer table. All 105 added NMOS cells
are transcribed from groepaz, "NMOS 6510 Unintended Opcodes - No More Secrets"
v1.0 (2025), and agree with at least two independent oracles. Instability is
a hardware property; encoding support makes no execution guarantee. The 35
NMOS duplicate cells without exact mnemonic output retain two independent
decoder witnesses. Nonzero ignored 65CE02 AUG payloads have internal exact
round trips and MAME decoding, without exact external mnemonic assembly credit.
Development tools and reports are not runtime dependencies or published inputs.

### Intel, Z80, SM83 and eZ80 family

The Z80-family backend (`USE_ARCH_Z80`) provides separate documented Z80,
Intel 8080/8085, Z180, Hitachi HD64180 and Sharp SM83 (Game Boy) profiles.
These profiles use little-endian operands and data, with 16-bit logical
addresses. The public catalog retains prefix pages and indexed-CB byte order. Documented profiles
reject ignored/repeated DD/FD prefixes. Set `CDISASM_Z80_DECODE_UNDOCUMENTED`
in `flags.bitmap[0]` on the `z80` profile to include its community-documented
opcodes and single ignored DD/FD prefixes. Repeated prefixes and DD/FD before
ED remain outside its finite grammar. Truncated supported prefixes report `TRUNCATED`.
Formatting defaults to Zilog syntax; `CDISASM_Z80_FORMAT_INTEL_MNEMONICS` is an
explicit 8080/8085-only choice. `CDISASM_Z80_FORMAT_EXACT_ENCODING` preserves
form selection for exact reassembly. SM83 STOP consumes its documented `10 00`.
The optional Z80 opcodes follow Young/Wilmans, "The Undocumented Z80
Documented" v0.93 (2012). The flag adds
1,076 candidate cells with two independent oracle witnesses: index-register
halves, SLL/SL1, indexed-CB copies and BIT aliases, flag-only IN, OUT (C),0,
qualified ED mirrors/NOPs and single ignored prefixes. Of the 1,090 candidate
entries, two are covered indexed-CB dispatch transitions; six prefix chains
are out of scope, and ED5D/6D/7D/77/7F/FE lack two agreeing witnesses and remain
excluded. The separate `ez80` and `ez80-adl` profiles implement Zilog
UM0077 instructions in 16-bit and 24-bit ADL modes, with per-instruction
`.sis/.lis/.sil/.lil` width prefixes. Mode0 selects the profile default.
Short encoded addresses preserve their width; MBASE-dependent logical targets
are flagged explicitly and do not set TARGET_KNOWN. The profile includes the
F91-specific LD I,HL / LD HL,I forms. Mixed-width immediate JP is rejected
where UM0077 prohibits it. Repeated mode/index prefixes are outside the finite
eZ80 grammar; the F91-specific transfers are not promised on earlier derivatives.
All 3,150 earlier documented tuples are independently witnessed: 3,144 by
mnemonic assembly and six ED63/ED6B tuples by raw-data assembly plus MAME/GNU decoding.
The eight profiles contain 5,014 public forms: 1,832 earlier forms and 3,182
eZ80 forms. The earlier 4,924 tuples plus 9,196 eZ80 profile/mode/form tuples
all round-trip. Independent eZ80 validation covers 4,598 distinct mode/forms:
4,578 exact mnemonic witnesses and 20 raw-data/two-decoder witnesses.

### Motorola and Hitachi 8/16-bit family

The Motorola 8/16-bit backend (`USE_ARCH_M680X`) provides separate `6800`,
`6801`, `6803`, `hd6301`, `hd6303`, `6805`, `68hc05`, `68hc08`, `68hcs08`,
`6809`, `hd6309`, `68hc11` and `68hc12` profiles. Use the installed
`cdisasm::cdisasm_m680x` target and `m680x` package component; typed public
forms and operand recipes are in `cdisasm_m680x.h`. Logical code addresses
are 16 bits, and encoded multibyte operands are big endian. Mode zero selects
16 bits. The redundant big-endian decode flag is accepted; unknown flags in
all eight words are rejected.

Each profile retains its own opcode pages and addressing rules. Results
preserve direct-page offsets, register lists, indexed displacement widths,
indirection, updates and control postbytes. Unknown DP or index-register
values do not become fabricated effective addresses. The exact formatter
(`CDISASM_M680X_FORMAT_EXACT_ENCODING`) emits `.opXX` and `.pbXX` selectors
for byte-preserving reassembly. Empty, truncated, invalid, unsupported and
bad-argument results remain distinct.

HD6309 enhanced instructions use the named Burke and Simpson/DeKok
community references plus independent oracle corroboration. They are
community-documented, not manufacturer-documented. Their encodings apply
in emulation and native execution modes, so no artificial decoding-mode
restriction is imposed. The CPU12 profile uses original 68HC12 MOVE
PC-relative rules; it does not include HCS12X or XGATE. Manufacturer-reserved
factory TMP2/TMP3 transfer controls report `UNSUPPORTED`. HC11 TEST has a
documented encoding but requires hardware test mode for execution. Encoding
and oracle checks make no processor execution or timing claim.

### Retro coverage inventory

| Family | Profiles | Public forms | Profile/form/state tuples | Exact byte round trips |
| --- | ---: | ---: | ---: | ---: |
| MOS65XX | 8 | 516 | 4,101 | 57,414 |
| Intel/Z80/SM83/eZ80 | 8 | 5,014 | 14,120 | 140,168 |
| M680X | 13 | 1,370 | 3,634 | 195,612 |
| Total | 29 | 6,900 | 21,855 | 393,194 |

The retained R6 audits sample every intended tuple and reach every form, with
zero internal gaps or mismatches. Readable semantic round trips total 326,589
and are counted separately. External witnesses remain separate from these
shared-catalog tests. The earlier 9,703 documented tuples retain 9,657
mnemonic and 46 raw-data/two-decoder witnesses. R6 adds 490 MOS mnemonic
witnesses, 436 HD6309 nominal mnemonic witnesses, and the distinct eZ80
mode/form evidence above. The 6502 and Z80 flags add 1,181 community
opcode cells. HD6309 additionally checks 5,888 control candidates: 4,445 legal
and 1,443 invalid. Of the legal controls, 4,439 have exact two-lineage results;
six retain a narrowly classified Capstone computed-target defect while both
decoders agree on the encoding, operand form, displacement and length.
M680X nominal witnesses comprise 3,632 ASL, one GNU HC11 TEST and one HSW12
HC12 WAVR.

The raw-directive witness rule retains unsuccessful mnemonic attempts, then
requires an independent assembler to emit the exact bytes and two independent
decoder lineages to agree with the source and cdisasm on instruction class,
length and applicable operands. The 46 earlier documented tuples and 20
distinct eZ80 mode/forms meet this rule. Such evidence is labeled
`raw_directive_two_decoders`, never `mnemonic_exact`; it cannot replace
implemented forms, typed decode-back or exact internal round trips. GNU as
and objdump count as one lineage, as do ca65 and da65.

Capstone 5.0.7 covers MOS/M680X; MAME, da65 and z80dasm provide secondary
decoding. Strict validation retains narrow manual-cited differences and fails
unexplained results. External text decoders do not expose every typed field.
The three architecture options default ON and publish separate CMake
components; disabling a family removes its API/processor availability.
Manufacturer manuals and validation tools remain unpublished. The Nintendo
manual used for SM83 is a public mirror with historic confidentiality markings
and unverified release status; the PDF is retained only in the research cache.


### Experimental IA-64 decoder (incomplete)

`USE_ARCH_IA64` defaults ON and exports `cdisasm::cdisasm_ia64` and
`cdisasm_ia64.h`. The current catalog contains 2,812 recipes across all
123 format numbers in the SDM Rev2.3 and specification-update summaries,
plus 485 public alias recipes and 18 scoped operand symbols. An independent
named census reconciles 2,686 named forms into those recipe partitions. Full
operand relationships, reserved fields and native processor availability still
need audit; named-form coverage does not establish full P1 acceptance.
The exposed five profile names (`ia64`/`ia64-sdm23`, `itanium`, `itanium2`,
`itanium9300`, `itanium9500`) describe the implemented subset only. A matching
encoding is distinct from native implementation; `brl` records original
Itanium's lack of native support, and DAHR writes record legacy nop behavior.

Generic decoding returns a complete `cdisasm_ia64_bundle` and consumes16 bytes.
`cdisasm_instruction_size` returns the size of that result structure. The
separate slot/cursor API emits an MLX operation once, at slot1 with span2;
slot2 is a continuation. Instruction storage is little endian; mode0/64 are
accepted and no decode flags are defined. Addresses must be bundle-aligned;
unaligned host buffers are safe. Reserved templates and partially unsupported
bundles return failure while preserving available diagnostics and raw bits.
Logical address tags are bundle+0/+1/+2, independently of oracle display offsets.
Canonical formatting preserves templates and stops. The additive `_ex`
formatters accept `CDISASM_IA64_FORMAT_EXACT`, retaining form identity and
ignored bits using `.enc<ID>.w<HEX>.l<HEX>` after the mnemonic. The selector
contains only ignored bits, never raw opcode or operand replacements. xxasm 0.9.0 parses and validates this selector. Public recipes remain provisional pending the
full inventory and legality audit.

Checked alias expansion rejects truncating inputs and preserves outputs on
failure. Public placement requirements and `cdisasm_ia64_check_placement`
cover static unit/slot/group/stop constraints; they do not insert stops or
perform dependency analysis.

Implemented-catalog checks cover 2,939 GNU form/unit fixtures: 2,314 exact
complete-bundle matches and 625 narrowly classified unsupported update-hint
spellings. Unsupported witnesses do not earn independent coverage. The 485
public aliases have 641 GNU form/unit attempts: 639 exact and two
manual-backed unsupported MLX spellings (nop.i/break.i). Full-scope strict
validation intentionally fails while the manual inventory/profile audit is
incomplete; `--catalog-only` requests agreement on the implemented catalog.
All manuals, generators, tests and external oracles are development-only;
runtime builds require only the published source tree.

The full local coverage ledger is `IA64_COVERAGE.md` (installed when present).
xxasm 0.9.0 and CXAsm provide IA-64 assembly over the accepted catalog, with
explicit/automatic bundles, labels, exact selectors and typed decode-back.
Stops must be written explicitly; no dependency scheduling is performed.

DAHR-aware memory hints advertise native availability in the architecture and
9500 profiles, based on the 9500 processor reference. Earlier locality-hint
behavior is separate. Common native masks remain incompletely audited.

Checked direct recipe encoding preserves outputs on failure and rejects field
truncation. Public operand checks cover seven reviewed rule categories across
1,936 recipes; zero issue bits do not certify the remaining legality conditions.
Mixed static/rotating FP pairs can require runtime register-stack state.

Reviewed static operand violations now fail decoding while preserving diagnostics.
AR/CR moves enforce reserved/read-only indices and legal units; ignored AR48–63
and AR112–127 remain legal on both units. Write-back bases reject r0. The
operand-sensitive native-profile query gates CR.IIB0/1 to the architecture,
9300 and 9500 profiles. Runtime-dependent faults remain outside static checks.
GNU 2.47 also rejects all 625 unsupported catalog witnesses; no new witness
credit is claimed. See IA64_COVERAGE.md for Q1's bounded legality evidence.

Release scope rechecked on 2026-12-14: the Q1 catalog and static legality
corrections above remain the implemented scope. The complete per-form and
native-profile audits, 625 GNU form witnesses and two MLX alias witnesses
remain open; later VB operand completion does not close IA-64 gaps.
