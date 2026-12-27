# Experimental IA-64 coverage — cdisasm 12.21.0

**IA-64 full-scope static/manual acceptance under Round A D1–D8: PASS.**
The A0–A6 ledger has 129/129 completed items: 58 reviewed, 71 fixed and
**zero pending**. It covers all 123 formats, 2,812 recipes, 485 aliases and six
cross-cutting topics. The release rerun confirms all 123 independent format
comparisons and 2,812 recipes match descriptors and generated tables, with
zero mismatches or pending comparisons. All 485 independent alias mappings
also agree. This acceptance concerns static encoding and conditional native
profiles; it does not claim IA-64 hardware execution or publication approval.

| Item | Reviewed scope |
| --- | --- |
| Public profiles | ia64 (ia64-sdm23), itanium, itanium2, itanium9300, itanium9500 |
| Catalog | 2,812 recipes, 182 mnemonic roots, 485 aliases, 18 scoped symbols |
| Formats | A1–A10, I1–I30, M1–M52, F1–F16, B1–B10, X1–X5 |
| Independent named census | 2,686 named forms; zero missing/extra names |
| Recognition combinations | 2,939 form/unit; 14,060 form/profile; 14,695 form/profile/unit |
| Native assembly combinations | 12,515 accepted; 2,180 unavailable rejections |
| Templates | 24 legal, eight reserved; 16-byte little-endian bundles |

Primary sources are Intel SDM Rev 2.3 volumes 1–3, its specification update,
and the cited Itanium 2/9300/9500 references. Independent field transcriptions,
mechanical descriptor/generated-table comparisons and operand boundary tests
are retained in the private audit tools. Reserved fields are rejected; ignored
bits are accepted and preserved, and canonical encoding emits them as zero.
No external oracle tables or implementation code are included in runtime sources.

`USE_ARCH_IA64` defaults ON and exports `cdisasm::cdisasm_ia64` and
`cdisasm_ia64.h`. Generic decoding returns a complete `cdisasm_ia64_bundle`,
consuming 16 bytes; `cdisasm_instruction_size` returns the result structure size.
Logical tags are bundle+0/+1/+2; MLX is one operation at slot 1 with span 2.
Mode 0/64 is accepted; bundle addresses must be aligned. Invalid slots fail the
aggregate decode while architecture-specific results retain raw diagnostics.
The `_ex` formatters accept `CDISASM_IA64_FORMAT_EXACT`, adding
`.enc<ID>.w<HEX>.l<HEX>` to preserve form identity and ignored bits. The selector
cannot replace opcode or operand fields. xxasm validates these selectors and
decodes each emitted bundle.

Public recipe and alias encoders check representability and preserve output
words on failure. `cdisasm_ia64_alias_expand_values` shares checked operand
expansion between the public alias encoder and xxasm. TARGET/TAG inputs are
bundle-relative byte displacements.
Generic `break`, `nop` and `hint` take unsigned imm21, including MLX placement;
explicit `.x` forms take unsigned imm62. Unsigned decrement compare aliases
reject zero. `cmp4` unsigned source notation accepts the documented upper32
interval, including the 2^32 endpoint for `leu`/`gtu`; canonical operands stay
sign-extended imm8. The distinct 2^64 endpoint cannot be represented by the
`uint64_t` operand API or current assembler expressions. The documented
`nop.i`/`break.i` MLX compatibility aliases retain imm21. `hint.i` has no such
MLX exception (SDM3 Tables 2-16, 2-18 and Table 4-2 note a).

The shared operand checker enforces reviewed static relationships and register
namespaces. PSR immediates allow `0x3e` for `sum`/`rum` and `0xfee03e` for
`ssm`/`rsm` (SDM2 Table 3-2, pp2:24-27; SDM3 pp3:250,3:257).
PSR.L/UM register contents, privilege, NaT and state-dependent faults are
outside this static audit. Mixed FP register pairs may return NEEDS_STATE.
Placement checks cover units, slots, groups, stops and predicates. S1 supplies
optional caller-state frame checks and S2 adds dependency analysis that
reports modeled conflicts without certifying their absence,
as described below; neither changes the completed static acceptance scope.

Native masks express conditional applicability. `ld16`/`st16`/`cmp8xchg16`
require CPUID[4].ao, `brl` requires .lb, and M-unit AR.RUC accesses require .ru.
RUC and IIB apply to 9300/9500 profiles; ITO/IIB and vmsw additionally have
PAL-reported facilities. DAHR functionality applies to 9500; legacy hint/nop
behavior is distinct. Original Itanium decodes check branches and brl but
strict native assembly rejects operations needing OS-assisted recovery.
No query inspects a live target's CPUID, PAL configuration or execution state.
9000/9100/9700 profiles are not advertised.

Native `mov` to/from `msr[]` is not architecturally defined by the reviewed
manuals and is rejected. Legacy `brp.exit` and unsupported legacy `ifetch`
completers remain rejected: the primary manuals do not establish bit-identical
aliases to current forms. Current B10 `ifetch` retains its target/count syntax
and reviewed base-architecture profile availability.

W1 decoded **all 2,939 form/unit and 641 alias specimens produced by xxasm**
with five tool/version configurations from four implementation lineages.
Exact means the complete canonical instruction, including operands and
completers, after documented lossless presentation conversions.

| External decoder | Catalog exact / manual-resolved / unsupported | Alias exact / manual-resolved / unsupported |
| --- | --- | --- |
| GNU 2.40 | 2,314 / 391 / 234 | 641 / 0 / 0 |
| GNU 2.47 (same lineage) | 2,314 / 391 / 234 | 641 / 0 / 0 |
| yaxpeax-ia64 0.3.0 | 1,497 / 148 / 1,294 | 597 / 12 / 32 |
| Ghidra-Rare 1.1.0, SLEIGH via pypcode 4.1.0 | 2,305 / 400 / 234 | 641 / 0 / 0 |
| HP Ski 1.5.1 | 1,825 / 776 / 338 | 633 / 8 / 0 |

Every row has zero unexplained disagreements. No runtime correction was needed.
Official Ghidra currently has no IA-64 language; the tested current community
module is identified separately. GNU versions and repeated runs do not count
as independent lineages or additional unique specimens.

**625 catalog specimens remain manual-only**: 391 trace/prefetch spellings,
152 base-update hints and 82 paired-load/semaphore DAHR2 forms. None gains a
complete new witness. Ski preserves the numeric hint fields in 234 of these,
but unresolved numeric hint names are only partial structural evidence.
Legacy hint meanings, dropped fields and incomplete output earn no exact credit.
All five configurations tried are listed per specimen in the private ledger.

Final mutually exclusive classifications are **1,789 GNU exact, zero
independent-only exact, 525 witnesses disagree/manual-resolved, and 625
manual-only** for catalog entries; aliases are **629 GNU exact and 12
witnesses disagree/manual-resolved**. The disagreement class retains exact
support from GNU and the primary resolution of other decoders' disagreements.
Thus exact external support covers **2,314 catalog entries and all 641 aliases**.
The two legacy MLX aliases now have canonical nop.x/break.x byte witnesses;
this does not claim that external assemblers accept their .i source spellings.

The fresh GNU assembly differentials retain 2,314/2,939 catalog and 639/641
alias exact source-to-byte matches. The old GNU source-spelling gate still
fails on 625 catalog spellings and two MLX alias spellings. The W1 complete
byte-witness gate separately fails on 625 catalog entries and zero aliases.
Strict agreement passes; it never waives unexplained differences. Automatic
bundling retains its earlier 20 fixtures: 18 exact and two equivalent layouts.

Runtime builds use only published sources; manuals, tests and tools are private.
Remaining limits are 625 manual-only catalog specimens, two unsupported GNU
source alias spellings, the unsigned compare
alias source endpoint 2^64, unadvertised 9000/9100/9700 profiles and the unrecovered
9500/9700 manual revision 327132-002. Canonical signed-immediate forms represent
the underlying compare encodings. Runtime-state and dependency scheduling
checks remain outside Round A D4, rather than pending static audit entries.
S1 adds supplied-frame checks and S2 implements a group-dependency and
serialization checker; their remaining limits are recorded separately below. No IA-64 hardware
execution is claimed. Release validation does not authorize publication.
The exact A0–A6, R2, W1, S1, S2 and R3 counts and receipts are in
`private_docs/IA64_VB_PROGRESS.md`; the private completion ledger is
`tools/data/ia64/format_audit_ledger.json`. Per-specimen W1 evidence is retained in
`tools/data/ia64/witness_audit_w1.json`.


## S1: optional supplied-frame analysis

Default decoding, formatting, encoding recipes, form IDs and existing public
structure layouts remain unchanged. The additive `cdisasm_ia64_frame` API accepts
sof, sol, sor (register count, eight times the encoded field), rrb_gr, rrb_fr
and rrb_pr. `frame_validate`, `frame_map_register`, `check_frame`, and
`apply_frame` operate only when explicitly called; they do not infer a CFM
from stateless instruction bytes.

Per-operand reports identify stacked GRs outside sof and return register
rotation mappings, including GR memory bases/indirect indices and the qualifying
predicate. GR results are de-rotated indices within the current frame; absolute
RSE physical placement requires implementation-specific state. FR mappings cover
f32..f127 and PR mappings cover p16..p63. Whole predicate-file operands have no
single-register mapping and use the architecture's broadside semantics.
Mixed static/rotating FP load-pair bank checks use the supplied rrb_fr.

Alloc checks use its new frame for its destination, validate sof/sol/sor,
reject changing sor with nonzero rename bases, and check first-in-group placement
plus the restricted same-group followers from SDM1 section3.4.1. The caller
supplies template/boundary information and carries alloc_seen until a stop,
including across bundles. Missing required group information is reported.
Frame effects cover alloc, br.call/brl.call, normal br.ret, clrrrb[.pr], cover,
and br.ctop/br.cexit/br.wtop/br.wexit. Predicate results, loop rotation decisions
and a saved return frame are explicit inputs; unavailable state is reported,
never guessed. Loop rotation is distinct from branch-taken state.

The normalized context contract requires sof<=96, sol<=sof, sor<=sof and sor
a multiple of eight, active rrb_gr<sor, rrb_fr<96 and rrb_pr<48. With sor=0,
any seven-bit rrb_gr is retained. A rejected non-normalized context is an API
error, not a newly asserted architectural fault. Out-of-frame reads have
undefined results, whereas writes raise Illegal Operation (SDM1 section4.1.1
p1:48; SDM2 p2:192). Both are flagged conservatively without evaluating access
predicates. Sources also include SDM1 Table3-2 and sections4.1.2/4.5.1, and
SDM3 alloc/br/brl/clrrrb/ldfp semantics. Cached primary manuals retain their
original URL/SHA-256 manifests.

NaT consumption, privilege-level and PSR/RSC faults, and RSE spill/fill remain
execution semantics outside this optional analysis layer. Use the existing
placement API for non-alloc slot/stop requirements and the separate
S2 API for modeled group dependencies. No hardware execution is established.
The static Round A audit and the existing 625 manual-only external-witness gaps
are unchanged; S1 adds supplied-state coverage, not new opcode coverage.
The retained S1 campaign checks 4,579,680 cdisasm state vectors and 28,914 xxasm
state assertions. Its GNU differential has 1,222 base sources plus 29 numeric
references: 3,666 policy observations give 3,009 exact bundles, 220 matching
rejections and 437 cited differences, with zero unexplained outcomes. These
counts overlap ordinary suites and do not establish execution coverage.


## S2: instruction-group dependencies and serialization

Status: the S2 work is closed after eleven rounds. Everything the manuals
settle is evaluated: group rows, serialization rows, RSE Rule14 memberships,
joins and path starts, the incremental session API and known machine state.
What stays unevaluated is listed below and is not settled by the primary
documents. Reports stay INCOMPLETE by design, because register values, branch
targets and loop outcomes that the path does not establish are unknown.

Two design decisions for xxasm are open and are not made here:

- whether xxasm may insert `srlz` instructions (now it never does; it places
  the stops a written `srlz` needs and warns about the rest);
- whether xxasm gets directives that restate predicate relations or register
  values after a label (GNU has `.pred.rel` and `.reg.val`).

The public dependency structures grew during S2, inside the unpublished
12.21.0 / 0.9.0 line: `cdisasm_ia64_dependency.remedy` (in existing padding),
the trailing `flags`, `bundle_entry` and `state` members of
`cdisasm_ia64_dependency_options`, the new `cdisasm_ia64_dependency_state`
structure, the six `cdisasm_ia64_dependency_session_*` functions and
`xxasm_diagnostic.semantics`. Callers that zero-initialize the options stay
source-compatible. No released ABI is affected.

`cdisasm_ia64_analyze_dependencies` is an additive analysis over decoded bundle
records. It reports each modeled instruction pair/resource/index/kind once,
with separate definite and possible counts. Stops delimit groups; caller-supplied
taken short branches end groups and skip remaining slots in their bundle. The
PR63 WAR rule still requires an actual stop. `brl`, checks and `rfi` do not end
groups without a stop (SDM1 section3.4 p1:40). A predicated short `br.cond`,
`br.call` or `br.ret` is taken exactly when its qualifying predicate is true,
so its predicated writes never pair with a later instruction of the same group:
that instruction executes in the group only on fall-through (SDM1 section3.4
p1:40, SDM3 section5.3.1 p3:374). `brl` and the loop branches are excluded.

The independently transcribed SDM3 Chapter5 and effective SDM-U tables contain
119 resource rows/ranges, 198 RAW rows, 139 WAW rows, one WAR row, 258 instruction
classes, 17 numbered rules and eight special instruction rules. Generated tables
are under `src/ia64/generated/`; no primary PDF or external oracle is a runtime
dependency. The compiler parses all class expressions and dependency-row sides,
retaining numbered-rule conditions and unresolved primary selectors explicitly.
Eight separately cited instruction-page class refinements correct DAHR selectors,
omitted multiply/lfetch GR accesses, compare FR effects, DAHR/rum predication
and unpredicated ifetch membership. Two resource-local IIB row refinements
select the explicitly encoded CR without affecting IIB class use on PSR.ic.
The literal transcription remains unchanged. GPTA has no numeric selector: no
primary document assigns the register number (SDM2 Table3-3 pp2:29-30 lists
CR9-15 as reserved; the name occurs only in the SDM-U dependency tables and
SDM2 Table11-58). The compiled programs contain 678 nodes and 266 form sets.
All 32 PSR field masks are independently sourced from SDM2 Table3-2.
Compilation and transcription coverage do not imply complete resource evaluation.

Current evaluation covers explicit GR/FR/PR/BR/AR accesses, load/store address
updates (including M12 floating-point load pairs), check-load result forwarding
(excluding updated bases), branch BR/PR
bypasses, masked PR writes, unconditional and parallel compare writes,
complementary-predicate proofs, selected frame effects, and possible UNAT-bit
overlaps. All 32 AR resource rows now use compiled row matches, including
implicit BSP/BSPSTORE/RNAT/RSC accesses, independent K0-K7 and ignored-AR
instances, PFS call/move exceptions and the reserved no-writer row. Whole-UNAT
accesses necessarily overlap; two spill/fill accesses retain possible overlap
without their address bits. The ten FPSR resources include
status controls and flags, traps, and reserved bits. The evaluator preserves
parallel arithmetic flag accumulation, symmetric clear/write WAW conflicts,
all-fsetc sf0-controls reads and all-fchkf sf0-flags reads. No-op fsetc masks do
not waive the table dependency. Known entry predicates and symmetric disjoint masks
are optional; compare pairs establish disjointness and subsequent writes to a
member invalidate it. Predicate relationships survive unrelated writes.
The compiled unpredicatable class governs resource guards, including alloc and
br.ia; an encoded qp field alone does not establish semantic predication.

PSR and CR group-boundary rows now use the same matcher, preserving split WAW
columns and separating `implied` from `impliedF`. Rules7-10 handle immediate
PSR masks, low/high FR access and modified flags, and banked GR operands; Rule1
keeps IIB and LRR instances independent. The rum/sum PSR.sp exception checks
bit2. CR data/instruction/special serialization is not satisfied by stops; see
the serialization paragraph below.
The two GPTA rows stay pending and never match; the register number is not
guessed.

DBR/IBR/PKR/PMC/PMD/RR group rows now use the compiled expressions and
Rules3/6, with a cited generated index-selector table. Rule3 selects bits7:0
of the index GR's value; Rule6 selects bits63:61. The analyzer proves overlap
for identical unchanged index GRs and treats different or redefined GRs as
possible overlap. Writes, CFM effects and PSR.bn changes invalidate affected
identity proofs. Only r0 establishes a numeric index (zero); other values are
not inferred. Unknown numeric indices are reported as UINT32_MAX, even when
overlap is proved. PKR's same-instance writer is also a RAW reader; its
unequal-instance DATA requirement (Rule4) is a serialization row.

The DTC, DTC_LIMIT, DTR, ITC, ITC_LIMIT and ITR group rows preserve asymmetric
RAW and symmetric WAW rules. The two InService RAW group rows are included;
its special WAW and EOI-to-IVR DATA requirements are serialization rows. Direct API tests
exercise these rules independently of instruction placement constraints.

Serialization (SDM2 section3.2 pp2:17-19; SDM3 section5.2 and Table5-1
pp3:371-374) is evaluated along the supplied instruction path, within and across
groups. Writers of a DATA/INSTR row stay in flight across stops and taken
branches until a serialization executes: `srlz.d` must be in a later group than
the writer and may share the reader's group; `srlz.i` and `rfi` need the writer,
the serialization and the reader in three groups and also serialize data.
`srlz.d`/`srlz.i` are predicated (SDM3 p3:249): a serializer with an unresolved
qualifier discharges a requirement only when that qualifier is the unchanged
qualifier of the writer or of the reader; otherwise the report becomes possible.
Of the 57 nongroup rows, 51 are evaluated: 41 DATA, five INSTR and five special
cases. InService WAW (SDM2 sections5.8.3.2-5.8.3.4 pp2:123-124) needs data
serialization from an IVR read to the next IVR read or EOI write and from an
EOI write to the next IVR read. Two EOI writes are reported as possible, both
as InService WAW and as CR[EOI] WAW: section5.8.3.4 asks for serialization
before "a given point" at which the in-service indication must be cleared and
does not name a second EOI as such a point. CR[TPR] Rule17 applies when `ssm`
sets PSR.i, PSR.pp or PSR.up and is possible for `mov psr.l`. A CR[LID] read
after a CR[LID] write is definite (SDM2 section3.3.3 p2:29). A PMD read after
a PMC write is possible (SDM2 section7.2.1 p2:158: the affected PMD is not
known statically). PKR Rule4 excludes a read through the same proven
index and is possible for other selectors; RR Rule6 is possible because the
region comes from address bits. Reports carry the table semantics and a remedy:
`CDISASM_IA64_DEP_REMEDY_GROUP` when a boundary before the reader suffices (a
`srlz.i` already precedes it), otherwise `CDISASM_IA64_DEP_REMEDY_SERIALIZE`.
`CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE` adds uncounted
`CDISASM_IA64_DEP_SERIALIZER` records for a `srlz` that shares a group with an
in-flight writer. The in-flight history holds 256 writers; the oldest is
dropped first. For one pair at most the 256 newest `srlz.d` and the 256 newest
`srlz.i`/`rfi` are examined; if older ones exist and none examined discharges
the requirement, the report is possible. Not evaluated: the CR[GPTA] DATA row
(no register number in any primary document),
the implementation-specific CPUID row, CR[LID] WAW (several in-flight writers
are allowed, SDM2 section3.2.3 p2:19), the CR[EOI] RAW, CR[IVR] RAW and
CR[IVR] WAW rows (no second instruction class in the tables), memory ordering
and interruptions.

A p0 short `br.cond`/`br.call`/`br.ret` is always taken (PR0 is one, SDM1
section3.1.4 p1:26): it ends its group and the rest of its bundle is not on the
path, with or without a supplied outcome. `options.bundle_entry` marks how a
bundle is entered. `CDISASM_IA64_DEP_APPEND_JOIN` (also reached from elsewhere,
for example a label) drops predicate values, predicate relations and
index-register identities, so proofs resting on them become possible; the
group and the in-flight writers of the supplied path remain, because groups are
dynamic (SDM1 section3.4 p1:39). `CDISASM_IA64_DEP_APPEND_START` (not reached
from the previous bundle) also ends the group and drops the in-flight writers.
The first bundle of an interruption handler is such a start: an interruption
performs an implicit instruction serialization (SDM2 section3.2.2 p2:18). A
label on slot 1 or 2 of a braced bundle is not a join: branch targets are
bundle addresses, and only `rfi` with IPSR.ri resumes at a slot, after an
interruption whose handler restores the interrupted state.
`cdisasm_ia64_dependency_session_create/append/mark/rollback/destroy` run the
same analysis one bundle at a time; `CDISASM_IA64_DEP_APPEND_PROBE` analyzes a
candidate bundle without keeping it. The batch function is a wrapper around a
session, and the tests replay every batch scenario through one.

CFM uses all six compiled rows, preserving alloc-to-reader forwarding and
keeping Rule2 local to modulo-branch readers. Fixed rotating FR/PR accesses
are definite; a GR32+ access remains possible without CFM.sor and is decided
when sor is known (supplied, or set by an alloc on the path). PR-file transfers
use only their qualifier for Rule2. Unconditional predicate writes and their
predicated sources have separate guards, including false-qualifier cases.

DAHR RAW selects the encoded M50 target or dynamic M43 index. r0 proves index
zero; unknown dynamic indices produce possible per-index overlaps. Implicit
whole-file accesses cover all eight indices. The WAW row has no Rule1: under
the literal SDM-U Table5-3 p277 and section5.3 p265, it reports all eight indices
even for differing M50 targets. This dependency requirement is distinct from
the M50 operation's selected payload write; GNU applies a narrower rule.
Ordinary WAR remains allowed.

Known machine state sharpens reports that are otherwise possible.
`cdisasm_ia64_dependency_state` (in the options, or
`cdisasm_ia64_dependency_session_supply` before a bundle) gives GR values and
CFM.sor. A GR value selects the indirect register (DBR/IBR/PKR/PMC/PMD/DAHR
bits 7:0, RR bits 63:61), the region of a memory operand for RR and the UNAT
bit of `st8.spill`/`ld8.fill` (address bits 8:3): equal selections prove the
overlap, different ones exclude it, and PKR Rule4 becomes definite or absent.
The analyzer derives values itself from an executed `movl` and from
`adds`/`addl` whose source is r0 or known, and takes CFM.sor from `alloc`. A
value is dropped when its register may be written or renamed, CFM.sor at any
other frame change, and everything at a join or path start.

RSE Rule14 matches positive hidden-component memberships for every member of
the rse-readers and rse-writers classes: mov-to-BSPSTORE, loadrs, flushrs,
br.call/brl.call, br.ret, cover, rfi, alloc, mov-from-BSP, mov-from-BSPSTORE,
the RNAT moves and br.ia. Seven hidden components
(RNATBitIndex, ndirty, BspLoad, BOF, CFLE, StoreReg and LoadReg) select the
proven common reads/writes, including all 64 canonical call/return recipes.
Authority is SDM2 Table6-1/figure6-3 pp2:135-137, sections6.5.4-6.9 pp2:142-146,
the SDM3 instruction/helper descriptions, and Rule14 p3:388. Multiple matching
components produce one public RSE diagnostic per pair/kind at index zero.
Flushrs has no unconditional BspLoad write because Table6-5 footnote b is
implementation-specific; loadrs does not acquire a CFLE write. No ndirty read
is inferred for calls/cover. rfi restores a frame as a return does and, on the
IA-32 path, empties the dirty and clean partitions (SDM3 pp3:237,286): it
reads BOF, BspLoad and ndirty and writes BOF, CFLE, ndirty, BspLoad and
LoadReg. An alloc with a
nonzero encoded frame size tests the partition sizes and may issue mandatory
RSE stores (SDM3 pp3:16-17, Table3-1 p3:287): it reads StoreReg and ndirty
and writes StoreReg, ndirty and
RNATBitIndex; a zero-size alloc cannot grow and has no membership.
mov-from-BSP reads ndirty and BOF (BSP is BSPSTORE plus the dirty partition,
SDM2 section6.5.3 p2:141), mov-from-BSPSTORE reads StoreReg and RNATBitIndex
(Table6-1 p2:135), the RNAT moves read RNATBitIndex (p2:140), and br.ia reads
ndirty and writes BspLoad and LoadReg (SDM3 p3:26). Two members that share no
component are not reported. Anything an implementation does beyond these
descriptions is implementation specific by Rule14 itself and is not modeled.
br.ia is taken unconditionally (SDM3 br p3:21) and ends its group like a p0
short branch.

Every nonempty report has `CDISASM_IA64_DEP_INCOMPLETE`; `unsupported` currently
counts all analyzed instructions because complete implicit-resource effects are
not evaluated. The literal inventory has 57 nongroup rows: 42 DATA, five INSTR,
nine SC and one implementation-specific; 51 are evaluated as serialization
requirements and six are not. Stops do not satisfy these requirements.
Not settled by the manuals: the GPTA register number, the CPUID row, the three
CR[EOI]/CR[IVR] rows without a second instruction class, CR[LID]
write-after-write and implementation-specific RSE state. Values of registers
that the path does not establish stay unknown. Analysis follows
the supplied linear path: it does not follow branch targets (the caller marks
joins and path starts), and loop branches and `brl` keep their conservative
same-group accesses. The S2-11 behaviour matrix
(`private_docs/IA64_DEPENDENCY_MATRIX.md`) lists every resource, row, class,
numbered rule and special rule with its outcome and test evidence: of the 338
rows, 226 are group rows, 46 DATA/INSTR serialization rows, five resolved and
one unevaluated special case, 53 state no dependency, four name no instruction
on one side, two are the GPTA rows and one is the PR63 stop row. Exhaustive
legal stop sequences remain unproved. Cost is linear in path length for a bounded
number of in-flight writers (measured to 80,000 instructions). A report with no modeled conflicts is not a
dependency-free certificate. Encoding/form identities and all Round A
static/manual acceptance remain unchanged.

xxasm uses this API: automatic layout inserts stops for modeled hazards and
all 42 forms carrying the existing mandatory trailing-stop requirement, plus
leading boundaries for the three GROUP_FIRST forms (alloc/loadrs/flushrs).
Automatic layout never inserts a serialization instruction. It places the
stops a written `srlz.d`/`srlz.i` needs and reports any other open
serialization requirement as a warning (or an error with the option below);
`xxasm_diagnostic.semantics` distinguishes these from stop-fixable conflicts.
A known-taken p0 short branch or `rfi` between two source lines ends the
listing path for serialization reports. A label is a join: what was learned
about predicates and index registers above it is not used below it. xxasm
analyzes each emitted bundle once through the session API.
Previously accepted, conflict-free byte fixtures remain unchanged. Padding nops
participate in dependency analysis; a conflict can require an immediate stop
after the preceding source instruction. An immutable explicit prefix whose
padding would conflict must supply its own trailing stop. `.explicit`
and braced bundles preserve written stops and expose diagnostics through the
new per-call callback APIs. Both CLIs print warnings by default and
support `--ia64-dependency-error`. The original xxasm entry points retain their
silent successful-call contract; use the callback APIs to collect warnings.

The retained S2-11 checks cover 7,229 dependency scenarios / 256,047 API checks
(7,209 scenarios replayed through the incremental session), 8,486 assembler
integration checks, and seven RSE components selecting 88 forms including all
64 call/return recipes. S2-11 instrumentation positively exercised every
group row that the row programs decide and all 51 evaluated serialization
rows, each reported and discharged; every resource with an evaluated row is
reported at least once in the tests.
These are bounded behavior checks, not complete architectural coverage.
The finite GNU differential has 2,685 sources / 5,369 completed observations:
3,090 normalized matches, 2,279 cited differences and zero unexplained results.
Practical catalog pairs cover 2,187 forms / 4,374 observations: 4,195 matches,
179 cited differences and zero unexplained results. Combined totals are 4,872
sources / 9,743 observations / 7,285 matches / 2,458 cited differences. GNU
`.auto` inserts serialization instructions and ignores written stops; those
observations are cited policy differences, not matches. The one
unavailable PR63 automatic-mode GNU observation receives no oracle credit and
makes the complete gate fail: GNU 2.40 `.auto` does not terminate on any
PR63 branch-reader followed by a modulo-scheduled branch in one group (nine
variants tried, up to 60 seconds), so no automatic-mode witness exists for
that row. Catalog pairs exclude only the 625 forms without an exact GNU
encoding witness; target/tag forms name a label after the pair and forms
without a register input are probed through their qualifying predicate or one
implicit resource.
Matches compare normalized resources, confidence and stop placement, not
necessarily identical padding or complete bundle bytes.

Execution-only checks remain NaT consumption, privilege and PSR/RSC fault
behavior, actual register contents and RSE spill/fill. S1 can analyze explicitly
supplied frame state; S2 can report its modeled dependencies. Neither executes
IA-64 instructions, validates live CPUID/PAL facilities or proves all dynamic
faults absent. The separate xxemul compatibility tests exercise its implemented
subset and do not establish IA-64 hardware coverage.
