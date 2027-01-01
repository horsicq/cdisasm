# cdisasm

cdisasm is a C11 disassembler. It returns structured instructions and can format them as text.

## Supported architectures

| Family | CMake option |
| --- | --- |
| x86 | `USE_ARCH_X86` |
| ARM | `USE_ARCH_ARM` |
| MIPS | `USE_ARCH_MIPS` |
| Motorola 68000 | `USE_ARCH_M68K` |
| PowerPC | `USE_ARCH_PPC` |
| SPU | `USE_ARCH_SPU` |
| MOS 6502 family | `USE_ARCH_MOS65XX` |
| Intel 8080/8085, Z80 and derivatives | `USE_ARCH_Z80` |
| Motorola and Hitachi 8/16-bit family | `USE_ARCH_M680X` |
| IA-64 | `USE_ARCH_IA64` |

IA-64 remains experimental. Full-scope static/manual acceptance under Round A
D1–D8 passes: all 123 formats, 2,812 recipes, 485 aliases and six cross-cutting
topics are reviewed; the 129-item ledger has zero pending entries. Profiles are
`ia64` (`ia64-sdm23`), `itanium`, `itanium2`, `itanium9300` and `itanium9500`.
Generic decoding returns a complete 16-byte bundle; logical slots use tags
+0/+1/+2, with MLX decoded once at slot 1. Native assembly coverage has 12,515
accepted profile/unit tuples and 2,180 unavailable rejections.

GNU source-to-byte assembly gives 2,314 exact / 2,939 catalog attempts and
639 exact / 641 alias attempts. W1 additionally decodes the emitted bytes with
GNU 2.40/2.47, yaxpeax-ia64, Ghidra-Rare and HP Ski: 2,314 catalog specimens
and all 641 alias specimens have complete exact external support. The final
catalog classes are 1,789 GNU exact, zero independent-only exact, 525
witness-disagreement/manual-resolved and 625 manual-only; aliases are 629 GNU
exact and 12 witness-disagreement/manual-resolved. There are zero unexplained
differences. The 625 manual-only entries and two GNU MLX source-spelling
rejections are separate limits; byte witnesses close both alias encoding gaps.
Complete external witness coverage remains unavailable and does not block
Round A manual acceptance. The 9000/9100/9700 profiles are not advertised;
the 2^64 unsigned compare-alias source endpoint exceeds the operand API.

The optional supplied-frame API checks CFM bounds, maps stacked/rotating
registers and applies selected frame effects from explicit caller state.
It does not infer a frame from stateless instruction bytes. NaT consumption,
privilege, PSR/RSC faults and RSE spill/fill execution remain execution-only;
no IA-64 hardware execution is claimed.

The additive IA-64 dependency API analyzes ordered decoded bundles, reporting
instruction pairs, resources, RAW/WAW/the PR63 WAR rule, and definite versus
possible violations. It evaluates explicit register accesses and all 32 AR
resource rows, including ten FPSR subresources and implicit frame-register
accesses, plus PSR/CR group-boundary rows from the generated 119-resource manual
inventory. Mask bits, FR banks and independent CR instances are checked.
DBR/IBR/PKR/PMC/PMD/RR group dependencies distinguish proved index overlap
from possible overlap; translation group resources and InService RAW are
also evaluated. All six CFM rows preserve rotating-operand and predicate
exceptions. DAHR RAW uses selected indices; its literal WAW row requires
boundaries even for differing direct targets. The RSE Rule14 model checks
shared hidden RNATBitIndex/ndirty/BspLoad/BOF/CFLE/StoreReg/LoadReg components
for every member of the RSE reader and writer classes: BSPSTORE writes,
BSP/BSPSTORE/RNAT moves, loadrs, flushrs, calls, returns, cover, rfi, br.ia and
a growing alloc. What an implementation does beyond the manual's descriptions
is implementation specific and not modeled. Known GR values and CFM.sor,
supplied by the caller or derived from movl/adds/addl and alloc on the path,
prove or exclude indirect-index, region, UNAT-bit and rotating-register
overlaps that are otherwise reported as possible. Serialization is checked along the supplied path, within and
across groups: 51 of the 57 literal nongroup rows (41 DATA, five INSTR and the
InService WAW, CR[TPR] Rule17, CR[EOI] WAW, CR[LID] RAW and PMC-to-PMD special
cases) are evaluated against srlz.d, srlz.i and rfi placement, including
predicated serializers. A stop never serializes. Each report carries its table semantics and a remedy (a group
boundary or a serialization); an option adds uncounted advice for a srlz that
shares its writer's group. The CR[GPTA] rows (no primary document gives the
register number), CPUID, CR[LID] WAW and the three
CR[EOI]/CR[IVR] rows without a second instruction class remain unevaluated.
A predicated short br.cond/br.call/br.ret is taken whenever its own writes
occur, so those writes never pair with later instructions of the same group;
with p0 it always ends its group. A bundle can be marked as a join (also
reached from elsewhere: predicate and index-register knowledge is dropped) or
as a path start (nothing carries over). The same analysis is available one
bundle at a time through `cdisasm_ia64_dependency_session_*`, with probe,
mark and rollback, at a cost independent of the path already supplied. Compiled classes preserve the literal tables with separately
cited instruction-page and resource-row corrections.
Every nonempty report explicitly returns
`CDISASM_IA64_DEP_INCOMPLETE`. See `cdisasm_ia64.h` for the supported rules,
predicate inputs, branch outcomes and remaining implicit-resource limitations.
xxasm automatic layout inserts stops for modeled hazards and mandatory leading
or trailing boundaries, including the stops a written srlz needs; it never
inserts a serialization instruction and reports an open requirement as a
warning. Explicit bundles preserve written bytes and expose
warnings or opt-in errors; this checking is not a dependency-free
certificate. Branch targets are not followed: the caller marks joins. Register
values that the path does not establish stay unknown unless the caller
supplies them. The dependency structures grew inside the unpublished 12.21.0
line (`remedy`, and the trailing `flags`, `bundle_entry` and `state` option
members); callers that zero-initialize the options stay source-compatible.
Two xxasm design decisions are open and not made in this release: whether
xxasm may insert `srlz` instructions (now it never does), and whether it gets
directives that restate predicate relations or register values after a label
(GNU has `.pred.rel` and `.reg.val`).

For CPU profiles, decoding behavior, coverage and known limitations, see
[architecture coverage](docs/architecture-coverage.md). Additional details are
available for [IA-64](IA64_COVERAGE.md), [PowerPC](PPC_COVERAGE.md) and
[SPU](SPU_COVERAGE.md).

## Build

```sh
cmake -S . -B build
cmake --build build --config Release
```

Set an architecture option to `OFF` to exclude it. For example, `-DUSE_ARCH_ARM=OFF` disables ARM. See the [build guide](docs/BUILD.md) for installation and configuration.

## Testing the source export

This export includes the Z80, M680X and IA64 tests, generators and validation
data. Enable testing in a standalone build. Python 3.10 or later is needed for
the Python checks. The following commands run the checks that do not need the
retro reference collection.

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --config Release
ctest --test-dir build -C Release -LE retro-reference --output-on-failure
```

The `retro-reference` label selects 11 additional Z80 and M680X checks.
They compare against specific Linux tools, libraries and manuals in
`~/.cache/retro-work`, or in the directory given with
`-DCDISASM_RETRO_WORK=<directory>`. See `tools/data/{z80,m680x}/sources.json` and
`validation/oracle_capabilities.json` under each architecture for the
relative paths and hashes. The M680X checks use the system Python with
Capstone bindings. With these dependencies installed, omit `-LE retro-reference`
to run the complete suite. A check whose
references are missing is skipped. Within a tool or manual list, a changed
file fails the check even if an earlier entry is missing. M680X also pins
manuals listed in `tools/data/m680x/validation/inventory.json` and checks
system Perl only after the required cached tools are present.

## Use

Link the CMake target `cdisasm::cdisasm`. The [public headers](include/cdisasm/) describe the API and CPU profiles. Consumers can use the `USE_ARCH_*` macros to check which architectures are enabled.

## License

[MIT](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) and [license files](LICENSES/) for generated data.
