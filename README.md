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

Independent GNU 2.40 catalog evidence is 2,314 exact / 2,939 attempts, with
625 unsupported witnesses; aliases are 639 exact / 641 attempts, with two
unsupported MLX spellings. There are zero unexplained differences. Complete
GNU witness coverage remains unavailable and does not block the manual
acceptance. Runtime state, dependency scheduling and hardware execution are
outside that acceptance; 9000/9100/9700 profiles are not advertised. The 2^64
unsigned compare-alias source endpoint exceeds the current operand API.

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

## Use

Link the CMake target `cdisasm::cdisasm`. The [public headers](include/cdisasm/) describe the API and CPU profiles. Consumers can use the `USE_ARCH_*` macros to check which architectures are enabled.

## License

[MIT](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) and [license files](LICENSES/) for generated data.
