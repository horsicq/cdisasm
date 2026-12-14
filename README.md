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

IA-64 support is experimental and incomplete. For CPU profiles, decoding behavior, coverage and known limitations, see [architecture coverage](docs/architecture-coverage.md). Additional details are available for [PowerPC](PPC_COVERAGE.md) and [SPU](SPU_COVERAGE.md).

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
