# cdisasm

A C11 disassembler for x86, ARM, MIPS, Motorola 68000, PowerPC, and SPU. It
returns structured instructions and can format them as text. Coverage varies
by CPU and instruction set.

Release **12.20.0** adds the exact MPC5777M `e200z425bn3` and `e200z710n3`
VLE profiles, LSP, scalar EFP and MPU forms. The PPC catalog has 2,961 forms
across 46 profiles; 64 independent-assembly pairs remain unverified. See
[PPC coverage and remaining gaps](PPC_COVERAGE.md) and
[SPU coverage](SPU_COVERAGE.md) for the finite supported scope.

```sh
cmake -S . -B build
cmake --build build --config Release
```

Link `cdisasm::cdisasm`. See the [public headers](include/cdisasm/) for the API
and supported CPU profiles.

License: [MIT](LICENSE). See [additional notices](LICENSES/) for generated data.
