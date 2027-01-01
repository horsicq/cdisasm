cmake_minimum_required(VERSION 3.16)

set(_cdisasm_version_header
    "${CMAKE_CURRENT_SOURCE_DIR}/include/cdisasm/cdisasm_version.h")
foreach(_cdisasm_version_part IN ITEMS MAJOR MINOR PATCH)
    file(STRINGS
        "${_cdisasm_version_header}"
        _cdisasm_version_line
        REGEX
            "^#define CDISASM_VERSION_${_cdisasm_version_part} [0-9]+$")
    if(NOT _cdisasm_version_line)
        message(FATAL_ERROR
            "Missing numeric CDISASM_VERSION_${_cdisasm_version_part} in "
            "${_cdisasm_version_header}")
    endif()
    string(REGEX REPLACE
        "^#define CDISASM_VERSION_${_cdisasm_version_part} ([0-9]+)$"
        "\\1"
        CDISASM_VERSION_${_cdisasm_version_part}
        "${_cdisasm_version_line}")
endforeach()
set(_cdisasm_project_version
    "${CDISASM_VERSION_MAJOR}.${CDISASM_VERSION_MINOR}.${CDISASM_VERSION_PATCH}")

project(
    cdisasm
    VERSION "${_cdisasm_project_version}"
    DESCRIPTION "Standalone structured disassembler library in C"
    LANGUAGES C)

foreach(_cdisasm_version_part IN ITEMS MAJOR MINOR PATCH)
    if(PROJECT_VERSION_${_cdisasm_version_part} GREATER 255)
        message(FATAL_ERROR
            "cdisasm version components must fit the packed 8-bit runtime "
            "version: ${PROJECT_VERSION}")
    endif()
endforeach()

unset(_cdisasm_project_version)
unset(_cdisasm_version_header)
unset(_cdisasm_version_line)
unset(_cdisasm_version_part)

include(GNUInstallDirs)

# Release exports may contain just the library or a subset of the architecture
# tests. Only enable the full development suite and global generation checks
# when their common entry points are present.
set(_cdisasm_has_tests OFF)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_common.c")
    set(_cdisasm_has_tests ON)
    include(CTest)
endif()

set(_cdisasm_has_examples OFF)
if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/examples")
    set(_cdisasm_has_examples ON)
endif()

set(_cdisasm_has_fuzzers OFF)
if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/fuzz")
    set(_cdisasm_has_fuzzers ON)
endif()

set(_cdisasm_has_tools OFF)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/check_arm_recipe_opcodes.py")
    set(_cdisasm_has_tools ON)
endif()

set(_cdisasm_is_top_level OFF)
if("${CMAKE_CURRENT_SOURCE_DIR}" STREQUAL "${CMAKE_SOURCE_DIR}")
    set(_cdisasm_is_top_level ON)
endif()

if(_cdisasm_is_top_level)
    option(BUILD_SHARED_LIBS "Build cdisasm as a shared library" ON)
    set(CDISASM_BUILD_SHARED_LIBS "${BUILD_SHARED_LIBS}")
else()
    set(_cdisasm_shared_default ON)
    if(DEFINED BUILD_SHARED_LIBS)
        set(_cdisasm_shared_default "${BUILD_SHARED_LIBS}")
    endif()
    option(
        CDISASM_BUILD_SHARED_LIBS
        "Build the embedded cdisasm target as a shared library"
        "${_cdisasm_shared_default}")
    unset(_cdisasm_shared_default)
endif()

option(USE_ARCH_X86 "Build the x86 decoder" ON)
option(USE_ARCH_ARM "Build the ARM decoder" ON)
option(USE_ARCH_MIPS "Build the MIPS decoder" ON)
option(USE_ARCH_M68K "Build the Motorola 68000-family decoder" ON)
option(USE_ARCH_PPC "Build the PowerPC decoder" ON)
option(USE_ARCH_SPU "Build the separate SPU decoder" ON)
option(USE_ARCH_MOS65XX "Build the MOS 6502/65C02/65C816 decoder" ON)
option(USE_ARCH_Z80 "Build the Intel 8080/8085, Z80/Z180 and SM83 decoder" ON)
option(USE_ARCH_M680X "Build the Motorola 6800/6805/6809/68HC11/CPU12 family decoder" ON)
option(USE_ARCH_IA64 "Build the Intel Itanium IA-64 decoder" ON)
option(USE_ARCH_XGATE "Build the NXP XGATE decoder" ON)
option(USE_ARCH_TIC6X "Build the TI TMS320C6000 (C62x/C64x/C64x+/C67x/C67x+/C674x) decoder" ON)
option(USE_ARCH_TIC54X "Build the TI TMS320C54x decoder" ON)
option(USE_ARCH_TIC4X "Build the TI TMS320C3x/C4x decoder" ON)
option(USE_ARCH_S12Z "Build the NXP S12Z (CPU12Z) decoder" ON)
option(USE_ARCH_OR1K "Build the OpenRISC 1000 (or1k/or1knd) decoder" ON)
option(USE_ARCH_MICROBLAZE "Build the Xilinx MicroBlaze decoder" ON)
option(USE_ARCH_M32C "Build the Renesas M16C / M32C decoder" ON)
option(USE_ARCH_CSKY "Build the C-SKY (CK510/CK610 V1, CK801-CK860 V2) decoder" ON)
option(USE_ARCH_ARC "Build the Synopsys ARC (ARC600/ARC601/ARC700, ARCv2 EM/HS) decoder" ON)
option(USE_ARCH_Z8000 "Build the Zilog Z8000 (Z8001/Z8002) decoder" ON)
option(USE_ARCH_XTENSA "Build the Xtensa decoder" ON)
option(USE_ARCH_XCORE "Build the XCore decoder" ON)
option(USE_ARCH_VE "Build the NEC SX-Aurora VE decoder" ON)
option(USE_ARCH_VAX "Build the DEC VAX decoder" ON)
option(USE_ARCH_V850 "Build the Renesas/NEC V850 (V850/V850E/V850E2/V850E2V3/V850E3V5) decoder" ON)
option(USE_ARCH_TRICORE "Build the Infineon TriCore decoder" ON)
option(USE_ARCH_SPARC "Build the SPARC (V8/V9) decoder" ON)
option(USE_ARCH_SH "Build the SuperH (SH-1..SH-4A, SH-2A, SH-DSP) decoder" ON)
option(USE_ARCH_RX "Build the Renesas RX (RXv1/RXv2/RXv3) decoder" ON)
option(USE_ARCH_RL78 "Build the Renesas RL78 (G10/G13/G14) decoder" ON)
option(USE_ARCH_PDP11 "Build the DEC PDP-11 decoder" ON)
option(USE_ARCH_NS32K "Build the National Semiconductor NS32000 (NS32032/NS32332/NS32532) decoder" ON)
option(USE_ARCH_MSP430 "Build the TI MSP430 decoder" ON)
option(USE_ARCH_MCS51 "Build the Intel MCS-51 (8051/8052) decoder" ON)
option(USE_ARCH_M32R "Build the Renesas M32R (M32R/M32RX/M32R2) decoder" ON)
option(USE_ARCH_LANAI "Build the Lanai decoder" ON)
option(USE_ARCH_HPPA "Build the HP PA-RISC (1.0, 1.1, 2.0, 2.0W) decoder" ON)
option(USE_ARCH_HEXAGON "Build the Qualcomm Hexagon (QDSP6, HVX) decoder" ON)
option(USE_ARCH_H8300 "Build the Renesas H8/300 family (H8/300, H8/300H, H8S, H8SX) decoder" ON)
option(USE_ARCH_CRIS "Build the Axis CRIS (v0-v10, CRISv32) decoder" ON)
option(USE_ARCH_AVR "Build the Microchip AVR decoder" ON)
option(USE_ARCH_AMDGPU "Build the AMDGPU (GCN/CDNA/RDNA) decoder" ON)
option(USE_ARCH_ALPHA "Build the DEC Alpha decoder" ON)
option(USE_ARCH_LOONGARCH "Build the LoongArch (LA64/LA32) decoder" ON)
option(USE_ARCH_S390X "Build the IBM z/Architecture (s390x) decoder" ON)
option(USE_ARCH_RISCV "Build the RISC-V decoder" ON)
option(USE_DISASM_FORMAT "Build instruction formatting into cdisasm" ON)
option(USE_EXTRA_OPCODES "Build extended opcode coverage into cdisasm" ON)
option(USE_MIPS_ALLEGREX_UNVERIFIED "Build opt-in Allegrex source syntax with unknown physical effects" OFF)
if(_cdisasm_has_examples)
    option(CDISASM_BUILD_EXAMPLES "Build the cdisasm command-line example" ON)
else()
    set(CDISASM_BUILD_EXAMPLES OFF)
endif()
if(_cdisasm_has_fuzzers)
    option(CDISASM_BUILD_FUZZERS "Build the Clang libFuzzer harness" OFF)
else()
    set(CDISASM_BUILD_FUZZERS OFF)
endif()

set(_cdisasm_verify_generated_default OFF)
if(_cdisasm_is_top_level AND BUILD_TESTING AND _cdisasm_has_tools)
    set(_cdisasm_verify_generated_default ON)
endif()
if(_cdisasm_has_tools)
    option(
        CDISASM_VERIFY_GENERATED
        "Verify checked-in generated-source invariants while building and testing"
        ${_cdisasm_verify_generated_default})
else()
    set(CDISASM_VERIFY_GENERATED OFF)
endif()
unset(_cdisasm_verify_generated_default)
set(
    CDISASM_ARM_AARCHMRS_ROOT
    ""
    CACHE PATH
    "Pinned AARCHMRS checkout used by the optional full ARM freshness check")
set(
    CDISASM_XED_DEC
    ""
    CACHE FILEPATH
    "Pinned xed-dec executable used by the optional exact x86 witness check")
set(
    CDISASM_XED
    ""
    CACHE FILEPATH
    "Pinned xed executable used by the optional exact x86 formatter check")
if(NOT "${CDISASM_XED_DEC}" STREQUAL ""
        AND NOT EXISTS "${CDISASM_XED_DEC}")
    message(FATAL_ERROR
        "CDISASM_XED_DEC was set but does not exist: ${CDISASM_XED_DEC}")
endif()
if(NOT "${CDISASM_XED}" STREQUAL ""
        AND NOT EXISTS "${CDISASM_XED}")
    message(FATAL_ERROR
        "CDISASM_XED was set but does not exist: ${CDISASM_XED}")
endif()

if(CDISASM_VERIFY_GENERATED)
    find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
endif()

# Cache BOOL entries preserve the spelling supplied by a caller (for example,
# TRUE or 1).  Public package metadata and the install-variant fingerprint must
# not treat those equivalent spellings as different ABIs, so serialize every
# requested feature and the physical linkage through canonical ON/OFF values.
foreach(_cdisasm_boolean IN ITEMS
        USE_ARCH_X86
        USE_ARCH_ARM
        USE_ARCH_MIPS
        USE_ARCH_M68K
        USE_ARCH_PPC
        USE_ARCH_SPU
        USE_ARCH_MOS65XX
        USE_ARCH_Z80
        USE_ARCH_M680X
        USE_ARCH_IA64
        USE_ARCH_XGATE
        USE_ARCH_TIC6X
        USE_ARCH_TIC54X
        USE_ARCH_TIC4X
        USE_ARCH_S12Z
        USE_ARCH_OR1K
        USE_ARCH_MICROBLAZE
        USE_ARCH_M32C
        USE_ARCH_CSKY
        USE_ARCH_ARC
        USE_ARCH_Z8000
        USE_ARCH_XTENSA
        USE_ARCH_XCORE
        USE_ARCH_VE
        USE_ARCH_VAX
        USE_ARCH_V850
        USE_ARCH_TRICORE
        USE_ARCH_SPARC
        USE_ARCH_SH
        USE_ARCH_RX
        USE_ARCH_RL78
        USE_ARCH_PDP11
        USE_ARCH_NS32K
        USE_ARCH_MSP430
        USE_ARCH_MCS51
        USE_ARCH_M32R
        USE_ARCH_LANAI
        USE_ARCH_HPPA
        USE_ARCH_HEXAGON
        USE_ARCH_H8300
        USE_ARCH_CRIS
        USE_ARCH_AVR
        USE_ARCH_AMDGPU
        USE_ARCH_ALPHA
        USE_ARCH_LOONGARCH
        USE_ARCH_S390X
        USE_ARCH_RISCV
        USE_DISASM_FORMAT
        USE_EXTRA_OPCODES
        USE_MIPS_ALLEGREX_UNVERIFIED
        CDISASM_BUILD_SHARED_LIBS)
    if(${_cdisasm_boolean})
        set(CDISASM_NORMALIZED_${_cdisasm_boolean} ON)
    else()
        set(CDISASM_NORMALIZED_${_cdisasm_boolean} OFF)
    endif()
endforeach()
unset(_cdisasm_boolean)

include(cmake/cdisasm_mips_families.cmake)

set(CDISASM_EFFECTIVE_USE_DISASM_FORMAT OFF)
if(CDISASM_NORMALIZED_USE_DISASM_FORMAT
        AND (CDISASM_NORMALIZED_USE_ARCH_X86
            OR CDISASM_NORMALIZED_USE_ARCH_ARM
            OR CDISASM_NORMALIZED_USE_ARCH_MIPS
            OR CDISASM_NORMALIZED_USE_ARCH_M68K
            OR CDISASM_NORMALIZED_USE_ARCH_PPC
            OR CDISASM_NORMALIZED_USE_ARCH_SPU
            OR CDISASM_NORMALIZED_USE_ARCH_MOS65XX
            OR CDISASM_NORMALIZED_USE_ARCH_Z80
            OR CDISASM_NORMALIZED_USE_ARCH_M680X
            OR CDISASM_NORMALIZED_USE_ARCH_IA64
            OR CDISASM_NORMALIZED_USE_ARCH_RISCV
            OR CDISASM_NORMALIZED_USE_ARCH_S390X
            OR CDISASM_NORMALIZED_USE_ARCH_LOONGARCH
            OR CDISASM_NORMALIZED_USE_ARCH_ALPHA
            OR CDISASM_NORMALIZED_USE_ARCH_AMDGPU
            OR CDISASM_NORMALIZED_USE_ARCH_AVR
            OR CDISASM_NORMALIZED_USE_ARCH_CRIS
            OR CDISASM_NORMALIZED_USE_ARCH_H8300
            OR CDISASM_NORMALIZED_USE_ARCH_HEXAGON
            OR CDISASM_NORMALIZED_USE_ARCH_HPPA
            OR CDISASM_NORMALIZED_USE_ARCH_LANAI
            OR CDISASM_NORMALIZED_USE_ARCH_M32R
            OR CDISASM_NORMALIZED_USE_ARCH_MCS51
            OR CDISASM_NORMALIZED_USE_ARCH_MSP430
            OR CDISASM_NORMALIZED_USE_ARCH_NS32K
            OR CDISASM_NORMALIZED_USE_ARCH_PDP11
            OR CDISASM_NORMALIZED_USE_ARCH_RL78
            OR CDISASM_NORMALIZED_USE_ARCH_RX
            OR CDISASM_NORMALIZED_USE_ARCH_SH
            OR CDISASM_NORMALIZED_USE_ARCH_SPARC
            OR CDISASM_NORMALIZED_USE_ARCH_TRICORE
            OR CDISASM_NORMALIZED_USE_ARCH_V850
            OR CDISASM_NORMALIZED_USE_ARCH_VAX
            OR CDISASM_NORMALIZED_USE_ARCH_VE
            OR CDISASM_NORMALIZED_USE_ARCH_XCORE
            OR CDISASM_NORMALIZED_USE_ARCH_XTENSA
            OR CDISASM_NORMALIZED_USE_ARCH_Z8000
            OR CDISASM_NORMALIZED_USE_ARCH_ARC
            OR CDISASM_NORMALIZED_USE_ARCH_CSKY
            OR CDISASM_NORMALIZED_USE_ARCH_M32C
            OR CDISASM_NORMALIZED_USE_ARCH_MICROBLAZE
            OR CDISASM_NORMALIZED_USE_ARCH_OR1K
            OR CDISASM_NORMALIZED_USE_ARCH_S12Z
            OR CDISASM_NORMALIZED_USE_ARCH_TIC4X
            OR CDISASM_NORMALIZED_USE_ARCH_TIC54X
            OR CDISASM_NORMALIZED_USE_ARCH_TIC6X
            OR CDISASM_NORMALIZED_USE_ARCH_XGATE))
    set(CDISASM_EFFECTIVE_USE_DISASM_FORMAT ON)
endif()

set(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES OFF)
if(CDISASM_NORMALIZED_USE_EXTRA_OPCODES
        AND (CDISASM_NORMALIZED_USE_ARCH_X86
            OR CDISASM_NORMALIZED_USE_ARCH_ARM
            OR CDISASM_NORMALIZED_USE_ARCH_MIPS))
    set(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES ON)
endif()

set(CDISASM_EFFECTIVE_USE_MIPS_ALLEGREX_UNVERIFIED OFF)
if(CDISASM_NORMALIZED_USE_MIPS_ALLEGREX_UNVERIFIED
        AND CDISASM_NORMALIZED_USE_ARCH_MIPS
        AND CDISASM_EFFECTIVE_USE_EXTRA_OPCODES
        AND CDISASM_EFFECTIVE_USE_MIPS_ALLEGREX)
    set(CDISASM_EFFECTIVE_USE_MIPS_ALLEGREX_UNVERIFIED ON)
endif()

set(_cdisasm_package_tests_default OFF)
if(_cdisasm_has_tests
        AND "${CMAKE_CURRENT_SOURCE_DIR}" STREQUAL "${CMAKE_SOURCE_DIR}")
    set(_cdisasm_package_tests_default ON)
endif()
if(_cdisasm_has_tests)
    option(
        CDISASM_BUILD_PACKAGE_TESTS
        "Run the isolated shared/static package feature matrix"
        ${_cdisasm_package_tests_default})
else()
    set(CDISASM_BUILD_PACKAGE_TESTS OFF)
endif()
unset(_cdisasm_package_tests_default)

set(_cdisasm_generated_include_dir
    "${CMAKE_CURRENT_BINARY_DIR}/generated/include")
file(MAKE_DIRECTORY "${_cdisasm_generated_include_dir}/cdisasm")
set(CDISASM_CONFIG_USE_ARCH_X86 ${CDISASM_NORMALIZED_USE_ARCH_X86})
set(CDISASM_CONFIG_USE_ARCH_ARM ${CDISASM_NORMALIZED_USE_ARCH_ARM})
set(CDISASM_CONFIG_USE_ARCH_MIPS ${CDISASM_NORMALIZED_USE_ARCH_MIPS})
set(CDISASM_CONFIG_USE_ARCH_M68K ${CDISASM_NORMALIZED_USE_ARCH_M68K})
set(CDISASM_CONFIG_USE_ARCH_PPC ${CDISASM_NORMALIZED_USE_ARCH_PPC})
set(CDISASM_CONFIG_USE_ARCH_SPU ${CDISASM_NORMALIZED_USE_ARCH_SPU})
set(CDISASM_CONFIG_USE_ARCH_MOS65XX ${CDISASM_NORMALIZED_USE_ARCH_MOS65XX})
set(CDISASM_CONFIG_USE_ARCH_Z80 ${CDISASM_NORMALIZED_USE_ARCH_Z80})
set(CDISASM_CONFIG_USE_ARCH_M680X ${CDISASM_NORMALIZED_USE_ARCH_M680X})
set(CDISASM_CONFIG_USE_ARCH_IA64 ${CDISASM_NORMALIZED_USE_ARCH_IA64})
set(CDISASM_CONFIG_USE_ARCH_XGATE ${CDISASM_NORMALIZED_USE_ARCH_XGATE})
set(CDISASM_CONFIG_USE_ARCH_TIC6X ${CDISASM_NORMALIZED_USE_ARCH_TIC6X})
set(CDISASM_CONFIG_USE_ARCH_TIC54X ${CDISASM_NORMALIZED_USE_ARCH_TIC54X})
set(CDISASM_CONFIG_USE_ARCH_TIC4X ${CDISASM_NORMALIZED_USE_ARCH_TIC4X})
set(CDISASM_CONFIG_USE_ARCH_S12Z ${CDISASM_NORMALIZED_USE_ARCH_S12Z})
set(CDISASM_CONFIG_USE_ARCH_OR1K ${CDISASM_NORMALIZED_USE_ARCH_OR1K})
set(CDISASM_CONFIG_USE_ARCH_MICROBLAZE ${CDISASM_NORMALIZED_USE_ARCH_MICROBLAZE})
set(CDISASM_CONFIG_USE_ARCH_M32C ${CDISASM_NORMALIZED_USE_ARCH_M32C})
set(CDISASM_CONFIG_USE_ARCH_CSKY ${CDISASM_NORMALIZED_USE_ARCH_CSKY})
set(CDISASM_CONFIG_USE_ARCH_ARC ${CDISASM_NORMALIZED_USE_ARCH_ARC})
set(CDISASM_CONFIG_USE_ARCH_Z8000 ${CDISASM_NORMALIZED_USE_ARCH_Z8000})
set(CDISASM_CONFIG_USE_ARCH_XTENSA ${CDISASM_NORMALIZED_USE_ARCH_XTENSA})
set(CDISASM_CONFIG_USE_ARCH_XCORE ${CDISASM_NORMALIZED_USE_ARCH_XCORE})
set(CDISASM_CONFIG_USE_ARCH_VE ${CDISASM_NORMALIZED_USE_ARCH_VE})
set(CDISASM_CONFIG_USE_ARCH_VAX ${CDISASM_NORMALIZED_USE_ARCH_VAX})
set(CDISASM_CONFIG_USE_ARCH_V850 ${CDISASM_NORMALIZED_USE_ARCH_V850})
set(CDISASM_CONFIG_USE_ARCH_TRICORE ${CDISASM_NORMALIZED_USE_ARCH_TRICORE})
set(CDISASM_CONFIG_USE_ARCH_SPARC ${CDISASM_NORMALIZED_USE_ARCH_SPARC})
set(CDISASM_CONFIG_USE_ARCH_SH ${CDISASM_NORMALIZED_USE_ARCH_SH})
set(CDISASM_CONFIG_USE_ARCH_RX ${CDISASM_NORMALIZED_USE_ARCH_RX})
set(CDISASM_CONFIG_USE_ARCH_RL78 ${CDISASM_NORMALIZED_USE_ARCH_RL78})
set(CDISASM_CONFIG_USE_ARCH_PDP11 ${CDISASM_NORMALIZED_USE_ARCH_PDP11})
set(CDISASM_CONFIG_USE_ARCH_NS32K ${CDISASM_NORMALIZED_USE_ARCH_NS32K})
set(CDISASM_CONFIG_USE_ARCH_MSP430 ${CDISASM_NORMALIZED_USE_ARCH_MSP430})
set(CDISASM_CONFIG_USE_ARCH_MCS51 ${CDISASM_NORMALIZED_USE_ARCH_MCS51})
set(CDISASM_CONFIG_USE_ARCH_M32R ${CDISASM_NORMALIZED_USE_ARCH_M32R})
set(CDISASM_CONFIG_USE_ARCH_LANAI ${CDISASM_NORMALIZED_USE_ARCH_LANAI})
set(CDISASM_CONFIG_USE_ARCH_HPPA ${CDISASM_NORMALIZED_USE_ARCH_HPPA})
set(CDISASM_CONFIG_USE_ARCH_HEXAGON ${CDISASM_NORMALIZED_USE_ARCH_HEXAGON})
set(CDISASM_CONFIG_USE_ARCH_H8300 ${CDISASM_NORMALIZED_USE_ARCH_H8300})
set(CDISASM_CONFIG_USE_ARCH_CRIS ${CDISASM_NORMALIZED_USE_ARCH_CRIS})
set(CDISASM_CONFIG_USE_ARCH_AVR ${CDISASM_NORMALIZED_USE_ARCH_AVR})
set(CDISASM_CONFIG_USE_ARCH_AMDGPU ${CDISASM_NORMALIZED_USE_ARCH_AMDGPU})
set(CDISASM_CONFIG_USE_ARCH_ALPHA ${CDISASM_NORMALIZED_USE_ARCH_ALPHA})
set(CDISASM_CONFIG_USE_ARCH_LOONGARCH ${CDISASM_NORMALIZED_USE_ARCH_LOONGARCH})
set(CDISASM_CONFIG_USE_ARCH_S390X ${CDISASM_NORMALIZED_USE_ARCH_S390X})
set(CDISASM_CONFIG_USE_ARCH_RISCV ${CDISASM_NORMALIZED_USE_ARCH_RISCV})
set(CDISASM_CONFIG_USE_DISASM_FORMAT
    ${CDISASM_EFFECTIVE_USE_DISASM_FORMAT})
set(CDISASM_CONFIG_USE_EXTRA_OPCODES
    ${CDISASM_EFFECTIVE_USE_EXTRA_OPCODES})
set(CDISASM_CONFIG_USE_MIPS_ALLEGREX_UNVERIFIED
    ${CDISASM_EFFECTIVE_USE_MIPS_ALLEGREX_UNVERIFIED})
configure_file(
    cmake/cdisasm_config.h.in
    "${_cdisasm_generated_include_dir}/cdisasm/cdisasm_config.h")
unset(CDISASM_CONFIG_USE_ARCH_X86)
unset(CDISASM_CONFIG_USE_ARCH_ARM)
unset(CDISASM_CONFIG_USE_ARCH_MIPS)
unset(CDISASM_CONFIG_USE_ARCH_M68K)
unset(CDISASM_CONFIG_USE_ARCH_PPC)
unset(CDISASM_CONFIG_USE_ARCH_SPU)
unset(CDISASM_CONFIG_USE_ARCH_MOS65XX)
unset(CDISASM_CONFIG_USE_ARCH_Z80)
unset(CDISASM_CONFIG_USE_ARCH_M680X)
unset(CDISASM_CONFIG_USE_ARCH_IA64)
unset(CDISASM_CONFIG_USE_ARCH_XGATE)
unset(CDISASM_CONFIG_USE_ARCH_TIC6X)
unset(CDISASM_CONFIG_USE_ARCH_TIC54X)
unset(CDISASM_CONFIG_USE_ARCH_TIC4X)
unset(CDISASM_CONFIG_USE_ARCH_S12Z)
unset(CDISASM_CONFIG_USE_ARCH_OR1K)
unset(CDISASM_CONFIG_USE_ARCH_MICROBLAZE)
unset(CDISASM_CONFIG_USE_ARCH_M32C)
unset(CDISASM_CONFIG_USE_ARCH_CSKY)
unset(CDISASM_CONFIG_USE_ARCH_ARC)
unset(CDISASM_CONFIG_USE_ARCH_Z8000)
unset(CDISASM_CONFIG_USE_ARCH_XTENSA)
unset(CDISASM_CONFIG_USE_ARCH_XCORE)
unset(CDISASM_CONFIG_USE_ARCH_VE)
unset(CDISASM_CONFIG_USE_ARCH_VAX)
unset(CDISASM_CONFIG_USE_ARCH_V850)
unset(CDISASM_CONFIG_USE_ARCH_TRICORE)
unset(CDISASM_CONFIG_USE_ARCH_SPARC)
unset(CDISASM_CONFIG_USE_ARCH_SH)
unset(CDISASM_CONFIG_USE_ARCH_RX)
unset(CDISASM_CONFIG_USE_ARCH_RL78)
unset(CDISASM_CONFIG_USE_ARCH_PDP11)
unset(CDISASM_CONFIG_USE_ARCH_NS32K)
unset(CDISASM_CONFIG_USE_ARCH_MSP430)
unset(CDISASM_CONFIG_USE_ARCH_MCS51)
unset(CDISASM_CONFIG_USE_ARCH_M32R)
unset(CDISASM_CONFIG_USE_ARCH_LANAI)
unset(CDISASM_CONFIG_USE_ARCH_HPPA)
unset(CDISASM_CONFIG_USE_ARCH_HEXAGON)
unset(CDISASM_CONFIG_USE_ARCH_H8300)
unset(CDISASM_CONFIG_USE_ARCH_CRIS)
unset(CDISASM_CONFIG_USE_ARCH_AVR)
unset(CDISASM_CONFIG_USE_ARCH_AMDGPU)
unset(CDISASM_CONFIG_USE_ARCH_ALPHA)
unset(CDISASM_CONFIG_USE_ARCH_LOONGARCH)
unset(CDISASM_CONFIG_USE_ARCH_S390X)
unset(CDISASM_CONFIG_USE_ARCH_RISCV)
unset(CDISASM_CONFIG_USE_DISASM_FORMAT)
unset(CDISASM_CONFIG_USE_EXTRA_OPCODES)
unset(CDISASM_CONFIG_USE_MIPS_ALLEGREX_UNVERIFIED)

set(
    CDISASM_FUZZ_SANITIZERS
    "address,undefined"
    CACHE STRING
    "Additional sanitizers for fuzz targets (comma-separated, or empty)")

function(cdisasm_configure_library target)
    target_compile_features(${target} PRIVATE c_std_11)
    if(CDISASM_BUILD_SHARED_LIBS)
        target_compile_definitions(${target} PRIVATE CDISASM_BUILDING_LIBRARY)
    else()
        # This must be public: installed CMake consumers on Windows must select
        # normal declarations rather than __declspec(dllimport).
        target_compile_definitions(${target} PUBLIC CDISASM_STATIC)
    endif()
    target_include_directories(
        ${target}
        PUBLIC
            "$<BUILD_INTERFACE:${_cdisasm_generated_include_dir}>"
            "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
            "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")

    set_target_properties(
        ${target}
        PROPERTIES
            C_STANDARD 11
            C_STANDARD_REQUIRED YES
            C_EXTENSIONS NO
            C_VISIBILITY_PRESET hidden)

    if(CDISASM_BUILD_SHARED_LIBS)
        set_target_properties(
            ${target}
            PROPERTIES
                VERSION "${PROJECT_VERSION}"
                SOVERSION "${PROJECT_VERSION_MAJOR}"
                WINDOWS_EXPORT_ALL_SYMBOLS OFF)
    endif()

    if(MSVC)
        # /utf-8: the generated tables cite references with non-ASCII characters
        # (C4566 in code page 1252 otherwise turns them into '?').
        target_compile_options(${target} PRIVATE /W4 /utf-8)
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

set(
    _cdisasm_sources
    src/cdisasm.c
    src/cdisasm_cpu.c
    src/cdisasm_cpu_identify.c)
if(USE_ARCH_X86)
    list(APPEND
        _cdisasm_sources
        src/x86/cdisasm_x86.c
        src/x86/x86_decoder.c
        src/x86/x86_generated_decoder.c)
endif()
if(USE_ARCH_ARM)
    list(APPEND
        _cdisasm_sources
        src/arm/cdisasm_arm.c
        src/arm/arm_apple_decoder.c
        src/arm/arm_decoder.c
        src/arm/arm_generated_alias.c
        src/arm/arm_generated_decoder.c
        src/arm/arm_generated_operands.c
        src/arm/arm_modern_decoder.c
        src/arm/arm_t32_decoder.c)
endif()
if(USE_ARCH_MIPS)
    list(APPEND _cdisasm_sources
        src/mips/cdisasm_mips.c
        src/mips/cdisasm_mips_v3.c
        src/mips/mips_decoder.c
        src/mips/mips_generated_decoder.c
        src/mips/mips_effects.c
        src/mips/mips_octeon_decoder.c
        src/mips/mips_compact_decoder.c
        src/mips/mips_micro64_arithmetic_decoder.c
        src/mips/mips_micro64_r6_decoder.c
        src/mips/mips_micro64_cop_decoder.c
        src/mips/mips_micro64_fp_decoder.c
        src/mips/mips_micro64_memory_decoder.c
        src/mips/mips_mips16e2_decoder.c
        src/mips/mips_nano_decoder.c
        src/mips/mips_nano_fpu_decoder.c
        src/mips/mips_allegrex_decoder.c
        src/mips/mips_allegrex_unverified.c
        src/mips/mips_allegrex_patterns.c
        src/mips/mips_r5900_decoder.c
        src/mips/mips_mxu_decoder.c
        src/mips/mips_mxu_vector_decoder.c
        src/mips/mips_loongsimd_decoder.c
        src/mips/mips_xlr_decoder.c
        src/mips/mips_xlp_decoder.c
        src/mips/mips_vu_decoder.c
        src/mips/mips_extra_decoder.c)
endif()
if(USE_ARCH_M68K)
    list(APPEND _cdisasm_sources src/m68k/cdisasm_m68k.c)
endif()
if(USE_ARCH_PPC)
    list(APPEND _cdisasm_sources src/ppc/cdisasm_ppc.c)
endif()
if(USE_ARCH_SPU)
    list(APPEND _cdisasm_sources src/spu/cdisasm_spu.c)
endif()
if(USE_ARCH_MOS65XX)
    list(APPEND _cdisasm_sources src/mos65xx/cdisasm_mos65xx.c)
endif()
if(USE_ARCH_Z80)
    list(APPEND _cdisasm_sources src/z80/cdisasm_z80.c)
endif()
if(USE_ARCH_M680X)
    list(APPEND _cdisasm_sources src/m680x/cdisasm_m680x.c)
endif()
if(USE_ARCH_IA64)
    list(APPEND _cdisasm_sources src/ia64/cdisasm_ia64.c src/ia64/cdisasm_ia64_state.c src/ia64/cdisasm_ia64_dependencies.c)
endif()
if(USE_ARCH_XGATE)
    list(APPEND _cdisasm_sources src/xgate/cdisasm_xgate.c)
endif()
if(USE_ARCH_TIC6X)
    list(APPEND _cdisasm_sources src/tic6x/cdisasm_tic6x.c)
endif()
if(USE_ARCH_TIC54X)
    list(APPEND _cdisasm_sources src/tic54x/cdisasm_tic54x.c)
endif()
if(USE_ARCH_TIC4X)
    list(APPEND _cdisasm_sources src/tic4x/cdisasm_tic4x.c src/tic4x/cdisasm_tic4x_c30.c)
endif()
if(USE_ARCH_S12Z)
    list(APPEND _cdisasm_sources src/s12z/cdisasm_s12z.c)
endif()
if(USE_ARCH_OR1K)
    list(APPEND _cdisasm_sources src/or1k/cdisasm_or1k.c)
endif()
if(USE_ARCH_MICROBLAZE)
    list(APPEND _cdisasm_sources src/microblaze/cdisasm_microblaze.c)
endif()
if(USE_ARCH_M32C)
    list(APPEND _cdisasm_sources src/m32c/cdisasm_m32c.c)
endif()
if(USE_ARCH_CSKY)
    list(APPEND _cdisasm_sources src/csky/cdisasm_csky.c)
endif()
if(USE_ARCH_ARC)
    list(APPEND _cdisasm_sources src/arc/cdisasm_arc.c)
endif()
if(USE_ARCH_Z8000)
    list(APPEND _cdisasm_sources src/z8000/cdisasm_z8000.c)
endif()
if(USE_ARCH_XTENSA)
    list(APPEND _cdisasm_sources src/xtensa/cdisasm_xtensa.c)
endif()
if(USE_ARCH_XCORE)
    list(APPEND _cdisasm_sources src/xcore/cdisasm_xcore.c)
endif()
if(USE_ARCH_VE)
    list(APPEND _cdisasm_sources src/ve/cdisasm_ve.c)
endif()
if(USE_ARCH_VAX)
    list(APPEND _cdisasm_sources src/vax/cdisasm_vax.c)
endif()
if(USE_ARCH_V850)
    list(APPEND _cdisasm_sources src/v850/cdisasm_v850.c)
endif()
if(USE_ARCH_TRICORE)
    list(APPEND _cdisasm_sources src/tricore/cdisasm_tricore.c)
endif()
if(USE_ARCH_SPARC)
    list(APPEND _cdisasm_sources src/sparc/cdisasm_sparc.c)
endif()
if(USE_ARCH_SH)
    list(APPEND _cdisasm_sources src/sh/cdisasm_sh.c)
endif()
if(USE_ARCH_RX)
    list(APPEND _cdisasm_sources src/rx/cdisasm_rx.c)
endif()
if(USE_ARCH_RL78)
    list(APPEND _cdisasm_sources src/rl78/cdisasm_rl78.c)
endif()
if(USE_ARCH_PDP11)
    list(APPEND _cdisasm_sources src/pdp11/cdisasm_pdp11.c)
endif()
if(USE_ARCH_NS32K)
    list(APPEND _cdisasm_sources src/ns32k/cdisasm_ns32k.c)
endif()
if(USE_ARCH_MSP430)
    list(APPEND _cdisasm_sources src/msp430/cdisasm_msp430.c)
endif()
if(USE_ARCH_MCS51)
    list(APPEND _cdisasm_sources src/mcs51/cdisasm_mcs51.c)
endif()
if(USE_ARCH_M32R)
    list(APPEND _cdisasm_sources src/m32r/cdisasm_m32r.c)
endif()
if(USE_ARCH_LANAI)
    list(APPEND _cdisasm_sources src/lanai/cdisasm_lanai.c)
endif()
if(USE_ARCH_HPPA)
    list(APPEND _cdisasm_sources src/hppa/cdisasm_hppa.c)
endif()
if(USE_ARCH_HEXAGON)
    list(APPEND _cdisasm_sources src/hexagon/cdisasm_hexagon.c)
endif()
if(USE_ARCH_H8300)
    list(APPEND _cdisasm_sources src/h8300/cdisasm_h8300.c)
endif()
if(USE_ARCH_CRIS)
    list(APPEND _cdisasm_sources src/cris/cdisasm_cris.c)
endif()
if(USE_ARCH_AVR)
    list(APPEND _cdisasm_sources src/avr/cdisasm_avr.c)
endif()
if(USE_ARCH_AMDGPU)
    list(APPEND _cdisasm_sources src/amdgpu/cdisasm_amdgpu.c src/amdgpu/cdisasm_amdgpu_ops.c src/amdgpu/cdisasm_amdgpu_imm.c src/amdgpu/cdisasm_amdgpu_special.c src/amdgpu/cdisasm_amdgpu_tables.c)
endif()
if(USE_ARCH_ALPHA)
    list(APPEND _cdisasm_sources src/alpha/cdisasm_alpha.c)
endif()
if(USE_ARCH_LOONGARCH)
    list(APPEND _cdisasm_sources src/loongarch/cdisasm_loongarch.c)
endif()
if(USE_ARCH_S390X)
    list(APPEND _cdisasm_sources src/s390x/cdisasm_s390x.c)
endif()
if(USE_ARCH_RISCV)
    list(APPEND _cdisasm_sources src/riscv/cdisasm_riscv.c)
endif()
if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    if(USE_ARCH_PPC)
        list(APPEND _cdisasm_sources src/ppc/cdisasm_ppc_format.c)
    endif()
    if(USE_ARCH_SPU)
        list(APPEND _cdisasm_sources src/spu/cdisasm_spu_format.c)
    endif()
    if(USE_ARCH_MOS65XX)
        list(APPEND _cdisasm_sources src/mos65xx/cdisasm_mos65xx_format.c)
    endif()
    if(USE_ARCH_Z80)
        list(APPEND _cdisasm_sources src/z80/cdisasm_z80_format.c)
    endif()
    if(USE_ARCH_M680X)
        list(APPEND _cdisasm_sources src/m680x/cdisasm_m680x_format.c)
    endif()
    if(USE_ARCH_IA64)
        list(APPEND _cdisasm_sources src/ia64/cdisasm_ia64_format.c)
    endif()
    if(USE_ARCH_XGATE)
        list(APPEND _cdisasm_sources src/xgate/cdisasm_xgate_format.c)
    endif()
    if(USE_ARCH_TIC6X)
        list(APPEND _cdisasm_sources src/tic6x/cdisasm_tic6x_format.c)
    endif()
    if(USE_ARCH_TIC54X)
        list(APPEND _cdisasm_sources src/tic54x/cdisasm_tic54x_format.c)
    endif()
    if(USE_ARCH_TIC4X)
        list(APPEND _cdisasm_sources src/tic4x/cdisasm_tic4x_format.c)
    endif()
    if(USE_ARCH_S12Z)
        list(APPEND _cdisasm_sources src/s12z/cdisasm_s12z_format.c)
    endif()
    if(USE_ARCH_OR1K)
        list(APPEND _cdisasm_sources src/or1k/cdisasm_or1k_format.c)
    endif()
    if(USE_ARCH_MICROBLAZE)
        list(APPEND _cdisasm_sources src/microblaze/cdisasm_microblaze_format.c)
    endif()
    if(USE_ARCH_M32C)
        list(APPEND _cdisasm_sources src/m32c/cdisasm_m32c_format.c)
    endif()
    if(USE_ARCH_CSKY)
        list(APPEND _cdisasm_sources src/csky/cdisasm_csky_format.c)
    endif()
    if(USE_ARCH_ARC)
        list(APPEND _cdisasm_sources src/arc/cdisasm_arc_format.c)
    endif()
    if(USE_ARCH_Z8000)
        list(APPEND _cdisasm_sources src/z8000/cdisasm_z8000_format.c)
    endif()
    if(USE_ARCH_XTENSA)
        list(APPEND _cdisasm_sources src/xtensa/cdisasm_xtensa_format.c)
    endif()
    if(USE_ARCH_XCORE)
        list(APPEND _cdisasm_sources src/xcore/cdisasm_xcore_format.c)
    endif()
    if(USE_ARCH_VE)
        list(APPEND _cdisasm_sources src/ve/cdisasm_ve_format.c)
    endif()
    if(USE_ARCH_VAX)
        list(APPEND _cdisasm_sources src/vax/cdisasm_vax_format.c)
    endif()
    if(USE_ARCH_V850)
        list(APPEND _cdisasm_sources src/v850/cdisasm_v850_format.c)
    endif()
    if(USE_ARCH_TRICORE)
        list(APPEND _cdisasm_sources src/tricore/cdisasm_tricore_format.c)
    endif()
    if(USE_ARCH_SPARC)
        list(APPEND _cdisasm_sources src/sparc/cdisasm_sparc_format.c)
    endif()
    if(USE_ARCH_SH)
        list(APPEND _cdisasm_sources src/sh/cdisasm_sh_format.c)
    endif()
    if(USE_ARCH_RX)
        list(APPEND _cdisasm_sources src/rx/cdisasm_rx_format.c)
    endif()
    if(USE_ARCH_RL78)
        list(APPEND _cdisasm_sources src/rl78/cdisasm_rl78_format.c)
    endif()
    if(USE_ARCH_PDP11)
        list(APPEND _cdisasm_sources src/pdp11/cdisasm_pdp11_format.c)
    endif()
    if(USE_ARCH_NS32K)
        list(APPEND _cdisasm_sources src/ns32k/cdisasm_ns32k_format.c)
    endif()
    if(USE_ARCH_MSP430)
        list(APPEND _cdisasm_sources src/msp430/cdisasm_msp430_format.c)
    endif()
    if(USE_ARCH_MCS51)
        list(APPEND _cdisasm_sources src/mcs51/cdisasm_mcs51_format.c)
    endif()
    if(USE_ARCH_M32R)
        list(APPEND _cdisasm_sources src/m32r/cdisasm_m32r_format.c)
    endif()
    if(USE_ARCH_LANAI)
        list(APPEND _cdisasm_sources src/lanai/cdisasm_lanai_format.c)
    endif()
    if(USE_ARCH_HPPA)
        list(APPEND _cdisasm_sources src/hppa/cdisasm_hppa_format.c)
    endif()
    if(USE_ARCH_HEXAGON)
        list(APPEND _cdisasm_sources src/hexagon/cdisasm_hexagon_format.c)
    endif()
    if(USE_ARCH_H8300)
        list(APPEND _cdisasm_sources src/h8300/cdisasm_h8300_format.c)
    endif()
    if(USE_ARCH_CRIS)
        list(APPEND _cdisasm_sources src/cris/cdisasm_cris_format.c)
    endif()
    if(USE_ARCH_AVR)
        list(APPEND _cdisasm_sources src/avr/cdisasm_avr_format.c)
    endif()
    if(USE_ARCH_AMDGPU)
        list(APPEND _cdisasm_sources src/amdgpu/cdisasm_amdgpu_format.c)
    endif()
    if(USE_ARCH_ALPHA)
        list(APPEND _cdisasm_sources src/alpha/cdisasm_alpha_format.c)
    endif()
    if(USE_ARCH_LOONGARCH)
        list(APPEND _cdisasm_sources src/loongarch/cdisasm_loongarch_format.c)
    endif()
    if(USE_ARCH_S390X)
        list(APPEND _cdisasm_sources src/s390x/cdisasm_s390x_format.c)
    endif()
    if(USE_ARCH_RISCV)
        list(APPEND _cdisasm_sources src/riscv/cdisasm_riscv_format.c)
    endif()
    if(USE_ARCH_M68K)
        list(APPEND _cdisasm_sources src/m68k/cdisasm_m68k_format.c)
    endif()
    if(USE_ARCH_X86)
        list(APPEND _cdisasm_sources src/x86/cdisasm_format.c)
    endif()
    if(USE_ARCH_MIPS)
        list(APPEND _cdisasm_sources src/mips/cdisasm_mips_format.c src/mips/mips_allegrex_format.c src/mips/mips_vu_format.c)
    endif()
    if(USE_ARCH_ARM)
        list(APPEND
            _cdisasm_sources
            src/arm/arm_generated_formatter.c
            src/arm/cdisasm_arm_format.c)
    endif()
endif()

if(CDISASM_BUILD_SHARED_LIBS)
    set(_cdisasm_library_type SHARED)
else()
    set(_cdisasm_library_type STATIC)
endif()
add_library(cdisasm ${_cdisasm_library_type} ${_cdisasm_sources})
unset(_cdisasm_library_type)
unset(_cdisasm_sources)
add_library(cdisasm::cdisasm ALIAS cdisasm)
cdisasm_configure_library(cdisasm)

if(CDISASM_VERIFY_GENERATED)
    add_custom_target(
        cdisasm_check_generated
        COMMAND
            "${Python3_EXECUTABLE}"
            -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/check_arm_recipe_opcodes.py"
            --quiet
        COMMENT "Checking generated ARM recipe-opcode synchronization"
        VERBATIM)
    add_custom_command(
        TARGET cdisasm_check_generated
        POST_BUILD
        COMMAND
            "${Python3_EXECUTABLE}"
            -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/coverage/check_x86_coverage.py"
            --strict
            --quiet
        COMMENT "Auditing generated x86 fallback and coverage metadata"
        VERBATIM)
    add_dependencies(cdisasm cdisasm_check_generated)

    if(USE_ARCH_MIPS)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_catalog.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_mips_dsp.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_inventory.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_compact.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro_paired.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro_supplement.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_arithmetic.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_cop.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_memory.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_r6.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_fp.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_mips16e2.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_nano.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_nano_fpu.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_nano64.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_octeon.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_allegrex.py" --check
            COMMAND
                "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_allegrex_unverified.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_allegrex_hardware_probe.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_r5900.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_mxu_inventory.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_mxu_vector.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_mxu_context.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/probe_mips_mxu_fp.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_loongsimd.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/probes/mips_loong_vectors/generate_manifest.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_vu.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_xlr.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_xlp.py" --check
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/coverage/mips_coverage.py" --check
            COMMENT "Checking the append-only generated MIPS spelling catalog"
            VERBATIM)
        add_custom_target(cdisasm_check_mips_coverage
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/coverage/mips_coverage.py" --check
            COMMENT "Checking MIPS catalog coverage and numeric namespaces"
            VERBATIM)
    endif()

    if(USE_ARCH_PPC)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -X utf8 -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ppc.py" --check
            COMMENT "Checking the generated PowerPC descriptor tables"
            VERBATIM)
    endif()
    if(USE_ARCH_SPU)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_spu.py" --check
            COMMENT "Checking the generated SPU descriptor tables"
            VERBATIM)
    endif()
    if(USE_ARCH_MOS65XX)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mos65xx.py" --check
            COMMENT "Checking the generated MOS65XX descriptor tables"
            VERBATIM)
    endif()
    if(USE_ARCH_Z80)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_z80.py" --check
            COMMENT "Checking the generated Z80 descriptor tables"
            VERBATIM)
    endif()
    if(USE_ARCH_M680X)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_m680x.py" --check
            COMMENT "Checking the generated M680X descriptor tables"
            VERBATIM)
    endif()
    if(USE_ARCH_IA64)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ia64.py" --check
            COMMENT "Checking the generated IA64 descriptor tables"
            VERBATIM)
    endif()
    if(USE_ARCH_XGATE)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_xgate.py" --check
            COMMENT "Checking the generated XGATE form table"
            VERBATIM)
    endif()
    if(USE_ARCH_TIC6X)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_tic6x.py" --check
            COMMENT "Checking the generated TMS320C6000 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_TIC54X)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_tic54x.py" --check
            COMMENT "Checking the generated TMS320C54x form table"
            VERBATIM)
    endif()
    if(USE_ARCH_TIC4X)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_tic4x.py" --check
            COMMENT "Checking the generated TMS320C3x/C4x form tables"
            VERBATIM)
    endif()
    if(USE_ARCH_S12Z)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_s12z.py" --check
            COMMENT "Checking the generated S12Z form table"
            VERBATIM)
    endif()
    if(USE_ARCH_OR1K)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_or1k.py" --check
            COMMENT "Checking the generated OpenRISC 1000 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_MICROBLAZE)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_microblaze.py" --check
            COMMENT "Checking the generated MicroBlaze form table"
            VERBATIM)
    endif()
    if(USE_ARCH_M32C)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_m32c.py" --check
            COMMENT "Checking the generated M16C / M32C form table"
            VERBATIM)
    endif()
    if(USE_ARCH_CSKY)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_csky.py" --check
            COMMENT "Checking the generated C-SKY form table"
            VERBATIM)
    endif()
    if(USE_ARCH_ARC)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_arc.py" --check
            COMMENT "Checking the generated ARC decode tables"
            VERBATIM)
    endif()
    if(USE_ARCH_Z8000)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_z8000.py" --check
            COMMENT "Checking the generated Z8000 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_XTENSA)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_xtensa.py" --check
            COMMENT "Checking the generated Xtensa form table"
            VERBATIM)
    endif()
    if(USE_ARCH_XCORE)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_xcore.py" --check
            COMMENT "Checking the generated XCore form table"
            VERBATIM)
    endif()
    if(USE_ARCH_VE)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ve.py" --check
            COMMENT "Checking the generated VE form table"
            VERBATIM)
    endif()
    if(USE_ARCH_VAX)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_vax.py" --check
            COMMENT "Checking the generated VAX form table"
            VERBATIM)
    endif()
    if(USE_ARCH_V850)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_v850.py" --check
            COMMENT "Checking the generated V850 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_TRICORE)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_tricore.py" --check
            COMMENT "Checking the generated TriCore form table"
            VERBATIM)
    endif()
    if(USE_ARCH_SPARC)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_sparc.py" --check
            COMMENT "Checking the generated SPARC form table"
            VERBATIM)
    endif()
    if(USE_ARCH_SH)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_sh.py" --check
            COMMENT "Checking the generated SuperH form table"
            VERBATIM)
    endif()
    if(USE_ARCH_RX)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_rx.py" --check
            COMMENT "Checking the generated RX form table"
            VERBATIM)
    endif()
    if(USE_ARCH_RL78)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_rl78.py" --check
            COMMENT "Checking the generated RL78 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_PDP11)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_pdp11.py" --check
            COMMENT "Checking the generated PDP-11 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_NS32K)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ns32k.py" --check
            COMMENT "Checking the generated NS32000 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_MSP430)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_msp430.py" --check
            COMMENT "Checking the generated MSP430 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_MCS51)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mcs51.py" --check
            COMMENT "Checking the generated MCS-51 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_M32R)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_m32r.py" --check
            COMMENT "Checking the generated M32R form table"
            VERBATIM)
    endif()
    if(USE_ARCH_LANAI)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_lanai.py" --check
            COMMENT "Checking the generated Lanai form table"
            VERBATIM)
    endif()
    if(USE_ARCH_HPPA)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_hppa.py" --check
            COMMENT "Checking the generated PA-RISC form table"
            VERBATIM)
    endif()
    if(USE_ARCH_HEXAGON)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_hexagon.py" --check
            COMMENT "Checking the generated Hexagon form tables"
            VERBATIM)
    endif()
    if(USE_ARCH_H8300)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_h8300.py" --check
            COMMENT "Checking the generated H8/300 form table"
            VERBATIM)
    endif()
    if(USE_ARCH_CRIS)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_cris.py" --check
            COMMENT "Checking the generated CRIS form table"
            VERBATIM)
    endif()
    if(USE_ARCH_AVR)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_avr.py" --check
            COMMENT "Checking the generated AVR form table"
            VERBATIM)
    endif()
    if(USE_ARCH_AMDGPU)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_amdgpu.py" --check
            COMMENT "Checking the generated AMDGPU form tables"
            VERBATIM)
    endif()
    if(USE_ARCH_ALPHA)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_alpha.py" --check
            COMMENT "Checking the generated Alpha form table"
            VERBATIM)
    endif()
    if(USE_ARCH_LOONGARCH)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_loongarch.py" --check
            COMMENT "Checking the generated LoongArch form table"
            VERBATIM)
    endif()
    if(USE_ARCH_S390X)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_s390x.py" --check
            COMMENT "Checking the generated s390x form table"
            VERBATIM)
    endif()
    if(USE_ARCH_RISCV)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_riscv.py" --check
            COMMENT "Checking the generated RISC-V form table"
            VERBATIM)
    endif()

    if(USE_ARCH_M68K)
        add_custom_command(TARGET cdisasm_check_generated POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_m68k.py" --check
            COMMENT "Checking the generated M68K form table"
            VERBATIM)
    endif()

    if(NOT "${CDISASM_ARM_AARCHMRS_ROOT}" STREQUAL "")
        add_custom_target(
            cdisasm_check_arm_catalog
            COMMAND
                "${Python3_EXECUTABLE}"
                -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_arm_assembly_catalog.py"
                --arm-root "${CDISASM_ARM_AARCHMRS_ROOT}"
                --check
            COMMENT "Checking the complete generated ARM assembly catalog"
            VERBATIM)
        add_dependencies(
            cdisasm_check_arm_catalog
            cdisasm_check_generated)
    endif()
endif()

if(USE_ARCH_X86)
    # Compatibility target: x86 decoder symbols now live in cdisasm itself.
    add_library(cdisasm_x86 INTERFACE)
    add_library(cdisasm::cdisasm_x86 ALIAS cdisasm_x86)
    target_link_libraries(cdisasm_x86 INTERFACE cdisasm)
endif()

if(USE_ARCH_ARM)
    # Compatibility target: ARM decoder symbols now live in cdisasm itself.
    add_library(cdisasm_arm INTERFACE)
    add_library(cdisasm::cdisasm_arm ALIAS cdisasm_arm)
    target_link_libraries(cdisasm_arm INTERFACE cdisasm)
endif()

if(USE_ARCH_MIPS)
    add_library(cdisasm_mips INTERFACE)
    add_library(cdisasm::cdisasm_mips ALIAS cdisasm_mips)
    target_link_libraries(cdisasm_mips INTERFACE cdisasm)
endif()

if(USE_ARCH_PPC)
    add_library(cdisasm_ppc INTERFACE)
    add_library(cdisasm::cdisasm_ppc ALIAS cdisasm_ppc)
    target_link_libraries(cdisasm_ppc INTERFACE cdisasm)
endif()
if(USE_ARCH_SPU)
    add_library(cdisasm_spu INTERFACE)
    add_library(cdisasm::cdisasm_spu ALIAS cdisasm_spu)
    target_link_libraries(cdisasm_spu INTERFACE cdisasm)
endif()
if(USE_ARCH_MOS65XX)
    add_library(cdisasm_mos65xx INTERFACE)
    add_library(cdisasm::cdisasm_mos65xx ALIAS cdisasm_mos65xx)
    target_link_libraries(cdisasm_mos65xx INTERFACE cdisasm)
endif()
if(USE_ARCH_Z80)
    add_library(cdisasm_z80 INTERFACE)
    add_library(cdisasm::cdisasm_z80 ALIAS cdisasm_z80)
    target_link_libraries(cdisasm_z80 INTERFACE cdisasm)
endif()
if(USE_ARCH_M680X)
    add_library(cdisasm_m680x INTERFACE)
    add_library(cdisasm::cdisasm_m680x ALIAS cdisasm_m680x)
    target_link_libraries(cdisasm_m680x INTERFACE cdisasm)
endif()
if(USE_ARCH_IA64)
    add_library(cdisasm_ia64 INTERFACE)
    add_library(cdisasm::cdisasm_ia64 ALIAS cdisasm_ia64)
    target_link_libraries(cdisasm_ia64 INTERFACE cdisasm)
endif()
if(USE_ARCH_XGATE)
    add_library(cdisasm_xgate INTERFACE)
    add_library(cdisasm::cdisasm_xgate ALIAS cdisasm_xgate)
    target_link_libraries(cdisasm_xgate INTERFACE cdisasm)
endif()
if(USE_ARCH_TIC6X)
    add_library(cdisasm_tic6x INTERFACE)
    add_library(cdisasm::cdisasm_tic6x ALIAS cdisasm_tic6x)
    target_link_libraries(cdisasm_tic6x INTERFACE cdisasm)
endif()
if(USE_ARCH_TIC54X)
    add_library(cdisasm_tic54x INTERFACE)
    add_library(cdisasm::cdisasm_tic54x ALIAS cdisasm_tic54x)
    target_link_libraries(cdisasm_tic54x INTERFACE cdisasm)
endif()
if(USE_ARCH_TIC4X)
    add_library(cdisasm_tic4x INTERFACE)
    add_library(cdisasm::cdisasm_tic4x ALIAS cdisasm_tic4x)
    target_link_libraries(cdisasm_tic4x INTERFACE cdisasm)
endif()
if(USE_ARCH_S12Z)
    add_library(cdisasm_s12z INTERFACE)
    add_library(cdisasm::cdisasm_s12z ALIAS cdisasm_s12z)
    target_link_libraries(cdisasm_s12z INTERFACE cdisasm)
endif()
if(USE_ARCH_OR1K)
    add_library(cdisasm_or1k INTERFACE)
    add_library(cdisasm::cdisasm_or1k ALIAS cdisasm_or1k)
    target_link_libraries(cdisasm_or1k INTERFACE cdisasm)
endif()
if(USE_ARCH_MICROBLAZE)
    add_library(cdisasm_microblaze INTERFACE)
    add_library(cdisasm::cdisasm_microblaze ALIAS cdisasm_microblaze)
    target_link_libraries(cdisasm_microblaze INTERFACE cdisasm)
endif()
if(USE_ARCH_M32C)
    add_library(cdisasm_m32c INTERFACE)
    add_library(cdisasm::cdisasm_m32c ALIAS cdisasm_m32c)
    target_link_libraries(cdisasm_m32c INTERFACE cdisasm)
endif()
if(USE_ARCH_CSKY)
    add_library(cdisasm_csky INTERFACE)
    add_library(cdisasm::cdisasm_csky ALIAS cdisasm_csky)
    target_link_libraries(cdisasm_csky INTERFACE cdisasm)
endif()
if(USE_ARCH_ARC)
    add_library(cdisasm_arc INTERFACE)
    add_library(cdisasm::cdisasm_arc ALIAS cdisasm_arc)
    target_link_libraries(cdisasm_arc INTERFACE cdisasm)
endif()
if(USE_ARCH_Z8000)
    add_library(cdisasm_z8000 INTERFACE)
    add_library(cdisasm::cdisasm_z8000 ALIAS cdisasm_z8000)
    target_link_libraries(cdisasm_z8000 INTERFACE cdisasm)
endif()
if(USE_ARCH_XTENSA)
    add_library(cdisasm_xtensa INTERFACE)
    add_library(cdisasm::cdisasm_xtensa ALIAS cdisasm_xtensa)
    target_link_libraries(cdisasm_xtensa INTERFACE cdisasm)
endif()
if(USE_ARCH_XCORE)
    add_library(cdisasm_xcore INTERFACE)
    add_library(cdisasm::cdisasm_xcore ALIAS cdisasm_xcore)
    target_link_libraries(cdisasm_xcore INTERFACE cdisasm)
endif()
if(USE_ARCH_VE)
    add_library(cdisasm_ve INTERFACE)
    add_library(cdisasm::cdisasm_ve ALIAS cdisasm_ve)
    target_link_libraries(cdisasm_ve INTERFACE cdisasm)
endif()
if(USE_ARCH_VAX)
    add_library(cdisasm_vax INTERFACE)
    add_library(cdisasm::cdisasm_vax ALIAS cdisasm_vax)
    target_link_libraries(cdisasm_vax INTERFACE cdisasm)
endif()
if(USE_ARCH_V850)
    add_library(cdisasm_v850 INTERFACE)
    add_library(cdisasm::cdisasm_v850 ALIAS cdisasm_v850)
    target_link_libraries(cdisasm_v850 INTERFACE cdisasm)
endif()
if(USE_ARCH_TRICORE)
    add_library(cdisasm_tricore INTERFACE)
    add_library(cdisasm::cdisasm_tricore ALIAS cdisasm_tricore)
    target_link_libraries(cdisasm_tricore INTERFACE cdisasm)
endif()
if(USE_ARCH_SPARC)
    add_library(cdisasm_sparc INTERFACE)
    add_library(cdisasm::cdisasm_sparc ALIAS cdisasm_sparc)
    target_link_libraries(cdisasm_sparc INTERFACE cdisasm)
endif()
if(USE_ARCH_SH)
    add_library(cdisasm_sh INTERFACE)
    add_library(cdisasm::cdisasm_sh ALIAS cdisasm_sh)
    target_link_libraries(cdisasm_sh INTERFACE cdisasm)
endif()
if(USE_ARCH_RX)
    add_library(cdisasm_rx INTERFACE)
    add_library(cdisasm::cdisasm_rx ALIAS cdisasm_rx)
    target_link_libraries(cdisasm_rx INTERFACE cdisasm)
endif()
if(USE_ARCH_RL78)
    add_library(cdisasm_rl78 INTERFACE)
    add_library(cdisasm::cdisasm_rl78 ALIAS cdisasm_rl78)
    target_link_libraries(cdisasm_rl78 INTERFACE cdisasm)
endif()
if(USE_ARCH_PDP11)
    add_library(cdisasm_pdp11 INTERFACE)
    add_library(cdisasm::cdisasm_pdp11 ALIAS cdisasm_pdp11)
    target_link_libraries(cdisasm_pdp11 INTERFACE cdisasm)
endif()
if(USE_ARCH_NS32K)
    add_library(cdisasm_ns32k INTERFACE)
    add_library(cdisasm::cdisasm_ns32k ALIAS cdisasm_ns32k)
    target_link_libraries(cdisasm_ns32k INTERFACE cdisasm)
endif()
if(USE_ARCH_MSP430)
    add_library(cdisasm_msp430 INTERFACE)
    add_library(cdisasm::cdisasm_msp430 ALIAS cdisasm_msp430)
    target_link_libraries(cdisasm_msp430 INTERFACE cdisasm)
endif()
if(USE_ARCH_MCS51)
    add_library(cdisasm_mcs51 INTERFACE)
    add_library(cdisasm::cdisasm_mcs51 ALIAS cdisasm_mcs51)
    target_link_libraries(cdisasm_mcs51 INTERFACE cdisasm)
endif()
if(USE_ARCH_M32R)
    add_library(cdisasm_m32r INTERFACE)
    add_library(cdisasm::cdisasm_m32r ALIAS cdisasm_m32r)
    target_link_libraries(cdisasm_m32r INTERFACE cdisasm)
endif()
if(USE_ARCH_LANAI)
    add_library(cdisasm_lanai INTERFACE)
    add_library(cdisasm::cdisasm_lanai ALIAS cdisasm_lanai)
    target_link_libraries(cdisasm_lanai INTERFACE cdisasm)
endif()
if(USE_ARCH_HPPA)
    add_library(cdisasm_hppa INTERFACE)
    add_library(cdisasm::cdisasm_hppa ALIAS cdisasm_hppa)
    target_link_libraries(cdisasm_hppa INTERFACE cdisasm)
endif()
if(USE_ARCH_HEXAGON)
    add_library(cdisasm_hexagon INTERFACE)
    add_library(cdisasm::cdisasm_hexagon ALIAS cdisasm_hexagon)
    target_link_libraries(cdisasm_hexagon INTERFACE cdisasm)
endif()
if(USE_ARCH_H8300)
    add_library(cdisasm_h8300 INTERFACE)
    add_library(cdisasm::cdisasm_h8300 ALIAS cdisasm_h8300)
    target_link_libraries(cdisasm_h8300 INTERFACE cdisasm)
endif()
if(USE_ARCH_CRIS)
    add_library(cdisasm_cris INTERFACE)
    add_library(cdisasm::cdisasm_cris ALIAS cdisasm_cris)
    target_link_libraries(cdisasm_cris INTERFACE cdisasm)
endif()
if(USE_ARCH_AVR)
    add_library(cdisasm_avr INTERFACE)
    add_library(cdisasm::cdisasm_avr ALIAS cdisasm_avr)
    target_link_libraries(cdisasm_avr INTERFACE cdisasm)
endif()
if(USE_ARCH_AMDGPU)
    add_library(cdisasm_amdgpu INTERFACE)
    add_library(cdisasm::cdisasm_amdgpu ALIAS cdisasm_amdgpu)
    target_link_libraries(cdisasm_amdgpu INTERFACE cdisasm)
endif()
if(USE_ARCH_ALPHA)
    add_library(cdisasm_alpha INTERFACE)
    add_library(cdisasm::cdisasm_alpha ALIAS cdisasm_alpha)
    target_link_libraries(cdisasm_alpha INTERFACE cdisasm)
endif()
if(USE_ARCH_LOONGARCH)
    add_library(cdisasm_loongarch INTERFACE)
    add_library(cdisasm::cdisasm_loongarch ALIAS cdisasm_loongarch)
    target_link_libraries(cdisasm_loongarch INTERFACE cdisasm)
endif()
if(USE_ARCH_S390X)
    add_library(cdisasm_s390x INTERFACE)
    add_library(cdisasm::cdisasm_s390x ALIAS cdisasm_s390x)
    target_link_libraries(cdisasm_s390x INTERFACE cdisasm)
endif()
if(USE_ARCH_RISCV)
    add_library(cdisasm_riscv INTERFACE)
    add_library(cdisasm::cdisasm_riscv ALIAS cdisasm_riscv)
    target_link_libraries(cdisasm_riscv INTERFACE cdisasm)
endif()

if(USE_ARCH_M68K)
    add_library(cdisasm_m68k INTERFACE)
    add_library(cdisasm::cdisasm_m68k ALIAS cdisasm_m68k)
    target_link_libraries(cdisasm_m68k INTERFACE cdisasm)
endif()

if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    # Compatibility target: formatter symbols now live in cdisasm itself.
    add_library(cdisasm_format INTERFACE)
    add_library(cdisasm::cdisasm_format ALIAS cdisasm_format)
    target_link_libraries(cdisasm_format INTERFACE cdisasm)
endif()

# Windows has no soname mechanism. Keep accidental cross-major DLL binding
# impossible for the single decoder/formatter runtime.
if(WIN32 AND CDISASM_BUILD_SHARED_LIBS)
    set_target_properties(
        cdisasm
        PROPERTIES RUNTIME_OUTPUT_NAME "cdisasm-${PROJECT_VERSION_MAJOR}")
endif()

# In standalone exports, support explicit BUILD_TESTING even when neither
# ARM nor x86 is enabled. Keep the extra tests out of consumer builds.
if(_cdisasm_is_top_level AND BUILD_TESTING)
    enable_testing()
endif()

foreach(_arch IN ITEMS m680x z80 ia64)
    set(_cdisasm_test_${_arch} OFF)
    if(BUILD_TESTING AND (_cdisasm_has_tests OR _cdisasm_is_top_level)
            AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_${_arch}.c")
        set(_cdisasm_test_${_arch} ON)
    endif()
endforeach()

# Public API checks also run in source exports without the development test tree.
if(_cdisasm_is_top_level AND BUILD_TESTING AND USE_ARCH_ARM)
    add_executable(cdisasm_arm_extended_test regression/arm_extended.c)
    target_link_libraries(cdisasm_arm_extended_test PRIVATE cdisasm)
    target_compile_definitions(cdisasm_arm_extended_test PRIVATE EXPECT_EXTRA=$<BOOL:${CDISASM_EFFECTIVE_USE_EXTRA_OPCODES}>)
    add_test(NAME cdisasm_arm_extended COMMAND cdisasm_arm_extended_test)
    if(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
        add_executable(cdisasm_arm_simd_test regression/arm_simd.c)
        target_link_libraries(cdisasm_arm_simd_test PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_simd COMMAND cdisasm_arm_simd_test)
    endif()
endif()

if(_cdisasm_is_top_level AND BUILD_TESTING AND USE_ARCH_X86 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_x86_nop_test regression/x86_nop.c)
    target_link_libraries(cdisasm_x86_nop_test PRIVATE cdisasm)
    add_test(NAME cdisasm_x86_nop COMMAND cdisasm_x86_nop_test)
endif()

if(BUILD_TESTING AND _cdisasm_has_tests)
    if(CDISASM_VERIFY_GENERATED)
        add_test(
            NAME cdisasm_arm_recipe_opcode_checker_tests
            COMMAND
                "${Python3_EXECUTABLE}"
                -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/check_arm_recipe_opcodes.py"
                --self-test
                --quiet)
        add_test(
            NAME cdisasm_arm_recipe_opcode_freshness_tests
            COMMAND
                "${Python3_EXECUTABLE}"
                -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/check_arm_recipe_opcodes.py"
                --quiet)
        add_test(
            NAME cdisasm_x86_coverage_audit_tests
            COMMAND
                "${Python3_EXECUTABLE}"
                -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/coverage/check_x86_coverage.py"
                --strict
                --quiet)
        add_test(
            NAME cdisasm_x86_gap_probe_ledger_tests
            COMMAND
                "${Python3_EXECUTABLE}"
                -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_x86_gap_probe_ledger.py")
        add_test(
            NAME cdisasm_arm_assembly_audit_classes_tests
            COMMAND
                "${Python3_EXECUTABLE}"
                -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_arm_assembly_audit_classes.py")
        add_test(
            NAME cdisasm_arm_assembly_vorn_audit_tests
            COMMAND
                "${Python3_EXECUTABLE}"
                -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_arm_assembly_vorn_audit.py")
        set_tests_properties(
            cdisasm_arm_recipe_opcode_checker_tests
            cdisasm_arm_recipe_opcode_freshness_tests
            cdisasm_arm_assembly_audit_classes_tests
            cdisasm_arm_assembly_vorn_audit_tests
            cdisasm_x86_coverage_audit_tests
            cdisasm_x86_gap_probe_ledger_tests
            PROPERTIES LABELS "codegen;generated")

        if(USE_ARCH_MIPS)
            add_test(NAME cdisasm_mips_allegrex_unverified_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_allegrex_unverified.py" --check)
            add_test(NAME cdisasm_mips_allegrex_unverified_codegen_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_allegrex_unverified_codegen.py")
            set_tests_properties(cdisasm_mips_allegrex_unverified_codegen_freshness_tests cdisasm_mips_allegrex_unverified_codegen_tests
                PROPERTIES LABELS "codegen;coverage;generated;mips")
            add_test(NAME cdisasm_mips_nano_fpu_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_nano_fpu.py" --check)
            set_tests_properties(cdisasm_mips_nano_fpu_codegen_freshness_tests
                PROPERTIES LABELS "codegen;coverage;generated;mips")
            foreach(_cdisasm_new_generator IN ITEMS nano64 octeon)
                add_test(NAME cdisasm_mips_${_cdisasm_new_generator}_codegen_freshness_tests
                    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_${_cdisasm_new_generator}.py" --check)
                set_tests_properties(cdisasm_mips_${_cdisasm_new_generator}_codegen_freshness_tests
                    PROPERTIES LABELS "codegen;coverage;generated;mips")
            endforeach()
            add_test(NAME cdisasm_mips_nano64_facts_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_nano64_facts.py")
            set_tests_properties(cdisasm_mips_nano64_facts_tests PROPERTIES LABELS "codegen;coverage;generated;mips")
            add_test(NAME cdisasm_mips_nano_fpu_facts_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_nano_fpu_facts.py")
            set_tests_properties(cdisasm_mips_nano_fpu_facts_tests
                PROPERTIES LABELS "codegen;coverage;generated;mips")
            add_test(NAME cdisasm_mips_catalog_validation_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_catalog_validation.py")
            add_test(NAME cdisasm_mips_fp_compare_validation_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_fp_compare_validation.py")
            add_test(NAME cdisasm_mips_generation_validation_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_generation_validation.py")
            add_test(NAME cdisasm_validation_command_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_validation_command.py")
            add_test(NAME cdisasm_mips_append_ids_tests
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_append_ids.py")
            set_tests_properties(cdisasm_mips_catalog_validation_tests cdisasm_mips_fp_compare_validation_tests cdisasm_mips_generation_validation_tests cdisasm_mips_append_ids_tests
                PROPERTIES LABELS "codegen;coverage;generated;mips")
            add_test(NAME cdisasm_mips_fpu_control_facts_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_fpu_control_facts.py")
            add_test(NAME cdisasm_mips_micro64_arithmetic_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_arithmetic.py" --check)
            add_test(NAME cdisasm_mips_micro64_cop_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_cop.py" --check)
            add_test(NAME cdisasm_mips_micro64_fp_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_fp.py" --check)
            add_test(NAME cdisasm_mips_micro64_r6_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_r6.py" --check)
            add_test(NAME cdisasm_mips_micro64_memory_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro64_memory.py" --check)
            add_test(NAME cdisasm_mips_micro_supplement_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro_supplement.py" --check)
            add_test(NAME cdisasm_mips_micro_paired_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_micro_paired.py" --check)
            add_test(NAME cdisasm_mips_xlp_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_xlp.py" --check)
            add_test(NAME cdisasm_mips_xlr_codegen_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_xlr.py" --check)
            add_test(NAME cdisasm_mips_coverage_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/coverage/mips_coverage.py" --check)
            add_test(NAME cdisasm_mips_coverage_checker_tests
                COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
                    -s "${CMAKE_CURRENT_SOURCE_DIR}/tools/coverage"
                    -p test_mips_coverage.py)
            add_test(NAME cdisasm_mips_allegrex_pattern_evidence_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_allegrex_patterns.py")
            add_test(NAME cdisasm_mips_allegrex_probe_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_allegrex_hardware_probe.py")
            add_test(NAME cdisasm_mips_mxu_context_fixture_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mips_mxu_context.py" --check)
            add_test(NAME cdisasm_mips_mxu_alias_capture_tests
                COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
                    -s "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen"
                    -p test_mips_mxu_alias_capture.py)
            add_test(NAME cdisasm_mips_mxu_fp_probe_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_mxu_fp_probe.py")
            add_test(NAME cdisasm_mips_mxu_backend_effects_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_mxu_backend_effects.py")
            add_test(NAME cdisasm_mips_mxu_fp_probe_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/probe_mips_mxu_fp.py" --check)
            add_test(NAME cdisasm_mips_loong_capture_tests
                COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
                    -s "${CMAKE_CURRENT_SOURCE_DIR}/tools/probes/mips_loong_vectors"
                    -p test_collect.py)
            add_test(NAME cdisasm_mips_loongasx_source_audit_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_mips_loongasx_source_audit.py")
            add_test(NAME cdisasm_mips_loong_capture_freshness_tests
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/probes/mips_loong_vectors/generate_manifest.py" --check)
            set_tests_properties(cdisasm_mips_fpu_control_facts_tests
                cdisasm_mips_micro_paired_codegen_freshness_tests
                cdisasm_mips_micro_supplement_codegen_freshness_tests
                cdisasm_mips_micro64_arithmetic_codegen_freshness_tests
                cdisasm_mips_micro64_cop_codegen_freshness_tests
                cdisasm_mips_micro64_memory_codegen_freshness_tests
                cdisasm_mips_micro64_r6_codegen_freshness_tests
                cdisasm_mips_micro64_fp_codegen_freshness_tests
                cdisasm_mips_xlp_codegen_freshness_tests
                cdisasm_mips_xlr_codegen_freshness_tests
                cdisasm_mips_coverage_freshness_tests
                cdisasm_mips_coverage_checker_tests
                cdisasm_mips_allegrex_pattern_evidence_tests
                cdisasm_mips_allegrex_probe_tests
                cdisasm_mips_mxu_context_fixture_tests
                cdisasm_mips_mxu_alias_capture_tests
                cdisasm_mips_mxu_fp_probe_tests
                cdisasm_mips_mxu_backend_effects_tests
                cdisasm_mips_mxu_fp_probe_freshness_tests
                cdisasm_mips_loong_capture_tests
                cdisasm_mips_loongasx_source_audit_tests
                cdisasm_mips_loong_capture_freshness_tests PROPERTIES
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                LABELS "mips;coverage;codegen;generated")
        endif()

        if(TARGET cdisasm_check_arm_catalog)
            add_test(
                NAME cdisasm_arm_catalog_freshness_tests
                COMMAND
                    "${Python3_EXECUTABLE}"
                    -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_arm_assembly_catalog.py"
                    --arm-root "${CDISASM_ARM_AARCHMRS_ROOT}"
                    --check)
            set_tests_properties(
                cdisasm_arm_catalog_freshness_tests
                PROPERTIES LABELS "codegen;generated")
        endif()
    endif()

    # Compile the checked-in source-tree fallback without linking cdisasm and
    # without exposing the generated build-tree configuration header. This
    # keeps manual builds and editor indexing aligned with the default tuple.
    add_library(
        cdisasm_source_fallback_config_probe
        OBJECT
        tests/test_source_fallback_config.c)
    target_compile_features(
        cdisasm_source_fallback_config_probe
        PRIVATE c_std_11)
    target_include_directories(
        cdisasm_source_fallback_config_probe
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")

    add_test(
        NAME cdisasm_subproject_linkage_tests
        COMMAND
            "${CMAKE_COMMAND}"
            "-DCDISASM_SOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DCDISASM_BINARY_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_subproject_linkage.cmake")
    set_tests_properties(
        cdisasm_subproject_linkage_tests
        PROPERTIES LABELS "cmake;integration" TIMEOUT 300)

    if(CMAKE_CONFIGURATION_TYPES)
        set(_cdisasm_overlay_multi_config ON)
    else()
        set(_cdisasm_overlay_multi_config OFF)
    endif()
    set(_cdisasm_overlay_config "${CMAKE_BUILD_TYPE}")
    if(_cdisasm_overlay_config STREQUAL "")
        set(_cdisasm_overlay_config Release)
    endif()
    add_test(
        NAME cdisasm_variant_overlay_tests
        COMMAND
            "${CMAKE_COMMAND}"
            "-DCDISASM_SOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DCDISASM_BINARY_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}"
            "-DCDISASM_OVERLAY_GENERATOR:STRING=${CMAKE_GENERATOR}"
            "-DCDISASM_OVERLAY_GENERATOR_PLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
            "-DCDISASM_OVERLAY_GENERATOR_TOOLSET:STRING=${CMAKE_GENERATOR_TOOLSET}"
            "-DCDISASM_OVERLAY_GENERATOR_INSTANCE:STRING=${CMAKE_GENERATOR_INSTANCE}"
            "-DCDISASM_OVERLAY_MAKE_PROGRAM:FILEPATH=${CMAKE_MAKE_PROGRAM}"
            "-DCDISASM_OVERLAY_C_COMPILER:FILEPATH=${CMAKE_C_COMPILER}"
            "-DCDISASM_OVERLAY_TOOLCHAIN_FILE:FILEPATH=${CMAKE_TOOLCHAIN_FILE}"
            "-DCDISASM_OVERLAY_MULTI_CONFIG:BOOL=${_cdisasm_overlay_multi_config}"
            "-DCDISASM_OVERLAY_CONFIG:STRING=${_cdisasm_overlay_config}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_variant_overlay.cmake")
    set_tests_properties(
        cdisasm_variant_overlay_tests
        PROPERTIES LABELS "cmake;install;integration" TIMEOUT 600)
    unset(_cdisasm_overlay_config)
    unset(_cdisasm_overlay_multi_config)

    add_executable(cdisasm_common_tests tests/test_common.c)
    target_compile_features(cdisasm_common_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_common_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_common_tests COMMAND cdisasm_common_tests)

    add_executable(
        cdisasm_current_cpu_tests
        tests/test_current_cpu.c
        src/cdisasm_cpu_identify.c)
    target_compile_features(cdisasm_current_cpu_tests PRIVATE c_std_11)
    target_include_directories(
        cdisasm_current_cpu_tests
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(cdisasm_current_cpu_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_current_cpu_tests COMMAND cdisasm_current_cpu_tests)
    set_tests_properties(
        cdisasm_current_cpu_tests
        PROPERTIES LABELS "cpu-detection")

    add_executable(
        cdisasm_ppc_current_cpu_tests
        tests/test_ppc_current_cpu.c
        src/cdisasm_cpu_identify.c)
    target_compile_features(cdisasm_ppc_current_cpu_tests PRIVATE c_std_11)
    target_include_directories(cdisasm_ppc_current_cpu_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(cdisasm_ppc_current_cpu_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_ppc_current_cpu_tests COMMAND cdisasm_ppc_current_cpu_tests)
    set_tests_properties(cdisasm_ppc_current_cpu_tests PROPERTIES LABELS "ppc;cpu-detection")

    add_executable(cdisasm_decode_tests tests/test_decode.c)
    target_compile_features(cdisasm_decode_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_decode_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_decode_tests COMMAND cdisasm_decode_tests)

    if(_cdisasm_has_fuzzers AND (USE_ARCH_X86 OR USE_ARCH_ARM))
        add_test(
            NAME cdisasm_fuzz_corpus_seed_tests
            COMMAND
                "${CMAKE_COMMAND}"
                "-DCDISASM_SOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
                "-DCDISASM_AUDIT_X86:BOOL=${USE_ARCH_X86}"
                "-DCDISASM_AUDIT_ARM:BOOL=${USE_ARCH_ARM}"
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_fuzz_corpus_seeds.cmake")
        set_tests_properties(
            cdisasm_fuzz_corpus_seed_tests
            PROPERTIES LABELS "corpus;fuzz")
    endif()

    if(USE_ARCH_X86 OR USE_ARCH_ARM OR USE_ARCH_MIPS)
        add_executable(
            cdisasm_extra_opcode_contract_tests
            tests/test_extra_opcode_contract.c)
        target_compile_features(
            cdisasm_extra_opcode_contract_tests
            PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_extra_opcode_contract_tests
            PRIVATE cdisasm)
        add_test(
            NAME cdisasm_extra_opcode_contract_tests
            COMMAND cdisasm_extra_opcode_contract_tests)
        set_tests_properties(
            cdisasm_extra_opcode_contract_tests
            PROPERTIES LABELS "abi;extra-opcodes")
    endif()

    if(USE_ARCH_X86)
        add_executable(cdisasm_x86_base_tests tests/test_x86_base.c)
        target_compile_features(cdisasm_x86_base_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_x86_base_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_x86_base_tests COMMAND cdisasm_x86_base_tests)
        set_tests_properties(cdisasm_x86_base_tests PROPERTIES LABELS "base;x86")

        add_executable(cdisasm_x86_flag_tests tests/test_x86_flags.c)
        target_compile_features(cdisasm_x86_flag_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_x86_flag_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_x86_flag_tests COMMAND cdisasm_x86_flag_tests)
        set_tests_properties(
            cdisasm_x86_flag_tests
            PROPERTIES LABELS "abi;extra-opcodes;x86")

        if(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES)
            add_executable(cdisasm_tests tests/test_x86.c)
            target_compile_features(cdisasm_tests PRIVATE c_std_11)
            target_link_libraries(cdisasm_tests PRIVATE cdisasm)
            add_test(NAME cdisasm_tests COMMAND cdisasm_tests)
        endif()

        add_executable(cdisasm_x86_modern_tests tests/test_x86_modern.c)
        target_compile_features(cdisasm_x86_modern_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_x86_modern_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_x86_modern_tests COMMAND cdisasm_x86_modern_tests)
        set_tests_properties(
            cdisasm_x86_modern_tests
            PROPERTIES LABELS "extra-opcodes;x86")

        add_executable(cdisasm_x86_cet_tests tests/test_x86_cet.c)
        target_compile_features(cdisasm_x86_cet_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_x86_cet_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_x86_cet_tests COMMAND cdisasm_x86_cet_tests)
        set_tests_properties(
            cdisasm_x86_cet_tests
            PROPERTIES LABELS "cet;extra-opcodes;x86")

        add_executable(cdisasm_x86_mpx_tests tests/test_x86_mpx.c)
        target_compile_features(cdisasm_x86_mpx_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_x86_mpx_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_x86_mpx_tests COMMAND cdisasm_x86_mpx_tests)
        set_tests_properties(cdisasm_x86_mpx_tests
            PROPERTIES LABELS "extra-opcodes;mpx;x86")

        add_executable(cdisasm_x86_apx_movbe_tests tests/test_x86_apx_movbe.c)
        target_compile_features(cdisasm_x86_apx_movbe_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_x86_apx_movbe_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_x86_apx_movbe_tests
            COMMAND cdisasm_x86_apx_movbe_tests)
        set_tests_properties(cdisasm_x86_apx_movbe_tests
            PROPERTIES LABELS "apx;extra-opcodes;movbe;x86")

        add_executable(cdisasm_x86_waitpkg_tests tests/test_x86_waitpkg.c)
        target_compile_features(cdisasm_x86_waitpkg_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_x86_waitpkg_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_waitpkg_tests
            COMMAND cdisasm_x86_waitpkg_tests)
        set_tests_properties(
            cdisasm_x86_waitpkg_tests
            PROPERTIES LABELS "extra-opcodes;system;waitpkg;x86")

        add_executable(
            cdisasm_x86_system_modern_tests
            tests/test_x86_system_modern.c)
        target_compile_features(
            cdisasm_x86_system_modern_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_system_modern_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_system_modern_tests
            COMMAND cdisasm_x86_system_modern_tests)
        set_tests_properties(
            cdisasm_x86_system_modern_tests
            PROPERTIES LABELS "extra-opcodes;memory-hints;system;x86")

        add_executable(
            cdisasm_x86_expansion_tests
            tests/test_x86_expansion.c)
        target_compile_features(
            cdisasm_x86_expansion_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_expansion_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_expansion_tests
            COMMAND cdisasm_x86_expansion_tests)
        set_tests_properties(
            cdisasm_x86_expansion_tests
            PROPERTIES LABELS "extra-opcodes;x86")

        add_executable(
            cdisasm_x86_evex_fma_tests
            tests/test_x86_evex_fma.c)
        target_compile_features(
            cdisasm_x86_evex_fma_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_fma_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_fma_tests
            COMMAND cdisasm_x86_evex_fma_tests)
        set_tests_properties(
            cdisasm_x86_evex_fma_tests
            PROPERTIES LABELS "avx512;evex;extra-opcodes;fma3;x86")

        add_executable(
            cdisasm_x86_amd_expansion_tests
            tests/test_x86_amd_expansion.c)
        target_compile_features(
            cdisasm_x86_amd_expansion_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_amd_expansion_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_amd_expansion_tests
            COMMAND cdisasm_x86_amd_expansion_tests)
        set_tests_properties(
            cdisasm_x86_amd_expansion_tests
            PROPERTIES LABELS "extra-opcodes;x86;amd")

        add_executable(
            cdisasm_x86_xop_map9_tests
            tests/test_x86_xop_map9.c)
        target_compile_features(
            cdisasm_x86_xop_map9_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_xop_map9_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_xop_map9_tests
            COMMAND cdisasm_x86_xop_map9_tests)
        set_tests_properties(
            cdisasm_x86_xop_map9_tests
            PROPERTIES LABELS "amd;extra-opcodes;x86;xop")

        add_executable(
            cdisasm_x86_xop_remaining_tests
            tests/test_x86_xop_remaining.c)
        target_compile_features(
            cdisasm_x86_xop_remaining_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_xop_remaining_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_xop_remaining_tests
            COMMAND cdisasm_x86_xop_remaining_tests)
        set_tests_properties(
            cdisasm_x86_xop_remaining_tests
            PROPERTIES LABELS "amd;extra-opcodes;x86;xop")

        add_executable(
            cdisasm_x86_crypto_modern_tests
            tests/test_x86_crypto_modern.c)
        target_compile_features(
            cdisasm_x86_crypto_modern_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_crypto_modern_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_crypto_modern_tests
            COMMAND cdisasm_x86_crypto_modern_tests)
        set_tests_properties(
            cdisasm_x86_crypto_modern_tests
            PROPERTIES LABELS "crypto;evex;extra-opcodes;sm3;sm4;x86")

        add_executable(
            cdisasm_x86_avx_core_tests
            tests/test_x86_avx_core.c)
        target_compile_features(
            cdisasm_x86_avx_core_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_avx_core_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_avx_core_tests
            COMMAND cdisasm_x86_avx_core_tests)
        set_tests_properties(
            cdisasm_x86_avx_core_tests
            PROPERTIES LABELS "avx;avx512;evex;extra-opcodes;x86")

        add_executable(
            cdisasm_x86_vmovdqa32_tests
            tests/test_x86_vmovdqa32.c)
        target_compile_features(
            cdisasm_x86_vmovdqa32_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovdqa32_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovdqa32_tests
            COMMAND cdisasm_x86_vmovdqa32_tests)
        set_tests_properties(
            cdisasm_x86_vmovdqa32_tests
            PROPERTIES LABELS "avx512;evex;extra-opcodes;x86")

        add_executable(
            cdisasm_x86_kmask_tests
            tests/test_x86_kmask.c)
        target_compile_features(
            cdisasm_x86_kmask_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_kmask_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_kmask_tests
            COMMAND cdisasm_x86_kmask_tests)
        set_tests_properties(
            cdisasm_x86_kmask_tests
            PROPERTIES LABELS "avx512;extra-opcodes;kmask;vex;x86")

        add_executable(
            cdisasm_x86_evex_compare_tests
            tests/test_x86_evex_compare.c)
        target_compile_features(
            cdisasm_x86_evex_compare_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_compare_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_compare_tests
            COMMAND cdisasm_x86_evex_compare_tests)
        set_tests_properties(
            cdisasm_x86_evex_compare_tests
            PROPERTIES LABELS
                "avx10;avx512;compare;evex;extra-opcodes;x86")

        add_executable(
            cdisasm_x86_evex_integer_minmax_tests
            tests/test_x86_evex_integer_minmax.c)
        target_compile_features(
            cdisasm_x86_evex_integer_minmax_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_integer_minmax_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_integer_minmax_tests
            COMMAND cdisasm_x86_evex_integer_minmax_tests)
        set_tests_properties(
            cdisasm_x86_evex_integer_minmax_tests
            PROPERTIES LABELS
                "avx10;avx512;evex;extra-opcodes;integer;vex;x86")

        add_executable(
            cdisasm_x86_gfni_tests
            tests/test_x86_gfni.c)
        target_compile_features(
            cdisasm_x86_gfni_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_gfni_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_gfni_tests
            COMMAND cdisasm_x86_gfni_tests)
        set_tests_properties(
            cdisasm_x86_gfni_tests
            PROPERTIES LABELS
                "apx;avx;avx10;avx512;evex;extra-opcodes;gfni;vex;x86")

        add_executable(
            cdisasm_x86_evex_integer_add_sub_tests
            tests/test_x86_evex_integer_add_sub.c)
        target_compile_features(
            cdisasm_x86_evex_integer_add_sub_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_integer_add_sub_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_integer_add_sub_tests
            COMMAND cdisasm_x86_evex_integer_add_sub_tests)
        set_tests_properties(
            cdisasm_x86_evex_integer_add_sub_tests
            PROPERTIES LABELS
                "add-sub;avx10;avx512;evex;extra-opcodes;integer;x86")

        add_executable(
            cdisasm_x86_evex_integer_logical_tests
            tests/test_x86_evex_integer_logical.c)
        target_compile_features(
            cdisasm_x86_evex_integer_logical_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_integer_logical_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_integer_logical_tests
            COMMAND cdisasm_x86_evex_integer_logical_tests)
        set_tests_properties(
            cdisasm_x86_evex_integer_logical_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;evex;extra-opcodes;integer;logical;x86")

        add_executable(
            cdisasm_x86_evex_average_tests
            tests/test_x86_evex_average.c)
        target_compile_features(
            cdisasm_x86_evex_average_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_average_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_average_tests
            COMMAND cdisasm_x86_evex_average_tests)
        set_tests_properties(
            cdisasm_x86_evex_average_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;evex;extra-opcodes;integer;x86")

        add_executable(
            cdisasm_x86_variable_shift_tests
            tests/test_x86_variable_shift.c)
        target_compile_features(
            cdisasm_x86_variable_shift_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_variable_shift_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_variable_shift_tests
            COMMAND cdisasm_x86_variable_shift_tests)
        set_tests_properties(
            cdisasm_x86_variable_shift_tests
            PROPERTIES LABELS
                "apx;avx10;avx2;avx512;evex;extra-opcodes;integer;shift;vex;x86")

        add_executable(
            cdisasm_x86_variable_word_shift_tests
            tests/test_x86_variable_word_shift.c)
        target_compile_features(
            cdisasm_x86_variable_word_shift_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_variable_word_shift_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_variable_word_shift_tests
            COMMAND cdisasm_x86_variable_word_shift_tests)
        set_tests_properties(
            cdisasm_x86_variable_word_shift_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;avx512bw;evex;extra-opcodes;integer;shift;x86")

        add_executable(
            cdisasm_x86_variable_rotate_tests
            tests/test_x86_variable_rotate.c)
        target_compile_features(
            cdisasm_x86_variable_rotate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_variable_rotate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_variable_rotate_tests
            COMMAND cdisasm_x86_variable_rotate_tests)
        set_tests_properties(
            cdisasm_x86_variable_rotate_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;evex;extra-opcodes;integer;rotate;x86")

        add_executable(
            cdisasm_x86_immediate_rotate_tests
            tests/test_x86_immediate_rotate.c)
        target_compile_features(
            cdisasm_x86_immediate_rotate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_immediate_rotate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_immediate_rotate_tests
            COMMAND cdisasm_x86_immediate_rotate_tests)
        set_tests_properties(
            cdisasm_x86_immediate_rotate_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;evex;extra-opcodes;immediate;integer;rotate;x86")

        add_executable(
            cdisasm_x86_immediate_shift_tests
            tests/test_x86_immediate_shift.c)
        target_compile_features(
            cdisasm_x86_immediate_shift_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_immediate_shift_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_immediate_shift_tests
            COMMAND cdisasm_x86_immediate_shift_tests)
        set_tests_properties(
            cdisasm_x86_immediate_shift_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;evex;extra-opcodes;immediate;integer;shift;x86")

        add_executable(
            cdisasm_x86_immediate_shift_group_tests
            tests/test_x86_immediate_shift_groups.c)
        target_compile_features(
            cdisasm_x86_immediate_shift_group_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_immediate_shift_group_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_immediate_shift_group_tests
            COMMAND cdisasm_x86_immediate_shift_group_tests)
        set_tests_properties(
            cdisasm_x86_immediate_shift_group_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;avx512bw;evex;extra-opcodes;immediate;integer;shift;x86")

        add_executable(
            cdisasm_x86_evex_vbmi2_double_shift_tests
            tests/test_x86_evex_vbmi2_double_shift.c)
        target_compile_features(
            cdisasm_x86_evex_vbmi2_double_shift_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_vbmi2_double_shift_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_vbmi2_double_shift_tests
            COMMAND cdisasm_x86_evex_vbmi2_double_shift_tests)
        set_tests_properties(
            cdisasm_x86_evex_vbmi2_double_shift_tests
            PROPERTIES LABELS
                "avx10;avx512;avx512vbmi2;evex;extra-opcodes;integer;shift;x86")

        add_executable(
            cdisasm_x86_evex_compress_expand_tests
            tests/test_x86_evex_compress_expand.c)
        target_compile_features(
            cdisasm_x86_evex_compress_expand_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_compress_expand_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_compress_expand_tests
            COMMAND cdisasm_x86_evex_compress_expand_tests)
        set_tests_properties(
            cdisasm_x86_evex_compress_expand_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;avx512vbmi2;compress-expand;evex;extra-opcodes;x86")

        add_executable(
            cdisasm_x86_evex_bitalg_popcount_tests
            tests/test_x86_evex_bitalg_popcount.c)
        target_compile_features(
            cdisasm_x86_evex_bitalg_popcount_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_bitalg_popcount_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_bitalg_popcount_tests
            COMMAND cdisasm_x86_evex_bitalg_popcount_tests)
        set_tests_properties(
            cdisasm_x86_evex_bitalg_popcount_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;avx512bitalg;avx512vpopcntdq;evex;extra-opcodes;integer;popcount;x86")

        add_executable(
            cdisasm_x86_evex_avx512cd_tests
            tests/test_x86_evex_avx512cd.c)
        target_compile_features(
            cdisasm_x86_evex_avx512cd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_avx512cd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_avx512cd_tests
            COMMAND cdisasm_x86_evex_avx512cd_tests)
        set_tests_properties(
            cdisasm_x86_evex_avx512cd_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;avx512cd;evex;extra-opcodes;integer;x86")

        add_executable(
            cdisasm_x86_evex_avx512vnni_tests
            tests/test_x86_evex_avx512vnni.c)
        target_compile_features(
            cdisasm_x86_evex_avx512vnni_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_avx512vnni_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_avx512vnni_tests
            COMMAND cdisasm_x86_evex_avx512vnni_tests)
        set_tests_properties(
            cdisasm_x86_evex_avx512vnni_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;avx512vnni;evex;extra-opcodes;integer;x86")

        add_executable(
            cdisasm_x86_avx_vnni_tests
            tests/test_x86_avx_vnni.c)
        target_compile_features(
            cdisasm_x86_avx_vnni_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_avx_vnni_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_avx_vnni_tests
            COMMAND cdisasm_x86_avx_vnni_tests)
        set_tests_properties(
            cdisasm_x86_avx_vnni_tests
            PROPERTIES LABELS
                "avx;avx-vnni;extra-opcodes;integer;vex;x86")

        add_executable(
            cdisasm_x86_avx_vnni_int8_tests
            tests/test_x86_avx_vnni_int8.c)
        target_compile_features(
            cdisasm_x86_avx_vnni_int8_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_avx_vnni_int8_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_avx_vnni_int8_tests
            COMMAND cdisasm_x86_avx_vnni_int8_tests)
        set_tests_properties(
            cdisasm_x86_avx_vnni_int8_tests
            PROPERTIES LABELS
                "avx;avx-vnni;avx-vnni-int8;extra-opcodes;integer;vex;x86")

        add_executable(
            cdisasm_x86_avx_vnni_int16_tests
            tests/test_x86_avx_vnni_int16.c)
        target_compile_features(
            cdisasm_x86_avx_vnni_int16_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_avx_vnni_int16_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_avx_vnni_int16_tests
            COMMAND cdisasm_x86_avx_vnni_int16_tests)
        set_tests_properties(
            cdisasm_x86_avx_vnni_int16_tests
            PROPERTIES LABELS
                "avx;avx-vnni;avx-vnni-int16;extra-opcodes;integer;vex;x86")

        add_executable(
            cdisasm_x86_avx512_4vnniw_tests
            tests/test_x86_avx512_4vnniw.c)
        target_compile_features(
            cdisasm_x86_avx512_4vnniw_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_avx512_4vnniw_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_avx512_4vnniw_tests
            COMMAND cdisasm_x86_avx512_4vnniw_tests)
        set_tests_properties(
            cdisasm_x86_avx512_4vnniw_tests
            PROPERTIES LABELS
                "avx512;avx512-4vnniw;evex;extra-opcodes;integer;knights-mill;x86")

        add_executable(
            cdisasm_x86_avx512_4fmaps_tests
            tests/test_x86_avx512_4fmaps.c)
        target_compile_features(
            cdisasm_x86_avx512_4fmaps_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_avx512_4fmaps_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_avx512_4fmaps_tests
            COMMAND cdisasm_x86_avx512_4fmaps_tests)
        set_tests_properties(
            cdisasm_x86_avx512_4fmaps_tests
            PROPERTIES LABELS
                "avx512;avx512-4fmaps;evex;extra-opcodes;fma;knights-mill;x86")

        add_executable(
            cdisasm_x86_evex_vgetexp_tests
            tests/test_x86_evex_vgetexp.c)
        target_compile_features(
            cdisasm_x86_evex_vgetexp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_vgetexp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_vgetexp_tests
            COMMAND cdisasm_x86_evex_vgetexp_tests)
        set_tests_properties(
            cdisasm_x86_evex_vgetexp_tests
            PROPERTIES LABELS
                "avx10;avx512;avx512f;evex;extra-opcodes;floating-point;x86")

        add_executable(
            cdisasm_x86_evex_vgetexp16_tests
            tests/test_x86_evex_vgetexp16.c)
        target_compile_features(
            cdisasm_x86_evex_vgetexp16_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_vgetexp16_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_vgetexp16_tests
            COMMAND cdisasm_x86_evex_vgetexp16_tests)
        set_tests_properties(
            cdisasm_x86_evex_vgetexp16_tests
            PROPERTIES LABELS
                "avx10;avx10.2;avx512;avx512fp16;bf16;evex;extra-opcodes;floating-point;x86")

        add_executable(
            cdisasm_x86_evex_avx512vbmi_tests
            tests/test_x86_evex_avx512vbmi.c)
        target_compile_features(
            cdisasm_x86_evex_avx512vbmi_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_avx512vbmi_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_avx512vbmi_tests
            COMMAND cdisasm_x86_evex_avx512vbmi_tests)
        set_tests_properties(
            cdisasm_x86_evex_avx512vbmi_tests
            PROPERTIES LABELS
                "apx;avx10;avx512;avx512vbmi;evex;extra-opcodes;integer;permute;x86")

        add_executable(
            cdisasm_x86_expanded_family_flag_tests
            tests/test_x86_expanded_family_flags.c)
        target_compile_features(
            cdisasm_x86_expanded_family_flag_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_expanded_family_flag_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_expanded_family_flag_tests
            COMMAND cdisasm_x86_expanded_family_flag_tests)
        set_tests_properties(
            cdisasm_x86_expanded_family_flag_tests
            PROPERTIES LABELS
                "amx;avx512;cpu-gates;extra-opcodes;flags;runtime;x86")

        add_executable(
            cdisasm_x86_family_descriptor_tests
            tests/test_x86_families.c)
        target_compile_features(
            cdisasm_x86_family_descriptor_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_family_descriptor_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_family_descriptor_tests
            COMMAND cdisasm_x86_family_descriptor_tests)
        set_tests_properties(
            cdisasm_x86_family_descriptor_tests
            PROPERTIES LABELS
                "cpu-gates;families;metadata;x86")

        add_executable(
            cdisasm_x86_current_families_tests
            tests/test_x86_current_families.c)
        target_compile_features(
            cdisasm_x86_current_families_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_current_families_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_current_families_tests
            COMMAND cdisasm_x86_current_families_tests)
        set_tests_properties(
            cdisasm_x86_current_families_tests
            PROPERTIES LABELS
                "cpu-detection;cpu-gates;families;runtime;x86")

        add_executable(
            cdisasm_x86_saturating_add_sub_tests
            tests/test_x86_saturating_add_sub.c)
        target_compile_features(
            cdisasm_x86_saturating_add_sub_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_saturating_add_sub_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_saturating_add_sub_tests
            COMMAND cdisasm_x86_saturating_add_sub_tests)
        set_tests_properties(
            cdisasm_x86_saturating_add_sub_tests
            PROPERTIES LABELS
                "add-sub;avx;avx10;avx2;avx512;evex;extra-opcodes;integer;saturating;vex;x86")

        add_executable(
            cdisasm_x86_evex_integer_multiply_tests
            tests/test_x86_evex_integer_multiply.c)
        target_compile_features(
            cdisasm_x86_evex_integer_multiply_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_evex_integer_multiply_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_evex_integer_multiply_tests
            COMMAND cdisasm_x86_evex_integer_multiply_tests)
        set_tests_properties(
            cdisasm_x86_evex_integer_multiply_tests
            PROPERTIES LABELS
                "avx10;avx512;evex;extra-opcodes;integer;multiply;x86")

        add_executable(
            cdisasm_x86_nextgen_tests
            tests/test_x86_nextgen.c)
        target_compile_features(
            cdisasm_x86_nextgen_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_nextgen_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_nextgen_tests
            COMMAND cdisasm_x86_nextgen_tests)
        set_tests_properties(
            cdisasm_x86_nextgen_tests
            PROPERTIES LABELS
                "amx;apx;avx10;evex;extra-opcodes;x86")

        add_executable(
            cdisasm_x86_rao_int_tests
            tests/test_x86_rao_int.c)
        target_compile_features(
            cdisasm_x86_rao_int_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_rao_int_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_rao_int_tests
            COMMAND cdisasm_x86_rao_int_tests)
        set_tests_properties(
            cdisasm_x86_rao_int_tests
            PROPERTIES LABELS
                "atomic;extra-opcodes;legacy;rao-int;x86")

        add_executable(
            cdisasm_x86_bsr_user_msr_tests
            tests/test_x86_bsr_user_msr.c)
        target_compile_features(
            cdisasm_x86_bsr_user_msr_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_bsr_user_msr_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_bsr_user_msr_tests
            COMMAND cdisasm_x86_bsr_user_msr_tests)
        set_tests_properties(
            cdisasm_x86_bsr_user_msr_tests
            PROPERTIES LABELS
                "ace;apx;extra-opcodes;state;system;user-msr;x86")

        add_executable(
            cdisasm_x86_msr_system_tests
            tests/test_x86_msr_system.c)
        target_compile_features(
            cdisasm_x86_msr_system_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_msr_system_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_msr_system_tests
            COMMAND cdisasm_x86_msr_system_tests)
        set_tests_properties(
            cdisasm_x86_msr_system_tests
            PROPERTIES LABELS
                "apx;extra-opcodes;msr;privileged;rex2;system;x86")

        add_executable(
            cdisasm_x86_enqcmd_tests
            tests/test_x86_enqcmd.c)
        target_compile_features(
            cdisasm_x86_enqcmd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_enqcmd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_enqcmd_tests
            COMMAND cdisasm_x86_enqcmd_tests)
        set_tests_properties(
            cdisasm_x86_enqcmd_tests
            PROPERTIES LABELS
                "apx;enqcmd;extra-opcodes;legacy;system;user-msr;x86")

        add_executable(
            cdisasm_x86_keylocker_aes_tests
            tests/test_x86_keylocker_aes.c)
        target_compile_features(
            cdisasm_x86_keylocker_aes_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_keylocker_aes_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_keylocker_aes_tests
            COMMAND cdisasm_x86_keylocker_aes_tests)
        set_tests_properties(
            cdisasm_x86_keylocker_aes_tests
            PROPERTIES LABELS
                "aes;extra-opcodes;key-management;keylocker;legacy;security;x86")

        add_executable(
            cdisasm_x86_hreset_tests
            tests/test_x86_hreset.c)
        target_compile_features(
            cdisasm_x86_hreset_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_hreset_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_hreset_tests
            COMMAND cdisasm_x86_hreset_tests)
        set_tests_properties(
            cdisasm_x86_hreset_tests
            PROPERTIES LABELS
                "extra-opcodes;hreset;legacy;privileged;system;x86")

        add_executable(
            cdisasm_x86_cldemote_tests
            tests/test_x86_cldemote.c)
        target_compile_features(
            cdisasm_x86_cldemote_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_cldemote_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_cldemote_tests
            COMMAND cdisasm_x86_cldemote_tests)
        set_tests_properties(
            cdisasm_x86_cldemote_tests
            PROPERTIES LABELS
                "apx;cldemote;extra-opcodes;legacy;memory-hint;nop;rex2;x86")

        add_executable(
            cdisasm_x86_clzero_tests
            tests/test_x86_clzero.c)
        target_compile_features(
            cdisasm_x86_clzero_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_clzero_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_clzero_tests
            COMMAND cdisasm_x86_clzero_tests)
        set_tests_properties(
            cdisasm_x86_clzero_tests
            PROPERTIES LABELS
                "amd;apx;clzero;extra-opcodes;legacy;rex2;x86")

        add_executable(
            cdisasm_x86_rdpru_tests
            tests/test_x86_rdpru.c)
        target_compile_features(
            cdisasm_x86_rdpru_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_rdpru_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_rdpru_tests
            COMMAND cdisasm_x86_rdpru_tests)
        set_tests_properties(
            cdisasm_x86_rdpru_tests
            PROPERTIES LABELS
                "amd;apx;extra-opcodes;legacy;rdpru;rex2;x86")

        add_executable(
            cdisasm_x86_prefetchrst2_wt1_tests
            tests/test_x86_prefetchrst2_wt1.c)
        target_compile_features(
            cdisasm_x86_prefetchrst2_wt1_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_prefetchrst2_wt1_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_prefetchrst2_wt1_tests
            COMMAND cdisasm_x86_prefetchrst2_wt1_tests)
        set_tests_properties(
            cdisasm_x86_prefetchrst2_wt1_tests
            PROPERTIES LABELS
                "apx;extra-opcodes;legacy;memory-hint;movrs;nop;prefetchwt1;rex2;x86")

        add_executable(
            cdisasm_x86_ptwrite_tests
            tests/test_x86_ptwrite.c)
        target_compile_features(
            cdisasm_x86_ptwrite_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_ptwrite_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_ptwrite_tests
            COMMAND cdisasm_x86_ptwrite_tests)
        set_tests_properties(
            cdisasm_x86_ptwrite_tests
            PROPERTIES LABELS
                "apx;extra-opcodes;legacy;ptwrite;rex2;x86")

        add_executable(
            cdisasm_x86_movnti_tests
            tests/test_x86_movnti.c)
        target_compile_features(
            cdisasm_x86_movnti_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_movnti_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_movnti_tests
            COMMAND cdisasm_x86_movnti_tests)
        set_tests_properties(
            cdisasm_x86_movnti_tests
            PROPERTIES LABELS
                "apx;extra-opcodes;legacy;movnti;rex2;sse2;x86")

        add_executable(
            cdisasm_x86_non_temporal_simd_store_tests
            tests/test_x86_non_temporal_simd_stores.c)
        target_compile_features(
            cdisasm_x86_non_temporal_simd_store_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_non_temporal_simd_store_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_non_temporal_simd_store_tests
            COMMAND cdisasm_x86_non_temporal_simd_store_tests)
        set_tests_properties(
            cdisasm_x86_non_temporal_simd_store_tests
            PROPERTIES LABELS
                "apx;avx;avx512;extra-opcodes;legacy;movnt;rex2;simd;x86")

        add_executable(
            cdisasm_x86_movntdqa_tests
            tests/test_x86_movntdqa.c)
        target_compile_features(
            cdisasm_x86_movntdqa_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_movntdqa_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_movntdqa_tests
            COMMAND cdisasm_x86_movntdqa_tests)
        set_tests_properties(
            cdisasm_x86_movntdqa_tests
            PROPERTIES LABELS
                "apx;avx;avx2;avx512;extra-opcodes;legacy;movnt;simd;x86")

        add_executable(
            cdisasm_x86_lddqu_tests
            tests/test_x86_lddqu.c)
        target_compile_features(
            cdisasm_x86_lddqu_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_lddqu_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_lddqu_tests
            COMMAND cdisasm_x86_lddqu_tests)
        set_tests_properties(
            cdisasm_x86_lddqu_tests
            PROPERTIES LABELS
                "apx;avx;extra-opcodes;lddqu;legacy;rex2;simd;sse3;x86")

        add_executable(
            cdisasm_x86_vmovmsk_tests
            tests/test_x86_vmovmsk.c)
        target_compile_features(
            cdisasm_x86_vmovmsk_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovmsk_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovmsk_tests
            COMMAND cdisasm_x86_vmovmsk_tests)
        set_tests_properties(
            cdisasm_x86_vmovmsk_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;movmsk;simd;vex;x86")

        add_executable(
            cdisasm_x86_vpmovmskb_tests
            tests/test_x86_vpmovmskb.c)
        target_compile_features(
            cdisasm_x86_vpmovmskb_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpmovmskb_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpmovmskb_tests
            COMMAND cdisasm_x86_vpmovmskb_tests)
        set_tests_properties(
            cdisasm_x86_vpmovmskb_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;integer;move-mask;simd;vex;vpmovmskb;x86")

        add_executable(
            cdisasm_x86_vmovq_tests
            tests/test_x86_vmovq.c)
        target_compile_features(
            cdisasm_x86_vmovq_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovq_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovq_tests
            COMMAND cdisasm_x86_vmovq_tests)
        set_tests_properties(
            cdisasm_x86_vmovq_tests
            PROPERTIES LABELS
                "apx;avx;avx512;extra-opcodes;movq;simd;vex;x86")

        add_executable(
            cdisasm_x86_vmovrs_tests
            tests/test_x86_vmovrs.c)
        target_compile_features(
            cdisasm_x86_vmovrs_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovrs_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovrs_tests
            COMMAND cdisasm_x86_vmovrs_tests)
        set_tests_properties(
            cdisasm_x86_vmovrs_tests
            PROPERTIES LABELS
                "apx;avx10;evex;extra-opcodes;movrs;simd;x86")

        add_executable(
            cdisasm_x86_vmovsd_tests
            tests/test_x86_vmovsd.c)
        target_compile_features(
            cdisasm_x86_vmovsd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovsd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovsd_tests
            COMMAND cdisasm_x86_vmovsd_tests)
        set_tests_properties(
            cdisasm_x86_vmovsd_tests
            PROPERTIES LABELS
                "apx;avx;avx512;evex;extra-opcodes;movsd;simd;vex;x86")

        add_executable(
            cdisasm_x86_vmovss_tests
            tests/test_x86_vmovss.c)
        target_compile_features(
            cdisasm_x86_vmovss_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovss_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovss_tests
            COMMAND cdisasm_x86_vmovss_tests)
        set_tests_properties(
            cdisasm_x86_vmovss_tests
            PROPERTIES LABELS
                "apx;avx;avx512;evex;extra-opcodes;movss;simd;vex;x86")

        add_executable(
            cdisasm_x86_vmov_fp16_dup_tests
            tests/test_x86_vmov_fp16_dup.c)
        target_compile_features(
            cdisasm_x86_vmov_fp16_dup_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmov_fp16_dup_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmov_fp16_dup_tests
            COMMAND cdisasm_x86_vmov_fp16_dup_tests)
        set_tests_properties(
            cdisasm_x86_vmov_fp16_dup_tests
            PROPERTIES LABELS
                "apx;avx;avx512;avx512fp16;evex;extra-opcodes;simd;vex;x86")

        add_executable(
            cdisasm_x86_vmovupd_ups_tests
            tests/test_x86_vmovupd_ups.c)
        target_compile_features(
            cdisasm_x86_vmovupd_ups_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovupd_ups_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovupd_ups_tests
            COMMAND cdisasm_x86_vmovupd_ups_tests)
        set_tests_properties(
            cdisasm_x86_vmovupd_ups_tests
            PROPERTIES LABELS
                "apx;avx;avx512;evex;extra-opcodes;simd;vex;vmovupd;vmovups;x86")

        add_executable(
            cdisasm_x86_vmovw_tests
            tests/test_x86_vmovw.c)
        target_compile_features(
            cdisasm_x86_vmovw_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmovw_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmovw_tests
            COMMAND cdisasm_x86_vmovw_tests)
        set_tests_properties(
            cdisasm_x86_vmovw_tests
            PROPERTIES LABELS
                "apx;avx;avx512;avx512fp16;evex;extra-opcodes;movzxc;simd;vmovw;x86")

        add_executable(
            cdisasm_x86_vmpsadbw_tests
            tests/test_x86_vmpsadbw.c)
        target_compile_features(
            cdisasm_x86_vmpsadbw_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmpsadbw_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmpsadbw_tests
            COMMAND cdisasm_x86_vmpsadbw_tests)
        set_tests_properties(
            cdisasm_x86_vmpsadbw_tests
            PROPERTIES LABELS
                "apx;avx;avx2;avx10;avx512;evex;extra-opcodes;mediax;simd;vex;vmpsadbw;x86")

        add_executable(
            cdisasm_x86_vdbpsadbw_tests
            tests/test_x86_vdbpsadbw.c)
        target_compile_features(
            cdisasm_x86_vdbpsadbw_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vdbpsadbw_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vdbpsadbw_tests
            COMMAND cdisasm_x86_vdbpsadbw_tests)
        set_tests_properties(
            cdisasm_x86_vdbpsadbw_tests
            PROPERTIES LABELS
                "apx;avx;avx10;avx512;avx512bw;evex;extra-opcodes;simd;vdbpsadbw;x86")

        add_executable(
            cdisasm_x86_vpternlog_tests
            tests/test_x86_vpternlog.c)
        target_compile_features(
            cdisasm_x86_vpternlog_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpternlog_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpternlog_tests
            COMMAND cdisasm_x86_vpternlog_tests)
        set_tests_properties(
            cdisasm_x86_vpternlog_tests
            PROPERTIES LABELS
                "apx;avx;avx10;avx512;avx512f;evex;extra-opcodes;simd;vpternlog;x86")

        add_executable(
            cdisasm_x86_vmulbf16_tests
            tests/test_x86_vmulbf16.c)
        target_compile_features(
            cdisasm_x86_vmulbf16_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmulbf16_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmulbf16_tests
            COMMAND cdisasm_x86_vmulbf16_tests)
        set_tests_properties(
            cdisasm_x86_vmulbf16_tests
            PROPERTIES LABELS
                "apx;avx;avx10;avx10.2;bf16;evex;extra-opcodes;simd;vmulbf16;x86")

        add_executable(
            cdisasm_x86_vcvtneps2bf16_tests
            tests/test_x86_vcvtneps2bf16.c)
        target_compile_features(
            cdisasm_x86_vcvtneps2bf16_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vcvtneps2bf16_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vcvtneps2bf16_tests
            COMMAND cdisasm_x86_vcvtneps2bf16_tests)
        set_tests_properties(
            cdisasm_x86_vcvtneps2bf16_tests
            PROPERTIES LABELS
                "avx;avx512;avx512bf16;evex;extra-opcodes;simd;vcvtneps2bf16;x86")

        add_executable(
            cdisasm_x86_vbroadcast_block_tests
            tests/test_x86_vbroadcast_blocks.c)
        target_compile_features(
            cdisasm_x86_vbroadcast_block_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vbroadcast_block_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vbroadcast_block_tests
            COMMAND cdisasm_x86_vbroadcast_block_tests)
        set_tests_properties(
            cdisasm_x86_vbroadcast_block_tests
            PROPERTIES LABELS
                "avx;avx512;avx512dq;evex;extra-opcodes;simd;vbroadcast;x86")

        add_executable(
            cdisasm_x86_vbroadcast_x2_tests
            tests/test_x86_vbroadcast_x2.c)
        target_compile_features(
            cdisasm_x86_vbroadcast_x2_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vbroadcast_x2_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vbroadcast_x2_tests
            COMMAND cdisasm_x86_vbroadcast_x2_tests)
        set_tests_properties(
            cdisasm_x86_vbroadcast_x2_tests
            PROPERTIES LABELS
                "avx;avx512;avx512dq;evex;extra-opcodes;simd;vbroadcast;x86")

        add_executable(
            cdisasm_x86_vextract_x8_tests
            tests/test_x86_vextract_x8.c)
        target_compile_features(
            cdisasm_x86_vextract_x8_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vextract_x8_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vextract_x8_tests
            COMMAND cdisasm_x86_vextract_x8_tests)
        set_tests_properties(
            cdisasm_x86_vextract_x8_tests
            PROPERTIES LABELS
                "avx;avx512;avx512dq;evex;extra-opcodes;simd;vextract;x86")

        add_executable(
            cdisasm_x86_vextract_x4_tests
            tests/test_x86_vextract_x4.c)
        target_compile_features(
            cdisasm_x86_vextract_x4_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vextract_x4_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vextract_x4_tests
            COMMAND cdisasm_x86_vextract_x4_tests)
        set_tests_properties(
            cdisasm_x86_vextract_x4_tests
            PROPERTIES LABELS
                "avx;avx512;avx512dq;evex;extra-opcodes;simd;vextract;x86")

        add_executable(
            cdisasm_x86_vmul_fp16_tests
            tests/test_x86_vmul_fp16.c)
        target_compile_features(
            cdisasm_x86_vmul_fp16_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmul_fp16_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmul_fp16_tests
            COMMAND cdisasm_x86_vmul_fp16_tests)
        set_tests_properties(
            cdisasm_x86_vmul_fp16_tests
            PROPERTIES LABELS
                "apx;avx;avx10;avx512;avx512fp16;evex;extra-opcodes;fp16;simd;vmulph;vmulsh;x86")

        add_executable(
            cdisasm_x86_vor_fp_tests
            tests/test_x86_vor_fp.c)
        target_compile_features(
            cdisasm_x86_vor_fp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vor_fp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vor_fp_tests
            COMMAND cdisasm_x86_vor_fp_tests)
        set_tests_properties(
            cdisasm_x86_vor_fp_tests
            PROPERTIES LABELS
                "apx;avx;avx10;avx512;avx512dq;evex;extra-opcodes;floating-point;logical;simd;vex;vorpd;vorps;x86")

        add_executable(
            cdisasm_x86_vp2intersect_tests
            tests/test_x86_vp2intersect.c)
        target_compile_features(
            cdisasm_x86_vp2intersect_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vp2intersect_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vp2intersect_tests
            COMMAND cdisasm_x86_vp2intersect_tests)
        set_tests_properties(
            cdisasm_x86_vp2intersect_tests
            PROPERTIES LABELS
                "apx;avx512;avx512vp2intersect;evex;extra-opcodes;multidest;simd;vp2intersectd;vp2intersectq;x86")

        add_executable(
            cdisasm_x86_vpabs_tests
            tests/test_x86_vpabs.c)
        target_compile_features(
            cdisasm_x86_vpabs_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpabs_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpabs_tests
            COMMAND cdisasm_x86_vpabs_tests)
        set_tests_properties(
            cdisasm_x86_vpabs_tests
            PROPERTIES LABELS
                "apx;avx;avx2;avx10;avx512;avx512bw;evex;extra-opcodes;integer;simd;vex;vpabsb;vpabsd;vpabsq;vpabsw;x86")

        add_executable(
            cdisasm_x86_vpack_tests
            tests/test_x86_vpack.c)
        target_compile_features(
            cdisasm_x86_vpack_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpack_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpack_tests
            COMMAND cdisasm_x86_vpack_tests)
        set_tests_properties(
            cdisasm_x86_vpack_tests
            PROPERTIES LABELS
                "apx;avx;avx2;avx10;avx512;avx512bw;evex;extra-opcodes;integer;pack;saturating;simd;vex;vpackssdw;vpacksswb;vpackusdw;vpackuswb;x86")

        add_executable(
            cdisasm_x86_vpcmpeqq_tests
            tests/test_x86_vpcmpeqq.c)
        target_compile_features(
            cdisasm_x86_vpcmpeqq_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpcmpeqq_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpcmpeqq_tests
            COMMAND cdisasm_x86_vpcmpeqq_tests)
        set_tests_properties(
            cdisasm_x86_vpcmpeqq_tests
            PROPERTIES LABELS
                "avx;avx2;compare;extra-opcodes;integer;simd;vex;vpcmpeqq;x86")

        add_executable(
            cdisasm_x86_vpcmpgtq_tests
            tests/test_x86_vpcmpgtq.c)
        target_compile_features(
            cdisasm_x86_vpcmpgtq_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpcmpgtq_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpcmpgtq_tests
            COMMAND cdisasm_x86_vpcmpgtq_tests)
        set_tests_properties(
            cdisasm_x86_vpcmpgtq_tests
            PROPERTIES LABELS
                "avx;avx2;compare;extra-opcodes;integer;simd;vex;vpcmpgtq;x86")

        add_executable(
            cdisasm_x86_packed_compare_tests
            tests/test_x86_packed_compare.c)
        target_compile_features(
            cdisasm_x86_packed_compare_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_packed_compare_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_packed_compare_tests
            COMMAND cdisasm_x86_packed_compare_tests)
        set_tests_properties(
            cdisasm_x86_packed_compare_tests
            PROPERTIES LABELS
                "avx;avx2;avx512;compare;extra-opcodes;integer;simd;vex;x86")

        add_executable(
            cdisasm_x86_vpaddsub_tests
            tests/test_x86_vpaddsub.c)
        target_compile_features(
            cdisasm_x86_vpaddsub_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpaddsub_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpaddsub_tests
            COMMAND cdisasm_x86_vpaddsub_tests)
        set_tests_properties(
            cdisasm_x86_vpaddsub_tests
            PROPERTIES LABELS
                "add;avx;avx2;extra-opcodes;integer;simd;sub;vex;vpadd;vpsub;x86")

        add_executable(
            cdisasm_x86_vpcmpgtw_tests
            tests/test_x86_vpcmpgtw.c)
        target_compile_features(
            cdisasm_x86_vpcmpgtw_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpcmpgtw_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpcmpgtw_tests
            COMMAND cdisasm_x86_vpcmpgtw_tests)
        set_tests_properties(
            cdisasm_x86_vpcmpgtw_tests
            PROPERTIES LABELS
                "avx;avx2;compare;extra-opcodes;integer;simd;vex;vpcmpgtw;x86")

        add_executable(
            cdisasm_x86_vpmaskmov_tests
            tests/test_x86_vpmaskmov.c)
        target_compile_features(
            cdisasm_x86_vpmaskmov_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpmaskmov_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpmaskmov_tests
            COMMAND cdisasm_x86_vpmaskmov_tests)
        set_tests_properties(
            cdisasm_x86_vpmaskmov_tests
            PROPERTIES LABELS
                "avx2;extra-opcodes;integer;masked-memory;simd;vex;vpmaskmov;x86")

        add_executable(
            cdisasm_x86_vblend_tests
            tests/test_x86_vblend.c)
        target_compile_features(
            cdisasm_x86_vblend_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vblend_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vblend_tests
            COMMAND cdisasm_x86_vblend_tests)
        set_tests_properties(
            cdisasm_x86_vblend_tests
            PROPERTIES LABELS
                "avx;blend;extra-opcodes;immediate;simd;vblendpd;vblendps;vex;x86")

        add_executable(
            cdisasm_x86_vdpp_tests
            tests/test_x86_vdpp.c)
        target_compile_features(
            cdisasm_x86_vdpp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vdpp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vdpp_tests
            COMMAND cdisasm_x86_vdpp_tests)
        set_tests_properties(
            cdisasm_x86_vdpp_tests
            PROPERTIES LABELS
                "avx;dot-product;extra-opcodes;floating-point;immediate;simd;vdppd;vdpps;vex;x86")

        add_executable(
            cdisasm_x86_vmxcsr_tests
            tests/test_x86_vmxcsr.c)
        target_compile_features(
            cdisasm_x86_vmxcsr_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmxcsr_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmxcsr_tests
            COMMAND cdisasm_x86_vmxcsr_tests)
        set_tests_properties(
            cdisasm_x86_vmxcsr_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;mxcsr;simd;vex;vldmxcsr;vstmxcsr;x86")

        add_executable(
            cdisasm_x86_vmaskmov_tests
            tests/test_x86_vmaskmov.c)
        target_compile_features(
            cdisasm_x86_vmaskmov_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmaskmov_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmaskmov_tests
            COMMAND cdisasm_x86_vmaskmov_tests)
        set_tests_properties(
            cdisasm_x86_vmaskmov_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;mask-move;simd;vex;vmaskmovpd;vmaskmovps;x86")

        add_executable(
            cdisasm_x86_vpblend_tests
            tests/test_x86_vpblend.c)
        target_compile_features(
            cdisasm_x86_vpblend_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpblend_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpblend_tests
            COMMAND cdisasm_x86_vpblend_tests)
        set_tests_properties(
            cdisasm_x86_vpblend_tests
            PROPERTIES LABELS
                "avx;avx2;blend;extra-opcodes;immediate;simd;vex;vpblendd;vpblendw;x86")

        add_executable(
            cdisasm_x86_vpblendvb_tests
            tests/test_x86_vpblendvb.c)
        target_compile_features(
            cdisasm_x86_vpblendvb_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpblendvb_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpblendvb_tests
            COMMAND cdisasm_x86_vpblendvb_tests)
        set_tests_properties(
            cdisasm_x86_vpblendvb_tests
            PROPERTIES LABELS
                "avx;avx2;blend;extra-opcodes;selector;simd;vex;vpblendvb;x86")

        add_executable(
            cdisasm_x86_vblendv_tests
            tests/test_x86_vblendv.c)
        target_compile_features(
            cdisasm_x86_vblendv_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vblendv_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vblendv_tests
            COMMAND cdisasm_x86_vblendv_tests)
        set_tests_properties(
            cdisasm_x86_vblendv_tests
            PROPERTIES LABELS
                "avx;blend;extra-opcodes;selector;simd;vblendvpd;vblendvps;vex;x86")

        add_executable(
            cdisasm_x86_vbroadcast128_tests
            tests/test_x86_vbroadcast128.c)
        target_compile_features(
            cdisasm_x86_vbroadcast128_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vbroadcast128_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vbroadcast128_tests
            COMMAND cdisasm_x86_vbroadcast128_tests)
        set_tests_properties(
            cdisasm_x86_vbroadcast128_tests
            PROPERTIES LABELS
                "avx;avx2;broadcast;extra-opcodes;simd;vbroadcastf128;vbroadcasti128;vex;x86")

        add_executable(
            cdisasm_x86_lane_insert_extract_tests
            tests/test_x86_lane_insert_extract.c)
        target_compile_features(
            cdisasm_x86_lane_insert_extract_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_lane_insert_extract_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_lane_insert_extract_tests
            COMMAND cdisasm_x86_lane_insert_extract_tests)
        set_tests_properties(
            cdisasm_x86_lane_insert_extract_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;extract;immediate;insert;simd;vex;vextractf128;vextracti128;vinsertf128;vinserti128;x86")

        add_executable(
            cdisasm_x86_vextractps_vinsertps_tests
            tests/test_x86_vextractps_vinsertps.c)
        target_compile_features(
            cdisasm_x86_vextractps_vinsertps_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vextractps_vinsertps_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vextractps_vinsertps_tests
            COMMAND cdisasm_x86_vextractps_vinsertps_tests)
        set_tests_properties(
            cdisasm_x86_vextractps_vinsertps_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;extract;immediate;insert;simd;vex;vextractps;vinsertps;x86")

        add_executable(
            cdisasm_x86_vperm2_128_tests
            tests/test_x86_vperm2_128.c)
        target_compile_features(
            cdisasm_x86_vperm2_128_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vperm2_128_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vperm2_128_tests
            COMMAND cdisasm_x86_vperm2_128_tests)
        set_tests_properties(
            cdisasm_x86_vperm2_128_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;immediate;permute;simd;vex;vperm2f128;vperm2i128;x86")

        add_executable(
            cdisasm_x86_vpermd_vpermps_tests
            tests/test_x86_vpermd_vpermps.c)
        target_compile_features(
            cdisasm_x86_vpermd_vpermps_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpermd_vpermps_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpermd_vpermps_tests
            COMMAND cdisasm_x86_vpermd_vpermps_tests)
        set_tests_properties(
            cdisasm_x86_vpermd_vpermps_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;permute;simd;vex;vpermd;vpermps;x86")

        add_executable(
            cdisasm_x86_vpermilpd_vpermilps_tests
            tests/test_x86_vpermilpd_vpermilps.c)
        target_compile_features(
            cdisasm_x86_vpermilpd_vpermilps_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpermilpd_vpermilps_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpermilpd_vpermilps_tests
            COMMAND cdisasm_x86_vpermilpd_vpermilps_tests)
        set_tests_properties(
            cdisasm_x86_vpermilpd_vpermilps_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;immediate;nds;permute;simd;vex;vpermilpd;vpermilps;x86")

        add_executable(
            cdisasm_x86_vpermpd_vpermq_tests
            tests/test_x86_vpermpd_vpermq.c)
        target_compile_features(
            cdisasm_x86_vpermpd_vpermq_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpermpd_vpermq_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpermpd_vpermq_tests
            COMMAND cdisasm_x86_vpermpd_vpermq_tests)
        set_tests_properties(
            cdisasm_x86_vpermpd_vpermq_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;immediate;permute;simd;vex;vpermpd;vpermq;x86")

        add_executable(
            cdisasm_x86_vround_tests
            tests/test_x86_vround.c)
        target_compile_features(
            cdisasm_x86_vround_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vround_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vround_tests
            COMMAND cdisasm_x86_vround_tests)
        set_tests_properties(
            cdisasm_x86_vround_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;floating-point;immediate;round;simd;vex;vroundpd;vroundps;vroundsd;vroundss;x86")

        add_executable(
            cdisasm_x86_vshuf_tests
            tests/test_x86_vshuf.c)
        target_compile_features(
            cdisasm_x86_vshuf_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vshuf_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vshuf_tests
            COMMAND cdisasm_x86_vshuf_tests)
        set_tests_properties(
            cdisasm_x86_vshuf_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;floating-point;immediate;nds;shuffle;simd;vex;vshufpd;vshufps;x86")

        add_executable(
            cdisasm_x86_vtest_tests
            tests/test_x86_vtest.c)
        target_compile_features(
            cdisasm_x86_vtest_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vtest_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vtest_tests
            COMMAND cdisasm_x86_vtest_tests)
        set_tests_properties(
            cdisasm_x86_vtest_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;floating-point;logical;simd;status-flags;vex;vtestpd;vtestps;x86")

        add_executable(
            cdisasm_x86_vptest_tests
            tests/test_x86_vptest.c)
        target_compile_features(
            cdisasm_x86_vptest_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vptest_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vptest_tests
            COMMAND cdisasm_x86_vptest_tests)
        set_tests_properties(
            cdisasm_x86_vptest_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;integer;logical;simd;status-flags;vex;vptest;x86")

        add_executable(
            cdisasm_x86_vucomi_tests
            tests/test_x86_vucomi.c)
        target_compile_features(
            cdisasm_x86_vucomi_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vucomi_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vucomi_tests
            COMMAND cdisasm_x86_vucomi_tests)
        set_tests_properties(
            cdisasm_x86_vucomi_tests
            PROPERTIES LABELS
                "avx;compare;extra-opcodes;floating-point;simd;status-flags;vex;vucomisd;vucomiss;x86")

        add_executable(
            cdisasm_x86_vcomis_tests
            tests/test_x86_vcomis.c)
        target_compile_features(
            cdisasm_x86_vcomis_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vcomis_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vcomis_tests
            COMMAND cdisasm_x86_vcomis_tests)
        set_tests_properties(
            cdisasm_x86_vcomis_tests
            PROPERTIES LABELS
                "avx;compare;extra-opcodes;floating-point;simd;status-flags;vcomisd;vcomiss;vex;x86")

        add_executable(
            cdisasm_x86_vcmp_tests
            tests/test_x86_vcmp.c)
        target_compile_features(
            cdisasm_x86_vcmp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vcmp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vcmp_tests
            COMMAND cdisasm_x86_vcmp_tests)
        set_tests_properties(
            cdisasm_x86_vcmp_tests
            PROPERTIES LABELS
                "avx;compare;extra-opcodes;floating-point;immediate;simd;vcmppd;vcmpps;vcmpsd;vcmpss;vex;x86")

        add_executable(
            cdisasm_x86_vunpck_tests
            tests/test_x86_vunpck.c)
        target_compile_features(
            cdisasm_x86_vunpck_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vunpck_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vunpck_tests
            COMMAND cdisasm_x86_vunpck_tests)
        set_tests_properties(
            cdisasm_x86_vunpck_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;floating-point;simd;unpack;vex;vunpckhpd;vunpckhps;vunpcklpd;vunpcklps;x86")

        add_executable(
            cdisasm_x86_vpunpck_tests
            tests/test_x86_vpunpck.c)
        target_compile_features(
            cdisasm_x86_vpunpck_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpunpck_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpunpck_tests
            COMMAND cdisasm_x86_vpunpck_tests)
        set_tests_properties(
            cdisasm_x86_vpunpck_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;integer;simd;unpack;vex;vpunpckhbw;vpunpckhdq;vpunpckhqdq;vpunpckhwd;vpunpcklbw;vpunpckldq;vpunpcklqdq;vpunpcklwd;x86")

        add_executable(
            cdisasm_x86_vpsign_tests
            tests/test_x86_vpsign.c)
        target_compile_features(
            cdisasm_x86_vpsign_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpsign_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpsign_tests
            COMMAND cdisasm_x86_vpsign_tests)
        set_tests_properties(
            cdisasm_x86_vpsign_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;integer;sign;simd;vex;vpsignb;vpsignd;vpsignw;x86")

        add_executable(
            cdisasm_x86_vpshuf_integer_tests
            tests/test_x86_vpshuf_integer.c)
        target_compile_features(
            cdisasm_x86_vpshuf_integer_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpshuf_integer_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpshuf_integer_tests
            COMMAND cdisasm_x86_vpshuf_integer_tests)
        set_tests_properties(
            cdisasm_x86_vpshuf_integer_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;immediate;integer;shuffle;simd;vex;vpshufd;vpshufhw;vpshuflw;x86")

        add_executable(
            cdisasm_x86_horizontal_integer_tests
            tests/test_x86_horizontal_integer.c)
        target_compile_features(
            cdisasm_x86_horizontal_integer_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_horizontal_integer_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_horizontal_integer_tests
            COMMAND cdisasm_x86_horizontal_integer_tests)
        set_tests_properties(
            cdisasm_x86_horizontal_integer_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;horizontal;integer;simd;vex;vphadd;vphsub;x86")

        add_executable(
            cdisasm_x86_vphminposuw_tests
            tests/test_x86_vphminposuw.c)
        target_compile_features(
            cdisasm_x86_vphminposuw_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vphminposuw_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vphminposuw_tests
            COMMAND cdisasm_x86_vphminposuw_tests)
        set_tests_properties(
            cdisasm_x86_vphminposuw_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;integer;minimum;position;simd;vex;vphminposuw;x86")

        add_executable(
            cdisasm_x86_vpinsr_tests
            tests/test_x86_vpinsr.c)
        target_compile_features(
            cdisasm_x86_vpinsr_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpinsr_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpinsr_tests
            COMMAND cdisasm_x86_vpinsr_tests)
        set_tests_properties(
            cdisasm_x86_vpinsr_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;immediate;insert;integer;simd;vex;vpinsrb;vpinsrd;vpinsrq;vpinsrw;x86")

        add_executable(
            cdisasm_x86_vpextr_tests
            tests/test_x86_vpextr.c)
        target_compile_features(
            cdisasm_x86_vpextr_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpextr_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpextr_tests
            COMMAND cdisasm_x86_vpextr_tests)
        set_tests_properties(
            cdisasm_x86_vpextr_tests
            PROPERTIES LABELS
                "avx;extra-opcodes;extract;immediate;integer;simd;vex;vpextrb;vpextrd;vpextrq;vpextrw;x86")

        add_executable(
            cdisasm_x86_vpmovsx_tests
            tests/test_x86_vpmovsx.c)
        target_compile_features(
            cdisasm_x86_vpmovsx_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpmovsx_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpmovsx_tests
            COMMAND cdisasm_x86_vpmovsx_tests)
        set_tests_properties(
            cdisasm_x86_vpmovsx_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;integer;move;sign-extension;simd;vex;vpmovsxbd;vpmovsxbq;vpmovsxbw;vpmovsxdq;vpmovsxwd;vpmovsxwq;x86")

        add_executable(
            cdisasm_x86_vpmovzx_tests
            tests/test_x86_vpmovzx.c)
        target_compile_features(
            cdisasm_x86_vpmovzx_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpmovzx_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpmovzx_tests
            COMMAND cdisasm_x86_vpmovzx_tests)
        set_tests_properties(
            cdisasm_x86_vpmovzx_tests
            PROPERTIES LABELS
                "avx;avx2;extra-opcodes;integer;move;simd;vex;vpmovzxbd;vpmovzxbq;vpmovzxbw;vpmovzxdq;vpmovzxwd;vpmovzxwq;x86;zero-extension")

        add_executable(
            cdisasm_x86_vbroadcast_scalar_tests
            tests/test_x86_vbroadcast_scalar.c)
        target_compile_features(
            cdisasm_x86_vbroadcast_scalar_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vbroadcast_scalar_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vbroadcast_scalar_tests
            COMMAND cdisasm_x86_vbroadcast_scalar_tests)
        set_tests_properties(
            cdisasm_x86_vbroadcast_scalar_tests
            PROPERTIES LABELS
                "avx;avx2;broadcast;extra-opcodes;simd;vbroadcastsd;vbroadcastss;vex;x86")

        add_executable(
            cdisasm_x86_vpbroadcastb_tests
            tests/test_x86_vpbroadcastb.c)
        target_compile_features(
            cdisasm_x86_vpbroadcastb_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpbroadcastb_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpbroadcastb_tests
            COMMAND cdisasm_x86_vpbroadcastb_tests)
        set_tests_properties(
            cdisasm_x86_vpbroadcastb_tests
            PROPERTIES LABELS
                "avx;avx2;broadcast;extra-opcodes;simd;vex;vpbroadcastb;vpbroadcastw;x86")

        add_executable(
            cdisasm_x86_vpbroadcastdq_tests
            tests/test_x86_vpbroadcastdq.c)
        target_compile_features(
            cdisasm_x86_vpbroadcastdq_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpbroadcastdq_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpbroadcastdq_tests
            COMMAND cdisasm_x86_vpbroadcastdq_tests)
        set_tests_properties(
            cdisasm_x86_vpbroadcastdq_tests
            PROPERTIES LABELS
                "avx;avx2;broadcast;extra-opcodes;simd;vex;vpbroadcastd;vpbroadcastq;x86")

        add_executable(
            cdisasm_x86_vpcmov_tests
            tests/test_x86_vpcmov.c)
        target_compile_features(
            cdisasm_x86_vpcmov_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpcmov_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpcmov_tests
            COMMAND cdisasm_x86_vpcmov_tests)
        set_tests_properties(
            cdisasm_x86_vpcmov_tests
            PROPERTIES LABELS
                "amd;avx;extra-opcodes;selector;simd;vpcmov;x86;xop")

        add_executable(
            cdisasm_x86_vpperm_tests
            tests/test_x86_vpperm.c)
        target_compile_features(
            cdisasm_x86_vpperm_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vpperm_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vpperm_tests
            COMMAND cdisasm_x86_vpperm_tests)
        set_tests_properties(
            cdisasm_x86_vpperm_tests
            PROPERTIES LABELS
                "amd;avx;extra-opcodes;selector;simd;vpperm;x86;xop")

        add_executable(
            cdisasm_x86_vmul_fp_tests
            tests/test_x86_vmul_fp.c)
        target_compile_features(
            cdisasm_x86_vmul_fp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_vmul_fp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_vmul_fp_tests
            COMMAND cdisasm_x86_vmul_fp_tests)
        set_tests_properties(
            cdisasm_x86_vmul_fp_tests
            PROPERTIES LABELS
                "apx;avx;avx10;avx512;evex;extra-opcodes;floating-point;simd;vex;vmulpd;vmulps;vmulsd;vmulss;x86")

        add_executable(
            cdisasm_x86_virtualization_form_tests
            tests/test_x86_virtualization_forms.c)
        target_compile_features(
            cdisasm_x86_virtualization_form_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_virtualization_form_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_virtualization_form_tests
            COMMAND cdisasm_x86_virtualization_form_tests)
        set_tests_properties(
            cdisasm_x86_virtualization_form_tests
            PROPERTIES LABELS
                "amd;apx;extra-opcodes;intel;legacy;privileged;rex2;svm;vmwrite;vmx;vmxoff;vmxon;vtx;x86")

        add_executable(
            cdisasm_x86_pconfig_tests
            tests/test_x86_pconfig.c)
        target_compile_features(
            cdisasm_x86_pconfig_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_pconfig_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_pconfig_tests
            COMMAND cdisasm_x86_pconfig_tests)
        set_tests_properties(
            cdisasm_x86_pconfig_tests
            PROPERTIES LABELS
                "apx;extra-opcodes;legacy;pconfig;privileged;rex2;system;x86")

        add_executable(
            cdisasm_x86_smap_tests
            tests/test_x86_smap.c)
        target_compile_features(
            cdisasm_x86_smap_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_smap_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_smap_tests
            COMMAND cdisasm_x86_smap_tests)
        set_tests_properties(
            cdisasm_x86_smap_tests
            PROPERTIES LABELS
                "apx;extra-opcodes;fred;legacy;privileged;rex2;smap;system;x86")

        add_executable(
            cdisasm_x86_fred_lkgs_tests
            tests/test_x86_fred_lkgs.c)
        target_compile_features(
            cdisasm_x86_fred_lkgs_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_fred_lkgs_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_fred_lkgs_tests
            COMMAND cdisasm_x86_fred_lkgs_tests)
        set_tests_properties(
            cdisasm_x86_fred_lkgs_tests
            PROPERTIES LABELS
                "extra-opcodes;fred;lkgs;privileged;system;x86")

        add_executable(
            cdisasm_x86_pbndkb_prefetchit_tests
            tests/test_x86_pbndkb_prefetchit.c)
        target_compile_features(
            cdisasm_x86_pbndkb_prefetchit_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_pbndkb_prefetchit_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_pbndkb_prefetchit_tests
            COMMAND cdisasm_x86_pbndkb_prefetchit_tests)
        set_tests_properties(
            cdisasm_x86_pbndkb_prefetchit_tests
            PROPERTIES LABELS
                "apx;extra-opcodes;icache-prefetch;legacy;memory-hint;nop;pbndkb;privileged;rex2;system;x86")

        add_executable(
            cdisasm_x86_monitorx_mcommit_tests
            tests/test_x86_monitorx_mcommit.c)
        target_compile_features(
            cdisasm_x86_monitorx_mcommit_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_monitorx_mcommit_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_monitorx_mcommit_tests
            COMMAND cdisasm_x86_monitorx_mcommit_tests)
        set_tests_properties(
            cdisasm_x86_monitorx_mcommit_tests
            PROPERTIES LABELS
                "amd;apx;extra-opcodes;legacy;mcommit;monitorx;rex2;x86")

        add_executable(
            cdisasm_x86_amd_invlpgb_snp_tests
            tests/test_x86_amd_invlpgb_snp.c)
        target_compile_features(
            cdisasm_x86_amd_invlpgb_snp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_x86_amd_invlpgb_snp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_x86_amd_invlpgb_snp_tests
            COMMAND cdisasm_x86_amd_invlpgb_snp_tests)
        set_tests_properties(
            cdisasm_x86_amd_invlpgb_snp_tests
            PROPERTIES LABELS
                "amd;apx;extra-opcodes;invlpgb;legacy;privileged;rex2;snp;system;x86")

        if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            add_executable(
                cdisasm_x86_far_immediate_tests
                tests/test_x86_far_immediate.c)
            target_compile_features(
                cdisasm_x86_far_immediate_tests PRIVATE c_std_11)
            target_link_libraries(
                cdisasm_x86_far_immediate_tests PRIVATE cdisasm)
            add_test(
                NAME cdisasm_x86_far_immediate_tests
                COMMAND cdisasm_x86_far_immediate_tests)
            set_tests_properties(
                cdisasm_x86_far_immediate_tests
                PROPERTIES LABELS "base;far-control;format;legacy;x86")
        endif()

        if(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES
           AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            add_executable(cdisasm_format_tests tests/test_format.c)
            target_compile_features(cdisasm_format_tests PRIVATE c_std_11)
            target_link_libraries(cdisasm_format_tests PRIVATE cdisasm)
            add_test(NAME cdisasm_format_tests COMMAND cdisasm_format_tests)
        endif()

        if(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES)
            add_executable(cdisasm_x86_apx_n3_tests tests/test_x86_apx_n3.c)
            target_compile_features(cdisasm_x86_apx_n3_tests PRIVATE c_std_11)
            target_link_libraries(cdisasm_x86_apx_n3_tests PRIVATE cdisasm)
            add_test(NAME cdisasm_x86_apx_n3_tests COMMAND cdisasm_x86_apx_n3_tests)
            set_tests_properties(
                cdisasm_x86_apx_n3_tests
                PROPERTIES LABELS "apx;generated;n3;extra-opcodes;x86")

            add_executable(cdisasm_x86_group_tests tests/test_x86_groups.c)
            target_compile_features(
                cdisasm_x86_group_tests PRIVATE c_std_11)
            target_link_libraries(cdisasm_x86_group_tests PRIVATE cdisasm)
            add_test(
                NAME cdisasm_x86_group_tests
                COMMAND cdisasm_x86_group_tests)

            add_executable(
                cdisasm_virtualization_undocumented_tests
                tests/test_virtualization_undocumented.c)
            target_compile_features(
                cdisasm_virtualization_undocumented_tests
                PRIVATE c_std_11)
            target_link_libraries(
                cdisasm_virtualization_undocumented_tests
                PRIVATE cdisasm)
            add_test(
                NAME cdisasm_virtualization_undocumented_tests
                COMMAND cdisasm_virtualization_undocumented_tests)

            add_executable(cdisasm_3dnow_tests tests/test_3dnow.c)
            target_compile_features(cdisasm_3dnow_tests PRIVATE c_std_11)
            target_link_libraries(cdisasm_3dnow_tests PRIVATE cdisasm)
            add_test(NAME cdisasm_3dnow_tests COMMAND cdisasm_3dnow_tests)

            add_executable(
                cdisasm_x86_catalog_fp16_tests
                tests/test_x86_catalog_fp16.c)
            target_compile_features(
                cdisasm_x86_catalog_fp16_tests PRIVATE c_std_11)
            target_link_libraries(
                cdisasm_x86_catalog_fp16_tests PRIVATE cdisasm)
            add_test(
                NAME cdisasm_x86_catalog_fp16_tests
                COMMAND cdisasm_x86_catalog_fp16_tests)
            set_tests_properties(
                cdisasm_x86_catalog_fp16_tests
                PROPERTIES LABELS "avx512;fp16;generated;extra-opcodes;x86")

        endif()

        # The corpus runner deliberately maps EXTRA_OK rows to
        # UNSUPPORTED_INSTRUCTION when optional semantic tables are absent.
        # Keep it registered in both option variants so OFF builds continue
        # to validate structural ownership, just like the ARM corpus runner.
        add_executable(
            cdisasm_opcode_corpus_tests
            tests/test_opcode_corpus.c)
        target_compile_features(
            cdisasm_opcode_corpus_tests PRIVATE c_std_11)
        if(WIN32)
            target_compile_definitions(
                cdisasm_opcode_corpus_tests
                PRIVATE _CRT_SECURE_NO_WARNINGS)
        endif()
        target_link_libraries(
            cdisasm_opcode_corpus_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_opcode_corpus_tests
            COMMAND
                cdisasm_opcode_corpus_tests
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/data/x86_opcodes.tsv")
        if(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES AND CDISASM_VERIFY_GENERATED)
            # The checked-in XED catalog contains 2,095 catalog-only forms
            # spanning EVEX/APX, VEX, legacy, system and vendor families that
            # do not have a hand-written corpus row. Generate one structural
            # witness per IFORM and run it through the same decoder/metadata
            # contract as the normal corpus. This keeps the broad late-ISA
            # surface measurable without storing a generated fixture in the
            # source tree.
            add_test(
                NAME cdisasm_x86_catalog_gap_tests
                COMMAND
                    "${Python3_EXECUTABLE}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_x86_gap_probe.py"
                    --output
                    "${CMAKE_CURRENT_BINARY_DIR}/x86_catalog_gap_probes.tsv"
                    --check
                    "$<TARGET_FILE:cdisasm_opcode_corpus_tests>")
            set_tests_properties(
                cdisasm_x86_catalog_gap_tests
                PROPERTIES LABELS "apx;avx512;catalog;corpus;evex;extra-opcodes;legacy;vex;x86")
            # Keep the promotion ledger visible in CI.  This is deliberately
            # non-strict while catalog/source/profile rows remain; enabling
            # --strict is the final completion gate once those buckets reach
            # zero.
            add_test(
                NAME cdisasm_x86_evidence_ledger_tests
                COMMAND
                    "${Python3_EXECUTABLE}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/coverage/x86_evidence_ledger.py")
            set_tests_properties(
                cdisasm_x86_evidence_ledger_tests
                PROPERTIES LABELS "catalog;coverage;generated;x86")
            if(NOT "${CDISASM_XED_DEC}" STREQUAL "")
                add_executable(
                    cdisasm_x86_operand_contract_tests
                    tests/test_x86_operand_contract.c)
                target_compile_features(
                    cdisasm_x86_operand_contract_tests PRIVATE c_std_11)
                if(WIN32)
                    target_compile_definitions(
                        cdisasm_x86_operand_contract_tests
                        PRIVATE _CRT_SECURE_NO_WARNINGS)
                endif()
                target_link_libraries(
                    cdisasm_x86_operand_contract_tests PRIVATE cdisasm)
                if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT
                        AND NOT "${CDISASM_XED}" STREQUAL "")
                    add_executable(
                        cdisasm_x86_formatter_contract_tests
                        tests/test_x86_formatter_contract.c)
                    target_compile_features(
                        cdisasm_x86_formatter_contract_tests PRIVATE c_std_11)
                    if(WIN32)
                        target_compile_definitions(
                            cdisasm_x86_formatter_contract_tests
                            PRIVATE _CRT_SECURE_NO_WARNINGS)
                    endif()
                    target_link_libraries(
                        cdisasm_x86_formatter_contract_tests PRIVATE cdisasm)
                endif()
                # Keep the generated structural probe and independently ask
                # pinned XED to decode every witness to the intended IFORM and
                # exact instruction length. This is opt-in because XED is an
                # external audit dependency, not a cdisasm runtime dependency.
                add_test(
                    NAME cdisasm_x86_catalog_xed_tests
                    COMMAND
                        "${Python3_EXECUTABLE}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_x86_gap_probe.py"
                        --output
                        "${CMAKE_CURRENT_BINARY_DIR}/x86_catalog_xed_probes.tsv"
                        --xed-dec
                        "${CDISASM_XED_DEC}"
                        --operand-output
                        "${CMAKE_CURRENT_BINARY_DIR}/x86_catalog_xed_operands.tsv"
                        --operand-check
                        "$<TARGET_FILE:cdisasm_x86_operand_contract_tests>"
                        --check
                        "$<TARGET_FILE:cdisasm_opcode_corpus_tests>")
                set_tests_properties(
                    cdisasm_x86_catalog_xed_tests
                    PROPERTIES LABELS
                        "apx;avx512;catalog;corpus;evex;extra-opcodes;legacy;vex;x86;xed")
                if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT
                        AND NOT "${CDISASM_XED}" STREQUAL "")
                    add_test(
                        NAME cdisasm_x86_catalog_xed_formatter_tests
                        COMMAND
                            "${Python3_EXECUTABLE}"
                            "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_x86_gap_probe.py"
                            --output
                            "${CMAKE_CURRENT_BINARY_DIR}/x86_catalog_xed_formatter_probes.tsv"
                            --xed-dec
                            "${CDISASM_XED_DEC}"
                            --xed-format
                            "${CDISASM_XED}"
                            --operand-output
                            "${CMAKE_CURRENT_BINARY_DIR}/x86_catalog_xed_formatter_operands.tsv"
                            --operand-check
                            "$<TARGET_FILE:cdisasm_x86_operand_contract_tests>"
                            --format-output
                            "${CMAKE_CURRENT_BINARY_DIR}/x86_catalog_xed_formats.tsv"
                            --format-check
                            "$<TARGET_FILE:cdisasm_x86_formatter_contract_tests>"
                            --check
                            "$<TARGET_FILE:cdisasm_opcode_corpus_tests>")
                    set_tests_properties(
                        cdisasm_x86_catalog_xed_formatter_tests
                        PROPERTIES LABELS
                            "apx;avx512;catalog;corpus;evex;extra-opcodes;legacy;vex;x86;xed;formatter")
                endif()
            endif()
        endif()
    endif()

    if(USE_ARCH_ARM)
        add_executable(cdisasm_arm_tests tests/test_arm.c)
        target_compile_features(cdisasm_arm_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_tests COMMAND cdisasm_arm_tests)

        if(CDISASM_EFFECTIVE_USE_EXTRA_OPCODES
                AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            add_executable(
                cdisasm_arm_pstate_msr_decode_tests
                tests/test_arm_pstate_msr_decode.c)
            target_compile_features(
                cdisasm_arm_pstate_msr_decode_tests PRIVATE c_std_11)
            target_link_libraries(
                cdisasm_arm_pstate_msr_decode_tests PRIVATE cdisasm)
            add_test(
                NAME cdisasm_arm_pstate_msr_decode_tests
                COMMAND cdisasm_arm_pstate_msr_decode_tests)
            set_tests_properties(
                cdisasm_arm_pstate_msr_decode_tests
                PROPERTIES LABELS "a64;arm;extra-opcodes;format;pstate")

            add_executable(
                cdisasm_arm_generated_pc_labels_tests
                tests/test_arm_generated_pc_labels.c
                src/arm/arm_generated_formatter.c)
            target_compile_features(
                cdisasm_arm_generated_pc_labels_tests PRIVATE c_std_11)
            target_include_directories(
                cdisasm_arm_generated_pc_labels_tests PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/include"
                "${CMAKE_CURRENT_SOURCE_DIR}/src/arm"
                "${_cdisasm_generated_include_dir}")
            add_test(
                NAME cdisasm_arm_generated_pc_labels_tests
                COMMAND cdisasm_arm_generated_pc_labels_tests)
            set_tests_properties(
                cdisasm_arm_generated_pc_labels_tests
                PROPERTIES LABELS "a64;arm;extra-opcodes;generated;pc-relative")

            add_executable(
                cdisasm_arm_generated_pc_labels_a32_t32_tests
                tests/test_arm_generated_pc_labels_a32_t32.c)
            target_compile_features(
                cdisasm_arm_generated_pc_labels_a32_t32_tests PRIVATE c_std_11)
            target_include_directories(
                cdisasm_arm_generated_pc_labels_a32_t32_tests PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/include"
                "${CMAKE_CURRENT_SOURCE_DIR}/src/arm"
                "${_cdisasm_generated_include_dir}")
            add_test(
                NAME cdisasm_arm_generated_pc_labels_a32_t32_tests
                COMMAND cdisasm_arm_generated_pc_labels_a32_t32_tests)
            set_tests_properties(
                cdisasm_arm_generated_pc_labels_a32_t32_tests
                PROPERTIES LABELS "a32;arm;extra-opcodes;generated;pc-relative;t32")

            foreach(_cdisasm_arm_direct_recipe_test IN ITEMS
                    sve_pattern neon_shift_size prfop worx invcond t32_shift
                    a32_ldst_shift neon_narrow_shift addsub_ext
                    sve_gpr_suffix sve_pred_shift sve_narrow_shift
                    sve_fast_reduce_size sve_fast_reduce_scalar
                    sve_logical_imm sve_gpr_size sme_qrshr sme_luti
                    sve_sra_shll concat_round5 sve_dup_narrow
                    neon_sat_narrow_alias final_selectors
                    thumb_orn_imm vmull_index fp16_fixed_convert
                    prfm_numeric bti_targets systemreg_numeric
                    testbranch_rt sve_adr_scaled sve_fadda_scalar
                    sve_dupm_mask sve2p3_qshrn sme_zero_tiles
                    a64_simd_lane_choices a64_pmov
                    mov_dup_scalar_alias
                    a32_t32_choices
                    vmov_a4_t4 bf16_index thumb_shift_amount
                    thumb_ror_alias a64_alias_immediates
                    a64_simd_concat vorr_vmov_alias neon_vand_alias
                    neon_vorn_boundary)
                add_executable(
                    cdisasm_arm_generated_${_cdisasm_arm_direct_recipe_test}_tests
                    tests/test_arm_generated_${_cdisasm_arm_direct_recipe_test}.c)
                target_compile_features(
                    cdisasm_arm_generated_${_cdisasm_arm_direct_recipe_test}_tests
                    PRIVATE c_std_11)
                target_include_directories(
                    cdisasm_arm_generated_${_cdisasm_arm_direct_recipe_test}_tests
                    PRIVATE
                    "${CMAKE_CURRENT_SOURCE_DIR}/include"
                    "${CMAKE_CURRENT_SOURCE_DIR}/src/arm"
                    "${_cdisasm_generated_include_dir}")
                add_test(
                    NAME cdisasm_arm_generated_${_cdisasm_arm_direct_recipe_test}_tests
                    COMMAND cdisasm_arm_generated_${_cdisasm_arm_direct_recipe_test}_tests)
                set_tests_properties(
                    cdisasm_arm_generated_${_cdisasm_arm_direct_recipe_test}_tests
                    PROPERTIES LABELS "arm;extra-opcodes;generated;recipe")
            endforeach()

            foreach(_cdisasm_arm_recipe_test IN ITEMS
                    vector_lists grouped_zreg fpx_lists
                    indexed_simd modified_imm vfp_multi
                    tmop_control scalar_shifts asimd_shift_arrangement
                    asimd_narrow cps_iflags bitfield_alias vdup_gpr_size
                    vmov_sm_next vcvt_scalar_lane pauth_ldst_offset
                    optional_suffixes vfp_concat sve_narrow_source
                    vdup_lane split_indexed thumb_shift_alias
                    extend_ins vcvt_datatype asimd_widen_shift
                    system_choices sve_residual
                    a64_control_aliases pstate_msr)
                add_executable(
                    cdisasm_arm_generated_${_cdisasm_arm_recipe_test}_tests
                    tests/test_arm_generated_${_cdisasm_arm_recipe_test}.c
                    src/arm/arm_generated_formatter.c)
                target_compile_features(
                    cdisasm_arm_generated_${_cdisasm_arm_recipe_test}_tests
                    PRIVATE c_std_11)
                target_include_directories(
                    cdisasm_arm_generated_${_cdisasm_arm_recipe_test}_tests
                    PRIVATE
                    "${CMAKE_CURRENT_SOURCE_DIR}/include"
                    "${CMAKE_CURRENT_SOURCE_DIR}/src/arm"
                    "${_cdisasm_generated_include_dir}")
                add_test(
                    NAME cdisasm_arm_generated_${_cdisasm_arm_recipe_test}_tests
                    COMMAND cdisasm_arm_generated_${_cdisasm_arm_recipe_test}_tests)
                set_tests_properties(
                    cdisasm_arm_generated_${_cdisasm_arm_recipe_test}_tests
                    PROPERTIES LABELS "arm;extra-opcodes;generated;recipe")
            endforeach()
        endif()

        add_executable(
            cdisasm_arm_advsimd_structure_tests
            tests/test_arm_advsimd_structure.c)
        target_compile_features(
            cdisasm_arm_advsimd_structure_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_structure_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_structure_tests
            COMMAND cdisasm_arm_advsimd_structure_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_structure_tests
            PROPERTIES LABELS "advsimd;arm;extra-opcodes;neon;structure-load-store")

        add_executable(
            cdisasm_arm_advsimd_replicate_load_tests
            tests/test_arm_advsimd_replicate_load.c)
        target_compile_features(
            cdisasm_arm_advsimd_replicate_load_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_replicate_load_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_replicate_load_tests
            COMMAND cdisasm_arm_advsimd_replicate_load_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_replicate_load_tests
            PROPERTIES LABELS "advsimd;arm;extra-opcodes;load;neon;replicate")

        add_executable(
            cdisasm_arm_vfp_multiple_tests
            tests/test_arm_vfp_multiple.c)
        target_compile_features(
            cdisasm_arm_vfp_multiple_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_vfp_multiple_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_vfp_multiple_tests
            COMMAND cdisasm_arm_vfp_multiple_tests)
        set_tests_properties(
            cdisasm_arm_vfp_multiple_tests
            PROPERTIES LABELS "arm;extra-opcodes;vfp;load-store;multiple-register")

        add_executable(
            cdisasm_arm_vfp_scalar_memory_tests
            tests/test_arm_vfp_scalar_memory.c)
        target_compile_features(
            cdisasm_arm_vfp_scalar_memory_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_vfp_scalar_memory_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_vfp_scalar_memory_tests
            COMMAND cdisasm_arm_vfp_scalar_memory_tests)
        set_tests_properties(
            cdisasm_arm_vfp_scalar_memory_tests
            PROPERTIES LABELS "arm;extra-opcodes;vfp;load-store;scalar;t32")

        add_executable(
            cdisasm_arm_advsimd_structure_t32_tests
            tests/test_arm_advsimd_structure_t32.c)
        target_compile_features(
            cdisasm_arm_advsimd_structure_t32_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_structure_t32_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_structure_t32_tests
            COMMAND cdisasm_arm_advsimd_structure_t32_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_structure_t32_tests
            PROPERTIES LABELS "advsimd;arm;extra-opcodes;neon;structure-load-store;t32")

        add_executable(
            cdisasm_arm_coprocessor_transfer_tests
            tests/test_arm_coprocessor_transfer.c)
        target_compile_features(
            cdisasm_arm_coprocessor_transfer_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_coprocessor_transfer_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_coprocessor_transfer_tests
            COMMAND cdisasm_arm_coprocessor_transfer_tests)
        set_tests_properties(
            cdisasm_arm_coprocessor_transfer_tests
            PROPERTIES LABELS "arm;coprocessor;extra-opcodes;system")

        add_executable(
            cdisasm_arm_coprocessor_ldst_tests
            tests/test_arm_coprocessor_ldst.c)
        target_compile_features(
            cdisasm_arm_coprocessor_ldst_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_coprocessor_ldst_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_coprocessor_ldst_tests
            COMMAND cdisasm_arm_coprocessor_ldst_tests)
        set_tests_properties(
            cdisasm_arm_coprocessor_ldst_tests
            PROPERTIES LABELS "arm;coprocessor;extra-opcodes;load-store")

        add_executable(
            cdisasm_arm_family_descriptor_tests
            tests/test_arm_families.c)
        target_compile_features(
            cdisasm_arm_family_descriptor_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_family_descriptor_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_family_descriptor_tests
            COMMAND cdisasm_arm_family_descriptor_tests)
        set_tests_properties(
            cdisasm_arm_family_descriptor_tests
            PROPERTIES LABELS "arm;cpu-gates;families;metadata;runtime")

        add_executable(
            cdisasm_arm_current_families_tests
            tests/test_arm_current_families.c)
        target_compile_features(
            cdisasm_arm_current_families_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_current_families_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_current_families_tests
            COMMAND cdisasm_arm_current_families_tests)
        set_tests_properties(
            cdisasm_arm_current_families_tests
            PROPERTIES LABELS "arm;cpu-detection;cpu-gates;families;runtime")

        add_executable(cdisasm_arm_modern_tests tests/test_arm_modern.c)
        target_compile_features(cdisasm_arm_modern_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_modern_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_modern_tests COMMAND cdisasm_arm_modern_tests)
        set_tests_properties(
            cdisasm_arm_modern_tests
            PROPERTIES LABELS "arm;extra-opcodes")

        add_executable(cdisasm_arm_sve_luti6_tests tests/test_arm_sve_luti6.c)
        target_compile_features(cdisasm_arm_sve_luti6_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_luti6_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_luti6_tests
            COMMAND cdisasm_arm_sve_luti6_tests)
        set_tests_properties(
            cdisasm_arm_sve_luti6_tests
            PROPERTIES LABELS "arm;extra-opcodes;sve;sve2;sve2p3")

        add_executable(cdisasm_arm_lsfe_tests tests/test_arm_lsfe.c)
        target_compile_features(cdisasm_arm_lsfe_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_lsfe_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_lsfe_tests COMMAND cdisasm_arm_lsfe_tests)
        set_tests_properties(
            cdisasm_arm_lsfe_tests
            PROPERTIES LABELS "arm;atomic;extra-opcodes;fp;lsfe;lse")

        add_executable(cdisasm_arm_rcw_tests tests/test_arm_rcw.c)
        target_compile_features(cdisasm_arm_rcw_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_rcw_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_rcw_tests COMMAND cdisasm_arm_rcw_tests)
        set_tests_properties(
            cdisasm_arm_rcw_tests
            PROPERTIES LABELS "arm;atomic;extra-opcodes;lse2;the")

        add_executable(cdisasm_arm_rcw_cas_tests tests/test_arm_rcw_cas.c)
        target_compile_features(cdisasm_arm_rcw_cas_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_rcw_cas_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_rcw_cas_tests COMMAND cdisasm_arm_rcw_cas_tests)
        set_tests_properties(
            cdisasm_arm_rcw_cas_tests
            PROPERTIES LABELS "arm;atomic;extra-opcodes;the")

        add_executable(cdisasm_arm_sme_tmop_tests tests/test_arm_sme_tmop.c)
        target_compile_features(cdisasm_arm_sme_tmop_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sme_tmop_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sme_tmop_tests COMMAND cdisasm_arm_sme_tmop_tests)
        set_tests_properties(
            cdisasm_arm_sme_tmop_tests
            PROPERTIES LABELS "arm;extra-opcodes;sme;tmop")

        add_executable(cdisasm_arm_stcph_tests tests/test_arm_stcph.c)
        target_compile_features(cdisasm_arm_stcph_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_stcph_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_stcph_tests COMMAND cdisasm_arm_stcph_tests)
        set_tests_properties(
            cdisasm_arm_stcph_tests
            PROPERTIES LABELS "arm;cmh;extra-opcodes;system")

        add_executable(cdisasm_arm_lrcpc3_tests tests/test_arm_lrcpc3.c)
        target_compile_features(cdisasm_arm_lrcpc3_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_lrcpc3_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_lrcpc3_tests COMMAND cdisasm_arm_lrcpc3_tests)
        set_tests_properties(
            cdisasm_arm_lrcpc3_tests
            PROPERTIES LABELS "arm;atomic;extra-opcodes;fp;lrcpc3;neon")

        add_executable(
            cdisasm_arm_length_reverse_reduction_tests
            tests/test_arm_length_reverse_reduction.c)
        target_compile_features(
            cdisasm_arm_length_reverse_reduction_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_length_reverse_reduction_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_length_reverse_reduction_tests
            COMMAND cdisasm_arm_length_reverse_reduction_tests)
        set_tests_properties(
            cdisasm_arm_length_reverse_reduction_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;predicate;reduction;sme;sve")

        add_executable(
            cdisasm_arm_advsimd_bitcount_tests
            tests/test_arm_advsimd_bitcount.c)
        target_compile_features(
            cdisasm_arm_advsimd_bitcount_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_bitcount_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_bitcount_tests
            COMMAND cdisasm_arm_advsimd_bitcount_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_bitcount_tests
            PROPERTIES LABELS
                "advsimd;arm;bitcount;extra-opcodes;integer;neon")

        add_executable(
            cdisasm_arm_advsimd_ext_tests
            tests/test_arm_advsimd_ext.c)
        target_compile_features(
            cdisasm_arm_advsimd_ext_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_ext_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_ext_tests
            COMMAND cdisasm_arm_advsimd_ext_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_ext_tests
            PROPERTIES LABELS
                "advsimd;arm;ext;extra-opcodes;integer;neon;permute;vector")

        add_executable(
            cdisasm_arm_crc32_tests
            tests/test_arm_crc32.c)
        target_compile_features(
            cdisasm_arm_crc32_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_crc32_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_crc32_tests
            COMMAND cdisasm_arm_crc32_tests)
        set_tests_properties(
            cdisasm_arm_crc32_tests
            PROPERTIES LABELS
                "a32;a64;arm;crc32;crypto;extra-opcodes;t32")

        add_executable(
            cdisasm_arm_extra_load_store_tests
            tests/test_arm_extra_load_store.c)
        target_compile_features(
            cdisasm_arm_extra_load_store_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_extra_load_store_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_extra_load_store_tests
            COMMAND cdisasm_arm_extra_load_store_tests)
        set_tests_properties(
            cdisasm_arm_extra_load_store_tests
            PROPERTIES LABELS
                "a32;arm;extra-opcodes;load-store;memory")

        add_executable(
            cdisasm_arm_advsimd_sha_tests
            tests/test_arm_advsimd_sha.c)
        target_compile_features(
            cdisasm_arm_advsimd_sha_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_sha_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_sha_tests
            COMMAND cdisasm_arm_advsimd_sha_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_sha_tests
            PROPERTIES LABELS
                "advsimd;arm;crypto;extra-opcodes;neon;sha1;sha256")

        add_executable(
            cdisasm_arm_advsimd_crypto_fixed_tests
            tests/test_arm_advsimd_crypto_fixed.c)
        target_compile_features(
            cdisasm_arm_advsimd_crypto_fixed_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_crypto_fixed_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_crypto_fixed_tests
            COMMAND cdisasm_arm_advsimd_crypto_fixed_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_crypto_fixed_tests
            PROPERTIES LABELS
                "advsimd;arm;crypto;extra-opcodes;neon;sha3;sha512;sm3;sm4")

        add_executable(
            cdisasm_arm_advsimd_bitwise_select_tests
            tests/test_arm_advsimd_bitwise_select.c)
        target_compile_features(
            cdisasm_arm_advsimd_bitwise_select_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_bitwise_select_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_bitwise_select_tests
            COMMAND cdisasm_arm_advsimd_bitwise_select_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_bitwise_select_tests
            PROPERTIES LABELS
                "advsimd;arm;bif;bit;bitwise;bsl;extra-opcodes;integer;neon;vector")

        add_executable(
            cdisasm_arm_advsimd_absolute_difference_long_tests
            tests/test_arm_advsimd_absolute_difference_long.c)
        target_compile_features(
            cdisasm_arm_advsimd_absolute_difference_long_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_absolute_difference_long_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_absolute_difference_long_tests
            COMMAND cdisasm_arm_advsimd_absolute_difference_long_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_absolute_difference_long_tests
            PROPERTIES LABELS
                "absolute-difference;advsimd;arm;extra-opcodes;integer;neon;sabal;sabdl;uabal;uabdl;vector;widening")

        add_executable(
            cdisasm_arm_advsimd_widening_multiply_tests
            tests/test_arm_advsimd_widening_multiply.c)
        target_compile_features(
            cdisasm_arm_advsimd_widening_multiply_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_widening_multiply_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_widening_multiply_tests
            COMMAND cdisasm_arm_advsimd_widening_multiply_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_widening_multiply_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;smlal;smlsl;smull;umlal;umlsl;umull;vector;widening")

        add_executable(
            cdisasm_arm_advsimd_saturating_widening_multiply_tests
            tests/test_arm_advsimd_saturating_widening_multiply.c)
        target_compile_features(
            cdisasm_arm_advsimd_saturating_widening_multiply_tests
            PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_saturating_widening_multiply_tests
            PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_saturating_widening_multiply_tests
            COMMAND cdisasm_arm_advsimd_saturating_widening_multiply_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_saturating_widening_multiply_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;saturating;sqdmlal;sqdmlsl;sqdmull;vector;widening")

        add_executable(
            cdisasm_arm_advsimd_saturating_mulh_tests
            tests/test_arm_advsimd_saturating_mulh.c)
        target_compile_features(
            cdisasm_arm_advsimd_saturating_mulh_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_saturating_mulh_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_saturating_mulh_tests
            COMMAND cdisasm_arm_advsimd_saturating_mulh_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_saturating_mulh_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;saturating;sqdmulh;sqrdmulh;vector")

        add_executable(
            cdisasm_arm_advsimd_pmull_tests
            tests/test_arm_advsimd_pmull.c)
        target_compile_features(
            cdisasm_arm_advsimd_pmull_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_pmull_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_pmull_tests
            COMMAND cdisasm_arm_advsimd_pmull_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_pmull_tests
            PROPERTIES LABELS
                "advsimd;arm;crypto;extra-opcodes;neon;pmull;pmull2;polynomial;vector;widening")

        add_executable(
            cdisasm_arm_advsimd_pmul_tests
            tests/test_arm_advsimd_pmul.c)
        target_compile_features(
            cdisasm_arm_advsimd_pmul_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_pmul_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_pmul_tests
            COMMAND cdisasm_arm_advsimd_pmul_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_pmul_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;pmul;polynomial;vector")

        add_executable(
            cdisasm_arm_advsimd_addp_tests
            tests/test_arm_advsimd_addp.c)
        target_compile_features(
            cdisasm_arm_advsimd_addp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_addp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_addp_tests
            COMMAND cdisasm_arm_advsimd_addp_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_addp_tests
            PROPERTIES LABELS
                "addp;advsimd;arm;extra-opcodes;integer;neon;pairwise;scalar;vector")

        add_executable(
            cdisasm_arm_advsimd_addv_tests
            tests/test_arm_advsimd_addv.c)
        target_compile_features(
            cdisasm_arm_advsimd_addv_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_addv_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_addv_tests
            COMMAND cdisasm_arm_advsimd_addv_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_addv_tests
            PROPERTIES LABELS
                "addv;advsimd;arm;extra-opcodes;integer;neon;reduction;scalar;vector")

        add_executable(
            cdisasm_arm_advsimd_addlv_tests
            tests/test_arm_advsimd_addlv.c)
        target_compile_features(
            cdisasm_arm_advsimd_addlv_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_addlv_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_addlv_tests
            COMMAND cdisasm_arm_advsimd_addlv_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_addlv_tests
            PROPERTIES LABELS
                "addlv;advsimd;arm;extra-opcodes;integer;neon;reduction;saddlv;scalar;uaddlv;vector;widening")

        add_executable(
            cdisasm_arm_advsimd_pairwise_add_long_tests
            tests/test_arm_advsimd_pairwise_add_long.c)
        target_compile_features(
            cdisasm_arm_advsimd_pairwise_add_long_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_pairwise_add_long_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_pairwise_add_long_tests
            COMMAND cdisasm_arm_advsimd_pairwise_add_long_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_pairwise_add_long_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;pairwise;sadalp;saddlp;uadalp;uaddlp;vector;widening")

        add_executable(
            cdisasm_arm_advsimd_pairwise_minmax_tests
            tests/test_arm_advsimd_pairwise_minmax.c)
        target_compile_features(
            cdisasm_arm_advsimd_pairwise_minmax_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_pairwise_minmax_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_pairwise_minmax_tests
            COMMAND cdisasm_arm_advsimd_pairwise_minmax_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_pairwise_minmax_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;maximum;minimum;neon;pairwise;smaxp;sminp;umaxp;uminp;vector")

        add_executable(
            cdisasm_arm_advsimd_minmax_tests
            tests/test_arm_advsimd_minmax.c)
        target_compile_features(
            cdisasm_arm_advsimd_minmax_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_minmax_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_minmax_tests
            COMMAND cdisasm_arm_advsimd_minmax_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_minmax_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;maximum;minimum;neon;smax;smin;umax;umin;vector")

        add_executable(
            cdisasm_arm_advsimd_compare_tests
            tests/test_arm_advsimd_compare.c)
        target_compile_features(
            cdisasm_arm_advsimd_compare_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_compare_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_compare_tests
            COMMAND cdisasm_arm_advsimd_compare_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_compare_tests
            PROPERTIES LABELS
                "advsimd;arm;cmeq;cmge;cmgt;cmhi;cmhs;compare;extra-opcodes;integer;neon;vector")

        add_executable(
            cdisasm_arm_advsimd_compare_zero_tests
            tests/test_arm_advsimd_compare_zero.c)
        target_compile_features(
            cdisasm_arm_advsimd_compare_zero_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_compare_zero_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_compare_zero_tests
            COMMAND cdisasm_arm_advsimd_compare_zero_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_compare_zero_tests
            PROPERTIES LABELS
                "advsimd;arm;cmle;cmlt;compare;extra-opcodes;integer;neon;scalar;vector;zero")

        add_executable(
            cdisasm_arm_advsimd_cmtst_tests
            tests/test_arm_advsimd_cmtst.c)
        target_compile_features(
            cdisasm_arm_advsimd_cmtst_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_cmtst_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_cmtst_tests
            COMMAND cdisasm_arm_advsimd_cmtst_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_cmtst_tests
            PROPERTIES LABELS
                "advsimd;arm;cmtst;compare;extra-opcodes;integer;neon;scalar;vector")

        add_executable(
            cdisasm_arm_advsimd_variable_shift_tests
            tests/test_arm_advsimd_variable_shift.c)
        target_compile_features(
            cdisasm_arm_advsimd_variable_shift_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_variable_shift_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_variable_shift_tests
            COMMAND cdisasm_arm_advsimd_variable_shift_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_variable_shift_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;scalar;shift;sshl;ushl;vector")

        add_executable(
            cdisasm_arm_advsimd_shift_right_immediate_tests
            tests/test_arm_advsimd_shift_right_immediate.c)
        target_compile_features(
            cdisasm_arm_advsimd_shift_right_immediate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_shift_right_immediate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_shift_right_immediate_tests
            COMMAND cdisasm_arm_advsimd_shift_right_immediate_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_shift_right_immediate_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;immediate;integer;neon;scalar;shift;sshr;ushr;vector")

        add_executable(
            cdisasm_arm_advsimd_sat_shift_convert_immediate_tests
            tests/test_arm_advsimd_sat_shift_convert_immediate.c)
        target_compile_features(
            cdisasm_arm_advsimd_sat_shift_convert_immediate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_sat_shift_convert_immediate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_sat_shift_convert_immediate_tests
            COMMAND cdisasm_arm_advsimd_sat_shift_convert_immediate_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_sat_shift_convert_immediate_tests
            PROPERTIES LABELS
                "advsimd;arm;convert;extra-opcodes;floating-point;immediate;neon;saturating;shift;vector")

        add_executable(cdisasm_arm_advsimd_fmov_immediate_tests
            tests/test_arm_advsimd_fmov_immediate.c)
        target_compile_features(cdisasm_arm_advsimd_fmov_immediate_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fmov_immediate_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fmov_immediate_tests
            COMMAND cdisasm_arm_advsimd_fmov_immediate_tests)
        set_tests_properties(cdisasm_arm_advsimd_fmov_immediate_tests PROPERTIES
            LABELS "advsimd;arm;extra-opcodes;floating-point;fmov;fp16;immediate;neon;vector")

        add_executable(cdisasm_arm_advsimd_multiply_element_tests
            tests/test_arm_advsimd_multiply_element.c)
        target_compile_features(cdisasm_arm_advsimd_multiply_element_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_multiply_element_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_multiply_element_tests
            COMMAND cdisasm_arm_advsimd_multiply_element_tests)
        set_tests_properties(cdisasm_arm_advsimd_multiply_element_tests PROPERTIES
            LABELS "advsimd;arm;by-element;extra-opcodes;integer;mul;neon;saturating;vector")

        add_executable(cdisasm_arm_advsimd_dot_element_tests
            tests/test_arm_advsimd_dot_element.c)
        target_compile_features(cdisasm_arm_advsimd_dot_element_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_dot_element_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_dot_element_tests
            COMMAND cdisasm_arm_advsimd_dot_element_tests)
        set_tests_properties(cdisasm_arm_advsimd_dot_element_tests PROPERTIES
            LABELS "advsimd;arm;by-element;dotprod;extra-opcodes;i8mm;integer;neon;vector")

        add_executable(cdisasm_arm_advsimd_fp_dot_element_tests
            tests/test_arm_advsimd_fp_dot_element.c)
        target_compile_features(cdisasm_arm_advsimd_fp_dot_element_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fp_dot_element_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fp_dot_element_tests
            COMMAND cdisasm_arm_advsimd_fp_dot_element_tests)
        set_tests_properties(cdisasm_arm_advsimd_fp_dot_element_tests PROPERTIES
            LABELS "advsimd;arm;bf16;by-element;dotprod;extra-opcodes;floating-point;fp8;neon;vector")

        add_executable(cdisasm_arm_advsimd_bfmlal_element_tests
            tests/test_arm_advsimd_bfmlal_element.c)
        target_compile_features(cdisasm_arm_advsimd_bfmlal_element_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_bfmlal_element_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_bfmlal_element_tests
            COMMAND cdisasm_arm_advsimd_bfmlal_element_tests)
        set_tests_properties(cdisasm_arm_advsimd_bfmlal_element_tests PROPERTIES
            LABELS "advsimd;arm;bf16;bfmlal;by-element;extra-opcodes;floating-point;neon;vector;widening")

        add_executable(cdisasm_arm_advsimd_fp8_widening_element_tests
            tests/test_arm_advsimd_fp8_widening_element.c)
        target_compile_features(cdisasm_arm_advsimd_fp8_widening_element_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fp8_widening_element_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fp8_widening_element_tests
            COMMAND cdisasm_arm_advsimd_fp8_widening_element_tests)
        set_tests_properties(cdisasm_arm_advsimd_fp8_widening_element_tests PROPERTIES
            LABELS "advsimd;arm;by-element;extra-opcodes;floating-point;fp8;neon;vector;widening")

        add_executable(cdisasm_arm_sve_widening_fp_mla_indexed_tests
            tests/test_arm_sve_widening_fp_mla_indexed.c)
        target_compile_features(cdisasm_arm_sve_widening_fp_mla_indexed_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_widening_fp_mla_indexed_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_widening_fp_mla_indexed_tests
            COMMAND cdisasm_arm_sve_widening_fp_mla_indexed_tests)
        set_tests_properties(cdisasm_arm_sve_widening_fp_mla_indexed_tests PROPERTIES
            LABELS "arm;bf16;by-element;extra-opcodes;floating-point;indexed;sme;sve;sve2;sve2p1;widening")

        add_executable(cdisasm_arm_sve_fp8_widening_fp_mla_indexed_tests
            tests/test_arm_sve_fp8_widening_fp_mla_indexed.c)
        target_compile_features(cdisasm_arm_sve_fp8_widening_fp_mla_indexed_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_fp8_widening_fp_mla_indexed_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_fp8_widening_fp_mla_indexed_tests
            COMMAND cdisasm_arm_sve_fp8_widening_fp_mla_indexed_tests)
        set_tests_properties(cdisasm_arm_sve_fp8_widening_fp_mla_indexed_tests PROPERTIES
            LABELS "arm;by-element;extra-opcodes;floating-point;fp8;indexed;ssve;sve;sve2;widening")

        add_executable(cdisasm_arm_sve_fp8_widening_tests tests/test_arm_sve_fp8_widening.c)
        target_compile_features(cdisasm_arm_sve_fp8_widening_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_fp8_widening_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_fp8_widening_tests COMMAND cdisasm_arm_sve_fp8_widening_tests)
        set_tests_properties(cdisasm_arm_sve_fp8_widening_tests PROPERTIES LABELS "arm;extra-opcodes;floating-point;fp8;ssve;sve;sve2;widening")

        add_executable(cdisasm_arm_sve_widening_fp_mla_tests
            tests/test_arm_sve_widening_fp_mla.c)
        target_compile_features(cdisasm_arm_sve_widening_fp_mla_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_widening_fp_mla_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_widening_fp_mla_tests
            COMMAND cdisasm_arm_sve_widening_fp_mla_tests)
        set_tests_properties(cdisasm_arm_sve_widening_fp_mla_tests PROPERTIES
            LABELS "arm;bf16;extra-opcodes;floating-point;sme;sve;sve2;sve2p1;widening")

        add_executable(cdisasm_arm_advsimd_fp_multiply_element_tests
            tests/test_arm_advsimd_fp_multiply_element.c)
        target_compile_features(cdisasm_arm_advsimd_fp_multiply_element_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fp_multiply_element_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fp_multiply_element_tests
            COMMAND cdisasm_arm_advsimd_fp_multiply_element_tests)
        set_tests_properties(cdisasm_arm_advsimd_fp_multiply_element_tests PROPERTIES
            LABELS "advsimd;arm;by-element;extra-opcodes;floating-point;fmla;fmls;fmul;fp16;neon;vector")

        add_executable(
            cdisasm_arm_advsimd_shift_narrow_widen_tests
            tests/test_arm_advsimd_shift_narrow_widen.c)
        target_compile_features(
            cdisasm_arm_advsimd_shift_narrow_widen_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_shift_narrow_widen_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_shift_narrow_widen_tests
            COMMAND cdisasm_arm_advsimd_shift_narrow_widen_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_shift_narrow_widen_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;immediate;integer;neon;narrow;rshrn;shift;shrn;sshll;sxtl;ushll;uxtl;vector;widen")

        add_executable(
            cdisasm_arm_advsimd_modified_immediate_tests
            tests/test_arm_advsimd_modified_immediate.c)
        target_compile_features(
            cdisasm_arm_advsimd_modified_immediate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_modified_immediate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_modified_immediate_tests
            COMMAND cdisasm_arm_advsimd_modified_immediate_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_modified_immediate_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;immediate;integer;movi;mvni;neon;scalar;vector")

        add_executable(
            cdisasm_arm_advsimd_absolute_difference_tests
            tests/test_arm_advsimd_absolute_difference.c)
        target_compile_features(
            cdisasm_arm_advsimd_absolute_difference_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_absolute_difference_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_absolute_difference_tests
            COMMAND cdisasm_arm_advsimd_absolute_difference_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_absolute_difference_tests
            PROPERTIES LABELS
                "absolute-difference;advsimd;arm;extra-opcodes;integer;neon;sabd;uabd;vector")

        add_executable(
            cdisasm_arm_advsimd_absolute_difference_accumulate_tests
            tests/test_arm_advsimd_absolute_difference_accumulate.c)
        target_compile_features(
            cdisasm_arm_advsimd_absolute_difference_accumulate_tests
            PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_absolute_difference_accumulate_tests
            PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_absolute_difference_accumulate_tests
            COMMAND cdisasm_arm_advsimd_absolute_difference_accumulate_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_absolute_difference_accumulate_tests
            PROPERTIES LABELS
                "absolute-difference;accumulate;advsimd;arm;extra-opcodes;integer;neon;saba;uaba;vector")

        add_executable(
            cdisasm_arm_advsimd_multiply_accumulate_tests
            tests/test_arm_advsimd_multiply_accumulate.c)
        target_compile_features(
            cdisasm_arm_advsimd_multiply_accumulate_tests
            PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_multiply_accumulate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_multiply_accumulate_tests
            COMMAND cdisasm_arm_advsimd_multiply_accumulate_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_multiply_accumulate_tests
            PROPERTIES LABELS
                "accumulate;advsimd;arm;extra-opcodes;integer;mla;mls;multiply;neon;vector")

        add_executable(
            cdisasm_arm_advsimd_fused_multiply_accumulate_tests
            tests/test_arm_advsimd_fused_multiply_accumulate.c)
        target_compile_features(
            cdisasm_arm_advsimd_fused_multiply_accumulate_tests
            PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fused_multiply_accumulate_tests
            PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fused_multiply_accumulate_tests
            COMMAND cdisasm_arm_advsimd_fused_multiply_accumulate_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fused_multiply_accumulate_tests
            PROPERTIES LABELS
                "accumulate;advsimd;arm;extra-opcodes;floating-point;fused-multiply-add;neon;vfma;vfms;vector")

        add_executable(cdisasm_arm_scalar_fp16_arithmetic_tests
            tests/test_arm_scalar_fp16_arithmetic.c)
        target_compile_features(cdisasm_arm_scalar_fp16_arithmetic_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_scalar_fp16_arithmetic_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_scalar_fp16_arithmetic_tests
            COMMAND cdisasm_arm_scalar_fp16_arithmetic_tests)
        set_tests_properties(cdisasm_arm_scalar_fp16_arithmetic_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;floating-point;fp16;scalar;vfma;vfms;vmla;vmls")

        add_executable(
            cdisasm_arm_advsimd_multiply_accumulate_element_tests
            tests/test_arm_advsimd_multiply_accumulate_element.c)
        target_compile_features(
            cdisasm_arm_advsimd_multiply_accumulate_element_tests
            PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_multiply_accumulate_element_tests
            PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_multiply_accumulate_element_tests
            COMMAND cdisasm_arm_advsimd_multiply_accumulate_element_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_multiply_accumulate_element_tests
            PROPERTIES LABELS
                "accumulate;advsimd;arm;by-element;extra-opcodes;integer;mla;mls;multiply;neon;smlal;smlsl;smull;sqdmlal;sqdmlsl;sqdmull;umlal;umlsl;umull;vector;widening")

        add_executable(
            cdisasm_arm_advsimd_high_narrow_tests
            tests/test_arm_advsimd_high_narrow.c)
        target_compile_features(
            cdisasm_arm_advsimd_high_narrow_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_high_narrow_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_high_narrow_tests
            COMMAND cdisasm_arm_advsimd_high_narrow_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_high_narrow_tests
            PROPERTIES LABELS
                "addhn;advsimd;arm;extra-opcodes;integer;neon;narrow;raddhn;rsubhn;subhn;vector")

        add_executable(
            cdisasm_arm_advsimd_narrow_widen_move_tests
            tests/test_arm_advsimd_narrow_widen_move.c)
        target_compile_features(
            cdisasm_arm_advsimd_narrow_widen_move_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_narrow_widen_move_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_narrow_widen_move_tests
            COMMAND cdisasm_arm_advsimd_narrow_widen_move_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_narrow_widen_move_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;move;narrow;neon;shll;vector;widening;xtn")

        add_executable(
            cdisasm_arm_advsimd_widening_add_sub_tests
            tests/test_arm_advsimd_widening_add_sub.c)
        target_compile_features(
            cdisasm_arm_advsimd_widening_add_sub_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_widening_add_sub_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_widening_add_sub_tests
            COMMAND cdisasm_arm_advsimd_widening_add_sub_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_widening_add_sub_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;integer;neon;saddl;saddw;ssubl;ssubw;uaddl;uaddw;usubl;usubw;vector;widening")

        add_executable(
            cdisasm_arm_pauth_branch_tests
            tests/test_arm_pauth_branch.c)
        target_compile_features(
            cdisasm_arm_pauth_branch_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_pauth_branch_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_pauth_branch_tests
            COMMAND cdisasm_arm_pauth_branch_tests)
        set_tests_properties(
            cdisasm_arm_pauth_branch_tests
            PROPERTIES LABELS
                "arm;braa;braaz;brab;brabz;branch;call;control-flow;extra-opcodes;pauth;pointer-authentication")

        add_executable(
            cdisasm_arm_sme_fmul_tests
            tests/test_arm_sme_fmul.c)
        target_compile_features(
            cdisasm_arm_sme_fmul_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme_fmul_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme_fmul_tests
            COMMAND cdisasm_arm_sme_fmul_tests)
        set_tests_properties(
            cdisasm_arm_sme_fmul_tests
            PROPERTIES LABELS
                "arm;bf16;extra-opcodes;floating-point;scalable-vector;sme;sme2;sme2p2")

        add_executable(
            cdisasm_arm_sme_za_load_store_tests
            tests/test_arm_sme_za_load_store.c)
        target_compile_features(
            cdisasm_arm_sme_za_load_store_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme_za_load_store_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme_za_load_store_tests
            COMMAND cdisasm_arm_sme_za_load_store_tests)
        set_tests_properties(
            cdisasm_arm_sme_za_load_store_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;load-store;matrix;memory;scalable-vector;sme;za")

        add_executable(
            cdisasm_arm_sme_za_contiguous_tests
            tests/test_arm_sme_za_contiguous.c)
        target_compile_features(
            cdisasm_arm_sme_za_contiguous_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme_za_contiguous_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme_za_contiguous_tests
            COMMAND cdisasm_arm_sme_za_contiguous_tests)
        set_tests_properties(
            cdisasm_arm_sme_za_contiguous_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;load-store;matrix;memory;predicate;scalable-vector;sme;za")

        add_executable(
            cdisasm_arm_sme_mova_predicated_tests
            tests/test_arm_sme_mova_predicated.c)
        target_compile_features(
            cdisasm_arm_sme_mova_predicated_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme_mova_predicated_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme_mova_predicated_tests
            COMMAND cdisasm_arm_sme_mova_predicated_tests)
        set_tests_properties(
            cdisasm_arm_sme_mova_predicated_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;matrix;mov;mova;predicate;scalable-vector;sme;za")

        add_executable(
            cdisasm_arm_sme2_mova_multi_tests
            tests/test_arm_sme2_mova_multi.c)
        target_compile_features(
            cdisasm_arm_sme2_mova_multi_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme2_mova_multi_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme2_mova_multi_tests
            COMMAND cdisasm_arm_sme2_mova_multi_tests)
        set_tests_properties(
            cdisasm_arm_sme2_mova_multi_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;matrix;mov;mova;scalable-vector;sme;sme2;za")

        add_executable(
            cdisasm_arm_sme2p1_movaz_tests
            tests/test_arm_sme2p1_movaz.c)
        target_compile_features(
            cdisasm_arm_sme2p1_movaz_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme2p1_movaz_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme2p1_movaz_tests
            COMMAND cdisasm_arm_sme2p1_movaz_tests)
        set_tests_properties(
            cdisasm_arm_sme2p1_movaz_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;matrix;movaz;scalable-vector;sme;sme2p1;za")

        add_executable(
            cdisasm_arm_sme2_zt0_load_store_tests
            tests/test_arm_sme2_zt0_load_store.c)
        target_compile_features(
            cdisasm_arm_sme2_zt0_load_store_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme2_zt0_load_store_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme2_zt0_load_store_tests
            COMMAND cdisasm_arm_sme2_zt0_load_store_tests)
        set_tests_properties(
            cdisasm_arm_sme2_zt0_load_store_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;load-store;matrix;memory;sme;sme2;zt0")

        add_executable(
            cdisasm_arm_a64_udf_tests
            tests/test_arm_a64_udf.c)
        target_compile_features(
            cdisasm_arm_a64_udf_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_a64_udf_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_a64_udf_tests
            COMMAND cdisasm_arm_a64_udf_tests)
        set_tests_properties(
            cdisasm_arm_a64_udf_tests
            PROPERTIES LABELS
                "a64;arm;exception;extra-opcodes;system;udf")

        add_executable(
            cdisasm_arm_wfxt_tests
            tests/test_arm_wfxt.c)
        target_compile_features(
            cdisasm_arm_wfxt_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_wfxt_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_wfxt_tests
            COMMAND cdisasm_arm_wfxt_tests)
        set_tests_properties(
            cdisasm_arm_wfxt_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;system;wait;wfxt")

        add_executable(
            cdisasm_arm_flagm_tests
            tests/test_arm_flagm.c)
        target_compile_features(
            cdisasm_arm_flagm_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_flagm_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_flagm_tests
            COMMAND cdisasm_arm_flagm_tests)
        set_tests_properties(
            cdisasm_arm_flagm_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;flagm;flags;system")

        add_executable(
            cdisasm_arm_sve_ffr_tests
            tests/test_arm_sve_ffr.c)
        target_compile_features(
            cdisasm_arm_sve_ffr_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_ffr_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_ffr_tests
            COMMAND cdisasm_arm_sve_ffr_tests)
        set_tests_properties(
            cdisasm_arm_sve_ffr_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;ffr;flags;predicate;sve")

        add_executable(
            cdisasm_arm_sve_element_count_tests
            tests/test_arm_sve_element_count.c)
        target_compile_features(
            cdisasm_arm_sve_element_count_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_element_count_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_element_count_tests
            COMMAND cdisasm_arm_sve_element_count_tests)
        set_tests_properties(
            cdisasm_arm_sve_element_count_tests
            PROPERTIES LABELS
                "a64;arm;count;extra-opcodes;pattern;sve")

        add_executable(
            cdisasm_arm_sve_saturating_predicate_count_tests
            tests/test_arm_sve_saturating_predicate_count.c)
        target_compile_features(
            cdisasm_arm_sve_saturating_predicate_count_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_saturating_predicate_count_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_saturating_predicate_count_tests
            COMMAND cdisasm_arm_sve_saturating_predicate_count_tests)
        set_tests_properties(
            cdisasm_arm_sve_saturating_predicate_count_tests
            PROPERTIES LABELS
                "a64;arm;count;extra-opcodes;predicate;saturation;sve")

        add_executable(
            cdisasm_arm_sve_first_last_tests
            tests/test_arm_sve_first_last.c)
        target_compile_features(
            cdisasm_arm_sve_first_last_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_first_last_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_first_last_tests
            COMMAND cdisasm_arm_sve_first_last_tests)
        set_tests_properties(
            cdisasm_arm_sve_first_last_tests
            PROPERTIES LABELS
                "a64;arm;count;extra-opcodes;predicate;sve;sve2p2")

        add_executable(
            cdisasm_arm_sve_while_single_tests
            tests/test_arm_sve_while_single.c)
        target_compile_features(
            cdisasm_arm_sve_while_single_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_while_single_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_while_single_tests
            COMMAND cdisasm_arm_sve_while_single_tests)
        set_tests_properties(
            cdisasm_arm_sve_while_single_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;flags;predicate;sme;sve;sve2")

        add_executable(
            cdisasm_arm_sve_while_pair_tests
            tests/test_arm_sve_while_pair.c)
        target_compile_features(
            cdisasm_arm_sve_while_pair_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_while_pair_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_while_pair_tests
            COMMAND cdisasm_arm_sve_while_pair_tests)
        set_tests_properties(
            cdisasm_arm_sve_while_pair_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;flags;predicate;sme2;sve2p1")

        add_executable(
            cdisasm_arm_sve_while_counter_tests
            tests/test_arm_sve_while_counter.c)
        target_compile_features(
            cdisasm_arm_sve_while_counter_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_while_counter_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_while_counter_tests
            COMMAND cdisasm_arm_sve_while_counter_tests)
        set_tests_properties(
            cdisasm_arm_sve_while_counter_tests
            PROPERTIES LABELS
                "a64;arm;counter;extra-opcodes;flags;predicate;sme2;sve2p1")

        add_executable(
            cdisasm_arm_sve_counter_mask_tests
            tests/test_arm_sve_counter_mask.c)
        target_compile_features(
            cdisasm_arm_sve_counter_mask_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_counter_mask_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_counter_mask_tests
            COMMAND cdisasm_arm_sve_counter_mask_tests)
        set_tests_properties(
            cdisasm_arm_sve_counter_mask_tests
            PROPERTIES LABELS
                "a64;arm;counter;extra-opcodes;pext;predicate;ptrue;sme2;sve2p1")

        add_executable(
            cdisasm_arm_sve_predicate_control_tests
            tests/test_arm_sve_predicate_control.c)
        target_compile_features(
            cdisasm_arm_sve_predicate_control_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicate_control_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicate_control_tests
            COMMAND cdisasm_arm_sve_predicate_control_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicate_control_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;flags;predicate;sme;sve")

        add_executable(
            cdisasm_arm_sve_psel_tests
            tests/test_arm_sve_psel.c)
        target_compile_features(
            cdisasm_arm_sve_psel_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_psel_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_psel_tests
            COMMAND cdisasm_arm_sve_psel_tests)
        set_tests_properties(
            cdisasm_arm_sve_psel_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;predicate;psel;sme;sve2p1")

        add_executable(
            cdisasm_arm_sve_punpk_tests
            tests/test_arm_sve_punpk.c)
        target_compile_features(
            cdisasm_arm_sve_punpk_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_punpk_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_punpk_tests
            COMMAND cdisasm_arm_sve_punpk_tests)
        set_tests_properties(
            cdisasm_arm_sve_punpk_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;permute;predicate;punpk;sme;sve")

        add_executable(
            cdisasm_arm_sve_unpack_tests
            tests/test_arm_sve_unpack.c)
        target_compile_features(
            cdisasm_arm_sve_unpack_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_unpack_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_unpack_tests
            COMMAND cdisasm_arm_sve_unpack_tests)
        set_tests_properties(
            cdisasm_arm_sve_unpack_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;permute;sme;sunpk;sve;uunpk;unpack")

        add_executable(
            cdisasm_arm_sve_predicate_break_tests
            tests/test_arm_sve_predicate_break.c)
        target_compile_features(
            cdisasm_arm_sve_predicate_break_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicate_break_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicate_break_tests
            COMMAND cdisasm_arm_sve_predicate_break_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicate_break_tests
            PROPERTIES LABELS
                "a64;arm;break;extra-opcodes;flags;predicate;sme;sve")

        add_executable(
            cdisasm_arm_sve_cterm_tests
            tests/test_arm_sve_cterm.c)
        target_compile_features(
            cdisasm_arm_sve_cterm_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_cterm_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_cterm_tests
            COMMAND cdisasm_arm_sve_cterm_tests)
        set_tests_properties(
            cdisasm_arm_sve_cterm_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;flags;sme;sve")

        add_executable(
            cdisasm_arm_sve_whilewr_rw_tests
            tests/test_arm_sve_whilewr_rw.c)
        target_compile_features(
            cdisasm_arm_sve_whilewr_rw_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_whilewr_rw_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_whilewr_rw_tests
            COMMAND cdisasm_arm_sve_whilewr_rw_tests)
        set_tests_properties(
            cdisasm_arm_sve_whilewr_rw_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;flags;predicate;sme;sve2")

        add_executable(
            cdisasm_arm_neon_vector_permute_tests
            tests/test_arm_neon_vector_permute.c)
        target_compile_features(
            cdisasm_arm_neon_vector_permute_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_neon_vector_permute_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_neon_vector_permute_tests
            COMMAND cdisasm_arm_neon_vector_permute_tests)
        set_tests_properties(
            cdisasm_arm_neon_vector_permute_tests
            PROPERTIES LABELS "a64;arm;extra-opcodes;neon;permute")

        add_executable(
            cdisasm_arm_sve_predicate_logical_tests
            tests/test_arm_sve_predicate_logical.c)
        target_compile_features(
            cdisasm_arm_sve_predicate_logical_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicate_logical_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicate_logical_tests
            COMMAND cdisasm_arm_sve_predicate_logical_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicate_logical_tests
            PROPERTIES LABELS "arm;extra-opcodes;predicate;sve")

        add_executable(
            cdisasm_arm_sve_integer_compare_tests
            tests/test_arm_sve_integer_compare.c)
        target_compile_features(
            cdisasm_arm_sve_integer_compare_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_integer_compare_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_integer_compare_tests
            COMMAND cdisasm_arm_sve_integer_compare_tests)
        set_tests_properties(
            cdisasm_arm_sve_integer_compare_tests
            PROPERTIES LABELS
                "arm;compare;extra-opcodes;integer;predicate;sme;sve")

        add_executable(
            cdisasm_arm_sve_integer_compare_immediate_tests
            tests/test_arm_sve_integer_compare_immediate.c)
        target_compile_features(
            cdisasm_arm_sve_integer_compare_immediate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_integer_compare_immediate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_integer_compare_immediate_tests
            COMMAND cdisasm_arm_sve_integer_compare_immediate_tests)
        set_tests_properties(
            cdisasm_arm_sve_integer_compare_immediate_tests
            PROPERTIES LABELS
                "arm;compare;extra-opcodes;immediate;integer;predicate;sme;sve")

        add_executable(
            cdisasm_arm_sve_floating_compare_zero_tests
            tests/test_arm_sve_floating_compare_zero.c)
        target_compile_features(
            cdisasm_arm_sve_floating_compare_zero_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_floating_compare_zero_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_floating_compare_zero_tests
            COMMAND cdisasm_arm_sve_floating_compare_zero_tests)
        set_tests_properties(
            cdisasm_arm_sve_floating_compare_zero_tests
            PROPERTIES LABELS
                "arm;compare;extra-opcodes;floating-point;predicate;sme;sve")

        add_executable(
            cdisasm_arm_sve_floating_compare_vectors_tests
            tests/test_arm_sve_floating_compare_vectors.c)
        target_compile_features(
            cdisasm_arm_sve_floating_compare_vectors_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_floating_compare_vectors_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_floating_compare_vectors_tests
            COMMAND cdisasm_arm_sve_floating_compare_vectors_tests)
        set_tests_properties(
            cdisasm_arm_sve_floating_compare_vectors_tests
            PROPERTIES LABELS
                "arm;compare;extra-opcodes;floating-point;predicate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_predicated_fp_binary_tests
            tests/test_arm_sve_predicated_fp_binary.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_fp_binary_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_fp_binary_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_fp_binary_tests
            COMMAND cdisasm_arm_sve_predicated_fp_binary_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_fp_binary_tests
            PROPERTIES LABELS
                "arm;arithmetic;extra-opcodes;floating-point;predicate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_fp_fast_reduction_tests
            tests/test_arm_sve_fp_fast_reduction.c)
        target_compile_features(
            cdisasm_arm_sve_fp_fast_reduction_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_fp_fast_reduction_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_fp_fast_reduction_tests
            COMMAND cdisasm_arm_sve_fp_fast_reduction_tests)
        set_tests_properties(
            cdisasm_arm_sve_fp_fast_reduction_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;floating-point;predicate;reduction;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_fp_serial_reduction_tests
            tests/test_arm_sve_fp_serial_reduction.c)
        target_compile_features(
            cdisasm_arm_sve_fp_serial_reduction_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_fp_serial_reduction_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_fp_serial_reduction_tests
            COMMAND cdisasm_arm_sve_fp_serial_reduction_tests)
        set_tests_properties(
            cdisasm_arm_sve_fp_serial_reduction_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;floating-point;predicate;reduction;sve;vector")

        add_executable(
            cdisasm_arm_sve_predicated_fp_unary_tests
            tests/test_arm_sve_predicated_fp_unary.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_fp_unary_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_fp_unary_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_fp_unary_tests
            COMMAND cdisasm_arm_sve_predicated_fp_unary_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_fp_unary_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;floating-point;predicate;sme;sme2p2;sve;sve2p2;unary;vector")

        add_executable(
            cdisasm_arm_advsimd_fp_estimate_tests
            tests/test_arm_advsimd_fp_estimate.c)
        target_compile_features(
            cdisasm_arm_advsimd_fp_estimate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fp_estimate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fp_estimate_tests
            COMMAND cdisasm_arm_advsimd_fp_estimate_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fp_estimate_tests
            PROPERTIES LABELS
                "advsimd;arm;estimate;extra-opcodes;floating-point;neon;scalar;vector")

        add_executable(
            cdisasm_arm_advsimd_fcvtns_tests
            tests/test_arm_advsimd_fcvtns.c)
        target_compile_features(
            cdisasm_arm_advsimd_fcvtns_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fcvtns_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fcvtns_tests
            COMMAND cdisasm_arm_advsimd_fcvtns_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fcvtns_tests
            PROPERTIES LABELS
                "advsimd;arm;conversion;extra-opcodes;floating-point;fp16;neon;scalar;vector")

        add_executable(
            cdisasm_arm_advsimd_i8mm_mmla_tests
            tests/test_arm_advsimd_i8mm_mmla.c)
        target_compile_features(
            cdisasm_arm_advsimd_i8mm_mmla_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_i8mm_mmla_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_i8mm_mmla_tests
            COMMAND cdisasm_arm_advsimd_i8mm_mmla_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_i8mm_mmla_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;i8mm;matrix;neon;vector")

        add_executable(
            cdisasm_arm_advsimd_frintts_tests
            tests/test_arm_advsimd_frintts.c)
        target_compile_features(
            cdisasm_arm_advsimd_frintts_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_frintts_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_frintts_tests
            COMMAND cdisasm_arm_advsimd_frintts_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_frintts_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;floating-point;frintts;neon;vector")

        add_executable(
            cdisasm_arm_a64_fp_compare_tests
            tests/test_arm_a64_fp_compare.c)
        target_compile_features(
            cdisasm_arm_a64_fp_compare_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_a64_fp_compare_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_a64_fp_compare_tests
            COMMAND cdisasm_arm_a64_fp_compare_tests)
        set_tests_properties(
            cdisasm_arm_a64_fp_compare_tests
            PROPERTIES LABELS
                "arm;compare;extra-opcodes;floating-point;fp16;scalar")

        add_executable(
            cdisasm_arm_a64_fp_conditional_compare_tests
            tests/test_arm_a64_fp_conditional_compare.c)
        target_compile_features(
            cdisasm_arm_a64_fp_conditional_compare_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_a64_fp_conditional_compare_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_a64_fp_conditional_compare_tests
            COMMAND cdisasm_arm_a64_fp_conditional_compare_tests)
        set_tests_properties(
            cdisasm_arm_a64_fp_conditional_compare_tests
            PROPERTIES LABELS
                "arm;compare;conditional;extra-opcodes;floating-point;fp16;scalar")

        add_executable(
            cdisasm_arm_a64_logical_inverted_tests
            tests/test_arm_a64_logical_inverted.c)
        target_compile_features(
            cdisasm_arm_a64_logical_inverted_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_a64_logical_inverted_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_a64_logical_inverted_tests
            COMMAND cdisasm_arm_a64_logical_inverted_tests)
        set_tests_properties(
            cdisasm_arm_a64_logical_inverted_tests
            PROPERTIES LABELS
                "a64;arm;bic;bics;eon;logical;orn;shift")

        add_executable(
            cdisasm_arm_advsimd_fp_unary_sd_tests
            tests/test_arm_advsimd_fp_unary_sd.c)
        target_compile_features(
            cdisasm_arm_advsimd_fp_unary_sd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fp_unary_sd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fp_unary_sd_tests
            COMMAND cdisasm_arm_advsimd_fp_unary_sd_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fp_unary_sd_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;fabs;floating-point;fneg;fsqrt;neon;vector")

        add_executable(cdisasm_arm_advsimd_fp_convert_vector_tests
            tests/test_arm_advsimd_fp_convert_vector.c)
        target_compile_features(cdisasm_arm_advsimd_fp_convert_vector_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fp_convert_vector_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fp_convert_vector_tests
            COMMAND cdisasm_arm_advsimd_fp_convert_vector_tests)
        set_tests_properties(cdisasm_arm_advsimd_fp_convert_vector_tests PROPERTIES LABELS
            "advsimd;arm;convert;extra-opcodes;floating-point;neon;round;vector")

        add_executable(cdisasm_arm_advsimd_fhm_three_same_tests
            tests/test_arm_advsimd_fhm_three_same.c)
        target_compile_features(cdisasm_arm_advsimd_fhm_three_same_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fhm_three_same_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fhm_three_same_tests
            COMMAND cdisasm_arm_advsimd_fhm_three_same_tests)
        set_tests_properties(cdisasm_arm_advsimd_fhm_three_same_tests PROPERTIES LABELS
            "advsimd;arm;extra-opcodes;fhm;floating-point;fmlal;fmlsl;vector")

        add_executable(
            cdisasm_arm_advsimd_fp_three_same_sd_tests
            tests/test_arm_advsimd_fp_three_same_sd.c)
        target_compile_features(
            cdisasm_arm_advsimd_fp_three_same_sd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fp_three_same_sd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fp_three_same_sd_tests
            COMMAND cdisasm_arm_advsimd_fp_three_same_sd_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fp_three_same_sd_tests
            PROPERTIES LABELS
                "advsimd;arm;compare;extra-opcodes;floating-point;minmax;neon;pairwise;vector")

        add_executable(
            cdisasm_arm_advsimd_integer_three_same_tests
            tests/test_arm_advsimd_integer_three_same.c)
        target_compile_features(
            cdisasm_arm_advsimd_integer_three_same_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_integer_three_same_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_integer_three_same_tests
            COMMAND cdisasm_arm_advsimd_integer_three_same_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_integer_three_same_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;halving;integer;neon;saturating;shift;vector")

        add_executable(
            cdisasm_arm_advsimd_fp_three_same_scalar_sd_tests
            tests/test_arm_advsimd_fp_three_same_scalar_sd.c)
        target_compile_features(
            cdisasm_arm_advsimd_fp_three_same_scalar_sd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fp_three_same_scalar_sd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fp_three_same_scalar_sd_tests
            COMMAND cdisasm_arm_advsimd_fp_three_same_scalar_sd_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fp_three_same_scalar_sd_tests
            PROPERTIES LABELS
                "advsimd;arm;compare;extra-opcodes;floating-point;neon;scalar")

        add_executable(
            cdisasm_arm_advsimd_fp_reciprocal_step_tests
            tests/test_arm_advsimd_fp_reciprocal_step.c)
        target_compile_features(
            cdisasm_arm_advsimd_fp_reciprocal_step_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fp_reciprocal_step_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fp_reciprocal_step_tests
            COMMAND cdisasm_arm_advsimd_fp_reciprocal_step_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fp_reciprocal_step_tests
            PROPERTIES LABELS
                "advsimd;arm;extra-opcodes;floating-point;fp16;frecps;frsqrts;neon;reciprocal;scalar;vector")

        add_executable(cdisasm_arm_sve_fp_reciprocal_step_tests
            tests/test_arm_sve_fp_reciprocal_step.c)
        target_compile_features(cdisasm_arm_sve_fp_reciprocal_step_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_fp_reciprocal_step_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_fp_reciprocal_step_tests
            COMMAND cdisasm_arm_sve_fp_reciprocal_step_tests)
        set_tests_properties(cdisasm_arm_sve_fp_reciprocal_step_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;floating-point;frecps;frsqrts;reciprocal;sme;sve")

        add_executable(cdisasm_arm_sve_ftsmul_tests
            tests/test_arm_sve_ftsmul.c)
        target_compile_features(cdisasm_arm_sve_ftsmul_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_ftsmul_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_ftsmul_tests
            COMMAND cdisasm_arm_sve_ftsmul_tests)
        set_tests_properties(cdisasm_arm_sve_ftsmul_tests PROPERTIES
            LABELS "arm;extra-opcodes;floating-point;ftsmul;sve")

        add_executable(cdisasm_arm_sve_fcmla_tests
            tests/test_arm_sve_fcmla.c)
        target_compile_features(cdisasm_arm_sve_fcmla_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_fcmla_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_fcmla_tests
            COMMAND cdisasm_arm_sve_fcmla_tests)
        set_tests_properties(cdisasm_arm_sve_fcmla_tests PROPERTIES
            LABELS "arm;complex;extra-opcodes;fcmla;floating-point;sme;sve")

        add_executable(cdisasm_arm_sve_whole_register_load_store_tests
            tests/test_arm_sve_whole_register_load_store.c)
        target_compile_features(cdisasm_arm_sve_whole_register_load_store_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_whole_register_load_store_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_whole_register_load_store_tests
            COMMAND cdisasm_arm_sve_whole_register_load_store_tests)
        set_tests_properties(cdisasm_arm_sve_whole_register_load_store_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;load-store;memory;sme;sve")

        add_executable(cdisasm_arm_sve_contiguous_load_tests
            tests/test_arm_sve_contiguous_load.c)
        target_compile_features(cdisasm_arm_sve_contiguous_load_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_contiguous_load_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_contiguous_load_tests
            COMMAND cdisasm_arm_sve_contiguous_load_tests)
        set_tests_properties(cdisasm_arm_sve_contiguous_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;ld1;load-store;memory;sme;sve")

        add_executable(cdisasm_arm_sve_contiguous_store_tests
            tests/test_arm_sve_contiguous_store.c)
        target_compile_features(cdisasm_arm_sve_contiguous_store_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_contiguous_store_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_contiguous_store_tests
            COMMAND cdisasm_arm_sve_contiguous_store_tests)
        set_tests_properties(cdisasm_arm_sve_contiguous_store_tests PROPERTIES
            LABELS "arm;extra-opcodes;load-store;memory;sme;st1;sve")

        add_executable(cdisasm_arm_sve_contiguous_load_register_tests
            tests/test_arm_sve_contiguous_load_register.c)
        target_compile_features(cdisasm_arm_sve_contiguous_load_register_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_contiguous_load_register_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_contiguous_load_register_tests
            COMMAND cdisasm_arm_sve_contiguous_load_register_tests)
        set_tests_properties(cdisasm_arm_sve_contiguous_load_register_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;ld1;load-store;memory;sme;sve")

        add_executable(cdisasm_arm_sve_first_fault_load_tests
            tests/test_arm_sve_first_fault_load.c)
        target_compile_features(cdisasm_arm_sve_first_fault_load_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_first_fault_load_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_first_fault_load_tests
            COMMAND cdisasm_arm_sve_first_fault_load_tests)
        set_tests_properties(cdisasm_arm_sve_first_fault_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;first-fault;load;memory;sve;vector")

        add_executable(cdisasm_arm_sve_non_faulting_load_tests
            tests/test_arm_sve_non_faulting_load.c)
        target_compile_features(cdisasm_arm_sve_non_faulting_load_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_non_faulting_load_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_non_faulting_load_tests
            COMMAND cdisasm_arm_sve_non_faulting_load_tests)
        set_tests_properties(cdisasm_arm_sve_non_faulting_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;load;memory;non-faulting;sve;vector")

        add_executable(cdisasm_arm_sve_non_temporal_load_tests
            tests/test_arm_sve_non_temporal_load.c)
        target_compile_features(cdisasm_arm_sve_non_temporal_load_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_non_temporal_load_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_non_temporal_load_tests
            COMMAND cdisasm_arm_sve_non_temporal_load_tests)
        set_tests_properties(cdisasm_arm_sve_non_temporal_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;load;memory;non-temporal;sme;sve;vector")

        add_executable(cdisasm_arm_sve_gather_load_tests
            tests/test_arm_sve_gather_load.c)
        target_compile_features(cdisasm_arm_sve_gather_load_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load_tests
            COMMAND cdisasm_arm_sve_gather_load_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;load;memory;sve;vector")

        add_executable(cdisasm_arm_sve_gather_load_scaled_tests
            tests/test_arm_sve_gather_load_scaled.c)
        target_compile_features(cdisasm_arm_sve_gather_load_scaled_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load_scaled_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load_scaled_tests
            COMMAND cdisasm_arm_sve_gather_load_scaled_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load_scaled_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;load;memory;scaled;sve;vector")

        add_executable(cdisasm_arm_sve_gather_load_vector_immediate_tests
            tests/test_arm_sve_gather_load_vector_immediate.c)
        target_compile_features(cdisasm_arm_sve_gather_load_vector_immediate_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load_vector_immediate_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load_vector_immediate_tests
            COMMAND cdisasm_arm_sve_gather_load_vector_immediate_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load_vector_immediate_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;immediate;load;memory;sve;vector")

        add_executable(cdisasm_arm_sve_gather_load64_x32_unscaled_tests
            tests/test_arm_sve_gather_load64_x32_unscaled.c)
        target_compile_features(cdisasm_arm_sve_gather_load64_x32_unscaled_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load64_x32_unscaled_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load64_x32_unscaled_tests
            COMMAND cdisasm_arm_sve_gather_load64_x32_unscaled_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load64_x32_unscaled_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;load;memory;sve;unscaled;vector")

        add_executable(cdisasm_arm_sve_gather_load64_x32_scaled_tests
            tests/test_arm_sve_gather_load64_x32_scaled.c)
        target_compile_features(cdisasm_arm_sve_gather_load64_x32_scaled_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load64_x32_scaled_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load64_x32_scaled_tests
            COMMAND cdisasm_arm_sve_gather_load64_x32_scaled_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load64_x32_scaled_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;load;memory;scaled;sve;vector")

        add_executable(cdisasm_arm_sve_gather_load64_x64_unscaled_tests
            tests/test_arm_sve_gather_load64_x64_unscaled.c)
        target_compile_features(cdisasm_arm_sve_gather_load64_x64_unscaled_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load64_x64_unscaled_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load64_x64_unscaled_tests
            COMMAND cdisasm_arm_sve_gather_load64_x64_unscaled_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load64_x64_unscaled_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;load;memory;sve;unscaled;vector")

        add_executable(cdisasm_arm_sve_gather_load64_x64_scaled_tests
            tests/test_arm_sve_gather_load64_x64_scaled.c)
        target_compile_features(cdisasm_arm_sve_gather_load64_x64_scaled_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load64_x64_scaled_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load64_x64_scaled_tests
            COMMAND cdisasm_arm_sve_gather_load64_x64_scaled_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load64_x64_scaled_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;load;memory;scaled;sve;vector")

        add_executable(cdisasm_arm_sve_gather_load64_vector_immediate_tests
            tests/test_arm_sve_gather_load64_vector_immediate.c)
        target_compile_features(cdisasm_arm_sve_gather_load64_vector_immediate_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_load64_vector_immediate_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_load64_vector_immediate_tests
            COMMAND cdisasm_arm_sve_gather_load64_vector_immediate_tests)
        set_tests_properties(cdisasm_arm_sve_gather_load64_vector_immediate_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;immediate;load;memory;sve;vector")

        add_executable(cdisasm_arm_sve_gather_prefetch_tests
            tests/test_arm_sve_gather_prefetch.c)
        target_compile_features(cdisasm_arm_sve_gather_prefetch_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_prefetch_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_prefetch_tests
            COMMAND cdisasm_arm_sve_gather_prefetch_tests)
        set_tests_properties(cdisasm_arm_sve_gather_prefetch_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;memory;prefetch;sve;vector")

        add_executable(cdisasm_arm_sve_gather_prefetch64_tests
            tests/test_arm_sve_gather_prefetch64.c)
        target_compile_features(cdisasm_arm_sve_gather_prefetch64_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_prefetch64_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_prefetch64_tests
            COMMAND cdisasm_arm_sve_gather_prefetch64_tests)
        set_tests_properties(cdisasm_arm_sve_gather_prefetch64_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;memory;prefetch;scaled;sve;vector")

        add_executable(cdisasm_arm_sve_gather_prefetch64_x32_tests
            tests/test_arm_sve_gather_prefetch64_x32.c)
        target_compile_features(cdisasm_arm_sve_gather_prefetch64_x32_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_gather_prefetch64_x32_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_gather_prefetch64_x32_tests
            COMMAND cdisasm_arm_sve_gather_prefetch64_x32_tests)
        set_tests_properties(cdisasm_arm_sve_gather_prefetch64_x32_tests PROPERTIES
            LABELS "arm;extra-opcodes;gather;memory;prefetch;scaled;sve;vector")

        add_executable(cdisasm_arm_sve_prefetch_immediate_tests
            tests/test_arm_sve_prefetch_immediate.c)
        target_compile_features(cdisasm_arm_sve_prefetch_immediate_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_prefetch_immediate_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_prefetch_immediate_tests
            COMMAND cdisasm_arm_sve_prefetch_immediate_tests)
        set_tests_properties(cdisasm_arm_sve_prefetch_immediate_tests PROPERTIES
            LABELS "arm;extra-opcodes;immediate;memory;prefetch;sve;vector")

        add_executable(cdisasm_arm_sve_prefetch_scalar_register_tests
            tests/test_arm_sve_prefetch_scalar_register.c)
        target_compile_features(cdisasm_arm_sve_prefetch_scalar_register_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_prefetch_scalar_register_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_prefetch_scalar_register_tests
            COMMAND cdisasm_arm_sve_prefetch_scalar_register_tests)
        set_tests_properties(cdisasm_arm_sve_prefetch_scalar_register_tests PROPERTIES
            LABELS "arm;extra-opcodes;memory;prefetch;register;sve;vector")

        add_executable(cdisasm_arm_sve_prefetch_vector_immediate_tests
            tests/test_arm_sve_prefetch_vector_immediate.c)
        target_compile_features(cdisasm_arm_sve_prefetch_vector_immediate_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_prefetch_vector_immediate_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_prefetch_vector_immediate_tests
            COMMAND cdisasm_arm_sve_prefetch_vector_immediate_tests)
        set_tests_properties(cdisasm_arm_sve_prefetch_vector_immediate_tests PROPERTIES
            LABELS "arm;extra-opcodes;immediate;memory;prefetch;sve;vector")

        add_executable(cdisasm_arm_sve_prefetch64_vector_immediate_tests
            tests/test_arm_sve_prefetch64_vector_immediate.c)
        target_compile_features(cdisasm_arm_sve_prefetch64_vector_immediate_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_prefetch64_vector_immediate_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_prefetch64_vector_immediate_tests
            COMMAND cdisasm_arm_sve_prefetch64_vector_immediate_tests)
        set_tests_properties(cdisasm_arm_sve_prefetch64_vector_immediate_tests PROPERTIES
            LABELS "arm;extra-opcodes;immediate;memory;prefetch;sve;vector")

        add_executable(cdisasm_arm_sve_non_temporal_store_tests
            tests/test_arm_sve_non_temporal_store.c)
        target_compile_features(cdisasm_arm_sve_non_temporal_store_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_non_temporal_store_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_non_temporal_store_tests
            COMMAND cdisasm_arm_sve_non_temporal_store_tests)
        set_tests_properties(cdisasm_arm_sve_non_temporal_store_tests PROPERTIES
            LABELS "arm;extra-opcodes;memory;non-temporal;sme;store;sve;vector")

        add_executable(cdisasm_arm_sve_multi_contiguous_load_tests
            tests/test_arm_sve_multi_contiguous_load.c)
        target_compile_features(cdisasm_arm_sve_multi_contiguous_load_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_multi_contiguous_load_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_multi_contiguous_load_tests
            COMMAND cdisasm_arm_sve_multi_contiguous_load_tests)
        set_tests_properties(cdisasm_arm_sve_multi_contiguous_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;load;memory;multi-register;sme;sve;vector")

        add_executable(cdisasm_arm_sve_multi_contiguous_store_tests
            tests/test_arm_sve_multi_contiguous_store.c)
        target_compile_features(cdisasm_arm_sve_multi_contiguous_store_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_multi_contiguous_store_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_multi_contiguous_store_tests
            COMMAND cdisasm_arm_sve_multi_contiguous_store_tests)
        set_tests_properties(cdisasm_arm_sve_multi_contiguous_store_tests PROPERTIES
            LABELS "arm;extra-opcodes;memory;multi-register;sme;store;sve;vector")

        add_executable(cdisasm_arm_sve_contiguous_store_register_tests
            tests/test_arm_sve_contiguous_store_register.c)
        target_compile_features(cdisasm_arm_sve_contiguous_store_register_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_contiguous_store_register_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_contiguous_store_register_tests
            COMMAND cdisasm_arm_sve_contiguous_store_register_tests)
        set_tests_properties(cdisasm_arm_sve_contiguous_store_register_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;load-store;memory;sme;st1;sve")

        add_executable(cdisasm_arm_sve2p1_q_load_store_tests
            tests/test_arm_sve2p1_q_load_store.c)
        target_compile_features(cdisasm_arm_sve2p1_q_load_store_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve2p1_q_load_store_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve2p1_q_load_store_tests
            COMMAND cdisasm_arm_sve2p1_q_load_store_tests)
        set_tests_properties(cdisasm_arm_sve2p1_q_load_store_tests PROPERTIES
            LABELS "arm;extra-opcodes;load-store;memory;sve;sve2p1")

        add_executable(cdisasm_arm_sve_replicate_load_tests
            tests/test_arm_sve_replicate_load.c)
        target_compile_features(cdisasm_arm_sve_replicate_load_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_replicate_load_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_replicate_load_tests
            COMMAND cdisasm_arm_sve_replicate_load_tests)
        set_tests_properties(cdisasm_arm_sve_replicate_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;load;memory;sme;sve;vector")

        add_executable(cdisasm_arm_sve_replicate_block_load_tests
            tests/test_arm_sve_replicate_block_load.c)
        target_compile_features(cdisasm_arm_sve_replicate_block_load_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_replicate_block_load_tests
            PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_replicate_block_load_tests
            COMMAND cdisasm_arm_sve_replicate_block_load_tests)
        set_tests_properties(cdisasm_arm_sve_replicate_block_load_tests PROPERTIES
            LABELS "arm;extra-opcodes;f64mm;load;memory;sme;sve;vector")

        add_executable(cdisasm_arm_sve2p1_multi_contiguous_load_store_tests
            tests/test_arm_sve2p1_multi_contiguous_load_store.c)
        target_compile_features(cdisasm_arm_sve2p1_multi_contiguous_load_store_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve2p1_multi_contiguous_load_store_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve2p1_multi_contiguous_load_store_tests
            COMMAND cdisasm_arm_sve2p1_multi_contiguous_load_store_tests)
        set_tests_properties(cdisasm_arm_sve2p1_multi_contiguous_load_store_tests PROPERTIES
            LABELS "arm;extra-opcodes;load-store;memory;sme2;sve;sve2p1")

        add_executable(cdisasm_arm_t32_wide_cps_tests tests/test_arm_t32_wide_cps.c)
        target_compile_features(cdisasm_arm_t32_wide_cps_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_t32_wide_cps_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_t32_wide_cps_tests COMMAND cdisasm_arm_t32_wide_cps_tests)
        set_tests_properties(cdisasm_arm_t32_wide_cps_tests PROPERTIES LABELS "arm;extra-opcodes;privileged;t32")

        add_executable(cdisasm_arm_sme_fmopa_variant_tests tests/test_arm_sme_fmopa_variants.c)
        target_compile_features(cdisasm_arm_sme_fmopa_variant_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sme_fmopa_variant_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sme_fmopa_variant_tests COMMAND cdisasm_arm_sme_fmopa_variant_tests)
        set_tests_properties(cdisasm_arm_sme_fmopa_variant_tests PROPERTIES LABELS "arm;extra-opcodes;floating-point;sme")
        add_executable(cdisasm_arm_sme_product_tests tests/test_arm_sme_product.c)
        target_compile_features(cdisasm_arm_sme_product_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sme_product_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sme_product_tests COMMAND cdisasm_arm_sme_product_tests)
        set_tests_properties(cdisasm_arm_sme_product_tests PROPERTIES LABELS "arm;extra-opcodes;sme;matrix;product")
        add_executable(cdisasm_arm_sme2_zero_zt0_tests tests/test_arm_sme2_zero_zt0.c)
        target_compile_features(cdisasm_arm_sme2_zero_zt0_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sme2_zero_zt0_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sme2_zero_zt0_tests COMMAND cdisasm_arm_sme2_zero_zt0_tests)
        set_tests_properties(cdisasm_arm_sme2_zero_zt0_tests PROPERTIES LABELS "arm;extra-opcodes;sme2;zt0")
        add_executable(cdisasm_arm_sme2_luti_zt0_tests tests/test_arm_sme2_luti_zt0.c)
        target_compile_features(cdisasm_arm_sme2_luti_zt0_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sme2_luti_zt0_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sme2_luti_zt0_tests COMMAND cdisasm_arm_sme2_luti_zt0_tests)
        set_tests_properties(cdisasm_arm_sme2_luti_zt0_tests PROPERTIES LABELS "arm;extra-opcodes;sme2;zt0;lookup")
        add_executable(cdisasm_arm_sme2_indexed_long_mla_tests tests/test_arm_sme2_indexed_long_mla.c)
        target_compile_features(cdisasm_arm_sme2_indexed_long_mla_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sme2_indexed_long_mla_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sme2_indexed_long_mla_tests COMMAND cdisasm_arm_sme2_indexed_long_mla_tests)
        set_tests_properties(cdisasm_arm_sme2_indexed_long_mla_tests PROPERTIES LABELS "arm;extra-opcodes;sme2;matrix;multiply")
        add_executable(cdisasm_arm_sme_fvdot_indexed_tests tests/test_arm_sme_fvdot_indexed.c)
        target_compile_features(cdisasm_arm_sme_fvdot_indexed_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sme_fvdot_indexed_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sme_fvdot_indexed_tests COMMAND cdisasm_arm_sme_fvdot_indexed_tests)
        set_tests_properties(cdisasm_arm_sme_fvdot_indexed_tests PROPERTIES LABELS "arm;extra-opcodes;sme;sme2;matrix;floating-point;indexed")

        add_executable(cdisasm_arm_advsimd_fcmla_tests
            tests/test_arm_advsimd_fcmla.c)
        target_compile_features(cdisasm_arm_advsimd_fcmla_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fcmla_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fcmla_tests
            COMMAND cdisasm_arm_advsimd_fcmla_tests)
        set_tests_properties(cdisasm_arm_advsimd_fcmla_tests PROPERTIES
            LABELS "advsimd;arm;complex;extra-opcodes;fcma;fcmla;floating-point;neon")

        add_executable(cdisasm_arm_sve_aes2_multi_tests
            tests/test_arm_sve_aes2_multi.c)
        target_compile_features(cdisasm_arm_sve_aes2_multi_tests
            PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_sve_aes2_multi_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_sve_aes2_multi_tests
            COMMAND cdisasm_arm_sve_aes2_multi_tests)
        set_tests_properties(cdisasm_arm_sve_aes2_multi_tests PROPERTIES
            LABELS "aes;aes2;arm;crypto;extra-opcodes;multi-vector;pmull;sve")

        add_executable(
            cdisasm_arm_advsimd_fcvtxn_tests
            tests/test_arm_advsimd_fcvtxn.c)
        target_compile_features(cdisasm_arm_advsimd_fcvtxn_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_fcvtxn_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_fcvtxn_tests
            COMMAND cdisasm_arm_advsimd_fcvtxn_tests)
        set_tests_properties(cdisasm_arm_advsimd_fcvtxn_tests PROPERTIES
            LABELS "advsimd;arm;extra-opcodes;fcvtxn;floating-point;narrow;neon;scalar;vector")

        add_executable(cdisasm_arm_advsimd_dup_element_tests
            tests/test_arm_advsimd_dup_element.c)
        target_compile_features(cdisasm_arm_advsimd_dup_element_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_dup_element_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_dup_element_tests
            COMMAND cdisasm_arm_advsimd_dup_element_tests)
        set_tests_properties(cdisasm_arm_advsimd_dup_element_tests PROPERTIES
            LABELS "advsimd;arm;copy;dup;extra-opcodes;lane;neon;scalar;vector")

        add_executable(cdisasm_arm_advsimd_dup_gpr_tests
            tests/test_arm_advsimd_dup_gpr.c)
        target_compile_features(cdisasm_arm_advsimd_dup_gpr_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_dup_gpr_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_dup_gpr_tests
            COMMAND cdisasm_arm_advsimd_dup_gpr_tests)
        set_tests_properties(cdisasm_arm_advsimd_dup_gpr_tests PROPERTIES
            LABELS "advsimd;arm;copy;dup;extra-opcodes;gpr;neon;vector")

        add_executable(cdisasm_arm_advsimd_lane_to_gpr_tests
            tests/test_arm_advsimd_lane_to_gpr.c)
        target_compile_features(cdisasm_arm_advsimd_lane_to_gpr_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_lane_to_gpr_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_lane_to_gpr_tests
            COMMAND cdisasm_arm_advsimd_lane_to_gpr_tests)
        set_tests_properties(cdisasm_arm_advsimd_lane_to_gpr_tests PROPERTIES
            LABELS "advsimd;arm;copy;extra-opcodes;gpr;lane;neon;smov;umov")

        add_executable(cdisasm_arm_advsimd_ins_tests
            tests/test_arm_advsimd_ins.c)
        target_compile_features(cdisasm_arm_advsimd_ins_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_ins_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_ins_tests
            COMMAND cdisasm_arm_advsimd_ins_tests)
        set_tests_properties(cdisasm_arm_advsimd_ins_tests PROPERTIES
            LABELS "advsimd;arm;copy;extra-opcodes;gpr;ins;lane;neon;vector")

        add_executable(cdisasm_arm_advsimd_structure_ldst_single_tests
            tests/test_arm_advsimd_structure_ldst_single.c)
        target_compile_features(cdisasm_arm_advsimd_structure_ldst_single_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_structure_ldst_single_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_structure_ldst_single_tests
            COMMAND cdisasm_arm_advsimd_structure_ldst_single_tests)
        set_tests_properties(cdisasm_arm_advsimd_structure_ldst_single_tests PROPERTIES
            LABELS "advsimd;arm;extra-opcodes;ld1;load;memory;neon;st1;store;structure")

        add_executable(cdisasm_arm_advsimd_structure_ldst_pair_tests
            tests/test_arm_advsimd_structure_ldst_pair.c)
        target_compile_features(cdisasm_arm_advsimd_structure_ldst_pair_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_structure_ldst_pair_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_structure_ldst_pair_tests
            COMMAND cdisasm_arm_advsimd_structure_ldst_pair_tests)
        set_tests_properties(cdisasm_arm_advsimd_structure_ldst_pair_tests PROPERTIES
            LABELS "advsimd;arm;extra-opcodes;ld1;ld2;load;memory;neon;st1;st2;store;structure")

        add_executable(cdisasm_arm_advsimd_structure_ldst_multi_tests
            tests/test_arm_advsimd_structure_ldst_multi.c)
        target_compile_features(cdisasm_arm_advsimd_structure_ldst_multi_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_structure_ldst_multi_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_structure_ldst_multi_tests
            COMMAND cdisasm_arm_advsimd_structure_ldst_multi_tests)
        set_tests_properties(cdisasm_arm_advsimd_structure_ldst_multi_tests PROPERTIES
            LABELS "advsimd;arm;extra-opcodes;ld1;ld3;ld4;load;memory;neon;st1;st3;st4;store;structure")

        add_executable(cdisasm_arm_advsimd_structure_ldst_postindex_tests
            tests/test_arm_advsimd_structure_ldst_postindex.c)
        target_compile_features(cdisasm_arm_advsimd_structure_ldst_postindex_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_structure_ldst_postindex_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_structure_ldst_postindex_tests
            COMMAND cdisasm_arm_advsimd_structure_ldst_postindex_tests)
        set_tests_properties(cdisasm_arm_advsimd_structure_ldst_postindex_tests PROPERTIES
            LABELS "advsimd;arm;extra-opcodes;ld1;ld2;ld3;ld4;load;memory;neon;post-index;st1;st2;st3;st4;store;structure;writeback")

        add_executable(cdisasm_arm_advsimd_structure_ldst_lane_tests
            tests/test_arm_advsimd_structure_ldst_lane.c)
        target_compile_features(cdisasm_arm_advsimd_structure_ldst_lane_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_advsimd_structure_ldst_lane_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_advsimd_structure_ldst_lane_tests
            COMMAND cdisasm_arm_advsimd_structure_ldst_lane_tests)
        set_tests_properties(cdisasm_arm_advsimd_structure_ldst_lane_tests PROPERTIES
            LABELS "advsimd;arm;extra-opcodes;lane;ld1;ld2;ld3;ld4;load;memory;neon;st1;st2;st3;st4;store;structure")

        add_executable(
            cdisasm_arm_advsimd_integer_unary_tests
            tests/test_arm_advsimd_integer_unary.c)
        target_compile_features(
            cdisasm_arm_advsimd_integer_unary_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_integer_unary_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_integer_unary_tests
            COMMAND cdisasm_arm_advsimd_integer_unary_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_integer_unary_tests
            PROPERTIES LABELS
                "advsimd;arm;compare;extra-opcodes;integer;neon;saturating;unary;vector")

        add_executable(
            cdisasm_arm_advsimd_fp_compare_zero_sd_tests
            tests/test_arm_advsimd_fp_compare_zero_sd.c)
        target_compile_features(
            cdisasm_arm_advsimd_fp_compare_zero_sd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_fp_compare_zero_sd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_fp_compare_zero_sd_tests
            COMMAND cdisasm_arm_advsimd_fp_compare_zero_sd_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_fp_compare_zero_sd_tests
            PROPERTIES LABELS
                "advsimd;arm;compare;extra-opcodes;floating-point;neon;vector;zero")

        add_executable(
            cdisasm_arm_advsimd_bitwise_remaining_tests
            tests/test_arm_advsimd_bitwise_remaining.c)
        target_compile_features(
            cdisasm_arm_advsimd_bitwise_remaining_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_bitwise_remaining_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_bitwise_remaining_tests
            COMMAND cdisasm_arm_advsimd_bitwise_remaining_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_bitwise_remaining_tests
            PROPERTIES LABELS
                "advsimd;arm;bic;bitwise;extra-opcodes;neon;not;orn;rbit;vector")

        add_executable(
            cdisasm_arm_sve_frintts_tests
            tests/test_arm_sve_frintts.c)
        target_compile_features(
            cdisasm_arm_sve_frintts_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_frintts_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_frintts_tests
            COMMAND cdisasm_arm_sve_frintts_tests)
        set_tests_properties(
            cdisasm_arm_sve_frintts_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;floating-point;frintts;predicate;sme2p2;sve;sve2p2;vector")

        add_executable(
            cdisasm_arm_sve_fp_estimate_tests
            tests/test_arm_sve_fp_estimate.c)
        target_compile_features(
            cdisasm_arm_sve_fp_estimate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_fp_estimate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_fp_estimate_tests
            COMMAND cdisasm_arm_sve_fp_estimate_tests)
        set_tests_properties(
            cdisasm_arm_sve_fp_estimate_tests
            PROPERTIES LABELS
                "arm;estimate;extra-opcodes;floating-point;sme;sve;unpredicated;vector")

        add_executable(
            cdisasm_arm_sve_int_to_fp16_tests
            tests/test_arm_sve_int_to_fp16.c)
        target_compile_features(
            cdisasm_arm_sve_int_to_fp16_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_int_to_fp16_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_int_to_fp16_tests
            COMMAND cdisasm_arm_sve_int_to_fp16_tests)
        set_tests_properties(
            cdisasm_arm_sve_int_to_fp16_tests
            PROPERTIES LABELS
                "arm;conversion;extra-opcodes;floating-point;integer;predicate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_int_to_fp_tests
            tests/test_arm_sve_int_to_fp.c)
        target_compile_features(
            cdisasm_arm_sve_int_to_fp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_int_to_fp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_int_to_fp_tests
            COMMAND cdisasm_arm_sve_int_to_fp_tests)
        set_tests_properties(
            cdisasm_arm_sve_int_to_fp_tests
            PROPERTIES LABELS
                "arm;conversion;extra-opcodes;floating-point;integer;predicate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_fcvt_tests
            tests/test_arm_sve_fcvt.c)
        target_compile_features(
            cdisasm_arm_sve_fcvt_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_fcvt_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_fcvt_tests
            COMMAND cdisasm_arm_sve_fcvt_tests)
        set_tests_properties(
            cdisasm_arm_sve_fcvt_tests
            PROPERTIES LABELS
                "arm;conversion;extra-opcodes;floating-point;predicate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_bfcvt_tests
            tests/test_arm_sve_bfcvt.c)
        target_compile_features(
            cdisasm_arm_sve_bfcvt_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_bfcvt_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_bfcvt_tests
            COMMAND cdisasm_arm_sve_bfcvt_tests)
        set_tests_properties(
            cdisasm_arm_sve_bfcvt_tests
            PROPERTIES LABELS
                "arm;bf16;conversion;extra-opcodes;floating-point;predicate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sme2_bfcvt_multi_tests
            tests/test_arm_sme2_bfcvt_multi.c)
        target_compile_features(
            cdisasm_arm_sme2_bfcvt_multi_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme2_bfcvt_multi_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme2_bfcvt_multi_tests
            COMMAND cdisasm_arm_sme2_bfcvt_multi_tests)
        set_tests_properties(
            cdisasm_arm_sme2_bfcvt_multi_tests
            PROPERTIES LABELS
                "arm;bf16;conversion;extra-opcodes;floating-point;fp8;sme2;sve2;vector")

        add_executable(
            cdisasm_arm_multi_narrow_frint_tests
            tests/test_arm_multi_narrow_frint.c)
        target_compile_features(
            cdisasm_arm_multi_narrow_frint_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_multi_narrow_frint_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_multi_narrow_frint_tests
            COMMAND cdisasm_arm_multi_narrow_frint_tests)
        set_tests_properties(
            cdisasm_arm_multi_narrow_frint_tests
            PROPERTIES LABELS
                "arm;conversion;extra-opcodes;floating-point;sme;sme-f16f16;sme2;sve2p1;vector")

        add_executable(
            cdisasm_arm_sme2_multi4_convert_tests
            tests/test_arm_sme2_multi4_convert.c)
        target_compile_features(
            cdisasm_arm_sme2_multi4_convert_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme2_multi4_convert_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme2_multi4_convert_tests
            COMMAND cdisasm_arm_sme2_multi4_convert_tests)
        set_tests_properties(
            cdisasm_arm_sme2_multi4_convert_tests
            PROPERTIES LABELS
                "arm;conversion;extra-opcodes;floating-point;fp8;sme2;vector")

        add_executable(
            cdisasm_arm_sme2_multi4_qrshrn_tests
            tests/test_arm_sme2_multi4_qrshrn.c)
        target_compile_features(
            cdisasm_arm_sme2_multi4_qrshrn_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sme2_multi4_qrshrn_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sme2_multi4_qrshrn_tests
            COMMAND cdisasm_arm_sme2_multi4_qrshrn_tests)
        set_tests_properties(
            cdisasm_arm_sme2_multi4_qrshrn_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;integer;narrowing;sme2;vector")

        add_executable(
            cdisasm_arm_advsimd_f16_dot_matrix_tests
            tests/test_arm_advsimd_f16_dot_matrix.c)
        target_compile_features(
            cdisasm_arm_advsimd_f16_dot_matrix_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_f16_dot_matrix_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_f16_dot_matrix_tests
            COMMAND cdisasm_arm_advsimd_f16_dot_matrix_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_f16_dot_matrix_tests
            PROPERTIES LABELS
                "advsimd;arm;dot-product;extra-opcodes;floating-point;fp16;matrix;vector")

        add_executable(
            cdisasm_arm_sve_integer_arithmetic_tests
            tests/test_arm_sve_integer_arithmetic.c)
        target_compile_features(
            cdisasm_arm_sve_integer_arithmetic_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_integer_arithmetic_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_integer_arithmetic_tests
            COMMAND cdisasm_arm_sve_integer_arithmetic_tests)
        set_tests_properties(
            cdisasm_arm_sve_integer_arithmetic_tests
            PROPERTIES LABELS "arm;cpa;extra-opcodes;sve")

        add_executable(
            cdisasm_arm_sve_unpredicated_logical_tests
            tests/test_arm_sve_unpredicated_logical.c)
        target_compile_features(
            cdisasm_arm_sve_unpredicated_logical_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_unpredicated_logical_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_unpredicated_logical_tests
            COMMAND cdisasm_arm_sve_unpredicated_logical_tests)
        set_tests_properties(
            cdisasm_arm_sve_unpredicated_logical_tests
            PROPERTIES LABELS
                "arm;bitwise;extra-opcodes;logical;sme;sve;vector")

        add_executable(
            cdisasm_arm_architectural_hint_tests
            tests/test_arm_architectural_hints.c)
        target_compile_features(
            cdisasm_arm_architectural_hint_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_architectural_hint_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_architectural_hint_tests
            COMMAND cdisasm_arm_architectural_hint_tests)
        set_tests_properties(
            cdisasm_arm_architectural_hint_tests
            PROPERTIES LABELS
                "a32;a64;arm;extra-opcodes;hint;system;t32")

        add_executable(
            cdisasm_arm_sve_integer_immediate_tests
            tests/test_arm_sve_integer_immediate.c)
        target_compile_features(
            cdisasm_arm_sve_integer_immediate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_integer_immediate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_integer_immediate_tests
            COMMAND cdisasm_arm_sve_integer_immediate_tests)
        set_tests_properties(
            cdisasm_arm_sve_integer_immediate_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;immediate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_dup_immediate_tests
            tests/test_arm_sve_dup_immediate.c)
        target_compile_features(
            cdisasm_arm_sve_dup_immediate_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_dup_immediate_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_dup_immediate_tests
            COMMAND cdisasm_arm_sve_dup_immediate_tests)
        set_tests_properties(
            cdisasm_arm_sve_dup_immediate_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;immediate;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_dot_product_tests
            tests/test_arm_sve_dot_product.c)
        target_compile_features(
            cdisasm_arm_sve_dot_product_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_dot_product_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_dot_product_tests
            COMMAND cdisasm_arm_sve_dot_product_tests)
        set_tests_properties(
            cdisasm_arm_sve_dot_product_tests
            PROPERTIES LABELS
                "arm;dot-product;extra-opcodes;integer;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_complex_muladd_tests
            tests/test_arm_sve_complex_muladd.c)
        target_compile_features(
            cdisasm_arm_sve_complex_muladd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_complex_muladd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_complex_muladd_tests
            COMMAND cdisasm_arm_sve_complex_muladd_tests)
        set_tests_properties(
            cdisasm_arm_sve_complex_muladd_tests
            PROPERTIES LABELS
                "arm;complex;extra-opcodes;integer;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_widening_muladd_tests
            tests/test_arm_sve_widening_muladd.c)
        target_compile_features(
            cdisasm_arm_sve_widening_muladd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_widening_muladd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_widening_muladd_tests
            COMMAND cdisasm_arm_sve_widening_muladd_tests)
        set_tests_properties(
            cdisasm_arm_sve_widening_muladd_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;integer;multiply-add;sme;sve;vector;widening")

        add_executable(
            cdisasm_arm_sve_mla_indexed_tests
            tests/test_arm_sve_mla_indexed.c)
        target_compile_features(
            cdisasm_arm_sve_mla_indexed_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_mla_indexed_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_mla_indexed_tests
            COMMAND cdisasm_arm_sve_mla_indexed_tests)
        set_tests_properties(
            cdisasm_arm_sve_mla_indexed_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;indexed;integer;mla;mls;sme;sve;sve2;vector")

        add_executable(
            cdisasm_arm_sve_sqrdml_indexed_tests
            tests/test_arm_sve_sqrdml_indexed.c)
        target_compile_features(
            cdisasm_arm_sve_sqrdml_indexed_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_sqrdml_indexed_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_sqrdml_indexed_tests
            COMMAND cdisasm_arm_sve_sqrdml_indexed_tests)
        set_tests_properties(
            cdisasm_arm_sve_sqrdml_indexed_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;indexed;integer;saturation;sme;sqrdmlah;sqrdmlsh;sve;sve2;vector")

        add_executable(
            cdisasm_arm_sve_usdot_tests
            tests/test_arm_sve_usdot.c)
        target_compile_features(
            cdisasm_arm_sve_usdot_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_usdot_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_usdot_tests
            COMMAND cdisasm_arm_sve_usdot_tests)
        set_tests_properties(
            cdisasm_arm_sve_usdot_tests
            PROPERTIES LABELS
                "arm;dot-product;extra-opcodes;i8mm;integer;mixed-sign;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_sudot_indexed_tests
            tests/test_arm_sve_sudot_indexed.c)
        target_compile_features(
            cdisasm_arm_sve_sudot_indexed_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_sudot_indexed_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_sudot_indexed_tests
            COMMAND cdisasm_arm_sve_sudot_indexed_tests)
        set_tests_properties(
            cdisasm_arm_sve_sudot_indexed_tests
            PROPERTIES LABELS
                "a64;arm;dot-product;extra-opcodes;i8mm;indexed;integer;mixed-sign;sme;sve;vector")

        add_executable(
            cdisasm_arm_sve_aes_unary_tests
            tests/test_arm_sve_aes_unary.c)
        target_compile_features(
            cdisasm_arm_sve_aes_unary_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_aes_unary_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_aes_unary_tests
            COMMAND cdisasm_arm_sve_aes_unary_tests)
        set_tests_properties(
            cdisasm_arm_sve_aes_unary_tests
            PROPERTIES LABELS
                "a64;aes;arm;crypto;extra-opcodes;sve;sve-aes;vector")

        add_executable(
            cdisasm_arm_sve_crypto_binary_tests
            tests/test_arm_sve_crypto_binary.c)
        target_compile_features(
            cdisasm_arm_sve_crypto_binary_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_crypto_binary_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_crypto_binary_tests
            COMMAND cdisasm_arm_sve_crypto_binary_tests)
        set_tests_properties(
            cdisasm_arm_sve_crypto_binary_tests
            PROPERTIES LABELS
                "a64;aes;arm;crypto;extra-opcodes;sm4;sve;sve-aes;sve-sm4;vector")

        add_executable(
            cdisasm_arm_sve_predicated_shift_sat_round_tests
            tests/test_arm_sve_predicated_shift_sat_round.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_shift_sat_round_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_shift_sat_round_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_shift_sat_round_tests
            COMMAND cdisasm_arm_sve_predicated_shift_sat_round_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_shift_sat_round_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;integer;predicate;rounding;saturating;shift;sme;sve;sve2")

        add_executable(
            cdisasm_arm_sve_predicated_sat_unary_tests
            tests/test_arm_sve_predicated_sat_unary.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_sat_unary_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_sat_unary_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_sat_unary_tests
            COMMAND cdisasm_arm_sve_predicated_sat_unary_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_sat_unary_tests
            PROPERTIES LABELS
                "a64;arm;estimate;extra-opcodes;integer;predicate;saturating;sme;sme2p2;sve;sve2;sve2p2;unary;vector")

        add_executable(
            cdisasm_arm_sve_predicated_accumulate_long_tests
            tests/test_arm_sve_predicated_accumulate_long.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_accumulate_long_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_accumulate_long_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_accumulate_long_tests
            COMMAND cdisasm_arm_sve_predicated_accumulate_long_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_accumulate_long_tests
            PROPERTIES LABELS
                "a64;accumulate;arm;extra-opcodes;integer;pairwise;predicate;sme;sve;sve2;vector;widening")

        add_executable(
            cdisasm_arm_sve_predicated_halving_tests
            tests/test_arm_sve_predicated_halving.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_halving_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_halving_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_halving_tests
            COMMAND cdisasm_arm_sve_predicated_halving_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_halving_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;halving;integer;predicate;sme;sve;sve2;vector")

        add_executable(
            cdisasm_arm_sve_predicated_integer_tests
            tests/test_arm_sve_predicated_integer.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_integer_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_integer_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_integer_tests
            COMMAND cdisasm_arm_sve_predicated_integer_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_integer_tests
            PROPERTIES LABELS
                "arm;cpa;extra-opcodes;integer;predicate;sme;sve")

        add_executable(
            cdisasm_arm_sve_predicated_unary_tests
            tests/test_arm_sve_predicated_unary.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_unary_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_unary_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_unary_tests
            COMMAND cdisasm_arm_sve_predicated_unary_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_unary_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;floating-point;integer;predicate;sme;sve;unary")

        add_executable(
            cdisasm_arm_sve_predicated_pairwise_tests
            tests/test_arm_sve_predicated_pairwise.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_pairwise_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_pairwise_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_pairwise_tests
            COMMAND cdisasm_arm_sve_predicated_pairwise_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_pairwise_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;integer;pairwise;predicate;sme;sme2p3;sve;sve2;sve2p3;vector")

        add_executable(
            cdisasm_arm_sve_predicated_saturating_tests
            tests/test_arm_sve_predicated_saturating.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_saturating_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_saturating_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_saturating_tests
            COMMAND cdisasm_arm_sve_predicated_saturating_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_saturating_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;integer;predicate;saturating;sme;sve;sve2;vector")

        add_executable(
            cdisasm_arm_sve_clamp_tests
            tests/test_arm_sve_clamp.c)
        target_compile_features(
            cdisasm_arm_sve_clamp_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_clamp_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_clamp_tests
            COMMAND cdisasm_arm_sve_clamp_tests)
        set_tests_properties(
            cdisasm_arm_sve_clamp_tests
            PROPERTIES LABELS
                "a64;arm;clamp;extra-opcodes;integer;sme;sve;sve2p1;vector")

        add_executable(
            cdisasm_arm_sve_pointer_muladd_tests
            tests/test_arm_sve_pointer_muladd.c)
        target_compile_features(
            cdisasm_arm_sve_pointer_muladd_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_pointer_muladd_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_pointer_muladd_tests
            COMMAND cdisasm_arm_sve_pointer_muladd_tests)
        set_tests_properties(
            cdisasm_arm_sve_pointer_muladd_tests
            PROPERTIES LABELS
                "a64;arm;cpa;extra-opcodes;integer;sve;vector")

        add_executable(
            cdisasm_arm_sve_quad_permute_tests
            tests/test_arm_sve_quad_permute.c)
        target_compile_features(
            cdisasm_arm_sve_quad_permute_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_quad_permute_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_quad_permute_tests
            COMMAND cdisasm_arm_sve_quad_permute_tests)
        set_tests_properties(
            cdisasm_arm_sve_quad_permute_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;permute;sme2p1;sve2p1;vector")

        add_executable(
            cdisasm_arm_sve_pmov_tests
            tests/test_arm_sve_pmov.c)
        target_compile_features(
            cdisasm_arm_sve_pmov_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_pmov_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_pmov_tests
            COMMAND cdisasm_arm_sve_pmov_tests)
        set_tests_properties(
            cdisasm_arm_sve_pmov_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;pmov;predicate;sme2p1;sve2p1;vector")

        add_executable(
            cdisasm_arm_sve_predicated_vector_shift_tests
            tests/test_arm_sve_predicated_vector_shift.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_vector_shift_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_vector_shift_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_vector_shift_tests
            COMMAND cdisasm_arm_sve_predicated_vector_shift_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_vector_shift_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;integer;predicate;shift;sme;sve")

        add_executable(
            cdisasm_arm_sve_predicated_immediate_shift_tests
            tests/test_arm_sve_predicated_immediate_shift.c)
        target_compile_features(
            cdisasm_arm_sve_predicated_immediate_shift_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_predicated_immediate_shift_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_predicated_immediate_shift_tests
            COMMAND cdisasm_arm_sve_predicated_immediate_shift_tests)
        set_tests_properties(
            cdisasm_arm_sve_predicated_immediate_shift_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;integer;predicate;shift;sme;sve;sve2")

        add_executable(
            cdisasm_arm_sve_shift_insert_tests
            tests/test_arm_sve_shift_insert.c)
        target_compile_features(
            cdisasm_arm_sve_shift_insert_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_shift_insert_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_shift_insert_tests
            COMMAND cdisasm_arm_sve_shift_insert_tests)
        set_tests_properties(
            cdisasm_arm_sve_shift_insert_tests
            PROPERTIES LABELS
                "a64;arm;extra-opcodes;immediate;integer;shift;sli;sme;sri;sve;sve2;vector")

        add_executable(
            cdisasm_arm_sve_bitperm_tests
            tests/test_arm_sve_bitperm.c)
        target_compile_features(
            cdisasm_arm_sve_bitperm_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_bitperm_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_bitperm_tests
            COMMAND cdisasm_arm_sve_bitperm_tests)
        set_tests_properties(
            cdisasm_arm_sve_bitperm_tests
            PROPERTIES LABELS
                "a64;arm;bdep;bext;bgrp;bitperm;extra-opcodes;integer;sve;sve2;vector")

        add_executable(
            cdisasm_arm_sve_vector_permute_tests
            tests/test_arm_sve_vector_permute.c)
        target_compile_features(
            cdisasm_arm_sve_vector_permute_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_vector_permute_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_vector_permute_tests
            COMMAND cdisasm_arm_sve_vector_permute_tests)
        set_tests_properties(
            cdisasm_arm_sve_vector_permute_tests
            PROPERTIES LABELS "arm;extra-opcodes;permute;sme;sve")

        add_executable(
            cdisasm_arm_f64mm_permute_tests
            tests/test_arm_f64mm_permute.c)
        target_compile_features(
            cdisasm_arm_f64mm_permute_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_f64mm_permute_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_f64mm_permute_tests
            COMMAND cdisasm_arm_f64mm_permute_tests)
        set_tests_properties(
            cdisasm_arm_f64mm_permute_tests
            PROPERTIES LABELS "a64;arm;extra-opcodes;f64mm;permute;sve")

        add_executable(
            cdisasm_arm_sve_table_lookup_tests
            tests/test_arm_sve_table_lookup.c)
        target_compile_features(
            cdisasm_arm_sve_table_lookup_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_table_lookup_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_table_lookup_tests
            COMMAND cdisasm_arm_sve_table_lookup_tests)
        set_tests_properties(
            cdisasm_arm_sve_table_lookup_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;permute;sme;sme2p1;sve;sve2;sve2p1;table")

        add_executable(
            cdisasm_arm_advsimd_table_lookup_tests
            tests/test_arm_advsimd_table_lookup.c)
        target_compile_features(
            cdisasm_arm_advsimd_table_lookup_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_table_lookup_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_table_lookup_tests
            COMMAND cdisasm_arm_advsimd_table_lookup_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_table_lookup_tests
            PROPERTIES LABELS "a64;arm;advsimd;extra-opcodes;permute;table")

        add_executable(
            cdisasm_arm_advsimd_dot_rdm_same_tests
            tests/test_arm_advsimd_dot_rdm_same.c)
        target_compile_features(
            cdisasm_arm_advsimd_dot_rdm_same_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_advsimd_dot_rdm_same_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_advsimd_dot_rdm_same_tests
            COMMAND cdisasm_arm_advsimd_dot_rdm_same_tests)
        set_tests_properties(
            cdisasm_arm_advsimd_dot_rdm_same_tests
            PROPERTIES LABELS "a64;arm;advsimd;dotprod;extra-opcodes;rdm")

        add_executable(
            cdisasm_arm_sve_tblq_tests
            tests/test_arm_sve_tblq.c)
        target_compile_features(
            cdisasm_arm_sve_tblq_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_sve_tblq_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_sve_tblq_tests
            COMMAND cdisasm_arm_sve_tblq_tests)
        set_tests_properties(
            cdisasm_arm_sve_tblq_tests
            PROPERTIES LABELS
                "arm;extra-opcodes;permute;sme2p1;sve2p1;table")

        add_executable(
            cdisasm_arm_a32_t32_psr_transfer_tests
            tests/test_arm_a32_t32_psr_transfer.c)
        target_compile_features(
            cdisasm_arm_a32_t32_psr_transfer_tests PRIVATE c_std_11)
        target_link_libraries(
            cdisasm_arm_a32_t32_psr_transfer_tests PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_a32_t32_psr_transfer_tests
            COMMAND cdisasm_arm_a32_t32_psr_transfer_tests)
        set_tests_properties(
            cdisasm_arm_a32_t32_psr_transfer_tests
            PROPERTIES LABELS "a32;arm;extra-opcodes;system;t32")

        if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            add_executable(cdisasm_arm_format_tests tests/test_arm_format.c)
            target_compile_features(cdisasm_arm_format_tests PRIVATE c_std_11)
            target_link_libraries(cdisasm_arm_format_tests PRIVATE cdisasm)
            add_test(
                NAME cdisasm_arm_format_tests
                COMMAND cdisasm_arm_format_tests)
        endif()

        add_executable(cdisasm_arm_apple_tests tests/test_arm_apple.c)
        target_compile_features(cdisasm_arm_apple_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_apple_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_arm_apple_tests COMMAND cdisasm_arm_apple_tests)

        add_executable(cdisasm_t32_tests tests/test_t32.c)
        target_compile_features(cdisasm_t32_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_t32_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_t32_tests COMMAND cdisasm_t32_tests)

        add_executable(
            cdisasm_arm_opcode_corpus_tests
            tests/test_arm_opcode_corpus.c)
        target_compile_features(
            cdisasm_arm_opcode_corpus_tests
            PRIVATE c_std_11)
        if(WIN32)
            target_compile_definitions(
                cdisasm_arm_opcode_corpus_tests
                PRIVATE _CRT_SECURE_NO_WARNINGS)
        endif()
        target_link_libraries(
            cdisasm_arm_opcode_corpus_tests
            PRIVATE cdisasm)
        add_test(
            NAME cdisasm_arm_opcode_corpus_tests
            COMMAND
                cdisasm_arm_opcode_corpus_tests
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/data/arm_opcodes.tsv")
    endif()

    if(CDISASM_BUILD_PACKAGE_TESTS)
        if(CMAKE_CROSSCOMPILING)
            message(STATUS
                "Installed-package runtime tests are disabled while cross-compiling")
        else()
            if(CMAKE_CONFIGURATION_TYPES)
                set(_cdisasm_package_multi_config ON)
            else()
                set(_cdisasm_package_multi_config OFF)
            endif()
            set(_cdisasm_package_fallback_config "${CMAKE_BUILD_TYPE}")
            if("${_cdisasm_package_fallback_config}" STREQUAL "")
                set(_cdisasm_package_fallback_config Release)
            endif()

            foreach(_cdisasm_package_shared IN ITEMS ON OFF)
                if(_cdisasm_package_shared)
                    set(_cdisasm_package_linkage shared)
                else()
                    set(_cdisasm_package_linkage static)
                endif()

                set(_cdisasm_package_test
                    "cdisasm_package_${_cdisasm_package_linkage}_e2e")
                add_test(
                    NAME "${_cdisasm_package_test}"
                    COMMAND
                        "${CMAKE_COMMAND}"
                        "-DCDISASM_PACKAGE_SOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
                        "-DCDISASM_PACKAGE_WORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/package-test-build/${_cdisasm_package_linkage}"
                        "-DCDISASM_PACKAGE_VERSION:STRING=${PROJECT_VERSION}"
                        "-DCDISASM_PACKAGE_SHARED:BOOL=${_cdisasm_package_shared}"
                        "-DCDISASM_PACKAGE_CONFIG:STRING=$<CONFIG>"
                        "-DCDISASM_PACKAGE_FALLBACK_CONFIG:STRING=${_cdisasm_package_fallback_config}"
                        "-DCDISASM_PACKAGE_GENERATOR:STRING=${CMAKE_GENERATOR}"
                        "-DCDISASM_PACKAGE_GENERATOR_PLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
                        "-DCDISASM_PACKAGE_GENERATOR_TOOLSET:STRING=${CMAKE_GENERATOR_TOOLSET}"
                        "-DCDISASM_PACKAGE_GENERATOR_INSTANCE:STRING=${CMAKE_GENERATOR_INSTANCE}"
                        "-DCDISASM_PACKAGE_MAKE_PROGRAM:FILEPATH=${CMAKE_MAKE_PROGRAM}"
                        "-DCDISASM_PACKAGE_TOOLCHAIN_FILE:FILEPATH=${CMAKE_TOOLCHAIN_FILE}"
                        "-DCDISASM_PACKAGE_C_COMPILER:FILEPATH=${CMAKE_C_COMPILER}"
                        "-DCDISASM_PACKAGE_CXX_COMPILER:FILEPATH=${CMAKE_CXX_COMPILER}"
                        "-DCDISASM_PACKAGE_MULTI_CONFIG:BOOL=${_cdisasm_package_multi_config}"
                        "-DCDISASM_PACKAGE_CTEST_COMMAND:FILEPATH=${CMAKE_CTEST_COMMAND}"
                        -P
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_installed_package.cmake")
                set_tests_properties(
                    "${_cdisasm_package_test}"
                    PROPERTIES
                        LABELS "package;install"
                        RUN_SERIAL TRUE
                        TIMEOUT 4800)
            endforeach()

            unset(_cdisasm_package_linkage)
            unset(_cdisasm_package_fallback_config)
            unset(_cdisasm_package_multi_config)
            unset(_cdisasm_package_shared)
            unset(_cdisasm_package_test)
        endif()
    endif()
endif()

if(CDISASM_BUILD_EXAMPLES AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    if(USE_ARCH_X86)
        add_executable(cdisasm_cli examples/cdisasm_cli.c)
        target_compile_features(cdisasm_cli PRIVATE c_std_11)
        target_link_libraries(cdisasm_cli PRIVATE cdisasm)
    endif()
    if(USE_ARCH_ARM)
        add_executable(cdisasm_arm_cli examples/cdisasm_arm_cli.c)
        target_compile_features(cdisasm_arm_cli PRIVATE c_std_11)
        target_link_libraries(cdisasm_arm_cli PRIVATE cdisasm)
    endif()
endif()

if(CDISASM_BUILD_FUZZERS)
    if(NOT USE_ARCH_X86 AND NOT USE_ARCH_ARM)
        message(FATAL_ERROR
            "CDISASM_BUILD_FUZZERS requires USE_ARCH_X86 or USE_ARCH_ARM")
    endif()

    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR
            "CDISASM_BUILD_FUZZERS requires Clang with compiler-rt libFuzzer")
    endif()

    set(_cdisasm_fuzz_compile_sanitizers "fuzzer-no-link")
    set(_cdisasm_fuzz_link_sanitizers "fuzzer")
    if(NOT CDISASM_FUZZ_SANITIZERS STREQUAL "")
        string(APPEND
            _cdisasm_fuzz_compile_sanitizers
            ",${CDISASM_FUZZ_SANITIZERS}")
        string(APPEND
            _cdisasm_fuzz_link_sanitizers
            ",${CDISASM_FUZZ_SANITIZERS}")
    endif()

    # Clang may be installed without compiler-rt's libFuzzer archive (notably
    # in some Windows toolchains).  Fail during configuration with a focused
    # diagnostic instead of producing an opaque linker error later.
    include(CheckCSourceCompiles)
    set(_cdisasm_saved_required_flags "${CMAKE_REQUIRED_FLAGS}")
    set(_cdisasm_saved_required_link_options
        "${CMAKE_REQUIRED_LINK_OPTIONS}")
    string(APPEND CMAKE_REQUIRED_FLAGS
        " -fsanitize=${_cdisasm_fuzz_compile_sanitizers}")
    set(CMAKE_REQUIRED_LINK_OPTIONS
        "-fsanitize=${_cdisasm_fuzz_link_sanitizers}")
    unset(_cdisasm_libfuzzer_available CACHE)
    check_c_source_compiles(
        "#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }"
        _cdisasm_libfuzzer_available)
    set(CMAKE_REQUIRED_FLAGS "${_cdisasm_saved_required_flags}")
    set(CMAKE_REQUIRED_LINK_OPTIONS
        "${_cdisasm_saved_required_link_options}")
    unset(_cdisasm_saved_required_flags)
    unset(_cdisasm_saved_required_link_options)
    if(NOT _cdisasm_libfuzzer_available)
        message(FATAL_ERROR
            "CDISASM_BUILD_FUZZERS requires Clang compiler-rt with "
            "libFuzzer and the requested sanitizers")
    endif()
    unset(_cdisasm_libfuzzer_available CACHE)

    # libFuzzer writes new coverage entries to its first corpus directory.
    # Prepare a build-local working corpus so the checked-in seeds stay clean.
    if(USE_ARCH_X86)
        file(
            COPY "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/"
            DESTINATION "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus"
            FILES_MATCHING
            PATTERN "*.hex")

        # Compile a private static copy so every selected decoder/formatter
        # edge is instrumented without changing the normal library artifact.
        set(
            _cdisasm_x86_fuzz_sources
            src/x86/cdisasm_x86.c
            src/x86/x86_decoder.c
            src/x86/x86_generated_decoder.c)
        if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            list(APPEND _cdisasm_x86_fuzz_sources src/x86/cdisasm_format.c)
        endif()
        add_library(
            cdisasm_fuzz_runtime
            STATIC
            ${_cdisasm_x86_fuzz_sources})
        unset(_cdisasm_x86_fuzz_sources)
        target_compile_features(cdisasm_fuzz_runtime PRIVATE c_std_11)
        target_compile_definitions(
            cdisasm_fuzz_runtime
            PRIVATE
                CDISASM_STATIC
                CDISASM_X86_STATIC)
        target_include_directories(
            cdisasm_fuzz_runtime
            PRIVATE
                "${_cdisasm_generated_include_dir}"
                "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(
            cdisasm_fuzz_runtime
            PRIVATE
                "-fsanitize=${_cdisasm_fuzz_compile_sanitizers}"
                -fno-omit-frame-pointer)
        set_target_properties(
            cdisasm_fuzz_runtime
            PROPERTIES
                C_STANDARD 11
                C_STANDARD_REQUIRED YES
                C_EXTENSIONS NO)

        add_executable(cdisasm_decode_fuzzer fuzz/fuzz_decode2.c)
        target_compile_features(cdisasm_decode_fuzzer PRIVATE c_std_11)
        target_include_directories(
            cdisasm_decode_fuzzer
            PRIVATE
                "${_cdisasm_generated_include_dir}"
                "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_definitions(
            cdisasm_decode_fuzzer
            PRIVATE
                CDISASM_STATIC
                CDISASM_X86_STATIC)
        target_compile_options(
            cdisasm_decode_fuzzer
            PRIVATE
                "-fsanitize=${_cdisasm_fuzz_compile_sanitizers}"
                -fno-omit-frame-pointer)
        target_link_options(
            cdisasm_decode_fuzzer
            PRIVATE "-fsanitize=${_cdisasm_fuzz_link_sanitizers}")
        target_link_libraries(
            cdisasm_decode_fuzzer
            PRIVATE cdisasm_fuzz_runtime)
    endif()

    if(USE_ARCH_ARM)
        file(
            COPY "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/arm_corpus/"
            DESTINATION "${CMAKE_CURRENT_BINARY_DIR}/fuzz-arm-corpus"
            FILES_MATCHING
            PATTERN "*.hex")

        # ARM has a separate runtime and corpus so its coverage discoveries
        # remain independently reproducible.
        set(
            _cdisasm_arm_fuzz_sources
            src/arm/cdisasm_arm.c
            src/arm/arm_apple_decoder.c
            src/arm/arm_decoder.c
            src/arm/arm_generated_alias.c
            src/arm/arm_generated_decoder.c
            src/arm/arm_generated_operands.c
            src/arm/arm_modern_decoder.c
            src/arm/arm_t32_decoder.c)
        if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            list(APPEND
                _cdisasm_arm_fuzz_sources
                src/arm/arm_generated_formatter.c
                src/arm/cdisasm_arm_format.c)
        endif()
        add_library(
            cdisasm_arm_fuzz_runtime
            STATIC
            ${_cdisasm_arm_fuzz_sources})
        unset(_cdisasm_arm_fuzz_sources)
        target_compile_features(cdisasm_arm_fuzz_runtime PRIVATE c_std_11)
        target_compile_definitions(
            cdisasm_arm_fuzz_runtime
            PRIVATE
                CDISASM_STATIC
                CDISASM_ARM_STATIC)
        target_include_directories(
            cdisasm_arm_fuzz_runtime
            PRIVATE
                "${_cdisasm_generated_include_dir}"
                "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(
            cdisasm_arm_fuzz_runtime
            PRIVATE
                "-fsanitize=${_cdisasm_fuzz_compile_sanitizers}"
                -fno-omit-frame-pointer)
        set_target_properties(
            cdisasm_arm_fuzz_runtime
            PROPERTIES
                C_STANDARD 11
                C_STANDARD_REQUIRED YES
                C_EXTENSIONS NO)

        add_executable(cdisasm_arm_decode_fuzzer fuzz/fuzz_arm_decode2.c)
        target_compile_features(cdisasm_arm_decode_fuzzer PRIVATE c_std_11)
        target_include_directories(
            cdisasm_arm_decode_fuzzer
            PRIVATE
                "${_cdisasm_generated_include_dir}"
                "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_definitions(
            cdisasm_arm_decode_fuzzer
            PRIVATE
                CDISASM_STATIC
                CDISASM_ARM_STATIC)
        target_compile_options(
            cdisasm_arm_decode_fuzzer
            PRIVATE
                "-fsanitize=${_cdisasm_fuzz_compile_sanitizers}"
                -fno-omit-frame-pointer)
        target_link_options(
            cdisasm_arm_decode_fuzzer
            PRIVATE "-fsanitize=${_cdisasm_fuzz_link_sanitizers}")
        target_link_libraries(
            cdisasm_arm_decode_fuzzer
            PRIVATE cdisasm_arm_fuzz_runtime)
    endif()

    unset(_cdisasm_fuzz_compile_sanitizers)
    unset(_cdisasm_fuzz_link_sanitizers)
endif()

# External reference tools and manuals. A check whose references are not
# installed is skipped; a changed reference fails it.
if(DEFINED ENV{HOME})
    file(TO_CMAKE_PATH "$ENV{HOME}/.cache/retro-work" _cdisasm_retro_default)
else()
    file(TO_CMAKE_PATH "$ENV{USERPROFILE}/.cache/retro-work" _cdisasm_retro_default)
endif()
set(CDISASM_RETRO_WORK "${_cdisasm_retro_default}"
    CACHE PATH "Directory with the pinned retro reference tools and manuals")
mark_as_advanced(CDISASM_RETRO_WORK)
set(_cdisasm_retro_env "CDISASM_RETRO_WORK=${CDISASM_RETRO_WORK}")
if(((_cdisasm_test_m680x AND USE_ARCH_M680X) OR (_cdisasm_test_z80 AND USE_ARCH_Z80))
        AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/retro_reference_guards.py")
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME cdisasm_retro_reference_guards COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/retro_reference_guards.py")
        set_tests_properties(cdisasm_retro_reference_guards PROPERTIES LABELS "m680x;z80;differential")
    endif()
endif()

# M680X development checks remain active while retained MIPS verification is OFF.
if(_cdisasm_test_m680x AND USE_ARCH_M680X)
    foreach(_m680x_test IN ITEMS test_m680x test_m680x_catalog)
        add_executable(cdisasm_${_m680x_test} tests/${_m680x_test}.c)
        target_compile_features(cdisasm_${_m680x_test} PRIVATE c_std_11)
        target_link_libraries(cdisasm_${_m680x_test} PRIVATE cdisasm)
        add_test(NAME cdisasm_${_m680x_test} COMMAND cdisasm_${_m680x_test})
        set_tests_properties(cdisasm_${_m680x_test} PROPERTIES LABELS "m680x;catalog")
    endforeach()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_m680x.py")
        find_package(Python3 COMPONENTS Interpreter QUIET)
        if(Python3_Interpreter_FOUND)
            add_test(NAME cdisasm_m680x_generated COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_m680x.py" --check)
            set_tests_properties(cdisasm_m680x_generated PROPERTIES LABELS "m680x;generated")
            add_test(NAME cdisasm_m680x_known_guards COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m680x_known_guards.py")
            set_tests_properties(cdisasm_m680x_known_guards PROPERTIES LABELS "m680x;differential")
            if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
                add_executable(cdisasm_m680x_sweep tools/validation/m680x_sweep.c)
                target_compile_features(cdisasm_m680x_sweep PRIVATE c_std_11)
                target_link_libraries(cdisasm_m680x_sweep PRIVATE cdisasm)
                # Prefer the distribution interpreter for its Capstone bindings.
                find_program(CDISASM_M680X_PYTHON NAMES python3 HINTS /usr/bin NO_DEFAULT_PATH)
                if(NOT CDISASM_M680X_PYTHON)
                    set(CDISASM_M680X_PYTHON "${Python3_EXECUTABLE}")
                endif()
                set(CDISASM_M680X_CAPSTONE_DIR "${CDISASM_RETRO_WORK}/tools/capstone-5.0.7"
                    CACHE PATH "Pinned Capstone 5.0.7 shared library directory for M680X validation")
                add_test(NAME cdisasm_m680x_differential COMMAND "${CDISASM_M680X_PYTHON}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m680x_diff.py"
                    --sweep $<TARGET_FILE:cdisasm_m680x_sweep> --strict
                    --output "${CMAKE_CURRENT_BINARY_DIR}/m680x-differential.json")
                set_tests_properties(cdisasm_m680x_differential PROPERTIES LABELS "m680x;differential;retro-reference"
                    ENVIRONMENT "LD_LIBRARY_PATH=${CDISASM_M680X_CAPSTONE_DIR};${_cdisasm_retro_env}"
                    SKIP_RETURN_CODE 77 TIMEOUT 1800)
                add_test(NAME cdisasm_m680x_secondary COMMAND "${CDISASM_M680X_PYTHON}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m680x_secondary.py"
                    --sweep $<TARGET_FILE:cdisasm_m680x_sweep> --strict
                    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/m680x-secondary-raw"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/m680x-secondary.json")
                set_tests_properties(cdisasm_m680x_secondary PROPERTIES LABELS "m680x;differential;retro-reference"
                    ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77 TIMEOUT 1800)
                add_test(NAME cdisasm_m680x_hd6309_controls COMMAND "${CDISASM_M680X_PYTHON}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m680x_hd6309_controls.py"
                    --sweep $<TARGET_FILE:cdisasm_m680x_sweep> --strict
                    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/m680x-hd6309-controls-raw"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/m680x-hd6309-controls.json")
                set_tests_properties(cdisasm_m680x_hd6309_controls PROPERTIES LABELS "m680x;differential;retro-reference"
                    ENVIRONMENT "LD_LIBRARY_PATH=${CDISASM_M680X_CAPSTONE_DIR};${_cdisasm_retro_env}"
                    SKIP_RETURN_CODE 77 TIMEOUT 1800)
            endif()
        endif()
    endif()
endif()

# Z80 development checks remain active while retained MIPS verification is OFF.
if(_cdisasm_test_z80 AND USE_ARCH_Z80)
    foreach(_z80_test IN ITEMS test_z80 test_z80_catalog test_z80_ez80)
        add_executable(cdisasm_${_z80_test} tests/${_z80_test}.c)
        target_compile_features(cdisasm_${_z80_test} PRIVATE c_std_11)
        target_link_libraries(cdisasm_${_z80_test} PRIVATE cdisasm)
        add_test(NAME cdisasm_${_z80_test} COMMAND cdisasm_${_z80_test})
        set_tests_properties(cdisasm_${_z80_test} PROPERTIES LABELS "z80;catalog")
    endforeach()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_z80.py")
        find_package(Python3 COMPONENTS Interpreter QUIET)
        if(Python3_Interpreter_FOUND)
            add_test(NAME cdisasm_z80_generated COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_z80.py" --check)
            set_tests_properties(cdisasm_z80_generated PROPERTIES LABELS "z80;generated")
            add_test(NAME cdisasm_z80_known_guards COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_known_guards.py")
            set_tests_properties(cdisasm_z80_known_guards PROPERTIES LABELS "z80;differential")
            add_test(NAME cdisasm_z80_ez80_guards COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_ez80.py" --guards)
            set_tests_properties(cdisasm_z80_ez80_guards PROPERTIES LABELS "z80;ez80;differential")
            add_test(NAME cdisasm_z80_undoc_guards COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_undoc_guards.py")
            set_tests_properties(cdisasm_z80_undoc_guards PROPERTIES LABELS "z80;differential;retro-reference"
                ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77)
            foreach(_oracle IN ITEMS secondary external_sweep)
                add_test(NAME cdisasm_z80_${_oracle} COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_${_oracle}.py" --strict
                    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/z80-${_oracle}-raw"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/z80-${_oracle}.json")
                set_tests_properties(cdisasm_z80_${_oracle} PROPERTIES LABELS "z80;differential;retro-reference"
                    ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77 TIMEOUT 1200)
            endforeach()
            if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
                add_executable(z80_ez80_sweep tools/validation/z80_ez80_sweep.c)
                target_compile_features(z80_ez80_sweep PRIVATE c_std_11)
                target_link_libraries(z80_ez80_sweep PRIVATE cdisasm)
                add_test(NAME cdisasm_z80_ez80_differential COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_ez80.py" --strict
                    --sweep $<TARGET_FILE:z80_ez80_sweep>
                    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/z80-ez80-raw"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/z80-ez80.json")
                set_tests_properties(cdisasm_z80_ez80_differential PROPERTIES LABELS "z80;ez80;differential;retro-reference;assembly"
                    ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77 TIMEOUT 1800)
                add_executable(z80_sweep tools/validation/z80_sweep.c)
                target_compile_features(z80_sweep PRIVATE c_std_11)
                target_link_libraries(z80_sweep PRIVATE cdisasm)
                add_test(NAME cdisasm_z80_differential COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_diff.py"
                    --sweep $<TARGET_FILE:z80_sweep> --strict
                    --output "${CMAKE_CURRENT_BINARY_DIR}/z80-differential.json")
                set_tests_properties(cdisasm_z80_differential PROPERTIES LABELS "z80;differential;retro-reference"
                    ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77 TIMEOUT 1200)
                add_test(NAME cdisasm_z80_assembly COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_assembly.py" --strict
                    --sweep $<TARGET_FILE:z80_sweep>
                    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/z80-assembly-raw"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/z80-assembly.json")
                set_tests_properties(cdisasm_z80_assembly PROPERTIES LABELS "z80;differential;retro-reference;assembly"
                    ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77 TIMEOUT 1200)
                add_test(NAME cdisasm_z80_undoc COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_undoc.py" --strict
                    --sweep $<TARGET_FILE:z80_sweep>
                    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/z80-undoc-raw"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/z80-undoc.json")
                set_tests_properties(cdisasm_z80_undoc PROPERTIES LABELS "z80;differential;retro-reference;assembly"
                    ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77 TIMEOUT 1200)
                add_test(NAME cdisasm_z80_undoc_sweep COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z80_undoc_sweep.py" --strict
                    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/z80-undoc-sweep-raw"
                    --output "${CMAKE_CURRENT_BINARY_DIR}/z80-undoc-sweep.json")
                set_tests_properties(cdisasm_z80_undoc_sweep PROPERTIES LABELS "z80;differential;retro-reference"
                    ENVIRONMENT "${_cdisasm_retro_env}" SKIP_RETURN_CODE 77 TIMEOUT 1200)
            endif()
        endif()
    endif()
endif()
if(_cdisasm_has_tests AND BUILD_TESTING AND CDISASM_BUILD_PACKAGE_TESTS)
    add_test(NAME cdisasm_z80_package_matrix
        COMMAND "${CMAKE_COMMAND}" "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/z80-package-tests"
            "-DGENERATOR:STRING=${CMAKE_GENERATOR}" "-DPLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_z80_package.cmake")
    set_tests_properties(cdisasm_z80_package_matrix PROPERTIES LABELS "z80;package;install" RUN_SERIAL TRUE TIMEOUT 1200)
    add_test(NAME cdisasm_m680x_package_matrix
        COMMAND "${CMAKE_COMMAND}" "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/m680x-package-tests"
            "-DGENERATOR:STRING=${CMAKE_GENERATOR}" "-DPLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_m680x_package.cmake")
    set_tests_properties(cdisasm_m680x_package_matrix PROPERTIES LABELS "m680x;package;install" RUN_SERIAL TRUE TIMEOUT 1200)
endif()

# MOS development verification remains active with general generated verification OFF.
if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_MOS65XX)
    foreach(_mos_test IN ITEMS test_mos65xx test_mos65xx_catalog)
        add_executable(cdisasm_${_mos_test} tests/${_mos_test}.c)
        target_compile_features(cdisasm_${_mos_test} PRIVATE c_std_11)
        target_link_libraries(cdisasm_${_mos_test} PRIVATE cdisasm)
        add_test(NAME cdisasm_${_mos_test} COMMAND cdisasm_${_mos_test})
        set_tests_properties(cdisasm_${_mos_test} PROPERTIES LABELS "mos65xx;catalog")
    endforeach()
    if(_cdisasm_has_tools)
        find_package(Python3 COMPONENTS Interpreter QUIET)
        if(Python3_Interpreter_FOUND)
            add_test(NAME cdisasm_mos65xx_generated
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_mos65xx.py" --check)
            set_tests_properties(cdisasm_mos65xx_generated PROPERTIES LABELS "mos65xx;generated")
            add_test(NAME cdisasm_mos65xx_extensions_guards COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/mos65xx_extensions_guards.py")
            set_tests_properties(cdisasm_mos65xx_extensions_guards PROPERTIES LABELS "mos65xx;differential")
            add_test(NAME cdisasm_mos65xx_known_guards
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/mos65xx_known_guards.py")
            set_tests_properties(cdisasm_mos65xx_known_guards PROPERTIES LABELS "mos65xx;differential")
            add_test(NAME cdisasm_mos65xx_undoc_guards
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/mos65xx_undoc_guards.py")
            set_tests_properties(cdisasm_mos65xx_undoc_guards PROPERTIES LABELS "mos65xx;differential")
            add_test(NAME cdisasm_retro_reserved_guards
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/retro_reserved_guards.py")
            set_tests_properties(cdisasm_retro_reserved_guards PROPERTIES LABELS "mos65xx;z80;differential")
            if(EXISTS "${CDISASM_RETRO_WORK}/tools/root/usr/bin/unidasm"
                    AND EXISTS "${CDISASM_RETRO_WORK}/tools/root/usr/bin/da65")
                add_test(NAME cdisasm_mos65xx_secondary
                    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/mos65xx_secondary.py"
                        --strict --work-dir "${CMAKE_CURRENT_BINARY_DIR}/mos65xx-secondary-cases"
                        --output "${CMAKE_CURRENT_BINARY_DIR}/mos65xx-secondary.json")
                set_tests_properties(cdisasm_mos65xx_secondary PROPERTIES LABELS "mos65xx;differential"
                    ENVIRONMENT "${_cdisasm_retro_env}" TIMEOUT 600)
            endif()
            if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
                add_executable(mos65xx_sweep tools/validation/mos65xx_sweep.c)
                target_compile_features(mos65xx_sweep PRIVATE c_std_11)
                target_link_libraries(mos65xx_sweep PRIVATE cdisasm)
                find_program(CDISASM_MOS65XX_PYTHON NAMES python3 HINTS /usr/bin NO_DEFAULT_PATH)
                set(CDISASM_MOS65XX_CAPSTONE_DIR "${CDISASM_RETRO_WORK}/tools/capstone-5.0.7"
                    CACHE PATH "Pinned Capstone 5.0.7 shared library directory for MOS validation")
                if(CDISASM_MOS65XX_PYTHON AND EXISTS "${CDISASM_MOS65XX_CAPSTONE_DIR}/libcapstone.so.5")
                    add_test(NAME cdisasm_mos65xx_differential
                        COMMAND "${CDISASM_MOS65XX_PYTHON}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/mos65xx_diff.py"
                            --sweep $<TARGET_FILE:mos65xx_sweep> --strict
                            --output "${CMAKE_CURRENT_BINARY_DIR}/mos65xx-differential.json")
                    set_tests_properties(cdisasm_mos65xx_differential PROPERTIES LABELS "mos65xx;differential"
                        ENVIRONMENT "LD_LIBRARY_PATH=${CDISASM_MOS65XX_CAPSTONE_DIR};${_cdisasm_retro_env}" TIMEOUT 600)
                    foreach(_mos_campaign IN ITEMS assembly undoc extensions)
                        add_test(NAME cdisasm_mos65xx_${_mos_campaign}
                            COMMAND "${CDISASM_MOS65XX_PYTHON}" -B
                                "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/mos65xx_${_mos_campaign}.py" --strict
                                --sweep $<TARGET_FILE:mos65xx_sweep>
                                --work-dir "${CMAKE_CURRENT_BINARY_DIR}/mos65xx-${_mos_campaign}-raw"
                                --output "${CMAKE_CURRENT_BINARY_DIR}/mos65xx-${_mos_campaign}.json")
                        set_tests_properties(cdisasm_mos65xx_${_mos_campaign} PROPERTIES LABELS "mos65xx;differential;assembly"
                            ENVIRONMENT "LD_LIBRARY_PATH=${CDISASM_MOS65XX_CAPSTONE_DIR};${_cdisasm_retro_env}" TIMEOUT 1200)
                    endforeach()
                endif()
            endif()
        endif()
    endif()
endif()
if(_cdisasm_has_tests AND BUILD_TESTING AND CDISASM_BUILD_PACKAGE_TESTS)
    add_test(NAME cdisasm_mos65xx_package_matrix
        COMMAND "${CMAKE_COMMAND}" "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/mos65xx-package-tests"
            "-DGENERATOR:STRING=${CMAKE_GENERATOR}" "-DPLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_mos65xx_package.cmake")
    set_tests_properties(cdisasm_mos65xx_package_matrix PROPERTIES LABELS "mos65xx;package;install" RUN_SERIAL TRUE TIMEOUT 1200)
endif()

# SPU is a separate architecture; its development tools are not published.
if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_SPU)
    add_executable(cdisasm_spu_tests tests/test_spu.c)
    target_compile_features(cdisasm_spu_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_spu_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_spu_tests COMMAND cdisasm_spu_tests)
    set_tests_properties(cdisasm_spu_tests PROPERTIES LABELS "spu")
    if(_cdisasm_has_tools)
        find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
        if(Python3_EXECUTABLE)
            add_test(NAME cdisasm_spu_generated
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_spu.py" --check)
            set_tests_properties(cdisasm_spu_generated PROPERTIES LABELS "spu;generated")
            add_test(NAME cdisasm_spu_form_ids
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_spu_form_ids.py")
            add_test(NAME cdisasm_spu_validation_adapter
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_spu_validation.py")
            set_tests_properties(cdisasm_spu_form_ids cdisasm_spu_validation_adapter PROPERTIES LABELS "spu;generated")
        endif()
        if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            add_executable(cdisasm_spu_sweep tools/validation/spu_sweep.c)
            target_compile_features(cdisasm_spu_sweep PRIVATE c_std_11)
            target_link_libraries(cdisasm_spu_sweep PRIVATE cdisasm)
            add_test(NAME cdisasm_spu_catalog COMMAND cdisasm_spu_sweep --samples 4 --check)
            set_tests_properties(cdisasm_spu_catalog PROPERTIES LABELS "spu;catalog")
            find_program(CDISASM_SPU_GNU_AS NAMES spu-as as-new
                HINTS /home/hors/.cache/ppc-work/gap/dialects/spu-build/gas)
            find_program(CDISASM_SPU_GNU_OBJDUMP NAMES spu-objdump objdump
                HINTS /home/hors/.cache/ppc-work/gap/dialects/spu-build/binutils NO_DEFAULT_PATH)
            find_program(CDISASM_SPU_GNU_LD NAMES spu-ld ld-new
                HINTS /home/hors/.cache/ppc-work/job16/spu-gnu-linker/ld NO_DEFAULT_PATH)
            if(Python3_EXECUTABLE AND CDISASM_SPU_GNU_AS AND CDISASM_SPU_GNU_OBJDUMP AND CDISASM_SPU_GNU_LD)
                add_test(NAME cdisasm_spu_gnu_differential
                    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/spu_gnu_diff.py"
                        --sweep $<TARGET_FILE:cdisasm_spu_sweep> --samples 4
                        --gnu-as "${CDISASM_SPU_GNU_AS}" --gnu-objdump "${CDISASM_SPU_GNU_OBJDUMP}"
                        --gnu-ld "${CDISASM_SPU_GNU_LD}"
                        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/spu-gnu-normal"
                        --report "${CMAKE_CURRENT_BINARY_DIR}/spu-gnu-normal.json" --strict)
                set_tests_properties(cdisasm_spu_gnu_differential PROPERTIES LABELS "spu;differential" TIMEOUT 600)
            endif()
        endif()
    endif()
endif()
if(_cdisasm_has_tests AND BUILD_TESTING AND CDISASM_BUILD_PACKAGE_TESTS)
    add_test(NAME cdisasm_spu_package_matrix
        COMMAND "${CMAKE_COMMAND}"
            "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/spu-package-tests"
            "-DGENERATOR:STRING=${CMAKE_GENERATOR}"
            "-DPLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_spu_package.cmake")
    set_tests_properties(cdisasm_spu_package_matrix PROPERTIES LABELS "spu;package;install" RUN_SERIAL TRUE TIMEOUT 1200)
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_PPC)
    add_executable(cdisasm_ppc_tests tests/test_ppc.c)
    target_compile_features(cdisasm_ppc_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_ppc_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_ppc_tests COMMAND cdisasm_ppc_tests)
    set_tests_properties(cdisasm_ppc_tests PROPERTIES LABELS "ppc")
    add_executable(cdisasm_ppc_extension_tests tests/test_ppc_extensions.c)
    target_compile_features(cdisasm_ppc_extension_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_ppc_extension_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_ppc_extension_tests COMMAND cdisasm_ppc_extension_tests)
    set_tests_properties(cdisasm_ppc_extension_tests PROPERTIES LABELS "ppc")
    add_executable(cdisasm_ppc_server_tests tests/test_ppc_server.c)
    target_compile_features(cdisasm_ppc_server_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_ppc_server_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_ppc_server_tests COMMAND cdisasm_ppc_server_tests)
    set_tests_properties(cdisasm_ppc_server_tests PROPERTIES LABELS "ppc")
    foreach(_ppc_suite IN ITEMS embedded vle qpx modern system atomic vle_job7 a2_job7 embedded_job7 server_job10 vsx_alias_job10 sprs_job11 sprs_job12 4xx_job12 sprs_job13 sync_e_job13 apu_job13 a2_job14 sprs_job14 power_job15 sprs_job15)
        add_executable(cdisasm_ppc_${_ppc_suite}_tests tests/test_ppc_${_ppc_suite}.c)
        target_compile_features(cdisasm_ppc_${_ppc_suite}_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_ppc_${_ppc_suite}_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_ppc_${_ppc_suite}_tests COMMAND cdisasm_ppc_${_ppc_suite}_tests)
        set_tests_properties(cdisasm_ppc_${_ppc_suite}_tests PROPERTIES LABELS "ppc")
    endforeach()
    if(_cdisasm_has_tools)
        find_package(Python3 QUIET COMPONENTS Interpreter)
        if(Python3_EXECUTABLE)
            # PPC freshness is independent of the deferred MIPS evidence refresh.
            add_test(NAME cdisasm_ppc_generated
                COMMAND "${Python3_EXECUTABLE}" -X utf8 -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ppc.py" --check)
            set_tests_properties(cdisasm_ppc_generated PROPERTIES LABELS "ppc;generated")
            add_test(NAME cdisasm_ppc_form_ids
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ppc_form_ids.py")
            set_tests_properties(cdisasm_ppc_form_ids PROPERTIES LABELS "ppc;generated")
            add_test(NAME cdisasm_ppc_normalize
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/test_ppc_normalize.py")
            set_tests_properties(cdisasm_ppc_normalize PROPERTIES LABELS "ppc;oracle")
        endif()
        if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
            add_executable(cdisasm_ppc_sweep tools/validation/ppc_sweep.c)
            target_compile_features(cdisasm_ppc_sweep PRIVATE c_std_11)
            target_link_libraries(cdisasm_ppc_sweep PRIVATE cdisasm)
            foreach(_ppc_profile IN ITEMS ppc32 601 603 604 750 7400 7410 7450 7455 750cl gekko broadway 403 405 440 460 460ex 403gcx power power2 e500v1 e500v2 e500mc 476 e200z3 e200z4 e200z6 e200z7)
                foreach(_ppc_endian IN ITEMS be le)
                    set(_ppc_order)
                    if(_ppc_endian STREQUAL "le")
                        set(_ppc_order --le)
                    endif()
                    add_test(NAME cdisasm_ppc_forms_${_ppc_profile}_${_ppc_endian}
                        COMMAND cdisasm_ppc_sweep ${_ppc_profile} ${_ppc_order} --forms --samples 32)
                    set_tests_properties(cdisasm_ppc_forms_${_ppc_profile}_${_ppc_endian} PROPERTIES LABELS "ppc;catalog")
                endforeach()
            endforeach()
            add_test(NAME cdisasm_ppc_forms_vle_be COMMAND cdisasm_ppc_sweep vle --vle --forms --samples 32)
            set_tests_properties(cdisasm_ppc_forms_vle_be PROPERTIES LABELS "ppc;catalog")
            foreach(_ppc_profile IN ITEMS e200z0 e200z0h e200z3 e200z4 e200z6 e200z7)
                add_test(NAME cdisasm_ppc_forms_${_ppc_profile}_vle_be COMMAND cdisasm_ppc_sweep ${_ppc_profile} --vle --forms --samples 32)
                set_tests_properties(cdisasm_ppc_forms_${_ppc_profile}_vle_be PROPERTIES LABELS "ppc;catalog")
            endforeach()
            foreach(_ppc_profile IN ITEMS ppc64 970 power4 power5 power6 power7 power8 power9 power10 a2 a2qpx e5500 e6500)
                foreach(_ppc_mode IN ITEMS 32 64)
                    foreach(_ppc_endian IN ITEMS be le)
                        set(_ppc_order)
                        if(_ppc_endian STREQUAL "le")
                            set(_ppc_order --le)
                        endif()
                        add_test(NAME cdisasm_ppc_forms_${_ppc_profile}_${_ppc_mode}_${_ppc_endian}
                            COMMAND cdisasm_ppc_sweep ${_ppc_profile} --mode ${_ppc_mode} ${_ppc_order} --forms --samples 32)
                        set_tests_properties(cdisasm_ppc_forms_${_ppc_profile}_${_ppc_mode}_${_ppc_endian} PROPERTIES LABELS "ppc;catalog")
                    endforeach()
                endforeach()
            endforeach()
            set(CDISASM_PPC_CAPSTONE_PYTHON "" CACHE FILEPATH "Python interpreter with Capstone PPC")
            set(_ppc_capstone_python "${CDISASM_PPC_CAPSTONE_PYTHON}")
            foreach(_candidate IN ITEMS "${Python3_EXECUTABLE}" /usr/bin/python3)
                if(NOT _ppc_capstone_python AND _candidate AND EXISTS "${_candidate}")
                    execute_process(COMMAND "${_candidate}" -c "import capstone; capstone.CS_ARCH_PPC"
                        RESULT_VARIABLE _missing OUTPUT_QUIET ERROR_QUIET)
                    if(_missing EQUAL 0)
                        set(_ppc_capstone_python "${_candidate}")
                    endif()
                endif()
            endforeach()
            if(_ppc_capstone_python)
                add_test(NAME cdisasm_ppc_capstone_differential
                    COMMAND "${_ppc_capstone_python}" -B
                        "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ppc_capstone_diff.py"
                        --sweep "$<TARGET_FILE:cdisasm_ppc_sweep>" --strict --examples 0)
                set_tests_properties(cdisasm_ppc_capstone_differential PROPERTIES LABELS "ppc;oracle" TIMEOUT 1200)
            endif()
            find_program(CDISASM_PPC_LLVM_MC NAMES llvm-mc-21 llvm-mc DOC "LLVM MC PowerPC oracle")
            find_program(CDISASM_PPC_OBJDUMP NAMES powerpc-linux-gnu-objdump powerpc64-linux-gnu-objdump
                DOC "GNU objdump PowerPC oracle")
            if(CDISASM_PPC_LLVM_MC AND Python3_EXECUTABLE)
                add_test(NAME cdisasm_ppc_llvm_differential
                    COMMAND "${Python3_EXECUTABLE}" -B
                        "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ppc_llvm_diff.py"
                        --sweep "$<TARGET_FILE:cdisasm_ppc_sweep>" --llvm-mc "${CDISASM_PPC_LLVM_MC}" --strict --examples 0)
                set_tests_properties(cdisasm_ppc_llvm_differential PROPERTIES LABELS "ppc;oracle" TIMEOUT 1200)
            endif()
            if(CDISASM_PPC_OBJDUMP AND Python3_EXECUTABLE)
                add_test(NAME cdisasm_ppc_gnu_differential
                    COMMAND "${Python3_EXECUTABLE}" -B
                        "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ppc_gnu_diff.py"
                        --sweep "$<TARGET_FILE:cdisasm_ppc_sweep>" --objdump "${CDISASM_PPC_OBJDUMP}" --strict --examples 0)
                set_tests_properties(cdisasm_ppc_gnu_differential PROPERTIES LABELS "ppc;oracle" TIMEOUT 1200)
            endif()
            unset(_ppc_capstone_python)
            unset(_candidate)
            unset(_missing)
        endif()
    endif()
endif()
if(_cdisasm_has_tests AND BUILD_TESTING AND CDISASM_BUILD_PACKAGE_TESTS AND NOT CMAKE_CROSSCOMPILING)
    add_test(NAME cdisasm_ppc_package_matrix
        COMMAND "${CMAKE_COMMAND}"
            "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/ppc-package-tests"
            "-DGENERATOR:STRING=${CMAKE_GENERATOR}"
            "-DPLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_ppc_package.cmake")
    set_tests_properties(cdisasm_ppc_package_matrix PROPERTIES LABELS "ppc;package;install" RUN_SERIAL TRUE TIMEOUT 1200)
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_M68K AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_m68k_tests tests/test_m68k.c)
    target_compile_features(cdisasm_m68k_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_m68k_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_m68k_tests COMMAND cdisasm_m68k_tests)
    set_tests_properties(cdisasm_m68k_tests PROPERTIES LABELS "m68k")
    if(_cdisasm_has_tools)
        add_executable(cdisasm_m68k_sweep tools/validation/m68k_sweep.c)
        target_compile_features(cdisasm_m68k_sweep PRIVATE c_std_11)
        target_link_libraries(cdisasm_m68k_sweep PRIVATE cdisasm)
        # Differential check against Capstone (python3-capstone) when an
        # interpreter that has it is found (CDISASM_CAPSTONE_PYTHON overrides).
        set(CDISASM_CAPSTONE_PYTHON "" CACHE FILEPATH "Python interpreter with the capstone module (M68K oracle test)")
        set(_cdisasm_capstone_python "${CDISASM_CAPSTONE_PYTHON}")
        if(NOT _cdisasm_capstone_python)
            find_package(Python3 QUIET COMPONENTS Interpreter)
            foreach(_cdisasm_candidate IN ITEMS "${Python3_EXECUTABLE}" /usr/bin/python3)
                if(_cdisasm_candidate AND EXISTS "${_cdisasm_candidate}" AND NOT _cdisasm_capstone_python)
                    execute_process(
                        COMMAND "${_cdisasm_candidate}" -c "import capstone; capstone.CS_ARCH_M68K"
                        RESULT_VARIABLE _cdisasm_capstone_missing OUTPUT_QUIET ERROR_QUIET)
                    if(_cdisasm_capstone_missing EQUAL 0)
                        set(_cdisasm_capstone_python "${_cdisasm_candidate}")
                    endif()
                endif()
            endforeach()
            unset(_cdisasm_candidate)
            unset(_cdisasm_capstone_missing)
        endif()
        if(_cdisasm_capstone_python)
            add_test(NAME cdisasm_m68k_capstone_differential
                COMMAND "${_cdisasm_capstone_python}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m68k_capstone_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_m68k_sweep>" --strict --examples 0)
            set_tests_properties(cdisasm_m68k_capstone_differential PROPERTIES LABELS "m68k;oracle")
        endif()
        unset(_cdisasm_capstone_python)
        # ColdFire differential check against GNU objdump (binutils-m68k-linux-gnu)
        # when one is found (CDISASM_M68K_OBJDUMP overrides).
        find_program(CDISASM_M68K_OBJDUMP NAMES m68k-linux-gnu-objdump m68k-elf-objdump
            DOC "GNU objdump for m68k (ColdFire oracle test)")
        find_package(Python3 QUIET COMPONENTS Interpreter)
        if(CDISASM_M68K_OBJDUMP AND Python3_EXECUTABLE)
            add_test(NAME cdisasm_m68k_gnu_differential
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m68k_gnu_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_m68k_sweep>" --objdump "${CDISASM_M68K_OBJDUMP}" --strict --examples 0)
            set_tests_properties(cdisasm_m68k_gnu_differential PROPERTIES LABELS "m68k;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_RISCV AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_riscv_tests tests/test_riscv.c)
    target_compile_features(cdisasm_riscv_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_riscv_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_riscv_tests COMMAND cdisasm_riscv_tests)
    set_tests_properties(cdisasm_riscv_tests PROPERTIES LABELS "riscv")
    add_executable(cdisasm_riscv_sweep tools/validation/riscv_sweep.c)
    target_compile_features(cdisasm_riscv_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_riscv_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's RISC-V disassembler)
    # when llvm-objdump and llvm-objcopy are found.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (RISC-V oracle test)")
    find_program(CDISASM_LLVM_OBJCOPY NAMES llvm-objcopy-21 llvm-objcopy-22 llvm-objcopy-20 llvm-objcopy DOC "llvm-objcopy (RISC-V oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND CDISASM_LLVM_OBJCOPY AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_riscv_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/riscv_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_riscv_sweep>" --strict --examples 0 --random 100000)
        add_test(NAME cdisasm_riscv_llvm_differential_aliases
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/riscv_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_riscv_sweep>" --strict --examples 0 --random 100000 --aliases)
        set_tests_properties(cdisasm_riscv_llvm_differential cdisasm_riscv_llvm_differential_aliases PROPERTIES LABELS "riscv;oracle" TIMEOUT 1200)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_S390X AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_s390x_tests tests/test_s390x.c)
    target_compile_features(cdisasm_s390x_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_s390x_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_s390x_tests COMMAND cdisasm_s390x_tests)
    set_tests_properties(cdisasm_s390x_tests PROPERTIES LABELS "s390x")
    add_executable(cdisasm_s390x_sweep tools/validation/s390x_sweep.c)
    target_compile_features(cdisasm_s390x_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_s390x_sweep PRIVATE cdisasm)
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_program(CDISASM_LLVM_OBJCOPY NAMES llvm-objcopy-21 llvm-objcopy-22 llvm-objcopy-20 llvm-objcopy DOC "llvm-objcopy (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND CDISASM_LLVM_OBJCOPY AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_s390x_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/s390x_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_s390x_sweep>" --strict --examples 0)
        set_tests_properties(cdisasm_s390x_llvm_differential PROPERTIES LABELS "s390x;oracle" TIMEOUT 1200)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_LOONGARCH AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_loongarch_tests tests/test_loongarch.c)
    target_compile_features(cdisasm_loongarch_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_loongarch_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_loongarch_tests COMMAND cdisasm_loongarch_tests)
    set_tests_properties(cdisasm_loongarch_tests PROPERTIES LABELS "loongarch")
    add_executable(cdisasm_loongarch_sweep tools/validation/loongarch_sweep.c)
    target_compile_features(cdisasm_loongarch_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_loongarch_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's LoongArch disassembler)
    # when llvm-objdump and llvm-objcopy are found.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_program(CDISASM_LLVM_OBJCOPY NAMES llvm-objcopy-21 llvm-objcopy-22 llvm-objcopy-20 llvm-objcopy DOC "llvm-objcopy (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND CDISASM_LLVM_OBJCOPY AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_loongarch_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/loongarch_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_loongarch_sweep>" --strict --examples 0 --random 100000 --no-full)
        set_tests_properties(cdisasm_loongarch_llvm_differential PROPERTIES LABELS "loongarch;oracle" TIMEOUT 1200)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_ALPHA AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_alpha_tests tests/test_alpha.c)
    target_compile_features(cdisasm_alpha_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_alpha_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_alpha_tests COMMAND cdisasm_alpha_tests)
    set_tests_properties(cdisasm_alpha_tests PROPERTIES LABELS "alpha")
    add_executable(cdisasm_alpha_sweep tools/validation/alpha_sweep.c)
    target_compile_features(cdisasm_alpha_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_alpha_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' Alpha disassembler,
    # run as a black box) on every Alpha machine, when an objdump with Alpha
    # support is found.
    find_program(CDISASM_ALPHA_OBJDUMP NAMES all-objdump objdump-multiarch alpha-linux-gnu-objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with Alpha support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_ALPHA_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_alpha_objdump_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/alpha_objdump_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_alpha_sweep>" --objdump "${CDISASM_ALPHA_OBJDUMP}" --strict --examples 0 --quick)
        set_tests_properties(cdisasm_alpha_objdump_differential PROPERTIES LABELS "alpha;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_AMDGPU AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_amdgpu_tests tests/test_amdgpu.c)
    target_compile_features(cdisasm_amdgpu_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_amdgpu_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_amdgpu_tests COMMAND cdisasm_amdgpu_tests)
    set_tests_properties(cdisasm_amdgpu_tests PROPERTIES LABELS "amdgpu")
    add_executable(cdisasm_amdgpu_sweep tools/validation/amdgpu_sweep.c)
    target_compile_features(cdisasm_amdgpu_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_amdgpu_sweep PRIVATE cdisasm)
    # Differential check against llvm-mc --disassemble (LLVM's AMDGPU
    # disassembler, run as a black box) when llvm-mc is found.
    find_program(CDISASM_LLVM_MC NAMES llvm-mc-21 llvm-mc DOC "llvm-mc (AMDGPU oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_MC AND Python3_EXECUTABLE)
        foreach(_amdgpu_cpu gfx803 gfx900 gfx90a gfx942 gfx1010 gfx1030)
            add_test(NAME cdisasm_amdgpu_llvm_differential_${_amdgpu_cpu}
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/amdgpu_llvm_diff.py"
                    --sweep-bin "$<TARGET_FILE:cdisasm_amdgpu_sweep>" --mc "${CDISASM_LLVM_MC}" --cpu ${_amdgpu_cpu} --opcodes 1 --random 2000 --strict)
            set_tests_properties(cdisasm_amdgpu_llvm_differential_${_amdgpu_cpu} PROPERTIES LABELS "amdgpu;oracle" TIMEOUT 1800)
        endforeach()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_AVR AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_avr_tests tests/test_avr.c)
    target_compile_features(cdisasm_avr_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_avr_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_avr_tests COMMAND cdisasm_avr_tests)
    set_tests_properties(cdisasm_avr_tests PROPERTIES LABELS "avr")
    add_executable(cdisasm_avr_sweep tools/validation/avr_sweep.c)
    target_compile_features(cdisasm_avr_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_avr_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's AVR disassembler):
    # every first word on every AVR family, when llvm-objdump is found.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_avr_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/avr_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_avr_sweep>" --strict --examples 0 --random 20000)
        set_tests_properties(cdisasm_avr_llvm_differential PROPERTIES LABELS "avr;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_CRIS AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_cris_tests tests/test_cris.c)
    target_compile_features(cdisasm_cris_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_cris_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_cris_tests COMMAND cdisasm_cris_tests)
    set_tests_properties(cdisasm_cris_tests PROPERTIES LABELS "cris")
    add_executable(cdisasm_cris_sweep tools/validation/cris_sweep.c)
    target_compile_features(cdisasm_cris_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_cris_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' CRIS disassembler,
    # run as a black box) when an objdump that knows crisv32 is found.
    find_program(CDISASM_CRIS_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with CRIS support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_CRIS_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_CRIS_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_cris_objdump_help ERROR_QUIET)
        if(_cdisasm_cris_objdump_help MATCHES "crisv32")
            add_test(NAME cdisasm_cris_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/cris_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_cris_sweep>" --objdump "${CDISASM_CRIS_OBJDUMP}" --samples 1 --prefix-samples 1 --random 20000)
            set_tests_properties(cdisasm_cris_objdump_differential PROPERTIES LABELS "cris;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_H8300 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_h8300_tests tests/test_h8300.c)
    target_compile_features(cdisasm_h8300_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_h8300_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_h8300_tests COMMAND cdisasm_h8300_tests)
    set_tests_properties(cdisasm_h8300_tests PROPERTIES LABELS "h8300")
    add_executable(cdisasm_h8300_sweep tools/validation/h8300_sweep.c)
    target_compile_features(cdisasm_h8300_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_h8300_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' H8/300 disassembler,
    # run as a black box) when an objdump that knows h8300sx is found.
    find_program(CDISASM_H8300_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with H8/300 support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_H8300_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_H8300_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_h8300_objdump_help ERROR_QUIET)
        if(_cdisasm_h8300_objdump_help MATCHES "h8300sx")
            add_test(NAME cdisasm_h8300_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/h8300_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_h8300_sweep>" --objdump "${CDISASM_H8300_OBJDUMP}" --strict --examples 3
                    --machines h8300,h8300sx --tails 1 --prefix-tails 1 --per-form 2 --random 20000)
            set_tests_properties(cdisasm_h8300_objdump_differential PROPERTIES LABELS "h8300;oracle" TIMEOUT 1800)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_HEXAGON AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_hexagon_tests tests/test_hexagon.c)
    target_compile_features(cdisasm_hexagon_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_hexagon_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_hexagon_tests COMMAND cdisasm_hexagon_tests)
    set_tests_properties(cdisasm_hexagon_tests PROPERTIES LABELS "hexagon")
    add_executable(cdisasm_hexagon_sweep tools/validation/hexagon_sweep.c)
    target_compile_features(cdisasm_hexagon_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_hexagon_sweep PRIVATE cdisasm)
    # Packet-level differential check against llvm-objdump (LLVM's Hexagon
    # disassembler) on every CPU id in both immediate styles, when
    # llvm-objdump and llvm-objcopy are found.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_program(CDISASM_LLVM_OBJCOPY NAMES llvm-objcopy-21 llvm-objcopy-22 llvm-objcopy-20 llvm-objcopy DOC "llvm-objcopy (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND CDISASM_LLVM_OBJCOPY AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_hexagon_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/hexagon_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_hexagon_sweep>" --strict --examples 5 --per-form 4 --random 20000 --packets 20000)
        set_tests_properties(cdisasm_hexagon_llvm_differential PROPERTIES LABELS "hexagon;oracle" TIMEOUT 3600)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_HPPA AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_hppa_tests tests/test_hppa.c)
    target_compile_features(cdisasm_hppa_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_hppa_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_hppa_tests COMMAND cdisasm_hppa_tests)
    set_tests_properties(cdisasm_hppa_tests PROPERTIES LABELS "hppa")
    add_executable(cdisasm_hppa_sweep tools/validation/hppa_sweep.c)
    target_compile_features(cdisasm_hppa_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_hppa_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (run as a black box) when an
    # objdump with the hppa target and Python 3 with numpy are found.
    find_program(CDISASM_HPPA_OBJDUMP NAMES all-objdump hppa-linux-gnu-objdump hppa64-linux-gnu-objdump
        PATHS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with the hppa target (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_HPPA_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_hppa_objdump_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/hppa_objdump_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_hppa_sweep>" --objdump "${CDISASM_HPPA_OBJDUMP}" --strict --examples 0
                --corpora forms,random --random 200000)
        set_tests_properties(cdisasm_hppa_objdump_differential PROPERTIES LABELS "hppa;oracle" TIMEOUT 1200)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_LANAI AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_lanai_tests tests/test_lanai.c)
    target_compile_features(cdisasm_lanai_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_lanai_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_lanai_tests COMMAND cdisasm_lanai_tests)
    set_tests_properties(cdisasm_lanai_tests PROPERTIES LABELS "lanai")
    add_executable(cdisasm_lanai_sweep tools/validation/lanai_sweep.c)
    target_compile_features(cdisasm_lanai_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_lanai_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's Lanai disassembler)
    # when llvm-objdump is found.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_lanai_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/lanai_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_lanai_sweep>" --strict --examples 0 --random 100000)
        set_tests_properties(cdisasm_lanai_llvm_differential PROPERTIES LABELS "lanai;oracle" TIMEOUT 1200)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_M32R AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_m32r_tests tests/test_m32r.c)
    target_compile_features(cdisasm_m32r_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_m32r_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_m32r_tests COMMAND cdisasm_m32r_tests)
    set_tests_properties(cdisasm_m32r_tests PROPERTIES LABELS "m32r")
    add_executable(cdisasm_m32r_sweep tools/validation/m32r_sweep.c)
    target_compile_features(cdisasm_m32r_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_m32r_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' M32R disassembler,
    # run as a black box) when an objdump that knows m32r is found.
    find_program(CDISASM_M32R_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with M32R support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_M32R_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_M32R_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_m32r_objdump_help ERROR_QUIET)
        if(_cdisasm_m32r_objdump_help MATCHES "m32r2")
            add_test(NAME cdisasm_m32r_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m32r_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_m32r_sweep>" --objdump "${CDISASM_M32R_OBJDUMP}" --samples 4 --random 20000)
            set_tests_properties(cdisasm_m32r_objdump_differential PROPERTIES LABELS "m32r;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_MCS51 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_mcs51_tests tests/test_mcs51.c)
    target_compile_features(cdisasm_mcs51_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_mcs51_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_mcs51_tests COMMAND cdisasm_mcs51_tests)
    set_tests_properties(cdisasm_mcs51_tests PROPERTIES LABELS "mcs51")
    add_executable(cdisasm_mcs51_sweep tools/validation/mcs51_sweep.c)
    target_compile_features(cdisasm_mcs51_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_mcs51_sweep PRIVATE cdisasm)
    # No LLVM or binutils 8051 disassembler exists: the differential is against
    # an independent Python decoder written from Intel's MCS-51 manual
    # (tools/mcs51/mcs51_ref.py). The ctest runs every opcode with every first
    # operand byte and sampled second bytes; --full runs all 2^24 inputs.
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(Python3_EXECUTABLE)
        add_test(NAME cdisasm_mcs51_ref_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/mcs51_ref_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_mcs51_sweep>" --second 17)
        set_tests_properties(cdisasm_mcs51_ref_differential PROPERTIES LABELS "mcs51;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_MSP430 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_msp430_tests tests/test_msp430.c)
    target_compile_features(cdisasm_msp430_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_msp430_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_msp430_tests COMMAND cdisasm_msp430_tests)
    set_tests_properties(cdisasm_msp430_tests PROPERTIES LABELS "msp430")
    add_executable(cdisasm_msp430_sweep tools/validation/msp430_sweep.c)
    target_compile_features(cdisasm_msp430_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_msp430_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's MSP430 disassembler):
    # every first word with several extension words, when llvm-objdump is found.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_msp430_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/msp430_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_msp430_sweep>" --strict --examples 0 --random 20000)
        set_tests_properties(cdisasm_msp430_llvm_differential PROPERTIES LABELS "msp430;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_NS32K AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_ns32k_tests tests/test_ns32k.c)
    target_compile_features(cdisasm_ns32k_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_ns32k_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_ns32k_tests COMMAND cdisasm_ns32k_tests)
    set_tests_properties(cdisasm_ns32k_tests PROPERTIES LABELS "ns32k")
    add_executable(cdisasm_ns32k_sweep tools/validation/ns32k_sweep.c)
    target_compile_features(cdisasm_ns32k_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_ns32k_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils, -m ns32k:32032 / ns32k:32532),
    # run as a black box, when an objdump that knows the NS32000 is found.
    find_program(CDISASM_BINUTILS_OBJDUMP NAMES all-objdump ns32k-pc532-netbsd-objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "GNU objdump with every target (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_BINUTILS_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_ns32k_objdump_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ns32k_objdump_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_ns32k_sweep>" --objdump "${CDISASM_BINUTILS_OBJDUMP}" --strict --examples 0 --random 100000)
        set_tests_properties(cdisasm_ns32k_objdump_differential PROPERTIES LABELS "ns32k;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_PDP11 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_pdp11_tests tests/test_pdp11.c)
    target_compile_features(cdisasm_pdp11_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_pdp11_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_pdp11_tests COMMAND cdisasm_pdp11_tests)
    set_tests_properties(cdisasm_pdp11_tests PROPERTIES LABELS "pdp11")
    add_executable(cdisasm_pdp11_sweep tools/validation/pdp11_sweep.c)
    target_compile_features(cdisasm_pdp11_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_pdp11_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils, -m pdp11) when it is found:
    # all 65,536 first words with sampled extension words.
    find_program(CDISASM_BINUTILS_OBJDUMP NAMES all-objdump HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "GNU objdump for every target (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_BINUTILS_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_pdp11_objdump_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/pdp11_objdump_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_pdp11_sweep>" --objdump "${CDISASM_BINUTILS_OBJDUMP}" --strict --examples 0 --samples 2 --random 20000 --cpus)
        set_tests_properties(cdisasm_pdp11_objdump_differential PROPERTIES LABELS "pdp11;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_RL78 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_rl78_tests tests/test_rl78.c)
    target_compile_features(cdisasm_rl78_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_rl78_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_rl78_tests COMMAND cdisasm_rl78_tests)
    set_tests_properties(cdisasm_rl78_tests PROPERTIES LABELS "rl78")
    add_executable(cdisasm_rl78_sweep tools/validation/rl78_sweep.c)
    target_compile_features(cdisasm_rl78_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_rl78_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' RL78 disassembler,
    # run as a black box) when an objdump that knows rl78 is found.
    find_program(CDISASM_RL78_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with RL78 support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_RL78_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_RL78_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_rl78_objdump_help ERROR_QUIET)
        if(_cdisasm_rl78_objdump_help MATCHES "rl78")
            add_test(NAME cdisasm_rl78_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/rl78_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_rl78_sweep>" --objdump "${CDISASM_RL78_OBJDUMP}" --tails 1 --random 20000 --examples 5)
            set_tests_properties(cdisasm_rl78_objdump_differential PROPERTIES LABELS "rl78;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_RX AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_rx_tests tests/test_rx.c)
    target_compile_features(cdisasm_rx_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_rx_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_rx_tests COMMAND cdisasm_rx_tests)
    set_tests_properties(cdisasm_rx_tests PROPERTIES LABELS "rx")
    add_executable(cdisasm_rx_sweep tools/validation/rx_sweep.c)
    target_compile_features(cdisasm_rx_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_rx_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' RX disassembler,
    # run as a black box) when an objdump that knows rx is found.
    find_program(CDISASM_RX_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with RX support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_RX_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_RX_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_rx_objdump_help ERROR_QUIET)
        if(_cdisasm_rx_objdump_help MATCHES "rx:v3")
            add_test(NAME cdisasm_rx_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/rx_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_rx_sweep>" --objdump "${CDISASM_RX_OBJDUMP}" --strict --examples 5
                    --tails 1 --random 20000 --per-form 4 --endian little)
            set_tests_properties(cdisasm_rx_objdump_differential PROPERTIES LABELS "rx;oracle" TIMEOUT 1800)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_SH AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_sh_tests tests/test_sh.c)
    target_compile_features(cdisasm_sh_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_sh_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_sh_tests COMMAND cdisasm_sh_tests)
    set_tests_properties(cdisasm_sh_tests PROPERTIES LABELS "sh")
    add_executable(cdisasm_sh_sweep tools/validation/sh_sweep.c)
    target_compile_features(cdisasm_sh_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_sh_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' SuperH disassembler,
    # run as a black box) on every machine and byte order, when found.
    find_program(CDISASM_SH_OBJDUMP NAMES all-objdump sh-elf-objdump sh4-linux-gnu-objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "GNU objdump with SuperH support (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_SH_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_sh_objdump_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/sh_objdump_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_sh_sweep>" --objdump "${CDISASM_SH_OBJDUMP}" --strict --examples 0 --random 20000 --jobs 3)
        set_tests_properties(cdisasm_sh_objdump_differential PROPERTIES LABELS "sh;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_SPARC AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_sparc_tests tests/test_sparc.c)
    target_compile_features(cdisasm_sparc_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_sparc_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_sparc_tests COMMAND cdisasm_sparc_tests)
    set_tests_properties(cdisasm_sparc_tests PROPERTIES LABELS "sparc")
    add_executable(cdisasm_sparc_sweep tools/validation/sparc_sweep.c)
    target_compile_features(cdisasm_sparc_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_sparc_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's SPARC disassembler)
    # in every CPU/endianness/style configuration, when llvm-objdump is found.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_sparc_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/sparc_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_sparc_sweep>" --strict --examples 0 --per-field 2 --random 20000)
        set_tests_properties(cdisasm_sparc_llvm_differential PROPERTIES LABELS "sparc;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_TRICORE AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_tricore_tests tests/test_tricore.c)
    target_compile_features(cdisasm_tricore_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_tricore_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_tricore_tests COMMAND cdisasm_tricore_tests)
    set_tests_properties(cdisasm_tricore_tests PROPERTIES LABELS "tricore")
    add_executable(cdisasm_tricore_sweep tools/validation/tricore_sweep.c)
    target_compile_features(cdisasm_tricore_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_tricore_sweep PRIVATE cdisasm)
    # Differential check against Capstone 5 (the capstone Python module, a
    # black-box oracle) on every CPU id, when a Python with it is found;
    # point CDISASM_TRICORE_CAPSTONE_PYTHON at a venv that has it.
    find_package(Python3 QUIET COMPONENTS Interpreter)
    set(CDISASM_TRICORE_CAPSTONE_PYTHON "${Python3_EXECUTABLE}" CACHE FILEPATH "Python with the capstone module (TriCore oracle test)")
    if(CDISASM_TRICORE_CAPSTONE_PYTHON)
        execute_process(COMMAND "${CDISASM_TRICORE_CAPSTONE_PYTHON}" -I -c "import capstone; capstone.CS_ARCH_TRICORE"
            RESULT_VARIABLE _cdisasm_tricore_capstone OUTPUT_QUIET ERROR_QUIET)
        if(_cdisasm_tricore_capstone EQUAL 0)
            add_test(NAME cdisasm_tricore_capstone_differential
                COMMAND "${CDISASM_TRICORE_CAPSTONE_PYTHON}" -I -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/tricore_capstone_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_tricore_sweep>" --strict --examples 20 --per-form 16 --random 100000)
            set_tests_properties(cdisasm_tricore_capstone_differential PROPERTIES LABELS "tricore;oracle" TIMEOUT 1800 SKIP_RETURN_CODE 77)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_V850 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_v850_tests tests/test_v850.c)
    target_compile_features(cdisasm_v850_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_v850_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_v850_tests COMMAND cdisasm_v850_tests)
    set_tests_properties(cdisasm_v850_tests PROPERTIES LABELS "v850")
    add_executable(cdisasm_v850_sweep tools/validation/v850_sweep.c)
    target_compile_features(cdisasm_v850_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_v850_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils, run as a black box)
    # when an objdump with the V850 machines is found.
    find_program(CDISASM_V850_OBJDUMP NAMES all-objdump v850-elf-objdump PATHS "$ENV{HOME}/.cache/binutils-oracle/install/bin"
                 DOC "GNU objdump with V850 support (V850 oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_V850_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_V850_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_v850_objdump_help ERROR_QUIET)
        if(_cdisasm_v850_objdump_help MATCHES "v850e3v5")
            add_test(NAME cdisasm_v850_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/v850_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_v850_sweep>" --objdump "${CDISASM_V850_OBJDUMP}" --strict --examples 5)
            set_tests_properties(cdisasm_v850_objdump_differential PROPERTIES LABELS "v850;oracle" TIMEOUT 3600)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_VAX AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_vax_tests tests/test_vax.c)
    target_compile_features(cdisasm_vax_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_vax_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_vax_tests COMMAND cdisasm_vax_tests)
    set_tests_properties(cdisasm_vax_tests PROPERTIES LABELS "vax")
    add_executable(cdisasm_vax_sweep tools/validation/vax_sweep.c)
    target_compile_features(cdisasm_vax_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_vax_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils, -m vax) when it is found:
    # every opcode with every specifier byte in the first two operand positions.
    find_program(CDISASM_BINUTILS_OBJDUMP NAMES all-objdump HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "GNU objdump for every target (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_BINUTILS_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_vax_objdump_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/vax_objdump_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_vax_sweep>" --objdump "${CDISASM_BINUTILS_OBJDUMP}" --strict --examples 0 --quick --random 20000)
        set_tests_properties(cdisasm_vax_objdump_differential PROPERTIES LABELS "vax;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_VE AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_ve_tests tests/test_ve.c)
    target_compile_features(cdisasm_ve_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_ve_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_ve_tests COMMAND cdisasm_ve_tests)
    set_tests_properties(cdisasm_ve_tests PROPERTIES LABELS "ve")
    add_executable(cdisasm_ve_sweep tools/validation/ve_sweep.c)
    target_compile_features(cdisasm_ve_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_ve_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's VE disassembler) when
    # llvm-objdump is found: every opcode byte with random fields, every form.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_ve_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ve_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_ve_sweep>" --strict --examples 10 --per-op 1000 --per-form 2)
        set_tests_properties(cdisasm_ve_llvm_differential PROPERTIES LABELS "ve;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_XCORE AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_xcore_tests tests/test_xcore.c)
    target_compile_features(cdisasm_xcore_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_xcore_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_xcore_tests COMMAND cdisasm_xcore_tests)
    set_tests_properties(cdisasm_xcore_tests PROPERTIES LABELS "xcore")
    add_executable(cdisasm_xcore_sweep tools/validation/xcore_sweep.c)
    target_compile_features(cdisasm_xcore_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_xcore_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's XCore disassembler)
    # when llvm-objdump is found: every 16-bit halfword, sampled 32-bit words.
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_xcore_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/xcore_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_xcore_sweep>" --strict --examples 0 --random 100000)
        set_tests_properties(cdisasm_xcore_llvm_differential PROPERTIES LABELS "xcore;oracle" TIMEOUT 1200)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_XTENSA AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_xtensa_tests tests/test_xtensa.c)
    target_compile_features(cdisasm_xtensa_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_xtensa_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_xtensa_tests COMMAND cdisasm_xtensa_tests)
    set_tests_properties(cdisasm_xtensa_tests PROPERTIES LABELS "xtensa")
    add_executable(cdisasm_xtensa_sweep tools/validation/xtensa_sweep.c)
    target_compile_features(cdisasm_xtensa_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_xtensa_sweep PRIVATE cdisasm)
    # Differential check against llvm-objdump (LLVM's Xtensa disassembler)
    # when llvm-objdump is found (and llvm-mc for the relative style).
    find_program(CDISASM_LLVM_OBJDUMP NAMES llvm-objdump-21 llvm-objdump-22 llvm-objdump-20 llvm-objdump DOC "llvm-objdump (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_LLVM_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_xtensa_llvm_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/xtensa_llvm_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_xtensa_sweep>" --strict --examples 0 --random 100000 --mc)
        set_tests_properties(cdisasm_xtensa_llvm_differential PROPERTIES LABELS "xtensa;oracle" TIMEOUT 1200)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_Z8000 AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_z8000_tests tests/test_z8000.c)
    target_compile_features(cdisasm_z8000_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_z8000_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_z8000_tests COMMAND cdisasm_z8000_tests)
    set_tests_properties(cdisasm_z8000_tests PROPERTIES LABELS "z8000")
    add_executable(cdisasm_z8000_sweep tools/validation/z8000_sweep.c)
    target_compile_features(cdisasm_z8000_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_z8000_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils, -m z8001 / z8002),
    # run as a black box, when an objdump that knows the Z8000 is found.
    find_program(CDISASM_BINUTILS_OBJDUMP NAMES all-objdump z8k-coff-objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "GNU objdump with every target (oracle tests)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_BINUTILS_OBJDUMP AND Python3_EXECUTABLE)
        add_test(NAME cdisasm_z8000_objdump_differential
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/z8000_objdump_diff.py"
                --sweep "$<TARGET_FILE:cdisasm_z8000_sweep>" --objdump "${CDISASM_BINUTILS_OBJDUMP}" --strict --examples 0 --samples 2 --random 100000)
        set_tests_properties(cdisasm_z8000_objdump_differential PROPERTIES LABELS "z8000;oracle" TIMEOUT 1800)
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_ARC AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_arc_tests tests/test_arc.c)
    target_compile_features(cdisasm_arc_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_arc_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_arc_tests COMMAND cdisasm_arc_tests)
    set_tests_properties(cdisasm_arc_tests PROPERTIES LABELS "arc")
    add_executable(cdisasm_arc_sweep tools/validation/arc_sweep.c)
    target_compile_features(cdisasm_arc_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_arc_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils, run as a black box)
    # when an objdump / objcopy pair with the ARC machines is found.
    find_program(CDISASM_ARC_OBJDUMP NAMES all-objdump arc-elf-objdump PATHS "$ENV{HOME}/.cache/binutils-oracle/install/bin"
                 DOC "GNU objdump with ARC support (ARC oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_ARC_OBJDUMP AND Python3_EXECUTABLE)
        get_filename_component(_cdisasm_arc_bin "${CDISASM_ARC_OBJDUMP}" DIRECTORY)
        execute_process(COMMAND "${CDISASM_ARC_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_arc_objdump_help ERROR_QUIET)
        if(_cdisasm_arc_objdump_help MATCHES "ARCv2" AND EXISTS "${_cdisasm_arc_bin}/all-objcopy")
            add_test(NAME cdisasm_arc_objdump_differential
                COMMAND "${CMAKE_COMMAND}" -E env "ARC_BINUTILS_BIN=${_cdisasm_arc_bin}" "${Python3_EXECUTABLE}" -B
                    "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/arc_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_arc_sweep>" --strict --examples 5 --tails 1 --random 30000 --per-form 4)
            set_tests_properties(cdisasm_arc_objdump_differential PROPERTIES LABELS "arc;oracle" TIMEOUT 3600)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_CSKY AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_csky_tests tests/test_csky.c)
    target_compile_features(cdisasm_csky_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_csky_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_csky_tests COMMAND cdisasm_csky_tests)
    set_tests_properties(cdisasm_csky_tests PROPERTIES LABELS "csky")
    add_executable(cdisasm_csky_sweep tools/validation/csky_sweep.c)
    target_compile_features(cdisasm_csky_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_csky_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' C-SKY disassembler,
    # run as a black box) when an objdump that knows csky is found.
    find_program(CDISASM_CSKY_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with C-SKY support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_CSKY_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_CSKY_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_csky_objdump_help ERROR_QUIET)
        if(_cdisasm_csky_objdump_help MATCHES "elf32-csky")
            add_test(NAME cdisasm_csky_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/csky_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_csky_sweep>" --objdump "${CDISASM_CSKY_OBJDUMP}" --quick
                    --work "${CMAKE_CURRENT_BINARY_DIR}/csky_objdump_diff")
            set_tests_properties(cdisasm_csky_objdump_differential PROPERTIES LABELS "csky;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_M32C AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_m32c_tests tests/test_m32c.c)
    target_compile_features(cdisasm_m32c_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_m32c_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_m32c_tests COMMAND cdisasm_m32c_tests)
    set_tests_properties(cdisasm_m32c_tests PROPERTIES LABELS "m32c")
    add_executable(cdisasm_m32c_sweep tools/validation/m32c_sweep.c)
    target_compile_features(cdisasm_m32c_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_m32c_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' M16C / M32C disassembler,
    # run as a black box) when an objdump that knows m32c is found.
    find_program(CDISASM_M32C_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with M32C support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_M32C_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_M32C_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_m32c_objdump_help ERROR_QUIET)
        if(_cdisasm_m32c_objdump_help MATCHES "m32c")
            foreach(_cdisasm_m32c_cpu m16c m32c)
                add_test(NAME cdisasm_${_cdisasm_m32c_cpu}_objdump_differential
                    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/m32c_objdump_diff.py"
                        --sweep "$<TARGET_FILE:cdisasm_m32c_sweep>" --objdump "${CDISASM_M32C_OBJDUMP}" --cpu ${_cdisasm_m32c_cpu}
                        --tails 1 --random 20000 --examples 5)
                set_tests_properties(cdisasm_${_cdisasm_m32c_cpu}_objdump_differential PROPERTIES LABELS "m32c;oracle" TIMEOUT 1800)
            endforeach()
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_MICROBLAZE AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_microblaze_tests tests/test_microblaze.c)
    target_compile_features(cdisasm_microblaze_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_microblaze_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_microblaze_tests COMMAND cdisasm_microblaze_tests)
    set_tests_properties(cdisasm_microblaze_tests PROPERTIES LABELS "microblaze")
    add_executable(cdisasm_microblaze_sweep tools/validation/microblaze_sweep.c)
    target_compile_features(cdisasm_microblaze_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_microblaze_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' MicroBlaze disassembler,
    # run as a black box) when an objdump that knows MicroBlaze is found.
    find_program(CDISASM_MICROBLAZE_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with MicroBlaze support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_MICROBLAZE_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_MICROBLAZE_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_microblaze_objdump_help ERROR_QUIET)
        if(_cdisasm_microblaze_objdump_help MATCHES "MicroBlaze")
            add_test(NAME cdisasm_microblaze_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/microblaze_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_microblaze_sweep>" --objdump "${CDISASM_MICROBLAZE_OBJDUMP}" --random 20000)
            set_tests_properties(cdisasm_microblaze_objdump_differential PROPERTIES LABELS "microblaze;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_OR1K AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_or1k_tests tests/test_or1k.c)
    target_compile_features(cdisasm_or1k_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_or1k_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_or1k_tests COMMAND cdisasm_or1k_tests)
    set_tests_properties(cdisasm_or1k_tests PROPERTIES LABELS "or1k")
    add_executable(cdisasm_or1k_sweep tools/validation/or1k_sweep.c)
    target_compile_features(cdisasm_or1k_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_or1k_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' or1k disassembler,
    # run as a black box) when an objdump that knows or1knd is found.
    find_program(CDISASM_OR1K_OBJDUMP NAMES all-objdump or1k-elf-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with OpenRISC support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_OR1K_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_OR1K_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_or1k_objdump_help ERROR_QUIET)
        if(_cdisasm_or1k_objdump_help MATCHES "or1knd")
            add_test(NAME cdisasm_or1k_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/or1k_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_or1k_sweep>" --objdump "${CDISASM_OR1K_OBJDUMP}" --random 20000)
            set_tests_properties(cdisasm_or1k_objdump_differential PROPERTIES LABELS "or1k;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_S12Z AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_s12z_tests tests/test_s12z.c)
    target_compile_features(cdisasm_s12z_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_s12z_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_s12z_tests COMMAND cdisasm_s12z_tests)
    set_tests_properties(cdisasm_s12z_tests PROPERTIES LABELS "s12z")
    add_executable(cdisasm_s12z_sweep tools/validation/s12z_sweep.c)
    target_compile_features(cdisasm_s12z_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_s12z_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' S12Z disassembler,
    # run as a black box) when an objdump that knows s12z is found.
    find_program(CDISASM_S12Z_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with S12Z support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_S12Z_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_S12Z_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_s12z_objdump_help ERROR_QUIET)
        if(_cdisasm_s12z_objdump_help MATCHES "s12z")
            add_test(NAME cdisasm_s12z_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/s12z_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_s12z_sweep>" --objdump "${CDISASM_S12Z_OBJDUMP}" --samples 3 --random 50000 --strict)
            set_tests_properties(cdisasm_s12z_objdump_differential PROPERTIES LABELS "s12z;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_TIC4X AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_tic4x_tests tests/test_tic4x.c)
    target_compile_features(cdisasm_tic4x_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_tic4x_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_tic4x_tests COMMAND cdisasm_tic4x_tests)
    set_tests_properties(cdisasm_tic4x_tests PROPERTIES LABELS "tic4x")
    add_executable(cdisasm_tic4x_sweep tools/validation/tic4x_sweep.c)
    target_compile_features(cdisasm_tic4x_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_tic4x_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' C3x/C4x and C30
    # disassemblers, run as black boxes) when an objdump that knows
    # tms320c4x is found.
    find_program(CDISASM_TIC4X_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with TMS320C3x/C4x support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_TIC4X_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_TIC4X_OBJDUMP}" -i OUTPUT_VARIABLE _cdisasm_tic4x_objdump_info ERROR_QUIET)
        if(_cdisasm_tic4x_objdump_info MATCHES "tms320c4x")
            add_test(NAME cdisasm_tic4x_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/tic4x_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_tic4x_sweep>" --objdump "${CDISASM_TIC4X_OBJDUMP}" --structured 1 --random 20000)
            set_tests_properties(cdisasm_tic4x_objdump_differential PROPERTIES LABELS "tic4x;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_TIC54X AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_tic54x_tests tests/test_tic54x.c)
    target_compile_features(cdisasm_tic54x_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_tic54x_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_tic54x_tests COMMAND cdisasm_tic54x_tests)
    set_tests_properties(cdisasm_tic54x_tests PROPERTIES LABELS "tic54x")
    add_executable(cdisasm_tic54x_sweep tools/validation/tic54x_sweep.c)
    target_compile_features(cdisasm_tic54x_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_tic54x_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' C54x disassembler,
    # run as a black box) when an objdump that knows tms320c54x is found.
    find_program(CDISASM_TIC54X_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with TMS320C54x support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_TIC54X_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_TIC54X_OBJDUMP}" -i OUTPUT_VARIABLE _cdisasm_tic54x_objdump_info ERROR_QUIET)
        if(_cdisasm_tic54x_objdump_info MATCHES "tms320c54x")
            add_test(NAME cdisasm_tic54x_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/tic54x_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_tic54x_sweep>" --objdump "${CDISASM_TIC54X_OBJDUMP}" --samples 2 --random 20000)
            set_tests_properties(cdisasm_tic54x_objdump_differential PROPERTIES LABELS "tic54x;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_TIC6X AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_tic6x_tests tests/test_tic6x.c)
    target_compile_features(cdisasm_tic6x_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_tic6x_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_tic6x_tests COMMAND cdisasm_tic6x_tests)
    set_tests_properties(cdisasm_tic6x_tests PROPERTIES LABELS "tic6x")
    add_executable(cdisasm_tic6x_sweep tools/validation/tic6x_sweep.c)
    target_compile_features(cdisasm_tic6x_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_tic6x_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' TMS320C6000 disassembler,
    # run as a black box) when an objdump that knows tic6x is found.
    find_program(CDISASM_TIC6X_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with TMS320C6000 support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_TIC6X_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_TIC6X_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_tic6x_objdump_help ERROR_QUIET)
        if(_cdisasm_tic6x_objdump_help MATCHES "tic6x")
            add_test(NAME cdisasm_tic6x_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/tic6x_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_tic6x_sweep>" --objdump "${CDISASM_TIC6X_OBJDUMP}" --random 40000 --packets 4000 --compact 4 --lookback 200)
            set_tests_properties(cdisasm_tic6x_objdump_differential PROPERTIES LABELS "tic6x;oracle" TIMEOUT 1200)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_XGATE AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    add_executable(cdisasm_xgate_tests tests/test_xgate.c)
    target_compile_features(cdisasm_xgate_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_xgate_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_xgate_tests COMMAND cdisasm_xgate_tests)
    set_tests_properties(cdisasm_xgate_tests PROPERTIES LABELS "xgate")
    add_executable(cdisasm_xgate_sweep tools/validation/xgate_sweep.c)
    target_compile_features(cdisasm_xgate_sweep PRIVATE c_std_11)
    target_link_libraries(cdisasm_xgate_sweep PRIVATE cdisasm)
    # Differential check against GNU objdump (binutils' XGATE disassembler,
    # run as a black box) when an objdump that knows xgate is found.
    find_program(CDISASM_XGATE_OBJDUMP NAMES all-objdump objdump
        HINTS "$ENV{HOME}/.cache/binutils-oracle/install/bin" DOC "objdump with XGATE support (oracle test)")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(CDISASM_XGATE_OBJDUMP AND Python3_EXECUTABLE)
        execute_process(COMMAND "${CDISASM_XGATE_OBJDUMP}" --help OUTPUT_VARIABLE _cdisasm_xgate_objdump_help ERROR_QUIET)
        if(_cdisasm_xgate_objdump_help MATCHES "xgate")
            add_test(NAME cdisasm_xgate_objdump_differential
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/xgate_objdump_diff.py"
                    --sweep "$<TARGET_FILE:cdisasm_xgate_sweep>" --objdump "${CDISASM_XGATE_OBJDUMP}" --random 65536 --strict)
            set_tests_properties(cdisasm_xgate_objdump_differential PROPERTIES LABELS "xgate;oracle" TIMEOUT 600)
        endif()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND USE_ARCH_MIPS)
    if(_cdisasm_has_tools AND CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
        add_executable(cdisasm_mips_random_probe tools/validation/mips_random_probe.c)
        target_compile_features(cdisasm_mips_random_probe PRIVATE c_std_11)
        target_link_libraries(cdisasm_mips_random_probe PRIVATE cdisasm)
    endif()
    add_executable(cdisasm_mips_interaptiv_mr2_tests tests/test_mips_interaptiv_mr2.c)
    target_compile_features(cdisasm_mips_interaptiv_mr2_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_mips_interaptiv_mr2_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_mips_interaptiv_mr2_tests COMMAND cdisasm_mips_interaptiv_mr2_tests)

    add_executable(cdisasm_mips_v3_tests tests/test_mips_v3.c)
    target_compile_features(cdisasm_mips_v3_tests PRIVATE c_std_11)
    target_link_libraries(cdisasm_mips_v3_tests PRIVATE cdisasm)
    add_test(NAME cdisasm_mips_v3_tests COMMAND cdisasm_mips_v3_tests)
    foreach(_cdisasm_mips_test IN ITEMS decode context profiles families octeon v3_features nano64 nano_lists standard_complete extensions_complete compact mips16e2 nano v2 allegrex allegrex_unverified allegrex_lvq_option allegrex_pattern_decode patterns r5900 manual_extensions mxu mxu_vector mxu_context loongsimd vu system_domains llvm_bindings xlr xlp paired_atomic micro_paired micro_supplement micro64_arithmetic micro64_cop micro64_memory micro64_r6 micro64_fp fpu_control fp_compare_domains build_families nano_fpu)
        add_executable(cdisasm_mips_${_cdisasm_mips_test}_tests
            tests/test_mips_${_cdisasm_mips_test}.c)
        target_compile_features(cdisasm_mips_${_cdisasm_mips_test}_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_mips_${_cdisasm_mips_test}_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_mips_${_cdisasm_mips_test}_tests
            COMMAND cdisasm_mips_${_cdisasm_mips_test}_tests)
    endforeach()
    if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
        add_executable(cdisasm_mips_format_tests tests/test_mips_format.c)
        target_compile_features(cdisasm_mips_format_tests PRIVATE c_std_11)
        target_link_libraries(cdisasm_mips_format_tests PRIVATE cdisasm)
        add_test(NAME cdisasm_mips_format_tests COMMAND cdisasm_mips_format_tests)
    endif()
    if(CDISASM_BUILD_PACKAGE_TESTS AND NOT CMAKE_CROSSCOMPILING)
        add_test(NAME cdisasm_mips_family_package_matrix
            COMMAND "${CMAKE_COMMAND}"
                "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
                "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/mips-family-tests"
                "-DGENERATOR:STRING=${CMAKE_GENERATOR}"
                "-DPLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_mips_family_builds.cmake")
        set_tests_properties(cdisasm_mips_family_package_matrix PROPERTIES
            LABELS "package;install;mips" RUN_SERIAL TRUE TIMEOUT 900)
        add_test(NAME cdisasm_mips_package_e2e
            COMMAND "${CMAKE_COMMAND}"
                "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
                "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/mips-package-tests"
                "-DGENERATOR:STRING=${CMAKE_GENERATOR}"
                "-DPLATFORM:STRING=${CMAKE_GENERATOR_PLATFORM}"
                "-DCTEST_COMMAND:FILEPATH=${CMAKE_CTEST_COMMAND}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_mips_package.cmake")
        set_tests_properties(cdisasm_mips_package_e2e PROPERTIES
            LABELS "package;install;mips" RUN_SERIAL TRUE TIMEOUT 1800)
    endif()
endif()

set(_cdisasm_install_targets cdisasm)
set(_cdisasm_public_headers
    include/cdisasm/cdisasm_version.h
    include/cdisasm/cdisasm_common.h
    include/cdisasm/cdisasm.h
    include/cdisasm/cdisasm_format.h)
if(USE_ARCH_X86)
    list(APPEND _cdisasm_install_targets cdisasm_x86)
    list(APPEND _cdisasm_public_headers
        include/cdisasm/cdisasm_ids.h
        include/cdisasm/cdisasm_x86.h
        include/cdisasm/cdisasm_x86_ids.h
        include/cdisasm/cdisasm_x86_iclass_ids.inc
        include/cdisasm/cdisasm_x86_isa_set_ids.inc
        include/cdisasm/cdisasm_x86_isa_set_bits.inc)
endif()
if(USE_ARCH_ARM)
    list(APPEND _cdisasm_install_targets cdisasm_arm)
    list(APPEND _cdisasm_public_headers
        include/cdisasm/cdisasm_arm.h
        include/cdisasm/cdisasm_arm_ids.h
        include/cdisasm/cdisasm_arm_mnemonic_ids_generated.h)
endif()
if(USE_ARCH_MIPS)
    list(APPEND _cdisasm_install_targets cdisasm_mips)
    list(APPEND _cdisasm_public_headers
        include/cdisasm/cdisasm_mips.h
        include/cdisasm/cdisasm_mips_v2.h
        include/cdisasm/cdisasm_mips_v3.h
        include/cdisasm/cdisasm_mips_build.h
        include/cdisasm/cdisasm_mips_ids.h)
endif()
if(USE_ARCH_PPC)
    list(APPEND _cdisasm_install_targets cdisasm_ppc)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_ppc.h)
endif()
if(USE_ARCH_SPU)
    list(APPEND _cdisasm_install_targets cdisasm_spu)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_spu.h)
endif()
if(USE_ARCH_MOS65XX)
    list(APPEND _cdisasm_install_targets cdisasm_mos65xx)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_mos65xx.h)
endif()
if(USE_ARCH_Z80)
    list(APPEND _cdisasm_install_targets cdisasm_z80)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_z80.h)
endif()
if(USE_ARCH_M680X)
    list(APPEND _cdisasm_install_targets cdisasm_m680x)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_m680x.h)
endif()
if(USE_ARCH_IA64)
    list(APPEND _cdisasm_install_targets cdisasm_ia64)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_ia64.h)
endif()
if(USE_ARCH_XGATE)
    list(APPEND _cdisasm_install_targets cdisasm_xgate)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_xgate.h)
endif()
if(USE_ARCH_TIC6X)
    list(APPEND _cdisasm_install_targets cdisasm_tic6x)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_tic6x.h)
endif()
if(USE_ARCH_TIC54X)
    list(APPEND _cdisasm_install_targets cdisasm_tic54x)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_tic54x.h)
endif()
if(USE_ARCH_TIC4X)
    list(APPEND _cdisasm_install_targets cdisasm_tic4x)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_tic4x.h)
endif()
if(USE_ARCH_S12Z)
    list(APPEND _cdisasm_install_targets cdisasm_s12z)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_s12z.h)
endif()
if(USE_ARCH_OR1K)
    list(APPEND _cdisasm_install_targets cdisasm_or1k)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_or1k.h)
endif()
if(USE_ARCH_MICROBLAZE)
    list(APPEND _cdisasm_install_targets cdisasm_microblaze)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_microblaze.h)
endif()
if(USE_ARCH_M32C)
    list(APPEND _cdisasm_install_targets cdisasm_m32c)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_m32c.h)
endif()
if(USE_ARCH_CSKY)
    list(APPEND _cdisasm_install_targets cdisasm_csky)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_csky.h)
endif()
if(USE_ARCH_ARC)
    list(APPEND _cdisasm_install_targets cdisasm_arc)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_arc.h)
endif()
if(USE_ARCH_Z8000)
    list(APPEND _cdisasm_install_targets cdisasm_z8000)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_z8000.h)
endif()
if(USE_ARCH_XTENSA)
    list(APPEND _cdisasm_install_targets cdisasm_xtensa)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_xtensa.h)
endif()
if(USE_ARCH_XCORE)
    list(APPEND _cdisasm_install_targets cdisasm_xcore)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_xcore.h)
endif()
if(USE_ARCH_VE)
    list(APPEND _cdisasm_install_targets cdisasm_ve)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_ve.h)
endif()
if(USE_ARCH_VAX)
    list(APPEND _cdisasm_install_targets cdisasm_vax)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_vax.h)
endif()
if(USE_ARCH_V850)
    list(APPEND _cdisasm_install_targets cdisasm_v850)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_v850.h)
endif()
if(USE_ARCH_TRICORE)
    list(APPEND _cdisasm_install_targets cdisasm_tricore)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_tricore.h)
endif()
if(USE_ARCH_SPARC)
    list(APPEND _cdisasm_install_targets cdisasm_sparc)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_sparc.h)
endif()
if(USE_ARCH_SH)
    list(APPEND _cdisasm_install_targets cdisasm_sh)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_sh.h)
endif()
if(USE_ARCH_RX)
    list(APPEND _cdisasm_install_targets cdisasm_rx)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_rx.h)
endif()
if(USE_ARCH_RL78)
    list(APPEND _cdisasm_install_targets cdisasm_rl78)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_rl78.h)
endif()
if(USE_ARCH_PDP11)
    list(APPEND _cdisasm_install_targets cdisasm_pdp11)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_pdp11.h)
endif()
if(USE_ARCH_NS32K)
    list(APPEND _cdisasm_install_targets cdisasm_ns32k)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_ns32k.h)
endif()
if(USE_ARCH_MSP430)
    list(APPEND _cdisasm_install_targets cdisasm_msp430)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_msp430.h)
endif()
if(USE_ARCH_MCS51)
    list(APPEND _cdisasm_install_targets cdisasm_mcs51)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_mcs51.h)
endif()
if(USE_ARCH_M32R)
    list(APPEND _cdisasm_install_targets cdisasm_m32r)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_m32r.h)
endif()
if(USE_ARCH_LANAI)
    list(APPEND _cdisasm_install_targets cdisasm_lanai)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_lanai.h)
endif()
if(USE_ARCH_HPPA)
    list(APPEND _cdisasm_install_targets cdisasm_hppa)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_hppa.h)
endif()
if(USE_ARCH_HEXAGON)
    list(APPEND _cdisasm_install_targets cdisasm_hexagon)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_hexagon.h)
endif()
if(USE_ARCH_H8300)
    list(APPEND _cdisasm_install_targets cdisasm_h8300)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_h8300.h)
endif()
if(USE_ARCH_CRIS)
    list(APPEND _cdisasm_install_targets cdisasm_cris)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_cris.h)
endif()
if(USE_ARCH_AVR)
    list(APPEND _cdisasm_install_targets cdisasm_avr)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_avr.h)
endif()
if(USE_ARCH_AMDGPU)
    list(APPEND _cdisasm_install_targets cdisasm_amdgpu)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_amdgpu.h)
endif()
if(USE_ARCH_ALPHA)
    list(APPEND _cdisasm_install_targets cdisasm_alpha)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_alpha.h)
endif()
if(USE_ARCH_LOONGARCH)
    list(APPEND _cdisasm_install_targets cdisasm_loongarch)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_loongarch.h)
endif()
if(USE_ARCH_S390X)
    list(APPEND _cdisasm_install_targets cdisasm_s390x)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_s390x.h)
endif()
if(USE_ARCH_RISCV)
    list(APPEND _cdisasm_install_targets cdisasm_riscv)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_riscv.h)
endif()
if(USE_ARCH_M68K)
    list(APPEND _cdisasm_install_targets cdisasm_m68k)
    list(APPEND _cdisasm_public_headers include/cdisasm/cdisasm_m68k.h)
endif()
if(CDISASM_EFFECTIVE_USE_DISASM_FORMAT)
    list(APPEND _cdisasm_install_targets cdisasm_format)
endif()

if(CDISASM_BUILD_SHARED_LIBS)
    set(CDISASM_PACKAGE_LINKAGE shared)
else()
    set(CDISASM_PACKAGE_LINKAGE static)
endif()
configure_file(
    cmake/cdisasm-variant.txt.in
    "${CMAKE_CURRENT_BINARY_DIR}/cdisasm-variant.txt"
    @ONLY)
unset(CDISASM_PACKAGE_LINKAGE)

# One install prefix represents exactly one linkage/feature tuple. Refuse a
# different overlay before installing any target so stale headers, import
# libraries, or package targets cannot survive from another variant.
install(CODE "
set(_cdisasm_install_libdir \"${CMAKE_INSTALL_LIBDIR}\")
if(IS_ABSOLUTE \"\${_cdisasm_install_libdir}\")
    set(_cdisasm_install_libroot
        \"\$ENV{DESTDIR}\${_cdisasm_install_libdir}\")
else()
    set(_cdisasm_install_libroot
        \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/\${_cdisasm_install_libdir}\")
endif()
set(_cdisasm_install_includedir \"${CMAKE_INSTALL_INCLUDEDIR}\")
if(IS_ABSOLUTE \"\${_cdisasm_install_includedir}\")
    set(_cdisasm_install_includeroot
        \"\$ENV{DESTDIR}\${_cdisasm_install_includedir}\")
else()
    set(_cdisasm_install_includeroot
        \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/\${_cdisasm_install_includedir}\")
endif()
set(_cdisasm_existing_variant
    \"\${_cdisasm_install_libroot}/cmake/cdisasm/cdisasm-variant.txt\")
if(EXISTS \"\${_cdisasm_existing_variant}\")
    file(READ \"\${_cdisasm_existing_variant}\" _cdisasm_existing_text)
    file(READ
        \"${CMAKE_CURRENT_BINARY_DIR}/cdisasm-variant.txt\"
        _cdisasm_expected_text)
    if(NOT _cdisasm_existing_text STREQUAL _cdisasm_expected_text)
        message(FATAL_ERROR
            \"Refusing to overlay a different cdisasm build variant at \"
            \"\${CMAKE_INSTALL_PREFIX}. Use a clean, isolated prefix.\")
    endif()
else()
    set(_cdisasm_unfingerprinted_markers
        \"\${_cdisasm_install_includeroot}/cdisasm/cdisasm_common.h\"
        \"\${_cdisasm_install_libroot}/cmake/cdisasm/cdisasmConfig.cmake\")
    foreach(_cdisasm_unfingerprinted_marker
            IN LISTS _cdisasm_unfingerprinted_markers)
        if(EXISTS \"\${_cdisasm_unfingerprinted_marker}\")
            message(FATAL_ERROR
                \"Refusing to overlay an unfingerprinted cdisasm installation \"
                \"at \${CMAKE_INSTALL_PREFIX}. Use a clean, isolated prefix.\")
        endif()
    endforeach()
endif()
unset(_cdisasm_install_libdir)
unset(_cdisasm_install_libroot)
unset(_cdisasm_install_includedir)
unset(_cdisasm_install_includeroot)
")

install(
    TARGETS ${_cdisasm_install_targets}
    EXPORT cdisasmTargets
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(
    FILES ${_cdisasm_public_headers}
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/cdisasm")
install(
    FILES "${_cdisasm_generated_include_dir}/cdisasm/cdisasm_config.h"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/cdisasm")
install(
    FILES "${CMAKE_CURRENT_BINARY_DIR}/cdisasm-variant.txt"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/cdisasm")
install(
    FILES README.md LICENSE CHANGELOG.md PPC_COVERAGE.md SPU_COVERAGE.md
    DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm")
# These release coverage summaries are root files so exact publisher exports
# retain them even when the optional development docs/ tree is omitted.
install(
    FILES PPC_COVERAGE.md SPU_COVERAGE.md
    DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/docs")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md")
    install(
        FILES THIRD_PARTY_NOTICES.md
        DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm")
endif()
if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/LICENSES")
    install(
        DIRECTORY LICENSES/
        DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/LICENSES")
endif()
if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/docs")
    install(
        DIRECTORY docs/
        DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/docs")
endif()
if(_cdisasm_has_fuzzers)
    install(
        FILES fuzz/README.md
        DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/fuzz")
    if(USE_ARCH_X86)
        install(
            FILES fuzz/fuzz_decode2.c
            DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/fuzz")
        install(
            DIRECTORY fuzz/corpus/
            DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/fuzz/corpus"
            FILES_MATCHING
            PATTERN "*.hex")
        if(_cdisasm_has_tests)
            install(
                FILES tests/data/x86_opcodes.tsv
                DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/tests/data")
        endif()
    endif()
    if(USE_ARCH_ARM)
        install(
            FILES fuzz/fuzz_arm_decode2.c
            DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/fuzz")
        install(
            DIRECTORY fuzz/arm_corpus/
            DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/fuzz/arm_corpus"
            FILES_MATCHING
            PATTERN "*.hex")
        if(_cdisasm_has_tests)
            install(
                FILES tests/data/arm_opcodes.tsv
                DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/tests/data")
        endif()
    endif()
endif()

unset(_cdisasm_install_targets)
unset(_cdisasm_public_headers)

include(CMakePackageConfigHelpers)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/cdisasmConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion)
configure_package_config_file(
    cmake/cdisasmConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/cdisasmConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/cdisasm")

export(
    EXPORT cdisasmTargets
    FILE "${CMAKE_CURRENT_BINARY_DIR}/cdisasmTargets.cmake"
    NAMESPACE cdisasm::)

install(
    EXPORT cdisasmTargets
    FILE cdisasmTargets.cmake
    NAMESPACE cdisasm::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/cdisasm")
install(
    FILES
        "${CMAKE_CURRENT_BINARY_DIR}/cdisasmConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/cdisasmConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/cdisasm")

# Local-only radare2 asm corpus. Published source trees omit private_tests,
# and embedding cdisasm (for example from xcasm or xxfclib) must not pull it in.
if(_cdisasm_is_top_level AND BUILD_TESTING AND
   IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/private_tests")
    if(USE_ARCH_ARM AND USE_ARCH_X86 AND USE_DISASM_FORMAT)
        # Windows finds the cdisasm DLL only next to the test program.
        set(_cdisasm_saved_runtime_dir "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}")
        if(WIN32 AND CDISASM_BUILD_SHARED_LIBS AND NOT CMAKE_RUNTIME_OUTPUT_DIRECTORY)
            set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
        endif()
        add_subdirectory(private_tests)
        set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${_cdisasm_saved_runtime_dir}")
    else()
        message(STATUS "Private radare2 asm test needs ARM, x86 and formatting enabled")
    endif()
endif()

# IA64 development checks do not depend on retained MIPS evidence verification.
if(_cdisasm_test_ia64 AND USE_ARCH_IA64)
    foreach(_ia64_test IN ITEMS test_ia64 test_ia64_state test_ia64_dependencies test_ia64_dependency_match test_ia64_catalog test_ia64_format_boundaries test_ia64_format_boundaries_a1 test_ia64_format_boundaries_a2 test_ia64_format_boundaries_a3 test_ia64_format_boundaries_a4 test_ia64_format_boundaries_a5_f test_ia64_format_boundaries_a5_x test_ia64_format_boundaries_a5_mb test_ia64_topics_a6_namespaces test_ia64_alias_boundaries_a6)
        add_executable(cdisasm_${_ia64_test} tests/${_ia64_test}.c)
        target_compile_features(cdisasm_${_ia64_test} PRIVATE c_std_11)
        target_link_libraries(cdisasm_${_ia64_test} PRIVATE cdisasm)
        add_test(NAME cdisasm_${_ia64_test} COMMAND cdisasm_${_ia64_test})
        set_tests_properties(cdisasm_${_ia64_test} PROPERTIES LABELS "ia64;catalog")
    endforeach()
    find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ia64.py")
        add_test(NAME cdisasm_ia64_generated COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ia64.py" --check)
        add_test(NAME cdisasm_ia64_dependencies_generated COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/generate_ia64_dependencies.py" --check)
        add_test(NAME cdisasm_ia64_dependency_compiler COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/isa_codegen/test_ia64_dependency_compiler.py")
        add_test(NAME cdisasm_ia64_named_inventory COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_named_inventory.py")
        add_test(NAME cdisasm_ia64_alias_audit_a6 COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_alias_audit.py" --check)
        add_test(NAME cdisasm_ia64_audit_ledger COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_audit_ledger.py")
        add_test(NAME cdisasm_ia64_audit_fixture COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_audit_fixture_header.py" --check)
        add_test(NAME cdisasm_ia64_audit_fixture_a1 COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_audit_fixture_header.py"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a1_i.json"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a1_m.json"
            --output "${CMAKE_CURRENT_SOURCE_DIR}/tests/ia64_a1_manual.h" --check)
        add_test(NAME cdisasm_ia64_audit_fixture_a2 COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_audit_fixture_header.py"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a2_m6_m15.json"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a2_m16_m25.json"
            --output "${CMAKE_CURRENT_SOURCE_DIR}/tests/ia64_a2_manual.h" --check)
        add_test(NAME cdisasm_ia64_audit_fixture_a3 COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_audit_fixture_header.py"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a3_m26_m35.json"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a3_m36_m45.json"
            --output "${CMAKE_CURRENT_SOURCE_DIR}/tests/ia64_a3_manual.h" --check)
        add_test(NAME cdisasm_ia64_audit_fixture_a4 COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_audit_fixture_header.py"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a4_mb.json"
            --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a4_f.json"
            --output "${CMAKE_CURRENT_SOURCE_DIR}/tests/ia64_a4_manual.h" --check)
        foreach(_ia64_a5_batch IN ITEMS f x mb)
            add_test(NAME cdisasm_ia64_audit_fixture_a5_${_ia64_a5_batch} COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_audit_fixture_header.py"
                --fixture "${CMAKE_CURRENT_SOURCE_DIR}/tools/data/ia64/format_audit_a5_${_ia64_a5_batch}.json"
                --output "${CMAKE_CURRENT_SOURCE_DIR}/tests/ia64_a5_${_ia64_a5_batch}_manual.h" --check)
        endforeach()
    endif()
endif()

if(_cdisasm_has_tests AND BUILD_TESTING AND CDISASM_BUILD_PACKAGE_TESTS)
    add_test(NAME cdisasm_ia64_package_matrix COMMAND "${CMAKE_COMMAND}"
        "-DSOURCE_DIR:PATH=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DWORK_DIR:PATH=${CMAKE_CURRENT_BINARY_DIR}/ia64-package-tests"
        "-DGENERATOR:STRING=${CMAKE_GENERATOR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_ia64_package.cmake")
    set_tests_properties(cdisasm_ia64_package_matrix PROPERTIES LABELS "ia64;package;install" RUN_SERIAL TRUE TIMEOUT 1200)
endif()

if(_cdisasm_test_ia64 AND USE_ARCH_IA64 AND USE_DISASM_FORMAT AND Python3_Interpreter_FOUND
        AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_diff.py")
    set(CDISASM_IA64_BINUTILS_ROOT "$ENV{HOME}/.cache/ia64vb-work/tools/binutils-2.40"
        CACHE PATH "Rootless GNU IA64 oracle (development tests only)")
    if(EXISTS "${CDISASM_IA64_BINUTILS_ROOT}/usr/bin/ia64-linux-gnu-as")
        add_test(NAME cdisasm_ia64_gnu_catalog_agreement COMMAND "${Python3_EXECUTABLE}" -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/validation/ia64_diff.py"
            --catalog $<TARGET_FILE:cdisasm_test_ia64_catalog> --tools "${CDISASM_IA64_BINUTILS_ROOT}"
            --output "${CMAKE_CURRENT_BINARY_DIR}/ia64-gnu" --strict --catalog-only)
        set_tests_properties(cdisasm_ia64_gnu_catalog_agreement PROPERTIES LABELS "ia64;oracle;partial-catalog" TIMEOUT 120)
    endif()
endif()

# The current publisher allowlist predates the IA64 coverage document.
# README.md retains the public scope when this optional document is absent.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/IA64_COVERAGE.md")
    install(FILES IA64_COVERAGE.md DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm")
    install(FILES IA64_COVERAGE.md DESTINATION "${CMAKE_INSTALL_DATADIR}/cdisasm/docs")
endif()
