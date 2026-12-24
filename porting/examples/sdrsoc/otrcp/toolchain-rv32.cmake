# SPDX-License-Identifier: MIT
# The soft core's compiler and flags: the same as the firmware Makefile's RVFLAGS (rv32imc_zicsr, ilp32, -Os,
# picolibc). C++ without exceptions, RTTI or thread-safe statics: OpenThread needs none of them.
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR riscv32)
set(CMAKE_C_COMPILER riscv64-unknown-elf-gcc)
set(CMAKE_CXX_COMPILER riscv64-unknown-elf-g++)
set(CMAKE_ASM_COMPILER riscv64-unknown-elf-gcc)
set(CMAKE_AR riscv64-unknown-elf-ar)
set(CMAKE_RANLIB riscv64-unknown-elf-ranlib)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
set(RVARCH "rv32imc_zicsr" CACHE STRING "")
set(CMAKE_C_FLAGS_INIT "-march=${RVARCH} -mabi=ilp32 -ffunction-sections -fdata-sections -specs=picolibc.specs")
set(CMAKE_CXX_FLAGS_INIT "-march=${RVARCH} -mabi=ilp32 -ffunction-sections -fdata-sections -specs=picolibc.specs -fno-exceptions -fno-rtti -fno-threadsafe-statics")
set(CMAKE_C_FLAGS_MINSIZEREL "-Os -DNDEBUG")
set(CMAKE_CXX_FLAGS_MINSIZEREL "-Os -DNDEBUG")
