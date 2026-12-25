# SPDX-License-Identifier: MIT
# OpenThread's radio co-processor libraries (ot-rcp without its main and platform), built for the soft core
# (-DCMAKE_TOOLCHAIN_FILE=toolchain-rv32.cmake) or for the host (the native model). The firmware Makefile links
# them with NimBLE, the platform layer in src/ and the joint main loop. OT_SRC: an OpenThread tree.
cmake_minimum_required(VERSION 3.16)
project(otrcp-libs C CXX)
if(NOT OT_SRC)
  message(FATAL_ERROR "set -DOT_SRC=<openthread tree>")
endif()
set(OT_PLATFORM "external" CACHE STRING "" FORCE)
set(OT_PROJECT_CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/openthread-rcp-config.h" CACHE STRING "" FORCE)
set(OT_FTD OFF CACHE BOOL "" FORCE)
set(OT_MTD OFF CACHE BOOL "" FORCE)
set(OT_RCP ON CACHE BOOL "" FORCE)
set(OT_APP_CLI OFF CACHE BOOL "" FORCE)
set(OT_APP_NCP OFF CACHE BOOL "" FORCE)
set(OT_APP_RCP OFF CACHE BOOL "" FORCE)
set(OT_BUILD_EXECUTABLES OFF CACHE BOOL "" FORCE)
set(OT_DIAGNOSTIC ON CACHE BOOL "" FORCE)          # factory diags over NEST_STREAM_MFG (src/diag.c: diag start/rcpcaps)
set(OT_LOG_OUTPUT "APP" CACHE STRING "" FORCE)        # otPlatLog -> Spinel STREAM_LOG (ncp_base.cpp)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
add_subdirectory(${OT_SRC} ot)
# the archives the firmware links, in one target
add_custom_target(otrcp-libs ALL DEPENDS openthread-rcp openthread-radio openthread-spinel-rcp openthread-hdlc mbedcrypto)
