#!/usr/bin/env bash
# Build the FloripaSat command-dispatch sequence harness on Linux/VM.
# Windows: use build_windows.ps1 (MinGW-w64), or run this in Git Bash/MSYS2.
set -euo pipefail
cd "$(dirname "$0")"
OB=../obdh/firmware
CC=${CC:-gcc}
SAN=${SAN:-1}

INC=(
  -I shim
  -I "$OB/src"
  -I "$OB/include"
  -I "$OB/util"
  -I "$OB/interface"
  -I "$OB/driver"
  -I "$OB/rf4463"
  -I "$OB/libs/ngham"
  -I "$OB/FreeRTOS/include"
)
CFLAGS=(-g -O1 -fcommon -std=gnu11 -Wno-implicit-function-declaration
        -Wno-int-conversion -Wno-incompatible-pointer-types
        -include preinclude.h "${INC[@]}")
SOURCES=(
  harness_main.c
  platform_stubs.c
  communications_task_instrumented.c
  "$OB/util/link.c"
  "$OB/include/msp_internal.c"
  store_data_task_instrumented.c
)

if [[ "$SAN" == "1" ]]; then
  $CC "${CFLAGS[@]}" -fsanitize=address,undefined -fno-omit-frame-pointer \
      "${SOURCES[@]}" -fsanitize=address,undefined -o harness_sequence_asan
fi
$CC "${CFLAGS[@]}" "${SOURCES[@]}" -o harness_sequence_plain
echo "BUILD_OK san=$SAN"
