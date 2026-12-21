#!/usr/bin/env bash
# FloripaSat-1 OBDH link harness 构建（ASan）
set -euo pipefail
cd "$(dirname "$0")"
OB=../obdh/firmware
CC=${CC:-gcc}
CFLAGS="-g -O1 -fcommon -I include -I $OB/include"
$CC $CFLAGS -fsanitize=address -fno-omit-frame-pointer main.c "$OB/util/link.c" -o harness_link_asan
$CC $CFLAGS main.c "$OB/util/link.c" -o harness_link_plain
$CC $CFLAGS -fsanitize=address -fno-omit-frame-pointer fuzz_main.c "$OB/util/link.c" -o fuzz_link_asan
echo "BUILD_OK"
