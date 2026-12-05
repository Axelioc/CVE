#!/usr/bin/env bash
set -u
# Run from inside the UPSat source tree (adjust the cd path to your checkout):
cd <path-to-upsat-source-tree> || exit 1
# Build-time include shim: platform/adcs/power_ctrl.h references ../../../ecss_services/services/services.h,
# so the ecss_services symlink must live one level above the source tree (matching the original layout).
PARENT=$(cd .. && pwd)
if [ ! -e "$PARENT/ecss_services" ]; then
  ln -s "$PWD/services" "$PARENT/ecss_services"
fi
gcc -fsanitize=address -g -O0 -fcommon -fno-omit-frame-pointer \
  harness_p2/harness_main.c harness_p2/stubs.c \
  core/pkt_pool.c services/service_utilities.c services/function_management_service.c \
  platform/adcs/power_ctrl.c \
  -Iharness_p2/include -Iplatform/adcs -Iservices -Icore -Iharness/stubs -Icubemx/Inc \
  -o harness_p2/p2_asan 2> harness_p2/build.out
echo "BUILD_RC=$?"
grep -E "error:|undefined reference" harness_p2/build.out | head -30
echo "OBJ_OK=$(ls -l harness_p2/p2_asan 2>/dev/null | wc -l)"
