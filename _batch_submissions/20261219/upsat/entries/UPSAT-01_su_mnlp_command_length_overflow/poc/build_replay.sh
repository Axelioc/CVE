#!/usr/bin/env bash
# Build the standalone replay driver against an UPSat source tree.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ $# -ge 1 ]; then
  UPSAT_ROOT="$1"
elif [ -n "${UPSAT_ROOT:-}" ]; then
  UPSAT_ROOT="$UPSAT_ROOT"
else
  echo "usage: $0 <UPSat source tree root>   (or set UPSAT_ROOT)" >&2
  exit 2
fi
cd "$UPSAT_ROOT" || exit 2
INC="-Iharness_scan/include -Iharness_scan -Iservices -Icore -Iharness/stubs -Icubemx/Inc"
INC="$INC -Icubemx/Middlewares/Third_Party/FreeRTOS/Source/CMSIS_RTOS"
INC="$INC -Icubemx/Middlewares/Third_Party/FreeRTOS/Source/include"
INC="$INC -Icubemx/portable/GCC/ARM_CM4F"
INC="$INC -Icubemx/Middlewares/Third_Party/FreeRTOS/Source/portable/GCC/ARM_CM4F"
INC="$INC -Icubemx/Drivers/STM32F4xx_HAL_Driver/Inc"
INC="$INC -Icubemx/Drivers/CMSIS/Device/ST/STM32F4xx/Include -Icubemx/Drivers/CMSIS/Include"
for d in platform/obc/hal platform/obc/hal/stm32 platform/obc platform/adcs platform/eps platform/comms; do
  INC="$INC -I$d"
done
gcc -g -O0 -fcommon -ffunction-sections -fdata-sections \
  "$HERE/replay_su_next_cmd.c" harness_scan/stubs_scan.c harness_scan/fatfs_shim.c \
  core/pkt_pool.c core/su_mnlp.c core/ecss_stats.c core/hldlc.c \
  services/services.c services/service_utilities.c services/function_management_service.c \
  services/mass_storage_service.c services/verification_service.c services/event_reporting_service.c \
  services/housekeeping_service.c services/scheduling_service.c services/test_service.c \
  services/time_management_service.c platform/obc/obc.c platform/obc/housekeeping.c \
  platform/adcs/power_ctrl.c $INC -Wl,--gc-sections \
  -Wl,--wrap=HAL_su_uart_tx -o "$HERE/replay_su_next_cmd" >"$HERE/build.log" 2>&1
rc=$?
echo "BUILD_RC=$rc"
grep -E 'error:|undefined reference|multiple definition' "$HERE/build.log" | head -40
ls -l "$HERE/replay_su_next_cmd" 2>/dev/null
exit "$rc"
