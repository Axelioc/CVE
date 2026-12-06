#!/usr/bin/env bash
set -u
# Run from inside the UPSat source tree (adjust the cd path to your checkout):
cd <path-to-upsat-source-tree> || exit 1
INC="-Iharness_p3 -Iservices -Icore -Iharness/stubs -Icubemx/Inc -Icubemx/Middlewares/Third_Party/FreeRTOS/Source/CMSIS_RTOS -Icubemx/Middlewares/Third_Party/FreeRTOS/Source/include -Icubemx/portable/GCC/ARM_CM4F -Icubemx/Middlewares/Third_Party/FreeRTOS/Source/portable/GCC/ARM_CM4F -Icubemx/Drivers/CMSIS/Device/ST/STM32F4xx/Include -Icubemx/Drivers/CMSIS/Include"
for d in platform/obc/hal platform/obc/hal/stm32 platform/obc platform/adcs platform/eps platform/comms; do
  INC="$INC -I$d"
done
gcc -g -O0 -fcommon -ffunction-sections -fdata-sections \
  harness_p3/main.c harness_p3/fatfs_shim.c harness_p3/stubs.c \
  services/mass_storage_service.c core/su_mnlp.c \
  $INC -Wl,--gc-sections -o harness_p3/p3_chain1 2> harness_p3/build.out
echo "BUILD_RC=$?"
grep -E "error:|undefined reference" harness_p3/build.out | head -25
ls -l harness_p3/p3_chain1 2>/dev/null | wc -l
