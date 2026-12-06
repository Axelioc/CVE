#!/usr/bin/env bash
# PUSFuzz / UPSat 通用 harness 构建（cwd 任意：脚本自己定位到源码树根）
# 用法：bash harness_scan/build_scan.sh
# 路由表不手写：先跑提取器刷新规则表，再由规则表生成 route_table.h。
# 本 harness 链接的服务实现 = 源码树 services/ 下全部服务 + OBC 平台文件；
# 函数管理的落点实现按节点分文件，只能链接一份，由 PLATFORM_IMPL 指定（默认 ADCS 那份）。
# 产物：harness_scan/harness_scan_asan、harness_scan/harness_scan_plain；日志：harness_scan/build_<mode>.log
set -u
cd "$(dirname "$0")/.." || exit 1
ROOT="$(cd ../.. && pwd)"
RULES="$ROOT/40_tools/pusfuzz/rules/upsat/rules.json"
PLATFORM_IMPL="${PLATFORM_IMPL:-platform/adcs/power_ctrl.c}"
python3 "$ROOT/40_tools/pusfuzz/extractor/extract_upsat.py" "$(pwd)" --out "$RULES" || exit 1
python3 harness_scan/gen_route_table.py "$RULES" harness_scan/route_table.h "$PLATFORM_IMPL" || exit 1
# platform/*/power_ctrl.h 以 ../../../ecss_services/services/services.h 相对引用，即要求源码树的上一级
# 有一个名为 ecss_services 的入口指向源码树根；没有或指错就（重新）建一个符号链接
ECSS_LINK="$(cd .. && pwd)/ecss_services"
if [ ! -e "$ECSS_LINK/services/services.h" ]; then
  [ ! -d "$ECSS_LINK" ] || [ -L "$ECSS_LINK" ] && rm -f "$ECSS_LINK"
  ln -s "$(pwd)" "$ECSS_LINK"
fi
RTOS="cubemx/Middlewares/Third_Party/FreeRTOS/Source"
CMSIS="cubemx/Drivers/CMSIS"
INC="-Iharness_scan/include -Iharness_scan -Iservices -Icore -Iharness/stubs -Icubemx/Inc"
INC="$INC -I$RTOS/CMSIS_RTOS -I$RTOS/include -Icubemx/portable/GCC/ARM_CM4F -I$RTOS/portable/GCC/ARM_CM4F"
INC="$INC -I$CMSIS/Device/ST/STM32F4xx/Include -I$CMSIS/Include"
for d in platform/obc/hal platform/obc/hal/stm32 platform/obc platform/adcs platform/eps platform/comms; do
  INC="$INC -I$d"
done
# 同一份源码出三个二进制：
#   harness_scan_asan  —— 内存判据（ASan；halt_on_error=0 时一次运行收集全部站点）
#   harness_scan_plain —— 无插桩，用于状态 / 落点观测（脚本有效标志、SU UART 字节）
#   harness_scan_cov   —— ASan（可恢复）+ 控制流边反馈（trace-pc），供扫描器的覆盖反馈变异族使用
for mode in asan plain cov; do
  if [ "$mode" = asan ]; then SAN="-fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer"; fi
  if [ "$mode" = plain ]; then SAN=""; fi
  if [ "$mode" = cov ]; then SAN="-fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer -fsanitize-coverage=trace-pc -no-pie -DCOV_TRACE"; fi
  gcc $SAN -g -O0 -fcommon -ffunction-sections -fdata-sections \
    harness_scan/harness_scan.c harness_scan/stubs_scan.c harness_scan/fatfs_shim.c \
    core/pkt_pool.c core/su_mnlp.c core/ecss_stats.c \
    services/services.c services/service_utilities.c services/function_management_service.c \
    services/mass_storage_service.c services/verification_service.c services/event_reporting_service.c \
    services/housekeeping_service.c services/scheduling_service.c services/test_service.c \
    services/time_management_service.c \
    platform/obc/obc.c platform/obc/housekeeping.c \
    "$PLATFORM_IMPL" \
    $INC -Wl,--gc-sections -o harness_scan/harness_scan_$mode 2> harness_scan/build_$mode.log
  echo "BUILD_RC($mode)=$?"
  grep -E "error:|undefined reference|multiple definition" harness_scan/build_$mode.log | head -30
  echo "OBJ_OK($mode)=$(ls -l harness_scan/harness_scan_$mode 2>/dev/null | wc -l)"
done
