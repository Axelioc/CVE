/* PUSFuzz / UPSat 通用 harness 的 HAL 桩。桩只做两件事：空实现 + 回显收到的值，
 * 不做任何判断。被测源码（services/*.c、core/su_mnlp.c、platform/obc/obc.c、platform/obc/power_ctrl.c 或
 * platform/adcs/power_ctrl.c）原样编译。
 * 桩提供的运行环境假设只有两条：板载时钟已校准到有效任务时间；备份 SRAM 区存在。 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "services.h"
#include "sgp4.h"
#include "adcs_manager.h"
#include "obc.h"
#include "scheduling_service.h"
#include "fatfs.h"
#include "FreeRTOS.h"
#include "task.h"

_gps_state gps_state;
control_data control;
adcs_error_status error_status;
orbit_t upsat_tle;
orbit_t temp_tle;
uint8_t tle_string[TLE_SIZE];

static uint8_t bkpsram[64 * 1024];

uint32_t HAL_sys_GetTick(void) { return 0; }
void HAL_sys_delay(uint32_t sec) { (void)sec; }
void HAL_Delay(uint32_t ms) { (void)ms; }

/* 备份 SRAM 区与时钟 */
uint32_t *HAL_obc_BKPSRAM_BASE(void) { return (uint32_t *)bkpsram; }
void HAL_obc_enableBkUpAccess(void) {}
void HAL_obc_SD_ON(void) { printf("SINK HAL_obc_SD_ON\n"); }
void HAL_reset_source(uint8_t *rsrc) { *rsrc = 0; }

void HAL_adcs_SD_ON(void)      { printf("SINK HAL_adcs_SD_ON\n"); }
void HAL_adcs_SD_OFF(void)     { printf("SINK HAL_adcs_SD_OFF\n"); }
void HAL_adcs_SENSORS_ON(void)  { printf("SINK HAL_adcs_SENSORS_ON\n"); }
void HAL_adcs_SENSORS_OFF(void) { printf("SINK HAL_adcs_SENSORS_OFF\n"); }
void HAL_adcs_GPS_ON(void)      { printf("SINK HAL_adcs_GPS_ON\n"); }
void HAL_adcs_GPS_OFF(void)     { printf("SINK HAL_adcs_GPS_OFF\n"); }
void HAL_adcs_SPIN(int32_t rpm) { printf("SINK HAL_adcs_SPIN rpm=%ld\n", (long)rpm); }
void HAL_adcs_MAGNETO(int8_t z, int8_t y) { printf("SINK HAL_adcs_MAGNETO z=%d y=%d\n", z, y); }
void HAL_adcs_DBG(uint8_t var, uint8_t val) { printf("SINK HAL_adcs_DBG var=%u val=%u\n", var, val); }

uint8_t HAL_SetAlarm_GPS_LOCK(struct time_utc t, uint8_t alarm) {
    (void)t; (void)alarm; return 0;
}

/* 板载 RTC：已校准到一个有效任务时间（2016-01-01） */
static uint8_t rtc_time[3] = {0, 0, 0};
static uint8_t rtc_date[4] = {5, 1, 1, 16};
void HAL_sys_setTime(uint8_t hours, uint8_t mins, uint8_t sec) { rtc_time[0] = hours; rtc_time[1] = mins; rtc_time[2] = sec; }
void HAL_sys_getTime(uint8_t *hours, uint8_t *mins, uint8_t *sec) {
    *hours = rtc_time[0]; *mins = rtc_time[1]; *sec = rtc_time[2];
}
void HAL_sys_setDate(uint8_t weekday, uint8_t mon, uint8_t date, uint8_t year) {
    rtc_date[0] = weekday; rtc_date[1] = mon; rtc_date[2] = date; rtc_date[3] = year;
}
void HAL_sys_getDate(uint8_t *weekday, uint8_t *mon, uint8_t *date, uint8_t *year) {
    *weekday = rtc_date[0]; *mon = rtc_date[1]; *date = rtc_date[2]; *year = rtc_date[3];
}
void wdg_reset_SCH(void) {}
/* 源码树里没有 scheduling_init_service 的定义（obc.c 只引用）：按名字落到调度服务的初始化入口 */
void scheduling_init_service(void) { scheduling_service_init(); }

orbit_t read_tle(uint8_t *tle) {
    orbit_t o;
    memset(&o, 0, sizeof(o));
    return o;
}
tle_status update_tle(orbit_t *tle, orbit_t new_tle) {
    (void)tle; (void)new_tle; return TLE_NORMAL;
}
flash_status flash_write_tle(orbit_t *flash_tle) { (void)flash_tle; return FLASH_NORMAL; }

size_t xPortGetFreeHeapSize(void) { return 0; }
/* 出队即视为下游已消费：飞行软件里由接收任务 pack_pkt 后释放 */
SAT_returnState queuePush(tc_tm_pkt *pkt, TC_TM_app_id app_id) { (void)app_id; return free_pkt(pkt); }
void wake_uart_task(void) {}
void wake_su_sch_task(void) {}

/* 科学单元 UART：只记录发出的字节 */
void HAL_su_uart_tx(uint8_t *buf, uint16_t size) {
    printf("UART size=%u data=", (unsigned)size);
    for (uint16_t i = 0; i < size && i < 64; i++) { printf("%02X", buf[i]); }
    printf("\n");
}

uint32_t ulTaskNotifyTake(BaseType_t clear, TickType_t ticks) { (void)clear; (void)ticks; return 0; }
