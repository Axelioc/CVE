#include <stdio.h>
#include <stdint.h>

#include "services.h"
#include "obc.h"
#include "fatfs.h"
#include "FreeRTOS.h"
#include "task.h"

struct _obc_data obc_data;

uint8_t tst_debugging(uint16_t fi, uint32_t l, char *e) {
    printf("ASSERT file=%u line=%u expr=%s\n", (unsigned)fi, (unsigned)l, e ? e : "");
    return 1;
}
uint32_t HAL_sys_GetTick(void) { return 0; }
void HAL_sys_delay(uint32_t sec) { (void)sec; }
void HAL_Delay(uint32_t ms) { (void)ms; }

FRESULT f_mount(FATFS *fs, const TCHAR *path, BYTE opt) { (void)fs; (void)path; (void)opt; return FR_OK; }

SAT_returnState function_management_pctrl_ack_crt_pkt_api(tc_tm_pkt **pkt, TC_TM_app_id dest, FM_fun_id fid, FM_dev_id did) {
    (void)pkt; (void)dest; (void)fid; (void)did; return SATR_ERROR;
}
SAT_returnState route_pkt(tc_tm_pkt *pkt) { (void)pkt; return SATR_ERROR; }
void wake_uart_task(void) {}

void HAL_su_uart_tx(uint8_t *buf, uint16_t size) {
    printf("SU_UART_TX size=%u bytes=", (unsigned)size);
    for (uint16_t i = 0; i < size; i++) { printf("%02X ", buf[i]); }
    printf("\n");
}

uint32_t ulTaskNotifyTake(BaseType_t clear, TickType_t ticks) { (void)clear; (void)ticks; return 0; }
uint32_t return_time_QB50(void) { return 0; }
