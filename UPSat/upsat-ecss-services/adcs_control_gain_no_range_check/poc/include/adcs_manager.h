#ifndef ADCS_MANAGER_STUB_H
#define ADCS_MANAGER_STUB_H
/* 最小 adcs_manager.h 替身：只为 host harness 提供 power_ctrl.c 所需类型，
 * 不改变被审计源文件与 sgp4.h/adcs_flash.h/adcs_time.h 的真实定义。 */
#include <stdint.h>
#include "time_management_service.h"
#include "sgp4.h"

typedef struct {
    uint8_t status;
} _gps_state;

extern _gps_state gps_state;

typedef struct {
    uint16_t k_bdot;
    uint16_t k_pointing[2];
    int16_t sp_roll;
    int16_t sp_pitch;
    int16_t sp_yaw;
} control_data;

extern control_data control;

typedef enum {
    ADCS_ERR_NONE = 0,
    ERROR_FLASH = 1,
    ERROR_TLE = 2
} adcs_error_status;

extern adcs_error_status error_status;

#define GPS_OFF            0
#define GPS_UNLOCK         1
#define GPS_ERROR_FLASH    2
#define GPS_LOCK           3
#define GPS_ALARM_UNLOCK   0

uint8_t HAL_SetAlarm_GPS_LOCK(struct time_utc t, uint8_t alarm);
void get_time_UTC(struct time_utc *t);

#endif
