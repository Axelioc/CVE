#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "services.h"
#include "adcs.h"
#include "sgp4.h"
#include "adcs_manager.h"

_gps_state gps_state;
control_data control;
adcs_error_status error_status;
orbit_t upsat_tle;
orbit_t temp_tle;
uint8_t tle_string[TLE_SIZE];
const uint8_t services_verification_TC_TM[MAX_SERVICES][MAX_SUBTYPES][2] = {{{0}}};

uint8_t tst_debugging(uint16_t fi, uint32_t l, char *e) {
    printf("ASSERT file=%u line=%u expr=%s\n", (unsigned)fi, (unsigned)l, e ? e : "");
    return 1;
}

uint32_t HAL_sys_GetTick(void) { return 0; }
void HAL_sys_delay(uint32_t sec) { (void)sec; }

void HAL_adcs_SD_ON(void) {}
void HAL_adcs_SD_OFF(void) {}
void HAL_adcs_SENSORS_ON(void) {}
void HAL_adcs_SENSORS_OFF(void) {}
void HAL_adcs_GPS_ON(void) {}
void HAL_adcs_GPS_OFF(void) {}
void HAL_adcs_SPIN(int32_t rpm) { (void)rpm; }
void HAL_adcs_MAGNETO(int8_t z, int8_t y) { (void)z; (void)y; }
void HAL_adcs_DBG(uint8_t var, uint8_t val) { (void)var; (void)val; }

uint8_t HAL_SetAlarm_GPS_LOCK(struct time_utc t, uint8_t alarm) {
    (void)t; (void)alarm; return 0;
}
void get_time_UTC(struct time_utc *t) { if (t) { memset(t, 0, sizeof(*t)); } }

orbit_t read_tle(uint8_t *tle) {
    orbit_t o;
    memset(&o, 0, sizeof(o));
    if (tle) { o.satno = 0; }
    return o;
}

tle_status update_tle(orbit_t *tle, orbit_t new_tle) {
    (void)tle; (void)new_tle; return TLE_NORMAL;
}

flash_status flash_write_tle(orbit_t *flash_tle) {
    (void)flash_tle; return FLASH_NORMAL;
}
