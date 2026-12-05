#include <stdio.h>
#include <string.h>

#include "services.h"
#include "pkt_pool.h"
#include "service_utilities.h"
#include "adcs_manager.h"

extern SAT_returnState function_management_app(tc_tm_pkt *pkt);

int main(void) {
    pkt_pool_INIT();
    tc_tm_pkt *pkt = get_pkt(PKT_NORMAL);
    if (pkt == NULL) { printf("NO_PKT\n"); return 2; }

    if (crt_pkt(pkt, (TC_TM_app_id)ADCS_APP_ID, TC, TC_ACK_NO,
                TC_FUNCTION_MANAGEMENT_SERVICE, TC_FM_PERFORM_FUNCTION,
                (TC_TM_app_id)GND_APP_ID) != SATR_OK) {
        printf("CRT_PKT_FAIL\n");
        return 3;
    }

    pkt->data[0] = (uint8_t)SET_VAL;
    pkt->data[1] = (uint8_t)ADCS_TLE;
    for (int i = 0; i < 160; i++) { pkt->data[2 + i] = (uint8_t)('A' + (i % 26)); }
    pkt->len = 162;

    printf("HARNESS: send ST[8] SET_VAL ADCS_TLE len=%u\n", (unsigned)pkt->len);
    SAT_returnState r = function_management_app(pkt);
    printf("HARNESS: ret=%d error_status=%d\n", (int)r, (int)error_status);
    return 0;
}
