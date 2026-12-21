/* Replay driver for su_next_cmd: real ECSS parser, route and production scheduler. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "services.h"
#include "pkt_pool.h"
#include "service_utilities.h"
#include "hldlc.h"
#include "obc.h"
#include "mass_storage_service.h"
#include "su_mnlp.h"

extern SAT_returnState obc_INIT(void);
extern SAT_returnState verification_app(tc_tm_pkt *pkt);
extern uint32_t sleep_until_msecs;
extern uint16_t current_ss_pointer;

/* Link-time wrap: observation only, does not alter the transmitted bytes. */
void __wrap_HAL_su_uart_tx(uint8_t *buf, uint16_t size) {
    science_unit_script_inst *s = &MNLP_data.su_scripts[0];
    ptrdiff_t delta = (ptrdiff_t)(buf + size) - (ptrdiff_t)s->seq_header.command;
    printf("UART_WRAP size=%u cmd=%p file0=%p file0_1=%02X%02X "
           "cmd253_256=%02X%02X%02X%02X first=",
           (unsigned)size, (void *)buf, (void *)s->file_load_buf,
           s->file_load_buf[0], s->file_load_buf[1],
           s->seq_header.command[253], s->seq_header.command[254],
           s->seq_header.command[255], s->seq_header.command[256]);
    for (uint16_t i = 0; i < size && i < 24; i++) { printf("%02X", buf[i]); }
    printf(" last=");
    for (uint16_t i = size > 8 ? size - 8 : 0; i < size; i++) { printf("%02X", buf[i]); }
    printf(" end_delta_from_cmd=%td file_minus_cmd=%td\n", delta,
           (ptrdiff_t)s->file_load_buf - (ptrdiff_t)s->seq_header.command);
    printf("UART_FULL size=%u hex=", (unsigned)size);
    for (uint16_t i = 0; i < size; i++) { printf("%02X", buf[i]); }
    printf("\n");
    fflush(stdout);
}

static void dump_state(const char *when) {
    science_unit_script_inst *s = &MNLP_data.su_scripts[0];
    printf("STATE %s active=%u last=%u service=%u script_sched=%u "
           "valid_str=%u valid_logi=%u cached_len=%u file0_1=%02X%02X "
           "cmd253_256=%02X%02X%02X%02X ss_ptr=%u\n",
           when, (unsigned)MNLP_data.active_script,
           (unsigned)*MNLP_data.su_nmlp_last_active_script,
           (unsigned)*MNLP_data.su_service_scheduler_active,
           (unsigned)*MNLP_data.su_nmlp_script_scheduler_active,
           (unsigned)s->valid_str, (unsigned)s->valid_logi,
           (unsigned)s->scr_header.script_len,
           s->file_load_buf[0], s->file_load_buf[1],
           s->seq_header.command[253], s->seq_header.command[254],
           s->seq_header.command[255], s->seq_header.command[256],
           (unsigned)current_ss_pointer);
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s sequence.bin\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 2; }
    static uint8_t input[8192];
    size_t size = fread(input, 1, sizeof(input), f);
    fclose(f);
    printf("REPLAY file=%s bytes=%zu\n", argv[1], size);

    SAT_returnState init_rc = obc_INIT();
    printf("INIT rc=%d\n", (int)init_rc);
    dump_state("after_init");

    size_t pos = 0;
    int frame_no = 0;
    while (pos + TC_MIN_PKT_SIZE <= size) {
        uint16_t declared = ((uint16_t)input[pos + 4] << 8) | input[pos + 5];
        size_t fsize = (size_t)declared + 7;
        if (fsize > size - pos) {
            printf("TRUNCATED frame=%d need=%zu remain=%zu\n", frame_no, fsize, size - pos);
            return 3;
        }
        static uint8_t framed[4096], deframed[2063];
        uint16_t framed_size = (uint16_t)fsize;
        SAT_returnState frame_rc = HLDLC_frame(input + pos, framed, &framed_size);
        uint16_t wire_size = framed_size;
        SAT_returnState deframe_rc = HLDLC_deframe(framed, deframed, &wire_size);
        if (frame_rc != SATR_EOT || deframe_rc != SATR_EOT ||
            wire_size != fsize || memcmp(deframed, input + pos, fsize) != 0) {
            printf("HLDLC_FAIL frame=%d frame_rc=%d deframe_rc=%d wire=%u expected=%zu\n",
                   frame_no, (int)frame_rc, (int)deframe_rc, (unsigned)wire_size, fsize);
            return 3;
        }
        tc_tm_pkt *pkt = get_pkt(fsize > MAX_PKT_DATA ? MAX_PKT_EXT_DATA : MAX_PKT_DATA);
        if (!pkt) { printf("NO_PKT frame=%d\n", frame_no); return 3; }
        SAT_returnState rc = unpack_pkt(deframed, pkt, wire_size);
        printf("FRAME %d size=%zu hldlc=%u unpack=%d len=%u app=%u dest=%u type=%u service=%u subtype=%u\n",
               frame_no, fsize, (unsigned)framed_size, (int)rc, (unsigned)pkt->len, (unsigned)pkt->app_id,
               (unsigned)pkt->dest_id, (unsigned)pkt->type,
               (unsigned)pkt->ser_type, (unsigned)pkt->ser_subtype);
        if (rc == SATR_OK && pkt->type == TC && pkt->app_id == SYSTEM_APP_ID) {
            SAT_returnState route_rc = route_pkt(pkt);
            printf("ROUTE %d rc=%d verification=%d\n", frame_no,
                   (int)route_rc, (int)pkt->verification_state);
            verification_app(pkt);
        }
        free_pkt(pkt);
        pos += fsize;
        frame_no++;
        dump_state("after_frame");
    }
    if (pos != size) { printf("TRAILING bytes=%zu\n", size - pos); return 3; }
    if (frame_no != 3) { printf("UNEXPECTED_FRAME_COUNT=%d\n", frame_no); return 3; }

    dump_state("before_selector");
    su_mnlp_returnState sel = su_script_selector(&sleep_until_msecs);
    printf("SELECTOR rc=%d sleep=%u\n", (int)sel, (unsigned)sleep_until_msecs);
    dump_state("before_sch");
    su_mnlp_returnState sch = su_SCH(&sleep_until_msecs);
    printf("SCH rc=%d sleep=%u\n", (int)sch, (unsigned)sleep_until_msecs);
    dump_state("after_sch");
    return 0;
}
