/* FloripaSat-1 multi-telecommand sequence harness.
 *
 * Input (stdin):
 *   - ASCII hex per line, optionally prefixed with "HEX ";
 *   - JSONL: {"frame_hex":"..."} or {"hex":"..."};
 *   - binary: little-endian uint16 length followed by exactly that many bytes,
 *             selected with --length-prefixed.
 *
 * Each input is decoded and dispatched by the original communications task
 * switch in src/communications_task.c.  There is no service return code: the
 * firmware handlers return void, so fw_rc is always "void".
 */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <setjmp.h>
#include <signal.h>

#include <FreeRTOS.h>
#include <task.h>
#include <queue.h>
#include <semphr.h>

#include "floripasat_def.h"
#include "task_queues.h"
#include "communications_task.h"
#include "msp_internal.h"

#define MAX_FRAME 256
#define MMC_SECTORS 64

jmp_buf g_main_jmp;
volatile int g_task_active;

extern volatile uint32_t g_read_position;
extern volatile uint32_t g_tx_packets;
extern volatile uint8_t g_rush_cmd;
extern volatile uint32_t g_rush_count;
extern volatile uint8_t g_eps_charge_cmd;
extern volatile uint32_t g_eps_charge_count;
extern volatile uint8_t g_ttc_cmd;
extern volatile uint32_t g_ttc_count;
extern volatile uint32_t g_radio_record_count;
extern volatile uint8_t g_tx_last_payload[266];
extern volatile uint16_t g_tx_last_len;
extern volatile uint8_t g_dl_payload[220];
extern volatile uint16_t g_dl_len;
extern volatile uint32_t g_dl_count;
extern uint16_t sequence_inject_len;
extern uint8_t *sequence_inject_data;
extern volatile uint16_t g_pending_frames;
extern uint32_t sequence_decode_count;
extern telecommand_t sequence_last_tc;
extern void sequence_inject_reset(void);

/* These queue handles are defined by the original task_queues.h as globals
 * (not extern), so exactly one translation unit must own them.
 */
static void create_queue(volatile xQueueHandle *handle, UBaseType_t len,
                         UBaseType_t size) {
    *handle = xQueueCreate(len, size);
    if (!*handle) {
        fprintf(stderr, "QUEUE_CREATE_FAILED\n");
        exit(2);
    }
}

static void init_platform_state(void) {
    create_queue(&obdh_status_queue, 5, sizeof(((data_packet_t *)0)->obdh_status));
    create_queue(&imu_queue, 5, sizeof(((data_packet_t *)0)->imu));
    create_queue(&obdh_misc_queue, 5, sizeof(((data_packet_t *)0)->obdh_misc));
    create_queue(&obdh_uptime_queue, 5, sizeof(((data_packet_t *)0)->obdh_uptime));
    create_queue(&solar_panels_queue, 5, sizeof(((data_packet_t *)0)->solar_panels_sensors));
    create_queue(&main_radio_queue, 1, sizeof(((data_packet_t *)0)->main_radio));
    create_queue(&eps_queue, 5, sizeof(eps_package_t));
    create_queue(&ttc_queue, 1, sizeof(uint8_t));
    create_queue(&tx_queue, 1, sizeof(uint8_t));
    create_queue(&payload_rush_queue, 5, sizeof(((data_packet_t *)0)->payload_rush));
    create_queue(&status_eps_queue, 1, sizeof(uint8_t));
    create_queue(&status_payload_rush_queue, 1, sizeof(uint8_t));
    create_queue(&command_to_payload_rush_queue, 5, sizeof(uint8_t));
    create_queue(&status_mem1_queue, 1, sizeof(uint8_t));
    create_queue(&status_imu_queue, 1, sizeof(uint8_t));
    create_queue(&eps_charge_queue, 1, sizeof(uint8_t));

    spi1_semaphore = xSemaphoreCreateMutex();
    i2c0_semaphore = xSemaphoreCreateMutex();
    fsp_semaphore = xSemaphoreCreateMutex();
    flash_semaphore = xSemaphoreCreateMutex();
    if (!spi1_semaphore || !i2c0_semaphore || !fsp_semaphore || !flash_semaphore) {
        fprintf(stderr, "SEMAPHORE_CREATE_FAILED\n");
        exit(2);
    }

    /* MMC model: an empty data sector has a plausible package header rather
     * than random flags.  Data-request boundaries are real; card timing is
     * not emulated.
     */
    g_read_position = 0;
}

/* ---- Flash model used by original msp_internal.c ---------------------- */
#define FLASH_BASE 0x1800u
#define FLASH_SIZE 0x200u
static uint8_t flash_model[FLASH_SIZE];

static uint32_t flash_offset(uint32_t address) {
    if (address < FLASH_BASE || address >= FLASH_BASE + FLASH_SIZE) return 0;
    return address - FLASH_BASE;
}

void flash_erase(uint32_t *addr) {
    uint32_t off = flash_offset((uint32_t)(uintptr_t)addr);
    memset(flash_model + off, 0xFF, 128);
}

uint8_t flash_read_single(uint8_t *addr) {
    return flash_model[flash_offset((uint32_t)(uintptr_t)addr)];
}

void flash_write_single(uint8_t data, uint8_t *addr) {
    flash_model[flash_offset((uint32_t)(uintptr_t)addr)] = data;
}

uint32_t flash_read_long(uint32_t *addr) {
    uint32_t off = flash_offset((uint32_t)(uintptr_t)addr);
    uint32_t value = 0;
    memcpy(&value, flash_model + off, sizeof(value));
    return value;
}

void flash_write_long(uint32_t data, uint32_t *addr) {
    uint32_t off = flash_offset((uint32_t)(uintptr_t)addr);
    memcpy(flash_model + off, &data, sizeof(data));
}

/* ---- In-memory MMC: original get_packet() remains linked -------------- */
static uint8_t mmc_model[MMC_SECTORS][512];

char mmcReadBlock(const unsigned long address, const unsigned long count,
                  unsigned char *buffer) {
    uint64_t sector = address / 512;
    uint64_t offset = address % 512;
    uint64_t left = count;
    if (!buffer) return 1;
    while (left) {
        size_t n = (size_t)(left > 512 ? 512 : left);
        if (sector < MMC_SECTORS && offset + n <= 512) {
            memcpy(buffer, mmc_model[sector] + offset, n);
        } else {
            memset(buffer, 0, n);
        }
        buffer += n;
        left -= n;
        sector++;
        offset = 0;
    }
    return 0;
}

char mmcWriteBlock(const unsigned long address, const unsigned long count,
                   unsigned char *buffer) {
    uint64_t sector = address / 512;
    uint64_t offset = address % 512;
    uint64_t left = count;
    if (!buffer) return 1;
    while (left) {
        size_t n = (size_t)(left > 512 ? 512 : left);
        if (sector < MMC_SECTORS && offset + n <= 512) {
            memcpy(mmc_model[sector] + offset, buffer, n);
        }
        buffer += n;
        left -= n;
        sector++;
        offset = 0;
    }
    return 0;
}

/* Undefined by this old firmware's header but called by store_data_task.c;
 * keep the symbol even though the task itself is not executed.
 */
unsigned long mmcReadCardSize(void) { return 0; }
uint32_t mmc_setup(void) { return 0; }

/* ---- Input helpers ---------------------------------------------------- */
static int hex_value(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *text, uint8_t *out, size_t cap, size_t *len) {
    size_t n = 0;
    int high = -1;
    while (*text) {
        int v = hex_value((unsigned char)*text++);
        if (v < 0) {
            if (isspace((unsigned char)text[-1])) continue;
            return -1;
        }
        if (high < 0) {
            high = v;
        } else {
            if (n >= cap) return -2;
            out[n++] = (uint8_t)((high << 4) | v);
            high = -1;
        }
    }
    if (high >= 0) return -1;
    *len = n;
    return 0;
}

static const char *json_hex_value(const char *line, char *buffer, size_t cap) {
    const char *p = line;
    while ((p = strchr(p, '"')) != NULL) {
        const char *key = ++p;
        const char *key_end = strchr(key, '"');
        if (!key_end) return NULL;
        size_t key_len = (size_t)(key_end - key);
        p = key_end + 1;
        while (*p && *p != ':') p++;
        if (!*p++) return NULL;
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '"') continue;
        const char *value = ++p;
        const char *value_end = strchr(value, '"');
        if (!value_end) return NULL;
        if ((key_len == 9 && !strncmp(key, "frame_hex", 9)) ||
            (key_len == 3 && !strncmp(key, "hex", 3))) {
            size_t n = (size_t)(value_end - value);
            if (n >= cap) return NULL;
            memcpy(buffer, value, n);
            buffer[n] = '\0';
            return buffer;
        }
        p = value_end + 1;
    }
    return NULL;
}

static void emit_state(size_t index, uint16_t raw_len,
                       uint32_t tx_before, uint32_t rush_before,
                       uint32_t eps_before, uint32_t ttc_before,
                       uint32_t radio_before, uint32_t dl_before,
                       uint32_t decode_before) {
    uint8_t rush = 0, eps = 0, ttc = 0;
    char rush_buf[1], eps_buf[1], ttc_buf[1];
    if (xQueuePeek(command_to_payload_rush_queue, rush_buf, 0) == pdPASS)
        rush = (uint8_t)rush_buf[0];
    if (xQueuePeek(eps_charge_queue, eps_buf, 0) == pdPASS)
        eps = (uint8_t)eps_buf[0];
    if (xQueuePeek(ttc_queue, ttc_buf, 0) == pdPASS)
        ttc = (uint8_t)ttc_buf[0];

    printf("OBS k=%zu raw_len=%u id=0x%02X data_len=%u callsign=%.7s "
           "fw_rc=void dispatch=switch decode_delta=%lu "
           "mode=0x%02X energy=%u hibernation_min=%u "
           "tx_delta=%ld tx_len=%u rush_delta=%ld rush_cmd=%u "
           "eps_delta=%ld eps_cmd=0x%02X ttc_delta=%ld ttc_cmd=0x%02X "
           "radio_delta=%ld dl_delta=%ld dl_id=0x%02X dl_len=%u read_pos=%lu\n",
           index, raw_len, sequence_last_tc.id, sequence_last_tc.data_len,
           sequence_last_tc.src_callsign,
           (unsigned long)(sequence_decode_count - decode_before),
           read_current_state(), read_current_energy_level(),
           (unsigned)get_hibernation_period_min(),
           (long)(g_tx_packets - tx_before), (unsigned)g_tx_last_len,
           (long)(g_rush_count - rush_before), rush,
           (long)(g_eps_charge_count - eps_before), eps,
           (long)(g_ttc_count - ttc_before), ttc,
           (long)(g_radio_record_count - radio_before),
           (long)(g_dl_count - dl_before),
           g_dl_len ? g_dl_payload[0] : 0, (unsigned)g_dl_len,
           (unsigned long)g_read_position);
    printf("TX k=%zu len=%u payload=", index, (unsigned)g_tx_last_len);
    for (uint16_t i = 0; i < g_tx_last_len && i < 64; i++)
        printf("%02X", g_tx_last_payload[i]);
    printf("%s\n", g_tx_last_len > 64 ? "..." : "");
    fflush(stdout);
}

static void run_one(size_t index, uint8_t *raw, size_t len) {
    static uint8_t padded[MAX_FRAME + 8];
    uint32_t decode_before = sequence_decode_count;
    uint32_t tx_before = g_tx_packets;
    uint32_t rush_before = g_rush_count;
    uint32_t eps_before = g_eps_charge_count;
    uint32_t ttc_before = g_ttc_count;
    uint32_t radio_before = g_radio_record_count;
    uint32_t dl_before = g_dl_count;

    if (len > MAX_FRAME) {
        printf("OBS k=%zu raw_len=%zu error=frame_too_large max=%d\n",
               index, len, MAX_FRAME);
        return;
    }

    /* Deterministic zero padding models bytes after the NGHam payload in the
     * task's 128-byte data[] buffer.  The original decoder still performs its
     * len-byte copy and data_len=len-8.  This is not a tight-allocation ASan
     * reproduction of decode_telecommand's packet over-read; use harness_link
     * for that finding.
     */
    memset(padded, 0, sizeof(padded));
    memcpy(padded, raw, len);
    uint8_t *decode_buffer = padded;

    printf("INPUT k=%zu len=%zu id=0x%02X\n", index, len,
           len ? raw[0] : 0);
    fflush(stdout);

    sequence_inject_data = decode_buffer;
    sequence_inject_len = (uint16_t)len;
    sequence_inject_reset();
    g_pending_frames = 1;
    sequence_last_tc.id = 0;
    sequence_last_tc.data_len = 0;

    if (setjmp(g_main_jmp) == 0) {
        g_task_active = 1;
        /* Real communications_task: try_to_receive -> decode -> switch ->
         * handler -> update_last_telecommand_status -> delay/yield.
         */
        communications_task(NULL);
        g_task_active = 0;
    } else {
        g_task_active = 0;
    }
    sequence_inject_len = 0;
    sequence_inject_data = NULL;
    g_pending_frames = 0;

    emit_state(index, (uint16_t)len, tx_before, rush_before,
               eps_before, ttc_before, radio_before, dl_before,
               decode_before);
    if (sequence_decode_count == decode_before) {
        printf("NOTE k=%zu receive=none (len<8 or injection rejected)\n", index);
    }
}

int main(int argc, char **argv) {
    int length_prefixed = 0, json_input = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--length-prefixed")) length_prefixed = 1;
        else if (!strcmp(argv[i], "--json")) json_input = 1;
        else if (!strcmp(argv[i], "--help")) {
            puts("usage: harness_sequence [--length-prefixed] [--json]");
            return 0;
        }
    }

    /* Flash starts erased-like, with a valid normal/L1 state at SEGB. */
    memset(flash_model, 0xFF, sizeof(flash_model));
    for (size_t s = 0; s < MMC_SECTORS; s++) memset(mmc_model[s], 0xFF, 512);
    /* Base package: flags=0, then fixed uptime bytes. */
    for (size_t s = 0; s < 16; s++) mmc_model[s][0] = mmc_model[s][1] = 0;

    init_platform_state();
    flash_write_single(NORMAL_OPERATION_MODE | ENERGY_L1_MODE,
                       CURRENT_STATE_ADDR_FLASH);
    flash_write_long(0, HIBERNATION_PERIOD_ADDR_FLASH);
    /* Sector 3 points at the current pointer sector (4); sectors 2 and 4
     * hold zeroed read/write positions.
     */
    uint32_t zero = 0, pointer_sector = STORE_AUXILIAR_LAST_WRITE_SECTOR;
    memcpy(mmc_model[STORE_LAST_READ_SECTOR], &zero, 4);
    memcpy(mmc_model[STORE_LAST_WRITE_SECTOR], &pointer_sector, 4);
    memcpy(mmc_model[STORE_AUXILIAR_LAST_WRITE_SECTOR], &zero, 4);
    printf("READY layer=decode+switch+handlers rtos=host-queue "
           "radio=post-ngham-inject flash=model mmc=memory "
           "payload_x=compiled-out packet_padding=zero8\n");
    fflush(stdout);

    if (length_prefixed) {
        uint8_t len_buf[2];
        size_t index = 0;
        while (fread(len_buf, 1, 2, stdin) == 2) {
            uint16_t len = (uint16_t)(len_buf[0] | (len_buf[1] << 8));
            uint8_t *raw = (uint8_t *)malloc(len ? len : 1);
            if (!raw) return 2;
            if (len && fread(raw, 1, len, stdin) != len) {
                free(raw);
                break;
            }
            run_one(index++, raw, len);
            free(raw);
        }
    } else {
        char line[4096];
        size_t index = 0;
        while (fgets(line, sizeof(line), stdin)) {
            uint8_t raw[MAX_FRAME];
            char hexbuf[2048];
            char *text = line;
            size_t len = 0;
            int rc;
            if (json_input || strchr(line, '{')) {
                if (!json_hex_value(line, hexbuf, sizeof(hexbuf))) {
                    printf("OBS k=%zu error=missing_frame_hex\n", index);
                    continue;
                }
                text = hexbuf;
            } else if (!strncmp(text, "HEX ", 4)) {
                text += 4;
            }
            rc = decode_hex(text, raw, sizeof(raw), &len);
            if (rc) {
                printf("OBS k=%zu error=invalid_hex rc=%d\n", index, rc);
                index++;
                continue;
            }
            run_one(index++, raw, len);
        }
    }
    puts("DONE");
    return 0;
}
