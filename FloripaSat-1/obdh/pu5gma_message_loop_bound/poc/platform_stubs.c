/* Host platform model for FloripaSat's real communications command path.
 *
 * Only hardware/RTOS/MMC boundaries are implemented here.  Command decoding,
 * dispatch, key checks and state-changing handlers remain the original C.
 */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#include <FreeRTOS.h>
#include <task.h>
#include <queue.h>
#include <semphr.h>

#include "floripasat_def.h"
#include "task_queues.h"
#include "msp_internal.h"
#include "rf4463.h"
#include "link.h"
#include "ngham.h"
#include "ngham_packets.h"

volatile uint16_t P1OUT, P1DIR, P1IN, P1SEL;
volatile uint16_t P4OUT, P4DIR, P4IN, P4SEL;
volatile uint16_t P5OUT, P5DIR, P5IN, P5SEL;
volatile uint16_t P8OUT, P8DIR, P8IN, P8SEL;
volatile uint16_t UCSCTL7, SYSRSTIV;

/* Shared with harness_main.c. */
volatile uint32_t g_read_position;
volatile uint32_t g_tx_packets, g_rx_calls;
volatile uint8_t g_last_rssi = 0x5A;
volatile uint8_t g_rush_cmd;
volatile uint32_t g_rush_count;
volatile uint8_t g_eps_charge_cmd;
volatile uint32_t g_eps_charge_count;
volatile uint8_t g_ttc_cmd;
volatile uint32_t g_ttc_count;
volatile uint32_t g_radio_record_count;
volatile uint16_t g_pending_frames;
volatile uint8_t g_tx_last_payload[266];
volatile uint16_t g_tx_last_len;
volatile uint8_t g_dl_payload[220];
volatile uint16_t g_dl_len;
volatile uint32_t g_dl_count;

static int trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("SEQ_TRACE") != NULL;
    return enabled;
}
#define TRACE(...) do { if (trace_enabled()) { fprintf(stderr, "TRACE " __VA_ARGS__); fflush(stderr); } } while (0)

/* ---- FreeRTOS queues and mutexes ------------------------------------- */
typedef struct {
    uint8_t *storage;
    UBaseType_t length;
    UBaseType_t item_size;
    UBaseType_t count;
    UBaseType_t head;
    UBaseType_t tail;
    uint8_t is_mutex;
} host_queue_t;

static host_queue_t *queue_new(UBaseType_t length, UBaseType_t item_size,
                               uint8_t is_mutex) {
    host_queue_t *q = (host_queue_t *)calloc(1, sizeof(*q));
    if (!q) abort();
    q->length = length ? length : 1;
    q->item_size = item_size ? item_size : 1;
    q->storage = (uint8_t *)calloc(q->length, q->item_size);
    if (!q->storage) abort();
    q->is_mutex = is_mutex;
    if (is_mutex) q->count = 1;
    return q;
}

QueueHandle_t xQueueGenericCreate(UBaseType_t length, UBaseType_t item_size,
                                  uint8_t type) {
    return queue_new(length, item_size,
                     type == queueQUEUE_TYPE_MUTEX ||
                     type == queueQUEUE_TYPE_RECURSIVE_MUTEX);
}

QueueHandle_t xQueueCreateMutex(uint8_t type) {
    (void)type;
    return queue_new(1, 0, 1);
}

QueueHandle_t xQueueCreateCountingSemaphore(UBaseType_t max_count,
                                             UBaseType_t initial_count) {
    host_queue_t *q = queue_new(max_count, 0, 0);
    q->count = initial_count;
    return q;
}

BaseType_t xQueueGenericReset(QueueHandle_t handle, BaseType_t new_queue) {
    host_queue_t *q = (host_queue_t *)handle;
    (void)new_queue;
    if (!q) return pdFAIL;
    q->count = q->is_mutex ? 1 : 0;
    q->head = q->tail = 0;
    return pdPASS;
}

BaseType_t xQueueGenericSend(QueueHandle_t handle, const void *item,
                             TickType_t wait, BaseType_t copy_position) {
    host_queue_t *q = (host_queue_t *)handle;
    (void)wait;
    if (!q) return errQUEUE_FULL;
    if (q->is_mutex) {
        q->count = 1;
        return pdPASS;
    }
    if (copy_position == queueOVERWRITE && q->count == q->length) {
        q->tail = q->head;
    } else {
        if (q->count >= q->length) return errQUEUE_FULL;
    }
    if (item && q->item_size) {
        memcpy(q->storage + q->tail * q->item_size, item, q->item_size);
    }
    if (handle == eps_charge_queue && item) {
        g_eps_charge_cmd = *(const uint8_t *)item;
        g_eps_charge_count++;
    } else if (handle == ttc_queue && item) {
        g_ttc_cmd = *(const uint8_t *)item;
        g_ttc_count++;
    } else if (handle == command_to_payload_rush_queue && item) {
        g_rush_cmd = *(const uint8_t *)item;
        g_rush_count++;
    } else if (handle == main_radio_queue && item) {
        g_radio_record_count++;
    }
    q->tail = (q->tail + 1) % q->length;
    if (copy_position != queueOVERWRITE || q->count < q->length) q->count++;
    return pdPASS;
}

BaseType_t xQueueGenericReceive(QueueHandle_t handle, void *buffer,
                                TickType_t wait, BaseType_t just_peek) {
    host_queue_t *q = (host_queue_t *)handle;
    if (wait) TRACE("queue_recv handle=%p wait=%lu\n", (void *)handle, (unsigned long)wait);
    UBaseType_t index;
    (void)wait;
    if (!q) return pdFAIL;
    if (q->is_mutex) {
        if (!q->count) return pdFAIL;
        q->count = 0;
        return pdPASS;
    }
    if (!q->count) return errQUEUE_EMPTY;
    index = q->head;
    if (buffer && q->item_size) {
        memcpy(buffer, q->storage + index * q->item_size, q->item_size);
    }
    if (!just_peek) {
        q->head = (q->head + 1) % q->length;
        q->count--;
    }
    return pdPASS;
}

TickType_t xTaskGetTickCount(void) { return 0; }

/* Provided by harness_main.c.  The communications task is entered once per
 * input; its loop reaches this point after dispatch and yields to the input
 * driver.  Global satellite/queue state survives; task locals do not.
 */
extern jmp_buf g_main_jmp;
extern volatile int g_task_active;
void vTaskDelayUntil(TickType_t *previous, TickType_t increment) {
    (void)previous; (void)increment;
    if (g_task_active) longjmp(g_main_jmp, 1);
}
void vTaskDelete(void *task) { (void)task; }

/* ---- Store observation ----------------------------------------------- */
/* update_last_read_position is supplied by the original store_data_task.c.
 * This wrapper records its argument while calling the real implementation.
 */
void sequence_note_read_position(uint32_t position) {
    g_read_position = position;
}

/* ---- Radio boundary --------------------------------------------------- */
uint8_t rf4463_init(void) { return 1; }
bool rf4463_enter_standby_mode(void) { return true; }
bool rf4463_rx_init(void) { return true; }
void rf4463_gpio_init(void) {}
bool rf4463_clear_interrupts(void) { return true; }
bool rf4463_wait_nIRQ(void) { return g_pending_frames != 0; }
uint8_t rf4463_rx_packet(uint8_t *buf, uint8_t len) {
    (void)buf; (void)len;
    g_rx_calls++;
    g_pending_frames = 0;
    /* One symbolic radio byte is enough: ngham_Decode() supplies the whole
     * post-NGHam payload on its first invocation. */
    return 1;
}
bool rf4463_get_cmd(uint8_t cmd, uint8_t *buf, uint8_t len) {
    (void)cmd;
    if (buf && len) {
        memset(buf, 0, len);
        buf[len - 1] = g_last_rssi;
    }
    return true;
}
bool rf4463_tx_long_packet(uint8_t *packet, uint16_t len) {
    TRACE("tx len=%u\n", len);
    g_tx_packets++;
    g_tx_last_len = len;
    if (packet && len) {
        if (len > sizeof(g_tx_last_payload)) len = sizeof(g_tx_last_payload);
        memcpy((void *)g_tx_last_payload, packet, len);
    }
    return true;
}

/* ---- Injection and observation wrappers ------------------------------ */
/* Communications task calls try_to_receive() before decode.  Returning the
 * current frame here models the boundary immediately after NGHam decoding;
 * radio and NGHam are deliberately outside this harness's coverage.
 */
uint16_t sequence_inject_len;
uint8_t *sequence_inject_data;
uint16_t sequence_ngham_offset;
uint32_t sequence_decode_count;
telecommand_t sequence_last_tc;

void sequence_inject_reset(void) { sequence_ngham_offset = 0; }

telecommand_t decode_telecommand(uint8_t *raw, uint16_t len);
telecommand_t sequence_decode_telecommand(uint8_t *raw, uint16_t len) {
    sequence_decode_count++;
    sequence_last_tc = decode_telecommand(raw, len);
    return sequence_last_tc;
}

uint32_t get_last_read_pointer(void) { TRACE("last_read\n"); return 0; }
uint32_t get_last_write_pointer(void) { TRACE("last_write\n"); return 0; }
void update_last_read_position(uint32_t position) {
    TRACE("update_read_pos %lu\n", (unsigned long)position);
    g_read_position = position;
}

/* ---- Debug boundary --------------------------------------------------- */
void debug_print_event_from_module(uint8_t type, const char *module,
                                   const char *event) {
    (void)type; (void)module; (void)event;
}
void debug_print_msg(const char *msg) { (void)msg; }
void debug_print_dec(uint32_t value) { (void)value; }
void debug_print_hex(uint32_t value) { (void)value; }
void debug_new_line(void) {}

/* ---- NGHam boundary --------------------------------------------------- *
 * The harness injects the already decoded uplink payload.  Downlink encoding
 * is intentionally a recording stub: command handlers still build their real
 * pkt_pl buffers before calling these functions, but no radio framing claim
 * is made.
 */
void ngham_Init(void) {}
uint8_t ngham_Decode(uint8_t d, uint8_t *msg, uint16_t *len) {
    (void)d;
    if (sequence_inject_len && sequence_inject_data && msg && len) {
        if (sequence_ngham_offset == 0) {
            /* The task's data[] is 128 bytes; decode_telecommand then reads
             * len+8 bytes, including its historical over-read. */
            uint16_t n = sequence_inject_len;
            if (n > 128) n = 128;
            memcpy(msg, sequence_inject_data, n);
            *len = sequence_inject_len;
            sequence_ngham_offset = sequence_inject_len;
            return PKT_CONDITION_OK;
        }
    }
    sequence_ngham_offset = 0;
    if (len) *len = 0;
    return PKT_CONDITION_PREFAIL;
}
void ngham_TxPktGen(NGHam_TX_Packet *p, uint8_t *pl, uint8_t len) {
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->pl_len = len;
    if (pl && len) memcpy(p->pl, pl, len > sizeof(p->pl) ? sizeof(p->pl) : len);
    if (pl && len) {
        uint16_t n = len > sizeof(g_dl_payload) ? sizeof(g_dl_payload) : len;
        memcpy((void *)g_dl_payload, pl, n);
        g_dl_len = n;
        g_dl_count++;
    }
}
void ngham_Encode(NGHam_TX_Packet *p, uint8_t *out, uint16_t *len) {
    uint16_t n = 0;
    if (p && out && p->pl_len) {
        n = p->pl_len;
        if (n > 220) n = 220;
        /* The real task passes encoded_buf + (SYNC+PREAMBLE) to the radio.
         * Model those eight bytes so the recorded radio payload starts at
         * the FloripaSat packet ID.
         */
        memset(out, 0, NGH_SYNC_SIZE + NGH_PREAMBLE_SIZE);
        memcpy(out + NGH_SYNC_SIZE + NGH_PREAMBLE_SIZE, p->pl, n);
        n += NGH_SYNC_SIZE + NGH_PREAMBLE_SIZE;
    }
    if (len) *len = n;
}

/* ---- WDT/ADC symbols retained by msp_internal.c ---------------------- */
uint16_t adc_read(uint8_t channel) { (void)channel; return 0; }
