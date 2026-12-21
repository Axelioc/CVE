/*
 * PUSFuzz / UPSat 通用 harness —— 包字节驱动，包内容一律来自 stdin。
 *
 * 用法：harness_scan_<mode> --node <app_id> < packets.bin
 *   packets.bin = 一帧或多帧原始 ECSS TC 字节串首尾相接（帧：主头 + 数据头 + 应用数据 + 0x00 + 校验），
 *                 帧长由帧内长度字段给出，与 unpack_pkt 的校验规则一致
 *   --node     = 本地节点的 APP ID，决定哪些包由本地节点处理
 *
 * 链路与飞行软件一致：
 *   obc_INIT（飞行软件自己的初始化序列）
 *     → 每帧：get_pkt → unpack_pkt → 路由（route_table.h，构建时由规则表生成）
 *            → 服务 handler（真实源码）
 *     → 每帧之后：后台消费者——脚本调度遍历（时间表解析 → 定位序列 → su_next_cmd → su_cmd_handler）、
 *                计划释放入口 cross_schedules（到期的计划内包经 route_pkt 再次进入服务 handler）
 *
 * 本地节点为 OBC 时路由调用 platform/obc/obc.c 的 route_pkt 原函数，其余节点用规则表等价分发。
 * 输出为 key=value 行，供 oracle/upsat_scan.py 解析；本文件不输出任何裁决结论。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "services.h"
#include "pkt_pool.h"
#include "service_utilities.h"
#include "obc.h"
#include "function_management_service.h"
#include "mass_storage_service.h"
#include "scheduling_service.h"
#include "su_mnlp.h"
#include "fatfs.h"
#include "adcs_manager.h"

extern SAT_returnState obc_INIT(void);
extern SAT_returnState cross_schedules(void);
extern UINT shim_file_size(const TCHAR *path);

#ifdef COV_TRACE
/* 覆盖反馈：每个新触发的控制流边输出一行 EDGE <id>（编译时加 -fsanitize-coverage=trace-pc -no-pie，
 * id 取块地址低位，非 PIE 下逐次运行稳定） */
static uintptr_t cov_tab[1 << 16];
static uint32_t cov_new;
__attribute__((no_sanitize_coverage)) void __sanitizer_cov_trace_pc(void) {
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    uint32_t h = (uint32_t)(pc >> 2) * 2654435761u;
    while (cov_tab[h & 0xFFFF]) {
        if (cov_tab[h & 0xFFFF] == pc) { return; }
        h++;
    }
    cov_tab[h & 0xFFFF] = pc;
    printf("EDGE %u\n", (unsigned)(pc & 0xFFFFFu));
    if (++cov_new % 256 == 0) { fflush(stdout); }
}
#endif

/* 路由表里的 handler（声明与 platform/obc/obc.c 中的引用一致） */
extern SAT_returnState verification_app(tc_tm_pkt *pkt);
extern SAT_returnState event_app(tc_tm_pkt *pkt);
extern SAT_returnState hk_app(tc_tm_pkt *pkt);
extern SAT_returnState time_management_app(tc_tm_pkt *pkt);
extern SAT_returnState scheduling_app(tc_tm_pkt *pkt);
extern SAT_returnState test_app(tc_tm_pkt *pkt);
extern SAT_returnState su_nmlp_app(tc_tm_pkt *pkt);

#include "route_table.h"

static void sched_tick(MS_sid sid) {
    science_unit_script_inst *s = &MNLP_data.su_scripts[(uint8_t)sid - 1];
    science_unit_script_sequence *seq = &s->seq_header;
    uint16_t tt_ptr, ss_ptr;
    SAT_returnState r;

    printf("STATE sid=%u valid_str=%u valid_logi=%u script_len=%u\n",
           (unsigned)sid, (unsigned)s->valid_str, (unsigned)s->valid_logi,
           (unsigned)s->scr_header.script_len);
    if (!(s->valid_str && s->valid_logi)) { return; }

    /* su_script_selector：有效脚本被选为运行脚本（start_time 已到期的分支） */
    MNLP_data.active_script = sid;

    /* su_SCH：从 12 字节头后逐个时间表解析，遇非法时间表继续向后找 */
    tt_ptr = SU_TT_OFFSET;
    s->tt_header.script_index = SU_SCR_TT_SNONE;
    for (uint16_t b = tt_ptr; b < SU_MAX_FILE_SIZE; b++) {
        r = polulate_next_time_table(s->file_load_buf, &s->tt_header, &tt_ptr);
        if (r == SATR_EOT) { printf("TT rc=%d ended\n", (int)r); return; }
        if (r == SATR_ERROR) { continue; }
        printf("TT rc=%d sec=%u min=%u hours=%u index=0x%02X\n", (int)r,
               (unsigned)s->tt_header.sec, (unsigned)s->tt_header.min,
               (unsigned)s->tt_header.hours, (unsigned)s->tt_header.script_index);
        break;
    }

    /* serve_tt：定位序列起点，再逐条取命令并处理 */
    ss_ptr = tt_ptr - 1;
    r = su_goto_script_seq(&ss_ptr, &s->tt_header.script_index);
    printf("GOTO rc=%d ptr=%u\n", (int)r, (unsigned)ss_ptr);
    if (r != SATR_OK) { return; }

    memset(seq, 0, sizeof(*seq));
    for (int k = 0; k < 64; k++) {
        r = su_next_cmd(s->file_load_buf, seq, &ss_ptr);
        printf("SEQ k=%d rc=%d dt=%u/%u cmd=0x%02X len=%u p0=0x%02X ptr=%u\n",
               k, (int)r, (unsigned)seq->dt_sec, (unsigned)seq->dt_min,
               (unsigned)seq->cmd_id, (unsigned)seq->len, (unsigned)seq->command[2],
               (unsigned)ss_ptr);
        if (r != SATR_OK) { return; }
        r = su_cmd_handler(seq);
        printf("DISPATCH k=%d rc=%d\n", k, (int)r);
    }
}

static SAT_returnState route_one(tc_tm_pkt *pkt, uint8_t node, int *routed) {
    for (unsigned i = 0; i < sizeof(ROUTE) / sizeof(ROUTE[0]); i++) {
        if (ROUTE[i].node == node && ROUTE[i].ser_type == pkt->ser_type) {
            *routed = 1;
            return (node == SYSTEM_APP_ID) ? route_pkt(pkt) : ROUTE[i].handler(pkt);
        }
    }
    return SATR_ERROR;
}

static void observe(void) {
    /* 观测面 1：参数落点（HAL 桩回显接收值；控制参数仅在非零时打印） */
    if (control.k_bdot || control.k_pointing[0] || control.k_pointing[1] ||
        control.sp_roll || control.sp_pitch || control.sp_yaw) {
        printf("SINK CONTROL k_bdot=%u k_pointing=%u/%u sp_roll=%d sp_pitch=%d sp_yaw=%d\n",
               (unsigned)control.k_bdot, (unsigned)control.k_pointing[0], (unsigned)control.k_pointing[1],
               control.sp_roll, control.sp_pitch, control.sp_yaw);
    }
    /* 观测面 2：脚本存储与加载状态，及其后台消费者 */
    for (unsigned i = 0; i < sizeof(SCRIPT_STORES) / sizeof(SCRIPT_STORES[0]); i++) {
        UINT fsize = shim_file_size(SCRIPT_STORES[i].path);
        if (fsize == 0 && !MNLP_data.su_scripts[(uint8_t)SCRIPT_STORES[i].sid - 1].valid_str) { continue; }
        printf("FILE sid=%u stored=%u\n", (unsigned)SCRIPT_STORES[i].sid, (unsigned)fsize);
        sched_tick(SCRIPT_STORES[i].sid);
    }
    cross_schedules();
}

int main(int argc, char **argv) {
    uint8_t node = SYSTEM_APP_ID;
    static uint8_t buf[64 * 2064];
    size_t size = 0;
    int n, k = 0;

    for (int i = 1; i + 1 < argc; i++) {
        if (!strcmp(argv[i], "--node")) { node = (uint8_t)atoi(argv[i + 1]); }
    }
    while ((n = (int)fread(buf + size, 1, sizeof(buf) - size, stdin)) > 0) { size += (size_t)n; }
    printf("INPUT node=%u size=%zu\n", (unsigned)node, size);

#ifdef COV_TRACE
    /* 覆盖反馈二进制：边记录批量冲刷，逐行无缓冲写管道的开销会盖过被测代码本身 */
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
#else
    setvbuf(stdout, NULL, _IONBF, 0);   /* 进程异常终止时已打印的观测行不丢 */
#endif

    SAT_returnState init_rc = obc_INIT();
    printf("INIT rc=%d\n", (int)init_rc);

    size_t pos = 0;
    while (pos + TC_MIN_PKT_SIZE <= size) {
        uint16_t declared = ((uint16_t)buf[pos + 4] << 8) | buf[pos + 5];
        size_t fsize = (size_t)declared + ECSS_HEADER_SIZE + 1;   /* unpack_pkt：len == size - ECSS_HEADER_SIZE - 1 */
        if (fsize > size - pos) { fsize = size - pos; }

        tc_tm_pkt *pkt = get_pkt(fsize > MAX_PKT_DATA ? MAX_PKT_EXT_DATA : MAX_PKT_DATA);
        if (!pkt) { printf("FRAME k=%d NO_PKT\n", k); break; }
        SAT_returnState r = unpack_pkt(buf + pos, pkt, (uint16_t)fsize);
        printf("FRAME k=%d UNPACK rc=%d len=%u app=%u dest=%u type=%u sub=%u\n", k, (int)r,
               (unsigned)pkt->len, (unsigned)pkt->app_id, (unsigned)pkt->dest_id,
               (unsigned)pkt->ser_type, (unsigned)pkt->ser_subtype);

        int routed = 0;
        SAT_returnState app_rc = SATR_ERROR;
        if (r == SATR_OK && pkt->type == TC && pkt->app_id == node) {
            app_rc = route_one(pkt, node, &routed);
        }
        printf("ROUTE node=%u ser_type=%u routed=%d rc=%d\n", (unsigned)node,
               (unsigned)pkt->ser_type, routed, (int)app_rc);
        free_pkt(pkt);

        observe();
        pos += fsize;
        k++;
    }
    return 0;
}
