// FloripaSat-1 OBDH 链路层 harness：复现 decode_telecommand 的 off-by-8 越界读
// 真实函数：obdh/firmware/util/link.c:34 decode_telecommand()
// 缺陷：循环上界用整包长度 len，而非载荷长度 len-8。
//   for(i=0; i<len; i++) telecommand.data[i] = raw_package[i+8];
// 结果：(1) 读 raw_package[8 .. len+7]，越过包尾 8 字节；
//       (2) data_len=len-8，但 data[] 实际写入 len 字节，载荷尾部混入 8 字节包外数据。
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <link.h>

// mem.c 的指针接口（calculate_read_position 用，本 harness 不触发，仅满足链接）
uint32_t get_last_read_pointer(void)  { return 0; }
uint32_t get_last_write_pointer(void) { return 0; }

int main(int argc, char **argv) {
    uint16_t len = (argc > 1) ? (uint16_t)atoi(argv[1]) : 32;
    if (len < 8) len = 8;

    // 精确分配 len 字节，使 ASan 能标记包尾红区
    uint8_t *raw = (uint8_t *)malloc(len);
    memset(raw, 0x41, len);
    raw[0] = 0x2A;                       // 任意命令 ID
    memcpy(raw + 1, "PU5GMA", 6);        // 源呼号 7 字节

    telecommand_t tc = decode_telecommand(raw, len);

    printf("[harness] len=%u -> id=0x%02X callsign=%.7s data_len=%u\n",
           len, tc.id, tc.src_callsign, tc.data_len);
    printf("[harness] expected payload bytes = %u, actually written = %u (bug)\n",
           len - 8, len);
    printf("[harness] last 8 payload bytes come from beyond the packet:\n    ");
    for (int i = len - 8; i < len; i++) printf("%02X ", tc.data[i]);
    printf("\n");
    free(raw);
    return 0;
}
