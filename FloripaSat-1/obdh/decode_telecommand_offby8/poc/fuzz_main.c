// FloripaSat-1 AFL++ 驱动：输入文件 = 原始上行包（含 8 字节命令头）
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <link.h>

uint32_t get_last_read_pointer(void)  { return 0; }
uint32_t get_last_write_pointer(void) { return 0; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <input>\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n < 8 || n > 4096) { fclose(f); return 0; }
    uint8_t *buf = malloc((size_t)n);
    fread(buf, 1, (size_t)n, f); fclose(f);
    telecommand_t tc = decode_telecommand(buf, (uint16_t)n);
    volatile uint32_t sink = tc.id + tc.data_len;
    (void)sink;
    free(buf);
    return 0;
}
