#include "fatfs.h"
#include <string.h>

/* 单文件内存版 FatFs 垫片：只实现本 harness 触达的 5 个调用。 */
static uint8_t g_buf[65536];
static UINT g_len = 0;
static int g_exists = 0;
static UINT g_pos = 0;

FRESULT f_stat(const TCHAR *path, FILINFO *fno) {
    (void)path;
    if (!g_exists) { return FR_NO_FILE; }
    if (fno) { memset(fno, 0, sizeof(*fno)); fno->fsize = g_len; }
    return FR_OK;
}

FRESULT f_open(FIL *fp, const TCHAR *path, BYTE mode) {
    (void)fp; (void)path;
    if (mode & FA_WRITE) {
        if (!g_exists) { g_len = 0; g_exists = 1; }
        g_pos = g_len;
        return FR_OK;
    }
    if (!g_exists) { return FR_NO_FILE; }
    g_pos = 0;
    return FR_OK;
}

FRESULT f_write(FIL *fp, const void *buff, UINT btw, UINT *bw) {
    (void)fp;
    if (!g_exists) { return FR_DISK_ERR; }
    if (g_pos + btw > sizeof(g_buf)) { btw = sizeof(g_buf) - g_pos; }
    memcpy(g_buf + g_pos, buff, btw);
    g_pos += btw;
    if (g_pos > g_len) { g_len = g_pos; }
    if (bw) { *bw = btw; }
    return FR_OK;
}

FRESULT f_read(FIL *fp, void *buff, UINT btr, UINT *br) {
    (void)fp;
    UINT n = 0;
    if (g_pos < g_len) {
        n = g_len - g_pos;
        if (n > btr) { n = btr; }
        memcpy(buff, g_buf + g_pos, n);
        g_pos += n;
    }
    if (br) { *br = n; }
    return FR_OK;
}

FRESULT f_close(FIL *fp) { (void)fp; return FR_OK; }

FRESULT f_lseek(FIL *fp, DWORD ofs) { (void)fp; g_pos = (UINT)ofs; return FR_OK; }

/* 测试用重置/窥视 */
void shim_reset(void) { g_len = 0; g_exists = 0; g_pos = 0; }
UINT shim_len(void) { return g_len; }
