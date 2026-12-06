/* PUSFuzz / UPSat 通用 harness 的 FatFs 垫片：按路径区分的内存文件，
 * 只实现 storeFile / su_load_api 触达的调用，行为照搬 FatFs 语义，不做任何额外限制。 */
#include "fatfs.h"
#include <stdio.h>
#include <string.h>

#define SHIM_MAX_FILES 16
#define SHIM_FILE_CAP  8192

struct shim_file {
    char path[64];
    uint8_t buf[SHIM_FILE_CAP];
    UINT len;
    UINT pos;
    int exists;
};
static struct shim_file files[SHIM_MAX_FILES];
static struct shim_file *open_file = NULL;   /* FatFs 的 FIL 句柄：同一时刻只串行打开一个文件 */

static struct shim_file *find(const TCHAR *path, int create) {
    for (int i = 0; i < SHIM_MAX_FILES; i++) {
        if (files[i].exists && !strncmp(files[i].path, path, sizeof(files[i].path))) { return &files[i]; }
    }
    if (!create) { return NULL; }
    for (int i = 0; i < SHIM_MAX_FILES; i++) {
        if (!files[i].exists) {
            memset(&files[i], 0, sizeof(files[i]));
            strncpy(files[i].path, path, sizeof(files[i].path) - 1);
            return &files[i];
        }
    }
    return NULL;
}

FRESULT f_mount(FATFS *fs, const TCHAR *path, BYTE opt) { (void)fs; (void)path; (void)opt; return FR_OK; }

FRESULT f_stat(const TCHAR *path, FILINFO *fno) {
    struct shim_file *f = find(path, 0);
    if (!f) { return FR_NO_FILE; }
    if (fno) { memset(fno, 0, sizeof(*fno)); fno->fsize = f->len; }
    return FR_OK;
}

FRESULT f_open(FIL *fp, const TCHAR *path, BYTE mode) {
    (void)fp;
    struct shim_file *f;
    if (mode & FA_WRITE) {
        f = find(path, 1);
        if (!f) { return FR_DENIED; }
        f->exists = 1;
        f->pos = f->len;
    } else {
        f = find(path, 0);
        if (!f) { return FR_NO_FILE; }
        f->pos = 0;
    }
    open_file = f;
#ifdef SHIM_DEBUG
    printf("SHIM f_open path=%s mode=0x%02X len=%u pos=%u\n", path, (unsigned)mode,
           (unsigned)f->len, (unsigned)f->pos);
#endif
    return FR_OK;
}

FRESULT f_write(FIL *fp, const void *buff, UINT btw, UINT *bw) {
    (void)fp;
    if (!open_file) { return FR_DISK_ERR; }
    if (open_file->pos + btw > SHIM_FILE_CAP) { btw = SHIM_FILE_CAP - open_file->pos; }
    memcpy(open_file->buf + open_file->pos, buff, btw);
    open_file->pos += btw;
    if (open_file->pos > open_file->len) { open_file->len = open_file->pos; }
    if (bw) { *bw = btw; }
#ifdef SHIM_DEBUG
    printf("SHIM f_write btw=%u pos=%u len=%u first=%02X%02X\n", (unsigned)btw,
           (unsigned)open_file->pos, (unsigned)open_file->len,
           ((const uint8_t *)buff)[0], ((const uint8_t *)buff)[1]);
#endif
    return FR_OK;
}

FRESULT f_read(FIL *fp, void *buff, UINT btr, UINT *br) {
    (void)fp;
    UINT n = 0;
    if (open_file && open_file->pos < open_file->len) {
        n = open_file->len - open_file->pos;
        if (n > btr) { n = btr; }
        memcpy(buff, open_file->buf + open_file->pos, n);
        open_file->pos += n;
    }
    if (br) { *br = n; }
    return FR_OK;
}

FRESULT f_close(FIL *fp) { (void)fp; return FR_OK; }
FRESULT f_lseek(FIL *fp, DWORD ofs) { (void)fp; (void)ofs; return FR_OK; }

/* 删除 / 枚举 / 格式化：不在本 harness 的测试路径上，统一返回未启用 */
FRESULT f_unlink(const TCHAR *path) { (void)path; return FR_NOT_ENABLED; }
FRESULT f_opendir(DIR *dp, const TCHAR *path) { (void)dp; (void)path; return FR_NOT_ENABLED; }
FRESULT f_readdir(DIR *dp, FILINFO *fno) { (void)dp; (void)fno; return FR_NOT_ENABLED; }
FRESULT f_closedir(DIR *dp) { (void)dp; return FR_NOT_ENABLED; }
FRESULT f_mkfs(const TCHAR *path, BYTE sfd, UINT au) {
    (void)path; (void)sfd; (void)au; return FR_NOT_ENABLED;
}
FRESULT f_mkdir(const TCHAR *path) { (void)path; return FR_NOT_ENABLED; }

UINT shim_file_size(const char *path) {
    struct shim_file *f = find(path, 0);
    return f ? f->len : 0;
}
