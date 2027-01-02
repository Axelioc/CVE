### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : NULL Pointer Dereference (CWE-476)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services mass-storage delete handler. `mass_storage_delete_api()` accepts `sid == FOTOS`, but initializes `head` and `tail` to null and assigns them only for the four log stores. For any mode other than `DELETE_ALL`, the function evaluates `uint16_t files_num = *head - *tail` before checking whether the pointers are valid. A single ST[15]/11 FOTOS delete command with `mode=1` and `to=0` reaches this read. AddressSanitizer reports a zero-address read and SIGSEGV at `services/mass_storage_service.c:924`.

### Vulnerability details

`services/mass_storage_service.c:902-930` — FOTOS is accepted by the assertion but omitted from the pointer-assignment chain:

```c
SAT_returnState mass_storage_delete_api(MS_sid sid, uint16_t to, MS_mode mode) {

    uint16_t *head = 0;
    uint16_t *tail = 0;

    if(!C_ASSERT(sid == SU_LOG || \
                 sid == WOD_LOG || \
                 sid == EXT_WOD_LOG || \
                 sid == EVENT_LOG || \
                 sid == FOTOS) == true) { return 0; }
    if(!C_ASSERT(to < MS_MAX_FILES) == true)  { return 0; }

    if(sid == SU_LOG)           { head = obc_data.fs_su_head;  tail = obc_data.fs_su_tail; }
    else if(sid == WOD_LOG)     { head = obc_data.fs_wod_head; tail = obc_data.fs_wod_tail; }
    else if(sid == EXT_WOD_LOG) { head = obc_data.fs_ext_head; tail = obc_data.fs_ext_tail; }
    else if(sid == EVENT_LOG)   { head = obc_data.fs_ev_head;  tail = obc_data.fs_ev_tail; }

    if(mode == DELETE_ALL) {
        *head = 1;
        *tail = 1;
    } else {
        uint16_t files_num = *head - *tail;
```

The dereference occurs before the later `to <= files_num` assertion, so `to=0` does not avoid it. No existing photo or nonzero deletion count is required.

`services/mass_storage_service.c:127-163` — the ST[15] delete branch extracts `sid`, `to` and `mode` from the command payload and calls `mass_storage_delete_api()`:

```c
    } else if(pkt->ser_subtype == TC_MS_DELETE) {

        trace_MS_DEL_START();

        uint16_t to;
        MS_mode mode;
        mode = pkt->data[1];

        if(sid <= SU_SCRIPT_7) {

            for(uint8_t i = 0; i < MAX_F_RETRIES; i++) {
                if((res = mass_storage_delete_su_scr(sid)) != SATRF_LOCKED) { break; }
                HAL_sys_delay(1);
            }

        } else if(mode == HARD_DELETE) {

            if(sid == SRAM) {
                res = sram_hard_delete();
            } else {
                for(uint8_t i = 0; i < MAX_F_RETRIES; i++) {
                    if((res = mass_storage_hard_delete(sid)) != SATRF_LOCKED) { break; }
                    HAL_sys_delay(1);
                }
            }
        } else if(mode == FATFS_RESET) {

            res = mass_storage_FATFS_RESET();

        } else {


            cnv8_16(&pkt->data[2], &to);

            res = mass_storage_delete_api(sid, to, mode);

        }
```

`FOTOS` is 12, and the reproduced mode value 1 is not `DELETE_ALL` (7).

### PoC

Place the attached `poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `poc/poc_delete_fotos.bin` is one ST[15]/11 frame with payload `sid=12`, `mode=1`, `to=0`. Send it to node 1:

```bash
ASAN_OPTIONS=detect_leaks=0 ./harness_scan_asan --node 1 < harness_scan/poc_delete_fotos.bin
```

Changing only the SID byte from 12 (`FOTOS`) to 11 (`EVENT_LOG`), recomputing the packet checksum and leaving the other fields unchanged produces a normal successful return.

### Observation

The command is accepted and reaches the delete API:

```text
FRAME k=0 ... type=15 sub=11
ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
The signal is caused by a READ memory access.
    #0 in mass_storage_delete_api services/mass_storage_service.c:924
SUMMARY: AddressSanitizer: SEGV services/mass_storage_service.c:924 in mass_storage_delete_api
```

The null-pointer read occurs at `files_num = *head - *tail` in the FOTOS delete branch.

The corresponding zero-address read is shown below.

![Zero-address read in the FOTOS delete path](image/mass_storage_delete_null_pointer/screenshot.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
