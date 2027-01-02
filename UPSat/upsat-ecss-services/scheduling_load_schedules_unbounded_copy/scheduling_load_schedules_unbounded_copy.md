### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125), Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services schedule loader. `scheduling_service_load_schedules()` reads a 16-bit TC length from record offsets 24–25 and uses it as the copy limit from the global `sche_tc_buffer` into `tc_pck.data`. It does not compare the length with the 210-byte destination slot, the 225-byte source buffer or the bytes actually read from storage, and it performs the record checksum only after the copy. A crafted schedule uploaded through ST[15]/14 and loaded by ST[11]/22 therefore causes out-of-bounds reads and writes in the global schedule arrays. At destination index 210, the write crosses from `innerd_tc_data[0]` into the next schedule slot; the reproduced run eventually stops with SIGSEGV on a source read at `scheduling_service.c:665`.

### Vulnerability details

`services/scheduling_service.c:606-688` — the record-controlled length is read at offsets 24–25 and used by the copy loop at `:664-667`:

```c
cnv8_16LE(&sche_tc_buffer[f_s], &sch_mem_pool.sc_mem_array[s].tc_pck.len);
...
uint16_t i = 0;
for(;i<sch_mem_pool.sc_mem_array[s].tc_pck.len;i++){
    sch_mem_pool.sc_mem_array[s].tc_pck.data[i] = sche_tc_buffer[f_s];
    f_s+=1;
}
```

`services/scheduling_service.h:146-155` — each stored command has a 210-byte data area, and the slots are adjacent in `innerd_tc_data`:

```c
uint8_t innerd_tc_data[SC_MAX_STORED_SCHEDULES][MAX_PKT_LEN];
```

`services/scheduling_service.c:17` — the source record buffer is 225 bytes:

```c
uint8_t sche_tc_buffer[MAX_PKT_LEN+14+1];
```

`services/mass_storage_service.c:600-631` — `mass_storage_schedule_load_api()` reads the selected SCHS record into that buffer:

```c
SAT_returnState mass_storage_schedule_load_api(MS_sid sid, uint32_t sch_number, uint8_t *buf) {

    FIL fp;
    FRESULT res;
    uint8_t path[MS_MAX_PATH];
    uint16_t size = 0;

    if(!C_ASSERT(MS_data.enabled == true) == true) { return SATR_SD_DISABLED; }
    if(!C_ASSERT( sid == SCHS) == true) { return SATR_INV_STORE_ID; }
    if(!C_ASSERT( sch_number <= 14 ) == true) { return SATR_INV_STORE_ID; }
    
    snprintf((char*)path, MS_MAX_PATH, "%s//%d", MS_SCHS, sch_number);
    
    for(uint8_t i = 0; i < MAX_F_RETRIES; i++) {
        res = f_open(&fp, (char*)path, FA_OPEN_EXISTING | FA_READ); //!= FR_OK) { MS_ERR(res);}
        if(res != FR_OK) { 
            HAL_sys_delay(1);
            continue;
        }        
        res = f_read(&fp, buf, MS_MAX_SU_FILE_SIZE, (void *)&size);
        f_close(&fp);
        if(res == FR_OK) {
            break;
        }
        HAL_sys_delay(1);
    }
    
    if(res != FR_OK)    { MS_ERR(res); }
    else if(size == 0)  { return SATR_ERROR; } 
    
    return SATR_OK;
}
```

The copy loop does not use the returned record size as a bound.

`services/scheduling_service.c:670-680` — the XOR verification:

```c
uint8_t l_chk = sche_tc_buffer[f_s];

uint8_t chk = 0;
for(uint16_t l=0;l<f_s-1;l++){
    chk = chk ^ sche_tc_buffer[l];
}

if( l_chk == chk && chk!= 0x0 ){
    sch_mem_pool.sc_mem_array[s].pos_taken = true;
    sch_mem_pool.sc_mem_array[s].enabled = true;
}
```

The XOR verification at `scheduling_service.c:670-680` runs after the payload copy, so an invalid checksum cannot prevent the out-of-bounds accesses.

### PoC

Place the attached `poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The PoC has two frames in `poc/poc_schedule_load.bin`: an ST[15]/14 upload to SCHS slot 0 with a crafted length field at record offsets 24–25, followed by an ST[11]/22 command that loads the schedules. Run both through node 1 in one instance:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_schedule_load.bin
```

The attached `poc/poc_schedule_load_ctrl.bin` uses a zero payload length and completes the same load path without the copy overflow.

### Observation

The load frame reaches `scheduling_service_load_schedules()` and AddressSanitizer reports:

```text
FRAME k=1 ... type=11 sub=22
ERROR: AddressSanitizer: SEGV ... READ memory access
    #0 in scheduling_service_load_schedules services/scheduling_service.c:665
SUMMARY: AddressSanitizer: SEGV services/scheduling_service.c:665 in scheduling_service_load_schedules
```

At the first iteration of the copy, GDB shows `i=0`, `f_s=30`, `len=23129`, source `sche_tc_buffer+30` and destination `innerd_tc_data[0]`. At `i=210`, the write to `innerd_tc_data[0][210]` has already executed, placing the byte in the adjacent `innerd_tc_data[1][0]` storage. The final SIGSEGV is a read from the advancing source pointer after it leaves the accessible source region.

The corresponding AddressSanitizer output is shown below.

![AddressSanitizer report in the schedule loader](image/scheduling_load_schedules_unbounded_copy/screenshot.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
