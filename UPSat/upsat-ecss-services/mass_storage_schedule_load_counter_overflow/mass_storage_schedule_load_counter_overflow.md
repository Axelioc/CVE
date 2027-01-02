### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the schedule-loading API of the UPSat upsat-ecss-services mass-storage service. `mass_storage_schedule_load_api()` stores the actual read length in a two-byte `uint16_t size` but passes its address to `f_read()` as `UINT *`. Since `UINT` is a four-byte `unsigned int` in this source tree, the callee's count write extends beyond the local variable. An ST[11]/22 schedule-load command reaches the API for SCHS slot 0 after opening the record. A zero-length inner TC record isolates this type mismatch from later record parsing; AddressSanitizer still reports the four-byte write at `services/mass_storage_service.c:619`, while the load completes without the later copy fault.

### Vulnerability details

`services/mass_storage_service.c:600-620` — the size variable and read call use different integer widths:

```c
uint16_t size = 0;
...
res = f_read(&fp, buf, MS_MAX_SU_FILE_SIZE, (void *)&size);
f_close(&fp);
```

`cubemx/Inc/integer.h:25` defines `UINT` as `unsigned int`, and `cubemx/Inc/ff.h` declares `f_read()` as:

```c
FRESULT f_read (FIL* fp, void* buff, UINT btr, UINT* br);
```

`services/scheduling_service.c:149-150` — ST[11] subtype 22 calls `scheduling_service_load_schedules()`:

```c
        case SCHS_LOAD_SCHEDULES: /*Load TCs from permanent storage*/
            exec_state = scheduling_service_load_schedules();
```

`services/scheduling_service.c:606-615` — the loader calls `mass_storage_schedule_load_api()` for each stored schedule:

```c
SAT_returnState scheduling_service_load_schedules(){

    SAT_returnState state = SATR_ERROR;
    
    for(uint8_t s=0;s<SC_MAX_STORED_SCHEDULES;s++){

        memset(sche_tc_buffer,0x00,MAX_PKT_LEN+14+1);
        state = mass_storage_schedule_load_api(SCHS, s, sche_tc_buffer);

        if( state == SATR_OK){
```

The first record, `s=0`, reaches `:619` after the file opens and before any record-length validation in the caller.

### PoC

Place the attached `poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `poc/poc_schedule_zero.bin` contains two frames for node 1: an ST[15]/14 upload of a 64-byte SCHS record whose inner TC length is zero, followed by an ST[11]/22 schedule-load command. The zero length prevents the later payload-copy loop from running, isolating the `f_read` count write:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_schedule_zero.bin
```

### Observation

The schedule-load frame reaches `:619`, and AddressSanitizer reports:

```text
FRAME k=1 ... type=11 sub=22
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 4
    #0 in f_read harness_scan/fatfs_shim.c:90
    #1 in mass_storage_schedule_load_api services/mass_storage_service.c:619
    #2 in scheduling_service_load_schedules services/scheduling_service.c:613
    #3 in scheduling_app services/scheduling_service.c:150
'size' (line 605) <== Memory access ... overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow harness_scan/fatfs_shim.c:90 in f_read
```

This isolated replay returns normally after both frames, with no report at `scheduling_service.c:665` and no SIGSEGV. GDB after `f_read` shows `size=64` and the four bytes `40 00 00 00` at its address, confirming the 32-bit write through the two-byte variable's address.

The following capture shows the actual replay and the diagnostic output described above.

![Four-byte count write during schedule loading](image/mass_storage_schedule_load_counter_overflow/poc_20261221.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
