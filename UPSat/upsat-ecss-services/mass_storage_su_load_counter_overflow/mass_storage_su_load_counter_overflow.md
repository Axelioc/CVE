### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the script-loading path of the UPSat upsat-ecss-services mass-storage service. `mass_storage_su_load_api()` declares the file-size variable as `uint16_t size` and passes its address to `f_read()` as `UINT *`. Because `UINT` is four bytes in this source tree, the read-count write extends two bytes beyond the local variable. A successful ST[15]/14 script upload triggers `handle_script_upload()`, which immediately reloads the script and reaches `services/mass_storage_service.c:569`. AddressSanitizer confirms a four-byte stack out-of-bounds write at that statement during this automatic load.

### Vulnerability details

`services/mass_storage_service.c:543-569` — the script loader uses a two-byte size variable with the four-byte FatFs output contract:

```c
uint16_t size = 0;
...
res = f_read(&fp, buf, MS_MAX_SU_FILE_SIZE, (void *)&size);
f_close(&fp);
```

`cubemx/Inc/integer.h:25` defines `UINT` as `unsigned int`, and `cubemx/Inc/ff.h` declares:

```c
FRESULT f_read (FIL* fp, void* buff, UINT btr, UINT* br);
```

`services/mass_storage_service.c:585-595` — the script-length and Fletcher checks:

```c
if(!C_ASSERT(size == script_len) == true) { return SATR_ERROR; } 

uint16_t sum1 = 0;
uint16_t sum2 = 0;

for(uint16_t i = 0; i < size; i++) {
    sum1 = (sum1 + buf[i]) % 255; 
    sum2 = (sum2 + sum1) % 255;
}

if(!C_ASSERT(((sum2 << 8) | sum1) == 0) == true)  { return SATR_CRC_ERROR; }
```

The script-length and Fletcher checks at `mass_storage_service.c:585-595` run after this `f_read()`, so they cannot prevent the oversized count write.

`core/su_mnlp.c:307-313` — script loading calls the mass-storage API with the active script's `file_load_buf`:

```c
res = mass_storage_su_load_api( sid, MNLP_data.su_scripts[(uint8_t) sid - 1].file_load_buf);
```

`core/su_mnlp.c:833-844` — the upload handler reloads the uploaded script:

```c
SAT_returnState handle_script_upload(MS_sid sid){

    if(MNLP_data.active_script == sid ){
        /*if the active script is being updated, requires special handling*/
        if( MNLP_data.su_state == SU_POWERED_ON){
            su_power_ctrl(P_OFF);
            MNLP_data.su_timed_out = (uint8_t) true; /*to break any pending execution*/
            MNLP_data.su_state = SU_POWERED_OFF;
        }
    }

    return su_load_specific_script(sid);
}
```

`services/mass_storage_service.c:417` — after a successful store, `mass_storage_storeFile()` invokes that handler for the script stores:

```c
if(sid <= SU_SCRIPT_7) { handle_script_upload(sid); }
```

After storing a script, the upload handler invokes `handle_script_upload(sid)`, which calls `su_load_specific_script(sid)`. Thus the same upload command reaches `:569` independently of any later scheduler action.

### PoC

Place the attached `poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `poc/poc_su_load.bin` is one ST[15]/14 upload to SU_SCRIPT_1. Send it to node 1:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_su_load.bin
```

The upload also produces the separate store-side `f_write` report at `:406`; the evidence specific to this report is the later `f_read` frame at `:569`.

### Observation

During automatic script reload, AddressSanitizer reports:

```text
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 4
    #0 in f_read harness_scan/fatfs_shim.c:90
    #1 in mass_storage_su_load_api services/mass_storage_service.c:569
    #2 in su_load_specific_script core/su_mnlp.c:313
    #3 in handle_script_upload core/su_mnlp.c:844
    #4 in mass_storage_storeFile services/mass_storage_service.c:417
'size' (line 548) <== Memory access ... overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow harness_scan/fatfs_shim.c:90 in f_read
```

GDB after the read shows `size=285` and the four bytes beginning at its address as `1d 01 00 00`. The four-byte count therefore overwrites the two bytes adjacent to the 16-bit variable. No scheduler or script-execution step is needed for this load-side write.

The following capture shows the actual replay and the diagnostic output described above.

![Four-byte count write during script loading](image/mass_storage_su_load_counter_overflow/poc_20261221.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
