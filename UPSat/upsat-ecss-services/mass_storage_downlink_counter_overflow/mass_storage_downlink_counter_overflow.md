### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the file-downlink path of the UPSat upsat-ecss-services mass-storage service. `mass_storage_downlinkFile()` declares the actual byte count as a two-byte `uint16_t byteswritten` and passes its address to `f_read()`, whose count parameter is `UINT *`. In this source tree `UINT` is a four-byte `unsigned int`, so a successful read writes four bytes through the two-byte stack object. An ST[15]/9 downlink command for SCHS reaches this call after opening the stored file. AddressSanitizer confirms a four-byte write at `services/mass_storage_service.c:341`.

### Vulnerability details

`services/mass_storage_service.c:306-341` — the counter declaration and `f_read()` call have incompatible widths:

```c
uint16_t byteswritten;
...
res = f_read(&fp, buf, *size, (void *)&byteswritten);
f_close(&fp);
```

`cubemx/Inc/integer.h:25` and `cubemx/Inc/ff.h` define the FatFs contract:

```c
typedef unsigned int UINT;
FRESULT f_read (FIL* fp, void* buff, UINT btr, UINT* br);
```

The explicit `(void *)` cast conceals the pointer-type mismatch from the compiler. The callee stores the number of bytes read as a 32-bit value, extending the write two bytes beyond `byteswritten`.

`services/mass_storage_service.c:841-873` — the downlink API calls `mass_storage_downlinkFile()` for the requested store and file:

```c
res = mass_storage_downlinkFile(sid, tfile, &temp_pkt->data[size + 2], &fsize);
```

`services/mass_storage_service.c:182-190` — ST[15] subtype 9 reaches this API after extracting the file number and count:

```c
    } else if(pkt->ser_subtype == TC_MS_DOWNLINK) {

        uint16_t file;

        cnv8_16(&pkt->data[1], &file);
        uint8_t num = pkt->data[3];
        for(uint8_t i = 0; i < MAX_F_RETRIES; i++) {
            if((res = mass_storage_downlink_api(pkt, sid, file, num)) != SATRF_LOCKED) { break; }
            HAL_sys_delay(1);
        }
```

For the reproduced SCHS request, `num=1` satisfies the caller's range check.

### PoC

Place the attached `poc/` contents in the source tree's `harness_scan/` directory, build that driver, and run from the source-tree root.

The attached `poc/poc_downlink_schs.bin` contains two frames for node 1: an ST[15]/14 upload of one 64-byte SCHS record to slot 0, followed by an ST[15]/9 downlink of that record. The first frame supplies a readable file; the second reaches the vulnerable read:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_downlink_schs.bin
```

### Observation

The second frame is `type=15 sub=9`. Its read produces the following stack, distinct from the upload's earlier `f_write` report:

```text
FRAME k=1 ... type=15 sub=9
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 4
    #0 in f_read harness_scan/fatfs_shim.c:90
    #1 in mass_storage_downlinkFile services/mass_storage_service.c:341
    #2 in mass_storage_downlink_api services/mass_storage_service.c:873
    #3 in mass_storage_app services/mass_storage_service.c:189
'byteswritten' (line 310) <== Memory access ... overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow harness_scan/fatfs_shim.c:90 in f_read
```

GDB after the same call shows `byteswritten=64` and the four bytes at its address as `40 00 00 00`. The count store covers four bytes, while `byteswritten` is a two-byte local object.

The following capture shows the actual replay and the diagnostic output described above.

![Four-byte count write in the file-downlink path](image/mass_storage_downlink_counter_overflow/poc_20261221.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
