### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services mass-storage service. In `mass_storage_storeFile()`, the byte-count argument passed to `f_write()` is the address of a two-byte `uint16_t` stack variable cast to `void *`. FatFs declares this parameter as `UINT *`, and `UINT` is a four-byte `unsigned int` in this source tree, so the callee writes four bytes through a pointer to a two-byte object. The defect is reached from the ST[15] mass-storage service through a single `TC_MS_UPLINK` command; an accepted file upload reaches the write. AddressSanitizer reports a four-byte stack out-of-bounds write at `services/mass_storage_service.c:406`.

### Vulnerability details

`services/mass_storage_service.c:353-406` — `byteswritten` is declared as `uint16_t` and its address is passed to `f_write()`:

```c
uint16_t byteswritten;
...
res = f_write(&fp, buf, *size, (void *)&byteswritten);
```

`cubemx/Inc/ff.h` declares the count parameter as `UINT *`, and `cubemx/Inc/integer.h:25` defines `UINT` as `unsigned int`:

```c
typedef unsigned int UINT;
FRESULT f_write (FIL* fp, const void* buff, UINT btw, UINT* bw);
```

The called function stores the actual write count through `bw`. On this build that is a four-byte store into a two-byte stack object, overwriting the adjacent two bytes.

`services/mass_storage_service.c:193-200` — the ST[15] upload branch passes the command payload and length to `mass_storage_storeFile()`:

```c
} else if(pkt->ser_subtype == TC_MS_UPLINK) {
    uint16_t size = pkt->len - 3;
    uint16_t file = 0;

    cnv8_16(&pkt->data[1], &file);

    res = mass_storage_storeFile(sid, 0,&pkt->data[3], &size);
```

### PoC

Place the attached `poc/` contents in the source tree's `harness_scan/` directory, build that driver, and run the following command from the source-tree root.

The attached `poc/poc_store_schs.bin` is one ST[15]/14 upload frame carrying a 64-byte record for SCHS slot 0. The SCHS destination avoids the script automatic-load path, isolating the store-side count write. Send it to node 1:

```bash
ASAN_OPTIONS=detect_leaks=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_store_schs.bin
```

### Observation

AddressSanitizer reports the four-byte write to `byteswritten`:

```text
FRAME k=0 ... type=15 sub=14
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 4
    #0 in f_write harness_scan/fatfs_shim.c:72
    #1 in mass_storage_storeFile services/mass_storage_service.c:406
    #2 in mass_storage_app services/mass_storage_service.c:200
'byteswritten' (line 359) <== Memory access ... overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow harness_scan/fatfs_shim.c:72 in f_write
```

The `[32, 34)` object range in the full report describes this build's stack layout. The type mismatch and four-byte store are determined by the source declarations, not by that particular offset.

A representative AddressSanitizer run of the same store-side four-byte write is shown below.

![Four-byte write through the two-byte counter pointer](image/mass_storage_fatfs_counter_overflow/1796537330829.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
