### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services mass-storage service. In `mass_storage_storeFile()`, the byte-count argument passed to the FatFs function `f_write()` is the address of a two-byte `uint16_t` stack variable cast to `void *`. FatFs declares the argument as `UINT *`, and `UINT` is a four-byte `unsigned int` in this tree, as defined in `cubemx/Inc/integer.h`, so the callee stores four bytes through a pointer to a two-byte object and writes two bytes past its end. The defect is reached from the ST[15] mass-storage service with a single `TC_MS_UPLINK` telecommand: the store path reports whenever the file is written. No malformed content is required; an upload that is accepted by the service triggers the write.

### Vulnerability details

`services/mass_storage_service.c:359` and `:406` — `mass_storage_storeFile()` declares a two-byte counter and passes its address to `f_write()`, whose last parameter is `UINT *`:

```c
    uint16_t byteswritten;                                   /* line 359 */
    ...
    res = f_write(&fp, buf, *size, (void *)&byteswritten);   /* line 406 */
```

`cubemx/Inc/ff.h` declares the count parameter as a pointer to `UINT`, and `cubemx/Inc/integer.h:25` defines `UINT` as `unsigned int` (four bytes), so the callee stores four bytes through a pointer to a two-byte object:

```c
typedef unsigned int UINT;                                                   /* integer.h:25 */
FRESULT f_write (FIL* fp, const void* buff, UINT btw, UINT* bw);
```

`services/mass_storage_service.c:193-200` — the ST[15] upload branch hands the telecommand payload to `mass_storage_storeFile()`:

```c
    } else if(pkt->ser_subtype == TC_MS_UPLINK) {
        uint16_t size = pkt->len - 3;
        uint16_t file = 0;

        cnv8_16(&pkt->data[1], &file);

        res = mass_storage_storeFile(sid, 0,&pkt->data[3], &size);
```

The same defect is present at three more call sites in the same file: `mass_storage_su_load_api()` (`services/mass_storage_service.c:548`, `f_read` at `:569`), `mass_storage_downlinkFile()` (`:310`, `f_read` at `:341`), and `mass_storage_schedule_load_api()` (`:605`, `f_read` at `:619`). Each passes the address of a two-byte `uint16_t` counter to a FatFs function whose count parameter is `UINT *`. This report verifies the `:406` call site; the others are the same defect.

In the harness, `f_write()` is provided by the attached `poc/fatfs_shim.c`, an in-memory FatFs shim that stores the count through its `UINT *` parameter as the prototype requires (excerpt):

```c
FRESULT f_write(FIL *fp, const void *buff, UINT btw, UINT *bw) {
    ...
    if (bw) { *bw = btw; }
    return FR_OK;
}
```

The FatFs implementation file (`ff.c`) is not part of the ECSS services repository, but it is present in the OBC repository at `cubeMX/obc/Middlewares/Third_Party/FatFs/src/ff.c:2759-2784`. The real `f_write` sets `*bw = 0` on entry and accumulates `*bw` in its write loop, confirming that four bytes are written through the `UINT *` parameter. The defect therefore comes from the target code's type mismatch, not from the harness shim.

### PoC

Environment: Ubuntu host with gcc and AddressSanitizer; the UPSat upsat-ecss-services source tree together with the CubeMX tree that provides the `cubemx/Inc` and FreeRTOS headers. The harness compiles the real `services/`, `core/` and `platform/` sources with stubs; the attached `poc/stubs_scan.c` holds the HAL/FreeRTOS stubs, the attached `poc/fatfs_shim.c` is an in-memory FatFs shim, and the headers under `poc/include/` provide the ADCS/sgp4 headers. Copy the attached files into `harness_scan/` of the source tree so the relative include paths resolve.

Build and run:

```bash
cd <path-to-upsat-source-tree>                                                
bash harness_scan/build_scan.sh                                               # expect BUILD_RC(asan)=0 and BUILD_RC(plain)=0
xxd -r -p harness_scan/poc_store_counter.hex > /tmp/poc.bin                   # one ST[15] TC_MS_UPLINK frame: 64 bytes uploaded to SU_SCRIPT_1
ASAN_OPTIONS=detect_leaks=0 ./harness_scan/harness_scan_asan --node 1 < /tmp/poc.bin # report at mass_storage_service.c:406
```

`harness_scan/build_scan.sh`, attached as `poc/build_scan.sh`, compiles `harness_scan/harness_scan.c`, `harness_scan/stubs_scan.c` and `harness_scan/fatfs_shim.c` together with the real target sources under `core/`, `services/` and `platform/`, and creates the `ecss_services` include symlink the ADCS headers expect. The PoC frame is attached as `harness_scan/poc_store_counter.hex`.

The harness reads one or more raw ECSS telecommand frames from stdin, runs the real `unpack_pkt` verification, dispatches each frame through the routing table generated from the rule table, and calls the real service handlers; after each frame it runs the background consumers. It prints key=value observation lines only. The complete source is attached as `poc/harness_scan.c`.

AddressSanitizer reports a four-byte stack-buffer-overflow write to the two-byte `byteswritten` in `mass_storage_storeFile` (`services/mass_storage_service.c:406`, object `[32, 34) 'byteswritten'`). The `[32, 34)` object offset is the stack layout of the harness build and must not be read as the target firmware's layout; the type mismatch and the four-byte write do not depend on that offset.

### Observation

The screenshot shows the run command and the AddressSanitizer report it produced:

![1796537330829](image/mass_storage_fatfs_counter_overflow/1796537330829.png)

The screenshot shows AddressSanitizer reporting a four-byte stack-buffer-overflow write to the two-byte `byteswritten` variable in `mass_storage_storeFile`, reached from the real `mass_storage_app` telecommand handler. The object offset shown is the harness build's stack layout, not the target firmware's.

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
