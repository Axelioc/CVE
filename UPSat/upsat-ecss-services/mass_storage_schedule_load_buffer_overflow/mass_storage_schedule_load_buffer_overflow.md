### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the schedule-loading API of the UPSat upsat-ecss-services mass-storage service. `mass_storage_schedule_load_api()` reads a schedule file into the caller's fixed 225-byte global buffer but passes `MS_MAX_SU_FILE_SIZE` (2048) as the read length, so `f_read()` copies the file's full size into the buffer. The file content is fully attacker-controlled: an ST[15]/14 upload command stores any supplied bytes under the scheduling-store path without content, length or format validation, and the next ST[11]/22 schedule-load command reads the stored files back slot by slot. Any stored file larger than 225 bytes overflows the global buffer during the read itself, before any record parsing — a 242-byte file writes 17 bytes past the array with attacker-chosen content. The upload frame length limit caps a single stored file at roughly 2048 bytes, i.e. about 1823 bytes of contiguous overflow. The record parsing that follows reads the same buffer with the stored length as its bound, so an overlong file additionally produces out-of-bounds reads of up to 16 bytes past the buffer.

### Vulnerability details

`services/scheduling_service.c:17` — the destination is a fixed 225-byte global array (MAX_PKT_LEN 210 plus 14 header bytes plus 1 checksum byte):

```c
uint8_t sche_tc_buffer[MAX_PKT_LEN+14+1]; /*224+1 for checksum*/
```

`services/mass_storage_service.c:600-620` — the loading API opens one stored schedule file per slot and requests a hardcoded 2048-byte read into `buf`, the caller's `sche_tc_buffer` (`services/scheduling_service.c:613`); the return path only checks `FR_OK` and a non-zero count (`:627-628`):

```c
uint16_t size = 0;
...
res = f_read(&fp, buf, MS_MAX_SU_FILE_SIZE, (void *)&size);
f_close(&fp);
```

`services/mass_storage_service.c:32` — `MS_MAX_SU_FILE_SIZE` is 2048, roughly nine times the destination size. The first slot (`s=0`) is read immediately after the upload, before any record validation.

`services/mass_storage_service.c:193-201` — the upload path: an ST[15]/14 frame with store id 13 takes the frame payload as the file content (`size = pkt->len - 3`) and `mass_storage_storeFile()` writes it unchanged to the store's slot file; the size sanity check at `:366` is commented out, so any payload within the frame limit is stored.

`services/scheduling_service.c:664-674` — the record parse that follows reads the buffer with the stored length as its bound (payload copy `:665`, verification state `:668`, checksum byte `:670`, checksum accumulation `:674`), which turns an overlong file into out-of-bounds reads on the same global buffer.

### PoC

`poc/poc_load_buffer_overflow_len210.bin` contains two frames addressed to node 1: an ST[15]/14 upload storing a 242-byte schedule record, followed by an ST[11]/22 schedule-load command. The overflow happens while the stored file is read, so no report request is needed. `poc/build_poc.py` regenerates the file and self-checks the record layout against a previously captured 32-byte record.

The stock AddressSanitizer build of this tree compiles with `-fcommon`, which leaves file-scope tentative definitions such as the victim buffer without redzones; the observation below uses a build that differs from the shipped source only by initializing the destination buffer (`uint8_t sche_tc_buffer[MAX_PKT_LEN+14+1] = {0};` — semantically neutral, the caller memsets the same 225 bytes before every load). Run from the source-tree root:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan_verify --node 1 < harness_scan/poc/poc_load_buffer_overflow_len210.bin
```

### Observation

Frame one stores the 242-byte file; frame two reaches the loading API and AddressSanitizer reports the read overflow:

```text
ERROR: AddressSanitizer: global-buffer-overflow on address 0x601c2011ef81
WRITE of size 242 at 0x601c2011ef81 thread T0
    #0 in memcpy sanitizer_common_interceptors_memintrinsics.inc:115
    #1 in f_read harness_scan/fatfs_shim.c:87
    #2 in mass_storage_schedule_load_api services/mass_storage_service.c:619
    #3 in scheduling_service_load_schedules services/scheduling_service.c:613
0x601c2011ef81 is located 0 bytes after global variable 'sche_tc_buffer'
    defined in 'services/scheduling_service.c:17:9' of size 225
SUMMARY: AddressSanitizer: global-buffer-overflow in memcpy
```

The write size equals the stored file size: the full 242-byte file is copied into the 225-byte buffer. The record parse then produces four further read reports on the same variable at `services/scheduling_service.c:665`, `:668`, `:670` and `:674` — located 0, 15 and 16 bytes after the buffer, matching the payload, verification-state and checksum-byte reads for the 210-byte stored record. On the unmodified (non-sanitized) build, a debugger after `f_read` shows the returned count of 242 and the buffer bytes at offsets 225-241 holding the file tail, including the record's marker byte and checksum byte, confirming the same write in the shipped configuration. A control replay with a 212-byte file (record length 180) stores and loads without any sanitizer report.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
