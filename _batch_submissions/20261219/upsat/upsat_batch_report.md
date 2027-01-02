### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Entries : 10 independent vulnerability entries

### Batch Summary

This batch contains 10 independent vulnerabilities in the UPSat upsat-ecss-services firmware at master commit 616003e. They affect script parsing and scheduling, mass-storage and FatFs count handling, schedule loading, housekeeping reports, and ADCS command validation. The individual defects and their directly observed consequences are summarized below.

UPSAT-01: su_next_cmd() copies script parameters into the 255-byte command array without checking that the parameter length fits the space remaining after its two-byte header. Parameter lengths 254 and 255 cause one and two out-of-bounds writes; for length 255 they alias file_load_buf[0] and file_load_buf[1], and the following UART request has length 257. Reaching the scheduler requires a valid uploaded script, an empty selected script slot, scheduler activation and a due timetable entry.

UPSAT-02: mass_storage_downlinkFile() passes a two-byte uint16_t read-count variable to f_read() through a UINT pointer, although UINT is four bytes. The downlink path therefore writes two bytes beyond that local variable, as confirmed at mass_storage_service.c:341.

UPSAT-03: mass_storage_su_load_api() has the same count-pointer type mismatch during automatic reload after an ST[15]/14 script upload. The f_read() call at mass_storage_service.c:569 writes four bytes through a two-byte stack object.

UPSAT-04: mass_storage_schedule_load_api() passes a two-byte read-length variable to f_read() as UINT pointer. An ST[11]/22 schedule load reaches the four-byte count write at mass_storage_service.c:619; an isolated zero-length inner record separates this defect from later schedule parsing.

UPSAT-05: su_goto_script_seq() scans for the OBC end marker at core/su_mnlp.c:576 without bounding the search by the loaded script size. A checksum-valid active script lacking that marker causes an out-of-bounds read beyond file_load_buf during timetable execution; the reproduced run terminates with SIGSEGV on that read.

UPSAT-06: scheduling_service_load_schedules() trusts a 16-bit record length from offsets 24-25 as the copy limit into tc_pck.data, without checking the 210-byte destination slot, the 225-byte source buffer or the bytes actually read. A crafted schedule causes out-of-bounds reads and writes; destination index 210 crosses into the next schedule slot, and the reproduced run ends with SIGSEGV on a source read at scheduling_service.c:665.

UPSAT-07: su_nmlp_app() uses an 8-bit index with spacket->len as the copy bound for ST[18]/4 data. At lengths 256 and 257 the index wraps instead of terminating, producing repeated boundary writes at core/su_mnlp.c:64; the uninstrumented handler does not return within the observation window.

UPSAT-08: mass_storage_delete_api() accepts FOTOS but leaves the head and tail pointers null for that store. A non-DELETE_ALL ST[15]/11 delete command evaluates *head and *tail before validation, causing a zero-address read and SIGSEGV at mass_storage_service.c:924.

UPSAT-09: ST[3]/21 housekeeping reporting with subsystem 5 copies 146 bytes from ext_wod_buffer offset 51. The source array has 196 valid indices, so the range 51-196 reads one byte beyond its end. The byte is written to pkt->data[196], and the response length becomes 197.

UPSAT-10: The ADCS_CTRL_GAIN and ADCS_SET_POINT SET_VAL branches decode three 16-bit values and store them directly in the global control structure without range or reasonableness checks. A single ST[8] command updates the selected gains or set-points with arbitrary 16-bit values.

### Entry index

| Entry | Vulnerability | Standalone report |
|---|---|---|
| UPSAT-01 | Script command parameter copy passes the array boundary | `entries/UPSAT-01_su_mnlp_command_length_overflow/entry.md` |
| UPSAT-02 | File-downlink FatFs count pointer type mismatch | `entries/UPSAT-02_mass_storage_downlink_counter_overflow/entry.md` |
| UPSAT-03 | Script-load FatFs count pointer type mismatch | `entries/UPSAT-03_mass_storage_su_load_counter_overflow/entry.md` |
| UPSAT-04 | Schedule-load FatFs count pointer type mismatch | `entries/UPSAT-04_mass_storage_schedule_load_counter_overflow/entry.md` |
| UPSAT-05 | OBC end-marker scan lacks a script-length bound | `entries/UPSAT-05_su_mnlp_obc_sequence_scan/entry.md` |
| UPSAT-06 | Schedule record length is copied without a destination bound | `entries/UPSAT-06_scheduling_load_schedules_unbounded_copy/entry.md` |
| UPSAT-07 | ST[18] payload copy uses a wrapping 8-bit index | `entries/UPSAT-07_su_mnlp_app_command_copy_overrun/entry.md` |
| UPSAT-08 | FOTOS delete dereferences uninitialized list pointers | `entries/UPSAT-08_mass_storage_delete_null_pointer/entry.md` |
| UPSAT-09 | Extended WOD copy reads one byte beyond the source buffer | `entries/UPSAT-09_housekeeping_ext_wod_oob_read/entry.md` |
| UPSAT-10 | ADCS gain and setpoint writes lack range validation | `entries/UPSAT-10_adcs_control_gain_no_range_check/entry.md` |

### UPSAT-01 — Script command parameter copy passes the array boundary

Standalone entry and attachments: `entries/UPSAT-01_su_mnlp_command_length_overflow/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

#### Description

A vulnerability was identified in the UPSat upsat-ecss-services science-unit script parser. `su_next_cmd()` copies a script command into `command[i + 2]` using the script-controlled parameter length as the loop bound, although `command` has 255 elements and its first two elements already store the command identifier and length. A parameter length of 254 writes 1 element past the array, and a length of 255 writes 2 elements past it. In `science_unit_script_inst`, `seq_header.command` is immediately followed by `file_load_buf`, so the two out-of-bounds stores for length 255 alias `file_load_buf[0]` and `file_load_buf[1]` with the final two parameter bytes. For a `SU_SCI` command, `su_cmd_handler()` then calls `HAL_su_uart_tx(cmd->command, cmd->len + 2)`, requesting a 257-byte transfer.

#### Vulnerability details

`core/su_mnlp.h:166-183` defines the sequence header and its 255-byte command array. The first bytes are assigned by the parser before the parameter copy:

```c
uint8_t dt_sec;
uint8_t dt_min;
uint8_t cmd_id;
uint8_t len;
uint8_t seq_cnt;
...
uint8_t command[255];
```

`core/su_mnlp.c:703-718` reads `cmd_id` and `len` from the script, stores them in `command[0]` and `command[1]`, and then performs the parameter copy without comparing `len` with `sizeof(command) - 2`:

```c
script_sequence->cmd_id = file_buffer[(*ss_pointer)++];
script_sequence->command[0] = script_sequence->cmd_id;
script_sequence->len = file_buffer[(*ss_pointer)++];
script_sequence->command[1] = script_sequence->len;

for(uint8_t i = 0; i < script_sequence->len; i++) {
    script_sequence->command[i+2] = file_buffer[(*ss_pointer)++];
}
```

`core/su_mnlp.c:720-736` — the subsequent field checks:

```c
if(!C_ASSERT(script_sequence->dt_sec < 59) == true) { return SATR_ERROR; }
if(!C_ASSERT(script_sequence->dt_min < 59) == true) { return SATR_ERROR; }
if(!C_ASSERT(script_sequence->cmd_id == SU_OBC_SU_ON_CMD_ID || \
             script_sequence->cmd_id == SU_OBC_SU_OFF_CMD_ID || \
             ...
             script_sequence->cmd_id == SU_OBC_EOT_CMD_ID) == true) { return SATR_ERROR; }
```

The valid array indices are 0–254, so the parameter area has room for 253 bytes. With `len = 254`, the last write is `command[255]`. With `len = 255`, the loop runs for `i = 0..254`; its final two writes are `command[255]` and `command[256]`. These field checks do not impose a length bound.

`core/su_mnlp.h:185-193` places the script load buffer directly after the sequence header:

```c
science_unit_script_header scr_header;
science_unit_script_time_table tt_header;
science_unit_script_sequence seq_header;
uint8_t file_load_buf[SU_MAX_FILE_SIZE];
```

The resulting layout offset from `command` to `file_load_buf` is 255 bytes. Thus `command[255]` and `command[256]` occupy `file_load_buf[0]` and `file_load_buf[1]`.

`core/su_mnlp.c:514-550` and `:698-739` — after a script is selected, `su_SCH()` reaches `serve_tt()`, which calls `su_next_cmd()` for the current timetable entry. `core/su_mnlp.c:645-650` then dispatches a non-OBC command through the science-unit UART:

```c
else{ HAL_su_uart_tx(cmd->command, cmd->len + 2); } /*send to mnlp*/
```

The script reaches this path through ST[15]/14 upload. The loader accepts the attached 285-byte script after its length and Fletcher checks, and `su_load_specific_script()` marks it structurally and logically valid. Two preceding ST[18]/18 management commands enable the service scheduler and select script 1 as the active/last script; the timetable entry must be due when `su_SCH()` runs. An existing script in slot 1 must be absent or removed before upload because the store operation does not overwrite an occupied script slot.

#### PoC

The attached `entries/UPSAT-01_su_mnlp_command_length_overflow/poc/inputs/len255_tu.seq.bin` is a 328-byte sequence containing the two management frames and the ST[15]/14 upload frame. Send the three frames in order to the same OBC instance and run the scheduler after the upload, with the timetable entry due. The attached `entries/UPSAT-01_su_mnlp_command_length_overflow/poc/replay_su_next_cmd.c` performs the ECSS framing, parsing, routing and production scheduler calls; `entries/UPSAT-01_su_mnlp_command_length_overflow/poc/build_replay.sh` builds it against the UPSat source tree — pass the source tree root as its first argument, or set the `UPSAT_ROOT` environment variable.

From the directory containing `replay_su_next_cmd`:

```bash
./replay_su_next_cmd inputs/len255_tu.seq.bin
```

The value-control sequence `entries/UPSAT-01_su_mnlp_command_length_overflow/poc/inputs/len255_deadbeef.seq.bin` changes the final two parameter bytes to `DE AD`. The boundary controls `len254_a5.seq.bin` and `len253_control.seq.bin` use parameter lengths 254 and 253.

#### Observation

For the length-255 sequence, the upload is accepted and the scheduler reaches the command:

```text
FRAME 2 size=300 ... unpack=6 ... service=15 subtype=14
STATE after_frame ... valid_str=1 valid_logi=1 cached_len=285 file0_1=1D01
SELECTOR rc=4 sleep=0
STATE before_sch active=1 ... file0_1=1D01
```

Write-time observation records the two out-of-bounds destination indices and their source bytes:

```text
COPY i=253 source_idx=277 dst_idx=255 value=54 cmdlen=255
COPY i=254 source_idx=278 dst_idx=256 value=55 cmdlen=255
AFTER_COPY cmd253_256=52535455 file0_1=5455
cmd255_addr = file0_addr = MNLP_data+356
BEFORE_UART_WRAP size=257 tail=5455 file0_1=5455
```

The replay output independently records the same transfer request and post-copy state:

```text
UART_WRAP size=257 ... file0_1=5455 cmd253_256=52535455
STATE after_sch ... cached_len=285 file0_1=5455 ...
```

With the `DE AD` variant, the last two transmitted bytes and `file_load_buf[0..1]` become `DE AD`. The length-254 control requests 256 bytes and changes only `file_load_buf[0]` to `A5`; the length-253 control requests 255 bytes and leaves `file_load_buf[0..1]` as `1B 01`. The complete UART payloads match `cmd_id`, `len` and the uploaded parameter bytes.

The following capture shows the actual replay and the diagnostic output described above.

![Actual three-frame script replay and 257-byte UART request](entries/UPSAT-01_su_mnlp_command_length_overflow/image/su_mnlp_command_length_overflow/poc_20261221.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-02 — File-downlink FatFs count pointer type mismatch

Standalone entry and attachments: `entries/UPSAT-02_mass_storage_downlink_counter_overflow/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

#### Description

A vulnerability was identified in the file-downlink path of the UPSat upsat-ecss-services mass-storage service. `mass_storage_downlinkFile()` declares the actual byte count as a two-byte `uint16_t byteswritten` and passes its address to `f_read()`, whose count parameter is `UINT *`. In this source tree `UINT` is a four-byte `unsigned int`, so a successful read writes four bytes through the two-byte stack object. An ST[15]/9 downlink command for SCHS reaches this call after opening the stored file. AddressSanitizer confirms a four-byte write at `services/mass_storage_service.c:341`.

#### Vulnerability details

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

#### PoC

Place the attached `entries/UPSAT-02_mass_storage_downlink_counter_overflow/poc/` contents in the source tree's `harness_scan/` directory, build that driver, and run from the source-tree root.

The attached `entries/UPSAT-02_mass_storage_downlink_counter_overflow/poc/poc_downlink_schs.bin` contains two frames for node 1: an ST[15]/14 upload of one 64-byte SCHS record to slot 0, followed by an ST[15]/9 downlink of that record. The first frame supplies a readable file; the second reaches the vulnerable read:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_downlink_schs.bin
```

#### Observation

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

![Four-byte count write in the file-downlink path](entries/UPSAT-02_mass_storage_downlink_counter_overflow/image/mass_storage_downlink_counter_overflow/poc_20261221.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-03 — Script-load FatFs count pointer type mismatch

Standalone entry and attachments: `entries/UPSAT-03_mass_storage_su_load_counter_overflow/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

#### Description

A vulnerability was identified in the script-loading path of the UPSat upsat-ecss-services mass-storage service. `mass_storage_su_load_api()` declares the file-size variable as `uint16_t size` and passes its address to `f_read()` as `UINT *`. Because `UINT` is four bytes in this source tree, the read-count write extends two bytes beyond the local variable. A successful ST[15]/14 script upload triggers `handle_script_upload()`, which immediately reloads the script and reaches `services/mass_storage_service.c:569`. AddressSanitizer confirms a four-byte stack out-of-bounds write at that statement during this automatic load.

#### Vulnerability details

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

#### PoC

Place the attached `entries/UPSAT-03_mass_storage_su_load_counter_overflow/poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `entries/UPSAT-03_mass_storage_su_load_counter_overflow/poc/poc_su_load.bin` is one ST[15]/14 upload to SU_SCRIPT_1. Send it to node 1:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_su_load.bin
```

The upload also produces the separate store-side `f_write` report at `:406`; the evidence specific to this report is the later `f_read` frame at `:569`.

#### Observation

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

![Four-byte count write during script loading](entries/UPSAT-03_mass_storage_su_load_counter_overflow/image/mass_storage_su_load_counter_overflow/poc_20261221.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-04 — Schedule-load FatFs count pointer type mismatch

Standalone entry and attachments: `entries/UPSAT-04_mass_storage_schedule_load_counter_overflow/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

#### Description

A vulnerability was identified in the schedule-loading API of the UPSat upsat-ecss-services mass-storage service. `mass_storage_schedule_load_api()` stores the actual read length in a two-byte `uint16_t size` but passes its address to `f_read()` as `UINT *`. Since `UINT` is a four-byte `unsigned int` in this source tree, the callee's count write extends beyond the local variable. An ST[11]/22 schedule-load command reaches the API for SCHS slot 0 after opening the record. A zero-length inner TC record isolates this type mismatch from later record parsing; AddressSanitizer still reports the four-byte write at `services/mass_storage_service.c:619`, while the load completes without the later copy fault.

#### Vulnerability details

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

#### PoC

Place the attached `entries/UPSAT-04_mass_storage_schedule_load_counter_overflow/poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `entries/UPSAT-04_mass_storage_schedule_load_counter_overflow/poc/poc_schedule_zero.bin` contains two frames for node 1: an ST[15]/14 upload of a 64-byte SCHS record whose inner TC length is zero, followed by an ST[11]/22 schedule-load command. The zero length prevents the later payload-copy loop from running, isolating the `f_read` count write:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_schedule_zero.bin
```

#### Observation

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

![Four-byte count write during schedule loading](entries/UPSAT-04_mass_storage_schedule_load_counter_overflow/image/mass_storage_schedule_load_counter_overflow/poc_20261221.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-05 — OBC end-marker scan lacks a script-length bound

Standalone entry and attachments: `entries/UPSAT-05_su_mnlp_obc_sequence_scan/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125)

#### Description

A vulnerability was identified in the science-unit script sequence search of the UPSat upsat-ecss-services firmware. For time-table indices `0x42` through `0x45` (S2–S5), `su_goto_script_seq()` performs a second scan for `SU_OBC_EOT_CMD_ID` (`0xFE`) without bounding the pointer by the loaded script size. A script with valid length and Fletcher checksum but without the OBC end marker passes the ST[15] loader. When that active script's time-table entry is executed, the search at `core/su_mnlp.c:576` continues beyond the 2048-byte `file_load_buf`. The AddressSanitizer replay stops with SIGSEGV on a read at that line; an uninstrumented run can continue reading beyond the buffer without immediately faulting.

#### Vulnerability details

`core/su_mnlp.c:572-582` — after the time-table marker search, the index selects the number of OBC sequences to skip, and each inner loop scans for `0xFE` without a buffer limit:

```c
if( *ss_to_go == 0x41){ return SATR_OK;}

/*an alternative implementation can count how many 0xFE we are passing over*/
for (uint8_t i = 0x41; i <*ss_to_go; i++) {
    while (MNLP_data.su_scripts[(uint8_t) MNLP_data.active_script - 1].file_load_buf[(*script_sequence_pointer)++] !=
            SU_OBC_EOT_CMD_ID) {
    }
    /*move the pointer until end of 0xFE (SU_OBC_EOT_CMD_ID) command*/
    (*script_sequence_pointer) = (*script_sequence_pointer) + 2;
}
```

For `*ss_to_go == 0x42`, the outer loop executes once. Indices `0x43`, `0x44` and `0x45` reach the same inner search for additional sequences. No comparison with `SU_MAX_FILE_SIZE` or the validated script length occurs before the read.

`services/mass_storage_service.c:585-595` — script acceptance checks the declared size and Fletcher checksum only:

```c
if(!C_ASSERT(size == script_len) == true) { return SATR_ERROR; }

for(uint16_t i = 0; i < size; i++) {
    sum1 = (sum1 + buf[i]) % 255;
    sum2 = (sum2 + sum1) % 255;
}

if(!C_ASSERT(((sum2 << 8) | sum1) == 0) == true)  { return SATR_CRC_ERROR; }
```

`core/su_mnlp.h:186-193` — the scanned destination storage is `file_load_buf[SU_MAX_FILE_SIZE]`:

```c
typedef struct{
    science_unit_script_header scr_header;
    science_unit_script_time_table tt_header;
    science_unit_script_sequence seq_header;
    uint8_t file_load_buf[SU_MAX_FILE_SIZE];    /*where the data will be kept after loading*/
    uint8_t valid_str;  /*a script is valid_str(uctural) if it have passed the checksums checks*/
    uint8_t valid_logi; /*a script is valid_logi(cal) if it is to be scheduled for execution by su scheduler*/
}science_unit_script_inst;
```

`core/su_mnlp.h:16` — `SU_MAX_FILE_SIZE` is 2048:

```c
#define SU_MAX_FILE_SIZE 2048
```

The scanned destination storage is `file_load_buf[SU_MAX_FILE_SIZE]`, with `SU_MAX_FILE_SIZE` equal to 2048.

#### PoC

Place the attached `entries/UPSAT-05_su_mnlp_obc_sequence_scan/poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `entries/UPSAT-05_su_mnlp_obc_sequence_scan/poc/poc_obc_eot_missing.bin` is a 45-byte ST[15]/14 upload frame containing a 30-byte script. Its time-table index is `0x42`, its length and Fletcher checksum are valid, and the selected OBC sequence lacks the `0xFE` terminator. Upload it to node 1, make the script active and process its time-table entry:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_obc_eot_missing.bin
```

Restoring `0xFE` at script offset 20 and recomputing the Fletcher checksum makes the same S2 path return with `ptr=23`. Changing only the time-table index from `0x42` to `0x41` skips the second scan and returns with `ptr=20`.

#### Observation

The script is accepted and the time-table index reaches `0x42`:

```text
STATE sid=1 valid_str=1 valid_logi=1 script_len=30
TT ... index=0x42
ERROR: AddressSanitizer: SEGV on unknown address ...
The signal is caused by a READ memory access.
    #0 in su_goto_script_seq core/su_mnlp.c:576
SUMMARY: AddressSanitizer: SEGV core/su_mnlp.c:576 in su_goto_script_seq
```

The uninstrumented control replay advances `script_sequence_pointer` to 16882 while scanning and then continues parsing; it does not necessarily fault on the first out-of-bounds read. The demonstrated defect is therefore an unbounded memory scan, with SIGSEGV dependent on the memory reached.

The following capture shows the actual replay and the diagnostic output described above.

![Unbounded OBC end-marker scan in the script scheduler](entries/UPSAT-05_su_mnlp_obc_sequence_scan/image/su_mnlp_obc_sequence_scan/poc_20261221.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-06 — Schedule record length is copied without a destination bound

Standalone entry and attachments: `entries/UPSAT-06_scheduling_load_schedules_unbounded_copy/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125), Out-of-bounds Write (CWE-787)

#### Description

A vulnerability was identified in the UPSat upsat-ecss-services schedule loader. `scheduling_service_load_schedules()` reads a 16-bit TC length from record offsets 24–25 and uses it as the copy limit from the global `sche_tc_buffer` into `tc_pck.data`. It does not compare the length with the 210-byte destination slot, the 225-byte source buffer or the bytes actually read from storage, and it performs the record checksum only after the copy. A crafted schedule uploaded through ST[15]/14 and loaded by ST[11]/22 therefore causes out-of-bounds reads and writes in the global schedule arrays. At destination index 210, the write crosses from `innerd_tc_data[0]` into the next schedule slot; the reproduced run eventually stops with SIGSEGV on a source read at `scheduling_service.c:665`.

#### Vulnerability details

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

#### PoC

Place the attached `entries/UPSAT-06_scheduling_load_schedules_unbounded_copy/poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The PoC has two frames in `entries/UPSAT-06_scheduling_load_schedules_unbounded_copy/poc/poc_schedule_load.bin`: an ST[15]/14 upload to SCHS slot 0 with a crafted length field at record offsets 24–25, followed by an ST[11]/22 command that loads the schedules. Run both through node 1 in one instance:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_schedule_load.bin
```

The attached `entries/UPSAT-06_scheduling_load_schedules_unbounded_copy/poc/poc_schedule_load_ctrl.bin` uses a zero payload length and completes the same load path without the copy overflow.

#### Observation

The load frame reaches `scheduling_service_load_schedules()` and AddressSanitizer reports:

```text
FRAME k=1 ... type=11 sub=22
ERROR: AddressSanitizer: SEGV ... READ memory access
    #0 in scheduling_service_load_schedules services/scheduling_service.c:665
SUMMARY: AddressSanitizer: SEGV services/scheduling_service.c:665 in scheduling_service_load_schedules
```

At the first iteration of the copy, GDB shows `i=0`, `f_s=30`, `len=23129`, source `sche_tc_buffer+30` and destination `innerd_tc_data[0]`. At `i=210`, the write to `innerd_tc_data[0][210]` has already executed, placing the byte in the adjacent `innerd_tc_data[1][0]` storage. The final SIGSEGV is a read from the advancing source pointer after it leaves the accessible source region.

The corresponding AddressSanitizer output is shown below.

![AddressSanitizer report in the schedule loader](entries/UPSAT-06_scheduling_load_schedules_unbounded_copy/image/scheduling_load_schedules_unbounded_copy/screenshot.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-07 — ST[18] payload copy uses a wrapping 8-bit index

Standalone entry and attachments: `entries/UPSAT-07_su_mnlp_app_command_copy_overrun/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787), Infinite Loop (CWE-835)

#### Description

A vulnerability was identified in the UPSat upsat-ecss-services science-unit command handler. `su_nmlp_app()` copies ST[18] application data into the 255-byte `s_seq.command` array using a `uint8_t` loop index and `spacket->len` as the upper bound. For `spacket->len >= 256`, the index wraps from 255 to 0 instead of reaching the packet-length bound, so the condition remains true and the loop repeatedly writes through `command[255]` and the adjacent out-of-bounds index. A single ST[18]/4 command reaches the handler directly. Lengths 256 and 257 reproduce an AddressSanitizer stack-buffer-overflow write at `core/su_mnlp.c:64`; the uninstrumented handler does not return within the observation window.

#### Vulnerability details

`core/su_mnlp.c:52-66` — the sequence structure is local, and the copy index is an 8-bit unsigned integer:

```c
SAT_returnState su_nmlp_app( tc_tm_pkt *spacket){

    SAT_returnState exec_state = SATR_ERROR;
    science_unit_script_sequence s_seq;

    if( spacket->ser_subtype >= 4 && spacket->ser_subtype <= 14){
        s_seq.cmd_id = spacket->data[0];
        s_seq.command[0] = spacket->data[0];
        s_seq.len = spacket->data[1];
        s_seq.command[1] = spacket->data[1];

        for(uint8_t o=2;o<spacket->len;o++){
            s_seq.command[o] = spacket->data[o];
        }
    }
```

`core/su_mnlp.h:166-183` — `command` has 255 elements:

```c
uint8_t command[255];
```

When `o=255`, the expression `s_seq.command[o]` accesses one element past the valid indices 0–254. Incrementing the `uint8_t` index wraps it to 0. For any `spacket->len >= 256`, every subsequent comparison `o < spacket->len` remains true, and the loop cycles through 0–255. The out-of-bounds access therefore repeats at the same boundary position rather than advancing to sequentially higher indices.

`platform/obc/obc.c:98-100` — ST[18] packets are routed to `su_nmlp_app`:

```c
}else if(id == SYSTEM_APP_ID && pkt->ser_type == TC_SU_MNLP_SERVICE) {
    ...
    res = su_nmlp_app(pkt);
}
```

Subtypes 4–14 are handled after ordinary packet-length consistency checks. No maximum service-data length check prevents a packet of 256 bytes or more from reaching the copy.

#### PoC

Place the attached `entries/UPSAT-07_su_mnlp_app_command_copy_overrun/poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `entries/UPSAT-07_su_mnlp_app_command_copy_overrun/poc/poc_su_mnlp_app.bin` is a single ST[18]/4 frame with 300 bytes of application data. Send it to node 1:

```bash
timeout 5 env ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_su_mnlp_app.bin
timeout 3 ./harness_scan/harness_scan_plain --node 1 < harness_scan/poc_su_mnlp_app.bin
```

The same packet format with application-data lengths 255, 256 and 257 gives a precise boundary: 255 returns normally, while 256 and 257 report the write at `su_mnlp.c:64`.

#### Observation

AddressSanitizer reports a one-byte write through the stack object boundary:

```text
FRAME ... type=18 sub=4
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 1
    #0 in su_nmlp_app core/su_mnlp.c:64
's_seq' ... <== Memory access overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow core/su_mnlp.c:64 in su_nmlp_app
```

With continued reporting, the same fault address and statement repeat as the index wraps. The uninstrumented process stops after entering the command handler and reaches the timeout without returning. These results demonstrate a repeated boundary write and non-terminating loop; they do not show a sequential overwrite of all 300 packet bytes.

The AddressSanitizer and uninstrumented runs are shown below.

![Boundary write and non-returning handler](entries/UPSAT-07_su_mnlp_app_command_copy_overrun/image/su_mnlp_app_command_copy_overrun/screenshot.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-08 — FOTOS delete dereferences uninitialized list pointers

Standalone entry and attachments: `entries/UPSAT-08_mass_storage_delete_null_pointer/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : NULL Pointer Dereference (CWE-476)

#### Description

A vulnerability was identified in the UPSat upsat-ecss-services mass-storage delete handler. `mass_storage_delete_api()` accepts `sid == FOTOS`, but initializes `head` and `tail` to null and assigns them only for the four log stores. For any mode other than `DELETE_ALL`, the function evaluates `uint16_t files_num = *head - *tail` before checking whether the pointers are valid. A single ST[15]/11 FOTOS delete command with `mode=1` and `to=0` reaches this read. AddressSanitizer reports a zero-address read and SIGSEGV at `services/mass_storage_service.c:924`.

#### Vulnerability details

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

#### PoC

Place the attached `entries/UPSAT-08_mass_storage_delete_null_pointer/poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `entries/UPSAT-08_mass_storage_delete_null_pointer/poc/poc_delete_fotos.bin` is one ST[15]/11 frame with payload `sid=12`, `mode=1`, `to=0`. Send it to node 1:

```bash
ASAN_OPTIONS=detect_leaks=0 ./harness_scan_asan --node 1 < harness_scan/poc_delete_fotos.bin
```

Changing only the SID byte from 12 (`FOTOS`) to 11 (`EVENT_LOG`), recomputing the packet checksum and leaving the other fields unchanged produces a normal successful return.

#### Observation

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

![Zero-address read in the FOTOS delete path](entries/UPSAT-08_mass_storage_delete_null_pointer/image/mass_storage_delete_null_pointer/screenshot.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-09 — Extended WOD copy reads one byte beyond the source buffer

Standalone entry and attachments: `entries/UPSAT-09_housekeeping_ext_wod_oob_read/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125)

#### Description

A vulnerability was identified in the UPSat upsat-ecss-services housekeeping parameter handler. `hk_report_parameters()` copies `SUB_SYS_EXT_WOD_SIZE` bytes from `ext_wod_buffer[COMMS_EXT_WOD_OFFSET]` into an extended WOD response when it processes ST[3]/21 with subsystem identifier 5. The source buffer is 196 bytes, the offset is 51, and the copy length is 146, so the source range is 51–196 inclusive while valid indices end at 195. The last copied byte is therefore read 1 byte past the global buffer and written to `pkt->data[196]`; the response length is then set to 197.

#### Vulnerability details

`platform/obc/housekeeping.c:33` defines the source array with `SYS_EXT_WOD_SIZE` elements:

```c
static uint8_t ext_wod_buffer[SYS_EXT_WOD_SIZE];
```

`services/housekeeping_service.h:9,15-16` gives the offset and sizes:

```c
#define COMMS_EXT_WOD_OFFSET  51
#define SYS_EXT_WOD_SIZE     196
#define SUB_SYS_EXT_WOD_SIZE 146
```

The resulting range calculation is `51 + 146 = 197`. The copy reads source indices 51 through 196; indices 51 through 195 are within the array and index 196 is one element past its end.

`platform/obc/housekeeping.c:263-350` reaches this branch for `sid == EXT_WOD_REP`, performs the copy, and advances the packet size by the full 146 bytes:

```c
    } else if(sid == EXT_WOD_REP) {
        uint16_t size = 1;
        ...
        memcpy( &pkt->data[size], &ext_wod_buffer[COMMS_EXT_WOD_OFFSET], SUB_SYS_EXT_WOD_SIZE);

        size += SUB_SYS_EXT_WOD_SIZE;
        mass_storage_storeFile(EXT_WOD_LOG, 0, &pkt->data[1], &size);
        pkt->len = size;
```

Immediately before the copy, `size` is 51. The destination write therefore covers `pkt->data[51]` through `pkt->data[196]`, and `pkt->len` becomes 197.

`services/housekeeping_service.c:13-30` — ST[3] subtype 21 enters `hk_app()`, which takes the subsystem identifier from `pkt->data[0]`:

```c
SAT_returnState hk_app(tc_tm_pkt *pkt) {

    if(!C_ASSERT(pkt != NULL && pkt->data != NULL) == true) { return SATR_ERROR; }
    if(!C_ASSERT(pkt->ser_subtype == TC_HK_REPORT_PARAMETERS ||
                 pkt->ser_subtype == TM_HK_PARAMETERS_REPORT) == true) {return SATR_ERROR; }

    if(pkt->ser_subtype == TC_HK_REPORT_PARAMETERS) {

        tc_tm_pkt *temp_pkt = 0;
        HK_struct_id sid = (HK_struct_id)pkt->data[0];

        hk_crt_empty_pkt_TM(&temp_pkt, (TC_TM_app_id)pkt->dest_id, sid);

        if(!C_ASSERT(temp_pkt != NULL) == true) {
            return SATR_ERROR;
        }

        route_pkt(temp_pkt);

    } else if(pkt->ser_subtype == TM_HK_PARAMETERS_REPORT) {
        ...
    }
```

`services/housekeeping_service.c:44-49` and `:65-70` — `hk_app()` allocates a response packet and calls `hk_crt_pkt_TM()` without enabling periodic housekeeping first:

```c
SAT_returnState hk_crt_empty_pkt_TM(tc_tm_pkt **pkt, const TC_TM_app_id app_id, const HK_struct_id sid) {

    *pkt = get_pkt(PKT_NORMAL);
    if(!C_ASSERT(*pkt != NULL) == true) { return SATR_ERROR; }

    hk_crt_pkt_TM(*pkt, app_id, sid);
    return SATR_OK;
}

SAT_returnState hk_crt_pkt_TM(tc_tm_pkt *pkt, const TC_TM_app_id app_id, const HK_struct_id sid) {

    hk_report_parameters(sid, pkt);

    crt_pkt(pkt, (TC_TM_app_id)SYSTEM_APP_ID, TM, TC_ACK_NO, TC_HOUSEKEEPING_SERVICE, TM_HK_PARAMETERS_REPORT, app_id);

    return SATR_OK;
}
```

The value 5 selects `EXT_WOD_REP`.

#### PoC

Place the attached `entries/UPSAT-09_housekeeping_ext_wod_oob_read/poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root. The attached `entries/UPSAT-09_housekeeping_ext_wod_oob_read/poc/poc_hk_ext_wod.bin` is one ST[3]/21 frame whose single application-data byte is `05`. Send it to node 1:

```bash
xxd -r -p harness_scan/poc_hk_ext_wod.hex > /tmp/hk_ext_wod.bin
ASAN_OPTIONS=detect_leaks=0 ./harness_scan/harness_scan_asan --node 1 < /tmp/hk_ext_wod.bin
```

The same input can be supplied without instrumentation:

```bash
./harness_scan/harness_scan_plain --node 1 < /tmp/hk_ext_wod.bin
```

#### Observation

AddressSanitizer identifies the source object and the access size. The 146-byte `memcpy` starts at index 51, so its final byte is the 1-byte overread:

```text
ERROR: AddressSanitizer: global-buffer-overflow
READ of size 146
    #1 in hk_report_parameters platform/obc/housekeeping.c:346
    #2 in hk_crt_pkt_TM services/housekeeping_service.c:67
    #3 in hk_crt_empty_pkt_TM services/housekeeping_service.c:49
    #4 in hk_app services/housekeeping_service.c:24
0 bytes after global variable 'ext_wod_buffer' defined in 'platform/obc/housekeeping.c:33:16' of size 196
```

A debugger observation immediately before the copy records `AT_COPY size=51`; after the copy, the packet length is `pkt->len=197`.

The uninstrumented run returns normally. The destination is a normal 198-byte packet data area, and the highest written destination index is 196.

The following capture shows the actual replay and the diagnostic output described above.

![One-byte source overread in the extended WOD report](entries/UPSAT-09_housekeeping_ext_wod_oob_read/image/housekeeping_ext_wod_oob_read/poc_20261221.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)

### UPSAT-10 — ADCS gain and setpoint writes lack range validation

Standalone entry and attachments: `entries/UPSAT-10_adcs_control_gain_no_range_check/`.

#### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Improper Input Validation (CWE-20)

#### Description

A vulnerability was identified in the UPSat upsat-ecss-services function-management service. The `SET_VAL` branches for `ADCS_CTRL_GAIN` and `ADCS_SET_POINT` in `power_control_api()` decode three 16-bit values from the telecommand payload and store them directly into the global `control` structure. Neither the service layer nor the handler checks the values against any control-law limit. A single ST[8] telecommand with application ADCS, subtype PERFORM_FUNCTION, `data[0]=SET_VAL` and `data[1]=ADCS_CTRL_GAIN` or `ADCS_SET_POINT` therefore replaces the selected gains or set-points with arbitrary 16-bit values. The gain fields `k_bdot` and `k_pointing[0..1]` are unsigned and accept `0..65535`; the set-point fields `sp_roll`, `sp_pitch` and `sp_yaw` are signed and accept `-32768..32767`. Both command forms reach the handler and update the control structure without rejection.

#### Vulnerability details

`platform/adcs/power_ctrl.c:94-105` — the two `SET_VAL` branches decode three 16-bit words straight into the global control structure:

```c
    else if (did == ADCS_CTRL_GAIN && fid == SET_VAL) {
        cnv8_16(&state[0], &control.k_bdot);
        cnv8_16(&state[2], &control.k_pointing[0]);
        cnv8_16(&state[4], &control.k_pointing[1]);
        SYSVIEW_PRINT("GAINS %d %d %d", control.k_bdot, control.k_pointing[0], control.k_pointing[1]);
    }
    else if(did == ADCS_SET_POINT && fid == SET_VAL) {
        cnv8_16(&state[0], &control.sp_roll);
        cnv8_16(&state[2], &control.sp_pitch);
        cnv8_16(&state[4], &control.sp_yaw);
        SYSVIEW_PRINT("SET POINTS %d %d %d", control.sp_roll, control.sp_pitch, control.sp_yaw);
    }
```

The control-structure declarations used by this build preserve the upstream field types: the three gain fields are `uint16_t`, while the three set-point fields are `int16_t`:

```c
typedef struct {
    uint16_t k_bdot;
    uint16_t k_pointing[2];
    int16_t sp_roll;
    int16_t sp_pitch;
    int16_t sp_yaw;
} control_data;
```

`services/function_management_service.c:30-33` — the service dispatches the `SET_VAL` payload without checking the parameter values:

```c
    } else if(fun_id == SET_VAL) {

        pkt->verification_state = SATR_OK;
        power_control_api((FM_dev_id)pkt->data[1], fun_id, &pkt->data[2]);

    }
```

The packet verification checks the frame structure, but no later check compares a gain or set-point with an allowed range.

#### PoC

The attached `entries/UPSAT-10_adcs_control_gain_no_range_check/poc/poc_ctrl_gain.bin` and `entries/UPSAT-10_adcs_control_gain_no_range_check/poc/poc_set_point.bin` are ST[8]/PERFORM_FUNCTION frames containing six payload bytes of `0xFF`, for `ADCS_CTRL_GAIN` and `ADCS_SET_POINT` respectively. Place the attached driver in `harness_scan/`, build it, and send each frame to node 3:

```bash
./harness_scan/harness_scan_plain --node 3 < harness_scan/poc_ctrl_gain.bin
./harness_scan/harness_scan_plain --node 3 < harness_scan/poc_set_point.bin
```

#### Observation

Both frames are accepted and routed to the ADCS handler:

```text
FRAME k=0 UNPACK rc=6 len=8 app=3 dest=6 type=8 sub=1
ROUTE node=3 ser_type=8 routed=1 rc=6
```

For the gain frame, all three unsigned fields become `65535`:

```text
SINK CONTROL k_bdot=65535 k_pointing=65535/65535 sp_roll=0 sp_pitch=0 sp_yaw=0
```

For the set-point frame, the initial gains remain unchanged and all three signed set-points become `-1`:

```text
SINK CONTROL k_bdot=10 k_pointing=1/20 sp_roll=-1 sp_pitch=-1 sp_yaw=-1
```

The two outputs confirm that arbitrary 16-bit values are stored in both groups of fields without a range check.

Earlier console captures of the same two command paths print the `0xFFFF` gain fields as `-1`; signed and unsigned renderings represent the same 16-bit values. The gain-frame capture is followed by the set-point capture.

![Gain values stored by the ADCS control command](entries/UPSAT-10_adcs_control_gain_no_range_check/image/adcs_control_gain_no_range_check/1796538580880.png)

![Set-point values stored by the ADCS control command](entries/UPSAT-10_adcs_control_gain_no_range_check/image/adcs_control_gain_no_range_check/1796538615220.png)

#### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)