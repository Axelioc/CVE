### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services science-unit scheduler. `su_goto_script_seq()` in `core/su_mnlp.c` searches the loaded script buffer for the end-of-time-table marker `SU_SCR_TT_EOT`, byte value 0x55, with a loop that has no upper bound, so it reads past the end of the 2048-byte `file_load_buf` when the marker is absent. A script uploaded through the ST[15] mass-storage service is checked only for length consistency and its Fletcher checksum; a script whose time table carries no end marker passes both checks and is marked structurally and logically valid. When that script is active and the scheduler processes its time-table entry, `serve_tt()` calls `su_goto_script_seq()`, which walks past the end of the buffer. In the reproduced sequence, the AddressSanitizer build dies with `SEGV` on a read at `su_mnlp.c:568`, and the uninstrumented build exits with a segmentation fault.

### Vulnerability details

`core/su_mnlp.c:561-571` — `su_goto_script_seq()` steps through the loaded script buffer one byte at a time until it finds the time-table end marker; the loop has no upper bound:

```c
SAT_returnState su_goto_script_seq(uint16_t *script_sequence_pointer, uint8_t *ss_to_go) {

    if( *ss_to_go == SU_SCR_TT_EOT ){
        /*if searching to go to script 0x55*/
        return SATR_EOT;
    }
    /*go until the end of the time tables entries*/
    while (MNLP_data.su_scripts[(uint8_t) MNLP_data.active_script - 1].file_load_buf[(*script_sequence_pointer)++] !=
            /*su_scripts[(uint8_t) active_script - 1].tt_header.script_index*/ SU_SCR_TT_EOT) {
                                    /*current_ss_pointer++;*/
    }/*now current_ss_pointer points to start of S1*/
```

`core/su_mnlp.c:517-520` — `serve_tt()` calls it with the pointer to the current time table of the active script:

```c
    current_ss_pointer = current_tt_pointer - 1;
    ss_call_state =
            su_goto_script_seq(&current_ss_pointer,
            &MNLP_data.su_scripts[(uint8_t) (MNLP_data.active_script - 1)].tt_header.script_index);
```

The buffer being scanned, `file_load_buf`, is `SU_MAX_FILE_SIZE` (2048) bytes (`core/su_mnlp.h:190`), and `SU_SCR_TT_EOT` is `0x55` (`core/su_mnlp.h:50`). The loader `mass_storage_su_load_api()` (`services/mass_storage_service.c:585-595`) validates the stored size against the declared script length and verifies the Fletcher checksum; it does not require the end marker to be present, and `su_load_specific_script()` (`core/su_mnlp.c:322-323`) then sets both validity flags. Upload and automatic loading alone do not execute the search: the script must be selected as active, and the scheduler must process its time-table entry.

### PoC

Environment: Ubuntu host with gcc and AddressSanitizer; the UPSat upsat-ecss-services source tree together with the CubeMX tree that provides the `cubemx/Inc` and FreeRTOS headers. The harness compiles the real `services/`, `core/` and `platform/` sources with stubs; the attached `poc/stubs_scan.c` holds the HAL/FreeRTOS stubs, the attached `poc/fatfs_shim.c` is an in-memory FatFs shim, and the headers under `poc/include/` provide the ADCS/sgp4 headers. Copy the attached files into `harness_scan/` of the source tree so the relative include paths resolve.

Build and run:

```bash
cd <path-to-upsat-source-tree>                                                
bash harness_scan/build_scan.sh                                               # expect BUILD_RC(asan)=0 and BUILD_RC(plain)=0
xxd -r -p harness_scan/poc_no_tt_end.hex > /tmp/poc.bin                       # one ST[15] TC_MS_UPLINK frame: 30-byte script, correct length and checksum, no 0x55 marker
./harness_scan/harness_scan_plain --node 1 < /tmp/poc.bin                     # segmentation fault after the TT line, exit status 139
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < /tmp/poc.bin # halt_on_error=0 continues past earlier reports; ends with SEGV at su_mnlp.c:568
```

`harness_scan/build_scan.sh`, attached as `poc/build_scan.sh`, compiles `harness_scan/harness_scan.c`, `harness_scan/stubs_scan.c` and `harness_scan/fatfs_shim.c` together with the real target sources under `core/`, `services/` and `platform/`, and creates the `ecss_services` include symlink the ADCS headers expect. The PoC frame is attached as `harness_scan/poc_no_tt_end.hex`.

The harness reads one or more raw ECSS telecommand frames from stdin, runs the real `unpack_pkt` verification, dispatches each frame through the routing table generated from the rule table, and calls the real service handlers; after each frame it runs the background consumers. It prints key=value observation lines only. The complete source is attached as `poc/harness_scan.c`.


The uninstrumented harness prints the script state and the parsed time table, then exits with a segmentation fault (status 139) for the attached input. The AddressSanitizer harness ends with `SEGV on unknown address`, caused by a `READ` memory access, at `#0 su_goto_script_seq core/su_mnlp.c:568`.

### Observation

The screenshot shows the end of the run:

![1796535454694](image/su_mnlp_unbounded_sequence_scan/1796535454694.png)

The screenshot shows the script accepted as valid (`valid_str=1 valid_logi=1`), the time table parsed (`index=0x41`), and the process dying with a segmentation fault inside `su_goto_script_seq` at `su_mnlp.c:568` on a read, while scanning the loaded script for the end-of-time-table marker.

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
