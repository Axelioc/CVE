### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services science-unit script parser. `su_next_cmd()` in `core/su_mnlp.c` reads the command length byte from the loaded script and copies that many parameter bytes into `command[i + 2]` of the `science_unit_script_sequence` structure, whose `command` array holds 255 bytes. The length is attacker-controlled and ranges from 0 to 255, so a length of 255 makes the loop write indices 2 through 256, two bytes past the end of the array. The copy runs before any of the field checks in the function, and the script load path validates only the length and the Fletcher checksum, so a script carrying such a command is accepted as valid and executed. In `science_unit_script_inst` the `command` array is immediately followed by `file_load_buf`, so the two bytes land on the first two bytes of the loaded script's own buffer. The same length is then handed to the UART as `cmd->len + 2`, and the HAL stub records a transfer of 257 bytes from the 255-byte array. A single ST[15] upload telecommand triggers the defect.

### Vulnerability details

`core/su_mnlp.c:708-718` — `su_next_cmd()` takes the length byte from the script and copies that many parameter bytes starting at `command[2]`, with no bound against the array size:

```c
    script_sequence->len = file_buffer[(*ss_pointer)++];
    script_sequence->command[1] = script_sequence->len;
    ...
    for(uint8_t i = 0; i < script_sequence->len; i++) {
        script_sequence->command[i+2] = file_buffer[(*ss_pointer)++]; 
    }
```

`core/su_mnlp.h:171-181` — the destination array holds 255 bytes and is the last member of `science_unit_script_sequence`:

```c
    uint8_t len;        /*LEN, length in BYTES of parameter field, range: 0 - 255*/    
    ...
    uint8_t command[255];
```

`core/su_mnlp.h:189-190` — in `science_unit_script_inst` the sequence structure is immediately followed by `file_load_buf`; every member is byte-sized, so `command[255]` and `command[256]` alias `file_load_buf[0]` and `file_load_buf[1]`:

```c
    science_unit_script_sequence seq_header;
    uint8_t file_load_buf[SU_MAX_FILE_SIZE];    /*where the data will be kept after loading*/
```

`core/su_mnlp.c:650` — the dispatcher then hands the array to the science-unit UART with the same attacker-controlled length:

```c
            else{ HAL_su_uart_tx(cmd->command, cmd->len + 2); } /*send to mnlp*/
```

The copy at lines 716-718 runs before the field checks at lines 720-736, and the load path (`mass_storage_su_load_api()`) validates only the length and the Fletcher checksum, so a script carrying a 255-byte command is accepted as valid.

### PoC

Environment: Ubuntu host with gcc and AddressSanitizer; the UPSat upsat-ecss-services source tree together with the CubeMX tree that provides the `cubemx/Inc` and FreeRTOS headers. The harness compiles the real `services/`, `core/` and `platform/` sources with stubs; the attached `poc/stubs_scan.c` holds the HAL/FreeRTOS stubs, the attached `poc/fatfs_shim.c` is an in-memory FatFs shim, and the headers under `poc/include/` provide the ADCS/sgp4 headers. Copy the attached files into `harness_scan/` of the source tree so the relative include paths resolve.

Build and run:

```bash
cd <path-to-upsat-source-tree>                                                
bash harness_scan/build_scan.sh                                               # expect BUILD_RC(asan)=0 and BUILD_RC(plain)=0
xxd -r -p harness_scan/poc_len_255.hex > /tmp/poc.bin                         # one ST[15] TC_MS_UPLINK frame: script with a SU_SCI command, len=0xFF and 255 parameter bytes
./harness_scan/harness_scan_plain --node 1 < /tmp/poc.bin                     # STATE ... valid_str=1 valid_logi=1; SEQ ... cmd=0x08 len=255; UART size=257
```

`harness_scan/build_scan.sh`, attached as `poc/build_scan.sh`, compiles `harness_scan/harness_scan.c`, `harness_scan/stubs_scan.c` and `harness_scan/fatfs_shim.c` together with the real target sources under `core/`, `services/` and `platform/`, and creates the `ecss_services` include symlink the ADCS headers expect. The PoC frame is attached as `harness_scan/poc_len_255.hex`.



The harness reads one or more raw ECSS telecommand frames from stdin, runs the real `unpack_pkt` verification, dispatches each frame through the routing table generated from the rule table, and calls the real service handlers; after each frame it runs the background consumers. It prints key=value observation lines only. The complete source is attached as `poc/harness_scan.c`.


The harness reports the uploaded script as valid (`STATE sid=1 valid_str=1 valid_logi=1`), parses the command as `cmd=0x08 len=255`, and the HAL stub records `UART size=257`: 257 bytes passed to `HAL_su_uart_tx` from the 255-byte `command` array.

### Observation

The first line of the screenshot is the run command, followed by the harness lines that record the script state, the parsed command and the bytes handed to the science-unit UART:

![1796536373569](image/su_mnlp_command_length_overflow/1796536373569.png)

The screenshot shows the uploaded script accepted as valid, the command parsed with a length of 255, and 257 bytes passed to `HAL_su_uart_tx` from the 255-byte `command` array.

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
