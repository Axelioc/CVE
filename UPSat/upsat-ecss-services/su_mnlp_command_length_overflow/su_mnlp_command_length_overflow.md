### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services science-unit script parser. `su_next_cmd()` copies a script command into `command[i + 2]` using the script-controlled parameter length as the loop bound, although `command` has 255 elements and its first two elements already store the command identifier and length. A parameter length of 254 writes 1 element past the array, and a length of 255 writes 2 elements past it. In `science_unit_script_inst`, `seq_header.command` is immediately followed by `file_load_buf`, so the two out-of-bounds stores for length 255 alias `file_load_buf[0]` and `file_load_buf[1]` with the final two parameter bytes. For a `SU_SCI` command, `su_cmd_handler()` then calls `HAL_su_uart_tx(cmd->command, cmd->len + 2)`, requesting a 257-byte transfer.

### Vulnerability details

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

### PoC

The attached `poc/inputs/len255_tu.seq.bin` is a 328-byte sequence containing the two management frames and the ST[15]/14 upload frame. Send the three frames in order to the same OBC instance and run the scheduler after the upload, with the timetable entry due. The attached `poc/replay_su_next_cmd.c` performs the ECSS framing, parsing, routing and production scheduler calls; `poc/build_replay.sh` builds it against the UPSat source tree — pass the source tree root as its first argument, or set the `UPSAT_ROOT` environment variable.

From the directory containing `replay_su_next_cmd`:

```bash
./replay_su_next_cmd inputs/len255_tu.seq.bin
```

The value-control sequence `poc/inputs/len255_deadbeef.seq.bin` changes the final two parameter bytes to `DE AD`. The boundary controls `len254_a5.seq.bin` and `len253_control.seq.bin` use parameter lengths 254 and 253.

### Observation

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

![Actual three-frame script replay and 257-byte UART request](image/su_mnlp_command_length_overflow/poc_20261221.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
