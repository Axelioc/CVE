### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125)

### Description

A vulnerability was identified in the science-unit script sequence search of the UPSat upsat-ecss-services firmware. For time-table indices `0x42` through `0x45` (S2–S5), `su_goto_script_seq()` performs a second scan for `SU_OBC_EOT_CMD_ID` (`0xFE`) without bounding the pointer by the loaded script size. A script with valid length and Fletcher checksum but without the OBC end marker passes the ST[15] loader. When that active script's time-table entry is executed, the search at `core/su_mnlp.c:576` continues beyond the 2048-byte `file_load_buf`. The AddressSanitizer replay stops with SIGSEGV on a read at that line; an uninstrumented run can continue reading beyond the buffer without immediately faulting.

### Vulnerability details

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

### PoC

Place the attached `poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `poc/poc_obc_eot_missing.bin` is a 45-byte ST[15]/14 upload frame containing a 30-byte script. Its time-table index is `0x42`, its length and Fletcher checksum are valid, and the selected OBC sequence lacks the `0xFE` terminator. Upload it to node 1, make the script active and process its time-table entry:

```bash
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_obc_eot_missing.bin
```

Restoring `0xFE` at script offset 20 and recomputing the Fletcher checksum makes the same S2 path return with `ptr=23`. Changing only the time-table index from `0x42` to `0x41` skips the second scan and returns with `ptr=20`.

### Observation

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

![Unbounded OBC end-marker scan in the script scheduler](image/su_mnlp_obc_sequence_scan/poc_20261221.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
