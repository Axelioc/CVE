### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125)

### Description

A vulnerability was identified in the embedded-telecommand validator of the UPSat upsat-ecss-services scheduling service. `copy_inner_tc()` looks up the embedded frame's service type and subtype in the service-verification table using bytes taken directly from the embedded frame — `services/scheduling_service.c:827` indexes `services_verification_TC_TM[ser_type][ser_subtype][type]` with `ser_type` and `ser_subtype` read from bytes 7 and 8 of the embedded frame and never bounded, in contrast to the outer packet's unpacking path which bounds the same fields before its own table lookup (`services/service_utilities.c:192`). An insert command whose embedded frame carries an out-of-range service type therefore performs an out-of-bounds read up to about 13 kilobytes past the 1040-byte table, and the byte fetched from adjacent read-only memory decides whether the insert proceeds. The out-of-bounds byte is not returned to the sender, so the direct impact is limited to a one-byte gate decision sourced from unintended memory; a value of 1 in the fetched byte would admit a service-type/subtype combination that the table never approved.

### Vulnerability details

`services/scheduling_service.c:820-827` — the embedded length is normalized after the consistency check, the checksum is verified, and the service-table lookup follows with unbounded indexes:

```c
pkt->len = pkt->len - ECSS_DATA_HEADER_SIZE - ECSS_CRC_SIZE + 1;
...
if(!C_ASSERT(tmp_crc[0] == tmp_crc[1]) == true) { ... }
if(!C_ASSERT(services_verification_TC_TM[pkt->ser_type][pkt->ser_subtype][pkt->type] == 1) == true) {
```

`pkt->ser_type` and `pkt->ser_subtype` are bytes 7 and 8 of the embedded frame (`:803-804`) and are never range-checked inside this function. `services/services.h:42-44` — the table dimensions are `[MAX_SERVICES][MAX_SUBTYPES][2]` (20×26×2 = 1040 bytes), so indexes of 255 read about 13289 bytes past the table start.

`services/service_utilities.c:192` — the contrast: the outer packet's unpacking bounds the same fields before its table lookup, so the omission is specific to the embedded-frame path.

The lookup executes after the checksum verification, which an attacker satisfies by computing the XOR over the embedded frame; a debugger breakpoint on the lookup line confirms it executes with the out-of-range index.

### PoC

`poc/poc_table_read_ser255.bin` contains a single frame addressed to node 1: an ST[11]/4 insert command whose payload is 26 bytes — scheduling fields satisfying every gate, followed by an embedded telecommand of 12 bytes whose length field is 5 (matching the consistency check, so the normalization yields zero and the copy loop runs zero iterations — isolating the table read), and whose service type byte is 255. `poc/build_poc_batch2.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_table_read_ser255.bin
```

### Observation

A GDB breakpoint on the table-lookup line shows it executing with the out-of-range service type:

```text
[n4] 查表执行 ser_type=255 subtype=14 type=1
```

The fetched byte lands about 13289 bytes past the table's 1040-byte storage — inside adjacent read-only data rather than in a sanitizer redzone — so AddressSanitizer does not report it and the fetched value (52 in the observed run) fails the `== 1` comparison, rejecting the frame. The out-of-bounds read itself is unconditional for out-of-range embedded service types, and the bypass is verified end-to-end: the out-of-bounds region contains 59 reachable bytes with the value 1, and an embedded frame with service type 119 (offset 6211, table value 1) passes the gate and is stored into the pool in a full replay.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
