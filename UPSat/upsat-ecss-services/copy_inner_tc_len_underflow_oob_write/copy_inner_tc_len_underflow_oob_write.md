### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the schedule-insert handler of the UPSat upsat-ecss-services scheduling service. `parse_sch_packet()` extracts the embedded telecommand from a scheduling packet and passes it to `copy_inner_tc()` with a size derived from the outer packet's declared length. `copy_inner_tc()` normalizes the embedded telecommand's length field by subtracting five, guarded only by a consistency check that requires the raw length to equal the size argument minus seven; when that value is below five the unsigned 16-bit subtraction wraps and the following copy loop writes the wrapped count into the 210-byte record buffer of the scheduling pool, while reading the same count past the source packet buffer. The whole path is driven by a single telecommand frame: an ST[11]/4 insert command whose payload is exactly 25 bytes wraps the length to 65535, and every validation gate on the path is satisfied by the crafted frame itself, with no authentication, state prerequisite, or dependency on error-handling behavior. The oversized copy corrupts the scheduling pool structure and adjacent memory and crashes the target.

### Vulnerability details

`services/scheduling_service.c:966` — the insert path hands the embedded telecommand to the copier with a caller-derived size:

```c
return copy_inner_tc( &(tc_pkt->data[14]), &((*sc_pkt).tc_pck), (uint16_t) tc_pkt->len - 14);
```

`services/scheduling_service.c:814-820` — the only length relation enforced is the consistency check; the normalization that follows has no lower bound:

```c
if(!C_ASSERT(pkt->len == size - ECSS_HEADER_SIZE - 1) == true) {
    pkt->verification_state = SATR_PKT_INV_LEN;
    return SATR_PKT_INV_LEN;
}
pkt->len = pkt->len - ECSS_DATA_HEADER_SIZE - ECSS_CRC_SIZE + 1;
```

For a 25-byte payload the size argument is 11, the consistent inner length is 4, and the subtraction wraps `pkt->len` to 65535. The value 25 is the only payload length that reaches this point with a controlled wrapped length: payloads below 25 are rejected because the checksum helper leaves its output word unwritten for arguments below ten (`services/service_utilities.c:124`), and payloads of 26 or more do not wrap.

`services/scheduling_service.c:866-870` — the copy loop writes and reads with the wrapped length:

```c
for(int i = 0; i < pkt->len; i++) {
    pkt->data[i] = buf[ECSS_DATA_OFFSET+i];
}
```

`pkt->data` points at one 210-byte row of the scheduling pool's record storage (`services/scheduling_service.c:51`), and `buf` points into the source packet's data area; the copy writes 65535 bytes starting at the row and reads the same count starting at offset 10 of the source buffer, corrupting everything after the record row in memory.

`services/scheduling_service.c:894-951` — every gate on the insert path is satisfied by values carried in the same frame: `sub_schedule_id==1`, `num_of_sch_tc==1`, both interlock ids `==0`, `assmnt_type==1`, `sch_evt` below the event-type limit, an execution timeout above the minimum, `app_id` below 8, a fresh (app_id, seq_count) identity, and the embedded frame's own XOR checksum, version, PUS, security-header, ack and sequence-flag fields; the embedded service type/subtype pair (15/14) is an accepted table entry. The insert path marks the pool slot as taken (`:950-951`) before the copy runs, so the wrapped write executes unconditionally.

### PoC

`poc/poc_copy_inner_tc_len_underflow.bin` contains a single frame addressed to node 1: an ST[11]/4 insert command whose payload is exactly 25 bytes — 14 bytes of scheduling fields carrying the gate values listed above, followed by an 11-byte embedded telecommand whose length field is 4 and whose service type/subtype pair is (15/14). `poc/build_poc_n1.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_copy_inner_tc_len_underflow.bin
```

### Observation

The frame routes to the insert handler and the copy runs with the wrapped length. AddressSanitizer reports the read side leaving its buffer, and the process then crashes on the write side:

```text
ERROR: AddressSanitizer: global-buffer-overflow on address 0x565626f84a60
READ of size 1 at 0x565626f84a60 thread T0
    #0 in copy_inner_tc services/scheduling_service.c:868
    #1 in parse_sch_packet services/scheduling_service.c:966
    #2 in scheduling_app services/scheduling_service.c:102
0x565626f84a60 is located 0 bytes after global variable 'pkt_pool'
    defined in 'core/pkt_pool.c:22:25' of size 12352
SUMMARY: AddressSanitizer: global-buffer-overflow services/scheduling_service.c:868 in copy_inner_tc
ERROR: AddressSanitizer: SEGV on unknown address 0x565626f9d000
The signal is caused by a WRITE memory access.
SUMMARY: AddressSanitizer: SEGV services/scheduling_service.c:868 in copy_inner_tc
```

The read report shows the source pointer leaving the 12352-byte packet-pool global; the SEGV is attributed to the same copy loop and is caused by a write. The process exits with the crash. A control replay with a 26-byte payload — identical in every field except the embedded length, which then satisfies the normalization without wrapping — routes and inserts cleanly with no sanitizer report.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
