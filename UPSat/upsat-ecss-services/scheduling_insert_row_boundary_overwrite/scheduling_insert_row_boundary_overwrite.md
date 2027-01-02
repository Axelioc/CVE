### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the embedded-telecommand copy of the UPSat upsat-ecss-services scheduling service. `copy_inner_tc()` writes the embedded telecommand into the target schedule slot's record buffer using the embedded length as the only copy bound; the record buffer is one 210-byte row of the scheduling pool's storage array (`services/scheduling_service.h:153`, `innerd_tc_data[15][210]`), while an embedded telecommand of a fully consistent insert can be up to roughly 2040 bytes (`services/scheduling_service.c:782` bounds the embedded frame only by the packet-level maximum). An insert command with a payload of 237 bytes or more therefore stores a record longer than the row, and the copy overflows into the subsequent rows of the same storage array — up to about 1840 bytes of attacker-chosen content — corrupting the record buffers of adjacent pool slots. The overflow stays inside the pool structure, so AddressSanitizer does not report it; a debugger shows the adjacent slot's record buffer carrying the attacker's bytes contiguously past the written record. Every validation gate on the path is satisfied by the crafted frame itself.

### Vulnerability details

`services/scheduling_service.h:153` — the record storage is fifteen 210-byte rows (`MAX_PKT_LEN`):

```c
uint8_t innerd_tc_data[SC_MAX_STORED_SCHEDULES][MAX_PKT_LEN];
```

`services/scheduling_service.c:782` — the only size bound on the embedded frame is the packet-level maximum (2063 in this build), not the record row width:

```c
if(!C_ASSERT(size < MAX_PKT_SIZE) == true)                              { return SATR_ERROR; }
```

`services/scheduling_service.c:816-820` — the consistency check ties the embedded length to the frame size and the normalization then subtracts five; for payloads of 237 bytes or more the normalized length exceeds the 210-byte row (a 265-byte payload gives a normalized length of 239):

```c
if(!C_ASSERT(pkt->len == size - ECSS_HEADER_SIZE - 1) == true) { ... }
pkt->len = pkt->len - ECSS_DATA_HEADER_SIZE - ECSS_CRC_SIZE + 1;
```

`services/scheduling_service.c:866-870` — the copy writes the normalized length of attacker-chosen bytes starting at the slot's record row:

```c
for(int i = 0; i < pkt->len; i++) {
    pkt->data[i] = buf[ECSS_DATA_OFFSET+i];
}
```

Rows beyond the target slot belong to adjacent pool slots whose stored records are overwritten when their turn comes.

`services/scheduling_service.c:894-951` — every gate on the insert path (scheduling fields, identity freshness, embedded checksum and format fields, service-table entry) is satisfied by the same frame:

```c
if (!C_ASSERT((*sc_pkt).num_of_sch_tc == 1) == true) {

    return SATR_SCHS_NMR_OF_TC_INVLD;
}
...
if (!C_ASSERT((*sc_pkt).sch_evt < LAST_EVENTTIME) == true) {

    return SATR_SCHS_RLS_TT_ID_INVLD;
}
...
(*sc_pkt).app_id = (TC_TM_app_id)tc_pkt->data[offset + 1];
if (!C_ASSERT((*sc_pkt).app_id < LAST_APP_ID) == true){
    return SATR_PKT_ILLEGAL_APPID;
}
...
if(check_existing((*sc_pkt).app_id, (*sc_pkt).seq_count)){ 
    SYSVIEW_PRINT("SCHS PKT REJECTED, ALREADY EXISTS");
    return SATR_SCHS_INTRL_LGC_ERR; }
```

### PoC

`poc/poc_large_frame_row_overwrite.bin` contains a single frame addressed to node 1: an ST[11]/4 insert command whose payload is 265 bytes — scheduling fields satisfying every gate, followed by an embedded telecommand of 251 bytes with a length field of 244 (matching the consistency check; normalized to 239) and a data area filled with the cycling pattern 0x90-0x9f so the overflow bytes are identifiable. `poc/build_poc_reports.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_large_frame_row_overwrite.bin
```

### Observation

The insert completes (the stored-schedule counter increments), and a dump of the next slot's record row shows the embedded telecommand's data pattern written contiguously past the 210-byte record row:

```text
Breakpoint 1, scheduling_app (...) at services/scheduling_service.c:105
$1 = 0
0x5555555f79ea <sch_mem_pool+1290>:	0x92	0x93	0x94	0x95	0x96	0x97	0x98	0x99
0x5555555f79f2 <sch_mem_pool+1298>:	0x9a	0x9b	0x9c	0x9d	0x9e	0x9f	0x90	0x91
0x5555555f79fa <sch_mem_pool+1306>:	0x92	0x93	0x94	0x95	0x96	0x97	0x98	0x99
0x5555555f7a02 <sch_mem_pool+1314>:	0x9a	0x9b	0x9c	0x9d	0x9e	0x00	0x00	0x00
```

The dump starts at `innerd_tc_data[1]` — the second record row. The normalized length of 239 covers the target row's 210 bytes and writes 29 bytes into this row (bytes 0x92 through 0x9e of the cycling pattern, ending exactly where the normalized length stops), after which the row returns to its zero-initialized state. The target row's own tail (from `innerd_tc_data[0]+206`) shows the same pattern flowing continuously across the row boundary. The overflow stays inside the pool structure (intra-object), so AddressSanitizer does not report it. When the pool is full and the oversized record lands in the last row, the same write exits the pool structure entirely and corrupts the adjacent global state structure; a chained replay (store a record in an adjacent slot, read it back with a report command, store the oversized record, read again) shows the in-use record replaced with the attacker's pattern and returned by a subsequent report.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
