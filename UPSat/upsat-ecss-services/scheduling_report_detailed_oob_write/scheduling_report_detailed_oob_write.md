### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the detailed-schedule-report handler of the UPSat upsat-ecss-services scheduling service. `scheduling_service_report_detailed()` serializes a stored schedule record into a reporting packet taken from the static packet pool, using the record's inner telecommand length as the only copy bound and without any check against the 198-byte data area of a `PKT_NORMAL` pool entry. The length is read from the schedule's persistent storage file without an upper bound (`services/scheduling_service.c:652`), and that file is stored verbatim from an attacker-supplied upload frame, so the length is fully attacker-controlled. An ST[11]/16 detailed-report request whose two payload bytes match the stored record's identity reaches the unchecked copy; records with an inner length of 187 or more write past the packet's data area into the data buffer of the adjacent pool entry, with attacker-chosen content. The whole path is driven by three telecommand frames in a single session: an ST[15]/14 upload of the crafted record, an ST[11]/22 schedule load, and the ST[11]/16 report request.

### Vulnerability details

`services/scheduling_service.c:652` — when schedules are loaded from persistent storage, the inner telecommand length is read from record offset 24-25 with no bound:

```c
cnv8_16LE(&sche_tc_buffer[f_s], &sch_mem_pool.sc_mem_array[s].tc_pck.len);
```

`f_s` is 24 at this point. The record originates from an ST[15]/14 upload, which stores the frame payload under the scheduling-store path without content or length validation. `services/mass_storage_service.c:193-201` — the upload path:

```c
} else if(pkt->ser_subtype == TC_MS_UPLINK) {

    uint16_t size = pkt->len - 3;
    uint16_t file = 0;

    cnv8_16(&pkt->data[1], &file);

    res = mass_storage_storeFile(sid, 0,&pkt->data[3], &size);

} else { 
    res = SATR_ERROR;
}
```

`services/mass_storage_service.c:366` — the size sanity check is commented out:

```c
//if(!C_ASSERT(*size > 0 && *size < _MAX_SS) == true) { return SATR_ERROR; }
```

With that check disabled, the stored length is attacker-controlled.

`services/scheduling_service.c:254-289` — the detailed-report handler writes ten metadata bytes into the packet's data area (`:265-282`, `base` reaching 10) and then copies the record body with the stored length as the only bound:

```c
for(uint16_t p=0;p<sch_mem_pool.sc_mem_array[i].tc_pck.len;p++){
    pkt->data[base] = sch_mem_pool.sc_mem_array[i].tc_pck.data[p];
    base+=1;
}
```

`services/scheduling_service.c:287-289` — one offset is skipped, `verification_state` is written at `11+len`, after which `pkt->len = base`:

```c
base+=1;
pkt->data[base] = sch_mem_pool.sc_mem_array[i].tc_pck.verification_state;
pkt->len = base;
```

Nothing compares `base` with the capacity of `pkt->data`.

`core/pkt_pool.h:9` — `PKT_NORMAL` is 198:

```c
#define PKT_NORMAL  198   /*MAX_PKT_DATA*/
```

`core/pkt_pool.c:7-22` — the single static pool structure stores the packet data in one 198-byte row per entry:

```c
struct _pkt_pool{
    tc_tm_pkt pkt[POOL_PKT_SIZE];
    uint8_t free[POOL_PKT_SIZE];
    uint32_t time[POOL_PKT_SIZE];
    uint8_t data[POOL_PKT_SIZE][MAX_PKT_DATA];
    uint32_t time_delta[POOL_PKT_SIZE];

    tc_tm_pkt pkt_ext[POOL_PKT_EXT_SIZE];
    uint8_t free_ext[POOL_PKT_EXT_SIZE];
    uint32_t time_ext[POOL_PKT_EXT_SIZE];
    uint8_t data_ext[POOL_PKT_EXT_SIZE][MAX_PKT_EXT_DATA];
    uint32_t time_delta_ext[POOL_PKT_EXT_SIZE];

};

static struct _pkt_pool pkt_pool;
```

`core/pkt_pool.c:100` — each pool entry's `data` pointer targets one 198-byte row of `pkt_pool.data[16][MAX_PKT_DATA]`:

```c
pkt_pool.pkt[i].data = &pkt_pool.data[i][0];
```

`services/scheduling_service.c:135` — the handler takes the reporting packet from the pool:

```c
tc_tm_pkt *sch_rep_d_pkt = get_pkt(PKT_NORMAL);
```

Writes beyond row offset 197 land inside the same global object, in the data buffer of the adjacent pool entry.

`services/scheduling_service.c:262-263` — the report filter matches only `app_id == apid && seq_count == seqcnt`:

```c
if(sch_mem_pool.sc_mem_array[i].app_id == apid &&
   sch_mem_pool.sc_mem_array[i].seq_count == seqcnt){
```

`services/scheduling_service.c:677-684` — the load-time XOR checksum runs after all fields are already stored in the pool and merely sets the slot's `pos_taken`/`enabled` flags:

```c
if( l_chk == chk && chk!= 0x0 ){
    sch_mem_pool.sc_mem_array[s].pos_taken = true;
    sch_mem_pool.sc_mem_array[s].enabled = true;
}
else{ 
    sch_mem_pool.sc_mem_array[s].pos_taken = false;
    sch_mem_pool.sc_mem_array[s].enabled = false;
}
```

A record that fails the checksum is equally reportable, and no prior enable command is required.

### PoC

`poc/poc_report_detailed_oob_len193.bin` contains three frames addressed to node 1: an ST[15]/14 upload carrying a 225-byte schedule record whose inner telecommand length field (record offset 24-25, little-endian) is 193, an ST[11]/22 schedule-load command, and an ST[11]/16 detailed-report request carrying the record's identity (0x01, 0xC0) in its two payload bytes. The record is exactly 225 bytes — the size of the parser buffer — so the loading path itself stays in bounds and the report-side write is exercised in isolation; the record byte at offset 30+len (0xA5) marks the `verification_state` copy for observation. `poc/build_poc.py` regenerates the file and self-checks the record layout against a previously captured 32-byte record.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_report_detailed_oob_len193.bin
```

### Observation

The three frames all route, the harness trace reports the stored length on every stage (193), and the process exits normally. A GDB breakpoint placed after `scheduling_service_report_detailed()` returns and before the reporting packet is routed shows `pkt->len = 204` (= 11 + 193) and the region behind the packet's data pointer:

```text
pkt->len = 204
pkt->data = 0x5555555bb03c
0x5555555bb0f8 <pkt_pool+1304>:	0x42	0x42	0x42	0x42	0x42	0x42	0x42	0x42
0x5555555bb100 <pkt_pool+1312>:	0x42	0x42	0x42	0x42	0x42	0x42	0x42	0x00
0x5555555bb108 <pkt_pool+1320>:	0xa5	0x00	0x00	0x00	0x00	0x00	0x00	0x00
```

`pkt->data` points at one 198-byte row of the pool and the dump starts at row offset 188. Bytes 188-197 are the in-bounds tail of the record copy; bytes 198-202 are payload bytes, 203 is the skipped offset and 204 is the 0xA5-marked `verification_state` — seven bytes written past the row into the buffer of the adjacent pool entry. The same replay with a 180-byte control record writes `pkt->len = 191` and leaves everything beyond row offset 191 at zero:

```text
pkt->len = 191
0x5555555bb0f8 <pkt_pool+1304>:	0x42	0x42	0x00	0xa5	0x00	0x00	0x00	0x00
0x5555555bb100 <pkt_pool+1312>:	0x00	0x00	0x00	0x00	0x00	0x00	0x00	0x00
```

A 210-byte record variant writes 24 bytes past the row (the copy reaches offset 221). The corrupted neighbor is an entry of the same static pool object, so the write stays within one global variable and AddressSanitizer does not report it; the corrupted entry is free at write time, and a later `get_pkt()` allocation of that slot inherits the attacker bytes.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
