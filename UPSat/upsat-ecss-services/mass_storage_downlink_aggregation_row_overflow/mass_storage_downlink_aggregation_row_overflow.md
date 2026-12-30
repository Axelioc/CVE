### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the multi-file downlink handler of the UPSat upsat-ecss-services mass-storage service. `mass_storage_downlink_api()` aggregates several stored files into one response packet, writing each file's content at a running offset inside the response packet's data area and advancing the offset by the file size plus a two-byte header — with no check that the accumulated offset stays within the packet's data row. A downlink command for the extended-WOD store with `num = 2` after two 2047-byte uploads writes the second file at offset 2052 of a data row sized 2051 bytes (`MAX_PKT_EXT_DATA`), so 2047 bytes of the second file land in the next row of the same static pool array. The write carries attacker-chosen content (the uploaded file bytes) into the adjacent pool entry's data buffer. The response packet is allocated from the same static pool structure, so the overflow stays inside one global object and AddressSanitizer does not report it; a debugger dump of the adjacent row shows the second file's bytes written contiguously past the first row's boundary. A single stored file of 2049 bytes or more with `num = 1` reaches the same overflow through the same missing check. The corrupted record is also readable back: a chained replay (store a record, read it back with a report command, store the oversized file, read again) shows the in-use record replaced with the attacker bytes and returned by a subsequent report.

### Vulnerability details

`services/mass_storage_service.c:841-898` — the aggregation loop writes each file at the running offset and advances it; the capacity assertion at `:891` runs only after the write has happened:

```c
res = mass_storage_downlinkFile(sid, tfile, &temp_pkt->data[size + 2], &fsize);
...
size += fsize + 2;
if(!C_ASSERT(size <= MAX_PKT_EXT_DATA) == true) { free_pkt(temp_pkt); return SATR_ERROR; }
```

`services/mass_storage_service.c:337-341` — `mass_storage_downlinkFile()` requests `MAX_PKT_EXT_DATA` (2051) bytes per read and copies the stored file's full size into the caller's buffer offset:

```c
*size = MAX_PKT_EXT_DATA;
...
f_read(&fp, buf, *size, &size);
```

`services/mass_storage_service.c:856-861` — the per-store gate only bounds `num` (`num < 10` for the extended-WOD store), not the accumulated size. `core/pkt_pool.c:17` — the response packet's `data` pointer targets one 2051-byte row of `pkt_pool.data_ext[4][2051]` (`core/pkt_pool.c:105`), so the second file's write at row offset 2052 lands in the adjacent row of the same global structure. The uploaded files themselves are attacker content: `services/mass_storage_service.c:193-201` stores the upload payload verbatim.

### PoC

`poc/poc_downlink_agg.bin` contains three frames addressed to node 1: two ST[15]/14 uploads storing 2047-byte files under the extended-WOD store (distinct content patterns 0x00-0xff cycling and 0xb0-0xbf cycling), followed by an ST[15]/9 downlink command with store id 10, start file 1, and `num = 2`. The second file's write crosses the first row's boundary. `poc/build_poc_batch3.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_downlink_agg.bin
```

### Observation

Tracing the aggregation with GDB breakpoints on the per-file call and the post-write assertion shows the offset crossing the row capacity:

```text
[entry] sid=10 file=1 num=2
[call] tfile=1 size=1
[call] tfile=2 size=2050
[assert] size=2050
[assert] size=4099
```

After the second file's write, a dump at `temp_pkt->data + 2040` — eight bytes before the first row's end — shows the first file's tail, the two-byte file header, and the second file's content written contiguously across the row boundary:

```text
0x5555555e323c <pkt_pool+6172>:	0xf5	0xf6	0xf7	0xf8	0xf9	0xfa	0xfb	0xfc
0x5555555e3244 <pkt_pool+6180>:	0xfd	0xfe	0x02	0x00	0xb0	0xb1	0xb2	0xb3
0x5555555e324c <pkt_pool+6188>:	0xb4	0xb5	0xb6	0xb7	0xb8	0xb9	0xba	0xbb
```

The write therefore covers the adjacent pool entry's data buffer with the second file's content. The overflow stays inside the single static pool object (intra-object), so AddressSanitizer does not report it; the polluted row belongs to a pool entry that a later `get_pkt()` allocation hands out with the attacker's bytes already in its data area.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
