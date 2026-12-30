### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the schedule-save handler of the UPSat upsat-ecss-services scheduling service. `scheduling_service_save_schedules()` serializes each stored schedule record into the fixed 225-byte global buffer `sche_tc_buffer` using the record's inner telecommand length as the only copy bound, with no comparison against the buffer capacity; the record length is attacker-controlled. A save command (ST[11]/23) then persists the buffer through `mass_storage_storeFile()`. Records with an inner length of 194 or more overflow the buffer during the serialization — by `len − 193` bytes with attacker-chosen content — and the stored file is written from the overflowed buffer, reading back `32 + len` bytes from a 225-byte object. The record length reaches the pool through a fully valid insert command: an ST[11]/4 frame whose embedded telecommand carries an inner length up to the 210-byte record row, passing every validation gate including the checksum. The whole trigger is two telecommand frames in a single session.

### Vulnerability details

`services/scheduling_service.c:17` — the serialization destination is a fixed 225-byte global array (MAX_PKT_LEN 210 plus 14 header bytes plus 1 checksum byte):

```c
uint8_t sche_tc_buffer[MAX_PKT_LEN+14+1]; /*224+1 for checksum*/
```

`services/scheduling_service.c:750-754` and `:762` — for every slot marked as taken, the handler copies the record's inner telecommand into the buffer using the stored length as the only bound, then writes one trailing checksum byte; neither the loop nor the trailing write compares against the 225-byte capacity:

```c
for(;i<sch_mem_pool.sc_mem_array[i].tc_pck.len;i++){
    sche_tc_buffer[f_s] = sch_mem_pool.sc_mem_array[i].tc_pck.data[i];
    f_s+=1;
}
...
sche_tc_buffer[f_s] = chk;
```

With a record length of `len` the serialization writes `32 + len` bytes, so lengths of 194 or more write past the array. `services/scheduling_service.c:764` — the handler then persists the buffer through `mass_storage_storeFile()`, which reads the full `32 + len` bytes back out of the 225-byte object into the stored file.

The stored length is attacker-controlled through a fully valid insert command: `services/scheduling_service.c:966` passes the embedded telecommand to `copy_inner_tc()`, whose normalization (`:820`) stores `size − 12` as the record length for an embedded frame of `size` bytes; embedded frames up to the 210-byte record row pass every gate — consistency check, XOR checksum, version/PUS/security-header/ack/sequence-flag fields, and the service-type table — so lengths up to 210 are stored with no defect involved. The save handler's own gate (`:698-699`) only requires the slot to be marked taken.

### PoC

`poc/poc_save_overflow_len201.bin` contains two frames addressed to node 1: an ST[11]/4 insert command whose payload is 227 bytes — scheduling fields satisfying every gate, followed by an embedded telecommand of 213 bytes with a length field of 206 (normalized to 201, which fits inside the 210-byte record row, so the insert itself is clean) — followed by an ST[11]/23 save command. The save serializes 32 + 201 = 233 bytes into the 225-byte buffer, overflowing it by 8 bytes with content derived from the embedded telecommand. `poc/build_poc_reports.py` regenerates the file. A control file `poc/poc_save_control_len193.bin` uses an inner length of 193, which fills the buffer exactly.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_save_overflow_len201.bin
```

### Observation

AddressSanitizer reports the serialization writes crossing the buffer; the first byte past the array and the trailing checksum byte are both attributed to the save handler:

```text
ERROR: AddressSanitizer: global-buffer-overflow on address 0x58fe3c6a4f81
WRITE of size 1 at 0x58fe3c6a4f81 thread T0
    #0 in scheduling_service_save_schedules services/scheduling_service.c:752
    #1 in scheduling_app services/scheduling_service.c:153
0x58fe3c6a4f81 is located 0 bytes after global variable 'sche_tc_buffer'
    defined in 'services/scheduling_service.c:17:9' of size 225
ERROR: AddressSanitizer: global-buffer-overflow on address 0x58fe3c6a4f87
WRITE of size 1 at 0x58fe3c6a4f87 thread T0
    #0 in scheduling_service_save_schedules services/scheduling_service.c:756
...
0x58fe3c6a4f87 is located 6 bytes after global variable 'sche_tc_buffer'
SUMMARY: AddressSanitizer: global-buffer-overflow services/scheduling_service.c:752 in scheduling_service_save_schedules
```

Four reports are attributed to the save handler (writes at `:752` and `:756`, a read-back at `:760`, and the checksum-byte write at `:762`), covering the eight bytes past the buffer; the persistence call then reads the same 233 bytes out of the 225-byte object into the stored file. The control replay with a 193-byte record fills the buffer to exactly 225 bytes and produces no out-of-bounds access on `sche_tc_buffer`.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
