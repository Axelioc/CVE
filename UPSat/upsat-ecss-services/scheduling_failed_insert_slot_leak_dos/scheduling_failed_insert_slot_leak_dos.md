### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Improper Resource Shutdown or Release (CWE-404), denial of service

### Description

A vulnerability was identified in the schedule-insert handler of the UPSat upsat-ecss-services scheduling service. `parse_sch_packet()` marks the target pool slot as taken and enabled (`pos_taken`/`enabled`, `services/scheduling_service.c:950-951`) before the embedded telecommand is validated; when that validation fails — for example on a bad checksum — the slot is never released, so every malformed insert permanently consumes one of the 15 scheduling slots. Fifteen malformed insert commands with distinct identities exhaust the pool, and every subsequent insert command — including a fully valid one — is rejected with `SATR_SCHS_FULL` until a reset or delete command is issued. The trigger requires no authentication or state prerequisite: the commands are ordinary ST[11]/4 telecommands. A leaked slot also retains the normalized length written before validation (up to 65535 in the demonstrated sequence), which feeds the save-path serialization when that slot is later stored.

### Vulnerability details

`services/scheduling_service.c:950-951` — the pool slot is marked taken before the embedded telecommand is validated:

```c
(*sc_pkt).pos_taken = true;
(*sc_pkt).enabled = true;
```

`services/scheduling_service.c:966` — the embedded telecommand is then handed to `copy_inner_tc()`, which validates the checksum, version, PUS, security-header, ack, sequence-flag and service-table fields and returns an error on any violation. `services/scheduling_service.c:96-112` — the insert handler counts the slot only on success and has no rollback path for the failure returns; the slot stays marked. `services/scheduling_service.c:538-546` — slot allocation (`find_schedule_pos()`) scans for a slot with `pos_taken == false` and returns NULL once all fifteen are marked; the insert handler reports `SATR_SCHS_FULL` (`:98-99`).

Because the marking precedes validation, the failure itself needs no special construction: any embedded telecommand that fails validation — the demonstrated sequence uses a deliberately wrong XOR checksum byte with otherwise fully valid fields — leaks its slot. The fifteen malformed frames use distinct (app_id, seq_count) identities so each occupies a fresh slot.

### PoC

`poc/poc_slot_leak_dos.bin` contains sixteen frames addressed to node 1: fifteen ST[11]/4 insert commands whose embedded telecommands carry a wrong checksum byte (identities 0-14, all other fields valid), followed by one fully valid ST[11]/4 insert command (identity 15) — the legitimate frame a ground operator would send after recovering from the flood. `poc/build_poc_reports.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_slot_leak_dos.bin
```

### Observation

Instrumenting the four decision points of the insert path (slot allocation, checksum failure return, success accounting, pool-full rejection) shows the leak progression and the final denial:

```text
[INSERT]               x16   (every insert reaches the handler)
[CRC_FAIL_RETURN]      x15   (checksum failure, slot stays taken)
[FIND_POS_NULL]        x1    (the valid 16th frame finds no slot)
[INSERT_SUCCESS]       x0    (no insert ever completes)
```

The taken-slot progression runs {} → {0} → {0,1} → … → {0..14} across the sixteen frames, and the stored schedule counter never increments. The sixteenth frame is a fully valid insert and is rejected because slot allocation returns NULL. The pool recovers only through the reset command (ST[11]/3) or per-record delete commands (ST[11]/5). A leaked slot also retains the normalized inner length stored before validation — 65535 in this sequence — which is serialized by a later save command.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
