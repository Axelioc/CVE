### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Integer Underflow (CWE-191), leading to inconsistent state

### Description

A vulnerability was identified in the schedule-delete handler of the UPSat upsat-ecss-services scheduling service. `scheduling_remove_schedule_api()` matches delete requests against stored records by `(app_id, seq_count)` alone, without checking whether the matched slot is actually occupied (`pos_taken`), and decrements the stored-schedule counter on every match. On a freshly initialized pool every slot's fields are zero, so a delete command with `app_id = 0` and `seq_count = 0` matches the first slot, and repeating the command walks the unsigned 8-bit counter `nmbr_of_ld_sched` down from zero through 255 and below. The counter's only read is a comparison against the pool capacity during inserts, so the direct impact is a distorted pool-full determination rather than memory corruption; the mismatch between the counter and the actual number of taken slots also desynchronizes any pool-state reporting built on it.

### Vulnerability details

`services/scheduling_service.c:455-462` — the match and the unguarded decrement:

```c
for(uint8_t i=0;i<SC_MAX_STORED_SCHEDULES;i++){
    if (sch_mem_pool.sc_mem_array[i].seq_count == seqc &&
        sch_mem_pool.sc_mem_array[i].app_id == apid ){
        sch_mem_pool.sc_mem_array[i].pos_taken = false;
        sc_s_state.nmbr_of_ld_sched--;
        sc_s_state.sch_arr_full = false;
        return SATR_OK;
    }
}
```

The matched slot on a fresh pool is a never-used slot whose fields are all zero, so the delete "succeeds" against nothing and the counter underflows. `services/scheduling_service.c:114-118` — the delete command passes `data[1]` as the APID and `data[2]` as the sequence count, with only `data[1] < LAST_APP_ID` gated; zero passes. The pool's allocation path (`find_schedule_pos()`) keys on `pos_taken`, not on this counter, so allocation is unaffected; the counter's single read (`:106`) compares it against `SC_MAX_STORED_SCHEDULES` to set the pool-full flag, and a wrapped counter (255) suppresses that flag — combined with the separately reported slot-leak behavior, the flag's timing shifts. A chained replay (two deletes, then fifteen valid inserts) confirms the broken check end-to-end: the pool fills physically (slot 14 marked taken) while the flag never sets, because the wrapped counter reads 13 at the fifteenth insert.

### PoC

`poc/poc_counter_underflow.bin` contains two frames addressed to node 1: two ST[11]/5 delete commands with `app_id = 0` and `seq_count = 0` — an identity that matches the zero-initialized first slot on an empty pool. `poc/build_poc_batch3.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_counter_underflow.bin
```

### Observation

A GDB breakpoint on the decrement line shows both deletes matching the empty first slot and the counter wrapping:

```text
[n7] 递减命中 apid=0 seqc=0 递减前 nmbr=0
[n7] 递减命中 apid=0 seqc=0 递减前 nmbr=255
```

The first delete decrements the counter from 0 to 255 (the match hits a slot that was never occupied), and the second repeats the decrement. The matched slot's `pos_taken` is false at the match — the delete claims to release a record that was never stored. No memory-safety consequence follows from the counter alone in the current code; the finding is the unguarded underflow and the resulting desynchronization between the counter and the pool's actual occupancy. Neither the counter nor the flag has any other reader in the tree, so the current functional impact is the state distortion itself.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
