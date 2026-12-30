### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the schedule-release enable/disable handler of the UPSat upsat-ecss-services scheduling service. `enable_disable_schedule_apid_release()` writes `sc_s_state.schs_apids_enabled[apid - 1]` with `apid` taken directly from the command's fourth payload byte; the guard requires only `apid < LAST_APP_ID` (8), so `apid = 0` passes and indexes the array at -1. Because the preceding member of the state structure is the single-byte pool-full flag `sch_arr_full` with no padding between them, the write with index -1 lands exactly on that flag — a debugger-verified address match — turning a one-byte semantic overwrite of the pool-full flag into a single command. The read side of the same confusion exists in the release loop (`services/scheduling_service.c:174`), which reads `schs_apids_enabled[app_id - 1]` for stored schedules whose `app_id` is likewise unvalidated. In the current code the overwritten flag has no reader, so the direct functional impact is the corruption of the pool-full flag and the misreading of the pool-full flag as an APID enable bit; the defect class (negative index from an unvalidated zero) is the finding.

### Vulnerability details

`services/scheduling_service.c:359-371` — the handler's gates and the indexed write:

```c
if(!C_ASSERT( apid < LAST_APP_ID) == true)               { return SATR_ERROR; }

if( subtype == SCHS_ENABLE_RELEASE ){
    sc_s_state.schs_apids_enabled[apid-1] = true; }
else{
    sc_s_state.schs_apids_enabled[apid-1] = false; }
```

`apid` is the command's fourth payload byte (ST[11]/1 enables, ST[11]/2 disables); zero passes the `< 8` guard. `services/scheduling_service.h` — the state structure declares `sch_arr_full` immediately before `schs_apids_enabled[LAST_APP_ID-1]`, so index -1 resolves to the flag byte; a debugger confirms the write target and the flag share an address (0x…856a) and that the flag changes from 0 to true on the enable command.

`services/scheduling_service.c:174` — the release loop reads the same array with the same off-by-one potential for stored schedules whose `app_id` is zero; the insert and load paths accept `app_id = 0` (`:939-942`), so a zero-APID record can reach the read. For `app_id` values above the table bound (reachable through the load path, which does not validate `app_id`), the read extends up to 254 bytes past the array into adjacent globals.

### PoC

`poc/poc_enable_apid0.bin` contains a single frame addressed to node 1: an ST[11]/1 enable-release command whose fourth payload byte is 0. `poc/build_poc_batch3.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_enable_apid0.bin
```

### Observation

A GDB breakpoint on the indexed write shows the zero APID resolving to the flag byte's address, and the write flipping it:

```text
[n6] 写点执行 apid=0 目标地址=0x5555555f856a  sch_arr_full 地址=0x5555555f856a 写前值=0
```

The write target and the `sch_arr_full` flag are the same address, and the flag byte changes from 0 to true by the command. In the current code the flag is written at five sites and read nowhere, so the corruption has no immediate functional consumer; the finding is the negative-index write itself and the misreading of the pool-full flag as an APID enable state that any future reader of either field would inherit; the same negative index is also reachable on the read side (the release loop at `:174` indexes the array for stored schedules whose `app_id` is zero), so the illegal index is bidirectional.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
