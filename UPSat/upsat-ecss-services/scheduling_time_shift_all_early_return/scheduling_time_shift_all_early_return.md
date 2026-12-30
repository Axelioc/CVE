### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Return of Wrong Status Code (CWE-393), leading to silent partial application of a batch scheduling command

### Description

A vulnerability was identified in the schedule time-shift handler of the UPSat upsat-ecss-services scheduling service. `time_shift_all_tcs()` is the handler of subservice 15 (`SCHS_TIME_SHIFT_ALL_TCS`), whose documented contract is to time shift "all currently active schedules" forward or backward. In the forward (positive) direction the function writes the shifted release time back to the first matching stored schedule and immediately returns `SATR_OK` from inside the iteration loop, so only the lowest-indexed `REPETITIVE` schedule is shifted; every other stored schedule keeps its old release time. The command still completes with `SATR_OK`, which the verification service converts into a TM[1,1] acceptance-success report, so the operator receives a success acknowledgment for a batch command that was only partially applied. The backward (negative) branch of the same function shifts every matching schedule — the forward/backward asymmetry within one function shows the early return is a leftover from the single-schedule variant rather than an intentional design. The stale release times persist across reboots through the schedule save/load cycle, and re-sending the shift command does not repair the remaining schedules: each resend shifts the same first schedule again while the others never move.

### Vulnerability details

`services/scheduling_service.c:311-347` — the handler iterates over the 15 schedule slots. The loop gate only requires an occupied slot (`pos_taken`) and a `REPETITIVE` event type; the backward branch writes back and `break`s to continue with the next slot, while the forward branch writes back and returns:

```c
for(uint8_t pos = 0; pos < SC_MAX_STORED_SCHEDULES; pos++) {
    if( sch_mem_pool.sc_mem_array[pos].pos_taken == true){
        switch(sch_mem_pool.sc_mem_array[pos].sch_evt){
            case REPETITIVE:
                uint32_t rele_time = sch_mem_pool.sc_mem_array[pos].release_time;
                uint32_t qb_time_now = return_time_QB50();
                uint8_t neg = (ushift_time >> 31) & 0x1;
                uint32_t shift_time_val = (~ushift_time)+ 1;
                uint32_t new_release_t = 0;
                if(neg){ /*then subtract it from release time*/
                    if(shift_time_val >= rele_time){ /*subtraction not possible, erroneous state*/
                        break;
                    }
                    new_release_t = rele_time - shift_time_val;
                    if((new_release_t < qb_time_now)){
                        break;
                    }
                    sch_mem_pool.sc_mem_array[pos].release_time = new_release_t;
                    break;
                }
                /*then add it to release time*/
                new_release_t = rele_time + ushift_time;
                if( new_release_t <= MAX_QB_SECS ){ /*to far to execute, we will not exist until then*/
                    sch_mem_pool.sc_mem_array[pos].release_time = new_release_t;
                    return SATR_OK;
                }
                break;
            break;
        }
    }
}
return SATR_OK;
```

The declared contract contradicts this behavior in two places of the same repository:

`services/scheduling_service.c:303-309` — the handler's own documentation:

```c
/**
 * Time shifts forward/backward all currently active schedules.
 * For repetitive schedules add /substract the repetition time (restrictions apply).
 * For one time schedules add / substract the execution time (QB50).
 * @param time_v
 * @return the execution state.
 */
```

`services/services.h:248` — the subservice definition, directly beside subservice 7, which is the single-schedule variant:

```c
#define SCHS_TIME_SHIFT_ALL_TCS 15 /*subservice 15, Telecommand to time shift (+/-) all active schedule packets*/
```

The single-schedule variant `time_shift_sel_schedule()` (`services/scheduling_service.c:490-532`) targets exactly one record, so its `return` statements are correct there; the all-schedules handler shares its structure and comments, but only the guard paths were converted from `return` to `break` for the loop — the success path kept the early return. The consequence of the skipped schedules is not transient: the periodic dispatcher executes a stored schedule whenever its `release_time <= qb_time` and reschedules it by adding its own `timeout` to the unchanged release time (`services/scheduling_service.c:192-198`), so a command the operator tried to postpone keeps firing on the old timeline every period. The distorted timeline is also persisted by `SCHS_SAVE_SCHEDULES` and restored on boot by `scheduling_service_load_schedules()` (`services/scheduling_service.c:606-688`).

The success return value reaches the operator:

```c
/* services/scheduling_service.c:132 */
exec_state = time_shift_all_tcs(tc_tm_packet->data);
/* services/scheduling_service.c:139 */
tc_tm_packet->verification_state = exec_state;
```

`services/verification_service.c:59-73` maps `SATR_OK` to `TM_VR_ACCEPTANCE_SUCCESS`, so the ground station receives a success verification report while at most one of its stored schedules was shifted.

Triggering requires three telecommands, all attacker-controllable: two ST[11]/4 insert commands (`parse_sch_packet()` forces `pos_taken = true; enabled = true` on every accepted insert, `services/scheduling_service.c:950-953`) and one ST[11]/15 command with a positive shift value. The pool holds 15 slots (`services/scheduling_service.h:20`), and the forward branch's only additional constraint `new_release_t <= MAX_QB_SECS` is satisfied by ordinary operator values.

### PoC

`poc/n8_pos_shift60.bin` contains three frames addressed to node 1, sent in order to one running instance:

1. ST[11]/4 insert — schedule with `release_time = 505021600`, `timeout = 60`, `REPETITIVE`;
2. ST[11]/4 insert — schedule with `release_time = 505121600`, `timeout = 60`, `REPETITIVE`;
3. ST[11]/15 time-shift-all — shift value `+60` (payload bytes `3c 00 00 00`).

`poc/n8_neg_shift60.bin` is identical except the shift value is `-60` (`c4 ff ff ff`), as the controlled comparison. `poc/build_poc_n8_v2.py` regenerates both files. Each insert payload carries the fields below (multi-byte values stored most-significant-byte first); the shift payload carries its 4-byte value in the byte order consumed by `cnv8_32()` (`services/service_utilities.c:36-45`, first byte = least significant byte):

| offset | field | value | meaning |
|---|---|---|---|
| 0 | sub_schedule_id | `01` | required value 1 |
| 1 | num_of_sch_tc | `01` | required value 1 |
| 2-3 | interlock set/ass id | `00 00` | required value 0 |
| 4 | assmnt_type | `01` | required value 1 |
| 5 | sch_evt | `04` | REPETITIVE |
| 6-9 | release_time | `1e 1a 04 a0` / `1e 1b 8b 40` | 505021600 / 505121600 |
| 10-13 | timeout | `00 00 00 3c` | 60 (must be ≥ 60) |
| 14-28 | inner TC packet | app_id 1, distinct seq_count | stored record identity |

Run:

```bash
./harness_asan_pure --node 1 < poc/n8_pos_shift60.bin
gdb -batch -x poc/gdb_n8_v2_pos.gdb ./harness_asan_pure   # breakpoints on :339, :347 and the return
gdb -batch -x poc/gdb_n8_v2_neg.gdb ./harness_asan_pure   # same observation for the -60 comparison
```

### Observation

A breakpoint on the early return (`services/scheduling_service.c:339`) and on the function return shows the +60 command shifting only the first schedule and still reporting success:

```text
[BP339 early-return] rel0=505021660 rel1=505121600 taken0=1 taken1=1
[BP158 after-TIMESHIFT] exec_state=6 rel0=505021660 rel1=505121600 taken0=1 taken1=1
```

Schedule 0 moved from 505021600 to 505021660 (+60); schedule 1 stayed at 505121600; the function-tail return was never reached, and `exec_state = 6` is `SATR_OK`. The `-60` comparison run shows the backward branch shifting both schedules and reaching the function tail:

```text
[BP332 neg-branch writeback-1] pos=0 rele_time=505021600 new_release_t=505021540
[BP332 neg-branch writeback-2] pos=1 rele_time=505121600 new_release_t=505121540
[BP346 final-return] rel0=505021540 rel1=505121540 taken0=1 taken1=1
```

Both directions follow the documented "shift all" contract except the forward direction, which silently applies the shift to one schedule out of two and returns success. The memory-safe, no-crash nature of the defect is itself the impact: the operator's postponement of a batch of scheduled commands takes effect on the first stored schedule only, while the acknowledgment reports full success.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
