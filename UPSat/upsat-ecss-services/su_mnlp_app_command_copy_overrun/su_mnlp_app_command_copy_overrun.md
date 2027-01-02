### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Write (CWE-787), Infinite Loop (CWE-835)

### Description

A vulnerability was identified in the UPSat upsat-ecss-services science-unit command handler. `su_nmlp_app()` copies ST[18] application data into the 255-byte `s_seq.command` array using a `uint8_t` loop index and `spacket->len` as the upper bound. For `spacket->len >= 256`, the index wraps from 255 to 0 instead of reaching the packet-length bound, so the condition remains true and the loop repeatedly writes through `command[255]` and the adjacent out-of-bounds index. A single ST[18]/4 command reaches the handler directly. Lengths 256 and 257 reproduce an AddressSanitizer stack-buffer-overflow write at `core/su_mnlp.c:64`; the uninstrumented handler does not return within the observation window.

### Vulnerability details

`core/su_mnlp.c:52-66` — the sequence structure is local, and the copy index is an 8-bit unsigned integer:

```c
SAT_returnState su_nmlp_app( tc_tm_pkt *spacket){

    SAT_returnState exec_state = SATR_ERROR;
    science_unit_script_sequence s_seq;

    if( spacket->ser_subtype >= 4 && spacket->ser_subtype <= 14){
        s_seq.cmd_id = spacket->data[0];
        s_seq.command[0] = spacket->data[0];
        s_seq.len = spacket->data[1];
        s_seq.command[1] = spacket->data[1];

        for(uint8_t o=2;o<spacket->len;o++){
            s_seq.command[o] = spacket->data[o];
        }
    }
```

`core/su_mnlp.h:166-183` — `command` has 255 elements:

```c
uint8_t command[255];
```

When `o=255`, the expression `s_seq.command[o]` accesses one element past the valid indices 0–254. Incrementing the `uint8_t` index wraps it to 0. For any `spacket->len >= 256`, every subsequent comparison `o < spacket->len` remains true, and the loop cycles through 0–255. The out-of-bounds access therefore repeats at the same boundary position rather than advancing to sequentially higher indices.

`platform/obc/obc.c:98-100` — ST[18] packets are routed to `su_nmlp_app`:

```c
}else if(id == SYSTEM_APP_ID && pkt->ser_type == TC_SU_MNLP_SERVICE) {
    ...
    res = su_nmlp_app(pkt);
}
```

Subtypes 4–14 are handled after ordinary packet-length consistency checks. No maximum service-data length check prevents a packet of 256 bytes or more from reaching the copy.

### PoC

Place the attached `poc/` contents in `harness_scan/`, build that driver, and run from the source-tree root.

The attached `poc/poc_su_mnlp_app.bin` is a single ST[18]/4 frame with 300 bytes of application data. Send it to node 1:

```bash
timeout 5 env ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 ./harness_scan/harness_scan_asan --node 1 < harness_scan/poc_su_mnlp_app.bin
timeout 3 ./harness_scan/harness_scan_plain --node 1 < harness_scan/poc_su_mnlp_app.bin
```

The same packet format with application-data lengths 255, 256 and 257 gives a precise boundary: 255 returns normally, while 256 and 257 report the write at `su_mnlp.c:64`.

### Observation

AddressSanitizer reports a one-byte write through the stack object boundary:

```text
FRAME ... type=18 sub=4
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 1
    #0 in su_nmlp_app core/su_mnlp.c:64
's_seq' ... <== Memory access overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow core/su_mnlp.c:64 in su_nmlp_app
```

With continued reporting, the same fault address and statement repeat as the index wraps. The uninstrumented process stops after entering the command handler and reaches the timeout without returning. These results demonstrate a repeated boundary write and non-terminating loop; they do not show a sequential overwrite of all 300 packet bytes.

The AddressSanitizer and uninstrumented runs are shown below.

![Boundary write and non-returning handler](image/su_mnlp_app_command_copy_overrun/screenshot.png)

### References

- https://github.com/librespacefoundation/upsat-ecss-services (UPSat upsat-ecss-services upstream)
