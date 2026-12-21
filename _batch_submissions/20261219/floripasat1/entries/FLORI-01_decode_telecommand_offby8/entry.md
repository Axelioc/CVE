### Overview

- Vendor : SpaceLab, Universidade Federal de Santa Catarina
- Product : FloripaSat-1 OBDH firmware
- Version : 1.1.0, commit e24bf3e
- Vulnerability Class : Out-of-bounds Read (CWE-125), Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the FloripaSat-1 OBDH firmware (version 1.1.0, Production). The affected function is `decode_telecommand()` in `obdh/firmware/util/link.c`. Its payload-copy loop uses the complete packet length `len` instead of the payload length `len - 8`, and it does not check the 220-byte capacity of `telecommand.data`. A raw packet with `len >= 8` reaches the loop; the communications task calls the decoder after `try_to_receive()` whenever the returned length is at least 8. The 8 excess iterations read past the end of the input packet. For longer packets, the same loop also writes beyond `data[220]`. AddressSanitizer reproduces a heap out-of-bounds read at `link.c:53` for a 225-byte input and a stack out-of-bounds write at the same statement for a 231-byte input.

### Vulnerability details

`obdh/firmware/util/link.c:34-59` — the decoder copies `len` bytes from `raw_package + 8` into `telecommand.data`:

```c
telecommand_t  decode_telecommand(uint8_t *raw_package, uint16_t len) {
    telecommand_t telecommand;

    telecommand.id = raw_package[0];
    telecommand.src_callsign[0] = raw_package[1];
    telecommand.src_callsign[1] = raw_package[2];
    telecommand.src_callsign[2] = raw_package[3];
    telecommand.src_callsign[3] = raw_package[4];
    telecommand.src_callsign[4] = raw_package[5];
    telecommand.src_callsign[5] = raw_package[6];
    telecommand.src_callsign[6] = raw_package[7];

    uint16_t i = 0;
    for(i=0; i<len; i++)
    {
        telecommand.data[i] = raw_package[i+8];
    }

    telecommand.data_len = len-8;

    return telecommand;
}
```

The first `len - 8` iterations cover the declared payload. The remaining 8 iterations use `i = len - 8` through `len - 1`, so `raw_package[i + 8]` ranges from `raw_package[len]` through `raw_package[len + 7]`, beyond the input length.

`obdh/firmware/include/floripasat_def.h:108-113` — the destination array has a fixed capacity of 220 bytes:

```c
typedef struct {
    uint8_t id;
    uint8_t src_callsign[7];
    uint8_t data[220];
    uint16_t data_len;
} telecommand_t;
```

When `len > 220`, the loop index also reaches `data[220]` and above. The exact first fault observed by AddressSanitizer depends on the input length and object layout: a 225-byte allocation stops at the source read beyond the packet, while a 231-byte input reaches writes beyond the stack object before the corresponding source read is reported.

`obdh/firmware/src/communications_task.c:128-132` — the task dispatches the decoded command:

```c
data_len = try_to_receive(data);
if (data_len >= 8) {
    received_telecommand = decode_telecommand(data, data_len);

    switch(received_telecommand.id) {
```

No payload-length subtraction or destination-capacity check occurs before the copy.

### PoC

Place the attached `poc/` directory as `harness_link/` beside `obdh/` in the firmware source tree, then run:

```bash
cd harness_link
bash build.sh
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 ./fuzz_link_asan poc_len225.bin
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 ./fuzz_link_asan poc_len231.bin
```

The file-input driver allocates exactly the file length for the raw packet and calls `decode_telecommand()` with that length. The attached `poc_len225.bin` and `poc_len231.bin` are the representative inputs used below.

### Observation

For `len=225`, AddressSanitizer reports the source read beyond the 225-byte allocation:

```text
ERROR: AddressSanitizer: heap-buffer-overflow
READ of size 1
    #0 in decode_telecommand ../obdh/firmware/util/link.c:53
0x... is located 0 bytes after 225-byte region [...]
SUMMARY: AddressSanitizer: heap-buffer-overflow ../obdh/firmware/util/link.c:53 in decode_telecommand
```

For `len=231`, AddressSanitizer reports the destination write:

```text
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 1
    #0 in decode_telecommand ../obdh/firmware/util/link.c:53
    #1 in main harness_link/fuzz_main.c:18
'telecommand' (line 35) <== Memory access overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow ../obdh/firmware/util/link.c:53 in decode_telecommand
```

Both reports identify the assignment at `link.c:53`. The first demonstrates the 8-byte over-read past the input packet; the second demonstrates that a longer input also corrupts the stack destination through the unbounded `data[i]` write.

The heap over-read for the 32-byte input is shown below; the longer-input destination write is reproduced by the attached 231-byte input.

![Heap over-read in decode_telecommand](image/decode_telecommand_offby8/screenshot.png)

### References

- https://github.com/floripasat/obdh (FloripaSat-1 OBDH firmware, version 1.1.0)
