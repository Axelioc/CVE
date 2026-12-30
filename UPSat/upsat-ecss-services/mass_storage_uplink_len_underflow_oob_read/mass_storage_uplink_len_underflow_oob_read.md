### Overview

- Vendor : Libre Space Foundation, UPSat project
- Product : upsat-ecss-services
- Version : master, commit 616003e
- Vulnerability Class : Out-of-bounds Read (CWE-125)

### Description

A vulnerability was identified in the upload handler of the UPSat upsat-ecss-services mass-storage service. `mass_storage_app()` computes the upload size as `pkt->len - 3` with no lower bound on `pkt->len`, so an upload command with a one-byte payload wraps the unsigned 16-bit size to 65534. `mass_storage_storeFile()` passes that size to `f_write()`, which copies 65534 bytes starting at the fourth byte of the source packet's data area — a 198-byte row inside the static packet pool — into the persistent storage file. The copy reads the remainder of the packet pool and adjacent memory into the stored file; the storage layer caps each stored file at 8192 bytes, so a one-byte upload stores 8191 bytes of pool memory beyond the legitimate content. The command requires no authentication or state prerequisite.

### Vulnerability details

`services/mass_storage_service.c:195` — the upload size is computed from the declared packet length with no lower-bound check:

```c
uint16_t size = pkt->len - 3;
```

The packet length is validated only for the upper direction during unpacking, and lengths of 0-2 pass (`services/service_utilities.c:143` bounds `size < MAX_PKT_SIZE`; the length consistency check enforces `pkt->len == size - 7` before normalization). A one-byte payload gives `size = 65534`.

`services/mass_storage_service.c:353-422` — `mass_storage_storeFile()` takes the size as the write length; the sanity assertion on the size (`:366`) is commented out, and the write at `:406` passes `*size` directly to `f_write()`:

```c
res = f_write(&fp, buf, *size, (void *)&byteswritten);
```

`buf` is `&pkt->data[3]` — the fourth byte of the source packet's data area. `core/pkt_pool.c:100` — pool packets' `data` pointers target 198-byte rows of the static pool structure (`core/pkt_pool.h:9`, `PKT_NORMAL` = 198), so the copy source starts inside the pool and runs past the packet row, the rest of the pool structure, and into adjacent memory. The stored file therefore contains up to 8192 bytes of packet-pool memory per stored file under this code path.

### PoC

`poc/poc_uplink_underflow.bin` contains a single frame addressed to node 1: an ST[15]/14 upload command whose payload is one byte carrying the scheduling store id (13). The wrapped size directs the store operation to read 65534 bytes starting at the fourth byte of the 198-byte packet row. `poc/build_poc_reports.py` regenerates the file.

```bash
harness_scan/harness_scan_plain --node 1 < harness_scan/poc/poc_uplink_underflow.bin
```

### Observation

Breaking at the store call after `f_write()` returns shows the wrapped request size and the stored file length:

```text
Breakpoint 1, mass_storage_storeFile (sid=SCHS, file=0,
    buf=0x5555555e1db9 <pkt_pool+921>, size=0x7ffff54001d0)
    at services/mass_storage_service.c:407
$1 = 65534
$2 = 8192
```

The store request carries the wrapped size (65534) and the storage file holds 8192 bytes — 8191 bytes beyond the one-byte payload — copied from the packet pool starting at `pkt_pool+921`, the fourth byte of the source packet's 198-byte row. Payloads of three or more bytes keep the copy source within the packet's own data (`size = pkt->len - 3` bytes from a row sized for the payload), so the out-of-bounds read is specific to the underflowed one- and two-byte payloads.

### References

- https://gitlab.com/librespacefoundation/upsat/upsat-ecss-services (UPSat upsat-ecss-services upstream)
