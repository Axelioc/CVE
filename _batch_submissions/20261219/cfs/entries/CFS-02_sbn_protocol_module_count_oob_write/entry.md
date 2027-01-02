### Overview

- Vendor : NASA Core Flight System
- Product : cFS Software Bus Network application
- Version : cFS v7.0.2-rc1, SBN as bundled
- Vulnerability Class : Out-of-bounds Write (CWE-787)

### Description

A vulnerability was identified in the SBN configuration loader of NASA cFS v7.0.2-rc1. `LoadConf()` uses the table-controlled `ProtocolCnt` as the loop bound for `IfOps[]` and `ProtocolModules[]`, but neither the table registration nor the loop checks that the count is at most `SBN_MAX_MOD_CNT` (8). A crafted configuration with 9 successfully initialized protocol entries reaches index 8. The resulting `IfOps[8]` write lands in adjacent global storage and overwrites `ProtocolModules[0]` and `ProtocolModules[1]`; the following module-ID store advances into the adjacent filter-module storage. The table can be uploaded through CFDP and activated through the table services, followed by the SBN reload command, without replacing a local startup file or restarting ES.

### Vulnerability details

`apps/sbn/fsw/platform_inc/sbn_platform_cfg.h:88-89` defines the capacity as 8, while `apps/sbn/fsw/src/sbn_app.h:96-102` places the protocol interface, protocol module-ID and filter module-ID arrays consecutively in `SBN_AppData`:

```c
SBN_IfOps_t           *IfOps[SBN_MAX_MOD_CNT];
CFE_ES_ModuleID_t      ProtocolModules[SBN_MAX_MOD_CNT];
CFE_ES_ModuleID_t      FilterModules[SBN_MAX_MOD_CNT];
```

`apps/sbn/fsw/src/sbn_app.c:1167-1189` performs no count check before the two indexed writes:

```c
for (ModuleIdx = 0; ModuleIdx < SBN_AppData.ConfTbl->ProtocolCnt; ModuleIdx++)
{
    Ops = (SBN_IfOps_t *)LoadConf_Module(
        &SBN_AppData.ConfTbl->ProtocolModules[ModuleIdx], &ModuleID);
    ...
    if (Ops->InitModule(...) != SBN_SUCCESS)
    {
        return SBN_ERROR;
    }

    SBN_AppData.IfOps[ModuleIdx]           = Ops;
    SBN_AppData.ProtocolModules[ModuleIdx] = ModuleID;
}
```

`apps/sbn/fsw/src/sbn_app.c:1429-1433` — SBN registers the configuration table with a NULL validation callback:

```c
    if ((Status = CFE_TBL_Register(&SBN_AppData.ConfTblHandle,
                                   "SBN_ConfTbl",
                                   sizeof(SBN_ConfTbl_t),
                                   CFE_TBL_OPT_DEFAULT,
                                   NULL))
        != CFE_SUCCESS)
```

`ProtocolCnt` is an `8`-bit field in the configuration table, and the table service does not impose the SBN-specific module-count limit.

The 9th iteration also has a table-layout constraint: the configuration structure stores `8` complete protocol entries before `ProtocolCnt`. Index 8 therefore reads a 102-byte alias region beginning at the count field and continuing into padding and the first filter entry, rather than a separate 9th protocol entry. The PoC places a valid `SBN_UDP_Ops` symbol and base EID in that aliased region and sets `FilterCnt=0` and `PeerCnt=0`. Entries 0–8 must all load and initialize before the out-of-bounds stores are reached.

### PoC

The attached `poc/sbn_proto9.tbl` is a 5084-byte CFE table image containing the crafted protocol count and aliased 9th entry. The `poc/remote_cfs_probe.py` script provides CFDP upload, TBL LOAD/ACTIVATE and SBN reload commands for the pc-linux CI_LAB UDP entry point.

Using an isolated cFS instance with CF, CI_LAB and SBN enabled:

```bash
python3 remote_cfs_probe.py --cfdp --file sbn_proto9.tbl \
  --dest /cf/tmp/sbn_proto9.tbl --wakeups 18
python3 remote_cfs_probe.py --tbl --tbl-file /cf/tmp/sbn_proto9.tbl \
  --activate SBN.SBN_ConfTbl --sbn-reload
```

The first command uploads the table through CFDP. The second loads and activates it in the table service and then sends the 8-byte SBN command with message ID `0x18FA` and command code 110. That reload path calls `Cleanup()` and `CFE_TBL_Update()` before re-entering `Init()` and `LoadConf()`.

### Observation

The uploaded table matches the source file by SHA-256, and TBL reports a successful load into the working buffer. During the reload, all 9 protocol entries reach initialization. GDB at the 9th iteration shows:

```text
PREWRITE idx=8 ... Ops=0x7ffff70000c0
IfOps8_addr=0x7ffff7138a10
ProtocolModules8_addr=0x7ffff7138a30
AFTER_IFOP_WRITE IfOps8=0x7ffff70000c0 expected Ops=0x7ffff70000c0
```

In this build, `IfOps[8]` overlaps the first two 4-byte protocol module IDs. Instruction-level inspection of the following store places `ProtocolModules[8]` in the adjacent filter-module array.

The following captures show the actual replay and the diagnostic output described above.

![Ninth protocol-module initialization and adjacent-array observation](image/sbn_protocol_module_count_oob_write/poc_20261221.png)

### References

- https://github.com/nasa/cFS (NASA Core Flight System upstream)
