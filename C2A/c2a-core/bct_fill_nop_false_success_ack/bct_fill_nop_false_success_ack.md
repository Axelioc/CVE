### Overview

- Vendor : ISSL, The University of Tokyo
- Product : c2a-core
- Version : v3.10.1, develop commit e4bd719
- Vulnerability Class : Return of Wrong Status Code (CWE-393)

### Description

A vulnerability was identified in the block-command facility of C2A core (version 3.10.1, commit e4bd719464da7e3b2a0e6427fe9aa2ad2e973367). The affected function is `Cmd_BCT_FILL_NOP()` of the file `src_core/TlmCmd/block_command_table.c` — the handler of the ground command `BCT_FILL_NOP` (0x001D), which pre-registers `num_nop` NOP commands at the current position of the block-command table's position pointer; its precondition requires the parked position and `num_nop` to total ten, i.e. the command is meant to complete a block of ten cells. After the two parameter prechecks pass (`num_nop` within 1-10 and `pos.cmd + num_nop == 10`, `:524-525`), the registration loop (`:527-531`) discards the return value of every `BCT_register_cmd()` call (`:530`) and the handler returns `CCP_EXEC_SUCCESS` unconditionally (`:533`). The prechecks cannot close the state they were written for, because the position pointer itself can be parked beyond a block's registered length: `BCT_SET_BLOCK_POSITION` (0x001A) stores any position that passes `BCT_check_position()` (`:159-171`), which validates only the table limits — block number below `BCT_MAX_BLOCKS` and cell number below `BCT_MAX_CMD_NUM` — and never consults the registered length of the target block. A sender with telecommand access therefore clears a block (registered length 0), parks the pointer at cell 5 of it, and sends `BCT_FILL_NOP` with `num_nop = 5`: the prechecks pass, every one of the five registrations is rejected by the continuity check inside `BCT_register_cmd()` (`pos.cmd > length` returns `BCT_ISORATED_CMD`, `:185-188`), the rejection repeats for all remaining cells because a rejected registration does not advance the position (`:198`), and the `BCT_FILL_NOP` acknowledgement still reports success although not a single cell was written. The sender — or an onboard sequence relying on the acknowledgement — believes the block was filled as planned; the discrepancy surfaces only when the block is next activated, where `BCE_activate_block()` refuses the block as `BCT_DEFECTIVE_BLOCK` because its length does not match the parked position (`src_core/TlmCmd/block_command_executor.c:137-140`), so the failure of the fill is deferred instead of being reported at the failing command. No memory corruption is involved; the defect is the wrong status code and the resulting deferred state inconsistency. The published command specification of a command-syntax-aware fuzzing campaign against this target covers `BCT_FILL_NOP` with candidate argument values that include values outside the handler's accepted range; whether that campaign ever reached the false-success state, which additionally requires parking the position pointer inside a cleared block first, cannot be determined from the specification.

### Vulnerability details

The commands involved are ordinary ground telecommands: the dispatcher hands packets addressed to the spacecraft to `CA_execute_cmd()`, which calls the handler looked up by command code (`src_core/TlmCmd/packet_handler.c:239-243`, `src_core/TlmCmd/command_analyze.c:70-82`).

`src_core/TlmCmd/block_command_table.c:148-171` — the position-pointer write behind `BCT_SET_BLOCK_POSITION` (the command handler itself is `:451-470`) and the only validation it performs:

```c
static BCT_ACK BCT_set_position_(const BCT_Pos* pos)
{
  BCT_ACK ack = BCT_check_position(pos);

  if (ack != BCT_SUCCESS) return ack;

  block_command_table_.pos = *pos;

  return BCT_SUCCESS;
}

BCT_ACK BCT_check_position(const BCT_Pos* pos)
{
  if (pos->block >= BCT_MAX_BLOCKS)
  {
    return BCT_INVALID_BLOCK_NO;
  }
  if (pos->cmd >= BCT_MAX_CMD_NUM)
  {
    return BCT_INVALID_CMD_NO;
  }

  return BCT_SUCCESS;
}
```

Neither the registered length of the target block nor the continuity of its cells is consulted; a cleared block has length zero and still accepts any cell number below `BCT_MAX_CMD_NUM`.

`src_core/TlmCmd/block_command_table.c:173-208` — the registration called by the FILL_NOP loop. The continuity check rejects any cell beyond the currently registered length, and only a successful registration advances the position:

```c
BCT_ACK BCT_register_cmd(const CommonCmdPacket* packet)
{
  BCT_ACK ack = BCT_check_position(&block_command_table_.pos);
  uint8_t length;

  if (ack != BCT_SUCCESS) return ack;

  length = BCT_get_bc_length(block_command_table_.pos.block);

  // 現在登録されているコマンド数よりも大きければエラー
  // つまり，登録されているテーブルの上書きはできるが，
  // 未登録のセルを飛ばして，不連続に登録することはできない，はず．
  if (block_command_table_.pos.cmd > length)
  {
    return BCT_ISORATED_CMD;
  }

  ack = BCT_save_cmd_(&block_command_table_.pos, packet);

  if (ack != BCT_SUCCESS)
  {
    return ack;
  }

  // 連続登録に備え、ポインタ位置を進める。上限超過は次回登録時リジェクトされる。
  ++(block_command_table_.pos.cmd);

  // ブロック末尾へのコマンド追加の場合はブロック長を更新する
  if (length < block_command_table_.pos.cmd)
  {
    length = block_command_table_.pos.cmd;
    BCT_set_bc_length_(block_command_table_.pos.block, length);
  }

  return BCT_SUCCESS;
}
```

`BCT_get_bc_length()` (`:134-138`) returns the registered length of the block; a cleared block has length 0 because `BCT_clear_block()` (`:438-449`) resets it. With the pointer parked at cell 5, every registration takes the `pos.cmd > length` branch at `:185` and returns `BCT_ISORATED_CMD` at `:187` without writing the table; the position increment at `:198` is reached only after a successful save (`:190-195`), so a rejected registration leaves the pointer where it is and every remaining cell of the loop is rejected the same way.

`src_core/TlmCmd/block_command_table.c:518-534` — the affected handler. Its prechecks read only `num_nop` and the parked position, so they hold for any parked cell 0-9 (with `num_nop = 10 - pos.cmd`) regardless of the block's registered length; the rejections could reach the caller only through `BCT_register_cmd()`'s return value, which the loop drops at `:530`:

```c
CCP_CmdRet Cmd_BCT_FILL_NOP(const CommonCmdPacket* packet)
{
  static CommonCmdPacket temp_packet_;
  cycle_t ti;
  uint8_t num_nop = CCP_get_param_from_packet(packet, 0, uint8_t);

  if (num_nop > 10 || num_nop < 1) return CCP_make_cmd_ret_without_err_code(CCP_EXEC_ILLEGAL_PARAMETER);
  if (block_command_table_.pos.cmd + num_nop != 10) return CCP_make_cmd_ret_without_err_code(CCP_EXEC_ILLEGAL_CONTEXT);

  for (ti = 11 - (cycle_t)num_nop; ti < 11; ++ti)
  {
    CCP_form_tlc(&temp_packet_, ti, Cmd_CODE_NOP, NULL, 0);
    BCT_register_cmd(&temp_packet_);
  }

  return CCP_make_cmd_ret_without_err_code(CCP_EXEC_SUCCESS);
}
```

The return at `:533` is the tail of the function: every input that passes `:524-525` leaves the handler with `CCP_EXEC_SUCCESS`, whether or not a single cell was written.

`src_core/TlmCmd/block_command_executor.c:128-147` — activation is where the state mismatch first becomes observable. It compares the registered length with the parked position and reports the block as defective when they differ:

```c
BCT_ACK BCE_activate_block(void)
{
  bct_id_t block = block_command_table->pos.block;
  BCE_Params* bc_exe_params;

  if (block >= BCT_MAX_BLOCKS) return BCT_INVALID_BLOCK_NO;

  bc_exe_params = BCE_get_bc_exe_params_(block);

  if (BCT_get_bc_length(block) != block_command_table->pos.cmd)
  {
    return BCT_DEFECTIVE_BLOCK;
  }

  bc_exe_params->is_active = 1;

  BCE_set_bc_exe_params_(block, bc_exe_params);

  return BCT_SUCCESS;
}
```

`BCT_DEFECTIVE_BLOCK` is enum value 4 (`src_core/TlmCmd/block_command_table.h:130-141`); `BCT_convert_bct_ack_to_ccp_cmd_ret` (`block_command_table.c:386-416`, case `:400-401`) converts it to `CCP_EXEC_ILLEGAL_CONTEXT` (= 3, `src_core/TlmCmd/common_cmd_packet.h:45-49`) carrying the BCT acknowledgement as the error code — the `exec_sts = 3, err_code = 0x4` observation below. Had the registrations of the preceding `BCT_FILL_NOP` really succeeded, the length would match the parked position and activation would return success, as it does for the control arm below.

The build under test resolves the table limits to `BCT_MAX_BLOCKS = 90`, `BCT_MAX_CMD_NUM = 16` and `BCT_CMD_MAX_LENGTH = 32`: the core defaults in `src_core/TlmCmd/block_command_table.h:10-15` (64/32/383) are overridden by `src_user/Settings/TlmCmd/block_command_table_params.h:8-17`. The defect does not depend on these numbers — the checks quoted above use the macros but not their values.

### PoC

The command codes in the frames below are the ones of the `src_user` configuration of the AOBC flight software repository `ut-issl/c2a-aobc` used for the reproduction. The `minimum_user` example configuration bundled with the core registers the same commands under different codes: `BCT_CLEAR_BLOCK` 0x0019 → 0x0023, `BCT_SET_BLOCK_POSITION` 0x001A → 0x0024, `BCT_FILL_NOP` 0x001D → 0x0027, `BCE_ACTIVATE_BLOCK` 0x001E → 0x0028.

`poc/c6_chain_r1.json` lists the frames of the recorded run as hex strings and `poc/c6_chain.bin` is the identical byte stream with the frames concatenated; `poc/gen_c6_frames.py` regenerates both with per-field re-parse checks, and `poc/gdb_c6_siteA.gdb` is the GDB batch script used for the mechanism evidence below. The raw evidence logs are attached under `poc/logs/`.

Each frame is a little-endian command ID, a little-endian parameter length and the parameter bytes. Multi-byte parameters are parsed through `ENDIAN_memcpy()`, which reverses byte order on little-endian builds (`src_core/Library/endian.c:11-21`), so every multi-byte value inside the parameters is written big-endian on the wire; single-byte parameters are unaffected. The frames are sent to the same service instance in the listed order: the harness feed passes the concatenated stream on stdin and the intake splits frames by the declared parameter length, while the UDP replay sends one frame per datagram and waits for the four-byte acknowledgement between frames.

Steps 1-4 fill and activate block 40 from a parked cell (defective), steps 5-8 repeat the same shape on block 41 (defective), and steps 9-12 fill block 42 from cell 0 (genuine, control):

| step | command | frame | parameter | acknowledgement |
|---|---|---|---|---|
| 1 | `BCT_CLEAR_BLOCK` (0x0019) | `190002000028` | block = 40 | `00000000` |
| 2 | `BCT_SET_BLOCK_POSITION` (0x001A) | `1a000300002805` | block = 40, cell = 5 | `00000000` |
| 3 | `BCT_FILL_NOP` (0x001D) | `1d00010005` | num_nop = 5 | `00000000` |
| 4 | `BCE_ACTIVATE_BLOCK` (0x001E) | `1e000000` | none | `03000000` |
| 5 | `BCT_CLEAR_BLOCK` (0x0019) | `190002000029` | block = 41 | `00000000` |
| 6 | `BCT_SET_BLOCK_POSITION` (0x001A) | `1a000300002903` | block = 41, cell = 3 | `00000000` |
| 7 | `BCT_FILL_NOP` (0x001D) | `1d00010007` | num_nop = 7 | `00000000` |
| 8 | `BCE_ACTIVATE_BLOCK` (0x001E) | `1e000000` | none | `03000000` |
| 9 | `BCT_CLEAR_BLOCK` (0x0019) | `19000200002a` | block = 42 | `00000000` |
| 10 | `BCT_SET_BLOCK_POSITION` (0x001A) | `1a000300002a00` | block = 42, cell = 0 | `00000000` |
| 11 | `BCT_FILL_NOP` (0x001D) | `1d0001000a` | num_nop = 10 | `00000000` |
| 12 | `BCE_ACTIVATE_BLOCK` (0x001E) | `1e000000` | none | `00000000` |

The recorded input appends one further, unrelated frame (`0300040000000000`, an `AM_INITIALIZE_APP` command, 0x0003, sent as part of the same verification session); it is acknowledged with `00000000` and plays no role in this defect. The frames that reach the vulnerable branch are the `BCT_FILL_NOP` frames of steps 3 and 7: their `num_nop` passes the prechecks at `:524-525` while the parked positions (cell 5 and cell 3 of length-zero blocks) send every registration to the `BCT_ISORATED_CMD` return at `:187`.

Run:

```bash
./c2a_harness_asan < poc/c6_chain.bin
# steps 3 and 7 are acknowledged exec_sts=0; the activations of steps 4 and 8 return exec_sts=3 err_code=0x4
```

Replaying the same twelve frames over the UDP command channel produces the acknowledgements of the table above (record in `poc/logs/replay_results.json`; the UDP acknowledgement is the two-byte little-endian execution status followed by `0000`). The GDB evidence below was captured with the attached batch script `poc/gdb_c6_siteA.gdb`, which sets breakpoints at the two source lines and feeds the same recorded input.

### Observation

Three harness runs and three UDP replay runs produce identical results. From the harness log (`poc/logs/c6_chain_r1.log`):

```text
[harness] frame=3 exec_sts=0 err_code=0x00000000 result=NORMAL_EXIT
[harness] frame=4 exec_sts=3 err_code=0x00000004 result=NORMAL_EXIT
[harness] frame=7 exec_sts=0 err_code=0x00000000 result=NORMAL_EXIT
[harness] frame=8 exec_sts=3 err_code=0x00000004 result=NORMAL_EXIT
[harness] frame=11 exec_sts=0 err_code=0x00000000 result=NORMAL_EXIT
[harness] frame=12 exec_sts=0 err_code=0x00000000 result=NORMAL_EXIT
```

The `BCT_FILL_NOP` frames of the two defective arms are acknowledged with `exec_sts = 0` (`CCP_EXEC_SUCCESS`), yet the activation of the very same blocks in the immediately following frames returns `exec_sts = 3` (`CCP_EXEC_ILLEGAL_CONTEXT`) with `err_code = 0x4` (`BCT_DEFECTIVE_BLOCK`): the blocks the previous command claimed to have filled are refused as defective, with length 0 against a parked position of 5 and 3 respectively. In the control arm the same command genuinely fills a block from cell 0 and its activation returns success (frames 11-12); an activation success would also have been the outcome for the defective arms had the registrations really been written, so the activation result discriminates the parked-pointer fill from the genuine fill within one process.

The GDB run ties the wrong acknowledgement to the mechanism of the previous section. The breakpoint at the `BCT_ISORATED_CMD` return (`block_command_table.c:187`) fires exactly twelve times — five times with `block=40 pos.cmd=5 length=0` and seven times with `block=41 pos.cmd=3 length=0` — and the breakpoint at the unconditional success tail (`:533`) fires exactly three times, once per `BCT_FILL_NOP` frame (`poc/logs/siteA.txt`):

```text
ISORATED hit: block=40 pos.cmd=5 length=0
ISORATED hit: block=40 pos.cmd=5 length=0
ISORATED hit: block=40 pos.cmd=5 length=0
ISORATED hit: block=40 pos.cmd=5 length=0
ISORATED hit: block=40 pos.cmd=5 length=0
FILL_NOP final return reached (unconditional CCP_EXEC_SUCCESS)
...
ISORATED hit: block=41 pos.cmd=3 length=0
ISORATED hit: block=41 pos.cmd=3 length=0
ISORATED hit: block=41 pos.cmd=3 length=0
ISORATED hit: block=41 pos.cmd=3 length=0
ISORATED hit: block=41 pos.cmd=3 length=0
ISORATED hit: block=41 pos.cmd=3 length=0
ISORATED hit: block=41 pos.cmd=3 length=0
FILL_NOP final return reached (unconditional CCP_EXEC_SUCCESS)
...
FILL_NOP final return reached (unconditional CCP_EXEC_SUCCESS)
```

Within each defective arm all hits carry the same `pos.cmd` and `length=0`: not a single registration succeeds, the parked position never advances, and the handler still returns success each time. The control arm contributes no hits at the `:187` breakpoint, confirming that its ten registrations genuinely succeed. The service process stays alive throughout every run and exits normally; the impact of the defect is the false success acknowledgement and the defectively-filled block state it conceals, exposed only at activation time — not any memory-safety violation.

### References

- https://github.com/ut-issl/c2a-core (C2A core upstream)
- https://github.com/arkedge/c2a-core (arkedge fork)
