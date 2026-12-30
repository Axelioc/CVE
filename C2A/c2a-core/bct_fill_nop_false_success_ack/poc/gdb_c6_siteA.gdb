# Mechanism evidence at the two source sites in block_command_table.c (ASCII only):
#   :187  return BCT_ISORATED_CMD;  inside BCT_register_cmd
#         (reached when block_command_table_.pos.cmd > registered block length)
#   :533  return CCP_make_cmd_ret_without_err_code(CCP_EXEC_SUCCESS);
#         unconditional tail of Cmd_BCT_FILL_NOP (BCT_register_cmd return value dropped)
# Input: 13-frame chain (blocks 40/41/42); expect ISORATED hits at
#   block=40 pos.cmd=5 length=0 x5 and block=41 pos.cmd=3 length=0 x7,
#   and the unconditional success tail hit 3 times.
set confirm off
set pagination off
set env ASAN_OPTIONS=detect_leaks=0
break block_command_table.c:187
commands
silent
printf "ISORATED hit: block=%d pos.cmd=%d length=%d\n", block_command_table_.pos.block, block_command_table_.pos.cmd, length
continue
end
break block_command_table.c:533
commands
silent
printf "FILL_NOP final return reached (unconditional CCP_EXEC_SUCCESS)\n"
continue
end
# Run from the report directory (the one holding poc/):
#   gdb -q -x poc/gdb_c6_siteA.gdb --args ./c2a_harness_asan
run < poc/c6_chain.bin
quit
