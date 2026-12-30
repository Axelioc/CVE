# 【用法】在报告根目录（含 poc/ 的那一层）运行，被调试程序从标准输入读命令帧：gdb -q -x poc/gdb_c3_harness.gdb --args ./c2a_harness_asan
set pagination off
set confirm off
set env ASAN_OPTIONS=detect_leaks=0
handle SIGSEGV nostop noprint pass
break PH_dispatch_command
run < poc/inputs/c3_register.bin
continue
finish
delete breakpoints
call CCP_set_id(&packet, 0x15)
call CCP_set_param(&packet, param_buf, 4)
call PH_dispatch_command(&packet)
bt 15
quit
