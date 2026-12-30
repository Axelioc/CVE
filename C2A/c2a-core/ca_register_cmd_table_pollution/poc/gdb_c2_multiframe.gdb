# gdb_c2_multiframe.gdb —— 命令分发表污染的多帧取证脚本。
# 断点：command_analyze.c:214（写表前）、:215（写表后）、:81（分发调用）。
# 取证顺序：第一条帧之前程序自身经 CA_execute_cmd 分发的一次命令（cmd 14）→
# 帧1 分发（cmd 90，即 0x005A 注册命令，写表项 256→0x1）→ 帧2 分发（cmd 256，
# cmd_func=0x1）→ SIGSEGV 于 pc=0x1 → 栈回溯。
# 【用法】在报告根目录（含 poc/ 的那一层）运行：gdb -q -x poc/gdb_c2_multiframe.gdb --args ./c2a_harness_asan
set pagination off
set confirm off
set env ASAN_OPTIONS=detect_leaks=0
break command_analyze.c:214
break command_analyze.c:215
break command_analyze.c:81
commands 1
printf "[WP214-args] cmd_code=%u cmd_func=0x%08x\n", cmd_code, cmd_func
continue
end
commands 2
printf "[WP215-after] cmd_table[256].cmd_func=0x%p\n", command_analyze_.cmd_table[256].cmd_func
continue
end
commands 3
printf "[CA81-call] cmd_code=%u cmd_func=0x%p\n", cmd_code, cmd_func
continue
end
run < poc/inputs/c2_arm_concat.bin
printf "\n[GDB-STOP] === SIGSEGV forensic ===\n"
info registers rip rsp rbp
printf "=== backtrace ===\n"
bt 8
printf "[GDB-DONE]\n"
quit
