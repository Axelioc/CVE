# 【被调试程序】C2A 命令服务（UDP），参数为监听端口 23490（见下方 run 行）。
# 【用法】在报告根目录（含 poc/ 的那一层）运行：gdb -batch -x poc/gdb_c3.gdb ./udp_c2a_service
# 【发送端】服务起来后另开终端，把两帧按顺序发到同一端口：
#   python poc/send_steps.py 23490 poc/inputs/c3_register.bin poc/inputs/c3_generate.bin
# 【预期】第二帧无回执；脚本在 SIGSEGV 处停住并打印 40 层栈回溯后退出。
set pagination off
set confirm off
run 23490
bt 40
quit
