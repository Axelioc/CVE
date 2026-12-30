# 【被调试程序】C2A 命令服务（UDP），参数为监听端口 23490（见下方 run 行）。
# 【用法】在报告根目录（含 poc/ 的那一层）运行：gdb -batch -x poc/gdb_c1.gdb ./udp_c2a_service
# 【发送端】服务起来后另开终端，把 poc/c1_combine_r1.json 的 frames 按顺序逐帧发到
#   127.0.0.1:23490，每帧一个 UDP 数据报，等到 4 字节回执（或 1 秒超时）再发下一帧。
# 【预期】第 5 帧无回执；脚本在 SIGSEGV 处停住并打印栈回溯（先 40 层、后 500 层）后退出。
set pagination off
set confirm off
run 23490
bt 40
bt 500
quit
