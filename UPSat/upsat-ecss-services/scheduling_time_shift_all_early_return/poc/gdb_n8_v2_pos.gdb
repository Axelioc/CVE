set env ASAN_OPTIONS halt_on_error=0:detect_leaks=0
break services/scheduling_service.c:132
break services/scheduling_service.c:158
break services/scheduling_service.c:338
break services/scheduling_service.c:339
break services/scheduling_service.c:346
run < poc/n8_pos_shift60.bin
printf "[BP158 after-INSERT1] exec_state=%d\n", exec_state
continue
printf "[BP158 after-INSERT2] exec_state=%d\n", exec_state
continue
printf "[BP132 pre-shift] rel0=%u pos0=%d evt0=%d rel1=%u pos1=%d evt1=%d shiftbytes=%02x%02x%02x%02x\n", sch_mem_pool.sc_mem_array[0].release_time, sch_mem_pool.sc_mem_array[0].pos_taken, sch_mem_pool.sc_mem_array[0].sch_evt, sch_mem_pool.sc_mem_array[1].release_time, sch_mem_pool.sc_mem_array[1].pos_taken, sch_mem_pool.sc_mem_array[1].sch_evt, tc_tm_packet->data[0], tc_tm_packet->data[1], tc_tm_packet->data[2], tc_tm_packet->data[3]
continue
printf "[BP338 pos-branch writeback] pos=%d rele_time=%u new_release_t=%u\n", pos, rele_time, new_release_t
continue
printf "[BP339 early-return] rel0=%u rel1=%u taken0=%d taken1=%d\n", sch_mem_pool.sc_mem_array[0].release_time, sch_mem_pool.sc_mem_array[1].release_time, sch_mem_pool.sc_mem_array[0].pos_taken, sch_mem_pool.sc_mem_array[1].pos_taken
continue
printf "[BP158 after-TIMESHIFT] exec_state=%d rel0=%u rel1=%u taken0=%d taken1=%d\n", exec_state, sch_mem_pool.sc_mem_array[0].release_time, sch_mem_pool.sc_mem_array[1].release_time, sch_mem_pool.sc_mem_array[0].pos_taken, sch_mem_pool.sc_mem_array[1].pos_taken
continue
printf "[BP346 final-return UNEXPECTED-IN-POS]\n"
continue
quit
