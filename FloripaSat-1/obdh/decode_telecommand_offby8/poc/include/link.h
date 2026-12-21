/* harness 专用精简 link.h：只保留链路解码所需声明，避开 FreeRTOS/MMC 头链。
   link.c 用 #include <link.h>（尖括号），因此 -I 本目录可优先于原 util/。 */
#ifndef LINK_H_
#define LINK_H_

#include <stdint.h>
#include "floripasat_def.h"

telecommand_t decode_telecommand(uint8_t *raw_package, uint16_t len);
request_data_packet_t decode_request_data_telecommand(uint8_t *raw_package);
uint32_t calculate_read_position(request_data_packet_t rqst_data_packet);

/* 原声明在 store_data_task.h（拖入 FreeRTOS 头链），harness 直接在此声明 */
uint32_t get_last_read_pointer(void);
uint32_t get_last_write_pointer(void);

#endif
