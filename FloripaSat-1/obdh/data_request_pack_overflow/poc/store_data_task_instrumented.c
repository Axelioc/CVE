/* Keep the original get_packet()/pack_module_data() implementation.
 *
 * The four pointer-position functions are provided by harness_main.c as
 * host-side models because the originals use sizeof(pointer) when copying
 * into uint32_t locals (8 bytes on x86_64).  Renaming the original definitions
 * avoids changing the vendor source or hiding get_packet().
 */
#define get_last_read_pointer firmware_get_last_read_pointer
#define get_last_write_pointer firmware_get_last_write_pointer
#define update_last_read_position firmware_update_last_read_position
#include "../obdh/firmware/src/store_data_task.c"
