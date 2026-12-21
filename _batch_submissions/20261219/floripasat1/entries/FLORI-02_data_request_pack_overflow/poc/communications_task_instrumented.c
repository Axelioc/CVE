/* Include the original task verbatim.  These two callees are external to
 * communications_task.c, so renaming their declarations/calls does not rename
 * a definition in this translation unit.  The observing implementations are
 * in platform_stubs.c and call the original link/store functions.
 */
#define decode_telecommand sequence_decode_telecommand
#include "../obdh/firmware/src/communications_task.c"
